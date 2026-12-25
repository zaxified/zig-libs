// SPDX-License-Identifier: MIT

//! legacy.zig — import of the two pickle formats of other Olm libraries, so
//! a client migrating from libolm or vodozemac keeps its account (identity,
//! one-time and fallback keys) and its sessions:
//!
//!   * vodozemac's encrypted pickle (`AccountPickle::encrypt` /
//!     `SessionPickle::encrypt`, a 32-byte key) and its JSON form
//!     (`serde_json` of `AccountPickle` / `SessionPickle`, plaintext);
//!   * libolm's legacy pickle (`olm_pickle_account` / `olm_pickle_session`:
//!     the same AES-256-CBC + truncated HMAC envelope keyed from a passphrase
//!     of any length, around libolm's binary layout; vodozemac `from_libolm_pickle`).
//!
//! The layouts were read from vodozemac 0.12.0 (`src/olm/{account,session}`,
//! `src/utilities`, `src/cipher`; Apache-2.0, read for behaviour) and are
//! anchored by the oracles under `tools/` (vodozemac for its own pickles and
//! for the libolm layout it reads; the distro's libolm for real libolm output).
//! Only import is provided; this module's own pickles stay `toBytes` /
//! `toSealedBytes`.
//!
//! ## What the formats keep and what is dropped
//!
//! Everything the Olm state needs is kept: identity and signing keys, every
//! one-time key with its id and published flag, both fallback keys, the
//! session keys, the root key, the sending chain, every receiving chain with
//! its skipped message keys. Dropped, as in the reference (diagnostics only):
//! ratchet counts, the parent ratchet key, libolm's `received_message` flag.
//!
//! ## Differences from the reference, all fail-closed
//!
//! The decoders are strict: a trailing byte, an unknown JSON key in a
//! structure that has none, a duplicate key, a public key that is not the one
//! the secret derives, a repeated or out-of-range id, more than five receiving
//! chains or 40 skipped keys on one, a chain counter at `u32` max are all
//! `error.InvalidPickle`. vodozemac checks none of this on import.
//!
//! libolm stores its signing key as the SHA-512 expansion, never the seed: an
//! account imported from libolm signs through `Account.expanded` and cannot be
//! dehydrated. libolm's receiver-chain list is newest-first (vodozemac takes
//! element 0 as the remote ratchet key of an inactive session); the engine
//! wants oldest-first, so the list is reversed. A session with no sending
//! chain (libolm) or an inactive sending ratchet (vodozemac) is activated at
//! once with a fresh ratchet key (`Ratchet.initReceiverFromChain`, byte-equal
//! to what vodozemac derives at the first send), so these imports take an `io`.

const std = @import("std");
const doubleratchet = @import("doubleratchet");
const account_mod = @import("account.zig");
const session_mod = @import("session.zig");
const pickle_env = @import("pickle_env.zig");
const burn = @import("burn.zig");

const Allocator = std.mem.Allocator;
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;
const Edwards25519 = std.crypto.ecc.Edwards25519;
const Account = account_mod.Account;
const Session = session_mod.Session;
const Ratchet = session_mod.Ratchet;
const wipe = std.crypto.secureZero;

pub const libolm_account_version: u32 = 4;
pub const libolm_session_version: u32 = 1;

pub const ImportError = error{
    /// Malformed, inconsistent or truncated plaintext (see the module doc).
    InvalidPickle,
    /// A pickle version, or a session config, this module does not read
    /// (libolm account 4 / session 1 only; vodozemac `SessionConfig` V1 only).
    UnsupportedVersion,
} || pickle_env.OpenError;

const max_chains = 5;
const max_keys = 40;
const max_u32 = std.math.maxInt(u32);

// ── shared: the account assembled from decoded parts ────────────────────

const Signing = union(enum) {
    seed: [32]u8,
    /// libolm / vodozemac `Expanded`: 64 bytes, `a` (clamped here) then `prefix`.
    /// Clamping is what vodozemac does on load too: its `ExpandedSecretKey::from_bytes`
    /// (ed25519-dalek hazmat) reads `Scalar::from_bytes_mod_order(clamp_integer(bytes[0..32]))`
    /// and its serde form writes the 64 bytes it was given, verbatim (never the reduced
    /// scalar), so the stored bytes are the unreduced input and the clamp is idempotent
    /// on libolm's already clamped `a`.
    expanded: [64]u8,
};

const Fb = struct { id: u64, secret: [32]u8, published: bool };

fn lessById(_: void, a: account_mod.OneTimeKey, b: account_mod.OneTimeKey) bool {
    return a.id < b.id;
}

/// Builds the account in `out` from decoded parts; `otks` is sorted in place by id.
fn assemble(
    allocator: Allocator,
    signing: *const Signing,
    identity_secret: *const [32]u8,
    next_key_id: u64,
    otks: []account_mod.OneTimeKey,
    next_fallback_id: u64,
    fallback: ?Fb,
    previous: ?Fb,
    out: *Account,
) ImportError!void {
    if (otks.len > account_mod.max_stored_one_time_keys) return error.InvalidPickle;
    // In place, no scratch buffer: `std.mem.sort` (block sort) copies items into a 512-element
    // stack cache (about 40 KiB of one-time secrets, far below any burn).
    std.sort.heap(account_mod.OneTimeKey, otks, {}, lessById);
    for (otks, 0..) |k, i| {
        if (k.id >= next_key_id) return error.InvalidPickle;
        for (otks[0..i]) |prior| {
            if (prior.id == k.id or std.mem.eql(u8, &prior.public, &k.public)) return error.InvalidPickle;
        }
    }
    inline for (.{ fallback, previous }) |f| if (f) |fb| {
        if (fb.id >= next_fallback_id) return error.InvalidPickle;
    };
    // The previous fallback key is an older draw than the current one: the same id twice is no state either library writes.
    if (fallback != null and previous != null and fallback.?.id == previous.?.id) return error.InvalidPickle;
    var acc: Account = .{
        .signing = undefined,
        .identity = X25519.KeyPair.generateDeterministic(identity_secret.*),
        .one_time_keys = .empty,
        .next_key_id = next_key_id,
        .fallback = null,
        .previous_fallback = null,
        .next_fallback_id = next_fallback_id,
    };
    errdefer acc.deinit(allocator);
    switch (signing.*) {
        .seed => |s| acc.signing = Ed25519.KeyPair.generateDeterministic(s) catch return error.InvalidPickle,
        .expanded => |e| {
            var a: [32]u8 = e[0..32].*;
            Edwards25519.scalar.clamp(&a);
            acc.expanded = .{ .a = a, .prefix = e[32..64].* };
            wipe(u8, &a);
            Account.expandedKeyPairInto(&acc.expanded.?, &acc.signing) catch return error.InvalidPickle;
        },
    }
    try acc.one_time_keys.ensureTotalCapacity(allocator, otks.len);
    acc.one_time_keys.appendSliceAssumeCapacity(otks);
    if (fallback) |f| acc.fallback = .{ .id = f.id, .secret = f.secret, .public = X25519.recoverPublicKey(f.secret), .published = f.published };
    if (previous) |f| acc.previous_fallback = .{ .id = f.id, .secret = f.secret, .public = X25519.recoverPublicKey(f.secret), .published = f.published };
    out.* = acc;
}

fn otkOf(id: u64, secret: [32]u8, published: bool) account_mod.OneTimeKey {
    return .{ .id = id, .secret = secret, .public = X25519.recoverPublicKey(secret), .published = published };
}

// ── shared: the session assembled from decoded parts ───────────────────

const KeyEntry = struct { n: u32, mk: [32]u8 };
const ChainSpec = struct {
    dh: [32]u8,
    ck: [32]u8,
    n: u32,
    nkeys: u32 = 0,
    keys: [max_keys]KeyEntry = undefined,
};

/// Decoded ratchet state, receiving chains OLDEST FIRST. Heap-allocated by the
/// importers (about 8 KiB of secrets), wiped before it is freed.
const RatchetSpec = struct {
    root: [32]u8 = undefined,
    /// A sending chain exists (its secret, chain key and counter are set).
    active: bool = false,
    dhs_secret: [32]u8 = undefined,
    cks: [32]u8 = undefined,
    ns: u32 = 0,
    /// Inactive only: the remote ratchet key the next send answers.
    remote: [32]u8 = undefined,
    nchains: u32 = 0,
    chains: [max_chains]ChainSpec = undefined,
};

fn buildRatchet(spec: *const RatchetSpec, io: std.Io, out: *Ratchet) ImportError!void {
    const nc: usize = spec.nchains;
    if (nc > max_chains) return error.InvalidPickle;
    for (spec.chains[0..nc], 0..) |*c, i| {
        if (c.n >= max_u32 or c.nkeys > max_keys) return error.InvalidPickle;
        for (spec.chains[0..i]) |*p| if (std.mem.eql(u8, &p.dh, &c.dh)) return error.InvalidPickle;
        for (c.keys[0..c.nkeys], 0..) |k, j| {
            if (k.n >= c.n) return error.InvalidPickle;
            for (c.keys[0..j]) |q| if (q.n == k.n) return error.InvalidPickle;
        }
    }
    if (spec.active) {
        if (spec.ns >= max_u32) return error.InvalidPickle;
        const dhs: X25519.KeyPair = .{ .secret_key = spec.dhs_secret, .public_key = X25519.recoverPublicKey(spec.dhs_secret) };
        out.* = .{
            .dhs = dhs,
            .dhr = if (nc > 0) spec.chains[nc - 1].dh else null,
            .rk = spec.root,
            .cks = spec.cks,
            .ckr = null,
            .ns = spec.ns,
            .nr = 0,
            .pn = 0,
            .ad = .{},
            .mkskipped = .empty,
            .skip_order = .empty,
            .chains = comptime std.mem.zeroes(@TypeOf(out.chains)),
            .chain_count = 0,
        };
    } else {
        // Inactive: the remote key must be the newest chain's.
        if (nc == 0 or !std.mem.eql(u8, &spec.chains[nc - 1].dh, &spec.remote)) return error.InvalidPickle;
        Ratchet.initReceiverFromChain(&spec.root, &spec.chains[nc - 1].ck, .{}, spec.remote, io, out) catch return error.InvalidPickle;
    }
    for (spec.chains[0..nc], 0..) |*c, i| {
        out.chains[i].dh = c.dh;
        out.chains[i].ck = c.ck;
        out.chains[i].n = c.n;
        out.chains[i].nkeys = c.nkeys;
        out.chains[i].keys = comptime std.mem.zeroes(@TypeOf(out.chains[i].keys));
        for (c.keys[0..c.nkeys], 0..) |k, j| out.chains[i].keys[j] = .{ .n = k.n, .mk = k.mk };
    }
    out.chain_count = spec.nchains;
}

/// Sorts a chain's keys ascending by index (oldest first, the engine's eviction order).
fn sortKeys(c: *ChainSpec) void {
    // `insertion`: in place (block sort would copy the message keys into a stack cache), at most 40 entries.
    std.sort.insertion(KeyEntry, c.keys[0..c.nkeys], {}, struct {
        fn lt(_: void, a: KeyEntry, b: KeyEntry) bool {
            return a.n < b.n;
        }
    }.lt);
}

fn finishSession(spec: *const RatchetSpec, keys: session_mod.SessionKeys, io: std.Io, out: *Session) ImportError!void {
    var r: Ratchet = undefined;
    try buildRatchet(spec, io, &r);
    out.* = .{ .keys = keys, .ratchet = r };
}

// ── libolm binary layout ────────────────────────────────────────────────

const Bin = struct {
    b: []const u8,
    p: usize = 0,

    fn take(self: *Bin, n: usize) ImportError![]const u8 {
        if (self.b.len - self.p < n) return error.InvalidPickle;
        defer self.p += n;
        return self.b[self.p..][0..n];
    }
    fn u32be(self: *Bin) ImportError!u32 {
        return std.mem.readInt(u32, (try self.take(4))[0..4], .big);
    }
    fn byte(self: *Bin) ImportError!u8 {
        return (try self.take(1))[0];
    }
    fn flag(self: *Bin) ImportError!bool {
        const v = try self.byte();
        if (v > 1) return error.InvalidPickle;
        return v == 1;
    }
    fn k32(self: *Bin) ImportError![32]u8 {
        return (try self.take(32))[0..32].*;
    }
    /// A `Vec` count (u32, at most `u16` max as in matrix-pickle) that also fits the rest of the input at `entry` bytes each.
    fn count(self: *Bin, entry: usize) ImportError!usize {
        const n = try self.u32be();
        if (n > std.math.maxInt(u16)) return error.InvalidPickle;
        if ((self.b.len - self.p) / entry < n) return error.InvalidPickle;
        return n;
    }
    fn finish(self: *const Bin) ImportError!void {
        if (self.p != self.b.len) return error.InvalidPickle;
    }
};

/// `olm_pickle_account` text under `passphrase` → `out`.
pub fn accountFromLibolm(allocator: Allocator, text: []const u8, passphrase: []const u8, out: *Account) ImportError!void {
    const plain = try pickle_env.open(allocator, text, passphrase);
    defer {
        wipe(u8, plain);
        allocator.free(plain);
    }
    return accountFromLibolmPlain(allocator, plain, out);
}

/// The decrypted layout (public for the fuzz harness).
pub fn accountFromLibolmPlain(allocator: Allocator, plain: []const u8, out: *Account) ImportError!void {
    return burn.run(burn.session_burn, ImportError!void, accountFromLibolmBody, .{ allocator, plain, out });
}

fn accountFromLibolmBody(allocator: Allocator, plain: []const u8, out: *Account) ImportError!void {
    var r: Bin = .{ .b = plain };
    if (try r.u32be() != libolm_account_version) return error.UnsupportedVersion;
    const ed_pub = try r.k32();
    var ed_priv: [64]u8 = (try r.take(64))[0..64].*;
    defer wipe(u8, &ed_priv);
    const cv_pub = try r.k32();
    var cv_priv = try r.k32();
    defer wipe(u8, &cv_priv);

    const n_otk = try r.count(4 + 1 + 32 + 32);
    if (n_otk > account_mod.max_stored_one_time_keys) return error.InvalidPickle; // before the allocation below
    const otks = try allocator.alloc(account_mod.OneTimeKey, n_otk);
    defer {
        wipe(u8, std.mem.sliceAsBytes(otks));
        allocator.free(otks);
    }
    for (otks) |*k| {
        const id = try r.u32be();
        const published = try r.flag();
        const pubk = try r.k32();
        const secret = try r.k32();
        k.* = otkOf(id, secret, published);
        if (!std.mem.eql(u8, &k.public, &pubk)) return error.InvalidPickle;
    }
    const n_fb = try r.byte();
    if (n_fb > 2) return error.InvalidPickle;
    var fbs: [2]Fb = undefined;
    defer wipe(u8, std.mem.asBytes(&fbs));
    for (fbs[0..n_fb]) |*f| {
        const id = try r.u32be();
        const published = try r.flag();
        const pubk = try r.k32();
        const secret = try r.k32();
        if (!std.mem.eql(u8, &X25519.recoverPublicKey(secret), &pubk)) return error.InvalidPickle;
        f.* = .{ .id = id, .secret = secret, .published = published };
    }
    const next_id = try r.u32be();
    try r.finish();

    if (!std.mem.eql(u8, &X25519.recoverPublicKey(cv_priv), &cv_pub)) return error.InvalidPickle;
    var signing: Signing = .{ .expanded = ed_priv };
    defer wipe(u8, std.mem.asBytes(&signing));
    // vodozemac: next ids are the stored ones + 1 (libolm stores the last id handed out).
    const next_fb: u64 = if (n_fb >= 1) @as(u64, fbs[0].id) + 1 else 0;
    try assemble(allocator, &signing, &cv_priv, @as(u64, next_id) + 1, otks, next_fb, if (n_fb >= 1) fbs[0] else null, if (n_fb >= 2) fbs[1] else null, out);
    // The stored Ed25519 public key must be the one the expanded secret gives.
    if (!std.mem.eql(u8, &out.signing.public_key.bytes, &ed_pub)) {
        out.deinit(allocator);
        return error.InvalidPickle;
    }
}

/// `olm_pickle_session` text under `passphrase` → `out`.
pub fn sessionFromLibolm(allocator: Allocator, io: std.Io, text: []const u8, passphrase: []const u8, out: *Session) ImportError!void {
    const plain = try pickle_env.open(allocator, text, passphrase);
    defer {
        wipe(u8, plain);
        allocator.free(plain);
    }
    return sessionFromLibolmPlain(allocator, io, plain, out);
}

pub fn sessionFromLibolmPlain(allocator: Allocator, io: std.Io, plain: []const u8, out: *Session) ImportError!void {
    return burn.run(burn.decrypt_burn, ImportError!void, sessionFromLibolmBody, .{ allocator, io, plain, out });
}

fn sessionFromLibolmBody(allocator: Allocator, io: std.Io, plain: []const u8, out: *Session) ImportError!void {
    const spec = try allocator.create(RatchetSpec);
    defer {
        wipe(u8, std.mem.asBytes(spec));
        allocator.destroy(spec);
    }
    spec.* = .{};
    var r: Bin = .{ .b = plain };
    if (try r.u32be() != libolm_session_version) return error.UnsupportedVersion;
    _ = try r.flag(); // received_message: derivable, not needed
    const keys: session_mod.SessionKeys = .{ .identity_key = try r.k32(), .base_key = try r.k32(), .one_time_key = try r.k32() };
    spec.root = try r.k32();
    const n_send = try r.count(32 * 3 + 4);
    if (n_send > 1) return error.InvalidPickle;
    for (0..n_send) |_| {
        const pubk = try r.k32();
        spec.dhs_secret = try r.k32();
        spec.cks = try r.k32();
        spec.ns = try r.u32be();
        spec.active = true;
        if (!std.mem.eql(u8, &X25519.recoverPublicKey(spec.dhs_secret), &pubk)) return error.InvalidPickle;
    }
    const n_recv = try r.count(32 * 2 + 4);
    if (n_recv > max_chains) return error.InvalidPickle;
    // libolm lists receiver chains newest first; the engine keeps them oldest first.
    spec.nchains = @intCast(n_recv);
    for (0..n_recv) |i| {
        const c = &spec.chains[n_recv - 1 - i];
        c.* = .{ .dh = try r.k32(), .ck = try r.k32(), .n = try r.u32be() };
    }
    const n_mk = try r.count(32 * 2 + 4);
    for (0..n_mk) |_| {
        const dh = try r.k32();
        const mk = try r.k32();
        const idx = try r.u32be();
        // A key whose chain is gone is dropped, as vodozemac does.
        for (spec.chains[0..n_recv]) |*c| if (std.mem.eql(u8, &c.dh, &dh)) {
            if (c.nkeys >= max_keys) return error.InvalidPickle;
            c.keys[c.nkeys] = .{ .n = idx, .mk = mk };
            c.nkeys += 1;
            break;
        };
    }
    try r.finish();
    for (spec.chains[0..n_recv]) |*c| sortKeys(c);
    if (!spec.active and n_recv > 0) spec.remote = spec.chains[n_recv - 1].dh;
    try finishSession(spec, keys, io, out);
}

// ── vodozemac JSON ──────────────────────────────────────────────────────

/// An unsigned decimal as serde_json reads it: no sign at all (`parseInt` alone takes `-0`).
fn parseUnsigned(comptime T: type, s: []const u8) ImportError!T {
    if (s.len == 0 or s[0] == '-' or s[0] == '+') return error.InvalidPickle;
    return std.fmt.parseInt(T, s, 10) catch error.InvalidPickle;
}

const Json = struct {
    sc: std.json.Scanner,

    fn init(allocator: Allocator, text: []const u8) Json {
        return .{ .sc = std.json.Scanner.initCompleteInput(allocator, text) };
    }
    fn deinit(self: *Json) void {
        self.sc.deinit();
    }
    fn tok(self: *Json) ImportError!std.json.Token {
        return self.sc.next() catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidPickle,
        };
    }
    fn objBegin(self: *Json) ImportError!void {
        if (try self.tok() != .object_begin) return error.InvalidPickle;
    }
    /// The next key of the current object, null at its end.
    fn key(self: *Json) ImportError!?[]const u8 {
        return switch (try self.tok()) {
            .object_end => null,
            .string => |s| s,
            else => error.InvalidPickle,
        };
    }
    fn skip(self: *Json) ImportError!void {
        self.sc.skipValue() catch return error.InvalidPickle;
    }
    fn uint(self: *Json, comptime T: type) ImportError!T {
        return switch (try self.tok()) {
            .number => |s| parseUnsigned(T, s),
            else => error.InvalidPickle,
        };
    }
    /// A JSON array of exactly `out.len` byte values.
    fn bytes(self: *Json, out: []u8) ImportError!void {
        if (try self.tok() != .array_begin) return error.InvalidPickle;
        for (out) |*b| {
            switch (try self.tok()) {
                .number => |s| b.* = try parseUnsigned(u8, s),
                else => return error.InvalidPickle,
            }
        }
        if (try self.tok() != .array_end) return error.InvalidPickle;
    }
    fn k32(self: *Json) ImportError![32]u8 {
        var k: [32]u8 = undefined;
        try self.bytes(&k);
        return k;
    }
    fn isNull(self: *Json) ImportError!bool {
        const t = self.sc.peekNextTokenType() catch return error.InvalidPickle;
        if (t != .null) return false;
        _ = try self.tok();
        return true;
    }
    fn end(self: *Json) ImportError!void {
        if (try self.tok() != .end_of_document) return error.InvalidPickle;
    }
};

/// Marks a field as seen; a second sight is a duplicate key.
fn once(seen: *u32, bit: u5) ImportError!void {
    if (seen.* & (@as(u32, 1) << bit) != 0) return error.InvalidPickle;
    seen.* |= @as(u32, 1) << bit;
}

/// `AccountPickle::encrypt` text under the 32-byte `key` → `out`.
pub fn accountFromVodozemac(allocator: Allocator, text: []const u8, key: *const [32]u8, out: *Account) ImportError!void {
    const plain = try pickle_env.open(allocator, text, key);
    defer {
        wipe(u8, plain);
        allocator.free(plain);
    }
    return accountFromJson(allocator, plain, out);
}

/// serde_json of `AccountPickle` → `out`.
pub fn accountFromJson(allocator: Allocator, json: []const u8, out: *Account) ImportError!void {
    return burn.run(burn.session_burn, ImportError!void, accountFromJsonBody, .{ allocator, json, out });
}

const IdSecret = struct { id: u64, secret: [32]u8 };

fn accountFromJsonBody(allocator: Allocator, json: []const u8, out: *Account) ImportError!void {
    var j = Json.init(allocator, json);
    defer j.deinit();
    var signing: Signing = undefined;
    defer wipe(u8, std.mem.asBytes(&signing));
    var identity: [32]u8 = undefined;
    defer wipe(u8, &identity);
    var next_key_id: u64 = 0;
    var next_fb_id: u64 = 0;
    var fb: ?Fb = null;
    var prev: ?Fb = null;
    // Armed before the first error path: every `return error` below goes through it.
    defer {
        if (fb) |*f| wipe(u8, &f.secret);
        if (prev) |*f| wipe(u8, &f.secret);
    }
    var seen: u32 = 0;
    var otks: std.ArrayList(account_mod.OneTimeKey) = .empty;
    defer {
        wipe(u8, std.mem.sliceAsBytes(otks.allocatedSlice()));
        otks.deinit(allocator);
    }
    var unpublished: std.ArrayList(struct { id: u64, public: [32]u8 }) = .empty;
    defer unpublished.deinit(allocator);

    try j.objBegin();
    while (try j.key()) |k| {
        if (std.mem.eql(u8, k, "signing_key")) {
            try once(&seen, 0);
            try j.objBegin();
            const variant = (try j.key()) orelse return error.InvalidPickle;
            if (std.mem.eql(u8, variant, "Normal")) {
                signing = .{ .seed = try j.k32() };
            } else if (std.mem.eql(u8, variant, "Expanded")) {
                signing = .{ .expanded = undefined };
                try j.bytes(&signing.expanded);
            } else return error.InvalidPickle;
            if ((try j.key()) != null) return error.InvalidPickle;
        } else if (std.mem.eql(u8, k, "diffie_hellman_key")) {
            try once(&seen, 1);
            identity = try j.k32();
        } else if (std.mem.eql(u8, k, "one_time_keys")) {
            try once(&seen, 2);
            try j.objBegin();
            var inner: u32 = 0;
            while (try j.key()) |ik| {
                if (std.mem.eql(u8, ik, "next_key_id") or std.mem.eql(u8, ik, "key_id")) {
                    try once(&inner, 0);
                    next_key_id = try j.uint(u64);
                } else if (std.mem.eql(u8, ik, "public_keys")) {
                    try once(&inner, 1);
                    try j.objBegin();
                    while (try j.key()) |idk| {
                        const id = parseUnsigned(u64, idk) catch return error.InvalidPickle;
                        try unpublished.append(allocator, .{ .id = id, .public = try j.k32() });
                    }
                } else if (std.mem.eql(u8, ik, "private_keys")) {
                    try once(&inner, 2);
                    try j.objBegin();
                    while (try j.key()) |idk| {
                        const id = parseUnsigned(u64, idk) catch return error.InvalidPickle;
                        if (otks.items.len >= account_mod.max_stored_one_time_keys) return error.InvalidPickle;
                        try wipingAppend(allocator, &otks, otkOf(id, try j.k32(), true));
                    }
                } else return error.InvalidPickle;
            }
            if (inner != 7) return error.InvalidPickle;
        } else if (std.mem.eql(u8, k, "fallback_keys")) {
            try once(&seen, 3);
            try j.objBegin();
            var inner: u32 = 0;
            while (try j.key()) |fk| {
                if (std.mem.eql(u8, fk, "key_id")) {
                    try once(&inner, 0);
                    next_fb_id = try j.uint(u64);
                } else if (std.mem.eql(u8, fk, "fallback_key")) {
                    try once(&inner, 1);
                    fb = try jsonFallback(&j);
                } else if (std.mem.eql(u8, fk, "previous_fallback_key")) {
                    try once(&inner, 2);
                    prev = try jsonFallback(&j);
                } else return error.InvalidPickle;
            }
            // `key_id` is required; the two keys are `Option`s, which serde reads as `None` when absent.
            if (inner & 1 == 0) return error.InvalidPickle;
        } else return error.InvalidPickle;
    }
    try j.end();
    if (seen != 15) return error.InvalidPickle;
    for (unpublished.items) |u| {
        var found = false;
        for (otks.items) |*o| if (o.id == u.id) {
            // The stored public key is checked, not trusted.
            if (!std.mem.eql(u8, &o.public, &u.public)) return error.InvalidPickle;
            o.published = false;
            found = true;
        };
        if (!found) return error.InvalidPickle;
    }
    try assemble(allocator, &signing, &identity, next_key_id, otks.items, next_fb_id, fb, prev, out);
}

/// `ArrayList.append` that wipes the old buffer when it has to grow.
fn wipingAppend(allocator: Allocator, list: *std.ArrayList(account_mod.OneTimeKey), item: account_mod.OneTimeKey) Allocator.Error!void {
    if (list.items.len == list.capacity) {
        const old = list.allocatedSlice();
        const new = try allocator.alloc(account_mod.OneTimeKey, @max(8, list.capacity * 2));
        @memcpy(new[0..list.items.len], list.items);
        wipe(u8, std.mem.sliceAsBytes(old));
        allocator.free(old);
        list.items = new[0..list.items.len];
        list.capacity = new.len;
    }
    list.appendAssumeCapacity(item);
}

fn jsonFallback(j: *Json) ImportError!?Fb {
    if (try j.isNull()) return null;
    try j.objBegin();
    var f: Fb = .{ .id = 0, .secret = undefined, .published = false };
    errdefer wipe(u8, &f.secret);
    var seen: u32 = 0;
    while (try j.key()) |k| {
        if (std.mem.eql(u8, k, "key_id")) {
            try once(&seen, 0);
            f.id = try j.uint(u64);
        } else if (std.mem.eql(u8, k, "key")) {
            try once(&seen, 1);
            f.secret = try j.k32();
        } else if (std.mem.eql(u8, k, "published")) {
            try once(&seen, 2);
            f.published = switch (try j.tok()) {
                .true => true,
                .false => false,
                else => return error.InvalidPickle,
            };
        } else return error.InvalidPickle;
    }
    if (seen != 7) return error.InvalidPickle;
    return f;
}

/// `SessionPickle::encrypt` text under the 32-byte `key` → `out`.
pub fn sessionFromVodozemac(allocator: Allocator, io: std.Io, text: []const u8, key: *const [32]u8, out: *Session) ImportError!void {
    const plain = try pickle_env.open(allocator, text, key);
    defer {
        wipe(u8, plain);
        allocator.free(plain);
    }
    return sessionFromJson(allocator, io, plain, out);
}

/// serde_json of `SessionPickle` → `out`.
pub fn sessionFromJson(allocator: Allocator, io: std.Io, json: []const u8, out: *Session) ImportError!void {
    return burn.run(burn.decrypt_burn, ImportError!void, sessionFromJsonBody, .{ allocator, io, json, out });
}

fn sessionFromJsonBody(allocator: Allocator, io: std.Io, json: []const u8, out: *Session) ImportError!void {
    const spec = try allocator.create(RatchetSpec);
    defer {
        wipe(u8, std.mem.asBytes(spec));
        allocator.destroy(spec);
    }
    spec.* = .{};
    var j = Json.init(allocator, json);
    defer j.deinit();
    var keys: session_mod.SessionKeys = undefined;
    var seen: u32 = 0;
    try j.objBegin();
    while (try j.key()) |k| {
        if (std.mem.eql(u8, k, "session_keys")) {
            try once(&seen, 0);
            try j.objBegin();
            var inner: u32 = 0;
            while (try j.key()) |sk| {
                if (std.mem.eql(u8, sk, "identity_key")) {
                    try once(&inner, 0);
                    keys.identity_key = try j.k32();
                } else if (std.mem.eql(u8, sk, "base_key")) {
                    try once(&inner, 1);
                    keys.base_key = try j.k32();
                } else if (std.mem.eql(u8, sk, "one_time_key")) {
                    try once(&inner, 2);
                    keys.one_time_key = try j.k32();
                } else return error.InvalidPickle;
            }
            if (inner != 7) return error.InvalidPickle;
        } else if (std.mem.eql(u8, k, "sending_ratchet")) {
            try once(&seen, 1);
            try jsonSending(&j, spec);
        } else if (std.mem.eql(u8, k, "receiving_chains")) {
            try once(&seen, 2);
            try jsonChains(&j, spec);
        } else if (std.mem.eql(u8, k, "config")) {
            // `#[serde(default)]`: absent means V1.
            try once(&seen, 3);
            try j.objBegin();
            while (try j.key()) |ck| {
                if (!std.mem.eql(u8, ck, "version")) return error.InvalidPickle;
                switch (try j.tok()) {
                    .string => |v| if (!std.mem.eql(u8, v, "V1")) return error.UnsupportedVersion,
                    else => return error.InvalidPickle,
                }
            }
        } else return error.InvalidPickle;
    }
    try j.end();
    if (seen & 7 != 7) return error.InvalidPickle;
    try finishSession(spec, keys, io, out);
}

fn jsonSending(j: *Json, spec: *RatchetSpec) ImportError!void {
    try j.objBegin();
    var seen: u32 = 0;
    var kind: enum { unknown, active, inactive } = .unknown;
    while (try j.key()) |k| {
        if (std.mem.eql(u8, k, "type")) {
            try once(&seen, 0);
            switch (try j.tok()) {
                .string => |v| kind = if (std.mem.eql(u8, v, "active")) .active else if (std.mem.eql(u8, v, "inactive")) .inactive else return error.InvalidPickle,
                else => return error.InvalidPickle,
            }
        } else if (std.mem.eql(u8, k, "active_ratchet")) {
            try once(&seen, 1);
            try j.objBegin();
            var inner: u32 = 0;
            while (try j.key()) |ak| {
                if (std.mem.eql(u8, ak, "ratchet_key")) {
                    try once(&inner, 0);
                    spec.dhs_secret = try j.k32();
                } else if (std.mem.eql(u8, ak, "root_key")) {
                    try once(&inner, 1);
                    spec.root = try j.k32();
                } else return error.InvalidPickle;
            }
            if (inner != 3) return error.InvalidPickle;
        } else if (std.mem.eql(u8, k, "symmetric_key_ratchet")) {
            try once(&seen, 2);
            try j.objBegin();
            var inner: u32 = 0;
            while (try j.key()) |ak| {
                if (std.mem.eql(u8, ak, "key")) {
                    try once(&inner, 0);
                    spec.cks = try j.k32();
                } else if (std.mem.eql(u8, ak, "index")) {
                    try once(&inner, 1);
                    spec.ns = std.math.cast(u32, try j.uint(u64)) orelse return error.InvalidPickle;
                } else return error.InvalidPickle;
            }
            if (inner != 3) return error.InvalidPickle;
        } else if (std.mem.eql(u8, k, "root_key")) {
            // inactive: RemoteRootKey { key }
            try once(&seen, 3);
            try j.objBegin();
            const kk = (try j.key()) orelse return error.InvalidPickle;
            if (!std.mem.eql(u8, kk, "key")) return error.InvalidPickle;
            spec.root = try j.k32();
            if ((try j.key()) != null) return error.InvalidPickle;
        } else if (std.mem.eql(u8, k, "ratchet_key")) {
            try once(&seen, 4);
            spec.remote = try j.k32();
        } else if (std.mem.eql(u8, k, "parent_ratchet_key") or std.mem.eql(u8, k, "ratchet_count")) {
            try j.skip(); // diagnostics only
        } else return error.InvalidPickle;
    }
    switch (kind) {
        .active => {
            if (seen & 0b00111 != 0b00111 or seen & 0b11000 != 0) return error.InvalidPickle;
            spec.active = true;
        },
        .inactive => {
            if (seen & 0b11001 != 0b11001 or seen & 0b00110 != 0) return error.InvalidPickle;
            spec.active = false;
        },
        .unknown => return error.InvalidPickle,
    }
}

fn jsonChains(j: *Json, spec: *RatchetSpec) ImportError!void {
    try j.objBegin();
    const k = (try j.key()) orelse return error.InvalidPickle;
    if (!std.mem.eql(u8, k, "inner")) return error.InvalidPickle;
    if (try j.tok() != .array_begin) return error.InvalidPickle;
    var n: usize = 0;
    while (true) {
        // peek: array_end or the next chain object
        const t = j.sc.peekNextTokenType() catch return error.InvalidPickle;
        if (t == .array_end) {
            _ = try j.tok();
            break;
        }
        if (n >= max_chains) return error.InvalidPickle;
        const c = &spec.chains[n];
        c.* = .{ .dh = undefined, .ck = undefined, .n = 0 };
        var seen: u32 = 0;
        try j.objBegin();
        while (try j.key()) |ck| {
            if (std.mem.eql(u8, ck, "ratchet_key")) {
                try once(&seen, 0);
                c.dh = try j.k32();
            } else if (std.mem.eql(u8, ck, "hkdf_ratchet")) {
                try once(&seen, 1);
                try j.objBegin();
                var inner: u32 = 0;
                while (try j.key()) |hk| {
                    if (std.mem.eql(u8, hk, "key")) {
                        try once(&inner, 0);
                        c.ck = try j.k32();
                    } else if (std.mem.eql(u8, hk, "index")) {
                        try once(&inner, 1);
                        c.n = std.math.cast(u32, try j.uint(u64)) orelse return error.InvalidPickle;
                    } else return error.InvalidPickle;
                }
                if (inner != 3) return error.InvalidPickle;
            } else if (std.mem.eql(u8, ck, "skipped_message_keys")) {
                try once(&seen, 2);
                try j.objBegin();
                const ik = (try j.key()) orelse return error.InvalidPickle;
                if (!std.mem.eql(u8, ik, "inner")) return error.InvalidPickle;
                if (try j.tok() != .array_begin) return error.InvalidPickle;
                while (true) {
                    const t2 = j.sc.peekNextTokenType() catch return error.InvalidPickle;
                    if (t2 == .array_end) {
                        _ = try j.tok();
                        break;
                    }
                    if (c.nkeys >= max_keys) return error.InvalidPickle;
                    var e: KeyEntry = undefined;
                    var es: u32 = 0;
                    try j.objBegin();
                    while (try j.key()) |mk| {
                        if (std.mem.eql(u8, mk, "key")) {
                            try once(&es, 0);
                            e.mk = try j.k32();
                        } else if (std.mem.eql(u8, mk, "index")) {
                            try once(&es, 1);
                            e.n = std.math.cast(u32, try j.uint(u64)) orelse return error.InvalidPickle;
                        } else return error.InvalidPickle;
                    }
                    if (es != 3) return error.InvalidPickle;
                    c.keys[c.nkeys] = e;
                    c.nkeys += 1;
                }
                if ((try j.key()) != null) return error.InvalidPickle;
            } else if (std.mem.eql(u8, ck, "ratchet_count")) {
                try j.skip();
            } else return error.InvalidPickle;
        }
        if (seen & 7 != 7) return error.InvalidPickle;
        sortKeys(c);
        n += 1;
    }
    if ((try j.key()) != null) return error.InvalidPickle;
    spec.nchains = @intCast(n);
}
