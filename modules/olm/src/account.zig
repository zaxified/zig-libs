// SPDX-License-Identifier: MIT

//! The Olm account: a Curve25519 identity key (3DH), an Ed25519 signing key,
//! one-time keys and fallback keys. Mirrors vodozemac 0.12.0
//! `src/olm/account/{mod.rs, one_time_keys.rs, fallback_keys.rs}` (Apache-2.0,
//! read for behaviour).
//!
//! * At most `max_stored_one_time_keys` (5000 = 100 × 50, `OneTimeKeys::
//!   MAX_ONE_TIME_KEYS`) private one-time keys are kept; generating past it
//!   forgets the oldest (lowest id) first. Clients are told to keep only
//!   `max_number_of_one_time_keys` (50) uploaded (`PUBLIC_MAX_ONE_TIME_KEYS`).
//! * A one-time key is removed only by `removeOneTimeKey`, which the inbound
//!   session creation calls AFTER the first message decrypted (a forged
//!   pre-key message cannot burn a key; account/mod.rs:`create_inbound_session`).
//! * Fallback keys: `generateFallbackKey` makes a new current key, the old
//!   current becomes the previous one and the old previous is dropped (its
//!   public half is returned); both are accepted for new sessions and are NOT
//!   consumed (fallback_keys.rs:`generate_fallback_key`, `get_secret_key`).
//!
//! Persistence is this module's own versioned layout (`toBytes`/`fromBytes`),
//! not vodozemac's pickle (see SPEC "Not provided"); `toSealedBytes` /
//! `fromSealedBytes` wrap it in ChaCha20-Poly1305 under a caller key
//! (`pickle.zig`). `dehydrated.zig` speaks MSC3814's dehydrated-device format,
//! which IS vodozemac's.

const std = @import("std");
const entropy = @import("entropy");
const b64 = @import("b64ct");
const ct25519 = @import("ct25519");
const burn = @import("burn.zig");
const pickle = @import("pickle.zig");

const Allocator = std.mem.Allocator;
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;

pub const key_length: usize = 32;
pub const signature_length: usize = Ed25519.Signature.encoded_length;
/// `PUBLIC_MAX_ONE_TIME_KEYS`.
pub const max_number_of_one_time_keys: usize = 50;
/// `OneTimeKeys::MAX_ONE_TIME_KEYS`.
pub const max_stored_one_time_keys: usize = 100 * max_number_of_one_time_keys;
/// Length of an unpadded base64 32-byte key.
pub const base64_key_length: usize = 43;

pub const OneTimeKey = struct {
    id: u64,
    secret: [key_length]u8,
    public: [key_length]u8,
    published: bool,
};

pub const FallbackKey = struct {
    id: u64,
    secret: [key_length]u8,
    public: [key_length]u8,
    published: bool,
};

/// What `generateOneTimeKeys` returns: the new public keys and those that fell
/// off the end of the stored set. Heap-owned.
pub const GenerateResult = struct {
    created: [][key_length]u8,
    removed: [][key_length]u8,

    pub fn deinit(self: GenerateResult, allocator: Allocator) void {
        allocator.free(self.created);
        allocator.free(self.removed);
    }
};

pub const PublicIdentity = struct {
    ed25519: [key_length]u8,
    curve25519: [key_length]u8,
};

pub const AccountError = error{TooManyKeys} || Allocator.Error;

/// An Ed25519 signing key held as its SHA-512 expansion (RFC 8032 §5.1.5):
/// the clamped scalar `a` and the nonce prefix. libolm stores this form, never
/// the seed, so an account imported from a libolm pickle can sign (and be
/// re-encoded, `Account.format_version_expanded`) but has no seed to give out:
/// it cannot be dehydrated (vodozemac refuses the same).
pub const ExpandedSigning = struct {
    a: [key_length]u8,
    prefix: [key_length]u8,
};

pub const Account = struct {
    /// The Ed25519 signing key (seed ‖ public).
    ///
    /// WARNING: when `expanded` is set (an account imported from a libolm
    /// pickle) the seed half of this pair is ALL ZERO and only `public_key` is
    /// meaningful. Never sign with `signing.sign(...)` or read
    /// `signing.secret_key.seed()` directly: use `Account.sign` (which honours
    /// `expanded`) and `ed25519Key` / `identityKeys` for the public key.
    signing: Ed25519.KeyPair,
    /// The Curve25519 identity key pair.
    identity: X25519.KeyPair,
    /// Stored one-time keys, ascending by id (`BTreeMap<KeyId, _>` order).
    one_time_keys: std.ArrayList(OneTimeKey),
    next_key_id: u64,
    fallback: ?FallbackKey,
    previous_fallback: ?FallbackKey,
    next_fallback_id: u64,
    /// Set only for an account imported from a libolm pickle: then `signing`
    /// carries the (valid) public key and an all-zero seed, and `sign` uses this.
    expanded: ?ExpandedSigning = null,

    /// New random account (`Account::new`): fail-closed draws.
    pub fn init(io: std.Io, out: *Account) void {
        burn.run(burn.key_burn, void, initBody, .{ io, out });
    }

    fn initBody(io: std.Io, out: *Account) void {
        var seed: [Ed25519.KeyPair.seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        entropy.fill(io, &seed);
        const signing = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable; // seed is hashed + clamped: never the identity
        var cseed: [X25519.seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &cseed);
        entropy.fill(io, &cseed);
        out.* = .{
            .signing = signing,
            .identity = X25519.KeyPair.generateDeterministic(cseed),
            .one_time_keys = .empty,
            .next_key_id = 0,
            .fallback = null,
            .previous_fallback = null,
            .next_fallback_id = 0,
        };
    }

    /// Zeroes every secret and frees the key list.
    pub fn deinit(self: *Account, allocator: Allocator) void {
        std.crypto.secureZero(u8, &self.signing.secret_key.bytes);
        std.crypto.secureZero(u8, &self.identity.secret_key);
        if (self.expanded) |*e| std.crypto.secureZero(u8, std.mem.asBytes(e));
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.one_time_keys.items));
        self.one_time_keys.deinit(allocator);
        if (self.fallback) |*f| std.crypto.secureZero(u8, &f.secret);
        if (self.previous_fallback) |*f| std.crypto.secureZero(u8, &f.secret);
        self.* = undefined;
    }

    pub fn identityKeys(self: *const Account) PublicIdentity {
        return .{ .ed25519 = self.signing.public_key.toBytes(), .curve25519 = self.identity.public_key };
    }

    pub fn curve25519Key(self: *const Account) [key_length]u8 {
        return self.identity.public_key;
    }

    pub fn ed25519Key(self: *const Account) [key_length]u8 {
        return self.signing.public_key.toBytes();
    }

    /// Ed25519 signature (RFC 8032, deterministic) of `message` with the
    /// account's signing key (`Account::sign`).
    pub fn sign(self: *const Account, message: []const u8, out: *[signature_length]u8) void {
        burn.run(burn.key_burn, void, signBody, .{ self, message, out });
    }

    fn signBody(self: *const Account, message: []const u8, out: *[signature_length]u8) void {
        if (self.expanded) |*e| return signExpanded(e, &self.signing.public_key.bytes, message, out);
        const sig = self.signing.sign(message, null) catch unreachable; // own key pair: no mismatch, no weak key
        out.* = sig.toBytes();
    }

    /// RFC 8032 §5.1.6 from the expanded key (`r = H(prefix ‖ M)`, `R = rB`,
    /// `S = r + H(R ‖ A ‖ M)·a`): the bytes `Ed25519.KeyPair.sign` gives for the seed behind it.
    fn signExpanded(e: *const ExpandedSigning, public: *const [key_length]u8, message: []const u8, out: *[signature_length]u8) void {
        const Sha512 = std.crypto.hash.sha2.Sha512;
        const sc = std.crypto.ecc.Edwards25519.scalar;
        var h = Sha512.init(.{});
        defer std.crypto.secureZero(u8, std.mem.asBytes(&h));
        h.update(&e.prefix);
        h.update(message);
        var r64: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &r64);
        h.final(&r64);
        var r = sc.reduce64(r64);
        defer std.crypto.secureZero(u8, &r);
        const big_r = ct25519.mulBaseEncode(r);
        var kh = Sha512.init(.{});
        kh.update(&big_r);
        kh.update(public);
        kh.update(message);
        var k64: [64]u8 = undefined;
        kh.final(&k64);
        const k = sc.reduce64(k64);
        var s_bytes = sc.mulAdd(k, e.a, r);
        defer std.crypto.secureZero(u8, &s_bytes);
        out[0..32].* = big_r;
        out[32..64].* = s_bytes;
    }

    /// Verify an Ed25519 signature made by `Account.sign` (or by vodozemac), with
    /// vodozemac's rule (ed25519-dalek `verify_strict`): cofactorless equation,
    /// small-order key or R refused, non-canonical key encoding refused.
    pub fn verify(public: *const [key_length]u8, message: []const u8, sig: *const [signature_length]u8) error{InvalidSignature}!void {
        const pk = Ed25519.PublicKey.fromBytes(public.*) catch return error.InvalidSignature;
        ct25519.verifyEd25519Dalek(sig.*, message, pk.bytes) catch return error.InvalidSignature;
    }

    pub fn maxNumberOfOneTimeKeys(self: *const Account) usize {
        _ = self;
        return max_number_of_one_time_keys;
    }

    pub fn storedOneTimeKeyCount(self: *const Account) usize {
        return self.one_time_keys.items.len;
    }

    /// `generate_one_time_keys(count)`; `count` is bounded by
    /// `max_stored_one_time_keys` (a bound vodozemac does not have, it only
    /// keeps that many).
    pub fn generateOneTimeKeys(self: *Account, allocator: Allocator, io: std.Io, count: usize) AccountError!GenerateResult {
        if (count > max_stored_one_time_keys) return error.TooManyKeys;
        return burn.run(burn.key_burn, AccountError!GenerateResult, generateBody, .{ self, allocator, io, count });
    }

    fn generateBody(self: *Account, allocator: Allocator, io: std.Io, count: usize) AccountError!GenerateResult {
        const created = try allocator.alloc([key_length]u8, count);
        errdefer allocator.free(created);
        var removed: std.ArrayList([key_length]u8) = .empty;
        errdefer removed.deinit(allocator);
        // Reserve first: no allocation failure can leave the account half-grown.
        try reserveWiping(&self.one_time_keys, allocator, @min(self.one_time_keys.items.len + count, max_stored_one_time_keys));
        try removed.ensureTotalCapacity(allocator, count);
        for (created) |*pubkey| {
            if (self.one_time_keys.items.len >= max_stored_one_time_keys) {
                var old = self.one_time_keys.orderedRemove(0);
                removed.appendAssumeCapacity(old.public);
                std.crypto.secureZero(u8, std.mem.asBytes(&old));
                std.crypto.secureZero(u8, std.mem.asBytes(&self.one_time_keys.items.ptr[self.one_time_keys.items.len])); // the vacated slot
            }
            var seed: [X25519.seed_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &seed);
            entropy.fill(io, &seed);
            const kp = X25519.KeyPair.generateDeterministic(seed);
            self.one_time_keys.appendAssumeCapacity(.{ .id = self.next_key_id, .secret = kp.secret_key, .public = kp.public_key, .published = false });
            self.next_key_id +%= 1;
            pubkey.* = kp.public_key;
        }
        return .{ .created = created, .removed = try removed.toOwnedSlice(allocator) };
    }

    /// `ensureTotalCapacity` that zeroes the buffer it replaces: a plain `realloc` may free the old block
    /// (holding the private one-time keys) unzeroed.
    fn reserveWiping(list: *std.ArrayList(OneTimeKey), allocator: Allocator, total: usize) Allocator.Error!void {
        if (total <= list.capacity) return;
        const new = try allocator.alloc(OneTimeKey, @max(total, list.capacity + list.capacity / 2));
        @memcpy(new[0..list.items.len], list.items);
        const old = list.allocatedSlice();
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(old));
        allocator.free(old);
        list.items = new[0..list.items.len];
        list.capacity = new.len;
    }

    /// The unpublished one-time public keys, ascending by id
    /// (`one_time_keys()`); heap-owned.
    // secret-api-ok: copies the PUBLIC one-time keys only; the secret fields of self are never read.
    pub fn unpublishedOneTimeKeys(self: *const Account, allocator: Allocator) Allocator.Error![][key_length]u8 {
        var n: usize = 0;
        for (self.one_time_keys.items) |k| n += @intFromBool(!k.published);
        const out = try allocator.alloc([key_length]u8, n);
        var i: usize = 0;
        for (self.one_time_keys.items) |k| if (!k.published) {
            out[i] = k.public;
            i += 1;
        };
        return out;
    }

    /// The current fallback key if it has not been published yet (`fallback_key()`).
    pub fn unpublishedFallbackKey(self: *const Account) ?[key_length]u8 {
        if (self.fallback) |f| if (!f.published) return f.public;
        return null;
    }

    /// `mark_keys_as_published`: every one-time key and the current fallback key.
    pub fn markKeysAsPublished(self: *Account) void {
        for (self.one_time_keys.items) |*k| k.published = true;
        if (self.fallback) |*f| f.published = true;
    }

    /// `generate_fallback_key`: a new current key; the old current becomes the
    /// previous one and the old previous is dropped, its public half returned.
    pub fn generateFallbackKey(self: *Account, io: std.Io) ?[key_length]u8 {
        return burn.run(burn.key_burn, ?[key_length]u8, fallbackBody, .{ self, io });
    }

    fn fallbackBody(self: *Account, io: std.Io) ?[key_length]u8 {
        var seed: [X25519.seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        entropy.fill(io, &seed);
        const kp = X25519.KeyPair.generateDeterministic(seed);
        var dropped: ?[key_length]u8 = null;
        if (self.previous_fallback) |*p| {
            dropped = p.public;
            std.crypto.secureZero(u8, &p.secret);
        }
        self.previous_fallback = self.fallback;
        self.fallback = .{ .id = self.next_fallback_id, .secret = kp.secret_key, .public = kp.public_key, .published = false };
        self.next_fallback_id +%= 1;
        return dropped;
    }

    /// `forget_fallback_key`: drops the previous fallback key; true if there was one.
    pub fn forgetFallbackKey(self: *Account) bool {
        if (self.previous_fallback) |*p| {
            std.crypto.secureZero(u8, &p.secret);
            self.previous_fallback = null;
            return true;
        }
        return false;
    }

    /// The secret behind a one-time or fallback public key (`find_one_time_key_impl`:
    /// one-time keys first, then the current and the previous fallback key).
    /// The pointer is into the account: do not keep it across a mutation.
    // secret-api-ok: returns a pointer to the matching secret inside the account (no copy, no computation); the lookup compares PUBLIC keys only.
    pub fn findOneTimeSecret(self: *const Account, public: *const [key_length]u8) ?*const [key_length]u8 {
        for (self.one_time_keys.items) |*k| if (std.mem.eql(u8, &k.public, public)) return &k.secret;
        if (self.fallback) |*f| if (std.mem.eql(u8, &f.public, public)) return &f.secret;
        if (self.previous_fallback) |*f| if (std.mem.eql(u8, &f.public, public)) return &f.secret;
        return null;
    }

    /// Removes (and zeroes) one one-time key; false if it is not a one-time key
    /// (a fallback key is never removed this way).
    // secret-api-ok: compares PUBLIC keys, then removes the entry and zeroes the vacated slot (the secret is only wiped, never read).
    pub fn removeOneTimeKey(self: *Account, public: *const [key_length]u8) bool {
        for (self.one_time_keys.items, 0..) |*k, i| if (std.mem.eql(u8, &k.public, public)) {
            _ = self.one_time_keys.orderedRemove(i);
            const items = self.one_time_keys.items;
            std.crypto.secureZero(u8, std.mem.asBytes(&items.ptr[items.len])); // the vacated slot
            return true;
        };
        return false;
    }

    // ── persistence ───────────────────────────────────────────────────────

    pub const format_version: u8 = 1;
    /// Same layout with a 64-byte signing field (`a ‖ prefix`) in place of the
    /// 32-byte seed: what an account with an expanded key (libolm import) encodes as.
    pub const format_version_expanded: u8 = 2;
    pub const DecodeError = error{InvalidAccount} || Allocator.Error;
    pub const EncodeError = error{NoSpaceLeft};

    const otk_entry: usize = 8 + key_length + 1;
    const fixed: usize = 1 + 32 + 32 + 8 + 4 + 8 + 1;
    const fixed_expanded: usize = fixed + 32;

    /// Exact length of `toBytes`' output.
    pub fn encodedLength(self: *const Account) usize {
        return (if (self.expanded != null) fixed_expanded else fixed) + self.one_time_keys.items.len * otk_entry +
            (if (self.fallback != null) otk_entry else 0) + (if (self.previous_fallback != null) otk_entry else 0);
    }

    fn putEntry(out: []u8, id: u64, secret: *const [key_length]u8, published: bool) void {
        std.mem.writeInt(u64, out[0..8], id, .little);
        out[8..][0..key_length].* = secret.*;
        out[8 + key_length] = @intFromBool(published);
    }

    /// (An account with an expanded signing key writes `format_version_expanded` and `a(32) ‖ prefix(32)` for the seed.)
    /// `version(1) ‖ ed25519_seed(32) ‖ curve_secret(32) ‖ next_key_id(8) ‖
    /// count(4) ‖ count × (id(8) ‖ secret(32) ‖ published(1)) ‖ next_fallback_id(8) ‖
    /// flags(1: 1 current, 2 previous) ‖ the fallback entries (same layout)`,
    /// integers little-endian. Public keys are re-derived. SECRET bytes: the
    /// caller encrypts at rest and zeroes the buffer.
    pub fn toBytes(self: *const Account, out: []u8) EncodeError![]u8 {
        return burn.run(burn.session_burn, EncodeError![]u8, toBytesBody, .{ self, out });
    }

    fn toBytesBody(self: *const Account, out: []u8) EncodeError![]u8 {
        const total = self.encodedLength();
        if (out.len < total) return error.NoSpaceLeft;
        var p: usize = 0;
        var o: usize = 33; // end of the signing field
        if (self.expanded) |*e| {
            out[0] = format_version_expanded;
            out[1..33].* = e.a;
            out[33..65].* = e.prefix;
            o = 65;
        } else {
            out[0] = format_version;
            out[1..33].* = self.signing.secret_key.seed();
        }
        out[o..][0..32].* = self.identity.secret_key;
        std.mem.writeInt(u64, out[o + 32 ..][0..8], self.next_key_id, .little);
        std.mem.writeInt(u32, out[o + 40 ..][0..4], @intCast(self.one_time_keys.items.len), .little);
        p = o + 44;
        for (self.one_time_keys.items) |*k| {
            putEntry(out[p..], k.id, &k.secret, k.published);
            p += otk_entry;
        }
        std.mem.writeInt(u64, out[p..][0..8], self.next_fallback_id, .little);
        out[p + 8] = @as(u8, @intFromBool(self.fallback != null)) | (@as(u8, @intFromBool(self.previous_fallback != null)) << 1);
        p += 9;
        inline for (.{ &self.fallback, &self.previous_fallback }) |f| if (f.*) |*k| {
            putEntry(out[p..], k.id, &k.secret, k.published);
            p += otk_entry;
        };
        std.debug.assert(p == total);
        return out[0..total];
    }

    /// Strict inverse of `toBytes`: refuses a wrong version, truncation, a
    /// trailing byte, a count above `max_stored_one_time_keys` or not matching
    /// the length (checked before allocating), ids not strictly ascending,
    /// ids at or beyond `next_key_id`, fallback ids at or beyond `next_fallback_id`,
    /// a published byte other than 0/1, reserved flag bits, and duplicate public
    /// keys among the one-time keys. (vodozemac validates none of this on unpickling.
    /// A fallback key equal to a one-time key is NOT refused: nothing in the reference
    /// forbids it and `findOneTimeSecret` looks one-time keys up first.)
    pub fn fromBytes(allocator: Allocator, bytes: []const u8, out: *Account) DecodeError!void {
        return burn.run(burn.session_burn, DecodeError!void, fromBytesBody, .{ allocator, bytes, out });
    }

    fn fromBytesBody(allocator: Allocator, bytes: []const u8, out: *Account) DecodeError!void {
        if (bytes.len < 1 or (bytes[0] != format_version and bytes[0] != format_version_expanded)) return error.InvalidAccount;
        const is_expanded = bytes[0] == format_version_expanded;
        const o: usize = if (is_expanded) 65 else 33; // end of the signing field
        if (bytes.len < (if (is_expanded) fixed_expanded else fixed)) return error.InvalidAccount;
        const count = std.mem.readInt(u32, bytes[o + 40 ..][0..4], .little);
        if (count > max_stored_one_time_keys) return error.InvalidAccount;
        const next_id = std.mem.readInt(u64, bytes[o + 32 ..][0..8], .little);
        const first = o + 44;
        const after = first + @as(usize, count) * otk_entry;
        if (bytes.len < after + 9) return error.InvalidAccount;
        const flags = bytes[after + 8];
        if (flags & 0xfc != 0) return error.InvalidAccount;
        const nfb: usize = (flags & 1) + (flags >> 1 & 1);
        if (bytes.len != after + 9 + nfb * otk_entry) return error.InvalidAccount;

        var acc: Account = .{
            .signing = undefined,
            .identity = X25519.KeyPair.generateDeterministic(bytes[o..][0..32].*),
            .one_time_keys = .empty,
            .next_key_id = next_id,
            .fallback = null,
            .previous_fallback = null,
            .next_fallback_id = std.mem.readInt(u64, bytes[after..][0..8], .little),
        };
        errdefer acc.deinit(allocator);
        if (is_expanded) {
            acc.expanded = .{ .a = bytes[1..33].*, .prefix = bytes[33..65].* };
            expandedKeyPairInto(&acc.expanded.?, &acc.signing) catch return error.InvalidAccount;
        } else {
            acc.signing = Ed25519.KeyPair.generateDeterministic(bytes[1..33].*) catch return error.InvalidAccount;
        }
        try acc.one_time_keys.ensureTotalCapacity(allocator, count);
        var p: usize = first;
        var prev: ?u64 = null;
        for (0..count) |_| {
            const e = try readEntry(bytes[p..][0..otk_entry]);
            if (prev) |q| if (e.id <= q) return error.InvalidAccount;
            if (e.id >= next_id) return error.InvalidAccount;
            prev = e.id;
            for (acc.one_time_keys.items) |prior| if (std.mem.eql(u8, &prior.public, &e.public)) return error.InvalidAccount;
            acc.one_time_keys.appendAssumeCapacity(.{ .id = e.id, .secret = e.secret, .public = e.public, .published = e.published });
            p += otk_entry;
        }
        p = after + 9;
        if (flags & 1 != 0) {
            const e = try readEntry(bytes[p..][0..otk_entry]);
            if (e.id >= acc.next_fallback_id) return error.InvalidAccount;
            acc.fallback = .{ .id = e.id, .secret = e.secret, .public = e.public, .published = e.published };
            p += otk_entry;
        }
        if (flags & 2 != 0) {
            const e = try readEntry(bytes[p..][0..otk_entry]);
            if (e.id >= acc.next_fallback_id) return error.InvalidAccount;
            acc.previous_fallback = .{ .id = e.id, .secret = e.secret, .public = e.public, .published = e.published };
        }
        out.* = acc;
    }

    pub const SealedDecodeError = pickle.OpenError || DecodeError;

    /// Exact length of `toSealedBytes`' output.
    pub fn sealedLength(self: *const Account) usize {
        return pickle.overhead + self.encodedLength();
    }

    /// `toBytes` sealed under `key` (ChaCha20-Poly1305, fresh random nonce,
    /// layout in `pickle.zig`). The plaintext is written into `out` and
    /// encrypted in place there: no secret copy is left anywhere else.
    pub fn toSealedBytes(self: *const Account, io: std.Io, key: *const pickle.PickleKey, out: []u8) EncodeError![]u8 {
        const total = self.sealedLength();
        if (out.len < total) return error.NoSpaceLeft;
        _ = try self.toBytes(out[pickle.body_offset..][0..self.encodedLength()]);
        pickle.sealInPlace(io, key, .account, out[0..total]);
        return out[0..total];
    }

    /// Opens a `toSealedBytes` pickle: frame and tag checks first
    /// (`pickle.OpenError`), then `fromBytes`' strict checks. The decrypted
    /// plaintext lives in a heap buffer of the input's size, wiped before free.
    pub fn fromSealedBytes(allocator: Allocator, bytes: []const u8, key: *const pickle.PickleKey, out: *Account) SealedDecodeError!void {
        const n = try pickle.plainLength(bytes, .account);
        const plain = try allocator.alloc(u8, n);
        defer {
            std.crypto.secureZero(u8, plain);
            allocator.free(plain);
        }
        try pickle.open(bytes, key, .account, plain);
        return fromBytes(allocator, plain, out);
    }

    /// The `signing` field of an account with an expanded key: the public key
    /// `[a]B` and an all-zero seed (never used: `expanded` signs).
    /// Written through `out` (the secret-API rule: a `KeyPair` type is never
    /// returned by value), although its seed half is all zero.
    pub fn expandedKeyPairInto(e: *const ExpandedSigning, out: *Ed25519.KeyPair) error{InvalidKey}!void {
        const pk = ct25519.mulBaseEncode(e.a);
        const public = Ed25519.PublicKey.fromBytes(pk) catch return error.InvalidKey;
        var sk: [64]u8 = @splat(0);
        sk[32..64].* = pk;
        out.* = .{ .public_key = public, .secret_key = Ed25519.SecretKey.fromBytes(sk) catch return error.InvalidKey };
    }

    fn readEntry(b: *const [otk_entry]u8) error{InvalidAccount}!OneTimeKey {
        if (b[8 + key_length] > 1) return error.InvalidAccount;
        const secret = b[8..][0..key_length].*;
        return .{
            .id = std.mem.readInt(u64, b[0..8], .little),
            .secret = secret,
            .public = X25519.recoverPublicKey(secret),
            .published = b[8 + key_length] == 1,
        };
    }
};

/// Unpadded standard base64 of a 32-byte key (43 characters): the form
/// `identity_keys` / `one_time_keys` have in Matrix.
// secret-api-ok: base64 of a PUBLIC key (Matrix identity_keys / one_time_keys).
pub fn keyToBase64(key: *const [key_length]u8, out: *[base64_key_length]u8) void {
    _ = b64.standard_no_pad.encode(out, key);
}

pub fn keyFromBase64(text: []const u8) error{InvalidKey}![key_length]u8 {
    var t = text;
    if (t.len == base64_key_length + 1 and t[t.len - 1] == '=') t = t[0..base64_key_length];
    if (t.len != base64_key_length) return error.InvalidKey;
    var out: [key_length]u8 = undefined;
    const r = b64.standard_no_pad.decode(&out, t) catch return error.InvalidKey;
    if (r.len != key_length) return error.InvalidKey;
    return out;
}
