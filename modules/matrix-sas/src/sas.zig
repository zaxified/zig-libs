// SPDX-License-Identifier: MIT

//! `m.sas.v1`, the calculations (Matrix specification, "Short Authentication
//! String (SAS) verification"): the ephemeral exchange, the commitment, the
//! string the users compare, and the MACs that carry the verified keys.
//!
//! The only method set is the current one: `curve25519-hkdf-sha256`, `sha256`,
//! `hkdf-hmac-sha256.v2`.

const std = @import("std");
const entropy = @import("entropy");
const matrix_json = @import("matrix-json");
const burn = @import("burn.zig");
const emoji = @import("emoji.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const X25519 = std.crypto.dh.X25519;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// The method names this module computes, for the `start` and `accept` events.
pub const key_agreement_protocol = "curve25519-hkdf-sha256";
pub const hash = "sha256";
pub const message_authentication_code = "hkdf-hmac-sha256.v2";

pub const Party = struct { user_id: []const u8, device_id: []const u8 };

/// What both devices know about one verification. Every string is bound into
/// the results exactly as given, so use the values of the events.
pub const Flow = struct {
    /// Who sent the `m.key.verification.start` that counts.
    starter: Party,
    /// Who answered it with `m.key.verification.accept`.
    accepter: Party,
    /// The `transaction_id`, or for an in-room verification the event ID of the request.
    transaction_id: []const u8,
    /// Which of the two this device is.
    we_are: enum { starter, accepter },

    fn ours(f: *const Flow) *const Party {
        return if (f.we_are == .starter) &f.starter else &f.accepter;
    }
    fn theirs(f: *const Flow) *const Party {
        return if (f.we_are == .starter) &f.accepter else &f.starter;
    }
};

/// The ephemeral key pair of one verification.
pub const Ephemeral = struct {
    secret: [32]u8,
    public: [32]u8,

    pub fn generate(io: std.Io, out: *Ephemeral) void {
        burn.run(burn.secret_burn, void, generateBody, .{ io, out });
    }

    fn generateBody(io: std.Io, out: *Ephemeral) void {
        var seed: [X25519.seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        entropy.fill(io, &seed);
        var pair = X25519.KeyPair.generateDeterministic(seed);
        defer std.crypto.secureZero(u8, &pair.secret_key);
        out.* = .{ .secret = pair.secret_key, .public = pair.public_key };
    }

    pub fn deinit(self: *Ephemeral) void {
        std.crypto.secureZero(u8, &self.secret);
    }

    pub const EstablishError = error{
        /// The other key is a small-order point: the result would be no secret.
        NonContributoryKey,
        /// The pair was used (or deinitialized) before.
        AlreadyUsed,
    };

    /// The exchange on the device that sent the `start` event. Checks the
    /// commitment of the `accept` event against the key the accepter has
    /// revealed since: without that the other side could try keys until the
    /// short string matches. A `MismatchedCommitment` cancels the verification
    /// with `m.mismatched_commitment`.
    ///
    /// Uses the pair up: the secret is zero afterwards, on an error too, so
    /// that one verification never gives two attempts.
    pub fn establishAsStarter(self: *Ephemeral, gpa: Allocator, their_public: *const [32]u8, received_commitment: []const u8, start_content: Value, out: *Established) (EstablishError || CommitmentError || error{MismatchedCommitment})!void {
        errdefer self.deinit();
        try checkCommitment(gpa, received_commitment, their_public, start_content);
        return self.exchange(their_public, out);
    }

    /// The exchange on the device that sent `accept`, whose `commitment` went
    /// out before it saw the starter's key. Uses the pair up, as above.
    pub fn establishAsAccepter(self: *Ephemeral, their_public: *const [32]u8, out: *Established) EstablishError!void {
        return self.exchange(their_public, out);
    }

    fn exchange(self: *Ephemeral, their_public: *const [32]u8, out: *Established) EstablishError!void {
        return burn.run(burn.secret_burn, EstablishError!void, establishBody, .{ self, their_public, out });
    }

    fn establishBody(self: *Ephemeral, their_public: *const [32]u8, out: *Established) EstablishError!void {
        defer std.crypto.secureZero(u8, &self.secret);
        out.* = .{ .prk = @splat(0), .our_public = self.public, .their_public = their_public.* };
        if (public(std.crypto.timing_safe.eql([32]u8, self.secret, @splat(0)))) return error.AlreadyUsed;
        var shared = X25519.scalarmult(self.secret, their_public.*) catch return error.NonContributoryKey;
        defer std.crypto.secureZero(u8, &shared);
        HmacSha256.create(&out.prk, &shared, ""); // HKDF-Extract without a salt
    }
};

/// The hash of the accepter's ephemeral key and the `start` event's content,
/// base64, as `m.key.verification.accept` carries it in `commitment`.
/// `start_content` is the whole content as it was received or sent.
pub fn commitment(gpa: Allocator, accepter_public: *const [32]u8, start_content: Value) CommitmentError![43]u8 {
    const digest = try commitmentDigest(gpa, accepter_public, start_content);
    return matrix_json.signing.encodeBase64(32, &digest);
}

pub const CommitmentError = matrix_json.canonical.ValueError || Allocator.Error;

fn commitmentDigest(gpa: Allocator, accepter_public: *const [32]u8, start_content: Value) CommitmentError![32]u8 {
    const content = try matrix_json.canonical.toOwnedSlice(gpa, start_content, .{});
    defer gpa.free(content);
    var h: Sha256 = .init(.{});
    h.update(&matrix_json.signing.encodeBase64(32, accepter_public));
    h.update(content);
    return h.finalResult();
}

fn checkCommitment(gpa: Allocator, received: []const u8, accepter_public: *const [32]u8, start_content: Value) (CommitmentError || error{MismatchedCommitment})!void {
    const digest = try commitmentDigest(gpa, accepter_public, start_content);
    const want = matrix_json.signing.decodeBase64(32, received) orelse return error.MismatchedCommitment;
    if (!std.mem.eql(u8, &want, &digest)) return error.MismatchedCommitment;
}

/// The short string both users compare.
pub const ShortString = struct {
    bytes: [6]u8,

    /// Three numbers in 1000..9191 (method `decimal`).
    pub fn decimals(s: ShortString) [3]u16 {
        const bits = std.mem.readInt(u48, &s.bytes, .big);
        return .{
            @as(u16, @as(u13, @truncate(bits >> 35))) + 1000,
            @as(u16, @as(u13, @truncate(bits >> 22))) + 1000,
            @as(u16, @as(u13, @truncate(bits >> 9))) + 1000,
        };
    }

    /// Seven indices into `emoji.table` (method `emoji`).
    pub fn emojiIndices(s: ShortString) [7]u6 {
        const bits = std.mem.readInt(u48, &s.bytes, .big);
        var out: [7]u6 = undefined;
        for (&out, 0..) |*index, i| index.* = @truncate(bits >> @intCast(42 - 6 * i));
        return out;
    }

    pub fn emojis(s: ShortString) [7]emoji.Emoji {
        var out: [7]emoji.Emoji = undefined;
        for (&out, s.emojiIndices()) |*e, index| e.* = emoji.table[index];
        return out;
    }
};

/// A public key to have verified: `id` is `ed25519:<device ID>` for a device
/// key and `ed25519:<unpadded base64 of the key>` for a master signing key.
pub const Key = struct { id: []const u8, public: [32]u8 };

pub const VerifyError = Allocator.Error || error{
    /// Not an `m.key.verification.mac` content.
    Malformed,
    /// A MAC is wrong: the event was changed, the devices disagree about a key,
    /// or about the verification itself. Cancel with `m.key_mismatch`.
    MismatchedMac,
    /// Two of the known keys have one ID.
    AmbiguousKeyId,
    /// `known` and `verified` differ in length.
    LengthMismatch,
    /// The MACs are right, but none is for a known key: nothing is verified.
    NoKnownKey,
};

/// The secret both devices share after the exchange.
pub const Established = struct {
    /// HKDF's pseudorandom key; the raw shared secret is not kept.
    prk: [32]u8,
    our_public: [32]u8,
    their_public: [32]u8,

    pub fn deinit(self: *Established) void {
        std.crypto.secureZero(u8, &self.prk);
    }

    /// The string to show to the user. Whether the user has said that it equals
    /// the one on the other device is the caller's to track, and everything
    /// depends on it: before that, send no `macContent` and treat no key as
    /// verified, whatever `verifyMacContent` says.
    // secret-api-ok: the result is displayed for comparison; it is no key and the body runs under the burn.
    pub fn shortString(self: *const Established, flow: *const Flow) ShortString {
        return .{ .bytes = burn.run(burn.secret_burn, [6]u8, shortStringBody, .{ self, flow }) };
    }

    fn shortStringBody(self: *const Established, flow: *const Flow) [6]u8 {
        const starter_first = flow.we_are == .starter;
        const keys = [2][43]u8{
            matrix_json.signing.encodeBase64(32, if (starter_first) &self.our_public else &self.their_public),
            matrix_json.signing.encodeBase64(32, if (starter_first) &self.their_public else &self.our_public),
        };
        var okm: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &okm);
        expand(&self.prk, &.{
            "MATRIX_KEY_VERIFICATION_SAS|",
            flow.starter.user_id,
            "|",
            flow.starter.device_id,
            "|",
            &keys[0],
            "|",
            flow.accepter.user_id,
            "|",
            flow.accepter.device_id,
            "|",
            &keys[1],
            "|",
            flow.transaction_id,
        }, &okm);
        return okm[0..6].*;
    }

    /// The content of our `m.key.verification.mac`: `mac` and `keys`. The
    /// caller adds `transaction_id`, or `m.relates_to` in a room. Everything is
    /// allocated from `arena`.
    ///
    /// `keys`: our device key and, towards another user, our master signing key.
    pub fn macContent(self: *const Established, arena: Allocator, flow: *const Flow, keys: []const Key) (Allocator.Error || error{AmbiguousKeyId})!Value {
        var mac: std.json.ObjectMap = .empty;
        const names = try arena.alloc([]const u8, keys.len);
        for (keys, names) |key, *name| {
            name.* = try arena.dupe(u8, key.id);
            const entry = try mac.getOrPut(arena, name.*);
            if (entry.found_existing) return error.AmbiguousKeyId;
            entry.value_ptr.* = try macText(arena, &self.keyMac(flow, flow.ours(), &key));
        }
        var content: std.json.ObjectMap = .empty;
        try content.put(arena, "mac", .{ .object = mac });
        try content.put(arena, "keys", try macText(arena, &self.listMac(flow, flow.ours(), names)));
        return .{ .object = content };
    }

    /// Check the other device's `m.key.verification.mac`. `known` are the keys
    /// this device holds for the other side, from where it trusts them to be
    /// current (`/keys/query`): its device key, and its user's master key.
    /// `verified[i]` tells whether the event vouches for `known[i]` (as long as
    /// `known`, else `error.LengthMismatch`); it is all false on an error, except
    /// for `LengthMismatch`, which leaves it alone. Success means at least one key,
    /// not all: look at the flags. A MAC that arrives before the user has
    /// confirmed the string is kept until then.
    ///
    /// Keys in the event that are not in `known` are ignored, as the
    /// specification's other clients do; the MAC over the key list covers them.
    pub fn verifyMacContent(self: *const Established, gpa: Allocator, flow: *const Flow, content: Value, known: []const Key, verified: []bool) VerifyError!void {
        if (known.len != verified.len) return error.LengthMismatch;
        @memset(verified, false);
        errdefer @memset(verified, false);
        // A server may hand out a device whose ID is the base64 of a master key.
        for (known, 0..) |a, i| for (known[0..i]) |b| {
            if (std.mem.eql(u8, a.id, b.id)) return error.AmbiguousKeyId;
        };
        if (content != .object) return error.Malformed;
        const mac = content.object.get("mac") orelse return error.Malformed;
        const list = content.object.get("keys") orelse return error.Malformed;
        if (mac != .object) return error.Malformed;

        const names = try gpa.dupe([]const u8, mac.object.keys());
        defer gpa.free(names);
        try checkMac(&self.listMac(flow, flow.theirs(), names), list);
        var any = false;
        for (known, verified) |*key, *ok| {
            const received = mac.object.get(key.id) orelse continue;
            try checkMac(&self.keyMac(flow, flow.theirs(), key), received);
            ok.* = true;
            any = true;
        }
        if (!any) return error.NoKnownKey;
    }

    // secret-api-ok: a MAC is what goes on the wire; the body runs under the burn.
    fn keyMac(self: *const Established, flow: *const Flow, sender: *const Party, key: *const Key) [32]u8 {
        const text = matrix_json.signing.encodeBase64(32, &key.public);
        return self.macOf(flow, sender, key.id, &.{&text});
    }

    /// Sorts `names` in place.
    fn listMac(self: *const Established, flow: *const Flow, sender: *const Party, names: [][]const u8) [32]u8 {
        std.mem.sortUnstable([]const u8, names, {}, struct {
            fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.lessThan(u8, a, b);
            }
        }.lessThan);
        return self.macOf(flow, sender, "KEY_IDS", names);
    }

    fn macOf(self: *const Established, flow: *const Flow, sender: *const Party, item: []const u8, parts: []const []const u8) [32]u8 {
        return burn.run(burn.secret_burn, [32]u8, macBody, .{ self, flow, sender, item, parts });
    }

    /// The MAC of `parts` joined with commas.
    fn macBody(self: *const Established, flow: *const Flow, sender: *const Party, item: []const u8, parts: []const []const u8) [32]u8 {
        const receiver = if (sender == &flow.starter) &flow.accepter else &flow.starter;
        var key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        expand(&self.prk, &.{
            "MATRIX_KEY_VERIFICATION_MAC",
            sender.user_id,
            sender.device_id,
            receiver.user_id,
            receiver.device_id,
            flow.transaction_id,
            item,
        }, &key);
        var h: HmacSha256 = .init(&key);
        for (parts, 0..) |part, i| {
            if (i != 0) h.update(",");
            h.update(part);
        }
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }
};

/// A verdict computed from the secret, which the contract makes public. Without
/// `-fvalgrind` the identity; with it, ctgrind is told so.
inline fn public(verdict: bool) bool {
    var x = verdict;
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&x));
    return x;
}

fn macText(arena: Allocator, mac: *const [32]u8) Allocator.Error!Value {
    std.valgrind.memcheck.makeMemDefined(mac); // it is sent
    return .{ .string = try arena.dupe(u8, &matrix_json.signing.encodeBase64(32, mac)) };
}

fn checkMac(want: *const [32]u8, received: Value) error{ Malformed, MismatchedMac }!void {
    if (received != .string) return error.Malformed;
    const got = matrix_json.signing.decodeBase64(32, received.string) orelse return error.MismatchedMac;
    if (!public(std.crypto.timing_safe.eql([32]u8, want.*, got))) return error.MismatchedMac;
}

/// The first block of HKDF-Expand over the joined `info`.
fn expand(prk: *const [32]u8, info: []const []const u8, out: *[32]u8) void {
    var h: HmacSha256 = .init(prk);
    for (info) |part| h.update(part);
    h.update(&.{1});
    h.final(out);
}
