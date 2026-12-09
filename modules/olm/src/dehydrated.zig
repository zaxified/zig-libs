// SPDX-License-Identifier: MIT

//! Dehydrated devices (MSC3814): an `Account` stored on the homeserver,
//! encrypted under a 32-byte key, so to-device messages sent while the user
//! has no device logged in can be decrypted once a client rehydrates it.
//! Byte-compatible with vodozemac 0.12.0 `Account::{to,from}_dehydrated_device`
//! (Apache-2.0, read for behaviour; anchored by the `d*` oracle stages in
//! `tools/vodozemac`), so a device dehydrated by Element can be rehydrated
//! here and the other way round.
//!
//! ## Format (MSC3814, pickle version 1)
//!
//! The plaintext is a matrix-pickle encoding (integers big-endian u32,
//! arrays as a u32 count then the items, a bool as one byte):
//!
//! ```
//! version u32 = 1 ‖ curve25519 secret(32) ‖ ed25519 seed(32)
//!   ‖ count u32 ‖ count × one-time key secret(32)
//!   ‖ fallback present(1) ‖ [fallback secret(32)]
//! ```
//!
//! sealed with ChaCha20-Poly1305 under the caller's key, a random 96-bit
//! nonce and NO associated data; the ciphertext (with its 16-byte tag) and
//! the nonce travel as unpadded standard base64 strings (`rehydrate` also
//! takes them with canonical `=` padding, as vodozemac does).
//!
//! What it does not keep (as in the reference): key ids, the published
//! flags, the previous fallback key. On rehydration one-time key `i` gets id
//! `i` and every key is marked published (it was uploaded with the device);
//! the fallback key gets id 0 and the next fallback id is 1. Sessions are
//! not part of the format: dehydrate a fresh account.
//!
//! ## Stricter than the reference
//!
//! vodozemac reads any non-zero fallback byte as true and ignores bytes
//! after the pickle; here a fallback byte other than 0/1, a trailing byte, a
//! count above `max_stored_one_time_keys` and a duplicated one-time key are
//! `error.InvalidPickle`. vodozemac never writes any of them.

const std = @import("std");
const entropy = @import("entropy");
const chachapoly = @import("chachapoly");
const b64 = @import("b64ct");
const account_mod = @import("account.zig");
const burn = @import("burn.zig");

const Allocator = std.mem.Allocator;
const Aead = chachapoly.ChaCha20Poly1305;
const Account = account_mod.Account;
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;
const codec = b64.standard_no_pad;
/// vodozemac decodes with `DecodePaddingMode::Indifferent`: unpadded, or with
/// the canonical `=` padding. A string that ends in `=` goes to the padded codec.
const padded = b64.standard;

fn decodedLen(text: []const u8) error{InvalidBase64}!usize {
    const r = if (text.len > 0 and text[text.len - 1] == '=') padded.decodedLen(text) else codec.decodedLen(text);
    return r catch error.InvalidBase64;
}

fn decodeText(out: []u8, text: []const u8) error{InvalidBase64}![]u8 {
    const r = if (text.len > 0 and text[text.len - 1] == '=') padded.decode(out, text) else codec.decode(out, text);
    return r catch error.InvalidBase64;
}
const key_len = account_mod.key_length;

/// MSC3814's dehydrated-device pickle version (vodozemac `PICKLE_VERSION`).
pub const pickle_version: u32 = 1;
pub const key_length = Aead.key_length;
pub const nonce_length = Aead.nonce_length;
/// Length of the base64 nonce string (12 bytes, unpadded).
pub const nonce_base64_length = 16;

pub const DehydrateError = error{
    /// The account's signing key is an expanded key (imported from a libolm pickle): there is no seed to write.
    ExpandedSigningKey,
} || Allocator.Error;

pub const RehydrateError = error{
    /// Not canonical standard base64 (unpadded, or with canonical padding).
    InvalidBase64,
    /// The nonce is not 12 bytes.
    InvalidNonce,
    /// Wrong key, or the ciphertext, tag or nonce was altered.
    AuthenticationFailed,
    /// The plaintext is shorter than its version field.
    MissingVersion,
    /// A version other than `pickle_version`.
    UnsupportedVersion,
    /// The pickle is malformed (see the module doc).
    InvalidPickle,
} || Allocator.Error;

/// What `dehydrate` returns: the strings MSC3814's `device_data` carries.
pub const Dehydrated = struct {
    /// Unpadded base64 of ciphertext ‖ tag; heap-owned.
    ciphertext: []u8,
    /// Unpadded base64 of the 12-byte nonce.
    nonce: [nonce_base64_length]u8,

    pub fn deinit(self: *Dehydrated, allocator: Allocator) void {
        allocator.free(self.ciphertext);
        self.* = undefined;
    }
};

const fixed_len = 4 + 2 * key_len + 4 + 1;

/// Length of the plaintext pickle of `account`.
pub fn pickleLength(account: *const Account) usize {
    return fixed_len + account.one_time_keys.items.len * key_len + @as(usize, if (account.fallback != null) key_len else 0);
}

/// `to_dehydrated_device(key)`: every stored one-time key (published or not,
/// ascending id) and the current fallback key, sealed under `key`.
pub fn dehydrate(allocator: Allocator, io: std.Io, account: *const Account, key: *const [key_length]u8) DehydrateError!Dehydrated {
    return burn.run(burn.session_burn, DehydrateError!Dehydrated, dehydrateBody, .{ allocator, io, account, key });
}

fn dehydrateBody(allocator: Allocator, io: std.Io, account: *const Account, key: *const [key_length]u8) DehydrateError!Dehydrated {
    if (account.expanded != null) return error.ExpandedSigningKey;
    const n = pickleLength(account);
    const buf = try allocator.alloc(u8, n + Aead.tag_length);
    defer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    encodePickleBody(account, buf[0..n]);
    var nonce: [nonce_length]u8 = undefined;
    entropy.fill(io, &nonce);
    Aead.encryptInto(buf[0..n], buf[n..][0..Aead.tag_length], buf[0..n], "", nonce, key);

    const text = try allocator.alloc(u8, codec.encodedLen(buf.len));
    _ = codec.encode(text, buf);
    var out: Dehydrated = .{ .ciphertext = text, .nonce = undefined };
    _ = codec.encode(&out.nonce, &nonce);
    return out;
}

/// The plaintext encoder, `out.len == pickleLength(account)`: public for the
/// fuzz harness; callers use `dehydrate`.
pub fn encodePickle(account: *const Account, out: []u8) void {
    if (out.len != pickleLength(account)) @panic("dehydrated.encodePickle: out.len != pickleLength(account)");
    burn.run(burn.session_burn, void, encodePickleBody, .{ account, out });
}

fn encodePickleBody(account: *const Account, out: []u8) void {
    var p: usize = 0;
    std.mem.writeInt(u32, out[p..][0..4], pickle_version, .big);
    p += 4;
    out[p..][0..key_len].* = account.identity.secret_key;
    p += key_len;
    out[p..][0..key_len].* = account.signing.secret_key.seed();
    p += key_len;
    std.mem.writeInt(u32, out[p..][0..4], @intCast(account.one_time_keys.items.len), .big);
    p += 4;
    for (account.one_time_keys.items) |*k| {
        out[p..][0..key_len].* = k.secret;
        p += key_len;
    }
    if (account.fallback) |*f| {
        out[p] = 1;
        out[p + 1 ..][0..key_len].* = f.secret;
        p += 1 + key_len;
    } else {
        out[p] = 0;
        p += 1;
    }
    std.debug.assert(p == out.len);
}

/// `from_dehydrated_device(ciphertext, nonce, key)`: decrypts and decodes
/// into `out` (written only on success). Checks in the reference's order:
/// base64 of both strings, the nonce length, the tag, the version, then the
/// pickle.
pub fn rehydrate(allocator: Allocator, ciphertext: []const u8, nonce_text: []const u8, key: *const [key_length]u8, out: *Account) RehydrateError!void {
    return burn.run(burn.session_burn, RehydrateError!void, rehydrateBody, .{ allocator, ciphertext, nonce_text, key, out });
}

fn rehydrateBody(allocator: Allocator, ciphertext: []const u8, nonce_text: []const u8, key: *const [key_length]u8, out: *Account) RehydrateError!void {
    const ct_len = try decodedLen(ciphertext);
    const ct = try allocator.alloc(u8, ct_len);
    defer {
        std.crypto.secureZero(u8, ct);
        allocator.free(ct);
    }
    _ = try decodeText(ct, ciphertext);

    var nonce_buf: [nonce_base64_length]u8 = undefined;
    const nonce_len = try decodedLen(nonce_text);
    if (nonce_len > nonce_buf.len) {
        // Still a base64 check first, as the reference decodes before it measures.
        const tmp = try allocator.alloc(u8, nonce_len);
        defer allocator.free(tmp);
        _ = try decodeText(tmp, nonce_text);
        return error.InvalidNonce;
    }
    const nonce_bytes = try decodeText(&nonce_buf, nonce_text);
    if (nonce_bytes.len != nonce_length) return error.InvalidNonce;

    if (ct.len < Aead.tag_length) return error.AuthenticationFailed;
    const n = ct.len - Aead.tag_length;
    // In place: `m` == `c` is chachapoly's documented contract; zeroed on failure.
    Aead.decryptInto(ct[0..n], ct[0..n], ct[n..][0..Aead.tag_length].*, "", nonce_bytes[0..nonce_length].*, key) catch return error.AuthenticationFailed;
    return decodePickleBody(allocator, ct[0..n], out);
}

/// The plaintext decoder (vodozemac's `from_decrypted_dehydrated_device`):
/// public for the fuzz harness; callers use `rehydrate`.
pub fn decodePickle(allocator: Allocator, bytes: []const u8, out: *Account) RehydrateError!void {
    return burn.run(burn.session_burn, RehydrateError!void, decodePickleBody, .{ allocator, bytes, out });
}

fn decodePickleBody(allocator: Allocator, bytes: []const u8, out: *Account) RehydrateError!void {
    if (bytes.len < 4) return error.MissingVersion;
    if (std.mem.readInt(u32, bytes[0..4], .big) != pickle_version) return error.UnsupportedVersion;
    if (bytes.len < fixed_len) return error.InvalidPickle;
    const count = std.mem.readInt(u32, bytes[4 + 2 * key_len ..][0..4], .big);
    if (count > account_mod.max_stored_one_time_keys) return error.InvalidPickle;
    const after = 4 + 2 * key_len + 4 + @as(usize, count) * key_len;
    if (bytes.len < after + 1) return error.InvalidPickle;
    const present = bytes[after];
    if (present > 1) return error.InvalidPickle;
    if (bytes.len != after + 1 + @as(usize, present) * key_len) return error.InvalidPickle;

    var acc: Account = .{
        .signing = Ed25519.KeyPair.generateDeterministic(bytes[4 + key_len ..][0..key_len].*) catch return error.InvalidPickle,
        .identity = X25519.KeyPair.generateDeterministic(bytes[4..][0..key_len].*),
        .one_time_keys = .empty,
        .next_key_id = count,
        .fallback = null,
        .previous_fallback = null,
        .next_fallback_id = 1,
    };
    errdefer acc.deinit(allocator);
    try acc.one_time_keys.ensureTotalCapacity(allocator, count);
    var p: usize = 4 + 2 * key_len + 4;
    for (0..count) |i| {
        const secret = bytes[p..][0..key_len].*;
        const public = X25519.recoverPublicKey(secret);
        for (acc.one_time_keys.items) |o| if (std.mem.eql(u8, &o.public, &public)) return error.InvalidPickle;
        acc.one_time_keys.appendAssumeCapacity(.{ .id = i, .secret = secret, .public = public, .published = true });
        p += key_len;
    }
    if (present == 1) {
        const secret = bytes[after + 1 ..][0..key_len].*;
        const public = X25519.recoverPublicKey(secret);
        acc.fallback = .{ .id = 0, .secret = secret, .public = public, .published = true };
    }
    out.* = acc;
}

// ── tests ────────────────────────────────────────────────────────────────
//
// Anchor: the format is vodozemac's; byte compatibility is proved by the
// committed `d*` oracle fixtures (`interop_test.zig`). These tests pin the
// round trip, the rehydrated bookkeeping and every refusal.

const testing = std.testing;

fn testAccount(io: std.Io, otks: usize, fallbacks: usize) !Account {
    var acc: Account = undefined;
    Account.init(io, &acc);
    errdefer acc.deinit(testing.allocator);
    var r = try acc.generateOneTimeKeys(testing.allocator, io, otks);
    r.deinit(testing.allocator);
    for (0..fallbacks) |_| _ = acc.generateFallbackKey(io);
    return acc;
}

const test_key: [key_length]u8 = @splat(0x24);

test "dehydrate → rehydrate keeps the identity, the one-time keys and the current fallback key" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;

    var acc = try testAccount(io, 7, 2); // two fallbacks: the previous one is NOT carried
    defer acc.deinit(a);
    // Drop one so the ids are not 0..n-1 any more; rehydration renumbers.
    try testing.expect(acc.removeOneTimeKey(&acc.one_time_keys.items[2].public));

    var d = try dehydrate(a, io, &acc, &test_key);
    defer d.deinit(a);
    try testing.expectEqual(codec.encodedLen(pickleLength(&acc) + 16), d.ciphertext.len);

    var back: Account = undefined;
    try rehydrate(a, d.ciphertext, &d.nonce, &test_key, &back);
    defer back.deinit(a);
    try testing.expectEqualSlices(u8, &acc.ed25519Key(), &back.ed25519Key());
    try testing.expectEqualSlices(u8, &acc.curve25519Key(), &back.curve25519Key());
    try testing.expectEqual(@as(usize, 6), back.storedOneTimeKeyCount());
    for (acc.one_time_keys.items, back.one_time_keys.items, 0..) |x, y, i| {
        try testing.expectEqualSlices(u8, &x.public, &y.public);
        try testing.expectEqualSlices(u8, &x.secret, &y.secret);
        try testing.expectEqual(@as(u64, i), y.id);
        try testing.expect(y.published);
    }
    try testing.expectEqual(@as(u64, 6), back.next_key_id);
    try testing.expectEqualSlices(u8, &acc.fallback.?.public, &back.fallback.?.public);
    try testing.expectEqual(@as(u64, 0), back.fallback.?.id);
    try testing.expect(back.previous_fallback == null);
    try testing.expectEqual(@as(u64, 1), back.next_fallback_id);
    try testing.expect(back.unpublishedFallbackKey() == null);
    const unpub = try back.unpublishedOneTimeKeys(a);
    defer a.free(unpub);
    try testing.expectEqual(@as(usize, 0), unpub.len);

    // New keys continue after the rehydrated ones, and signing is the same key.
    var r = try back.generateOneTimeKeys(a, io, 1);
    r.deinit(a);
    try testing.expectEqual(@as(u64, 6), back.one_time_keys.items[6].id);
    var s1: [64]u8 = undefined;
    var s2: [64]u8 = undefined;
    acc.sign("msg", &s1);
    back.sign("msg", &s2);
    try testing.expectEqualSlices(u8, &s1, &s2);

    // Two dehydrations of one account differ (fresh nonce).
    var d2 = try dehydrate(a, io, &acc, &test_key);
    defer d2.deinit(a);
    try testing.expect(!std.mem.eql(u8, &d.nonce, &d2.nonce));
}

// A fixed-entropy `Io` for the nonce test: every `randomSecure` draw is
// filled with a known pattern and recorded. The base `userdata` is kept, so
// every other slot (cancel protection included) is std's own.
var fixed_draws: usize = 0;
var fixed_last_len: usize = 0;

fn fixedPattern(i: usize) u8 {
    return @truncate(0x31 +% 7 *% i);
}

fn fixedRandomSecure(userdata: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
    _ = userdata;
    fixed_draws += 1;
    fixed_last_len = buffer.len;
    for (buffer, 0..) |*b, i| b.* = fixedPattern(i);
}

test "dehydrate: the nonce is the entropy draw, carried and used as drawn (mutation 55)" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const a = testing.allocator;
    var acc = try testAccount(threaded.io(), 3, 1);
    defer acc.deinit(a);

    var vt = threaded.io().vtable.*;
    vt.randomSecure = fixedRandomSecure;
    const fixed_io: std.Io = .{ .userdata = threaded.io().userdata, .vtable = &vt };
    fixed_draws = 0;
    var d = try dehydrate(a, fixed_io, &acc, &test_key);
    defer d.deinit(a);

    // Exactly one draw, of the nonce, and the nonce carried is that draw.
    try testing.expectEqual(@as(usize, 1), fixed_draws);
    try testing.expectEqual(@as(usize, nonce_length), fixed_last_len);
    var want: [nonce_length]u8 = undefined;
    for (&want, 0..) |*b, i| b.* = fixedPattern(i);
    var got: [nonce_length]u8 = undefined;
    try testing.expectEqual(@as(usize, nonce_length), (try codec.decode(&got, &d.nonce)).len);
    try testing.expectEqualSlices(u8, &want, &got);

    // The ciphertext is the AEAD under that nonce: sealing the same plaintext
    // here gives the same bytes.
    const n = pickleLength(&acc);
    const pt = try a.alloc(u8, n);
    defer {
        std.crypto.secureZero(u8, pt);
        a.free(pt);
    }
    encodePickle(&acc, pt);
    const sealed = try a.alloc(u8, n + Aead.tag_length);
    defer a.free(sealed);
    Aead.encryptInto(sealed[0..n], sealed[n..][0..Aead.tag_length], pt, "", want, &test_key);
    const text = try a.alloc(u8, codec.encodedLen(sealed.len));
    defer a.free(text);
    _ = codec.encode(text, sealed);
    try testing.expectEqualStrings(text, d.ciphertext);
}

test "dehydrate: an account without one-time or fallback keys" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var acc = try testAccount(io, 0, 0);
    defer acc.deinit(a);
    try testing.expectEqual(@as(usize, fixed_len), pickleLength(&acc));
    var d = try dehydrate(a, io, &acc, &test_key);
    defer d.deinit(a);
    var back: Account = undefined;
    try rehydrate(a, d.ciphertext, &d.nonce, &test_key, &back);
    defer back.deinit(a);
    try testing.expect(back.fallback == null);
    try testing.expectEqual(@as(usize, 0), back.storedOneTimeKeyCount());
    try testing.expectEqual(@as(u64, 0), back.next_key_id);
}

test "rehydrate refusals: base64, nonce, key, tamper, truncation" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var acc = try testAccount(io, 2, 1);
    defer acc.deinit(a);
    var d = try dehydrate(a, io, &acc, &test_key);
    defer d.deinit(a);
    var back: Account = undefined;

    var wrong = test_key;
    wrong[0] ^= 1;
    try testing.expectError(error.AuthenticationFailed, rehydrate(a, d.ciphertext, &d.nonce, &wrong, &back));
    try testing.expectError(error.InvalidBase64, rehydrate(a, "####", &d.nonce, &test_key, &back));
    try testing.expectError(error.InvalidBase64, rehydrate(a, d.ciphertext, "AAAA=", &test_key, &back));
    try testing.expectError(error.InvalidBase64, rehydrate(a, d.ciphertext, "*AAAAAAAAAAAAAAAAAAAAAAA", &test_key, &back));
    try testing.expectError(error.InvalidNonce, rehydrate(a, d.ciphertext, "AAAA", &test_key, &back));
    try testing.expectError(error.InvalidNonce, rehydrate(a, d.ciphertext, "AAAAAAAAAAAAAAAAAAAAAAAA", &test_key, &back));
    try testing.expectError(error.AuthenticationFailed, rehydrate(a, "AAAA", &d.nonce, &test_key, &back));
    try testing.expectError(error.AuthenticationFailed, rehydrate(a, "", &d.nonce, &test_key, &back));

    // Every bit position of the decoded ciphertext ‖ tag and nonce: re-encoded
    // canonically, so it is the AEAD that refuses, not the base64 decoder.
    const raw = try codec.decodeAlloc(a, d.ciphertext);
    defer a.free(raw);
    const text = try a.alloc(u8, d.ciphertext.len);
    defer a.free(text);
    for (0..raw.len) |i| {
        raw[i] ^= 0x01;
        _ = codec.encode(text, raw);
        try testing.expectError(error.AuthenticationFailed, rehydrate(a, text, &d.nonce, &test_key, &back));
        raw[i] ^= 0x01;
    }
    var nraw: [nonce_length]u8 = undefined;
    _ = try codec.decode(&nraw, &d.nonce);
    var ntext: [nonce_base64_length]u8 = undefined;
    for (0..nonce_length) |i| {
        nraw[i] ^= 0x80;
        _ = codec.encode(&ntext, &nraw);
        try testing.expectError(error.AuthenticationFailed, rehydrate(a, d.ciphertext, &ntext, &test_key, &back));
        nraw[i] ^= 0x80;
    }
    // Canonical `=` padding is accepted (vodozemac's `Indifferent` mode), a
    // wrong amount of it is not.
    const padded_ct = try padded.encodeAlloc(a, raw);
    defer a.free(padded_ct);
    var padded_nonce: [16]u8 = undefined;
    _ = padded.encode(&padded_nonce, &nraw);
    try rehydrate(a, padded_ct, &padded_nonce, &test_key, &back);
    back.deinit(a);
    if (raw.len % 3 != 0) {
        const extra = try std.mem.concat(a, u8, &.{ padded_ct, "=" });
        defer a.free(extra);
        try testing.expectError(error.InvalidBase64, rehydrate(a, extra, &d.nonce, &test_key, &back));
    }
    // Original still opens.
    try rehydrate(a, d.ciphertext, &d.nonce, &test_key, &back);
    back.deinit(a);
}

test "decodePickle refusals: version, length, count, flag, duplicate, trailing" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var acc = try testAccount(io, 2, 1);
    defer acc.deinit(a);
    const n = pickleLength(&acc);
    const buf = try a.alloc(u8, n + 1);
    defer a.free(buf);
    encodePickle(&acc, buf[0..n]);
    const good = buf[0..n];
    var back: Account = undefined;
    try decodePickle(a, good, &back);
    back.deinit(a);

    try testing.expectError(error.MissingVersion, decodePickle(a, good[0..3], &back));
    try testing.expectError(error.InvalidPickle, decodePickle(a, good[0 .. fixed_len - 1], &back));
    for (4..n) |len| try testing.expectError(error.InvalidPickle, decodePickle(a, good[0..len], &back));
    buf[n] = 0;
    try testing.expectError(error.InvalidPickle, decodePickle(a, buf[0 .. n + 1], &back));

    const t = try a.dupe(u8, good);
    defer a.free(t);
    std.mem.writeInt(u32, t[0..4], 2, .big);
    try testing.expectError(error.UnsupportedVersion, decodePickle(a, t, &back));
    @memcpy(t, good);
    const count_at = 4 + 2 * key_len;
    std.mem.writeInt(u32, t[count_at..][0..4], account_mod.max_stored_one_time_keys + 1, .big);
    try testing.expectError(error.InvalidPickle, decodePickle(a, t, &back));
    @memcpy(t, good);
    std.mem.writeInt(u32, t[count_at..][0..4], 1, .big); // count lies: lengths disagree
    try testing.expectError(error.InvalidPickle, decodePickle(a, t, &back));
    @memcpy(t, good);
    const flag_at = count_at + 4 + 2 * key_len;
    t[flag_at] = 2;
    try testing.expectError(error.InvalidPickle, decodePickle(a, t, &back));
    @memcpy(t, good);
    @memcpy(t[count_at + 4 + key_len ..][0..key_len], t[count_at + 4 ..][0..key_len]); // otk 1 = otk 0
    try testing.expectError(error.InvalidPickle, decodePickle(a, t, &back));
    // A fallback key equal to a one-time key is accepted (as in `fromBytes`).
    @memcpy(t, good);
    @memcpy(t[flag_at + 1 ..][0..key_len], t[count_at + 4 ..][0..key_len]);
    try decodePickle(a, t, &back);
    back.deinit(a);
    // No fallback: the present byte 0 and nothing after it.
    @memcpy(t, good);
    t[flag_at] = 0;
    try testing.expectError(error.InvalidPickle, decodePickle(a, t, &back));
    try decodePickle(a, t[0 .. flag_at + 1], &back);
    try testing.expect(back.fallback == null);
    back.deinit(a);
}

test "rehydrate: allocation failures leave nothing behind" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var acc = try testAccount(io, 3, 1);
    defer acc.deinit(testing.allocator);
    var d = try dehydrate(testing.allocator, io, &acc, &test_key);
    defer d.deinit(testing.allocator);
    const Ctx = struct {
        fn run(al: Allocator, dd: *const Dehydrated) !void {
            var back: Account = undefined;
            try rehydrate(al, dd.ciphertext, &dd.nonce, &test_key, &back);
            back.deinit(al);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Ctx.run, .{&d});
}

test "rehydrate: base64 and nonce refusals each by their own check (mutation 76, 81, 104, 106)" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const a = testing.allocator;
    var acc = try testAccount(io, 1, 0);
    defer acc.deinit(a);
    var d = try dehydrate(a, io, &acc, &test_key);
    defer d.deinit(a);
    var back: Account = undefined;
    // A ciphertext whose length no base64 string can have.
    try testing.expectError(error.InvalidBase64, rehydrate(a, "A", &d.nonce, &test_key, &back));
    // A 16-character nonce with a character outside the alphabet.
    var bad_nonce = d.nonce;
    bad_nonce[3] = '*';
    try testing.expectError(error.InvalidBase64, rehydrate(a, d.ciphertext, &bad_nonce, &test_key, &back));
    // 15 nonce bytes whose first 12 are the real nonce: still the wrong length.
    var long_nonce: [15]u8 = undefined;
    _ = try codec.decode(long_nonce[0..12], &d.nonce);
    long_nonce[12..].* = .{ 1, 2, 3 };
    var long_text: [20]u8 = undefined;
    _ = codec.encode(&long_text, &long_nonce);
    try testing.expectError(error.InvalidNonce, rehydrate(a, d.ciphertext, &long_text, &test_key, &back));
    // A genuine seal of an EMPTY plaintext (tag only): opens, then has no version.
    var tag: [Aead.tag_length]u8 = undefined;
    var nonce: [nonce_length]u8 = undefined;
    _ = try codec.decode(&nonce, &d.nonce);
    Aead.encryptInto(&.{}, &tag, &.{}, "", nonce, &test_key);
    var tag_text: [codec.encodedLen(Aead.tag_length)]u8 = undefined;
    _ = codec.encode(&tag_text, &tag);
    try testing.expectError(error.MissingVersion, rehydrate(a, &tag_text, &d.nonce, &test_key, &back));
}

/// A plaintext pickle of `n` distinct one-time keys (secret `i`), no fallback.
fn bigPickle(a: Allocator, n: u32) ![]u8 {
    const buf = try a.alloc(u8, fixed_len + @as(usize, n) * key_len);
    @memset(buf, 0);
    std.mem.writeInt(u32, buf[0..4], pickle_version, .big);
    buf[4] = 9; // curve secret
    buf[4 + key_len] = 7; // ed25519 seed
    std.mem.writeInt(u32, buf[4 + 2 * key_len ..][0..4], n, .big);
    // The counter sits in bytes 8..16: X25519 clamping only touches bytes 0 and 31.
    for (0..n) |i| std.mem.writeInt(u64, buf[4 + 2 * key_len + 4 + i * key_len + 8 ..][0..8], i + 1, .little);
    return buf;
}

test "decodePickle: exactly max_stored one-time keys are taken, one more is refused by the count check (mutation 113, 114)" {
    const a = testing.allocator;
    const max: u32 = account_mod.max_stored_one_time_keys;
    const ok = try bigPickle(a, max);
    defer a.free(ok);
    var back: Account = undefined;
    try decodePickle(a, ok, &back);
    try testing.expectEqual(@as(usize, max), back.storedOneTimeKeyCount());
    back.deinit(a);
    const over = try bigPickle(a, max + 1);
    defer a.free(over);
    try testing.expectError(error.InvalidPickle, decodePickle(a, over, &back));
}

test "decodePickle: a fallback byte of 2 with room for two keys is refused by the flag check (mutation 117)" {
    const a = testing.allocator;
    const base = try bigPickle(a, 0);
    defer a.free(base);
    const t = try a.alloc(u8, base.len + 2 * key_len);
    defer a.free(t);
    @memset(t, 0x11);
    @memcpy(t[0..base.len], base);
    t[base.len - 1] = 2;
    var back: Account = undefined;
    try testing.expectError(error.InvalidPickle, decodePickle(a, t, &back));
}
