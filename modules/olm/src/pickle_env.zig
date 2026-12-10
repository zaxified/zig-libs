// SPDX-License-Identifier: MIT

//! pickle_env.zig — the encrypted envelope shared by libolm's legacy pickle
//! and vodozemac's `AccountPickle::encrypt` / `SessionPickle::encrypt`
//! (Apache-2.0 sources, read for behaviour: vodozemac 0.12.0
//! `src/utilities/mod.rs`, `src/cipher/{mod,key}.rs`; the oracle in
//! `tools/vodozemac` anchors it).
//!
//! ```
//! text = base64( AES-256-CBC-PKCS7(plain) ‖ HMAC-SHA-256(ct)[0..8] )
//!   (aes_key(32) ‖ mac_key(32) ‖ iv(16)) = HKDF-SHA-256(salt = 0x00, ikm = key, info = "Pickle", 80)
//! ```
//!
//! `key` is any length (libolm takes a passphrase; vodozemac's own pickles
//! use 32 bytes). The IV is derived from the key too, so one key encrypts
//! every pickle with the same IV: that is the format (a known weakness of
//! libolm's legacy scheme), it is never used here for anything but
//! compatibility. Base64 is unpadded on write; on read, unpadded or with
//! canonical `=` padding (vodozemac's `Indifferent` mode).
//!
//! `open` checks the MAC (constant time) before it touches the ciphertext
//! and returns every padding failure as the single `InvalidPadding`.

const std = @import("std");
const b64 = @import("b64ct");
const aescbc = @import("aescbc");
const burn = @import("burn.zig");

const Allocator = std.mem.Allocator;
const Aes256 = std.crypto.core.aes.Aes256;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

pub const mac_length = 8;
pub const info = "Pickle";

pub const OpenError = error{
    /// Not canonical standard base64 (unpadded, or canonically padded).
    InvalidBase64,
    /// Shorter than one cipher block plus the MAC, or the ciphertext is not block-aligned.
    Truncated,
    /// Wrong key, or any byte altered.
    AuthenticationFailed,
    /// The MAC verified but the PKCS#7 padding is wrong (not a pickle of this key).
    InvalidPadding,
} || Allocator.Error;

const Keys = struct {
    aes: [32]u8,
    mac: [32]u8,
    iv: [16]u8,

    fn derive(key: []const u8) Keys {
        var prk = Hkdf.extract(&[_]u8{0}, key);
        defer std.crypto.secureZero(u8, &prk);
        var okm: [80]u8 = undefined;
        defer std.crypto.secureZero(u8, &okm);
        Hkdf.expand(&okm, info, prk);
        return .{ .aes = okm[0..32].*, .mac = okm[32..64].*, .iv = okm[64..80].* };
    }

    fn wipe(self: *Keys) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    fn mac8(self: *const Keys, ct: []const u8) [mac_length]u8 {
        var full: [Hmac.mac_length]u8 = undefined;
        Hmac.create(&full, ct, &self.mac);
        return full[0..mac_length].*;
    }
};

fn decodedLen(text: []const u8) error{InvalidBase64}!usize {
    const r = if (text.len > 0 and text[text.len - 1] == '=') b64.standard.decodedLen(text) else b64.standard_no_pad.decodedLen(text);
    return r catch error.InvalidBase64;
}

fn decodeText(out: []u8, text: []const u8) error{InvalidBase64}![]u8 {
    const r = if (text.len > 0 and text[text.len - 1] == '=') b64.standard.decode(out, text) else b64.standard_no_pad.decode(out, text);
    return r catch error.InvalidBase64;
}

/// Verifies and decrypts `text` under `key`. The plaintext (SECRET) is
/// heap-owned and exactly as long as the plaintext: wipe it
/// (`std.crypto.secureZero`) and free it. Runs under `burn` (the key goes
/// through HKDF, HMAC and AES on the stack).
pub fn open(allocator: Allocator, text: []const u8, key: []const u8) OpenError![]u8 {
    return burn.run(burn.decrypt_burn, OpenError![]u8, openBody, .{ allocator, text, key });
}

fn openBody(allocator: Allocator, text: []const u8, key: []const u8) OpenError![]u8 {
    const n = try decodedLen(text);
    const raw = try allocator.alloc(u8, n);
    defer allocator.free(raw); // ciphertext and MAC only: nothing secret
    const decoded = try decodeText(raw, text);
    if (decoded.len < aescbc.block_len + mac_length) return error.Truncated;
    const ct = decoded[0 .. decoded.len - mac_length];
    const tag = decoded[ct.len..][0..mac_length];
    if (ct.len % aescbc.block_len != 0) return error.Truncated;

    var keys = Keys.derive(key);
    defer keys.wipe();
    const expect = keys.mac8(ct);
    if (!std.crypto.timing_safe.eql([mac_length]u8, expect, tag.*)) return error.AuthenticationFailed;

    const plain = try allocator.alloc(u8, ct.len);
    errdefer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    _ = aescbc.decrypt(Aes256, &keys.aes, keys.iv, ct, plain) catch unreachable; // lengths checked above
    const len = aescbc.unpadPkcs7(plain) catch return error.InvalidPadding;
    // An exact-size copy, then the full-size buffer is wiped and freed: a
    // `realloc` that cannot shrink in place would move the whole plaintext and
    // free the old block unwiped, and a failed one would hand back a slice
    // shorter than the allocation (the caller's `free` would get a wrong size).
    const out = try allocator.alloc(u8, len);
    @memcpy(out, plain[0..len]);
    std.crypto.secureZero(u8, plain);
    allocator.free(plain);
    return out;
}

/// The inverse: `plain` under `key`, as unpadded base64; heap-owned (public).
pub fn seal(allocator: Allocator, plain: []const u8, key: []const u8) Allocator.Error![]u8 {
    return burn.run(burn.decrypt_burn, Allocator.Error![]u8, sealBody, .{ allocator, plain, key });
}

fn sealBody(allocator: Allocator, plain: []const u8, key: []const u8) Allocator.Error![]u8 {
    var keys = Keys.derive(key);
    defer keys.wipe();
    const padded = aescbc.paddedLenPkcs7(plain.len);
    const buf = try allocator.alloc(u8, padded + mac_length);
    defer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    _ = aescbc.padPkcs7(plain, buf[0..padded]) catch unreachable;
    _ = aescbc.encrypt(Aes256, &keys.aes, keys.iv, buf[0..padded], buf[0..padded]) catch unreachable;
    buf[padded..][0..mac_length].* = keys.mac8(buf[0..padded]);
    const text = try allocator.alloc(u8, b64.standard_no_pad.encodedLen(buf.len));
    _ = b64.standard_no_pad.encode(text, buf);
    return text;
}

test "seal then open round-trips; the key may have any length" {
    const a = std.testing.allocator;
    const k32: [32]u8 = @splat(7);
    const k200: [200]u8 = @splat(9);
    for ([_][]const u8{ "", "k", "DEFAULT_PICKLE_KEY", &k32, &k200 }) |key| {
        for ([_]usize{ 1, 15, 16, 17, 100 }) |len| {
            var plain: [100]u8 = undefined;
            for (&plain, 0..) |*b, i| b.* = @truncate(i *% 31 +% len);
            const text = try seal(a, plain[0..len], key);
            defer a.free(text);
            const back = try open(a, text, key);
            defer a.free(back);
            try std.testing.expectEqualSlices(u8, plain[0..len], back);
        }
    }
}

test "open refuses a wrong key, a flipped byte, truncation, bad base64" {
    const a = std.testing.allocator;
    const text = try seal(a, "attack at dawn", "key");
    defer a.free(text);
    try std.testing.expectError(error.AuthenticationFailed, open(a, text, "kex"));
    var bad = try a.dupe(u8, text);
    defer a.free(bad);
    bad[3] = if (bad[3] == 'A') 'B' else 'A';
    try std.testing.expectError(error.AuthenticationFailed, open(a, bad, "key"));
    try std.testing.expectError(error.Truncated, open(a, text[0..8], "key"));
    try std.testing.expectError(error.Truncated, open(a, "", "key"));
    try std.testing.expectError(error.InvalidBase64, open(a, "!!!!", "key"));
}

/// Never resizes or remaps in place (every `realloc` moves, as with a size-class
/// allocator) and records whether any freed block still held `marker`.
const MovingSpy = struct {
    backing: Allocator,
    marker: []const u8,
    leaked: bool = false,
    reallocs: usize = 0,

    const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn allocator(self: *MovingSpy) Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *MovingSpy = @ptrCast(@alignCast(ctx));
        return self.backing.rawAlloc(len, alignment, ra);
    }
    fn resize(ctx: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        const self: *MovingSpy = @ptrCast(@alignCast(ctx));
        self.reallocs += 1;
        return false;
    }
    fn remap(ctx: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        const self: *MovingSpy = @ptrCast(@alignCast(ctx));
        self.reallocs += 1;
        return null;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *MovingSpy = @ptrCast(@alignCast(ctx));
        if (std.mem.indexOf(u8, memory, self.marker) != null) self.leaked = true;
        self.backing.rawFree(memory, alignment, ra);
    }
};

test "open: exact-size result, no plaintext left in a freed block, even when every realloc would move" {
    const marker = "plaintext-marker-0123456789abcdef";
    var spy: MovingSpy = .{ .backing = std.testing.allocator, .marker = marker };
    const a = spy.allocator();
    // 33 bytes of plaintext pad to 48: the buffer is bigger than the result.
    const text = try seal(std.testing.allocator, marker, "passphrase");
    defer std.testing.allocator.free(text);
    const back = try open(a, text, "passphrase");
    // `free` with the wrong size would trip the testing allocator below.
    defer a.free(back);
    try std.testing.expectEqualSlices(u8, marker, back);
    try std.testing.expectEqual(marker.len, back.len);
    try std.testing.expect(!spy.leaked);
    try std.testing.expectEqual(@as(usize, 0), spy.reallocs);
}

/// A pickle whose MAC verifies (the maker holds the key): the padding and the length checks run on it.
fn forge(allocator: Allocator, key: []const u8, ct: []const u8) ![]u8 {
    var keys = Keys.derive(key);
    defer keys.wipe();
    const raw = try allocator.alloc(u8, ct.len + mac_length);
    defer allocator.free(raw);
    @memcpy(raw[0..ct.len], ct);
    raw[ct.len..][0..mac_length].* = keys.mac8(ct);
    const text = try allocator.alloc(u8, b64.standard_no_pad.encodedLen(raw.len));
    _ = b64.standard_no_pad.encode(text, raw);
    return text;
}

test "open: a valid MAC over an unaligned ciphertext is Truncated, over bad padding is InvalidPadding" {
    const a = std.testing.allocator;
    // 17 bytes: the MAC is right, the length is not a block multiple (a decrypt would trip `unreachable`).
    const odd_ct: [17]u8 = @splat(7);
    const odd = try forge(a, "key", &odd_ct);
    defer a.free(odd);
    try std.testing.expectError(error.Truncated, open(a, odd, "key"));
    // One block that decrypts to something with no PKCS#7 padding: encrypt a block ending in 0.
    var keys = Keys.derive("key");
    defer keys.wipe();
    var block: [16]u8 = @splat(0);
    var ct: [16]u8 = undefined;
    _ = aescbc.encrypt(Aes256, &keys.aes, keys.iv, &block, &ct) catch unreachable;
    const bad = try forge(a, "key", &ct);
    defer a.free(bad);
    try std.testing.expectError(error.InvalidPadding, open(a, bad, "key"));
}

test "open: canonically padded base64 is read as well as the unpadded form (vodozemac's Indifferent mode)" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "a", "ab", "abcdefghijklmnopq", "0123456789abcdef" }) |plain| {
        const text = try seal(a, plain, "key");
        defer a.free(text);
        const pad = (4 - text.len % 4) % 4;
        const padded = try a.alloc(u8, text.len + pad);
        defer a.free(padded);
        @memcpy(padded[0..text.len], text);
        @memset(padded[text.len..], '=');
        const back = try open(a, padded, "key");
        defer a.free(back);
        try std.testing.expectEqualSlices(u8, plain, back);
    }
}

test "open: an allocation failure after the decrypt leaves no plaintext in the freed block" {
    const testkit = @import("testkit");
    try testkit.wipespy.optimizedOnly();
    const marker = "plaintext-marker-0123456789abcdef";
    const text = try seal(std.testing.allocator, marker, "passphrase");
    defer std.testing.allocator.free(text);
    // Allocations: the ciphertext copy (0), the full-size plaintext (1), the exact-size result (2: fails).
    var spy: testkit.wipespy.WipeSpy = .{ .child = std.testing.allocator, .needle = marker[0..16], .fail_at = 2 };
    try std.testing.expectError(error.OutOfMemory, open(spy.allocator(), text, "passphrase"));
    try std.testing.expect(spy.frees() >= 2);
    try std.testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}
