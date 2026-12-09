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
/// heap-owned: wipe it (`std.crypto.secureZero`) and free it.
pub fn open(allocator: Allocator, text: []const u8, key: []const u8) OpenError![]u8 {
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
    // Shrink without leaving the pad bytes (or a larger block) behind.
    std.crypto.secureZero(u8, plain[len..]);
    return allocator.realloc(plain, len) catch plain[0..len];
}

/// The inverse: `plain` under `key`, as unpadded base64; heap-owned (public).
pub fn seal(allocator: Allocator, plain: []const u8, key: []const u8) Allocator.Error![]u8 {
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
