// SPDX-License-Identifier: MIT

//! The payload layer of OMEMO 2 (XEP-0384 4.4 / 4.5): the content (for OMEMO the bytes of an
//! XEP-0420 SCE `<envelope/>`, which the caller builds and parses) is encrypted once under a random
//! 32-byte key, and `key || tag` (48 bytes) is what each recipient device's ratchet carries.
//!
//!     key      = 32 random bytes
//!     enc(32) ‖ auth(32) ‖ iv(16) = HKDF-SHA256(salt = 32 zero bytes, ikm = key, info = "OMEMO Payload", 80)
//!     ciphertext = AES-256-CBC(enc, iv, PKCS#7(plaintext))
//!     tag        = HMAC-SHA256(auth, ciphertext)[0..16]
//!
//! An EMPTY OMEMO message (session management only, XEP 5.5.3) has no payload and carries 32 zero
//! bytes through the ratchet instead (`empty_key_material`).
//! Mirrors python-twomemo 2.1.0 `Twomemo.encrypt_plaintext` / `decrypt_plaintext` (MIT, behaviour).

const std = @import("std");
const aescbc = @import("aescbc");
const entropy = @import("entropy");
const burn = @import("burn.zig");

const Allocator = std.mem.Allocator;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Aes256 = std.crypto.core.aes.Aes256;

pub const key_length: usize = 32;
pub const tag_length: usize = 16;
pub const key_material_length: usize = key_length + tag_length; // 48
pub const payload_info = "OMEMO Payload";
/// What an empty OMEMO message sends through the ratchet.
pub const empty_key_material: [key_length]u8 = @splat(0);
/// Bound on a payload (the XEP sets none; stanzas are far smaller).
pub const max_payload_length: usize = 1 << 24;

/// `key || tag`, what each `<key>` carries (through the ratchet).
pub const KeyMaterial = struct {
    key: [key_length]u8,
    tag: [tag_length]u8,

    pub fn toBytes(self: *const KeyMaterial) [key_material_length]u8 {
        return self.key ++ self.tag;
    }

    pub fn deinit(self: *KeyMaterial) void {
        std.crypto.secureZero(u8, &self.key);
    }
};

/// What a recipient makes of a ratchet plaintext.
pub const Received = union(enum) {
    key_material: KeyMaterial,
    /// 32 zero bytes: an empty OMEMO message, there is no payload.
    empty,
};

pub const ParseError = error{InvalidKeyMaterial};

/// `parseKeyMaterial` writing into `out`, so no by-value copy of the payload
/// key is returned. On error `out` is left untouched.
// secret-api-ok: a copy plus one constant-time compare, no intermediates; the result goes straight into the caller's `out`.
pub fn parseKeyMaterialInto(out: *Received, plaintext: []const u8) ParseError!void {
    if (plaintext.len == key_material_length) {
        out.* = .{ .key_material = .{ .key = plaintext[0..key_length].*, .tag = plaintext[key_length..][0..tag_length].* } };
        return;
    }
    // Constant time over the decrypted bytes: only the verdict (empty or not) branches.
    if (plaintext.len == key_length and std.crypto.timing_safe.eql([key_length]u8, plaintext[0..key_length].*, @splat(0))) {
        out.* = .empty;
        return;
    }
    return error.InvalidKeyMaterial;
}

// secret-api-ok: by-value compatibility form; delegates to `parseKeyMaterialInto`, the out-parameter twin (a copy plus one constant-time compare, no intermediates).
pub fn parseKeyMaterial(plaintext: []const u8) ParseError!Received {
    var r: Received = undefined;
    try parseKeyMaterialInto(&r, plaintext);
    return r;
}

pub const EncryptError = error{PayloadTooLong} || Allocator.Error;
pub const DecryptError = error{
    /// The tag does not match (or the ciphertext is not a whole number of blocks).
    AuthenticationFailed,
    PayloadTooLong,
} || Allocator.Error;

const Keys = struct {
    enc: [32]u8,
    auth: [32]u8,
    iv: [16]u8,

    fn derive(key: *const [key_length]u8) Keys {
        const salt: [32]u8 = @splat(0);
        var prk = HkdfSha256.extract(&salt, key);
        defer std.crypto.secureZero(u8, &prk);
        var okm: [80]u8 = undefined;
        defer std.crypto.secureZero(u8, &okm);
        HkdfSha256.expand(&okm, payload_info, prk);
        return .{ .enc = okm[0..32].*, .auth = okm[32..64].*, .iv = okm[64..80].* };
    }

    fn wipe(self: *Keys) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

pub const Encrypted = struct {
    /// Heap-owned (`allocator.free`): the content of `<payload>` before base64.
    ciphertext: []u8,
    key_material: KeyMaterial,
};

/// Encrypt `plaintext` under a fresh random key (XEP 4.4); the result (it holds the key) goes
/// through `out`, written only on success.
pub fn encryptInto(allocator: Allocator, io: std.Io, plaintext: []const u8, out: *Encrypted) EncryptError!void {
    var key: [key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    entropy.fill(io, &key);
    return encryptWithKeyInto(allocator, &key, plaintext, out);
}

/// By-value twin of `encryptInto`: the returned `key_material.key` is a copy in the caller's frames
/// (the stack probe finds it there); prefer `encryptInto`.
// secret-api-ok: by-value compatibility form; delegates to `encryptInto`, the out-parameter twin.
pub fn encrypt(allocator: Allocator, io: std.Io, plaintext: []const u8) EncryptError!Encrypted {
    var out: Encrypted = undefined;
    try encryptInto(allocator, io, plaintext, &out);
    return out;
}

/// `encryptInto` with the caller's key (known-answer tests; the key must be random in production).
pub fn encryptWithKeyInto(allocator: Allocator, key: *const [key_length]u8, plaintext: []const u8, out: *Encrypted) EncryptError!void {
    return burn.run(burn.session_burn, EncryptError!void, encryptBody, .{ allocator, key, plaintext, out });
}

/// By-value twin of `encryptWithKeyInto` (see `encrypt`).
// secret-api-ok: by-value compatibility form; delegates to `encryptWithKeyInto`, the out-parameter twin.
pub fn encryptWithKey(allocator: Allocator, key: *const [key_length]u8, plaintext: []const u8) EncryptError!Encrypted {
    var out: Encrypted = undefined;
    try encryptWithKeyInto(allocator, key, plaintext, &out);
    return out;
}

fn encryptBody(allocator: Allocator, key: *const [key_length]u8, plaintext: []const u8, out: *Encrypted) EncryptError!void {
    if (plaintext.len > max_payload_length) return error.PayloadTooLong;
    var keys = Keys.derive(key);
    defer keys.wipe();
    const ct = try allocator.alloc(u8, aescbc.paddedLenPkcs7(plaintext.len));
    errdefer allocator.free(ct);
    _ = aescbc.padPkcs7(plaintext, ct) catch unreachable;
    _ = aescbc.encrypt(Aes256, &keys.enc, keys.iv, ct, ct) catch unreachable;
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, ct, &keys.auth);
    out.* = .{ .ciphertext = ct, .key_material = .{ .key = key.*, .tag = mac[0..tag_length].* } };
}

/// Verify the tag (constant time, before any decryption), then decrypt (XEP 4.5). Heap-owned plaintext.
pub fn decrypt(allocator: Allocator, key_material: *const KeyMaterial, ciphertext: []const u8) DecryptError![]u8 {
    return burn.run(burn.decrypt_burn, DecryptError![]u8, decryptBody, .{ allocator, key_material, ciphertext });
}

fn decryptBody(allocator: Allocator, key_material: *const KeyMaterial, ciphertext: []const u8) DecryptError![]u8 {
    if (ciphertext.len > max_payload_length + aescbc.block_len) return error.PayloadTooLong;
    var keys = Keys.derive(&key_material.key);
    defer keys.wipe();
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, ciphertext, &keys.auth);
    if (!std.crypto.timing_safe.eql([tag_length]u8, mac[0..tag_length].*, key_material.tag)) return error.AuthenticationFailed;
    if (ciphertext.len == 0 or ciphertext.len % aescbc.block_len != 0) return error.AuthenticationFailed;
    const buf = try allocator.alloc(u8, ciphertext.len);
    errdefer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    _ = aescbc.decrypt(Aes256, &keys.enc, keys.iv, ciphertext, buf) catch unreachable;
    const n = aescbc.unpadPkcs7(buf) catch return error.AuthenticationFailed;
    // Exactly `n` bytes: a shrinking `realloc` may fail (the slice would then not match its
    // allocation) or move the block (the old one, plaintext inside, freed unzeroed).
    const out = try allocator.alloc(u8, n);
    @memcpy(out, buf[0..n]);
    std.crypto.secureZero(u8, buf);
    allocator.free(buf);
    return out;
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

test "payload: round trip, lengths around a block, tag and ciphertext tampering" {
    const key: [32]u8 = @splat(0x42);
    for ([_]usize{ 0, 1, 15, 16, 17, 100 }) |n| {
        const pt = try testing.allocator.alloc(u8, n);
        defer testing.allocator.free(pt);
        for (pt, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
        const e = try encryptWithKey(testing.allocator, &key, pt);
        defer testing.allocator.free(e.ciphertext);
        try testing.expectEqual(aescbc.paddedLenPkcs7(n), e.ciphertext.len);
        const back = try decrypt(testing.allocator, &e.key_material, e.ciphertext);
        defer testing.allocator.free(back);
        try testing.expectEqualSlices(u8, pt, back);
        var bad = e.key_material;
        bad.tag[0] ^= 1;
        try testing.expectError(error.AuthenticationFailed, decrypt(testing.allocator, &bad, e.ciphertext));
        const ct2 = try testing.allocator.dupe(u8, e.ciphertext);
        defer testing.allocator.free(ct2);
        ct2[ct2.len - 1] ^= 1;
        try testing.expectError(error.AuthenticationFailed, decrypt(testing.allocator, &e.key_material, ct2));
    }
}

test "payload: decrypt under allocation failure returns OutOfMemory or a correctly sized slice" {
    const key: [32]u8 = @splat(0x42);
    const e = try encryptWithKey(testing.allocator, &key, "hello omemo, a plaintext that needs padding");
    defer testing.allocator.free(e.ciphertext);
    var fail_index: usize = 0;
    while (fail_index < 4) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        if (decrypt(fa.allocator(), &e.key_material, e.ciphertext)) |pt| {
            defer fa.allocator().free(pt); // a mis-sized slice would trip the testing allocator here
            try testing.expectEqualStrings("hello omemo, a plaintext that needs padding", pt);
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
}

test "payload: the key schedule is HKDF-SHA256(0^32, key, \"OMEMO Payload\", 80)" {
    const key: [32]u8 = @splat(0x42);
    const e = try encryptWithKey(testing.allocator, &key, "hello omemo");
    defer testing.allocator.free(e.ciphertext);
    const k = Keys.derive(&key);
    var prk = HkdfSha256.extract(&@as([32]u8, @splat(0)), &key);
    var okm: [80]u8 = undefined;
    HkdfSha256.expand(&okm, "OMEMO Payload", prk);
    prk = undefined;
    try testing.expectEqualSlices(u8, okm[0..32], &k.enc);
    try testing.expectEqualSlices(u8, okm[32..64], &k.auth);
    try testing.expectEqualSlices(u8, okm[64..80], &k.iv);
    var mac: [32]u8 = undefined;
    HmacSha256.create(&mac, e.ciphertext, okm[32..64]);
    try testing.expectEqualSlices(u8, mac[0..16], &e.key_material.tag);
}

test "key material: 48 bytes, or the 32 zero bytes of an empty message; nothing else" {
    const km = KeyMaterial{ .key = @splat(1), .tag = @splat(2) };
    const b = km.toBytes();
    const r = try parseKeyMaterial(&b);
    try testing.expectEqualSlices(u8, &km.key, &r.key_material.key);
    try testing.expectEqualSlices(u8, &km.tag, &r.key_material.tag);
    try testing.expect((try parseKeyMaterial(&empty_key_material)) == .empty);
    try testing.expectError(error.InvalidKeyMaterial, parseKeyMaterial(&(@as([32]u8, @splat(1)))));
    try testing.expectError(error.InvalidKeyMaterial, parseKeyMaterial(b[0..47]));
    try testing.expectError(error.InvalidKeyMaterial, parseKeyMaterial(&.{}));
    // Exact lengths only: a longer payload is no key material, and a zero run of any other length is no empty message.
    var longer: [49]u8 = @splat(0);
    @memcpy(longer[0..48], &b);
    try testing.expectError(error.InvalidKeyMaterial, parseKeyMaterial(&longer));
    const zeros: [49]u8 = @splat(0);
    for ([_]usize{ 0, 1, 31, 33, 47, 49 }) |len| {
        try testing.expectError(error.InvalidKeyMaterial, parseKeyMaterial(zeros[0..len]));
    }
}
