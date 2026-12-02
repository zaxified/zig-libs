// SPDX-License-Identifier: MIT

//! OpenSSL's legacy PEM encryption ("traditional" format): a `PRIVATE KEY`,
//! `RSA PRIVATE KEY` or `EC PRIVATE KEY` block with the RFC 1421 headers
//!
//!     Proc-Type: 4,ENCRYPTED
//!     DEK-Info: <cipher>,<IV in hex>
//!
//! as `openssl genrsa -aes256`, `openssl rsa -des3` and
//! `openssl pkey -traditional -aes128` write it. The key is OpenSSL's
//! `EVP_BytesToKey` with MD5, one iteration and the IV's first 8 bytes as
//! the salt: D1 = MD5(password ‖ salt), Di = MD5(Di-1 ‖ password ‖ salt),
//! the key the first bytes of D1 ‖ D2 ‖ …. The body is CBC with PKCS#7
//! padding. Ciphers read: AES-128-CBC, AES-192-CBC, AES-256-CBC and
//! DES-EDE3-CBC, the ones OpenSSL 3's default provider reads (single DES,
//! RC2, Camellia, … need its legacy provider: `UnsupportedEncryption`).
//!
//! The format has no integrity check and a weak key derivation; it is read
//! for the files that exist, never written. A wrong password and a damaged
//! file are the same error (`IncorrectPasswordOrCorrupt`): telling a bad
//! padding from a bad structure would be a padding oracle.

const std = @import("std");
const aescbc = @import("aescbc");
const Aes192 = @import("aes192").Aes192;
const des = @import("des");
const pem = @import("pem.zig");
const Md5 = std.crypto.hash.Md5;

pub const Cipher = enum {
    aes128_cbc,
    aes192_cbc,
    aes256_cbc,
    des_ede3_cbc,

    pub fn keyLen(c: Cipher) usize {
        return switch (c) {
            .aes128_cbc => 16,
            .aes192_cbc, .des_ede3_cbc => 24,
            .aes256_cbc => 32,
        };
    }

    pub fn blockLen(c: Cipher) usize {
        return switch (c) {
            .des_ede3_cbc => des.block_length,
            else => aescbc.block_len,
        };
    }

    /// OpenSSL's names, case aside (EVP_get_cipherbyname folds case).
    pub fn fromName(name: []const u8) ?Cipher {
        const names = [_]struct { []const u8, Cipher }{
            .{ "AES-128-CBC", .aes128_cbc },
            .{ "AES-192-CBC", .aes192_cbc },
            .{ "AES-256-CBC", .aes256_cbc },
            .{ "DES-EDE3-CBC", .des_ede3_cbc },
        };
        for (names) |n| if (std.ascii.eqlIgnoreCase(name, n[0])) return n[1];
        return null;
    }
};

pub const Error = error{
    /// Not `Proc-Type: 4,ENCRYPTED`, or a `DEK-Info` cipher this module does
    /// not read.
    UnsupportedEncryption,
    /// `DEK-Info` missing, or its IV not the cipher's block length in hex;
    /// a body that is not a whole number of blocks.
    MalformedKey,
    /// A wrong password, or a damaged body (the padding is wrong).
    IncorrectPasswordOrCorrupt,
};

pub const Info = struct {
    cipher: Cipher,
    iv: [16]u8,
};

/// The block's encryption headers: `Proc-Type` must say `4,ENCRYPTED`,
/// `DEK-Info` name a cipher of `Cipher` and its IV (one block, in hex).
pub fn parseHeaders(b: pem.Block) Error!Info {
    const proc = b.header("Proc-Type") orelse return error.UnsupportedEncryption;
    if (!std.mem.eql(u8, proc, "4,ENCRYPTED")) return error.UnsupportedEncryption;
    const dek = b.header("DEK-Info") orelse return error.MalformedKey;
    const comma = std.mem.indexOfScalar(u8, dek, ',') orelse return error.MalformedKey;
    const cipher = Cipher.fromName(dek[0..comma]) orelse return error.UnsupportedEncryption;
    const iv_hex = dek[comma + 1 ..];
    const n = cipher.blockLen();
    if (iv_hex.len != 2 * n) return error.MalformedKey;
    var info: Info = .{ .cipher = cipher, .iv = @splat(0) };
    _ = std.fmt.hexToBytes(info.iv[0..n], iv_hex) catch return error.MalformedKey;
    return info;
}

/// OpenSSL's `EVP_BytesToKey(cipher, MD5, salt, password, 1)`: `out.len`
/// bytes of key.
pub fn bytesToKey(out: []u8, password: []const u8, salt: *const [8]u8) void {
    var d: [Md5.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &d);
    var have: usize = 0;
    var first = true;
    while (have < out.len) {
        var h = Md5.init(.{});
        if (!first) h.update(&d);
        h.update(password);
        h.update(salt);
        h.final(&d);
        first = false;
        const take = @min(d.len, out.len - have);
        @memcpy(out[have..][0..take], d[0..take]);
        have += take;
    }
}

/// Decrypts `body` (the block's decoded ciphertext) in place and returns the
/// plaintext DER, `body[0..n]`. On every error what was written is wiped;
/// the derived key and the cipher's subkeys always are.
pub fn decrypt(info: Info, password: []const u8, body: []u8) Error![]u8 {
    const bl = info.cipher.blockLen();
    if (body.len == 0 or body.len % bl != 0) return error.MalformedKey;
    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    bytesToKey(key[0..info.cipher.keyLen()], password, info.iv[0..8]);
    switch (info.cipher) {
        .des_ede3_cbc => {
            var c = des.TripleDes.init(key[0..24].*);
            defer c.wipe();
            des.decryptCbc(&c, info.iv[0..8].*, body) catch return error.MalformedKey;
        },
        inline .aes128_cbc, .aes192_cbc, .aes256_cbc => |c| {
            const A = switch (c) {
                .aes128_cbc => std.crypto.core.aes.Aes128,
                .aes192_cbc => Aes192,
                .aes256_cbc => std.crypto.core.aes.Aes256,
                else => unreachable,
            };
            _ = aescbc.decrypt(A, key[0 .. A.key_bits / 8], info.iv, body, body) catch {
                std.crypto.secureZero(u8, body);
                return error.MalformedKey;
            };
        },
    }
    const n = unpad(body, bl) orelse {
        std.crypto.secureZero(u8, body);
        return error.IncorrectPasswordOrCorrupt;
    };
    std.crypto.secureZero(u8, body[n..]);
    return body[0..n];
}

/// PKCS#7 padding of `block_len`-byte blocks, checked in constant time in
/// the padding's value: the unpadded length, or null.
fn unpad(buf: []const u8, block_len: usize) ?usize {
    const last = buf[buf.len - 1];
    var bad: u8 = @intFromBool(last == 0) | @intFromBool(last > block_len);
    const tail = buf[buf.len - block_len ..];
    for (tail, 0..) |b, i| {
        // Byte i of the last block lies in the padding when i >= block_len - last.
        const in_pad: u8 = @intFromBool(i + last >= block_len);
        bad |= in_pad & @intFromBool(b != last);
    }
    std.mem.doNotOptimizeAway(bad);
    if (bad != 0) return null;
    return buf.len - last;
}

const testing = std.testing;

test "bytesToKey: OpenSSL's EVP_BytesToKey with MD5, one round" {
    // `openssl enc -aes-256-cbc -P -md md5 -pass pass:password -S 0102030405060708`
    // (OpenSSL 3.5.5): key=E7B0…CE02; its first 24 bytes are the DES-EDE3 key.
    var key: [32]u8 = undefined;
    bytesToKey(&key, "password", &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, "E7B0971E52CA5CC8D0539FB3412F6316F7BA2E6EE293D9F3457B99436B51CE02");
    try testing.expectEqualSlices(u8, &want, &key);
    var short: [16]u8 = undefined;
    bytesToKey(&short, "password", &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    try testing.expectEqualSlices(u8, want[0..16], &short);
}

test "unpad: PKCS#7 of 8- and 16-byte blocks" {
    const eight: [8]u8 = @splat(8);
    try testing.expectEqual(@as(?usize, 7), unpad("abcdefg\x01", 8));
    try testing.expectEqual(@as(?usize, 0), unpad(&eight, 8));
    try testing.expectEqual(@as(?usize, null), unpad("abcdefg\x09", 8));
    try testing.expectEqual(@as(?usize, null), unpad("abcdefg\x00", 8));
    try testing.expectEqual(@as(?usize, null), unpad("abcdef\x01\x02", 8));
    try testing.expectEqual(@as(?usize, 8), unpad("abcdefgh" ++ eight, 16));
    // A padding byte past the block length, even with every byte matching.
    const seventeen: [17]u8 = @splat(17);
    try testing.expectEqual(@as(?usize, null), unpad("0123456789abcde" ++ seventeen, 16));
    const nine: [9]u8 = @splat(9);
    try testing.expectEqual(@as(?usize, null), unpad("0123456" ++ nine, 8));
}
