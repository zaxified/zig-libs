// SPDX-License-Identifier: MIT

//! OpenSSL's legacy PEM encryption against `vectors_legacy.zig` (OpenSSL
//! output, `tools/vectors.py --legacy`): every file decrypts to the key
//! OpenSSL wrote unencrypted beside it; then the refusals.

const std = @import("std");
const kc = @import("root.zig");
const legacy_vectors = @import("vectors_legacy.zig");
const t = std.testing;

const opts: kc.DecryptOptions = .{};

fn expectSameKey(a: kc.PrivateKey, b: kc.PrivateKey) !void {
    try t.expectEqual(a.algorithm, b.algorithm);
    try t.expectEqual(a.encoding, b.encoding);
    try t.expectEqualSlices(u8, a.secret, b.secret);
    if (a.public) |p| try t.expectEqualSlices(u8, p, b.public.?) else try t.expect(b.public == null);
}

test "legacy PEM encryption: every OpenSSL cipher keycodec reads decrypts to the key OpenSSL wrote" {
    for (legacy_vectors.cases) |c| {
        var buf: [kc.max_private_der_len]u8 = undefined;
        var plain_buf: [kc.max_private_der_len]u8 = undefined;
        const got = kc.parseEncryptedPrivateKeyPem(c.pem, c.password, &buf, opts) catch |e| {
            std.debug.print("{s}: {t}\n", .{ c.name, e });
            return e;
        };
        const want = try kc.parsePrivateKeyPem(c.plain_pem, &plain_buf);
        try expectSameKey(want, got);
        // Without a password the block is reported as encrypted.
        try t.expectError(error.EncryptedKey, kc.parsePrivateKeyPem(c.pem, &buf));
    }
}

test "legacy PEM encryption: a wrong password, a damaged body, headers that do not fit" {
    const c = legacy_vectors.cases[0];
    var buf: [kc.max_private_der_len]u8 = undefined;
    try t.expectError(error.IncorrectPasswordOrCorrupt, kc.parseEncryptedPrivateKeyPem(c.pem, "not it", &buf, opts));
    for (legacy_vectors.cases) |cs| {
        // A DES-EDE3 file and an AES one under a wrong password alike.
        _ = kc.parseEncryptedPrivateKeyPem(cs.pem, "wrong", &buf, opts) catch |e| switch (e) {
            error.IncorrectPasswordOrCorrupt => continue,
            else => return e,
        };
        // A wrong password that happens to pad right and parse is possible
        // in principle (no integrity check), but not for these files.
        return error.TestUnexpectedResult;
    }
    var text: [8192]u8 = undefined;
    // The cipher renamed: one OpenSSL's default provider does not read either.
    const dek = std.mem.indexOf(u8, c.pem, "AES-128-CBC").?;
    @memcpy(text[0..c.pem.len], c.pem);
    @memcpy(text[dek..][0..11], "BF-CBC,0000");
    try t.expectError(error.UnsupportedEncryption, kc.parseEncryptedPrivateKeyPem(text[0..c.pem.len], c.password, &buf, opts));
    // Lowercase cipher names are OpenSSL's too.
    @memcpy(text[0..c.pem.len], c.pem);
    @memcpy(text[dek..][0..11], "aes-128-cbc");
    _ = try kc.parseEncryptedPrivateKeyPem(text[0..c.pem.len], c.password, &buf, opts);
    // An IV with a character that is no hex digit.
    const iv_at = dek + "AES-128-CBC,".len;
    @memcpy(text[0..c.pem.len], c.pem);
    text[iv_at + 31] = 'Z';
    try t.expectError(error.MalformedKey, kc.parseEncryptedPrivateKeyPem(text[0..c.pem.len], c.password, &buf, opts));
    // A Proc-Type other than 4,ENCRYPTED.
    const proc = std.mem.indexOf(u8, c.pem, "4,ENCRYPTED").?;
    @memcpy(text[0..c.pem.len], c.pem);
    text[proc] = '5';
    try t.expectError(error.UnsupportedEncryption, kc.parseEncryptedPrivateKeyPem(text[0..c.pem.len], c.password, &buf, opts));
    // A byte of the last ciphertext block changed: its plaintext, and so the
    // padding, turns to noise. Two data characters before the last one (a
    // full base64 quantum, so the text stays canonical).
    var j = std.mem.indexOf(u8, c.pem, "\n-----END").? - 1;
    while (c.pem[j] == '=') j -= 1;
    j -= 2;
    if (c.pem[j] == '\n') j -= 1;
    @memcpy(text[0..c.pem.len], c.pem);
    text[j] = if (text[j] == 'A') 'B' else 'A';
    try t.expectError(error.IncorrectPasswordOrCorrupt, kc.parseEncryptedPrivateKeyPem(text[0..c.pem.len], c.password, &buf, opts));
}

// ── files made here: any plaintext under OpenSSL's legacy encryption ─────────

const legacy = @import("legacy.zig");
const aescbc = @import("aescbc");
const des = @import("des");

/// `plain` padded (PKCS#7, `pad` bytes, or the right amount when null) and
/// encrypted the way OpenSSL's legacy PEM does it, as a PEM block `label`.
fn makeBlock(out: []u8, label: []const u8, cipher: []const u8, password: []const u8, iv_hex: []const u8, plain: []const u8, pad: ?u8) ![]u8 {
    var iv: [16]u8 = undefined;
    const c = legacy.Cipher.fromName(cipher).?;
    const bl = c.blockLen();
    _ = try std.fmt.hexToBytes(iv[0..bl], iv_hex);
    var key: [32]u8 = undefined;
    legacy.bytesToKey(key[0..c.keyLen()], password, iv[0..8]);
    var buf: [4096]u8 = undefined;
    const p: u8 = pad orelse @intCast(bl - plain.len % bl);
    @memcpy(buf[0..plain.len], plain);
    @memset(buf[plain.len..][0..p], p);
    const len = plain.len + p;
    var ct: [4096]u8 = undefined;
    switch (c) {
        .des_ede3_cbc => {
            const k = des.TripleDes.init(key[0..24].*);
            var prev: [8]u8 = iv[0..8].*;
            var i: usize = 0;
            while (i < len) : (i += 8) {
                var blk: [8]u8 = undefined;
                for (&blk, buf[i..][0..8], prev) |*o, a, b| o.* = a ^ b;
                k.encryptBlock(ct[i..][0..8], &blk);
                prev = ct[i..][0..8].*;
            }
        },
        .aes128_cbc => _ = try aescbc.encrypt(std.crypto.core.aes.Aes128, key[0..16], iv, buf[0..len], &ct),
        .aes256_cbc => _ = try aescbc.encrypt(std.crypto.core.aes.Aes256, key[0..32], iv, buf[0..len], &ct),
        .aes192_cbc => unreachable,
    }
    var dek: [80]u8 = undefined;
    const headers = [_]kc.pem.Header{
        .{ .name = "Proc-Type", .value = "4,ENCRYPTED" },
        .{ .name = "DEK-Info", .value = try std.fmt.bufPrint(&dek, "{s},{s}", .{ cipher, iv_hex }) },
    };
    return kc.pem.encodeWithHeaders(out, label, &headers, ct[0..len]);
}

fn plainDer(buf: []u8, pem_text: []const u8) ![]const u8 {
    var it: kc.pem.Iterator = .init(pem_text);
    const b = (try it.next()).?;
    return b.decode(buf);
}

test "legacy PEM: a PKCS#8 block under the plain label; a plaintext that is no key; an algorithm outside keycodec" {
    const rsa = legacy_vectors.cases[0];
    var der_buf: [kc.max_private_der_len]u8 = undefined;
    const pkcs1 = try plainDer(&der_buf, rsa.plain_pem);
    // The same key wrapped as PKCS#8 by hand is beyond this test; a PRIVATE KEY
    // label over the RSA key's PKCS#1 DER is no PKCS#8: read as one, it fails.
    var text: [8192]u8 = undefined;
    var out: [kc.max_private_der_len]u8 = undefined;
    const as_pkcs8 = try makeBlock(&text, "PRIVATE KEY", "AES-128-CBC", "pw", "000102030405060708090A0B0C0D0E0F", pkcs1, null);
    try t.expectError(error.IncorrectPasswordOrCorrupt, kc.parseEncryptedPrivateKeyPem(as_pkcs8, "pw", &out, opts));
    // A plaintext that pads right but is no key: the region it was in is wiped.
    const junk = try makeBlock(&text, "RSA PRIVATE KEY", "AES-256-CBC", "pw", "0F0E0D0C0B0A09080706050403020100", "certainly not DER", null);
    @memset(&out, 0x55);
    try t.expectError(error.IncorrectPasswordOrCorrupt, kc.parseEncryptedPrivateKeyPem(junk, "pw", &out, opts));
    for (out[0..32]) |b| try t.expectEqual(@as(u8, 0), b);
    // A well-formed PKCS#8 of an algorithm keycodec does not read (DSA's OID).
    const dsa_p8 = "\x30\x1a\x02\x01\x00\x30\x09\x06\x07\x2a\x86\x48\xce\x38\x04\x01\x04\x0a\x30\x08\x02\x01\x00\x02\x01\x00\x02\x00";
    const unsupported = try makeBlock(&text, "PRIVATE KEY", "AES-128-CBC", "pw", "000102030405060708090A0B0C0D0E0F", dsa_p8, null);
    try t.expectError(error.UnsupportedAlgorithm, kc.parseEncryptedPrivateKeyPem(unsupported, "pw", &out, opts));
}

test "legacy PEM: a DES-EDE3 padding past its 8-byte block is refused, even where 16-byte blocks would allow it" {
    const ec = legacy_vectors.cases[4];
    var der_buf: [kc.max_private_der_len]u8 = undefined;
    const sec1 = try plainDer(&der_buf, ec.plain_pem);
    var text: [8192]u8 = undefined;
    var out: [kc.max_private_der_len]u8 = undefined;
    // The right padding reads; 16 bytes of 0x10 (a whole AES block's worth) do not.
    const good = try makeBlock(&text, "EC PRIVATE KEY", "DES-EDE3-CBC", "pw", "0102030405060708", sec1, null);
    _ = try kc.parseEncryptedPrivateKeyPem(good, "pw", &out, opts);
    // Straight through `legacy.decrypt`: 8 bytes, then 16 of 0x10 under DES-EDE3.
    var body_buf: [8192]u8 = undefined;
    const block = try makeBlock(&text, "X", "DES-EDE3-CBC", "pw", "0102030405060708", "8 bytes!", 16);
    var it: kc.pem.Iterator = .init(block);
    const b = (try it.next()).?;
    const body = try b.decode(&body_buf);
    try t.expectEqual(@as(usize, 24), body.len);
    try t.expectError(error.IncorrectPasswordOrCorrupt, legacy.decrypt(try legacy.parseHeaders(b), "pw", body));
}

test "legacy PEM: the exact error for each malformed DEK-Info; the padding wiped after a success" {
    const c = legacy_vectors.cases[0];
    var buf: [kc.max_private_der_len]u8 = undefined;
    var text: [8192]u8 = undefined;
    const dek = std.mem.indexOf(u8, c.pem, "DEK-Info: ").?;
    const eol = std.mem.indexOfScalarPos(u8, c.pem, dek, '\n').?;
    const Case = struct { line: []const u8, want: anyerror };
    for ([_]Case{
        // No DEK-Info at all.
        .{ .line = "X-Other: 1", .want = error.MalformedKey },
        // No comma between the cipher and the IV.
        .{ .line = "DEK-Info: AES-128-CBC", .want = error.MalformedKey },
        // A second comma: the IV is no longer hex of one block.
        .{ .line = "DEK-Info: AES-128-CBC,477B2E59BEFCEE9BE34CB23CB50BEB05,x", .want = error.MalformedKey },
        // An IV one byte short, and one byte long.
        .{ .line = "DEK-Info: AES-128-CBC,477B2E59BEFCEE9BE34CB23CB50BEB", .want = error.MalformedKey },
        .{ .line = "DEK-Info: AES-128-CBC,477B2E59BEFCEE9BE34CB23CB50BEB0500", .want = error.MalformedKey },
    }) |cs| {
        const n = try std.fmt.bufPrint(&text, "{s}{s}{s}", .{ c.pem[0..dek], cs.line, c.pem[eol..] });
        try t.expectError(cs.want, kc.parseEncryptedPrivateKeyPem(n, c.password, &buf, opts));
    }
    // Proc-Type must be exactly 4,ENCRYPTED.
    const proc = std.mem.indexOf(u8, c.pem, "4,ENCRYPTED").?;
    const n = try std.fmt.bufPrint(&text, "{s}4,ENCRYPTEDX{s}", .{ c.pem[0..proc], c.pem[proc + "4,ENCRYPTED".len ..] });
    try t.expectError(error.UnsupportedEncryption, kc.parseEncryptedPrivateKeyPem(n, c.password, &buf, opts));
    // After a success the padding behind the key is zero; after a wrong
    // password every decrypted byte is.
    var plain_buf: [kc.max_private_der_len]u8 = undefined;
    const plain = try plainDer(&plain_buf, c.plain_pem);
    @memset(&buf, 0x55);
    _ = try kc.parseEncryptedPrivateKeyPem(c.pem, c.password, &buf, opts);
    const pad = 16 - plain.len % 16;
    for (buf[plain.len..][0..pad]) |b| try t.expectEqual(@as(u8, 0), b);
    @memset(&buf, 0x55);
    try t.expectError(error.IncorrectPasswordOrCorrupt, kc.parseEncryptedPrivateKeyPem(c.pem, "wrong", &buf, opts));
    for (buf[0 .. plain.len + pad]) |b| try t.expectEqual(@as(u8, 0), b);
}
