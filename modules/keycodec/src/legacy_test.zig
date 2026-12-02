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
