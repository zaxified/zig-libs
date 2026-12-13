// SPDX-License-Identifier: MIT

const std = @import("std");
const testing = std.testing;
const des = @import("root.zig");
const vectors = @import("testdata/openssl_vectors.zig");

fn hex(comptime n: usize, s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

// Known answers from the DES validation literature (NBS SP 500-20 /
// FIPS 81 era tables, the worked example of the classic DES walkthrough).
const kats = [_]struct { key: []const u8, pt: []const u8, ct: []const u8 }{
    .{ .key = "133457799BBCDFF1", .pt = "0123456789ABCDEF", .ct = "85E813540F0AB405" },
    .{ .key = "0101010101010101", .pt = "8000000000000000", .ct = "95F8A5E5DD31D900" },
    .{ .key = "0000000000000000", .pt = "0000000000000000", .ct = "8CA64DE9C1B123A7" },
    .{ .key = "FFFFFFFFFFFFFFFF", .pt = "FFFFFFFFFFFFFFFF", .ct = "7359B2163E4EDC58" },
    .{ .key = "3000000000000000", .pt = "1000000000000001", .ct = "958E6E627A05557B" },
};

test "DES known answers, both directions" {
    for (kats) |kat| {
        const d = des.Des.init(hex(8, kat.key));
        const pt = hex(8, kat.pt);
        const ct = hex(8, kat.ct);
        var out: [8]u8 = undefined;
        d.encryptBlock(&out, &pt);
        try testing.expectEqualSlices(u8, &ct, &out);
        d.decryptBlock(&out, &ct);
        try testing.expectEqualSlices(u8, &pt, &out);
    }
}

test "DES ignores the parity bits of the key" {
    const a = des.Des.init(hex(8, "133457799BBCDFF1"));
    const b = des.Des.init(hex(8, "123556789ABDDEF0")); // every low bit flipped
    const pt = hex(8, "0123456789ABCDEF");
    var x: [8]u8 = undefined;
    var y: [8]u8 = undefined;
    a.encryptBlock(&x, &pt);
    b.encryptBlock(&y, &pt);
    try testing.expectEqualSlices(u8, &x, &y);
}

test "DES weak key: encryption is an involution" {
    const d = des.Des.init(hex(8, "0101010101010101"));
    const pt = hex(8, "0123456789ABCDEF");
    var once: [8]u8 = undefined;
    var twice: [8]u8 = undefined;
    d.encryptBlock(&once, &pt);
    d.encryptBlock(&twice, &once);
    try testing.expectEqualSlices(u8, &pt, &twice);
}

test "TripleDes with k1 = k2 = k3 is single DES (SP 800-67 backward compatibility)" {
    for (kats) |kat| {
        const k = hex(8, kat.key);
        const t = des.TripleDes.init(k ++ k ++ k);
        const pt = hex(8, kat.pt);
        var out: [8]u8 = undefined;
        t.encryptBlock(&out, &pt);
        try testing.expectEqualSlices(u8, &hex(8, kat.ct), &out);
    }
}

// NIST "Block Cipher Modes of Operation - Electronic Codebook (ECB)", ECB-TDES
// example, first case (Key1, Key2, Key3 all different = SP 800-67 Rev. 2 keying
// option 1), page 1: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/TDES_ECB.pdf
// SP 800-67 Rev. 2 itself has no worked example (Appendix B points to these
// NIST example values). Independently confirmed with `openssl enc -des-ede3`.
test "NIST ECB-TDES example (SP 800-67 Rev. 2 keying option 1), both directions" {
    const t = des.TripleDes.init(hex(8, "0123456789ABCDEF") ++ hex(8, "23456789ABCDEF01") ++ hex(8, "456789ABCDEF0123"));
    const pt = hex(32, "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51");
    const ct = hex(32, "714772F339841D34267FCC4BD2949CC3EE11C22A576A303876183F99C0B6DE87");
    var out: [32]u8 = undefined;
    var i: usize = 0;
    while (i < 32) : (i += 8) t.encryptBlock(out[i..][0..8], pt[i..][0..8]);
    try testing.expectEqualSlices(u8, &ct, &out);
    i = 0;
    while (i < 32) : (i += 8) t.decryptBlock(out[i..][0..8], ct[i..][0..8]);
    try testing.expectEqualSlices(u8, &pt, &out);
}

test "TripleDes round trip over random keys and blocks" {
    var prng = std.Random.DefaultPrng.init(0xde5);
    const r = prng.random();
    for (0..200) |_| {
        var key: [24]u8 = undefined;
        var pt: [8]u8 = undefined;
        r.bytes(&key);
        r.bytes(&pt);
        var t = des.TripleDes.init(key);
        var ct: [8]u8 = undefined;
        var back: [8]u8 = undefined;
        t.encryptBlock(&ct, &pt);
        t.decryptBlock(&back, &ct);
        try testing.expectEqualSlices(u8, &pt, &back);
        // In place.
        var buf = pt;
        t.encryptBlock(&buf, &buf);
        try testing.expectEqualSlices(u8, &ct, &buf);
        t.decryptBlock(&buf, &buf);
        try testing.expectEqualSlices(u8, &pt, &buf);
        t.wipe();
        for (t.k1.subkeys) |s| try testing.expectEqual(@as(u64, 0), s);
    }
}

test "Des round trip over random keys and blocks" {
    var prng = std.Random.DefaultPrng.init(0xde6);
    const r = prng.random();
    for (0..200) |_| {
        var key: [8]u8 = undefined;
        var pt: [8]u8 = undefined;
        r.bytes(&key);
        r.bytes(&pt);
        var d = des.Des.init(key);
        var ct: [8]u8 = undefined;
        var back: [8]u8 = undefined;
        d.encryptBlock(&ct, &pt);
        d.decryptBlock(&back, &ct);
        try testing.expectEqualSlices(u8, &pt, &back);
        d.wipe();
        for (d.subkeys) |s| try testing.expectEqual(@as(u64, 0), s);
    }
}

fn checkCbc(comptime Cipher: type, comptime key_len: usize, v: vectors.Vector) !void {
    const cipher = Cipher.init(hex(key_len, v.key));
    const iv = hex(8, v.iv);
    var pt: [128]u8 = undefined;
    var ct: [128]u8 = undefined;
    const n = v.pt.len / 2;
    _ = try std.fmt.hexToBytes(pt[0..n], v.pt);
    _ = try std.fmt.hexToBytes(ct[0..n], v.ct);

    // Decrypt the oracle's ciphertext.
    var buf = ct;
    try des.decryptCbc(cipher, iv, buf[0..n]);
    try testing.expectEqualSlices(u8, pt[0..n], buf[0..n]);

    // CBC encryption written out in the test must reproduce the oracle too
    // (checks encryptBlock against the foreign implementation).
    var prev = iv;
    var enc = pt;
    var i: usize = 0;
    while (i < n) : (i += 8) {
        const blk: *[8]u8 = enc[i..][0..8];
        for (blk, prev) |*b, p| b.* ^= p;
        cipher.encryptBlock(blk, blk);
        prev = blk.*;
    }
    try testing.expectEqualSlices(u8, ct[0..n], enc[0..n]);

    // The library's own encryptCbc, one call and block by block through one Cbc state.
    var lib = pt;
    try des.encryptCbc(cipher, iv, lib[0..n]);
    try testing.expectEqualSlices(u8, ct[0..n], lib[0..n]);
    var st = des.Cbc.init(iv);
    var streamed = pt;
    i = 0;
    while (i < n) : (i += 8) try st.encrypt(cipher, streamed[i..][0..8]);
    try testing.expectEqualSlices(u8, ct[0..n], streamed[0..n]);
    try testing.expectEqualSlices(u8, ct[n - 8 .. n], &st.prev);
}

fn checkEcb(comptime Cipher: type, comptime key_len: usize, v: vectors.Vector) !void {
    const cipher = Cipher.init(hex(key_len, v.key));
    var pt: [128]u8 = undefined;
    var ct: [128]u8 = undefined;
    const n = v.pt.len / 2;
    _ = try std.fmt.hexToBytes(pt[0..n], v.pt);
    _ = try std.fmt.hexToBytes(ct[0..n], v.ct);
    var buf = pt;
    try des.encryptEcb(cipher, buf[0..n]);
    try testing.expectEqualSlices(u8, ct[0..n], buf[0..n]);
    try des.decryptEcb(cipher, buf[0..n]);
    try testing.expectEqualSlices(u8, pt[0..n], buf[0..n]);
}

test "openssl oracle: DES-EDE3-ECB and DES-ECB (legacy provider), encrypt and decrypt" {
    try testing.expect(vectors.tdes_ecb.len >= 12 and vectors.des_ecb.len >= 12);
    for (vectors.tdes_ecb) |v| try checkEcb(des.TripleDes, 24, v);
    for (vectors.des_ecb) |v| try checkEcb(des.Des, 8, v);
}

test "FIPS 81 worked examples: DES ECB and CBC over 'Now is the time for all '" {
    // Key 0123456789abcdef, IV 1234567890abcdef; values cross-checked with openssl des-cbc / des-ecb.
    const d = des.Des.init(hex(8, "0123456789abcdef"));
    const msg = "Now is the time for all ";
    var buf: [24]u8 = undefined;
    @memcpy(&buf, msg);
    try des.encryptEcb(d, buf[0..8]);
    try testing.expectEqualSlices(u8, &hex(8, "3fa40e8a984d4815"), buf[0..8]);
    @memcpy(&buf, msg);
    try des.encryptCbc(d, hex(8, "1234567890abcdef"), &buf);
    try testing.expectEqualSlices(u8, &hex(24, "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6"), &buf);
    try des.decryptCbc(d, hex(8, "1234567890abcdef"), &buf);
    try testing.expectEqualSlices(u8, msg, &buf);
}

test "Cbc: calls over pieces equal one call, in both directions, at every split of 1..6 blocks" {
    var prng = std.Random.DefaultPrng.init(0xDE5CBC);
    const rnd = prng.random();
    var key: [24]u8 = undefined;
    rnd.bytes(&key);
    const t = des.TripleDes.init(key);
    var iv: [8]u8 = undefined;
    rnd.bytes(&iv);
    var pt: [48]u8 = undefined;
    rnd.bytes(&pt);
    var blocks: usize = 1;
    while (blocks <= 6) : (blocks += 1) {
        const n = blocks * 8;
        var whole = pt;
        try des.encryptCbc(t, iv, whole[0..n]);
        var cut: usize = 0;
        while (cut <= n) : (cut += 8) {
            var st = des.Cbc.init(iv);
            var enc = pt;
            try st.encrypt(t, enc[0..cut]);
            try st.encrypt(t, enc[cut..n]);
            try testing.expectEqualSlices(u8, whole[0..n], enc[0..n]);
            try testing.expectEqualSlices(u8, whole[n - 8 .. n], &st.prev);

            var dt = des.Cbc.init(iv);
            var dec = whole;
            try dt.decrypt(t, dec[0..cut]);
            try dt.decrypt(t, dec[cut..n]);
            try testing.expectEqualSlices(u8, pt[0..n], dec[0..n]);
            try testing.expectEqualSlices(u8, &st.prev, &dt.prev);
        }
    }
}

test "encryptCbc / encryptEcb / decryptEcb: bad length refused, buffer and Cbc state untouched; pointer cipher; empty buffer" {
    var t = des.TripleDes.init(@splat(9));
    var st = des.Cbc.init(@splat(5));
    var buf: [17]u8 = @splat(0xaa);
    for ([_]usize{ 1, 7, 9, 15, 17 }) |n| {
        try testing.expectError(error.InvalidLength, des.encryptCbc(t, @splat(0), buf[0..n]));
        try testing.expectError(error.InvalidLength, des.encryptEcb(t, buf[0..n]));
        try testing.expectError(error.InvalidLength, des.decryptEcb(t, buf[0..n]));
        try testing.expectError(error.InvalidLength, st.encrypt(t, buf[0..n]));
        try testing.expectError(error.InvalidLength, st.decrypt(t, buf[0..n]));
    }
    for (buf) |b| try testing.expectEqual(@as(u8, 0xaa), b);
    try testing.expectEqual(@as([8]u8, @splat(5)), st.prev);
    var empty: [0]u8 = .{};
    try des.encryptCbc(&t, @splat(0), &empty);
    try des.encryptEcb(&t, &empty);
    var a: [16]u8 = @splat(1);
    var b = a;
    try des.encryptCbc(&t, @splat(0), &a);
    try des.encryptCbc(t, @splat(0), &b);
    try testing.expectEqualSlices(u8, &a, &b);
}

test "ECB shows structure, CBC does not: equal plaintext blocks" {
    const d = des.Des.init(@splat(0x13));
    var e: [16]u8 = @splat(7);
    try des.encryptEcb(d, &e);
    try testing.expectEqualSlices(u8, e[0..8], e[8..16]);
    var c: [16]u8 = @splat(7);
    try des.encryptCbc(d, @splat(0), &c);
    try testing.expect(!std.mem.eql(u8, c[0..8], c[8..16]));
}

test "openssl oracle: DES-EDE3-CBC, encrypt and decrypt" {
    try testing.expect(vectors.tdes_cbc.len >= 12);
    for (vectors.tdes_cbc) |v| try checkCbc(des.TripleDes, 24, v);
}

test "openssl oracle (legacy provider): DES-CBC, encrypt and decrypt" {
    try testing.expect(vectors.des_cbc.len >= 12);
    for (vectors.des_cbc) |v| try checkCbc(des.Des, 8, v);
}

test "decryptCbc: length not a multiple of 8 is refused and leaves the buffer alone" {
    const t = des.TripleDes.init(@splat(7));
    var buf: [17]u8 = @splat(0xaa);
    for ([_]usize{ 1, 7, 9, 15, 17 }) |n| {
        try testing.expectError(error.InvalidLength, des.decryptCbc(t, @splat(0), buf[0..n]));
    }
    for (buf) |b| try testing.expectEqual(@as(u8, 0xaa), b);
}

test "decryptCbc: empty buffer is fine; works through a pointer" {
    var t = des.TripleDes.init(@splat(7));
    var empty: [0]u8 = .{};
    try des.decryptCbc(t, @splat(0), &empty);
    var buf: [16]u8 = @splat(1);
    try des.decryptCbc(&t, @splat(0), &buf);
}

test "wipe zeroes every round key, of each of TripleDes's three keys too" {
    var key: [24]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast(i * 7 + 1);
    var t = des.TripleDes.init(key);
    t.wipe();
    for ([_]*const des.Des{ &t.k1, &t.k2, &t.k3 }) |d| for (d.subkeys) |sk| try std.testing.expectEqual(@as(u64, 0), sk);
    var d = des.Des.init(key[0..8].*);
    d.wipe();
    for (d.subkeys) |sk| try std.testing.expectEqual(@as(u64, 0), sk);
}

test "TripleDes.init2: k3 = k1, matches the three-key form and the openssl EDE2 relation" {
    var key16: [16]u8 = undefined;
    for (&key16, 0..) |*b, i| b.* = @intCast(i * 11 + 3);
    const t2 = des.TripleDes.init2(key16);
    const t3 = des.TripleDes.init(key16 ++ key16[0..8].*);
    var pt: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var a: [8]u8 = undefined;
    var b: [8]u8 = undefined;
    t2.encryptBlock(&a, &pt);
    t3.encryptBlock(&b, &pt);
    try testing.expectEqualSlices(u8, &b, &a);
    var back: [8]u8 = undefined;
    t2.decryptBlock(&back, &a);
    try testing.expectEqualSlices(u8, &pt, &back);
    // Independent composition from single DES: E(k1, D(k2, E(k1, x))).
    const d1 = des.Des.init(key16[0..8].*);
    const d2 = des.Des.init(key16[8..16].*);
    var t: [8]u8 = undefined;
    d1.encryptBlock(&t, &pt);
    d2.decryptBlock(&t, &t);
    d1.encryptBlock(&t, &t);
    try testing.expectEqualSlices(u8, &t, &a);
    // k1 = k2 degenerates to single DES under k1.
    const same = des.TripleDes.init2(key16[0..8].* ++ key16[0..8].*);
    same.encryptBlock(&a, &pt);
    d1.encryptBlock(&b, &pt);
    try testing.expectEqualSlices(u8, &b, &a);
}

const weak_hex = [_][]const u8{
    "0101010101010101", "FEFEFEFEFEFEFEFE", "E0E0E0E0F1F1F1F1", "1F1F1F1F0E0E0E0E",
};
const semi_hex = [_][2][]const u8{
    .{ "01FE01FE01FE01FE", "FE01FE01FE01FE01" }, .{ "1FE01FE00EF10EF1", "E01FE01FF10EF10E" },
    .{ "01E001E001F101F1", "E001E001F101F101" }, .{ "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E" },
    .{ "011F011F010E010E", "1F011F010E010E01" }, .{ "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1" },
};

test "isWeakKey: the 4 weak and 12 semi-weak keys, parity bits ignored; defined by behaviour" {
    var count: usize = 0;
    var prng = std.Random.DefaultPrng.init(0x3ea6);
    const r = prng.random();
    var pt: [8]u8 = .{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67 };
    for (weak_hex) |h| {
        const k = hex(8, h);
        try testing.expect(des.isWeakKey(k));
        // Behavioural definition: a weak key's encryption is an involution.
        const d = des.Des.init(k);
        var c: [8]u8 = undefined;
        var back: [8]u8 = undefined;
        d.encryptBlock(&c, &pt);
        d.encryptBlock(&back, &c);
        try testing.expectEqualSlices(u8, &pt, &back);
        count += 1;
    }
    for (semi_hex) |pair| {
        const ka = hex(8, pair[0]);
        const kb = hex(8, pair[1]);
        try testing.expect(des.isWeakKey(ka));
        try testing.expect(des.isWeakKey(kb));
        // A semi-weak pair: E_ka(E_kb(x)) = x.
        const da = des.Des.init(ka);
        const db = des.Des.init(kb);
        var c: [8]u8 = undefined;
        var back: [8]u8 = undefined;
        db.encryptBlock(&c, &pt);
        da.encryptBlock(&back, &c);
        try testing.expectEqualSlices(u8, &pt, &back);
        count += 2;
    }
    try testing.expectEqual(@as(usize, 16), count);
    // Parity bits do not matter: every parity pattern of a weak key still matches.
    for (0..64) |_| {
        var k = hex(8, weak_hex[r.uintLessThan(usize, 4)]);
        for (&k) |*b| b.* ^= r.int(u1);
        try testing.expect(des.isWeakKey(k));
    }
    // Random keys are almost never weak; one off-by-a-bit key is not.
    var k = hex(8, weak_hex[0]);
    k[3] ^= 0x02;
    try testing.expect(!des.isWeakKey(k));
    try testing.expect(!des.isWeakKey(hex(8, "133457799BBCDFF1")));
    try testing.expect(des.isWeakKeyInto(&hex(8, weak_hex[1])) and !des.isWeakKeyInto(&k)); // pointer twin agrees
    try testing.expect(des.isWeakKey(@splat(0x00))); // parity bits ignored: 00.. is the weak key 0101..01
    for (0..2000) |_| {
        var rk: [8]u8 = undefined;
        r.bytes(&rk);
        try testing.expect(!des.isWeakKey(rk));
    }
}

test "unpadPkcs7: valid padding of every length, and every way to be invalid" {
    var buf: [16]u8 = undefined;
    for (1..9) |n| {
        buf = @splat(0x41);
        for (buf[16 - n ..]) |*b| b.* = @intCast(n);
        try testing.expectEqual(16 - n, try des.unpadPkcs7(&buf));
    }
    // A full block of padding in a one-block buffer.
    try testing.expectEqual(@as(usize, 0), try des.unpadPkcs7(&@as([8]u8, @splat(8))));
    // Length: empty or not a multiple of 8.
    try testing.expectError(error.InvalidPadding, des.unpadPkcs7(&.{}));
    try testing.expectError(error.InvalidPadding, des.unpadPkcs7(buf[0..7]));
    try testing.expectError(error.InvalidPadding, des.unpadPkcs7(buf[0..9]));
    // Last byte 0 or above the block length.
    for ([_]u8{ 0, 9, 16, 255 }) |n| {
        buf = @splat(n);
        try testing.expectError(error.InvalidPadding, des.unpadPkcs7(&buf));
    }
    // A wrong byte anywhere inside the claimed pad.
    for (2..9) |n| for (0..n - 1) |i| {
        buf = @splat(0x41);
        for (buf[16 - n ..]) |*b| b.* = @intCast(n);
        buf[16 - n + i] ^= 0x10;
        try testing.expectError(error.InvalidPadding, des.unpadPkcs7(&buf));
    };
    // A byte just outside the pad is data, not padding.
    buf = @splat(3);
    try testing.expectEqual(@as(usize, 13), try des.unpadPkcs7(&buf));
}

test "decryptCbc then unpadPkcs7 recovers a padded message" {
    // Encrypt a PKCS#7-padded message block by block, decrypt in place, strip.
    const t = des.TripleDes.init(hex(24, "000102030405060708090A0B0C0D0E0F1011121314151617"));
    const iv = hex(8, "0102030405060708");
    var msg: [16]u8 = "hello, des pad".* ++ [_]u8{ 2, 2 };
    const orig = msg;
    var prev = iv;
    var i: usize = 0;
    while (i < 16) : (i += 8) {
        const blk: *[8]u8 = msg[i..][0..8];
        for (blk, prev) |*b, p| b.* ^= p;
        t.encryptBlock(blk, blk);
        prev = blk.*;
    }
    try des.decryptCbc(t, iv, &msg);
    try testing.expectEqualSlices(u8, &orig, &msg);
    const n = try des.unpadPkcs7(&msg);
    try testing.expectEqualStrings("hello, des pad", msg[0..n]);
}

test "init, initInto and init2Into agree" {
    var key: [24]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @truncate(i * 13 + 5);
    const t = des.TripleDes.init(key);
    var u: des.TripleDes = undefined;
    des.TripleDes.initInto(&u, &key);
    try testing.expectEqualSlices(u64, &t.k1.subkeys, &u.k1.subkeys);
    try testing.expectEqualSlices(u64, &t.k2.subkeys, &u.k2.subkeys);
    try testing.expectEqualSlices(u64, &t.k3.subkeys, &u.k3.subkeys);
    var v: des.TripleDes = undefined;
    des.TripleDes.init2Into(&v, key[0..16]);
    const w = des.TripleDes.init2(key[0..16].*);
    try testing.expectEqualSlices(u64, &w.k3.subkeys, &v.k1.subkeys);
    try testing.expectEqualSlices(u64, &w.k2.subkeys, &v.k2.subkeys);
    var d: des.Des = undefined;
    des.Des.initInto(&d, key[0..8]);
    try testing.expectEqualSlices(u64, &des.Des.init(key[0..8].*).subkeys, &d.subkeys);
}

// ---- stream modes: CFB-64, OFB-64, CTR ----

const Mode = enum { cfb, ofb, ctr };

/// One call of `mode` over `buf` in the given direction, split at every offset in `cuts` (ascending).
fn runMode(comptime mode: Mode, cipher: anytype, iv: [8]u8, buf: []u8, cuts: []const usize, decrypt: bool) void {
    var st = switch (mode) {
        .cfb => des.Cfb.init(iv),
        .ofb => des.Ofb.init(iv),
        .ctr => des.Ctr.init(iv),
    };
    defer st.wipe();
    var from: usize = 0;
    for (0..cuts.len + 1) |k| {
        const to = if (k < cuts.len) cuts[k] else buf.len;
        const piece = buf[from..to];
        switch (mode) {
            .cfb => if (decrypt) st.decrypt(cipher, piece) else st.encrypt(cipher, piece),
            .ofb, .ctr => st.xor(cipher, piece),
        }
        from = to;
    }
}

fn checkStream(comptime mode: Mode, comptime Cipher: type, comptime key_len: usize, v: vectors.Vector) !void {
    const cipher = Cipher.init(hex(key_len, v.key));
    const iv = hex(8, v.iv);
    var pt: [128]u8 = undefined;
    var ct: [128]u8 = undefined;
    const n = v.pt.len / 2;
    _ = try std.fmt.hexToBytes(pt[0..n], v.pt);
    _ = try std.fmt.hexToBytes(ct[0..n], v.ct);
    var buf = pt;
    runMode(mode, cipher, iv, buf[0..n], &.{}, false);
    try testing.expectEqualSlices(u8, ct[0..n], buf[0..n]);
    runMode(mode, &cipher, iv, buf[0..n], &.{}, true);
    try testing.expectEqualSlices(u8, pt[0..n], buf[0..n]);
    // Byte by byte (the worst split) gives the same bytes.
    var one = pt;
    var cuts: [128]usize = undefined;
    for (cuts[0..n], 0..) |*c, k| c.* = k;
    runMode(mode, cipher, iv, one[0..n], cuts[0..n], false);
    try testing.expectEqualSlices(u8, ct[0..n], one[0..n]);
}

test "openssl oracle: DES-EDE3-CFB, DES-EDE3-OFB, DES-CFB, DES-OFB (odd lengths too), both directions" {
    try testing.expect(vectors.tdes_cfb.len >= 12 and vectors.tdes_ofb.len >= 12);
    for (vectors.tdes_cfb) |v| try checkStream(.cfb, des.TripleDes, 24, v);
    for (vectors.tdes_ofb) |v| try checkStream(.ofb, des.TripleDes, 24, v);
    for (vectors.des_cfb) |v| try checkStream(.cfb, des.Des, 8, v);
    for (vectors.des_ofb) |v| try checkStream(.ofb, des.Des, 8, v);
}

test "CTR (RFC 4344 3des-ctr counter): OpenSSL ECB of the counter blocks, including the 2^64 wrap" {
    try testing.expect(vectors.tdes_ctr.len >= 12);
    var wraps: usize = 0;
    for (vectors.tdes_ctr) |v| {
        try checkStream(.ctr, des.TripleDes, 24, v);
        if (std.mem.eql(u8, v.iv, "fffffffffffffffe") and v.pt.len > 16) wraps += 1;
    }
    try testing.expect(wraps >= 4); // vectors whose counter passes ffffffffffffffff -> 0
}

test "CTR: counter increments big-endian across byte and word boundaries; keystream is E(counter)" {
    const t = des.TripleDes.init(@splat(0x5a));
    const starts = [_][8]u8{
        hex(8, "00000000000000ff"), hex(8, "000000000000ffff"), hex(8, "00000000ffffffff"),
        hex(8, "ffffffffffffffff"), hex(8, "0102030405060708"),
    };
    for (starts) |iv| {
        var buf: [24]u8 = @splat(0); // zero plaintext -> output is the keystream
        runMode(.ctr, t, iv, &buf, &.{}, false);
        var c = std.mem.readInt(u64, &iv, .big);
        for (0..3) |blk| {
            var cb: [8]u8 = undefined;
            std.mem.writeInt(u64, &cb, c, .big);
            var want: [8]u8 = undefined;
            t.encryptBlock(&want, &cb);
            try testing.expectEqualSlices(u8, &want, buf[blk * 8 ..][0..8]);
            c +%= 1;
        }
    }
}

test "stream modes: every split of a short message (all 1- and 2-cut positions) equals one call, both directions, state agrees" {
    var prng = std.Random.DefaultPrng.init(0xDE5C7F);
    const rnd = prng.random();
    var key: [24]u8 = undefined;
    rnd.bytes(&key);
    const t = des.TripleDes.init(key);
    var iv: [8]u8 = undefined;
    rnd.bytes(&iv);
    var pt: [21]u8 = undefined;
    rnd.bytes(&pt);
    inline for (.{ Mode.cfb, Mode.ofb, Mode.ctr }) |mode| {
        var n: usize = 0;
        while (n <= pt.len) : (n += 1) {
            var whole = pt;
            runMode(mode, t, iv, whole[0..n], &.{}, false);
            var a: usize = 0;
            while (a <= n) : (a += 1) {
                var b: usize = a;
                while (b <= n) : (b += 1) {
                    var enc = pt;
                    runMode(mode, t, iv, enc[0..n], &.{ a, b }, false);
                    try testing.expectEqualSlices(u8, whole[0..n], enc[0..n]);
                    var dec = whole;
                    runMode(mode, t, iv, dec[0..n], &.{ a, b }, true);
                    try testing.expectEqualSlices(u8, pt[0..n], dec[0..n]);
                }
            }
        }
    }
}

test "stream modes: empty buffer is a no-op; wipe zeroes the secret state; pointer cipher" {
    var t = des.TripleDes.init(@splat(0x33));
    var cfb = des.Cfb.init(@splat(1));
    var ofb = des.Ofb.init(@splat(1));
    var ctr = des.Ctr.init(@splat(1));
    cfb.encrypt(&t, &.{});
    ofb.xor(&t, &.{});
    ctr.xor(&t, &.{});
    try testing.expectEqual(@as(u8, 8), cfb.pos);
    try testing.expectEqualSlices(u8, &@as([8]u8, @splat(1)), &ctr.ctr);
    var buf: [11]u8 = @splat(7);
    cfb.encrypt(&t, &buf);
    ofb.xor(&t, &buf);
    ctr.xor(&t, &buf);
    try testing.expect(cfb.pos != 8 and !std.mem.allEqual(u8, &cfb.ks, 0));
    try testing.expect(!std.mem.allEqual(u8, &ofb.reg, 0) and !std.mem.allEqual(u8, &ctr.ks, 0));
    cfb.wipe();
    ofb.wipe();
    ctr.wipe();
    try testing.expect(std.mem.allEqual(u8, &cfb.reg, 0) and std.mem.allEqual(u8, &cfb.ks, 0));
    try testing.expect(std.mem.allEqual(u8, &ofb.reg, 0) and std.mem.allEqual(u8, &ctr.ks, 0));
    // After a wipe the next byte starts a fresh keystream block (no leftover position).
    try testing.expectEqual(@as(u8, 8), cfb.pos);
    try testing.expectEqual(@as(u8, 8), ofb.pos);
    try testing.expectEqual(@as(u8, 8), ctr.pos);
}

test "CFB and OFB: first block is E(IV) xor plaintext; CFB feeds ciphertext back, OFB does not" {
    const t = des.TripleDes.init(@splat(0x11));
    const iv = hex(8, "0011223344556677");
    var e: [8]u8 = undefined;
    t.encryptBlock(&e, &iv);
    var c: [16]u8 = @splat(0);
    runMode(.cfb, t, iv, &c, &.{}, false);
    try testing.expectEqualSlices(u8, &e, c[0..8]);
    var e2: [8]u8 = undefined;
    t.encryptBlock(&e2, c[0..8]); // CFB: next keystream block = E(previous ciphertext)
    try testing.expectEqualSlices(u8, &e2, c[8..16]);
    var o: [16]u8 = @splat(0);
    runMode(.ofb, t, iv, &o, &.{}, false);
    var e3: [8]u8 = undefined;
    t.encryptBlock(&e3, &e); // OFB: E(E(IV))
    try testing.expectEqualSlices(u8, &e3, o[8..16]);
}
