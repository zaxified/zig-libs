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
