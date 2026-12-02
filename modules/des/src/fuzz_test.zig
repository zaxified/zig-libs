// SPDX-License-Identifier: MIT

//! The deterministic fuzz harness (testkit's driver): random keys, blocks and
//! CBC buffers, every API path judged against an independent loop in this file
//! and against each other.
//!
//! Driver: `DES_FUZZ=<runs>[,<first seed>]` (`_ONLY`, `_MS`, `_SEEDFILE`,
//! `_INPUT` as documented in testkit's `fuzz_driver.zig`). Harness name:
//! `des-cipher`. Without the variable the driver test skips; the in-suite
//! reach test below runs 300 seeds every time.
//!
//! Per input it checks, for one 24-byte key and 0..8 blocks:
//!   * `Des` and `TripleDes`: `decrypt(encrypt(x)) == x` and
//!     `encrypt(decrypt(x)) == x`; `out == in` aliasing gives the same bytes;
//!   * `TripleDes(k, k, k)` == `Des(k)` (EDE collapses to single DES);
//!   * the parity bit of every key byte is ignored; complementing key and
//!     plaintext complements the ciphertext (the DES complementation property);
//!   * `decryptCbc` (cipher passed by value and by pointer, in place) equals a
//!     block-by-block CBC built from `decryptBlock` over a separate output
//!     buffer, and `encryptBlock`-based CBC encryption round-trips through it;
//!   * a length that is not a multiple of 8 returns `error.InvalidLength` and
//!     leaves the buffer byte for byte untouched.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const root = @import("root.zig");

const Label = enum { des_roundtrip, tdes_roundtrip, collapse, parity, complement, cbc_des, cbc_tdes, cbc_empty, cbc_bad_len };
var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const max_blocks = 8;

/// Independent CBC decryption: separate output buffer, plaintext_i =
/// D(c_i) ^ c_{i-1}, never touching the input.
fn refCbcDecrypt(cipher: anytype, iv: [8]u8, ct: []const u8, out: []u8) void {
    std.debug.assert(ct.len == out.len and ct.len % 8 == 0);
    var j: usize = 0;
    while (j < ct.len / 8) : (j += 1) {
        var d: [8]u8 = undefined;
        cipher.decryptBlock(&d, ct[j * 8 ..][0..8]);
        const chain: [8]u8 = if (j == 0) iv else ct[(j - 1) * 8 ..][0..8].*;
        for (&d, chain) |*b, c| b.* ^= c;
        out[j * 8 ..][0..8].* = d;
    }
}

/// CBC encryption built from `encryptBlock` (the module has none).
fn refCbcEncrypt(cipher: anytype, iv: [8]u8, pt: []const u8, out: []u8) void {
    var prev = iv;
    var j: usize = 0;
    while (j < pt.len / 8) : (j += 1) {
        var x: [8]u8 = pt[j * 8 ..][0..8].*;
        for (&x, prev) |*b, c| b.* ^= c;
        cipher.encryptBlock(out[j * 8 ..][0..8], &x);
        prev = out[j * 8 ..][0..8].*;
    }
}

fn roundtrip(cipher: anytype, blk: [8]u8) !void {
    var c: [8]u8 = undefined;
    var p: [8]u8 = undefined;
    cipher.encryptBlock(&c, &blk);
    cipher.decryptBlock(&p, &c);
    try testing.expectEqualSlices(u8, &blk, &p);
    cipher.decryptBlock(&c, &blk);
    cipher.encryptBlock(&p, &c);
    try testing.expectEqualSlices(u8, &blk, &p);
    // out == in aliasing.
    var a = blk;
    cipher.encryptBlock(&a, &a);
    cipher.encryptBlock(&c, &blk);
    try testing.expectEqualSlices(u8, &c, &a);
    a = blk;
    cipher.decryptBlock(&a, &a);
    cipher.decryptBlock(&c, &blk);
    try testing.expectEqualSlices(u8, &c, &a);
}

fn harness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [24 + 8 + 2 + 8 * max_blocks]u8 = undefined;
    const got = src.slice(&buf);
    // A short input is zero-padded rather than refused, so every input runs.
    var in: [buf.len]u8 = @splat(0);
    @memcpy(in[0..got], buf[0..got]);
    const key: [24]u8 = in[0..24].*;
    const iv: [8]u8 = in[24..32].*;
    const nblocks: usize = @as(usize, in[32]) % (max_blocks + 1);
    const tail: usize = if (in[33] & 1 != 0) 1 + @as(usize, in[33] >> 1) % 7 else 0;
    const data = in[34..][0 .. 8 * max_blocks];

    const d = root.Des.init(key[0..8].*);
    const t = root.TripleDes.init(key);
    const t3 = root.TripleDes.init(key[0..8].* ++ key[0..8].* ++ key[0..8].*);

    // Single block laws.
    const blk: [8]u8 = data[0..8].*;
    try roundtrip(d, blk);
    mark(.des_roundtrip);
    try roundtrip(t, blk);
    mark(.tdes_roundtrip);

    var a: [8]u8 = undefined;
    var b: [8]u8 = undefined;
    t3.encryptBlock(&a, &blk);
    d.encryptBlock(&b, &blk);
    try testing.expectEqualSlices(u8, &b, &a);
    t3.decryptBlock(&a, &blk);
    d.decryptBlock(&b, &blk);
    try testing.expectEqualSlices(u8, &b, &a);
    mark(.collapse);

    // Parity bits (low bit of each key byte) are ignored.
    var pkey = key;
    for (&pkey, 0..) |*k, i| k.* ^= @as(u8, @intFromBool(in[33] >> 1 & (@as(u8, 1) << @intCast(i % 8)) != 0));
    const tp = root.TripleDes.init(pkey);
    t.encryptBlock(&a, &blk);
    tp.encryptBlock(&b, &blk);
    try testing.expectEqualSlices(u8, &a, &b);
    mark(.parity);

    // Complementation: DES(~k, ~p) == ~DES(k, p).
    var nk = key[0..8].*;
    for (&nk) |*k| k.* = ~k.*;
    var np = blk;
    for (&np) |*x| x.* = ~x.*;
    const dn = root.Des.init(nk);
    d.encryptBlock(&a, &blk);
    dn.encryptBlock(&b, &np);
    for (&a) |*x| x.* = ~x.*;
    try testing.expectEqualSlices(u8, &a, &b);
    mark(.complement);

    // CBC over 0..8 blocks, both ciphers, by value and by pointer.
    const len = nblocks * 8;
    var ct: [8 * max_blocks]u8 = undefined;
    var want: [8 * max_blocks]u8 = undefined;
    var work: [8 * max_blocks]u8 = undefined;
    inline for (.{ .des, .tdes }) |which| {
        const c = if (which == .des) d else t;
        // Arbitrary ciphertext: in place == independent loop over a copy.
        refCbcDecrypt(c, iv, data[0..len], want[0..len]);
        @memcpy(work[0..len], data[0..len]);
        try root.decryptCbc(c, iv, work[0..len]);
        try testing.expectEqualSlices(u8, want[0..len], work[0..len]);
        @memcpy(work[0..len], data[0..len]);
        try root.decryptCbc(&c, iv, work[0..len]);
        try testing.expectEqualSlices(u8, want[0..len], work[0..len]);
        // Encrypt with the reference, decrypt with the module: identity.
        refCbcEncrypt(c, iv, data[0..len], ct[0..len]);
        @memcpy(work[0..len], ct[0..len]);
        try root.decryptCbc(c, iv, work[0..len]);
        try testing.expectEqualSlices(u8, data[0..len], work[0..len]);
        mark(if (which == .des) .cbc_des else .cbc_tdes);
    }
    if (nblocks == 0) mark(.cbc_empty);

    // Bad length: error and the buffer is untouched.
    if (tail != 0) {
        const bl = if (len + tail > 8 * max_blocks) 8 * max_blocks - tail else len + tail;
        @memcpy(work[0..bl], data[0..bl]);
        const before = work;
        try testing.expectError(error.InvalidLength, root.decryptCbc(t, iv, work[0..bl]));
        try testing.expectEqualSlices(u8, &before, &work);
        try testing.expectError(error.InvalidLength, root.decryptCbc(&d, iv, work[0..bl]));
        try testing.expectEqualSlices(u8, &before, &work);
        mark(.cbc_bad_len);
    }
}

test "fuzz driver: DES_FUZZ (cipher)" {
    try fuzz_driver.run(harness, .{ .prefix = "DES_FUZZ", .name = "des-cipher" });
}

test "fuzz harness: 300 seeds reach every check" {
    counts = @splat(0);
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("des-cipher seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: des-cipher label {t} never hit\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

test "fuzz: coverage-guided (std.testing.fuzz) over the same harness" {
    try testing.fuzz({}, struct {
        fn f(_: void, s: *testing.Smith) !void {
            return harness(testing.Smith, s, testing.allocator);
        }
    }.f, .{});
}
