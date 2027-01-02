// SPDX-License-Identifier: MIT

//! No-panic sweep (wave GP) regression tests.

const std = @import("std");
const root = @import("root.zig");

test "counterWouldWrap / counterWouldWrap64 are total on huge lengths (sweep CP-1)" {
    const top = std.math.maxInt(u64);
    if (@bitSizeOf(usize) != 64) return error.SkipZigTest; // no such length
    // `len + 63` overflowed here (panic in safe builds, wrap -> "fits" in ReleaseFast).
    try std.testing.expect(root.counterWouldWrap(top, 0));
    try std.testing.expect(root.counterWouldWrap(top - 62, 0));
    try std.testing.expect(!root.counterWouldWrap64(top, 0)); // 2^58 blocks fit a 64-bit counter
    try std.testing.expect(root.counterWouldWrap64(top, std.math.maxInt(u64)));
    // boundaries unchanged
    try std.testing.expect(!root.counterWouldWrap(0, std.math.maxInt(u32)));
    try std.testing.expect(!root.counterWouldWrap(64, std.math.maxInt(u32)));
    try std.testing.expect(root.counterWouldWrap(65, std.math.maxInt(u32)));
    try std.testing.expect(!root.counterWouldWrap(64 * (1 << 32), 0));
    try std.testing.expect(root.counterWouldWrap(64 * (1 << 32) + 1, 0));
}

test "decrypt refuses a ciphertext beyond the block counter before the MAC (sweep REV-CP-1)" {
    if (@bitSizeOf(usize) != 64) return error.SkipZigTest; // no such length
    const refuse = root.test_hooks.refuse;
    var m: [16]u8 = @splat(0xaa);
    // 64 * (2^32 - 1) bytes is the last length from counter 1; one more wraps.
    try std.testing.expect(!refuse(&m, 64 * ((1 << 32) - 1)));
    try std.testing.expectEqual(@as(u8, 0xaa), m[0]);
    try std.testing.expect(refuse(&m, 64 * ((1 << 32) - 1) + 1));
    for (m) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expect(refuse(&m, std.math.maxInt(usize)));
}

test "decryptBody calls refuseTooLong before the MAC: a valid tag is still refused, m zeroed (survivor triage 2026-12-04)" {
    const A = root.ChaCha20Poly1305;
    const key: [32]u8 = @splat(7);
    const nonce: [12]u8 = @splat(9);
    var pt: [600]u8 = undefined;
    for (&pt, 0..) |*b, i| b.* = @intCast((i * 13 + 1) & 0xff);
    var c: [600]u8 = undefined;
    var tag: [16]u8 = undefined;
    A.encrypt(&c, &tag, &pt, "ad", nonce, key); // 600 + 2 > 192: the wide path
    var m: [600]u8 = @splat(0xaa);
    try A.decrypt(&m, &c, tag, "ad", nonce, key);
    try std.testing.expectEqualSlices(u8, &pt, &m);
    root.test_hooks.force_refuse = true;
    defer root.test_hooks.force_refuse = false;
    m = @splat(0xaa);
    try std.testing.expectError(error.AuthenticationFailed, A.decrypt(&m, &c, tag, "ad", nonce, key));
    for (m) |b| try std.testing.expectEqual(@as(u8, 0), b);

    // The refusal is written twice since 2026-12-30: where the entry point calls the
    // x/crypto engine itself (the call above, in a build that has the engine) and in
    // the body. The body's: the same message with the engine off, and under
    // XChaCha20-Poly1305, which reaches every engine through the body.
    root.force_no_xcrypto = true;
    defer root.force_no_xcrypto = false;
    m = @splat(0xaa);
    try std.testing.expectError(error.AuthenticationFailed, A.decrypt(&m, &c, tag, "ad", nonce, key));
    for (m) |b| try std.testing.expectEqual(@as(u8, 0), b);
    root.force_no_xcrypto = false;

    const X = root.XChaCha20Poly1305;
    const xnonce: [24]u8 = @splat(5);
    root.test_hooks.force_refuse = false;
    X.encrypt(&c, &tag, &pt, "ad", xnonce, key);
    m = @splat(0xaa);
    try X.decrypt(&m, &c, tag, "ad", xnonce, key);
    try std.testing.expectEqualSlices(u8, &pt, &m);
    root.test_hooks.force_refuse = true;
    const calls = root.test_hooks.xcrypto_calls;
    m = @splat(0xaa);
    try std.testing.expectError(error.AuthenticationFailed, X.decrypt(&m, &c, tag, "ad", xnonce, key));
    for (m) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expectEqual(calls, root.test_hooks.xcrypto_calls); // refused before any engine ran
}

test "AEAD overlap: in place, m before c (decrypt) and c before m (encrypt) match the disjoint result (sweep REV-CP-2)" {
    const A = root.ChaCha20Poly1305;
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast(i * 7 + 1);
    for (&nonce, 0..) |*b, i| b.* = @intCast(i + 3);
    var ad: [40]u8 = undefined;
    for (&ad, 0..) |*b, i| b.* = @intCast(i * 3);
    const lens = [_]usize{ 100, 129, 300, 600, 1100 }; // + 40 AD > 128: wide path
    for (lens) |n| {
        var pt: [1100]u8 = undefined;
        for (pt[0..n], 0..) |*b, i| b.* = @intCast((i * 31 + 5) & 0xff);
        var ref_c: [1100]u8 = undefined;
        var ref_tag: [16]u8 = undefined;
        A.encrypt(ref_c[0..n], &ref_tag, pt[0..n], &ad, nonce, key);
        for ([_]usize{ 0, 1, 7, 63, 64, 65, 200, n - 1, n, n + 1 }) |d| {
            // decrypt with m = c - d inside one buffer
            var buf: [1100 + 1101 + 1]u8 = undefined;
            @memcpy(buf[d..][0..n], ref_c[0..n]);
            const c: []const u8 = buf[d..][0..n];
            const m: []u8 = buf[0..n];
            try A.decrypt(m, c, ref_tag, &ad, nonce, key);
            try std.testing.expectEqualSlices(u8, pt[0..n], buf[0..n]);
            // encrypt with c = m - d inside one buffer
            @memcpy(buf[d..][0..n], pt[0..n]);
            var tag: [16]u8 = undefined;
            A.encrypt(buf[0..n], &tag, buf[d..][0..n], &ad, nonce, key);
            try std.testing.expectEqualSlices(u8, ref_c[0..n], buf[0..n]);
            try std.testing.expectEqualSlices(u8, &ref_tag, &tag);
        }
    }
}

test "caller-bug panics fire in every mode: length mismatch and counter wrap (child process)" {
    // Both are `@panic`, in every build mode. A panic cannot be caught in-process,
    // so the test re-runs this test binary with the case in the environment; the
    // child takes the first branch and must die with the panic message. Mutation
    // 2026-11-20: dropping any of the five checks survived.
    if (std.testing.environ.getPosix("CHACHAPOLY_PANIC_CHILD")) |case| {
        const key: [32]u8 = @splat(1);
        const nonce: [12]u8 = @splat(2);
        const tag_in: [16]u8 = @splat(3);
        var tag: [16]u8 = undefined;
        var a: [128]u8 = @splat(0);
        var b: [128]u8 = @splat(0);
        switch (case[0]) {
            '1' => root.ChaCha20.xor(a[0..10], b[0..11], 1, key, nonce),
            '2' => root.ChaCha20.xor(a[0..128], b[0..128], 0xffff_ffff, key, nonce),
            '3' => root.ChaCha20.stream(a[0..128], 0xffff_ffff, key, nonce),
            '4' => root.ChaCha20Poly1305.encrypt(a[0..10], &tag, b[0..11], "", nonce, key),
            '5' => root.ChaCha20Poly1305.decrypt(a[0..10], b[0..11], tag_in, "", nonce, key) catch {},
            else => unreachable,
        }
        return; // reached only when the guard is gone: the child exits 0
    }
    const gpa = std.testing.allocator;
    const exe = try std.process.executablePathAlloc(std.testing.io, gpa);
    defer gpa.free(exe);
    const cases = [_]struct { id: []const u8, msg: []const u8 }{
        .{ .id = "1", .msg = "output length differs from input length" },
        .{ .id = "2", .msg = "the ChaCha block counter would wrap" },
        .{ .id = "3", .msg = "the ChaCha block counter would wrap" },
        .{ .id = "4", .msg = "output length differs from input length" },
        .{ .id = "5", .msg = "output length differs from input length" },
    };
    for (cases) |cs| {
        var env = try std.testing.environ.createMap(gpa);
        defer env.deinit();
        try env.put("CHACHAPOLY_PANIC_CHILD", cs.id);
        const res = try std.process.run(gpa, std.testing.io, .{ .argv = &.{exe}, .environ_map = &env });
        defer gpa.free(res.stdout);
        defer gpa.free(res.stderr);
        errdefer std.debug.print("child case {s}: {any}\n{s}\n", .{ cs.id, res.term, res.stderr });
        try std.testing.expect(!(res.term == .exited and res.term.exited == 0));
        try std.testing.expect(std.mem.find(u8, res.stderr, cs.msg) != null);
    }
}
