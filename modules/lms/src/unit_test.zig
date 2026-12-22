// SPDX-License-Identifier: MIT
//! Round trips, the stateful discipline, structural rejections and the
//! tree-cache differential. RFC vectors are in `kat_test.zig`.

/// SHA-256, n = 32: the RFC 8554 sets these tests use.
const h32: core.HashFn = .{ .hash = .sha256, .len = 32 };
const std = @import("std");
const builtin = @import("builtin");
const lms = @import("root.zig");
const core = @import("core.zig");

const gpa = std.testing.allocator;
const Level = lms.Level;

fn seedOf(b: u8) [32]u8 {
    return @splat(b);
}

fn idOf(b: u8) [16]u8 {
    return @splat(b);
}

test "coef: the RFC's worked examples (S = 0x1234)" {
    const s = [_]u8{ 0x12, 0x34 };
    try std.testing.expectEqual(@as(u8, 0), core.coef(&s, 7, 1));
    try std.testing.expectEqual(@as(u8, 1), core.coef(&s, 0, 4));
    try std.testing.expectEqual(@as(u8, 2), core.coef(&s, 1, 4));
    try std.testing.expectEqual(@as(u8, 3), core.coef(&s, 2, 4));
    try std.testing.expectEqual(@as(u8, 4), core.coef(&s, 3, 4));
    try std.testing.expectEqual(@as(u8, 0x12), core.coef(&s, 0, 8));
    try std.testing.expectEqual(@as(u8, 0x34), core.coef(&s, 1, 8));
    try std.testing.expectEqual(@as(u8, 0), core.coef(&s, 0, 2)); // 00 01 00 10
    try std.testing.expectEqual(@as(u8, 1), core.coef(&s, 1, 2));
    try std.testing.expectEqual(@as(u8, 2), core.coef(&s, 3, 2));
}

test "Cksm: extreme message hashes" {
    // Q = 0: every digit contributes its maximum, sum = (n*8/w) * (2^w - 1) = 256*...
    const zero: [32]u8 = @splat(0);
    const ones: [32]u8 = @splat(0xff);
    for ([_]lms.OtsParamSet{ .sha256_n32_w1, .sha256_n32_w2, .sha256_n32_w4, .sha256_n32_w8 }) |o| {
        const z = core.withChecksum(o, &zero);
        // sum = 256 bits in total for w-bit digits: 256/w digits * (2^w - 1)
        const sum: u32 = (256 / @as(u32, o.w())) * ((@as(u32, 1) << o.w()) - 1);
        try std.testing.expectEqual(@as(u16, @intCast(sum << o.ls())), std.mem.readInt(u16, z[32..34], .big));
        const f = core.withChecksum(o, &ones);
        try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, f[32..34], .big));
    }
}

fn qOf(sig: []const u8) u32 {
    return std.mem.readInt(u32, sig[0..4], .big);
}

test "LMS round trip for every LM-OTS w at H5, index strictly increasing" {
    for ([_]lms.OtsParamSet{ .sha256_n32_w1, .sha256_n32_w2, .sha256_n32_w4, .sha256_n32_w8 }) |o| {
        var sk: lms.LmsSecretKey = undefined;
        try lms.LmsSecretKey.init(&sk, gpa, .sha256_m32_h5, o, idOf(7), &seedOf(9));
        defer sk.deinit();
        var pk_bytes_buf: [@TypeOf(sk.publicKey()).max_encoded_len]u8 = undefined;
        const pk_bytes = sk.publicKey().encode(&pk_bytes_buf);
        var buf: [lms.max_lms_signature_length]u8 = undefined;
        var last: ?u32 = null;
        for ([_][]const u8{ "first", "second", "" }) |msg| {
            const sig = try sk.sign(msg, &buf);
            try std.testing.expectEqual(lms.lmsSignatureLength(.sha256_m32_h5, o), sig.len);
            const q = qOf(sig);
            if (last) |l| try std.testing.expect(q > l);
            last = q;
            try std.testing.expectEqual(q + 1, sk.q); // advanced past the leaf just used
            try std.testing.expect(lms.lmsVerify(pk_bytes, msg, sig));
            try std.testing.expect(!lms.lmsVerify(pk_bytes, "other", sig));
            // A wrong-length signature never verifies.
            try std.testing.expect(!lms.lmsVerify(pk_bytes, msg, sig[0 .. sig.len - 1]));
        }
        try std.testing.expectEqual(@as(u32, 3), sk.q);
    }
}

test "LMS round trip at H10 (w2), and an unrelated key rejects" {
    var sk: lms.LmsSecretKey = undefined;
    try lms.LmsSecretKey.init(&sk, gpa, .sha256_m32_h10, .sha256_n32_w2, idOf(1), &seedOf(2));
    defer sk.deinit();
    var other: lms.LmsSecretKey = undefined;
    try lms.LmsSecretKey.init(&other, gpa, .sha256_m32_h5, .sha256_n32_w2, idOf(1), &seedOf(2));
    defer other.deinit();
    var buf: [lms.max_lms_signature_length]u8 = undefined;
    const sig = try sk.sign("h10", &buf);
    try std.testing.expect(sk.publicKey().verify("h10", sig));
    try std.testing.expect(!other.publicKey().verify("h10", sig));
}

test "LMS: exhausted key returns KeyExhausted and never signs again" {
    var sk: lms.LmsSecretKey = undefined;
    try lms.LmsSecretKey.init(&sk, gpa, .sha256_m32_h5, .sha256_n32_w1, idOf(3), &seedOf(4));
    defer sk.deinit();
    var buf: [lms.max_lms_signature_length]u8 = undefined;
    var last: i64 = -1;
    for (0..32) |_| {
        const sig = try sk.sign("m", &buf);
        try std.testing.expect(qOf(sig) > last);
        last = qOf(sig);
    }
    try std.testing.expectEqual(@as(i64, 31), last);
    try std.testing.expectError(error.KeyExhausted, sk.sign("m", &buf));
    try std.testing.expectEqual(@as(u32, 32), sk.q);
}

test "LMS: OutputTooSmall consumes no leaf" {
    var sk: lms.LmsSecretKey = undefined;
    try lms.LmsSecretKey.init(&sk, gpa, .sha256_m32_h5, .sha256_n32_w8, idOf(3), &seedOf(4));
    defer sk.deinit();
    var small: [100]u8 = undefined;
    try std.testing.expectError(error.OutputTooSmall, sk.sign("m", &small));
    try std.testing.expectEqual(@as(u32, 0), sk.q);
}

test "Tree.sign refuses a leaf past 2^h and a short buffer, writes nothing, accepts a longer one" {
    var t: lms.Tree = undefined;
    try lms.Tree.init(&t, gpa, .sha256_m32_h5, .sha256_n32_w8, idOf(7), &seedOf(8));
    defer t.deinit();
    const len = lms.lmsSignatureLength(.sha256_m32_h5, .sha256_n32_w8);
    var buf: [lms.max_lms_signature_length]u8 = @splat(0xa5);
    try std.testing.expectError(error.LeafOutOfRange, t.sign(32, "m", buf[0..len]));
    try std.testing.expectError(error.LeafOutOfRange, t.sign(std.math.maxInt(u32), "m", buf[0..len]));
    try std.testing.expectError(error.OutputTooSmall, t.sign(31, "m", buf[0 .. len - 1]));
    const rnd: [32]u8 = @splat(3);
    try std.testing.expectError(error.LeafOutOfRange, t.signWithRandomizer(32, "m", &rnd, buf[0..len]));
    try std.testing.expectError(error.OutputTooSmall, t.signWithRandomizer(0, "m", &rnd, buf[0 .. len - 1]));
    for (buf) |b| try std.testing.expectEqual(@as(u8, 0xa5), b);
    // The last leaf, into a longer buffer: the returned slice is exactly the signature.
    const sig = try t.sign(31, "m", &buf);
    try std.testing.expectEqual(len, sig.len);
    var enc_1: [@TypeOf(t.publicKey()).max_encoded_len]u8 = undefined;
    try std.testing.expect(lms.lmsVerify(t.publicKey().encode(&enc_1), "m", sig));
    try std.testing.expectEqual(@as(u8, 0xa5), buf[len]);
}

test "tree cache height changes cost, never the signature" {
    var full: lms.Tree = undefined;
    try lms.Tree.initCached(&full, gpa, .sha256_m32_h5, .sha256_n32_w1, idOf(5), &seedOf(6), 0);
    defer full.deinit();
    const len = lms.lmsSignatureLength(.sha256_m32_h5, .sha256_n32_w1);
    var a: [lms.max_lms_signature_length]u8 = undefined;
    var b: [lms.max_lms_signature_length]u8 = undefined;
    for ([_]u5{ 2, 3, 5 }) |c| {
        var t: lms.Tree = undefined;
        try lms.Tree.initCached(&t, gpa, .sha256_m32_h5, .sha256_n32_w1, idOf(5), &seedOf(6), c);
        defer t.deinit();
        try std.testing.expectEqualSlices(u8, &full.root(), &t.root());
        try std.testing.expectEqual((@as(usize, 1) << (5 - c + 1)) - 1, t.nodes.len);
        for ([_]u32{ 0, 1, 6, 17, 31 }) |q| {
            _ = try full.sign(q, "msg", a[0..len]);
            _ = try t.sign(q, "msg", b[0..len]);
            try std.testing.expectEqualSlices(u8, a[0..len], b[0..len]);
        }
    }
}

/// T[r] straight from §5.3's recursive definition, independent of `Tree`'s
/// stack traversal and node cache.
fn recursiveNode(o: lms.OtsParamSet, h: u5, id: *const [16]u8, seed: *const [32]u8, r: u32) [32]u8 {
    const leaves = @as(u32, 1) << h;
    if (r >= leaves) {
        const k = core.otsPublicKeyHash(o, id, r - leaves, seed);
        return core.leafHash(o.hashFn(), id, r, &k);
    }
    const l = recursiveNode(o, h, id, seed, 2 * r);
    const rr = recursiveNode(o, h, id, seed, 2 * r + 1);
    return core.intrHash(o.hashFn(), id, r, &l, &rr);
}

test "tree root equals the recursive definition of T[1] (§5.3)" {
    var t: lms.Tree = undefined;
    try lms.Tree.init(&t, gpa, .sha256_m32_h5, .sha256_n32_w1, idOf(0x42), &seedOf(0x24));
    defer t.deinit();
    const want = recursiveNode(.sha256_n32_w1, 5, &t.id, &t.seed, 1);
    try std.testing.expectEqualSlices(u8, &want, &t.root());
    // Every cached node, not only the root.
    for (1..t.nodes.len + 1) |r| {
        const w = recursiveNode(.sha256_n32_w1, 5, &t.id, &t.seed, @intCast(r));
        try std.testing.expectEqualSlices(u8, &w, &t.nodes[r - 1]);
    }
}

fn levelsOf(comptime spec: []const struct { lms.ParamSet, lms.OtsParamSet }) [spec.len]Level {
    var out: [spec.len]Level = undefined;
    inline for (spec, 0..) |s, i| out[i] = .{ .lms = s[0], .ots = s[1] };
    return out;
}

test "HSS round trip for L = 1 .. 8 (H5, w1 at every level)" {
    inline for (1..9) |count| {
        const levels = @as([count]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
        var sk: lms.SecretKey = undefined;
        try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(count), idOf(count), null);
        defer sk.deinit();
        var pk_bytes_buf: [@TypeOf(sk.publicKey()).max_encoded_len]u8 = undefined;
        const pk_bytes = sk.publicKey().encode(&pk_bytes_buf);
        try std.testing.expectEqual(@as(u32, count), std.mem.readInt(u32, pk_bytes[0..4], .big));
        try std.testing.expectEqual(lms.hssSignatureLength(&levels), sk.signatureLength());
        const buf = try gpa.alloc(u8, sk.signatureLength());
        defer gpa.free(buf);
        for ([_][]const u8{ "alpha", "beta", "gamma" }) |msg| {
            const sig = try sk.sign(msg, buf);
            try std.testing.expectEqual(std.mem.readInt(u32, sig[0..4], .big), count - 1);
            try std.testing.expect(lms.hssVerify(pk_bytes, msg, sig));
            try std.testing.expect(!lms.hssVerify(pk_bytes, "delta", sig));
        }
    }
}

test "HSS with mixed parameter sets per level, H10 and H5, w1/w2/w4" {
    const levels = levelsOf(&.{
        .{ .sha256_m32_h5, .sha256_n32_w2 },
        .{ .sha256_m32_h10, .sha256_n32_w1 },
        .{ .sha256_m32_h5, .sha256_n32_w4 },
    });
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(11), idOf(12), null);
    defer sk.deinit();
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    const sig = try sk.sign("mixed", buf);
    try std.testing.expect(sk.publicKey().verify("mixed", sig));
    var enc_2: [@TypeOf(sk.publicKey()).max_encoded_len]u8 = undefined;
    try std.testing.expect(lms.hssVerify(sk.publicKey().encode(&enc_2), "mixed", sig));
}

/// The leaf index used at every level, read out of a signature.
fn signatureQs(sig: []const u8, levels: []const Level, out: *[lms.max_levels]u32) void {
    var off: usize = 4;
    for (levels, 0..) |lv, i| {
        out[i] = std.mem.readInt(u32, sig[off..][0..4], .big);
        off += lms.lmsSignatureLength(lv.lms, lv.ots) + lms.LmsPublicKey.max_encoded_len;
    }
}

test "HSS L=2: the position increases strictly across a lower-tree boundary and every signature verifies" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(1), idOf(2), null);
    defer sk.deinit();
    var pk_buf: [@TypeOf(sk.publicKey()).max_encoded_len]u8 = undefined;
    const pk = sk.publicKey().encode(&pk_buf);
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    var prev: [lms.max_levels]u32 = undefined;
    var have = false;
    for (0..70) |i| {
        const sig = try sk.sign("m", buf);
        var qs: [lms.max_levels]u32 = undefined;
        signatureQs(sig, &levels, &qs);
        try std.testing.expectEqual(@as(u32, @intCast(i / 32)), qs[0]);
        try std.testing.expectEqual(@as(u32, @intCast(i % 32)), qs[1]);
        if (have) {
            const greater = qs[0] > prev[0] or (qs[0] == prev[0] and qs[1] > prev[1]);
            try std.testing.expect(greater);
        }
        prev = qs;
        have = true;
        try std.testing.expect(lms.hssVerify(pk, "m", sig));
    }
    const pos = sk.position();
    try std.testing.expectEqual(@as(u32, 2), pos.q[0]);
    try std.testing.expectEqual(@as(u32, 6), pos.q[1]);
    try std.testing.expect(!pos.exhausted);
}

test "HSS: an exhausted key refuses, after exactly the product of the tree sizes" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(5), idOf(6), null);
    defer sk.deinit();
    var pk_buf: [@TypeOf(sk.publicKey()).max_encoded_len]u8 = undefined;
    const pk = sk.publicKey().encode(&pk_buf);
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    for (0..1024) |i| {
        const sig = try sk.sign("m", buf);
        if (i % 251 == 0 or i == 1023) try std.testing.expect(lms.hssVerify(pk, "m", sig));
    }
    try std.testing.expect(sk.position().exhausted);
    try std.testing.expectError(error.KeyExhausted, sk.sign("m", buf));
    try std.testing.expectError(error.KeyExhausted, sk.sign("m", buf));
}

test "HSS: a key restored at a position signs exactly what the walked key would" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var a: lms.SecretKey = undefined;
    try lms.SecretKey.init(&a, gpa, &levels, &seedOf(8), idOf(9), null);
    defer a.deinit();
    const buf_a = try gpa.alloc(u8, a.signatureLength());
    defer gpa.free(buf_a);
    for (0..36) |_| _ = try a.sign("walk", buf_a);
    const restored_at = a.position();
    try std.testing.expectEqual(@as(u32, 1), restored_at.q[0]);
    try std.testing.expectEqual(@as(u32, 4), restored_at.q[1]);

    var b: lms.SecretKey = undefined;
    try lms.SecretKey.init(&b, gpa, &levels, &seedOf(8), idOf(9), restored_at);
    defer b.deinit();
    const buf_b = try gpa.alloc(u8, b.signatureLength());
    defer gpa.free(buf_b);
    const sa = try a.sign("same message", buf_a);
    const sb = try b.sign("same message", buf_b);
    try std.testing.expectEqualSlices(u8, sa, sb);
    try std.testing.expect(a.publicKey().verify("same message", sa));
}

test "HSS init validation" {
    const one = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }};
    var scratch: lms.SecretKey = undefined;
    try std.testing.expectError(error.InvalidLevels, lms.SecretKey.init(&scratch, gpa, &.{}, &seedOf(1), idOf(1), null));
    try std.testing.expect(std.mem.allEqual(u8, &scratch.seed, 0)); // zeroed on error
    const nine = arrRepeat(Level, &one, 9);
    try std.testing.expectError(error.InvalidLevels, lms.SecretKey.init(&scratch, gpa, &nine, &seedOf(1), idOf(1), null));
    var bad: lms.Position = .{};
    bad.q[0] = 32;
    try std.testing.expectError(error.InvalidPosition, lms.SecretKey.init(&scratch, gpa, &one, &seedOf(1), idOf(1), bad));
    var last: lms.Position = .{};
    last.q[0] = 31;
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &one, &seedOf(1), idOf(1), last);
    defer sk.deinit();
    var buf: [1000 * 10]u8 = undefined;
    _ = try sk.sign("x", &buf);
    try std.testing.expect(sk.position().exhausted);
    try std.testing.expectError(error.KeyExhausted, sk.sign("x", &buf));
}

const Log = struct {
    calls: usize = 0,
    fail: bool = false,
    last: lms.Position = .{},
    fn write(ctx: *anyopaque, next: lms.Position) anyerror!void {
        const self: *Log = @ptrCast(@alignCast(ctx));
        if (self.fail) return error.DiskFull;
        self.calls += 1;
        self.last = next;
    }
    fn hook(self: *Log) lms.Persist {
        return .{ .ctx = self, .write = write };
    }
};

test "SigningKey: the next position is persisted before signing; a failed write burns no leaf" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var log: Log = .{};
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(3), idOf(3), null);
    var handle: lms.SigningKey = undefined;
    lms.SigningKey.init(&handle, &sk, log.hook());
    defer handle.deinit();
    const buf = try gpa.alloc(u8, handle.sk.signatureLength());
    defer gpa.free(buf);

    _ = try handle.sign("one", buf);
    try std.testing.expectEqual(@as(usize, 1), log.calls);
    try std.testing.expectEqual(@as(u32, 1), log.last.q[1]); // the position AFTER the signature
    try std.testing.expectEqual(@as(u32, 1), handle.position().q[1]);

    log.fail = true;
    try std.testing.expectError(error.PersistFailed, handle.sign("two", buf));
    try std.testing.expectEqual(@as(u32, 1), handle.position().q[1]); // unchanged
    log.fail = false;
    const sig = try handle.sign("two", buf);
    var qs: [lms.max_levels]u32 = undefined;
    signatureQs(sig, &levels, &qs);
    try std.testing.expectEqual(@as(u32, 1), qs[1]); // the leaf the failed call did not spend

    // A buffer that is too small fails before the hook runs.
    const calls = log.calls;
    try std.testing.expectError(error.OutputTooSmall, handle.sign("three", buf[0..100]));
    try std.testing.expectEqual(calls, log.calls);
}

test "SigningKey: with Persist.io, concurrent signers wait through the Io" {
    // Spinlock audit after the simio kv pilot: the guard is held across the
    // persist hook; with `Persist.io` a waiting signer parks on the `Io`
    // instead of spinning on a holder suspended in the hook.
    const levels = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }};
    const io = std.testing.io;
    const Slow = struct {
        io: std.Io,
        calls: std.atomic.Value(u32) = .init(0),
        fn write(ctx: *anyopaque, _: lms.Position) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .monotonic);
            try self.io.sleep(.fromMicroseconds(50), .awake);
        }
    };
    var slow: Slow = .{ .io = io };
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(4), idOf(4), null);
    var handle: lms.SigningKey = undefined;
    lms.SigningKey.init(&handle, &sk, .{ .ctx = &slow, .write = Slow.write, .io = io });
    defer handle.deinit();

    const Worker = struct {
        fn run(hk: *lms.SigningKey) void {
            const buf = gpa.alloc(u8, hk.sk.signatureLength()) catch return;
            defer gpa.free(buf);
            for (0..4) |_| _ = hk.sign("concurrent", buf) catch return;
        }
    };
    var tasks: [4]std.Io.Future(void) = undefined;
    for (&tasks) |*t| t.* = try io.concurrent(Worker.run, .{&handle});
    for (&tasks) |*t| t.await(io);
    try std.testing.expectEqual(@as(u32, 16), slow.calls.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 16), handle.position().q[0]);
}

test "SigningKey: a copied handle refuses to sign" {
    const levels = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }};
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(3), idOf(3), null);
    var handle: lms.SigningKey = undefined;
    lms.SigningKey.init(&handle, &sk, null);
    defer handle.deinit();
    const buf = try gpa.alloc(u8, handle.sk.signatureLength());
    defer gpa.free(buf);
    var copy = handle;
    try std.testing.expectError(error.KeyHandleCopied, copy.sign("x", buf));
    _ = try handle.sign("x", buf);
}

test "SigningKey.initInPlace: the same key as SecretKey.init + SigningKey.init, no source copy; errors hold no secret" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(7), idOf(7), null);
    var a: lms.SigningKey = undefined;
    lms.SigningKey.init(&a, &sk, null);
    defer a.deinit();
    var b: lms.SigningKey = undefined;
    try lms.SigningKey.initInPlace(&b, gpa, &levels, &seedOf(7), idOf(7), null, null);
    defer b.deinit();
    var enc_3: [@TypeOf(a.sk.publicKey()).max_encoded_len]u8 = undefined;
    var enc_4: [@TypeOf(b.sk.publicKey()).max_encoded_len]u8 = undefined;
    try std.testing.expectEqualSlices(u8, a.sk.publicKey().encode(&enc_3), b.sk.publicKey().encode(&enc_4));
    const buf_a = try gpa.alloc(u8, a.sk.signatureLength());
    defer gpa.free(buf_a);
    const buf_b = try gpa.alloc(u8, b.sk.signatureLength());
    defer gpa.free(buf_b);
    for (0..3) |_| {
        const sa = try a.sign("in place", buf_a);
        const sb = try b.sign("in place", buf_b);
        try std.testing.expectEqualSlices(u8, sa, sb);
        try std.testing.expect(b.sk.publicKey().verify("in place", sb));
    }
    // Restored at a position, as SecretKey.init is.
    var c: lms.SigningKey = undefined;
    try lms.SigningKey.initInPlace(&c, gpa, &levels, &seedOf(7), idOf(7), b.position(), null);
    defer c.deinit();
    try std.testing.expectEqual(b.position().q, c.position().q);
    // An error leaves no secret in the handle.
    var d: lms.SigningKey = undefined;
    try std.testing.expectError(error.InvalidLevels, lms.SigningKey.initInPlace(&d, gpa, &.{}, &seedOf(7), idOf(7), null, null));
    try std.testing.expect(std.mem.allEqual(u8, &d.sk.seed, 0));
}

test "deinit wipes the seeds" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(0xAA), idOf(1), null);
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    _ = try sk.sign("m", buf); // builds the level-1 tree, whose seed is derived
    const t0 = &sk.trees[0].?;
    const t1 = &sk.trees[1].?;
    try std.testing.expect(!std.mem.allEqual(u8, &t0.seed, 0));
    try std.testing.expect(!std.mem.allEqual(u8, &t1.seed, 0));
    sk.deinit();
    try std.testing.expect(std.mem.allEqual(u8, &sk.seed, 0));
    var lk: lms.LmsSecretKey = undefined;
    try lms.LmsSecretKey.init(&lk, gpa, .sha256_m32_h5, .sha256_n32_w1, idOf(1), &seedOf(0xBB));
    lk.deinit();
    try std.testing.expect(std.mem.allEqual(u8, &lk.tree.seed, 0));
}

test "public-key parsers: every wrong length and typecode is a typed error" {
    const good_key: lms.LmsPublicKey = .{
        .lms = .sha256_m32_h10,
        .ots = .sha256_n32_w4,
        .id = idOf(1),
        .root = seedOf(2),
    };
    var good_buf: [lms.LmsPublicKey.max_encoded_len]u8 = undefined;
    const good: [56]u8 = good_key.encode(&good_buf)[0..56].*;
    const parsed = try lms.LmsPublicKey.parse(&good);
    try std.testing.expectEqual(lms.ParamSet.sha256_m32_h10, parsed.lms);
    var enc_5: [@TypeOf(parsed).max_encoded_len]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &good, parsed.encode(&enc_5));
    for ([_]usize{ 0, 1, 7 }) |l| try std.testing.expectError(error.InvalidLength, lms.LmsPublicKey.parse(good[0..l]));
    try std.testing.expectError(error.InvalidLength, lms.LmsPublicKey.parse(good[0..55]));
    var longer: [57]u8 = undefined;
    @memcpy(longer[0..56], &good);
    longer[56] = 0;
    try std.testing.expectError(error.InvalidLength, lms.LmsPublicKey.parse(&longer));
    var t = good;
    for ([_]u32{ 0, 4, 25, 0xffffffff }) |code| {
        std.mem.writeInt(u32, t[0..4], code, .big);
        try std.testing.expectError(error.UnsupportedLmsType, lms.LmsPublicKey.parse(&t));
    }
    t = good;
    // 17 is past RFC 9858's last; 5 is RFC 9858's SHA-256/192 W1, which a
    // SHA-256/256 LMS key cannot pair with (one H per key).
    for ([_]u32{ 0, 5, 17, 0xffffffff }) |code| {
        std.mem.writeInt(u32, t[4..8], code, .big);
        try std.testing.expectError(error.UnsupportedOtsType, lms.LmsPublicKey.parse(&t));
    }

    var h: [60]u8 = undefined;
    std.mem.writeInt(u32, h[0..4], 3, .big);
    @memcpy(h[4..], &good);
    const hp = try lms.HssPublicKey.parse(&h);
    try std.testing.expectEqual(@as(u8, 3), hp.levels);
    var enc_6: [@TypeOf(hp).max_encoded_len]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &h, hp.encode(&enc_6));
    for ([_]u32{ 0, 9, 0x01000002, 0xffffffff }) |lv| {
        std.mem.writeInt(u32, h[0..4], lv, .big);
        try std.testing.expectError(error.InvalidLevels, lms.HssPublicKey.parse(&h));
    }
    std.mem.writeInt(u32, h[0..4], 1, .big);
    try std.testing.expectError(error.InvalidLength, lms.HssPublicKey.parse(h[0..59]));
    try std.testing.expectError(error.InvalidLength, lms.HssPublicKey.parse(h[0..3]));
    try std.testing.expect(!lms.hssVerify(h[0..59], "m", "sig"));
    try std.testing.expect(!lms.lmsVerify(&.{}, "m", &.{}));
}

test "signature parsing: length, typecode, index and level-count lies are rejected" {
    const levels = [_]Level{
        .{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 },
        .{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w2 },
    };
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(1), idOf(1), null);
    defer sk.deinit();
    var pk_buf: [@TypeOf(sk.publicKey()).max_encoded_len]u8 = undefined;
    const pk = sk.publicKey().encode(&pk_buf);
    const good_buf = try gpa.alloc(u8, sk.signatureLength() + 1);
    defer gpa.free(good_buf);
    const good = try sk.sign("msg", good_buf);
    try std.testing.expect(lms.hssVerify(pk, "msg", good));

    // Length: shorter, longer, and every prefix of the fixed header.
    try std.testing.expect(!lms.hssVerify(pk, "msg", good[0 .. good.len - 1]));
    good_buf[good.len] = 0;
    try std.testing.expect(!lms.hssVerify(pk, "msg", good_buf[0 .. good.len + 1]));
    for (0..80) |l| try std.testing.expect(!lms.hssVerify(pk, "msg", good[0..l]));

    const bad = try gpa.dupe(u8, good);
    defer gpa.free(bad);
    const len0 = lms.lmsSignatureLength(levels[0].lms, levels[0].ots);
    const ots0 = levels[0].ots.sigLen();
    const w = struct {
        fn put(b: []u8, off: usize, v: u32) void {
            std.mem.writeInt(u32, b[off..][0..4], v, .big);
        }
    };
    // Nspk: 0, 2, huge.
    for ([_]u32{ 0, 2, 0xffffffff, 0x100 }) |v| {
        @memcpy(bad, good);
        w.put(bad, 0, v);
        try std.testing.expect(!lms.hssVerify(pk, "msg", bad));
    }
    // q of the first signature: the first invalid one, and the largest.
    for ([_]u32{ 32, 33, 0x80000000, 0xffffffff }) |v| {
        @memcpy(bad, good);
        w.put(bad, 4, v);
        try std.testing.expect(!lms.hssVerify(pk, "msg", bad));
    }
    // Typecodes inside the first signature (LM-OTS at +4, LMS at +4+ots_len).
    for ([_]usize{ 4 + 4, 4 + 4 + ots0 }) |off| {
        for ([_]u32{ 0, 1, 2, 5, 6, 0xffffffff }) |v| {
            @memcpy(bad, good);
            const cur = std.mem.readInt(u32, bad[off..][0..4], .big);
            if (v == cur) continue;
            w.put(bad, off, v);
            try std.testing.expect(!lms.hssVerify(pk, "msg", bad));
        }
    }
    // The embedded level-1 public key: unsupported typecodes, and a foreign
    // (but valid) parameter set, which changes the length the rest must have.
    const pub1 = 4 + len0;
    for ([_]usize{ pub1, pub1 + 4 }) |off| {
        for ([_]u32{ 0, 4, 99, 0xffffffff }) |v| {
            @memcpy(bad, good);
            w.put(bad, off, v);
            try std.testing.expect(!lms.hssVerify(pk, "msg", bad));
        }
    }
    @memcpy(bad, good);
    w.put(bad, pub1 + 4, lms.OtsParamSet.sha256_n32_w8.typecode());
    try std.testing.expect(!lms.hssVerify(pk, "msg", bad));
    // The last signature's q.
    const last = pub1 + 56;
    for ([_]u32{ 32, 0xffffffff }) |v| {
        @memcpy(bad, good);
        w.put(bad, last, v);
        try std.testing.expect(!lms.hssVerify(pk, "msg", bad));
    }
}

test "the LM-OTS randomizer is derived, deterministic and leaf-specific" {
    const c0 = core.deriveRandomizer(h32, &idOf(1), 0, &seedOf(2));
    const c0b = core.deriveRandomizer(h32, &idOf(1), 0, &seedOf(2));
    const c1 = core.deriveRandomizer(h32, &idOf(1), 1, &seedOf(2));
    try std.testing.expectEqualSlices(u8, &c0, &c0b);
    try std.testing.expect(!std.mem.eql(u8, &c0, &c1));
    // And distinct from every private chain start value x_q[i], i <= 264.
    for (0..265) |i| {
        var x: [32]u8 = undefined;
        core.deriveX(h32, &x, &idOf(1), 0, @intCast(i), &seedOf(2));
        try std.testing.expect(!std.mem.eql(u8, &x, &c0));
    }
}

// ── audit: state discipline, derivation and bounds ────────────────

test "LMS: out exactly signatureLength is enough, one byte less is OutputTooSmall" {
    var sk: lms.LmsSecretKey = undefined;
    try lms.LmsSecretKey.init(&sk, gpa, .sha256_m32_h5, .sha256_n32_w8, idOf(3), &seedOf(4));
    defer sk.deinit();
    const len = sk.signatureLength();
    const buf = try gpa.alloc(u8, len);
    defer gpa.free(buf);
    try std.testing.expectError(error.OutputTooSmall, sk.sign("m", buf[0 .. len - 1]));
    try std.testing.expectEqual(@as(u32, 0), sk.q);
    const sig = try sk.sign("m", buf);
    try std.testing.expectEqual(len, sig.len);
    try std.testing.expect(sk.publicKey().verify("m", sig));
}

test "HssPublicKey.verify: a hand-built key with L outside 1..8 verifies nothing" {
    const levels = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }};
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(1), idOf(1), null);
    defer sk.deinit();
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    const sig = try sk.sign("m", buf);
    var pk = sk.publicKey();
    try std.testing.expect(pk.verify("m", sig));
    for ([_]u8{ 0, 9, 255 }) |bad_levels| {
        pk.levels = bad_levels;
        try std.testing.expect(!pk.verify("m", sig)); // L = 0 must not reach `L - 1`
    }
}

test "HSS: every lower tree is its own tree, and its seed is not its public identifier" {
    const levels = @as([3]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(0x5a), idOf(0x5b), null);
    defer sk.deinit();
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    var pk_buf: [@TypeOf(sk.publicKey()).max_encoded_len]u8 = undefined;
    const pk = sk.publicKey().encode(&pk_buf);
    // Level-1 / level-2 public keys embedded in three signatures.
    const one = lms.lmsSignatureLength(levels[0].lms, levels[0].ots);
    var embedded: [3][2][lms.LmsPublicKey.max_encoded_len]u8 = undefined;
    var k: usize = 0;
    for ([_]usize{ 0, 31, 1000 }) |extra| {
        for (0..extra) |_| _ = try sk.sign("skip", buf);
        const sig = try sk.sign("probe", buf);
        try std.testing.expect(lms.hssVerify(pk, "probe", sig));
        embedded[k][0] = sig[4 + one ..][0..lms.LmsPublicKey.max_encoded_len].*;
        embedded[k][1] = sig[4 + 2 * one + lms.LmsPublicKey.max_encoded_len ..][0..lms.LmsPublicKey.max_encoded_len].*;
        // The tree actually built for this path: seed != identifier prefix.
        for (1..3) |lv| {
            const t = &sk.trees[lv].?;
            try std.testing.expect(!std.mem.eql(u8, t.id[0..], t.seed[0..16]));
            try std.testing.expect(!std.mem.eql(u8, &t.seed, &sk.seed));
        }
        k += 1;
    }
    // Probes are messages 0 -> (0,0,0), 32 -> (0,1,0) and 1033 -> (1,0,9)
    // (q0, q1, q2). Level-1 keys depend on q0 only, level-2 keys on (q0, q1):
    // different parents must certify different child key pairs, or two parent
    // leaves certify one tree and that tree's leaves sign twice.
    try std.testing.expectEqualSlices(u8, &embedded[0][0], &embedded[1][0]); // same q0
    try std.testing.expect(!std.mem.eql(u8, &embedded[0][0], &embedded[2][0]));
    try std.testing.expect(!std.mem.eql(u8, &embedded[0][1], &embedded[1][1]));
    try std.testing.expect(!std.mem.eql(u8, &embedded[1][1], &embedded[2][1]));
}

test "HSS: out of memory while building a lower tree burns no leaf; staying in a tree allocates nothing" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var fa = std.testing.FailingAllocator.init(gpa, .{});
    var log: Log = .{};
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, fa.allocator(), &levels, &seedOf(6), idOf(6), null);
    var handle: lms.SigningKey = undefined;
    lms.SigningKey.init(&handle, &sk, log.hook());
    defer handle.deinit();
    const buf = try gpa.alloc(u8, handle.sk.signatureLength());
    defer gpa.free(buf);

    for (0..32) |_| _ = try handle.sign("m", buf); // fills tree 0's leaf 0, level-1 tree #0
    try std.testing.expectEqual(@as(u32, 32), @as(u32, @intCast(log.calls)));
    try std.testing.expectEqual(@as(u32, 1), handle.position().q[0]);
    try std.testing.expectEqual(@as(u32, 0), handle.position().q[1]);

    // The 33rd signature needs the level-1 tree under parent leaf 1. Fail the
    // tree's node cache (first allocation), then the certificate buffer (second).
    for ([_]usize{ 0, 1 }) |skip| {
        fa.fail_index = fa.alloc_index + skip;
        try std.testing.expectError(error.OutOfMemory, handle.sign("m", buf));
        try std.testing.expectEqual(@as(usize, 32), log.calls); // hook not reached
        try std.testing.expectEqual(@as(u32, 1), handle.position().q[0]);
        try std.testing.expectEqual(@as(u32, 0), handle.position().q[1]);
        try std.testing.expect(!handle.position().exhausted);
    }
    fa.fail_index = std.math.maxInt(usize);
    const sig = try handle.sign("m", buf);
    var qs: [lms.max_levels]u32 = undefined;
    signatureQs(sig, &levels, &qs);
    try std.testing.expectEqual(@as(u32, 1), qs[0]); // the leaf the failed calls did not spend
    try std.testing.expectEqual(@as(u32, 0), qs[1]);
    var enc_7: [@TypeOf(handle.sk.publicKey()).max_encoded_len]u8 = undefined;
    try std.testing.expect(lms.hssVerify(handle.sk.publicKey().encode(&enc_7), "m", sig));

    // Inside the same lower tree no allocation is needed: the cached path is reused.
    fa.fail_index = fa.alloc_index;
    for (1..5) |i| {
        const s2 = try handle.sign("m", buf);
        signatureQs(s2, &levels, &qs);
        try std.testing.expectEqual(@as(u32, @intCast(i)), qs[1]);
    }
}

test "HSS: a position persisted as exhausted restores as exhausted and never signs" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var last: lms.Position = .{};
    last.q[0] = 31;
    last.q[1] = 31;
    const done = last.next(&levels);
    try std.testing.expect(done.exhausted);
    try std.testing.expectEqual(@as(u32, 32), done.q[0]); // one past the last leaf
    try std.testing.expectEqual(@as(u32, 0), done.q[1]);
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(2), idOf(2), done);
    defer sk.deinit();
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    try std.testing.expectError(error.KeyExhausted, sk.sign("m", buf));
    try std.testing.expect(sk.position().exhausted);
    // The last leaf of the last tree is still usable, and only once.
    var sk2: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk2, gpa, &levels, &seedOf(2), idOf(2), last);
    defer sk2.deinit();
    _ = try sk2.sign("m", buf);
    try std.testing.expect(sk2.position().exhausted);
    try std.testing.expectError(error.KeyExhausted, sk2.sign("m", buf));
}

/// Hook that checks, while it runs, that the signature does not exist yet.
const Probe = struct {
    out: []const u8,
    handle: *lms.SigningKey,
    expect_old: lms.Position = .{},
    calls: usize = 0,
    bad: bool = false,
    last: lms.Position = .{},
    fn write(ctx: *anyopaque, next: lms.Position) anyerror!void {
        const self: *Probe = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        // No signature byte yet, and the key's own position is still the old one.
        if (!std.mem.allEqual(u8, self.out, 0)) self.bad = true;
        const cur = self.handle.sk.pos;
        if (cur.q[0] != self.expect_old.q[0] or cur.q[1] != self.expect_old.q[1] or cur.exhausted != self.expect_old.exhausted) self.bad = true;
        if (next.q[0] == cur.q[0] and next.q[1] == cur.q[1] and !next.exhausted) self.bad = true; // must be strictly later
        self.last = next;
    }
};

test "SigningKey: the position is durable before any signature byte exists; the last write says exhausted" {
    const levels = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }};
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(7), idOf(7), null);
    var handle: lms.SigningKey = undefined;
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    var probe: Probe = .{ .out = buf, .handle = &handle };
    lms.SigningKey.init(&handle, &sk, .{ .ctx = &probe, .write = Probe.write });
    defer handle.deinit();
    for (0..32) |i| {
        @memset(buf, 0);
        probe.expect_old = handle.position();
        const sig = try handle.sign("m", buf);
        try std.testing.expect(!probe.bad);
        try std.testing.expectEqual(i + 1, probe.calls);
        try std.testing.expectEqual(@as(u32, @intCast(i + 1)), probe.last.q[0]);
        try std.testing.expectEqual(i == 31, probe.last.exhausted);
        try std.testing.expectEqual(@as(u32, @intCast(i)), std.mem.readInt(u32, sig[4..8], .big));
    }
    // An exhausted key does not call the hook again.
    try std.testing.expectError(error.KeyExhausted, handle.sign("m", buf));
    try std.testing.expectEqual(@as(usize, 32), probe.calls);
}

/// Hook that stays inside `write` for a while and lets a second signer, on
/// another thread, try to enter it.
const Excl = struct {
    io: std.Io,
    handle: *lms.SigningKey,
    in_hook: std.atomic.Value(bool) = .init(false),
    violation: std.atomic.Value(bool) = .init(false),
    spawned: bool = false,
    thread: ?std.Thread = null,
    fn write(ctx: *anyopaque, _: lms.Position) anyerror!void {
        const self: *Excl = @ptrCast(@alignCast(ctx));
        if (self.in_hook.swap(true, .acq_rel)) self.violation.store(true, .release);
        if (!self.spawned) {
            self.spawned = true;
            self.thread = try std.Thread.spawn(.{}, other, .{self});
        }
        try self.io.sleep(.fromMilliseconds(150), .awake);
        self.in_hook.store(false, .release);
    }
    fn other(self: *Excl) void {
        var buf: [1300]u8 = undefined;
        _ = self.handle.sign("b", &buf) catch {};
    }
};

fn exclusionRun(with_io: bool) !void {
    const levels = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w8 }}; // 1296-byte signatures
    const io = std.testing.io;
    var ex: Excl = .{ .io = io, .handle = undefined };
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(9), idOf(9), null);
    var handle: lms.SigningKey = undefined;
    ex.handle = &handle;
    lms.SigningKey.init(&handle, &sk, .{ .ctx = &ex, .write = Excl.write, .io = if (with_io) io else null });
    defer handle.deinit();
    var buf: [1300]u8 = undefined;
    _ = try handle.sign("a", &buf);
    if (ex.thread) |t| t.join();
    try std.testing.expect(!ex.violation.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), handle.position().q[0]); // both signed, one leaf each
}

test "SigningKey: a second signer cannot enter while the first is inside the persist hook" {
    if (builtin.single_threaded) return error.SkipZigTest;
    try exclusionRun(false); // spin guard
    try exclusionRun(true); // Io mutex
}

/// Comptime array repetition; replaces the `**` operator removed in Zig 0.17.
fn arrRepeat(comptime T: type, comptime unit: []const T, comptime n: usize) [unit.len * n]T {
    @setEvalBranchQuota(n * (unit.len + 4) + 1000);
    var buf: [unit.len * n]T = undefined;
    for (0..n) |i| @memcpy(buf[i * unit.len ..][0..unit.len], unit);
    return buf;
}

test "the LM-OTS randomizer and the private values are the hashes the derivation names, spelled out" {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    const id = idOf(0x11);
    const seed = seedOf(0x22);
    // C = H(I || u32str(q) || u16str(0xffff) || u8str(0xff) || SEED)
    var buf: [16 + 4 + 2 + 1 + 32]u8 = undefined;
    @memcpy(buf[0..16], &id);
    std.mem.writeInt(u32, buf[16..20], 7, .big);
    @memcpy(buf[20..22], &[_]u8{ 0xff, 0xff });
    buf[22] = 0xff;
    @memcpy(buf[23..], &seed);
    var want: [32]u8 = undefined;
    Sha256.hash(&buf, &want, .{});
    try std.testing.expectEqualSlices(u8, &want, &core.deriveRandomizer(h32, &id, 7, &seed));
    // x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED), here i = 3
    std.mem.writeInt(u16, buf[20..22], 3, .big);
    Sha256.hash(&buf, &want, .{});
    var x: [32]u8 = undefined;
    core.deriveX(h32, &x, &id, 7, 3, &seed);
    try std.testing.expectEqualSlices(u8, &want, &x);
}

test "LmsPublicKey.parse: eight bytes are checked for typecodes before the length" {
    var eight: [8]u8 = undefined;
    std.mem.writeInt(u32, eight[0..4], 99, .big);
    std.mem.writeInt(u32, eight[4..8], lms.OtsParamSet.sha256_n32_w4.typecode(), .big);
    try std.testing.expectError(error.UnsupportedLmsType, lms.LmsPublicKey.parse(&eight));
    std.mem.writeInt(u32, eight[0..4], lms.ParamSet.sha256_m32_h5.typecode(), .big);
    std.mem.writeInt(u32, eight[4..8], 99, .big);
    try std.testing.expectError(error.UnsupportedOtsType, lms.LmsPublicKey.parse(&eight));
    std.mem.writeInt(u32, eight[4..8], lms.OtsParamSet.sha256_n32_w4.typecode(), .big);
    try std.testing.expectError(error.InvalidLength, lms.LmsPublicKey.parse(&eight));
}

/// An HSS signature over `msg` assembled by hand from `n_levels` independent H5/W1
/// trees (leaf 0 of each, every tree certifying the next one's public key), the way a
/// signer would produce it. `n_levels` may exceed what `SecretKey` allows.
fn handBuiltHss(alloc: std.mem.Allocator, n_levels: usize, msg: []const u8, top: *lms.LmsPublicKey) ![]u8 {
    var trees: [lms.max_levels + 1]lms.Tree = undefined;
    var built: usize = 0;
    defer for (trees[0..built]) |*t| t.deinit();
    for (0..n_levels) |i| {
        try lms.Tree.init(&trees[i], alloc, .sha256_m32_h5, .sha256_n32_w1, idOf(@intCast(0x40 + i)), &seedOf(@intCast(0x50 + i)));
        built += 1;
    }
    const sl = lms.lmsSignatureLength(.sha256_m32_h5, .sha256_n32_w1);
    const pk_len = lms.LmsPublicKey.max_encoded_len;
    const out = try alloc.alloc(u8, 4 + sl * n_levels + pk_len * (n_levels - 1));
    errdefer alloc.free(out);
    std.mem.writeInt(u32, out[0..4], @intCast(n_levels - 1), .big);
    var off: usize = 4;
    for (0..n_levels - 1) |i| {
        var child_buf: [@TypeOf(trees[i + 1].publicKey()).max_encoded_len]u8 = undefined;
        const child = trees[i + 1].publicKey().encode(&child_buf);
        _ = try trees[i].sign(0, child, out[off..][0..sl]);
        off += sl;
        @memcpy(out[off..][0..pk_len], child);
        off += pk_len;
    }
    _ = try trees[n_levels - 1].sign(0, msg, out[off..][0..sl]);
    top.* = trees[0].publicKey();
    return out;
}

test "HssPublicKey.verify: the level count is exact and capped at eight, even for a signature that is valid for more" {
    var top8: lms.LmsPublicKey = undefined;
    const sig8 = try handBuiltHss(gpa, 8, "eight levels", &top8);
    defer gpa.free(sig8);
    var top9: lms.LmsPublicKey = undefined;
    const sig9 = try handBuiltHss(gpa, 9, "nine levels", &top9);
    defer gpa.free(sig9);

    // Control: the hand-built eight-level signature is a valid one.
    try std.testing.expect((lms.HssPublicKey{ .levels = 8, .top = top8 }).verify("eight levels", sig8));
    // The nine-level chain is internally valid, but HSS stops at eight levels and a key that
    // names eight (or nine) levels must not accept it.
    try std.testing.expect(!(lms.HssPublicKey{ .levels = 9, .top = top9 }).verify("nine levels", sig9));
    try std.testing.expect(!(lms.HssPublicKey{ .levels = 8, .top = top9 }).verify("nine levels", sig9));
    // And a key naming nine levels refuses the eight-level one.
    try std.testing.expect(!(lms.HssPublicKey{ .levels = 9, .top = top8 }).verify("eight levels", sig8));
}

test "HSS: the lower trees are a fixed function of the master seed, the level and the path" {
    // A restored key rebuilds its lower trees from (SEED, I, levels, position) alone, so the
    // derivation is part of the key format: pinned against an independent computation of the
    // level-1 tree under parent leaf 0 (SHA-256 over the labelled input, then the H5/W1 tree of
    // RFC 8554 Appendix A, both written out outside this module).
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(0x5a), idOf(0x5b), null);
    defer sk.deinit();
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    const sig = try sk.sign("derivation pin", buf);
    const one = lms.lmsSignatureLength(levels[0].lms, levels[0].ots);
    const child = sig[4 + one ..][0..lms.LmsPublicKey.max_encoded_len];
    var want_id: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want_id, "671bd4b4d343c24e2b00684f2969ccbe");
    var want_root: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want_root, "228d67def47eb983948368f1a48e938b29fff8a32e3a24454a47c6d4b8ced7d8");
    try std.testing.expectEqualSlices(u8, &want_id, child[8..24]);
    try std.testing.expectEqualSlices(u8, &want_root, child[24..56]);

    // Two keys that differ only in the master seed certify different lower trees.
    var other: lms.SecretKey = undefined;
    try lms.SecretKey.init(&other, gpa, &levels, &seedOf(0x5b), idOf(0x5b), null);
    defer other.deinit();
    const buf2 = try gpa.alloc(u8, other.signatureLength());
    defer gpa.free(buf2);
    const sig2 = try other.sign("derivation pin", buf2);
    try std.testing.expect(!std.mem.eql(u8, child[8..56], sig2[4 + one ..][8..56]));
}

test "SecretKey.init: an allocation failure leaves no seed and no tree in the caller's key" {
    const one = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }};
    var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    var sk: lms.SecretKey = undefined;
    try std.testing.expectError(error.OutOfMemory, lms.SecretKey.init(&sk, fa.allocator(), &one, &seedOf(9), idOf(9), null));
    try std.testing.expect(std.mem.allEqual(u8, &sk.seed, 0));
    try std.testing.expect(sk.trees[0] == null);
}

test "SigningKey.init takes ownership: the source key is wiped; SecretKey.deinit leaves nothing built" {
    const levels = @as([2]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, gpa, &levels, &seedOf(3), idOf(3), null);
    var handle: lms.SigningKey = undefined;
    lms.SigningKey.init(&handle, &sk, null);
    defer handle.deinit();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&sk), 0));

    var plain: lms.SecretKey = undefined;
    try lms.SecretKey.init(&plain, gpa, &levels, &seedOf(4), idOf(4), null);
    const buf = try gpa.alloc(u8, plain.signatureLength());
    defer gpa.free(buf);
    _ = try plain.sign("m", buf); // builds the level-1 tree and its certificate
    try std.testing.expectEqual(@as(u8, 2), plain.built);
    plain.deinit();
    try std.testing.expectEqual(@as(u8, 0), plain.built);
    for (plain.trees) |t| try std.testing.expect(t == null);
    for (plain.sigs) |s| try std.testing.expect(s == null);
}

test "HSS: a failed rebuild after the path left a parent leaves nothing dangling for deinit to free twice" {
    const levels = @as([3]Level, @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 }));
    var fa = std.testing.FailingAllocator.init(gpa, .{});
    var last: lms.Position = .{};
    last.q[1] = 31;
    last.q[2] = 31;
    var sk: lms.SecretKey = undefined;
    try lms.SecretKey.init(&sk, fa.allocator(), &levels, &seedOf(7), idOf(7), last);
    const buf = try gpa.alloc(u8, sk.signatureLength());
    defer gpa.free(buf);
    _ = try sk.sign("m", buf); // builds both lower trees for the path (0, 31, 31); next is (1, 0, 0)
    try std.testing.expectEqual(@as(u32, 1), sk.position().q[0]);
    // The next signature leaves the top tree's leaf 0: both lower trees go, then the rebuild
    // fails at its first allocation.
    fa.fail_index = fa.alloc_index;
    try std.testing.expectError(error.OutOfMemory, sk.sign("m", buf));
    try std.testing.expectEqual(@as(u8, 1), sk.built);
    for (sk.trees[1..]) |t| try std.testing.expect(t == null);
    for (sk.sigs) |s| try std.testing.expect(s == null);
    sk.deinit(); // a dangling tree or certificate would be freed a second time here
}

test "Parallel: Tree.initParallel builds the serial tree, byte for byte, at every task count and cache height" {
    const io = std.testing.io;
    const len = lms.lmsSignatureLength(.sha256_m32_h10, .sha256_n32_w2);
    var a: [lms.max_lms_signature_length]u8 = undefined;
    var b: [lms.max_lms_signature_length]u8 = undefined;
    for ([_]u5{ 0, 3, 10 }) |c| {
        var serial: lms.Tree = undefined;
        try lms.Tree.initCached(&serial, gpa, .sha256_m32_h10, .sha256_n32_w2, idOf(7), &seedOf(8), c);
        defer serial.deinit();
        // 0 = the CPU count; 1 = the caller only; more tasks than subtrees (c = 10: one subtree).
        for ([_]usize{ 0, 1, 2, 3, 16 }) |threads| {
            var par: lms.Tree = undefined;
            try lms.Tree.initCachedParallel(&par, gpa, .sha256_m32_h10, .sha256_n32_w2, idOf(7), &seedOf(8), c, .{ .io = io, .threads = threads });
            defer par.deinit();
            try std.testing.expectEqualSlices([32]u8, serial.nodes, par.nodes);
            for ([_]u32{ 0, 1, 511, 1023 }) |q| {
                _ = try serial.sign(q, "msg", a[0..len]);
                _ = try par.sign(q, "msg", b[0..len]);
                try std.testing.expectEqualSlices(u8, a[0..len], b[0..len]);
            }
        }
    }
}

test "Parallel: Tree.initParallel with the default cache height, every hash family" {
    const io = std.testing.io;
    const sets = [_]struct { l: lms.ParamSet, o: lms.OtsParamSet }{
        .{ .l = .sha256_m32_h5, .o = .sha256_n32_w4 },
        .{ .l = .shake_m32_h5, .o = .shake_n32_w4 },
        .{ .l = .sha256_m24_h5, .o = .sha256_n24_w4 },
    };
    for (sets) |s| {
        var serial: lms.Tree = undefined;
        try lms.Tree.init(&serial, gpa, s.l, s.o, idOf(1), &seedOf(2));
        defer serial.deinit();
        var par: lms.Tree = undefined;
        try lms.Tree.initParallel(&par, gpa, s.l, s.o, idOf(1), &seedOf(2), .{ .io = io, .threads = 4 });
        defer par.deinit();
        try std.testing.expectEqualSlices([32]u8, serial.nodes, par.nodes);
    }
}

test "Parallel: a single-threaded Io leaves the work to the caller and gives the same tree" {
    var single: std.Io.Threaded = .init_single_threaded;
    var serial: lms.Tree = undefined;
    try lms.Tree.init(&serial, gpa, .sha256_m32_h5, .sha256_n32_w4, idOf(3), &seedOf(4));
    defer serial.deinit();
    var par: lms.Tree = undefined;
    try lms.Tree.initParallel(&par, gpa, .sha256_m32_h5, .sha256_n32_w4, idOf(3), &seedOf(4), .{ .io = single.io(), .threads = 8 });
    defer par.deinit();
    try std.testing.expectEqualSlices([32]u8, serial.nodes, par.nodes);
}

test "Parallel: an allocation failure leaves no secret and no node cache" {
    var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    var t: lms.Tree = undefined;
    try std.testing.expectError(error.OutOfMemory, lms.Tree.initParallel(&t, fa.allocator(), .sha256_m32_h5, .sha256_n32_w4, idOf(3), &seedOf(4), .{ .io = std.testing.io }));
    try std.testing.expectEqual(@as(usize, 0), t.nodes.len);
    try std.testing.expect(std.mem.allEqual(u8, &t.seed, 0));
}

test "Parallel: HSS SecretKey.initParallel signs the very bytes SecretKey.init does, across a lower-tree boundary and from a restored position" {
    const io = std.testing.io;
    const levels = [_]Level{
        .{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w2 },
        .{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w4 },
    };
    const start: lms.Position = .{ .q = .{ 1, 30, 0, 0, 0, 0, 0, 0 } };
    for ([_]?lms.Position{ null, start }) |restore| {
        var serial: lms.SecretKey = undefined;
        try lms.SecretKey.init(&serial, gpa, &levels, &seedOf(5), idOf(6), restore);
        defer serial.deinit();
        var par: lms.SecretKey = undefined;
        try lms.SecretKey.initParallel(&par, gpa, &levels, &seedOf(5), idOf(6), restore, .{ .io = io, .threads = 3 });
        defer par.deinit();
        const buf_a = try gpa.alloc(u8, serial.signatureLength());
        defer gpa.free(buf_a);
        const buf_b = try gpa.alloc(u8, par.signatureLength());
        defer gpa.free(buf_b);
        var pk_a: [@TypeOf(serial.publicKey()).max_encoded_len]u8 = undefined;
        var pk_b: [@TypeOf(par.publicKey()).max_encoded_len]u8 = undefined;
        try std.testing.expectEqualSlices(u8, serial.publicKey().encode(&pk_a), par.publicKey().encode(&pk_b));
        for (0..5) |_| { // positions 30, 31, then the next lower tree
            const sa = try serial.sign("m", buf_a);
            const sb = try par.sign("m", buf_b);
            try std.testing.expectEqualSlices(u8, sa, sb);
            try std.testing.expect(lms.hssVerify(serial.publicKey().encode(&pk_a), "m", sb));
        }
    }
}

test "Parallel: SigningKey.initInPlaceParallel is the same key as initInPlace" {
    const io = std.testing.io;
    const levels = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w4 }};
    var a: lms.SigningKey = undefined;
    try lms.SigningKey.initInPlace(&a, gpa, &levels, &seedOf(9), idOf(9), null, null);
    defer a.deinit();
    var b: lms.SigningKey = undefined;
    try lms.SigningKey.initInPlaceParallel(&b, gpa, &levels, &seedOf(9), idOf(9), null, null, .{ .io = io, .threads = 2 });
    defer b.deinit();
    const buf_a = try gpa.alloc(u8, a.sk.signatureLength());
    defer gpa.free(buf_a);
    const buf_b = try gpa.alloc(u8, b.sk.signatureLength());
    defer gpa.free(buf_b);
    try std.testing.expectEqualSlices(u8, try a.sign("x", buf_a), try b.sign("x", buf_b));
}

// ── mutation 2026-11-28: whole-module mutation run of lms ──

const kat = @import("kat_vectors.zig");

test "mutation 2026-11-28: the run-time Hasher gives SHA-256/192 and SHAKE256/192 as truncations, zero past the length" {
    const Shake256 = std.crypto.hash.sha3.Shake256;
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var s = core.Hasher.init(.{ .hash = .shake256, .len = 24 });
    s.update("abc");
    const got_s = s.final();
    var want_s: [24]u8 = undefined;
    Shake256.hash("abc", &want_s, .{});
    try std.testing.expectEqualSlices(u8, &want_s, got_s[0..24]);
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0)), got_s[24..]);
    var h = core.Hasher.init(.{ .hash = .sha256, .len = 24 });
    h.update("abc");
    const got_h = h.final();
    var want_h: [32]u8 = undefined;
    Sha256.hash("abc", &want_h, .{});
    try std.testing.expectEqualSlices(u8, want_h[0..24], got_h[0..24]);
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0)), got_h[24..]);
}

test "mutation 2026-11-28: public-key lengths and the HSS public key's length and level checks" {
    // peekLen needs the 4-octet typecode and nothing more.
    try std.testing.expectEqual(@as(?usize, 56), core.LmsPublicKey.peekLen(&.{ 0, 0, 0, 5 }));
    try std.testing.expectEqual(@as(?usize, null), core.LmsPublicKey.peekLen(&.{ 0, 0, 5 }));
    const pk = try core.HssPublicKey.parse(&kat.bytes(kat.tc1_pub));
    try std.testing.expectEqual(kat.bytes(kat.tc1_pub).len, pk.encodedLen());
    var buf: [core.HssPublicKey.max_encoded_len]u8 = undefined;
    try std.testing.expectEqual(pk.encodedLen(), pk.encode(&buf).len);
    // Four octets are an HSS public key's level count: refused for its value first, else for the missing LMS key.
    try std.testing.expectError(error.InvalidLevels, core.HssPublicKey.parse(&.{ 0, 0, 0, 0 }));
    try std.testing.expectError(error.InvalidLevels, core.HssPublicKey.parse(&.{ 0, 0, 0, 9 }));
    try std.testing.expectError(error.InvalidLength, core.HssPublicKey.parse(&.{ 0, 0, 0, 1 }));
    try std.testing.expectError(error.InvalidLength, core.HssPublicKey.parse(&.{ 0, 0, 0 }));
}

test "mutation 2026-11-28: an HSS signature that ends inside the next public key is refused, not read" {
    const pk = try core.HssPublicKey.parse(&kat.bytes(kat.tc1_pub));
    const msg = kat.bytes(kat.tc1_msg);
    const sig = kat.bytes(kat.tc1_sig);
    try std.testing.expect(pk.verify(&msg, &sig));
    const sl = core.lmsSignatureLength(pk.top.lms, pk.top.ots);
    const pl = core.LmsPublicKey.peekLen(sig[4 + sl ..]).?;
    // One octet short of the signature's own next public key.
    try std.testing.expect(!pk.verify(&msg, sig[0 .. 4 + sl + pl - 1]));
    try std.testing.expect(!pk.verify(&msg, sig[0 .. 4 + sl + 3]));
}

test "mutation 2026-11-28: a restored exhausted position needs no valid leaf indices; hssSignatureLength is 0 for 0 or 9 levels" {
    const levels = [_]Level{.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w8 }};
    var sk: lms.SecretKey = undefined;
    const seed = seedOf(1);
    try lms.SecretKey.init(&sk, gpa, &levels, &seed, idOf(2), .{ .q = @splat(99), .exhausted = true });
    defer sk.deinit();
    var out: [4096]u8 = undefined;
    try std.testing.expectError(error.KeyExhausted, sk.sign("x", &out));
    // Not exhausted: the same indices are InvalidPosition.
    var sk2: lms.SecretKey = undefined;
    try std.testing.expectError(error.InvalidPosition, lms.SecretKey.init(&sk2, gpa, &levels, &seed, idOf(2), .{ .q = @splat(99) }));
    try std.testing.expectEqual(@as(usize, 0), lms.hssSignatureLength(&.{}));
    const nine: [9]Level = @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w8 });
    try std.testing.expectEqual(@as(usize, 0), lms.hssSignatureLength(&nine));
    try std.testing.expect(lms.hssSignatureLength(&levels) > 0);
}

test "sweep: Tree.init and LmsSecretKey.init refuse a mixed parameter pair and a cache height above h" {
    const seed = seedOf(5);
    const id = idOf(6);
    var t: lms.Tree = undefined;
    // SHA-256/256 tree over SHAKE256/256 and SHA-256/192 one-time keys.
    inline for (.{ lms.OtsParamSet.shake_n32_w8, lms.OtsParamSet.sha256_n24_w8 }) |ots| {
        try std.testing.expectError(error.InvalidLevels, lms.Tree.init(&t, gpa, .sha256_m32_h5, ots, id, &seed));
        try std.testing.expect(std.mem.allEqual(u8, &t.seed, 0)); // no secret left behind
        try std.testing.expectEqual(@as(usize, 0), t.nodes.len);
        t.deinit(); // and nothing to free
        const par: lms.Parallel = .{ .io = std.testing.io, .threads = 1 };
        try std.testing.expectError(error.InvalidLevels, lms.Tree.initParallel(&t, gpa, .sha256_m32_h5, ots, id, &seed, par));
        try std.testing.expectError(error.InvalidLevels, lms.Tree.initCachedParallel(&t, gpa, .sha256_m32_h5, ots, id, &seed, 0, par));
        var key: lms.LmsSecretKey = undefined;
        try std.testing.expectError(error.InvalidLevels, lms.LmsSecretKey.init(&key, gpa, .sha256_m32_h5, ots, id, &seed));
        key.deinit();
    }
    for ([_]u5{ 6, 31 }) |c| {
        try std.testing.expectError(error.InvalidCacheHeight, lms.Tree.initCached(&t, gpa, .sha256_m32_h5, .sha256_n32_w1, id, &seed, c));
        try std.testing.expectError(error.InvalidCacheHeight, lms.Tree.initCachedParallel(&t, gpa, .sha256_m32_h5, .sha256_n32_w1, id, &seed, c, .{ .io = std.testing.io, .threads = 1 }));
        t.deinit();
    }
}

test "sweep: core.otsSign refuses a short buffer, core.otsCandidate a wrong y length" {
    const seed = seedOf(5);
    const id = idOf(6);
    const rnd: [32]u8 = @splat(7);
    const ots: lms.OtsParamSet = .sha256_n32_w8;
    const len = ots.sigLen();
    var buf: [2000]u8 = @splat(0xa5);
    try std.testing.expectError(error.OutputTooSmall, core.otsSign(ots, &id, 3, &seed, &rnd, "m", buf[0 .. len - 1]));
    try std.testing.expectError(error.OutputTooSmall, core.otsSign(ots, &id, 3, &seed, &rnd, "m", &.{}));
    try std.testing.expect(std.mem.allEqual(u8, &buf, 0xa5));
    const sig = try core.otsSign(ots, &id, 3, &seed, &rnd, "m", &buf);
    try std.testing.expectEqual(len, sig.len);
    try std.testing.expectEqual(@as(u8, 0xa5), buf[len]);
    const y = sig[4 + 32 ..];
    const k = core.otsPublicKeyHash(ots, &id, 3, &seed);
    try std.testing.expectEqualSlices(u8, &k, &try core.otsCandidate(ots, &id, 3, &rnd, y, "m"));
    try std.testing.expectError(error.InvalidLength, core.otsCandidate(ots, &id, 3, &rnd, y[0 .. y.len - 1], "m"));
    try std.testing.expectError(error.InvalidLength, core.otsCandidate(ots, &id, 3, &rnd, buf[36 .. len + 1], "m"));
    try std.testing.expectError(error.InvalidLength, core.otsCandidate(ots, &id, 3, &rnd, &.{}, "m"));
}

test "sweep: Position.next takes any position and any level list" {
    const lv: Level = .{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w1 };
    const top: Level = .{ .lms = .sha256_m32_h10, .ots = .sha256_n32_w1 };
    const wild: lms.Position = .{ .q = @splat(std.math.maxInt(u32)) };
    const p = wild.next(&.{ top, lv });
    try std.testing.expect(p.exhausted);
    try std.testing.expectEqual(@as(u32, 1024), p.q[0]); // the TOP tree's leaf count
    // No key has 0 or 9 levels: nothing to advance, so never a usable leaf.
    const nine: [9]Level = @splat(lv);
    try std.testing.expect((lms.Position{}).next(&nine).exhausted);
    try std.testing.expect((lms.Position{}).next(&.{}).exhausted);
    // Eight is the most, and its last digit is the message leaf.
    const eight = (lms.Position{}).next(nine[0..8]);
    try std.testing.expect(!eight.exhausted);
    try std.testing.expectEqual(@as(u32, 1), eight.q[7]);
    // One level: 31 is the last leaf; the position after it, and after that.
    const end = (lms.Position{ .q = @splat(31) }).next(&.{lv});
    try std.testing.expect(end.exhausted);
    try std.testing.expectEqual(end, end.next(&.{lv}));
    // Two levels: the exhausted position stays as it is, lower digits too.
    try std.testing.expectEqual(p, p.next(&.{ top, lv }));
}

test "sweep: an exhausted position saved without its flag does not restore as a fresh key" {
    const levels: [2]Level = @splat(.{ .lms = .sha256_m32_h5, .ots = .sha256_n32_w8 });
    const seed = seedOf(5);
    var log: Log = .{};
    var handle: lms.SigningKey = undefined;
    try lms.SigningKey.initInPlace(&handle, gpa, &levels, &seed, idOf(6), .{ .q = .{ 31, 31, 0, 0, 0, 0, 0, 0 } }, log.hook());
    defer handle.deinit();
    const buf = try gpa.alloc(u8, handle.sk.signatureLength());
    defer gpa.free(buf);
    _ = try handle.sign("last", buf);
    try std.testing.expect(log.last.exhausted);
    // The caller stored the leaf indices only: leaf (0, 0) would be the key's first again.
    var again: lms.SecretKey = undefined;
    try std.testing.expectError(error.InvalidPosition, lms.SecretKey.init(&again, gpa, &levels, &seed, idOf(6), .{ .q = log.last.q }));
}
