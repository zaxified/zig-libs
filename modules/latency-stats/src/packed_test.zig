// SPDX-License-Identifier: MIT
//! `PackedHistogram` against `Histogram`: the dense one is the oracle, every
//! query must agree exactly.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");
const Histogram = root.Histogram;
const PackedHistogram = root.PackedHistogram;
const wire = root.wire;
const rank = @import("rank.zig");
const maxU = std.math.maxInt(u64);

const pcts = [_]f64{ -1, 0, 0.001, 1, 25, 49.9, 50, 50.1, 75, 90, 99, 99.9, 99.9999, 100, 200, std.math.nan(f64) };

/// The invariants at the top of packed.zig, then every query.
pub fn expectSame(p: *const PackedHistogram, h: *const Histogram) !void {
    try testing.expectEqual(h.percentileSnapshot(), p.percentileSnapshot());
    return expectSameBy(p, h, &pcts, 16);
}

/// The same for the fuzz harnesses, which run it thousands of times: every
/// scan of the dense counts costs, so fewer percentiles and slots.
pub fn expectSameQuick(p: *const PackedHistogram, h: *const Histogram) !void {
    return expectSameBy(p, h, &.{ 0, 40, 99 }, 2);
}

fn expectSameBy(p: *const PackedHistogram, h: *const Histogram, percentiles: []const f64, slots_checked: usize) !void {
    try testing.expect(p.cap % 2 == 0 and p.len <= p.cap);
    try testing.expectEqual(@as(usize, p.cap) * (4 + @backingInt(p.width)) + @sizeOf(PackedHistogram), p.memorySize());
    try testing.expectEqual(h.counts.len, p.slots);
    try testing.expectEqual(h.totalCount(), p.totalCount());
    try testing.expectEqual(h.min(), p.min());
    try testing.expectEqual(h.max(), p.max());
    try testing.expectEqual(h.min_value, p.min_value);
    try testing.expectEqual(h.mean(), p.mean());
    try testing.expectEqual(h.stdDev(), p.stdDev());
    try testing.expectEqual(h.maxRelativeError(), p.maxRelativeError());
    for (percentiles) |q| {
        try testing.expectEqual(h.valueAtPercentile(q), p.valueAtPercentile(q));
        try testing.expectEqual(h.rankAtPercentile(q), p.rankAtPercentile(q));
    }
    var a = h.recorded();
    var b = p.recorded();
    var n: usize = 0;
    while (a.next()) |want| : (n += 1) {
        const got = b.next() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(want, got);
        // Each of the rest walks the counts: in a full histogram for some slots.
        if (n >= slots_checked and n % 37 != 0) continue;
        // (A decoded one can have slots outside `[lowest, highest]`.)
        try testing.expectEqual(h.countAtValue(want.lowest), p.countAtValue(want.lowest));
        try testing.expectEqual(h.countBetween(want.lowest, h.highest), p.countBetween(want.lowest, h.highest));
        try testing.expectEqual(h.countBetween(0, want.highest), p.countBetween(0, want.highest));
        try testing.expectEqual(h.countAtValue(want.highest +| 1), p.countAtValue(want.highest +| 1));
        try testing.expectEqual(want.highest, p.highestEquivalent(want.lowest));
        try testing.expectEqual(want.lowest, p.lowestEquivalent(want.highest));
    }
    try testing.expectEqual(null, b.next());
    try testing.expectEqual(n, p.populated());
    try testing.expectEqual(@as(u64, 0), p.countBetween(2, 1));
}

const configs = [_]root.HistogramOptions{
    .{ .highest = 1000, .sigfigs = 1 },
    .{ .highest = 1_000_000, .sigfigs = 2 },
    .{ .lowest = 1000, .highest = 3_600_000_000_000, .sigfigs = 3 },
    .{ .lowest = 3, .highest = maxU, .sigfigs = 3 },
    .{ .lowest = 5, .highest = 11, .sigfigs = 4 },
};

const Pair = struct {
    h: Histogram,
    p: PackedHistogram,

    fn init(o: root.HistogramOptions) !Pair {
        return .{ .h = try .init(testing.allocator, o), .p = try .init(testing.allocator, o) };
    }
    fn deinit(s: *Pair) void {
        s.h.deinit();
        s.p.deinit();
    }
    fn put(s: *Pair, v: u64, n: u64) !void {
        s.h.recordCount(v, n);
        try s.p.recordCount(v, n);
    }
    /// `n` random values over the whole magnitude range, some repeated, counts
    /// up to `2^bits`.
    fn fill(s: *Pair, r: std.Random, n: usize, bits: u6) !void {
        var v: u64 = 0;
        for (0..n) |_| {
            if (r.uintLessThan(u8, 4) != 0) v = r.int(u64) >> r.int(u6);
            try s.put(v, r.int(u64) & ((@as(u64, 1) << bits) - 1));
        }
    }
};

test "packed: every query equals the dense histogram's, at every count width" {
    var prng: std.Random.DefaultPrng = .init(0x7061636b);
    const r = prng.random();
    var widths: [4]bool = @splat(false);
    for (configs) |o| {
        for ([_]u6{ 1, 9, 20, 40, 63 }) |bits| {
            for ([_]usize{ 0, 1, 7, 300 }) |n| {
                var s = try Pair.init(o);
                defer s.deinit();
                try expectSame(&s.p, &s.h);
                try s.fill(r, n, bits);
                try expectSame(&s.p, &s.h);
                widths[std.math.log2_int(u8, @backingInt(s.p.width))] = true;
                // Storage is kept over a reset, and used again.
                const held = if (s.p.cap == 0) null else s.p.storage;
                s.p.reset();
                s.h.reset();
                try expectSame(&s.p, &s.h);
                if (held) |at| try testing.expectEqual(at, s.p.storage);
                try s.fill(r, n / 2, bits);
                try expectSame(&s.p, &s.h);
            }
        }
    }
    try testing.expectEqual([_]bool{ true, true, true, true }, widths);
}

test "packed: a count at the edge of its width, by one record and by many" {
    for ([_]u64{ 255, 65535, std.math.maxInt(u32) }, [_]u8{ 1, 2, 4 }) |edge, w| {
        var s = try Pair.init(configs[1]);
        defer s.deinit();
        try s.put(70, 3);
        try s.put(500, edge);
        try s.put(9000, 2);
        try testing.expectEqual(w, @backingInt(s.p.width));
        try expectSame(&s.p, &s.h);
        try s.put(500, 1);
        try testing.expectEqual(w * 2, @backingInt(s.p.width));
        try expectSame(&s.p, &s.h);
    }
}

test "packed: the total saturates as the dense one does" {
    var s = try Pair.init(configs[1]);
    defer s.deinit();
    try s.put(10, maxU - 5);
    try s.put(20, 9);
    try s.put(30, 1);
    try testing.expectEqual(maxU, s.p.totalCount());
    try testing.expectEqual(@as(usize, 2), s.p.populated());
    try expectSame(&s.p, &s.h);
}

test "packed: add equals the dense add, saturated or not, into itself too" {
    var prng: std.Random.DefaultPrng = .init(0x61646421);
    const r = prng.random();
    var saturated: usize = 0;
    for (configs) |o| {
        for ([_]u6{ 1, 9, 30, 63 }) |bits| {
            for ([_][2]usize{ .{ 0, 0 }, .{ 0, 5 }, .{ 5, 0 }, .{ 1, 60 }, .{ 60, 1 }, .{ 90, 90 } }) |n| {
                var a = try Pair.init(o);
                defer a.deinit();
                var b = try Pair.init(o);
                defer b.deinit();
                try a.fill(r, n[0], bits);
                try b.fill(r, n[1], if (bits == 63) 62 else bits);
                if (b.h.totalCount() > maxU - a.h.totalCount()) saturated += 1;
                try a.h.add(&b.h);
                try a.p.add(&b.p);
                try expectSame(&a.p, &a.h);
                try expectSame(&b.p, &b.h);
                // Into itself.
                var twice = try a.p.toHistogram(testing.allocator);
                defer twice.deinit();
                try twice.add(&a.h);
                try a.p.add(&a.p);
                try expectSame(&a.p, &twice);
            }
        }
    }
    try testing.expect(saturated > 3);

    var a = try Pair.init(configs[0]);
    defer a.deinit();
    var b = try Pair.init(configs[1]);
    defer b.deinit();
    try b.put(5, 1);
    try testing.expectError(error.IncompatibleConfig, a.p.add(&b.p));
}

test "packed: add refuses a configuration that differs in any one option" {
    const base: root.HistogramOptions = .{ .lowest = 2, .highest = 100_000, .sigfigs = 2 };
    const others = [_]root.HistogramOptions{
        .{ .lowest = 4, .highest = 100_000, .sigfigs = 2 },
        .{ .lowest = 2, .highest = 100_001, .sigfigs = 2 },
        .{ .lowest = 2, .highest = 100_000, .sigfigs = 3 },
    };
    var a: PackedHistogram = try .init(testing.allocator, base);
    defer a.deinit();
    for (others) |o| {
        var b: PackedHistogram = try .init(testing.allocator, o);
        defer b.deinit();
        try b.record(500);
        try testing.expectError(error.IncompatibleConfig, a.add(&b));
        try testing.expectEqual(@as(u64, 0), a.totalCount());
    }
}

test "packed: a saturated add cuts the slot where the total fills up" {
    var a = try Pair.init(configs[1]);
    defer a.deinit();
    var b = try Pair.init(configs[1]);
    defer b.deinit();
    try a.put(50, maxU - 10);
    try b.put(40, 4);
    try b.put(900, 8); // 6 of them fit
    try b.put(5000, 2);
    try a.h.add(&b.h);
    try a.p.add(&b.p);
    try testing.expectEqual(@as(u64, 6), a.p.countAtValue(900));
    try testing.expectEqual(@as(usize, 3), a.p.populated());
    try expectSame(&a.p, &a.h);
}

test "packed: conversion both ways keeps counts and exact extremes" {
    var prng: std.Random.DefaultPrng = .init(5);
    for (configs) |o| for ([_]usize{ 0, 1, 200 }) |n| {
        var s = try Pair.init(o);
        defer s.deinit();
        try s.fill(prng.random(), n, 12);
        var p = try PackedHistogram.fromHistogram(testing.allocator, &s.h);
        defer p.deinit();
        try expectSame(&p, &s.h);
        var h = try s.p.toHistogram(testing.allocator);
        defer h.deinit();
        try expectSame(&s.p, &h);
        try testing.expectEqualSlices(u64, s.h.counts, h.counts);
    };
}

test "packed: the wire bytes are the dense encoder's, and decode to the same" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(77);
    for (configs) |o| for ([_]usize{ 0, 1, 2, 150 }) |n| for ([_]u6{ 1, 50 }) |bits| {
        var s = try Pair.init(o);
        defer s.deinit();
        try s.fill(prng.random(), n, bits);
        for ([_]bool{ false, true }) |compressed| {
            var dense: std.Io.Writer.Allocating = .init(gpa);
            defer dense.deinit();
            var sparse: std.Io.Writer.Allocating = .init(gpa);
            defer sparse.deinit();
            if (compressed) {
                try wire.encodeCompressed(&s.h, gpa, &dense.writer);
                try wire.encodeCompressedPacked(&s.p, gpa, &sparse.writer);
            } else {
                try wire.encode(&s.h, &dense.writer);
                try wire.encodePacked(&s.p, &sparse.writer);
            }
            try testing.expectEqualSlices(u8, dense.written(), sparse.written());
            var h = try wire.decode(gpa, dense.written(), .{ .max_counts = 1 << 23 });
            defer h.deinit();
            var p = try wire.decodePacked(gpa, dense.written(), .{ .max_counts = s.p.populated() });
            defer p.deinit();
            try expectSame(&p, &h);
            if (n == 150) try testing.expectError(error.TooLarge, wire.decodePacked(gpa, dense.written(), .{ .max_counts = s.p.populated() - 1 }));
        }
    };

    // Counts the format's signed varint cannot hold.
    var s = try Pair.init(configs[1]);
    defer s.deinit();
    try s.put(4, @as(u64, 1) << 63);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try testing.expectError(error.CountTooLarge, wire.encodePacked(&s.p, &out.writer));
}

test "packed: the decoder refuses a total past u64 and a payload past its bound" {
    const gpa = testing.allocator;
    var s = try Pair.init(configs[1]);
    defer s.deinit();
    try s.put(1, 1);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try wire.encodePacked(&s.p, &out.writer);
    const header = out.written()[0..40].*;
    const most = [_]u8{ 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }; // maxInt(i64)
    const cases = [_]struct { body: []const u8, max: usize, want: wire.DecodeError }{
        .{ .body = &(most ++ most ++ [_]u8{4}), .max = 100, .want = error.BadFormat },
        // Counts of zero: no slot of them is populated, but there are 28.
        .{ .body = &@as([28]u8, @splat(0)), .max = 1, .want = error.TooLarge },
    };
    for (cases) |c| {
        var buf: [80]u8 = undefined;
        buf[0..40].* = header;
        std.mem.writeInt(u32, buf[4..8], @intCast(c.body.len), .big);
        @memcpy(buf[40..][0..c.body.len], c.body);
        try testing.expectError(c.want, wire.decodePacked(gpa, buf[0 .. 40 + c.body.len], .{ .max_counts = c.max }));
    }
    // One less of each is taken.
    var buf: [80]u8 = undefined;
    buf[0..40].* = header;
    std.mem.writeInt(u32, buf[4..8], 19, .big);
    buf[40..59].* = most ++ most ++ [_]u8{2};
    var p = try wire.decodePacked(gpa, buf[0..59], .{});
    defer p.deinit();
    try testing.expectEqual(maxU, p.totalCount());
    std.mem.writeInt(u32, buf[4..8], 27, .big);
    @memset(buf[40..67], 0);
    var none = try wire.decodePacked(gpa, buf[0..67], .{ .max_counts = 1 });
    defer none.deinit();
    try testing.expectEqual(@as(u64, 0), none.totalCount());
}

fn failing(gpa: std.mem.Allocator, h: *Histogram, other: *const PackedHistogram, bytes: []const u8) !void {
    h.reset();
    var p = try PackedHistogram.init(gpa, configs[1]);
    defer p.deinit();
    var prng: std.Random.DefaultPrng = .init(3);
    const r = prng.random();
    // Whatever fails, the histogram is the one before the call.
    errdefer expectSame(&p, h) catch @panic("changed by a failed call");
    for (0..40) |i| {
        const v = r.uintLessThan(u64, 1_000_000);
        const n = @as(u64, 1) << @intCast(i);
        try p.recordCount(v, n);
        h.recordCount(v, n);
    }
    try p.add(other);
    var dense = try other.toHistogram(testing.allocator);
    defer dense.deinit();
    try h.add(&dense);
    try expectSame(&p, h);
    var d = try p.toHistogram(gpa);
    defer d.deinit();
    var q = try PackedHistogram.fromHistogram(gpa, &d);
    defer q.deinit();
    var w = try wire.decodePacked(gpa, bytes, .{});
    defer w.deinit();
}

test "packed: a failed allocation changes nothing and leaks nothing" {
    const gpa = testing.allocator;
    var s = try Pair.init(configs[1]);
    defer s.deinit();
    var prng: std.Random.DefaultPrng = .init(4);
    try s.fill(prng.random(), 80, 5);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try wire.encodeCompressedPacked(&s.p, gpa, &out.writer);
    var h = try Histogram.init(gpa, configs[1]);
    defer h.deinit();
    try testing.checkAllAllocationFailures(gpa, failing, .{ &h, @as(*const PackedHistogram, &s.p), @as([]const u8, out.written()) });
}

test "packed: memory follows the populated slots" {
    const o: root.HistogramOptions = .{ .highest = 3_600_000_000, .sigfigs = 3 };
    var s = try Pair.init(o);
    defer s.deinit();
    try testing.expectEqual(@sizeOf(PackedHistogram), s.p.memorySize());
    for (0..10) |i| try s.put((i + 1) * 100_000, 3);
    try testing.expectEqual(@as(usize, 10), s.p.populated());
    // HdrHistogram_c 0.12 holds these ten slots in 144 bytes, the dense form in 188 KB.
    if (@sizeOf(usize) == 8) try testing.expect(s.p.memorySize() <= 144);
    // Every slot in use: the storage has room for those there are, no more.
    var full = try Pair.init(.{ .highest = 250, .sigfigs = 1 });
    defer full.deinit();
    for (0..251) |v| try full.put(v, 1);
    try expectSame(&full.p, &full.h);
    try testing.expect(full.p.populated() > 60);
    try testing.expect(full.p.cap <= full.p.slots);
    try testing.expectError(error.InvalidConfig, PackedHistogram.init(testing.allocator, .{ .highest = 1 }));
}

test "positionAtRank: every rank, by the definition, from both ends" {
    var prng: std.Random.DefaultPrng = .init(9);
    const r = prng.random();
    inline for (.{ u8, u16, u32, u64 }) |C| {
        for ([_]usize{ 1, 2, 31, 32, 33, 64, 65, 130 }) |n| {
            var buf: [130]C = undefined;
            var total: u64 = 0;
            for (buf[0..n]) |*c| {
                c.* = if (r.boolean()) 0 else r.uintLessThan(C, 4);
                total += c.*;
            }
            buf[r.uintLessThan(usize, n)] += 200;
            total += 200;
            var pos: usize = 0;
            var sum: u64 = buf[0];
            for (1..@as(usize, @intCast(total)) + 1) |target| {
                while (sum < target) {
                    pos += 1;
                    sum += buf[pos];
                }
                try testing.expectEqual(pos, rank.positionAtRank(C, buf[0..n], target, total));
            }
        }
        // A block of largest counts does not overflow its sum.
        const full: [64]C = @splat(std.math.maxInt(C) / 64);
        const each: u64 = full[0];
        try testing.expectEqual(@as(usize, 63), rank.positionAtRank(C, &full, 64 * each, 64 * each));
    }
    const bytes: [64]u8 = @splat(255);
    try testing.expectEqual(@as(usize, 40), rank.positionAtRank(u8, &bytes, 40 * 255 + 1, 64 * 255));
    try testing.expectEqual(@as(usize, 20), rank.positionAtRank(u8, &bytes, 21 * 255, 64 * 255));
}
