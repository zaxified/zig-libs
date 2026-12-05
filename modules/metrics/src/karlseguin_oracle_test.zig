// SPDX-License-Identifier: MIT

//! OFFLINE replay of the karlseguin/metrics.zig differential oracle
//! (`tools/karlseguin_oracle/main.zig`, its exposition frozen in
//! `testdata/karlseguin_exposition.txt`). The same counters, gauges and
//! histograms (plain and labelled) get the same operations here; both
//! expositions are parsed into samples (metric name, label set, value) and
//! must agree. Not a byte diff: that library writes no HELP-less families,
//! puts `le` first in bucket labels and orders series by its hash map, so
//! label order and series order are normalised away. What stays compared:
//! every sample's value, the label values with `"`, `\` and newline after
//! unescaping, and the HELP/TYPE line of every family.

const std = @import("std");
const testing = std.testing;
const metrics = @import("root.zig");

const frozen = @embedFile("testdata/karlseguin_exposition.txt");

/// The scenario of tools/karlseguin_oracle/main.zig, on this module.
fn scenario(r: *metrics.Registry) !void {
    const hits = try r.counter("ks_hits_total", "Hits.", &.{});
    hits.inc();
    hits.inc();
    hits.add(10);
    const temp = try r.gauge("ks_temp", "Temp.", &.{});
    temp.set(-5);
    temp.add(2);
    (try r.gauge("ks_ratio", "Ratio.", &.{})).set(1e21);
    (try r.gauge("ks_tiny", "Tiny.", &.{})).set(1.5e-7);
    const lat = try r.histogram("ks_latency_seconds", "Latency.", &.{}, &.{ 0.005, 0.01, 0.1, 1, 5 });
    for ([_]f64{ 0.003, 0.05, 0.7, 3, 100, 0.01 }) |v| lat.observe(v);
    const req = try r.counterVec("ks_requests_total", "Requests.", &.{ "status", "path" });
    (try req.with(&.{ "200", "/" })).inc();
    (try req.with(&.{ "200", "/" })).add(4);
    (try req.with(&.{ "404", "a\"b" })).inc();
    (try req.with(&.{ "500", "c\\d" })).inc();
    (try req.with(&.{ "500", "e\nf" })).inc();
    const level = try r.gaugeVec("ks_level", "Level.", &.{"kind"});
    (try level.with(&.{"x"})).set(0.25);
    (try level.with(&.{"y"})).set(-3.5);
    const size = try r.histogramVec("ks_size", "Size.", &.{"path"}, &.{ 5, 10, 25 });
    for ([_]f64{ 1, 5, 7, 30 }) |v| (try size.with(&.{"/p"})).observe(v);
    (try size.with(&.{"/q"})).observe(25);
}

/// One exposition as sorted lines: `# HELP`/`# TYPE` lines verbatim, every
/// sample as `name{k="v",...} value` with labels sorted by name, label
/// values unescaped and re-escaped one way, and the value re-printed from
/// its parsed f64 (so `1e+21` and `1000000000000000000000` compare equal).
fn normalise(gpa: std.mem.Allocator, text: []const u8) ![][]u8 {
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |l| gpa.free(l);
        out.deinit(gpa);
    }
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        if (line[0] == '#') {
            try out.append(gpa, try gpa.dupe(u8, line));
            continue;
        }
        try out.append(gpa, try normaliseSample(gpa, line));
    }
    const items = try out.toOwnedSlice(gpa);
    std.mem.sort([]u8, items, {}, struct {
        fn lt(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lt);
    return items;
}

const Pair = struct { k: []const u8, v: []u8 };

fn normaliseSample(gpa: std.mem.Allocator, line: []const u8) ![]u8 {
    const sp = std.mem.lastIndexOfScalar(u8, line, ' ') orelse return error.BadSample;
    const series = line[0..sp];
    const value = try std.fmt.parseFloat(f64, line[sp + 1 ..]);
    var pairs: std.ArrayList(Pair) = .empty;
    defer {
        for (pairs.items) |p| gpa.free(p.v);
        pairs.deinit(gpa);
    }
    const brace = std.mem.indexOfScalar(u8, series, '{');
    const name = if (brace) |b| series[0..b] else series;
    if (brace) |b| {
        var i = b + 1;
        while (series[i] != '}') {
            const eq = std.mem.indexOfScalarPos(u8, series, i, '=') orelse return error.BadSample;
            const key = series[i..eq];
            if (series[eq + 1] != '"') return error.BadSample;
            var val: std.ArrayList(u8) = .empty;
            errdefer val.deinit(gpa);
            var j = eq + 2;
            while (series[j] != '"') : (j += 1) {
                if (series[j] == '\\') {
                    j += 1;
                    try val.append(gpa, switch (series[j]) {
                        'n' => '\n',
                        '"', '\\' => series[j],
                        else => return error.BadEscape,
                    });
                } else try val.append(gpa, series[j]);
            }
            try pairs.append(gpa, .{ .k = key, .v = try val.toOwnedSlice(gpa) });
            i = j + 1;
            if (series[i] == ',') i += 1;
        }
    }
    std.mem.sort(Pair, pairs.items, {}, struct {
        fn lt(_: void, a: Pair, b: Pair) bool {
            return std.mem.order(u8, a.k, b.k) == .lt;
        }
    }.lt);
    var w: std.Io.Writer.Allocating = .init(gpa);
    errdefer w.deinit();
    try w.writer.writeAll(name);
    try w.writer.writeByte('{');
    for (pairs.items, 0..) |p, n| {
        if (n > 0) try w.writer.writeByte(',');
        try w.writer.print("{s}=\"", .{p.k});
        for (p.v) |c| switch (c) {
            '\n' => try w.writer.writeAll("\\n"),
            '"' => try w.writer.writeAll("\\\""),
            '\\' => try w.writer.writeAll("\\\\"),
            else => try w.writer.writeByte(c),
        };
        try w.writer.writeByte('"');
    }
    try w.writer.print("}} {d}", .{value});
    return w.toOwnedSlice();
}

fn freeLines(gpa: std.mem.Allocator, lines: [][]u8) void {
    for (lines) |l| gpa.free(l);
    gpa.free(lines);
}

test "karlseguin oracle: the same operations expose the same samples" {
    const gpa = testing.allocator;
    var r = metrics.Registry.init(gpa);
    defer r.deinit();
    try scenario(&r);
    var ours: std.Io.Writer.Allocating = .init(gpa);
    defer ours.deinit();
    try r.writeText(&ours.writer);

    const a = try normalise(gpa, ours.written());
    defer freeLines(gpa, a);
    const b = try normalise(gpa, frozen);
    defer freeLines(gpa, b);
    var bad: usize = 0;
    var i: usize = 0;
    var j: usize = 0;
    while (i < a.len or j < b.len) {
        const o = if (i < a.len) std.mem.order(u8, a[i], if (j < b.len) b[j] else "\xff") else .gt;
        switch (o) {
            .eq => {
                i += 1;
                j += 1;
            },
            .lt => {
                std.debug.print("only ours:       {s}\n", .{a[i]});
                bad += 1;
                i += 1;
            },
            .gt => {
                std.debug.print("only karlseguin: {s}\n", .{b[j]});
                bad += 1;
                j += 1;
            },
        }
    }
    try testing.expectEqual(@as(usize, 0), bad);
}

test "karlseguin oracle: the normaliser catches a changed value and a changed label" {
    const gpa = testing.allocator;
    const base = try normalise(gpa, "x{a=\"1\",b=\"q\\\"\"} 2\n");
    defer freeLines(gpa, base);
    const reordered = try normalise(gpa, "x{b=\"q\\\"\",a=\"1\"} 2.0\n");
    defer freeLines(gpa, reordered);
    try testing.expectEqualStrings(base[0], reordered[0]);
    const other_value = try normalise(gpa, "x{a=\"1\",b=\"q\\\"\"} 3\n");
    defer freeLines(gpa, other_value);
    try testing.expect(!std.mem.eql(u8, base[0], other_value[0]));
    const other_label = try normalise(gpa, "x{a=\"1\",b=\"q\\\\\"} 2\n");
    defer freeLines(gpa, other_label);
    try testing.expect(!std.mem.eql(u8, base[0], other_label[0]));
}
