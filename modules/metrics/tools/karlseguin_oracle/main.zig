// SPDX-License-Identifier: MIT

//! Foreign side of the karlseguin/metrics.zig differential oracle (Zig 0.16,
//! not part of this repository's build). See ../README.md for how to run it.
//! Applies the fixed scenario of `src/karlseguin_oracle_test.zig` and writes
//! that library's exposition to stdout.

const std = @import("std");
const m = @import("metrics");

const Status = struct { status: u16, path: []const u8 };
const Kind = struct { kind: []const u8 };
const Path = struct { path: []const u8 };

const Metrics = struct {
    hits: m.Counter(u64),
    temp: m.Gauge(i64),
    ratio: m.Gauge(f64),
    tiny: m.Gauge(f64),
    latency: m.Histogram(f64, &.{ 0.005, 0.01, 0.1, 1, 5 }),
    req: m.CounterVec(u64, Status),
    level: m.GaugeVec(f64, Kind),
    size: m.HistogramVec(u32, Path, &.{ 5, 10, 25 }),
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    var x: Metrics = .{
        .hits = m.Counter(u64).init("ks_hits_total", .{ .help = "Hits." }, .{}),
        .temp = m.Gauge(i64).init("ks_temp", .{ .help = "Temp." }, .{}),
        .ratio = m.Gauge(f64).init("ks_ratio", .{ .help = "Ratio." }, .{}),
        .tiny = m.Gauge(f64).init("ks_tiny", .{ .help = "Tiny." }, .{}),
        .latency = m.Histogram(f64, &.{ 0.005, 0.01, 0.1, 1, 5 }).init("ks_latency_seconds", .{ .help = "Latency." }, .{}),
        .req = try m.CounterVec(u64, Status).init(gpa, io, "ks_requests_total", .{ .help = "Requests." }, .{}),
        .level = try m.GaugeVec(f64, Kind).init(gpa, io, "ks_level", .{ .help = "Level." }, .{}),
        .size = try m.HistogramVec(u32, Path, &.{ 5, 10, 25 }).init(gpa, io, "ks_size", .{ .help = "Size." }, .{}),
    };
    x.hits.incr();
    x.hits.incr();
    x.hits.incrBy(10);
    x.temp.set(-5);
    x.temp.incrBy(2);
    x.ratio.set(1e21);
    x.tiny.set(1.5e-7);
    for ([_]f64{ 0.003, 0.05, 0.7, 3, 100, 0.01 }) |v| x.latency.observe(v);
    try x.req.incr(.{ .status = 200, .path = "/" });
    try x.req.incrBy(.{ .status = 200, .path = "/" }, 4);
    try x.req.incr(.{ .status = 404, .path = "a\"b" });
    try x.req.incr(.{ .status = 500, .path = "c\\d" });
    try x.req.incr(.{ .status = 500, .path = "e\nf" });
    try x.level.set(.{ .kind = "x" }, 0.25);
    try x.level.set(.{ .kind = "y" }, -3.5);
    for ([_]u32{ 1, 5, 7, 30 }) |v| try x.size.observe(.{ .path = "/p" }, v);
    try x.size.observe(.{ .path = "/q" }, 25);

    var buf: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(io, &buf);
    try m.write(&x, &out.interface);
    try out.interface.flush();
}
