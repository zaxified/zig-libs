// SPDX-License-Identifier: MIT

//! The live-kernel row of the comparison with github.com/ti-mo/conntrack v0.6.0
//! (MIT, `go_bench`): a whole conntrack dump from the kernel, decoded, in a
//! private network namespace. `bench.zig` calls `run` for `bench-conntrack live
//! [N]`; it is not a lane, and not a test.
//!
//! Needs `CAP_NET_ADMIN` in a namespace of its own, which `unshare -rn` gives
//! without root, and the kernel's `nf_conntrack`. Build with
//! `zig build install-bench-conntrack`, run from the repository root:
//!
//!     unshare -rn zig-out/bench/bench-conntrack live 4000
//!
//! What it does: N TCP flows are inserted through `Socket.insert` (distinct
//! tuples, the mark is the index), so the kernel table holds exactly N and
//! both sides dump the same table; then ours is timed (`dump`: the whole table
//! as a slice, like ti-mo's `Conn.Dump`; `dumpEach`: streaming, shown for
//! information) and the Go program is started in the same namespace to time
//! `Dump` (`go_bench DIR live_dump`). Both add up the flow count and, per flow, the
//! original ports and the mark; the sums must agree. Most of the time is the
//! kernel walking its table, so the ratio is expected near 1: a tie there is
//! the result, not a failure. The speed row on the card is measured by hand on
//! a quiet CPU; this program only produces the numbers.

const std = @import("std");
const bench = @import("benchkit");
const conntrack = @import("conntrack");

const name = "bench-conntrack live";
const work_dir = ".zig-cache/bench-conntrack";
const go_dir = "modules/conntrack/tools/go_bench";

const default_flows = 4000;
const max_flows = 100_000;

fn tupleOf(i: usize) conntrack.Tuple {
    return .{
        .src = .{ .v4 = .{ 10, 1, @intCast(i / 250 % 250), @intCast(i % 250 + 1) } },
        .dst = .{ .v4 = .{ 192, 0, 2, 1 } },
        .proto = conntrack.IPPROTO.TCP,
        .src_port = @intCast(1024 + i % 60000),
        .dst_port = 443,
    };
}

/// What the Go side adds up too: the number of flows and, per flow, the
/// original source and destination port and the mark.
fn tally(flows: []const conntrack.Flow) u64 {
    var t: u64 = flows.len;
    for (flows) |f| t +%= @as(u64, f.orig.src_port orelse 0) +% (f.orig.dst_port orelse 0) +% (f.mark orelse 0);
    return t;
}

const Ours = struct {
    sock: *conntrack.Socket,
    gpa: std.mem.Allocator,
};

fn dumpOnce(o: *const Ours) u64 {
    const flows = o.sock.dump(.unspec) catch @panic("livedump: dump");
    defer o.gpa.free(flows);
    return tally(flows);
}

const Sum = struct { n: u64 = 0, t: u64 = 0 };

fn visit(ctx: ?*anyopaque, f: *const conntrack.Flow) anyerror!void {
    const s: *Sum = @ptrCast(@alignCast(ctx.?));
    s.n += 1;
    s.t +%= @as(u64, f.orig.src_port orelse 0) +% (f.orig.dst_port orelse 0) +% (f.mark orelse 0);
}

fn dumpEachOnce(o: *const Ours) u64 {
    var s: Sum = .{};
    o.sock.dumpEach(.unspec, &s, visit) catch @panic("livedump: dumpEach");
    return s.n +% s.t;
}

pub fn run(init: std.process.Init, args: []const [:0]const u8) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const n: usize = if (args.len > 2) try std.fmt.parseInt(usize, args[2], 10) else default_flows;
    if (n == 0 or n > max_flows) {
        std.debug.print("{s}: N must be 1..{d}\n", .{ name, max_flows });
        return 2;
    }

    var sock = conntrack.Socket.open(gpa) catch |e| {
        std.debug.print("{s}: cannot open a conntrack socket ({t}); run inside `unshare -rn`\n", .{ name, e });
        return 2;
    };
    defer sock.close();
    // The namespace is ours, so it starts empty; make sure.
    sock.flush(.unspec) catch |e| {
        std.debug.print("{s}: flush refused ({t}); run inside `unshare -rn` on a kernel with nf_conntrack\n", .{ name, e });
        return 2;
    };
    for (0..n) |i| {
        const t = tupleOf(i);
        sock.insert(.ipv4, .{
            .orig = t,
            .reply = t.invert(),
            .timeout = 3600,
            .mark = @intCast(i + 1),
            .tcp_state = .established,
        }) catch |e| {
            std.debug.print("{s}: insert {d} of {d} refused ({t})\n", .{ name, i, n, e });
            return 2;
        };
    }

    const o: Ours = .{ .sock = &sock, .gpa = gpa };
    const first = dumpOnce(&o);
    var want: u64 = n;
    for (0..n) |i| want +%= @as(u64, 1024 + i % 60000) + 443 + (i + 1);
    if (first != want) {
        std.debug.print("{s}: the kernel table does not hold the {d} flows inserted (sum {d}, expected {d})\n", .{ name, n, first, want });
        return 1;
    }

    const cyc: bench.Cycles = .open();
    defer cyc.close();
    const ours = bench.timeIt(io, cyc, dumpOnce, .{&o}, true);
    const streaming = bench.timeIt(io, cyc, dumpEachOnce, .{&o}, true);

    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const exe = try bench.goBuild(arena, io, name, init.environ_map, .{ .exe = "go", .dir = go_dir, .abs = abs });
    // Same namespace: the child inherits it, and it dumps the table we filled.
    const go = try bench.foreignArgv(arena, io, name, &.{ exe, abs, "live_dump" }, "live_dump", null);

    var buf: [2048]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    try w.print("{s}: {d} flows in the table\n", .{ name, n });
    try w.print("  ours dump      {d:>12.0} ns/op  {d:>8.0} ns/flow\n", .{ ours.ns, ours.ns / @as(f64, @floatFromInt(n)) });
    try w.print("  ours dumpEach  {d:>12.0} ns/op  {d:>8.0} ns/flow  (streaming, information)\n", .{ streaming.ns, streaming.ns / @as(f64, @floatFromInt(n)) });
    try w.print("  Go Dump        {d:>12.0} ns/op  {d:>8.0} ns/flow\n", .{ go.ns, go.ns / @as(f64, @floatFromInt(n)) });
    try w.print("  ours/Go = {d:.2}  (dump vs Dump)\n", .{ours.ns / go.ns});
    const same = ours.count == go.count and ours.count == want;
    try w.print("  sums: ours {d}, Go {d}, expected {d}: {s}\n", .{ ours.count, go.count, want, if (same) "agree" else "DIFFER" });
    try w.flush();
    sock.flush(.unspec) catch {};
    return if (same) 0 else 1;
}
