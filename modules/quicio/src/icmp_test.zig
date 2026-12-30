// SPDX-License-Identifier: MIT

//! `Options.icmp` beyond the one report of a closed port (`arrive_test.zig`): which reports count, how many of
//! them one look takes, whom a report ends and whom not, how soon the App hears, and the socket before a move.
//! A loopback makes "port unreachable" and nothing else, so the other types are tested at the function that
//! reads them. The groups are driven by hand, a turn at a time.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
const root = @import("root.zig");
const app = @import("test_app.zig");
const worker = @import("worker.zig");
const Group = app.Group;
const Job = app.Job;
const io = app.io;

/// No handshake here runs out by itself.
const long: quic.connection.Config = .{ .handshake_timeout_ms = 20_000 };

fn report(origin: udpio.ErrorOrigin, icmp_type: u8, code: u8) udpio.QueuedError {
    return .{ .errno = .HOSTUNREACH, .origin = origin, .icmp_type = icmp_type, .icmp_code = code, .mtu = null, .offender = null };
}

test "icmp: destination unreachable counts, in both families, and nothing else that the network or the machine says" {
    // RFC 792: type 3 with every code but 4, "fragmentation needed", which is about the size and not about who is there.
    for ([_]u8{ 0, 1, 2, 3, 5, 9, 10, 13, 15 }) |code| try testing.expect(worker.saysUnreachable(&report(.icmp, 3, code)));
    try testing.expect(!worker.saysUnreachable(&report(.icmp, 3, 4)));
    // Echo reply, a type nobody uses, source quench, redirect, time exceeded, parameter problem.
    for ([_]u8{ 0, 1, 4, 5, 11, 12 }) |t| try testing.expect(!worker.saysUnreachable(&report(.icmp, t, 0)));
    // RFC 4443: type 1 with any code; not "packet too big", "time exceeded", "parameter problem" or an echo reply.
    for ([_]u8{ 0, 1, 3, 4, 6 }) |code| try testing.expect(worker.saysUnreachable(&report(.icmp6, 1, code)));
    for ([_]u8{ 0, 2, 3, 4, 129 }) |t| try testing.expect(!worker.saysUnreachable(&report(.icmp6, t, 0)));
    // What this machine refused itself, and what nobody knows, under the numbers of an unreachable.
    try testing.expect(!worker.saysUnreachable(&report(.local, 3, 3)));
    try testing.expect(!worker.saysUnreachable(&report(.other, 1, 0)));
}

/// A group of one worker that connects and hears what the network reports. `deinit` after it.
fn client(g: *Group, apps: []app.Peer, address: quic.Address) !void {
    for (apps) |*a| try a.init();
    try app.make(g, testing.allocator, apps, .{ .address = address, .endpoint = app.endpoint(false), .icmp = true, .close_ns = 0 });
}

test "icmp: what the machine refused itself is not counted; a report of another kind, one without an address, one about another interface or beyond the looks ends nobody" {
    // A machine without IPv6 runs the first alone.
    const six = if (udpio.Socket.bind(io, app.any6, .{})) |s| blk: {
        var x = s;
        x.close(io);
        break :blk true;
    } else |_| false;
    for ([_]quic.Address{ app.any4, app.any6 }) |host| {
        if (host == .ip6 and !six) continue;
        var apps: [1]app.Peer = undefined;
        var g: Group = undefined;
        try client(&g, &apps, host);
        defer g.deinit();
        var silent: udpio.Socket = try .bind(io, host, .{});
        defer silent.close(io);
        const there = silent.address();
        var job: Job = .{ .remote = there, .octets = 1, .config = &long };
        try testing.expect(g.post(0, &job.task));
        try testing.expect(try turnUntil(&.{&g}, 200, Count{ .g = &g, .what = .sends, .n = 1 }, Count.reached));
        const w = &g.workers[0];
        var looks: u32 = 8;
        const unreachable_type: u8 = if (host == .ip6) 1 else 3;
        const origin: udpio.ErrorOrigin = if (host == .ip6) .icmp6 else .icmp;

        // A probe above the interface's MTU, refused by this machine: no word of the network.
        var r = report(.local, 0, 0);
        r.errno = .MSGSIZE;
        r.destination = there;
        worker.takeReports(w, &w.socket, w.wildcard, &.{r}, &looks);
        try testing.expectEqual(@as(u64, 0), g.stats(0).icmp_reports);
        // "Time exceeded", about that very address: counted, and that is all.
        r = report(origin, if (host == .ip6) 3 else 11, 0);
        r.destination = there;
        worker.takeReports(w, &w.socket, w.wildcard, &.{r}, &looks);
        try testing.expectEqual(@as(u64, 1), g.stats(0).icmp_reports);
        // "Unreachable" that names no address.
        r = report(origin, unreachable_type, 1);
        worker.takeReports(w, &w.socket, w.wildcard, &.{r}, &looks);
        try testing.expectEqual(@as(u64, 2), g.stats(0).icmp_reports);
        try testing.expectEqual(@as(u32, 8), looks);
        var reports: u64 = 2;
        if (host == .ip6) {
            // The same address on another interface is another host: a look, and nobody found.
            var elsewhere = there;
            elsewhere.ip6.interface = .{ .index = 7 };
            r.destination = elsewhere;
            worker.takeReports(w, &w.socket, w.wildcard, &.{r}, &looks);
            reports += 1;
            try testing.expectEqual(@as(u32, 7), looks);
        }
        // About it, when the looks of this call are used up: counted only.
        r.destination = there;
        var none: u32 = 0;
        worker.takeReports(w, &w.socket, w.wildcard, &.{r}, &none);
        reports += 1;
        try testing.expectEqual(reports, g.stats(0).icmp_reports);
        try testing.expectEqual(@as(u64, 0), g.stats(0).icmp_ended);
        for (0..3) |_| _ = try g.turn(0);
        try testing.expect(waits(&job));
        // And about it, with a look left.
        var one: u32 = 1;
        worker.takeReports(w, &w.socket, w.wildcard, &.{r}, &one);
        try testing.expectEqual(@as(u32, 0), one);
        try testing.expectEqual(@as(u64, 1), g.stats(0).icmp_ended);
        for (0..2) |_| _ = try g.turn(0);
        try testing.expectEqual(.peer_unreachable, job.closed.?);
    }
}

test "icmp: a worker whose socket always has datagrams looks at the queue all the same" {
    var apps: [1]app.Peer = undefined;
    var g: Group = undefined;
    try client(&g, &apps, app.any4);
    defer g.deinit();
    var silent: udpio.Socket = try .bind(io, app.any4, .{});
    var open = true;
    defer if (open) silent.close(io);
    const there = silent.address();
    var job: Job = .{ .remote = there, .octets = 1, .config = &long };
    try testing.expect(g.post(0, &job.task));
    try testing.expect(try turnUntil(&.{&g}, 200, Count{ .g = &g, .what = .sends, .n = 1 }, Count.reached));
    // Nobody is there now, and a datagram of the worker's socket is refused: the report waits.
    silent.close(io);
    open = false;
    const w = &g.workers[0];
    try w.socket.send(io, .{ .to = &there, .data = "x", .segment_size = 0 });
    var tx: udpio.Socket = try .bind(io, app.any4, .{});
    defer tx.close(io);
    const own = g.address();
    // More before each turn than a turn takes: no receive of the worker finds the socket empty.
    var dry = false;
    var turns: usize = 0;
    while (g.stats(0).icmp_ended == 0 and turns < 300) : (turns += 1) {
        for (0..100) |_| try tx.send(io, .{ .to = &own, .data = "x", .segment_size = 0 });
        _ = try g.turn(0);
        var next: c_int = 0;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.ioctl(w.socket.net.handle, linux.T.FIONREAD, @intFromPtr(&next))));
        if (next == 0) dry = true;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    // It was not an empty socket that made the worker look.
    try testing.expect(!dry);
    try testing.expectEqual(@as(u64, 1), g.stats(0).icmp_ended);
    for (0..2) |_| _ = try g.turn(0);
    try testing.expectEqual(.peer_unreachable, job.closed.?);
}

fn turnUntil(groups: []const *Group, most: usize, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !bool {
    for (0..most) |_| {
        if (done(ctx)) return true;
        for (groups) |g| _ = try g.turn(0);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return done(ctx);
}

const Count = struct {
    g: *Group,
    what: enum { sends, icmp_reports, icmp_ended, octets_received },
    n: u64,

    fn reached(c: Count) bool {
        const s = c.g.stats(0);
        return switch (c.what) {
            inline else => |f| @field(s, @tagName(f)),
        } >= c.n;
    }
};

fn waits(j: *const Job) bool {
    return j.state.load(.acquire) == .waiting;
}

test "icmp: of many reports at once eight are looked at; the rest is counted, and its connections end at their next datagram" {
    var apps: [1]app.Peer = undefined;
    var g: Group = undefined;
    try client(&g, &apps, app.any4);
    defer g.deinit();
    // Twelve who are there and say nothing, and a connection under way to each.
    var silent: [12]udpio.Socket = undefined;
    var jobs: [12]Job = undefined;
    var open: usize = 0;
    defer for (silent[0..open]) |*s| s.close(io);
    for (&silent, &jobs) |*s, *j| {
        s.* = try .bind(io, app.any4, .{});
        open += 1;
        j.* = .{ .remote = s.address(), .octets = 1, .config = &long };
        try testing.expect(g.post(0, &j.task));
    }
    try testing.expect(try turnUntil(&.{&g}, 200, Count{ .g = &g, .what = .sends, .n = 12 }, Count.reached));
    const began = Io.Clock.awake.now(io);
    try testing.expectEqual(@as(u64, 0), g.stats(0).icmp_reports);
    // Now none of them is there, and a datagram to each leaves the worker's socket between two of its turns:
    // twelve reports wait in the queue for one look.
    for (silent[0..open]) |*s| s.close(io);
    open = 0;
    const w = &g.workers[0];
    for (&jobs) |*j| {
        // A send may fail with the report of the one before it, which stays in the queue all the same.
        for (0..3) |_| {
            w.socket.send(io, .{ .to = &j.remote, .data = "x", .segment_size = 0 }) catch continue;
            break;
        }
    }
    try testing.expect(try turnUntil(&.{&g}, 20, Count{ .g = &g, .what = .icmp_reports, .n = 12 }, Count.reached));
    for (0..5) |_| _ = try g.turn(0);
    // A second after its first datagram a connection asks again, and that report is looked at by itself: a
    // machine that slow shows nothing here.
    if (began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 600) {
        try testing.expectEqual(@as(u64, 12), g.stats(0).icmp_reports);
        try testing.expectEqual(@as(u64, 8), g.stats(0).icmp_ended);
    }
    try testing.expect(try turnUntil(&.{&g}, 5000, @as([]Job, &jobs), app.allOver));
    for (&jobs) |*j| try testing.expectEqual(.peer_unreachable, j.closed.?);
    try testing.expectEqual(@as(u64, 12), g.stats(0).icmp_ended);
}

test "icmp: the App of a connection that a report ended hears of it at once, not at the connection's next timer" {
    var apps: [1]app.Peer = undefined;
    var g: Group = undefined;
    try client(&g, &apps, app.any4);
    defer g.deinit();
    var held: udpio.Socket = try .bind(io, app.any4, .{});
    var job: Job = .{ .remote = held.address(), .octets = 1, .config = &long };
    held.close(io);
    try testing.expect(g.post(0, &job.task));
    try testing.expect(try turnUntil(&.{&g}, 200, Count{ .g = &g, .what = .icmp_ended, .n = 1 }, Count.reached));
    // The turn that read the report, or the one after it: the next timer of the connection is a second away.
    var turns: usize = 0;
    while (waits(&job) and turns < 2) : (turns += 1) _ = try g.turn(0);
    try testing.expect(!waits(&job));
    try testing.expectEqual(.peer_unreachable, job.closed.?);
}

test "icmp: a report about a server that has answered is counted and ends nothing" {
    var apps: [2]app.Peer = undefined;
    try apps[0].init();
    var far: Group = undefined;
    try app.make(&far, testing.allocator, apps[0..1], .{ .address = app.any4, .endpoint = app.endpoint(true), .close_ns = 0 });
    defer far.deinit();
    var g: Group = undefined;
    try client(&g, apps[1..2], app.any4);
    defer g.deinit();
    var job: Job = .{ .remote = far.address(), .octets = 4_000_000, .stay = true };
    try testing.expect(g.post(0, &job.task));
    try testing.expect(try turnUntil(&.{ &g, &far }, 5000, Count{ .g = &g, .what = .octets_received, .n = 100_000 }, Count.reached));
    // The server's port is nobody's from here on: another socket takes the place of its descriptor.
    const other: linux.fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(other, far.workers[0].socket.net.handle)));
    _ = linux.close(other);
    // The client is in the middle of its transfer, and what it sends next is refused.
    try testing.expect(try turnUntil(&.{&g}, 2000, Count{ .g = &g, .what = .icmp_reports, .n = 1 }, Count.reached));
    for (0..3) |_| _ = try g.turn(0);
    try testing.expectEqual(@as(u64, 0), g.stats(0).icmp_ended);
    try testing.expectEqual(@as(?std.meta.Tag(quic.connection.Closed), null), job.closed);
    try testing.expect(job.state.load(.acquire) != .over);
}

test "icmp: a report at the socket before a move ends who waits there, and one at the new socket ends nobody there" {
    var apps: [1]app.Peer = undefined;
    var g: Group = undefined;
    try client(&g, &apps, .{ .ip4 = .unspecified(0) });
    defer g.deinit();
    // Somebody is there and says nothing: its datagrams wait in a socket nobody reads.
    var silent: udpio.Socket = try .bind(io, app.any4, .{});
    var open = true;
    defer if (open) silent.close(io);
    const there = silent.address();
    var old: Job = .{ .remote = there, .octets = 1, .config = &long };
    try testing.expect(g.post(0, &old.task));
    try testing.expect(try turnUntil(&.{&g}, 200, Count{ .g = &g, .what = .sends, .n = 1 }, Count.reached));
    const began = Io.Clock.awake.now(io);
    // A handshake under way stays where it began.
    const w = &g.workers[0];
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try w.move(.{ .address = null }));
    try testing.expect(w.prior != null);
    // Now nobody is there. A second connection asks from the new socket and is refused at once.
    silent.close(io);
    open = false;
    var new: Job = .{ .remote = there, .octets = 1, .config = &long };
    try testing.expect(g.post(0, &new.task));
    try testing.expect(try turnUntil(&.{&g}, 500, &new, struct {
        fn f(j: *Job) bool {
            return !waits(j);
        }
    }.f));
    try testing.expectEqual(.peer_unreachable, new.closed.?);
    // That report came to the new socket and is about the way from there: the one that waits at the socket before
    // has sent nothing since. (A second from its first datagram it asks again; a machine that slow shows nothing here.)
    if (began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 600) {
        try testing.expect(waits(&old));
        try testing.expectEqual(@as(u64, 1), g.stats(0).icmp_ended);
    }
    // It asks again from the socket before, and the report comes there.
    try testing.expect(try turnUntil(&.{&g}, 5000, &old, struct {
        fn f(j: *Job) bool {
            return !waits(j);
        }
    }.f));
    try testing.expectEqual(.peer_unreachable, old.closed.?);
    try testing.expectEqual(@as(u64, 2), g.stats(0).icmp_ended);
}
