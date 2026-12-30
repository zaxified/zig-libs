// SPDX-License-Identifier: MIT

//! What arrives at a worker: its share of a turn, errors of the socket, and clients that are not simply
//! accepted.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const linux = std.os.linux;
const quic = @import("quic");
const udpio = @import("udpio");
const app = @import("test_app.zig");
const Group = app.Group;
const Peer = app.Peer;
const Pair = app.Pair;
const Job = app.Job;
const io = app.io;
const quiet = app.quiet;

/// A task that runs in every turn of a worker, and has the most that arrived in one.
const Ledger = struct {
    task: Group.Task = .{ .func = f },
    g: *Group,
    turn: u64 = 0,
    seen: [2]u64 = @splat(0),
    most: [2]u64 = @splat(0),
    stop: std.atomic.Value(bool) = .init(false),
    stopped: std.atomic.Value(bool) = .init(false),

    fn f(t: *Group.Task, w: *Group.Worker) void {
        const l: *Ledger = @fieldParentPtr("task", t);
        if (w.counts.turns != l.turn) {
            l.turn = w.counts.turns;
            for (&l.seen, &l.most, [2]u64{ w.counts.handed_in, w.counts.messages }) |*seen, *most, now| {
                most.* = @max(most.*, now - seen.*);
                seen.* = now;
            }
        }
        if (l.stop.load(.acquire) or !l.g.post(w.index, t)) l.stopped.store(true, .release);
    }

    fn end(l: *Ledger) !void {
        l.stop.store(true, .release);
        try app.until(&.{l.g}, l, struct {
            fn f(x: *Ledger) bool {
                return x.stopped.load(.acquire);
            }
        }.f);
    }
};

const Count = struct {
    g: *Group,
    what: enum { handed_in, messages, receive_errors, junk, sends },
    n: u64,

    fn reached(c: Count) bool {
        const s = c.g.stats(0);
        return switch (c.what) {
            inline else => |x| @field(s, @tagName(x)) >= c.n,
        };
    }
};

fn sender() !udpio.Socket {
    return .bind(io, app.any4, .{});
}

test "a share of each turn: what others hand over" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2 });
    defer p.deinit();
    var x = "x".*;
    const batch: quic.endpoint.Batch = .{ .local = p.server.address(), .remote = p.client.address(), .bytes = &x };
    for (0..200) |_| try testing.expect(p.server.workers[0].handover.?.push(&batch));
    var l: Ledger = .{ .g = &p.server };
    try testing.expect(p.server.post(0, &l.task));
    try p.server.start();
    try p.wait(Count{ .g = &p.server, .what = .handed_in, .n = 200 }, Count.reached);
    try l.end();
    try testing.expectEqual(@as(u64, 64), l.most[0]);
}

test "a share of each turn: what the socket has, datagrams alone and runs of them" {
    for ([_]bool{ false, true }) |runs| {
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        const s = &p.server.workers[0].socket;
        var tx = try sender();
        defer tx.close(io);
        if (runs and !(s.gro and tx.gso)) continue;
        const data: [1000]u8 = @splat('x');
        const to = p.server.address();
        // All before the first turn.
        const sends: usize = if (runs) 20 else 200;
        for (0..sends) |_| try tx.send(io, .{ .to = &to, .data = data[0..if (runs) 1000 else 1], .segment_size = if (runs) 100 else 0 });
        var l: Ledger = .{ .g = &p.server };
        try testing.expect(p.server.post(0, &l.task));
        try p.server.start();
        try p.wait(Count{ .g = &p.server, .what = .messages, .n = sends }, Count.reached);
        try l.end();
        try testing.expectEqual(sends, p.server.stats(0).messages);
        // Seven runs of ten are the first that are more than a share; four are taken from the socket at once.
        try testing.expect(l.most[1] <= @as(u64, if (runs) 8 else 64));
    }
}

/// The turns of the first worker in which a client was decided about.
const Slow = struct {
    var worker: *Group.Worker = undefined;
    var turns: [4]u64 = undefined;
    var n: usize = 0;

    fn trap(_: *Peer) void {
        io.sleep(.fromMilliseconds(2), .awake) catch {};
        if (n < turns.len) turns[n] = worker.counts.turns;
        n += 1;
    }
};

test "a share of each turn: clients whose decision takes long come one by one" {
    var p: Pair = .{};
    try p.init(.{ .clients = Slow.turns.len });
    defer p.deinit();
    Slow.worker = &p.server.workers[0];
    Slow.n = 0;
    p.apps[0].trap = Slow.trap;
    try p.client.start();
    var jobs: [Slow.turns.len]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 10 };
    try p.begin(&jobs);
    try p.wait(&p.client, struct {
        fn f(g: *Group) bool {
            for (0..g.workers.len) |i| if (g.stats(i).sends == 0) return false;
            return true;
        }
    }.f);
    try p.server.start();
    try p.wait(@as([]Job, &jobs), app.allOver);
    for (Slow.turns[1..], Slow.turns[0 .. Slow.turns.len - 1]) |later, before| try testing.expect(later > before);
}

/// The turns of a worker in which connections were driven.
const Driven = struct {
    task: Group.Task = .{ .func = f },

    var worker: ?*Group.Worker = null;
    var turns: [6]u64 = undefined;
    var n: usize = 0;

    /// From here on each connection takes its time, and all of them have something to do.
    fn f(_: *Group.Task, w: *Group.Worker) void {
        n = 0;
        worker = w;
        w.app.drive_trap = trap;
        for (w.entries) |slot| if (slot) |entry| w.e.wake(entry.h);
    }

    fn trap(p: *Peer) void {
        io.sleep(.fromMilliseconds(2), .awake) catch {};
        if (n < turns.len) turns[n] = worker.?.counts.turns;
        n += 1;
        if (n == turns.len) p.drive_trap = null;
    }
};

fn settled(jobs: []Job) bool {
    for (jobs) |*j| if (j.state.load(.acquire) != .settled) return false;
    return true;
}

test "a share of each turn: connections that take long have it one by one" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    var jobs: [Driven.turns.len]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 10, .stay = true };
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), settled);
    try quiet(&p.server);
    var x: Driven = .{};
    const before = p.apps[0].turns.load(.acquire);
    try testing.expect(p.server.post(0, &x.task));
    try p.wait(&p, struct {
        fn f(_: *Pair) bool {
            return @atomicLoad(usize, &Driven.n, .acquire) >= Driven.turns.len;
        }
    }.f);
    try testing.expect(p.apps[0].turns.load(.acquire) >= before + jobs.len);
    for (Driven.turns[1..], Driven.turns[0 .. Driven.turns.len - 1]) |later, earlier| try testing.expect(later > earlier);
}

/// The socket was full, and this is what it had not taken.
const Rest = struct {
    task: Group.Task = .{ .func = f },
    to: quic.Address,
    len: usize,

    fn f(t: *Group.Task, w: *Group.Worker) void {
        const x: *Rest = @fieldParentPtr("task", t);
        @memset(w.out[0..x.len], 0);
        w.kept = .{ .t = .{ .local = w.socket.address(), .remote = x.to, .ecn = .not_ect, .len = x.len, .segment_size = 0 }, .at = 0 };
        w.e.blocked = true;
        for (w.entries) |slot| if (slot) |entry| w.e.wake(entry.h);
    }
};

test "a full socket: who has a turn meanwhile has another when there is room, also when the rest is lost" {
    // The second is larger than any UDP datagram.
    for ([_]usize{ 1, 65520 }) |len| {
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        try p.start();
        // One: it has its turn before the socket is tried again, however long a turn takes.
        var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 10, .stay = true }};
        try p.begin(&jobs);
        try p.wait(@as([]Job, &jobs), settled);
        try quiet(&p.server);
        const before = p.apps[0].turns.load(.acquire);
        var x: Rest = .{ .to = p.client.address(), .len = len };
        try testing.expect(p.server.post(0, &x.task));
        // Nothing else would give it one: it rests.
        const Turns = struct { a: *Peer, n: u32 };
        try p.wait(Turns{ .a = &p.apps[0], .n = before + 2 }, struct {
            fn f(c: Turns) bool {
                return c.a.turns.load(.acquire) >= c.n;
            }
        }.f);
        const s = p.server.stats(0);
        try testing.expectEqual(@as(u64, @intFromBool(len != 1)), s.lost);
        try testing.expectEqual(s.lost, s.oversize);
    }
}

/// `testing.io`, but a microsecond passes whenever somebody asks for the time, and never else.
const Slowed = struct {
    var vtable: Io.VTable = undefined;
    var t: std.atomic.Value(u64) = .init(std.time.ns_per_s);

    fn make() Io {
        vtable = io.vtable.*;
        vtable.now = now;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }

    fn now(ctx: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        if (clock != .awake) return io.vtable.now(ctx, clock);
        return .{ .nanoseconds = t.fetchAdd(std.time.ns_per_us, .monotonic) };
    }
};

test "a worker that is rung in every turn still looks at its socket" {
    var peer: Peer = undefined;
    try peer.init();
    peer.restless = true;
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    var g: Group = undefined;
    // On a real clock a turn is interrupted sooner or later, takes its millisecond, and so looks again.
    // The end must not wait for it.
    try g.init(testing.allocator, Slowed.make(), (&peer)[0..1], .{ .address = app.any4, .endpoint = app.endpoint(true), .close_ns = 0 });
    defer g.deinit();
    try g.start();
    try p.client.start();
    var jobs = [_]Job{.{ .remote = g.address(), .octets = 1000 }};
    try p.begin(&jobs);
    try app.until(&.{ &g, &p.client }, @as([]Job, &jobs), app.allOver);
    try testing.expectEqual(@as(u64, 1000), jobs[0].back);
}

/// The turn of the worker in which each of `n` tasks ran, or each of `n` connections had its own.
const Marked = struct {
    const n = 12;
    const Mark = struct {
        task: Group.Task = .{ .func = f },
        turn: u64 = 0,

        fn f(t: *Group.Task, w: *Group.Worker) void {
            const m: *Mark = @fieldParentPtr("task", t);
            m.turn = w.counts.turns;
            _ = Marked.ran.fetchAdd(1, .release);
        }
    };
    /// All of them at once, on the worker's thread: they are there before the first runs.
    const Post = struct {
        task: Group.Task = .{ .func = f },
        g: *Group,
        marks: *[n]Mark,

        fn f(t: *Group.Task, w: *Group.Worker) void {
            const x: *Post = @fieldParentPtr("task", t);
            for (x.marks) |*m| std.debug.assert(x.g.post(w.index, &m.task));
        }
    };
    var ran: std.atomic.Value(u32) = .init(0);
    var driven: std.atomic.Value(u32) = .init(0);
    var turns: [n]u64 = undefined;
    var worker: *Group.Worker = undefined;

    /// All of the connections have something to do, and the first `n` that are driven are noted.
    fn wake(_: *Group.Task, w: *Group.Worker) void {
        worker = w;
        w.app.drive_trap = trap;
        for (w.entries) |slot| if (slot) |entry| w.e.wake(entry.h);
    }

    fn trap(p: *Peer) void {
        const i = driven.load(.monotonic);
        turns[i] = worker.counts.turns;
        if (i + 1 == n) p.drive_trap = null;
        driven.store(i + 1, .release);
    }

    fn all(x: *std.atomic.Value(u32)) bool {
        return x.load(.acquire) == n;
    }
};

test "a share of each turn is as long as `share_ns` says, for what arrives, for tasks and for connections" {
    // Its clock goes on by a microsecond a look, and the worker looks once for each: so time is a number here.
    for ([_]?u64{ null, 5 * std.time.ns_per_us }) |ns| {
        errdefer std.debug.print("share_ns: {?d}\n", .{ns});
        Marked.ran.store(0, .monotonic);
        Marked.driven.store(0, .monotonic);
        var peer: Peer = undefined;
        try peer.init();
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        // One slot: datagrams are counted when they are fetched.
        var o: @import("root.zig").Options = .{ .address = app.any4, .endpoint = app.endpoint(true), .receive_slots = 1, .close_ns = 0 };
        if (ns) |x| o.share_ns = x;
        var g: Group = undefined;
        try g.init(testing.allocator, Slowed.make(), (&peer)[0..1], o);
        defer g.deinit();
        const both = [_]*Group{ &g, &p.client };

        // All before the first turn.
        var tx = try sender();
        defer tx.close(io);
        const to = g.address();
        for (0..100) |_| try tx.send(io, .{ .to = &to, .data = "x" });
        var l: Ledger = .{ .g = &g };
        try testing.expect(g.post(0, &l.task));
        try g.start();
        try p.client.start();
        try app.until(&both, Count{ .g = &g, .what = .messages, .n = 100 }, Count.reached);
        // It has to run in each turn, so nothing else is to be done meanwhile.
        try l.end();

        var marks: [Marked.n]Marked.Mark = @splat(.{});
        var post: Marked.Post = .{ .g = &g, .marks = &marks };
        try testing.expect(g.post(0, &post.task));
        try app.until(&both, &Marked.ran, Marked.all);

        var jobs: [Marked.n]Job = undefined;
        for (&jobs) |*j| j.* = .{ .remote = to, .octets = 10, .stay = true };
        try p.begin(&jobs);
        try app.until(&both, @as([]Job, &jobs), settled);
        var wake: Group.Task = .{ .func = Marked.wake };
        try testing.expect(g.post(0, &wake));
        try app.until(&both, &Marked.driven, Marked.all);

        const last = Marked.n - 1;
        if (ns == null) {
            // By number: nothing takes a millisecond here.
            try testing.expectEqual(@as(u64, 64), l.most[1]);
            try testing.expectEqual(marks[0].turn, marks[last].turn);
            try testing.expectEqual(Marked.turns[0], Marked.turns[last]);
        } else {
            try testing.expect(l.most[1] >= 1 and l.most[1] <= 5);
            for (marks[5..], marks[0 .. marks.len - 5]) |later, before| try testing.expect(later.turn > before.turn);
            for (Marked.turns[5..], Marked.turns[0 .. Marked.n - 5]) |later, before| try testing.expect(later > before);
        }
    }
}

/// One turn after the other of a worker without a thread, until it has had nothing to do for a while.
fn driveQuiet(g: *Group, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !void {
    const began = Io.Clock.awake.now(io);
    var idle: usize = 0;
    while (idle < 50 or !done(ctx)) {
        if (began.durationTo(Io.Clock.awake.now(io)).toSeconds() >= 20) return error.Stuck;
        const sent = g.stats(0).sends;
        const got = g.stats(0).messages;
        if (try g.turn(0) != .again and g.stats(0).sends == sent and g.stats(0).messages == got) {
            idle += 1;
            try io.sleep(.fromMilliseconds(1), .awake);
        } else idle = 0;
    }
}

test "a share of each turn: what arrives takes none of what the connections have" {
    // The clock of the test before: five looks are a share.
    var peer: Peer = undefined;
    try peer.init();
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    var g: Group = undefined;
    try g.init(testing.allocator, Slowed.make(), (&peer)[0..1], .{ .address = app.any4, .endpoint = app.endpoint(true), .receive_slots = 1, .close_ns = 0, .share_ns = 5 * std.time.ns_per_us });
    defer g.deinit();
    try p.client.start();
    var jobs: [Marked.n]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = g.address(), .octets = 10, .stay = true };
    try p.begin(&jobs);
    try driveQuiet(&g, @as([]Job, &jobs), settled);

    var tx = try sender();
    defer tx.close(io);
    const to = g.address();
    for (0..50) |_| try tx.send(io, .{ .to = &to, .data = "x" });
    const w = &g.workers[0];
    for (w.entries) |slot| if (slot) |entry| w.e.wake(entry.h);
    const messages = g.stats(0).messages;
    const driven = peer.turns.load(.acquire);
    _ = try g.turn(0);
    // More is there than it took, so it took all that it may.
    const took = g.stats(0).messages - messages;
    try testing.expect(took >= 3 and took <= 5);
    const had = peer.turns.load(.acquire) - driven;
    try testing.expect(had >= 4 and had <= 5);
}

/// A worker whose decision about a client takes so long that all of them together take longer than a client waits,
/// which is 10 s.
const Crowd = struct {
    const n = 40;
    const cost = 400 * std.time.ns_per_ms;
    var late: u64 = undefined;
    /// Decided about when their clients still had a second.
    var early: usize = undefined;

    fn decide(_: *Peer) void {
        if (Slowed.t.fetchAdd(cost, .monotonic) + cost < late) early += 1;
    }

    fn decided(jobs: []Job) bool {
        for (jobs) |*j| switch (j.state.load(.acquire)) {
            .settled, .over => {},
            else => return false,
        };
        return true;
    }
};

test "a crowd of new clients: who is taken in is answered while others still come" {
    // Both groups on this thread, and time goes on by what a decision costs, or to the next deadline.
    var apps: [2]Peer = undefined;
    for (&apps) |*a| try a.init();
    apps[0].trap = Crowd.decide;
    const o: @import("root.zig").Options = .{ .address = app.any4, .endpoint = app.endpoint(true), .close_ns = 0 };
    var server: Group = undefined;
    try server.init(testing.allocator, Slowed.make(), apps[0..1], o);
    defer server.deinit();
    var client: Group = undefined;
    var oc = o;
    oc.endpoint = app.endpoint(false);
    try client.init(testing.allocator, Slowed.make(), apps[1..2], oc);
    defer client.deinit();
    var jobs: [Crowd.n]Job = undefined;
    for (&jobs) |*j| {
        j.* = .{ .remote = server.address(), .octets = 10, .stay = true };
        try testing.expect(client.post(0, &j.task));
    }
    Crowd.early = 0;
    Crowd.late = Slowed.t.load(.monotonic) + 9 * std.time.ns_per_s;
    const groups = [_]*Group{ &server, &client };
    errdefer for (&jobs, 0..) |*j, i| std.debug.print("client {d}: {t}, closed {?t} with {d}, refused {?}\n", .{ i, j.state.load(.acquire), j.closed, j.code, j.err });
    while (!Crowd.decided(&jobs)) {
        var until: ?quic.Instant = null;
        var busy = false;
        for (groups) |g| {
            const before = g.stats(0).messages + g.stats(0).sends;
            switch (try g.turn(0)) {
                .again => busy = true,
                .wait => |x| if (x.until) |t| {
                    until = @min(until orelse t, t);
                },
                .left => return error.Left,
            }
            busy = busy or g.stats(0).messages + g.stats(0).sends != before;
        }
        if (busy or Crowd.decided(&jobs)) continue;
        // Their clocks began at about the same time.
        const now = @max(server.now(), client.now());
        if ((until orelse return error.Stuck) > now) _ = Slowed.t.fetchAdd(until.? - now, .monotonic);
    }
    var unheard: usize = 0;
    for (&jobs) |*j| unheard += @intFromBool(j.closed != null and j.closed.? == .handshake_timeout);
    // Those it had not come to. Of the others some end later: their next packets wait in the socket behind the crowd, and
    // the server gives up on them meanwhile.
    errdefer std.debug.print("taken in: {d}, never answered: {d} of {d}\n", .{ Crowd.early, unheard, jobs.len });
    try testing.expect(Crowd.early >= 20 and unheard <= jobs.len - Crowd.early);
}

test "share_ns: none and more than 100 ms are refused" {
    var peer: Peer = undefined;
    try peer.init();
    var g: Group = undefined;
    for ([_]u64{ 0, 100 * std.time.ns_per_ms + 1, std.math.maxInt(u64) }) |ns|
        try testing.expectError(error.InvalidConfig, g.init(testing.allocator, io, (&peer)[0..1], .{ .address = app.any4, .endpoint = app.endpoint(true), .share_ns = ns }));
    for ([_]u64{ 1, 100 * std.time.ns_per_ms }) |ns| {
        try g.init(testing.allocator, io, (&peer)[0..1], .{ .address = app.any4, .endpoint = app.endpoint(true), .share_ns = ns });
        g.deinit();
    }
}

test "receives that fail: tried again every 10 ms, a good one makes up for them, and after a hundred it is over" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    const fd = p.server.workers[0].socket.net.handle;
    const good: linux.fd_t = @intCast(linux.dup(fd));
    defer _ = linux.close(good);
    // Receives fail on it with an error no UDP socket has, and it always says that something is there.
    const bad: linux.fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(bad);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(bad, fd)));
    const sleeps = p.server.stats(0).sleeps;
    p.server.workers[0].signal.ring();
    // Nothing else wakes it.
    try p.wait(Count{ .g = &p.server, .what = .receive_errors, .n = 60 }, Count.reached);
    try testing.expect(p.server.stats(0).sleeps - sleeps < 1000);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(good, fd)));
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 1000 }};
    try p.run(&jobs);
    const before = p.server.stats(0).receive_errors;
    const began = Io.Clock.awake.now(io);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(bad, fd)));
    // Whoever rings does not make it try sooner.
    try p.wait(&p.server, struct {
        fn f(g: *Group) bool {
            g.workers[0].signal.ring();
            return @atomicLoad(@TypeOf(g.workers[0].phase), &g.workers[0].phase, .acquire) == .left;
        }
    }.f);
    try testing.expect(began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() >= 900);
    try testing.expectEqual(before + 100, p.server.stats(0).receive_errors);
    try testing.expectError(error.SocketFailed, p.server.wait());
}

test "receives that carry an ICMP report are not held against the socket" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    // More than a socket may fail before it is given up.
    const Fault = @typeInfo(@typeInfo(@FieldType(udpio.Socket, "receive_fault")).optional.child).pointer.child;
    var fault: Fault = .{ .errno = .HOSTUNREACH, .count = 200 };
    p.server.workers[0].socket.receive_fault = &fault;
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 1000 }};
    try p.run(&jobs);
    try p.wait(Count{ .g = &p.server, .what = .receive_errors, .n = 200 }, Count.reached);
}

/// A port of `host` where nobody listens: the kernel answers with ICMP "port unreachable".
fn nobodyAt(host: quic.Address) !quic.Address {
    var s: udpio.Socket = try .bind(io, host, .{});
    defer s.close(io);
    return s.address();
}

test "icmp: a connection to a port where nobody listens ends at once, others go on, and without the option it waits" {
    const long: quic.connection.Config = .{ .handshake_timeout_ms = 20_000 };
    // Long enough that a slow machine still finds the silent one waiting when the other has ended.
    const patient: quic.connection.Config = .{ .handshake_timeout_ms = 1500 };
    const short: quic.connection.Config = .{ .handshake_timeout_ms = 400 };
    const Way = struct { client: quic.Address, host: quic.Address };
    const ways = [_]Way{
        .{ .client = app.any4, .host = app.any4 },
        // One socket for both families, as a client has it: the report about an IPv4 address comes mapped.
        .{ .client = .{ .ip6 = .unspecified(0) }, .host = app.any4 },
        .{ .client = .{ .ip6 = .unspecified(0) }, .host = app.any6 },
    };
    // A machine without IPv6 runs the first alone.
    const six = if (nobodyAt(app.any6)) |_| true else |_| false;
    var ran: usize = 0;
    for (ways) |way| {
        if (!six and way.client == .ip6) continue;
        var p: Pair = .{};
        try p.init(.{ .client_address = way.client, .icmp = true });
        defer p.deinit();
        try p.start();
        ran += 1;
        // Somebody is there and says nothing: its datagrams wait in a socket nobody reads.
        var silent: udpio.Socket = try .bind(io, way.host, .{});
        defer silent.close(io);
        var mute = [_]Job{.{ .remote = silent.address(), .octets = 1, .config = &patient }};
        try p.begin(&mute);
        try p.wait(Count{ .g = &p.client, .what = .sends, .n = 1 }, Count.reached);
        // Twenty seconds would pass before the handshake is given up: it is the report that ends it.
        var jobs = [_]Job{.{ .remote = try nobodyAt(way.host), .octets = 1, .config = &long }};
        try p.begin(&jobs);
        try p.wait(@as([]Job, &jobs), app.allOver);
        try testing.expectEqual(.peer_unreachable, jobs[0].closed.?);
        // The report named another port: the one that waits there is not ended by it.
        try testing.expectEqual(Job.State.waiting, mute[0].state.load(.acquire));
        try p.wait(@as([]Job, &mute), app.allOver);
        try testing.expectEqual(.handshake_timeout, mute[0].closed.?);
        const s = p.client.stats(0);
        try testing.expect(s.icmp_reports >= 1);
        try testing.expectEqual(@as(u64, 1), s.icmp_ended);
        // The socket and the worker are well, and the queue is empty: it sleeps.
        if (way.host.eql(&app.any4)) {
            var good = [_]Job{.{ .remote = p.server.address(), .octets = 1000 }};
            try p.run(&good);
        }
        const before = p.client.stats(0).turns;
        try io.sleep(.fromMilliseconds(100), .awake);
        try testing.expect(p.client.stats(0).turns - before < 50);
    }
    try testing.expectEqual(@as(usize, if (six) ways.len else 1), ran);

    // Without it nothing is heard, and the handshake runs out.
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    var jobs = [_]Job{.{ .remote = try nobodyAt(app.any4), .octets = 1, .config = &short }};
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), app.allOver);
    try testing.expectEqual(.handshake_timeout, jobs[0].closed.?);
    try testing.expectEqual(@as(u64, 0), p.client.stats(0).icmp_reports);
}

test "datagrams the kernel had no room for are counted" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    const s = &p.server.workers[0].socket;
    if (!s.drop_counter) return @import("testkit").skip("this kernel does not count what it drops", .{});
    const small: u32 = 1;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setsockopt(s.net.handle, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&small), 4)));
    var tx = try sender();
    defer tx.close(io);
    const to = p.server.address();
    const data: [1000]u8 = @splat('x');
    for (0..50) |_| try tx.send(io, .{ .to = &to, .data = &data });
    try p.server.start();
    // The count comes with a later datagram that is taken.
    for (0..5000) |_| {
        if (p.server.stats(0).kernel_drops != 0) break;
        try tx.send(io, .{ .to = &to, .data = &data });
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(p.server.stats(0).kernel_drops != 0);
}

/// The endpoint's counts, asked for on its worker.
const Probe = struct {
    task: Group.Task = .{ .func = f },
    stats: quic.endpoint.Stats = undefined,
    done: std.atomic.Value(bool) = .init(false),

    fn f(t: *Group.Task, w: *Group.Worker) void {
        const x: *Probe = @fieldParentPtr("task", t);
        x.stats = w.endpointStats();
        x.done.store(true, .release);
    }

    fn ask(g: *Group) !quic.endpoint.Stats {
        var x: Probe = .{};
        try testing.expect(g.post(0, &x.task));
        // It is on this stack: no way out before it is done.
        while (!x.done.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
        return x.stats;
    }
};

test "a client that is sent a Retry comes back with it" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    p.apps[0].decision = .retry;
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 1000 }};
    try p.run(&jobs);
    try testing.expect(jobs[0].retried);
    try testing.expectEqual(@as(u32, 1), p.opened(0));
    // Where it was reached, with the port: what the connection compares.
    try testing.expect(p.apps[0].shown_local.?.eql(&p.server.address()));
}

test "a client that is not answered, or that cannot be accepted, has no place any more" {
    for ([_]@FieldType(Peer, "decision"){ .ignore, .accept_broken }) |decision| {
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        p.apps[0].decision = decision;
        try p.start();
        var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 1 }};
        try p.begin(&jobs);
        try p.wait(Count{ .g = &p.server, .what = .messages, .n = 1 }, Count.reached);
        const s = try Probe.ask(&p.server);
        try testing.expectEqual(@as(u32, 0), s.waiting + s.connections);
        try testing.expectEqual(decision == .accept_broken, p.server.stats(0).invalid_config != 0);
        p.client.stop(.{});
        try p.wait(@as([]Job, &jobs), app.allOver);
    }
}

test "what looks like a client and is none" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    // An Initial of version 1 with a Destination Connection ID of 8 octets, nothing else, and no packet in it.
    var datagram: [1200]u8 = @splat(0x5a);
    @memcpy(datagram[0..18], &[_]u8{ 0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0x9e });
    var tx = try sender();
    defer tx.close(io);
    const to = p.server.address();
    try tx.send(io, .{ .to = &to, .data = &datagram });
    try p.wait(Count{ .g = &p.server, .what = .junk, .n = 1 }, Count.reached);
    const s = try Probe.ask(&p.server);
    try testing.expectEqual(@as(u32, 0), s.waiting + s.connections);
    try testing.expectEqual(@as(u32, 0), p.opened(0));
}

/// `testing.io`, but it remembers where the last secret octets went, and what they were.
const Recorder = struct {
    var vtable: Io.VTable = undefined;
    var at: [*]const volatile u8 = undefined;
    var copy: [256]u8 = undefined;
    var len: usize = 0;

    fn make() Io {
        vtable = io.vtable.*;
        vtable.randomSecure = randomSecure;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }

    fn randomSecure(ctx: ?*anyopaque, buffer: []u8) Io.RandomSecureError!void {
        try io.vtable.randomSecure(ctx, buffer);
        at = buffer.ptr;
        len = @min(buffer.len, copy.len);
        @memcpy(copy[0..len], buffer[0..len]);
    }
};

const Entropy = struct {
    task: Group.Task = .{ .func = f },
    to: quic.Address,
    still: usize = 0,
    used: bool = false,

    fn f(t: *Group.Task, w: *Group.Worker) void {
        const x: *Entropy = @fieldParentPtr("task", t);
        Recorder.len = 0;
        w.connect(.{ .remote = x.to, .tls = &app.client_tls }, null) catch {};
        // The frame `connect` had is as it left it.
        for (Recorder.copy[0..Recorder.len], 0..) |c, i| x.still += @intFromBool(Recorder.at[i] == c);
        for (w.entries) |slot| if (slot) |entry| {
            const random = w.e.get(entry.h).?.tls.?.engine.client.tls.client_random;
            x.used = std.mem.eql(u8, &random, Recorder.copy[0..random.len]);
        };
    }
};

test "connect draws the entropy of each connection, and leaves nothing of it on the stack" {
    var peer: Peer = undefined;
    try peer.init();
    var g: Group = undefined;
    try g.init(testing.allocator, Recorder.make(), (&peer)[0..1], .{ .address = app.any4, .endpoint = app.endpoint(true) });
    // A group that connects to itself; its first turn is enough.
    var x: Entropy = .{ .to = g.address() };
    {
        defer g.deinit();
        try testing.expect(g.post(0, &x.task));
        try g.start();
        while (g.stats(0).sleeps == 0) try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(Recorder.len != 0 and x.used);
    // A few are the same by chance.
    try testing.expect(x.still < Recorder.len / 2);
}
