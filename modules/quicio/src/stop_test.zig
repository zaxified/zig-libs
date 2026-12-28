// SPDX-License-Identifier: MIT

//! The start and the end of a group: what fails gives everything back, and whoever has a connection, a
//! task or a thread hears of the end.

const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const quic = @import("quic");
const root = @import("root.zig");
const testkit = @import("testkit");
const app = @import("test_app.zig");
const Group = app.Group;
const Peer = app.Peer;
const Pair = app.Pair;
const Job = app.Job;
const world = @import("test_world.zig");
const World = world.World;
const second = std.time.ns_per_s;

/// Whether every worker of `g` has left. Only then may its thread be joined without a watchdog.
fn left(g: *Group) bool {
    for (g.workers) |*w| if (@atomicLoad(@TypeOf(w.phase), &w.phase, .acquire) != .left) return false;
    return true;
}

fn settled(jobs: []Job) bool {
    for (jobs) |*j| if (j.state.load(.acquire) != .settled) return false;
    return true;
}

test "start: a step that fails gives everything back" {
    var apps: [2]Peer = undefined;
    for (&apps) |*x| try x.init();
    defer Group.Worker.fail_step = 0;
    const descriptors = app.descriptors();
    var steps: u32 = 1;
    while (true) : (steps += 1) {
        Group.Worker.fail_step = steps;
        var g: Group = undefined;
        app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) }) catch |err| {
            try testing.expectEqual(error.SystemResources, err);
            try testing.expectEqual(descriptors, app.descriptors());
            continue;
        };
        try testing.expect(app.descriptors() != descriptors);
        g.deinit();
        try testing.expectEqual(descriptors, app.descriptors());
        break;
    }
    // Two for each worker, and none was left over.
    try testing.expectEqual(@as(u32, 5), steps);
}

test "start: a thread that cannot be made stops the others" {
    for (1..4) |k| {
        var apps: [3]Peer = undefined;
        for (&apps) |*x| try x.init();
        var g: Group = undefined;
        try app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) });
        defer g.deinit();
        g.fail_thread = k;
        try testing.expectError(error.SystemResources, g.start());
        try testing.expect(g.draining());
        try testing.expectError(error.AlreadyStarted, g.start());
        for (g.threads) |t| try testing.expect(t == null);
    }
}

test "init: an allocation that fails for one of two workers gives everything back" {
    const f = struct {
        fn f(gpa: std.mem.Allocator, apps: []Peer) !void {
            var g: Group = undefined;
            try app.make(&g, gpa, apps, .{ .address = app.any4, .endpoint = app.endpoint(true), .receive_slots = 1, .handed = 1 });
            g.deinit();
        }
    }.f;
    var apps: [2]Peer = undefined;
    for (&apps) |*x| try x.init();
    try testing.checkAllAllocationFailures(testing.allocator, f, .{&apps});
}

test "stop under load: every peer hears the code, every Conn is gone, and all have left" {
    var p: Pair = .{};
    try p.init(.{ .servers = 4, .clients = 8 });
    defer p.deinit();
    try p.start();
    var jobs: [40]Job = undefined;
    // More than there is time for.
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 1 << 40 };
    try p.begin(&jobs);
    try p.wait(&p, struct {
        fn f(x: *Pair) bool {
            var n: u32 = 0;
            for (0..4) |i| n += x.opened(i);
            return n == 40;
        }
    }.f);
    p.server.stop(.{});
    // Again, and later: the first one holds.
    p.server.stop(.{ .grace_ns = 1000 * second });
    try p.wait(&p.server, left);
    try p.server.wait();
    try p.server.wait();
    try p.wait(@as([]Job, &jobs), app.allOver);
    for (0..4) |i| try testing.expectEqual(p.opened(i), p.goneAt(i));
    for (&jobs) |*j| {
        try testing.expectEqual(.peer, j.closed.?);
        // The code of the App, or in the handshake what stands for it (APPLICATION_ERROR).
        try testing.expect(j.code == 7 or j.code == 0xc);
    }
}

test "stop with a grace: what goes on may end, nobody new comes, and the end is when the last has gone" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2, .clients = 4 });
    defer p.deinit();
    try p.start();
    var jobs: [8]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 1000, .stay = true };
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), settled);
    try testing.expect(!p.server.draining());
    const Turns = struct {
        p: *Pair,
        n: usize = 0,
        fn all(x: @This()) u32 {
            return x.p.apps[0].turns.load(.acquire) + x.p.apps[1].turns.load(.acquire);
        }
        fn each(x: @This()) bool {
            return x.all() >= x.n;
        }
    };
    // Nothing of the beginning is left that would give them a turn.
    try app.quiet(&p.server);
    const before = (Turns{ .p = &p }).all();
    p.server.stop(.{ .grace_ns = 3600 * second });
    try testing.expect(p.server.draining());
    // Nothing else happens here, and each App hears of it.
    try p.wait(Turns{ .p = &p, .n = before + jobs.len }, Turns.each);
    var late = [_]Job{.{ .remote = p.server.address(), .octets = 1 }};
    try p.begin(&late);
    try p.wait(@as([]Job, &late), app.allOver);
    try testing.expectEqual(.peer, late[0].closed.?);
    try testing.expectEqual(@as(u62, 2), late[0].code);
    try testing.expect(!left(&p.server));
    for (&jobs) |*j| {
        try testing.expectEqual(Job.State.settled, j.state.load(.acquire));
        j.leave.store(true, .release);
        j.link.wake();
    }
    try p.wait(&p.server, left);
    try p.wait(@as([]Job, &jobs), app.allOver);
    // They ended it themselves.
    for (&jobs) |*j| try testing.expectEqual(.local, j.closed.?);
}

test "stop: an App that never finishes with a connection is left, and its Conn is gone" {
    var p: Pair = .{};
    try p.init(.{ .close_ns = 50 * std.time.ns_per_ms });
    defer p.deinit();
    p.apps[0].clings = true;
    p.apps[0].greedy = true;
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 10 }};
    try p.run(&jobs);
    try testing.expectEqual(@as(u32, 0), p.goneAt(0));
    p.server.stop(.{ .grace_ns = 50 * std.time.ns_per_ms });
    try p.wait(&p.server, left);
    try testing.expectEqual(@as(u32, 1), p.goneAt(0));
}

test "an App that says nothing more after the end of a connection: its Conn is gone all the same" {
    var p: Pair = .{};
    try p.init(.{ .connections = 2 });
    defer p.deinit();
    p.apps[0].clings = true;
    try p.start();
    // More than there are places for.
    for (1..6) |i| {
        // A time that is over is no reason to keep it either.
        p.apps[0].late = i > 3;
        var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 10 }};
        try p.run(&jobs);
        if (i < 2) continue;
        // The next one needs the place.
        const Freed = struct { p: *const Pair, n: usize };
        try p.wait(Freed{ .p = &p, .n = i - 1 }, struct {
            fn f(x: Freed) bool {
                return x.p.goneAt(0) >= x.n;
            }
        }.f);
    }
}

const Later = struct {
    g: *Group,
    stopped: std.atomic.Value(bool) = .init(false),

    fn f(l: *Later) void {
        app.io.sleep(.fromMilliseconds(30), .awake) catch {};
        l.stopped.store(true, .release);
        l.g.stop(.{});
    }
};

test "wait: not before the threads have ended" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2 });
    defer p.deinit();
    try p.start();
    var l: Later = .{ .g = &p.server };
    const t = try std.Thread.spawn(.{}, Later.f, .{&l});
    defer t.join();
    try p.server.wait();
    try testing.expect(l.stopped.load(.acquire) and left(&p.server));
}

test "stop before the start: the threads end by themselves" {
    var apps: [2]Peer = undefined;
    for (&apps) |*x| try x.init();
    var g: Group = undefined;
    try app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) });
    defer g.deinit();
    g.stop(.{});
    try g.start();
    try app.until(&.{&g}, &g, left);
    try g.wait();
}

test "run: threads of the caller" {
    var apps: [2]Peer = undefined;
    for (&apps) |*x| try x.init();
    var g: Group = undefined;
    try app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) });
    defer g.deinit();
    var threads: [2]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, struct {
        fn f(x: *Group, k: usize) void {
            x.run(k) catch unreachable;
        }
    }.f, .{ &g, i });
    var jobs: [4]Job = undefined;
    for (&jobs, 0..) |*j, i| {
        j.* = .{ .remote = g.address(), .octets = 1000 };
        try testing.expect(g.post(i % 2, &j.task));
    }
    const over = app.until(&.{&g}, @as([]Job, &jobs), app.allOver);
    g.stop(.{});
    for (threads) |t| t.join();
    try over;
    for (&jobs) |*j| try testing.expectEqual(j.octets, j.back);
}

test "deinit with connections open: both ends hear of it" {
    var p: Pair = .{};
    try p.init(.{});
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 10, .stay = true }};
    {
        defer p.client.deinit();
        {
            defer p.server.deinit();
            try p.start();
            try p.begin(&jobs);
            try p.wait(@as([]Job, &jobs), settled);
        }
        try app.until(&.{&p.client}, @as([]Job, &jobs), app.allOver);
    }
    try testing.expectEqual(.peer, jobs[0].closed.?);
    try testing.expectEqual(@as(u62, 7), jobs[0].code);
    try testing.expectEqual(@as(u32, 1), p.goneAt(0));
    try testing.expectEqual(@as(u32, 1), p.goneAt(Pair.most));
}

const Errand = struct {
    task: Group.Task = .{ .func = f },
    runs: u32 = 0,

    fn f(t: *Group.Task, _: *Group.Worker) void {
        const e: *Errand = @fieldParentPtr("task", t);
        e.runs += 1;
    }
};

const Postman = struct {
    g: *Group,
    errands: [5000]Errand = @splat(.{}),
    taken: u32 = 0,
    first_refused: ?usize = null,

    fn run(p: *Postman) void {
        for (&p.errands, 0..) |*e, i| {
            if (p.g.post(i % p.g.workers.len, &e.task)) p.taken += 1 else if (p.first_refused == null) {
                p.first_refused = i;
            }
        }
    }
};

test "post while the group stops: each task is run once, or was not taken" {
    for (0..5) |_| {
        var apps: [2]Peer = undefined;
        for (&apps) |*x| try x.init();
        var g: Group = undefined;
        try app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) });
        var men: [2]*Postman = undefined;
        for (&men) |*m| {
            m.* = try testing.allocator.create(Postman);
            m.*.* = .{ .g = &g };
        }
        defer for (men) |m| testing.allocator.destroy(m);
        {
            defer g.deinit();
            try g.start();
            var threads: [2]std.Thread = undefined;
            for (&threads, men) |*t, m| t.* = try std.Thread.spawn(.{}, Postman.run, .{m});
            g.stop(.{});
            for (threads) |t| t.join();
            try app.until(&.{&g}, &g, left);
            var e: Errand = .{};
            try testing.expect(!g.post(0, &e.task));
        }
        for (men) |m| {
            var ran: u32 = 0;
            for (&m.errands) |*e| {
                try testing.expect(e.runs <= 1);
                ran += e.runs;
            }
            try testing.expectEqual(m.taken, ran);
        }
    }
}

test "post to a group that never starts: deinit runs it, and it cannot connect" {
    var apps: [1]Peer = undefined;
    try apps[0].init();
    var g: Group = undefined;
    try app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) });
    var e: Errand = .{};
    var j: Job = .{ .remote = app.any4, .octets = 1 };
    try testing.expect(g.post(0, &e.task));
    try testing.expect(g.post(0, &j.task));
    g.deinit();
    try testing.expectEqual(@as(u32, 1), e.runs);
    try testing.expectEqual(Job.State.refused, j.state.load(.acquire));
}

const Chain = struct {
    first: Group.Task = .{ .func = begin },
    links: [6]Link,
    g: *Group,

    const Link = struct { task: Group.Task = .{ .func = follow }, c: *Chain, i: usize, to: usize, taken: bool = false, runs: u32 = 0 };

    /// Each link posts the next one, to the worker it names.
    fn begin(t: *Group.Task, _: *Group.Worker) void {
        const c: *Chain = @fieldParentPtr("first", t);
        c.post(0);
    }

    fn follow(t: *Group.Task, _: *Group.Worker) void {
        const l: *Link = @fieldParentPtr("task", t);
        l.runs += 1;
        if (l.i + 1 < l.c.links.len) l.c.post(l.i + 1);
    }

    fn post(c: *Chain, i: usize) void {
        c.links[i].taken = c.g.post(c.links[i].to, &c.links[i].task);
    }
};

test "tasks that deinit runs, and that post to other workers: each is run, or was not taken" {
    for (0..3) |fail| {
        var apps: [2]Peer = undefined;
        for (&apps) |*x| try x.init();
        var g: Group = undefined;
        try app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) });
        var c: Chain = .{ .g = &g, .links = undefined };
        for (&c.links, 0..) |*l, i| l.* = .{ .c = &c, .i = i, .to = i % 2 };
        {
            defer g.deinit();
            // Which of the threads cannot be made; 0: the group never starts.
            if (fail != 0) {
                g.fail_thread = fail;
                try testing.expectError(error.SystemResources, g.start());
            }
            // The first worker has left by then, or never ran.
            try testing.expect(g.post(1, &c.first));
        }
        for (&c.links) |*l| try testing.expectEqual(@as(u32, @intFromBool(l.taken)), l.runs);
        // The first worker never ran, so it is asked first: what the second posts to it comes too late.
        try testing.expect(!c.links[0].taken);
    }
    // And in the direction in which there is still time.
    var apps: [2]Peer = undefined;
    for (&apps) |*x| try x.init();
    var g: Group = undefined;
    try app.make(&g, testing.allocator, &apps, .{ .address = app.any4, .endpoint = app.endpoint(true) });
    var c: Chain = .{ .g = &g, .links = undefined };
    for (&c.links, 0..) |*l, i| l.* = .{ .c = &c, .i = i, .to = 1 - i % 2 };
    try testing.expect(g.post(0, &c.first));
    g.deinit();
    for (&c.links) |*l| try testing.expectEqual(@as(u32, @intFromBool(l.taken)), l.runs);
    try testing.expect(c.links[0].taken and !c.links[1].taken);
}

const Turnstile = struct {
    task: Group.Task = .{ .func = f },
    turn: u64 = 0,
    order: u32 = 0,
    slow: bool,
    done: *std.atomic.Value(u32),

    fn f(t: *Group.Task, w: *Group.Worker) void {
        const x: *Turnstile = @fieldParentPtr("task", t);
        if (x.slow) app.io.sleep(.fromMilliseconds(2), .awake) catch {};
        x.turn = w.counts.turns;
        x.order = x.done.fetchAdd(1, .release);
    }
};

test "post: a flood of tasks has a share of each turn, in number and in time, and the rest is not forgotten" {
    for ([_]bool{ false, true }) |slow| {
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        var done: std.atomic.Value(u32) = .init(0);
        var tasks: [500]Turnstile = @splat(.{ .slow = slow, .done = &done });
        const many = tasks[0..if (slow) 20 else tasks.len];
        // All there before the first turn, and nothing else ever wakes this worker.
        for (many) |*t| try testing.expect(p.server.post(0, &t.task));
        try p.start();
        const Done = struct { done: *std.atomic.Value(u32), n: usize };
        try p.wait(Done{ .done = &done, .n = many.len }, struct {
            fn f(x: Done) bool {
                return x.done.load(.acquire) == x.n;
            }
        }.f);
        for (many, 0..) |*t, i| {
            try testing.expectEqual(i, t.order);
            // 64, or one that takes longer than the share.
            const share: usize = if (slow) 1 else 64;
            if (i >= share) try testing.expect(t.turn > many[i - share].turn);
        }
        // And not one each.
        if (!slow) try testing.expect(many[many.len - 1].turn - many[0].turn < many.len - 1);
    }
}

test "a socket that breaks while its worker waits for the others: they have their time all the same" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2, .clients = 1, .steering = .off });
    defer p.deinit();
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 10, .stay = true }};
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), settled);
    const idle: usize = if (p.opened(0) == 0) 0 else 1;
    p.server.stop(.{ .grace_ns = 3600 * second });
    // The worker without a connection has said that it is ready to leave.
    try p.wait(&p.server, struct {
        fn f(g: *Group) bool {
            return g.shared.arrived.load(.acquire) == 1;
        }
    }.f);
    const other: linux.fd_t = @intCast(linux.eventfd(1, linux.EFD.CLOEXEC));
    defer _ = linux.close(other);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(other, p.server.workers[idle].socket.net.handle)));
    p.server.workers[idle].signal.ring();
    try p.wait(&p.server, left);
    try testing.expectError(error.SocketFailed, p.server.wait());
    try testing.expectEqual(@as(u32, 2), p.server.shared.arrived.load(.acquire));
    try p.wait(@as([]Job, &jobs), app.allOver);
}

test "a worker whose socket is broken ends the group, and wait says why" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2, .clients = 8 });
    defer p.deinit();
    try p.start();
    var jobs: [16]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 100, .stay = true };
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), settled);
    // The descriptor is no socket any more, and says that there is something to read.
    const other: linux.fd_t = @intCast(linux.eventfd(1, linux.EFD.CLOEXEC));
    defer _ = linux.close(other);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(other, p.server.workers[1].socket.net.handle)));
    p.server.workers[1].signal.ring();
    try p.wait(&p.server, left);
    try testing.expectError(error.SocketFailed, p.server.wait());
    for (0..2) |i| try testing.expectEqual(p.opened(i), p.goneAt(i));
    // Those of the other worker hear it from it.
    var told: u32 = 0;
    for (0..20_000) |_| {
        told = 0;
        for (&jobs) |*j| told += @intFromBool(j.state.load(.acquire) == .over);
        if (told >= p.opened(0)) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectEqual(p.opened(0), told);
}

/// Holds a worker until `go`.
const Hold = struct {
    task: Group.Task = .{ .func = f },
    there: std.atomic.Value(bool) = .init(false),
    go: std.atomic.Value(bool) = .init(false),

    fn f(t: *Group.Task, _: *Group.Worker) void {
        const h: *Hold = @fieldParentPtr("task", t);
        h.there.store(true, .release);
        while (!h.go.load(.acquire)) app.io.sleep(.fromMilliseconds(1), .awake) catch {};
    }

    fn standing(h: *Hold) bool {
        return h.there.load(.acquire);
    }
};

test "a worker that may not wait any more closes its connections, also when its socket was full" {
    for ([_]bool{ false, true }) |full| {
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        try p.start();
        var jobs: [3]Job = undefined;
        for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 100, .stay = true };
        try p.begin(&jobs);
        try p.wait(@as([]Job, &jobs), settled);
        // The limit is the process's, so the clients must not wait either until it is as before.
        var hold: Hold = .{};
        defer hold.go.store(true, .release);
        try testing.expect(p.client.post(0, &hold.task));
        try p.wait(&hold, Hold.standing);
        var old: linux.rlimit = undefined;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &old)));
        {
            // ppoll takes no more descriptors than a process may have.
            const one: linux.rlimit = .{ .cur = 1, .max = old.max };
            try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &one)));
            defer _ = linux.setrlimit(.NOFILE, &old);
            var fds: [2]linux.pollfd = @splat(.{ .fd = -1, .events = 0, .revents = 0 });
            if (linux.errno(linux.poll(&fds, fds.len, 0)) != .INVAL) return testkit.skip("the limit on descriptors does not reach the kernel", .{});
            var fill: Fill = .{ .full = full };
            try testing.expect(p.server.post(0, &fill.task));
            try p.wait(&p.server, left);
        }
        try testing.expectError(error.WaitRefused, p.server.wait());
        hold.go.store(true, .release);
        // One of them cannot be reached, and the others hear of it.
        try p.wait(@as([]Job, &jobs), struct {
            fn f(x: []Job) bool {
                var n: usize = 0;
                for (x) |*j| n += @intFromBool(j.state.load(.acquire) == .over);
                return n == x.len - 1;
            }
        }.f);
        p.client.stop(.{});
        try p.wait(@as([]Job, &jobs), app.allOver);
        var told: usize = 0;
        for (&jobs) |*j| if (j.closed.? == .peer) {
            told += 1;
            try testing.expectEqual(@as(u62, 7), j.code);
        };
        try testing.expectEqual(jobs.len - 1, told);
    }
}

const Fill = struct {
    task: Group.Task = .{ .func = f },
    full: bool,

    fn f(t: *Group.Task, w: *Group.Worker) void {
        const x: *Fill = @fieldParentPtr("task", t);
        var n: usize = 0;
        for (w.entries) |slot| if (slot) |entry| {
            // To the one in the middle nothing can be sent: one more is behind it in every order.
            if (n == 1) w.e.get(entry.h).?.path.remote = .{ .ip6 = .loopback(9) };
            n += 1;
            if (x.full) w.e.hold(entry.h);
        };
    }
};

/// Every block given back is searched for what a client has sent.
const Spy = struct {
    child: std.mem.Allocator,
    seen: std.atomic.Value(u32) = .init(0),

    fn allocator(s: *Spy) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *Spy = @ptrCast(@alignCast(ctx));
        return s.child.rawAlloc(n, a, ra);
    }

    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *Spy = @ptrCast(@alignCast(ctx));
        // Whatever part of it a packet had, and a later one did not cover.
        var at: usize = 0;
        while (at < 30_000) : (at += 250) if (std.mem.find(u8, m, app.pattern[at..][0..32]) != null) {
            _ = s.seen.fetchAdd(1, .monotonic);
        };
        s.child.rawFree(m, a, ra);
    }
};

test "the end: nothing of what users sent is left in memory that is given back" {
    // In the slots of one worker; then each packet passes through those of one and the slabs of the other.
    for ([_]usize{ 1, 2 }) |workers| {
        if (workers == 2) try app.needSteering();
        var spy: Spy = .{ .child = testing.allocator };
        var apps: [2]Peer = undefined;
        for (&apps) |*x| try x.init();
        var g: Group = undefined;
        try app.make(&g, spy.allocator(), apps[0..workers], .{ .address = app.any4, .endpoint = app.endpoint(true) });
        if (workers == 2) try g.workers[0].socket.attachCidSteering(.{ .xor = g.workers[0].cfg.cid_mask ^ 1 });
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        {
            defer g.deinit();
            try g.start();
            try p.client.start();
            // More than the first sending window: packets with a short header must follow, and only those are
            // steered to the wrong worker. What goes out with the end of the handshake may be steered by its addresses.
            var jobs = [_]Job{.{ .remote = g.address(), .octets = 30_000 }};
            try p.begin(&jobs);
            try app.until(&.{ &g, &p.client }, @as([]Job, &jobs), app.allOver);
            try testing.expectEqual(@as(u64, 30_000), jobs[0].back);
            if (workers == 2) try testing.expect(g.stats(0).handed_in + g.stats(1).handed_in != 0);
        }
        try testing.expectEqual(@as(u32, 0), spy.seen.load(.monotonic));
    }
}

test "the end: the keys the group drew are gone" {
    var peer: Peer = undefined;
    try peer.init();
    var g: Group = undefined;
    try app.make(&g, testing.allocator, (&peer)[0..1], .{ .address = app.any4, .endpoint = app.endpoint(true) });
    const at: *const volatile [@sizeOf(@TypeOf(g.keys))]u8 = @ptrCast(&g.keys);
    const drawn = at.*;
    g.deinit();
    // It tells in ReleaseFast: in the safe modes `undefined` is written over them too.
    var still: usize = 0;
    for (drawn, 0..) |k, i| still += @intFromBool(at[i] == k);
    // A few are the same by chance.
    try testing.expect(still < drawn.len / 4);
}

// ── the phases of the end, turn by turn ─────────────────────────────────────

test "a worker whose App still waits for something rests meanwhile, and does not move any more" {
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    x.apps[1].busy.store(true, .release);
    x.middle.stop(.{});
    const w = x.worker();
    for (0..1000) |_| {
        _ = try x.middle.turn(0);
        if (w.phase == .emptying) break;
    }
    try testing.expectEqual(.emptying, w.phase);
    try testing.expect(try x.middle.turn(0) == .wait);
    // As after an end that nobody had asked for: nothing but the phase speaks.
    x.middle.shared.stop_at.store(std.math.maxInt(u64), .release);
    try testing.expectError(error.Closing, w.move(.{ .address = world.ip4(2) }));
    x.middle.stop(.{});
    x.apps[1].busy.store(false, .release);
    try testing.expect(try x.middle.turn(0) == .left);
}

test "while it drains a worker sleeps no longer than its grace" {
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    x.middle.stop(.{ .grace_ns = second });
    const wait = for (0..100) |_| {
        const next = try x.middle.turn(0);
        if (next == .wait) break next.wait;
    } else return error.Restless;
    try testing.expect(wait.until.? <= x.middle.shared.stop_at.load(.acquire));
}

test "a full socket holds up the end for a connection that has not been told, and not for one that is over" {
    // One is over and its App does not let go of it, the other was closed by its peer while it waited for room.
    {
        var x: World = .{};
        try x.init(.{ .out = 2 });
        defer x.deinit();
        const w = x.worker();
        for ([_]*Group{ &x.middle, &x.far }) |g| g.shared.close_ns = 3600 * second;
        x.apps[1].clings = true;
        const first = world.connection(w, &x.out[0]);
        const other = world.connection(w, &x.out[1]);
        x.out[0].leave.store(true, .release);
        x.out[0].link.wake();
        while (!first.isOver()) try x.round();
        for (0..5) |_| _ = try x.middle.turn(0);
        try x.fill(&x.out[1], &w.socket, 200);
        try testing.expect(!first.finished());
        x.far.stop(.{});
        for (0..10_000) |_| {
            w.socket.again_faults = 200;
            _ = try x.middle.turn(0);
            _ = try x.far.turn(0);
            if (first.finished() and other.state == .draining) break;
            try app.io.sleep(.fromMilliseconds(1), .awake);
        } else return error.Stuck;
        try testing.expect(w.live == 2 and w.e.blocked);
        x.middle.stop(.{});
        for (0..20) |_| {
            w.socket.again_faults = 200;
            if (try x.middle.turn(0) == .left) break;
        } else return error.Held;
    }
    // One in the middle of its handshake, whose first packets did not fit.
    {
        var x: World = .{};
        try x.init(.{ .out = 0 });
        defer x.deinit();
        const w = x.worker();
        x.middle.shared.close_ns = 3600 * second;
        var silent = try world.bound(world.ip4(1), .{});
        defer silent.close(app.io);
        w.socket.again_faults = 200;
        try x.post(&x.middle, &x.out[0], silent.address());
        for (0..5) |_| _ = try x.middle.turn(0);
        try testing.expect(w.kept != null);
        x.middle.stop(.{});
        for (0..20) |_| try testing.expect(try x.middle.turn(0) != .left);
        const sends = x.middle.stats(0).sends;
        w.socket.again_faults = 0;
        for (0..20) |_| {
            if (try x.middle.turn(0) == .left) break;
        } else return error.Held;
        // What was kept, and the close.
        try testing.expect(x.middle.stats(0).sends >= sends + 2);
    }
}

test "what a worker did in the turn in which it failed is in its figures" {
    var x: World = .{};
    try x.init(.{ .takes = true, .out = 0 });
    defer x.deinit();
    const w = x.worker();
    var data: [100]u8 = @splat(0x55);
    world.arrives(w, world.at(world.ip4(1), 9), &data, null);
    try world.breakIt(&w.socket);
    w.strange = 99;
    _ = try x.middle.turn(0);
    try testing.expectEqual(@as(?root.RunError, error.SocketFailed), w.failed);
    x.middle.end();
    // A stateless reset, for a connection it does not know.
    try testing.expectEqual(@as(u64, 1), x.middle.stats(0).resets);
}

test "the figures of a worker are those of its connections, however many turns follow" {
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    const c = world.connection(x.worker(), &x.out[0]);
    try testing.expect(try x.carries(&x.middle, &x.out[0]));
    try x.quiet();
    const s = x.middle.stats(0);
    inline for (.{ "packets_sent", "packets_received", "packets_lost", "octets_sent", "octets_received" }) |name| try testing.expectEqual(@field(c.stats, name), @field(s, name));
}

test "octets of nobody's are counted once, however many turns follow" {
    var x: World = .{};
    try x.init(.{ .takes = true, .out = 0 });
    defer x.deinit();
    var data: [100]u8 = @splat(0x55);
    for (1..4) |n| {
        world.arrives(x.worker(), world.at(world.ip4(1), 9), &data, null);
        for (0..3) |_| _ = try x.middle.turn(0);
        try testing.expectEqual(n * data.len, x.middle.stats(0).unproved_octets_received);
    }
}
