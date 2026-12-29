// SPDX-License-Identifier: MIT

//! Workers driven by a loop of the caller's, through `Group.turn`.

const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const root = @import("root.zig");
const app = @import("test_app.zig");
const Group = app.Group;
const Pair = app.Pair;
const Job = app.Job;
const Loop = app.Loop;
const second = std.time.ns_per_s;

/// The servers of `p` on one thread, which `join` waits for with a watchdog.
fn begin(p: *Pair, l: *Loop) !std.Thread {
    try p.client.start();
    return std.Thread.spawn(.{}, Loop.main, .{l});
}

fn settled(jobs: []Job) bool {
    for (jobs) |*j| if (j.state.load(.acquire) != .settled) return false;
    return true;
}

test "one thread drives two workers: with poll, with epoll, and without ever waiting" {
    for (std.enums.values(Loop.How)) |how| {
        errdefer std.debug.print("how: {t}\n", .{how});
        var p: Pair = .{};
        try p.init(.{ .servers = 2, .clients = 16 });
        defer p.deinit();
        var l: Loop = .{ .group = &p.server, .how = how };
        const t = try begin(&p, &l);
        var jobs: [32]Job = undefined;
        for (&jobs, 0..) |*j, i| j.* = .{ .remote = p.server.address(), .octets = 1 + i * 20_000 };
        {
            errdefer {
                p.server.stop(.{});
                t.join();
            }
            try p.run(&jobs);
            for (0..2) |i| try testing.expect(p.opened(i) != 0);
            // One that rests is woken by a stop, and by a task of another thread.
            if (how != .busy) try app.quiet(&p.server);
            var hello: Hello = .{};
            try testing.expect(p.server.post(1, &hello.task));
            try p.wait(&hello, Hello.seen);
        }
        p.server.stop(.{});
        try p.wait(&l, Loop.over);
        t.join();
        try testing.expectEqual(@as(?root.RunError, null), l.err);
        try p.server.wait();
        for (0..2) |i| try testing.expectEqual(p.opened(i), p.goneAt(i));
        try testing.expectEqual(how != .busy, l.waits.load(.acquire) != 0);
        // Again is allowed, and says the same.
        try testing.expectEqual(root.Next.left, try p.server.turn(0));
        var late: Hello = .{};
        try testing.expect(!p.server.post(0, &late.task));
    }
}

const Hello = struct {
    task: Group.Task = .{ .func = f },
    ran: std.atomic.Value(bool) = .init(false),

    fn f(t: *Group.Task, _: *Group.Worker) void {
        const h: *Hello = @fieldParentPtr("task", t);
        h.ran.store(true, .release);
    }

    fn seen(h: *Hello) bool {
        return h.ran.load(.acquire);
    }
};

test "a loop that rests costs nothing: no turn without a reason, also behind a wake" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    var l: Loop = .{ .group = &p.server, .how = .poll };
    const t = try begin(&p, &l);
    defer t.join();
    defer p.server.stop(.{});
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 1000, .stay = true }};
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), settled);
    // It comes to an end, or the eventfd was not read and ends every wait.
    for (0..3) |_| {
        var hello: Hello = .{};
        try testing.expect(p.server.post(0, &hello.task));
        try p.wait(&hello, Hello.seen);
        try app.quiet(&p.server);
    }
}

test "stop with a grace: a worker of the loop waits for the others, and each connection sees it" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2, .clients = 4 });
    defer p.deinit();
    var l: Loop = .{ .group = &p.server, .how = .epoll };
    const t = try begin(&p, &l);
    defer {
        p.server.stop(.{});
        t.join();
    }
    var jobs: [8]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 1000, .stay = true };
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), settled);
    p.server.stop(.{ .grace_ns = 3600 * second });
    try testing.expect(!l.over());
    for (&jobs) |*j| {
        j.leave.store(true, .release);
        j.link.wake();
    }
    try p.wait(@as([]Job, &jobs), app.allOver);
    try p.wait(&l, Loop.over);
    try p.server.wait();
}

test "a worker leaves when its App is idle, not before, and until then its tasks run" {
    // With threads, with a loop, and when an error ends it.
    for ([_]enum { threads, loop, broken }{ .threads, .loop, .broken }) |way| {
        errdefer std.debug.print("way: {t}\n", .{way});
        var p: Pair = .{};
        try p.init(.{ .servers = 2 });
        defer p.deinit();
        var l: Loop = .{ .group = &p.server, .how = .poll };
        var t: ?std.Thread = null;
        defer if (t) |x| {
            p.server.stop(.{});
            x.join();
        };
        if (way == .threads) try p.start() else t = try begin(&p, &l);
        const a = &p.apps[1];
        a.busy.store(true, .release);
        defer a.busy.store(false, .release);
        if (way == .broken) {
            const other: linux.fd_t = @intCast(linux.eventfd(1, linux.EFD.CLOEXEC));
            defer _ = linux.close(other);
            try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.dup2(other, p.server.workers[1].socket.net.handle)));
            p.server.workers[1].signal.ring();
        } else p.server.stop(.{});
        try p.wait(a, struct {
            fn f(x: *app.Peer) bool {
                return x.asked.load(.acquire) != 0;
            }
        }.f);
        var hello: Hello = .{};
        try testing.expect(p.server.post(1, &hello.task));
        try p.wait(&hello, Hello.seen);
        // The other one has nothing to wait for.
        try p.wait(&p.server, struct {
            fn f(g: *Group) bool {
                return @atomicLoad(@TypeOf(g.workers[0].phase), &g.workers[0].phase, .acquire) == .left;
            }
        }.f);
        try testing.expect(@atomicLoad(@TypeOf(p.server.workers[1].phase), &p.server.workers[1].phase, .acquire) != .left);
        const Release = struct {
            task: Group.Task = .{ .func = f },
            a: *app.Peer,
            fn f(task: *Group.Task, _: *Group.Worker) void {
                const r: *@This() = @fieldParentPtr("task", task);
                r.a.busy.store(false, .release);
            }
        };
        var release: Release = .{ .a = a };
        try testing.expect(p.server.post(1, &release.task));
        try p.wait(&p.server, struct {
            fn f(g: *Group) bool {
                return @atomicLoad(@TypeOf(g.workers[1].phase), &g.workers[1].phase, .acquire) == .left;
            }
        }.f);
        if (way == .broken) try testing.expectError(error.SocketFailed, p.server.wait()) else try p.server.wait();
        if (way == .loop) try p.wait(&l, Loop.over);
        if (way == .broken) {
            try p.wait(&l, Loop.over);
            try testing.expectEqual(@as(?root.RunError, error.SocketFailed), l.err);
        }
    }
}

test "a loop that gives up: deinit ends its workers, one that never had a turn too, and the clients hear of it" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2, .clients = 16 });
    defer p.client.deinit();
    var served = true;
    defer if (served) p.server.deinit();
    try p.client.start();
    var jobs: [32]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 100, .stay = true };
    try p.begin(&jobs);
    // Worker 1 has none: clients that come to it wait.
    const began = p.server.now();
    while (p.opened(0) == 0 or count(&jobs, .settled) < p.opened(0)) {
        if (p.server.now() - began > 20 * second) return error.Stuck;
        _ = try p.server.turn(0);
        app.io.sleep(.fromMicroseconds(100), .awake) catch {};
    }
    const n = p.opened(0);
    var hello: Hello = .{};
    try testing.expect(p.server.post(1, &hello.task));
    p.server.deinit();
    served = false;
    try testing.expect(hello.seen());
    try testing.expectEqual(n, p.goneAt(0));
    const Want = struct { jobs: []Job, n: u32 };
    try app.until(&.{&p.client}, Want{ .jobs = &jobs, .n = n }, struct {
        fn f(x: Want) bool {
            return count(x.jobs, .over) >= x.n;
        }
    }.f);
    for (&jobs) |*j| if (j.state.load(.acquire) == .over) try testing.expectEqual(.peer, j.closed.?);
}

fn count(jobs: []Job, state: Job.State) u32 {
    var n: u32 = 0;
    for (jobs) |*j| n += @intFromBool(j.state.load(.acquire) == state);
    return n;
}

test "an accepted client that gets no connection is told to the App, once" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    p.apps[0].decision = .accept_broken;
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 1 }};
    try p.begin(&jobs);
    try p.wait(&p, struct {
        fn f(x: *Pair) bool {
            return x.server.stats(0).invalid_config != 0;
        }
    }.f);
    p.server.stop(.{});
    try p.server.wait();
    const s = p.server.stats(0);
    try testing.expectEqual(s.invalid_config + s.no_memory + s.too_many + s.junk, p.apps[0].unopened_count.load(.acquire));
    try testing.expectEqual(@as(u32, 0), p.opened(0));
}

/// What the client's worker stands still with, once the server has heard of the client.
var stands: ?*app.Peer = null;

fn freeze(_: *app.Peer) void {
    stands.?.gate.store(false, .release);
}

test "a stop waits for a peer that is there, not for one that is gone or has not finished its handshake" {
    for ([_]enum { closed, half_open, there }{ .closed, .half_open, .there }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        var p: Pair = .{};
        try p.init(.{ .close_ns = 3600 * second });
        defer p.deinit();
        const theirs = &p.apps[Pair.most];
        defer theirs.gate.store(true, .release);
        if (case == .half_open) {
            stands = theirs;
            p.apps[0].trap = freeze;
        }
        try p.client.start();
        var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 100, .stay = case == .there }};
        try p.begin(&jobs);
        const w = &p.server.workers[0];
        const began = p.server.now();
        while (true) {
            if (p.server.now() - began > 20 * second) return error.Stuck;
            const next = try p.server.turn(0);
            if (switch (case) {
                // It has read the close, and still has the place of the connection.
                .closed => w.live == 1 and w.entries[firstOf(w)].?.done,
                .half_open => p.opened(0) == 1 and next == .wait,
                .there => jobs[0].state.load(.acquire) == .settled and next == .wait,
            }) break;
        }
        p.server.stop(.{});
        var waits: u32 = 0;
        while (true) switch (try p.server.turn(0)) {
            .again => {},
            .wait => {
                waits += 1;
                if (case != .there) break;
            },
            .left => break,
        };
        try testing.expectEqual(case == .there, waits != 0);
        try testing.expectEqual(@as(u32, 1), p.goneAt(0));
        // It was told all the same.
        theirs.gate.store(true, .release);
        try p.wait(@as([]Job, &jobs), app.allOver);
        try testing.expectEqual(@as(@TypeOf(jobs[0].closed.?), if (case == .closed) .local else .peer), jobs[0].closed.?);
    }
}

test "a stop with a grace does not wait for one that has not finished its handshake" {
    var p: Pair = .{};
    try p.init(.{ .clients = 2, .close_ns = 3600 * second });
    defer p.deinit();
    const theirs = &p.apps[Pair.most + 1];
    defer theirs.gate.store(true, .release);
    try p.client.start();
    var jobs: [2]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 100, .stay = true };
    const w = &p.server.workers[0];
    const began = p.server.now();
    try testing.expect(p.client.post(0, &jobs[0].task));
    while (jobs[0].state.load(.acquire) != .settled) try turnOnce(&p, began);
    // The second one stands still in the middle of its handshake.
    stands = theirs;
    p.apps[0].trap = freeze;
    try testing.expect(p.client.post(1, &jobs[1].task));
    while (p.opened(0) != 2) try turnOnce(&p, began);
    p.server.stop(.{ .grace_ns = 3600 * second });
    while (try p.server.turn(0) != .wait) try testing.expect(p.server.now() - began < 20 * second);
    // The first one is there: the grace is its.
    try testing.expectEqual(.draining, w.phase);
    jobs[0].leave.store(true, .release);
    jobs[0].link.wake();
    while (true) {
        switch (try p.server.turn(0)) {
            .left => break,
            // It would rest until the end of the grace, with only the second one left.
            .wait => if (p.goneAt(0) != 0) return error.Waits,
            .again => {},
        }
        if (p.server.now() - began > 20 * second) return error.Stuck;
        try app.io.sleep(.fromMicroseconds(100), .awake);
    }
    try testing.expectEqual(@as(u32, 2), p.goneAt(0));
    // It was told all the same.
    theirs.gate.store(true, .release);
    try p.wait(@as([]Job, &jobs), app.allOver);
    try testing.expectEqual(.local, jobs[0].closed.?);
    try testing.expectEqual(.peer, jobs[1].closed.?);
}

test "the App ends the last served connection during the grace: the worker goes on when its place is free" {
    var p: Pair = .{};
    try p.init(.{ .clients = 2, .close_ns = 3600 * second });
    defer p.deinit();
    const theirs = &p.apps[Pair.most + 1];
    defer theirs.gate.store(true, .release);
    try p.client.start();
    var jobs: [2]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 100, .stay = true };
    const w = &p.server.workers[0];
    const began = p.server.now();
    try testing.expect(p.client.post(0, &jobs[0].task));
    while (jobs[0].state.load(.acquire) != .settled) try turnOnce(&p, began);
    // The second one stands still in the middle of its handshake: its place is kept, the grace is not for it.
    stands = theirs;
    p.apps[0].trap = freeze;
    try testing.expect(p.client.post(1, &jobs[1].task));
    while (p.opened(0) != 2) try turnOnce(&p, began);
    p.server.stop(.{ .grace_ns = 3600 * second });
    while (try p.server.turn(0) != .wait) try testing.expect(p.server.now() - began < 20 * second);
    try testing.expectEqual(.draining, w.phase);
    // The server has finished with the first one. The peer hears of it and says nothing more, so the place is
    // given up by a timer, in a turn in which nothing arrives.
    p.apps[0].quits = true;
    for (w.entries) |slot| if (slot) |entry| entry.conn.link.wake();
    while (true) {
        switch (try p.server.turn(0)) {
            .left => break,
            // It would rest until the end of the grace, with only the second one left.
            .wait => if (w.live != 2) return error.Waits,
            .again => {},
        }
        if (p.server.now() - began > 20 * second) return error.Stuck;
        try app.io.sleep(.fromMicroseconds(100), .awake);
    }
    try testing.expectEqual(@as(u32, 2), p.goneAt(0));
    theirs.gate.store(true, .release);
    try p.wait(@as([]Job, &jobs), app.allOver);
    for (&jobs) |*j| try testing.expectEqual(.peer, j.closed.?);
}

test "a handshake that is done while the worker drains is waited for like the others" {
    var p: Pair = .{};
    try p.init(.{ .clients = 2 });
    defer p.deinit();
    const theirs = &p.apps[Pair.most + 1];
    defer theirs.gate.store(true, .release);
    try p.client.start();
    var jobs: [2]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 100, .stay = true };
    const w = &p.server.workers[0];
    const began = p.server.now();
    try testing.expect(p.client.post(0, &jobs[0].task));
    while (jobs[0].state.load(.acquire) != .settled) try turnOnce(&p, began);
    stands = theirs;
    p.apps[0].trap = freeze;
    try testing.expect(p.client.post(1, &jobs[1].task));
    while (p.opened(0) != 2) try turnOnce(&p, began);
    p.server.stop(.{ .grace_ns = 3600 * second });
    while (try p.server.turn(0) != .wait) try testing.expect(p.server.now() - began < 20 * second);
    // Now the second one finishes its handshake, and is served.
    theirs.gate.store(true, .release);
    while (jobs[1].state.load(.acquire) != .settled) try turnOnce(&p, began);
    jobs[0].leave.store(true, .release);
    jobs[0].link.wake();
    while (p.goneAt(0) != 1) try turnOnce(&p, began);
    // Only the one that was late is left.
    while (try p.server.turn(0) != .wait) try testing.expect(p.server.now() - began < 20 * second);
    try testing.expectEqual(.draining, w.phase);
    jobs[1].leave.store(true, .release);
    jobs[1].link.wake();
    while (w.phase != .left) try turnOnce(&p, began);
    try p.wait(@as([]Job, &jobs), app.allOver);
    for (&jobs) |*j| try testing.expectEqual(.local, j.closed.?);
}

/// A turn of the server, which no thread drives, and a moment for the clients.
fn turnOnce(p: *Pair, began: u64) !void {
    if (p.server.now() - began > 20 * second) return error.Stuck;
    _ = try p.server.turn(0);
    try app.io.sleep(.fromMicroseconds(100), .awake);
}

fn firstOf(w: *Group.Worker) usize {
    for (w.entries, 0..) |x, i| if (x != null) return i;
    unreachable;
}
