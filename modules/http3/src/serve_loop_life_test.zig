// SPDX-License-Identifier: MIT

//! `Server` driven by the test itself, one turn at a time: who may call what when, from `init` to `deinit`, and what each end
//! gives back. In `serve_loop_test` a thread drives it.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const http = @import("http");
const serve = @import("serve.zig");
const h = @import("serve_harness.zig");
const Baton = @import("baton.zig").Baton;
const transport = @import("transport.zig");
const code = @import("error_code.zig");
const linux = std.os.linux;
const mux = http.mux;
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const io = h.io;
const seconds = std.time.ns_per_s;

/// What runs the handlers of one worker, on the thread of the test.
const Seat = struct {
    baton: Baton = .{ .gpa = testing.allocator },
    /// Asked, taken, and over.
    asked: u32 = 0,
    taken: u32 = 0,
    finished: u32 = 0,

    fn dispatcher(x: *Seat) mux.Dispatcher {
        var d = x.baton.dispatcher();
        d.ctx = x;
        d.spawn = spawn;
        d.finished = finish;
        return d;
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const x: *Seat = @ptrCast(@alignCast(ctx.?));
        x.asked += 1;
        const d = x.baton.dispatcher();
        if (!d.spawn(d.ctx, task)) return false;
        x.taken += 1;
        return true;
    }

    fn finish(ctx: ?*anyopaque) void {
        const x: *Seat = @ptrCast(@alignCast(ctx.?));
        x.finished += 1;
    }
};

/// Who is let in and who is gone, and whether a handler of that client was still at work then.
const Door = struct {
    accepted: u32 = 0,
    gone: std.atomic.Value(u32) = .init(0),
    /// How many handlers each client has, in the order in which they were let in.
    handlers: [8]std.atomic.Value(u32) = @splat(.init(0)),
    soon: std.atomic.Value(u32) = .init(0),

    fn admission(d: *Door) serve.Admission {
        return .{ .ctx = d, .admit = admit, .gone = goneFn };
    }

    fn admit(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client) serve.Admission.Verdict {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        if (d.accepted == d.handlers.len) return .refuse;
        d.accepted += 1;
        return .{ .accept = .{ .token = &d.handlers[d.accepted - 1] } };
    }

    fn goneFn(ctx: ?*anyopaque, _: usize, token: ?*anyopaque) void {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        const handlers: *std.atomic.Value(u32) = @ptrCast(@alignCast(token.?));
        if (handlers.load(.acquire) != 0) _ = d.soon.fetchAdd(1, .release);
        _ = d.gone.fetchAdd(1, .release);
    }
};

fn hello(_: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.writeAll("hello");
}

fn loops(handler: http.Server.Handler, context: ?*anyopaque, workers: u16) serve.Options {
    var o = h.plain(handler, context);
    o.driver = .loops;
    o.workers = workers;
    return o;
}

fn open(s: *serve.Server, o: serve.Options) !void {
    s.init(testing.allocator, io, o) catch |err| return switch (err) {
        error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no such loopback here: {t}", .{err}),
        else => err,
    };
}

/// Turns `worker` until it has nothing to do or has left. It gets there in a few turns, or goes round for nothing.
fn settle(s: *serve.Server, worker: usize) !serve.Turn {
    for (0..20) |_| {
        const t = s.turn(worker);
        if (t != .again) return t;
    }
    return error.NeverRests;
}

/// Whether a loop that waits for `t` would go on now.
fn ready(s: *const serve.Server, t: *const serve.Turn) !bool {
    var fds = t.wait.fds;
    if (try std.posix.poll(&fds, 0) != 0) return true;
    return if (s.timeLeft(&t.wait)) |left| left == 0 else false;
}

/// Somebody in `wait`.
const Waiter = struct {
    s: *serve.Server,
    over: std.atomic.Value(bool) = .init(false),
    result: error{NetworkFailed}!void = {},

    fn main(w: *Waiter) void {
        w.result = w.s.wait();
        w.over.store(true, .release);
    }

    fn done(w: *Waiter) bool {
        return w.over.load(.acquire);
    }
};

test "a stop with workers at every point of their lives: all that were attached leave, together, and `wait` waits for the last" {
    var seats: [4]Seat = @splat(.{});
    defer for (&seats) |*x| x.baton.deinit();
    var s: serve.Server = undefined;
    try open(&s, loops(hello, null, 4));
    defer s.deinit();
    var waiter: Waiter = .{ .s = &s };
    const thread = try std.Thread.spawn(.{}, Waiter.main, .{&waiter});
    defer thread.join();
    // Whatever fails below: it ends.
    errdefer {
        s.stop(.{});
        s.engine.user.dismiss();
    }
    // Two are at work, one has not had a turn, and one has no loop yet.
    for (0..3) |i| try s.attach(i, .{ .dispatcher = seats[i].dispatcher() });
    for (0..2) |i| {
        const t = try settle(&s, i);
        try testing.expect(t == .wait and !try ready(&s, &t));
    }
    s.stop(.{ .grace_ns = 3600 * seconds });
    // The first one has nothing left to do. It waits for the second, and rests meanwhile.
    var t = try settle(&s, 0);
    try testing.expect(t == .wait and t.wait.until == null and !try ready(&s, &t));
    // One that comes only now has to leave like the others.
    try s.attach(3, .{ .dispatcher = seats[3].dispatcher() });
    try testing.expect(try settle(&s, 1) == .left);
    // That is what the first one was waiting for.
    try testing.expect(try ready(&s, &t));
    try testing.expect(try settle(&s, 0) == .left);
    try testing.expect(try settle(&s, 3) == .left);
    try io.sleep(.fromMilliseconds(10), .awake);
    try testing.expect(!waiter.done());
    try testing.expect(try settle(&s, 2) == .left);
    try h.wait(&waiter, Waiter.done);
    try waiter.result;
    // It is over, and says the same to everybody and each time.
    try s.wait();
    try testing.expectError(error.AlreadyAttached, s.attach(2, .{ .dispatcher = seats[2].dispatcher() }));
}

test "a socket that breaks under a worker that has only to wait for the others: they wait for each other as before" {
    var s: serve.Server = undefined;
    try open(&s, loops(hello, null, 3));
    defer s.deinit();
    for (0..3) |i| {
        try s.attach(i, .{ .dispatcher = Threads.dispatcher });
        try testing.expect(try settle(&s, i) == .wait);
    }
    s.stop(.{});
    try testing.expect(try settle(&s, 0) == .wait);
    const other: linux.fd_t = @intCast(linux.eventfd(1, linux.EFD.CLOEXEC));
    defer _ = linux.close(other);
    _ = linux.dup2(other, s.engine.user.group.workers[0].socket.net.handle);
    // Only after a few tries, with a pause behind each.
    var n: usize = 0;
    while (true) : (n += 1) switch (try settle(&s, 0)) {
        .again => unreachable,
        .left => break,
        .wait => |x| {
            if (n == 1000) return error.Stuck;
            var fds = x.fds;
            _ = try std.posix.poll(&fds, @intCast(s.timeLeft(&x).? / std.time.ns_per_ms + 1));
        },
    };
    // The third one has not come so far yet.
    try testing.expect(try settle(&s, 1) == .wait);
    try testing.expect(try settle(&s, 2) == .left);
    try testing.expect(try settle(&s, 1) == .left);
    try testing.expectError(error.NetworkFailed, s.wait());
}

test "a stop before any loop has come ends `wait`, and attach after it is refused as often as it is asked, and the place is not taken by it" {
    var seat: Seat = .{};
    defer seat.baton.deinit();
    var s: serve.Server = undefined;
    try open(&s, loops(hello, null, 1));
    defer s.deinit();
    // No loop has come, and none will: only the stop ends the wait of somebody who sleeps there.
    var waiter: Waiter = .{ .s = &s };
    const thread = try std.Thread.spawn(.{}, Waiter.main, .{&waiter});
    defer thread.join();
    try io.sleep(.fromMilliseconds(10), .awake);
    try testing.expect(!waiter.done());
    s.stop(.{});
    try h.wait(&waiter, Waiter.done);
    try waiter.result;
    for (0..2) |_| try testing.expectError(error.Stopped, s.attach(0, .{ .dispatcher = seat.dispatcher() }));
}

test "attach: the dispatcher it brings has the handlers, and hears of each end; the one of the options has none" {
    var theirs: Seat = .{};
    defer theirs.baton.deinit();
    var own: Seat = .{};
    defer own.baton.deinit();
    // The first request is refused by the dispatcher.
    own.baton.full = 1;
    var o = loops(hello, null, 1);
    o.http.dispatcher = theirs.dispatcher();
    var s: serve.Server = undefined;
    try open(&s, o);
    defer s.deinit();
    try s.attach(0, .{ .dispatcher = own.dispatcher() });
    var c: Client = undefined;
    try c.init(o.address);
    defer c.deinit();
    var calls: [3]Call = @splat(.{ .fields = h.request("GET", "/") });
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
    defer v.deinit();
    // Before its thread is gone: it writes into the visit.
    defer c.group.end();
    try c.send(&v);
    const began = s.now();
    while (!v.over()) {
        if (s.now() - began > 20 * seconds) return error.Stuck;
        _ = s.turn(0);
        _ = own.baton.round();
        _ = theirs.baton.round();
    }
    var whole: u32 = 0;
    for (&calls) |*x| whole += @intFromBool(x.end == .whole);
    try testing.expectEqual(2, whole);
    try testing.expectEqual(3, own.asked);
    try testing.expectEqual(2, own.finished);
    try testing.expectEqual(0, theirs.asked);
    const stats = s.stats();
    try testing.expectEqual(2, stats.requests);
    try testing.expectEqual(1, stats.rejected);
}

/// A handler that goes on without its client until it is let go.
const Deaf = struct {
    s: *serve.Server,
    door: Door = .{},
    entered: std.atomic.Value(u32) = .init(0),
    open: std.atomic.Value(bool) = .init(false),
    /// Of one client, by its place in `door.handlers`.
    one: [8]std.atomic.Value(bool) = @splat(.init(false)),

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const x: *Deaf = @ptrCast(@alignCast(req.context.?));
        const handlers: *std.atomic.Value(u32) = @ptrCast(@alignCast(x.s.peerOf(req).?.token.?));
        _ = handlers.fetchAdd(1, .acq_rel);
        defer _ = handlers.fetchSub(1, .acq_rel);
        _ = x.entered.fetchAdd(1, .release);
        const one = &x.one[handlers - &x.door.handlers[0]];
        while (!x.open.load(.acquire) and !one.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
        try rw.writeAll("late");
    }

    fn letGo(x: *Deaf) void {
        io.sleep(.fromMilliseconds(20), .awake) catch {};
        x.open.store(true, .release);
    }
};

/// Handlers on threads of their own.
const Threads = struct {
    fn spawn(_: ?*anyopaque, task: mux.Task) bool {
        const t = std.Thread.spawn(.{}, run, .{task}) catch return false;
        t.detach();
        return true;
    }

    fn run(task: mux.Task) void {
        task.func(task.ctx);
    }

    const dispatcher: mux.Dispatcher = .{ .spawn = spawn };
};

test "deinit in place of the last turns: clients in the middle of a handshake, and handlers whose client is gone or is there" {
    for ([_]enum { handshake, orphans, both }{ .handshake, .orphans, .both }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        var s: serve.Server = undefined;
        var deaf: Deaf = .{ .s = &s };
        var o = loops(Deaf.handler, &deaf, 1);
        o.http.dispatcher = Threads.dispatcher;
        o.admission = deaf.door.admission();
        // Counts what is held, and at the end it has to be nothing.
        o.connections.max_memory = 1 << 30;
        try open(&s, o);
        var there = true;
        defer if (there) {
            deaf.open.store(true, .release);
            s.deinit();
        };
        try s.attach(0, .{});
        var clients: [3]Client = undefined;
        var visits: [clients.len]Visit = undefined;
        var calls: [clients.len][1]Call = @splat(.{.{ .fields = h.request("GET", "/") }});
        var made: usize = 0;
        defer for (visits[0..made]) |*v| v.deinit();
        defer for (clients[0..made]) |*c| c.deinit();
        for (&clients, &visits, &calls) |*c, *v, *own| {
            try c.init(o.address);
            v.* = .{ .client = c, .remote = s.address(), .calls = own };
            made += 1;
            try c.send(v);
        }
        const began = s.now();
        var quit = false;
        while (true) {
            if (s.now() - began > 20 * seconds) return error.Stuck;
            _ = s.turn(0);
            if (case == .handshake) {
                // One turn answers the first flight. What the client says to that would come with another.
                if (deaf.door.accepted != 0) break;
                continue;
            }
            if (deaf.entered.load(.acquire) != clients.len) continue;
            if (!quit) for (visits[0..if (case == .both) 2 else 3]) |*v| v.client.quit(v);
            quit = true;
            if (s.stats().connections == @as(u64, if (case == .both) 1 else 0)) break;
        }
        if (case == .handshake) try testing.expectEqual(0, s.stats().transport.handshakes_done);
        // Their handlers are at work, so nobody was told that they are gone.
        try testing.expectEqual(0, deaf.door.gone.load(.acquire));
        const other = try std.Thread.spawn(.{}, Deaf.letGo, .{&deaf});
        defer other.join();
        s.deinit();
        there = false;
        try testing.expectEqual(@as(u32, if (case == .handshake) 0 else 3), deaf.entered.load(.acquire));
        try testing.expectEqual(deaf.door.accepted, deaf.door.gone.load(.acquire));
        try testing.expectEqual(0, deaf.door.soon.load(.acquire));
        // The one that is still there is told, and does not find out by its own clock.
        if (case == .both) {
            const v = &visits[2];
            try v.client.until(v, {}, struct {
                fn f(_: void, x: *Visit) bool {
                    return x.closed != null;
                }
            }.f);
            try testing.expectEqual(transport.Closed{ .application = code.no_error }, v.closed.?);
        }
    }
}

test "handlers that end behind their clients, one and then two at once: each time those are put away, and no other" {
    var s: serve.Server = undefined;
    var deaf: Deaf = .{ .s = &s };
    var o = loops(Deaf.handler, &deaf, 1);
    o.http.dispatcher = Threads.dispatcher;
    o.admission = deaf.door.admission();
    try open(&s, o);
    defer s.deinit();
    defer deaf.open.store(true, .release);
    try s.attach(0, .{});
    var clients: [3]Client = undefined;
    var visits: [clients.len]Visit = undefined;
    var calls: [clients.len][1]Call = @splat(.{.{ .fields = h.request("GET", "/") }});
    var made: usize = 0;
    defer for (visits[0..made]) |*v| v.deinit();
    defer for (clients[0..made]) |*c| c.deinit();
    const began = s.now();
    // One at a time, so that the order of their ends is known.
    for (&clients, &visits, &calls) |*c, *v, *own| {
        try c.init(o.address);
        v.* = .{ .client = c, .remote = s.address(), .calls = own };
        made += 1;
        try c.send(v);
        while (deaf.entered.load(.acquire) != made) {
            if (s.now() - began > 20 * seconds) return error.Stuck;
            _ = s.turn(0);
        }
        c.quit(v);
        while (s.stats().connections != 0) {
            if (s.now() - began > 20 * seconds) return error.Stuck;
            _ = s.turn(0);
        }
    }
    // First the one in the middle.
    for ([_][]const usize{ &.{1}, &.{ 0, 2 } }, [_]u32{ 1, 3 }) |now, over| {
        for (now) |i| deaf.one[i].store(true, .release);
        for (now) |i| while (deaf.door.handlers[i].load(.acquire) != 0) try io.sleep(.fromMilliseconds(1), .awake);
        // They have all said so before the worker looks.
        try io.sleep(.fromMilliseconds(5), .awake);
        while (deaf.door.gone.load(.acquire) != over) {
            if (s.now() - began > 20 * seconds) return error.Stuck;
            _ = s.turn(0);
        }
        for (0..5) |_| _ = s.turn(0);
        try testing.expectEqual(over, deaf.door.gone.load(.acquire));
    }
    try testing.expectEqual(0, deaf.door.soon.load(.acquire));
    s.stop(.{});
    try testing.expect(try settle(&s, 0) == .left);
}

test "a stop with a grace: the wait ends when that does, the client goes then, and the worker when its handler has returned" {
    var s: serve.Server = undefined;
    var deaf: Deaf = .{ .s = &s };
    var o = loops(Deaf.handler, &deaf, 1);
    o.http.dispatcher = Threads.dispatcher;
    o.admission = deaf.door.admission();
    try open(&s, o);
    defer s.deinit();
    defer deaf.open.store(true, .release);
    try s.attach(0, .{});
    var c: Client = undefined;
    try c.init(o.address);
    defer c.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
    defer v.deinit();
    defer c.group.end();
    try c.send(&v);
    const began = s.now();
    while (deaf.entered.load(.acquire) == 0) {
        if (s.now() - began > 20 * seconds) return error.Stuck;
        _ = s.turn(0);
    }
    const begin = s.now();
    s.stop(.{ .grace_ns = seconds / 2 });
    const end = s.now() + seconds / 2;
    // A loop that waits as it is told, and for no other reason.
    while (s.stats().connections != 0) {
        if (s.now() - began > 20 * seconds) return error.Stuck;
        switch (s.turn(0)) {
            .again => {},
            .left => return error.LeftItsHandler,
            .wait => |x| if (s.stats().connections != 0) {
                if (s.now() < end) try testing.expect(x.until.? <= end);
                var fds = x.fds;
                _ = try std.posix.poll(&fds, @intCast(s.timeLeft(&x).? / std.time.ns_per_ms + 1));
            },
        }
    }
    try testing.expect(s.now() >= begin + seconds / 2);
    // Without a connection only the handler can bring it to go on.
    const t = try settle(&s, 0);
    try testing.expect(t == .wait and t.wait.until == null and !try ready(&s, &t));
    try testing.expectEqual(0, deaf.door.gone.load(.acquire));
    deaf.open.store(true, .release);
    var fds = t.wait.fds;
    try testing.expectEqual(1, try std.posix.poll(&fds, 20_000));
    while (true) switch (s.turn(0)) {
        .again => {},
        .left => break,
        .wait => {
            if (s.now() - began > 40 * seconds) return error.Stuck;
            try io.sleep(.fromMilliseconds(1), .awake);
        },
    };
    try testing.expectEqual(1, deaf.door.gone.load(.acquire));
    try testing.expectEqual(0, deaf.door.soon.load(.acquire));
    try s.wait();
}

/// `Threads` that counts, and knows by `ctx` that it is meant.
const Counted = struct {
    asked: std.atomic.Value(u32) = .init(0),
    finished: std.atomic.Value(u32) = .init(0),

    fn dispatcher(x: *Counted) mux.Dispatcher {
        return .{ .ctx = x, .spawn = spawn, .finished = finish };
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const x: *Counted = @ptrCast(@alignCast(ctx.?));
        _ = x.asked.fetchAdd(1, .release);
        return Threads.spawn(null, task);
    }

    fn finish(ctx: ?*anyopaque) void {
        const x: *Counted = @ptrCast(@alignCast(ctx.?));
        _ = x.finished.fetchAdd(1, .release);
    }
};

test "with threads of the server's own the dispatcher of the options hears of each end, too" {
    var counted: Counted = .{};
    var o = h.plain(hello, null);
    o.workers = 1;
    o.http.dispatcher = counted.dispatcher();
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    {
        defer s.deinit();
        var c: Client = undefined;
        try c.init(o.address);
        defer c.deinit();
        var calls: [3]Call = @splat(.{ .fields = h.request("GET", "/") });
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
        defer v.deinit();
        try c.run(&v);
        try testing.expectEqual(3, s.stats().requests);
    }
    try testing.expectEqual(3, counted.asked.load(.acquire));
    try testing.expectEqual(3, counted.finished.load(.acquire));
}

test "init for loops gives back everything when memory ends, and descriptors too" {
    var t: h.Tickets = undefined;
    try t.init();
    var o = loops(hello, null, 3);
    o.tls = &t.tls;
    o.early_data = .{};
    o.connections.max_memory = 1 << 20;
    const secret: [32]u8 = @splat(7);
    o.host_key = &secret;
    const before = try descriptors();
    var n: usize = 0;
    while (true) : (n += 1) {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = n });
        var s: serve.Server = undefined;
        s.init(failing.allocator(), io, o) catch |err| switch (err) {
            error.OutOfMemory => {
                try testing.expectEqual(before, try descriptors());
                continue;
            },
            error.AddressFamilyUnsupported, error.AddressUnavailable => return testkit.loopbackSkip("no such loopback here: {t}", .{err}),
            else => return err,
        };
        // From here to the end nothing is asked of an allocator that is needed to go on.
        failing.fail_index = 0;
        for (0..2) |i| try s.attach(i, .{ .dispatcher = Threads.dispatcher });
        try testing.expect(try settle(&s, 0) == .wait);
        s.stop(.{});
        try testing.expect(try settle(&s, 0) == .left);
        s.deinit();
        break;
    }
    try testing.expect(n > 10);
    try testing.expectEqual(before, try descriptors());
}

/// How many are open.
fn descriptors() !usize {
    var n: usize = 0;
    for (0..1024) |fd| n += @intFromBool(linux.errno(linux.fcntl(@intCast(fd), linux.F.GETFD, 0)) == .SUCCESS);
    return n;
}
