// SPDX-License-Identifier: MIT

//! A storm: clients that do everything at once, for a while, against a server with a ceiling for its memory. Every one of them comes to
//! its end, nothing stays, the ceiling is passed by no more than SPEC says, and an honest client beside them is served all the time.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const testkit = @import("testkit");
const h = @import("serve_harness.zig");
const serve = @import("serve.zig");
const Io = std.Io;
const Call = h.Call;
const Client = h.Client;
const Visit = h.Visit;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const mib = 1 << 20;

var dice: std.atomic.Value(u64) = .init(0);
var free: std.atomic.Value(bool) = .init(false);

fn roll(below: u64) u64 {
    var x = dice.fetchAdd(0x9e3779b97f4a7c15, .monotonic);
    x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
    x = (x ^ (x >> 27)) *% 0x94d049bb133111eb;
    return (x ^ (x >> 31)) % below;
}

/// Stands for up to `ms` milliseconds, deaf to all that happens to its connection.
fn stand(ms: u64) !void {
    var left = roll(ms);
    while (left > 5 and !free.load(.acquire)) : (left -= 5) try h.io.sleep(.fromMilliseconds(5), .awake);
}

fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (req.connect_protocol) |name| {
        try rw.upgrade(name);
        const w = req.upgraded(rw).?.writer;
        try w.writeAll("open");
        try w.flush();
        return stand(1500);
    }
    if (std.mem.eql(u8, req.path, "/hold")) return stand(1500);
    if (std.mem.eql(u8, req.path, "/sink")) {
        try rw.writer().print("{d}", .{try req.reader().discardRemaining()});
        return;
    }
    if (std.mem.eql(u8, req.path, "/late")) {
        try stand(300);
        try rw.writer().print("{d}", .{try req.reader().discardRemaining()});
        return;
    }
    if (std.mem.eql(u8, req.path, "/much")) {
        const piece: [4096]u8 = @splat('m');
        for (0..64) |_| {
            try rw.writer().writeAll(&piece);
            if (roll(8) == 0) try rw.writer().flush();
        }
        return stand(200);
    }
    try rw.writeAll("ok");
}

const tunnel = [_]h.Field{
    .{ .name = ":method", .value = "CONNECT" },
    .{ .name = ":protocol", .value = "chat" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":authority", .value = "localhost" },
    .{ .name = ":path", .value = "/hold" },
};

/// Moves a client's worker to another port: all its connections go with it.
const Shift = struct {
    task: h.Group.Task = .{ .func = run },
    done: std.atomic.Value(bool) = .init(true),
    moved: u64 = 0,

    fn run(t: *h.Group.Task, w: *h.Group.Worker) void {
        const s: *Shift = @fieldParentPtr("task", t);
        if (w.move(.{ .address = null })) |_| s.moved += 1 else |_| {}
        s.done.store(true, .release);
    }
};

/// Requests of one client at once, at most.
const most = 30;

const Slot = struct {
    used: bool = false,
    over_asked: bool = false,
    calls: [most]Call = undefined,
    v: Visit = undefined,

    fn begin(x: *Slot, c: *Client, remote: quic.Address) !void {
        const n = 1 + roll(most);
        const kind = roll(4);
        for (x.calls[0..n], 0..) |*y, i| {
            y.* = if (i == 0) .{ .fields = h.request("GET", "/ok") } else switch (if (kind == 0) 1 else roll(9)) {
                0 => .{ .fields = h.request("GET", "/hold") },
                1, 2 => .{ .fields = h.request("GET", "/ok"), .half = 1 + roll(15_700) },
                3 => .{ .fields = h.request("POST", "/sink"), .upload = roll(900_000) },
                4 => .{ .fields = h.request("POST", "/late"), .upload = roll(900_000), .hold_end = roll(2) == 0 },
                5 => .{ .fields = &tunnel, .hold_end = true, .datagrams = roll(300) },
                6 => .{ .fields = h.request("GET", "/much"), .appetite = roll(300_000) },
                7 => .{ .fields = h.request("GET", "/much"), .reset_at = 1 + roll(200_000) },
                else => .{ .fields = h.request("GET", "/ok") },
            };
        }
        x.v = .{ .client = c, .remote = remote, .calls = x.calls[0..n], .stay = true, .config = &config, .limits = .{ .datagrams = true }, .grease_kind = .second_control };
        try c.send(&x.v);
        x.used = true;
        x.over_asked = false;
    }

    fn end(x: *Slot) void {
        const c = x.v.client;
        if (roll(3) == 0) c.change(&x.v, {}, struct {
            fn f(_: void, v: *Visit) void {
                v.grease = 1;
            }
        }.f) else c.quit(&x.v);
        x.over_asked = true;
    }
};

const config: quic.connection.Config = .{ .datagrams = .{ .max_frame_size = 1400 } };

/// Handlers on threads of their own, at most 48, for a server driven by a loop.
const Threads = struct {
    var busy: std.atomic.Value(u32) = .init(0);

    fn spawn(_: ?*anyopaque, task: http.mux.Task) bool {
        if (busy.fetchAdd(1, .acq_rel) < 48) if (std.Thread.spawn(.{}, run, .{task})) |t| {
            t.detach();
            return true;
        } else |_| {};
        _ = busy.fetchSub(1, .acq_rel);
        return false;
    }

    fn run(task: http.mux.Task) void {
        task.func(task.ctx);
        _ = busy.fetchSub(1, .acq_rel);
    }

    const dispatcher: http.mux.Dispatcher = .{ .spawn = spawn };
};

/// A loop as a caller would write it.
fn loop(s: *serve.Server, i: usize) void {
    s.attach(i, .{ .dispatcher = Threads.dispatcher }) catch |err| std.debug.panic("attach: {t}", .{err});
    while (true) switch (s.turn(i)) {
        .again => {},
        .left => return,
        .wait => |x| {
            var fds = x.fds;
            const left: i32 = if (s.timeLeft(&x)) |t| @intCast(@min(t / std.time.ns_per_ms + 1, 60_000)) else -1;
            _ = std.posix.poll(&fds, left) catch |err| std.debug.panic("poll: {t}", .{err});
        },
    };
}

const Size = struct {
    seed: u64 = 1,
    ms: u64 = 600,
    max_memory: u64 = 4 * mib,
    /// Clients at once, beside the honest one.
    crowd: usize = 24,
    workers: u16 = 1,
    loops: bool = false,
};

/// How long the honest client may wait for one answer, turned away and back again included.
const patience_ms = 15_000;

fn storm(z: Size) !void {
    dice.store(z.seed *% 0xd1342543de82ef95 +% 1, .monotonic);
    free.store(false, .release);
    defer free.store(true, .release);
    var o = h.plain(handler, null);
    o.connections.max_memory = z.max_memory;
    o.connections.max = 1024;
    // A close that the kernel drops is not sent again by a client that is gone: such a connection ends here, within `h.wait`.
    o.connections.idle_timeout_ms = 10_000;
    o.handlers.threads = 48;
    o.handlers.per_connection = 3;
    o.workers = z.workers;
    o.http.connect_protocols = &.{"chat"};
    o.http.datagrams = .{ .queue = 1000, .octets = mib };
    var s: serve.Server = undefined;
    if (z.loops) {
        o.driver = .loops;
        try s.init(testing.allocator, h.io, o);
    } else try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    var threads: [4]?std.Thread = @splat(null);
    defer for (threads) |t| if (t) |x| x.join();
    defer s.stop(.{});
    if (z.loops) for (threads[0..z.workers], 0..) |*t, i| {
        t.* = try std.Thread.spawn(.{}, loop, .{ &s, i });
    };
    defer free.store(true, .release);

    const slots = try testing.allocator.alloc(Slot, z.crowd);
    defer testing.allocator.free(slots);
    for (slots) |*x| x.used = false;
    defer for (slots) |*x| if (x.used) x.v.deinit();
    // The last one is the honest client's own.
    var clients: [9]Client = undefined;
    const sockets = @min(clients.len - 1, 2 + z.crowd / 100);
    var made: usize = 0;
    defer for (clients[0..made]) |*c| c.deinit();
    for (clients[0 .. sockets + 1]) |*c| {
        try c.init(s.address());
        made += 1;
    }
    var shifts: [clients.len]Shift = @splat(.{});
    var honest: Honest = .{ .client = &clients[sockets], .remote = s.address() };
    defer honest.deinit();

    const began = Io.Clock.awake.now(h.io);
    var visits: u64 = 0;
    var peak: u64 = 0;
    while (began.durationTo(Io.Clock.awake.now(h.io)).toMilliseconds() < z.ms) {
        peak = @max(peak, s.stats().transport.memory_held);
        honest.look() catch |err| {
            std.debug.print("seed {d}: the honest client waits: {any}\n", .{ z.seed, s.stats() });
            return err;
        };
        for (0..1 + z.crowd / 24) |_| {
            const x = &slots[roll(z.crowd)];
            if (!x.used) {
                try x.begin(&clients[roll(sockets)], s.address());
                visits += 1;
            } else if (x.v.over()) {
                x.v.deinit();
                x.used = false;
            } else if (!x.over_asked and roll(6) == 0) {
                if (x.v.state.load(.acquire) == .open) x.end();
            }
        }
        if (roll(60) == 0) {
            const k = roll(sockets);
            if (shifts[k].done.swap(false, .acq_rel)) try testing.expect(clients[k].group.post(0, &shifts[k].task));
        }
        if (roll(200) == 0) {
            const c = &clients[roll(sockets)];
            c.frozen.store(true, .release);
            try h.io.sleep(.fromMilliseconds(@intCast(roll(120))), .awake);
            c.frozen.store(false, .release);
        }
        try h.io.sleep(.fromMilliseconds(@intCast(roll(8))), .awake);
    }
    const mid = s.stats();
    // Whoever is still there goes, and whoever is not let in finds out by himself.
    for (slots) |*x| if (x.used and !x.v.over()) x.v.client.quit(&x.v);
    free.store(true, .release);
    for (slots) |*x| if (x.used) h.wait(&x.v, Visit.over) catch |err| {
        std.debug.print("seed {d}: a visit that does not end: {t}\n", .{ z.seed, x.v.state.load(.acquire) });
        return err;
    };
    try honest.leave();
    // The last octet is back three seconds later, when half a handshake has ended. The ordinary suite has no time for that: there the
    // allocator says whether anything is lost.
    const End = struct { s: *serve.Server, all: bool };
    h.wait(End{ .s = &s, .all = z.ms > (Size{}).ms }, struct {
        fn f(y: End) bool {
            const n = y.s.stats();
            return n.connections == 0 and n.running == 0 and n.waiting == 0 and Threads.busy.load(.acquire) == 0 and (!y.all or n.transport.memory_held == 0);
        }
    }.f) catch |err| {
        std.debug.print("seed {d}: something stays: {any}\n", .{ z.seed, s.stats() });
        return err;
    };
    var moved: u64 = 0;
    for (&shifts) |*x| moved += x.moved;
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("storm: seed {d}, {d} MiB for each of {d} workers, {d} clients at once: {d} came, sockets moved {d} times; {d} seen at most; the honest one served {d} times, turned away {d}, waited {d} ms at most; {d} requests, {d} rejected; {d} refused, {d} closed\n", .{
        z.seed,       z.max_memory / mib, z.workers,                    z.crowd,                     visits, moved, peak, honest.served, honest.turned, honest.worst,
        mid.requests, mid.rejected,       mid.transport.memory_refused, mid.transport.memory_closed,
    });
    // Twice what was seen: octets that come for credit given earlier until somebody is closed for them, and the 16 KiB of credit that
    // each always has. See "What is not promised" in SPEC.
    try testing.expect(peak <= z.workers * (z.max_memory + z.max_memory / 4) + z.crowd * (16 << 10));
}

/// Asks for a small page all the time, and comes again when it is turned away.
const Honest = struct {
    client: *Client,
    remote: quic.Address,
    v: Visit = undefined,
    call: [1]Call = undefined,
    asks: bool = false,
    since: ?Io.Timestamp = null,
    served: u64 = 0,
    turned: u64 = 0,
    worst: i64 = 0,

    fn look(x: *Honest) !void {
        const now = Io.Clock.awake.now(h.io);
        const since = x.since orelse now;
        x.since = since;
        const waited = since.durationTo(now).toMilliseconds();
        if (x.asks) {
            if (!x.v.over()) return if (waited > patience_ms) error.Starved;
            x.worst = @max(x.worst, waited);
            if (x.call[0].end == .whole) {
                x.served += 1;
                x.since = now;
            } else x.turned += 1;
            x.deinit();
        }
        x.call[0] = .{ .fields = h.request("GET", "/ok") };
        x.v = .{ .client = x.client, .remote = x.remote, .calls = &x.call };
        try x.client.send(&x.v);
        x.asks = true;
    }

    fn leave(x: *Honest) !void {
        if (x.asks) try h.wait(&x.v, Visit.over);
    }

    fn deinit(x: *Honest) void {
        if (x.asks) x.v.deinit();
        x.asks = false;
    }
};

fn number(comptime T: type, comptime name: []const u8, usual: T) !T {
    return std.fmt.parseInt(T, testkit.getEnv(name) orelse return usual, 10);
}

test "a storm of clients that do everything at once: each comes to its end, nothing stays, and an honest one is served" {
    const usual: Size = .{};
    try storm(.{
        .seed = try number(u64, "HTTP3_STORM_SEED", usual.seed),
        .ms = try number(u64, "HTTP3_STORM", usual.ms),
        .max_memory = try number(u64, "HTTP3_STORM_MIB", usual.max_memory / mib) * mib,
        .crowd = try number(usize, "HTTP3_STORM_CROWD", usual.crowd),
        .workers = try number(u16, "HTTP3_STORM_WORKERS", usual.workers),
        .loops = testkit.getEnv("HTTP3_STORM_LOOPS") != null,
    });
}
