// SPDX-License-Identifier: MIT

//! `Options.Connections.max_memory` against crowds: many clients that ask in groups and take nothing, handlers that wait for a thread,
//! requests lost under a handler that reads. With `HTTP3_CROWD` also 900 clients against 64 MiB.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const testkit = @import("testkit");
const h = @import("serve_harness.zig");
const serve = @import("serve.zig");
const Call = h.Call;
const Client = h.Client;
const Visit = h.Visit;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const mib = 1 << 20;

var events_end: std.atomic.Value(bool) = .init(false);

fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    if (std.mem.eql(u8, req.path, "/video")) {
        const some: [1000]u8 = @splat('v');
        for (0..20_000) |_| try rw.writeAll(&some);
        return;
    }
    if (std.mem.eql(u8, req.path, "/events")) {
        try rw.writeAll("data: first\n\n");
        try rw.flush();
        while (!events_end.load(.acquire)) try h.io.sleep(.fromMilliseconds(5), .awake);
        return;
    }
    if (req.method == .post) return rw.writer().print("{d}", .{try req.reader().discardRemaining()});
    const piece: [1000]u8 = @splat('x');
    for (0..60) |_| try rw.writeAll(&piece);
}

/// It acknowledges everything and gives next to no credit for answers.
const stingy: quic.connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 }, .keep_alive_ms = 200 };

fn options(max_memory: u64) serve.Options {
    var o = h.plain(handler, null);
    o.connections.max_memory = max_memory;
    o.http.max_body_bytes = 64 * mib;
    o.handlers.threads = 64;
    o.handlers.per_connection = 2;
    return o;
}

fn letOne(k: usize, v: *Visit) void {
    v.calls[k].go = true;
}

/// Threads for handlers that begin each only `delay` after it was handed over, as in a pool that has too few of them.
const LateThreads = struct {
    lock: std.Io.Mutex = .init,
    tasks: std.ArrayList(struct { task: http.mux.Task, due: std.Io.Timestamp }) = .empty,
    delay: std.Io.Duration,
    over: std.atomic.Value(bool) = .init(false),
    threads: [32]std.Thread = undefined,

    fn start(x: *LateThreads) !void {
        for (&x.threads) |*t| t.* = try .spawn(.{}, run, .{x});
    }

    fn stop(x: *LateThreads) void {
        x.over.store(true, .release);
        for (&x.threads) |t| t.join();
        x.tasks.deinit(testing.allocator);
    }

    fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const x: *LateThreads = @ptrCast(@alignCast(ctx));
        x.lock.lockUncancelable(h.io);
        defer x.lock.unlock(h.io);
        x.tasks.append(testing.allocator, .{ .task = task, .due = std.Io.Clock.awake.now(h.io).addDuration(x.delay) }) catch return false;
        return true;
    }

    fn next(x: *LateThreads) ?http.mux.Task {
        x.lock.lockUncancelable(h.io);
        defer x.lock.unlock(h.io);
        if (x.tasks.items.len == 0) return null;
        if (std.Io.Clock.awake.now(h.io).durationTo(x.tasks.items[0].due).nanoseconds > 0) return null;
        return x.tasks.orderedRemove(0).task;
    }

    fn run(x: *LateThreads) void {
        while (true) {
            if (x.next()) |task| {
                task.func(task.ctx);
            } else {
                if (x.over.load(.acquire)) return;
                h.io.sleep(.fromMilliseconds(5), .awake) catch return;
            }
        }
    }
};

const Kind = struct {
    name: []const u8,
    call: Call,
    /// How many of a client's requests come at once, and the pause behind them.
    group: usize = 10,
    pause_ms: i64 = 150,
    config: *const quic.connection.Config = &stingy,
    per_connection: u16 = 2,
    crowd: usize = 24,
    threads: u16 = 256,
    top: u64 = 2 * mib,
    /// How long it is watched after the last request.
    tail_ms: i64 = 3000,
    /// Set, handlers begin only so long after they were handed over, on 32 threads.
    late_ms: i64 = 0,
    /// How many requests each client has.
    asks: usize = 99,
    /// By how much it may be passed for a moment, more than an eighth of the ceiling.
    beyond: u64 = 0,
};

fn attack(k: Kind) !void {
    const calls = try testing.allocator.alloc([100]Call, k.crowd);
    defer testing.allocator.free(calls);
    const bad = try testing.allocator.alloc(Visit, k.crowd);
    defer testing.allocator.free(bad);
    var bodies: [3][1]Call = @splat(@splat(.{ .fields = h.request("POST", "/"), .upload = 60_000, .hold_end = true }));
    var honest: [3]Visit = undefined;
    var o = options(k.top);
    o.handlers.threads = k.threads;
    o.connections.max = 2000;
    o.handlers.per_connection = k.per_connection;
    var late: LateThreads = .{ .delay = .fromMilliseconds(k.late_ms) };
    if (k.late_ms != 0) {
        try late.start();
        o.http.dispatcher = .{ .ctx = &late, .spawn = LateThreads.spawn, .max_concurrent_handlers = k.per_connection };
    }
    defer if (k.late_ms != 0) late.stop();
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var some: [5]Client = undefined;
    for (&some) |*x| try x.init(s.address());
    const c = &some[0];
    for (&honest, &bodies) |*v, *x| v.* = .{ .client = c, .remote = s.address(), .calls = x, .stay = true };
    defer for (&honest) |*v| v.deinit();
    for (bad, calls, 0..) |*v, *x, i| {
        x[0] = .{ .fields = h.request("GET", "/ok") };
        for (x[1..]) |*y| {
            y.* = k.call;
            y.go = false;
        }
        v.* = .{ .client = &some[i % some.len], .remote = s.address(), .calls = x, .stay = true, .config = k.config };
    }
    defer for (bad) |*v| v.deinit();
    defer for (&some) |*x| x.deinit();
    for (&honest) |*v| try c.send(v);
    // The honest ones are there before the crowd comes: what is claimed is that an upload under way is not closed.
    // One that came behind the crowd is refused at the door for the ceiling, as any newcomer is, and a slow machine
    // let the crowd in first (three of three "gone" on a loaded runner, 2026-12-31).
    try h.wait(&honest, struct {
        fn f(all: *[3]Visit) bool {
            for (all) |*v| if (v.state.load(.acquire) == .waiting) return false;
            return true;
        }
    }.f);
    for (bad) |*v| try v.client.send(v);
    try h.io.sleep(.fromMilliseconds(1000), .awake);
    var most: u64 = 0;
    var above_ms: i64 = 0;
    var longest: i64 = 0;
    var last_above: i64 = 0;
    var since: ?std.Io.Timestamp = null;
    const start = std.Io.Clock.awake.now(h.io);
    var next: usize = 1;
    while (true) {
        const now = std.Io.Clock.awake.now(h.io);
        const at = start.durationTo(now).toMilliseconds();
        if (next <= k.asks and at >= @as(i64, @intCast((next - 1) / k.group)) * k.pause_ms) {
            for (0..k.group) |_| {
                if (next > k.asks) break;
                for (bad) |*v| v.client.change(v, next, letOne);
                next += 1;
            }
        }
        const held = s.stats().transport.memory_held;
        most = @max(most, held);
        if (held > k.top) {
            last_above = at;
            if (since == null) since = now;
            longest = @max(longest, since.?.durationTo(now).toMilliseconds());
        } else since = null;
        if (next > k.asks and at > @as(i64, @intCast(k.asks / k.group + 1)) * k.pause_ms + k.tail_ms) break;
        try h.io.sleep(.fromMilliseconds(2), .awake);
    }
    above_ms = longest;
    const t = s.stats();
    var gone: usize = 0;
    for (&honest) |*v| gone += @intFromBool(v.over());
    var ends: [5]usize = @splat(0);
    var taken: usize = 0;
    var bad_gone: usize = 0;
    for (bad) |*v| {
        bad_gone += @intFromBool(v.over());
        for (v.calls[1..]) |*x| {
            ends[@backingInt(x.end)] += 1;
            taken += x.body.items.len;
        }
    }
    // A failure says what it saw, so that a red run on another machine can be read.
    const wrong = gone != 0 or most > k.top + @max(k.beyond, k.top / 8) or t.transport.memory_held > k.top + k.top / 8;
    if (wrong or testkit.getEnv("HTTP3_STATS") != null) std.debug.print("{s}: {d} clients, ceiling {d}, most {d}, now {d}, above it {d} ms at a stretch, last at {d} ms; {d} closed for memory, refused {d}; honest closed {d} of 3, attackers {d}; their requests open {d}, whole {d}, reset {d}, failed {d}, dropped {d}; they took {d} octets\n", .{ k.name, k.crowd, k.top, most, t.transport.memory_held, above_ms, last_above, t.transport.memory_closed, t.transport.memory_refused, gone, bad_gone, ends[0], ends[1], ends[2], ends[3], ends[4], taken });
    try testing.expectEqual(@as(usize, 0), gone);
    try testing.expect(most <= k.top + @max(k.beyond, k.top / 8));
    try testing.expect(t.transport.memory_held <= k.top + k.top / 8);
}

// ── a lost request under a handler that reads

var read_wrong: std.atomic.Value(u64) = .init(0);
var read_all: std.atomic.Value(u64) = .init(0);
var read_cut: std.atomic.Value(u64) = .init(0);

fn reads(req: *Request, rw: *ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/ok")) return rw.writeAll("ok");
    var at: usize = 0;
    var piece: [777]u8 = undefined;
    while (true) {
        const n = req.reader().readSliceShort(&piece) catch {
            _ = read_cut.fetchAdd(1, .monotonic);
            return error.Cut;
        };
        for (piece[0..n], at..) |b, i| if (b != h.octet(i)) {
            _ = read_wrong.fetchAdd(1, .monotonic);
            break;
        };
        at += n;
        _ = read_all.fetchAdd(n, .monotonic);
        if (n < piece.len) return;
        // Now and then it lets octets gather.
        if (at % 5 == 0) std.Thread.yield() catch {};
    }
}

fn streamed(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

test "max_memory: a request is lost while its handler reads: what it reads is right up to the end" {
    var o = options(4 * mib);
    o.http.handler = reads;
    o.http.stream_request = streamed;
    o.handlers.per_connection = 8;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    var prng: std.Random.DefaultPrng = .init(7);
    var lost: usize = 0;
    {
        defer c.deinit();
        for (0..12) |_| {
            var calls: [6][8]Call = @splat(@splat(.{ .fields = h.request("POST", "/"), .upload = 300_000, .hold_end = true }));
            var all: [6]Visit = undefined;
            for (&all, &calls) |*v, *x| v.* = .{ .client = &c, .remote = s.address(), .calls = x, .stay = true };
            for (&all) |*v| try c.send(v);
            const goal = read_all.load(.monotonic) + 50_000 + prng.random().uintLessThan(u32, 2_000_000);
            for (0..3000) |_| {
                if (read_all.load(.monotonic) >= goal) break;
                try h.io.sleep(.fromMilliseconds(1), .awake);
            }
            for (&all) |*v| {
                c.quit(v);
                try h.io.sleep(.fromMicroseconds(prng.random().uintLessThan(u32, 500)), .awake);
            }
            for (&all) |*v| {
                // Some are gone before they were in.
                while (v.state.load(.acquire) != .over and v.state.load(.acquire) != .refused) try h.io.sleep(.fromMilliseconds(1), .awake);
                v.deinit();
                lost += 8;
            }
        }
    }
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            const t = x.stats();
            return t.connections == 0 and t.transport.memory_held == 0;
        }
    }.f);
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("{d} requests lost, {d} handlers cut, {d} octets read, wrong {d}\n", .{ lost, read_cut.load(.monotonic), read_all.load(.monotonic), read_wrong.load(.monotonic) });
    try testing.expectEqual(@as(u64, 0), read_wrong.load(.monotonic));
    try testing.expect(read_cut.load(.monotonic) > 100);
}

// ── the honest side

/// One download stands still (a video that is paused), and the same client asks for a page meanwhile. Nobody else is there.
fn paused(top: u64, write_timeout_s: u64) !i64 {
    const second = std.time.ns_per_s;
    var o = options(top);
    o.handlers.per_connection = 8;
    o.http.write_timeout = write_timeout_s * second;
    o.http.write_rate = 240;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    var calls = [_]Call{
        .{ .fields = h.request("GET", "/ok") },
        .{ .fields = h.request("GET", "/video"), .appetite = 100_000 },
        .{ .fields = h.request("GET", "/ok"), .go = false },
    };
    var c: Client = undefined;
    try c.init(s.address());
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .stay = true, .config = &window };
    defer v.deinit();
    defer c.deinit();
    try c.send(&v);
    try h.io.sleep(.fromMilliseconds(1500), .awake);
    const from = std.Io.Clock.awake.now(h.io);
    c.change(&v, @as(usize, 2), letOne);
    var ms: i64 = 0;
    while (calls[2].end == .open and ms < 20_000) {
        try h.io.sleep(.fromMilliseconds(5), .awake);
        ms = from.durationTo(std.Io.Clock.awake.now(h.io)).toMilliseconds();
    }
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("paused: ceiling {d}, write_timeout {d} s: the other request {t} after {d} ms; held {d}; the video {t}\n", .{ top, write_timeout_s, calls[2].end, ms, s.stats().transport.memory_held, calls[1].end });
    return ms;
}

/// As a browser has: a stream may bring 1 MiB ahead of its reader; here less, so that the server keeps the rest.
const window: quic.connection.Config = .{ .streams = .{ .stream_data_bidi_local = 64 << 10, .max_stream_window = 64 << 10 }, .keep_alive_ms = 200 };

/// A page of 100 requests, each with a body of 3000 octets, beside an open event stream; nobody else is there. What is rejected is
/// sent again on the same connection's successor.
fn page(top: u64) !usize {
    events_end.store(false, .release);
    var o = options(top);
    o.handlers.per_connection = 8;
    var s: serve.Server = undefined;
    try h.begin(&s, h.steady, o);
    defer s.deinit();
    defer events_end.store(true, .release);
    var left: usize = 100;
    var visits: usize = 0;
    var first: usize = 0;
    var longest: i64 = 0;
    const from = std.Io.Clock.awake.now(h.io);
    while (left != 0 and visits < 60) {
        visits += 1;
        const calls = try testing.allocator.alloc(Call, left + 1);
        defer testing.allocator.free(calls);
        calls[0] = .{ .fields = h.request("GET", "/events") };
        for (calls[1..]) |*x| x.* = .{ .fields = h.request("POST", "/"), .upload = 3000, .go = false };
        var c: Client = undefined;
        try c.init(s.address());
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = calls, .stay = true };
        defer v.deinit();
        defer c.deinit();
        try c.send(&v);
        try h.io.sleep(.fromMilliseconds(150), .awake);
        const start = std.Io.Clock.awake.now(h.io);
        c.change(&v, {}, struct {
            fn f(_: void, x: *Visit) void {
                for (x.calls) |*y| y.go = true;
            }
        }.f);
        for (0..3000) |_| {
            const open = for (calls[1..]) |*x| {
                if (x.end == .open) break true;
            } else false;
            if (!open or v.over()) break;
            try h.io.sleep(.fromMilliseconds(5), .awake);
        }
        longest = @max(longest, start.durationTo(std.Io.Clock.awake.now(h.io)).toMilliseconds());
        for (calls[1..]) |*x| if (x.end == .whole) {
            left -= 1;
        };
        if (visits == 1) first = left;
    }
    if (testkit.getEnv("HTTP3_STATS") != null) std.debug.print("page with bodies, ceiling {d}: {d} of 100 not served at first, {d} left after {d} visits, {d} ms, the longest visit {d} ms\n", .{ top, first, left, visits, from.durationTo(std.Io.Clock.awake.now(h.io)).toMilliseconds(), longest });
    return left;
}

test "max_memory: beside a download that stands still the same client's other requests are served" {
    for ([_]u64{ 4, 2 }) |m| try testing.expect(try paused(m * mib, 5) < 1000);
}

test "max_memory: a page of 100 requests with bodies beside an open event stream comes through on a small ceiling" {
    try testing.expectEqual(@as(usize, 0), try page(4 * mib));
}

const asks: Call = .{ .fields = h.request("GET", "/page"), .appetite = 0 };

test "max_memory: 40 clients that were idle ask for 99 pages each at once: it is passed for a moment, and no upload is closed for it" {
    // Each had credit for its streams, and a request weighs some 1,350 octets until it is rejected.
    try attack(.{ .name = "40 idle", .call = asks, .group = 99, .crowd = 40, .top = 4 * mib + 43 * h.extra, .per_connection = 8, .beyond = 40 * 99 * 1350 });
}

test "max_memory: 60 clients whose handlers wait more than a second for a thread keep to the ceiling, and no upload is closed" {
    try attack(.{ .name = "60 idle, late", .call = asks, .asks = 8, .group = 8, .crowd = 60, .top = 4 * mib, .per_connection = 8, .late_ms = 1500, .tail_ms = 5000 });
}

test "max_memory: 900 clients that ask in groups and take nothing keep to 64 MiB, with 32 threads and with 256" {
    if (testkit.getEnv("HTTP3_CROWD") == null) return error.SkipZigTest;
    for ([_]u16{ 32, 256 }) |n| try attack(.{ .name = "900", .call = asks, .group = 25, .pause_ms = 800, .crowd = 900, .top = 64 * mib, .tail_ms = 10_000, .per_connection = 8, .threads = n });
}
