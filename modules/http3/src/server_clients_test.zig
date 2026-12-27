// SPDX-License-Identifier: MIT

//! The clocks of `body_rate` and `write_rate` against clients put together at random, each from a seed: what they
//! ask for and with which priority, how large their windows are, how fast the network is and what it loses, how fast
//! they read and send, and how long the handlers let them wait. The other tests ask one question each, and what
//! went wrong there was two streams of one client at once.
//!
//! Two properties:
//!
//! - **A client that moves at the rate on everything it owes is never cut** (`Lazy.nothing`). At the rate means for
//!   every window: who gives credit in pieces reads faster by one piece a window.
//! - **What it owes and leaves untouched is ended**, whatever else it does, `bound` after the last moment at which
//!   the thing moved or waited for its turn: two windows for an answer whose credit is withheld (what moved just
//!   before pays for one), four when nothing goes to the client any more (two in which the answer waits for its
//!   turn, two in which it does not), and for a body two windows with an `unread_timeout` each. Of a client that
//!   acknowledges nothing while octets are out the connection is closed, and of no other.
//!
//! Those handlers never wait for their bodies. A second set of clients has handlers on threads of their own that
//! read: some bodies go at the rate, the others get one octet each, all in one turn, and a request may wait for a
//! handler behind them. The same two properties, and when no body goes at the rate the waiting request is turned
//! away.

const std = @import("std");
const http = @import("http");
const server = @import("server.zig");
const harness = @import("server_harness.zig");
const T = @import("streams_transport.zig").StreamsTransport;
const testing = std.testing;
const codes = @import("error_code.zig");
const second = harness.second;
const Rig = harness.Rig(T);
const Id = harness.StreamId;
const Detached = http.mux.Detached;

const rate = 100;
/// Seconds.
const answer_window = 20;
const body_window = 16;
const unread = 30;

const Lazy = enum {
    nothing,
    /// One answer gets no more credit, the others are read on.
    credit,
    /// Nothing is acknowledged any more.
    all,
    /// One body gets no more octets. The other bodies trickle, and requests go on.
    body,
};

const What = enum { answer, events, upload, late };

const Stream = struct {
    id: Id,
    what: What,
    /// Octets of the request's body still to be sent, or of the answer.
    left: usize = 0,
    /// The thing the client leaves untouched.
    lazy: bool = false,
    acked: u64 = 0,

    fn lazyBody(s: *const Stream) bool {
        return s.lazy and s.what == .upload;
    }
};

const World = struct {
    rig: Rig,
    r: std.Random,
    lazy: Lazy,
    from: u64,
    /// When the client has stopped.
    stopped: ?u64 = null,
    /// The last second at which it could not have been late.
    excused: u64 = 0,
    streams: std.ArrayList(Stream) = .empty,
    events: ?Detached = null,
    window: usize,
    all_windows: usize,
    /// Seconds between two times the client does something, and what it reads and sends then.
    every: u64,
    portion: usize,
    /// Octets a second through the network.
    speed: u64,
    /// No handler runs before this second.
    frozen: u64 = 0,
    most: usize,
    now: u64 = 0,
    closed: bool = false,
    /// The client of `Lazy.all` has what it is sent and does not say so. Else nothing goes to it any more.
    withholds: bool = false,

    fn chance(w: *World, one_in: u32) bool {
        return w.r.uintLessThan(u32, one_in) == 0;
    }

    fn onDetached(ctx: ?*anyopaque, d: Detached, _: server.DetachedEvent) void {
        const w: *World = @ptrCast(@alignCast(ctx));
        w.events = d;
    }

    fn streamed(_: ?*anyopaque, preview: http.mux.RequestPreview) bool {
        return std.mem.eql(u8, preview.path(), "/late");
    }

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        if (std.mem.eql(u8, req.path, "/events")) {
            try rw.writeAll("first");
            return rw.detach();
        }
        // It never reads: only the time it takes to begin matters.
        if (std.mem.eql(u8, req.path, "/late")) return rw.writeAll("ok");
        var left = try std.fmt.parseInt(usize, req.path[1..], 10);
        const some: [1000]u8 = @splat('x');
        while (left != 0) {
            const n = @min(left, some.len);
            try rw.writeAll(some[0..n]);
            left -= n;
        }
    }

    fn init(w: *World, seed: u64, prng: *std.Random.DefaultPrng) !void {
        const r = prng.random();
        const window = @as(usize, 1024) << r.uintAtMost(u3, 4);
        const all_windows = window * r.intRangeAtMost(usize, 2, 6);
        const every = r.intRangeAtMost(u64, 1, 4);
        const loss: u32 = if (r.boolean()) 0 else r.intRangeAtMost(u32, 5, 20);
        w.* = .{
            .rig = undefined,
            .r = r,
            .lazy = if (r.boolean()) .nothing else r.enumValue(Lazy),
            .from = r.uintAtMost(u64, 100),
            .window = window,
            .all_windows = all_windows,
            .every = every,
            // A piece of credit is up to the whole of a window.
            .portion = (rate + all_windows / answer_window + 1) * (every + 1),
            // Headers and what is lost come on top.
            .speed = if (r.boolean()) 1 << 20 else r.intRangeAtMost(u64, 2 * rate, 20 * rate),
            .most = r.intRangeAtMost(usize, 1, 8),
            .withholds = seed & 1 != 0,
        };
        try w.rig.init(.{
            .options = .{
                .handler = handler,
                .on_detached = onDetached,
                .on_detached_ctx = w,
                .stream_request = streamed,
                .limits = .{ .max_field_section_size = 16 * 1024, .body_rate = rate, .body_timeout = body_window * second },
                .write_rate = rate,
                .write_timeout = answer_window * second,
                .unread_timeout = unread * second,
                // The handlers run on this thread, so nothing they do may have to wait.
                .max_staged_stream = 1 << 20,
                .max_staged = 32 << 20,
                .max_unread_stream = 500,
            },
            .config = .{ .stream_buffer = @intCast(window), .connection_buffer = @intCast(all_windows), .send_share = if (r.boolean()) 0 else 4096 },
            .client = .{ .stuck_reader = 0, .body_timeout = 0 },
            .seed = seed,
            .max_handlers = r.intRangeAtMost(u32, 1, 4),
        });
        w.rig.auto = false;
        w.rig.h.tick = 0;
        w.rig.h.end(.client).read = false;
        w.rig.h.pair.loss = loss;
    }

    fn deinit(w: *World) void {
        w.streams.deinit(testing.allocator);
        w.rig.deinit();
    }

    fn open(w: *World) !void {
        const what: What = switch (w.r.uintLessThan(u8, 8)) {
            0...3 => .answer,
            4 => .events,
            5, 6 => .upload,
            else => .late,
        };
        const size = if (w.chance(4)) w.r.intRangeAtMost(usize, 1, 200) else w.r.intRangeAtMost(usize, 1, 30_000);
        var path: [16]u8 = undefined;
        var priority: [8]u8 = undefined;
        var fields: [5]harness.Field = undefined;
        const sends = what == .upload or what == .late;
        fields[0..4].* = (if (sends) harness.post else harness.get);
        fields[3].value = switch (what) {
            .answer => try std.mem.print(&path, "/{d}", .{size}),
            .events => "/events",
            .upload => "/3",
            .late => "/late",
        };
        fields[4] = harness.field("priority", try std.mem.print(&priority, "u={d}{s}", .{ w.r.uintAtMost(u8, 7), if (w.r.boolean()) ", i" else "" }));
        const id = w.rig.request(&fields, !sends) catch |err| switch (err) {
            error.StreamLimit => return,
            else => return err,
        };
        // A client that sends one body behind the other lets the others bring nothing, which the server cannot tell from
        // one that wants to hold them open.
        w.rig.h.t(.client).setPriority(id, .{ .incremental = true });
        try w.streams.append(testing.allocator, .{ .id = id, .what = what, .left = if (what == .events) 0 else size });
    }

    fn upload(w: *World, s: *Stream, n: usize) !void {
        const some: [16_384]u8 = @splat('b');
        const part = @min(n, s.left, some.len);
        if (part == 0) return;
        const h = &w.rig.h;
        const went = h.ses(.client).sendData(h.t(.client), s.id, some[0..part], part == s.left, h.now) catch {
            s.left = 0;
            return;
        };
        s.left -= went;
    }

    fn read(w: *World, s: *Stream) !void {
        const h = &w.rig.h;
        var left = w.portion;
        var buf: [4096]u8 = undefined;
        while (left != 0) {
            const n = h.ses(.client).readBody(h.t(.client), s.id, buf[0..@min(buf.len, left)], h.now) catch return;
            if (n == 0) return;
            left -= n;
        }
    }

    /// The client of `lazy` may stop with `s` here.
    fn stop(w: *World, s: *Stream) void {
        if (w.stopped != null or w.now < w.from) return;
        switch (w.lazy) {
            .nothing, .all => return,
            // More of it than the window takes by itself.
            .credit => if (s.what != .answer or s.left <= 2 * w.window) return,
            .body => if (s.what != .upload or s.left == 0) return,
        }
        s.lazy = true;
        w.stopped = w.now;
        w.excused = w.now;
    }

    fn bound(w: *const World) u64 {
        return switch (w.lazy) {
            .nothing => unreachable,
            .credit => 2 * answer_window + answer_window / 8 + 2,
            .all => 4 * answer_window + answer_window / 4 + 2,
            .body => 2 * (body_window + unread) + body_window / 8 + 2,
        };
    }

    fn step(w: *World) !void {
        const h = &w.rig.h;
        w.now += 1;
        h.now += second;
        const trickle = w.lazy == .body and w.stopped != null;
        const silent = w.lazy == .all and w.stopped != null;
        h.pair.withholds = silent and w.withholds;
        h.pair.room = if (silent and !w.withholds) 0 else @min(h.pair.room +| w.speed, @max(w.speed, 2400));
        if (w.lazy == .all and w.stopped == null and w.now >= w.from) {
            w.stopped = w.now;
            w.excused = w.now;
        }
        if (w.streams.items.len < w.most and w.chance(3)) try w.open();
        const acts = w.now % w.every == 0;
        // Another one first each time, or the first has the client's buffer for itself.
        const all = w.streams.items;
        for (0..all.len) |i| {
            const s = &all[(i + w.now) % all.len];
            w.stop(s);
            if (s.lazy) continue;
            if (acts) try w.read(s);
            switch (s.what) {
                .upload, .late => if (trickle) {
                    if (w.now % 8 == 0 or s.what == .late) try w.upload(s, if (s.what == .late) 2000 else 1);
                } else if (acts) try w.upload(s, w.portion),
                .events => if (w.events) |d| if (w.chance(5)) {
                    const some: [3000]u8 = @splat('e');
                    d.push(@backingInt(s.id), some[0..w.r.intRangeAtMost(usize, 1, some.len)]) catch {};
                    d.flush() catch {};
                    if (w.chance(20)) d.close(@backingInt(s.id));
                },
                .answer => {},
            }
        }
        if (w.now >= w.frozen) {
            for (0..w.r.uintAtMost(u8, 3)) |_| _ = w.rig.tasks.one();
            if (w.chance(30)) w.frozen = w.now + w.r.uintAtMost(u64, if (trickle) 1000 else 60);
        }
        try w.rig.run();
        try w.rig.sound();
        if (w.rig.h.pair.client.closed != null) {
            if (w.lazy != .all or w.stopped == null) return error.HonestAndClosed;
            // One window from what it acknowledged last, and the looks.
            if (w.now < w.stopped.? + answer_window - w.every) return error.ClosedTooSoon;
            w.closed = true;
            return;
        }
        try w.judge();
    }

    fn judge(w: *World) !void {
        var i: usize = 0;
        while (i < w.streams.items.len) {
            const s = &w.streams.items[i];
            const seen = w.rig.seen(s.id);
            const o = w.rig.conn.find(@backingInt(s.id));
            const over = o == null or o.?.over;
            if (w.stopped == null) if (seen.reset orelse seen.failed) |code| {
                // A request that found no handler may be sent again, that is no cut.
                if (code != codes.request_rejected) {
                    std.debug.print("cut: stream {d}, a {t}\n", .{ @backingInt(s.id), s.what });
                    return error.HonestAndCut;
                }
            };
            const mine = s.lazy or (w.lazy == .all and w.stopped != null and (s.what == .answer or s.what == .events));
            if (mine and !over) {
                if (w.rig.h.t(.server).sendProgress(s.id)) |p| {
                    // Nothing to take yet, or it was only just taken.
                    const nothing = !s.lazyBody() and p.given == p.acked and !o.?.fin_given and !o.?.blocked;
                    if (nothing or p.acked != s.acked or (w.lazy == .credit and p.waits)) w.excused = w.now;
                    s.acked = p.acked;
                }
                if (w.now > w.excused + w.bound()) {
                    std.debug.print("lives: stream {d}, a {t}, untouched since {d}\n", .{ @backingInt(s.id), s.what, w.excused });
                    w.rig.dump();
                    return error.LazyAndAlive;
                }
            }
            // What the server is done with may still lie at the client, in windows that all share.
            if (over and (mine or seen.ended or seen.reset != null or seen.failed != null)) {
                _ = w.streams.orderedRemove(i);
                continue;
            }
            i += 1;
        }
    }
};

/// Connections that ended for silence.
var closed: u32 = 0;

fn play(seed: u64) !Lazy {
    var prng: std.Random.DefaultPrng = .init(seed);
    const w = try testing.allocator.create(World);
    defer testing.allocator.destroy(w);
    try w.init(seed, &prng);
    defer w.deinit();
    errdefer std.debug.print("seed {d}, {t} from {d} ({?d}), second {d}: window {d} of {d}, every {d}, portion {d}, speed {d}, loss {d}\n", .{ seed, w.lazy, w.from, w.stopped, w.now, w.window, w.all_windows, w.every, w.portion, w.speed, w.rig.h.pair.loss });
    for (0..400) |_| {
        try w.step();
        if (w.closed) {
            closed += 1;
            break;
        }
    }
    return if (w.stopped != null) w.lazy else .nothing;
}

/// `HTTP3_CLIENTS=<seed>` plays that one, `HTTP3_CLIENTS=<first>-<last>` those.
fn seeds() !struct { u64, u64 } {
    const text = testing.environ.getPosix("HTTP3_CLIENTS") orelse return .{ 1, 120 };
    const at = std.mem.findScalar(u8, text, '-');
    const first = try std.fmt.parseInt(u64, text[0 .. at orelse text.len], 10);
    return .{ first, if (at) |i| try std.fmt.parseInt(u64, text[i + 1 ..], 10) else first };
}

test "clients at random: who keeps to the rate is never cut, and what is left untouched is ended" {
    const first, const last = try seeds();
    var played: std.EnumArray(Lazy, u32) = .initFill(0);
    var failed: u32 = 0;
    for (first..last + 1) |seed| {
        if (play(seed)) |lazy| played.getPtr(lazy).* += 1 else |err| {
            std.debug.print("  {t}\n", .{err});
            failed += 1;
            if (failed == 5) break;
        }
    }
    try testing.expectEqual(@as(u32, 0), failed);
    if (last - first < 100) return;
    for (std.enums.values(Lazy)) |lazy| try testing.expect(played.get(lazy) >= 5);
    try testing.expect(closed >= 3);
}

// ── handlers that read ──────────────────────────────────────────────────────

fn always(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

fn reads(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    _ = try req.reader().streamRemaining(rw.writer());
}

/// Turns until every handler that runs has read all there is and waits for more, and every handler whose request
/// was ended has returned: the next one begins then. So what a seed plays does not hang on when a thread gets to run.
fn settle(rig: *Rig) !void {
    const dog: harness.Watchdog = .start();
    while (true) {
        try rig.within(&dog);
        for (0..3) |_| _ = try rig.turn();
        const busy = busy: {
            rig.conn.gate.lock();
            defer rig.conn.gate.unlock();
            for (rig.conn.outs.items) |o| {
                const job = rig.conn.jobs.getPtr(o.id) orelse continue;
                if (!job.dispatched) continue;
                if (o.over) break :busy true;
                if (o.read_over) continue;
                if (!o.awaits or job.owed != 0 or o.more_body) break :busy true;
            }
            break :busy false;
        };
        if (!busy) return;
        std.Thread.yield() catch {};
    }
}

fn cut(rig: *Rig, id: Id) ?u62 {
    const seen = rig.seen(id);
    return seen.reset orelse seen.failed;
}

const Readers = struct { good: u32, waiting: bool };

fn playReaders(seed: u64) !Readers {
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const handlers = r.intRangeAtMost(u32, 1, 3);
    const good = r.uintLessThan(u32, handlers);
    const waiting = r.boolean();
    // Between two pieces of a body at the rate, and twice what it has to bring in that time.
    const every = @as(u64, 1) << r.uintAtMost(u2, 3);
    const portion = 2 * rate * every;
    // The second of eight in which the others get their octet.
    const phase = r.uintLessThan(u64, 8);
    var rig: Rig = undefined;
    try rig.init(.{
        .options = .{
            .handler = reads,
            .stream_request = always,
            .limits = .{ .max_field_section_size = 16 * 1024, .body_rate = rate, .body_timeout = body_window * second },
            .unread_timeout = unread * second,
            .max_unread_stream = 500,
        },
        .client = .{ .stuck_reader = 0, .body_timeout = 0 },
        .seed = seed,
        .threads = true,
        .max_handlers = handlers,
    });
    defer rig.deinit();
    var post = harness.post;
    post[3].value = "/up";
    const some: [6400]u8 = @splat('b');
    var bodies: [3]Id = undefined;
    for (bodies[0..handlers]) |*id| {
        id.* = try rig.request(&post, false);
        try settle(&rig);
    }
    // No handler is left for this one, and it has more than there is a place for.
    const waits: ?Id = if (waiting) try rig.request(&post, false) else null;
    if (waits) |id| try rig.send(id, some[0..2000], false);
    try settle(&rig);
    var now: u64 = 0;
    errdefer std.debug.print("seed {d}, second {d}: {d} handlers, {d} at the rate, every {d}, phase {d}, waiting {}\n", .{ seed, now, handlers, good, every, phase, waiting });
    // A window of the body and one `unread_timeout` in which it is not judged.
    const bound = body_window + unread + body_window / 8 + 2;
    while (now < 2 * bound + 8) {
        now += 1;
        rig.h.now += second;
        try settle(&rig);
        // All in one turn: nothing turns between them.
        if (now % every == 0) for (bodies[0..good]) |id| {
            if (cut(&rig, id) == null) try rig.send(id, some[0..portion], false);
        };
        if (now % 8 == phase) for (bodies[good..handlers]) |id| {
            if (cut(&rig, id) == null) try rig.send(id, some[0..1], false);
        };
        try settle(&rig);
        try rig.sound();
        for (bodies[0..good]) |id| if (cut(&rig, id) != null) return error.HonestAndCut;
        if (now == bound) for (bodies[good..handlers]) |id| {
            if (cut(&rig, id) == null) return error.LazyAndAlive;
        };
        // Nothing comes in that is good for a time, so whoever waits is turned away.
        if (good == 0 and now == unread + 10) if (waits) |id| {
            if (cut(&rig, id) != codes.request_rejected) return error.WaitsForEver;
        };
    }
    // It was turned away, or got a handler that one of the others left, and brought nothing more.
    if (waits) |id| if (cut(&rig, id) == null) return error.LazyAndAlive;
    return .{ .good = good, .waiting = waiting };
}

test "bodies at random that handlers read: who keeps to the rate is never cut, and an octet now and then keeps nothing" {
    const first, const last = try seeds();
    var beside: u32 = 0;
    var alone: u32 = 0;
    var failed: u32 = 0;
    for (first..last + 1) |seed| {
        if (playReaders(seed)) |played| {
            if (played.waiting and played.good != 0) beside += 1;
            if (played.waiting and played.good == 0) alone += 1;
        } else |err| {
            std.debug.print("  {t}\n", .{err});
            failed += 1;
            if (failed == 5) break;
        }
    }
    try testing.expectEqual(@as(u32, 0), failed);
    if (last - first < 100) return;
    try testing.expect(beside >= 5 and alone >= 5);
}
