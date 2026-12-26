// SPDX-License-Identifier: MIT

//! `ServerConnection` with handlers on threads that really run at once, a further thread that pushes
//! to the detached responses, and an owner that sleeps: it is woken by `Options.wake` or not at all.
//! What `server_fuzz_test.zig` cannot see is a race between two steps of a handler; it is not found
//! by a seed either, so this asks for many of them.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const server = @import("server.zig");
const code = @import("error_code.zig");
const harness = @import("server_harness.zig");
const Rig = harness.Rig;
const both = harness.both;
const field = harness.field;
const second = harness.second;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

const pushes = 20;
const event = "an event of a stream that stays open";

const World = struct {
    /// Counts the wakes; the owner sleeps on it.
    word: std.atomic.Value(u32) = .init(0),
    /// The application's own lock: taken before anything of the connection.
    mu: std.atomic.Mutex = .unlocked,
    streams: ?http.mux.Detached = null,
    open: [64]?u62 = @splat(null),
    pushed: [64]u32 = @splat(0),
    gone: u32 = 0,
    stop: std.atomic.Value(bool) = .init(false),
    mixed: std.atomic.Value(bool) = .init(false),

    fn lock(w: *World) void {
        while (!w.mu.tryLock()) std.Thread.yield() catch {};
    }

    fn wake(ctx: ?*anyopaque) void {
        const w: *World = @ptrCast(@alignCast(ctx));
        _ = w.word.fetchAdd(1, .release);
        http.mux.Gate.futexIo().futexWake(u32, &w.word.raw, 1);
    }

    fn onDetached(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
        const w: *World = @ptrCast(@alignCast(ctx));
        w.lock();
        defer w.mu.unlock();
        w.streams = d;
        switch (e) {
            .room => {},
            .open => |id| for (&w.open, &w.pushed) |*o, *n| if (o.* == null) {
                o.* = id;
                n.* = 0;
                return;
            },
            .gone => |id| {
                w.gone += 1;
                for (&w.open) |*o| if (o.* == id) {
                    o.* = null;
                };
            },
        }
    }

    fn pusher(w: *World) void {
        while (!w.stop.load(.acquire)) {
            {
                w.lock();
                defer w.mu.unlock();
                if (w.streams) |d| {
                    for (&w.open, &w.pushed) |*o, *n| if (o.*) |id| {
                        if (n.* == pushes) {
                            d.close(id);
                            o.* = null;
                            continue;
                        }
                        if (d.push(id, event)) |_| n.* += 1 else |_| {}
                    };
                    d.flush() catch {};
                }
            }
            std.Thread.yield() catch {};
        }
    }
};

fn always(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

fn site(req: *Request, rw: *ResponseWriter) anyerror!void {
    const w: *World = @ptrCast(@alignCast(req.context.?));
    if (std.mem.eql(u8, req.path, "/events")) {
        try rw.writeAll(event);
        return rw.detach();
    }
    if (req.method == .post) {
        var buf: [777]u8 = undefined;
        var at: usize = 0;
        while (true) {
            const n = try req.reader().readSliceShort(&buf);
            for (buf[0..n], at..) |x, i| if (x != @as(u8, @truncate(i *% 31))) w.mixed.store(true, .release);
            at += n;
            try rw.writeAll(buf[0..n]);
            if (n < buf.len) return;
        }
    }
    const x: [1000]u8 = @splat('x');
    for (0..20) |_| {
        try rw.writeAll(&x);
        try rw.flush();
    }
}

fn run(comptime T: type, io: ?std.Io, seed: u64, total: u32) !void {
    var w: World = .{};
    var r: Rig(T) = undefined;
    try r.init(.{
        .options = .{
            .handler = site,
            .context = &w,
            .stream_request = always,
            .wake = World.wake,
            .wake_ctx = &w,
            .on_detached = World.onDetached,
            .on_detached_ctx = &w,
            .max_staged_stream = 3000,
            .max_unread_stream = 2000,
        },
        .config = .{ .stream_buffer = 2048, .connection_buffer = 64 * 1024 },
        .threads = true,
        .io = io,
        .seed = seed,
        .max_handlers = 12,
    });
    defer r.deinit();
    const pusher = try std.Thread.spawn(.{}, World.pusher, .{&w});
    defer pusher.join();
    defer w.stop.store(true, .release);

    var prng: std.Random.DefaultPrng = .init(seed);
    const rng = prng.random();
    var body: [9000]u8 = undefined;
    for (&body, 0..) |*b, i| b.* = @truncate(i *% 31);
    const Kind = enum { events, post, get };
    const One = struct { id: harness.StreamId, kind: Kind, sent: usize, size: usize, cancelled: bool = false, done: bool = false };
    var live: std.ArrayList(One) = .empty;
    defer live.deinit(testing.allocator);
    var asked: u32 = 0;
    var ended: u32 = 0;
    var awake = true;
    while (ended < total) {
        // Before the look at the connection, so that no wake after it is slept through.
        const seen = w.word.load(.acquire);
        var any = false;
        while (asked < total and asked - ended < 24) {
            const kind = rng.enumValue(Kind);
            const size = rng.uintAtMost(usize, body.len - 1) + 1;
            var f = harness.get;
            if (kind == .events) f[3].value = "/events";
            if (kind == .post) f[0].value = "POST";
            const id = r.request(&f, kind != .post) catch break;
            try live.append(testing.allocator, .{ .id = id, .kind = kind, .sent = 0, .size = size });
            asked += 1;
            any = true;
        }
        for (live.items) |*o| {
            if (o.done) continue;
            const s = r.seen(o.id);
            if (o.kind == .post and o.sent < o.size and !o.cancelled) {
                const n = r.h.ses(.client).sendData(r.h.t(.client), o.id, body[o.sent..o.size], true, r.h.now) catch 0;
                o.sent += n;
                if (n != 0) any = true;
            }
            if (!o.cancelled and !s.ended and rng.uintLessThan(u32, 3000) == 0) {
                o.cancelled = true;
                r.h.ses(.client).abort(r.h.t(.client), o.id, code.request_cancelled);
                any = true;
            }
            if (s.ended or s.reset != null or s.failed != null or o.cancelled) {
                o.done = true;
                ended += 1;
                any = true;
                if (o.cancelled) continue;
                // Room was made for it by a cancelled one whose handler still ran.
                if ((s.reset orelse s.failed) == @as(?u62, code.request_rejected)) continue;
                try testing.expect(s.ended);
                switch (o.kind) {
                    .events => try testing.expectEqual((1 + pushes) * event.len, s.body.items.len),
                    .post => try testing.expectEqualSlices(u8, body[0..o.size], s.body.items),
                    .get => try testing.expectEqual(@as(usize, 20_000), s.body.items.len),
                }
            }
        }
        if (try r.h.serve(.client)) any = true;
        if (r.h.pair.step()) {
            any = true;
            awake = true;
        }
        if (awake or r.conn.wanted()) {
            awake = r.drive() == .again;
            any = true;
        }
        if (any or awake) continue;
        const wait = http.mux.Gate.futexIo().futexWaitTimeout(u32, &w.word.raw, seen, .{ .duration = .{ .raw = .fromNanoseconds(20 * second), .clock = .awake } });
        try wait;
        if (w.word.load(.acquire) == seen and !r.conn.wanted()) return error.NeverWoken;
    }
    try testing.expect(!w.mixed.load(.acquire));
}

/// Which requests a handler has begun, by the number of their stream: the how manieth it was, from 1.
const Entered = struct {
    seen: [4096]std.atomic.Value(u32) = @splat(.init(0)),
    count: std.atomic.Value(u32) = .init(0),

    fn at(e: *const Entered, id: harness.StreamId) u32 {
        return e.seen[@intCast(@backingInt(id) / 4)].load(.acquire);
    }

    fn one(req: *Request, rw: *ResponseWriter) anyerror!void {
        const e: *Entered = @ptrCast(@alignCast(req.context.?));
        harness.late();
        e.seen[@intCast(req.stream_id.? / 4)].store(e.count.fetchAdd(1, .acq_rel) + 1, .release);
        var octet: [1]u8 = undefined;
        try req.reader().readSliceAll(&octet);
        try rw.writeAll("ok");
    }
};

/// One handler at a time. It returns at about the moment the clock of the request behind it runs out,
/// and its thread starts what is next.
fn rejections(comptime T: type, rounds: u32) !void {
    const e = try testing.allocator.create(Entered);
    defer testing.allocator.destroy(e);
    e.* = .{};
    var r: Rig(T) = undefined;
    try r.init(.{
        .options = .{ .handler = Entered.one, .context = e, .stream_request = always, .max_unread_stream = 1000, .unread_timeout = 1000 },
        .threads = true,
        .max_handlers = 1,
    });
    defer r.deinit();
    var prng: std.Random.DefaultPrng = .init(rounds);
    const body: [4000]u8 = @splat('b');
    const waits = try testing.allocator.alloc(harness.StreamId, rounds);
    defer testing.allocator.free(waits);
    for (waits, 0..) |*id, round| {
        var asked: [2]?harness.StreamId = @splat(null);
        errdefer {
            std.debug.print("round {d}\n", .{round});
            for (asked) |one| if (one) |n| {
                const y = r.seen(n);
                std.debug.print("  {d}: handler {d}, the client: ended {}, reset {?d}, failed {?d}, body \"{s}\"\n", .{ @backingInt(n), e.at(n), y.ended, y.reset, y.failed, y.body.items });
            };
            r.dump();
        }
        const runs = try r.request(&harness.post, false);
        asked = .{ runs, null };
        // Not just any handler: that of the round before may be late, and then the transport may
        // bring the second request of this one first.
        try r.until(&e.seen[@intCast(@backingInt(runs) / 4)], 1);
        id.* = try r.request(&harness.post, false);
        asked[1] = id.*;
        try r.send(id.*, &body, false);
        var patience: harness.Watchdog = .start();
        while (true) {
            if (r.conn.find(@backingInt(id.*))) |o| if (o.held_back) break;
            try r.within(&patience);
            if (!try r.turn()) std.Thread.yield() catch {};
        }
        const at = prng.random().uintLessThan(u32, 6);
        var turns: u32 = 0;
        const x = r.seen(id.*);
        patience = .start();
        while (!x.ended and x.reset == null and x.failed == null) : (turns += 1) {
            if (turns == at) try r.send(runs, "g", true);
            r.h.now += 400;
            _ = try r.turn();
            try r.within(&patience);
        }
        if (turns <= at) try r.send(runs, "g", true);
        patience = .start();
        while (!r.seen(runs).ended) {
            try r.within(&patience);
            if (!try r.turn()) std.Thread.yield() catch {};
        }
    }
    try r.run();
    for (waits) |id| {
        const x = r.seen(id);
        const had = e.at(id) != 0;
        const why = x.reset orelse x.failed;
        // One that had just begun runs out of the same time, and is told so with another code.
        try testing.expectEqual(had, x.ended or why == code.request_cancelled);
        if (!had) try testing.expectEqual(@as(?u62, code.request_rejected), why);
        if (x.ended) try testing.expectEqualStrings("ok", x.body.items);
    }
}

test "threads: a request is rejected as not processed, or a handler has it, never both" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const total: u32 = if (testing.environ.getPosix("HTTP3_STRESS")) |t| try std.fmt.parseInt(u32, t, 10) else 200;
    inline for (both) |T| try rejections(T, @min(total, 2000));
}

test "threads that run at once, and an owner that sleeps until it is woken" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    // `HTTP3_STRESS=<requests>` for a long one.
    const total: u32 = if (testing.environ.getPosix("HTTP3_STRESS")) |t| try std.fmt.parseInt(u32, t, 10) else 300;
    inline for (both) |T| for ([_]?std.Io{ null, testing.io }, 0..) |io, i| try run(T, io, i, total);
}
