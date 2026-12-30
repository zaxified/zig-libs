// SPDX-License-Identifier: MIT

//! `Options.ceiling`: how many handlers of a connection begin with what is free, to the octet, and what of a connection counts.
//! Handlers are queued and run when a test says so; what the connection holds is a number the test writes.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const server = @import("server.zig");
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("server_harness.zig");
const Rig = harness.Rig;
const StreamsTransport = harness.both[0];
const both = harness.both;
const field = harness.field;
const second = harness.second;
const StreamId = harness.StreamId;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const Discarding = std.Io.Writer.Discarding;

/// A stage of the largest size, for which there has to be four times as much.
const each: u64 = 64 * 1024;
/// What a handler takes for itself with the buffers of the rig.
const own: u64 = server.handlerOwn(4096);
const plenty: u64 = 1 << 30;

fn outRecord(comptime T: type) u64 {
    const Out = @typeInfo(@typeInfo(@FieldType(@FieldType(Rig(T).Conn, "outs"), "items")).pointer.child).pointer.child;
    return session.Session(T).stream_size + @sizeOf(Out) + @sizeOf(http.mux.Job);
}

const Stand = struct {
    shared: quic.endpoint.Ceiling.Shared = .{},
    /// What the connection holds.
    held: server.Own = .{},
    soon: server.Soon = undefined,
    detached: ?http.mux.Detached = null,
    read: u64 = 0,
    right: bool = true,
    failed: bool = false,

    fn handle(req: *Request, rw: *ResponseWriter) anyerror!void {
        const s: *Stand = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/big")) return rw.writeAll(&@as([60_000]u8, @splat('y')));
        if (std.mem.eql(u8, req.path, "/events")) {
            try rw.writeAll(": open\n\n");
            return rw.detach();
        }
        if (std.mem.eql(u8, req.path, "/read")) {
            var buf: [1000]u8 = undefined;
            while (true) {
                const n = req.reader().readSliceShort(&buf) catch |err| {
                    s.failed = true;
                    return err;
                };
                s.read += n;
                s.right = s.right and std.mem.allEqual(u8, buf[0..n], 'b');
                if (n < buf.len) break;
            }
        }
        try rw.writeAll("ok");
    }

    fn told(ctx: ?*anyopaque, d: http.mux.Detached, _: server.DetachedEvent) void {
        const s: *Stand = @ptrCast(@alignCast(ctx));
        s.detached = d;
    }

    fn options(s: *Stand) server.Options {
        s.soon = .{ .all = &s.shared.soon };
        s.shared.allowance.store(plenty, .monotonic);
        return .{
            .handler = handle,
            .context = s,
            .on_detached = told,
            .on_detached_ctx = s,
            .ceiling = &s.shared,
            .own = &s.held,
            .soon = &s.soon,
        };
    }

    fn free(s: *Stand, allowance: u64) void {
        s.shared.allowance.store(allowance, .monotonic);
    }
};

fn to(comptime path: []const u8) [4]harness.Field {
    var f = harness.get;
    f[3].value = path;
    return f;
}

fn postTo(comptime path: []const u8) [4]harness.Field {
    var f = harness.post;
    f[3].value = path;
    return f;
}

/// Time stands, and nobody runs a handler.
fn still(r: anytype) void {
    r.h.tick = 0;
    r.auto = false;
}

/// So many requests more, and how many handlers are queued then that were not before.
fn begins(r: anytype, n: usize) !usize {
    const before = r.tasks.queue.items.len;
    for (0..n) |_| _ = try r.request(&harness.get, true);
    try r.run();
    return r.tasks.queue.items.len - before;
}

fn done(r: anytype, x: *Stand) !void {
    x.free(plenty);
    r.auto = true;
    if (comptime @hasField(@TypeOf(r.h.pair), "withholds")) {
        r.h.pair.withholds = false;
        while (r.h.pair.withheld_len != 0) try r.h.pair.acknowledge();
        honest(r);
    }
    r.h.end(.client).read = true;
    r.h.end(.client).slow = 1 << 20;
    try r.run();
    try testing.expectEqual(@as(usize, 0), x.shared.soon.load(.monotonic));
}

test "ceiling: handlers begin while what each may leave and takes for itself is free, and one more" {
    const Case = struct { free: u64, staged: u32 = 1 << 20, begin: usize };
    const all = 8 * (each + own);
    // Where `max_staged` is full each may still leave 4 KiB.
    const few = each + 8 * (server.min_share + own);
    inline for (both) |T| for ([_]Case{
        .{ .free = all, .begin = 8 },
        .{ .free = 7 * (each + own) - 1, .begin = 7 },
        .{ .free = 4 * (each + own), .begin = 5 },
        .{ .free = 4 * (each + own) - 1, .begin = 4 },
        .{ .free = few, .staged = each, .begin = 8 },
        .{ .free = few - 1, .staged = each, .begin = 1 + (few - 1) / (each + own) },
    }) |case| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        var o = x.options();
        o.max_staged = case.staged;
        try r.init(.{ .options = o });
        defer r.deinit();
        still(&r);
        x.held.set(12_345);
        x.free(12_345 + case.free);
        try testing.expectEqual(case.begin, try begins(&r, 8));
    };
}

test "ceiling: within half of it handlers begin whatever else is held, to the octet, and one more" {
    inline for (both) |T| for ([_]u64{ 0, 1 }) |short| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .max_handlers = 12 });
        defer r.deinit();
        still(&r);
        x.held.set(3 << 20);
        x.free(2 * 4 * (outRecord(T) + own + each) - short);
        try testing.expectEqual(5 - short, try begins(&r, 12));
    };
}

test "ceiling: answers the client has not taken count to the octet, and no handler begins past it beside them" {
    const T = StreamsTransport;
    for ([_]u64{ 0, 1 }) |short| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .max_handlers = 12 });
        defer r.deinit();
        still(&r);
        try r.run();
        r.auto = true;
        r.h.pair.withholds = true;
        for (0..40) |_| {
            _ = try r.request(&harness.get, true);
            try r.run();
        }
        r.auto = false;
        var sum: u64 = 0;
        for (r.conn.outs.items) |o| {
            const p = r.h.t(.server).sendProgress(@fromBackingInt(o.id)).?;
            try testing.expect(p.given > p.acked);
            sum += outRecord(T) + p.given - p.acked;
        }
        try testing.expectEqual(@as(usize, 40), r.conn.outs.items.len);
        x.held.set(3 << 20);
        x.free(2 * (sum + 2 * (outRecord(T) + own + each)) - short);
        try testing.expectEqual(2 - short, try begins(&r, 4));
        try done(&r, &x);
        try r.empty();
    }
}

fn giveUp(r: anytype, id: StreamId) void {
    r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
}

test "ceiling: a client that asks and gives up at once has no more handlers for it than another" {
    inline for (both) |T| {
        // What the handlers of requests that were given up have for themselves counts within the half.
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .max_handlers = 12 });
        defer r.deinit();
        still(&r);
        x.held.set(3 << 20);
        x.free(2 * 4 * (outRecord(T) + own + each));
        var ids: [5]StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&harness.get, true);
        try r.run();
        try testing.expectEqual(ids.len, r.tasks.queue.items.len);
        for (ids) |id| giveUp(&r, id);
        try r.run();
        const left = 4 * (outRecord(T) + own + each) - 5 * (outRecord(T) + own);
        try testing.expectEqual(left / (outRecord(T) + own + each), try begins(&r, 5));
        try done(&r, &x);
        try r.empty();
    }
    inline for (both) |T| {
        // With nothing free one runs at a time, or one in a second.
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        still(&r);
        x.free(0);
        for (0..5) |_| {
            const id = try r.request(&harness.get, true);
            try r.run();
            try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
            giveUp(&r, id);
            try r.run();
        }
        const last = try r.request(&harness.get, true);
        try r.run();
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        // The first of them has a thread, and is slow.
        r.conn.gate.lock();
        r.conn.countRequest();
        r.conn.gate.unlock();
        try r.wait(second - 1);
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        try testing.expectEqual(@as(?u64, r.h.now + 1), r.conn.nextDeadline());
        try r.wait(1);
        try testing.expectEqual(@as(usize, 2), r.tasks.queue.items.len);
        try done(&r, &x);
        try testing.expectEqualStrings("ok", r.seen(last).body.items);
        try r.empty();
    }
}

test "ceiling: a request that was given up, and one that is answered, promise nothing more" {
    inline for (both) |T| for ([_]u64{ 0, 1 }) |short| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        still(&r);
        try testing.expectEqual(@as(usize, 3), try begins(&r, 3));
        const id = try r.request(&harness.get, true);
        try r.run();
        giveUp(&r, id);
        try r.run();
        // All the handlers wait for a thread, so what they take for themselves is still to come.
        x.free(4 * (each + own) + own - short);
        try testing.expectEqual(2 - short, try begins(&r, 2));
        try done(&r, &x);
        try r.empty();
    };
    for ([_]u64{ 0, 1 }) |short| {
        const T = StreamsTransport;
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        still(&r);
        try r.run();
        r.h.pair.withholds = true;
        try testing.expectEqual(@as(usize, 1), try begins(&r, 1));
        try testing.expect(r.tasks.one());
        try r.run();
        r.h.now += 1000;
        x.free(4 * (each + own) - short);
        try testing.expectEqual(4 - short, try begins(&r, 5));
        try done(&r, &x);
        try r.empty();
    }
}

/// Octets of the server that the client has acknowledged.
fn acked(r: *Rig(StreamsTransport)) u64 {
    return r.h.t(.server).streams.send_acked;
}

/// From here on the transport says so of what it took of `id`: what is held here is all there is.
fn allAcknowledged(r: *Rig(StreamsTransport), id: StreamId) void {
    const q = r.h.t(.server);
    q.says = q.sendProgress(id).?;
    q.says.?.acked = q.says.?.given;
}

/// It says what is so again, and nobody has looked before: what it said is never taken back.
fn honest(r: *Rig(StreamsTransport)) void {
    r.h.t(.server).says = null;
    for (r.conn.outs.items) |o| o.watch = null;
}

test "ceiling: past it nobody begins beside an answer until the client has taken as much as one more costs, whatever it took before" {
    // While a handler waits for a thread it counts as one that begins now; what the client took counts from when it did.
    for ([_]bool{ false, true, false }, [_]bool{ false, false, true }) |no_credit, waits| {
        var x: Stand = .{};
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = x.options(), .config = .{ .stream_buffer = if (no_credit) 16 << 10 else 64 << 10, .connection_buffer = 256 << 10 } });
        defer r.deinit();
        still(&r);
        r.auto = true;
        r.h.end(.client).slow = 1 << 20;
        // A download that was taken before there was too little.
        _ = try r.request(&to("/big"), true);
        try r.run();
        try testing.expect(acked(&r) >= 60_000);
        // Then one of which nothing is acknowledged, or that gets no credit for its rest.
        if (no_credit) r.h.end(.client).read = false else r.h.pair.withholds = true;
        var base = acked(&r);
        const id = try r.request(&to("/big"), true);
        try r.run();
        const o = r.conn.find(@backingInt(id)).?;
        try testing.expectEqual(no_credit, o.held != 0);
        if (no_credit) allAcknowledged(&r, id);
        r.auto = false;
        if (waits) {
            try r.h.pair.acknowledge();
            try testing.expectEqual(@as(usize, 1), try begins(&r, 1));
            base = acked(&r);
        }
        x.held.set(1);
        x.free(0);
        try testing.expectEqual(@as(usize, 0), try begins(&r, 1));
        if (!no_credit) while (true) {
            try r.h.pair.acknowledge();
            try r.run();
            const enough = acked(&r) - base >= own;
            try testing.expectEqual(@as(usize, @intFromBool(enough)) + @intFromBool(waits), r.tasks.queue.items.len);
            if (enough) break;
        };
        try done(&r, &x);
        try r.empty();
    }
}

test "ceiling: one that began past it holds up the next until the client has all there is of it" {
    for ([_]bool{ false, true }) |no_credit| {
        var x: Stand = .{};
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = x.options(), .config = .{ .stream_buffer = 29 << 10, .connection_buffer = 256 << 10 } });
        defer r.deinit();
        r.h.tick = 0;
        x.free(0);
        const id = try r.request(&to("/events"), true);
        try r.run();
        try testing.expect(r.conn.find(@backingInt(id)).?.past);
        const d = x.detached.?;
        const before = acked(&r);
        const long: [60_000]u8 = @splat('e');
        if (no_credit) r.h.end(.client).read = false;
        try d.push(@backingInt(id), if (no_credit) &long else long[0..40_000]);
        try d.flush();
        try r.run();
        // As much as another one costs, and more.
        try testing.expect(acked(&r) - before > own);
        if (!no_credit) {
            r.h.pair.withholds = true;
            try d.push(@backingInt(id), "news");
            try d.flush();
            try r.run();
        }
        try testing.expectEqual(no_credit, r.conn.find(@backingInt(id)).?.held != 0);
        if (no_credit) allAcknowledged(&r, id);
        r.auto = false;
        r.h.now += 2 * second;
        try testing.expectEqual(@as(usize, 0), try begins(&r, 1));
        if (no_credit) {
            honest(&r);
            r.h.end(.client).read = true;
            r.h.end(.client).slow = 1 << 20;
        } else while (r.h.pair.withheld_len != 0) try r.h.pair.acknowledge();
        try r.run();
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        d.close(@backingInt(id));
        try done(&r, &x);
        try r.empty();
    }
}

test "ceiling: an answer of the server itself that is not acknowledged holds up nobody" {
    var x: Stand = .{};
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = x.options() });
    defer r.deinit();
    still(&r);
    try r.run();
    r.h.pair.withholds = true;
    // Refused with 431. The client would not send it, knowing the limit.
    r.h.ses(.client).peer.?.max_field_section_size = std.math.maxInt(u62);
    const id = try r.request(&(harness.get ++ .{field("x", &@as([20_000]u8, @splat('a')))}), true);
    try r.run();
    const p = r.h.t(.server).sendProgress(id).?;
    try testing.expect(p.given > p.acked);
    x.free(0);
    try testing.expectEqual(@as(usize, 1), try begins(&r, 2));
    try done(&r, &x);
    try r.empty();
}

test "ceiling: when the handler of a request that was given up returns, the next begins before the owner sleeps" {
    inline for (both) |T| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        still(&r);
        x.free(0);
        const id = try r.request(&harness.get, true);
        try r.run();
        giveUp(&r, id);
        _ = try r.request(&harness.get, true);
        try r.run();
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        try testing.expect(r.tasks.one());
        for (0..100) |_| {
            if (r.drive() != .again) break;
        } else return error.NeverSleeps;
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        // While requests wait the owner comes back when the first second of a handler is over, and not when none waits any more.
        try testing.expectEqual(@as(usize, 0), try begins(&r, 1));
        try testing.expectEqual(@as(?u64, r.h.now + second), r.conn.nextDeadline());
        x.free(plenty);
        try testing.expectEqual(@as(usize, 2), try begins(&r, 1));
        try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        try done(&r, &x);
        try r.empty();
    }
}

/// The owner is there until it says that it sleeps.
fn untilAsleep(r: anytype) !void {
    for (0..1000) |_| {
        if (r.drive() != .again) return;
    }
    return error.NeverSleeps;
}

/// An answer that began past the ceiling, whose handler has returned and of which the client takes no more, and a request that
/// waits for it.
fn heldUp(r: anytype, x: *Stand, write_timeout: u64) !StreamId {
    const T = @TypeOf(r.h.pair.server);
    var o = x.options();
    o.write_timeout = write_timeout;
    try r.init(.{ .options = o, .client = .{ .stuck_reader = 0, .body_timeout = 0 }, .config = @import("server_state_test.zig").tight(T) });
    errdefer r.deinit();
    still(r);
    r.h.end(.client).read = false;
    x.free(0);
    const id = try r.request(&to("/big"), true);
    try r.run();
    // There is room for all of it while the handler writes.
    x.free(plenty);
    try testing.expect(r.tasks.one());
    x.free(0);
    try r.run();
    try testing.expect(!r.conn.jobs.contains(@backingInt(id)));
    r.h.now += 2 * second;
    try testing.expectEqual(@as(usize, 0), try begins(r, 1));
    try testing.expect(r.conn.find(@backingInt(id)).?.held != 0);
    return id;
}

test "ceiling: an answer that is given up lets the next one begin before the owner sleeps" {
    inline for (both) |T| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        const id = try heldUp(&r, &x, 30 * second);
        defer r.deinit();
        while (r.conn.find(@backingInt(id))) |o| {
            if (o.over) break;
            try testing.expectEqual(@as(usize, 0), r.tasks.queue.items.len);
            r.h.now = r.conn.nextDeadline() orelse return error.NoClock;
            try untilAsleep(&r);
        }
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        try done(&r, &x);
        try r.empty();
    }
}

test "ceiling: over a transport that does not tell what the client took, the next one begins when all is given to it" {
    var x: Stand = .{};
    var r: Rig(both[1]) = undefined;
    const id = try heldUp(&r, &x, 0);
    defer r.deinit();
    r.h.end(.client).read = true;
    r.h.end(.client).slow = 1000;
    for (0..1000) |_| {
        const waits = if (r.conn.find(@backingInt(id))) |o| o.held != 0 else false;
        try testing.expectEqual(@as(usize, @intFromBool(!waits)), r.tasks.queue.items.len);
        if (!waits) break;
        _ = try r.h.turn();
        try untilAsleep(&r);
    } else return error.NeverGiven;
    try done(&r, &x);
    try r.empty();
}

test "ceiling: a request given up late lets the next one begin at once, and one given up early when its second is over" {
    inline for (both) |T| for ([_]bool{ false, true }) |late| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options() });
        defer r.deinit();
        still(&r);
        x.free(0);
        const id = try r.request(&harness.get, true);
        try r.run();
        const began = r.h.now;
        // It has a thread, and does not return.
        r.conn.gate.lock();
        r.conn.countRequest();
        r.conn.gate.unlock();
        if (late) r.h.now += 10 * second;
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        giveUp(&r, id);
        try r.run();
        try testing.expectEqual(@as(usize, @intFromBool(late)), try begins(&r, 1));
        if (!late) {
            try testing.expectEqual(@as(?u64, began + second), r.conn.nextDeadline());
            r.h.now = r.conn.nextDeadline().?;
            try untilAsleep(&r);
            try testing.expectEqual(@as(usize, 2), r.tasks.queue.items.len);
        }
        try done(&r, &x);
        try r.empty();
    };
}

test "ceiling: who has left something does not begin anew while others wait for a thread" {
    for ([_]u64{ 0, 1 }) |short| {
        var x: Stand = .{};
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = x.options(), .config = .{ .stream_buffer = 4096, .connection_buffer = 64 << 10 } });
        defer r.deinit();
        still(&r);
        const id: u62 = @backingInt(try r.request(&harness.get, true));
        try testing.expectEqual(@as(usize, 2), (try begins(&r, 2)) - 1);
        r.h.end(.client).read = false;
        // The first one has a thread and writes; the client gives no credit for all of it.
        const c = &r.conn;
        c.gate.lock();
        c.countRequest();
        try testing.expectEqual(.ok, c.sendFields(id, &.{.{ .name = ":status", .value = "200" }}, false));
        try testing.expectEqual(http.mux.Taken{ .some = 10_000 }, c.sendData(id, &@as([10_000]u8, @splat('d')), false));
        c.gate.unlock();
        try r.run();
        try testing.expect(c.find(id).?.held != 0);
        r.h.now += 5 * second;
        // For the two that wait, and one more.
        x.free(3 * (each + own) - short);
        try testing.expectEqual(1 - short, try begins(&r, 2));
        c.gate.lock();
        try testing.expectEqual(.ok, c.sendEnd(id));
        c.gate.unlock();
        try done(&r, &x);
        try r.empty();
    }
}

test "ceiling: what a handler will take is laid aside to the octet, and nothing without a ceiling" {
    inline for (both) |T| for ([_]bool{ true, false }) |bounded| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        var o = x.options();
        if (!bounded) o.ceiling = null;
        try r.init(.{ .options = o });
        defer r.deinit();
        still(&r);
        // A quarter of this is less than a stream may leave otherwise.
        x.free(100_000);
        try testing.expectEqual(@as(usize, 1), try begins(&r, 1));
        try testing.expectEqual(if (bounded) 25_000 + own else 0, x.shared.soon.load(.monotonic));
        try done(&r, &x);
        try r.empty();
    };
}

test "ceiling: past it requests whose body is still on its way, and those with too much of one, begin in their turn" {
    inline for (both) |T| for ([_]bool{ false, true }) |too_much| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        var o = x.options();
        if (too_much) o.max_body_bytes = 10 else o.stream_request = always;
        try r.init(.{ .options = o });
        defer r.deinit();
        still(&r);
        x.free(0);
        var ids: [3]StreamId = undefined;
        for (&ids) |*id| {
            id.* = try r.request(&postTo("/"), false);
            if (too_much) try r.send(id.*, "more than ten octets", false);
        }
        for (ids) |_| {
            try r.run();
            try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
            try testing.expect(r.tasks.one());
        }
        try r.run();
        for (ids) |id| {
            try testing.expect(r.seen(id).ended);
            try testing.expect(std.mem.startsWith(u8, r.seen(id).fields.items, if (too_much) ":status: 413" else ":status: 200"));
        }
        try done(&r, &x);
        try r.empty();
    };
}

fn always(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

/// Has a handler end in the middle of a turn, while its answer is on its way.
fn Ends(comptime T: type) type {
    return struct {
        x: Stand = .{},
        r: Rig(T) = undefined,
        heard: ?bool = null,

        fn told(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            s.x.detached = d;
            if (e != .gone) return;
            s.heard = ends(&s.r);
        }

        /// What it does last. True: the owner is told.
        fn ends(r: *Rig(T)) bool {
            r.conn.gate.lock();
            defer r.conn.gate.unlock();
            r.conn.want.store(false, .release);
            r.conn.publishIdle();
            return r.conn.wanted();
        }
    };
}

test "ceiling: a handler that ends tells the owner while requests wait, also in the turn that makes them wait" {
    inline for (both) |T| {
        var s: Ends(T) = .{};
        const r = &s.r;
        var o = s.x.options();
        o.on_detached = Ends(T).told;
        o.on_detached_ctx = &s;
        try r.init(.{ .options = o });
        defer r.deinit();
        r.h.tick = 0;
        const id = try r.request(&to("/events"), true);
        try r.run();
        r.auto = false;
        s.x.free(0);
        for (0..3) |_| _ = try r.request(&harness.get, true);
        for (0..5) |_| _ = try r.h.turn();
        // Nobody waits yet.
        try testing.expect(!Ends(T).ends(r));
        s.x.detached.?.close(@backingInt(id));
        _ = r.drive();
        try testing.expectEqual(@as(?bool, true), s.heard);
        try r.run();
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        try testing.expect(Ends(T).ends(r));
        try done(r, &s.x);
        try r.empty();
    }
}

/// A pool of threads that counts what it is told.
const Pool = struct {
    tasks: [8]http.mux.Task = undefined,
    n: usize = 0,
    over: u32 = 0,

    fn dispatcher(p: *Pool) http.mux.Dispatcher {
        return .{ .ctx = p, .spawn = spawn, .finished = finished };
    }

    fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const p: *Pool = @ptrCast(@alignCast(ctx));
        p.tasks[p.n] = task;
        p.n += 1;
        return true;
    }

    fn finished(ctx: ?*anyopaque) void {
        const p: *Pool = @ptrCast(@alignCast(ctx));
        p.over += 1;
    }
};

test "ceiling: the dispatcher hears of every handler that is over" {
    inline for (both) |T| {
        var x: Stand = .{};
        var pool: Pool = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .dispatcher = pool.dispatcher() });
        defer r.deinit();
        for (0..3) |_| _ = try r.request(&harness.get, true);
        try r.run();
        try testing.expectEqual(@as(usize, 3), pool.n);
        var over: [3]usize = undefined;
        for (pool.tasks[0..3], &over) |task, *n| {
            task.func(task.ctx);
            n.* = pool.over;
        }
        try testing.expectEqual([3]usize{ 1, 2, 3 }, over);
        try r.run();
        try r.empty();
    }
}

test "ceiling: without a count of its own a connection holds what waits in it, and what its transport says" {
    for ([_]u64{ 0, 1 }) |short| {
        var x: Stand = .{};
        var o = x.options();
        o.own = null;
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = o, .config = .{ .stream_buffer = 4096, .connection_buffer = 64 << 10 } });
        defer r.deinit();
        r.h.tick = 0;
        const id = try r.request(&to("/events"), true);
        try r.run();
        r.h.end(.client).read = false;
        const d = x.detached.?;
        try d.push(@backingInt(id), &@as([30_000]u8, @splat('e')));
        try d.flush();
        try r.run();
        const waits = r.conn.queued().unsent;
        try testing.expect(waits > 20_000);
        r.auto = false;
        r.h.now += 2 * second;
        r.h.t(.server).octets_held = 7000;
        x.free(7000 + waits + 4 * (each + own) - short);
        try testing.expectEqual(4 - short, try begins(&r, 6));
        d.close(@backingInt(id));
        try done(&r, &x);
        try r.empty();
    }
}

test "ceiling: a connection within a quarter of the allowance is not looked through, one octet past it is" {
    inline for (both) |T| {
        var x: Stand = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .max_handlers = 1 });
        defer r.deinit();
        still(&r);
        try testing.expectEqual(@as(usize, 1), try begins(&r, 11));
        const waiting = r.conn.queued().waiting;
        const allowance = 4 * (waiting - 1);
        x.free(allowance);
        // What waits is more, but nobody has said so.
        x.held.set(allowance / 4);
        try r.run();
        try testing.expectEqual(waiting, r.conn.queued().waiting);
        x.held.set(allowance / 4 + 1);
        try r.run();
        try testing.expectEqual(waiting / 10 * 9, r.conn.queued().waiting);
        try done(&r, &x);
        try r.empty();
    }
}

test "what a connection holds is the sum of its two parts, and never below nothing" {
    var x: server.Own = .init(100);
    try testing.expectEqual(100, x.load());
    // Another thread frees what the owner took, and takes what the owner frees.
    x.addOthers(0 -% @as(usize, 30));
    try testing.expectEqual(70, x.load());
    x.addOthers(50);
    x.addMine(0 -% @as(usize, 120));
    try testing.expectEqual(0, x.load());
    // A free that is seen before its allocation: the sum is below zero for that moment, and reads as nothing.
    x.addOthers(0 -% @as(usize, 5));
    try testing.expectEqual(0, x.load());
    x.addMine(7);
    try testing.expectEqual(2, x.load());
}

/// Counts what is allocated through it, and the most there ever was.
const Counting = struct {
    all: *server.Own,
    most: usize = 0,

    fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = release } };
    }

    fn change(c: *Counting, from: usize, now: usize) void {
        const n = c.all.load() + now - from;
        c.all.set(n);
        c.most = @max(c.most, n);
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = testing.allocator.rawAlloc(len, a, ra) orelse return null;
        c.change(0, len);
        return p;
    }

    fn resize(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!testing.allocator.rawResize(mem, a, len, ra)) return false;
        c.change(mem.len, len);
        return true;
    }

    fn remap(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = testing.allocator.rawRemap(mem, a, len, ra) orelse return null;
        c.change(mem.len, len);
        return p;
    }

    fn release(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        testing.allocator.rawFree(mem, a, ra);
        c.change(mem.len, 0);
    }
};

test "ceiling: long heads that come in one turn are turned away one by one, not once all of them lie there" {
    inline for (both) |T| {
        var x: Stand = .{};
        var count: Counting = .{ .all = &x.held };
        var r: Rig(T) = undefined;
        try r.init(.{ .options = x.options(), .max_handlers = 1, .gpa = count.allocator(), .config = .{ .stream_buffer = 64 << 10, .connection_buffer = 1 << 20 } });
        defer r.deinit();
        still(&r);
        try testing.expectEqual(@as(usize, 1), try begins(&r, 1));
        x.free(60_000);
        const before = x.held.load();
        count.most = 0;
        const long = harness.get ++ .{field("cookie", &@as([10_000]u8, @splat('c')))};
        for (0..30) |_| _ = try r.request(&long, true);
        for (0..60) |_| _ = try r.h.turn();
        try r.run();
        try testing.expect(count.most > before + 10_000);
        // The one that stays, and what it takes to read another one.
        try testing.expect(count.most < before + 90_000);
        try done(&r, &x);
        try r.empty();
    }
}

test "a body handed over whole is not what comes back with the connection, one that waits is" {
    inline for (both) |T| {
        var x: Stand = .{};
        var o = x.options();
        o.ceiling = null;
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o, .max_handlers = 1 });
        defer r.deinit();
        still(&r);
        for (0..2) |i| {
            const id = try r.request(&postTo("/read"), false);
            try r.send(id, &@as([5000]u8, @splat('b')), true);
            try r.run();
            try testing.expectEqual(@as(u64, i * 5000), r.conn.queued().unread);
        }
        try done(&r, &x);
        try testing.expectEqual(@as(u64, 10_000), x.read);
    }
}

test "ceiling: the place of a body grows by what is free, not to twice its size at once" {
    const Case = struct { free: u64, collected: bool = true, most: usize };
    const body: [2000]u8 = @splat('b');
    inline for (both) |T| for ([_]Case{
        .{ .free = 0, .most = 8 },
        .{ .free = 0, .collected = false, .most = 8 },
        // A quarter of what is free: 10 000 octets, which is less than an eighth of it only from 80 000 on.
        .{ .free = 40_000, .most = 4 },
        .{ .free = plenty, .most = 1 },
    }) |case| {
        var x: Stand = .{};
        var o = x.options();
        if (!case.collected) {
            o.stream_request = always;
            o.max_unread_stream = 1 << 20;
            o.max_unread = 1 << 20;
        }
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o });
        defer r.deinit();
        still(&r);
        x.free(case.free);
        const id = try r.request(&postTo("/read"), false);
        var slack: usize = 0;
        var moves: usize = 0;
        var place: usize = 0;
        for (0..100) |_| {
            try r.send(id, &body, false);
            try r.run();
            const list = &r.conn.jobs.getPtr(@backingInt(id)).?.body;
            if (list.capacity != place) moves += 1;
            place = list.capacity;
            if (list.items.len >= 40_000) slack = @max(slack, (place - list.items.len) * 1000 / list.items.len);
        }
        const list = &r.conn.jobs.getPtr(@backingInt(id)).?.body;
        try testing.expectEqual(@as(usize, 200_000), list.items.len);
        try testing.expect(slack <= 1000 / case.most);
        // Nor is it copied for every piece.
        try testing.expect(moves <= 40);
        try r.send(id, "", true);
        try done(&r, &x);
        try testing.expect(x.read == 200_000 and x.right and !x.failed);
    };
}

test "a request that ends early: without a ceiling its handler reads what came, and a body that was collected it reads whole" {
    const body: [40_000]u8 = @splat('b');
    inline for (both) |T| for ([_]bool{ false, true }) |collected| {
        var x: Stand = .{};
        var o = x.options();
        if (!collected) {
            o.ceiling = null;
            o.stream_request = always;
        }
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o });
        defer r.deinit();
        still(&r);
        const id = try r.request(&postTo("/read"), false);
        try r.send(id, &body, collected);
        try r.run();
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        // The client gives it up, or the server closes the connection.
        if (collected) r.conn.close(r.h.t(.server), code.excessive_load) else giveUp(&r, id);
        try r.run();
        try testing.expect(r.tasks.one());
        // A read that fails says nothing of the octets before it: the last piece may be short.
        if (collected) try testing.expectEqual(@as(u64, body.len), x.read) else try testing.expect(x.read >= body.len - 1000 and x.failed);
        try testing.expect(x.right);
    };
}

test "ceiling: the piece a reader has copied when its request is given up stays where it was" {
    inline for (both) |T| {
        var x: Stand = .{};
        var o = x.options();
        o.stream_request = always;
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o });
        defer r.deinit();
        still(&r);
        const id = try r.request(&postTo("/read"), false);
        var body: [30_000]u8 = undefined;
        for (&body, 0..) |*b, i| b.* = @truncate(i / 7);
        try r.send(id, &body, false);
        try r.run();
        const c = &r.conn;
        // The handler took some, and has copied more that it has not said it took.
        c.gate.lock();
        c.jobs.getPtr(@backingInt(id)).?.consume(1000);
        c.credit(@backingInt(id), 1000);
        c.gate.unlock();
        giveUp(&r, id);
        try r.run();
        {
            c.gate.lock();
            defer c.gate.unlock();
            const job = c.jobs.getPtr(@backingInt(id)).?;
            try testing.expectEqualSlices(u8, body[1000..][0..4096], job.unread());
            job.consume(4096);
            c.credit(@backingInt(id), 4096);
            try testing.expectEqual(@as(usize, 0), job.unread().len);
        }
        try testing.expectEqual(@as(u64, 0), c.queued().unread);
        try done(&r, &x);
        try r.empty();
    }
}
