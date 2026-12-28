// SPDX-License-Identifier: MIT

//! The clocks of `ServerConnection` to the nanosecond, and what holds them: a test says what the transport says and does what a
//! handler would, so that nothing here waits for a thread.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const code = @import("error_code.zig");
const session = @import("session.zig");
const server = @import("server.zig");
const transport = @import("transport.zig");
const harness = @import("server_harness.zig");
const state = @import("server_state_test.zig");
const Rig = harness.Rig;
const StreamsTransport = harness.both[0];
const both = harness.both;
const field = harness.field;
const second = harness.second;
const span = state.span;
const Probe = state.Probe;
const ticks = state.ticks;
const lost = state.lost;
const to = state.to;
const postTo = state.postTo;

/// A rig in which the test does what handlers do: they are queued and do not run before `finish`.
fn Hand(comptime T: type) type {
    return struct {
        const Self = @This();
        r: Rig(T) = undefined,
        p: Probe = .{},

        const Setup = struct { max_handlers: u32 = 8, config: T.Config = .{ .stream_buffer = 64 << 10, .connection_buffer = 256 << 10 }, now: u64 = 0 };

        fn init(x: *Self, options: server.Options, setup: Setup) !void {
            try x.r.init(.{ .options = options, .client = state.patient, .max_handlers = setup.max_handlers, .config = setup.config });
            x.r.h.now = setup.now;
            x.r.h.tick = 0;
            x.r.auto = false;
        }

        fn deinit(x: *Self) void {
            x.r.deinit();
            x.p.deinit();
        }

        /// A GET is whole, a POST goes on.
        fn open(x: *Self, fields: []const harness.Field) !u62 {
            const id = try x.r.request(fields, std.mem.eql(u8, fields[0].value, "GET"));
            try x.turns();
            return @backingInt(id);
        }

        fn turns(x: *Self) !void {
            for (0..20) |_| _ = try x.r.turn();
        }

        /// The handler of `id` waits for octets of its body.
        fn waits(x: *Self, id: u62) void {
            x.r.conn.gate.lock();
            defer x.r.conn.gate.unlock();
            x.r.conn.awaitsBody(id, true);
        }

        /// It takes all there are, and waits again.
        fn takes(x: *Self, id: u62) void {
            const c = &x.r.conn;
            c.gate.lock();
            defer c.gate.unlock();
            c.awaitsBody(id, false);
            const job = c.jobs.getPtr(id).?;
            const n = job.unread().len;
            job.consume(n);
            c.credit(id, n);
            c.awaitsBody(id, true);
        }

        /// It answers, as a whole or not, and does not return.
        fn answers(x: *Self, id: u62, text: []const u8, whole: bool) !void {
            const c = &x.r.conn;
            c.gate.lock();
            defer c.gate.unlock();
            try testing.expectEqual(.ok, c.sendFields(id, &.{.{ .name = ":status", .value = "200" }}, false));
            try testing.expectEqual(http.mux.Taken{ .some = text.len }, c.sendData(id, text, whole));
        }

        fn over(x: *Self, id: u62) ?u62 {
            return lost(x.r.seen(@fromBackingInt(id)));
        }

        fn after(x: *Self, ns: u64) !void {
            x.r.h.now += ns;
            try x.turns();
        }

        fn finish(x: *Self) !void {
            x.r.auto = true;
            try x.r.run();
            try x.r.empty();
        }
    };
}

fn rated(p: *Probe) server.Options {
    var o = state.rated(p);
    o.stream_request = state.always;
    return o;
}

// ── the client takes a response ─────────────────────────────────────────────

test "time in which a response waits for the client is its own, time in which it waits for its turn is that of all" {
    var x: Hand(StreamsTransport) = .{};
    var o = x.p.options();
    o.delivery_timeout = 300 * second;
    try x.init(o, .{});
    defer x.deinit();
    try x.turns();
    x.r.h.pair.withholds = true;
    const id = try x.open(&to("/"));
    try x.answers(id, "whole", true);
    try x.turns();
    const c = &x.r.conn;
    const out = c.find(id).?;
    try testing.expect(out.fin_given and !out.over);
    // From here on the transport says what the test says. That nothing is out keeps the clock of silence away.
    const q = x.r.h.t(.server);
    q.says = .{ .given = 1000, .acked = 0, .acked_all = 5000, .out_all = 0, .waits = false, .turns = 7 };
    out.watch = null;
    const Step = struct { ns: u64 = 0, waits: bool = false, turns: u32 = 7, acked: u64 = 0, all: u64 = 5000, own: u64, line: u64 };
    for ([_]Step{
        .{ .own = 0, .line = 0 },
        // Only between two looks that both say that it waits, for the same turn, did it wait for that.
        .{ .ns = 100, .waits = true, .own = 100, .line = 0 },
        .{ .ns = 50, .waits = true, .own = 100, .line = 50 },
        .{ .ns = 10, .waits = false, .own = 110, .line = 50 },
        .{ .ns = 1, .waits = true, .own = 111, .line = 50 },
        .{ .ns = 5, .waits = true, .turns = 8, .own = 116, .line = 50 },
        .{ .ns = 100, .waits = true, .turns = 8, .own = 116, .line = 150 },
        // What the client takes of any response begins the time of all anew, and that of this one not: it has to be done.
        .{ .ns = 10, .waits = true, .turns = 8, .all = 5001, .own = 116, .line = 0 },
        .{ .ns = 20, .waits = true, .turns = 8, .acked = 999, .all = 6000, .own = 116, .line = 0 },
        .{ .ns = 299, .waits = true, .turns = 8, .acked = 999, .all = 6000, .own = 116, .line = 299 },
        .{ .ns = 183, .waits = false, .turns = 8, .acked = 999, .all = 6000, .own = 299, .line = 299 },
    }) |step| {
        errdefer std.debug.print("{any}\n", .{step});
        q.says.?.waits = step.waits;
        q.says.?.turns = step.turns;
        q.says.?.acked = step.acked;
        q.says.?.acked_all = step.all;
        x.r.h.now += step.ns * second;
        _ = x.r.drive();
        try testing.expect(!out.over);
        try testing.expectEqual(step.own * second, out.watch.?.own.time);
        try testing.expectEqual(step.line * second, out.watch.?.all.time);
    }
    x.r.h.now += second;
    _ = x.r.drive();
    try testing.expect(out.over);
}

test "write_rate: what is late is also what the transport did not take, when all it took was acknowledged" {
    for ([_]bool{ false, true }) |whole| {
        var x: Hand(StreamsTransport) = .{};
        var o = x.p.options();
        o.write_timeout = span;
        o.write_rate = 100;
        try x.init(o, .{ .config = if (whole) .{} else state.tight(StreamsTransport) });
        defer x.deinit();
        try x.turns();
        if (whole) x.r.h.pair.withholds = true else x.r.h.end(.client).read = false;
        const id = try x.open(&to("/"));
        const body: [20_000]u8 = @splat('b');
        try x.answers(id, if (whole) "whole" else &body, whole);
        try x.turns();
        const out = x.r.conn.find(id).?;
        // The rest waits here, or the end in the session.
        try testing.expectEqual(!whole, out.blocked);
        try testing.expectEqual(whole, out.fin_given);
        const q = x.r.h.t(.server);
        q.says = q.sendProgress(@fromBackingInt(id)).?;
        q.says.?.acked = q.says.?.given;
        q.says.?.out_all = 0;
        out.watch = null;
        _ = x.r.drive();
        try ticks(&x.r, @fromBackingInt(id), span - 1);
        try testing.expect(!out.over);
        try ticks(&x.r, @fromBackingInt(id), 1);
        try testing.expect(out.over);
    }
}

test "write_rate: what the client has to take is what there is without the trailers" {
    inline for (both) |T| {
        var x: Hand(T) = .{};
        var o = x.p.options();
        o.write_timeout = span;
        o.write_rate = 1_000_000;
        try x.init(o, .{ .config = state.tight(T) });
        defer x.deinit();
        x.r.h.end(.client).read = false;
        const id = try x.open(&to("/"));
        const body: [20_000]u8 = @splat('b');
        try x.answers(id, &body, false);
        const c = &x.r.conn;
        c.gate.lock();
        try testing.expectEqual(.ok, c.sendFields(id, &.{.{ .name = "a-trailer", .value = "of some length" }}, true));
        c.gate.unlock();
        try x.turns();
        const out = c.find(id).?;
        const there: u64 = if (comptime T.caps.send_progress) blk: {
            const p = x.r.h.t(.server).sendProgress(@fromBackingInt(id)).?;
            break :blk p.given - p.acked;
        } else 0;
        try testing.expect(out.sending.len != 0 and out.send_tail.items.len + out.tail.items.len != 0);
        const w = out.watch.?.own;
        try testing.expectEqual(there + out.sending.len + out.staged.len, w.need - w.got);
    }
}

test "without the timeouts a client may take a response when it likes, and nobody looks" {
    for ([_]enum { delivery, write, both }{ .delivery, .write, .both }) |none| {
        var x: Hand(StreamsTransport) = .{};
        var o = x.p.options();
        if (none != .write) o.delivery_timeout = 0;
        if (none != .delivery) o.write_timeout = 0;
        try x.init(o, .{ .config = state.tight(StreamsTransport) });
        defer x.deinit();
        try x.turns();
        // A whole response, or one that is not given to the transport for want of credit; of none is anything acknowledged, or all
        // that was sent.
        if (none == .both) x.r.h.pair.withholds = true else x.r.h.end(.client).read = false;
        const id = try x.open(&to("/"));
        const body: [20_000]u8 = @splat('b');
        try x.answers(id, body[0..switch (none) {
            .delivery => 3000,
            .write => 20_000,
            .both => 1000,
        }], true);
        try x.turns();
        const out = x.r.conn.find(id).?;
        try testing.expectEqual(none != .write, out.fin_given);
        for (0..50) |_| {
            x.r.h.now += 1000 * second;
            for (0..3) |_| _ = try x.r.turn();
        }
        try testing.expect(!out.over and state.closedFor(&x.r) == null);
        if (none != .delivery) try testing.expectEqual(@as(?u64, null), x.r.conn.nextDeadline());
        if (none == .both) {
            x.r.h.pair.withholds = false;
            while (x.r.h.pair.withheld_len != 0) try x.r.h.pair.acknowledge();
        }
        x.r.h.end(.client).read = true;
        x.r.h.end(.client).slow = 1 << 20;
        try x.turns();
        try testing.expect(x.r.seen(@fromBackingInt(id)).ended);
    }
}

test "the time of a silent client begins with what is out, and it is looked at sixteen times" {
    var x: Hand(StreamsTransport) = .{};
    var o = x.p.options();
    o.write_timeout = span;
    try x.init(o, .{ .now = 5 * second });
    defer x.deinit();
    try x.turns();
    x.r.h.pair.withholds = true;
    const first = try x.open(&to("/"));
    try x.answers(first, "one", false);
    try x.turns();
    try testing.expectEqual(@as(?u64, x.r.h.now + span / 16), x.r.conn.nextDeadline());
    try x.after(span / 2);
    // Nothing is out any more, and nothing was acknowledged either.
    x.r.h.ses(.client).abort(x.r.h.t(.client), @fromBackingInt(first), code.request_cancelled);
    try x.turns();
    const other = try x.open(&to("/"));
    try x.after(span / 4);
    try testing.expectEqual(@as(?u64, null), x.r.conn.nextDeadline());
    try x.answers(other, "two", true);
    try x.turns();
    try x.after(span - 1);
    try testing.expectEqual(@as(?u62, null), state.closedFor(&x.r));
    try x.after(1);
    try testing.expectEqual(@as(?u62, code.excessive_load), state.closedFor(&x.r));
}

test "the time of a silent client begins anew with each response, also while something else of the server is out" {
    var x: Hand(StreamsTransport) = .{};
    var o = x.p.options();
    o.write_timeout = span;
    try x.init(o, .{});
    defer x.deinit();
    try x.turns();
    x.r.h.pair.withholds = true;
    const id = try x.open(&to("/"));
    try x.answers(id, "one", false);
    try x.turns();
    // From here on the transport says what the test says. That the client has all there is of the response is no octet more.
    const q = x.r.h.t(.server);
    const out: transport.SendProgress = .{ .given = 10, .acked = 0, .acked_all = 50, .out_all = 100, .waits = false, .turns = 1 };
    var none = out;
    none.given = 0;
    for ([_]struct { transport.SendProgress, u64 }{ .{ out, 0 }, .{ out, span - 1 }, .{ none, 10 }, .{ none, span }, .{ out, 0 }, .{ out, span - 1 } }) |step| {
        q.says = step[0];
        x.r.h.now += step[1];
        _ = x.r.drive();
        try testing.expect(x.r.conn.phase == .serving);
    }
    x.r.h.now += 1;
    _ = x.r.drive();
    try testing.expect(x.r.conn.phase != .serving);
}

test "a response that is delivered has no clock, though its handler goes on" {
    var x: Hand(StreamsTransport) = .{};
    var o = x.p.options();
    o.stream_request = state.always;
    try x.init(o, .{});
    defer x.deinit();
    try x.turns();
    x.r.h.pair.withholds = true;
    const id = try x.open(&postTo("/"));
    try x.answers(id, "whole", true);
    try x.turns();
    const out = x.r.conn.find(id).?;
    try testing.expect(out.watch != null and x.r.conn.nextDeadline() != null);
    x.r.h.pair.withholds = false;
    while (x.r.h.pair.withheld_len != 0) try x.r.h.pair.acknowledge();
    try x.turns();
    try testing.expect(out.over and x.r.conn.jobs.contains(id));
    try testing.expectEqual(@as(?u64, null), x.r.conn.nextDeadline());
    // Not when something else wakes the owner either: the handler may read on.
    for (0..5) |_| try x.after(o.delivery_timeout);
    try testing.expect(!x.r.conn.jobs.getPtr(id).?.rst);
    try x.finish();
}

// ── a body comes ────────────────────────────────────────────────────────────

test "a body the server collects is late a minute behind its last octet, to the nanosecond" {
    inline for (both) |T| {
        var x: Hand(T) = .{};
        try x.init(x.p.options(), .{});
        defer x.deinit();
        const id = try x.open(&postTo("/up"));
        try testing.expectEqual(@as(?u64, 60 * second), x.r.conn.nextDeadline());
        try x.after(10 * second);
        try x.r.send(@fromBackingInt(id), "x", false);
        try x.turns();
        try testing.expectEqual(@as(?u64, 70 * second), x.r.conn.nextDeadline());
        try x.after(60 * second - 1);
        try testing.expectEqual(@as(?u62, null), x.over(id));
        try x.after(1);
        try testing.expectEqual(@as(?u62, code.request_cancelled), x.over(id));
        try x.finish();
    }
}

test "a request with too much of a body waits for a handler as long as it takes, for its 413" {
    inline for (both) |T| {
        var x: Hand(T) = .{};
        var o = x.p.options();
        o.max_body_bytes = 10;
        try x.init(o, .{ .max_handlers = 1 });
        defer x.deinit();
        const first = try x.open(&postTo("/"));
        try x.r.send(@fromBackingInt(first), "", true);
        const id = try x.open(&postTo("/"));
        try x.r.send(@fromBackingInt(id), "more than ten octets", false);
        for (0..10) |_| try x.after(60 * second);
        try testing.expectEqual(@as(?u62, null), x.over(id));
        try testing.expectEqual(@as(?u64, null), x.r.conn.nextDeadline());
        try x.finish();
        try testing.expect(std.mem.startsWith(u8, x.r.seen(@fromBackingInt(id)).fields.items, ":status: 413"));
    }
}

test "body_rate: a handler that has answered and reads on is not left waiting by a client that sends nothing" {
    inline for (both) |T| {
        var x: Hand(T) = .{};
        try x.init(rated(&x.p), .{});
        defer x.deinit();
        const id = try x.open(&postTo("/"));
        try x.answers(id, "whole", true);
        x.waits(id);
        try x.turns();
        const out = x.r.conn.find(id).?;
        try testing.expect(out.over and x.r.seen(@fromBackingInt(id)).ended);
        try ticks(&x.r, @fromBackingInt(id), span - second);
        try testing.expect(!x.r.conn.jobs.getPtr(id).?.rst);
        try ticks(&x.r, @fromBackingInt(id), 2 * second);
        // Its read fails, the client hears that no more is wanted, and has the answer.
        try testing.expect(x.r.conn.jobs.getPtr(id).?.rst);
        try testing.expectEqual(@as(?u62, code.request_cancelled), x.r.seen(@fromBackingInt(id)).stopped);
        try testing.expectEqual(@as(?u62, null), x.over(id));
        try testing.expectEqualStrings("whole", x.r.seen(@fromBackingInt(id)).body.items);
        try testing.expectEqual(@as(?u64, null), x.r.conn.nextDeadline());
        try x.finish();
    }
}

test "octets of a request that waits give way to a handler that has answered and is known to read on, and to no other" {
    // Whether it waits for more of its body is told with a rate only.
    for ([_]enum { reads, lingers, untold }{ .reads, .lingers, .untold }) |what| {
        var x: Hand(StreamsTransport) = .{};
        var o = if (what == .untold) x.p.options() else rated(&x.p);
        o.stream_request = state.always;
        o.max_unread_stream = 1000;
        try x.init(o, .{ .max_handlers = 1 });
        defer x.deinit();
        const id = try x.open(&postTo("/"));
        try x.answers(id, "whole", true);
        if (what == .reads) x.waits(id);
        // No handler is left for this one, and it has more than there is a place for.
        const other = try x.open(&postTo("/"));
        try x.r.send(@fromBackingInt(other), &@as([2000]u8, @splat('b')), false);
        try x.after(second);
        try testing.expect(x.r.conn.find(id).?.over);
        try testing.expect(x.r.conn.find(other).?.held_back);
        try ticks(&x.r, @fromBackingInt(other), 58 * second);
        try testing.expectEqual(@as(?u62, null), x.over(other));
        try ticks(&x.r, @fromBackingInt(other), 2 * second);
        try testing.expectEqual(if (what == .reads) @as(?u62, code.request_rejected) else null, x.over(other));
        try testing.expect(!x.r.conn.jobs.getPtr(id).?.rst);
        if (what == .reads) continue;
        try ticks(&x.r, @fromBackingInt(other), 200 * second);
        try testing.expectEqual(@as(?u62, null), x.over(other));
    }
}

test "body_rate: octets at the rate feed who waits for a handler, however late the first of them comes" {
    var x: Hand(StreamsTransport) = .{};
    var o = rated(&x.p);
    o.max_unread_stream = 1000;
    try x.init(o, .{ .max_handlers = 1, .now = 1000 * second });
    defer x.deinit();
    const good = try x.open(&postTo("/"));
    x.waits(good);
    // No handler is left for this one, and it has more than there is a place for.
    const other = try x.open(&postTo("/"));
    try x.r.send(@fromBackingInt(other), &@as([2000]u8, @splat('b')), false);
    try x.turns();
    for (0..20) |_| {
        try x.r.send(@fromBackingInt(good), &@as([100]u8, @splat('g')), false);
        try x.turns();
        x.takes(good);
        try ticks(&x.r, @fromBackingInt(good), span / 2);
    }
    try testing.expect(x.r.conn.find(other).?.held_back);
    try testing.expectEqual(@as(?u62, null), x.over(other));
    try testing.expectEqual(@as(?u62, null), x.over(good));
}

test "body_rate: each window has the excuse of octets held back anew" {
    var x: Hand(StreamsTransport) = .{};
    var o = rated(&x.p);
    o.max_unread_stream = 1000;
    try x.init(o, .{});
    defer x.deinit();
    const id = try x.open(&postTo("/"));
    x.waits(id);
    const other = try x.open(&postTo("/"));
    // The second time as long as the first: for less than `unread_timeout`, and for more in both together.
    for (0..2) |_| {
        try x.r.send(@fromBackingInt(other), &@as([2000]u8, @splat('b')), false);
        try x.turns();
        try testing.expect(x.r.conn.find(other).?.held_back);
        try ticks(&x.r, @fromBackingInt(id), 50 * second);
        try testing.expectEqual(@as(?u62, null), x.over(id));
        try testing.expect(x.r.conn.find(id).?.looks <= 1);
        for (0..3) |_| {
            x.takes(other);
            try x.turns();
        }
        try testing.expect(!x.r.conn.find(other).?.held_back);
        try x.r.send(@fromBackingInt(id), &@as([160]u8, @splat('b')), false);
        try x.turns();
        x.takes(id);
        try ticks(&x.r, @fromBackingInt(id), span);
        try testing.expect(x.r.conn.find(id).?.looks <= 1 and x.over(id) == null);
        x.r.conn.gate.lock();
        x.r.conn.awaitsBody(other, false);
        x.r.conn.gate.unlock();
    }
}

test "body_rate: octets that are there and a handler has not come for yet are not the client's delay" {
    inline for (both) |T| {
        var x: Hand(T) = .{};
        try x.init(rated(&x.p), .{});
        defer x.deinit();
        const id = try x.open(&postTo("/"));
        x.waits(id);
        try x.r.send(@fromBackingInt(id), "x", false);
        try x.turns();
        try ticks(&x.r, @fromBackingInt(id), 3 * span);
        try testing.expect(!x.r.conn.jobs.getPtr(id).?.rst and x.over(id) == null);
        // It takes them and waits for more: from here on it is.
        x.takes(id);
        try ticks(&x.r, @fromBackingInt(id), span + second);
        try testing.expectEqual(@as(?u62, code.request_cancelled), x.over(id));
        try x.finish();
    }
}

test "body_rate: a handler that waits wakes the owner for a clock that stands, and for no other" {
    inline for (both) |T| {
        var x: Hand(T) = .{};
        try x.init(rated(&x.p), .{});
        defer x.deinit();
        const id = try x.open(&postTo("/"));
        const c = &x.r.conn;
        const wakes = x.r.wakes.load(.monotonic);
        try testing.expect(c.find(id).?.look_at != null);
        x.waits(id);
        try testing.expect(!c.wanted());
        c.gate.lock();
        c.awaitsBody(id, false);
        c.gate.unlock();
        // A look finds nobody waiting.
        try ticks(&x.r, @fromBackingInt(id), 2 * second);
        try testing.expect(c.find(id).?.look_at == null and !c.wanted());
        try testing.expectEqual(wakes, x.r.wakes.load(.monotonic));
        x.waits(id);
        try testing.expect(c.wanted());
        try testing.expectEqual(wakes + 1, x.r.wakes.load(.monotonic));
        try x.turns();
        try testing.expect(c.find(id).?.look_at != null);
        try x.finish();
    }
}

// ── without a request ───────────────────────────────────────────────────────

/// The client has had a GOAWAY.
fn drains(r: anytype) bool {
    return r.conn.phase != .serving;
}

/// Half a head: a HEADERS frame of 65 octets, and two of them.
fn half(r: anytype) !transport.StreamId {
    const id = try r.h.t(.client).openStream(.bidi);
    try testing.expectEqual(5, try r.h.t(.client).write(id, "\x01\x40\x41\x00\x00"));
    return id;
}

test "request_idle_timeout: a handler whose request is given up holds it off, and half a head does" {
    inline for (both) |T| for ([_]bool{ false, true }) |head| {
        var x: Hand(T) = .{};
        var o = x.p.options();
        o.request_idle_timeout = 5 * second;
        o.limits.head_timeout = 0;
        try x.init(o, .{ .now = 1000 * second });
        defer x.deinit();
        const id = if (head) try half(&x.r) else try x.r.request(&to("/"), true);
        try x.turns();
        if (!head) x.r.h.ses(.client).abort(x.r.h.t(.client), id, code.request_cancelled);
        for (0..10) |_| try x.after(4 * second);
        try testing.expectEqual(@as(usize, @intFromBool(!head)), x.r.conn.outs.items.len);
        try testing.expectEqual(@as(usize, @intFromBool(head)), x.r.conn.session.live());
        try testing.expect(!drains(&x.r));
        // From the end of the handler on, or of the stream.
        if (head) x.r.h.t(.client).reset(id, code.request_cancelled) else try testing.expect(x.r.tasks.one());
        try x.turns();
        try x.after(5 * second - 1);
        try testing.expect(!drains(&x.r));
        try x.after(1);
        try testing.expect(drains(&x.r));
    };
}

/// Hands a request over, and has the client give it up in the same moment.
fn Fickle(comptime T: type) type {
    return struct {
        x: Hand(T) = .{},
        task: ?http.mux.Task = null,
        id: transport.StreamId = undefined,

        fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            const h = &s.x.r.h;
            s.task = task;
            h.ses(.client).abort(h.t(.client), s.id, code.request_cancelled);
            for (0..5) |_| {
                _ = h.serve(.client) catch return true;
                _ = h.pair.step();
            }
            return true;
        }
    };
}

test "request_idle_timeout: what comes in the turn in which the time is over counts, however little is left of it" {
    inline for (both) |T| for ([_]enum { head, given_up }{ .head, .given_up }) |what| {
        var s: Fickle(T) = .{};
        const x = &s.x;
        var o = x.p.options();
        o.request_idle_timeout = 5 * second;
        o.limits.head_timeout = 0;
        try x.r.init(.{ .options = o, .client = state.patient, .dispatcher = .{ .ctx = &s, .spawn = Fickle(T).spawn } });
        defer x.deinit();
        defer if (s.task) |t| t.func(t.ctx);
        x.r.h.now = 1000 * second;
        x.r.h.tick = 0;
        try x.turns();
        if (what == .head) _ = try half(&x.r) else s.id = try x.r.request(&to("/"), true);
        for (0..10) |_| _ = try x.r.h.turn();
        x.r.h.now += 5 * second;
        _ = x.r.drive();
        if (what == .given_up) {
            try testing.expectEqual(@as(usize, 1), x.r.conn.outs.items.len);
            try testing.expectEqual(@as(usize, 0), x.r.conn.session.live());
        }
        try x.turns();
        try testing.expect(!drains(&x.r));
    };
}
