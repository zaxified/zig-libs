// SPDX-License-Identifier: MIT

//! `ServerConnection`, state by state: what ends a request, what bounds it, how the connection ends.
//! Handlers run when the test says, or on threads where they have to wait.

const std = @import("std");
const testkit = @import("testkit");
const testing = std.testing;
const http = @import("http");
const server = @import("server.zig");
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("server_harness.zig");
const raw = @import("session_harness.zig");
const transport = @import("transport.zig");
const Rig = harness.Rig;
const StreamsTransport = harness.both[0];
const SocketModel = harness.both[1];
const both = harness.both;
const field = harness.field;
const get = harness.get;
const post = harness.post;
const second = harness.second;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const Detached = http.mux.Detached;

pub const Probe = struct {
    entered: std.atomic.Value(u32) = .init(0),
    left: std.atomic.Value(u32) = .init(0),
    failed: std.atomic.Value(u32) = .init(0),
    go: std.atomic.Value(bool) = .init(false),
    free: std.atomic.Value(bool) = .init(false),
    errors: u32 = 0,
    status: u16 = 0,
    early: bool = false,
    /// What `ownLimits` answers for `/own`, and how often it was asked.
    own: http.mux.BodyLimits = .{},
    asked: u32 = 0,

    // detached responses
    streams: ?Detached = null,
    opened: std.ArrayList(u62) = .empty,
    gone: std.ArrayList(u62) = .empty,

    pub fn deinit(p: *Probe) void {
        p.opened.deinit(testing.allocator);
        p.gone.deinit(testing.allocator);
    }

    fn of(req: *Request) *Probe {
        return @ptrCast(@alignCast(req.context.?));
    }

    fn onError(ctx: ?*anyopaque, _: http.Server.ErrorKind, _: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const p: *Probe = @ptrCast(@alignCast(ctx));
        p.errors += 1;
        p.status = status;
    }

    fn onDetached(ctx: ?*anyopaque, d: Detached, e: server.DetachedEvent) void {
        const p: *Probe = @ptrCast(@alignCast(ctx));
        p.streams = d;
        (switch (e) {
            .open => |id| p.opened.append(testing.allocator, id),
            .gone => |id| p.gone.append(testing.allocator, id),
            .room => {},
        }) catch @panic("memory");
    }

    /// `Options.body_limits`: `/own` has `own`, every other route the connection's.
    pub fn ownLimits(ctx: ?*anyopaque, preview: http.mux.RequestPreview) http.mux.BodyLimits {
        const p: *Probe = @ptrCast(@alignCast(ctx));
        p.asked += 1;
        return if (std.mem.eql(u8, preview.path(), "/own")) p.own else .{};
    }

    pub fn options(p: *Probe) server.Options {
        return .{
            .handler = site,
            .context = p,
            .on_error = onError,
            .on_error_ctx = p,
            .on_detached = onDetached,
            .on_detached_ctx = p,
        };
    }
};

pub fn always(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

fn site(req: *Request, rw: *ResponseWriter) anyerror!void {
    const p = Probe.of(req);
    _ = p.entered.fetchAdd(1, .release);
    harness.late();
    defer _ = p.left.fetchAdd(1, .release);
    errdefer _ = p.failed.fetchAdd(1, .release);
    p.early = req.early_data;
    const is = struct {
        fn is(r: *Request, name: []const u8) bool {
            return std.mem.eql(u8, r.path, name);
        }
    }.is;
    if (is(req, "/")) return rw.writeAll("ok");
    if (is(req, "/up") or is(req, "/own")) {
        _ = try req.reader().streamRemaining(rw.writer());
        return;
    }
    if (is(req, "/idle") or is(req, "/hold")) { // reads when told, then answers
        const told = if (is(req, "/idle")) &p.go else &p.free;
        while (!told.load(.acquire)) std.Thread.yield() catch {};
        var buf: [100_000]u8 = undefined;
        const n = try req.reader().readSliceShort(&buf);
        return rw.writer().print("{d}", .{n});
    }
    if (is(req, "/endless")) while (true) try rw.writeAll(sixteen);
    if (is(req, "/3000")) {
        const x: [3000]u8 = @splat('x');
        return rw.writeAll(&x);
    }
    if (is(req, "/60000")) {
        const x: [60_000]u8 = @splat('y');
        return rw.writeAll(&x);
    }
    if (is(req, "/early-error")) return error.Broken;
    if (is(req, "/late-error")) {
        try rw.writeAll("part");
        try rw.flush();
        return error.Broken;
    }
    if (is(req, "/101")) return rw.setStatus(101);
    if (is(req, "/count")) { // answers without reading
        return rw.writeAll("ok");
    }
    if (is(req, "/close")) {
        try rw.setHeader("connection", "close");
        return rw.writeAll("bye");
    }
    if (is(req, "/events")) {
        try rw.writeAll("first");
        return rw.detach();
    }
    if (is(req, "/careless")) {
        const x: [60_000]u8 = @splat('z');
        rw.writeAll(&x) catch {};
        return;
    }
    if (is(req, "/te")) {
        try rw.setHeader("TE", "trailers");
        try rw.setHeader("X-Other", "1");
        return rw.writeAll("ok");
    }
    if (is(req, "/ignore")) return rw.writeAll("enough");
    unreachable;
}

const sixteen = "0123456789abcdef";

pub fn to(comptime p: []const u8) [4]@TypeOf(get[0]) {
    var f = get;
    f[3].value = p;
    return f;
}

pub fn postTo(comptime p: []const u8) [4]@TypeOf(get[0]) {
    var f = post;
    f[3].value = p;
    return f;
}

/// How the client saw a stream end without an answer.
pub fn lost(s: *harness.Seen) ?u62 {
    return s.reset orelse s.failed;
}

/// A client without clocks of its own.
pub const patient: session.Limits = .{ .stuck_reader = 0, .body_timeout = 0 };

pub fn tight(comptime T: type) T.Config {
    return .{ .stream_buffer = 2048, .connection_buffer = 16 * 1024 };
}

test "a head above the limit is answered 431" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        // On the server's own answers too, and only as far as they are values.
        o.server_name = " s\t";
        o.alt_svc = "h3\r\n";
        try r.init(.{ .options = o });
        defer r.deinit();
        const long: [20_000]u8 = @splat('a');
        const id = try r.request(&(get ++ .{field("x", &long)}), true);
        try r.run();
        try testing.expectEqualStrings(":status: 431\nserver: s\ncontent-type: text/plain\ncontent-length: 32\n", r.seen(id).fields.items);
        try testing.expectEqualStrings("Request Header Fields Too Large\n", r.seen(id).body.items);
        try testing.expect(r.seen(id).ended);
        try testing.expectEqual(@as(u32, 0), p.entered.load(.monotonic));
        try testing.expectEqual(@as(u32, 1), p.errors);
        try testing.expectEqual(@as(u16, 431), p.status);
        // The owner was at work all the time, and nobody else did anything.
        try testing.expectEqual(@as(u32, 0), r.wakes.load(.monotonic));
        // The client was told before it sent anything.
        try testing.expectEqual(@as(u64, 16 * 1024), r.h.end(.client).settings.?.max_field_section_size);
        try r.empty();
    }
}

test "requests above the bound are rejected, and may be sent again" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.limits.max_streams_bidi = 2;
        try r.init(.{ .options = o, .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        var ids: [4]harness.StreamId = undefined;
        for (&ids) |*id| id.* = try r.request(&get, true);
        try r.run();
        try testing.expectEqual(@as(usize, 3), r.conn.outs.items.len);
        // Heads come in any order over a transport that sorts nothing.
        var rejected: u32 = 0;
        for (ids) |id| if (lost(r.seen(id))) |c| {
            try testing.expectEqual(code.request_rejected, c);
            rejected += 1;
        };
        try testing.expectEqual(@as(u32, 1), rejected);
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        r.auto = true;
        try r.run();
        const again = try r.request(&get, true);
        try r.run();
        try testing.expectEqualStrings("ok", r.seen(again).body.items);
        try testing.expectEqual(@as(u32, 4), p.entered.load(.monotonic));
        try r.empty();
    }
}

test "a dispatcher that is full turns the request away" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        r.tasks.full = 1;
        const a = try r.request(&get, true);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(a)));
        const b = try r.request(&get, true);
        try r.run();
        try testing.expect(r.seen(b).ended);
        try r.empty();
    }
}

test "a request cancelled before a handler was free starts none" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        const a = try r.request(&get, true);
        const b = try r.request(&get, true);
        try r.run();
        try testing.expectEqual(@as(usize, 1), r.tasks.queue.items.len);
        for ([_]harness.StreamId{ a, b }) |id| r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
        try r.run();
        // The one that was started holds its place until its handler returned.
        try testing.expectEqual(@as(usize, 1), r.conn.outs.items.len);
        try testing.expectEqual(@as(usize, 1), r.conn.jobs.count());
        r.auto = true;
        try r.run();
        try testing.expectEqual(@as(u32, 1), p.entered.load(.monotonic));
        try r.empty();
    }
}

test "a client that wants no more of the response ends it" {
    inline for (both) |T| for ([_]bool{ false, true }) |open| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        try r.init(.{ .options = o, .threads = true, .config = tight(T) });
        defer r.deinit();
        r.h.end(.client).read = false;
        const id = try r.request(&to("/endless"), !open);
        try r.until(&p.entered, 1);
        for (0..200) |_| _ = try r.turn();
        r.h.ses(.client).stopBody(r.h.t(.client), id, code.request_cancelled);
        try r.until(&p.left, 1);
        if (open) r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
        try r.run();
        try testing.expectEqual(@as(u32, 1), p.failed.load(.monotonic));
        try r.empty();
    };
}

test "a stopped response takes the unread request with it, also when a write learns of it first" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        o.max_unread_stream = 100;
        try r.init(.{ .options = o, .client = patient, .threads = true, .config = tight(T) });
        defer r.deinit();
        const id = try r.request(&postTo("/endless"), false);
        try r.until(&p.entered, 1);
        // The handler never reads: over one socket nothing behind these octets is received, the stop
        // neither.
        const body: [1900]u8 = @splat('b');
        try r.send(id, &body, true);
        for (0..200) |_| _ = try r.turn();
        r.h.ses(.client).stopBody(r.h.t(.client), id, code.request_cancelled);
        try r.until(&p.left, 1);
        try r.run();
        try testing.expectEqual(@as(u32, 1), p.failed.load(.monotonic));
        try r.empty();
    }
}

test "a response stopped before the request was read starts no handler" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        r.asleep = true;
        const id = try r.request(&postTo("/up"), false);
        try r.run();
        r.h.ses(.client).stopBody(r.h.t(.client), id, code.request_cancelled);
        try r.run();
        r.asleep = false;
        try r.run();
        try testing.expectEqual(@as(u32, 0), p.entered.load(.monotonic));
        try testing.expectEqual(@as(?u62, code.request_cancelled), r.seen(id).stopped);
        try r.empty();
    }
}

test "a reset request ends its handler; a finished answer still goes" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        try r.init(.{ .options = o, .threads = true });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        try r.send(id, "some", false);
        try r.until(&p.entered, 1);
        r.h.t(.client).reset(id, code.request_cancelled);
        try r.until(&p.left, 1);
        try testing.expectEqual(@as(u32, 1), p.failed.load(.monotonic));
        // The answer without the request's end, then the reset of the rest.
        const b = try r.request(&postTo("/ignore"), false);
        try r.until(&p.left, 2);
        try r.run();
        try testing.expectEqualStrings("enough", r.seen(b).body.items);
        try testing.expect(r.seen(b).ended);
        try testing.expectEqual(@as(?u62, code.no_error), r.seen(b).stopped);
        r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
        try r.run();
        try r.empty();
    }
}

/// `at`, or the look for a client that acknowledges nothing at all, if that comes first.
fn orLook(c: anytype, at: u64) u64 {
    return @min(at, c.silence_at orelse at);
}

test "a client that takes nothing is given up after a minute, one that takes a little is not" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.max_staged_stream = 10_000;
        try r.init(.{ .options = o, .threads = true, .config = tight(T), .client = patient });
        defer r.deinit();
        r.h.end(.client).read = false;
        const id = try r.request(&to("/endless"), true);
        try r.until(&p.entered, 1);
        const c = &r.conn;
        const patience: harness.Watchdog = .start();
        while (c.outs.items.len == 0 or !c.outs.items[0].blocked or c.outs.items[0].held <= 10_000 - server.min_share) {
            try r.within(&patience);
            _ = try r.turn();
        }
        try r.sound();
        try testing.expect(c.staged_total <= 10_000);
        // Three times almost a minute, with a few octets read between.
        for (0..3) |_| {
            r.h.now += 59 * second;
            for (0..50) |_| _ = try r.turn();
            try testing.expectEqual(@as(u32, 0), p.left.load(.acquire));
            var buf: [4000]u8 = undefined;
            const before = c.outs.items[0].went;
            while (c.outs.items[0].went == before) {
                try r.within(&patience);
                _ = r.h.ses(.client).readBody(r.h.t(.client), id, &buf, r.h.now) catch 0;
                _ = try r.turn();
            }
        }
        // After `.again` the deadline is now.
        while (c.outs.items[0].watch == null or r.turn_was == .again) {
            try r.within(&patience);
            _ = try r.turn();
        }
        try testing.expectEqual(orLook(c, r.h.now + 60 * second), c.nextDeadline().?);
        r.h.now += 60 * second - 1;
        for (0..50) |_| _ = try r.turn();
        try testing.expectEqual(@as(u32, 0), p.left.load(.acquire));
        // A refused write may still have taken a few in between, and the minute begins anew.
        while (p.left.load(.acquire) == 0) {
            try r.within(&patience);
            if (c.nextDeadline()) |at| r.h.now = @max(r.h.now, at);
            _ = try r.turn();
        }
        try r.run();
        try testing.expectEqual(@as(u32, 1), p.failed.load(.monotonic));
        // Over one of the two the reset is behind what the client left.
        r.h.end(.client).read = true;
        r.h.end(.client).slow = 1 << 20;
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
        try r.empty();
    }
}

test "a whole answer the client never takes is given up after five minutes" {
    // Only this transport says what the peer has; the other one has it at once.
    const T = StreamsTransport;
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(T) = undefined;
    try r.init(.{ .options = p.options(), .config = tight(T), .client = patient });
    defer r.deinit();
    r.h.end(.client).read = false;
    const id = try r.request(&to("/3000"), true);
    try r.run();
    const o = r.conn.outs.items[0];
    try testing.expect(o.fin_given and !o.over);
    try testing.expectEqual(@as(usize, 0), r.conn.staged_total);
    const from = o.watch.?.at - o.watch.?.own.time;
    try testing.expect(r.h.now - from < second / 10);
    try testing.expectEqual(orLook(&r.conn, from + 300 * second), r.conn.nextDeadline().?);
    try r.wait(299 * second);
    try testing.expectEqual(@as(usize, 1), r.conn.outs.items.len);
    try r.wait(1 * second);
    try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
    try r.empty();
}

test "a request reset behind an answer the transport has whole: the answer still goes, and its job is dropped under the lock" {
    // Only this transport says what the peer has; the other one has it at once.
    const T = StreamsTransport;
    // The handler's thread between the end of its answer and the end of its job (`Handoff.entry` tells the
    // state there, without the lock): only in that window is an answer whole and its request neither over
    // nor stopped, so only there does a reset find a job to drop behind an answer that stays.
    const Held = struct {
        idle: std.atomic.Value(u32) = .init(0),
        go: std.atomic.Value(bool) = .init(false),

        fn on(ctx: ?*anyopaque, _: ?std.Io.net.IpAddress, state: http.Server.ConnState) void {
            if (state != .idle) return;
            const h: *@This() = @ptrCast(@alignCast(ctx));
            _ = h.idle.fetchAdd(1, .release);
            while (!h.go.load(.acquire)) std.Thread.yield() catch {};
        }
    };
    var p: Probe = .{};
    defer p.deinit();
    var held: Held = .{};
    var r: Rig(T) = undefined;
    var opts = p.options();
    opts.stream_request = always;
    opts.on_conn_state = Held.on;
    opts.on_conn_state_ctx = &held;
    // With threads the gate is a real lock, and `dropJob` asserts that somebody has it.
    try r.init(.{ .options = opts, .threads = true, .config = tight(T), .client = patient });
    defer r.deinit();
    defer held.go.store(true, .release);
    r.h.end(.client).read = false;
    // The answer without the request's end, more of it than the client's window takes.
    const id = try r.request(&postTo("/3000"), false);
    try r.until(&held.idle, 1);
    const patience: harness.Watchdog = .start();
    while (r.conn.outs.items.len == 0 or !r.conn.outs.items[0].fin_given) {
        try r.within(&patience);
        _ = try r.turn();
    }
    const o = r.conn.outs.items[0];
    try testing.expect(!o.over and !o.read_over);
    r.h.t(.client).reset(id, code.request_cancelled);
    while (!o.read_over) {
        try r.within(&patience);
        _ = try r.turn();
    }
    try testing.expectEqual(@as(usize, 1), r.conn.outs.items.len);
    try testing.expect(!o.over);
    {
        // The handler's thread still has the job: it is marked, and that thread ends it.
        r.conn.gate.lock();
        defer r.conn.gate.unlock();
        try testing.expect(r.conn.jobs.getPtr(@backingInt(id)).?.rst);
    }
    held.go.store(true, .release);
    try r.run();
    r.h.end(.client).read = true;
    r.h.end(.client).slow = 1 << 20;
    try r.run();
    try testing.expectEqual(@as(usize, 3000), r.seen(id).body.items.len);
    try testing.expect(r.seen(id).ended);
    try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
    try r.empty();
}

/// Only this transport tells what the client acknowledged.
pub const Silent = Rig(StreamsTransport);

pub fn closedFor(r: *Silent) ?u62 {
    const x = r.h.pair.client.closed orelse return null;
    return if (x == .application) x.application else null;
}

test "a client that acknowledges nothing of any answer is closed after one write_timeout, whatever is left to answer" {
    // An answer that waits here, and one the transport has whole.
    inline for (.{ "/60000", "/3000" }) |path| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Silent = undefined;
        var o = p.options();
        o.write_timeout = span;
        try r.init(.{ .options = o, .config = .{ .stream_buffer = 16 << 10, .connection_buffer = 64 << 10 }, .client = patient, .max_handlers = 1 });
        defer r.deinit();
        r.h.tick = 0;
        try r.run();
        r.h.pair.withholds = true;
        for (0..5) |_| _ = try r.request(&to(path), true);
        try r.run();
        const from = r.h.now;
        while (closedFor(&r) == null) {
            try testing.expect(r.h.now < from + 2 * span);
            r.h.now = r.conn.nextDeadline() orelse return error.NobodyWillCloseIt;
            try r.run();
        }
        try testing.expectEqual(@as(?u62, code.excessive_load), closedFor(&r));
        try testing.expect(r.h.now >= from + span and r.h.now <= from + span + span / 8);
        // The handler that waited for room has heard it, and none begins any more.
        try r.run();
        try testing.expectEqual(p.entered.load(.monotonic), p.left.load(.monotonic));
        try testing.expect(r.conn.left);
    }
}

test "not closed for silence: who has nothing out, and who acknowledges a little now and then" {
    var p: Probe = .{};
    defer p.deinit();
    var r: Silent = undefined;
    var o = p.options();
    o.write_timeout = span;
    try r.init(.{ .options = o, .config = .{ .stream_buffer = 16 << 10, .connection_buffer = 64 << 10 }, .client = patient });
    defer r.deinit();
    r.h.tick = 0;
    // Idle, and then with an event stream that has no news.
    try r.wait(10 * span);
    const events = try r.request(&to("/events"), true);
    try r.run();
    r.h.pair.withholds = true;
    for (0..40) |_| try r.wait(span);
    try testing.expectEqual(@as(?u62, null), closedFor(&r));
    try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
    // One packet just before each time is over.
    _ = try r.request(&to("/60000"), true);
    try r.run();
    for (0..12) |_| {
        const until = r.h.now + span - 1;
        while (r.h.now < until) {
            r.h.now = @min(until, r.conn.nextDeadline().?);
            try r.run();
        }
        const before = r.h.t(.server).streams.send_acked;
        while (r.h.t(.server).streams.send_acked == before) try r.h.pair.acknowledge();
        try r.run();
        try testing.expectEqual(@as(?u62, null), closedFor(&r));
    }
    // An event is an answer too.
    r.h.pair.withholds = false;
    while (r.h.pair.withheld_len != 0) try r.h.pair.acknowledge();
    try r.run();
    try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
    r.h.pair.withholds = true;
    try p.streams.?.push(@backingInt(events), "news");
    try p.streams.?.flush();
    try r.run();
    try r.wait(span - 1);
    try testing.expectEqual(@as(?u62, null), closedFor(&r));
    try r.wait(1);
    try testing.expectEqual(@as(?u62, code.excessive_load), closedFor(&r));
}

test "a client that gives one answer no credit and acknowledges the others loses that one, not the connection" {
    var p: Probe = .{};
    defer p.deinit();
    var r: Silent = undefined;
    var o = p.options();
    o.write_timeout = span;
    try r.init(.{ .options = o, .config = tight(StreamsTransport), .client = patient });
    defer r.deinit();
    r.h.tick = 0;
    r.h.end(.client).read = false;
    const id = try r.request(&to("/60000"), true);
    try r.run();
    // The others are short enough for the credit they begin with.
    for (0..40) |_| {
        _ = try r.request(&get, true);
        try r.wait(span / 16);
    }
    try testing.expectEqual(@as(?u62, null), closedFor(&r));
    r.h.end(.client).read = true;
    r.h.end(.client).slow = 1 << 20;
    try r.run();
    try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
    try r.empty();
}

test "nobody waits: neither a silent event stream nor a slow handler has a clock" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        const events = try r.request(&to("/events"), true);
        try r.run();
        const slow = try r.request(&get, true);
        r.auto = false;
        try r.run();
        try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        for (0..60) |_| try r.wait(60 * second);
        try testing.expectEqualStrings("first", r.seen(events).body.items);
        try p.streams.?.push(p.opened.items[0], "second");
        try p.streams.?.flush();
        r.auto = true;
        try r.run();
        try testing.expectEqualStrings("firstsecond", r.seen(events).body.items);
        try testing.expectEqualStrings("ok", r.seen(slow).body.items);
        p.streams.?.close(p.opened.items[0]);
        try r.run();
        try testing.expect(r.seen(events).ended);
        try r.empty();
    }
}

test "octets a handler does not read are its own affair until they hold up others" {
    inline for (both) |T| for ([_]u32{ 3000, 60_000 }) |size| for ([_]bool{ false, true }) |full| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        o.max_unread_stream = 8000;
        // Full: what one stream may hold is all there is.
        if (full) o.max_unread = 8000;
        try r.init(.{ .options = o, .threads = true });
        defer r.deinit();
        defer p.go.store(true, .release);
        const id = try r.request(&postTo("/idle"), false);
        const body: [60_000]u8 = @splat('b');
        try r.send(id, body[0..size], true);
        try r.until(&p.entered, 1);
        for (0..100) |_| _ = try r.turn();
        try r.sound();
        try testing.expectEqual(@min(size, 8000), r.conn.unread_total);
        const hurts = size > 8000 and (full or T == SocketModel);
        try testing.expectEqual(hurts, r.conn.nextDeadline() != null);
        for (0..70) |_| {
            r.h.now += second;
            for (0..5) |_| _ = try r.turn();
        }
        p.go.store(true, .release);
        try r.until(&p.left, 1);
        try r.run();
        if (hurts) {
            try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
            try testing.expectEqual(@as(u32, 1), p.failed.load(.monotonic));
        } else {
            var want: [8]u8 = undefined;
            try testing.expectEqualStrings(try std.mem.print(&want, "{d}", .{size}), r.seen(id).body.items);
        }
        try r.empty();
    };
}

test "requests without a handler do not keep the window from the one that runs" {
    // Only where streams are kept apart; over the other transport the test above has it.
    const T = StreamsTransport;
    for ([_]bool{ true, false }) |shut| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        o.max_unread_stream = 1000;
        try r.init(.{
            .options = o,
            .client = patient,
            .config = .{ .stream_buffer = 4096, .connection_buffer = if (shut) 3 * 4096 else 64 * 1024 },
            .threads = true,
            .max_handlers = 1,
        });
        defer r.deinit();
        errdefer r.dump();
        const running = try r.request(&postTo("/up"), false);
        try r.send(running, "one ", false);
        // A handler that has not read yet waits for nothing, and then nobody is in its way.
        try r.hungry(running);
        const body: [8000]u8 = @splat('w');
        var waiting: [4]harness.StreamId = undefined;
        var sent: [4]usize = @splat(0);
        for (&waiting) |*id| id.* = try r.request(&postTo("/up"), false);
        // All heads first: one cut short by a window the others filled would run out of its own time.
        const patience: harness.Watchdog = .start();
        for (waiting) |id| while (r.conn.find(@backingInt(id)) == null) {
            try r.within(&patience);
            _ = try r.turn();
        };
        for (0..200) |_| {
            for (waiting, &sent) |id, *n| {
                n.* += r.h.ses(.client).sendData(r.h.t(.client), id, body[n.*..], false, r.h.now) catch 0;
            }
            _ = try r.turn();
        }
        try testing.expectEqual(@as(u32, 1), p.entered.load(.monotonic));
        var rejected: u32 = 0;
        if (shut) {
            try testing.expectEqual(@as(usize, 0), try r.h.ses(.client).sendData(r.h.t(.client), running, "two", false, r.h.now));
            r.h.now += 59 * second;
            for (0..50) |_| _ = try r.turn();
            for (waiting) |id| try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
            r.h.now += 2 * second;
            for (0..50) |_| _ = try r.turn();
            // One may have no octets behind it: it holds up nobody, and waits on.
            for (waiting) |id| if (lost(r.seen(id))) |c| {
                try testing.expectEqual(code.request_rejected, c);
                rejected += 1;
            };
            try testing.expect(rejected >= 2);
        } else {
            // The one that runs is slow, and has all the room it wants.
            for (0..10) |_| {
                r.h.now += 40 * second;
                try r.send(running, ".", false);
                for (0..50) |_| _ = try r.turn();
            }
            for (waiting) |id| try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        }
        try r.send(running, "two", true);
        try r.until(&p.left, 1);
        for (waiting, sent) |id, n| if (lost(r.seen(id)) == null) try r.send(id, body[n..], true);
        try r.run();
        try testing.expectEqualStrings(if (shut) "one two" else "one ..........two", r.seen(running).body.items);
        for (waiting) |id| if (lost(r.seen(id)) == null) try testing.expectEqual(@as(usize, 8000), r.seen(id).body.items.len);
        try testing.expectEqual(5 - rejected, p.left.load(.monotonic));
        try testing.expectEqual(@as(u32, 0), p.failed.load(.monotonic));
        try r.empty();
    }
}

/// A request that works on until `p.free`, one that waits behind it with the octets of its body, and one
/// with a long head behind that: what comes of the head depends on `window`.
const Cut = struct {
    const T = StreamsTransport;
    const long = postTo("/up") ++ [_]harness.Field{.{ .name = "x-long", .value = @as([300]u8, @splat('Q'))[0..] }};
    const body: [8000]u8 = @splat('w');

    p: Probe = .{},
    r: Rig(T) = undefined,
    first: harness.StreamId = undefined,
    behind: harness.StreamId = undefined,
    sent: usize = 0,

    fn init(x: *Cut, window: u32, share: u32, unread_timeout: u64) !void {
        x.* = .{};
        var o = x.p.options();
        o.stream_request = always;
        // It takes one octet: with more the window would open again.
        o.max_unread_stream = 1;
        o.unread_timeout = unread_timeout;
        try x.r.init(.{
            .options = o,
            .client = patient,
            .config = .{ .stream_buffer = 2048, .connection_buffer = window, .send_share = share },
            .threads = true,
            .max_handlers = 1,
        });
        errdefer x.deinit();
        _ = try x.r.request(&postTo("/hold"), true);
        try x.r.until(&x.p.entered, 1);
        x.first = try x.r.request(&postTo("/up"), false);
        for (0..100) |_| {
            x.sent += try x.r.h.ses(.client).sendData(x.r.h.t(.client), x.first, body[x.sent..], false, x.r.h.now);
            _ = try x.r.turn();
        }
        try testing.expect(x.sent < body.len);
        x.behind = try x.r.request(&long, false);
        try x.turns();
    }

    fn deinit(x: *Cut) void {
        x.p.free.store(true, .release);
        x.r.deinit();
        x.p.deinit();
    }

    fn turns(x: *Cut) !void {
        for (0..100) |_| _ = try x.r.turn();
    }

    /// The server has seen the stream, and its head is not whole.
    fn inPart(x: *Cut) bool {
        return x.r.conn.find(@backingInt(x.behind)) == null and x.r.conn.session.live() == 3;
    }
};

test "a head cut in two by a window the server keeps shut does not run out of time" {
    var in_part: u32 = 0;
    // Window sizes over the head's length. Only the first few leave the head
    // cut (`in_part` below); a Debug run takes those and every sixteenth of
    // the others, optimized builds or `HTTP3_FUZZ` all of them.
    const long = testkit.longForm("HTTP3_FUZZ");
    for ([_]u32{ 0, 16 << 10 }) |share| for (0..120) |i| {
        const more: u32 = @intCast(i);
        if (!long and more >= 8 and more % 16 != 0) continue;
        var x: Cut = undefined;
        try x.init(@intCast(2048 + more), share, 60 * second);
        defer x.deinit();
        errdefer {
            std.debug.print("share {d}, window {d}\n", .{ share, 2048 + more });
            x.r.dump();
        }
        in_part += @intFromBool(x.inPart());
        for (0..5) |_| {
            x.r.h.now += 11 * second;
            try x.turns();
        }
        for ([_]harness.StreamId{ x.first, x.behind }) |id| try testing.expectEqual(@as(?u62, null), lost(x.r.seen(id)));
        // With an octet at a time the rest would take long.
        x.r.conn.gate.lock();
        x.r.conn.opts.max_unread_stream = 1000;
        x.r.conn.gate.unlock();
        x.p.free.store(true, .release);
        try x.r.send(x.first, Cut.body[x.sent..], true);
        try x.r.send(x.behind, "end", true);
        try x.r.run();
        try testing.expectEqualStrings(&Cut.body, x.r.seen(x.first).body.items);
        try testing.expectEqualStrings("end", x.r.seen(x.behind).body.items);
        try x.r.empty();
    };
    try testing.expect(in_part != 0);
}

test "half a head ends though the server keeps the window shut: a minute later than else, or with unread_timeout 0 not" {
    for ([_]u64{ 60 * second, 0 }) |limit| {
        var x: Cut = undefined;
        try x.init(16 * 1024, 0, limit);
        defer x.deinit();
        errdefer x.r.dump();
        const q = x.r.h.t(.client);
        const half = try q.openStream(.bidi);
        // HEADERS of 65 octets, and three of them.
        try testing.expectEqual(@as(usize, 6), try q.write(half, "\x01\x40\x41\x00\x00\xd1"));
        try x.turns();
        const streams = &x.r.conn.session;
        try testing.expectEqual(@as(usize, 4), streams.live());
        const start = x.r.h.now;
        // As a driver does it: awake when the server asked for it.
        while (x.r.conn.nextDeadline()) |at| {
            if (at > start + 1000 * second) break;
            try testing.expect(at > x.r.h.now);
            x.r.h.now = at;
            try x.turns();
            if (streams.live() != 4) break;
        }
        try testing.expectEqual(start + @as(u64, if (limit == 0) 1000 else 70) * second, x.r.h.now);
        try testing.expectEqual(@as(usize, if (limit == 0) 4 else 3), streams.live());
        for ([_]harness.StreamId{ x.first, x.behind }) |id| try testing.expectEqual(@as(?u62, null), lost(x.r.seen(id)));
    }
}

test "half a head has its ten seconds where the request that held back is gone and only its handler is left" {
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(StreamsTransport) = undefined;
    var o = p.options();
    o.stream_request = always;
    o.max_unread_stream = 1;
    try r.init(.{ .options = o, .client = patient, .threads = true });
    defer r.deinit();
    defer p.go.store(true, .release);
    errdefer r.dump();
    const first = try r.request(&postTo("/idle"), false);
    try r.until(&p.entered, 1);
    try r.send(first, "some octets", false);
    for (0..50) |_| _ = try r.turn();
    const q = r.h.t(.client);
    const half = try q.openStream(.bidi);
    try testing.expectEqual(@as(usize, 6), try q.write(half, "\x01\x40\x41\x00\x00\xd1"));
    for (0..50) |_| _ = try r.turn();
    try testing.expect(r.conn.find(@backingInt(first)).?.held_back);
    r.h.ses(.client).abort(q, first, code.request_cancelled);
    for (0..50) |_| _ = try r.turn();
    // The record stays for the handler, which has not returned.
    try testing.expect(r.conn.find(@backingInt(first)) != null);
    try testing.expectEqual(@as(usize, 1), r.conn.session.live());
    r.h.now += 9 * second;
    for (0..50) |_| _ = try r.turn();
    try testing.expectEqual(@as(usize, 1), r.conn.session.live());
    r.h.now += second;
    for (0..50) |_| _ = try r.turn();
    try testing.expectEqual(@as(usize, 0), r.conn.session.live());
}

test "octets for others that come in, and a handler with nothing more to read, leave the waiting ones alone" {
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(StreamsTransport) = undefined;
    var o = p.options();
    o.stream_request = always;
    o.max_unread_stream = 1000;
    try r.init(.{ .options = o, .client = patient, .threads = true, .max_handlers = 3 });
    defer r.deinit();
    defer p.go.store(true, .release);
    defer p.free.store(true, .release);
    const busy = try r.request(&postTo("/hold"), true); // works on a request that is all there
    const other = try r.request(&postTo("/hold"), false);
    const slow = try r.request(&postTo("/idle"), false);
    try r.until(&p.entered, 3);
    try r.send(other, "y", false);
    try r.send(slow, "x", false);
    const waits = try r.request(&postTo("/up"), false);
    const body: [2000]u8 = @splat('w');
    try r.send(waits, &body, false);
    const pass = struct {
        fn pass(x: *Rig(StreamsTransport), ns: u64) !void {
            x.h.now += ns;
            for (0..20) |_| _ = try x.turn();
            try x.sound();
        }
    }.pass;
    for (0..5) |_| try pass(&r, 100 * second);
    try testing.expectEqual(@as(?u62, null), lost(r.seen(waits)));
    // From here `slow` has read all there is and wants more.
    p.go.store(true, .release);
    const patience: harness.Watchdog = .start();
    while (true) {
        try r.within(&patience);
        r.conn.gate.lock();
        defer r.conn.gate.unlock();
        if (r.conn.jobs.getPtr(@backingInt(slow)).?.owed == 0) break;
        std.Thread.yield() catch {};
    }
    try pass(&r, 0);
    for (0..5) |_| {
        try pass(&r, 40 * second);
        try r.send(other, "y", false);
        try pass(&r, 0);
    }
    try testing.expectEqual(@as(?u62, null), lost(r.seen(waits)));
    // Nothing comes in any more.
    try pass(&r, 59 * second);
    try testing.expectEqual(@as(?u62, null), lost(r.seen(waits)));
    try pass(&r, 2 * second);
    try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(waits)));
    p.free.store(true, .release);
    for ([_]harness.StreamId{ slow, other }) |id| try r.send(id, "", true);
    try r.run();
    try testing.expectEqualStrings("0", r.seen(busy).body.items);
    try testing.expectEqualStrings("1", r.seen(slow).body.items);
    try testing.expectEqualStrings("6", r.seen(other).body.items);
    try r.empty();
}

/// The test transport, with a place to run something inside `reset`: the owner holds no lock there,
/// so a handler's thread may do anything at that moment.
fn Hooked(comptime T: type) type {
    return struct {
        const Self = @This();
        /// No datagrams: nothing here hooks them.
        pub const caps: transport.Caps = blk: {
            var c = T.caps;
            c.datagrams = false;
            break :blk c;
        };
        inner: *T,
        tasks: *harness.Tasks,
        fired: bool = false,

        pub fn event(s: *Self) ?transport.Event {
            return s.inner.event();
        }
        pub fn acceptStream(s: *Self, d: transport.Dir) transport.AcceptError!?transport.StreamId {
            return s.inner.acceptStream(d);
        }
        pub fn openStream(s: *Self, d: transport.Dir) transport.OpenError!transport.StreamId {
            return s.inner.openStream(d);
        }
        pub fn peek(s: *Self, id: transport.StreamId) transport.ReadError!transport.Readable {
            return s.inner.peek(id);
        }
        pub fn consume(s: *Self, id: transport.StreamId, n: usize) void {
            s.inner.consume(id, n);
        }
        pub fn write(s: *Self, id: transport.StreamId, b: []const u8) transport.WriteError!usize {
            return s.inner.write(id, b);
        }
        pub fn writeBorrowed(s: *Self, id: transport.StreamId, b: []const u8, r: transport.Release) transport.WriteError!usize {
            return s.inner.writeBorrowed(id, b, r);
        }
        pub fn finish(s: *Self, id: transport.StreamId) transport.FinishError!void {
            return s.inner.finish(id);
        }
        pub fn reset(s: *Self, id: transport.StreamId, c: u62) void {
            if (c == code.request_rejected and !s.fired) {
                s.fired = true;
                _ = s.tasks.one(); // the running handler returns now
            }
            s.inner.reset(id, c);
        }
        pub fn stopSending(s: *Self, id: transport.StreamId, c: u62) void {
            s.inner.stopSending(id, c);
        }
        pub fn sendProgress(s: *const Self, id: transport.StreamId) ?transport.SendProgress {
            return s.inner.sendProgress(id);
        }
        pub fn setPriority(s: *Self, id: transport.StreamId, p: transport.Priority) void {
            s.inner.setPriority(id, p);
        }
        pub fn close(s: *Self, c: u62, why: []const u8) void {
            s.inner.close(c, why);
        }
        pub fn alpn(s: *const Self) []const u8 {
            return s.inner.alpn();
        }
        pub fn peer(s: *const Self) ?transport.Address {
            return s.inner.peer();
        }
        pub fn earlyData(s: *const Self) bool {
            return s.inner.earlyData();
        }
        pub fn keepAlive(s: *Self, on: bool) void {
            s.inner.keepAlive(on);
        }
    };
}

test "a request rejected as not processed has started no handler, and starts none" {
    inline for (both) |T| {
        errdefer std.debug.print("{s}\n", .{@typeName(T)});
        const W = Hooked(T);
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        // The rig's own server is not used: the one below runs over the transport with the hook.
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        r.asleep = true;
        r.auto = false;
        var tasks: harness.Tasks = .{ .gpa = testing.allocator };
        defer tasks.deinit();
        var w: W = .{ .inner = r.h.t(.server), .tasks = &tasks };
        var o = p.options();
        o.stream_request = always;
        o.max_unread_stream = 1024;
        o.dispatcher = tasks.dispatcher();
        o.dispatcher.?.max_concurrent_handlers = 1;
        var c: server.ServerConnection(W) = undefined;
        try c.init(testing.allocator, o);
        defer {
            c.abandon();
            _ = tasks.work();
            c.deinit();
        }
        const go = struct {
            fn go(rig: *Rig(T), conn: *server.ServerConnection(W), q: *W) !void {
                for (0..200) |_| {
                    _ = try rig.h.turn();
                    _ = conn.drive(q, rig.h.now);
                }
            }
        }.go;
        try go(&r, &c, &w);
        const running = try r.request(&postTo("/count"), false);
        try go(&r, &c, &w);
        const waits = try r.request(&postTo("/count"), false);
        const body: [4000]u8 = @splat('b');
        var sent: usize = 0;
        while (sent < 2000) {
            sent += try r.h.ses(.client).sendData(r.h.t(.client), waits, body[sent..], false, r.h.now);
            try go(&r, &c, &w);
        }
        try testing.expectEqual(@as(u32, 0), p.entered.load(.monotonic));
        r.h.now += 61 * second;
        try go(&r, &c, &w);
        // The running one returned while the client was being told.
        try testing.expect(w.fired);
        _ = tasks.work();
        try go(&r, &c, &w);
        try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(waits)));
        try testing.expectEqualStrings("ok", r.seen(running).body.items);
        try testing.expectEqual(@as(u32, 1), p.entered.load(.monotonic));
    }
}

test "a transport that stopped receiving is asked again once its octets are taken" {
    // One message fills the buffer: a frame whose body is all the handler may have at once, and the
    // header of the next. That header alone keeps the transport from receiving, and taking it is no
    // event.
    //
    // `sleepy`: the owner is driven only when it has a reason, so a wake that is lost ends the test.
    const T = SocketModel;
    for ([_]bool{ false, true }) |sleepy| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        o.max_unread_stream = 394;
        try r.init(.{
            .options = o,
            .client = patient,
            .config = .{ .stream_buffer = 400, .message = 400, .connection_buffer = 4096, .luck = false },
            .threads = true,
        });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        try r.until(&p.entered, 1);
        const q = r.h.t(.client);
        var one: [400]u8 = @splat('f');
        one[0..3].* = "\x00\x41\x8a".*;
        one[397..].* = "\x00\x41\x2c".*;
        const rest: [300]u8 = @splat('r');
        try testing.expectEqual(@as(usize, 400), try q.write(id, &one));
        try testing.expectEqual(@as(usize, 300), try q.write(id, &rest));
        try q.finish(id);
        errdefer std.debug.print("sleepy {}: entered {d}, left {d}, {d} of 694 octets back at the client, awake {}, wakes {d}\n", .{ sleepy, p.entered.load(.acquire), p.left.load(.acquire), r.seen(id).body.items.len, r.awake, r.wakes.load(.acquire) });
        const patience: harness.Watchdog = .start();
        while (p.left.load(.acquire) == 0 or !r.seen(id).ended) {
            try r.within(&patience);
            const any = if (sleepy) try r.sleepyTurn() else try r.turn();
            if (!any) std.Thread.yield() catch {};
            if (lost(r.seen(id))) |c| {
                std.debug.print("the client was told {d}\n", .{c});
                return error.TestUnexpectedResult;
            }
        }
        try testing.expectEqual(@as(usize, 694), r.seen(id).body.items.len);
        try r.run();
        try testing.expectEqual(@as(u32, 1), p.left.load(.monotonic));
    }
}

test "a body the server collects has a minute between its octets" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        for (0..3) |_| {
            try r.send(id, "x", false);
            try r.run();
            try r.wait(59 * second);
        }
        try testing.expect(lost(r.seen(id)) == null);
        const deadline = r.conn.nextDeadline().?;
        r.h.now = deadline;
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
        try testing.expectEqual(@as(u32, 0), p.entered.load(.monotonic));
        try r.empty();
    }
}

/// Lets `ns` pass with a turn at every deadline, as an owner that sleeps until then. Ends early when `id` is gone.
pub fn ticks(r: anytype, id: transport.StreamId, ns: u64) !void {
    r.h.tick = 0;
    const end = r.h.now + ns;
    const w: harness.Watchdog = .start();
    while (true) {
        try r.within(&w);
        for (0..5) |_| _ = try r.turn();
        if (r.turn_was == .again) continue;
        if (r.h.now >= end or r.conn.find(@backingInt(id)) == null) return;
        r.h.now = @min(end, r.conn.nextDeadline() orelse end);
    }
}

/// Turns until the handler of `id` has read all there is and waits for more.
fn awaited(r: anytype, id: transport.StreamId) !void {
    const w: harness.Watchdog = .start();
    while (true) {
        try r.within(&w);
        for (0..3) |_| _ = try r.turn();
        r.conn.gate.lock();
        defer r.conn.gate.unlock();
        const o = r.conn.find(@backingInt(id)) orelse return error.Gone;
        const job = r.conn.jobs.getPtr(@backingInt(id)) orelse return error.Gone;
        if (o.awaits and job.owed == 0 and !o.more_body) return;
    }
}

/// Lets time pass, `ns` at most, until the request `id` is over whose handler waits for octets. What moves for one handler
/// wakes the others as well, and one that has not got to run since does not wait: its clock stands, and time must not
/// jump past it.
fn starved(r: anytype, id: transport.StreamId, ns: u64) !void {
    const end = r.h.now + ns;
    while (r.h.now < end) {
        const o = r.conn.find(@backingInt(id)) orelse break;
        if (o.over) break;
        try awaited(r, id);
        try ticks(r, id, second);
    }
    // The client hears of it.
    for (0..5) |_| _ = try r.turn();
}

pub const span = 16 * second;

/// Ten octets a second over sixteen seconds: 160 in a window.
pub fn rated(p: *Probe) server.Options {
    var o = p.options();
    o.limits.body_timeout = span;
    o.limits.body_rate = 10;
    return o;
}

test "body_rate: a body has to bring that much in every window, collected or read as it comes" {
    const body: [160]u8 = @splat('b');
    inline for (both) |T| for ([_]bool{ false, true }) |streamed| for ([_]usize{ 159, 160 }) |octets| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        if (streamed) o.stream_request = always;
        try r.init(.{ .options = o, .threads = true, .client = patient });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        for (0..5) |_| _ = try r.turn();
        if (streamed) try awaited(&r, id);
        // Twice enough, the first time as one piece and the second in two; then as many as the case says. The edge is
        // tried with a collected body only. Where a handler on its own thread reads, a look may find it not yet waiting
        // and the window ends a sixteenth later, with other pieces in it: there each piece is a whole window's worth, or
        // a quarter of one.
        const piece: usize = if (octets == 160) 160 else 40;
        for ([_][2]usize{ .{ 160, 0 }, .{ 1, 159 }, .{ 1, octets - 1 } }) |parts| {
            for (parts) |exact| {
                const n = if (streamed) piece else exact;
                if (streamed and lost(r.seen(id)) != null) break;
                try r.send(id, body[0..n], false);
                if (streamed) try awaited(&r, id);
                try ticks(&r, id, span / 2);
                try r.sound();
            }
        }
        if (octets == 160) {
            try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
            // One that brings nothing from here is late a window later, not before.
            if (!streamed) {
                try ticks(&r, id, span - second);
                try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
                try ticks(&r, id, second);
            }
        }
        // A window that the handler's thread made longer ends later, and time that jumps past a handler that is not
        // waiting yet ends none: a second at a time from here, the handler waiting at the start of each.
        if (streamed) for (0..4 * span / second) |_| {
            const out = r.conn.find(@backingInt(id)) orelse break;
            if (out.over) break;
            try awaited(&r, id);
            try ticks(&r, id, second);
        };
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
        try testing.expectEqual(@as(u32, @intFromBool(streamed)), p.failed.load(.acquire));
        // The connection lives.
        const next = try r.request(&get, true);
        try r.run();
        try testing.expectEqualStrings("ok", r.seen(next).body.items);
        try r.empty();
    };
}

test "body_rate: the octets of a DATA frame that never gets whole count" {
    inline for (both) |T| for ([_]usize{ 159, 160 }) |octets| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = rated(&p), .client = patient });
        defer r.deinit();
        r.h.tick = 0;
        const id = try r.request(&postTo("/up"), false);
        try r.run();
        // DATA, 16383 octets.
        var bytes: [163]u8 = @splat('b');
        bytes[0..3].* = .{ 0x00, 0x7f, 0xff };
        try testing.expectEqual(octets + 3, try r.h.t(.client).write(id, bytes[0 .. octets + 3]));
        try ticks(&r, id, span - 1);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        try ticks(&r, id, second);
        try testing.expectEqual(@as(?u62, if (octets == 160) null else code.request_cancelled), lost(r.seen(id)));
    };
}

test "body_rate: no clock while the handler does something else, nor while octets are held back here" {
    inline for (both) |T| for ([_]bool{ false, true }) |holds| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        o.stream_request = always;
        o.unread_timeout = 0;
        o.max_unread_stream = 8000;
        try r.init(.{ .options = o, .threads = true, .client = patient });
        defer r.deinit();
        defer p.go.store(true, .release);
        defer p.free.store(true, .release);
        const id = try r.request(&postTo("/idle"), false);
        try r.until(&p.entered, 1);
        const other = if (holds) try r.request(&postTo("/hold"), false) else null;
        const body: [9000]u8 = @splat('b');
        if (other) |x| {
            try r.until(&p.entered, 2);
            try r.send(x, &body, false);
            // Now this one waits, and the other's octets are in the way, once enough of them are here.
            const w: harness.Watchdog = .start();
            while (!r.conn.find(@backingInt(x)).?.held_back) {
                try r.within(&w);
                _ = try r.turn();
            }
            p.go.store(true, .release);
            try awaited(&r, id);
        }
        try ticks(&r, id, 10 * span);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        try r.sound();
        // Its handler alone takes no turn of the owner.
        if (!holds) try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        if (other) |x| {
            p.free.store(true, .release);
            // It wants more than it will get, so it is late as well.
            try awaited(&r, x);
        } else p.go.store(true, .release);
        try awaited(&r, id);
        const from = r.h.now;
        try starved(&r, id, 3 * span);
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
        // With the other in its way it had a look in every sixteenth, none of which counted. Each time the handler is slow
        // to wait again costs one more.
        try testing.expect(r.h.now - from >= span and r.h.now - from <= span + span / 2);
        if (other) |x| try starved(&r, x, 3 * span);
        try r.run();
        try r.empty();
    };
}

test "without body_rate a body that a handler reads may take for ever, an octet at a time or none" {
    inline for (both) |T| for ([_]session.Limits{ .{}, .{ .body_timeout = 0, .body_rate = 1000 } }) |limits| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.limits = limits;
        o.stream_request = always;
        try r.init(.{ .options = o, .threads = true, .client = patient });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        try r.until(&p.entered, 1);
        for (0..10) |_| {
            r.h.now += 600 * second;
            for (0..5) |_| _ = try r.turn();
            try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        }
        try r.send(id, "x", true);
        try r.run();
        try testing.expectEqualStrings("x", r.seen(id).body.items);
        try r.empty();
    };
}

test "body_limits: a route without a clock keeps a collected body that stands still, and the route beside it is ended as ever" {
    inline for (both) |T| {
        var p: Probe = .{ .own = .{ .timeout = 0 } };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.body_limits = Probe.ownLimits;
        try r.init(.{ .options = o, .client = patient });
        defer r.deinit();
        const own = try r.request(&postTo("/own"), false);
        const up = try r.request(&postTo("/up"), false);
        try r.send(own, "x", false);
        try r.send(up, "x", false);
        try ticks(&r, up, 61 * second);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(up)));
        try testing.expectEqual(@as(?u62, null), lost(r.seen(own)));
        // Nothing has a clock any more, an hour and more.
        for (0..10) |_| {
            r.h.now += 600 * second;
            for (0..5) |_| _ = try r.turn();
            try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        }
        try r.send(own, "y", true);
        try r.run();
        try testing.expectEqualStrings("xy", r.seen(own).body.items);
        // Once for each request, whatever came of it.
        try testing.expectEqual(@as(u32, 2), p.asked);
        try r.empty();
    }
}

test "body_limits: a route without a clock on a connection with body_rate: its handler may wait for an hour, the other's not" {
    inline for (both) |T| {
        var p: Probe = .{ .own = .{ .timeout = 0 } };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        o.stream_request = always;
        o.body_limits = Probe.ownLimits;
        try r.init(.{ .options = o, .threads = true, .client = patient, .max_handlers = 2 });
        defer r.deinit();
        const own = try r.request(&postTo("/own"), false);
        const up = try r.request(&postTo("/up"), false);
        try awaited(&r, own);
        try awaited(&r, up);
        try starved(&r, up, 4 * span);
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(up)));
        try testing.expectEqual(@as(?u62, null), lost(r.seen(own)));
        for (0..10) |_| {
            r.h.now += 600 * second;
            for (0..5) |_| _ = try r.turn();
            try testing.expectEqual(@as(?u62, null), lost(r.seen(own)));
        }
        try r.send(own, "x", true);
        try r.run();
        try testing.expectEqualStrings("x", r.seen(own).body.items);
        try r.empty();
    }
}

test "body_limits: a route with a rate of its own on a connection without one is held to it, and the route beside it is not" {
    const body: [160]u8 = @splat('b');
    inline for (both) |T| {
        var p: Probe = .{ .own = .{ .timeout = span, .rate = 10 } };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        o.body_limits = Probe.ownLimits;
        try r.init(.{ .options = o, .threads = true, .client = patient, .max_handlers = 2 });
        defer r.deinit();
        const own = try r.request(&postTo("/own"), false);
        const up = try r.request(&postTo("/up"), false);
        try awaited(&r, own);
        try awaited(&r, up);
        // A window's worth in every half of one: never late.
        for (0..8) |_| {
            try r.send(own, &body, false);
            try awaited(&r, own);
            try ticks(&r, own, span / 2);
        }
        try testing.expectEqual(@as(?u62, null), lost(r.seen(own)));
        // Then a quarter of it and nothing more.
        try r.send(own, body[0..40], false);
        try starved(&r, own, 4 * span);
        // Until its handler has returned.
        try r.until(&p.left, 1);
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(own)));
        try testing.expectEqual(@as(u32, 1), p.failed.load(.acquire));
        // The other one's handler has waited all the time for a body that brought nothing, and without a rate that is
        // the dispatcher's to bound, not this clock's.
        try testing.expectEqual(@as(?u62, null), lost(r.seen(up)));
        try r.send(up, "x", true);
        try r.run();
        try testing.expectEqualStrings("x", r.seen(up).body.items);
        try r.empty();
    }
}

test "body_limits: a route with a longer timeout of its own: a collected body may stand for that long, and no longer" {
    inline for (both) |T| {
        var p: Probe = .{ .own = .{ .timeout = 600 * second } };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.body_limits = Probe.ownLimits;
        try r.init(.{ .options = o, .client = patient });
        defer r.deinit();
        r.h.tick = 0;
        const own = try r.request(&postTo("/own"), false);
        const up = try r.request(&postTo("/up"), false);
        try r.send(own, "x", false);
        try r.send(up, "x", false);
        try r.run();
        try ticks(&r, up, 61 * second);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(up)));
        try ticks(&r, own, 538 * second);
        try r.run();
        try testing.expectEqual(@as(?u62, null), lost(r.seen(own)));
        try ticks(&r, own, 2 * second);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(own)));
        try testing.expectEqual(@as(u32, 0), p.entered.load(.monotonic));
        try r.empty();
    }
}

test "body_limits: max_bytes of a route, below the connection's, above it and none, for a body collected or read as it comes" {
    const Case = struct { conn: ?u64, own: u64, octets: usize, fits: bool };
    const cases = [_]Case{
        .{ .conn = 1 << 20, .own = 8, .octets = 8, .fits = true },
        .{ .conn = 1 << 20, .own = 8, .octets = 9, .fits = false },
        .{ .conn = 1000, .own = 2000, .octets = 2000, .fits = true },
        .{ .conn = 1000, .own = 2000, .octets = 2001, .fits = false },
        .{ .conn = 1000, .own = std.math.maxInt(u64), .octets = 5000, .fits = true },
        .{ .conn = null, .own = 8, .octets = 9, .fits = false },
    };
    const body: [5000]u8 = @splat('b');
    inline for (both) |T| for ([_]bool{ false, true }) |streamed| for (cases) |case| {
        var p: Probe = .{ .own = .{ .max_bytes = case.own } };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.max_body_bytes = case.conn;
        o.body_limits = Probe.ownLimits;
        if (streamed) o.stream_request = always;
        try r.init(.{ .options = o, .threads = streamed });
        defer r.deinit();
        const own = try r.request(&postTo("/own"), false);
        try r.send(own, body[0..case.octets], true);
        try r.run();
        if (case.fits) {
            try testing.expectEqualStrings(body[0..case.octets], r.seen(own).body.items);
        } else {
            try testing.expect(std.mem.startsWith(u8, r.seen(own).fields.items, ":status: 413\n"));
        }
        // The route beside it has the connection's limit: one octet over it is refused, where there is one.
        const most: usize = @intCast(case.conn orelse 3000);
        const up = try r.request(&postTo("/up"), false);
        try r.send(up, body[0..@min(body.len, most + 1)], true);
        try r.run();
        if (case.conn == null or most + 1 > body.len) {
            try testing.expectEqualStrings(body[0..@min(body.len, most + 1)], r.seen(up).body.items);
        } else {
            try testing.expect(std.mem.startsWith(u8, r.seen(up).fields.items, ":status: 413\n"));
        }
    };
}

test "body_limits: a collected body of a route with a rate of its own, on a connection without one, has its looks from the head on" {
    inline for (both) |T| {
        var p: Probe = .{ .own = .{ .timeout = span, .rate = 10 } };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.body_limits = Probe.ownLimits;
        try r.init(.{ .options = o, .client = patient });
        defer r.deinit();
        r.h.tick = 0;
        const own = try r.request(&postTo("/own"), false);
        try r.run();
        // No handler waits for it, so nothing but the window that began with its head brings the owner back.
        try ticks(&r, own, span - second);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(own)));
        try ticks(&r, own, 2 * second);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(own)));
        try testing.expectEqual(@as(u32, 0), p.entered.load(.monotonic));
        try r.empty();
    }
}

test "body_limits: a collected body of a route without a rate stands for many windows beside one that keeps the rate" {
    const body: [160]u8 = @splat('b');
    inline for (both) |T| {
        var p: Probe = .{ .own = .{ .rate = 0 } };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        o.body_limits = Probe.ownLimits;
        try r.init(.{ .options = o, .client = patient });
        defer r.deinit();
        r.h.tick = 0;
        const own = try r.request(&postTo("/own"), false);
        const up = try r.request(&postTo("/up"), false);
        try r.run();
        // Twenty windows, and sixteen looks in each at the one that has a rate.
        for (0..40) |_| {
            try r.send(own, "x", false);
            try r.send(up, &body, false);
            try ticks(&r, up, span / 2);
        }
        try testing.expectEqual(@as(?u62, null), lost(r.seen(own)));
        try testing.expectEqual(@as(?u62, null), lost(r.seen(up)));
        try r.send(own, "y", true);
        try r.send(up, "", true);
        try r.run();
        try testing.expectEqual(@as(usize, 41), r.seen(own).body.items.len);
        try testing.expectEqual(@as(usize, 40 * body.len), r.seen(up).body.items.len);
        try r.empty();
    }
}

// What a body brings is good, for a request that waits behind it, for the time the larger of two rates says: the
// connection's and the one of the request it is of.
test "body_limits: an octet now and then keeps a request that waits only where neither the route nor the connection has a rate" {
    const T = StreamsTransport;
    const Case = struct { limits: session.Limits, own: http.mux.BodyLimits, keeps: bool, ends: bool };
    const cases = [_]Case{
        // The connection's rate holds for a route that has none.
        .{ .limits = .{ .body_timeout = span, .body_rate = 10 }, .own = .{ .rate = 0 }, .keeps = false, .ends = false },
        // The route's holds on a connection that has none.
        .{ .limits = .{}, .own = .{ .timeout = span, .rate = 10 }, .keeps = false, .ends = true },
        // A rate without a clock is none.
        .{ .limits = .{ .body_timeout = 0, .body_rate = 1000 }, .own = .{}, .keeps = true, .ends = false },
    };
    for (cases) |case| {
        var p: Probe = .{ .own = case.own };
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.limits = case.limits;
        o.stream_request = always;
        o.max_unread_stream = 1000;
        o.body_limits = Probe.ownLimits;
        try r.init(.{ .options = o, .threads = true, .client = patient, .max_handlers = 1 });
        defer r.deinit();
        const drips = try r.request(&postTo("/own"), false);
        try awaited(&r, drips);
        // No handler is left for this one, and it has more than there is a place for.
        const waits = try r.request(&postTo("/up"), false);
        const body: [2000]u8 = @splat('b');
        try r.send(waits, &body, false);
        // Ten minutes, an octet every eight seconds, and `unread_timeout` is one minute.
        for (0..75) |_| {
            try r.send(drips, "x", false);
            try awaited(&r, drips);
            try ticks(&r, drips, span / 2);
            if (lost(r.seen(drips)) != null or lost(r.seen(waits)) != null) break;
        }
        if (case.ends) try starved(&r, drips, 6 * span);
        try testing.expectEqual(@as(?u62, if (case.keeps) null else code.request_rejected), lost(r.seen(waits)));
        try testing.expectEqual(@as(?u62, if (case.ends) code.request_cancelled else null), lost(r.seen(drips)));
    }
}

test "body_rate: trailers begin a window anew, and the end may come a window behind them" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = rated(&p), .client = patient });
        defer r.deinit();
        r.h.tick = 0;
        const id = try r.request(&postTo("/up"), false);
        try r.run();
        try ticks(&r, id, span - second);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        // HEADERS, 6 octets: no dynamic table, one literal field "x: y".
        try testing.expectEqual(@as(usize, 8), try r.h.t(.client).write(id, "\x01\x06\x00\x00\x21x\x01y"));
        try r.run();
        try ticks(&r, id, span - second);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        try ticks(&r, id, 2 * second);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
        try r.empty();
    }
}

test "body_rate: a request that waits for a handler does not stop the clock of those that keep it waiting" {
    inline for (both) |T| {
        if (!T.caps.per_stream_backpressure) continue;
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        o.stream_request = always;
        o.max_unread_stream = 1000;
        try r.init(.{ .options = o, .threads = true, .client = patient, .max_handlers = 2 });
        defer r.deinit();
        const drips = try r.request(&postTo("/up"), false);
        const silent = try r.request(&postTo("/up"), false);
        try awaited(&r, drips);
        try awaited(&r, silent);
        // No handler is left for this one, and it has more than there is a place for.
        const waits = try r.request(&postTo("/up"), false);
        const body: [2000]u8 = @splat('b');
        try r.send(waits, &body, false);
        // Ten minutes, an octet every eight seconds: an eightieth of the rate, and `unread_timeout` is one minute.
        for (0..75) |_| {
            try r.send(drips, "x", false);
            try awaited(&r, drips);
            try ticks(&r, drips, span / 2);
            if (lost(r.seen(silent)) != null or lost(r.seen(drips)) != null) break;
        }
        try starved(&r, silent, 2 * span);
        // First the one that waits is turned away, for those octets are not enough for all that hold it up.
        try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(waits)));
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(silent)));
    }
}

// The look comes right after the octets were handed out, before a handler took them: no handler seems to wait then, and
// the clock of the request that does wait must not begin anew for it.
test "body_rate: an octet now and then for every handler that waits keeps none of them" {
    const T = StreamsTransport;
    for ([_]u32{ 2, 1 }) |handlers| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        o.stream_request = always;
        o.max_unread_stream = 1000;
        try r.init(.{ .options = o, .threads = true, .client = patient, .max_handlers = handlers });
        defer r.deinit();
        var drips: [2]transport.StreamId = undefined;
        for (drips[0..handlers]) |*id| {
            id.* = try r.request(&postTo("/up"), false);
            try awaited(&r, id.*);
        }
        // No handler is left for this one, and it has more than there is a place for.
        const waits = try r.request(&postTo("/up"), false);
        const body: [2000]u8 = @splat('b');
        try r.send(waits, &body, false);
        // Ten minutes, an octet for each every eight seconds, all in one turn.
        for (0..75) |_| {
            for (drips[0..handlers]) |id| try r.send(id, "x", false);
            for (drips[0..handlers]) |id| try awaited(&r, id);
            try ticks(&r, drips[0], span / 2);
            if (lost(r.seen(drips[0])) != null) break;
        }
        try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(waits)));
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(drips[0])));
    }
}

// An excuse that each octet renews would let the slow body live for as long as the good one keeps the waiting request
// fed, and with it hold its handler.
test "body_rate: one body at the rate does not keep another that dribbles beside a request that waits" {
    const T = StreamsTransport;
    for ([_]bool{ false, true }) |with_waiting| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        o.stream_request = always;
        o.max_unread_stream = 1000;
        try r.init(.{ .options = o, .threads = true, .client = patient, .max_handlers = 2 });
        defer r.deinit();
        const good = try r.request(&postTo("/up"), false);
        const drips = try r.request(&postTo("/up"), false);
        try awaited(&r, good);
        try awaited(&r, drips);
        const body: [2000]u8 = @splat('b');
        if (with_waiting) try r.send(try r.request(&postTo("/up"), false), &body, false);
        for (0..75) |_| {
            try r.send(good, body[0..100], false);
            try r.send(drips, "x", false);
            try awaited(&r, good);
            try awaited(&r, drips);
            try ticks(&r, drips, span / 2);
            if (lost(r.seen(drips)) != null) break;
        }
        try testing.expectEqual(@as(?u62, null), lost(r.seen(good)));
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(drips)));
    }
}

fn onlyHeld(_: ?*anyopaque, preview: http.mux.RequestPreview) bool {
    return std.mem.eql(u8, preview.path(), "/hold");
}

// A collected body has no handler and so no deadline of one: only this clock ends it.
test "body_rate: a collected body that dribbles ends beside a handler that is busy with a full one" {
    const T = StreamsTransport;
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(T) = undefined;
    var o = rated(&p);
    o.stream_request = onlyHeld;
    o.max_unread_stream = 1000;
    try r.init(.{ .options = o, .threads = true, .client = patient, .max_handlers = 2 });
    defer r.deinit();
    defer p.free.store(true, .release);
    const busy = try r.request(&postTo("/hold"), false);
    try r.until(&p.entered, 1);
    const body: [2000]u8 = @splat('b');
    try r.send(busy, &body, false);
    const drips = try r.request(&postTo("/up"), false);
    for (0..75) |_| {
        try r.send(drips, "x", false);
        try ticks(&r, drips, span / 2);
        if (lost(r.seen(drips)) != null) break;
    }
    try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(drips)));
}

// The window that does not count now may be the one that is nearly over, and whether the answer had its turn since only
// a look says.
test "write_rate: the next look comes soon enough for the other window too, and not over and over" {
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(StreamsTransport) = undefined;
    var o = p.options();
    o.write_rate = 10;
    o.write_timeout = span;
    try r.init(.{ .options = o, .client = patient, .config = tight(StreamsTransport) });
    defer r.deinit();
    r.h.tick = 0;
    r.h.end(.client).read = false;
    const id = try r.request(&to("/60000"), true);
    try r.run();
    const out = r.conn.find(@backingInt(id)).?;
    // Then it has no look for silence, which would come first.
    r.conn.phase = .closing;
    const now = r.h.now;
    var w = out.watch.?;
    w.at = now;
    w.seen.waits = false;
    w.own.time = 0;
    // The other has three seconds left.
    w.all.time = span - 3 * second;
    out.watch = w;
    for (0..3) |_| _ = try r.turn();
    try testing.expect(!out.watch.?.seen.waits);
    try testing.expectEqual(@as(?u64, now + 3 * second), r.conn.nextDeadline());
    // Next to nothing left of it: a sixteenth.
    out.watch.?.all.time = span - 1;
    for (0..3) |_| _ = try r.turn();
    try testing.expectEqual(@as(?u64, now + span / 16), r.conn.nextDeadline());
}

/// Has the handler of `id` begin to wait while the owner is at work: `on_error` is called in the middle of a turn.
fn Rouse(comptime T: type) type {
    return struct {
        conn: *server.ServerConnection(T),
        id: transport.StreamId,
        told: bool = false,

        fn onError(ctx: ?*anyopaque, _: http.Server.ErrorKind, _: ?anyerror, _: u16, _: ?std.Io.net.IpAddress) void {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            s.conn.gate.lock();
            defer s.conn.gate.unlock();
            s.conn.awaitsBody(@backingInt(s.id), true);
            s.told = true;
        }
    };
}

// The turn then takes what `awaitsBody` marked, after it had looked at the bodies: the owner must not sleep on that, or
// the body has no clock.
test "body_rate: a handler that begins to wait in the middle of a turn has its clock" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var rouse: Rouse(T) = .{ .conn = &r.conn, .id = undefined };
        var o = rated(&p);
        o.stream_request = always;
        o.on_error = Rouse(T).onError;
        o.on_error_ctx = &rouse;
        try r.init(.{ .options = o, .client = patient });
        defer r.deinit();
        // The handler is begun by hand below, never run.
        r.auto = false;
        r.h.tick = 0;
        rouse.id = try r.request(&postTo("/up"), false);
        try r.run();
        const out = r.conn.find(@backingInt(rouse.id)).?;
        // A look finds nobody waiting: the clock stops.
        r.h.now += span / 16;
        try r.run();
        try testing.expectEqual(@as(?u64, null), out.look_at);
        // Refused with 431, which `on_error` is told. The client would not send it, knowing the limit.
        r.h.ses(.client).peer.?.max_field_section_size = std.math.maxInt(u62);
        const long: [20_000]u8 = @splat('a');
        _ = try r.request(&(get ++ .{field("x", &long)}), true);
        const w: harness.Watchdog = .start();
        while (!rouse.told) {
            try r.within(&w);
            _ = try r.h.turn();
            _ = r.drive();
        }
        try r.sound();
        for (0..3) |_| _ = try r.turn();
        try testing.expect(out.look_at != null);
    }
}

test "a tunnel is no body: neither `body_rate` nor `max_body_bytes` holds for it, by `:protocol` or by CONNECT alone" {
    const extended = [_]harness.Field{
        field(":method", "CONNECT"),    field(":protocol", "websocket"), field(":scheme", "https"),
        field(":authority", "example"), field(":path", "/ws"),
    };
    const plain = [_]harness.Field{ field(":method", "CONNECT"), field(":authority", "example:443") };
    const Echo = struct {
        fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
            if (req.connect_protocol == null) {
                try rw.commitHead();
                _ = req.reader().streamRemaining(rw.writer()) catch {};
                return;
            }
            try rw.upgrade("websocket");
            const up = req.upgraded(rw).?;
            _ = up.reader.streamRemaining(up.writer) catch {};
        }
    };
    const octets: [5000]u8 = @splat('t');
    inline for (both) |T| for ([_][]const harness.Field{ &extended, &plain }) |head| {
        errdefer std.debug.print("{d} fields\n", .{head.len});
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = rated(&p);
        o.handler = Echo.handler;
        o.websocket = true;
        o.allow_connect = true;
        o.max_body_bytes = 1000;
        try r.init(.{ .options = o, .threads = true, .client = patient });
        defer r.deinit();
        try r.run();
        const id = try r.request(head, false);
        const w: harness.Watchdog = .start();
        while (r.seen(id).heads == 0) {
            try r.within(&w);
            _ = try r.turn();
        }
        try ticks(&r, id, 10 * span);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        try r.send(id, &octets, true);
        try r.run();
        try testing.expectEqualStrings(&octets, r.seen(id).body.items);
        try testing.expect(r.seen(id).ended);
        try r.empty();
    };
}

/// Reads for the client until more of the response is taken. It asks for more in pieces of its own choice.
pub fn takes(r: anytype, id: transport.StreamId) !void {
    const before = takenOf(r, id);
    const w: harness.Watchdog = .start();
    while (takenOf(r, id) == before) {
        try r.within(&w);
        var one: [1]u8 = undefined;
        _ = r.h.ses(.client).readBody(r.h.t(.client), id, &one, r.h.now) catch 0;
        _ = try r.turn();
    }
}

fn takenOf(r: anytype, id: transport.StreamId) u64 {
    if (comptime @TypeOf(r.h.t(.server).*).caps.send_progress) return r.h.t(.server).sendProgress(id).?.acked;
    return r.conn.find(@backingInt(id)).?.went;
}

test "write_rate: a response is late when the client took less than the rate and less than there was" {
    inline for (both) |T| for ([_]enum { enough, short, slow }{ .enough, .short, .slow }) |case| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.write_timeout = second;
        // More than there is, or less.
        o.write_rate = if (case == .slow) 10 else 1_000_000;
        try r.init(.{ .options = o, .config = tight(T), .client = patient });
        defer r.deinit();
        r.h.tick = 0;
        r.h.end(.client).read = false;
        const id = try r.request(&to("/events"), true);
        try r.run();
        const d = p.streams.?;
        const x: [40_000]u8 = @splat('x');
        // Until the client has to do something.
        const out = r.conn.find(@backingInt(id)).?;
        while (out.watch == null) {
            try d.push(@backingInt(id), x[0..500]);
            try d.flush();
            try r.run();
        }
        const start = r.h.now;
        const need = out.watch.?.own.need;
        if (case == .slow) try testing.expectEqual(@as(u64, 10), need) else try testing.expect(need > 10 and need <= 510);
        // More that waits behind does not count.
        r.h.now += second / 2;
        try d.push(@backingInt(id), &x);
        try d.flush();
        try r.run();
        try testing.expectEqual(need, out.watch.?.own.need);
        try testing.expectEqual(orLook(&r.conn, start + second), r.conn.nextDeadline().?);
        try takes(&r, id);
        const taken = out.watch.?.own.got;
        if (case == .slow) try testing.expect(taken > 10);
        // At the bound, or an octet short of it.
        if (case == .enough) out.watch.?.own.need = taken;
        if (case == .short) out.watch.?.own.need = taken + 1;
        r.h.now = start + second - 1;
        try r.run();
        try testing.expect(!out.over);
        r.h.now += 1;
        try r.run();
        try testing.expectEqual(@as(usize, @intFromBool(case == .short)), p.gone.items.len);
        if (case != .short) {
            // The next window begins, with what there is now.
            const w = out.watch.?;
            try testing.expectEqual(@as(u64, 0), w.own.time);
            try testing.expectEqual(@as(u64, 0), w.own.got);
            if (case == .slow) try testing.expectEqual(@as(u64, 10), w.own.need) else try testing.expect(w.own.need > 30_000);
            r.h.now += second;
            try r.run();
            try testing.expectEqual(@as(usize, 1), p.gone.items.len);
        }
        r.h.end(.client).read = true;
        r.h.end(.client).slow = 1 << 20;
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(r.seen(id)));
        try r.empty();
    };
}

test "write_rate: credit an octet at a time does not pass for waiting for a turn, beside an answer that is read" {
    const T = StreamsTransport;
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(T) = undefined;
    var o = p.options();
    o.write_timeout = span;
    o.write_rate = 100;
    try r.init(.{ .options = o, .config = .{ .stream_buffer = 16 * 1024, .connection_buffer = 64 * 1024, .limits_at_handshake = true }, .client = patient });
    defer r.deinit();
    // The client has room for more than it says at first, so that credit can come as the test likes.
    r.h.pair.params.initial_max_stream_data_bidi_local = 2048;
    r.h.pair.completeHandshake();
    r.h.tick = 0;
    r.h.end(.client).read = false;
    try r.run();
    const read = try r.request(&to("/60000"), true);
    const held = try r.request(&to("/60000"), true);
    try r.run();
    const out = r.conn.find(@backingInt(held)).?;
    const streams = &r.h.t(.server).streams;
    var buf: [600]u8 = undefined;
    for (1..3 * span / second) |i| {
        r.h.now += second;
        _ = try r.h.serve(.client);
        _ = try r.h.ses(.client).readBody(r.h.t(.client), read, &buf, r.h.now);
        // One more octet in front of every look: there is always one that could go.
        try testing.expectEqual(null, try streams.onFrame(.{ .max_stream_data = .{ .id = read, .max = @intCast(2048 + i * buf.len) } }, 0x11));
        try testing.expectEqual(null, try streams.onFrame(.{ .max_stream_data = .{ .id = held, .max = @intCast(2048 + i) } }, 0x11));
        try testing.expect(streams.sendProgress(held).?.waits);
        _ = r.drive();
        if (out.over) {
            try testing.expect(i <= 2 * span / second + 1);
            break;
        }
        while (r.h.pair.step()) {}
        try testing.expect(!streams.sendProgress(held).?.waits);
    } else return error.NotEnded;
    try testing.expect(!r.conn.find(@backingInt(read)).?.over);
}

test "write_rate: who takes all it is sent is never late, however little; without a rate one octet is enough" {
    inline for (both) |T| for ([_]u32{ 0, 1_000_000 }) |rate| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.write_timeout = span;
        o.write_rate = rate;
        try r.init(.{ .options = o, .config = tight(T), .client = patient });
        defer r.deinit();
        r.h.tick = 0;
        const id = try r.request(&to("/events"), true);
        try r.run();
        const d = p.streams.?;
        for (0..100) |_| {
            try d.push(@backingInt(id), "a tick of the clock");
            try d.flush();
            try r.wait(second);
        }
        const out = r.conn.find(@backingInt(id)).?;
        try testing.expect(out.watch == null);
        try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        if (rate == 0) {
            r.h.end(.client).read = false;
            // More than the transport and the client's buffer hold, also after the five octets below.
            const x: [40_000]u8 = @splat('x');
            try d.push(@backingInt(id), &x);
            try d.flush();
            try r.run();
            for (0..5) |_| {
                r.h.now = r.conn.nextDeadline().? - 1;
                try takes(&r, id);
            }
            r.h.end(.client).read = true;
            r.h.end(.client).slow = 1 << 20;
        }
        try testing.expectEqual(@as(usize, 0), p.gone.items.len);
        d.close(@backingInt(id));
        try r.run();
        try testing.expect(r.seen(id).ended);
        try r.empty();
    };
}

test "trailers are octets too: the end may come a minute behind them" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .client = patient });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        try r.send(id, "x", false);
        try r.run();
        try r.wait(59 * second);
        const q = r.h.t(.client);
        // HEADERS, 6 octets: no dynamic table, one literal field "x: y".
        try testing.expectEqual(@as(usize, 8), try q.write(id, "\x01\x06\x00\x00\x21x\x01y"));
        try r.run();
        try r.wait(59 * second);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        try q.finish(id);
        try r.run();
        try testing.expectEqualStrings("x", r.seen(id).body.items);
        try testing.expectEqual(@as(u32, 1), p.left.load(.monotonic));
    }
}

test "a connection that goes away under a response left open says that it is gone" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        {
            var r: Rig(T) = undefined;
            try r.init(.{ .options = p.options() });
            defer r.deinit();
            _ = try r.request(&to("/events"), true);
            try r.run();
            try testing.expectEqual(@as(usize, 1), p.opened.items.len);
            try testing.expectEqual(@as(usize, 0), p.gone.items.len);
        }
        try testing.expectEqualSlices(u62, p.opened.items, p.gone.items);
    }
}

test "a tunnel nobody uses for an hour stays" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        try r.init(.{ .options = o, .threads = true });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        try r.until(&p.entered, 1);
        for (0..60) |_| {
            r.h.now += 60 * second;
            for (0..5) |_| _ = try r.turn();
        }
        try testing.expectEqual(@as(u32, 0), p.left.load(.acquire));
        try r.send(id, "late", true);
        try r.run();
        try testing.expectEqualStrings("late", r.seen(id).body.items);
        try r.empty();
    }
}

test "a body over the cap: 413, and the rest is not wanted" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.max_body_bytes = 1000;
        try r.init(.{ .options = o });
        defer r.deinit();
        const id = try r.request(&postTo("/up"), false);
        const body: [1001]u8 = @splat('b');
        try r.send(id, &body, false);
        try r.run();
        try testing.expect(std.mem.startsWith(u8, r.seen(id).fields.items, ":status: 413\n"));
        try testing.expect(r.seen(id).ended);
        try testing.expectEqual(@as(?u62, code.no_error), r.seen(id).stopped);
        try testing.expect(r.h.end(.client).closed == null);
        try r.empty();
    }
}

test "a whole request may wait for a handler as long as it takes" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        _ = try r.request(&get, true);
        const id = try r.request(&postTo("/up"), false);
        try r.send(id, "all of it", true);
        for (0..5) |_| try r.wait(100 * second);
        try testing.expectEqual(@as(?u62, null), lost(r.seen(id)));
        r.auto = true;
        try r.run();
        try testing.expectEqualStrings("all of it", r.seen(id).body.items);
        try r.empty();
    }
}

test "what is told of the connection: its states, once new and once closed, and its peer" {
    const Told = struct {
        states: [32]http.Server.ConnState = undefined,
        n: usize = 0,
        peer: ?std.Io.net.IpAddress = null,

        fn on(ctx: ?*anyopaque, peer: ?std.Io.net.IpAddress, state: http.Server.ConnState) void {
            const t: *@This() = @ptrCast(@alignCast(ctx));
            t.states[t.n] = state;
            t.n += 1;
            t.peer = peer;
        }
    };
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var told: Told = .{};
        var o = p.options();
        o.on_conn_state = Told.on;
        o.on_conn_state_ctx = &told;
        {
            var r: Rig(T) = undefined;
            try r.init(.{ .options = o });
            defer r.deinit();
            for (0..2) |_| {
                _ = try r.request(&get, true);
                try r.run();
            }
            try testing.expectEqualDeep(r.h.t(.server).peer(), told.peer);
            try testing.expect(told.peer != null);
        }
        const states = told.states[0..told.n];
        try testing.expectEqualSlices(http.Server.ConnState, &.{ .new, .active, .idle, .active, .idle, .closed }, states);
    }
}

test "early data is marked" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .config = .{ .early_data = .accepted } });
        defer r.deinit();
        _ = try r.request(&get, true);
        try r.run();
        try testing.expect(p.early);
        r.h.pair.completeHandshake();
        try r.run();
        _ = try r.request(&get, true);
        try r.run();
        try testing.expect(!p.early);
        try testing.expectEqual(@as(u32, 2), p.entered.load(.monotonic));
        try r.empty();
    }
}

test "early data with a method that is not safe gets 425, and no handler sees it" {
    const Case = struct { method: []const u8, safe: bool };
    const cases = [_]Case{
        .{ .method = "GET", .safe = true },     .{ .method = "HEAD", .safe = true },   .{ .method = "OPTIONS", .safe = true },
        .{ .method = "TRACE", .safe = true },   .{ .method = "QUERY", .safe = true },  .{ .method = "POST", .safe = false },
        .{ .method = "DELETE", .safe = false }, .{ .method = "PATCH", .safe = false }, .{ .method = "get", .safe = false },
        .{ .method = "PURGE", .safe = false },
    };
    inline for (both) |T| for (cases) |c| for ([_]bool{ false, true }) |serves| {
        var p: Probe = .{};
        defer p.deinit();
        var o = p.options();
        if (serves) o.early_unsafe = .serve;
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o, .config = .{ .early_data = .accepted } });
        defer r.deinit();
        var fields = get;
        fields[0].value = c.method;
        const reaches = c.safe or serves;
        // With a body that is still under way when the answer goes.
        const a = try r.request(&fields, false);
        r.send(a, "some", false) catch |err| if (reaches or err != error.Stopped) return err;
        try r.run();
        if (!reaches) {
            try testing.expect(std.mem.startsWith(u8, r.seen(a).fields.items, ":status: 425\n"));
            try testing.expectEqualStrings("Too Early\n", r.seen(a).body.items);
            try testing.expect(r.seen(a).ended);
            // The rest of the body is not wanted; a write may have found that out before the code came.
            try testing.expect(r.seen(a).stopped != null);
            try testing.expect(r.conn.idle());
        } else r.send(a, "", true) catch {};
        try r.run();
        try testing.expectEqual(@as(u32, @intFromBool(reaches)), p.entered.load(.monotonic));
        // After the handshake it is a request like others.
        r.h.pair.completeHandshake();
        try r.run();
        _ = try r.request(&fields, true);
        try r.run();
        try testing.expectEqual(@as(u32, @intFromBool(reaches)) + 1, p.entered.load(.monotonic));
        try testing.expect(!p.early);
        try r.empty();
    };
}

test "a handler that fails, before the head and behind it; a head that is none" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        const a = try r.request(&to("/early-error"), true);
        const b = try r.request(&to("/late-error"), true);
        const c = try r.request(&to("/101"), true);
        try r.run();
        for ([_]harness.StreamId{ a, c }) |id| {
            try testing.expect(std.mem.startsWith(u8, r.seen(id).fields.items, ":status: 500\n"));
            try testing.expect(r.seen(id).ended);
        }
        try testing.expectEqual(@as(?u62, code.internal_error), lost(r.seen(b)));
        try testing.expect(!r.seen(b).ended);
        try testing.expectEqual(@as(u32, 3), p.errors);
        try r.empty();
    }
}

test "a head the peer said it does not take is told to the application" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var client = patient;
        client.max_field_section_size = 60;
        try r.init(.{ .options = p.options(), .client = client });
        defer r.deinit();
        const id = try r.request(&get, true);
        try r.run();
        try testing.expectEqual(@as(?u62, code.internal_error), lost(r.seen(id)));
        try testing.expectEqual(@as(u32, 1), p.errors);
        try r.empty();
    }
}

test "interim heads: one the peer does not take is left out, all that are staged go before the answer" {
    const T = struct {
        const big: [200]u8 = @splat('l');

        fn handler(_: *Request, rw: *ResponseWriter) anyerror!void {
            for ([_][]const u8{ "1", &big, "2", "3" }) |v| try rw.sendInterim(103, &.{.{ .name = "Link", .value = v }});
            try rw.writeAll("ok");
        }
    };
    inline for (both) |Tr| {
        var r: Rig(Tr) = undefined;
        var client = patient;
        client.max_field_section_size = 160;
        try r.init(.{ .options = .{ .handler = T.handler }, .client = client });
        defer r.deinit();
        const id = try r.request(&get, true);
        try r.run();
        try testing.expectEqualStrings(
            ":status: 103\nlink: 1\n:status: 103\nlink: 2\n:status: 103\nlink: 3\n:status: 200\ncontent-length: 2\n",
            r.seen(id).fields.items,
        );
        try testing.expectEqualStrings("ok", r.seen(id).body.items);
        try testing.expect(r.seen(id).ended);
        try r.empty();
    }
}

test "interim heads: the client has them while the handler still works, and a reset frees them" {
    const T = struct {
        fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
            const p = Probe.of(req);
            try rw.sendInterim(103, &.{.{ .name = "Link", .value = "1" }});
            _ = p.entered.fetchAdd(1, .release);
            while (!p.go.load(.acquire)) std.Thread.yield() catch {};
            rw.sendInterim(103, &.{}) catch {
                _ = p.failed.fetchAdd(1, .release);
            };
            try rw.writeAll("ok");
        }
    };
    inline for (both) |Tr| for ([_]bool{ false, true }) |reset| {
        var p: Probe = .{};
        defer p.deinit();
        var o = p.options();
        o.handler = T.handler;
        var r: Rig(Tr) = undefined;
        try r.init(.{ .options = o, .client = patient, .threads = true });
        defer r.deinit();
        defer p.go.store(true, .release);
        const id = try r.request(&get, true);
        try r.until(&p.entered, 1);
        const waits: harness.Watchdog = .start();
        while (r.seen(id).fields.items.len == 0) {
            try r.within(&waits);
            if (!try r.turn()) std.Thread.yield() catch {};
        }
        try testing.expectEqualStrings(":status: 103\nlink: 1\n", r.seen(id).fields.items);
        if (reset) {
            r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
            for (0..20) |_| _ = try r.turn();
        }
        p.go.store(true, .release);
        try r.run();
        try testing.expectEqual(@as(u32, @intFromBool(reset)), p.failed.load(.acquire));
        try r.empty();
    };
}

// ── the end of the connection ───────────────────────────────────────────────

test "a drain: two GOAWAYs, what runs finishes, then the close" {
    inline for (both) |T| for ([_]enum { call, flag, handler, count }{ .call, .flag, .handler, .count }) |by| {
        var p: Probe = .{};
        defer p.deinit();
        var flag: std.atomic.Value(bool) = .init(false);
        var r: Rig(T) = undefined;
        var o = p.options();
        o.draining = &flag;
        if (by == .count) o.max_requests = 2;
        try r.init(.{ .options = o });
        defer r.deinit();
        const events = try r.request(&to("/events"), true);
        try r.run();
        const client = r.h.end(.client);
        switch (by) {
            .call => r.conn.drain(),
            .flag => flag.store(true, .monotonic),
            .handler => _ = try r.request(&to("/close"), true),
            .count => _ = try r.request(&get, true),
        }
        const began = r.h.now;
        try r.run();
        // The first one names no request: those on their way are still served.
        try testing.expectEqual(@as(?u62, std.math.maxInt(u62) - 3), client.goaway);
        r.h.ses(.client).goaway_received = null;
        const late = try r.request(&get, true);
        try r.run();
        if (by == .handler) {
            try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(late)));
        } else try testing.expectEqualStrings("ok", r.seen(late).body.items);
        try testing.expect(r.conn.nextDeadline().? <= began + 1 * second + second / 10);
        try r.wait(1 * second);
        try testing.expect(client.goaway.? < 100);
        r.h.ses(.client).goaway_received = null;
        const later = try r.request(&get, true);
        try r.run();
        try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(later)));
        // An open response holds it as long as it likes.
        try r.wait(1000 * second);
        try testing.expect(client.closed == null);
        p.streams.?.close(p.opened.items[0]);
        try r.run();
        try testing.expect(r.seen(events).ended);
        try testing.expect(client.closed == null);
        try r.wait(1 * second);
        try testing.expect(client.closed != null);
        if (T == StreamsTransport) try testing.expectEqual(code.no_error, client.closed.?.application);
        try testing.expectEqual(server.Turn.done, r.turn_was);
        try testing.expectEqualSlices(u62, p.opened.items, p.gone.items);
        try r.empty();
    };
}

test "a connection without a request drains after request_idle_timeout, and not a moment before" {
    const limit = 5 * second;
    inline for (both) |T| for ([_]bool{ false, true }) |asks| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.request_idle_timeout = limit;
        try r.init(.{ .options = o });
        defer r.deinit();
        // The harness lets some time pass with each turn.
        r.h.tick = 0;
        r.h.now = 1000 * second;
        try r.run();
        const client = r.h.end(.client);
        if (asks) {
            // It has that long again after each request.
            for (0..3) |_| {
                try r.wait(limit - 1);
                const id = try r.request(&get, true);
                try r.run();
                try testing.expectEqualStrings("ok", r.seen(id).body.items);
            }
        }
        // It says when it wants to be driven for that.
        try testing.expectEqual(@as(?u64, r.h.now + limit), r.conn.nextDeadline());
        try r.wait(limit - 1);
        try testing.expect(client.goaway == null and r.conn.phase == .serving);
        try r.wait(1);
        try testing.expectEqual(@as(?u62, std.math.maxInt(u62) - 3), client.goaway);
        // Politely: who asks in this moment is served, and that does not call it off.
        r.h.ses(.client).goaway_received = null;
        const late = try r.request(&get, true);
        try r.run();
        try testing.expectEqualStrings("ok", r.seen(late).body.items);
        try r.wait(second);
        try testing.expect(client.goaway.? < 100 and client.closed == null);
        try r.wait(second);
        if (T == StreamsTransport) try testing.expectEqual(code.no_error, client.closed.?.application);
        try testing.expect(client.closed != null);
        try testing.expectEqual(server.Turn.done, r.turn_was);
        try r.empty();
    };
}

test "without request_idle_timeout a connection without a request stays, and asks for no turn" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        const id = try r.request(&get, true);
        try r.run();
        try testing.expect(r.seen(id).ended);
        try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        try r.wait(1_000_000 * second);
        try testing.expect(r.h.end(.client).goaway == null and r.conn.phase == .serving);
    }
}

test "an open stream of events and a request that has begun hold off request_idle_timeout" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.request_idle_timeout = 5 * second;
        o.limits.body_timeout = 0;
        try r.init(.{ .options = o });
        defer r.deinit();
        const events = try r.request(&to("/events"), true);
        for (0..100) |_| try r.wait(5 * second);
        const client = r.h.end(.client);
        try testing.expect(client.goaway == null and !r.seen(events).ended);
        // From its end on.
        p.streams.?.close(p.opened.items[0]);
        try r.run();
        const upload = try r.request(&post, false);
        for (0..20) |_| try r.wait(5 * second);
        try testing.expect(client.goaway == null);
        try r.send(upload, "all", true);
        try r.run();
        try testing.expect(r.seen(upload).ended and client.goaway == null);
        try r.wait(5 * second);
        try testing.expect(client.goaway != null);
    }
}

test "a drain ends though a client goes on with an upload that was answered early" {
    // The answer itself ends the connection, or somebody else does.
    inline for (both) |T| for ([_]bool{ true, false }) |by_answer| {
        errdefer std.debug.print("{s}, by its answer {}\n", .{ @typeName(T), by_answer });
        var p: Probe = .{};
        defer p.deinit();
        var o = p.options();
        o.stream_request = always;
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o });
        defer r.deinit();
        const id = try r.request(&if (by_answer) postTo("/close") else postTo("/ignore"), false);
        r.send(id, "some of it", false) catch |e| if (e != error.Stopped) return e;
        try r.run();
        try testing.expectEqualStrings(if (by_answer) "bye" else "enough", r.seen(id).body.items);
        try testing.expect(r.seen(id).ended);
        // With a code of its own when a write of the client's found out first.
        try testing.expect(r.seen(id).stopped != null);
        if (!by_answer) r.conn.drain();
        for (0..3) |_| try r.wait(second);
        try testing.expectEqual(.done, r.turn_was);
    };
}

test "a request that is answered and has no handler left is stopped, whatever left it so" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var o = p.options();
        o.stream_request = always;
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o, .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        _ = try r.request(&get, true);
        const id = try r.request(&postTo("/up"), false);
        try r.run();
        // No path of the server leads here: the record is over, its job gone, the request open.
        r.conn.gate.lock();
        http.mux.Mux(@TypeOf(r.conn)).removeJob(&r.conn, @backingInt(id));
        r.conn.gate.unlock();
        r.conn.find(@backingInt(id)).?.over = true;
        r.conn.retired = false;
        try r.run();
        try testing.expectEqual(@as(?u62, code.no_error), r.seen(id).stopped);
        try testing.expectEqual(null, r.conn.find(@backingInt(id)));
        try testing.expect(r.tasks.work());
        try r.run();
    }
}

test "a drain from another task wakes the owner; a connection that was left is not touched" {
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = p.options() });
    defer r.deinit();
    try r.run();
    try testing.expect(!r.conn.wanted());
    r.conn.drain();
    r.conn.drain();
    try testing.expect(r.conn.wanted());
    try testing.expectEqual(@as(u32, 1), r.wakes.load(.monotonic));
    r.conn.abandon();
    r.conn.close(r.h.t(.server), code.internal_error);
    try testing.expectEqual(.done, r.drive());
    for (0..5) |_| _ = try r.h.turn();
    try testing.expect(r.h.end(.client).closed == null);
    try testing.expectEqual(null, r.h.t(.server).close_code);
}

test "a connection that was left in the middle of a drain has no clock, only its handler" {
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = p.options() });
    defer r.deinit();
    r.auto = false;
    _ = try r.request(&get, true);
    r.conn.drain();
    for (0..5) |_| _ = try r.turn();
    try testing.expect(r.conn.nextDeadline() != null);
    r.conn.abandon();
    r.h.now += 100 * second;
    try testing.expectEqual(.wait, r.drive());
    try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
    try testing.expect(r.tasks.work());
    try testing.expectEqual(.done, r.drive());
}

test "requests above the bound do not put off a drain that has begun" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.max_requests = 1;
        try r.init(.{ .options = o });
        defer r.deinit();
        _ = try r.request(&get, true);
        for (0..10) |_| {
            _ = try r.h.turn();
            _ = r.drive();
            if (r.conn.phase == .announced) break;
        }
        // On its way before the client hears of the drain.
        const late = try r.request(&get, true);
        const ends = r.conn.nextDeadline().?;
        r.h.now += second / 2;
        try r.run();
        try testing.expectEqualStrings("ok", r.seen(late).body.items);
        try testing.expectEqual(ends, r.conn.nextDeadline().?);
    }
}

test "a response field HTTP/3 has no place for is left out" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        const id = try r.request(&to("/te"), true);
        for (0..3) |_| _ = try r.h.turn();
        _ = r.drive();
        try testing.expect(r.tasks.work());
        try r.sound();
        try r.run();
        const fields = r.seen(id).fields.items;
        try testing.expect(std.mem.indexOf(u8, fields, "\nx-other: 1\n") != null);
        try testing.expect(std.mem.indexOf(u8, fields, "\nte: ") == null);
        try r.empty();
    }
}

test "an idle connection is drained in two seconds" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        try r.run();
        r.conn.drain();
        try r.run();
        try r.wait(1 * second);
        try testing.expect(r.h.end(.client).closed == null);
        try r.wait(1 * second);
        try testing.expect(r.h.end(.client).closed != null);
        try testing.expectEqual(server.Turn.done, r.turn_was);
    }
}

test "a handler that ends the connection: those without one are turned away" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .max_handlers = 1 });
        defer r.deinit();
        r.auto = false;
        const a = try r.request(&to("/close"), true);
        try r.run();
        const b = try r.request(&get, true);
        try r.run();
        r.auto = true;
        try r.run();
        try testing.expectEqualStrings("bye", r.seen(a).body.items);
        try testing.expectEqual(@as(?u62, code.request_rejected), lost(r.seen(b)));
        try testing.expectEqual(@as(u32, 1), p.entered.load(.monotonic));
        try r.wait(1 * second);
        try r.wait(1 * second);
        try testing.expect(r.h.end(.client).closed != null);
    }
}

test "the connection ends under handlers that wait" {
    inline for (both) |T| for ([_]?std.Io{ null, testing.io }) |io| for ([_]enum { peer, own, abandon, deinit }{ .peer, .own, .abandon, .deinit }) |by| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.stream_request = always;
        try r.init(.{ .options = o, .threads = true, .io = io, .config = tight(T) });
        defer r.deinit();
        r.h.end(.client).read = false;
        _ = try r.request(&to("/endless"), true); // waits for room
        _ = try r.request(&postTo("/up"), false); // waits for the body
        const events = try r.request(&to("/events"), true);
        _ = events;
        try r.until(&p.entered, 3);
        const patience: harness.Watchdog = .start();
        while (p.opened.items.len == 0) {
            try r.within(&patience);
            _ = try r.turn();
        }
        switch (by) {
            .peer => r.h.ses(.client).close(r.h.t(.client), code.no_error),
            .own => r.conn.close(r.h.t(.server), code.internal_error),
            .abandon => r.conn.abandon(),
            .deinit => continue, // `deinit` of the rig does it
        }
        try r.until(&p.left, 3);
        while (r.drive() != .done) {
            try r.within(&patience);
            std.Thread.yield() catch {};
        }
        try testing.expectEqual(@as(u32, 2), p.failed.load(.monotonic));
        try testing.expectEqualSlices(u62, p.opened.items, p.gone.items);
        try testing.expectError(error.StreamGone, p.streams.?.push(p.gone.items[0], "x"));
        try testing.expectError(error.Closed, p.streams.?.flush());
        try testing.expectEqual(@as(?u64, null), r.conn.nextDeadline());
        try r.sound();
    };
}

// ── detached responses ──────────────────────────────────────────────────────

test "a detached response: pushes, its bounds, its end" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.max_staged_stream = 5000;
        try r.init(.{ .options = o });
        defer r.deinit();
        const id = try r.request(&to("/events"), true);
        try r.run();
        const n: u62 = @backingInt(id);
        const d = p.streams.?;
        try testing.expectEqualSlices(u62, &.{n}, p.opened.items);
        try testing.expectEqual(@as(usize, 1), d.count());
        try testing.expectEqual(@as(usize, 5000), d.writable(n));
        try testing.expect(!r.conn.idle());
        const big: [5001]u8 = @splat('e');
        try testing.expectError(error.Overloaded, d.push(n, &big));
        try d.push(n, big[0..4000]);
        try testing.expectError(error.WouldBlock, d.push(n, big[0..1001]));
        try testing.expectEqual(@as(usize, 1000), d.writable(n));
        try d.push(n, big[0..1000]);
        try testing.expectError(error.WouldBlock, d.push(n, "x"));
        try testing.expectError(error.StreamGone, d.push(n + 4, "x"));
        try testing.expectEqual(@as(usize, 0), d.writable(n + 4));
        // Nothing of it goes before it is flushed.
        const wakes = r.wakes.load(.monotonic);
        try d.flush();
        try d.flush();
        try testing.expectEqual(wakes + 1, r.wakes.load(.monotonic));
        try r.run();
        try testing.expectEqual(@as(usize, 5005), r.seen(id).body.items.len);
        try testing.expectEqual(@as(usize, 5000), d.writable(n));
        // All the room there is, at once.
        try d.push(n, big[0..5000]);
        try d.flush();
        try r.run();
        try testing.expectEqual(@as(usize, 10_005), r.seen(id).body.items.len);
        // A quiet stream keeps no block.
        try testing.expect(r.conn.outs.items[0].staged.first == null and r.conn.outs.items[0].sending.first == null);
        try d.push(n, "last");
        d.close(n);
        try testing.expectError(error.StreamGone, d.push(n, "x"));
        try testing.expectEqual(@as(usize, 0), d.count());
        d.close(n);
        try r.run();
        try testing.expect(std.mem.endsWith(u8, r.seen(id).body.items, "elast"));
        try testing.expect(r.seen(id).ended);
        try testing.expectEqualSlices(u62, &.{n}, p.gone.items);
        try testing.expectEqual(@as(?u62, null), d.takeClosed());
        try r.empty();
    }
}

test "a detached response the client gives up is gone once" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        const id = try r.request(&to("/events"), true);
        try r.run();
        r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
        try r.run();
        try testing.expectEqualSlices(u62, p.opened.items, p.gone.items);
        try testing.expectEqual(@as(usize, 1), p.gone.items.len);
        try testing.expectError(error.StreamGone, p.streams.?.push(p.gone.items[0], "x"));
        try r.empty();
    }
}

test "a response left open before the request ended: its end may come late, never, or behind a long body" {
    const Late = enum { nothing, end, body, over_cap, reset };
    inline for (both) |T| for (std.enums.values(Late)) |late| {
        errdefer std.debug.print("late: {t}, {s}\n", .{ late, @typeName(T) });
        var p: Probe = .{};
        defer p.deinit();
        var o = p.options();
        o.stream_request = always;
        if (late == .over_cap) o.max_body_bytes = 1000;
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o, .client = null });
        defer r.deinit();
        _ = try r.h.control(.client);
        var octets: std.ArrayList(u8) = .empty;
        defer octets.deinit(testing.allocator);
        try raw.headersFrame(&octets, testing.allocator, &postTo("/events"));
        const id = try r.h.open(.client, .bidi);
        try r.h.write(.client, id, octets.items);
        try r.run();
        const n: u62 = @backingInt(id);
        try testing.expectEqualSlices(u62, &.{n}, p.opened.items);
        const x = r.h.raw(.client, id);
        try testing.expectEqual(@as(?u62, code.no_error), x.stopped);
        const chunk: [4000]u8 = @splat('b');
        octets.clearRetainingCapacity();
        for (0..100) |_| try raw.frameOf(&octets, testing.allocator, 0x00, &chunk);
        switch (late) {
            .nothing => {},
            .end => r.h.finish(.client, id),
            // It was told to stop; what the transport still takes of this goes nowhere.
            .body, .over_cap => {
                try r.h.write(.client, id, octets.items);
                r.h.finish(.client, id);
            },
            .reset => r.h.t(.client).reset(id, code.no_error),
        }
        try r.run();
        const d = p.streams.?;
        try testing.expectEqual(@as(usize, 1), d.count());
        const before = r.h.raw(.client, id).octets.items.len;
        try d.push(n, "event");
        try d.flush();
        try r.run();
        try testing.expectEqualStrings("\x00\x05event", r.h.raw(.client, id).octets.items[before..]);
        try testing.expectEqual(@as(usize, 0), p.gone.items.len);
        // The others go on, and nothing was charged to them.
        const other = try r.h.open(.client, .bidi);
        octets.clearRetainingCapacity();
        try raw.headersFrame(&octets, testing.allocator, &get);
        try r.h.write(.client, other, octets.items);
        r.h.finish(.client, other);
        try r.run();
        try testing.expect(r.h.raw(.client, other).fin);
        try testing.expectEqual(@as(usize, 0), r.conn.unread_total);
        d.close(n);
        try r.run();
        try testing.expect(r.h.raw(.client, id).fin);
        try testing.expectEqual(@as(?u62, null), r.h.raw(.client, id).reset);
        try testing.expectEqualSlices(u62, &.{n}, p.gone.items);
        try testing.expectEqual(@as(u32, 0), p.errors);
        try r.empty();
    };
}

test "without a hook for it no response stays open" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        var o = p.options();
        o.on_detached = null;
        try r.init(.{ .options = o });
        defer r.deinit();
        const id = try r.request(&to("/events"), true);
        try r.run();
        try testing.expectEqualStrings("first", r.seen(id).body.items);
        try testing.expect(r.seen(id).ended);
        try r.empty();
    }
}

// ── the owner ───────────────────────────────────────────────────────────────

test "handlers wake a sleeping owner once, and one at work not at all" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options() });
        defer r.deinit();
        r.auto = false;
        for (0..3) |_| _ = try r.request(&get, true);
        try r.run();
        try testing.expectEqual(@as(u32, 0), r.wakes.load(.monotonic));
        try testing.expect(!r.conn.wanted());
        try testing.expect(r.tasks.work());
        try testing.expect(r.conn.wanted());
        try testing.expectEqual(@as(u32, 1), r.wakes.load(.monotonic));
        try r.run();
        try testing.expect(!r.conn.wanted());
        try testing.expectEqual(@as(u32, 1), r.wakes.load(.monotonic));
        try r.empty();
    }
}

test "a turn has a bound in octets" {
    const T = StreamsTransport;
    var p: Probe = .{};
    defer p.deinit();
    var r: Rig(T) = undefined;
    try r.init(.{ .options = p.options(), .config = .{ .stream_buffer = 64 * 1024, .connection_buffer = 1 << 20 }, .max_handlers = 20 });
    defer r.deinit();
    for (0..10) |_| _ = try r.request(&to("/60000"), true);
    r.auto = false;
    try r.run();
    try testing.expect(r.tasks.work());
    try testing.expect(r.conn.staged_total > 600_000);
    var before = r.conn.staged_total;
    var turns: u32 = 0;
    while (r.drive() == .again) : (turns += 1) {
        if (turns == 1000) return error.NeverEnds;
        try testing.expectEqual(r.h.now, r.conn.nextDeadline().?);
        try testing.expect(before - r.conn.staged_total <= server.turn_octets + 200);
        before = r.conn.staged_total;
    }
    try testing.expect(turns >= 2);
    r.auto = true;
    try r.run();
    try r.empty();
}

test "a response that never runs dry leaves uploads their share of a turn" {
    var p: Probe = .{};
    defer p.deinit();
    var o = p.options();
    o.stream_request = always;
    o.max_staged_stream = 1 << 20;
    o.max_staged = 4 << 20;
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = o, .config = .{ .stream_buffer = 8 << 20, .connection_buffer = 16 << 20 } });
    defer r.deinit();
    const events = @backingInt(try r.request(&to("/events"), true));
    try r.run();
    r.auto = false;
    const up = try r.request(&postTo("/up"), false);
    try r.run();
    const body: [8000]u8 = @splat('b');
    var sent: usize = 0;
    r.asleep = true;
    while (sent < body.len) {
        sent += try r.h.ses(.client).sendData(r.h.t(.client), up, body[sent..], true, r.h.now);
        for (0..100) |_| _ = try r.h.turn();
    }
    try testing.expectEqual(@as(usize, 0), r.conn.unread_total);
    // More than a turn takes, and the transport has room for all of it.
    const block: [64 * 1024]u8 = @splat('e');
    errdefer std.debug.print("staged {d}, unread {d}\n", .{ r.conn.staged_total, r.conn.unread_total });
    while (r.conn.find(events).?.held <= server.turn_octets) try p.streams.?.push(events, &block);
    try p.streams.?.flush();
    const staged = r.conn.staged_total;
    try testing.expectEqual(.again, r.drive());
    try testing.expectEqual(staged - server.turn_octets + body.len, r.conn.staged_total);
    try testing.expectEqual(@as(usize, body.len), r.conn.unread_total);
    r.asleep = false;
    r.auto = true;
    try r.run();
    try testing.expectEqualStrings(&body, r.seen(up).body.items);
}

test "the answers wait in the order of their urgency" {
    inline for (both) |T| {
        var p: Probe = .{};
        defer p.deinit();
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .config = .{ .stream_buffer = 64 * 1024, .connection_buffer = 1 << 20 } });
        defer r.deinit();
        r.auto = false;
        const plain = try r.request(&to("/3000"), true);
        const later = try r.request(&(to("/3000") ++ .{field("priority", "u=6")}), true);
        const turns_a = try r.request(&(to("/60000") ++ .{field("priority", "u=2, i")}), true);
        const turns_b = try r.request(&(to("/60000") ++ .{field("priority", "u=2, i")}), true);
        const first = try r.request(&(to("/3000") ++ .{field("priority", "u=0")}), true);
        try r.run();
        try testing.expect(r.tasks.work());
        const c = &r.conn;
        const o = struct {
            fn o(conn: *Rig(T).Conn, id: harness.StreamId) u64 {
                return conn.find(@backingInt(id)).?.turn;
            }
        }.o;
        _ = r.drive();
        // `turn` says when a stream wrote last.
        try testing.expect(o(c, first) < o(c, turns_a));
        const gap = @as(i64, @intCast(o(c, turns_a))) - @as(i64, @intCast(o(c, turns_b)));
        try testing.expectEqual(@as(u64, 1), @abs(gap));
        if (T == StreamsTransport) {
            try testing.expect(o(c, turns_b) < o(c, plain) and o(c, turns_a) < o(c, plain));
            try testing.expect(o(c, plain) < o(c, later));
        }
        r.auto = true;
        try r.run();
        try r.empty();
    }
}

test "memory runs out at every step: no leak, no hang, every handler returns" {
    inline for (both) |T| for ([_]bool{ false, true }) |short| for (0..400) |n| {
        var p: Probe = .{};
        defer p.deinit();
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = n });
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .gpa = failing.allocator() });
        defer r.deinit();
        const a = r.request(&to("/events"), true) catch continue;
        const b = r.request(&postTo("/up"), false) catch continue;
        r.send(b, "body", true) catch {};
        if (short) for (0..2000) |_| {
            _ = try r.turn();
            // It was gone for a moment only: the connection lives on, and nobody may be forgotten.
            if (failing.has_induced_failure) failing.fail_index = std.math.maxInt(usize);
        };
        const c = r.request(&to("/60000"), true) catch continue;
        const e = r.request(&to("/careless"), true) catch continue;
        try r.run();
        if (p.opened.items.len != 0) {
            p.streams.?.push(p.opened.items[0], "more") catch {};
            p.streams.?.close(p.opened.items[0]);
        }
        try r.run();
        try testing.expectEqualSlices(u62, p.opened.items, p.gone.items);
        try testing.expectEqual(p.entered.load(.monotonic), p.left.load(.monotonic));
        // An answer is whole or cut, never short.
        for ([_]harness.StreamId{ a, b, c, e }) |id| {
            const s = r.seen(id);
            if (r.h.end(.client).closed == null) try testing.expect(s.ended or lost(s) != null);
        }
        for ([_]harness.StreamId{ c, e }) |id| {
            const s = r.seen(id);
            if (s.ended and std.mem.startsWith(u8, s.fields.items, ":status: 200")) try testing.expectEqual(@as(usize, 60_000), s.body.items.len);
        }
        // Nothing of any of them stays behind.
        if (r.h.end(.client).closed == null) try testing.expectEqual(@as(usize, 0), r.conn.outs.items.len);
        if (!failing.has_induced_failure) break;
    } else return error.NeverSucceeds;
}

// ── what `http.mux` calls ───────────────────────────────────────────────────
// Called here in the place of a handler, which is queued and does not run: also in orders `http.mux`
// itself does not use today.

fn Calls(comptime T: type) type {
    return struct {
        const Self = @This();
        const ok = [_]http.hpack.Field{.{ .name = ":status", .value = "200" }};
        r: Rig(T),
        p: Probe = .{},

        fn init(x: *Self) !void {
            x.p = .{};
            var o = x.p.options();
            o.stream_request = always;
            o.max_unread_stream = 8000;
            o.max_unread = 8000;
            try x.r.init(.{ .options = o, .client = patient });
            x.r.auto = false;
        }

        fn deinit(x: *Self) void {
            x.r.deinit();
            x.p.deinit();
        }

        /// A request that goes on, with its handler queued and the owner asleep.
        fn open(x: *Self) !u62 {
            const id = try x.r.request(&postTo("/"), false);
            try x.settle();
            return @backingInt(id);
        }

        fn settle(x: *Self) !void {
            for (0..20) |_| _ = try x.r.turn();
            try x.r.sound();
            try testing.expect(!x.r.conn.wanted());
        }

        fn client(x: *Self, id: u62) *harness.Seen {
            return x.r.seen(@fromBackingInt(id));
        }

        fn finish(x: *Self) !void {
            x.r.auto = true;
            try x.r.run();
        }
    };
}

test "calls of http.mux: a response that was given up takes nothing more, and keeps its reason" {
    inline for (both) |T| {
        var x: Calls(T) = undefined;
        try x.init();
        defer x.deinit();
        const c = &x.r.conn;
        const id = try x.open();
        c.gate.lock();
        try testing.expectEqual(.ok, c.sendFields(id, &Calls(T).ok, false));
        try testing.expectEqual(http.mux.Taken{ .some = 3 }, c.sendData(id, "abc", false));
        _ = c.abort(id, .malformed);
        try testing.expectEqual(.gone, c.sendFields(id, &Calls(T).ok, false));
        try testing.expectEqual(http.mux.Taken.gone, c.sendData(id, "abc", true));
        try testing.expectEqual(.gone, c.sendEnd(id));
        try testing.expect(!c.detach(id, .{ .incomplete = true, .allowed = null, .remaining = null }));
        _ = c.abort(id, .internal);
        c.stopReading(id);
        try testing.expect(!c.find(id).?.stop);
        try testing.expectEqual(@as(usize, 0), c.staged_total);
        c.gate.unlock();
        try x.settle();
        try testing.expectEqual(@as(?u62, code.message_error), lost(x.client(id)));
        try x.finish();
        try x.r.empty();
    }
}

test "calls of http.mux: a whole response takes nothing more, and goes out whatever follows" {
    inline for (both) |T| {
        var x: Calls(T) = undefined;
        try x.init();
        defer x.deinit();
        const c = &x.r.conn;
        const id = try x.open();
        c.gate.lock();
        try testing.expectEqual(.ok, c.sendFields(id, &Calls(T).ok, false));
        try testing.expectEqual(http.mux.Taken{ .some = 3 }, c.sendData(id, "abc", true));
        try testing.expectEqual(.gone, c.sendFields(id, &Calls(T).ok, false));
        try testing.expectEqual(http.mux.Taken.gone, c.sendData(id, "abc", true));
        try testing.expectEqual(.gone, c.sendEnd(id));
        try testing.expect(!c.detach(id, .{ .incomplete = true, .allowed = null, .remaining = null }));
        _ = c.abort(id, .internal);
        c.gate.unlock();
        try x.settle();
        try testing.expectEqualStrings("abc", x.client(id).body.items);
        try testing.expect(x.client(id).ended);
        // What is left of the request is not wanted.
        try testing.expectEqual(@as(?u62, code.no_error), x.client(id).stopped);
        try x.finish();
        try x.r.empty();
    }
}

test "calls of http.mux: the owner is woken for a stop, a kept response, and room for octets" {
    inline for (both) |T| {
        var x: Calls(T) = undefined;
        try x.init();
        defer x.deinit();
        const c = &x.r.conn;
        const over = try x.open();
        c.gate.lock();
        _ = c.overCap(over);
        c.gate.unlock();
        try testing.expect(c.wanted());
        try x.settle();
        try testing.expect(x.client(over).stopped != null);

        const kept = try x.open();
        c.gate.lock();
        try testing.expectEqual(.ok, c.sendFields(kept, &Calls(T).ok, false));
        c.gate.unlock();
        try x.settle();
        c.gate.lock();
        try testing.expect(c.detach(kept, .{ .incomplete = true, .allowed = null, .remaining = null }));
        c.gate.unlock();
        try testing.expect(c.wanted());
        try x.settle();
        try testing.expectEqualSlices(u62, &.{kept}, x.p.opened.items);
        x.p.streams.?.close(kept);

        const full = try x.open();
        const body: [9000]u8 = @splat('b');
        try x.r.send(@fromBackingInt(full), &body, false);
        try x.settle();
        try testing.expectEqual(@as(usize, 8000), c.unread_total);
        c.gate.lock();
        c.released(0);
        c.credit(full, 3999);
        c.gate.unlock();
        try testing.expect(!c.wanted());
        c.gate.lock();
        c.credit(full, 1);
        c.gate.unlock();
        try testing.expect(c.wanted());
        try x.settle();
        try testing.expectEqual(@as(usize, 5000), c.unread_total);
        try x.r.send(@fromBackingInt(full), body[0..4000], false);
        try x.settle();
        // Who reads an octet now and then has its time anew each time.
        for (0..5) |_| {
            x.r.h.now += 40 * second;
            c.gate.lock();
            c.credit(full, 1);
            c.gate.unlock();
            for (0..20) |_| _ = try x.r.turn();
        }
        try testing.expectEqual(@as(?u62, null), lost(x.client(full)));
        x.r.h.now += 61 * second;
        for (0..20) |_| _ = try x.r.turn();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(x.client(full)));
        try x.finish();
        try x.r.empty();
    }
}

test "calls of http.mux: a response given up under its handler has no clock any more" {
    inline for (both) |T| {
        var x: Calls(T) = undefined;
        try x.init();
        defer x.deinit();
        const c = &x.r.conn;
        const id = try x.open();
        x.r.h.end(.client).read = false;
        const body: [60_000]u8 = @splat('b');
        for (0..20) |_| {
            c.gate.lock();
            const head = c.find(id).?.has_head or c.sendFields(id, &Calls(T).ok, false) == .ok;
            const taken = c.sendData(id, &body, false);
            c.gate.unlock();
            try testing.expect(head);
            for (0..20) |_| _ = try x.r.turn();
            if (taken == .none) break;
        } else return error.NoBound;
        try testing.expect(c.nextDeadline() != null);
        x.r.h.now += 61 * second;
        try x.settle();
        try testing.expect(c.jobs.contains(id));
        try testing.expectEqual(@as(?u64, null), c.nextDeadline());
        x.r.h.end(.client).read = true;
        x.r.h.end(.client).slow = 1 << 20;
        try x.settle();
        try testing.expectEqual(@as(?u62, code.request_cancelled), lost(x.client(id)));
        try x.finish();
        try x.r.empty();
    }
}

test "calls of http.mux: a stream there is no memory for ends by itself" {
    const Case = enum { head, data, answer, request };
    inline for (both) |T| for (std.enums.values(Case)) |what| for (0..if (what == .request) 60 else 1) |n| {
        errdefer std.debug.print("{t} {d}\n", .{ what, n });
        var p: Probe = .{};
        defer p.deinit();
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{});
        var r: Rig(T) = undefined;
        try r.init(.{ .options = p.options(), .client = patient, .gpa = failing.allocator() });
        defer r.deinit();
        r.auto = false;
        for (0..20) |_| _ = try r.turn();
        // The only request there is: no other one's end makes the server look again.
        if (what == .request) failing.fail_index = failing.alloc_index + n;
        const id = try r.request(&to("/"), true);
        for (0..20) |_| _ = try r.turn();
        const c = &r.conn;
        if (what == .request) {
            if (r.h.end(.client).closed == null) try testing.expectEqual(c.jobs.count(), c.outs.items.len);
            continue;
        }
        const long: [3000]u8 = @splat('t');
        c.gate.lock();
        if (what == .data) try testing.expectEqual(.ok, c.sendFields(@backingInt(id), &Calls(T).ok, false));
        failing.fail_index = failing.alloc_index + @intFromBool(what == .answer);
        switch (what) {
            .head => try testing.expectEqual(.gone, c.sendFields(@backingInt(id), &Calls(T).ok, false)),
            .data => try testing.expectEqual(.gone, c.sendData(@backingInt(id), &long, false)),
            .answer => _ = c.sendAnswer(@backingInt(id), &Calls(T).ok, &long),
            .request => unreachable,
        }
        c.gate.unlock();
        try testing.expect(failing.has_induced_failure);
        // The owner has all the memory it wants, and nothing of its own to give the stream up for.
        failing.fail_index = std.math.maxInt(usize);
        for (0..20) |_| _ = try r.turn();
        // The handler has not returned yet.
        try testing.expectEqual(@as(?u62, code.internal_error), lost(r.seen(id)));
    };
}

test "calls of http.mux: a connection that is gone says so" {
    var x: Calls(StreamsTransport) = undefined;
    try x.init();
    defer x.deinit();
    const c = &x.r.conn;
    const id = try x.open();
    c.abandon();
    c.gate.lock();
    defer c.gate.unlock();
    try testing.expectEqual(.closed, c.sendFields(id, &Calls(StreamsTransport).ok, false));
    try testing.expectEqual(http.mux.Taken.closed, c.sendData(id, "abc", true));
    try testing.expectEqual(.closed, c.sendEnd(id));
}

test "a client that closes: what the server left unread is given back in that turn, though a handler stands, and that one reads what it had" {
    inline for (both) |T| {
        const Reads = struct {
            read: u64 = 0,
            right: bool = true,
            failed: bool = false,

            fn handle(req: *Request, rw: *ResponseWriter) anyerror!void {
                const s: *@This() = @ptrCast(@alignCast(req.context.?));
                if (req.method == .get) return rw.writeAll(&@as([60_000]u8, @splat('y')));
                var b: [1]u8 = undefined;
                while (true) : (s.read += 1) {
                    const n = req.reader().readSliceShort(&b) catch |err| {
                        s.failed = true;
                        return err;
                    };
                    if (n == 0) return;
                    s.right = s.right and b[0] == @as(u8, @truncate(s.read / 7));
                }
            }
        };
        var x: Reads = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = .{ .handler = Reads.handle, .context = &x, .stream_request = always, .max_unread_stream = 5000 } });
        defer r.deinit();
        // An answer of which much is still to go.
        r.h.end(.client).read = false;
        _ = try r.request(&get, true);
        try r.run();
        r.auto = false;
        const id = try r.request(&postTo("/up"), false);
        var body: [40_000]u8 = undefined;
        for (&body, 0..) |*b, i| b.* = @truncate(i / 7);
        try r.send(id, &body, false);
        try r.run();
        const had = r.conn.queued().unread;
        try testing.expect(had >= 5000 and had < 20_000);
        const t = r.h.t(.server);
        if (T == @import("streams_transport.zig").StreamsTransport) try testing.expect(t.streams.unread() > 20_000);
        r.h.ses(.client).close(r.h.t(.client), code.no_error);
        while (!r.conn.left) _ = try r.turn();
        try testing.expectEqual(server.Turn.wait, r.turn_was);
        if (T == @import("streams_transport.zig").StreamsTransport) {
            try testing.expectEqual(@as(u64, 0), t.streams.holds());
            try testing.expectEqual(@as(usize, 0), t.live());
        }
        try testing.expectEqual(had, r.conn.queued().unread);
        // Once more is no mistake.
        t.close(code.no_error, "");
        try testing.expectEqual(null, t.event());
        try testing.expect(r.tasks.one());
        try testing.expect(x.failed and x.right);
        try testing.expectEqual(had, x.read);
        try testing.expectEqual(server.Turn.done, r.drive());
        try testing.expectEqual(null, t.misused());
    }
}
