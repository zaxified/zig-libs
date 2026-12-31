// SPDX-License-Identifier: MIT

//! `Client` over loopback: against this module's own server, and against
//! `Fake`, a server that does to each request what the test's script says.

const std = @import("std");
const http = @import("http");
const pb = @import("protobuf");
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const grpc = @import("root.zig");
const findField = @import("call.zig").findField;
const client_mod = @import("client.zig");
const conn_mod = @import("conn.zig");

const h2 = http.h2;
const Io = std.Io;
const testing = std.testing;
const gpa = testing.allocator;
const Client = grpc.Client;

const Text = struct {
    text: []const u8 = "",
    pub const pb_fields = .{ .text = pb.Field{ .number = 1, .kind = .string } };
};
const M = grpc.Methods(Text, Text);

/// How long a test waits for what has to come. Long enough for a loaded
/// machine; only a defect ever waits it out.
const patience_ms = 20_000;

fn sleepMs(io: Io, ms: u32) void {
    io.sleep(.fromMilliseconds(ms), .awake) catch {};
}

fn eventually(io: Io, ctx: anytype, cond: *const fn (@TypeOf(ctx)) bool) !void {
    for (0..patience_ms) |_| {
        if (cond(ctx)) return;
        sleepMs(io, 1);
    }
    return error.TestTimeout;
}

// ── a server by script ──────────────────────────────────────────────────────

const Action = union(enum) {
    /// The request's messages back, then OK.
    ok,
    /// Trailers-Only with this status, once the head is here.
    fail: struct { status: grpc.Status, pushback: ?[]const u8 = null },
    rst: h2.ErrorCode,
    /// The socket is closed.
    hang_up,
    /// GOAWAY that leaves this stream out; the connection stays.
    refuse,
    /// Nothing, until the test answers (`Fake.answer`).
    hold,
    /// Head and one message, no end.
    begin,
    /// OK at once, whatever is still to come; no RST_STREAM behind it.
    early,
    /// OK and the messages after GOAWAY, which counts this stream in.
    last,
};

const Fake = struct {
    threaded: Io.Threaded = undefined,
    address: grpc.Address = undefined,
    listener: Io.net.Server = undefined,
    /// One for each request, in the order they come; then `ok`.
    script: []const Action = &.{},
    /// Requests for this method are held, whatever the script has.
    held_path: ?[]const u8 = null,
    settings: h2.Settings = .{},
    /// Connections closed right behind the server's SETTINGS.
    turn_away: u32 = 0,
    /// Reads nothing after a request has begun, and lets the client send much.
    /// Never answers: the whole request can be in the read that brings its head.
    deaf: bool = false,
    /// Only the first connections are.
    deaf_links: usize = std.math.maxInt(usize),
    /// `deaf`, but it takes 32 KiB from the socket every 5 ms, unread.
    drip: bool = false,
    dripped: std.atomic.Value(usize) = .init(0),
    /// Gives no credit for DATA of a stream.
    stingy: bool = false,
    /// DATA frames that said nothing.
    empties: usize = 0,
    pings: std.atomic.Value(u32) = .init(0),
    mutex: Io.Mutex = .init,
    seen: std.ArrayList(Seen) = .empty,
    conns: std.ArrayList(*Link) = .empty,
    stopping: std.atomic.Value(bool) = .init(false),
    group: Io.Group = .init,

    const Seen = struct {
        link: usize,
        sid: u31,
        previous: ?u32,
        authority: [64]u8 = @splat(0),
        body: std.ArrayList(u8) = .empty,
        ended: bool = false,
        reset: bool = false,
        done: bool = false,
        action: Action,
    };

    const Link = struct {
        f: *Fake,
        index: usize,
        stream: Io.net.Stream,
        conn: h2.Connection,
        wire: std.ArrayList(u8) = .empty,
        closed: bool = false,
    };

    fn start(f: *Fake) !void {
        return f.startAt(.{ .ip4 = .loopback(0) });
    }

    fn startAt(f: *Fake, address: grpc.Address) !void {
        f.threaded = .init(gpa, .{});
        errdefer f.threaded.deinit();
        const i = f.threaded.io();
        f.listener = address.listen(i, .{ .reuse_address = true }) catch |err|
            return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        f.address = f.listener.socket.address;
        try f.group.concurrent(i, accept, .{f});
    }

    fn io(f: *Fake) Io {
        return f.threaded.io();
    }

    fn stop(f: *Fake) void {
        const i = f.io();
        f.stopping.store(true, .release);
        f.lock();
        for (f.conns.items) |l| l.stream.shutdown(i, .both) catch {};
        f.unlock();
        f.group.cancel(i);
        f.listener.deinit(i);
        for (f.conns.items) |l| {
            l.stream.close(i);
            l.conn.deinit();
            l.wire.deinit(gpa);
            gpa.destroy(l);
        }
        f.conns.deinit(gpa);
        for (f.seen.items) |*s| s.body.deinit(gpa);
        f.seen.deinit(gpa);
        f.threaded.deinit();
    }

    fn lock(f: *Fake) void {
        f.mutex.lockUncancelable(f.io());
    }

    fn unlock(f: *Fake) void {
        f.mutex.unlock(f.io());
    }

    fn accept(f: *Fake) Io.Cancelable!void {
        const i = f.io();
        // `flush` may have used the cancelation of `stop` up.
        while (!f.stopping.load(.acquire)) {
            const stream = f.listener.accept(i) catch return;
            const l = gpa.create(Link) catch return;
            f.lock();
            defer f.unlock();
            l.* = .{ .f = f, .index = f.conns.items.len, .stream = stream, .conn = .init(gpa, .server, .{ .settings = f.settings }) };
            f.conns.append(gpa, l) catch return;
            l.conn.sendPreface(&l.wire) catch return;
            if (f.deaf) l.conn.sendWindowUpdate(&l.wire, 0, 1 << 30) catch return;
            f.flush(l);
            if (l.index < f.turn_away) {
                // Read the client's first octets, or closing would be a reset
                // that takes our SETTINGS with it.
                f.group.concurrent(i, turnAway, .{ f, l }) catch return;
                continue;
            }
            f.group.concurrent(i, serve, .{ f, l }) catch return;
        }
    }

    fn turnAway(f: *Fake, l: *Link) Io.Cancelable!void {
        var buf: [4096]u8 = undefined;
        var r = l.stream.reader(f.io(), &buf);
        // Until the client has acknowledged: preface, SETTINGS, WINDOW_UPDATE, ACK.
        while (true) {
            const n = (r.interface.peekGreedy(r.interface.bufferedLen() + 1) catch break).len;
            if (n >= 24 + 9 + 13 + 9) break;
        }
        l.stream.shutdown(f.io(), .both) catch {};
    }

    fn serve(f: *Fake, l: *Link) Io.Cancelable!void {
        var buf: [32 * 1024]u8 = undefined;
        var r = l.stream.reader(f.io(), &buf);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        while (!f.stopping.load(.acquire)) { // as in `accept`
            while (f.deaf and l.index < f.deaf_links and f.requests() != 0) {
                if (f.stopping.load(.acquire)) return;
                sleepMs(f.io(), 5);
                if (f.drip) {
                    const some = (r.interface.peekGreedy(1) catch return).len;
                    r.interface.toss(some);
                    _ = f.dripped.fetchAdd(some, .acq_rel);
                }
            }
            const got = r.interface.peekGreedy(1) catch break;
            f.lock();
            defer f.unlock();
            l.conn.recv(got, &l.wire, &events) catch break;
            r.interface.toss(got.len);
            for (events.items) |*ev| {
                f.event(l, ev) catch {};
                ev.deinit(gpa);
            }
            events.clearRetainingCapacity();
            f.flush(l);
        }
        f.lock();
        defer f.unlock();
        l.closed = true;
        l.stream.shutdown(f.io(), .both) catch {};
    }

    fn flush(f: *Fake, l: *Link) void {
        var w = l.stream.writer(f.io(), &.{});
        w.interface.writeAll(l.wire.items) catch {};
        l.wire.clearRetainingCapacity();
    }

    fn event(f: *Fake, l: *Link, ev: *h2.Event) !void {
        switch (ev.*) {
            .headers => |hd| {
                const n = f.seen.items.len;
                try f.seen.append(gpa, .{
                    .link = l.index,
                    .sid = hd.stream_id,
                    .previous = null,
                    .ended = hd.end_stream,
                    .action = if (n < f.script.len) f.script[n] else if (f.deaf) .hold else .ok,
                });
                const s = &f.seen.items[n];
                for (hd.headers.fields) |fl| {
                    if (f.held_path) |held| if (std.mem.eql(u8, fl.name, ":path") and std.mem.eql(u8, fl.value, held)) {
                        s.action = .hold;
                    };
                    if (std.mem.eql(u8, fl.name, ":authority")) @memcpy(s.authority[0..fl.value.len], fl.value);
                    if (std.mem.eql(u8, fl.name, "grpc-previous-rpc-attempts"))
                        s.previous = try std.fmt.parseInt(u32, fl.value, 10);
                }
                try f.act(s);
            },
            .data => |d| {
                if (d.data.len == 0 and !d.end_stream) f.empties += 1;
                try l.conn.sendWindowUpdate(&l.wire, 0, @intCast(@max(1, d.data.len)));
                const s = f.find(l, d.stream_id) orelse return;
                try s.body.appendSlice(gpa, d.data);
                if (!f.stingy and !d.end_stream and !s.done) try l.conn.sendWindowUpdate(&l.wire, d.stream_id, @intCast(@max(1, d.data.len)));
                if (d.end_stream) s.ended = true;
                try f.act(s);
            },
            .ping => _ = f.pings.fetchAdd(1, .acq_rel),
            .stream_reset => |r| if (f.find(l, r.stream_id)) |s| {
                s.reset = true;
            },
            else => {},
        }
    }

    fn find(f: *Fake, l: *Link, sid: u31) ?*Seen {
        for (f.seen.items) |*s| if (s.link == l.index and s.sid == sid) return s;
        return null;
    }

    fn act(f: *Fake, s: *Seen) !void {
        if (s.done or s.reset) return;
        const l = f.conns.items[s.link];
        const w = &l.wire;
        switch (s.action) {
            .hold => return,
            .ok, .last => {
                if (!s.ended) return;
                if (s.action == .last) try h2.encodeGoaway(gpa, w, s.sid, .no_error, "");
                try l.conn.sendHeaders(w, s.sid, &head, false);
                if (s.body.items.len != 0) try l.conn.sendData(w, s.sid, s.body.items, false);
                try l.conn.sendHeaders(w, s.sid, &.{ h2Field("grpc-status", "0"), h2Field("x-end", "of the trailers") }, true);
            },
            .begin => {
                try l.conn.sendHeaders(w, s.sid, &head, false);
                try l.conn.sendData(w, s.sid, "\x00\x00\x00\x00\x05begun", false);
                s.action = .hold;
                return;
            },
            .early => try l.conn.sendHeaders(w, s.sid, &(head ++ .{h2Field("grpc-status", "0")}), true),
            .fail => |fl| {
                var num: [4]u8 = undefined;
                const status = try std.mem.print(&num, "{d}", .{@backingInt(fl.status)});
                try l.conn.sendHeaders(w, s.sid, &(head ++ .{
                    h2Field("grpc-status", status),
                    h2Field("grpc-message", "scripted"),
                    h2Field(if (fl.pushback != null) "grpc-retry-pushback-ms" else "x-none", fl.pushback orelse ""),
                }), true);
                if (!s.ended) try l.conn.sendRstStream(w, s.sid, .no_error);
            },
            .rst => |code| try l.conn.sendRstStream(w, s.sid, code),
            .hang_up => l.stream.shutdown(f.io(), .both) catch {},
            .refuse => try h2.encodeGoaway(gpa, w, s.sid - 1, .no_error, ""),
        }
        s.done = true;
    }

    fn h2Field(name: []const u8, value: []const u8) http.hpack.Field {
        return .{ .name = name, .value = value };
    }

    const head = [_]http.hpack.Field{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "x-note", .value = "of the head" },
    };

    /// Give request `n` its action now.
    fn answer(f: *Fake, n: usize, action: Action) void {
        f.lock();
        defer f.unlock();
        const s = &f.seen.items[n];
        s.action = action;
        f.act(s) catch {};
        f.flush(f.conns.items[s.link]);
    }

    /// Credit for request `n`.
    fn grant(f: *Fake, n: usize, octets: u31) void {
        f.lock();
        defer f.unlock();
        const l = f.conns.items[f.seen.items[n].link];
        l.conn.sendWindowUpdate(&l.wire, f.seen.items[n].sid, octets) catch {};
        f.flush(l);
    }

    fn goaway(f: *Fake, link: usize, last: u31, code: h2.ErrorCode, debug: []const u8) void {
        f.lock();
        defer f.unlock();
        const l = f.conns.items[link];
        h2.encodeGoaway(gpa, &l.wire, last, code, debug) catch {};
        f.flush(l);
    }

    fn requests(f: *Fake) usize {
        f.lock();
        defer f.unlock();
        return f.seen.items.len;
    }

    fn accepted(f: *Fake) usize {
        f.lock();
        defer f.unlock();
        return f.conns.items.len;
    }

    fn sawOne(f: *Fake) bool {
        return f.requests() >= 1;
    }

    fn sawTwo(f: *Fake) bool {
        return f.requests() >= 2;
    }

    fn pinged(f: *Fake) bool {
        return f.pings.load(.acquire) >= 3;
    }

    fn firstEnded(f: *Fake) bool {
        f.lock();
        defer f.unlock();
        return f.seen.items[0].ended;
    }

    /// Five octets of a prefix, five of a message.
    fn firstHasTen(f: *Fake) bool {
        f.lock();
        defer f.unlock();
        return f.seen.items.len != 0 and f.seen.items[0].body.items.len == 10;
    }

    fn noStreams(f: *Fake) bool {
        f.lock();
        defer f.unlock();
        return f.conns.items[0].conn.streams.count() == 0;
    }

    fn firstClosed(f: *Fake) bool {
        f.lock();
        defer f.unlock();
        return f.conns.items[0].closed;
    }

    fn firstReset(f: *Fake) bool {
        f.lock();
        defer f.unlock();
        return f.seen.items[0].reset;
    }
};

/// The client's side of a test. In place.
const Side = struct {
    threaded: Io.Threaded,
    client: *Client,

    fn start(s: *Side, target: []const u8, options: grpc.ClientOptions) !void {
        s.threaded = .init(gpa, .{});
        errdefer s.threaded.deinit();
        s.client = try .init(gpa, s.threaded.io(), target, options);
    }

    /// To `address`, by a target that says nothing about it.
    fn to(s: *Side, addresses: []const grpc.Address, options: grpc.ClientOptions) !void {
        var o = options;
        o.addresses = addresses;
        return s.start("test.invalid:1", o);
    }

    fn io(s: *Side) Io {
        return s.threaded.io();
    }

    /// Nothing may be left counted when all calls are over.
    fn stop(s: *Side) !void {
        const c = s.client;
        c.close(0);
        const left = .{ c.waiting, c.running, c.retry_bytes, c.conns.items.len, c.refs };
        c.deinit();
        s.threaded.deinit();
        try testing.expectEqual(@TypeOf(left){ 0, 0, 0, 0, 1 }, left);
    }

    /// One unary call with `text`, which has to come back.
    fn echo(s: *Side, text: []const u8, options: grpc.ClientCallOptions) !void {
        var reply = try s.client.unary(Text, Text, "/s.S/M", .{ .text = text }, options);
        defer reply.deinit();
        try testing.expectEqualStrings(text, reply.value.text);
    }
};

/// Dials again at once.
const eager: grpc.Backoff = .{ .base_ms = 1, .max_ms = 5 };

fn policy(comptime p: grpc.RetryPolicy) grpc.ServiceConfig {
    return .{ .methods = &.{.{ .names = &.{.{}}, .retry = p }} };
}

const thrice = policy(.{ .max_attempts = 3, .initial_backoff_ms = 1, .max_backoff_ms = 5, .retryable = &.{.unavailable} });

fn expectFailure(want: grpc.Status, text: []const u8, side: *Side, options: grpc.ClientCallOptions) !void {
    var failure: grpc.Failure = .{};
    defer failure.deinit(gpa);
    var o = options;
    o.failure = &failure;
    if (side.echo("x", o)) |_| return error.TestExpectedError else |err| {
        testing.expectEqual(grpc.statusToError(want), err) catch |e| {
            std.debug.print("message: {s}\n", .{failure.message});
            return e;
        };
    }
    try testing.expectEqual(want, failure.status);
    if (std.mem.find(u8, failure.message, text) == null) {
        std.debug.print("message: {s}\n", .{failure.message});
        return error.TestUnexpectedMessage;
    }
}

// ── metadata ────────────────────────────────────────────────────────────────

test "client: metadata a caller holds outlives the stream, the reset and the connection" {
    var f: Fake = .{ .script = &.{ .begin, .ok, .ok } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try testing.expectEqualStrings("begun", (try call.receive()).?);
        const held = call.initialMetadata().?;
        const note = call.metadataValue("x-note").?;
        f.answer(0, .{ .rst = .internal_error });
        // This answer comes after the RST_STREAM on the same connection, so the
        // connection's reader has folded it.
        try s.echo("next", .{});
        try testing.expectEqualStrings("of the head", note);
        try testing.expectError(error.Internal, call.receive());
        s.client.close(0);
        try testing.expectEqualStrings("of the head", note);
        try testing.expectEqual(held.fields.ptr, call.initialMetadata().?.fields.ptr);
        try testing.expectEqualStrings("application/grpc", findField(held, "content-type").?);
    }
    try s.stop();

    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try call.closeSend();
        try call.finish();
        const end = call.metadataValue("x-end").?;
        s.client.close(0);
        try testing.expectEqualStrings("of the trailers", end);
        try testing.expectEqualStrings("of the trailers", findField(call.trailingMetadata().?, "x-end").?);
    }
    try s.stop();
}

// ── connections ─────────────────────────────────────────────────────────────

test "client: calls of one after another share a connection, close ends it" {
    var f: Fake = .{};
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        try testing.expectEqual(.idle, s.client.state());
        try s.echo("one", .{});
        try s.echo("two", .{});
        try testing.expectEqual(.ready, s.client.state());
        try testing.expectEqual(1, f.accepted());
        try testing.expectEqualStrings("test.invalid:1", std.mem.sliceTo(&f.seen.items[0].authority, 0));
        s.client.close(0);
        try testing.expectEqual(.shutdown, s.client.state());
        try expectFailure(.cancelled, "closed", &s, .{});
    }
    try s.stop();
}

/// A call on a task of its own.
const Task = struct {
    side: *Side,
    options: grpc.ClientCallOptions = .{},
    failure: grpc.Failure = .{},
    future: Io.Future(anyerror!void) = undefined,
    done: std.atomic.Value(bool) = .init(false),

    fn begin(t: *Task) !void {
        t.options.failure = &t.failure;
        t.future = try t.side.io().concurrent(run, .{t});
    }

    fn run(t: *Task) anyerror!void {
        defer t.done.store(true, .release);
        return t.side.echo("task", t.options);
    }

    fn isDone(t: *Task) bool {
        return t.done.load(.acquire);
    }

    fn end(t: *Task) anyerror!void {
        defer t.failure.deinit(gpa);
        return t.future.await(t.side.io());
    }

    fn cancel(t: *Task) anyerror!void {
        defer t.failure.deinit(gpa);
        return t.future.cancel(t.side.io());
    }
};

fn oneWaits(s: *Side) bool {
    s.client.mutex.lockUncancelable(s.io());
    defer s.client.mutex.unlock(s.io());
    return s.client.waiting == 1;
}

fn leftReady(s: *Side) bool {
    return s.client.state() != .ready;
}

fn isShut(s: *Side) bool {
    return s.client.state() == .shutdown;
}

fn bothReady(s: *Side) bool {
    s.client.mutex.lockUncancelable(s.io());
    defer s.client.mutex.unlock(s.io());
    for (s.client.subs.items) |sub| if (sub.state != .ready) return false;
    return s.client.subs.items.len == 2;
}

fn oneConnection(s: *Side) bool {
    s.client.mutex.lockUncancelable(s.io());
    defer s.client.mutex.unlock(s.io());
    return s.client.conns.items.len == 1;
}

test "client: a refused connection fails the call with its reason, or lets one wait that is ready to" {
    // A port nobody listens on, and where the server appears later.
    var gone: Fake = .{};
    try gone.start();
    const address = gone.address;
    gone.stop();

    var s: Side = undefined;
    try s.to(&.{address}, .{ .backoff = eager });
    {
        errdefer s.stop() catch {};
        try expectFailure(.unavailable, "ConnectionRefused", &s, .{});
        var waits: Task = .{ .side = &s, .options = .{ .wait_for_ready = true } };
        try waits.begin();
        eventually(s.io(), &s, oneWaits) catch |err| {
            waits.cancel() catch {};
            return err;
        };
        var f: Fake = .{};
        f.startAt(address) catch |err| {
            waits.cancel() catch {};
            return err;
        };
        defer f.stop();
        try waits.end();
        try testing.expectEqual(1, f.requests());
        s.client.close(0);
    }
    try s.stop();
}

test "client: a server that takes connections and answers nothing is not dialed in a loop" {
    var f: Fake = .{ .turn_away = 1000 };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .backoff = .{ .base_ms = 600_000, .max_ms = 600_000 } });
    {
        errdefer s.stop() catch {};
        // Lost right after the SETTINGS, so READY for a moment. The next dial
        // is ten minutes away; the call's deadline is not.
        for (0..2) |_| {
            if (s.echo("x", .{ .timeout = .fromMillis(100) })) |_| return error.TestExpectedError else |err| switch (err) {
                error.DeadlineExceeded, error.Unavailable => {},
                else => return err,
            }
        }
        try testing.expectEqual(1, f.accepted());
    }
    try s.stop();
}

test "client: GOAWAY sends new calls to a new connection and lets the old one finish" {
    var f: Fake = .{ .script = &.{.hold} };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var first: Task = .{ .side = &s };
        try first.begin();
        var open = true;
        errdefer if (open) first.cancel() catch {};
        try eventually(s.io(), &f, Fake.sawOne);
        f.goaway(0, 1, .no_error, "");
        try eventually(s.io(), &s, leftReady);
        try s.echo("second", .{});
        try testing.expectEqual(2, f.accepted());
        try testing.expectEqual(1, f.seen.items[1].link);
        f.answer(0, .ok);
        open = false;
        try first.end();
        // Nobody uses the old one any more: the client closes it.
        try eventually(s.io(), &f, Fake.firstClosed);
        try s.echo("third", .{});
        try testing.expectEqual(2, f.accepted());
    }
    try s.stop();
}

test "client: what the server did not process is sent again without a policy, once" {
    var f: Fake = .{ .script = &.{ .refuse, .ok, .{ .rst = .refused_stream }, .ok, .{ .rst = .refused_stream }, .{ .rst = .refused_stream } } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        try s.echo("left out by GOAWAY", .{});
        try testing.expectEqual(2, f.requests());
        try testing.expectEqual(2, f.accepted());
        try s.echo("refused", .{});
        try testing.expectEqual(4, f.requests());
        try expectFailure(.unavailable, "refused_stream", &s, .{});
        try testing.expectEqual(6, f.requests());
        for (f.seen.items) |*r| try testing.expectEqual(null, r.previous);
    }
    try s.stop();
}

test "client: a call lost with the connection is not sent again without a policy" {
    var f: Fake = .{ .script = &.{.hang_up} };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .backoff = eager });
    {
        errdefer s.stop() catch {};
        try expectFailure(.unavailable, "the connection was lost", &s, .{});
        try testing.expectEqual(1, f.requests());
        // The next call finds a new connection by itself.
        try s.echo("again", .{});
        try testing.expectEqual(2, f.accepted());
    }
    try s.stop();
}

test "client: the reset codes become the statuses of the HTTP/2 mapping" {
    var f: Fake = .{ .script = &.{ .{ .rst = .cancel }, .{ .rst = .enhance_your_calm }, .{ .rst = .inadequate_security }, .{ .rst = .no_error }, .{ .rst = .internal_error } } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        for ([_]grpc.Status{ .cancelled, .resource_exhausted, .permission_denied, .internal, .internal }) |want|
            try expectFailure(want, "reset the stream", &s, .{});
        try testing.expectEqual(1, f.accepted());
    }
    try s.stop();
}

test "client: a limit of streams makes calls wait, and too many waiting ones are turned away" {
    var f: Fake = .{ .script = &.{.hold}, .settings = .{ .max_concurrent_streams = 1 } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .max_waiting_calls = 1 });
    {
        errdefer s.stop() catch {};
        var tasks: [2]Task = @splat(.{ .side = &s });
        var begun: usize = 0;
        errdefer for (tasks[0..begun]) |*t| t.cancel() catch {};
        try tasks[0].begin();
        begun = 1;
        try eventually(s.io(), &f, Fake.sawOne);
        try tasks[1].begin();
        begun = 2;
        try eventually(s.io(), &s, oneWaits);
        try expectFailure(.resource_exhausted, "too many calls wait", &s, .{});
        try testing.expectEqual(1, f.requests());
        f.answer(0, .ok);
        begun = 0;
        const first = tasks[0].end();
        try tasks[1].end();
        try first;
        try testing.expectEqual(1, f.accepted());
    }
    try s.stop();
}

test "client: the deadline covers the wait for a connection and for the answer" {
    var f: Fake = .{ .script = &.{ .hold, .hold } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var other: Task = .{ .side = &s };
        try other.begin();
        var open = true;
        errdefer if (open) other.cancel() catch {};
        try eventually(s.io(), &f, Fake.sawOne);
        try expectFailure(.deadline_exceeded, "the deadline passed", &s, .{ .timeout = .fromMillis(30) });
        // The other call on the connection does not notice.
        f.answer(0, .ok);
        open = false;
        try other.end();
        try testing.expectEqual(1, f.accepted());
        // Passed before it began: nothing is sent.
        const before = f.requests();
        try expectFailure(.deadline_exceeded, "the deadline passed", &s, .{ .timeout = .{ .value = 0, .unit = .seconds } });
        try testing.expectEqual(before, f.requests());
    }
    try s.stop();

    var gone: Side = undefined;
    try gone.to(&.{.{ .ip4 = .loopback(1) }}, .{ .backoff = eager });
    {
        errdefer gone.stop() catch {};
        try expectFailure(.deadline_exceeded, "waited for a connection", &gone, .{ .timeout = .fromMillis(50), .wait_for_ready = true });
    }
    try gone.stop();
}

test "client: close lets a running call end in its grace, and ends it after" {
    var f: Fake = .{ .script = &.{ .hold, .hold } };
    try f.start();
    defer f.stop();
    for (0..2) |round| {
        var s: Side = undefined;
        try s.to(&.{f.address}, .{});
        {
            errdefer s.stop() catch {};
            var call: Task = .{ .side = &s };
            try call.begin();
            var open = true;
            errdefer if (open) call.cancel() catch {};
            try eventually(s.io(), &f, if (round == 0) Fake.sawOne else Fake.sawTwo);
            if (round == 0) {
                var closing = try s.io().concurrent(Client.close, .{ s.client, patience_ms });
                defer closing.await(s.io());
                try eventually(s.io(), &s, isShut);
                f.answer(0, .ok);
                open = false;
                try call.end();
            } else {
                s.client.close(10);
                open = false;
                try testing.expectError(error.Cancelled, call.end());
            }
        }
        try s.stop();
    }
}

test "client: a call the server refuses while the client closes was canceled" {
    for ([_]Action{ .refuse, .{ .rst = .refused_stream } }) |how| {
        var f: Fake = .{ .script = &.{.hold} };
        try f.start();
        defer f.stop();
        var s: Side = undefined;
        try s.to(&.{f.address}, .{});
        {
            errdefer s.stop() catch {};
            var call: Task = .{ .side = &s };
            try call.begin();
            var open = true;
            errdefer if (open) call.cancel() catch {};
            try eventually(s.io(), &f, Fake.sawOne);
            var closing = try s.io().concurrent(Client.close, .{ s.client, patience_ms });
            defer closing.await(s.io());
            try eventually(s.io(), &s, isShut);
            f.answer(0, how);
            open = false;
            try testing.expectError(error.Cancelled, call.end());
        }
        try s.stop();
    }
}

// ── addresses ───────────────────────────────────────────────────────────────

test "client: round_robin goes around the addresses, and around a dead one" {
    var a: Fake = .{};
    try a.start();
    defer a.stop();
    var b: Fake = .{};
    try b.start();
    var b_runs = true;
    defer if (b_runs) b.stop();
    var s: Side = undefined;
    // Twice the same address is one.
    try s.to(&.{ a.address, b.address, a.address }, .{ .balancing = .round_robin, .backoff = eager });
    {
        errdefer s.stop() catch {};
        s.client.connect();
        try eventually(s.io(), &s, bothReady);
        for (0..6) |_| try s.echo("x", .{});
        try testing.expectEqual(3, a.requests());
        try testing.expectEqual(3, b.requests());
        b.stop();
        b_runs = false;
        try eventually(s.io(), &s, oneConnection);
        for (0..3) |_| try s.echo("x", .{});
        try testing.expectEqual(6, a.requests());
        try testing.expectEqual(.ready, s.client.state());
    }
    try s.stop();
}

test "client: pick_first takes the next address when the first refuses" {
    var f: Fake = .{};
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{ .{ .ip4 = .loopback(1) }, f.address }, .{});
    {
        errdefer s.stop() catch {};
        try s.echo("x", .{});
    }
    try s.stop();
}

test "client: an address that left the list gets no new call, a running one ends there" {
    for ([_]grpc.Balancing{ .pick_first, .round_robin }) |balancing| {
        var a: Fake = .{ .script = &.{.hold} };
        try a.start();
        defer a.stop();
        var b: Fake = .{};
        try b.start();
        defer b.stop();
        var s: Side = undefined;
        try s.to(&.{a.address}, .{ .balancing = balancing });
        {
            errdefer s.stop() catch {};
            var running: Task = .{ .side = &s };
            try running.begin();
            var open = true;
            errdefer if (open) running.cancel() catch {};
            try eventually(s.io(), &a, Fake.sawOne);
            try testing.expectError(error.NoAddresses, s.client.updateAddresses(&.{}));
            try s.client.updateAddresses(&.{b.address});
            try s.echo("new", .{});
            try testing.expectEqual(1, b.requests());
            a.answer(0, .ok);
            open = false;
            try running.end();
            try eventually(s.io(), &a, Fake.firstClosed);
        }
        try s.stop();
    }
}

/// A resolver by script.
const Names = struct {
    address: grpc.Address = undefined,
    /// Times it knew the name.
    given: std.atomic.Value(u32) = .init(0),
    fails: std.atomic.Value(bool) = .init(false),
    blocks: bool = false,

    fn resolver(n: *Names) grpc.Resolver {
        return .{ .ctx = n, .func = resolve };
    }

    fn resolve(ctx: ?*anyopaque, io: Io, arena: std.mem.Allocator, host: []const u8, port: u16) grpc.ResolveError![]const grpc.Address {
        const n: *Names = @ptrCast(@alignCast(ctx.?));
        if (n.blocks) while (true) try io.sleep(.fromSeconds(1000), .awake);
        std.debug.assert(std.mem.eql(u8, host, "echo.test") and port == 7);
        if (n.fails.load(.acquire)) return error.UnknownHostName;
        _ = n.given.fetchAdd(1, .acq_rel);
        return arena.dupe(grpc.Address, &.{n.address});
    }

    fn givenTwice(n: *Names) bool {
        return n.given.load(.acquire) >= 2;
    }
};

test "client: a name is resolved, again after a loss, and never replaces the authority" {
    var f: Fake = .{ .script = &.{.hang_up} };
    try f.start();
    defer f.stop();
    var names: Names = .{ .address = f.address, .fails = .init(true) };
    var s: Side = undefined;
    try s.start("dns:///echo.test:7", .{ .resolver = names.resolver(), .backoff = eager, .min_resolve_interval_ms = 0 });
    {
        errdefer s.stop() catch {};
        // It fails until the call is over: the client asks again by itself.
        try expectFailure(.unavailable, "echo.test: UnknownHostName", &s, .{});
        names.fails.store(false, .release);
        try expectFailure(.unavailable, "the connection was lost", &s, .{ .wait_for_ready = true });
        try eventually(s.io(), &names, Names.givenTwice);
        try s.echo("x", .{});
        for (f.seen.items) |*r| try testing.expectEqualStrings("echo.test:7", std.mem.sliceTo(&r.authority, 0));
    }
    try s.stop();
}

// ── cancelation ─────────────────────────────────────────────────────────────

test "client: a call canceled while it waits leaves nothing counted" {
    // In the lookup, in the wait for a dial, in the pause before a retry, for
    // the answer. `Side.stop` looks at the counts.
    var names: Names = .{ .blocks = true };
    var f: Fake = .{ .script = &.{ .{ .fail = .{ .status = .unavailable } }, .hold } };
    try f.start();
    defer f.stop();
    for (0..4) |where| {
        var s: Side = undefined;
        switch (where) {
            0 => try s.start("echo.test:7", .{ .resolver = names.resolver() }),
            1 => try s.to(&.{.{ .ip4 = .loopback(1) }}, .{ .backoff = .{ .base_ms = 600_000, .max_ms = 600_000 } }),
            2 => try s.to(&.{f.address}, .{ .service_config = policy(.{ .max_attempts = 3, .initial_backoff_ms = 600_000, .max_backoff_ms = 600_000, .retryable = &.{.unavailable} }) }),
            else => try s.to(&.{f.address}, .{}),
        }
        {
            errdefer s.stop() catch {};
            var call: Task = .{ .side = &s, .options = .{ .wait_for_ready = true } };
            try call.begin();
            const there = switch (where) {
                0, 1 => eventually(s.io(), &s, oneWaits),
                2 => eventually(s.io(), &f, Fake.sawOne),
                else => eventually(s.io(), &f, Fake.sawTwo),
            };
            sleepMs(s.io(), 20); // into the wait proper; earlier is no failure
            try testing.expectError(error.Canceled, call.cancel());
            try there;
            // The connection of the canceled call is one that others can use.
            if (where == 3) try s.echo("next", .{});
        }
        try s.stop();
    }
    try testing.expectEqual(3, f.requests());
}

// ── retries ─────────────────────────────────────────────────────────────────

/// `script` against one unary call under `config`.
fn retried(script: []const Action, config: grpc.ServiceConfig, options: grpc.ClientOptions, want: ?grpc.Status, previous: []const ?u32) !void {
    var f: Fake = .{ .script = script };
    try f.start();
    defer f.stop();
    var o = options;
    o.service_config = config;
    o.backoff = eager;
    var s: Side = undefined;
    try s.to(&.{f.address}, o);
    {
        errdefer s.stop() catch {};
        if (want) |status| try expectFailure(status, "", &s, .{}) else try s.echo("x", .{});
        try testing.expectEqual(previous.len, f.requests());
        for (previous, f.seen.items) |p, *r| try testing.expectEqual(p, r.previous);
    }
    try s.stop();
}

test "client: a policy repeats a failed call and says how often it did" {
    const down: Action = .{ .fail = .{ .status = .unavailable } };
    try retried(&.{ down, .hang_up }, thrice, .{}, null, &.{ null, 1, 2 });
    try retried(&.{ down, down, down }, thrice, .{}, .unavailable, &.{ null, 1, 2 });
    // The transparent retry in between does not count.
    try retried(&.{ down, .{ .rst = .refused_stream } }, thrice, .{}, null, &.{ null, 1, 1 });
    // A status the policy does not name.
    try retried(&.{.{ .fail = .{ .status = .internal } }}, thrice, .{}, .internal, &.{null});
}

test "client: the server's pushback stops a retry or sets its time" {
    try retried(&.{.{ .fail = .{ .status = .unavailable, .pushback = "-1" } }}, thrice, .{}, .unavailable, &.{null});
    // The policy alone would wait ten minutes.
    const slow = policy(.{ .max_attempts = 2, .initial_backoff_ms = 600_000, .max_backoff_ms = 600_000, .retryable = &.{.unavailable} });
    try retried(&.{.{ .fail = .{ .status = .unavailable, .pushback = "1" } }}, slow, .{}, null, &.{ null, 1 });
}

test "client: failures use the throttle up, and a call that is not kept is not repeated" {
    const down: Action = .{ .fail = .{ .status = .unavailable } };
    var throttled = thrice;
    throttled.retry_throttling = .{ .max_tokens = 3, .token_ratio = 0.1 };
    // 3 to 2: above the half; 2 to 1: not.
    try retried(&.{ down, down, down }, throttled, .{}, .unavailable, &.{ null, 1 });
    try retried(&.{down}, thrice, .{ .max_retry_buffer_per_call = 4 }, .unavailable, &.{null});
    try retried(&.{down}, thrice, .{ .max_retry_buffer = 4 }, .unavailable, &.{null});
}

test "client: a call whose response has begun is not repeated" {
    var f: Fake = .{ .script = &.{.begin} };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .service_config = thrice });
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try testing.expectEqualStrings("begun", (try call.receive()).?);
        // Even what the server says it did not process.
        f.answer(0, .{ .rst = .refused_stream });
        try testing.expectError(error.Unavailable, call.receive());
        try testing.expectError(error.Unavailable, call.finish());
        try testing.expectError(error.CallEnded, call.sendMessage("late", true));
        try call.closeSend();
        try testing.expectEqual(0, call.retries());
        try testing.expectEqual(1, f.requests());
    }
    try s.stop();
}

test "client: a repeated call brings everything that was sent, whoever finds the loss" {
    // The first attempt fails at its head, while messages are still to come.
    for (0..2) |round| {
        var f: Fake = .{ .script = &.{ .{ .fail = .{ .status = .unavailable } }, .hang_up } };
        try f.start();
        defer f.stop();
        var s: Side = undefined;
        try s.to(&.{f.address}, .{ .service_config = thrice, .backoff = eager });
        {
            errdefer s.stop() catch {};
            var call = try s.client.start("/s.S/M", .{});
            defer call.deinit();
            // Round 1: another task waits for the answer all along.
            var head: ?Io.Future(grpc.ClientError!void) = if (round == 1) try s.io().concurrent(grpc.ClientCall.readHead, .{&call}) else null;
            errdefer if (head) |*h| h.cancel(s.io()) catch {};
            for ([_][]const u8{ "a", "bc", "" }) |m| {
                try call.sendMessage(m, false);
                sleepMs(s.io(), 2);
            }
            try call.closeSend();
            if (head) |*h| {
                const r = h.await(s.io());
                head = null;
                try r;
            }
            for ([_][]const u8{ "a", "bc", "" }) |m| try testing.expectEqualStrings(m, (try call.receive()).?);
            try testing.expectEqual(null, try call.receive());
            try call.finish();
            try testing.expectEqual(2, call.retries());
            try testing.expectEqual(3, f.requests());
            try testing.expectEqualStrings("\x00\x00\x00\x00\x01a" ++ "\x00\x00\x00\x00\x02bc" ++ "\x00\x00\x00\x00\x00", f.seen.items[2].body.items);
        }
        try s.stop();
    }
}

test "client: the service config sets the deadline, the wait and the limits of its method" {
    // Not by the script: the time may be over before the call is on the wire,
    // and the next one, which has no deadline, would be held in its place.
    var f: Fake = .{ .held_path = "/s.S/M" };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .service_config = .{ .methods = &.{
        .{ .names = &.{.{ .service = "s.S", .method = "M" }}, .timeout_ms = 30 },
        .{ .names = &.{.{ .service = "s.S" }}, .max_request_message_size = 4, .max_response_message_size = 6 },
        .{ .names = &.{.{ .service = "s.T" }}, .max_response_message_size = 2 },
    } } });
    {
        errdefer s.stop() catch {};
        try testing.expectError(error.DeadlineExceeded, s.echo("x", .{}));
        var call = try s.client.start("/s.S/Other", .{});
        defer call.deinit();
        try testing.expectError(error.SendMessageTooLarge, call.sendMessage("five!", true));
        try call.sendMessage("four", true);
        try testing.expectEqualStrings("four", (try call.receive()).?);
        var small = try s.client.start("/s.T/M", .{});
        defer small.deinit();
        try small.sendMessage("four", true);
        try testing.expectError(error.ResourceExhausted, small.receive());
    }
    try s.stop();
}

/// Counts what the hooks hear.
const Hook = struct {
    started: u32 = 0,
    finished: u32 = 0,
    last: grpc.Status = .ok,

    fn onStart(ctx: ?*anyopaque, path: []const u8, out: *grpc.ClientOutgoing) grpc.Error!void {
        const h: *Hook = @ptrCast(@alignCast(ctx.?));
        std.debug.assert(std.mem.eql(u8, path, "/s.S/M"));
        h.started += 1;
        try out.add(.{ .name = "authorization", .value = "token" });
    }

    fn onFinish(ctx: ?*anyopaque, _: []const u8, status: grpc.Status, _: []const u8) void {
        const h: *Hook = @ptrCast(@alignCast(ctx.?));
        h.finished += 1;
        h.last = status;
    }
};

test "client: the hooks run once for a call, however many attempts" {
    var f: Fake = .{ .script = &.{.{ .fail = .{ .status = .unavailable } }} };
    try f.start();
    defer f.stop();
    var hook: Hook = .{};
    const hooks = [_]grpc.ClientInterceptor{.{ .ctx = &hook, .on_start = Hook.onStart, .on_finish = Hook.onFinish }};
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .service_config = thrice, .call = .{ .interceptors = &hooks } });
    {
        errdefer s.stop() catch {};
        try s.echo("x", .{});
        try testing.expectEqual(2, f.requests());
        try testing.expectEqual(Hook{ .started = 1, .finished = 1, .last = .ok }, hook);
        s.client.close(0);
        // A call that could not even start has its end as well.
        try testing.expectError(error.Cancelled, s.echo("x", .{}));
        try testing.expectEqual(Hook{ .started = 2, .finished = 2, .last = .cancelled }, hook);
        try testing.expectError(error.ReservedMetadata, s.client.start("/s.S/M", .{ .metadata = &.{.{ .name = "te", .value = "x" }} }));
        try testing.expectEqual(2, hook.finished);
    }
    try s.stop();
}

// ── keepalive ───────────────────────────────────────────────────────────────

/// Below the floor that callers have.
fn hurry(s: *Side, ms: u64) void {
    s.client.keepalive_ms = ms;
}

test "client: keepalive finds a server that is gone, and leaves a quiet one alone" {
    var gone: Fake = .{ .deaf = true };
    try gone.start();
    defer gone.stop();
    var s: Side = undefined;
    try s.to(&.{gone.address}, .{ .keepalive = .{ .time_ms = 1, .timeout_ms = 60 } });
    {
        errdefer s.stop() catch {};
        try testing.expectEqual(grpc.Keepalive.min_time_ms, s.client.keepalive_ms);
        hurry(&s, 20);
        try expectFailure(.unavailable, "keepalive", &s, .{});
    }
    try s.stop();

    var quiet: Fake = .{ .script = &.{.hold} };
    try quiet.start();
    defer quiet.stop();
    try s.to(&.{quiet.address}, .{ .keepalive = .{ .time_ms = 1, .timeout_ms = patience_ms } });
    {
        errdefer s.stop() catch {};
        hurry(&s, 5);
        var call: Task = .{ .side = &s };
        try call.begin();
        var open = true;
        errdefer if (open) call.cancel() catch {};
        try eventually(s.io(), &quiet, Fake.pinged);
        quiet.answer(0, .ok);
        open = false;
        try call.end();
        try testing.expectEqual(1, quiet.accepted());
    }
    try s.stop();
}

test "client: without a call there is no PING, unless it is permitted" {
    for ([_]bool{ false, true }) |permitted| {
        var f: Fake = .{};
        try f.start();
        defer f.stop();
        var s: Side = undefined;
        try s.to(&.{f.address}, .{ .keepalive = .{ .time_ms = 1, .timeout_ms = patience_ms, .permit_without_calls = permitted } });
        {
            errdefer s.stop() catch {};
            // The call is over long before a PING is due.
            hurry(&s, 60_000);
            try s.echo("x", .{});
            s.client.mutex.lockUncancelable(s.io());
            hurry(&s, 5);
            s.client.changed.broadcast(s.io());
            s.client.mutex.unlock(s.io());
            if (permitted) try eventually(s.io(), &f, Fake.pinged) else {
                sleepMs(s.io(), 100);
                try testing.expectEqual(0, f.pings.load(.acquire));
            }
        }
        try s.stop();
    }
}

test "client: a server that calls the PINGs too many gets half of them" {
    // A8 wants both, the code and the words; the code alone is said of other things too.
    for ([_][]const u8{ "too_many_pings", "", "too_many_headers" }, [_]u64{ 30_000, 15_000, 15_000 }) |debug, want| {
        var f: Fake = .{};
        try f.start();
        defer f.stop();
        var s: Side = undefined;
        try s.to(&.{f.address}, .{ .keepalive = .{ .time_ms = 15_000 } });
        {
            errdefer s.stop() catch {};
            try s.echo("x", .{});
            f.goaway(0, 1, .enhance_your_calm, debug);
            try eventually(s.io(), &s, leftReady);
            try testing.expectEqual(want, s.client.keepalive_ms);
            try s.echo("x", .{});
            try testing.expectEqual(2, f.accepted());
        }
        try s.stop();
    }
}

test "client: a server that takes nothing does not hold up the calls for ever" {
    var f: Fake = .{ .deaf = true, .settings = .{ .initial_window_size = 1 << 30 } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .write_timeout_ms = 150 });
    {
        errdefer s.stop() catch {};
        // More than the sockets' buffers hold.
        const much = try gpa.alloc(u8, 32 << 20);
        defer gpa.free(much);
        @memset(much, 'm');
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        var other = try s.client.start("/s.S/M", .{});
        defer other.deinit();
        try testing.expectError(error.CallEnded, call.sendMessage(much, true));
        try testing.expectError(error.Unavailable, call.finish());
        try testing.expect(std.mem.find(u8, call.statusMessage(), "took nothing") != null);
        try testing.expectError(error.Unavailable, other.finish());
    }
    try s.stop();
}

fn writes(s: *Side) bool {
    const c = s.client;
    c.mutex.lockUncancelable(s.io());
    defer c.mutex.unlock(s.io());
    return c.conns.items.len == 1 and c.conns.items[0].sync.sending_since.load(.acquire) != 0;
}

test "client: a call that never left is made again without a policy, one that did is not" {
    var f: Fake = .{ .deaf = true, .deaf_links = 1, .script = &.{ .hold, .ok }, .settings = .{ .initial_window_size = 1 << 30 } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .write_timeout_ms = 1000, .backoff = eager });
    {
        errdefer s.stop() catch {};
        const much = try gpa.alloc(u8, 32 << 20);
        defer gpa.free(much);
        @memset(much, 'm');
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try eventually(s.io(), &f, Fake.sawOne);
        var up = try s.io().concurrent(grpc.ClientCall.sendMessage, .{ &call, much, true });
        defer up.cancel(s.io()) catch {};
        errdefer s.client.close(0);
        try eventually(s.io(), &s, writes);
        sleepMs(s.io(), 100); // until it is stuck
        var waits: Task = .{ .side = &s };
        try waits.begin();
        // The clock over the writes ends the connection.
        try testing.expectError(error.CallEnded, up.await(s.io()));
        try testing.expectError(error.Unavailable, call.finish());
        try waits.end();
        f.lock();
        defer f.unlock();
        try testing.expectEqual(2, f.seen.items.len);
        try testing.expectEqual(1, f.seen.items[1].link);
        try testing.expectEqual(null, f.seen.items[1].previous); // nobody saw an attempt before
    }
    try s.stop();
}

// ── calls beside others on one connection ───────────────────────────────────

test "client: deadline and cancelation hold from the first octet of a connection on" {
    // The connection is handed out before its own task reads for the first time.
    client_mod.late_reader_ms = 150;
    defer client_mod.late_reader_ms = 0;
    var f: Fake = .{ .script = &.{ .hold, .hold, .hold } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var late: Task = .{ .side = &s, .options = .{ .timeout = .fromMillis(30) } };
        try late.begin();
        const in_time = eventually(s.io(), &late, Task.isDone);
        const err = if (in_time) |_| late.end() else |_| late.cancel();
        try in_time;
        try testing.expectError(error.DeadlineExceeded, err);
    }
    try s.stop();

    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var given_up: Task = .{ .side = &s };
        var stays: Task = .{ .side = &s };
        try given_up.begin();
        try eventually(s.io(), &f, Fake.sawTwo);
        try stays.begin();
        var open = true;
        errdefer if (open) stays.cancel() catch {};
        for (0..patience_ms) |_| {
            if (f.requests() == 3) break;
            sleepMs(s.io(), 1);
        }
        try testing.expectError(error.Canceled, given_up.cancel());
        f.answer(2, .ok);
        open = false;
        try stays.end();
        try testing.expectEqual(2, f.accepted());
    }
    try s.stop();
}

test "client: while one call's message is stuck others keep their deadline, their cancelation and their answer" {
    var f: Fake = .{ .deaf = true, .settings = .{ .initial_window_size = 1 << 30 } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    // The clock over the writes is not what saves them.
    try s.to(&.{f.address}, .{ .write_timeout_ms = 10 * patience_ms });
    {
        errdefer s.stop() catch {};
        const much = try gpa.alloc(u8, 32 << 20);
        defer gpa.free(much);
        @memset(much, 'm');
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try eventually(s.io(), &f, Fake.sawOne);
        // The server's reads stop with the request it has seen; this one it has
        // not, but its answer comes.
        var answered = try s.client.start("/s.S/M", .{});
        defer answered.deinit();
        var up = try s.io().concurrent(grpc.ClientCall.sendMessage, .{ &call, much, true });
        defer up.cancel(s.io()) catch {};
        errdefer s.client.close(0);
        sleepMs(s.io(), 100); // until it is stuck; earlier is no failure

        try expectFailure(.deadline_exceeded, "", &s, .{ .timeout = .fromMillis(50) });
        var given_up: Task = .{ .side = &s };
        try given_up.begin();
        sleepMs(s.io(), 20);
        try testing.expectError(error.Canceled, given_up.cancel());
        {
            f.lock();
            defer f.unlock();
            const l = f.conns.items[0];
            try h2.encodeRstStream(gpa, &l.wire, answered.x.call.sid, .internal_error);
            f.flush(l);
        }
        try testing.expectError(error.Internal, answered.finish());

        // Nor is anybody held who closes the client.
        s.client.close(0);
        try testing.expectError(error.CallEnded, up.await(s.io()));
        try testing.expectError(error.Cancelled, call.finish());
    }
    try s.stop();
}

test "client: a message to a slow server ends at the call's deadline, not when all of it is taken" {
    var f: Fake = .{ .deaf = true, .drip = true, .settings = .{ .initial_window_size = 1 << 30 } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        const much = try gpa.alloc(u8, 48 << 20);
        defer gpa.free(much);
        @memset(much, 'm');
        var call = try s.client.start("/s.S/M", .{ .timeout = .fromMillis(100) });
        defer call.deinit();
        try testing.expectError(error.CallEnded, call.sendMessage(much, true));
        // It says nothing of time: with the clock per write the server had to
        // take all but what the sockets hold.
        try testing.expect(f.dripped.load(.acquire) < much.len / 2);
        try testing.expectError(error.DeadlineExceeded, call.finish());
    }
    try s.stop();
}

test "client: a call refused while its message waits for the window is made again" {
    // The connection that refuses stays open, and gives no more credit.
    var f: Fake = .{ .script = &.{ .refuse, .ok }, .settings = .{ .initial_window_size = 10 } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        try s.echo("a message longer than the window", .{ .timeout = .fromMillis(5000) });
        try testing.expectEqual(2, f.requests());
        try testing.expectEqual(null, f.seen.items[1].previous); // no attempt of the retry policy
    }
    try s.stop();
}

test "client: a send canceled in its message ends the call, in time and for good" {
    // A part of the message is out. What followed would be read as its rest.
    var f: Fake = .{ .script = &.{.hold}, .settings = .{ .initial_window_size = 10 }, .stingy = true };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .service_config = thrice });
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        var sending = try s.io().concurrent(grpc.ClientCall.sendMessage, .{ &call, "AAAAAAAAAAAA", false });
        const there = eventually(s.io(), &f, Fake.firstHasTen);
        try testing.expectError(error.Canceled, sending.cancel(s.io()));
        try there;
        f.grant(0, 1000);
        try testing.expectError(error.CallEnded, call.sendMessage("BBBB", true));
        try testing.expectError(error.CallEnded, call.closeSend());
        try testing.expectError(error.Cancelled, call.finish());
        try testing.expectEqual(grpc.Status.cancelled, call.status().?);
        try eventually(s.io(), &f, Fake.firstReset);
        try testing.expectEqualStrings("\x00\x00\x00\x00\x0cAAAAA", f.seen.items[0].body.items);
        try testing.expectEqual(1, f.requests()); // and no other attempt has it
    }
    try s.stop();
}

test "client: a send canceled before anything of its message is out leaves the call alone" {
    var f: Fake = .{ .script = &.{.hold}, .settings = .{ .initial_window_size = 10 }, .stingy = true };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        var first = try s.io().concurrent(grpc.ClientCall.sendMessage, .{ &call, "AAAAAAAAAAAA", false });
        defer first.cancel(s.io()) catch {};
        try eventually(s.io(), &f, Fake.firstHasTen);
        var second = try s.io().concurrent(grpc.ClientCall.sendMessage, .{ &call, "BBBB", false });
        sleepMs(s.io(), 20); // behind the first one; earlier is no failure
        try testing.expectError(error.Canceled, second.cancel(s.io()));
        f.grant(0, 1000);
        try first.await(s.io());
        try call.sendMessage("CC", true);
        try eventually(s.io(), &f, Fake.firstEnded);
        try testing.expectEqualStrings("\x00\x00\x00\x00\x0cAAAAAAAAAAAA\x00\x00\x00\x00\x02CC", f.seen.items[0].body.items);
        f.answer(0, .early);
        try call.finish();
    }
    try s.stop();
}

test "call: a send cut by a cancelation or the deadline ends the call" {
    for ([_]bool{ false, true }) |canceled| {
        var f: Fake = .{ .script = &.{ .early, .hold }, .settings = .{ .initial_window_size = 10 }, .stingy = true };
        try f.start();
        defer f.stop();
        var s: Side = undefined;
        try s.to(&.{f.address}, .{});
        {
            errdefer s.stop() catch {};
            {
                var first = try s.client.start("/s.S/M", .{});
                defer first.deinit();
                try first.finish();
            }
            const conn = s.client.conns.items[0];
            var call = try conn.channel.start("/s.S/M", .{});
            defer call.deinit();
            if (!canceled) {
                conn.sync.lock();
                defer conn.sync.unlock();
                conn.session.setDeadline(call.sid, .fromNow(s.io(), .{ .raw = .fromMilliseconds(50), .clock = .awake }));
            }
            var sending = try s.io().concurrent(grpc.Call.sendMessage, .{ &call, "AAAAAAAAAAAA", false });
            if (canceled) {
                try eventually(s.io(), &f, Fake.sawTwo);
                sleepMs(s.io(), 20); // until the window is shut
                try testing.expectError(error.Canceled, sending.cancel(s.io()));
            } else try testing.expectError(error.Timeout, sending.await(s.io()));
            f.grant(1, 1000);
            try testing.expectError(error.SendClosed, call.sendMessage("BBBB", true));
            try testing.expectError(error.SendClosed, call.closeSend());
            const want: grpc.Status = if (canceled) .cancelled else .deadline_exceeded;
            try testing.expectError(grpc.statusToError(want), call.readHead());
            try testing.expectEqual(null, try call.receive());
            try testing.expectError(grpc.statusToError(want), call.finish());
            // The connection is as good as before.
            try testing.expectEqual(0, s.client.conns.items[0].session.conn.streams.count());
        }
        try s.stop();
    }
}

test "client: a response that ends before the request leaves no stream behind" {
    // The limit is three; none of the five resets comes from the server.
    var f: Fake = .{ .script = &@as([5]Action, @splat(.early)), .settings = .{ .max_concurrent_streams = 3 } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        for (0..5) |_| {
            var call = try s.client.start("/s.S/M", .{ .timeout = .fromMillis(patience_ms) });
            defer call.deinit();
            try call.finish();
        }
        try eventually(s.io(), &f, Fake.noStreams);
        try testing.expectEqual(1, f.accepted());
    }
    try s.stop();
}

test "client: the end of a request needs no window, also not one below zero" {
    var f: Fake = .{ .script = &.{ .hold, .ok }, .settings = .{ .initial_window_size = 100 }, .stingy = true };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{});
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try call.sendMessage("01234", false);
        try eventually(s.io(), &f, Fake.firstHasTen);
        {
            f.lock();
            defer f.unlock();
            const l = f.conns.items[0];
            try h2.encodeSettings(gpa, &l.wire, .{ .initial_window_size = 0 });
            f.flush(l);
        }
        // Behind the SETTINGS on the wire, so they are folded when it is back.
        {
            var next = try s.client.start("/s.S/M", .{});
            defer next.deinit();
            try next.closeSend();
            try next.finish();
        }
        var ending = try s.io().concurrent(grpc.ClientCall.closeSend, .{&call});
        const ended = eventually(s.io(), &f, Fake.firstEnded);
        const err = if (ended) |_| ending.await(s.io()) else |_| ending.cancel(s.io());
        try ended;
        try err;
        try testing.expectEqual(0, f.empties);
        f.answer(0, .early);
        try call.finish();
    }
    try s.stop();
}

test "client: the metadata of a failed attempt are not the call's" {
    var f: Fake = .{ .script = &.{ .{ .fail = .{ .status = .unavailable } }, .hang_up } };
    try f.start();
    defer f.stop();
    var s: Side = undefined;
    try s.to(&.{f.address}, .{ .backoff = eager, .service_config = policy(.{ .max_attempts = 2, .initial_backoff_ms = 1, .max_backoff_ms = 1, .retryable = &.{.unavailable} }) });
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try testing.expectError(error.Unavailable, call.finish());
        try testing.expectEqual(2, f.requests());
        try testing.expectEqual(null, call.initialMetadata());
        try testing.expectEqual(null, call.metadataValue("grpc-message"));
        try testing.expect(std.mem.find(u8, call.statusMessage(), "connection was lost") != null);
    }
    try s.stop();
    // Of an attempt the call gives up on they are.
    var g: Fake = .{ .script = &.{.{ .fail = .{ .status = .aborted } }} };
    try g.start();
    defer g.stop();
    try s.to(&.{g.address}, .{ .service_config = thrice });
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try testing.expectError(error.Aborted, call.finish());
        try testing.expectEqualStrings("of the head", call.metadataValue("x-note").?);
    }
    try s.stop();
}

// ── addresses that change, and an Io or an allocator that gives nothing ─────

test "client: new addresses are dialed at once, whatever became of the old ones" {
    var f: Fake = .{};
    try f.start();
    defer f.stop();
    // It takes connections, in the backlog, and never says a word.
    var mute_io: Io.Threaded = .init(gpa, .{});
    defer mute_io.deinit();
    const any: grpc.Address = .{ .ip4 = .loopback(0) };
    var mute = any.listen(mute_io.io(), .{}) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer mute.deinit(mute_io.io());

    const Old = enum { refused, dialing, lost_by_us };
    for ([_]grpc.Balancing{ .pick_first, .round_robin }) |balancing| for ([_]Old{ .refused, .dialing, .lost_by_us }) |old| {
        var held: Fake = .{ .script = &.{.hold} };
        try held.start();
        defer held.stop();
        const before: grpc.Address = switch (old) {
            .refused => .{ .ip4 = .loopback(1) },
            .dialing => mute.socket.address,
            .lost_by_us => held.address,
        };
        var s: Side = undefined;
        try s.to(&.{before}, .{ .balancing = balancing, .backoff = .{ .base_ms = 10 * patience_ms, .max_ms = 10 * patience_ms, .min_connect_timeout_ms = 10 * patience_ms } });
        {
            errdefer s.stop() catch {};
            const options: grpc.ClientCallOptions = .{ .wait_for_ready = true, .timeout = .fromMillis(patience_ms) };
            var running: Task = .{ .side = &s, .options = options };
            if (old == .refused) try expectFailure(.unavailable, "ConnectionRefused", &s, .{});
            try running.begin();
            var open = true;
            errdefer if (open) running.cancel() catch {};
            if (old == .lost_by_us)
                try eventually(s.io(), &held, Fake.sawOne)
            else
                sleepMs(s.io(), 20); // into the wait; earlier is no failure
            try s.client.updateAddresses(&.{f.address});
            if (old == .lost_by_us) {
                try s.echo("new", options);
                open = false;
                try testing.expectError(error.Canceled, running.cancel());
            } else {
                open = false;
                try running.end();
            }
        }
        try s.stop();
    };
}

test "client: an Io without a task to give is asked again, not without a pause" {
    var few: Io.Threaded = .init(gpa, .{ .concurrent_limit = .nothing });
    defer few.deinit();
    var f: Fake = .{};
    try f.start();
    defer f.stop();
    const Caller = struct {
        fn run(c: *Client, ms: u32, err: *?anyerror) void {
            var failure: grpc.Failure = .{};
            defer failure.deinit(gpa);
            var reply = c.unary(Text, Text, "/s.S/M", .{ .text = "x" }, .{ .wait_for_ready = true, .timeout = .fromMillis(ms), .failure = &failure }) catch |e| {
                err.* = e;
                return;
            };
            reply.deinit();
        }
    };
    const c = try Client.init(gpa, few.io(), "test.invalid:1", .{ .addresses = &.{f.address}, .backoff = .{ .base_ms = 40, .max_ms = 40, .jitter = 0 } });
    var errs: [2]?anyerror = @splat(null);
    const began = conn_mod.nowMs(f.io());
    {
        var threads: [2]std.Thread = undefined;
        for (&threads, &errs) |*t, *e| t.* = try std.Thread.spawn(.{}, Caller.run, .{ c, 200, e });
        for (&threads) |*t| t.join();
    }
    for (errs) |e| try testing.expectEqual(@as(?anyerror, error.DeadlineExceeded), e);
    const tries = c.no_task_failures;
    const room = @divTrunc(conn_mod.nowMs(f.io()) - began, 40) + 2; // the pauses are of 40 ms
    // Once it has one, the call that waits gets its connection.
    var err: ?anyerror = null;
    const thread = try std.Thread.spawn(.{}, Caller.run, .{ c, patience_ms, &err });
    sleepMs(f.io(), 60);
    {
        few.mutex.lockUncancelable(few.io());
        defer few.mutex.unlock(few.io());
        few.concurrent_limit = .unlimited;
    }
    thread.join();
    c.deinit();
    try testing.expect(tries >= 1 and tries <= room);
    try testing.expectEqual(null, err);
}

/// Gives nothing while `fail` is set.
const Tight = struct {
    fail: std.atomic.Value(bool) = .init(false),

    fn allocator(t: *Tight) std.mem.Allocator {
        return .{ .ptr = t, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn fails(ctx: *anyopaque) bool {
        const t: *Tight = @ptrCast(@alignCast(ctx));
        return t.fail.load(.acquire);
    }

    fn alloc(ctx: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        return if (fails(ctx)) null else gpa.rawAlloc(n, a, ra);
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        return !fails(ctx) and gpa.rawResize(m, a, n, ra);
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        return if (fails(ctx)) null else gpa.rawRemap(m, a, n, ra);
    }

    fn free(_: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        gpa.rawFree(m, a, ra);
    }
};

test "client: without memory between two attempts the call still ends with a status" {
    var f: Fake = .{ .script = &.{.hold} };
    try f.start();
    defer f.stop();
    var tight: Tight = .{};
    var s: Side = undefined;
    s.threaded = .init(gpa, .{});
    s.client = try .init(tight.allocator(), s.threaded.io(), "test.invalid:1", .{ .addresses = &.{f.address}, .backoff = .{ .base_ms = 300 }, .service_config = thrice });
    {
        errdefer s.stop() catch {};
        var call = try s.client.start("/s.S/M", .{});
        defer call.deinit();
        try eventually(s.io(), &f, Fake.sawOne);
        tight.fail.store(true, .release);
        while (call.x.arena.allocator().create(u8)) |_| {} else |_| {} // what it has left
        f.answer(0, .hang_up);
        const first = call.receive();
        tight.fail.store(false, .release);
        try testing.expectError(error.Unavailable, first);
        try testing.expectEqual(grpc.Status.unavailable, call.status().?);
        try testing.expectError(error.Unavailable, call.receive());
    }
    try s.stop();
}

// ── against this module's server, on many tasks ─────────────────────────────

/// `http.Server` with a router, over TLS or not. In place.
const Rig = struct {
    threaded: Io.Threaded,
    router: grpc.Router,
    pool: *grpc.HandlerPool,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    tls: tlsserver.Config,
    server: http.Server,
    thread: std.Thread,
    secure: bool,

    const services = [_]grpc.Service{.{ .name = "s.S", .methods = &.{
        M.unary("M", echoOne),
        M.bidiStreaming("Bidi", echoAll),
        M.bidiStreaming("Wait", waitForEnd),
    } }};

    fn echoOne(c: *grpc.ServerCall, req: Text) anyerror!Text {
        return .{ .text = try c.arena.dupe(u8, req.text) };
    }

    fn echoAll(st: *M.Stream) anyerror!void {
        while (try st.receive()) |r| {
            var in = r;
            defer in.deinit();
            try st.send(in.value);
        }
    }

    fn waitForEnd(st: *M.Stream) anyerror!void {
        while (try st.receive()) |r| {
            var in = r;
            in.deinit();
        }
    }

    fn start(r: *Rig, alpn: ?[]const []const u8) !void {
        return r.startWith(alpn, 8, &services, null, &.{});
    }

    fn startWith(
        r: *Rig,
        alpn: ?[]const []const u8,
        workers: usize,
        served: []const grpc.Service,
        context: ?*anyopaque,
        interceptors: []const grpc.Interceptor,
    ) !void {
        if (comptime !http.Server.tls_enabled) if (alpn != null) return error.SkipZigTest;
        r.threaded = .init(gpa, .{});
        errdefer r.threaded.deinit();
        const io = r.threaded.io();
        r.pool = try .init(gpa, io, .{ .workers = workers });
        errdefer r.pool.deinit();
        r.router = .{ .gpa = gpa, .services = served, .pool = r.pool, .context = context, .interceptors = interceptors };
        var o = r.router.httpOptions(.{ .handler = grpc.handleHttp });
        r.secure = alpn != null;
        if (alpn) |names| {
            const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
            try tlsserver.keys.CertKeyPair.fromPem(&r.pair, gpa, kv.cert_pem, kv.key_pem);
            r.identity = r.pair.certifiedKey();
            r.tls = .{ .certificate = .{ .fixed = &r.identity }, .random = undefined, .alpn_protocols = names };
            if (comptime http.Server.tls_enabled) o.tls = .{ .config = &r.tls };
        }
        errdefer if (r.secure) r.pair.deinit(gpa);
        r.server = .init(io, gpa, o);
        errdefer r.server.deinit();
        r.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        r.thread = try std.Thread.spawn(.{}, serve, .{&r.server});
    }

    fn serve(server: *http.Server) void {
        server.serve() catch {};
    }

    fn address(r: *Rig) grpc.Address {
        return .{ .ip4 = .loopback(r.server.boundAddress().getPort()) };
    }

    /// The certificate as the only one that is trusted.
    fn bundle(r: *Rig) !http.Client.CaBundle {
        var b: http.Client.CaBundle = .{ .scanned = true };
        errdefer b.deinit(gpa);
        try b.bundle.bytes.appendSlice(gpa, r.identity.chain[0]);
        try b.bundle.parseCert(gpa, 0, Io.Clock.real.now(r.threaded.io()).toSeconds());
        return b;
    }

    fn stop(r: *Rig) void {
        r.server.shutdown();
        r.thread.join();
        r.pool.deinit();
        r.server.deinit();
        if (r.secure) r.pair.deinit(gpa);
        r.threaded.deinit();
    }
};

test "server: health Watch ends when its client resets the stream, and the pool's only worker is free again" {
    // A client that opens Watch without a deadline and goes away must not keep
    // the handler: the status may not change for days, and under a
    // HandlerPool every such call holds a worker that no other RPC gets.
    var hio: Io.Threaded = .init(gpa, .{});
    defer hio.deinit();
    var h = grpc.Health.init(hio.io(), gpa);
    defer h.deinit();
    try h.set("svc", .serving);
    const Seen = struct {
        var watch_status: std.atomic.Value(u32) = .init(std.math.maxInt(u32));
        fn after(_: ?*anyopaque, c: *grpc.ServerCall) void {
            if (std.mem.eql(u8, c.method, "Watch")) watch_status.store(@backingInt(c.status), .release);
        }
    };
    Seen.watch_status.store(std.math.maxInt(u32), .release);
    var r: Rig = undefined;
    try r.startWith(null, 1, &.{grpc.health.service_from_context}, &h, &.{.{ .after = Seen.after }});
    defer r.stop();
    // Runs before `r.stop`: a Watch that nothing ended would hold it.
    defer h.shutdown();

    const Req = grpc.health.HealthCheckRequest;
    const Resp = grpc.health.HealthCheckResponse;
    var s: Side = undefined;
    try s.to(&.{r.address()}, .{});
    {
        errdefer s.stop() catch {};
        {
            var watch = try grpc.ClientStream(Req, Resp).start(s.client, "/grpc.health.v1.Health/Watch", .{});
            defer watch.deinit(); // not finished: RST_STREAM(CANCEL)
            try watch.send(.{ .service = "svc" });
            try watch.closeSend();
            var first = (try watch.receive()).?;
            defer first.deinit();
            try testing.expectEqual(grpc.health.ServingStatus.serving, first.value.status);
        }
        // The handler is in its wait, on the only worker. This call gets that
        // worker when Watch gives it back, which is within one tick of the wait.
        var reply = try s.client.unary(Req, Resp, "/grpc.health.v1.Health/Check", .{ .service = "svc" }, .{
            .timeout = .fromMillis(4000),
        });
        defer reply.deinit();
        try testing.expectEqual(grpc.health.ServingStatus.serving, reply.value.status);
        // What an interceptor sees of the abandoned call: CANCELLED, as grpc-go
        // reports a context that its client cancelled.
        try testing.expectEqual(@as(u32, @backingInt(grpc.Status.cancelled)), Seen.watch_status.load(.acquire));
        // Nothing was said after the first status: the watch did not end by a change.
        h.mutex.lockUncancelable(h.io);
        const delivered = h.delivered;
        h.mutex.unlock(h.io);
        try testing.expectEqual(@as(u64, 1), delivered);
    }
    try s.stop();
}

fn openFds() !usize {
    var d = try Io.Dir.cwd().openDir(testing.io, "/proc/self/fd", .{ .iterate = true });
    defer d.close(testing.io);
    var it = d.iterate();
    var n: usize = 0;
    while (try it.next(testing.io)) |_| n += 1;
    return n;
}

/// A handler that asks `clientGone` at three moments and says what it heard.
const WebAsk = struct {
    const unset: u8 = 2;
    var io: Io = undefined;
    var before_body: std.atomic.Value(u8) = .init(unset);
    var alive: std.atomic.Value(u8) = .init(unset);
    var after_close: std.atomic.Value(u8) = .init(unset);

    fn run(c: *grpc.ServerCall) anyerror!void {
        // The body is still owed: nothing can be said, and nothing is decided.
        before_body.store(@intFromBool(c.clientGone()), .release);
        while (try c.receive()) |_| {}
        // Read to its end: the watch starts now, and the client is there.
        alive.store(@intFromBool(c.clientGone()), .release);
        // The test closes its side when it sees that answer.
        var waited: u32 = 0;
        while (!c.clientGone() and waited < 3000) : (waited += 5) sleepMs(io, 5);
        after_close.store(@intFromBool(c.clientGone()), .release);
    }

    fn answered(which: *std.atomic.Value(u8)) bool {
        return which.load(.acquire) != unset;
    }
};

test "server: Call.clientGone over HTTP/1.1 (gRPC-Web) waits for the body, then follows the socket, and leaves no descriptor behind" {
    _ = try openFds(); // whatever the first look itself opens stays out of the count
    const fds_before = try openFds();
    {
        var r: Rig = undefined;
        try r.startWith(null, 1, &.{.{ .name = "web.S", .methods = &.{grpc.Method.raw("Ask", WebAsk.run)} }}, null, &.{});
        defer r.stop();
        const io = r.threaded.io();
        WebAsk.io = io;
        for ([_]*std.atomic.Value(u8){ &WebAsk.before_body, &WebAsk.alive, &WebAsk.after_close }) |v| v.store(WebAsk.unset, .release);

        const stream = try r.address().connect(io, .{ .mode = .stream });
        var open = true;
        defer if (open) stream.close(io);
        {
            var wbuf: [256]u8 = undefined;
            var sw = stream.writer(io, &wbuf);
            // One message of three octets: flag, length, payload.
            try sw.interface.writeAll("POST /web.S/Ask HTTP/1.1\r\nHost: t\r\nContent-Type: application/grpc-web\r\n" ++
                "Content-Length: 8\r\n\r\n" ++ "\x00\x00\x00\x00\x03abc");
            try sw.interface.flush();
        }
        try eventually(io, &WebAsk.alive, WebAsk.answered);
        stream.close(io);
        open = false;
        try eventually(io, &WebAsk.after_close, WebAsk.answered);

        try testing.expectEqual(@as(u8, 0), WebAsk.before_body.load(.acquire));
        try testing.expectEqual(@as(u8, 0), WebAsk.alive.load(.acquire));
        try testing.expectEqual(@as(u8, 1), WebAsk.after_close.load(.acquire));
    }
    // The watch's eventfd and task ended with the call.
    try testing.expectEqual(fds_before, try openFds());
}

test "client: one task sends while another receives, and flow control holds the sender" {
    var r: Rig = undefined;
    try r.start(null);
    defer r.stop();
    var s: Side = undefined;
    try s.to(&.{r.address()}, .{});
    {
        errdefer s.stop() catch {};
        var call = try grpc.ClientStream(Text, Text).start(s.client, "/s.S/Bidi", .{});
        defer call.deinit();
        const Sender = struct {
            const count = 60;
            fn text(buf: []u8, i: usize) []const u8 {
                const out = buf[0 .. 1 + i * 997 % buf.len];
                @memset(out, 'a' + @as(u8, @intCast(i % 26)));
                return out;
            }
            fn run(c: *grpc.ClientStream(Text, Text)) anyerror!void {
                const buf = try gpa.alloc(u8, 40_000);
                defer gpa.free(buf);
                for (0..count) |i| try c.send(.{ .text = text(buf, i) });
                try c.closeSend();
            }
        };
        var sending = try s.io().concurrent(Sender.run, .{&call});
        errdefer sending.cancel(s.io()) catch {};
        const buf = try gpa.alloc(u8, 40_000);
        defer gpa.free(buf);
        for (0..Sender.count) |i| {
            var got = (try call.receive()).?;
            defer got.deinit();
            try testing.expectEqualStrings(Sender.text(buf, i), got.value.text);
        }
        try testing.expect(try call.receive() == null);
        try call.finish();
        try sending.await(s.io());
    }
    try s.stop();
}

test "client: calls on many threads, and close(0) in the middle of them" {
    var r: Rig = undefined;
    try r.start(null);
    defer r.stop();
    const Caller = struct {
        done: std.atomic.Value(u32) = .init(0),
        odd: std.atomic.Value(u32) = .init(0),
        fn run(k: *@This(), side: *Side) void {
            while (true) {
                var why: grpc.Failure = .{};
                defer why.deinit(gpa);
                side.echo("in turn", .{ .failure = &why }) catch |err| {
                    if (err != error.Cancelled) {
                        std.debug.print("a call ended with {t}: {s}\n", .{ err, why.message });
                        _ = k.odd.fetchAdd(1, .monotonic);
                    }
                    return;
                };
                _ = k.done.fetchAdd(1, .monotonic);
            }
        }
        fn many(k: *@This()) bool {
            return k.done.load(.monotonic) >= 200;
        }
    };
    // Each round finds the calls in another place.
    for (0..8) |_| {
        var s: Side = undefined;
        try s.to(&.{r.address()}, .{});
        var caller: Caller = .{};
        var threads: [8]std.Thread = undefined;
        var n: usize = 0;
        {
            defer for (threads[0..n]) |t| t.join();
            defer s.client.close(0);
            while (n < threads.len) : (n += 1) threads[n] = try std.Thread.spawn(.{}, Caller.run, .{ &caller, &s });
            try eventually(s.io(), &caller, Caller.many);
        }
        try s.stop();
        try testing.expectEqual(0, caller.odd.load(.monotonic));
    }
}

test "client: calls in other threads outlive deinit" {
    var r: Rig = undefined;
    try r.start(null);
    defer r.stop();
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const address = r.address();
    const client: *Client = try .init(gpa, threaded.io(), "test.invalid:1", .{ .addresses = &.{address} });
    const Waiter = struct {
        call: grpc.ClientCall,
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            defer w.call.deinit();
            if (w.call.receive()) |_| {} else |err| w.err = err;
        }
    };
    var waiters: [6]Waiter = undefined;
    var n: usize = 0;
    var threads: [6]std.Thread = undefined;
    {
        defer for (threads[0..n]) |t| t.join();
        defer client.deinit();
        while (n < waiters.len) : (n += 1) {
            waiters[n] = .{ .call = try client.start("/s.S/Wait", .{}) };
            threads[n] = try std.Thread.spawn(.{}, Waiter.run, .{&waiters[n]});
        }
    }
    for (&waiters) |*w| try testing.expectEqual(error.Cancelled, w.err.?);
}

// ── TLS ─────────────────────────────────────────────────────────────────────

test "client: over TLS with the certificate checked against the target's name" {
    var r: Rig = undefined;
    try r.start(&.{ "h2", "http/1.1" });
    defer r.stop();
    var ca = try r.bundle();
    defer ca.deinit(gpa);
    const there = [_]grpc.Address{r.address()};
    var s: Side = undefined;
    try s.start("localhost:9", .{ .addresses = &there, .tls = .{ .trust = .{ .bundle = &ca } } });
    {
        errdefer s.stop() catch {};
        for (0..3) |_| try s.echo("sealed", .{});
    }
    try s.stop();

    // The address is the same, the name is another one: no connection, and
    // nothing of the call was sent. An authority of its own is checked too.
    for ([_]grpc.ClientOptions{
        .{ .addresses = &there, .tls = .{ .trust = .{ .bundle = &ca } } },
        .{ .addresses = &there, .tls = .{ .trust = .{ .bundle = &ca } }, .authority = "other.test" },
    }, [_][]const u8{ "other.test:9", "localhost:9" }) |o, target| {
        try s.start(target, o);
        {
            errdefer s.stop() catch {};
            try expectFailure(.unavailable, "HostMismatch", &s, .{});
        }
        try s.stop();
    }
}

test "client: a TLS server that does not choose h2 is a failed connection" {
    // One that has no h2, and one that knows nothing of ALPN.
    for ([_][]const []const u8{ &.{"http/1.1"}, &.{} }) |alpn| {
        var r: Rig = undefined;
        try r.start(alpn);
        defer r.stop();
        var s: Side = undefined;
        try s.to(&.{r.address()}, .{ .tls = .{ .trust = .insecure_no_verify } });
        {
            errdefer s.stop() catch {};
            var failure: grpc.Failure = .{};
            defer failure.deinit(gpa);
            try testing.expectError(error.Unavailable, s.echo("x", .{ .failure = &failure }));
            // Either end may be the one that gives up.
            if (std.mem.find(u8, failure.message, "NoHttp2") == null and std.mem.find(u8, failure.message, "TlsAlert") == null) {
                std.debug.print("message: {s}\n", .{failure.message});
                return error.TestUnexpectedMessage;
            }
            try testing.expectEqual(.transient_failure, s.client.state());
        }
        try s.stop();
    }
}

test "client: what cannot be a target, a policy or an authority is refused at init" {
    const io = testing.io;
    try testing.expectError(error.InvalidTarget, Client.init(gpa, io, "unix:/tmp/x", .{}));
    try testing.expectError(error.InvalidAuthority, Client.init(gpa, io, "a:1", .{ .authority = "a b" }));
    try testing.expectError(error.InvalidOptions, Client.init(gpa, io, "a:1", .{ .addresses = &.{} }));
    try testing.expectError(error.InvalidBackoff, Client.init(gpa, io, "a:1", .{ .backoff = .{ .base_ms = 0 } }));
    try testing.expectError(error.InvalidServiceConfig, Client.init(gpa, io, "a:1", .{ .service_config = .{ .retry_throttling = .{ .max_tokens = 0, .token_ratio = 1 } } }));
    // The addresses a target gives are the client's, IPv6 in brackets too.
    const c: *Client = try .init(gpa, io, "ipv6:[::1]:5,[::1]:6", .{ .balancing = .round_robin });
    defer c.deinit();
    try testing.expectEqual(2, c.subs.items.len);
    try testing.expectEqualStrings("::1", c.cfg.server_name);
}
