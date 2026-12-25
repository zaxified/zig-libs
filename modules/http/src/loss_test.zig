// SPDX-License-Identifier: MIT

//! What arrived is delivered before the loss is told (HTTP/2, both sides): the
//! octets received before a RST_STREAM or before the end of the connection, and
//! then an error, never an end. HTTP/1.1 does so by itself, and Go's HTTP/2
//! (`pipe.CloseWithError`).

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const h2_client = @import("h2_client.zig");
const Server = @import("Server.zig");
const send_test = @import("h2_send_test.zig");
const Rig = send_test.Rig;
const patience_ms = send_test.patience_ms;
const RequestPreview = @import("mux.zig").RequestPreview;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Reads the first octet of its body, or of its tunnel, and the rest when it is let.
const Late = struct {
    io: std.Io = undefined,
    /// It has the first octet.
    first: std.atomic.Value(bool) = .init(false),
    /// It may read on.
    go: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
    /// Cut its own reads before it reads on.
    shutdown: bool = false,
    got: [64]u8 = undefined,
    len: usize = 0,
    how: ?anyerror = null,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const l: *Late = @ptrCast(@alignCast(req.context.?));
        defer l.done.store(true, .release);
        var in = req.reader();
        if (req.connect_protocol != null) {
            try rw.upgrade("websocket");
            const up = req.upgraded(rw).?;
            in = up.reader;
            if (l.shutdown) up.shutdown();
        }
        if (!l.shutdown) {
            l.got[0] = try in.takeByte();
            l.len = 1;
        }
        l.first.store(true, .release);
        try await(l.io, &l.go);
        while (true) {
            const b = in.takeByte() catch |err| {
                l.how = err;
                return;
            };
            l.got[l.len] = b;
            l.len += 1;
        }
    }

    fn text(l: *const Late) []const u8 {
        return l.got[0..l.len];
    }
};

fn await(io: std.Io, flag: *const std.atomic.Value(bool)) !void {
    for (0..patience_ms) |_| {
        if (flag.load(.acquire)) return;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

fn always(_: ?*anyopaque, _: RequestPreview) bool {
    return true;
}

/// One stream with `Late` behind it: what the client says first, then what
/// follows while the handler does not read.
fn late(l: *Late, fields: []const hpack.Field, then: *const fn (r: *Rig, id: u31) anyerror!void) !void {
    var r: Rig = undefined;
    try r.start(.{ .handler = Late.handler, .context = l, .stream_request = always, .websocket = true });
    defer r.stop();
    l.io = r.io;
    errdefer l.go.store(true, .release);
    const id = try r.conn.startStream(&r.wire, fields, false);
    try r.conn.sendData(&r.wire, id, "abc", false);
    try r.send();
    try await(r.io, &l.first);
    try then(&r, id);
    // The answer to this one shows that the server has read all of it.
    try r.conn.sendPing(&r.wire, @splat('p'));
    try r.send();
    while (r.acks == 0) try r.receive();
    l.go.store(true, .release);
    try await(r.io, &l.done);
}

const post = [_]hpack.Field{
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":authority", .value = "t" },
};
const websocket = [_]hpack.Field{
    .{ .name = ":method", .value = "CONNECT" },
    .{ .name = ":protocol", .value = "websocket" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":authority", .value = "t" },
};

fn moreThenReset(r: *Rig, id: u31) anyerror!void {
    try r.conn.sendData(&r.wire, id, "defgh", false);
    try r.conn.sendRstStream(&r.wire, id, .cancel);
}

fn endThenReset(r: *Rig, id: u31) anyerror!void {
    try r.conn.sendData(&r.wire, id, "defgh", true);
    try r.conn.sendRstStream(&r.wire, id, .cancel);
}

fn more(r: *Rig, id: u31) anyerror!void {
    try r.conn.sendData(&r.wire, id, "defgh", false);
}

test "server: a body and a tunnel that the client reset are read as far as they came, then fail" {
    for ([_][]const hpack.Field{ &post, &websocket }) |fields| {
        var l: Late = .{};
        try late(&l, fields, moreThenReset);
        try testing.expectEqualStrings("abcdefgh", l.text());
        try testing.expectEqual(@as(?anyerror, error.ReadFailed), l.how);
    }
}

test "server: a body and a tunnel that were whole before the reset end as whole ones" {
    for ([_][]const hpack.Field{ &post, &websocket }) |fields| {
        var l: Late = .{};
        try late(&l, fields, endThenReset);
        try testing.expectEqualStrings("abcdefgh", l.text());
        try testing.expectEqual(@as(?anyerror, error.EndOfStream), l.how);
    }
}

test "server: a body longer than declared is read as far as it was right, then fails" {
    var l: Late = .{};
    try late(&l, &(post ++ .{hpack.Field{ .name = "content-length", .value = "5" }}), more);
    try testing.expectEqualStrings("abc", l.text());
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), l.how);
}

test "server: a body shorter than declared is read as far as it came, then fails, whatever its last frame says" {
    var l: Late = .{};
    try late(&l, &(post ++ .{hpack.Field{ .name = "content-length", .value = "9" }}), endThenReset);
    try testing.expectEqualStrings("abcdefgh", l.text());
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), l.how);
}

test "server: a handler that shut its tunnel gets nothing more of it" {
    var l: Late = .{ .shutdown = true };
    try late(&l, &websocket, more);
    try testing.expectEqualStrings("", l.text());
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), l.how);
}

test "server: a body whose end came together with the end of the connection is whole" {
    // The handler waits when both arrive. Who is first is the scheduler's
    // choice, so more than once.
    for (0..40) |_| {
        var l: Late = .{};
        l.go.store(true, .release);
        var r: Rig = undefined;
        try r.start(.{ .handler = Late.handler, .context = &l, .stream_request = always });
        defer r.stop();
        l.io = r.io;
        const id = try r.request("POST", "/", false);
        try r.conn.sendData(&r.wire, id, "abc", false);
        try r.send();
        try await(r.io, &l.first);
        try r.conn.sendData(&r.wire, id, "defgh", true);
        // The reader of the connection sees both at once.
        r.to_server.mutex.lockUncancelable(r.io);
        const kept = r.to_server.data.appendSlice(testing.allocator, r.wire.items);
        r.to_server.closed = true;
        r.to_server.mutex.unlock(r.io);
        try kept;
        r.wire.clearRetainingCapacity();
        try await(r.io, &l.done);
        try testing.expectEqualStrings("abcdefgh", l.text());
        try testing.expectEqual(@as(?anyerror, error.EndOfStream), l.how);
    }
}

/// A request of a client session, and what the server says to it in one piece.
const Answered = struct {
    in: Reader,
    out: Writer,
    out_buf: [4096]u8,
    s: h2_client.Session,
    server: h2.Connection,
    wire: std.ArrayList(u8),
    id: u31,

    fn start(a: *Answered) !void {
        const gpa = testing.allocator;
        a.in = .fixed("");
        a.out = .fixed(&a.out_buf);
        a.s = try .init(gpa, &a.in, &a.out, .{});
        errdefer a.s.deinit();
        a.id = try a.s.request(.get, "/", .{ .authority = "t" });
        a.server = .init(gpa, .server, .{});
        errdefer a.server.deinit();
        a.wire = .empty;
        var events: std.ArrayList(h2.Event) = .empty;
        defer {
            for (events.items) |*ev| ev.deinit(gpa);
            events.deinit(gpa);
        }
        try a.server.sendPreface(&a.wire);
        try a.server.recv(a.out.buffered(), &a.wire, &events);
        try a.server.sendHeaders(&a.wire, a.id, &.{.{ .name = ":status", .value = "200" }}, false);
        try a.server.sendData(&a.wire, a.id, "abcdefgh", false);
    }

    fn stop(a: *Answered) void {
        a.wire.deinit(testing.allocator);
        a.server.deinit();
        a.s.deinit();
    }

    /// The head, the octets, and what comes in place of the end.
    fn expect(a: *Answered, loss: h2_client.Error) !void {
        a.in = .fixed(a.wire.items);
        try testing.expectEqual(200, (try a.s.awaitHead(a.id)).status);
        var buf: [5]u8 = undefined;
        try testing.expectEqualStrings("abcde", buf[0..try a.s.readBody(a.id, &buf)]);
        try testing.expectEqualStrings("fgh", buf[0..try a.s.readBody(a.id, &buf)]);
        try testing.expectError(loss, a.s.readBody(a.id, &buf));
    }
};

test "client: an answer that the server reset is read as far as it came, then fails" {
    var a: Answered = undefined;
    try a.start();
    defer a.stop();
    try a.server.sendRstStream(&a.wire, a.id, .internal_error);
    try a.expect(error.StreamReset);
    try testing.expectEqual(@as(?h2.ErrorCode, .internal_error), a.s.last_reset_code);
}

test "client: an answer that came with what broke the connection is read as far as it came, then fails" {
    {
        var a: Answered = undefined;
        try a.start();
        defer a.stop();
        // Its answer finds no room.
        try a.server.sendPing(&a.wire, @splat('p'));
        a.out.buffer = a.out.buffer[0..a.out.end];
        try a.expect(error.WriteFailed);
    }
    {
        var a: Answered = undefined;
        try a.start();
        defer a.stop();
        // DATA on no stream at all.
        try a.wire.appendSlice(testing.allocator, &.{ 0, 0, 1, 0, 0, 0, 0, 0, 0, 'x' });
        try a.expect(error.ProtocolError);
    }
    {
        var a: Answered = undefined;
        try a.start();
        defer a.stop();
        try a.expect(error.ConnectionClosed);
    }
}

test "client: a buffered answer that was cut is not an answer" {
    var a: Answered = undefined;
    try a.start();
    defer a.stop();
    try a.server.sendRstStream(&a.wire, a.id, .no_error);
    a.in = .fixed(a.wire.items);
    try testing.expectError(error.StreamReset, a.s.awaitResponse(a.id));
}

test "client: an answer with a malformed trailer section is refused before its octets" {
    var a: Answered = undefined;
    try a.start();
    defer a.stop();
    try a.server.sendHeaders(&a.wire, a.id, &.{.{ .name = "bad name", .value = "x" }}, true);
    a.in = .fixed(a.wire.items);
    var buf: [5]u8 = undefined;
    try testing.expectError(error.MalformedResponse, a.s.readBody(a.id, &buf));
}
