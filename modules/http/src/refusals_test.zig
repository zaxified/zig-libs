// SPDX-License-Identifier: MIT

//! What `on_error` hears of a request that is refused and of a client that breaks the rules of HTTP/2: each name of
//! `Server.RefusedError` that HTTP/1.1 and HTTP/2 can give, once, with the status that went out. `http3` has the same
//! for HTTP/3.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const gzip = @import("gzip.zig");
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const hpack = @import("hpack.zig");
const httptest = @import("httptest.zig");
const Server = @import("Server.zig");
const Rig = @import("h2_send_test.zig").Rig;
const Pool = @import("left_tunnel_test.zig").Pool;
const Starve = @import("own_answers_test.zig").Starve;

/// `Server.max_normalized_path`.
const max_path = 2 * 1024;

const Heard = struct {
    events: [32]Event = undefined,
    n: usize = 0,

    const Event = struct { kind: Server.ErrorKind, err: ?anyerror, status: u16 };

    fn hook(ctx: ?*anyopaque, kind: Server.ErrorKind, err: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const h: *Heard = @ptrCast(@alignCast(ctx.?));
        if (h.n < h.events.len) h.events[h.n] = .{ .kind = kind, .err = err, .status = status };
        h.n += 1;
    }

    fn expect(h: *const Heard, want: []const Event) !void {
        for (h.events[0..@min(h.n, h.events.len)], 0..) |got, i| {
            errdefer std.debug.print("heard {d}: {t} {?} {d}\n", .{ i, got.kind, got.err, got.status });
            try testing.expect(i < want.len);
            try testing.expectEqual(want[i].kind, got.kind);
            // (Not two optionals at once.)
            try testing.expectEqualStrings(nameOf(want[i].err), nameOf(got.err));
            try testing.expectEqual(want[i].status, got.status);
        }
        try testing.expectEqual(want.len, h.n);
    }

    fn nameOf(err: ?anyerror) []const u8 {
        return if (err) |e| @errorName(e) else "null";
    }
};

fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/open")) {
        rw.detach();
        return rw.commitHead();
    }
    if (!std.mem.eql(u8, req.path, "/stream-unread")) _ = try req.reader().discardRemaining();
    try rw.writeAll("ok");
}

fn gzipped(a: Allocator, plain: []const u8) ![]u8 {
    const scratch = try a.create(Server.GzipScratch);
    var aw: std.Io.Writer.Allocating = try .initCapacity(a, 256);
    try gzip.initCompress(&scratch.compress, &aw.writer, &scratch.window, .gzip, gzip.levelOptions(6));
    try scratch.compress.writer.writeAll(plain);
    try scratch.compress.finish();
    return aw.written();
}

test "on_error, HTTP/1.1: every refused request has a name for what its client did" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const bomb = try gzipped(a, &@as([400]u8, @splat('x')));
    const long: [max_path]u8 = @splat('p');
    const Case = struct { Server.RefusedError, u16, []const u8 };
    const cases = [_]Case{
        .{ error.HeadTooLarge, 431, try a.print("GET / HTTP/1.1\r\nHost: t\r\nX: {s}\r\n\r\n", .{@as([20 * max_path]u8, @splat('p'))}) },
        .{ error.MalformedHead, 400, "GET / HTTP/1.1\nHost: t\r\n\r\n" }, // found while it is read
        .{ error.MalformedHead, 400, "GET / HTTP/1.1\r\nHost: t\r\nno field\r\n\r\n" }, // and behind that
        .{ error.UnsupportedVersion, 505, "GET / HTTP/2.0\r\nHost: t\r\n\r\n" },
        .{ error.TargetTooLong, 414, try a.print("GET /?{s} HTTP/1.1\r\nHost: t\r\n\r\n", .{long ++ "behind"}) }, // the line
        .{ error.TargetTooLong, 414, try a.print("GET /{s} HTTP/1.1\r\nHost: t\r\n\r\n", .{long}) }, // the path
        .{ error.MissingHost, 400, "GET / HTTP/1.1\r\n\r\n" },
        .{ error.UnsupportedTransferEncoding, 400, "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n" },
        .{ error.UnsupportedTransferEncoding, 400, "POST / HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" },
        .{ error.AmbiguousBodyLength, 400, "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" },
        .{ error.BadTarget, 400, "CONNECT a@b:1 HTTP/1.1\r\nHost: t\r\n\r\n" },
        .{ error.BadTarget, 400, "GET path HTTP/1.1\r\nHost: t\r\n\r\n" },
        .{ error.BadTarget, 400, "GET ftp://t/ HTTP/1.1\r\nHost: t\r\n\r\n" },
        .{ error.BadTarget, 400, "GET http:///x HTTP/1.1\r\nHost: t\r\n\r\n" },
        .{ error.BadTarget, 400, "GET * HTTP/1.1\r\nHost: t\r\n\r\n" },
        .{ error.HostMismatch, 400, "GET http://a/ HTTP/1.1\r\nHost: b\r\n\r\n" },
        .{ error.ForbiddenPath, 400, "GET /a%00b HTTP/1.1\r\nHost: t\r\n\r\n" },
        .{ error.BodyTooLarge, 413, "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 65\r\n\r\n" }, // declared
        .{ error.BodyTooLarge, 413, "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n41\r\n" ++ @as([65]u8, @splat('x')) ++ "\r\n0\r\n\r\n" },
        .{ error.UnsupportedContentEncoding, 415, "POST / HTTP/1.1\r\nHost: t\r\nContent-Encoding: br\r\nContent-Length: 1\r\n\r\nx" },
        .{ error.DecompressedBodyTooLarge, 413, try a.print("POST / HTTP/1.1\r\nHost: t\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n{s}", .{ bomb.len, bomb }) },
        .{ error.MalformedBody, 400, "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" },
        .{ error.BodyLengthMismatch, 400, "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\nxx" },
    };
    for (cases) |c| {
        errdefer std.debug.print("{t}: {s}\n", .{ c[0], c[2][0..@min(c[2].len, 200)] });
        var heard: Heard = .{};
        // (A chunked body with no cap of its own says `MalformedBody` by another way.)
        for ([_]?u64{ 64, null }) |most| {
            if (most == null and c[0] == error.BodyTooLarge) continue;
            heard = .{};
            var rec = try httptest.record(testing.allocator, .{
                .handler = handler,
                .max_body_bytes = most,
                .max_decompressed_request_bytes = 200,
                .max_request_line_bytes = max_path + 16,
                .on_error = Heard.hook,
                .on_error_ctx = &heard,
            }, c[2], .{});
            defer rec.deinit();
            try testing.expectEqual(c[1], rec.responses[0].status);
            try heard.expect(&.{.{ .kind = .request_refused, .err = c[0], .status = c[1] }});
        }
    }
}

/// A client of HTTP/2 whose octets are all there before the server begins.
const Client = struct {
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    /// The server's.
    gpa: Allocator = testing.allocator,

    fn init() !Client {
        var c: Client = .{ .conn = .init(testing.allocator, .client, .{}) };
        try c.conn.sendPreface(&c.wire);
        return c;
    }

    fn deinit(c: *Client) void {
        c.wire.deinit(testing.allocator);
        c.conn.deinit();
    }

    fn field(name: []const u8, value: []const u8) hpack.Field {
        return .{ .name = name, .value = value };
    }

    /// Of `method` and `path`, with more behind it.
    fn ask(c: *Client, method: []const u8, path: []const u8, more: []const hpack.Field, end: bool) !u31 {
        var all: [8]hpack.Field = undefined;
        all[0..3].* = .{ field(":method", method), field(":scheme", "http"), field(":path", path) };
        @memcpy(all[3..][0..more.len], more);
        return c.conn.startStream(&c.wire, all[0 .. 3 + more.len], end);
    }

    fn askRaw(c: *Client, fields: []const hpack.Field) !u31 {
        return c.conn.startStream(&c.wire, fields, true);
    }

    fn data(c: *Client, id: u31, bytes: []const u8, end: bool) !void {
        try h2.encodeData(testing.allocator, &c.wire, id, bytes, .{ .end_stream = end });
    }

    const Served = struct {
        status: u16 = 0,
        reset: ?h2.ErrorCode = null,
        goaway: ?h2.ErrorCode = null,
        out: [64 * 1024]u8 = undefined,
    };

    /// What became of the stream `id` and of the connection.
    fn serve(c: *Client, options: h2_server.Options, id: u31) !Served {
        var s: Served = .{};
        var in: std.Io.Reader = .fixed(c.wire.items);
        var out: std.Io.Writer = .fixed(&s.out);
        h2_server.serveStream(c.gpa, &in, &out, null, options);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(testing.allocator);
        defer for (events.items) |*ev| ev.deinit(testing.allocator);
        try c.conn.recv(out.buffered(), &c.wire, &events);
        for (events.items) |ev| switch (ev) {
            .headers => |hd| if (hd.stream_id == id) {
                s.status = try std.fmt.parseInt(u16, hd.headers.fields[0].value, 10);
            },
            .stream_reset => |r| if (r.stream_id == id) {
                s.reset = r.code;
            },
            .goaway => |g| s.goaway = g.code,
            else => {},
        };
        return s;
    }
};

fn streams(_: ?*anyopaque, preview: h2_server.RequestPreview) bool {
    return std.mem.startsWith(u8, preview.path(), "/stream") or std.mem.eql(u8, preview.path(), "/open");
}

test "on_error, HTTP/2: every refused request has a name for what its client did, answered or reset, and the connection goes on" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const bomb = try gzipped(a, &@as([400]u8, @splat('x')));
    const field = Client.field;
    const host = field(":authority", "t");
    const long: [max_path + 1]u8 = @splat('p');

    const Case = struct {
        want: Server.RefusedError,
        /// 0: reset.
        status: u16,
        method: []const u8 = "GET",
        path: []const u8 = "/",
        more: []const hpack.Field = &.{.{ .name = ":authority", .value = "t" }},
        /// In place of the three before.
        raw: ?[]const hpack.Field = null,
        body: ?[]const u8 = null,
        trailers: ?[]const hpack.Field = null,
        /// Without an end.
        open: bool = false,
        /// Takes tunnels, and what of them.
        tunnels: enum { none, connect, websocket } = .none,
    };
    const connect = [_]hpack.Field{ field(":method", "CONNECT"), field(":authority", "x:1") };
    const extended = [_]hpack.Field{ host, field(":protocol", "other") };
    const length = field("content-length", "5");
    const cases = [_]Case{
        .{ .want = error.MalformedHead, .status = 0, .more = &.{ host, field("X", "upper") } },
        .{ .want = error.MalformedHead, .status = 0, .raw = &.{ field(":method", "GET"), field(":scheme", "http"), host } },
        .{ .want = error.MalformedHead, .status = 0, .raw = &(connect ++ [_]hpack.Field{field(":path", "x")}), .tunnels = .connect },
        .{ .want = error.HostMismatch, .status = 0, .more = &.{ host, field("host", "b") } },
        .{ .want = error.BadTarget, .status = 0, .path = "path" },
        .{ .want = error.BadTarget, .status = 400, .path = "*" },
        .{ .want = error.ForbiddenPath, .status = 400, .path = "/a%00b" },
        .{ .want = error.TargetTooLong, .status = 414, .path = "/" ++ long },
        .{ .want = error.UnsupportedContentEncoding, .status = 415, .method = "POST", .more = &.{ host, field("content-encoding", "br") }, .body = "x" },
        .{ .want = error.BodyTooLarge, .status = 413, .method = "POST", .more = &.{ host, field("content-length", "65") }, .body = "" },
        .{ .want = error.BodyTooLarge, .status = 413, .method = "POST", .path = "/stream", .body = &@as([65]u8, @splat('x')) },
        .{ .want = error.DecompressedBodyTooLarge, .status = 413, .method = "POST", .more = &.{ host, field("content-encoding", "gzip") }, .body = bomb },
        // Collected, then read by a handler as it comes: too few, too many, and none behind the head.
        .{ .want = error.BodyLengthMismatch, .status = 0, .method = "POST", .more = &.{ host, length }, .body = "xx" },
        .{ .want = error.BodyLengthMismatch, .status = 0, .method = "POST", .path = "/stream", .more = &.{ host, length }, .body = "xx" },
        .{ .want = error.BodyLengthMismatch, .status = 0, .method = "POST", .path = "/stream", .more = &.{ host, length }, .body = "xxxxxx" },
        .{ .want = error.BodyLengthMismatch, .status = 0, .method = "POST", .path = "/stream", .more = &.{ host, length } },
        .{ .want = error.BodyLengthMismatch, .status = 0, .method = "POST", .path = "/stream", .more = &.{ host, length }, .body = "xx", .trailers = &.{field("x-a", "b")} },
        .{ .want = error.MalformedTrailers, .status = 0, .method = "POST", .body = "x", .trailers = &.{field(":path", "/")} },
        .{ .want = error.MalformedTrailers, .status = 0, .method = "POST", .path = "/stream", .body = "x", .trailers = &.{field("X", "upper")} },
        .{ .want = error.TunnelNotServed, .status = 501, .raw = &connect },
        // A websocket for a handler that knows of none.
        .{ .want = error.TunnelNotServed, .status = 501, .method = "CONNECT", .path = "/stream-unread", .more = &.{ host, field(":protocol", "websocket") }, .tunnels = .websocket, .open = true },
        .{ .want = error.UnsupportedConnectProtocol, .status = 501, .method = "CONNECT", .more = &extended, .tunnels = .websocket },
        .{ .want = error.UnsupportedConnectProtocol, .status = 0, .method = "CONNECT", .more = &extended },
    };
    var pool: Pool = .{};
    try pool.start();
    defer pool.stop();
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}: {t}\n", .{ i, c.want });
        var client: Client = try .init();
        defer client.deinit();
        const end = c.body == null and c.trailers == null and !c.open;
        const id = if (c.raw) |raw| try client.askRaw(raw) else try client.ask(c.method, c.path, c.more, end);
        if (c.body) |bytes| try client.data(id, bytes, c.trailers == null);
        if (c.trailers) |t| try client.conn.sendHeaders(&client.wire, id, t, true);
        // The protocol has a second stream on the same connection.
        const next = try client.ask("GET", "/", &.{host}, true);
        var heard: Heard = .{};
        const got = try client.serve(.{
            .handler = handler,
            .stream_request = streams,
            .max_body_bytes = 64,
            .max_decompressed_request_bytes = 200,
            .allow_connect = c.tunnels == .connect,
            .websocket = c.tunnels == .websocket,
            // No tunnel without one. All has ended by the time `serve` returns.
            .dispatcher = if (c.tunnels == .websocket) .{ .ctx = &pool, .spawn = Pool.spawn } else null,
            .on_error = Heard.hook,
            .on_error_ctx = &heard,
        }, id);
        try testing.expectEqual(c.status, got.status);
        if (c.status == 0) try testing.expectEqual(.protocol_error, got.reset.?);
        try testing.expect(got.goaway == null);
        try testing.expect(client.conn.stream(next).?.state == .closed);
        try heard.expect(&.{.{ .kind = .request_refused, .err = c.want, .status = c.status }});
    }
}

test "on_error, HTTP/2: a collected body above the limit is a refusal, and one there is no memory for is the server's failure" {
    var client: Client = try .init();
    defer client.deinit();
    const id = try client.ask("POST", "/", &.{Client.field(":authority", "t")}, false);
    try client.data(id, &@as([65]u8, @splat('x')), true);
    var heard: Heard = .{};
    const got = try client.serve(.{ .handler = handler, .max_body_bytes = 64, .on_error = Heard.hook, .on_error_ctx = &heard }, id);
    try testing.expectEqual(413, got.status);
    try heard.expect(&.{.{ .kind = .request_refused, .err = error.BodyTooLarge, .status = 413 }});

    var hungry: Client = try .init();
    defer hungry.deinit();
    var starve: Starve = .{ .armed = .init(true) };
    hungry.gpa = starve.allocator();
    // The connection's own buffer grows past the refused size in one step.
    try hungry.wire.appendSlice(testing.allocator, &.{ 0, 0x2e, 0xe0, 0xfa, 0, 0, 0, 0, 0 });
    try hungry.wire.appendNTimes(testing.allocator, 0, 12_000);
    const big = try hungry.ask("POST", "/", &.{Client.field(":authority", "t")}, false);
    try hungry.data(big, &@as([9000]u8, @splat('x')), true);
    heard = .{};
    const starved = try hungry.serve(.{ .handler = handler, .on_error = Heard.hook, .on_error_ctx = &heard }, big);
    try testing.expectEqual(1, starve.refused.load(.monotonic));
    try testing.expectEqual(413, starved.status);
    try heard.expect(&.{.{ .kind = .server_failed, .err = error.OutOfMemory, .status = 413 }});
}

test "on_error, HTTP/2: a request that breaks the rules while its response is left open is told of, with the lock let go" {
    const host = Client.field(":authority", "t");
    const length = Client.field("content-length", "5");
    for ([_]Server.RefusedError{ error.BodyLengthMismatch, error.MalformedTrailers }) |want| {
        var rig: Rig = undefined;
        var pool: Pool = .{};
        try pool.start();
        defer pool.stop();
        var seen: Hook = .{};
        try rig.start(.{
            .handler = handler,
            .stream_request = streams,
            .dispatcher = .{ .ctx = &pool, .spawn = Pool.spawn },
            .on_detached = Hook.detached,
            .on_detached_ctx = &seen,
            .on_error = Hook.failed,
            .on_error_ctx = &seen,
        });
        defer rig.stop();
        const id = try rig.conn.startStream(&rig.wire, &.{ Client.field(":method", "POST"), Client.field(":scheme", "http"), Client.field(":path", "/open"), host, length }, false);
        try rig.send();
        try seen.untilOpen();
        if (want == error.BodyLengthMismatch) {
            try rig.conn.sendData(&rig.wire, id, "xxxxxx", false);
        } else try rig.conn.sendHeaders(&rig.wire, id, &.{Client.field("x-a", "b\n")}, true);
        try rig.send();
        while (rig.seen[id / 2 % 16].reset == null) try rig.receive();
        try testing.expectEqual(.protocol_error, rig.seen[id / 2 % 16].reset.?);
        try seen.untilHeard();
        try seen.heard.expect(&.{.{ .kind = .request_refused, .err = want, .status = 0 }});
        // The lock of the connection was not held: the hook asked.
        try testing.expect(!seen.locked);
    }
}

const Hook = struct {
    heard: Heard = .{},
    d: h2_server.Detached = undefined,
    opened: std.atomic.Value(bool) = .init(false),
    told: std.atomic.Value(bool) = .init(false),
    locked: bool = false,

    fn detached(ctx: ?*anyopaque, d: h2_server.Detached, event: h2_server.DetachedEvent) void {
        const h: *Hook = @ptrCast(@alignCast(ctx.?));
        if (event != .open) return;
        h.d = d;
        h.opened.store(true, .release);
    }

    fn failed(ctx: ?*anyopaque, kind: Server.ErrorKind, err: ?anyerror, status: u16, peer: ?std.Io.net.IpAddress) void {
        const h: *Hook = @ptrCast(@alignCast(ctx.?));
        h.locked = h2_server.gateOf(h.d).held();
        Heard.hook(&h.heard, kind, err, status, peer);
        h.told.store(true, .release);
    }

    fn untilOpen(h: *Hook) !void {
        return until(&h.opened);
    }

    fn untilHeard(h: *Hook) !void {
        return until(&h.told);
    }

    fn until(flag: *std.atomic.Value(bool)) !void {
        for (0..20_000) |_| {
            if (flag.load(.acquire)) return;
            try testing.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.NeverSo;
    }
};

test "on_error, HTTP/2: who breaks the rules of the connection is told of once, with the error of the h2 layer" {
    const host = Client.field(":authority", "t");
    const Case = enum { no_preface, data_idle, settings_length, window_of_connection, resets };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("case {t}\n", .{case});
        var client: Client = try .init();
        defer client.deinit();
        const gpa = testing.allocator;
        const wire = &client.wire;
        var want: h2.Error = error.ProtocolError;
        var resets: usize = 0;
        switch (case) {
            .no_preface => {
                wire.clearRetainingCapacity();
                try wire.appendSlice(gpa, "GET / HTTP/1.1\r\nHost: not h2\r\n\r\n");
            },
            .data_idle => try h2.encodeData(gpa, wire, 7, "x", .{}),
            .settings_length => {
                want = error.FrameSizeError;
                try h2.encodeRawFrame(gpa, wire, .settings, 0, 0, "12345");
            },
            .window_of_connection => {
                want = error.FlowControlError;
                for (0..2) |_| try h2.encodeWindowUpdate(gpa, wire, 0, (1 << 31) - 1);
            },
            .resets => {
                want = error.EnhanceYourCalm;
                resets = 3;
                for (0..resets + 5) |_| {
                    const id = try client.ask("POST", "/", &.{host}, false);
                    try h2.encodeWindowUpdate(gpa, wire, id, (1 << 31) - 1);
                }
            },
        }
        // What comes after it is not looked at, and is not another report.
        try h2.encodeData(gpa, wire, 9, "x", .{});
        var heard: Heard = .{};
        const got = try client.serve(.{
            .handler = handler,
            .limits = .{ .max_reset_streams = 2 },
            .on_error = Heard.hook,
            .on_error_ctx = &heard,
        }, 1);
        try testing.expectEqual(h2.errorCode(want), got.goaway.?);
        // With a flood: one call for each stream up to the limit and one over it, and then the connection's.
        try testing.expectEqual(resets + 1, heard.n);
        for (heard.events[0..resets]) |e| {
            try testing.expectEqual(.stream_violated, e.kind);
            try testing.expectEqualStrings("FlowControlError", Heard.nameOf(e.err));
        }
        const last = heard.events[resets];
        try testing.expectEqual(.connection_violated, last.kind);
        try testing.expectEqualStrings(@errorName(want), Heard.nameOf(last.err));
        try testing.expectEqual(0, last.status);
    }
}

test "on_error, HTTP/2: a client that goes on with requests above the GOAWAY is told of once" {
    var rig: Rig = undefined;
    var pool: Pool = .{};
    try pool.start();
    defer pool.stop();
    var seen: Hook = .{};
    try rig.start(.{
        .handler = handler,
        .stream_request = streams,
        .dispatcher = .{ .ctx = &pool, .spawn = Pool.spawn },
        .limits = .{ .max_concurrent_streams = 1, .max_streams_per_connection = 1 },
        .on_detached = Hook.detached,
        .on_detached_ctx = &seen,
        .on_error = Hook.failed,
        .on_error_ctx = &seen,
    });
    defer rig.stop();
    _ = try rig.request("GET", "/open", true);
    try rig.send();
    // The response left open keeps the connection; its GOAWAY is out by now.
    try seen.untilOpen();
    for (0..11) |_| _ = try rig.request("GET", "/", true);
    try rig.send();
    try seen.untilHeard();
    while (rig.receive()) |_| {} else |_| {}
    try testing.expectEqual(2, rig.goaways);
    try seen.heard.expect(&.{.{ .kind = .connection_violated, .err = error.EnhanceYourCalm, .status = 0 }});
    try testing.expect(!seen.locked);
}

const Reading = struct {
    begun: std.atomic.Value(bool) = .init(false),

    fn handle(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const r: *Reading = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/stream-answered")) {
            try rw.writeAll("x");
            try rw.flush();
        }
        r.begun.store(true, .release);
        _ = try req.reader().discardRemaining();
    }

    /// One that does not take a failed read for the end.
    fn again(req: *Server.Request, _: *Server.ResponseWriter) anyerror!void {
        const r: *Reading = @ptrCast(@alignCast(req.context.?));
        r.begun.store(true, .release);
        _ = req.reader().discardRemaining() catch {};
        _ = try req.reader().discardRemaining();
    }
};

test "on_error, HTTP/2: a request that breaks the rules under its handler is told of once, and the handler's failed read is not" {
    const host = Client.field(":authority", "t");
    const length = Client.field("content-length", "5");
    for ([_][]const u8{ "/stream", "/stream-answered" }) |path| {
        for ([_]Heard.Event{
            .{ .kind = .stream_violated, .err = error.FlowControlError, .status = 0 },
            .{ .kind = .request_refused, .err = error.BodyLengthMismatch, .status = 0 },
        }) |want| {
            var heard: Heard = .{};
            var reading: Reading = .{};
            {
                var rig: Rig = undefined;
                try rig.start(.{
                    .handler = Reading.handle,
                    .context = &reading,
                    .stream_request = streams,
                    .on_error = Heard.hook,
                    .on_error_ctx = &heard,
                });
                // (Joins the handler.)
                defer rig.stop();
                const id = try rig.conn.startStream(&rig.wire, &.{ Client.field(":method", "POST"), Client.field(":scheme", "http"), Client.field(":path", path), host, length }, false);
                try rig.send();
                try Hook.until(&reading.begun);
                if (want.kind == .stream_violated) {
                    try h2.encodeWindowUpdate(testing.allocator, &rig.wire, id, (1 << 31) - 1);
                } else try rig.conn.sendData(&rig.wire, id, "xxxxxx", false);
                try rig.send();
                while (rig.seen[id / 2 % 16].reset == null) try rig.receive();
            }
            try heard.expect(&.{want});
        }
    }
}

const Busy = struct {
    begun: std.atomic.Value(bool) = .init(false),
    go: std.atomic.Value(bool) = .init(false),
    reads: bool,
    answers: bool,

    fn handle(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const b: *Busy = @ptrCast(@alignCast(req.context.?));
        if (b.answers) {
            try rw.writeAll("x");
            try rw.flush();
        }
        b.begun.store(true, .release);
        try Hook.until(&b.go);
        if (b.reads) _ = try req.reader().discardRemaining();
        return error.DatabaseDown;
    }
};

test "on_error, HTTP/2: a request with two faults is told of once, and a handler that failed for a reason of its own is told of beside it" {
    const host = Client.field(":authority", "t");
    const length = Client.field("content-length", "5");
    // (The second fault: trailers that are none, or one of the stream itself.)
    for ([_]bool{ true, false }) |reads| for ([_]bool{ true, false }) |answers| for ([_]bool{ true, false }) |trailers| {
        var heard: Heard = .{};
        var busy: Busy = .{ .reads = reads, .answers = answers };
        {
            var pool: Pool = .{};
            try pool.start();
            defer pool.stop();
            var rig: Rig = undefined;
            try rig.start(.{
                .handler = Busy.handle,
                .context = &busy,
                .stream_request = streams,
                .dispatcher = .{ .ctx = &pool, .spawn = Pool.spawn },
                .on_error = Heard.hook,
                .on_error_ctx = &heard,
            });
            defer rig.stop();
            defer busy.go.store(true, .release);
            const id = try rig.conn.startStream(&rig.wire, &.{ Client.field(":method", "POST"), Client.field(":scheme", "http"), Client.field(":path", "/stream"), host, length }, false);
            try rig.send();
            try Hook.until(&busy.begun);
            // More than declared, and the other behind it: both are there before the reset is out.
            try rig.conn.sendData(&rig.wire, id, "xxxxxx", false);
            if (trailers) {
                try rig.conn.sendHeaders(&rig.wire, id, &.{Client.field(":path", "/")}, true);
            } else try h2.encodeWindowUpdate(testing.allocator, &rig.wire, id, (1 << 31) - 1);
            try rig.send();
            while (rig.seen[id / 2 % 16].reset == null) try rig.receive();
        }
        const refused: Heard.Event = .{ .kind = .request_refused, .err = error.BodyLengthMismatch, .status = 0 };
        const failed: Heard.Event = .{ .kind = .handler_failed, .err = error.DatabaseDown, .status = if (answers) 0 else 500 };
        try heard.expect(if (reads) &.{refused} else &.{ refused, failed });
    };
}

test "on_error, HTTP/2: a request whose body breaks the rules before its head was looked at is told of once" {
    var heard: Heard = .{};
    {
        var pool: Pool = .{};
        var started = false;
        defer if (started) pool.stop();
        var rig: Rig = undefined;
        try rig.start(.{
            .handler = handler,
            .stream_request = streams,
            .dispatcher = .{ .ctx = &pool, .spawn = Pool.spawn },
            .on_error = Heard.hook,
            .on_error_ctx = &heard,
        });
        defer rig.stop();
        // Its task is taken, and nobody runs it yet.
        const id = try rig.conn.startStream(&rig.wire, &.{ Client.field(":method", "POST"), Client.field(":scheme", "http"), Client.field(":path", "/stream"), Client.field(":authority", "t"), Client.field("host", "other"), Client.field("content-length", "5") }, false);
        errdefer if (!started) {
            started = if (pool.start()) |_| true else |_| false;
        };
        try rig.send();
        for (0..20_000) |_| {
            if (pool.busy.load(.acquire) == 1) break;
            try testing.io.sleep(.fromMilliseconds(1), .awake);
        } else return error.NeverTaken;
        try rig.conn.sendData(&rig.wire, id, "xxxxxx", false);
        try rig.send();
        while (rig.seen[id / 2 % 16].reset == null) try rig.receive();
        try pool.start();
        started = true;
    }
    try heard.expect(&.{.{ .kind = .request_refused, .err = error.BodyLengthMismatch, .status = 0 }});
}

test "on_error, HTTP/2: a client that goes on after the connection is over is not read, and not told of again" {
    const host = Client.field(":authority", "t");
    const gpa = testing.allocator;
    for ([_]Heard.Event{
        .{ .kind = .connection_violated, .err = error.FlowControlError, .status = 0 },
        .{ .kind = .connection_violated, .err = error.EnhanceYourCalm, .status = 0 },
        .{ .kind = .timed_out, .err = error.HeadTimeout, .status = 0 },
    }, 0..) |want, case| {
        errdefer std.debug.print("case {d}\n", .{case});
        var heard: Heard = .{};
        var reading: Reading = .{};
        {
            var rig: Rig = undefined;
            // (Without a dispatcher the handler itself reads the connection, and behind it its own loop would.)
            try rig.startAlone(.{
                .handler = Reading.again,
                .context = &reading,
                .stream_request = streams,
                .limits = .{
                    .max_concurrent_streams = 1,
                    .max_streams_per_connection = if (case == 1) 1 else 100,
                    .head_timeout = if (case == 2) std.time.ns_per_ms else 0,
                },
                .on_error = Heard.hook,
                .on_error_ctx = &heard,
            });
            defer rig.stop();
            _ = try rig.conn.startStream(&rig.wire, &.{ Client.field(":method", "POST"), Client.field(":scheme", "http"), Client.field(":path", "/stream"), host }, false);
            try rig.send();
            try Hook.until(&reading.begun);
            const before: u32 = if (case == 1) 1 else 0; // the one that says it takes no more requests
            switch (case) {
                0 => for (0..2) |_| try h2.encodeWindowUpdate(gpa, &rig.wire, 0, (1 << 31) - 1),
                1 => for (0..11) |_| {
                    _ = try rig.request("GET", "/", true);
                },
                // A head that is never whole.
                else => {
                    try h2.encodeRawFrame(gpa, &rig.wire, .headers, 0, 3, "\x82");
                    try rig.send();
                    try testing.io.sleep(.fromMilliseconds(20), .awake);
                    try h2.encodeRawFrame(gpa, &rig.wire, .continuation, 0, 3, "\x86");
                },
            }
            try rig.send();
            while (rig.goaways <= before) try rig.receive();
            if (case == 2) {
                try h2.encodeRawFrame(gpa, &rig.wire, .continuation, 0, 3, "\x84");
            } else try h2.encodeWindowUpdate(gpa, &rig.wire, 0, 1);
            rig.send() catch {};
            while (rig.receive()) |_| {} else |_| {}
            try testing.expectEqual(before + 1, rig.goaways);
        }
        // (That the handler's read failed is told too: its request did nothing wrong.)
        try testing.expect(heard.n > 0);
        try testing.expectEqual(want.kind, heard.events[0].kind);
        try testing.expectEqualStrings(Heard.nameOf(want.err), Heard.nameOf(heard.events[0].err));
        for (heard.events[1..heard.n]) |e| try testing.expectEqual(.handler_failed, e.kind);
    }
}

test "on_error, HTTP/2: a stream that is broken before its handler runs is told of once" {
    const host = Client.field(":authority", "t");
    var client: Client = try .init();
    defer client.deinit();
    const id = try client.ask("POST", "/stream", &.{host}, false);
    try client.data(id, "abc", false);
    try h2.encodeWindowUpdate(testing.allocator, &client.wire, id, (1 << 31) - 1);
    var heard: Heard = .{};
    const got = try client.serve(.{ .handler = handler, .stream_request = streams, .on_error = Heard.hook, .on_error_ctx = &heard }, id);
    try testing.expectEqual(.flow_control_error, got.reset.?);
    try heard.expect(&.{.{ .kind = .stream_violated, .err = error.FlowControlError, .status = 0 }});
}

test "on_error, HTTP/2: of what one read has of broken requests the first 15 are told, and then the connection's own end" {
    const host = Client.field(":authority", "t");
    var client: Client = try .init();
    defer client.deinit();
    for (0..40) |_| {
        const id = try client.ask("POST", "/", &.{host}, false);
        try client.conn.sendHeaders(&client.wire, id, &.{Client.field(":path", "/")}, true);
    }
    try h2.encodeData(testing.allocator, &client.wire, 1001, "x", .{});
    var heard: Heard = .{};
    const got = try client.serve(.{ .handler = handler, .on_error = Heard.hook, .on_error_ctx = &heard }, 1);
    try testing.expectEqual(.protocol_error, got.goaway.?);
    try testing.expectEqual(16, heard.n);
    for (heard.events[0..15]) |e| try testing.expectEqual(.request_refused, e.kind);
    try testing.expectEqual(.connection_violated, heard.events[15].kind);
}

test "on_error: a client that does nothing wrong, and one that resets its own streams, is not told of" {
    const host = Client.field(":authority", "t");
    var client: Client = try .init();
    defer client.deinit();
    for (0..3) |_| {
        const id = try client.ask("POST", "/", &.{host}, false);
        try client.data(id, "abc", false);
        try h2.encodeRstStream(testing.allocator, &client.wire, id, .cancel);
    }
    const id = try client.ask("POST", "/stream", &.{host}, false);
    try client.data(id, "abc", true);
    var heard: Heard = .{};
    const got = try client.serve(.{ .handler = handler, .stream_request = streams, .on_error = Heard.hook, .on_error_ctx = &heard }, id);
    try testing.expectEqual(200, got.status);
    try heard.expect(&.{});
}
