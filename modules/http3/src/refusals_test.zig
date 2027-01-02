// SPDX-License-Identifier: MIT

//! What `on_error` hears over HTTP/3 of a request the server refuses: each name a client can cause, once.
//! The same over HTTP/1.1 and HTTP/2 is in `refusals_test.zig` of `http`.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const server = @import("server.zig");
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("server_harness.zig");
const raw = @import("session_harness.zig");
const bound = @import("session_bound_test.zig");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const Allocator = std.mem.Allocator;
const Field = raw.Field;
const Rig = harness.Rig;
const field = raw.field;
const get = raw.get;
const post = raw.post;

const Heard = struct {
    events: [8]Event = undefined,
    n: usize = 0,
    answered: u32 = 0,
    entered: std.atomic.Value(u32) = .init(0),

    const Event = struct { kind: http.Server.ErrorKind, err: ?anyerror, status: u16 };

    fn hook(ctx: ?*anyopaque, kind: http.Server.ErrorKind, err: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const h: *Heard = @ptrCast(@alignCast(ctx.?));
        if (h.n < h.events.len) h.events[h.n] = .{ .kind = kind, .err = err, .status = status };
        h.n += 1;
    }

    fn once(h: *const Heard, why: http.Server.RefusedError, status: u16) !void {
        for (h.events[0..@min(h.n, h.events.len)]) |e| {
            errdefer std.debug.print("heard {t} {?} {d}\n", .{ e.kind, e.err, e.status });
            try testing.expectEqual(.request_refused, e.kind);
            try testing.expectEqualStrings(@errorName(why), if (e.err) |x| @errorName(x) else "null");
            try testing.expectEqual(status, e.status);
        }
        try testing.expectEqual(1, h.n);
    }

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const h: *Heard = @ptrCast(@alignCast(req.context.?));
        _ = h.entered.fetchAdd(1, .release);
        if (!std.mem.eql(u8, req.path, "/stream-unread")) _ = try req.reader().discardRemaining();
        h.answered += 1;
        try rw.writeAll("ok");
    }

    fn options(h: *Heard) server.Options {
        return .{
            .handler = handler,
            .context = h,
            .stream_request = streams,
            .max_body_bytes = 64,
            .max_decompressed_request_bytes = 200,
            .on_error = hook,
            .on_error_ctx = h,
        };
    }
};

fn streams(_: ?*anyopaque, preview: http.mux.RequestPreview) bool {
    return std.mem.startsWith(u8, preview.path(), "/stream");
}

fn gzipped(a: Allocator, plain: []const u8) ![]u8 {
    const scratch = try a.create(http.Server.GzipScratch);
    var aw: std.Io.Writer.Allocating = try .initCapacity(a, 256);
    try http.gzip.initCompress(&scratch.compress, &aw.writer, &scratch.window, .gzip, http.gzip.levelOptions(6));
    try scratch.compress.writer.writeAll(plain);
    try scratch.compress.finish();
    return aw.written();
}

const Case = struct {
    want: http.Server.RefusedError,
    /// 0: reset.
    status: u16 = 0,
    head: []const Field = &.{},
    body: ?[]const u8 = null,
    trailers: ?[]const Field = null,
    /// Behind all this.
    octets: []const u8 = "",
    /// Without an end.
    open: bool = false,
    websocket: bool = false,
};

const streamed = [_]Field{ field(":method", "POST"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/stream") };
const connect = [_]Field{ field(":method", "CONNECT"), field(":authority", "b.example:1") };
const length = field("content-length", "5");

fn target(comptime path: []const u8) *const [4]Field {
    return comptime &.{ field(":method", "GET"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", path) };
}

fn extended(comptime protocol: []const u8) *const [5]Field {
    return comptime &.{ field(":method", "CONNECT"), field(":protocol", protocol), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/stream-unread") };
}

/// The header of a HEADERS frame of 100,000 octets.
const too_long = "\x01\x80\x01\x86\xa0";

test "on_error, HTTP/3: every refused request has a name for what its client did, answered or reset, and the connection goes on" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cases = [_]Case{
        .{ .want = error.IncompleteHead },
        .{ .want = error.MalformedHead, .head = &(get ++ .{field("X", "upper")}) },
        .{ .want = error.MalformedHead, .head = get[0..3] },
        .{ .want = error.MissingHost, .head = &.{ get[0], get[1], get[3] } },
        .{ .want = error.HostMismatch, .head = &(get ++ .{field("host", "b")}) },
        .{ .want = error.BadTarget, .head = target("path") },
        .{ .want = error.BadTarget, .head = target("*") },
        .{ .want = error.UnsupportedConnectProtocol, .head = extended("websocket"), .open = true },
        .{ .want = error.UnsupportedConnectProtocol, .status = 501, .head = extended("other"), .open = true, .websocket = true },
        .{ .want = error.TunnelNotServed, .status = 501, .head = extended("websocket"), .open = true, .websocket = true },
        .{ .want = error.TunnelNotServed, .status = 501, .head = &connect },
        .{ .want = error.ForbiddenPath, .status = 400, .head = target("/a%00b") },
        .{ .want = error.TargetTooLong, .status = 414, .head = target("/" ++ @as([2049]u8, @splat('p'))) },
        .{ .want = error.HeadTooLarge, .status = 431, .octets = too_long, .open = true },
        .{ .want = error.UnsupportedContentEncoding, .status = 415, .head = &(post ++ .{field("content-encoding", "br")}), .body = "x" },
        .{ .want = error.BodyTooLarge, .status = 413, .head = &(post ++ .{field("content-length", "65")}), .open = true },
        .{ .want = error.BodyTooLarge, .status = 413, .head = &post, .body = &@as([65]u8, @splat('x')) },
        .{ .want = error.BodyTooLarge, .status = 413, .head = &streamed, .body = &@as([65]u8, @splat('x')) },
        .{ .want = error.DecompressedBodyTooLarge, .status = 413, .head = &(post ++ .{field("content-encoding", "gzip")}), .body = try gzipped(a, &@as([400]u8, @splat('x'))) },
        // Collected, then read by a handler as it comes: too few, too many.
        .{ .want = error.BodyLengthMismatch, .head = &(post ++ .{length}), .body = "xx" },
        .{ .want = error.BodyLengthMismatch, .head = &(streamed ++ .{length}), .body = "xx" },
        .{ .want = error.BodyLengthMismatch, .head = &(streamed ++ .{length}), .body = "xxxxxx" },
        .{ .want = error.BodyLengthMismatch, .head = &(streamed ++ .{length}) },
        .{ .want = error.MalformedTrailers, .head = &post, .body = "x", .trailers = &.{field(":path", "/")} },
        .{ .want = error.MalformedTrailers, .head = &streamed, .body = "x", .trailers = &.{field("X", "upper")} },
        .{ .want = error.TrailersTooLarge, .head = &streamed, .body = "x", .octets = too_long, .open = true },
    };
    inline for (harness.both) |T| for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}: {t}, {s}\n", .{ i, c.want, @typeName(T) });
        var heard: Heard = .{};
        var o = heard.options();
        o.websocket = c.websocket;
        var r: Rig(T) = undefined;
        try r.init(.{ .options = o, .client = null });
        defer r.deinit();
        _ = try r.h.control(.client);
        var octets: std.ArrayList(u8) = .empty;
        if (c.head.len != 0) try raw.headersFrame(&octets, a, c.head);
        if (c.body) |b| try raw.frameOf(&octets, a, 0x00, b);
        if (c.trailers) |t| try raw.headersFrame(&octets, a, t);
        try octets.appendSlice(a, c.octets);
        const id = try r.h.open(.client, .bidi);
        try r.h.write(.client, id, octets.items);
        if (!c.open) r.h.finish(.client, id);
        try r.run();
        try heard.once(c.want, c.status);
        try testing.expectEqual(c.status == 0, r.h.raw(.client, id).reset != null);
        // Another request of the same connection is served.
        const before = heard.answered;
        const next = try r.h.open(.client, .bidi);
        octets.clearRetainingCapacity();
        try raw.headersFrame(&octets, a, &get);
        try r.h.write(.client, next, octets.items);
        r.h.finish(.client, next);
        try r.run();
        try testing.expectEqual(before + 1, heard.answered);
        try testing.expect(r.h.raw(.client, next).fin);
        try testing.expectEqual(1, heard.n);
    };
}

test "on_error, HTTP/3: early data that is not safe to repeat" {
    inline for (harness.both) |T| {
        var heard: Heard = .{};
        var r: Rig(T) = undefined;
        try r.init(.{ .options = heard.options(), .config = .{ .early_data = .accepted } });
        defer r.deinit();
        _ = try r.request(&post, true);
        try r.run();
        try heard.once(error.UnsafeEarlyData, 425);
    }
}

test "on_error, HTTP/3: a datagram for a request that takes none, behind its head and before it" {
    // With threads its handler is at the body, and fails for it: that is not told beside it.
    for ([_]bool{ false, true }) |threads| for ([_]bool{ false, true }) |ahead| {
        var heard: Heard = .{};
        var o = heard.options();
        o.datagrams = .{};
        o.websocket = true;
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = o, .client = null, .threads = threads });
        defer r.deinit();
        // SETTINGS_H3_DATAGRAM = 1.
        _ = try r.h.uni(.client, "\x00\x04\x02\x33\x01");
        r.h.t(.server).datagram_max = 60;
        try r.run();
        if (ahead) r.h.t(.server).datagrams_in = &.{"\x00stray"};
        try r.run();
        var octets: std.ArrayList(u8) = .empty;
        defer octets.deinit(testing.allocator);
        try raw.headersFrame(&octets, testing.allocator, if (threads) &streamed else &post);
        const id = try r.h.open(.client, .bidi);
        try r.h.write(.client, id, octets.items);
        // (`run` would wait for that handler.)
        if (threads and !ahead) try r.until(&heard.entered, 1) else try r.run();
        if (!ahead) r.h.t(.server).datagrams_in = &.{"\x00stray"};
        try r.run();
        try heard.once(error.UnexpectedDatagram, 0);
        try testing.expectEqual(@as(?u62, code.datagram_error), r.h.raw(.client, id).reset);
    };
}

test "on_error, HTTP/3: a datagram that is one too many ends the connection, and its request is not told of" {
    for ([_]bool{ false, true }) |ahead| {
        var heard: Heard = .{};
        var o = heard.options();
        o.datagrams = .{};
        o.websocket = true;
        o.limits.resets = .{ .burst = 0, .per_second = 0 };
        var r: Rig(StreamsTransport) = undefined;
        try r.init(.{ .options = o, .client = null });
        defer r.deinit();
        _ = try r.h.uni(.client, "\x00\x04\x02\x33\x01");
        r.h.t(.server).datagram_max = 60;
        try r.run();
        if (ahead) r.h.t(.server).datagrams_in = &.{"\x00stray"};
        try r.run();
        var octets: std.ArrayList(u8) = .empty;
        defer octets.deinit(testing.allocator);
        try raw.headersFrame(&octets, testing.allocator, &post);
        const id = try r.h.open(.client, .bidi);
        try r.h.write(.client, id, octets.items);
        try r.run();
        if (!ahead) r.h.t(.server).datagrams_in = &.{"\x00stray"};
        try r.run();
        try testing.expectEqual(@as(?u62, code.excessive_load), r.conn.session.sent_code);
        try testing.expectEqual(0, heard.n);
    }
}

test "a section that waits for the table, above all that is kept of such, is a head or trailers too large" {
    const waits = "\x02\x00" ++ @as([60_000]u8, @splat(0x80));
    for ([_]bool{ false, true }) |trailers| {
        var h: raw.Harness(StreamsTransport) = undefined;
        try bound.serverAlone(StreamsTransport, &h, bound.table_limits, .{ .stream_buffer = 128 * 1024, .connection_buffer = 4 << 20 });
        defer h.deinit();
        var octets: std.ArrayList(u8) = .empty;
        defer octets.deinit(testing.allocator);
        if (trailers) try raw.headersFrame(&octets, testing.allocator, &post);
        try raw.frameOf(&octets, testing.allocator, 0x01, waits);
        const want = @errorName(if (trailers) error.TrailersTooLarge else error.HeadTooLarge);
        for (0..16) |_| {
            const id = try bound.rawRequest(StreamsTransport, &h, octets.items, false);
            const fault = h.seen(.server, id).fault orelse continue;
            try testing.expectEqualStrings(want, @errorName(fault));
            try testing.expectEqual(@as(?u62, code.excessive_load), h.raw(.client, id).reset);
            break;
        } else return error.NeverFull;
    }
}

test "on_error, HTTP/3: a client that is refused again and again is told of up to the limit of resets, and then its connection is over" {
    var heard: Heard = .{};
    var o = heard.options();
    o.limits.resets = .{ .burst = 3, .per_second = 0 };
    var r: Rig(StreamsTransport) = undefined;
    try r.init(.{ .options = o, .client = null });
    defer r.deinit();
    _ = try r.h.control(.client);
    for (0..10) |_| {
        const id = r.h.open(.client, .bidi) catch break;
        r.h.finish(.client, id);
        r.run() catch break;
    }
    try testing.expectEqual(3, heard.n);
    try testing.expectEqual(@as(?u62, code.excessive_load), r.conn.session.sent_code);
}
