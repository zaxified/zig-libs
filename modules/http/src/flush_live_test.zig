// SPDX-License-Identifier: MIT

//! What a handler sends before it is done is with the client then: the head by
//! itself (`ResponseWriter.commitHead`), and octets that pass a content coding
//! (`flush`). Over loopback, by HTTP/1.1 and by HTTP/2 without a dispatcher and
//! with one; `http3` has the same over its own server. The handler goes on only
//! when the client says that it has what was sent.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const http = @import("root.zig");
const Server = @import("Server.zig");
const h1 = @import("h1.zig");
const h2_client = @import("h2_client.zig");
const mux_scenarios = @import("mux_scenarios.zig");
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const Mode = enum { h1, h2_alone, h2 };
const modes = [_]Mode{ .h1, .h2_alone, .h2 };

const Site = struct {
    io: std.Io,
    /// How many steps of the handler the client has seen.
    seen: std.atomic.Value(u32) = .init(0),
    /// A wait of the handler ended without.
    late: std.atomic.Value(bool) = .init(false),

    fn of(req: *Server.Request) *Site {
        return @ptrCast(@alignCast(req.context.?));
    }

    fn wait(s: *Site, n: u32) void {
        for (0..10_000) |_| {
            if (s.seen.load(.acquire) >= n) return;
            s.io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        s.late.store(true, .release);
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const s = of(req);
        try rw.setHeader("Content-Type", "text/event-stream");
        if (std.mem.eql(u8, req.path, "/head")) {
            try rw.commitHead();
            s.wait(1);
            return;
        }
        for (events, 1..) |e, n| {
            try rw.writeAll(e);
            try rw.flush();
            s.wait(@intCast(n));
            try rw.flush(); // nothing new
        }
    }
};

const events = [_][]const u8{ "data: one\n\n", "data: two\n\n", "data: one again\n\n" };

/// A coding that gives nothing away before it is flushed, and counts that.
const Holding = struct {
    dst: *Writer = undefined,
    buf: [256]u8 = undefined,
    w: Writer = undefined,
    flushes: u32 = 0,

    fn provider(h: *Holding) Server.EncoderProvider {
        return .init("x-hold", h, acquire, release);
    }
    fn acquire(ctx: *anyopaque) ?Server.Encoder {
        return .{ .name = "x-hold", .ctx = ctx, .begin = begin, .finish = finish };
    }
    fn release(_: *anyopaque, _: Server.Encoder) void {}
    fn begin(ctx: *anyopaque, dst: *Writer, _: ?u64) Writer.Error!*Writer {
        const h: *Holding = @ptrCast(@alignCast(ctx));
        h.dst = dst;
        h.w = .{ .buffer = &h.buf, .vtable = &.{ .drain = drain, .flush = flush } };
        return &h.w;
    }
    /// More than `buf` is more than these tests write.
    fn drain(_: *Writer, _: []const []const u8, _: usize) Writer.Error!usize {
        return error.WriteFailed;
    }
    fn flush(w: *Writer) Writer.Error!void {
        const h: *Holding = @alignCast(@fieldParentPtr("w", w));
        h.flushes += 1;
        try h.give();
    }
    fn finish(ctx: *anyopaque) Writer.Error!void {
        const h: *Holding = @ptrCast(@alignCast(ctx));
        try h.give();
    }
    fn give(h: *Holding) Writer.Error!void {
        try h.dst.writeAll(h.w.buffered());
        h.w.end = 0;
    }
};

/// The body of an unfinished HTTP/1.1 response, as far as `raw` has it.
fn dechunked(raw: []const u8, out: *Writer) void {
    const at = std.mem.find(u8, raw, "\r\n\r\n") orelse return;
    var r: Reader = .fixed(raw[at + 4 ..]);
    var buf: [128]u8 = undefined;
    var cr: h1.ChunkedReader = .init(&r, &buf);
    _ = cr.reader.streamRemaining(out) catch {};
}

/// What a client can decode of `body`, which may go on.
fn decoded(coding: []const u8, body: []const u8, out: *Writer) !void {
    if (!std.mem.eql(u8, coding, "gzip")) return out.writeAll(body);
    var r: Reader = .fixed(body);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var d: std.compress.flate.Decompress = .init(&r, .gzip, &window);
    // Where the body breaks off, what is decoded by then waits in the window.
    _ = d.reader.streamRemaining(out) catch {
        try out.writeAll(d.reader.buffered());
    };
}

/// Ask for `path` and tell the site after each piece how far the answer is.
fn visit(mode: Mode, path: []const u8, coding: []const u8, holding: ?*Holding) !void {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var threads: mux_scenarios.Threads = .{};
    defer threads.join();
    var site: Site = .{ .io = io };
    var server: Server = .init(io, gpa, .{
        .handler = Site.handler,
        .context = &site,
        .enable_h2c = mode != .h1,
        .h2_dispatcher = if (mode == .h2) threads.dispatcher() else null,
        .compression = if (coding.len != 0) .{} else null,
        .encoder_provider = if (holding) |h| h.provider() else null,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var raw: [4096]u8 = undefined;
    var len: usize = 0;
    if (mode == .h1) {
        try sw.interface.print("GET {s} HTTP/1.1\r\nHost: t\r\nAccept-Encoding: {s}\r\nConnection: close\r\n\r\n", .{ path, coding });
        try sw.interface.flush();
        while (true) {
            var part: Writer = .fixed(raw[len..]);
            len += sr.interface.stream(&part, .unlimited) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            var body_buf: [4096]u8 = undefined;
            var body: Writer = .fixed(&body_buf);
            dechunked(raw[0..len], &body);
            try tell(&site, path, std.mem.find(u8, raw[0..len], "\r\n\r\n") != null, coding, body.buffered());
        }
        try testing.expect(std.mem.startsWith(u8, &raw, "HTTP/1.1 200 "));
        try testing.expect(std.mem.endsWith(u8, raw[0..len], "0\r\n\r\n"));
    } else {
        var session = try h2_client.Session.init(gpa, &sr.interface, &sw.interface, .{});
        defer session.deinit();
        const sid = try session.request(.get, path, .{ .authority = "t", .headers = &.{.{ .name = "accept-encoding", .value = coding }} });
        const head = try session.awaitHead(sid);
        try testing.expectEqual(200, head.status);
        try tell(&site, path, true, coding, "");
        while (true) {
            const n = try session.readBody(sid, raw[len..]);
            if (n == 0) break;
            len += n;
            try tell(&site, path, true, coding, raw[0..len]);
        }
    }
    try testing.expect(!site.late.load(.acquire));
    if (!std.mem.eql(u8, path, "/head")) try testing.expectEqual(events.len, site.seen.load(.acquire));
}

fn tell(site: *Site, path: []const u8, head: bool, coding: []const u8, body: []const u8) !void {
    if (std.mem.eql(u8, path, "/head")) return site.seen.store(@intFromBool(head), .release);
    var plain_buf: [4096]u8 = undefined;
    var plain: Writer = .fixed(&plain_buf);
    try decoded(coding, body, &plain);
    var n: u32 = 0;
    var rest: []const u8 = plain.buffered();
    for (events) |e| {
        rest = std.mem.cutPrefix(u8, rest, e) orelse break;
        n += 1;
    }
    try testing.expect(rest.len == 0);
    site.seen.store(n, .release);
}

test "commitHead: the client has the head while the handler still works" {
    for (modes) |mode| {
        errdefer std.debug.print("over {t}\n", .{mode});
        try visit(mode, "/head", "", null);
    }
}

test "flush: the client has every event of a compressed stream while the handler still works" {
    for (modes) |mode| {
        errdefer std.debug.print("over {t}\n", .{mode});
        try visit(mode, "/events", "", null);
        try visit(mode, "/events", "gzip", null);
        var h: Holding = .{};
        try visit(mode, "/events", "x-hold", &h);
        // The flushes behind each event had nothing to add.
        try testing.expectEqual(events.len, h.flushes);
    }
}

test "flush: a gzip response gets no empty blocks for flushes with nothing new" {
    var lens: [2]usize = undefined;
    for (&lens, [_]usize{ 1, 50 }) |*len, times| {
        const gz = try testing.allocator.create(Server.GzipScratch);
        defer testing.allocator.destroy(gz);
        var out_buf: [4096]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var body_buf: [64]u8 = undefined;
        var chunk_buf: [64]u8 = undefined;
        var rw: Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{ .compression = .{}, .accept_gzip = true, .gzip_scratch = gz });
        try rw.setHeader("Content-Type", "text/plain");
        for (0..times) |_| try rw.flush();
        try testing.expectEqual(0, out.end);
        try rw.writeAll("event");
        for (0..times) |_| try rw.flush();
        try rw.end();
        len.* = out.end;
        var body: [256]u8 = undefined;
        var chunks: Writer = .fixed(&body);
        dechunked(out.buffered(), &chunks);
        var plain_buf: [64]u8 = undefined;
        var plain: Writer = .fixed(&plain_buf);
        try decoded("gzip", chunks.buffered(), &plain);
        try testing.expectEqualStrings("event", plain.buffered());
    }
    try testing.expectEqual(lens[0], lens[1]);
}
