// SPDX-License-Identifier: MIT

//! What the server says by itself, and what it must not say: an error of its
//! own to a HEAD request has no content (RFC 9110 §9.3.2), a 1xx a handler sets
//! never goes out as the final head (§15.2), a stream that is closed gets no
//! frame (RFC 9113 §5.1), and a response head gets its end or a reset. Over
//! HTTP/1.1 and HTTP/2, without a dispatcher and with one; `mux_test.zig` has
//! the second protocol.

const std = @import("std");
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const testing = std.testing;
const F = hpack.Field;

/// One connection's handler and hooks. The request path picks what the handler
/// does.
const Probe = struct {
    errors: std.atomic.Value(u32) = .init(0),
    status: std.atomic.Value(u16) = .init(0),
    /// The handler is about to read; the client's octets wait for it.
    reading: std.atomic.Value(u32) = .init(0),
    done: std.atomic.Value(u32) = .init(0),
    starve: ?*Starve = null,
    /// What the handler found after `end` had refused the status.
    must_close: bool = false,
    /// Allocations `Starve` refused.
    refused: u32 = 0,

    fn onError(ctx: ?*anyopaque, _: Server.ErrorKind, _: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const p: *Probe = @ptrCast(@alignCast(ctx.?));
        _ = p.errors.fetchAdd(1, .monotonic);
        p.status.store(status, .monotonic);
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *Probe = @ptrCast(@alignCast(req.context.?));
        defer p.done.store(1, .release);
        const what = req.path;
        const long: [9000]u8 = @splat('x');
        if (std.mem.eql(u8, what, "/write")) {
            rw.setStatus(101);
            try rw.writeAll("x");
        } else if (std.mem.eql(u8, what, "/bare")) {
            rw.setStatus(103);
        } else if (std.mem.eql(u8, what, "/propagate")) {
            rw.setStatus(100);
            try rw.writeAll(&long);
        } else if (std.mem.eql(u8, what, "/swallow")) {
            rw.setStatus(100);
            rw.writeAll(&long) catch {};
            rw.setStatus(200);
            rw.writeAll(&long) catch {};
        } else if (std.mem.eql(u8, what, "/flush")) {
            rw.setStatus(102);
            try rw.writeAll("x");
            rw.flush() catch {};
            rw.setStatus(200);
        } else if (std.mem.eql(u8, what, "/commit")) {
            rw.setStatus(199);
            rw.commitHead() catch {};
            rw.setStatus(200);
        } else if (std.mem.eql(u8, what, "/end")) {
            rw.setStatus(101);
            rw.end() catch {};
            p.must_close = rw.connectionMustClose();
            rw.setStatus(200);
            rw.writeAll("x") catch {};
        } else if (std.mem.eql(u8, what, "/then-upgrade")) {
            rw.setStatus(101);
            rw.commitHead() catch {};
            rw.upgrade("x-proto") catch {};
        } else if (std.mem.eql(u8, what, "/upgraded")) {
            try rw.upgrade("x-proto");
            // Nothing is left to send, and saying so is not a failure.
            try rw.end();
        } else if (std.mem.eql(u8, what, "/read")) {
            _ = try req.reader().discardRemaining();
        } else if (std.mem.eql(u8, what, "/detach")) {
            rw.setStatus(101);
            rw.detach();
        } else if (std.mem.eql(u8, what, "/detach-body")) {
            rw.setStatus(101);
            try rw.writeAll("abc");
            rw.detach();
        } else if (std.mem.eql(u8, what, "/trailers")) {
            try rw.declareTrailers(&.{"x-sum"});
            rw.setStatus(101);
            rw.writeAll(&long) catch {};
            rw.setTrailer("x-sum", "1") catch {};
        } else if (std.mem.eql(u8, what, "/fail")) {
            return error.Boom;
        } else if (std.mem.eql(u8, what, "/late")) {
            try rw.writeAll("part");
            try rw.flush();
            return error.Boom;
        } else if (std.mem.eql(u8, what, "/unread")) {
            try rw.writeAll("enough");
        } else if (std.mem.startsWith(u8, what, "/starve")) {
            p.starve.?.armed.store(true, .release);
            p.reading.store(1, .release);
            var failed = false;
            _ = req.reader().discardRemaining() catch {
                failed = true;
            };
            if (!failed) return error.NotStarved;
            if (std.mem.eql(u8, what, "/starve-204")) rw.setStatus(204);
            if (std.mem.eql(u8, what, "/starve-propagate")) return error.ReadFailed;
            if (std.mem.eql(u8, what, "/starve")) try rw.writeAll("fine");
        } else {
            try rw.writeAll("ok");
        }
    }
};

/// The paths whose handler sets a 1xx status by hand.
const interim = [_][]const u8{ "/write", "/bare", "/propagate", "/swallow", "/flush", "/commit", "/end", "/detach", "/detach-body", "/trailers", "/then-upgrade" };

// ── HTTP/1.1 ────────────────────────────────────────────────────────────────

fn overH1(p: *Probe, max_body: ?u64, wire: []const u8, out: *Writer) void {
    var in: Reader = .fixed(wire);
    var head_buf: [16 * 1024]u8 = undefined;
    var gunzip_scratch: Server.GunzipScratch = undefined;
    var body_buf: [256]u8 = undefined;
    var response_buf: [64]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    var trailer_buf: [256]u8 = undefined;
    Server.serveStream(.{
        .handler = Probe.handler,
        .context = p,
        .max_body_bytes = max_body,
        .max_decompressed_request_bytes = 2,
        .max_request_line_bytes = 12_000,
        .on_error = Probe.onError,
        .on_error_ctx = p,
    }, &in, out, .{
        .head = &head_buf,
        .request_body = &body_buf,
        .response_body = &response_buf,
        .chunk = &chunk_buf,
        .trailers = &trailer_buf,
        .gunzip = &gunzip_scratch,
    });
}

test "h1: the server's own answer to HEAD has the head of the answer and no content" {
    const Case = struct { wire: []const u8, status: []const u8, reason: []const u8, max_body: ?u64 = null, text: bool = false };
    const long: [13_000]u8 = @splat('a');
    var long_path: [9_100]u8 = undefined;
    var long_line: [13_100]u8 = undefined;
    const too_long_path = try std.mem.print(&long_path, "HEAD /{s} HTTP/1.1\r\nHost: t\r\n\r\n", .{long[0..9_000]});
    const too_long_line = try std.mem.print(&long_line, "HEAD /{s} HTTP/1.1\r\nHost: t\r\n\r\n", .{&long});
    const gzipped = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x01\x05\x00\xfa\xffhello\x86\xa6\x10\x36\x05\x00\x00\x00";
    const bad = "Bad Request";
    for ([_]Case{
        .{ .wire = too_long_path, .status = "414", .reason = "URI Too Long" },
        // Over the request line bound, which is checked before the line is read.
        .{ .wire = too_long_line, .status = "414", .reason = "URI Too Long", .text = true },
        .{ .wire = "HEAD / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD x HTTP/1.1\r\nHost: t\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD ftp://t/ HTTP/1.1\r\nHost: t\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD http:/// HTTP/1.1\r\nHost: t\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD http://a/ HTTP/1.1\r\nHost: b\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD /%00 HTTP/1.1\r\nHost: t\r\n\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD /read HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", .status = "400", .reason = bad },
        .{ .wire = "HEAD /read HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n123456789\r\n0\r\n\r\n", .status = "413", .reason = "Content Too Large", .max_body = 8 },
        .{ .wire = "HEAD /read HTTP/1.1\r\nHost: t\r\nContent-Encoding: gzip\r\nContent-Length: 28\r\n\r\n" ++ gzipped, .status = "413", .reason = "Content Too Large" },
        .{ .wire = "HEAD / HTTP/1.1\r\n\r\n", .status = "400", .reason = "Bad Request" },
        .{ .wire = "HEAD * HTTP/1.1\r\nHost: t\r\n\r\n", .status = "400", .reason = "Bad Request" },
        .{ .wire = "HEAD / HTTP/1.1\r\nHost: t\r\nContent-Encoding: br\r\nContent-Length: 1\r\n\r\nx", .status = "415", .reason = "Unsupported Media Type" },
        .{ .wire = "HEAD / HTTP/1.1\r\nHost: t\r\nContent-Length: 9\r\n\r\n123456789", .status = "413", .reason = "Content Too Large", .max_body = 8 },
        .{ .wire = "HEAD /write HTTP/1.1\r\nHost: t\r\n\r\n", .status = "500", .reason = "Internal Server Error" },
        // Before the request line is read, nobody knows it was a HEAD.
        .{ .wire = "HEAD / HTTP/9.9\r\n\r\n", .status = "505", .reason = "HTTP Version Not Supported", .text = true },
    }) |c| {
        errdefer std.debug.print("wire: {s}\n", .{c.wire});
        var p: Probe = .{};
        var out: Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        overH1(&p, c.max_body, c.wire, &out.writer);
        var want: [256]u8 = undefined;
        const end = try std.mem.print(&want, "Content-Length: {d}\r\nConnection: close\r\n\r\n{s}{s}", .{
            c.reason.len + 1, if (c.text) c.reason else "", if (c.text) "\n" else "",
        });
        try testing.expectEqualStrings(c.status, out.written()[9..12]);
        try testing.expect(std.mem.endsWith(u8, out.written(), end));
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out.written(), "HTTP/1.1 "));
    }
}

test "h1: the 500 for unusable stream buffers is sent before the request is read, with its text" {
    var p: Probe = .{};
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var in: Reader = .fixed("HEAD / HTTP/1.1\r\nHost: t\r\n\r\n");
    var head_buf: [256]u8 = undefined;
    var body_buf: [16]u8 = undefined;
    var response_buf: [16]u8 = undefined;
    Server.serveStream(.{ .handler = Probe.handler, .context = &p }, &in, &out.writer, .{
        .head = &head_buf,
        .request_body = &body_buf,
        .response_body = &response_buf,
        .chunk = &.{},
    });
    try testing.expectEqualStrings("500", out.written()[9..12]);
    try testing.expect(std.mem.endsWith(u8, out.written(), "\r\n\r\nInternal Server Error\n"));
}

test "h1: a 1xx a handler sets is never the final head" {
    for (interim) |path| {
        errdefer std.debug.print("path: {s}\n", .{path});
        var wire: [256]u8 = undefined;
        var p: Probe = .{};
        var out: Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        overH1(&p, null, try std.mem.print(&wire, "GET {s} HTTP/1.1\r\nHost: t\r\n\r\nGET /next HTTP/1.1\r\nHost: t\r\n\r\n", .{path}), &out.writer);
        const got = out.written();
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 "));
        try testing.expectEqual(@as(usize, 0), std.mem.count(u8, got, "HTTP/1.1 1"));
        try testing.expectEqual(@as(u32, 1), p.errors.load(.monotonic));
        try testing.expectEqual(@as(u16, 500), p.status.load(.monotonic));
        // A handler error keeps the connection, and then the next request is
        // answered; a connection that does not keep says so.
        if (std.mem.count(u8, got, "HTTP/1.1 ") == 1)
            try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null)
        else
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nok"));
    }
}

// ── HTTP/2 ──────────────────────────────────────────────────────────────────

/// Client octets in parts; a part is read once its flag is up.
const Staged = struct {
    const Part = struct { bytes: []const u8, after: ?*std.atomic.Value(u32) = null };

    parts: []const Part,
    at: usize = 0,
    off: usize = 0,
    /// Milliseconds spent waiting for flags.
    waited: u32 = 0,
    reader: Reader,

    fn init(parts: []const Part, buffer: []u8) Staged {
        return .{ .parts = parts, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const s: *Staged = @alignCast(@fieldParentPtr("reader", r));
        while (s.at < s.parts.len) {
            const part = s.parts[s.at];
            if (part.after) |flag| while (flag.load(.acquire) == 0) {
                // A flag that never comes ends the input, and the test fails
                // on what it sees instead of hanging.
                if (s.waited == 10_000) return error.EndOfStream;
                s.waited += 1;
                testing.io.sleep(.fromMilliseconds(1), .awake) catch return error.ReadFailed;
            };
            if (s.off == part.bytes.len) {
                s.at += 1;
                s.off = 0;
                continue;
            }
            const n = try w.write(limit.sliceConst(part.bytes[s.off..]));
            s.off += n;
            return n;
        }
        return error.EndOfStream;
    }
};

const Threads = struct {
    list: std.ArrayList(std.Thread) = .empty,

    fn spawn(ctx: ?*anyopaque, task: h2_server.Task) bool {
        const t: *Threads = @ptrCast(@alignCast(ctx.?));
        t.list.ensureUnusedCapacity(testing.allocator, 1) catch return false;
        t.list.appendAssumeCapacity(std.Thread.spawn(.{}, run, .{task}) catch return false);
        return true;
    }
    fn run(task: h2_server.Task) void {
        task.func(task.ctx);
    }
    fn join(t: *Threads) void {
        for (t.list.items) |th| th.join();
        t.list.deinit(testing.allocator);
    }
};

/// Refuses the block a 9 000-octet request body is collected in, once armed.
/// The connection's receive buffer grows the same way, so the client fills it
/// past that size before the request (a frame of an unknown type, which is
/// ignored: RFC 9113 §4.1).
/// `refused` says that it was asked for: without that a test passes or fails on
/// whatever else happens to want as much.
pub const Starve = struct {
    armed: std.atomic.Value(bool) = .init(false),

    refused: std.atomic.Value(u32) = .init(0),

    const size = 16384;

    pub fn allocator(s: *Starve) Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *Starve = @ptrCast(@alignCast(ctx));
        if (len == size and alignment == .@"1" and s.armed.load(.acquire)) {
            _ = s.refused.fetchAdd(1, .monotonic);
            return null;
        }
        return testing.allocator.rawAlloc(len, alignment, ra);
    }
    fn resize(_: *anyopaque, m: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
        return testing.allocator.rawResize(m, alignment, len, ra);
    }
    fn remap(_: *anyopaque, m: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        return testing.allocator.rawRemap(m, alignment, len, ra);
    }
    fn free(_: *anyopaque, m: []u8, alignment: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(m, alignment, ra);
    }
};

/// What the server sent on stream 1.
const Seen = struct {
    status: [3]u8 = "---".*,
    content_length: ?u64 = null,
    heads: u32 = 0,
    data_frames: u32 = 0,
    data: usize = 0,
    end: bool = false,
    resets: [4]h2.ErrorCode = undefined,
    n_resets: usize = 0,

    fn of(octets: []const u8) !Seen {
        var seen: Seen = .{};
        var dec: hpack.Decoder = .init(testing.allocator, .{});
        defer dec.deinit();
        var rest = octets;
        while (rest.len >= h2.frame_header_len) {
            const h = h2.FrameHeader.decode(rest[0..h2.frame_header_len]);
            const payload = rest[h2.frame_header_len..][0..h.length];
            const kind = rest[3];
            const flags = rest[4];
            rest = rest[h2.frame_header_len + h.length ..];
            // HEADERS blocks are all decoded: the table is the connection's.
            if (kind == 1) {
                var list = try dec.decodeBlock(payload);
                defer list.deinit(testing.allocator);
                if (h.stream_id != 1) continue;
                seen.heads += 1;
                for (list.fields) |f| {
                    if (std.mem.eql(u8, f.name, ":status")) seen.status = f.value[0..3].*;
                    if (std.mem.eql(u8, f.name, "content-length")) seen.content_length = try std.fmt.parseInt(u64, f.value, 10);
                }
            }
            if (h.stream_id != 1) continue;
            if (kind == 0) {
                seen.data_frames += 1;
                seen.data += payload.len;
            }
            if (kind == 0 or kind == 1) seen.end = seen.end or flags & 1 != 0;
            if (kind == 3) {
                seen.resets[seen.n_resets] = @fromBackingInt(std.mem.readInt(u32, payload[0..4], .big));
                seen.n_resets += 1;
            }
        }
        return seen;
    }

    fn expectResets(seen: Seen, want: []const h2.ErrorCode) !void {
        try testing.expectEqualSlices(h2.ErrorCode, want, seen.resets[0..seen.n_resets]);
    }
};

const Send = struct {
    method: []const u8 = "GET",
    path: []const u8,
    /// The request ends with its head.
    complete: bool = true,
    /// Sent as DATA once the handler reads.
    body: []const u8 = "",
    /// Then RST_STREAM(CANCEL).
    reset: bool = false,
    max_body: ?u64 = null,
};

fn overH2(p: *Probe, send: Send, threaded: bool) !Seen {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var enc: hpack.Encoder = .init(a, .{});
    var first: std.ArrayList(u8) = .empty;
    try first.appendSlice(a, h2.preface);
    try h2.encodeSettings(a, &first, .{});
    // 12 000 octets of type 0xfa on stream 0.
    try first.appendSlice(a, &.{ 0, 0x2e, 0xe0, 0xfa, 0, 0, 0, 0, 0 });
    try first.appendNTimes(a, 0, 12_000);
    var block: std.ArrayList(u8) = .empty;
    try enc.encodeBlock(&[_]F{
        .{ .name = ":method", .value = send.method },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = send.path },
        .{ .name = ":authority", .value = "t" },
    }, &block);
    try h2.encodeHeaders(a, &first, 1, block.items, .{ .end_stream = send.complete });
    var second: std.ArrayList(u8) = .empty;
    if (send.body.len != 0) try h2.encodeData(a, &second, 1, send.body, .{ .end_stream = false });
    if (send.reset) try h2.encodeRstStream(a, &second, 1, .cancel);
    var last: std.ArrayList(u8) = .empty;
    try h2.encodePing(a, &last, .{ 1, 2, 3, 4, 5, 6, 7, 8 }, false);

    var starve: Starve = .{};
    p.starve = &starve;
    defer p.starve = null;
    var threads: Threads = .{};
    defer threads.join();
    var opts: h2_server.Options = .{
        .handler = Probe.handler,
        .context = p,
        .on_error = Probe.onError,
        .on_error_ctx = p,
        .max_body_bytes = send.max_body orelse 1 << 20,
        .stream_request = struct {
            fn open(_: ?*anyopaque, preview: h2_server.RequestPreview) bool {
                return std.mem.startsWith(u8, preview.path(), "/starve") or
                    std.mem.eql(u8, preview.path(), "/late") or std.mem.eql(u8, preview.path(), "/unread");
            }
        }.open,
    };
    if (threaded) opts.dispatcher = .{ .ctx = &threads, .spawn = Threads.spawn, .max_concurrent_handlers = 4 };
    // The second part waits for the handler, the last for its end: a request
    // that is answered without one is all the client says.
    const answered_by_server = send.max_body != null or std.mem.find(u8, send.path, "%00") != null;
    const parts = [_]Staged.Part{
        .{ .bytes = first.items },
        .{ .bytes = second.items, .after = if (second.items.len != 0 and !answered_by_server) &p.reading else null },
        .{ .bytes = last.items, .after = if (answered_by_server) null else &p.done },
    };
    var buffer: [4096]u8 = undefined;
    var in: Staged = .init(&parts, &buffer);
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    h2_server.serve(starve.allocator(), opts, &in.reader, &out.writer);
    p.refused = starve.refused.load(.monotonic);
    return Seen.of(out.written());
}

test "h1: upgrade sends its 101, and end after it is not a failure" {
    var p: Probe = .{};
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    overH1(&p, null, "GET /upgraded HTTP/1.1\r\nHost: t\r\n\r\n", &out.writer);
    try testing.expect(std.mem.startsWith(u8, out.written(), "HTTP/1.1 101 "));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out.written(), "HTTP/1.1 "));
    try testing.expectEqual(@as(u32, 0), p.errors.load(.monotonic));
}

test "h1: a response whose status was refused says the connection closes" {
    var p: Probe = .{};
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    overH1(&p, null, "GET /end HTTP/1.1\r\nHost: t\r\n\r\n", &out.writer);
    try testing.expect(p.must_close);
}

test "h2: the server's own answer to HEAD ends with its head, content-length included" {
    const Case = struct { send: Send, status: []const u8, reason: []const u8 };
    for ([_]bool{ false, true }) |threaded| for ([_]Case{
        .{ .send = .{ .method = "HEAD", .path = "/%00" }, .status = "400", .reason = "Bad Request" },
        .{ .send = .{ .method = "HEAD", .path = "/x", .complete = false, .body = "123456789", .max_body = 8 }, .status = "413", .reason = "Content Too Large" },
        .{ .send = .{ .method = "HEAD", .path = "/fail" }, .status = "500", .reason = "Internal Server Error" },
        .{ .send = .{ .method = "HEAD", .path = "/write" }, .status = "500", .reason = "Internal Server Error" },
        .{ .send = .{ .method = "HEAD", .path = "/propagate" }, .status = "500", .reason = "Internal Server Error" },
    }) |c| {
        errdefer std.debug.print("path {s}, threaded {}\n", .{ c.send.path, threaded });
        var p: Probe = .{};
        const seen = try overH2(&p, c.send, threaded);
        try testing.expectEqualStrings(c.status, &seen.status);
        try testing.expectEqual(@as(?u64, c.reason.len + 1), seen.content_length);
        try testing.expectEqual(@as(u32, 0), seen.data_frames);
        try testing.expect(seen.end);
        try seen.expectResets(&.{});
    };
}

test "h2: a 1xx a handler sets is never the final head" {
    for ([_]bool{ false, true }) |threaded| for (interim) |path| {
        errdefer std.debug.print("path {s}, threaded {}\n", .{ path, threaded });
        var p: Probe = .{};
        const seen = try overH2(&p, .{ .path = path }, threaded);
        try testing.expectEqualStrings("500", &seen.status);
        try testing.expectEqual(@as(u32, 1), seen.heads);
        try testing.expectEqual(@as(usize, "Internal Server Error\n".len), seen.data);
        try testing.expect(seen.end);
        try seen.expectResets(&.{});
        try testing.expectEqual(@as(u32, 1), p.errors.load(.monotonic));
        try testing.expectEqual(@as(u16, 500), p.status.load(.monotonic));
    };
}

test "h2: a response that fails while the request still arrives resets the stream once" {
    for ([_]bool{ false, true }) |threaded| {
        errdefer std.debug.print("threaded {}\n", .{threaded});
        var p: Probe = .{};
        const failed = try overH2(&p, .{ .method = "POST", .path = "/late", .complete = false }, threaded);
        try failed.expectResets(&.{.internal_error});
        // Without a failure the peer is still told to stop, once.
        var q: Probe = .{};
        const unread = try overH2(&q, .{ .method = "POST", .path = "/unread", .complete = false }, threaded);
        try testing.expect(unread.end);
        try unread.expectResets(&.{.no_error});
    }
}

test "h2: a streamed body there is no memory for: the response gets an end or a reset, whatever the handler does" {
    const body: [9000]u8 = @splat('b');
    const Case = struct { path: []const u8, status: []const u8, end: bool, reset: h2.ErrorCode };
    for ([_]bool{ false, true }) |threaded| for ([_]Case{
        .{ .path = "/starve", .status = "200", .end = false, .reset = .internal_error },
        // The answer was complete: nothing is wrong with it, only the request
        // is not wanted any more.
        .{ .path = "/starve-204", .status = "204", .end = true, .reset = .no_error },
        .{ .path = "/starve-propagate", .status = "500", .end = true, .reset = .no_error },
    }) |c| {
        errdefer std.debug.print("path {s}, threaded {}\n", .{ c.path, threaded });
        var p: Probe = .{};
        const seen = try overH2(&p, .{ .method = "POST", .path = c.path, .complete = false, .body = &body }, threaded);
        try testing.expectEqual(@as(u32, 1), p.refused);
        try testing.expectEqualStrings(c.status, &seen.status);
        try testing.expectEqual(c.end, seen.end);
        try seen.expectResets(&.{c.reset});
    };
}

test "h2: no frame on a stream the peer reset" {
    for ([_]bool{ false, true }) |threaded| {
        errdefer std.debug.print("threaded {}\n", .{threaded});
        var p: Probe = .{};
        const seen = try overH2(&p, .{ .method = "POST", .path = "/starve", .complete = false, .reset = true }, threaded);
        try testing.expectEqual(@as(u32, 0), seen.heads);
        try seen.expectResets(&.{});
    }
}
