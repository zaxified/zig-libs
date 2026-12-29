// SPDX-License-Identifier: MIT

//! Authenticated media: what the headers of an answer make of themselves, and
//! the streaming of an upload and of a large download over a socket. (Tests of
//! the redirects and refusals through the scripted homeserver are in
//! client_test.zig.) Expected values come from the specification (v1.19,
//! "Content repository"), RFC 6266 and RFC 8187 (its examples).

const std = @import("std");
const net = std.Io.net;
const testing = std.testing;
const Allocator = std.mem.Allocator;
const testkit = @import("testkit");
const media = @import("media.zig");
const client = @import("client.zig");
const api = @import("api.zig");

fn name(header: []const u8) !?[]const u8 {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = (try media.disposition(arena.allocator(), header)).file_name orelse return null;
    // Out of the arena before it goes.
    return try testing.allocator.dupe(u8, got);
}

fn expectName(expected: ?[]const u8, header: []const u8) !void {
    const got = try name(header);
    defer if (got) |g| testing.allocator.free(g);
    if (expected) |e| try testing.expectEqualStrings(e, got orelse return error.NoName) else try testing.expectEqual(null, got);
}

test "the media type of a Content-Type" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("application/octet-stream", try media.contentType(a, null));
    try testing.expectEqualStrings("image/png", try media.contentType(a, "image/png"));
    try testing.expectEqualStrings("image/png", try media.contentType(a, "Image/PNG"));
    try testing.expectEqualStrings("text/plain", try media.contentType(a, "text/plain; charset=utf-8"));
    // Not a media type, or two answers in one header.
    for ([_][]const u8{ "", "plain", "a b/c", "/", "text/html; a=1; a=2" }) |bad| {
        try testing.expectEqualStrings("application/octet-stream", try media.contentType(a, bad));
    }
    // A broken parameter does not take the type with it.
    try testing.expectEqualStrings("image/png", try media.contentType(a, "image/png; x"));
}

test "the disposition and the file name of a Content-Disposition" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const none = try media.disposition(a, null);
    try testing.expectEqual(media.Disposition.attachment, none.disposition);
    try testing.expectEqual(null, none.file_name);
    // The specification's own example.
    const spec = try media.disposition(a, "inline; filename=\"filename.jpg\"");
    try testing.expectEqual(media.Disposition.@"inline", spec.disposition);
    try testing.expectEqualStrings("filename.jpg", spec.file_name.?);
    try testing.expectEqual(media.Disposition.@"inline", (try media.disposition(a, "INLINE")).disposition);
    try testing.expectEqual(media.Disposition.attachment, (try media.disposition(a, "attachment; filename=x")).disposition);
    // Anything else is an attachment.
    try testing.expectEqual(media.Disposition.attachment, (try media.disposition(a, "form-data; name=x")).disposition);
}

test "file names" {
    try expectName("a.txt", "attachment; filename=a.txt");
    try expectName("a b.txt", "attachment; filename=\"a b.txt\"");
    try expectName("a\"b.txt", "attachment; filename=\"a\\\"b.txt\"");
    // RFC 8187: the extended form, and the one that wins.
    try expectName("\u{20ac} rates", "attachment; filename*=UTF-8''%e2%82%ac%20rates");
    try expectName("\u{20ac} rates", "attachment; filename=\"EURO rates\"; filename*=utf-8''%e2%82%ac%20rates");
    // An encoding we do not read, or text that is not: the plain name.
    try expectName("plain.txt", "attachment; filename*=iso-8859-1''%a3%20rates; filename=plain.txt");
    try expectName("plain.txt", "attachment; filename*=UTF-8''%ff; filename=plain.txt");
    try expectName("plain.txt", "attachment; filename*=UTF-8''%4; filename=plain.txt");
    try expectName("plain.txt", "attachment; filename*=UTF-8''%zz; filename=plain.txt");
    try expectName("plain.txt", "attachment; filename*=UTF-8; filename=plain.txt");
    try expectName(null, "attachment; filename*=iso-8859-1''%a3");
    // A directory is no part of a name.
    try expectName("passwd", "attachment; filename=\"../../etc/passwd\"");
    try expectName("passwd", "attachment; filename=\"C:\\\\etc\\\\passwd\"");
    try expectName("c.txt", "attachment; filename*=UTF-8''a%2Fb%2F..%2Fc.txt");
    // Names that are none.
    try expectName(null, "attachment; filename=\"\"");
    try expectName(null, "attachment; filename=\"..\"");
    try expectName(null, "attachment; filename=\".\"");
    try expectName(null, "attachment; filename=\"a/\"");
    try expectName(null, "attachment; filename*=UTF-8''..");
    try expectName(null, "attachment");
    // Characters that act on the terminal or on the order of letters.
    for ([_][]const u8{ "%01", "%1f", "%7f", "%c2%80", "%c2%9f", "%e2%80%ae", "%e2%80%8f", "%e2%80%8e", "%e2%81%a6", "%e2%81%a9", "%d8%9c" }) |bad| {
        var buf: [64]u8 = undefined;
        try expectName(null, try std.fmt.bufPrint(&buf, "attachment; filename*=UTF-8''a{s}b", .{bad}));
    }
    // The edges of those ranges are fine.
    for ([_][]const u8{ "%20", "%7e", "%c2%a0", "%e2%80%8d", "%e2%80%a9", "%e2%81%a5", "%e2%81%aa" }) |ok| {
        var buf: [64]u8 = undefined;
        const header = try std.fmt.bufPrint(&buf, "attachment; filename*=UTF-8''a{s}b", .{ok});
        const got = try name(header);
        defer if (got) |g| testing.allocator.free(g);
        try testing.expect(got != null);
    }
    // Two names in one header: neither.
    try expectName(null, "attachment; filename=a.txt; filename=b.txt");
    try expectName("a.txt", "attachment; filename=a.txt; filename=a.txt");
    // The longest name.
    var long: [300]u8 = undefined;
    @memset(&long, 'x');
    var header: [400]u8 = undefined;
    const ok = try std.fmt.bufPrint(&header, "attachment; filename={s}", .{long[0..media.max_file_name]});
    try expectName(long[0..media.max_file_name], ok);
    const too = try std.fmt.bufPrint(&header, "attachment; filename={s}", .{long[0 .. media.max_file_name + 1]});
    try expectName(null, too);
}

test "what may be shown in place" {
    for (media.inline_types) |t| try testing.expect(media.isInlineType(t));
    for ([_][]const u8{ "text/html", "image/svg+xml", "application/octet-stream", "image/PNG", "", "image/png; x=1" }) |t| {
        try testing.expect(!media.isInlineType(t));
    }
    const shown: media.Content = .{ .content_type = "image/png", .disposition = .@"inline", .file_name = null, .size = 0 };
    try testing.expect(shown.showable());
    var c = shown;
    c.disposition = .attachment;
    try testing.expect(!c.showable());
    c = shown;
    c.content_type = "text/html";
    try testing.expect(!c.showable());
}

test "media requests" {
    const gpa = testing.allocator;
    var r = try api.download(gpa, "mxc://example.org/AbC-_9", .{});
    r.deinit(gpa);
    try expectTarget("/_matrix/client/v1/media/download/example.org/AbC-_9", api.download(gpa, "mxc://example.org/AbC-_9", .{}), 20_000);
    try expectTarget("/_matrix/client/v1/media/download/example.org/a/n%20a.png?timeout_ms=5000", api.download(gpa, "mxc://example.org/a", .{ .file_name = "n a.png", .timeout_ms = 5000 }), 5000);
    try expectTarget("/_matrix/client/v1/media/thumbnail/example.org/a?width=32&height=48", api.thumbnail(gpa, "mxc://example.org/a", .{ .width = 32, .height = 48 }), 20_000);
    try expectTarget("/_matrix/client/v1/media/thumbnail/example.org/a?width=1&height=2&method=scale&animated=true&timeout_ms=7", api.thumbnail(gpa, "mxc://example.org/a", .{ .width = 1, .height = 2, .method = .scale, .animated = true, .timeout_ms = 7 }), 7);
    try expectTarget("/_matrix/client/v1/media/thumbnail/example.org/a?width=1&height=2&method=crop&animated=false", api.thumbnail(gpa, "mxc://example.org/a", .{ .width = 1, .height = 2, .method = .crop, .animated = false }), 20_000);
    try expectTarget("/_matrix/media/v3/upload", api.upload(gpa, null), 0);
    try expectTarget("/_matrix/media/v3/upload?filename=a%2Fb%20c", api.upload(gpa, "a/b c"), 0);
    try expectTarget("/_matrix/client/v1/media/config", api.mediaConfig(gpa), 0);
    // Not an mxc URI, a path that leaves the endpoint, text that is no UTF-8.
    for ([_][]const u8{ "", "https://example.org/a", "mxc://example.org", "mxc://example.org/", "mxc://example.org/a/b", "mxc://example.org/..", "mxc://exa mple/a" }) |bad| {
        try testing.expectError(error.InvalidArgument, api.download(gpa, bad, .{}));
        try testing.expectError(error.InvalidArgument, api.thumbnail(gpa, bad, .{ .width = 1, .height = 1 }));
    }
    try testing.expectError(error.InvalidArgument, api.download(gpa, "mxc://example.org/a", .{ .file_name = ".." }));
    try testing.expectError(error.InvalidArgument, api.download(gpa, "mxc://example.org/a", .{ .file_name = "\xff" }));
    try testing.expectError(error.InvalidArgument, api.upload(gpa, "\xff"));
}

fn expectTarget(expected: []const u8, made: api.Error!api.Request, wait_ms: u32) !void {
    var r = try made;
    defer r.deinit(testing.allocator);
    try testing.expectEqualStrings(expected, r.target);
    try testing.expectEqual(null, r.body);
    try testing.expect(r.authenticated);
    try testing.expectEqual(wait_ms, r.wait_ms);
}

// ── over a socket ───────────────────────────────────────────────────────────

/// A homeserver on 127.0.0.1 that answers one connection after the other with
/// the replies it was given, and keeps what it was sent.
const Loop = struct {
    io: std.Io,
    server: net.Server,
    replies: []const []const u8,
    served: std.atomic.Value(usize) = .init(0),
    seen: [4]Seen = @splat(.{}),

    const Seen = struct {
        head: [1024]u8 = undefined,
        head_len: usize = 0,
        body: [8192]u8 = undefined,
        body_len: usize = 0,

        fn headText(s: *const Seen) []const u8 {
            return s.head[0..s.head_len];
        }
    };

    fn run(l: *Loop) void {
        for (l.replies, 0..) |reply, i| {
            defer _ = l.served.fetchAdd(1, .release);
            const s = l.server.accept(l.io) catch return;
            defer s.close(l.io);
            var rbuf: [4096]u8 = undefined;
            var wbuf: [512]u8 = undefined;
            var sr = s.reader(l.io, &rbuf);
            var sw = s.writer(l.io, &wbuf);
            const seen = &l.seen[i];
            var length: usize = 0;
            while (true) {
                const line = sr.interface.takeDelimiterInclusive('\n') catch break;
                if (seen.head_len + line.len <= seen.head.len) {
                    @memcpy(seen.head[seen.head_len..][0..line.len], line);
                    seen.head_len += line.len;
                }
                if (std.ascii.startsWithIgnoreCase(line, "content-length:")) length = std.fmt.parseInt(usize, std.mem.trim(u8, line[15..], " \r\n"), 10) catch 0;
                if (line.len <= 2) break;
            }
            const n = @min(length, seen.body.len);
            sr.interface.readSliceAll(seen.body[0..n]) catch {};
            seen.body_len = n;
            sw.interface.writeAll(reply) catch return;
            sw.interface.flush() catch return;
        }
    }

    /// Lets a thread that still waits for a client end.
    fn release(l: *Loop, port: u16) void {
        while (l.served.load(.acquire) < l.replies.len) {
            const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
            const s = addr.connect(l.io, .{ .mode = .stream }) catch return;
            s.close(l.io);
            std.Thread.yield() catch {};
        }
    }
};

fn answer(comptime status: []const u8, comptime body: []const u8) []const u8 {
    return std.fmt.comptimePrint("HTTP/1.1 {s}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ status, body.len, body });
}

const Rig = struct {
    threaded: std.Io.Threaded,
    loop: Loop,
    thread: std.Thread,
    port: u16,
    c: client.Client,
    arena: std.heap.ArenaAllocator,
    refusal: client.Refusal = undefined,

    fn start(r: *Rig, replies: []const []const u8) !void {
        return r.startWith(testing.allocator, "A1", replies);
    }

    /// `gpa` is the client's; `token` its access token.
    fn startWith(r: *Rig, gpa: Allocator, token: []const u8, replies: []const []const u8) !void {
        r.threaded = .init(testing.allocator, .{});
        errdefer r.threaded.deinit();
        const io = r.threaded.io();
        const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const listener = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        r.port = listener.socket.address.getPort();
        r.loop = .{ .io = io, .server = listener, .replies = replies };
        r.thread = try std.Thread.spawn(.{}, Loop.run, .{&r.loop});
        var url: [48]u8 = undefined;
        r.c = try .init(io, gpa, try std.fmt.bufPrint(&url, "http://127.0.0.1:{d}/hs", .{r.port}), .{ .allow_plain_http = true });
        try r.c.restore(.{ .user_id = "@me:example.org", .device_id = "DEV", .access_token = token, .refresh_token = "R1" });
        r.arena = .init(testing.allocator);
    }

    fn stop(r: *Rig) void {
        r.loop.release(r.port);
        r.thread.join();
        r.loop.server.socket.close(r.loop.io);
        r.c.deinit();
        r.arena.deinit();
        r.threaded.deinit();
    }
};

test "an upload is streamed with its length and its type" {
    var r: Rig = undefined;
    try r.start(&.{answer("200 OK", "{\"content_uri\":\"mxc://example.org/AbC\"}")});
    defer r.stop();
    // More in the source than the length: only the length goes.
    var src: std.Io.Reader = .fixed("hello world");
    const uri = try r.c.upload(r.arena.allocator(), "a b.txt", "Text/Plain; charset=utf-8", &src, 5, &r.refusal);
    try testing.expectEqualStrings("mxc://example.org/AbC", uri);
    const seen = &r.loop.seen[0];
    const head = seen.headText();
    try testing.expect(std.mem.startsWith(u8, head, "POST /hs/_matrix/media/v3/upload?filename=a%20b.txt HTTP/1.1\r\n"));
    try testing.expect(std.mem.find(u8, head, "Authorization: Bearer A1\r\n") != null);
    try testing.expect(std.mem.find(u8, head, "Content-Type: Text/Plain; charset=utf-8\r\n") != null);
    try testing.expect(std.mem.find(u8, head, "Content-Length: 5\r\n") != null);
    try testing.expect(std.mem.find(u8, head, "Transfer-Encoding") == null);
    try testing.expectEqualStrings("hello", seen.body[0..seen.body_len]);
    // The rest of the source is still there.
    try testing.expectEqualStrings(" world", try src.take(6));
}

test "an upload without a name, and an empty one" {
    var r: Rig = undefined;
    try r.start(&.{answer("200 OK", "{\"content_uri\":\"mxc://example.org/x\"}")});
    defer r.stop();
    var src: std.Io.Reader = .fixed("");
    _ = try r.c.upload(r.arena.allocator(), null, "application/octet-stream", &src, 0, &r.refusal);
    try testing.expect(std.mem.startsWith(u8, r.loop.seen[0].headText(), "POST /hs/_matrix/media/v3/upload HTTP/1.1\r\n"));
    try testing.expectEqual(0, r.loop.seen[0].body_len);
}

test "an upload whose source is too short is dropped" {
    var r: Rig = undefined;
    try r.start(&.{answer("200 OK", "{}")});
    defer r.stop();
    var src: std.Io.Reader = .fixed("abc");
    try testing.expectError(error.SourceTooShort, r.c.upload(r.arena.allocator(), null, "text/plain", &src, 10, &r.refusal));
}

test "what the server says to an upload" {
    var r: Rig = undefined;
    try r.start(&.{
        answer("403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\"}"),
        answer("413 Payload Too Large", "{\"errcode\":\"M_TOO_LARGE\",\"error\":\"big\"}"),
        answer("200 OK", "{\"content_uri\":\"http://example.org/x\"}"),
        answer("200 OK", "[]"),
    });
    defer r.stop();
    const a = r.arena.allocator();
    var src: std.Io.Reader = .fixed("abcabcabcabc");
    try testing.expectError(error.Refused, r.c.upload(a, null, "text/plain", &src, 3, &r.refusal));
    try testing.expectEqual(403, r.refusal.status);
    try testing.expect(r.refusal.is("M_FORBIDDEN"));
    try testing.expectError(error.Refused, r.c.upload(a, null, "text/plain", &src, 3, &r.refusal));
    try testing.expect(r.refusal.is("M_TOO_LARGE"));
    try testing.expectError(error.MalformedAnswer, r.c.upload(a, null, "text/plain", &src, 3, &r.refusal));
    try testing.expectError(error.MalformedAnswer, r.c.upload(a, null, "text/plain", &src, 3, &r.refusal));
}

test "an upload's answer is held to max_object_members" {
    const reply = answer("200 OK", "{\"content_uri\":\"mxc://example.org/a\",\"k\":0,\"l\":0}");
    var r: Rig = undefined;
    try r.start(&.{ reply, reply });
    defer r.stop();
    const a = r.arena.allocator();
    var src: std.Io.Reader = .fixed("abcabc");
    r.c.options.max_object_members = 2;
    try testing.expectError(error.TooManyMembers, r.c.upload(a, null, "text/plain", &src, 3, &r.refusal));
    r.c.options.max_object_members = 3;
    try testing.expectEqualStrings("mxc://example.org/a", try r.c.upload(a, null, "text/plain", &src, 3, &r.refusal));
}

test "an upload with an expired token renews it and asks to be repeated" {
    var r: Rig = undefined;
    try r.start(&.{
        answer("401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"x\"}"),
        answer("200 OK", "{\"access_token\":\"A2\",\"refresh_token\":\"R2\"}"),
        answer("200 OK", "{\"content_uri\":\"mxc://example.org/x\"}"),
    });
    defer r.stop();
    const a = r.arena.allocator();
    var src: std.Io.Reader = .fixed("abcabc");
    try testing.expectError(error.Refused, r.c.upload(a, null, "text/plain", &src, 3, &r.refusal));
    try testing.expect(r.refusal.is("M_UNKNOWN_TOKEN"));
    try testing.expect(std.mem.startsWith(u8, r.loop.seen[1].headText(), "POST /hs/_matrix/client/v3/refresh"));
    const s = (try r.c.session()).?;
    defer r.c.freeSession(s);
    try testing.expectEqualStrings("A2", s.access_token);
    // The second try, with the source as it is, goes as the new token.
    _ = try r.c.upload(a, null, "text/plain", &src, 3, &r.refusal);
    try testing.expect(std.mem.find(u8, r.loop.seen[2].headText(), "Authorization: Bearer A2\r\n") != null);
}

test "a download of many buffers arrives whole, and one with no length is cut at the limit" {
    const head = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n", .{65536});
    const full = comptime blk: {
        @setEvalBranchQuota(200_000);
        var b: [head.len + 65536]u8 = undefined;
        @memcpy(b[0..head.len], head);
        for (b[head.len..], 0..) |*ch, k| ch.* = "0123456789abcdef"[k % 16];
        const done = b;
        break :blk done;
    };
    const big: []const u8 = full[head.len..];
    var r: Rig = undefined;
    try r.start(&.{
        &full,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789",
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789",
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
    });
    defer r.stop();
    const a = r.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const got = try r.c.download(a, "mxc://example.org/a", .{}, &out.writer, big.len, &r.refusal);
    try testing.expectEqual(big.len, got.size);
    try testing.expectEqualStrings(big, out.written());

    // No length to refuse by: what comes after the limit is not written.
    var cut: std.Io.Writer.Allocating = .init(testing.allocator);
    defer cut.deinit();
    try testing.expectError(error.TooLarge, r.c.download(a, "mxc://example.org/a", .{}, &cut.writer, 4, &r.refusal));
    try testing.expectEqualStrings("0123", cut.written());
    // Ending exactly at the limit is whole.
    var exact: std.Io.Writer.Allocating = .init(testing.allocator);
    defer exact.deinit();
    const ten = try r.c.download(a, "mxc://example.org/a", .{}, &exact.writer, 10, &r.refusal);
    try testing.expectEqual(10, ten.size);
    // Empty, with a limit of nothing.
    const zero = try r.c.download(a, "mxc://example.org/a", .{}, &exact.writer, 0, &r.refusal);
    try testing.expectEqual(0, zero.size);
}

test "a writer that cannot take the download ends it" {
    var r: Rig = undefined;
    try r.start(&.{"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n0123456789"});
    defer r.stop();
    var small: [4]u8 = undefined;
    var out: std.Io.Writer = .fixed(&small);
    try testing.expectError(error.WriteFailed, r.c.download(r.arena.allocator(), "mxc://example.org/a", .{}, &out, 100, &r.refusal));
}

test "a body shorter than its Content-Length is an error, not a download" {
    var r: Rig = undefined;
    try r.start(&.{"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\nabc"});
    defer r.stop();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const got = r.c.download(r.arena.allocator(), "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal);
    if (got) |ok| {
        std.debug.print("accepted a short body: size {d}\n", .{ok.size});
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "a refusal that was kept from before is not read into an upload that failed for another reason" {
    var r: Rig = undefined;
    try r.start(&.{answer("200 OK", "{}")});
    defer r.stop();
    r.refusal = .{ .status = 401, .errcode = "M_UNKNOWN_TOKEN" };
    var src: std.Io.Reader = .fixed("abc");
    try testing.expectError(error.SourceTooShort, r.c.upload(r.arena.allocator(), null, "text/plain", &src, 10, &r.refusal));
    const s = (try r.c.session()).?;
    defer r.c.freeSession(s);
    try testing.expectEqualStrings("A1", s.access_token);
}

test "an upload is not redirected" {
    var r: Rig = undefined;
    try r.start(&.{
        "HTTP/1.1 307 Temporary Redirect\r\nConnection: close\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n",
        answer("200 OK", "{\"content_uri\":\"mxc://e/x\"}"),
    });
    defer r.stop();
    var src: std.Io.Reader = .fixed("abc");
    try testing.expectError(error.Refused, r.c.upload(r.arena.allocator(), null, "text/plain", &src, 3, &r.refusal));
    try testing.expectEqual(307, r.refusal.status);
    // The server counts after it has closed, and the client has its answer before.
    while (r.loop.served.load(.acquire) == 0) try testing.io.sleep(.fromMilliseconds(1), .awake);
    try testing.expectEqual(1, r.loop.served.load(.acquire));
}

// ── a body that stops, and one that is slow ─────────────────────────────────

/// A homeserver that answers one connection with `pieces`, each after its pause,
/// and then holds the connection open (without closing it) until the client
/// hangs up.
const Paced = struct {
    io: std.Io,
    server: net.Server,
    pieces: []const Piece,

    const Piece = struct { bytes: []const u8, pause_ms: u32 = 0 };

    fn run(p: *Paced) void {
        const s = p.server.accept(p.io) catch return;
        defer s.close(p.io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [512]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        while (true) {
            const line = sr.interface.takeDelimiterInclusive('\n') catch return;
            if (line.len <= 2) break;
        }
        for (p.pieces) |piece| {
            if (piece.pause_ms != 0) p.io.sleep(.fromMilliseconds(piece.pause_ms), .awake) catch return;
            sw.interface.writeAll(piece.bytes) catch return;
            sw.interface.flush() catch return;
        }
        // Silent from here on: wait for the client to hang up.
        _ = sr.interface.takeByte() catch return;
    }
};

const Fetch = struct { stall_ms: u32, max_bytes: u64 = 1000, thumbnail: bool = false };

fn pacedFetch(f: Fetch, pieces: []const Paced.Piece, out: *std.Io.Writer, refusal: *client.Refusal) !media.Content {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer listener.socket.close(io);
    const port = listener.socket.address.getPort();
    var paced: Paced = .{ .io = io, .server = listener, .pieces = pieces };
    const thread = try std.Thread.spawn(.{}, Paced.run, .{&paced});
    defer thread.join();
    return pacedClient(io, port, f, out, refusal);
}

fn pacedClient(io: std.Io, port: u16, f: Fetch, out: *std.Io.Writer, refusal: *client.Refusal) !media.Content {
    var url: [48]u8 = undefined;
    var c: client.Client = try .init(io, testing.allocator, try std.fmt.bufPrint(&url, "http://127.0.0.1:{d}/hs", .{port}), .{ .allow_plain_http = true, .media_stall_ms = f.stall_ms });
    defer c.deinit();
    try c.restore(.{ .user_id = "@me:example.org", .device_id = "DEV", .access_token = "A1" });
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    if (f.thumbnail) return c.thumbnail(arena.allocator(), "mxc://example.org/a", .{ .width = 8, .height = 8 }, out, f.max_bytes, refusal);
    return c.download(arena.allocator(), "mxc://example.org/a", .{}, out, f.max_bytes, refusal);
}

fn pacedDownload(stall_ms: u32, pieces: []const Paced.Piece, out: *std.Io.Writer, refusal: *client.Refusal) !media.Content {
    return pacedFetch(.{ .stall_ms = stall_ms }, pieces, out, refusal);
}

const ten_head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";

test "a download that stops in the middle is a Timeout, not a short file" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var refusal: client.Refusal = undefined;
    try testing.expectError(error.Timeout, pacedDownload(200, &.{.{ .bytes = ten_head ++ "01234" }}, &out.writer, &refusal));
    // What arrived stays in the writer.
    try testing.expectEqualStrings("01234", out.written());
}

test "a slow but moving download passes: every read restarts the clock" {
    // 6 pieces of 1 byte, 250 ms apart: 1.5 s in all, above the 1000 ms stall limit, and
    // every pause four times below it, so a loaded runner does not eat the margin.
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var refusal: client.Refusal = undefined;
    const pieces = [_]Paced.Piece{
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n" },
        .{ .bytes = "a", .pause_ms = 250 },
        .{ .bytes = "b", .pause_ms = 250 },
        .{ .bytes = "c", .pause_ms = 250 },
        .{ .bytes = "d", .pause_ms = 250 },
        .{ .bytes = "e", .pause_ms = 250 },
        .{ .bytes = "f", .pause_ms = 250 },
    };
    const got = try pacedDownload(1000, &pieces, &out.writer, &refusal);
    try testing.expectEqual(6, got.size);
    try testing.expectEqualStrings("abcdef", out.written());
}

test "with the stall limit off a download waits for the body" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var refusal: client.Refusal = undefined;
    const pieces = [_]Paced.Piece{
        .{ .bytes = ten_head ++ "01234" },
        .{ .bytes = "56789", .pause_ms = 800 },
    };
    const got = try pacedDownload(0, &pieces, &out.writer, &refusal);
    try testing.expectEqual(10, got.size);
}

test "a body that stops exactly at max_bytes is a Timeout too: whole or cut is not known" {
    // No Content-Length and no close: the body ends when the peer says so. After
    // max_bytes the client asks whether there is more, and the peer is silent.
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var refusal: client.Refusal = undefined;
    try testing.expectError(error.Timeout, pacedFetch(.{ .stall_ms = 200, .max_bytes = 5 }, &.{.{ .bytes = "HTTP/1.1 200 OK\r\n\r\n01234" }}, &out.writer, &refusal));
    try testing.expectEqualStrings("01234", out.written());
}

test "a thumbnail that stops in the middle is a Timeout" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var refusal: client.Refusal = undefined;
    try testing.expectError(error.Timeout, pacedFetch(.{ .stall_ms = 200, .thumbnail = true }, &.{.{ .bytes = ten_head ++ "01234" }}, &out.writer, &refusal));
    try testing.expectEqualStrings("01234", out.written());
}

test "the stall limit holds on the body behind a redirect" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var home = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer home.socket.close(io);
    var cdn = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer cdn.socket.close(io);
    var head: [160]u8 = undefined;
    const redirect = try std.fmt.bufPrint(&head, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{d}/file\r\nContent-Length: 0\r\n\r\n", .{cdn.socket.address.getPort()});
    var first: Paced = .{ .io = io, .server = home, .pieces = &.{.{ .bytes = redirect }} };
    var second: Paced = .{ .io = io, .server = cdn, .pieces = &.{.{ .bytes = ten_head ++ "01234" }} };
    const t1 = try std.Thread.spawn(.{}, Paced.run, .{&first});
    defer t1.join();
    const t2 = try std.Thread.spawn(.{}, Paced.run, .{&second});
    defer t2.join();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var refusal: client.Refusal = undefined;
    try testing.expectError(error.Timeout, pacedClient(io, home.socket.address.getPort(), .{ .stall_ms = 200 }, &out.writer, &refusal));
    try testing.expectEqualStrings("01234", out.written());
}

test "no access token is left in freed memory after an upload" {
    // As the same test of the OAuth login: where `Allocator.free` fills a block
    // itself (Debug, ReleaseSafe) this sees nothing; ReleaseFast judges.
    const token = "syt_UploadTokenThatIsLongEnough0123456789";
    const Watch = struct {
        var found = false;
        var frees: usize = 0;

        fn look(memory: []const u8) void {
            frees += 1;
            if (std.mem.find(u8, memory, token) != null) found = true;
        }
        fn alloc(_: *anyopaque, n: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
            return testing.allocator.rawAlloc(n, al, ra);
        }
        fn resize(_: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
            if (n < m.len) look(m[n..]);
            return testing.allocator.rawResize(m, al, n, ra);
        }
        fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
            return null;
        }
        fn free(_: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
            look(m);
            testing.allocator.rawFree(m, al, ra);
        }
    };
    Watch.found = false;
    Watch.frees = 0;
    const watch: Allocator = .{ .ptr = undefined, .vtable = &.{ .alloc = Watch.alloc, .resize = Watch.resize, .remap = Watch.remap, .free = Watch.free } };
    {
        var r: Rig = undefined;
        try r.startWith(watch, token, &.{answer("200 OK", "{\"content_uri\":\"mxc://example.org/AbC\"}")});
        defer r.stop();
        var src: std.Io.Reader = .fixed("hello");
        _ = try r.c.upload(r.arena.allocator(), null, "text/plain", &src, 5, &r.refusal);
        try testing.expect(std.mem.find(u8, r.loop.seen[0].headText(), "Authorization: Bearer " ++ token ++ "\r\n") != null);
    }
    try testing.expect(Watch.frees > 5);
    try testing.expect(!Watch.found);
}
