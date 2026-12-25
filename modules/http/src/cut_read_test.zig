// SPDX-License-Identifier: MIT

//! A read of a request's body that ends in the middle of something, as a time
//! limit or a canceled task ends it, and what the connection may do after that:
//! nothing may be read from it as if the lost octets had never been there.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const crc32 = @import("crc32");
const testkit = @import("testkit");

const gzip = @import("gzip.zig");
const h1 = @import("h1.zig");
const Server = @import("Server.zig");

/// Hands out `wire` as a connection does whose read fails once, at `at`, and
/// goes on after that.
pub const FailsOnce = struct {
    wire: []const u8,
    at: usize,
    pos: usize = 0,
    failed: bool = false,
    interface: std.Io.Reader,

    pub fn init(wire: []const u8, at: usize, buffer: []u8) FailsOnce {
        return .{ .wire = wire, .at = at, .interface = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const s: *FailsOnce = @alignCast(@fieldParentPtr("interface", r));
        if (s.pos == s.at and !s.failed) {
            s.failed = true;
            return error.ReadFailed;
        }
        const end = if (s.failed) s.wire.len else s.at;
        if (s.pos == end) return error.EndOfStream;
        const n = try w.write(limit.sliceConst(s.wire[s.pos..end]));
        s.pos += n;
        return n;
    }
};

/// A chunked body whose data hold what would be the end of the body and a
/// request, for a reader that has lost its place.
pub const hidden = struct {
    const inner = "\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\nX: ";
    /// 0x40 octets, so that `40` without its `4` is a last chunk.
    const data = inner ++ @as([0x40 - 4 - inner.len]u8, @splat('a')) ++ "\r\n\r\n";
    pub const body = "5;a=b\r\nhello\r\n40\r\n" ++ data ++ "\r\n0\r\nX: 1\r\nY: 2\r\n\r\n";
    const content = "hello" ++ data;

    /// Whether the first `at` octets of the body end within a framing line.
    pub fn withinLine(at: usize) bool {
        const data2 = "5;a=b\r\nhello\r\n40\r\n".len;
        var from: usize = 0;
        for ([_]usize{
            "5;a=b\r\n".len, // and five octets of data
            "\r\n".len,
            "40\r\n".len,
            "\r\n".len,
            "0\r\n".len,
            "X: 1\r\n".len,
            "Y: 2\r\n".len,
            "\r\n".len,
        }, 0..) |len, i| {
            if (i == 1) from += "hello".len;
            if (i == 3) from = data2 + data.len;
            if (at > from and at < from + len) return true;
            from += len;
        }
        std.debug.assert(from == body.len);
        return false;
    }
};

test "ChunkedReader: a read that fails within a framing line is final, one that fails elsewhere loses nothing" {
    var within: usize = 0;
    for (0..hidden.body.len) |at| {
        errdefer std.debug.print("failed at {d}\n", .{at});
        var in_buf: [128]u8 = undefined;
        var trailer_buf: [64]u8 = undefined;
        var src: FailsOnce = .init(hidden.body, at, &in_buf);
        var buf: [16]u8 = undefined;
        var c: h1.ChunkedReader = .initCapturingTrailers(&src.interface, &buf, &trailer_buf);
        var got: std.Io.Writer.Allocating = .init(testing.allocator);
        defer got.deinit();
        try testing.expectError(error.ReadFailed, c.reader.streamRemaining(&got.writer));
        try testing.expectEqual(null, c.fail_reason);
        try testing.expectEqual(hidden.withinLine(at), c.line_cut);
        const rest = c.reader.streamRemaining(&got.writer);
        if (hidden.withinLine(at)) {
            within += 1;
            try testing.expectError(error.ReadFailed, rest);
            // Nothing of what follows was looked at.
            try testing.expectEqual(at, src.pos);
            try testing.expect(std.mem.startsWith(u8, hidden.content, got.written()));
        } else {
            _ = try rest;
            try testing.expectEqualStrings(hidden.content, got.written());
            try testing.expectEqualStrings("X: 1\r\nY: 2\r\n", c.trailers());
        }
    }
    try testing.expectEqual(@as(usize, 6 + 1 + 3 + 1 + 2 + 5 + 5 + 1), within);
}

test "GunzipBody: a read that fails is final, wherever it was" {
    // A header with every optional field, one of them with a second header in it.
    const plain = "hello gzip, hello";
    const crc = crc32.hash(plain);
    const wire = "\x1f\x8b\x08\x04\x00\x00\x00\x00\x00\xff" ++ "\x0b\x00" ++ "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x00" ++
        "\x01" ++ std.mem.toBytes(std.mem.nativeToLittle(u16, plain.len)) ++ std.mem.toBytes(~std.mem.nativeToLittle(u16, plain.len)) ++ plain ++
        std.mem.toBytes(std.mem.nativeToLittle(u32, crc)) ++ std.mem.toBytes(std.mem.nativeToLittle(u32, plain.len));
    for (0..wire.len + 1) |at| {
        errdefer std.debug.print("failed at {d}\n", .{at});
        var in_buf: [64]u8 = undefined;
        var src: FailsOnce = .init(wire, at, &in_buf);
        const sc = try testing.allocator.create(gzip.DecodeScratch);
        defer testing.allocator.destroy(sc);
        const padded = sc.start(&src.interface, .raw);
        var gb: Server.GunzipBody = .init(&sc.decompress.reader, 400, &sc.out);
        gb.scratch = sc;
        gb.trailer_check = .{ .source = padded };
        var got: std.Io.Writer.Allocating = .init(testing.allocator);
        defer got.deinit();
        // The decoder may have what it wants without the last read.
        if (gb.reader.streamRemaining(&got.writer)) |_| {
            try testing.expectEqualStrings(plain, got.written());
            continue;
        } else |err| try testing.expectEqual(error.ReadFailed, err);
        const before = got.written().len;
        for (0..3) |_| try testing.expectError(error.ReadFailed, gb.reader.streamRemaining(&got.writer));
        try testing.expectEqual(before, got.written().len);
        try testing.expect(std.mem.startsWith(u8, plain, got.written()));
    }
}

/// What the ends of a connection note for `sendCut`.
pub const Site = struct {
    io: std.Io,
    /// The first part of the body is on its way: `/early` may answer.
    go: std.Io.Event = .unset,
    /// The handler of `/early` at the server that reads the body is through.
    done: std.Io.Event = .unset,
    smuggled: std.atomic.Value(u32) = .init(0),

    /// `true`: an answer was written.
    pub fn other(s: *Site, req: *Server.Request, rw: *Server.ResponseWriter) !bool {
        if (std.mem.eql(u8, req.path, "/early")) return false;
        if (std.mem.eql(u8, req.path, "/smuggled")) _ = s.smuggled.fetchAdd(1, .acq_rel);
        try rw.writeAll(req.path);
        return true;
    }

    pub fn waitGo(s: *Site) !void {
        try s.go.waitTimeout(s.io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } });
    }

    /// Reads the body in a task of its own and gives that up.
    fn canceling(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const s: *Site = @ptrCast(@alignCast(req.context.?));
        if (try s.other(req, rw)) return;
        defer s.done.set(s.io);
        var reading = try s.io.concurrent(readAll, .{req.reader()});
        const went = s.waitGo();
        _ = reading.cancel(s.io) catch {};
        try went;
        try rw.writeError(413, "no");
    }

    fn readAll(r: *std.Io.Reader) error{ReadFailed}!usize {
        return r.discardRemaining();
    }

    /// Sends the first `at` octets of `hidden.body`, waits for the answer, sends
    /// the rest and one more request. False: the server ended the connection.
    pub fn sendCut(s: *Site, address: net.IpAddress, at: usize) !bool {
        const io = s.io;
        s.go.reset();
        s.done.reset();
        const conn = try address.connect(io, .{ .mode = .stream });
        defer conn.close(io);
        var rbuf: [2048]u8 = undefined;
        var sr = conn.reader(io, &rbuf);
        // One write for each part: a second small one would wait for the ACK of the first.
        var wbuf: [512]u8 = undefined;
        var sw = conn.writer(io, &wbuf);
        try sw.interface.writeAll("POST /early HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n");
        try sw.interface.writeAll(hidden.body[0..at]);
        try sw.interface.flush();
        // So that the reader has them, as a rule; else nothing is lost, and nothing is tested.
        try io.sleep(.fromMilliseconds(3), .awake);
        s.go.set(io);
        var head_buf: [1024]u8 = undefined;
        const early = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(@as(u16, 413), early.status);
        _ = try sr.interface.discardAll(@intCast(early.content_length.?));
        try s.done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } });
        sw.interface.writeAll(hidden.body[at..]) catch return false;
        sw.interface.writeAll("GET /next HTTP/1.1\r\nHost: t\r\n\r\n") catch return false;
        sw.interface.flush() catch return false;
        const raw = h1.readHead(&sr.interface, &head_buf) catch return false;
        const next = try h1.ResponseHead.parse(raw);
        try testing.expectEqual(@as(u16, 200), next.status);
        try testing.expectEqualStrings("/next", try sr.interface.take(@intCast(next.content_length.?)));
        return true;
    }

    pub fn everyCut(s: *Site, address: net.IpAddress) !void {
        var ended: usize = 0;
        for (0..hidden.body.len) |at| {
            errdefer std.debug.print("body cut at {d}\n", .{at});
            const goes_on = try s.sendCut(address, at);
            try testing.expectEqual(@as(u32, 0), s.smuggled.load(.acquire));
            if (!goes_on) {
                ended += 1;
                try testing.expect(hidden.withinLine(at));
            }
        }
        try testing.expect(ended != 0);
    }
};

test "server: a handler that cancels its reading of the body, wherever, never makes a request out of the body's data" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var site: Site = .{ .io = io };
    var server = Server.init(io, testing.allocator, .{ .handler = Site.canceling, .context = &site });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("server bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, serve, .{&server});
    defer t.join();
    defer server.shutdown();
    try site.everyCut(server.boundAddress());
}

fn serve(s: *Server) void {
    s.serve() catch {};
}
