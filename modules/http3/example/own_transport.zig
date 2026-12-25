// SPDX-License-Identifier: MIT

//! A request and its answer over a transport written here: two ends that see the same buffers. It is
//! the smallest thing that meets the contract, without flow control; a real adapter keeps the octets
//! of a QUIC connection in the same places. The client is a session, the server a `ServerConnection`
//! with a handler as `http` has them for HTTP/1.1 and HTTP/2, on a thread of its own.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const transport = http3.transport;
const StreamId = transport.StreamId;
const Side = transport.Side;

/// One direction of one stream.
const Half = struct {
    octets: [2048]u8 = undefined,
    len: usize = 0,
    fin: bool = false,
    /// The reader has been told of what is here.
    told: bool = true,
};

/// What both ends share. Eight streams are enough for one request.
const Wire = struct {
    /// Indexed by the sender, then by the stream's id.
    halves: [2][16]Half = @splat(@splat(.{})),
    opened: [16]bool = @splat(false),
    accepted: [16]bool = @splat(false),
};

const End = struct {
    wire: *Wire,
    side: Side,

    pub const caps: transport.Caps = .{
        .borrowed_write = false,
        .priorities = false,
        .per_stream_backpressure = true,
        .wide_error_codes = true,
    };

    fn in(e: *End, id: StreamId) *Half {
        return &e.wire.halves[@backingInt(e.side.peer())][@intCast(@backingInt(id))];
    }
    fn out(e: *End, id: StreamId) transport.FinishError!*Half {
        const i = @backingInt(id);
        if (i >= 16 or !e.wire.opened[@intCast(i)]) return error.UnknownStream;
        const half = &e.wire.halves[@backingInt(e.side)][@intCast(i)];
        if (half.fin) return error.Finished;
        return half;
    }

    pub fn event(e: *End) ?transport.Event {
        for (e.wire.opened, 0..) |is_open, i| {
            const id: StreamId = @fromBackingInt(@intCast(i));
            if (!is_open) continue;
            if (id.initiator() != e.side and !e.wire.accepted[i]) return .{ .stream_opened = id.dir() };
            const half = e.in(id);
            if (!half.told) {
                half.told = true;
                return .{ .readable = id };
            }
        }
        return null;
    }
    pub fn acceptStream(e: *End, dir: transport.Dir) transport.AcceptError!?StreamId {
        for (e.wire.opened, &e.wire.accepted, 0..) |is_open, *accepted, i| {
            const id: StreamId = @fromBackingInt(@intCast(i));
            if (!is_open or accepted.* or id.dir() != dir or id.initiator() == e.side) continue;
            accepted.* = true;
            return id;
        }
        return null;
    }
    pub fn openStream(e: *End, dir: transport.Dir) transport.OpenError!StreamId {
        var n: u60 = 0;
        while (true) : (n += 1) {
            const id = StreamId.init(e.side, dir, n);
            if (@backingInt(id) >= 16) return error.StreamLimit;
            const is_open = &e.wire.opened[@intCast(@backingInt(id))];
            if (is_open.*) continue;
            is_open.* = true;
            return id;
        }
    }
    pub fn peek(e: *End, id: StreamId) transport.ReadError!transport.Readable {
        const half = e.in(id);
        return .{ .bytes = half.octets[0..half.len], .fin = half.fin };
    }
    pub fn consume(e: *End, id: StreamId, n: usize) void {
        const half = e.in(id);
        std.mem.copyForwards(u8, half.octets[0 .. half.len - n], half.octets[n..half.len]);
        half.len -= n;
    }
    pub fn write(e: *End, id: StreamId, bytes: []const u8) transport.WriteError!usize {
        const half = try e.out(id);
        // The example never fills a buffer, so it never has to report `writable`.
        const n = @min(bytes.len, half.octets.len - half.len);
        @memcpy(half.octets[half.len..][0..n], bytes[0..n]);
        half.len += n;
        half.told = n == 0;
        return n;
    }
    pub fn finish(e: *End, id: StreamId) transport.FinishError!void {
        const half = try e.out(id);
        half.fin = true;
        half.told = false;
    }
    pub fn reset(_: *End, _: StreamId, _: u62) void {}
    pub fn stopSending(_: *End, _: StreamId, _: u62) void {}
    pub fn setPriority(_: *End, _: StreamId, _: transport.Priority) void {}
    pub fn close(_: *End, _: u62, _: []const u8) void {}
    pub fn alpn(_: *const End) []const u8 {
        return "h3";
    }
    pub fn peer(_: *const End) ?transport.Address {
        return null;
    }
    /// Nothing here ends for silence.
    pub fn keepAlive(_: *End, _: bool) void {}
    pub fn earlyData(_: *const End) bool {
        return false;
    }
};

const Session = http3.Session(End);

fn hello(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    std.debug.print("own transport: server got {s} {s}\n", .{ req.method_token, req.path });
    try rw.setHeader("content-type", "text/plain");
    try rw.writeAll("hello\n");
}

/// A thread for each request. A server has a pool that says no when it is full.
fn spawn(_: ?*anyopaque, task: http.mux.Task) bool {
    const thread = std.Thread.spawn(.{}, struct {
        fn run(t: http.mux.Task) void {
            t.func(t.ctx);
        }
    }.run, .{task}) catch return false;
    thread.detach();
    return true;
}

pub fn run(init: std.process.Init) !void {
    const gpa = init.gpa;
    var wire: Wire = .{};
    var client_end: End = .{ .wire = &wire, .side = .client };
    var server_end: End = .{ .wire = &wire, .side = .server };
    var client: Session = .init(gpa, .client, .{});
    defer client.deinit();
    var server: http3.ServerConnection(End) = undefined;
    try server.init(gpa, .{ .handler = hello, .dispatcher = .{ .spawn = spawn } });
    defer server.deinit(); // waits for the handlers

    _ = try client.request(&client_end, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.org" },
        .{ .name = ":path", .value = "/" },
    }, true, 0);

    while (true) {
        // Nanoseconds of a monotonic clock, the same for both.
        const now: u64 = @intCast(std.Io.Clock.awake.now(init.io).nanoseconds);

        // The server's turn. A real one sleeps after `.wait` until input, `nextDeadline`, or
        // `Options.wake`; here the client goes on meanwhile.
        if (server.drive(&server_end, now) == .done) return error.Unexpected;

        // The client's: give the session the transport's events, then take its own until null.
        while (client_end.event()) |e| client.handle(&client_end, e, now);
        while (client.next(&client_end, now)) |e| switch (e) {
            .head => |answer| {
                var fields = answer.fields;
                defer fields.deinit(gpa);
                for (fields.fields) |f| std.debug.print("own transport: client got {s}: {s}\n", .{ f.name, f.value });
            },
            .body => |id| {
                var buf: [64]u8 = undefined;
                while (true) {
                    const n = try client.readBody(&client_end, id, &buf, now);
                    if (n == 0) break;
                    std.debug.print("own transport: client got {d} octets: {s}", .{ n, buf[0..n] });
                }
            },
            .end => return,
            .failed, .reset, .closed => return error.Unexpected,
            else => {},
        };
    }
}
