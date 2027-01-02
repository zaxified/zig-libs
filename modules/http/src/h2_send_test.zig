// SPDX-License-Identifier: MIT

//! An HTTP/2 connection with a dispatcher whose peer takes nothing for a while:
//! the send that waits must not stop the reading, and what is sent when has to
//! stay in order (`h2_server.Session.sendBatch`). Over pipes of a fixed size, so
//! that "full" is exact; `tls_threads_test.zig` has the same over TLS.

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const Threads = @import("tls_threads_test.zig").Threads;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// How long anything here waits before the test fails. No test that passes gets there.
pub const patience_ms = 20_000;

/// One direction: a queue of `cap` octets at most. Whoever writes more waits.
pub const Pipe = struct {
    io: std.Io,
    cap: usize,
    mutex: std.Io.Mutex = .init,
    data: std.ArrayList(u8) = .empty,
    /// The reader is gone (a write fails), the writer is gone (reads end).
    cut: bool = false,
    /// The write that waits for room fails; later ones too, and their octets are counted.
    fail: bool = false,
    failed: bool = false,
    after_failure: usize = 0,
    closed: bool = false,
    /// The read that failed last did so for its task's cancelation. It took nothing.
    read_canceled: bool = false,
    /// A read got nothing for `patience_ms`, as with a read timeout.
    timed_out: bool = false,
    /// A writer waits for room.
    full: std.atomic.Value(bool) = .init(false),
    /// Whose octets a writer may have in its hands, uncopied.
    lenders: []Lender = &.{},
    lent_too_long: std.atomic.Value(bool) = .init(false),
    reader: Reader,
    writer: Writer,

    pub fn init(io: std.Io, cap: usize, read_buf: []u8) Pipe {
        return .{
            .io = io,
            .cap = cap,
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = read_buf, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
        };
    }

    pub fn deinit(p: *Pipe) void {
        p.data.deinit(testing.allocator);
    }

    pub fn end(p: *Pipe, how: enum { cut, fail, closed }) void {
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        switch (how) {
            .cut => p.cut = true,
            .fail => p.fail = true,
            .closed => p.closed = true,
        }
    }

    fn put(p: *Pipe, bytes: []const u8) Writer.Error!void {
        var rest = bytes;
        var waited: usize = 0;
        while (rest.len != 0) {
            {
                p.mutex.lockUncancelable(p.io);
                defer p.mutex.unlock(p.io);
                if (p.failed) p.after_failure += rest.len;
                if (p.fail) {
                    p.fail = false;
                    p.failed = true;
                }
                if (p.cut or p.failed) return error.WriteFailed;
                const n = @min(rest.len, p.cap - p.data.items.len);
                p.data.appendSlice(testing.allocator, rest[0..n]) catch return error.WriteFailed;
                rest = rest[n..];
                p.full.store(rest.len != 0, .release);
                if (n != 0) waited = 0;
                for (p.lenders) |*l| if (l.gone.load(.acquire) and l.has(bytes)) p.lent_too_long.store(true, .release);
            }
            if (rest.len == 0) return;
            if (waited == patience_ms) return error.WriteFailed;
            waited += 1;
            p.io.sleep(.fromMilliseconds(1), .awake) catch return error.WriteFailed;
        }
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const p: *Pipe = @alignCast(@fieldParentPtr("writer", w));
        try p.put(w.buffered());
        w.end = 0;
        for (data[0 .. data.len - 1]) |d| try p.put(d);
        for (0..splat) |_| try p.put(data[data.len - 1]);
        return Writer.countSplat(data, splat);
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const p: *Pipe = @alignCast(@fieldParentPtr("reader", r));
        for (0..patience_ms) |_| {
            {
                p.mutex.lockUncancelable(p.io);
                defer p.mutex.unlock(p.io);
                const n = limit.minInt(p.data.items.len);
                if (n != 0) {
                    const taken = try w.write(p.data.items[0..n]);
                    p.data.replaceRangeAssumeCapacity(0, taken, "");
                    return taken;
                }
                if (p.closed) return error.EndOfStream;
            }
            p.io.sleep(.fromMilliseconds(1), .awake) catch {
                p.read_canceled = true;
                return error.ReadFailed;
            };
        }
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        p.timed_out = true;
        return error.ReadFailed;
    }

    pub fn waitFull(p: *Pipe) !void {
        for (0..patience_ms) |_| {
            if (p.full.load(.acquire)) return;
            try p.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.NeverFull;
    }
};

/// What one `/long` writes, and whether its handler is gone.
const Lender = struct {
    octets: [Probe.long_len]u8 = undefined,
    gone: std.atomic.Value(bool) = .init(false),

    fn has(l: *const Lender, bytes: []const u8) bool {
        const at = @intFromPtr(&l.octets);
        return @intFromPtr(bytes.ptr) >= at and @intFromPtr(bytes.ptr) < at + l.octets.len;
    }
};

/// A server on a thread of its own and its client, on the test's one thread. In place.
pub const Rig = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    to_server: Pipe,
    to_client: Pipe,
    bufs: [2][4096]u8,
    threads: Threads,
    server: std.Thread,
    options: h2_server.Options,
    gpa: std.mem.Allocator,

    conn: h2.Connection,
    wire: std.ArrayList(u8),
    events: std.ArrayList(h2.Event),
    seen: [16]Seen,
    acks: usize,
    goaways: usize,

    /// What came on a stream, by its id halved, and again after 16.
    pub const Seen = struct { octets: usize = 0, right: bool = true, ended: bool = false, reset: ?h2.ErrorCode = null, status: u16 = 0 };

    pub fn start(r: *Rig, options: h2_server.Options) !void {
        return r.startOn(testing.allocator, options);
    }

    /// The server's memory comes from `gpa`, which its tasks use at once.
    pub fn startOn(r: *Rig, gpa: std.mem.Allocator, options: h2_server.Options) !void {
        r.gpa = gpa;
        return r.begin(options, .{ .initial_window_size = 1 << 30 }, 1 << 30, .{ .stall_ms = null });
    }

    /// Without a dispatcher: the handlers run on the connection's own task, one by one.
    pub fn startAlone(r: *Rig, options: h2_server.Options) !void {
        r.gpa = testing.allocator;
        return r.begin(options, .{ .initial_window_size = 1 << 30 }, 1 << 30, .none);
    }

    /// The connection's own window stays as it is at first. `stall_ms`: the
    /// handlers' clock for a peer that gives no room. A `dispatcher` given is kept.
    pub fn startWith(r: *Rig, options: h2_server.Options, settings: h2.Settings, stall_ms: ?u32) !void {
        r.gpa = testing.allocator;
        return r.begin(options, settings, 0, .{ .stall_ms = stall_ms });
    }

    fn begin(r: *Rig, options: h2_server.Options, settings: h2.Settings, room: u31, tasks: union(enum) { none, stall_ms: ?u32 }) !void {
        const gpa = testing.allocator;
        r.threaded = .init(gpa, .{});
        r.io = r.threaded.io();
        r.to_server = .init(r.io, 8 * 1024, &r.bufs[0]);
        r.to_client = .init(r.io, 8 * 1024, &r.bufs[1]);
        r.threads = .{};
        r.options = options;
        if (options.dispatcher == null) switch (tasks) {
            .none => {},
            .stall_ms => |ms| {
                r.options.dispatcher = r.threads.dispatcher();
                r.options.dispatcher.?.stall_timeout_ms = ms;
            },
        };
        r.conn = .init(gpa, .client, .{ .settings = settings });
        r.wire = .empty;
        r.events = .empty;
        r.seen = @splat(.{});
        r.acks = 0;
        r.goaways = 0;
        try r.conn.sendPreface(&r.wire);
        if (room != 0) try r.conn.sendWindowUpdate(&r.wire, 0, room);
        r.server = try std.Thread.spawn(.{}, serve, .{r});
    }

    fn serve(r: *Rig) void {
        h2_server.serveStream(r.gpa, &r.to_server.reader, &r.to_client.writer, null, r.options);
        r.to_client.end(.closed);
        r.to_server.end(.cut);
    }

    pub fn stop(r: *Rig) void {
        r.to_server.end(.closed);
        r.to_client.end(.cut);
        r.server.join();
        r.threads.join();
        r.to_server.deinit();
        r.to_client.deinit();
        for (r.events.items) |*ev| ev.deinit(testing.allocator);
        r.events.deinit(testing.allocator);
        r.wire.deinit(testing.allocator);
        r.conn.deinit();
        r.threaded.deinit();
    }

    pub fn request(r: *Rig, method: []const u8, path: []const u8, end: bool) !u31 {
        return r.conn.startStream(&r.wire, &.{
            .{ .name = ":method", .value = method },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":path", .value = path },
            .{ .name = ":authority", .value = "t" },
        }, end);
    }

    /// Everything staged; waits while the server takes nothing.
    pub fn send(r: *Rig) !void {
        try r.to_server.writer.writeAll(r.wire.items);
        r.wire.clearRetainingCapacity();
    }

    pub fn receive(r: *Rig) !void {
        const in = &r.to_client.reader;
        const bytes = try in.peekGreedy(1);
        try r.conn.recv(bytes, &r.wire, &r.events);
        in.toss(bytes.len);
        for (r.events.items) |*ev| {
            switch (ev.*) {
                .headers => |hd| {
                    const s = &r.seen[hd.stream_id / 2 % 16];
                    s.status = try std.fmt.parseInt(u16, hd.headers.fields[0].value, 10);
                    s.ended = s.ended or hd.end_stream;
                },
                .data => |d| {
                    const s = &r.seen[d.stream_id / 2 % 16];
                    for (d.data, s.octets..) |b, at| s.right = s.right and b == octet(at);
                    s.octets += d.data.len;
                    s.ended = s.ended or d.end_stream;
                },
                .stream_reset => |x| r.seen[x.stream_id / 2 % 16].reset = x.code,
                .ping_ack => r.acks += 1,
                .goaway => r.goaways += 1,
                else => {},
            }
            ev.deinit(testing.allocator);
        }
        r.events.clearRetainingCapacity();
    }

    pub fn receiveUntilEnd(r: *Rig, id: u31) !*Seen {
        const s = &r.seen[id / 2 % 16];
        while (!s.ended and s.reset == null) try r.receive();
        return s;
    }
};

pub fn octet(at: usize) u8 {
    return @truncate((at *% 0x9E3779B1) >> 13);
}

/// `/long`: `long_len` octets in one write, after which it says that it left.
/// `/took`: answers with as many octets as its body had, a pattern too.
const Probe = struct {
    left: std.atomic.Value(bool) = .init(false),
    failed: std.atomic.Value(bool) = .init(false),
    lenders: [2]Lender = @splat(.{}),
    next: std.atomic.Value(usize) = .init(0),

    const long_len = 200 * 1024;

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *Probe = @ptrCast(@alignCast(req.context.?));
        const lender: ?*Lender = if (std.mem.eql(u8, req.path, "/long")) &p.lenders[p.next.fetchAdd(1, .monotonic)] else null;
        const body = if (lender) |l| &l.octets else try testing.allocator.alloc(u8, try req.reader().discardRemaining());
        defer if (lender == null) testing.allocator.free(body);
        for (body, 0..) |*b, at| b.* = octet(at);
        const wrote = rw.writeAll(body);
        if (lender) |l| {
            l.gone.store(true, .release);
            p.left.store(true, .release);
        }
        wrote catch |err| {
            p.failed.store(true, .release);
            return err;
        };
    }
};

test "a client that writes before it reads is read, while a response waits for it" {
    var probe: Probe = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = Probe.handler, .context = &probe });
    defer r.stop();

    const long = try r.request("GET", "/long", true);
    try r.send();
    try r.to_client.waitFull();
    // More than the pipe holds, and an answer to each of the pings. All of it
    // on this one thread, which reads nothing until it has written.
    var took: [3]u31 = undefined;
    const part: [5000]u8 = @splat('u');
    for (&took) |*id| {
        id.* = try r.request("POST", "/took", false);
        for (0..4) |i| {
            try r.conn.sendPing(&r.wire, @splat('p'));
            try r.conn.sendData(&r.wire, id.*, &part, i == 3);
        }
    }
    try r.send();
    try testing.expect(!probe.left.load(.acquire));

    for (took) |id| {
        const s = try r.receiveUntilEnd(id);
        try testing.expectEqual(200, s.status);
        try testing.expectEqual(4 * part.len, s.octets);
        try testing.expect(s.right);
    }
    const s = try r.receiveUntilEnd(long);
    try testing.expectEqual(Probe.long_len, s.octets);
    try testing.expect(s.right);
    while (r.acks != 12) try r.receive();
}

test "a stream reset in the middle of a long send: the frame is whole, the handler leaves only behind it, the connection goes on" {
    var probe: Probe = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = Probe.handler, .context = &probe });
    defer r.stop();
    r.to_client.lenders = &probe.lenders;

    const long = try r.request("GET", "/long", true);
    try r.send();
    try r.to_client.waitFull();
    // The reset, and what shows that the server has read past it: the pipe takes
    // more than it holds.
    try r.conn.sendRstStream(&r.wire, long, .cancel);
    const next = try r.request("POST", "/took", false);
    const part: [20_000]u8 = @splat('u');
    try r.conn.sendData(&r.wire, next, &part, true);
    try r.send();
    try testing.expect(!probe.left.load(.acquire));

    const s = try r.receiveUntilEnd(next);
    try testing.expectEqual(part.len, s.octets);
    try testing.expect(s.right);
    try testing.expect(r.seen[long / 2].octets < Probe.long_len);
    try testing.expect(probe.left.load(.acquire) and probe.failed.load(.acquire));
    try testing.expect(!r.to_client.lent_too_long.load(.acquire));
}

test "a write that fails in the middle of a long send ends the connection, and the handler leaves only behind it" {
    var probe: Probe = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = Probe.handler, .context = &probe });
    defer r.stop();
    r.to_client.lenders = &probe.lenders;

    _ = try r.request("GET", "/long", true);
    _ = try r.request("GET", "/long", true);
    try r.send();
    try r.to_client.waitFull();
    r.to_client.end(.fail);
    for (0..patience_ms) |_| {
        // The connection's task waits for the client and sees at its next word
        // that nothing goes out any more. (`Control` wakes it without one.)
        try r.conn.sendPing(&r.wire, @splat('p'));
        r.send() catch r.wire.clearRetainingCapacity(); // it is gone
        r.to_server.mutex.lockUncancelable(r.io);
        const over = r.to_server.cut;
        r.to_server.mutex.unlock(r.io);
        if (over) break;
        try r.io.sleep(.fromMilliseconds(1), .awake);
    } else return error.ConnectionNeverEnded;
    // Nothing follows half a frame.
    try testing.expectEqual(0, r.to_client.after_failure);
    try testing.expect(probe.left.load(.acquire) and probe.failed.load(.acquire));
    try testing.expect(!r.to_client.lent_too_long.load(.acquire));
}

test "a client that asks and asks and reads nothing is not read any more, and loses nothing" {
    var probe: Probe = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = Probe.handler, .context = &probe, .limits = .{ .max_unproductive_frames = 1 << 20 } });
    defer r.stop();

    const long = try r.request("GET", "/long", true);
    try r.send();
    try r.to_client.waitFull();
    // 17 octets each, as their answers.
    const asked = 8000;
    for (0..asked) |_| try r.conn.sendPing(&r.wire, @splat('p'));
    var asking = try std.Thread.spawn(.{}, struct {
        fn run(p: *Pipe, bytes: []const u8) void {
            p.writer.writeAll(bytes) catch {};
        }
    }.run, .{ &r.to_server, r.wire.items });
    // 136 000 octets: the server takes about 64 KiB of answers' worth and stops.
    const stopped = for (0..patience_ms) |_| {
        const left = blk: {
            r.to_server.mutex.lockUncancelable(r.io);
            defer r.to_server.mutex.unlock(r.io);
            break :blk r.to_server.full.load(.acquire) and r.to_server.data.items.len == r.to_server.cap;
        };
        if (!left) {
            try r.io.sleep(.fromMilliseconds(1), .awake);
            continue;
        }
        // Full, and it stays so.
        try r.io.sleep(.fromMilliseconds(100), .awake);
        r.to_server.mutex.lockUncancelable(r.io);
        defer r.to_server.mutex.unlock(r.io);
        if (r.to_server.data.items.len == r.to_server.cap) break true;
    } else false;
    try testing.expect(stopped);
    var mine: std.ArrayList(u8) = .empty; // `wire` belongs to the other thread now
    defer mine.deinit(testing.allocator);
    std.mem.swap(std.ArrayList(u8), &mine, &r.wire);
    // The writer is waited for last: it stands while the server does, and the server
    // may stand until its acks are read.
    defer asking.join();
    errdefer r.to_server.end(.cut);
    try testing.expect((try r.receiveUntilEnd(long)).right);
    while (r.acks != asked) try r.receive();
}
