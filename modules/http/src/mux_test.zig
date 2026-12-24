// SPDX-License-Identifier: MIT

//! `mux.zig` over two protocols: the HTTP/2 server, and a connection made for
//! this file with the stream semantics of HTTP/3. One list of requests runs
//! over both (`scenarios`) and has to read the same; what only waiting shows
//! has its own tests below it.
//!
//! The second connection exists to find out whether the seam holds for a
//! protocol that is not HTTP/2, so it has nothing HTTP/2 could lend it: no
//! HPACK, no frames, streams independent of each other, ids up to 2^62 - 1,
//! 62-bit codes, an owner that never waits.

const std = @import("std");
const mux = @import("mux.zig");
const h2 = @import("h2.zig");
const h2_server = @import("h2_server.zig");
const hpack = @import("hpack.zig");
const http = @import("root.zig");
const Server = @import("Server.zig");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const testing = std.testing;
const F = hpack.Field;

// ── the second protocol ─────────────────────────────────────────────────────

/// Codes of RFC 9114 §8.1.
const Code = enum(u62) {
    no_error = 0x100,
    internal_error = 0x102,
    request_rejected = 0x10b,
    request_cancelled = 0x10c,
    message_error = 0x10e,
    _,
};

/// One connection. The test is its owner: it hands over what the peer sent and
/// carries off what the core staged, and `step` returns whatever the handlers
/// do. A stream stages at most `room` octets, and gives up part of what it is
/// offered even when more fits, so every body longer than that is a series of
/// short writes and waits.
const Conn = struct {
    pub const StreamId = u62;
    pub const protocol: Server.Request.Protocol = .h3;
    pub const inline_handlers = false;
    const core = mux.Mux(Conn);

    gpa: Allocator,
    opts: mux.Options,
    gate: mux.Gate,
    jobs: mux.Jobs(StreamId) = .empty,
    req_index: u32 = 0,

    room: usize = 7,
    out: std.AutoArrayHashMapUnmanaged(StreamId, Out) = .empty,
    /// Ids answered with `detach`.
    detached: std.ArrayList(StreamId) = .empty,
    /// The peer took everything it ever will: no staging is carried off.
    silent: bool = false,
    /// Received octets, and those the core gave back or threw away.
    received: usize = 0,
    returned: usize = 0,
    woken: u32 = 0,
    requests: u32 = 0,
    going_away: bool = false,
    /// `stopReading` calls.
    stops: u32 = 0,
    /// From here on the connection is lost.
    lost: enum { nothing, fields, data, end } = .nothing,
    /// The peer resets a stream as soon as it has all it was offered.
    reset_on_data: bool = false,
    /// No memory for the next body octets, for nothing else.
    starved: ?*testing.FailingAllocator = null,
    /// No stream may stay open.
    no_detach: bool = false,

    /// What the peer sees of one stream.
    const Out = struct {
        head: ?[]F = null,
        staged: std.ArrayList(u8) = .empty,
        body: std.ArrayList(u8) = .empty,
        trailers: ?[]F = null,
        end: bool = false,
        reset: ?Code = null,
        /// STOP_SENDING.
        stop: ?Code = null,

        fn dead(o: *const Out) bool {
            return o.end or o.reset != null;
        }
    };

    fn init(gpa: Allocator, opts: mux.Options) Conn {
        return .{ .gpa = gpa, .opts = opts, .gate = .init(opts.dispatcher) };
    }

    fn deinit(s: *Conn) void {
        for (s.jobs.values()) |*job| job.deinit(s.gpa);
        s.jobs.deinit(s.gpa);
        for (s.out.values()) |*o| {
            for ([_]?[]F{ o.head, o.trailers }) |l| if (l) |fields| freeFields(s.gpa, fields);
            o.staged.deinit(s.gpa);
            o.body.deinit(s.gpa);
        }
        s.out.deinit(s.gpa);
        s.detached.deinit(s.gpa);
    }

    // ── the owner's side ──

    fn request(s: *Conn, id: StreamId, fields: []const F, flags: mux.Admission) !void {
        s.gate.lock();
        defer s.gate.unlock();
        try s.out.put(s.gpa, id, .{});
        try core.admit(s, id, .{ .fields = try copyFields(s.gpa, fields) }, flags);
        s.gate.announce();
    }

    fn data(s: *Conn, id: StreamId, bytes: []const u8) void {
        s.gate.lock();
        defer s.gate.unlock();
        s.received += bytes.len;
        const job = s.jobs.getPtr(id) orelse {
            s.returned += bytes.len;
            return;
        };
        job.owed += bytes.len;
        if (!job.streaming) s.credit(id, bytes.len);
        if (s.starved) |f| f.fail_index = f.alloc_index;
        core.takeBody(s, job, bytes);
        if (s.starved) |f| f.fail_index = std.math.maxInt(usize);
        s.gate.announce();
    }

    fn finish(s: *Conn, id: StreamId, trailers: []const F) !void {
        s.gate.lock();
        defer s.gate.unlock();
        const job = s.jobs.getPtr(id) orelse return;
        if (trailers.len != 0) {
            var list: hpack.HeaderList = .{ .fields = try copyFields(s.gpa, trailers) };
            core.takeTrailers(s, job, &list);
        }
        job.complete = true;
        s.gate.announce();
    }

    /// RESET_STREAM and STOP_SENDING from the peer.
    fn peerReset(s: *Conn, id: StreamId) void {
        s.gate.lock();
        defer s.gate.unlock();
        if (s.out.getPtr(id)) |o| if (!o.dead()) {
            o.reset = @fromBackingInt(std.math.maxInt(u62));
        };
        core.dropJob(s, id);
        s.gate.announce();
    }

    /// One turn of the owner: starts handlers, carries staged octets off, and
    /// says whether anything is left to do. Streams are served last to first:
    /// nothing may depend on their order.
    fn step(s: *Conn) !bool {
        s.gate.lock();
        defer s.gate.unlock();
        core.dispatchReady(s);
        var left = s.gate.inflight != 0;
        var i = s.out.count();
        while (i != 0) {
            i -= 1;
            const o = &s.out.values()[i];
            if (o.staged.items.len == 0 or s.silent) continue;
            if (o.reset == null) try o.body.appendSlice(s.gpa, o.staged.items);
            o.staged.clearRetainingCapacity();
            s.gate.announce();
            left = true;
        }
        return left;
    }

    fn settle(s: *Conn) !void {
        while (try s.step()) std.Thread.yield() catch {};
    }

    // ── the seam ──

    fn held(s: *Conn) void {
        // Nobody else may get it now, this task included.
        const free = if (s.gate.io != null) s.gate.io_mu.tryLock() else s.gate.mu.tryLock();
        if (free) @panic("the core called without the gate");
    }

    fn writable(s: *Conn, id: StreamId) ?*Out {
        const o = s.out.getPtr(id) orelse return null;
        return if (o.dead()) null else o;
    }

    pub fn sendFields(s: *Conn, id: StreamId, fields: []const F, end: bool) mux.Sent {
        s.held();
        if (s.lost == .fields) return .closed;
        const o = s.writable(id) orelse return .gone;
        const copy = copyFields(s.gpa, fields) catch return .closed;
        (if (o.head == null) &o.head else &o.trailers).* = copy;
        o.end = end;
        return .ok;
    }

    pub fn sendData(s: *Conn, id: StreamId, bytes: []const u8, end: bool) mux.Taken {
        s.held();
        if (s.lost == .data) return .closed;
        const o = s.writable(id) orelse return .gone;
        const free = s.room - o.staged.items.len;
        if (free == 0) return .none;
        // Not all that fits, as a transport that packs datagrams may do.
        const n = @min(bytes.len, @max(1, free / 2));
        o.staged.appendSlice(s.gpa, bytes[0..n]) catch return .closed;
        o.end = end and n == bytes.len;
        if (s.reset_on_data and n == bytes.len) if (s.jobs.getPtr(id)) |job| job.kill();
        return .{ .some = n };
    }

    pub fn sendEnd(s: *Conn, id: StreamId) mux.Sent {
        s.held();
        if (s.lost == .end) return .closed;
        const o = s.writable(id) orelse return .gone;
        o.end = true;
        return .ok;
    }

    pub fn sendAnswer(s: *Conn, id: StreamId, fields: []const F, text: []const u8) mux.Disposition {
        s.held();
        const o = s.writable(id) orelse return .keep;
        o.head = copyFields(s.gpa, fields) catch return .close;
        // Without a text the head is the whole answer: nothing is staged.
        if (text.len != 0) o.staged.appendSlice(s.gpa, text) catch return .close;
        o.end = true;
        return .keep;
    }

    pub fn abort(s: *Conn, id: StreamId, why: mux.Abort) mux.Disposition {
        s.held();
        if (s.writable(id)) |o| o.reset = switch (why) {
            .malformed => .message_error,
            .internal => .internal_error,
            .canceled => .request_cancelled,
        };
        return .keep;
    }

    pub fn stopReading(s: *Conn, id: StreamId) void {
        s.held();
        s.stops += 1;
        if (s.out.getPtr(id)) |o| o.stop = .no_error;
    }

    /// A stream's octets hold nothing of the others: the connection stays.
    pub fn overCap(s: *Conn, id: StreamId) mux.Disposition {
        s.stopReading(id);
        return .keep;
    }

    pub fn credit(s: *Conn, id: StreamId, n: usize) void {
        s.held();
        s.returned += n;
        if (s.jobs.getPtr(id)) |job| job.owed -= n;
    }

    pub fn released(s: *Conn, owed: usize) void {
        s.held();
        s.returned += owed;
    }

    pub fn refuse(s: *Conn, id: StreamId) void {
        s.held();
        if (s.writable(id)) |o| o.reset = .request_rejected;
        core.removeJob(s, id);
    }

    pub fn goAway(s: *Conn) void {
        s.held();
        s.going_away = true;
    }

    pub fn wakeOwner(s: *Conn) void {
        s.held();
        s.woken += 1;
    }

    pub fn countRequest(s: *Conn) void {
        s.held();
        s.requests += 1;
    }

    pub fn publishIdle(s: *Conn) void {
        s.held();
    }

    pub fn server(_: *Conn) ?*Server {
        return null;
    }

    pub fn canDetach(_: *const Conn) bool {
        return true;
    }

    pub fn detach(s: *Conn, id: StreamId) bool {
        s.held();
        if (s.no_detach) return false;
        s.detached.append(s.gpa, id) catch return false;
        return true;
    }

    // ── `Detached`, for the owner ──

    fn detachedStreams(s: *Conn) mux.Detached {
        return .{ .ptr = s, .vtable = &.{
            .count = dCount,
            .takeClosed = dTakeClosed,
            .writable = dWritable,
            .push = dPush,
            .close = dClose,
            .flush = dFlush,
        } };
    }

    fn dCount(ptr: *anyopaque) usize {
        const s: *Conn = @ptrCast(@alignCast(ptr));
        s.gate.lock();
        defer s.gate.unlock();
        return s.detached.items.len;
    }

    fn dTakeClosed(_: *anyopaque) ?u62 {
        return null;
    }

    fn dWritable(ptr: *anyopaque, id: u62) usize {
        const s: *Conn = @ptrCast(@alignCast(ptr));
        s.gate.lock();
        defer s.gate.unlock();
        const o = s.writable(id) orelse return 0;
        return s.room - o.staged.items.len;
    }

    fn dPush(ptr: *anyopaque, id: u62, bytes: []const u8) mux.Detached.PushError!void {
        const s: *Conn = @ptrCast(@alignCast(ptr));
        s.gate.lock();
        defer s.gate.unlock();
        const o = s.writable(id) orelse return error.StreamGone;
        if (std.mem.findScalar(StreamId, s.detached.items, id) == null) return error.StreamGone;
        if (bytes.len > s.room - o.staged.items.len) return error.WouldBlock;
        o.staged.appendSlice(s.gpa, bytes) catch return error.Overloaded;
    }

    fn dClose(ptr: *anyopaque, id: u62) void {
        const s: *Conn = @ptrCast(@alignCast(ptr));
        s.gate.lock();
        defer s.gate.unlock();
        const i = std.mem.findScalar(StreamId, s.detached.items, id) orelse return;
        _ = s.detached.swapRemove(i);
        _ = s.sendEnd(id);
    }

    fn dFlush(_: *anyopaque) error{Closed}!void {}
};

fn copyFields(gpa: Allocator, fields: []const F) ![]F {
    const out = try gpa.alloc(F, fields.len);
    var n: usize = 0;
    errdefer {
        for (out[0..n]) |f| {
            gpa.free(f.name);
            gpa.free(f.value);
        }
        gpa.free(out);
    }
    for (fields, out) |f, *o| {
        const name = try gpa.dupe(u8, f.name);
        errdefer gpa.free(name);
        o.* = .{ .name = name, .value = try gpa.dupe(u8, f.value) };
        n += 1;
    }
    return out;
}

fn freeFields(gpa: Allocator, fields: []F) void {
    var list: hpack.HeaderList = .{ .fields = fields };
    list.deinit(gpa);
}

/// Runs each handler on a thread of its own. `spawn` is called with the gate
/// held, so nothing here needs a lock.
const Threads = struct {
    list: std.ArrayList(std.Thread) = .empty,
    cap: u32 = std.math.maxInt(u32),
    /// `Dispatcher.io`: the waits park as they do for fibers.
    io: ?std.Io = null,

    fn dispatcher(t: *Threads) mux.Dispatcher {
        return .{ .ctx = t, .spawn = spawn, .max_concurrent_handlers = 64, .io = t.io };
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const t: *Threads = @ptrCast(@alignCast(ctx.?));
        if (t.list.items.len >= t.cap) return false;
        t.list.ensureUnusedCapacity(testing.allocator, 1) catch return false;
        t.list.appendAssumeCapacity(std.Thread.spawn(.{}, run, .{task}) catch return false);
        return true;
    }

    fn run(task: mux.Task) void {
        task.func(task.ctx);
    }

    /// After the connection let its handlers go.
    fn join(t: *Threads) void {
        for (t.list.items) |th| th.join();
        t.list.deinit(testing.allocator);
    }
};

// ── one list of requests, two protocols ─────────────────────────────────────

/// What a handler and the hooks of one run leave for the test.
const Probe = struct {
    /// A handler got where it waits for the peer.
    entered: std.atomic.Value(u32) = .init(0),
    /// `on_error` calls, and the last status it named.
    errors: std.atomic.Value(u32) = .init(0),
    status: std.atomic.Value(u16) = .init(0),
    /// How a wait of the handler ended.
    failed: std.atomic.Value(bool) = .init(false),
    /// The test lets a handler go on.
    go: std.atomic.Value(u32) = .init(0),
    /// Set by the test of the hooks: the gate they must be able to take.
    gate: ?*mux.Gate = null,

    fn of(req: *const Server.Request) *Probe {
        return @ptrCast(@alignCast(req.context.?));
    }

    fn onError(ctx: ?*anyopaque, _: Server.ErrorKind, _: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const p: *Probe = @ptrCast(@alignCast(ctx.?));
        p.takeGate();
        _ = p.errors.fetchAdd(1, .monotonic);
        p.status.store(status, .monotonic);
    }

    fn onConnState(ctx: ?*anyopaque, _: ?std.Io.net.IpAddress, _: Server.ConnState) void {
        const p: *Probe = @ptrCast(@alignCast(ctx.?));
        p.takeGate();
    }

    /// Hangs if the caller holds it already.
    fn takeGate(p: *Probe) void {
        const g = p.gate orelse return;
        g.lock();
        g.unlock();
    }
};

const Scenario = struct {
    name: []const u8,
    fields: []const F,
    body: []const []const u8 = &.{},
    trailers: []const F = &.{},
    /// The request never ends.
    open: bool = false,
    handler: Server.Handler,
    set: *const fn (*mux.Options) void = nothing,
    /// The answer as `Answer.text` writes it.
    want: []const u8,
    /// Where HTTP/3 has to differ, and the reason beside it.
    want_h3: ?[]const u8 = null,

    fn nothing(_: *mux.Options) void {}
};

/// What a peer has of the answer, without how it was framed.
const Answer = struct {
    head: []const F = &.{},
    body: []const u8 = "",
    trailers: []const F = &.{},
    end: bool = false,
    reset: ?[]const u8 = null,
    stop: bool = false,

    fn text(a: Answer, arena: Allocator) ![]const u8 {
        var w: Writer.Allocating = .init(arena);
        for (a.head, 0..) |f, i| try w.writer.print("{s}{s}={s}", .{ if (i == 0) "" else " ", f.name, f.value });
        if (a.body.len > 40) {
            try w.writer.print(" | {d} octets {x}", .{ a.body.len, std.hash.Crc32.hash(a.body) });
        } else if (a.body.len != 0) try w.writer.print(" | {s}", .{a.body});
        for (a.trailers) |f| try w.writer.print(" | {s}={s}", .{ f.name, f.value });
        if (a.end) try w.writer.writeAll(" | end");
        if (a.reset) |r| try w.writer.print(" | reset {s}", .{r});
        if (a.stop) try w.writer.writeAll(" | stop");
        return std.mem.trimStart(u8, w.written(), " |");
    }
};

fn options(sc: Scenario, probe: *Probe) mux.Options {
    var o: mux.Options = .{
        .handler = sc.handler,
        .context = probe,
        .on_error = Probe.onError,
        .on_error_ctx = probe,
        .on_conn_state = Probe.onConnState,
        .on_conn_state_ctx = probe,
    };
    sc.set(&o);
    return o;
}

fn overModel(arena: Allocator, sc: Scenario, probe: *Probe, io: ?std.Io) ![]const u8 {
    const gpa = testing.allocator;
    var threads: Threads = .{ .io = io };
    defer threads.join();
    var opts = options(sc, probe);
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(gpa, opts);
    defer c.deinit();
    probe.gate = &c.gate;
    defer probe.gate = null;
    defer Conn.core.drain(&c);

    // The last request id there is.
    const id: u62 = std.math.maxInt(u62) - 3;
    try c.request(id, sc.fields, .{ .complete = !sc.open and sc.body.len == 0 and sc.trailers.len == 0 });
    for (sc.body) |b| {
        _ = try c.step();
        c.data(id, b);
    }
    if (!sc.open) try c.finish(id, sc.trailers);
    try c.settle();
    // Every received octet was credited once: read, or thrown away.
    try testing.expectEqual(c.received, c.returned);
    try testing.expectEqual(@as(usize, 0), c.jobs.count());
    // The peer is told to stop once.
    try testing.expect(c.stops <= 1);

    const o = c.out.getPtr(id).?;
    return (Answer{
        .head = o.head orelse &.{},
        // How much came before a reset is a matter of timing.
        .body = if (o.reset == null) o.body.items else "",
        .trailers = o.trailers orelse &.{},
        .end = o.end,
        .reset = if (o.reset) |r| switch (r) {
            .message_error => "malformed",
            .internal_error => "internal",
            .request_cancelled => "canceled",
            .request_rejected => "refused",
            else => "other",
        } else null,
        .stop = o.stop != null,
    }).text(arena);
}

/// The client half of an HTTP/2 connection over octets in memory.
const Peer = struct {
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,

    fn init(settings: h2.Settings) Peer {
        return .{ .conn = .init(testing.allocator, .client, .{ .settings = settings }) };
    }

    fn deinit(p: *Peer) void {
        for (p.events.items) |*ev| switch (ev.*) {
            .headers => |*hd| hd.headers.deinit(testing.allocator),
            else => {},
        };
        p.events.deinit(testing.allocator);
        p.wire.deinit(testing.allocator);
        p.conn.deinit();
    }

    /// What the server sent on `id`. The slices live as long as the peer.
    fn answer(p: *Peer, arena: Allocator, id: u31, sent: []const u8) !Answer {
        p.wire.clearRetainingCapacity();
        try p.conn.recv(sent, &p.wire, &p.events);
        var a: Answer = .{};
        var body: std.ArrayList(u8) = .empty;
        for (p.events.items) |ev| switch (ev) {
            .headers => |hd| if (hd.stream_id == id) {
                (if (a.head.len == 0) &a.head else &a.trailers).* = hd.headers.fields;
                a.end = hd.end_stream;
            },
            .data => |d| if (d.stream_id == id) {
                try body.appendSlice(arena, d.data);
                a.end = d.end_stream;
            },
            .stream_reset => |r| if (r.stream_id == id) switch (r.code) {
                .no_error => a.stop = true,
                .protocol_error => a.reset = "malformed",
                .internal_error => a.reset = "internal",
                .cancel => a.reset = "canceled",
                .refused_stream => a.reset = "refused",
                else => a.reset = "other",
            },
            else => {},
        };
        a.body = body.items;
        return a;
    }
};

/// The options of `h2_server` with every shared one from `o`.
fn h2Options(o: mux.Options) h2_server.Options {
    var out: h2_server.Options = .{ .handler = o.handler };
    inline for (@typeInfo(mux.Options).@"struct".field_names) |n| @field(out, n) = @field(o, n);
    return out;
}

/// `dispatched` false: the handler runs on the connection's task.
fn overH2(arena: Allocator, sc: Scenario, probe: *Probe, io: ?std.Io, dispatched: bool) ![]const u8 {
    var threads: Threads = .{ .io = io };
    defer threads.join();
    var opts = options(sc, probe);
    if (dispatched) opts.dispatcher = threads.dispatcher();
    var peer: Peer = .init(.{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const id = try peer.conn.startStream(&peer.wire, sc.fields, !sc.open and sc.body.len == 0 and sc.trailers.len == 0);
    for (sc.body, 1..) |b, i|
        try peer.conn.sendData(&peer.wire, id, b, !sc.open and i == sc.body.len and sc.trailers.len == 0);
    if (sc.trailers.len != 0) try peer.conn.sendHeaders(&peer.wire, id, sc.trailers, true);
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer.Allocating = .init(arena);
    h2_server.serve(testing.allocator, h2Options(opts), &in, &out.writer);
    return (try peer.answer(arena, id, out.written())).text(arena);
}

fn get(comptime path: []const u8, comptime more: []const F) []const F {
    return head("GET", path, more);
}

fn head(comptime method: []const u8, comptime path: []const u8, comptime more: []const F) []const F {
    return comptime &[_]F{
        .{ .name = ":method", .value = method },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "a.example" },
        .{ .name = ":path", .value = path },
    } ++ more;
}

const handlers = struct {
    fn hello(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        Probe.of(req).takeGate();
        try rw.setHeader("X-Name", "v");
        try rw.writeAll("hello");
    }

    /// What the handler got of the request line.
    fn target(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writer().print("{s} {s} {s}", .{ req.path, req.query, req.header("host") orelse "-" });
    }

    /// The octets of a request, as they come.
    fn echo(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.declareTrailers(&.{"x-end"});
        _ = try req.reader().streamRemaining(rw.writer());
        try rw.setTrailer("x-end", req.trailer("x-sum") orelse "none");
    }

    fn long(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        var line: [100]u8 = undefined;
        for (0..100) |i| {
            @memset(&line, 'a' + @as(u8, @intCast(i % 26)));
            try rw.writeAll(&line);
        }
    }

    fn noContent(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.setStatus(204);
    }

    fn notModified(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.setStatus(304);
        try rw.setHeader("ETag", "\"1\"");
    }

    fn failsEarly(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("never seen");
        return error.Broken;
    }

    fn failsLate(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("part");
        try rw.flush();
        return error.Broken;
    }

    /// Answers without reading.
    fn ignores(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("enough");
    }

    fn tunnel(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.commitHead();
        _ = try req.reader().streamRemaining(rw.writer());
    }

    /// Sets an interim status by hand and goes on as if it had worked.
    fn interim(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.setStatus(101);
        rw.commitHead() catch {};
        rw.setStatus(200);
        rw.writeAll("fine") catch {};
    }

    fn unreachable_(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("no request like this may get here");
    }
};

const set = struct {
    fn streaming(o: *mux.Options) void {
        o.stream_request = struct {
            fn all(_: ?*anyopaque, _: mux.RequestPreview) bool {
                return true;
            }
        }.all;
    }
    fn small(o: *mux.Options) void {
        o.max_body_bytes = 8;
    }
    fn smallStreaming(o: *mux.Options) void {
        streaming(o);
        small(o);
    }
    fn gunzip(o: *mux.Options) void {
        o.max_decompressed_request_bytes = 1000;
    }
    fn altSvc(o: *mux.Options) void {
        o.alt_svc = "h3=\":443\"";
        o.server_name = "s";
    }
    fn connect(o: *mux.Options) void {
        o.allow_connect = true;
    }
};

/// "hello" as a gzip member with one stored block.
const hello_gzip = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" ++ "\x01\x05\x00\xfa\xffhello" ++
    "\x86\xa6\x10\x36\x05\x00\x00\x00";

const scenarios = [_]Scenario{
    .{ .name = "a small GET", .fields = get("/", &.{}), .handler = handlers.hello, .want = ":status=200 x-name=v content-length=5 | hello | end" },
    .{ .name = "path, query and host", .fields = get("/a/../b?x=1", &.{}), .handler = handlers.target, .want = ":status=200 content-length=16 | /b x=1 a.example | end" },
    .{ .name = "HEAD has the head only", .fields = head("HEAD", "/", &.{}), .handler = handlers.hello, .want = ":status=200 x-name=v content-length=5 | end" },
    .{ .name = "204", .fields = get("/", &.{}), .handler = handlers.noContent, .want = ":status=204 | end" },
    .{ .name = "304", .fields = get("/", &.{}), .handler = handlers.notModified, .want = ":status=304 etag=\"1\" | end" },
    .{ .name = "a response in many pieces", .fields = get("/", &.{}), .handler = handlers.long, .want = ":status=200 | 10000 octets 1634b90d | end" },
    .{ .name = "a body, its trailers, and trailers back", .fields = head("POST", "/", &.{}), .body = &.{ "one ", "two ", "three" }, .trailers = &.{.{ .name = "x-sum", .value = "3" }}, .handler = handlers.echo, .want = ":status=200 trailer=x-end | one two three | x-end=3 | end" },
    .{ .name = "the same while it arrives", .fields = head("POST", "/", &.{}), .body = &.{ "one ", "two ", "three" }, .trailers = &.{.{ .name = "x-sum", .value = "3" }}, .handler = handlers.echo, .set = set.streaming, .want = ":status=200 trailer=x-end | one two three | x-end=3 | end" },
    .{ .name = "a trailer that is no trailer is dropped", .fields = head("POST", "/", &.{}), .body = &.{"b"}, .trailers = &.{ .{ .name = "x-sum", .value = "3" }, .{ .name = ":path", .value = "/x" } }, .handler = handlers.echo, .want = ":status=200 trailer=x-end | b | x-end=none | end" },
    .{ .name = "a gzip body", .fields = head("POST", "/", &.{.{ .name = "content-encoding", .value = "gzip" }}), .body = &.{hello_gzip}, .handler = handlers.echo, .set = set.gunzip, .want = ":status=200 trailer=x-end | hello | x-end=none | end" },
    .{ .name = "an encoding nobody decodes", .fields = head("POST", "/", &.{.{ .name = "content-encoding", .value = "br" }}), .body = &.{"x"}, .handler = handlers.unreachable_, .want = ":status=415 content-type=text/plain content-length=23 | Unsupported Media Type\n | end" },
    .{ .name = "alt-svc and server", .fields = get("/", &.{}), .handler = handlers.noContent, .set = set.altSvc, .want = ":status=204 server=s alt-svc=h3=\":443\" | end" },
    .{ .name = "the server's own answers carry them too", .fields = get("/%00", &.{}), .handler = handlers.unreachable_, .set = set.altSvc, .want = ":status=400 server=s alt-svc=h3=\":443\" content-type=text/plain content-length=12 | Bad Request\n | end" },
    .{ .name = "an error before the head", .fields = get("/", &.{}), .handler = handlers.failsEarly, .want = ":status=500 content-type=text/plain content-length=22 | Internal Server Error\n | end" },
    .{ .name = "HEAD, a request the server refuses", .fields = head("HEAD", "/%00", &.{}), .handler = handlers.unreachable_, .want = ":status=400 content-type=text/plain content-length=12 | end" },
    .{ .name = "HEAD, an error before the head", .fields = head("HEAD", "/", &.{}), .handler = handlers.failsEarly, .want = ":status=500 content-type=text/plain content-length=22 | end" },
    .{ .name = "HEAD, a body over the cap", .fields = head("HEAD", "/", &.{}), .body = &.{"123456789"}, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | end | stop" },
    .{ .name = "a 1xx status set by the handler", .fields = get("/", &.{}), .handler = handlers.interim, .want = ":status=500 content-type=text/plain content-length=22 | Internal Server Error\n | end" },
    .{ .name = "an error after it", .fields = get("/", &.{}), .handler = handlers.failsLate, .want = ":status=200 | part | reset internal", .want_h3 = ":status=200 | reset internal" }, // a reset may overtake octets taken before it
    .{ .name = "a body over the cap", .fields = head("POST", "/", &.{}), .body = &.{"123456789"}, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end | stop" }, // HTTP/2 ends the connection instead
    .{ .name = "a body over the cap, more of it to come", .fields = head("POST", "/", &.{}), .body = &.{"123456789"}, .open = true, .handler = handlers.unreachable_, .set = set.small, .want = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end", .want_h3 = ":status=413 content-type=text/plain content-length=18 | Content Too Large\n | end | stop" },
    .{ .name = "an answer before the request ended", .fields = head("POST", "/", &.{}), .body = &.{"some"}, .open = true, .handler = handlers.ignores, .set = set.streaming, .want = ":status=200 content-length=6 | enough | end | stop" },
    .{ .name = "a tunnel", .fields = &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "b.example:1" } }, .body = &.{ "ping ", "pong" }, .handler = handlers.tunnel, .set = set.connect, .want = ":status=200 | ping pong | end" },
    .{ .name = "a tunnel nobody allowed", .fields = &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "b.example:1" } }, .handler = handlers.unreachable_, .want = ":status=501 content-type=text/plain content-length=16 | Not Implemented\n | end" },
    .{ .name = "malformed: no path", .fields = &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":authority", .value = "a" } }, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a pseudo-header twice", .fields = get("/", &.{.{ .name = ":path", .value = "/" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a connection header", .fields = get("/", &.{.{ .name = "connection", .value = "close" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: upper case", .fields = get("/", &.{.{ .name = "X-Up", .value = "1" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: a line break in a value", .fields = get("/", &.{.{ .name = "x", .value = "1\r\nevil: 2" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: host is not the authority", .fields = get("/", &.{.{ .name = "host", .value = "other" }}), .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "malformed: content-length is not the body", .fields = head("POST", "/", &.{.{ .name = "content-length", .value = "3" }}), .body = &.{"four"}, .handler = handlers.unreachable_, .want = "reset malformed" },
    .{ .name = "no authority at all", .fields = &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" } }, .handler = handlers.target, .want = ":status=200 content-length=4 | /  - | end", .want_h3 = "reset malformed" }, // RFC 9114 §4.3.1 asks for one
};

test "mux: a request reads the same over HTTP/2 and over the second protocol" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (scenarios) |sc| for ([_]?std.Io{ null, testing.io }) |io| {
        errdefer std.debug.print("scenario: {s}, parking {}\n", .{ sc.name, io != null });
        var p2: Probe = .{};
        const two = try overH2(arena, sc, &p2, io, true);
        try testing.expectEqualStrings(sc.want, two);
        var p1: Probe = .{};
        if (io == null) try testing.expectEqualStrings(sc.want, try overH2(arena, sc, &p1, null, false));
        var p3: Probe = .{};
        const three = try overModel(arena, sc, &p3, io);
        try testing.expectEqualStrings(sc.want_h3 orelse sc.want, three);
        // The hooks heard the same.
        try testing.expectEqual(p2.errors.load(.monotonic), p3.errors.load(.monotonic));
        try testing.expectEqual(p2.status.load(.monotonic), p3.status.load(.monotonic));
    };
}

// ── handlers that wait ──────────────────────────────────────────────────────

/// Waits for the peer: for room in the response (`/w`) or for the body.
fn waits(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const p = Probe.of(req);
    errdefer p.failed.store(true, .release);
    if (std.mem.eql(u8, req.path, "/w")) {
        try rw.writeAll("first");
        try rw.flush();
        _ = p.entered.fetchAdd(1, .release);
        const zeros: [4096]u8 = @splat('0');
        while (true) try rw.writeAll(&zeros);
    }
    _ = p.entered.fetchAdd(1, .release);
    _ = try req.reader().discardRemaining();
}

fn until(v: *std.atomic.Value(u32), n: u32) void {
    while (v.load(.acquire) < n) std.Thread.yield() catch {};
}

const waiting: Scenario = .{
    .name = "waits",
    .fields = &.{},
    .handler = waits,
    .set = set.streaming,
    .want = "",
};

/// Client octets in two parts, the second only after `open` got to `at`.
const Gated = struct {
    parts: [2][]const u8,
    next: usize = 0,
    open: *std.atomic.Value(u32),
    at: u32,
    reader: Reader,

    fn init(parts: [2][]const u8, open: *std.atomic.Value(u32), at: u32, buffer: []u8) Gated {
        return .{ .parts = parts, .open = open, .at = at, .reader = .{
            .vtable = &.{ .stream = stream },
            .buffer = buffer,
            .seek = 0,
            .end = 0,
        } };
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const g: *Gated = @alignCast(@fieldParentPtr("reader", r));
        while (g.next < 2 and g.parts[g.next].len == 0) g.next += 1;
        if (g.next == 1) until(g.open, g.at);
        if (g.next == 2) {
            until(g.open, g.at);
            return error.EndOfStream;
        }
        const n = try w.write(limit.sliceConst(g.parts[g.next]));
        g.parts[g.next] = g.parts[g.next][n..];
        return n;
    }
};

const End = enum { stream, given_up, connection };

/// Two handlers wait, one for room and one for a body, then the peer ends
/// their streams or the connection.
fn waitersOverH2(end: End, io: ?std.Io) !void {
    var probe: Probe = .{};
    var threads: Threads = .{ .io = io };
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.dispatcher = threads.dispatcher();
    var peer: Peer = .init(.{ .initial_window_size = 10 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const w = try peer.conn.startStream(&peer.wire, get("/w", &.{}), true);
    const r = try peer.conn.startStream(&peer.wire, head("POST", "/r", &.{}), false);
    const cut = peer.wire.items.len;
    if (end == .stream) for ([_]u31{ w, r }) |id| try peer.conn.sendRstStream(&peer.wire, id, .cancel);
    var buffer: [4096]u8 = undefined;
    var in: Gated = .init(.{ peer.wire.items[0..cut], peer.wire.items[cut..] }, &probe.entered, 2, &buffer);
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    h2_server.serve(testing.allocator, h2Options(opts), &in.reader, &out.writer);
    try testing.expect(probe.failed.load(.acquire));
}

/// The same; `given_up`: only `dropJob` and `announce` end the streams, the
/// connection itself knows nothing of it.
fn waitersOverModel(end: End, io: ?std.Io) !void {
    var probe: Probe = .{};
    var threads: Threads = .{ .io = io };
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.dispatcher = threads.dispatcher();
    // Without parking a handler that nobody wakes shows up here.
    opts.dispatcher.?.stall_timeout_ms = 5_000;
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    c.silent = true;
    try c.request(0, get("/w", &.{}), .{ .complete = true });
    try c.request(4, head("POST", "/r", &.{}), .{ .complete = false });
    _ = try c.step();
    until(&probe.entered, 2);
    // Both are stuck, and none of this waits for them.
    c.data(4, "a piece");
    _ = try c.step();
    if (end == .stream) {
        c.peerReset(0);
        c.peerReset(4);
    } else if (end == .given_up) {
        c.gate.lock();
        defer c.gate.unlock();
        Conn.core.dropJob(&c, 0);
        Conn.core.dropJob(&c, 4);
        c.gate.announce();
    }
    if (end != .connection) {
        try c.settle();
        try testing.expectEqual(@as(usize, 0), c.jobs.count());
        // Released by that, not by the stall limit, which cancels it.
        if (end == .given_up) try testing.expectEqual(@as(?Code, .internal_error), c.out.getPtr(0).?.reset);
    }
    Conn.core.drain(&c);
    try testing.expectEqual(@as(u32, 0), c.gate.inflight);
    try testing.expect(probe.failed.load(.acquire));
    if (end != .connection) try testing.expectEqual(c.received, c.returned);
}

test "mux: every waiting handler ends when the connection ends" {
    for ([_]?std.Io{ null, testing.io }) |io| {
        try waitersOverH2(.connection, io);
        try waitersOverModel(.connection, io);
    }
}

test "mux: a waiting handler ends when the peer ends its stream" {
    for ([_]?std.Io{ null, testing.io }) |io| {
        try waitersOverH2(.stream, io);
        try waitersOverModel(.stream, io);
    }
}

test "mux: a waiting handler ends when its job is given up" {
    for ([_]?std.Io{ null, testing.io }) |io| try waitersOverModel(.given_up, io);
}

test "mux: a request without a handler is refused and leaves nothing behind" {
    var probe: Probe = .{};
    var threads: Threads = .{ .cap = 1 };
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.handler = handlers.hello;
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    try c.request(0, get("/", &.{}), .{ .complete = true });
    try c.request(4, get("/", &.{}), .{ .complete = true });
    try c.settle();
    Conn.core.drain(&c);
    try testing.expect(c.out.getPtr(0).?.end);
    try testing.expectEqual(@as(?Code, .request_rejected), c.out.getPtr(4).?.reset);
    try testing.expectEqual(@as(usize, 0), c.jobs.count());
    try testing.expectEqual(@as(u32, 1), c.requests);
}

test "mux: a handler that ends the connection wakes its owner, and nothing new starts" {
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.handler = struct {
        fn last(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.setHeader("Connection", "close");
            try rw.writeAll("bye");
        }
    }.last;
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    try c.request(0, get("/", &.{}), .{ .complete = true });
    try c.settle();
    try testing.expect(c.going_away and c.gate.closing);
    try testing.expectEqual(@as(u32, 1), c.woken);
    try c.request(4, get("/", &.{}), .{ .complete = true });
    try c.settle();
    try testing.expectEqual(@as(u32, 1), c.requests);
    Conn.core.drain(&c);
    try testing.expectEqualStrings("bye", c.out.getPtr(0).?.body.items);
}

test "mux: every admitted request of a connection that ends is answered, refused or reset" {
    const T = struct {
        fn last(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Probe.of(req);
            const first = std.mem.eql(u8, req.path, "/last");
            if (first) try rw.setHeader("Connection", "close");
            try rw.writeAll("bye");
            _ = p.entered.fetchAdd(1, .release);
            until(&p.go, if (first) 1 else 2);
        }
    };
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.handler = T.last;
    opts.stream_request = null;
    opts.dispatcher = threads.dispatcher();
    opts.dispatcher.?.max_concurrent_handlers = 2;
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    defer Conn.core.drain(&c);
    try c.request(0, get("/last", &.{}), .{ .complete = true });
    try c.request(4, get("/runs", &.{}), .{ .complete = true });
    try c.request(8, get("/waits", &.{}), .{ .complete = true });
    // Still arriving, so no handler could have it yet.
    try c.request(12, head("POST", "/arrives", &.{}), .{ .complete = false });
    _ = try c.step();
    errdefer _ = probe.go.fetchAdd(2, .release); // `drain` waits for them
    until(&probe.entered, 2);
    _ = probe.go.fetchAdd(1, .release);
    while (true) {
        c.gate.lock();
        defer c.gate.unlock();
        if (c.gate.closing) break;
    }
    // The one that runs is let be; the others are not kept waiting for it.
    try testing.expectEqual(@as(usize, 1), c.jobs.count());
    // The owner had one more in hand.
    try c.request(16, get("/late", &.{}), .{ .complete = true });
    _ = try c.step();
    _ = probe.go.fetchAdd(1, .release);
    try c.settle();
    for (c.out.keys(), c.out.values()) |id, o| {
        const refused = o.reset != null and o.reset.? == .request_rejected;
        try testing.expect(o.end != refused);
        try testing.expectEqual(id > 4, refused);
    }
    try testing.expectEqual(@as(usize, 0), c.jobs.count());
    try testing.expectEqual(@as(u32, 2), c.requests);
}

test "mux: stream ids over 32 bits and early data reach the handler" {
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.handler = struct {
        fn show(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.writer().print("{d} {t} {}", .{ req.stream_id.?, req.protocol, req.early_data });
        }
    }.show;
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    c.room = 100;
    const last: u62 = std.math.maxInt(u62) - 3;
    try c.request(last, get("/", &.{}), .{ .complete = true, .early_data = true });
    try c.request(1 << 40, get("/", &.{}), .{ .complete = true });
    try c.settle();
    Conn.core.drain(&c);
    try testing.expectEqualStrings("4611686018427387900 h3 true", c.out.getPtr(last).?.body.items);
    try testing.expectEqualStrings("1099511627776 h3 false", c.out.getPtr(1 << 40).?.body.items);
}

test "mux: a response stays open for the owner, handlers on threads" {
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.handler = struct {
        fn opens(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.writeAll("open ");
            rw.detach();
        }
    }.opens;
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    try c.request(0, get("/", &.{}), .{ .complete = true });
    try c.settle();
    const d = c.detachedStreams();
    try testing.expectEqual(@as(usize, 1), d.count());
    try testing.expectEqual(@as(usize, 7), d.writable(0));
    try d.push(0, "event ");
    try testing.expectError(error.WouldBlock, d.push(0, "event "));
    try c.settle();
    try d.push(0, "two");
    d.close(0);
    try testing.expectError(error.StreamGone, d.push(0, "x"));
    try testing.expectError(error.StreamGone, d.push(4, "x"));
    d.close(0);
    try d.flush();
    try c.settle();
    Conn.core.drain(&c);
    const o = c.out.getPtr(0).?;
    try testing.expectEqualStrings("open event two", o.body.items);
    try testing.expect(o.end and o.reset == null);
    try testing.expectEqual(@as(usize, 0), d.count());
}

/// Runs `handler` for one GET over the second protocol.
fn oneOverModel(c: *Conn, threads: *Threads, probe: *Probe, handler: Server.Handler) !void {
    var opts = options(waiting, probe);
    opts.handler = handler;
    opts.dispatcher = threads.dispatcher();
    c.* = .init(testing.allocator, opts);
    try c.request(0, get("/", &.{}), .{ .complete = true });
}

test "mux: a connection lost under a response ends for its owner too" {
    const T = struct {
        fn answers(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.writeAll("x");
            try rw.flush();
        }
    };
    for ([_]@FieldType(Conn, "lost"){ .fields, .data, .end }) |at| {
        errdefer std.debug.print("lost at {t}\n", .{at});
        var probe: Probe = .{};
        var threads: Threads = .{};
        defer threads.join();
        var c: Conn = undefined;
        try oneOverModel(&c, &threads, &probe, T.answers);
        defer c.deinit();
        defer Conn.core.drain(&c);
        c.lost = at;
        try c.settle();
        try testing.expect(c.gate.closing);
        try testing.expectEqual(@as(u32, 1), c.woken);
    }
}

test "mux: a stream reset before its end costs the connection nothing" {
    const T = struct {
        fn answers(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Probe.of(req);
            try rw.writeAll("x");
            try rw.flush();
            _ = p.entered.fetchAdd(1, .release);
            until(&p.go, 1);
        }
    };
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var c: Conn = undefined;
    try oneOverModel(&c, &threads, &probe, T.answers);
    defer c.deinit();
    defer Conn.core.drain(&c);
    _ = try c.step();
    until(&probe.entered, 1);
    c.peerReset(0);
    _ = probe.go.fetchAdd(1, .release);
    try c.settle();
    try testing.expect(!c.gate.closing);
    try testing.expectEqual(@as(u32, 0), c.woken);
    try testing.expectEqual(@as(usize, 0), c.jobs.count());
}

test "mux: a response that cannot stay open is ended" {
    const T = struct {
        fn opens(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.writeAll("open");
            rw.detach();
        }
    };
    // Refused by the transport; and reset while its octets went out.
    for ([_]bool{ true, false }) |refused| {
        var probe: Probe = .{};
        var threads: Threads = .{};
        defer threads.join();
        var c: Conn = undefined;
        try oneOverModel(&c, &threads, &probe, T.opens);
        defer c.deinit();
        defer Conn.core.drain(&c);
        c.no_detach = refused;
        c.reset_on_data = !refused;
        try c.settle();
        try testing.expectEqual(@as(usize, 0), c.detached.items.len);
        try testing.expect(c.out.getPtr(0).?.end);
        try testing.expectEqual(@as(usize, 0), c.jobs.count());
    }
}

test "mux: a request reset in the same octets that end it does not stay open" {
    const T = struct {
        var hooks: u32 = 0;

        fn opens(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.writeAll("open");
            try rw.flush();
            _ = Probe.of(req).entered.fetchAdd(1, .release);
            _ = req.reader().discardRemaining() catch {};
            rw.detach();
        }

        fn idle(_: ?*anyopaque, _: mux.Detached) h2_server.IdleVerdict {
            hooks += 1;
            return .proceed;
        }
    };
    T.hooks = 0;
    var probe: Probe = .{};
    var opts = h2Options(options(waiting, &probe));
    opts.handler = T.opens;
    opts.on_detached_idle = T.idle;
    var peer: Peer = .init(.{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const id = try peer.conn.startStream(&peer.wire, head("POST", "/", &.{}), false);
    const cut = peer.wire.items.len;
    try peer.conn.sendData(&peer.wire, id, "", true);
    try peer.conn.sendRstStream(&peer.wire, id, .cancel);
    var buffer: [4096]u8 = undefined;
    var in: Gated = .init(.{ peer.wire.items[0..cut], peer.wire.items[cut..] }, &probe.entered, 1, &buffer);
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    h2_server.serve(testing.allocator, opts, &in.reader, &out.writer);
    try testing.expectEqual(@as(u32, 1), probe.entered.load(.acquire));
    try testing.expectEqual(@as(u32, 0), T.hooks);
}

test "mux: what a request no longer takes is dropped" {
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.stream_request = null;
    opts.max_body_bytes = 8;
    opts.dispatcher = threads.dispatcher();
    // Nothing is dispatched: there is no `step`.
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    const post = comptime head("POST", "/", &.{});
    try c.request(0, post, .{ .complete = false });
    c.data(0, "123456789");
    c.data(0, "1");
    try testing.expect(c.jobs.getPtr(0).?.over_cap);
    try testing.expectEqual(@as(usize, 0), c.jobs.getPtr(0).?.body.items.len);

    // Its handler has the body as it was.
    try c.request(4, post, .{ .complete = false });
    c.data(4, "ab");
    c.jobs.getPtr(4).?.dispatched = true;
    c.data(4, "cd");
    try testing.expectEqualStrings("ab", c.jobs.getPtr(4).?.body.items);
    c.jobs.getPtr(4).?.dispatched = false;

    // The first trailer section counts.
    try c.request(8, post, .{ .complete = false });
    try c.finish(8, &.{.{ .name = "x-sum", .value = "1" }});
    try c.finish(8, &.{.{ .name = "x-sum", .value = "2" }});
    try testing.expectEqualStrings("1", c.jobs.getPtr(8).?.trailers.?.fields[0].value);
}

test "mux: out of memory sheds one request" {
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    const post = comptime head("POST", "/", &.{});
    for ([_]bool{ true, false }) |streaming| {
        var opts = options(waiting, &probe);
        if (!streaming) opts.stream_request = null;
        opts.dispatcher = threads.dispatcher();
        var c: Conn = .init(failing.allocator(), opts);
        defer c.deinit();
        try c.request(0, post, .{ .complete = false });
        failing.fail_index = failing.alloc_index;
        c.data(0, "body");
        failing.fail_index = std.math.maxInt(usize);
        const job = c.jobs.getPtr(0).?;
        try testing.expectEqual(streaming, job.rst);
        try testing.expectEqual(!streaming, job.over_cap);
        try testing.expectEqual(@as(usize, 0), job.body.items.len);
    }

    // Not even the note for the handler's thread.
    var opts = options(waiting, &probe);
    opts.handler = handlers.hello;
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(failing.allocator(), opts);
    defer c.deinit();
    defer Conn.core.drain(&c);
    try c.request(0, get("/", &.{}), .{ .complete = true });
    failing.fail_index = failing.alloc_index;
    _ = try c.step();
    failing.fail_index = std.math.maxInt(usize);
    try testing.expectEqual(@as(?Code, .request_rejected), c.out.getPtr(0).?.reset);
    try testing.expectEqual(@as(usize, 0), c.jobs.count());
    try testing.expectEqual(@as(u32, 0), c.requests);
    // The connection is well.
    try c.request(4, get("/", &.{}), .{ .complete = true });
    try c.settle();
    try testing.expectEqualStrings("hello", c.out.getPtr(4).?.body.items);
}

test "mux: Gate.wait leaves nobody counted as parked" {
    var threads: Threads = .{};
    defer threads.join();
    var g: mux.Gate = .init(threads.dispatcher());
    g.announce(); // what the waiter saw is out of date: it returns at once
    var stall: mux.Gate.Stall = .{};
    try g.wait(0, &stall);
    try testing.expectEqual(@as(u32, 0), g.parked);
}

test "mux: which requests need an authority (RFC 9114, 4.3.1)" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    for ([_]struct { []const u8, bool }{ .{ "http", true }, .{ "https", true }, .{ "HTTPS", true }, .{ "coap", false } }) |c| {
        const fields = [_]F{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = c[0] }, .{ .name = ":path", .value = "/" } };
        const got = try mux.checkHead(arena_state.allocator(), &fields, .{ .allow_connect = false, .decode_gzip = false, .body_len = 0, .needs_authority = true });
        errdefer std.debug.print("scheme {s}\n", .{c[0]});
        try testing.expectEqual(c[1], got == .malformed);
    }
}

test "mux: a server_name or alt_svc that cannot go on the wire is dropped" {
    for ([_]struct { []const u8, []const u8, Server.Handler, []const u8 }{
        .{ "s\r\nx-evil: 1", "h3=\":1\"\r\nx-evil: 1", handlers.hello, "/" },
        .{ "s\r\nx-evil: 1", "h3=\":1\"\r\nx-evil: 1", handlers.unreachable_, "/%00" }, // the server's own answer
        .{ "s\x00", "", handlers.hello, "/" },
        .{ "s\x00", "", handlers.unreachable_, "/%00" },
    }) |c| {
        errdefer std.debug.print("alt_svc {d} octets, {s}\n", .{ c[1].len, c[3] });
        var probe: Probe = .{};
        var threads: Threads = .{};
        defer threads.join();
        var opts = options(waiting, &probe);
        opts.handler = c[2];
        opts.server_name = c[0];
        opts.alt_svc = c[1];
        opts.dispatcher = threads.dispatcher();
        var s: Conn = .init(testing.allocator, opts);
        defer s.deinit();
        defer Conn.core.drain(&s);
        var fields = head("GET", "/", &.{})[0..4].*;
        fields[3].value = c[3];
        try s.request(0, &fields, .{ .complete = true });
        try s.settle();
        const o = s.out.getPtr(0).?;
        try testing.expect(o.end);
        for (o.head.?) |f| {
            try testing.expect(!std.mem.eql(u8, f.name, "server") and !std.mem.eql(u8, f.name, "alt-svc"));
        }
    }
}

test "mux: a body there is no memory for ends for the peer too, whatever the handler does" {
    const T = struct {
        fn swallows(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            _ = Probe.of(req).entered.fetchAdd(1, .release);
            _ = req.reader().discardRemaining() catch {};
            try rw.writeAll("fine");
        }
    };
    for ([_]Server.Handler{ waits, T.swallows }) |handler| {
        var probe: Probe = .{};
        var threads: Threads = .{};
        defer threads.join();
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        var opts = options(waiting, &probe);
        opts.handler = handler;
        opts.dispatcher = threads.dispatcher();
        var c: Conn = .init(failing.allocator(), opts);
        defer c.deinit();
        defer Conn.core.drain(&c);
        c.room = 100;
        try c.request(0, head("POST", "/r", &.{}), .{ .complete = false });
        _ = try c.step();
        until(&probe.entered, 1);
        c.starved = &failing;
        c.data(0, "body");
        try testing.expectEqual(@as(u32, 1), c.stops);
        try c.settle();
        const o = c.out.getPtr(0).?;
        // The failed read is answered; the answer that ignored it is not sent.
        const answered = handler == @as(Server.Handler, waits);
        try testing.expectEqual(answered, o.end);
        try testing.expectEqual(if (answered) null else @as(?Code, .internal_error), o.reset);
        try testing.expectEqual(c.received, c.returned);
        try testing.expectEqual(@as(usize, 0), c.jobs.count());
    }
}
