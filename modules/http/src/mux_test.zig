// SPDX-License-Identifier: MIT

//! `mux.zig` over two protocols: the HTTP/2 server, and a connection made for
//! this file with the stream semantics of HTTP/3. One list of requests runs
//! over both (`mux_scenarios.zig`) and has to read the same; what only waiting shows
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
const shared = @import("mux_scenarios.zig");
const Probe = shared.Probe;
const Scenario = shared.Scenario;
const Answer = shared.Answer;
const options = shared.options;
const handlers = shared.handlers;
const set = shared.set;
const scenarios = shared.scenarios;
const get = shared.get;
const head = shared.head;
const Threads = shared.Threads;
const Peer = shared.Peer;
const h2Options = shared.h2Options;
const overH2 = shared.overH2;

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
    /// For `tell`.
    fault: ?Server.RefusedError = null,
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
    lost: enum { nothing, interim, fields, data, end } = .nothing,
    /// The peer resets a stream as soon as it has all it was offered.
    reset_on_data: bool = false,
    /// No memory for the next body octets, for nothing else.
    starved: ?*testing.FailingAllocator = null,
    /// No stream may stay open.
    no_detach: bool = false,

    /// What the peer sees of one stream.
    const Out = struct {
        /// Of all interim heads, one after the other.
        interim: std.ArrayList(F) = .empty,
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
            for (o.interim.items) |f| {
                s.gpa.free(f.name);
                s.gpa.free(f.value);
            }
            o.interim.deinit(s.gpa);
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
        defer s.tell();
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
        const whole = core.takeBody(s, job, bytes);
        if (s.starved) |f| f.fail_index = std.math.maxInt(usize);
        if (!whole) s.malformed(id, error.BodyLengthMismatch);
        s.gate.announce();
    }

    fn malformed(s: *Conn, id: StreamId, why: Server.RefusedError) void {
        s.fault = why;
        core.refused(s, id);
        _ = s.abort(id, .malformed);
        core.dropJob(s, id);
    }

    /// The hook runs without the gate.
    fn tell(s: *Conn) void {
        if (s.fault) |why| core.reportError(s, .request_refused, why, 0);
        s.fault = null;
    }

    fn finish(s: *Conn, id: StreamId, trailers: []const F) !void {
        defer s.tell();
        s.gate.lock();
        defer s.gate.unlock();
        const job = s.jobs.getPtr(id) orelse return;
        if (trailers.len != 0) {
            var list: hpack.HeaderList = .{ .fields = try copyFields(s.gpa, trailers) };
            if (!core.takeTrailers(s, job, &list)) {
                s.malformed(id, error.MalformedTrailers);
                return s.gate.announce();
            }
        }
        if (!core.takeEnd(job)) s.malformed(id, error.BodyLengthMismatch);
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

    pub fn sendInterim(s: *Conn, id: StreamId, fields: []const F) mux.Sent {
        s.held();
        if (s.lost == .interim) return .closed;
        const o = s.writable(id) orelse return .gone;
        std.debug.assert(o.head == null);
        const copy = copyFields(s.gpa, fields) catch return .closed;
        defer s.gpa.free(copy);
        o.interim.appendSlice(s.gpa, copy) catch return .closed;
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

    pub fn tunnelOpened(s: *Conn, id: StreamId) void {
        s.held();
        std.debug.assert(s.jobs.getPtr(id).?.tunnel);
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

    pub fn detach(s: *Conn, id: StreamId, _: mux.Rest) bool {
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

// ── one list of requests, two protocols ─────────────────────────────────────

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

    probe.handing_over.store(true, .release);
    defer probe.handing_over.store(false, .release); // before `drain`, which waits for the handler

    // The last request id there is.
    const id: u62 = std.math.maxInt(u62) - 3;
    try c.request(id, sc.fields, .{ .complete = !sc.open and sc.body.len == 0 and sc.trailers.len == 0 });
    for (sc.body) |b| {
        _ = try c.step();
        c.data(id, b);
    }
    if (!sc.open) try c.finish(id, sc.trailers);
    probe.handing_over.store(false, .release);
    try c.settle();
    probe.pushMore(c.detachedStreams());
    c.detachedStreams().close(id);
    try c.settle();
    // Every received octet was credited once: read, or thrown away.
    try testing.expectEqual(c.received, c.returned);
    try testing.expectEqual(@as(usize, 0), c.jobs.count());
    // The peer is told to stop once.
    try testing.expect(c.stops <= 1);

    const o = c.out.getPtr(id).?;
    return (Answer{
        .interim = o.interim.items,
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
        // The hooks heard the same, but of a request that one of the two refuses.
        if (sc.hookVaries() or (sc.want_h3 != null and std.mem.eql(u8, sc.want_h3.?, "reset malformed"))) continue;
        try testing.expectEqual(p2.errors.load(.monotonic), p3.errors.load(.monotonic));
        try testing.expectEqual(p2.status.load(.monotonic), p3.status.load(.monotonic));
    };
}

test "mux: a request reads the same over HTTP/1.1" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (scenarios) |sc| {
        errdefer std.debug.print("scenario: {s}\n", .{sc.name});
        const want = switch (sc.h1) {
            .same => sc.want,
            .want => |w| w,
            .none => continue,
        };
        var p: Probe = .{};
        try testing.expectEqualStrings(want, try shared.overH1(arena, sc, &p));
    }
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

test "mux: a handler at the body does not take a malformed trailer section for its end" {
    for ([_]?std.Io{ null, testing.io }) |io| for ([_]bool{ true, false }) |over_h2| {
        errdefer std.debug.print("parking {}, over HTTP/2 {}\n", .{ io != null, over_h2 });
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var probe: Probe = .{};
        var threads: Threads = .{ .io = io };
        defer threads.join();
        var opts = options(waiting, &probe);
        opts.dispatcher = threads.dispatcher();
        const bad = [_]F{.{ .name = ":path", .value = "/x" }};
        if (over_h2) {
            var peer: Peer = .init(.{});
            defer peer.deinit();
            try peer.conn.sendPreface(&peer.wire);
            const id = try peer.conn.startStream(&peer.wire, head("POST", "/r", &.{}), false);
            const cut = peer.wire.items.len;
            try peer.conn.sendHeaders(&peer.wire, id, &bad, true);
            const sent = try arena.dupe(u8, peer.wire.items);
            var buffer: [4096]u8 = undefined;
            var in: Gated = .init(.{ sent[0..cut], sent[cut..] }, &probe.entered, 1, &buffer);
            var out: Writer.Allocating = .init(arena);
            h2_server.serve(testing.allocator, h2Options(opts), &in.reader, &out.writer);
            try testing.expectEqualStrings("reset malformed", try (try peer.answer(arena, id, out.written())).text(arena));
        } else {
            var c: Conn = .init(testing.allocator, opts);
            defer c.deinit();
            defer Conn.core.drain(&c);
            try c.request(0, head("POST", "/r", &.{}), .{ .complete = false });
            _ = try c.step();
            until(&probe.entered, 1);
            try c.finish(0, &bad);
            try c.settle();
            try testing.expectEqual(@as(?Code, .message_error), c.out.getPtr(0).?.reset);
            try testing.expectEqual(@as(usize, 0), c.jobs.count());
        }
        try testing.expect(probe.failed.load(.acquire));
    };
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

test "mux: a handler reads its request's fields whole after a response larger than its buffers" {
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var opts = options(waiting, &probe);
    opts.handler = struct {
        fn late(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            // Twice the response's buffer: every octet of it, and of the
            // framer's beside it, is written before the field is read.
            const part: [4 * 1024]u8 = @splat('p');
            try rw.writeAll(&part);
            try rw.writeAll(&part);
            try rw.writer().print("|{d}", .{std.mem.count(u8, req.header("x-long").?, "h")});
        }
    }.late;
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(testing.allocator, opts);
    defer c.deinit();
    c.room = 4096;
    // Longer than those buffers' ends, where it would lie if its place were
    // not counted into the request's memory.
    const long: [3000]u8 = @splat('h');
    try c.request(0, get("/", &.{.{ .name = "x-long", .value = &long }}), .{ .complete = true });
    try c.settle();
    Conn.core.drain(&c);
    const body = c.out.getPtr(0).?.body.items;
    try testing.expectEqual(@as(usize, 2 * 4 * 1024 + "|3000".len), body.len);
    try testing.expect(std.mem.endsWith(u8, body, "|3000"));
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
            try rw.sendInterim(103, &.{});
            try rw.writeAll("x");
            try rw.flush();
        }
    };
    for ([_]@FieldType(Conn, "lost"){ .interim, .fields, .data, .end }) |at| {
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

test "mux: hints for a stream that is reset end its response, not the connection" {
    const T = struct {
        fn answers(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const p = Probe.of(req);
            _ = p.entered.fetchAdd(1, .release);
            until(&p.go, 1);
            for (0..2) |_| if (rw.sendInterim(103, &.{})) |_| return else |err| try testing.expectEqual(error.WriteFailed, err);
            _ = p.entered.fetchAdd(1, .release);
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
    try testing.expectEqual(@as(u32, 2), probe.entered.load(.acquire));
    try testing.expect(!c.gate.closing);
    try testing.expectEqual(@as(usize, 0), c.jobs.count());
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

/// The second part of a connection's octets, written once the response is open.
const Late = enum { nothing, end, trailers, body, over_cap };

test "mux: a response left open over HTTP/2, and what still comes of the request" {
    const T = struct {
        var hooks: u32 = 0;
        var last: bool = false;
        var id: u62 = 0;

        fn site(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (std.mem.eql(u8, req.path, "/last")) {
                last = true;
                return rw.writeAll("ok");
            }
            var four: [4]u8 = undefined;
            try req.reader().readSliceAll(&four);
            try rw.writeAll("open ");
            rw.detach();
            _ = Probe.of(req).entered.fetchAdd(1, .release);
        }

        fn idle(ctx: ?*anyopaque, d: mux.Detached) mux.IdleVerdict {
            const late: *const Late = @ptrCast(@alignCast(ctx.?));
            hooks += 1;
            if (d.count() == 0) return .proceed;
            if (hooks == 1) d.push(id, "event ") catch @panic("open");
            if (last or late.* == .nothing) {
                d.push(id, "bye") catch @panic("still open");
                d.close(id);
            }
            return .proceed;
        }
    };
    const chunk: [16 * 1024]u8 = @splat('b');
    for (std.enums.values(Late)) |late| {
        errdefer std.debug.print("late: {t}\n", .{late});
        T.hooks = 0;
        T.last = false;
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var probe: Probe = .{};
        var opts = h2Options(options(waiting, &probe));
        opts.handler = T.site;
        opts.on_detached_idle = T.idle;
        opts.on_detached_idle_ctx = @constCast(&late);
        opts.max_body_bytes = if (late == .over_cap) 20_000 else null;
        opts.stream_request = struct {
            fn posts(_: ?*anyopaque, p: mux.RequestPreview) bool {
                return std.mem.eql(u8, p.path(), "/");
            }
        }.posts;
        var peer: Peer = .init(.{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const id = try peer.conn.startStream(&peer.wire, head("POST", "/", &.{}), false);
        T.id = id;
        try peer.conn.sendData(&peer.wire, id, "somemore", false);
        const cut = peer.wire.items.len;
        switch (late) {
            .nothing => {},
            .end => try peer.conn.sendData(&peer.wire, id, "", true),
            .trailers => try peer.conn.sendHeaders(&peer.wire, id, &.{.{ .name = "x-sum", .value = "3" }}, true),
            .body, .over_cap => for (1..4) |i| try peer.conn.sendData(&peer.wire, id, &chunk, i == 3 and late == .body),
        }
        var second: ?u31 = null;
        if (late != .nothing) second = try peer.conn.startStream(&peer.wire, get("/last", &.{}), true);
        const sent = try arena.dupe(u8, peer.wire.items);
        var buffer: [4096]u8 = undefined;
        var in: Gated = .init(.{ sent[0..cut], sent[cut..] }, &probe.entered, 1, &buffer);
        var out: Writer.Allocating = .init(arena);
        h2_server.serve(testing.allocator, opts, &in.reader, &out.writer);

        const a = try peer.answer(arena, id, out.written());
        // The end of the request is not asked for once it is there.
        const stopped = late == .nothing or late == .over_cap;
        try testing.expectEqualStrings(if (stopped) ":status=200 | open event bye | end | stop" else ":status=200 | open event bye | end", try a.text(arena));
        var given: [2]usize = .{ 0, 0 };
        var others: usize = 0;
        for (peer.events.items) |ev| switch (ev) {
            .window_update => |w| {
                given[if (w.stream_id == 0) 0 else 1] += w.increment;
                try testing.expect(w.stream_id == 0 or w.stream_id == id);
            },
            .headers => |h| others += @intFromBool(second != null and h.stream_id == second.?),
            .goaway => |g| try testing.expectEqual(h2.ErrorCode.no_error, g.code),
            else => {},
        };
        try testing.expectEqual(@intFromBool(second != null), others);
        switch (late) {
            // Three chunks do not fit into what the peer has left without some of it back.
            .body => try testing.expect(given[0] >= chunk.len and given[1] >= chunk.len),
            // The connection's window comes back all the same, the stream's up to the cap.
            .over_cap => try testing.expect(given[0] >= chunk.len and given[1] <= 20_000),
            else => try testing.expectEqual(@as(usize, 0), given[0] + given[1]),
        }
    }
}

test "mux: over HTTP/2 the window of a request behind a response left open: what came and no more, and nothing once it ended" {
    const T = struct {
        var last: bool = false;
        /// The second part comes while the handler waits for its first octets.
        var early: bool = false;
        /// What the handler reads. More than four: then the second part comes, and it reads one of that.
        var takes: usize = 4;

        fn site(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (std.mem.eql(u8, req.path, "/last")) {
                last = true;
                return rw.writeAll("ok");
            }
            if (early) _ = Probe.of(req).entered.fetchAdd(1, .release);
            var some: [32 * 1024]u8 = undefined;
            try req.reader().readSliceAll(some[0..takes]);
            if (takes != 4) {
                _ = Probe.of(req).entered.fetchAdd(1, .release);
                try req.reader().readSliceAll(some[0..1]);
            }
            try rw.writeAll("open ");
            rw.detach();
            if (!early and takes == 4) _ = Probe.of(req).entered.fetchAdd(1, .release);
        }

        fn idle(_: ?*anyopaque, d: mux.Detached) mux.IdleVerdict {
            if (last and d.count() != 0) {
                d.push(1, "bye") catch return .close;
                d.close(1);
            }
            return .proceed;
        }

        fn posts(_: ?*anyopaque, p: mux.RequestPreview) bool {
            return std.mem.eql(u8, p.path(), "/");
        }
    };
    const Body = struct { sizes: []const u16 = &.{}, end: bool = false };
    const Case = struct { declared: bool = false, early: bool = false, takes: usize = 4, before: Body = .{}, after: Body = .{}, stream: usize };
    const k16 = 16 * 1024;
    // It is given back from half a window on (32 767 octets), or when the peer has less left than that would
    // be. What is left counts every frame that came in the same read.
    const cases = [_]Case{
        // The end brings it to a half, and an ended stream needs no window.
        .{ .before = .{ .sizes = &.{8} }, .after = .{ .sizes = &.{ k16, 16_208, 200 }, .end = true }, .stream = 0 },
        // Given back once, not again with the next octets.
        .{ .before = .{ .sizes = &.{8} }, .after = .{ .sizes = &.{ k16, k16, k16 } }, .stream = 8 + 3 * k16 },
        // What the handler read counts, and what it left.
        .{ .before = .{ .sizes = &.{8} }, .after = .{ .sizes = &.{ k16, k16 - 8 } }, .stream = 2 * k16 },
        // A half was there when the response was left open.
        .{ .before = .{ .sizes = &.{ k16, k16, 8 } }, .stream = 2 * k16 + 8 },
        // The same, and the request had ended.
        .{ .early = true, .after = .{ .sizes = &.{ k16, k16, 8 }, .end = true }, .stream = 0 },
        // It ended while the handler ran, and what was not given back until then never is.
        .{ .takes = k16 + 16_376, .before = .{ .sizes = &.{ k16, 16_376 } }, .after = .{ .sizes = &.{k16}, .end = true }, .stream = 0 },
        // Of the 32 778 declared all but two were there, read or not.
        .{ .declared = true, .before = .{ .sizes = &.{ k16, k16, 8 } }, .after = .{ .sizes = &.{2}, .end = true }, .stream = 2 * k16 + 8 },
    };
    const octets: [k16]u8 = @splat('b');
    for (cases, 0..) |x, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        T.last = false;
        T.early = x.early;
        T.takes = x.takes;
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var probe: Probe = .{};
        var opts = h2Options(options(waiting, &probe));
        opts.handler = T.site;
        opts.on_detached_idle = T.idle;
        opts.max_body_bytes = null;
        opts.stream_request = T.posts;
        var peer: Peer = .init(.{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const id = if (x.declared)
            try peer.conn.startStream(&peer.wire, head("POST", "/", &.{.{ .name = "content-length", .value = "32778" }}), false)
        else
            try peer.conn.startStream(&peer.wire, head("POST", "/", &.{}), false);
        var cut: usize = 0;
        for ([_]Body{ x.before, x.after }) |b| {
            for (b.sizes, 1..) |size, i| try peer.conn.sendData(&peer.wire, id, octets[0..size], b.end and i == b.sizes.len);
            if (cut == 0) cut = peer.wire.items.len;
        }
        _ = try peer.conn.startStream(&peer.wire, get("/last", &.{}), true);
        const sent = try arena.dupe(u8, peer.wire.items);
        // Room for all of the first part in one read.
        var buffer: [64 * 1024]u8 = undefined;
        var in: Gated = .init(.{ sent[0..cut], sent[cut..] }, &probe.entered, 1, &buffer);
        var out: Writer.Allocating = .init(arena);
        h2_server.serve(testing.allocator, opts, &in.reader, &out.writer);
        const ended = x.before.end or x.after.end;
        const a = try peer.answer(arena, id, out.written());
        try testing.expectEqualStrings(if (ended) ":status=200 | open bye | end" else ":status=200 | open bye | end | stop", try a.text(arena));
        var given: usize = 0;
        for (peer.events.items) |ev| if (ev == .window_update and ev.window_update.stream_id == id) {
            given += ev.window_update.increment;
        };
        try testing.expectEqual(x.stream, given);
    }
}

/// One POST over HTTP/2 whose response stays open, then `late`, then a GET.
const LeftOpen = struct {
    /// What `on_detached_idle` saw.
    var closed: ?u62 = null;
    var open: usize = 0;
    var calls: u32 = 0;
    var last: bool = false;

    fn site(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        if (std.mem.eql(u8, req.path, "/last")) {
            last = true;
            return rw.writeAll("ok");
        }
        _ = Probe.of(req).entered.fetchAdd(1, .release);
        try rw.writeAll("open, fifteen o");
        try rw.flush();
        rw.detach();
    }

    fn idle(_: ?*anyopaque, d: mux.Detached) mux.IdleVerdict {
        calls += 1;
        while (d.takeClosed()) |id| closed = id;
        open = d.count();
        return .proceed;
    }

    const Setup = struct {
        fields: []const F = head("POST", "/", &.{}),
        window: u32 = 65_535,
        hook: bool = true,
        /// The request ends with its head.
        whole: bool = false,
        late: *const fn (Allocator, *std.ArrayList(u8), u31) anyerror!void,
    };

    /// The answer to the POST. The GET has to have its own.
    fn run(arena: Allocator, x: Setup) ![]const u8 {
        closed = null;
        open = 0;
        calls = 0;
        last = false;
        var probe: Probe = .{};
        var opts = h2Options(options(waiting, &probe));
        opts.handler = site;
        if (x.hook) opts.on_detached_idle = idle;
        var peer: Peer = .init(.{ .initial_window_size = x.window });
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const id = try peer.conn.startStream(&peer.wire, x.fields, x.whole);
        const cut = peer.wire.items.len;
        try x.late(testing.allocator, &peer.wire, id);
        const second = try peer.conn.startStream(&peer.wire, get("/last", &.{}), true);
        const sent = try arena.dupe(u8, peer.wire.items);
        var buffer: [4096]u8 = undefined;
        var in: Gated = .init(.{ sent[0..cut], sent[cut..] }, &probe.entered, 1, &buffer);
        var out: Writer.Allocating = .init(arena);
        h2_server.serve(testing.allocator, opts, &in.reader, &out.writer);
        const text = try (try peer.answer(arena, id, out.written())).text(arena);
        try testing.expect(last);
        for (peer.events.items) |ev| {
            if (ev == .headers and ev.headers.stream_id == second) return text;
        }
        return error.NoAnswerToTheLast;
    }

    const with = struct {
        fn nothing(_: Allocator, _: *std.ArrayList(u8), _: u31) anyerror!void {}
        fn tooMuch(gpa: Allocator, w: *std.ArrayList(u8), id: u31) anyerror!void {
            try h2.encodeData(gpa, w, id, "1234", .{});
        }
        fn exactly(gpa: Allocator, w: *std.ArrayList(u8), id: u31) anyerror!void {
            try h2.encodeData(gpa, w, id, "12", .{});
            try h2.encodeData(gpa, w, id, "3", .{ .end_stream = true });
        }
        fn tooLittle(gpa: Allocator, w: *std.ArrayList(u8), id: u31) anyerror!void {
            try h2.encodeData(gpa, w, id, "12", .{ .end_stream = true });
        }
        fn tooLittleAndTrailers(gpa: Allocator, w: *std.ArrayList(u8), id: u31) anyerror!void {
            try h2.encodeData(gpa, w, id, "12", .{});
            // A literal field without indexing: "a: b".
            try h2.encodeHeaders(gpa, w, id, "\x00\x01a\x01b", .{ .end_stream = true });
        }
        fn pseudoTrailer(gpa: Allocator, w: *std.ArrayList(u8), id: u31) anyerror!void {
            try h2.encodeHeaders(gpa, w, id, "\x00\x02:a\x01b", .{ .end_stream = true });
        }
        fn noIncrement(gpa: Allocator, w: *std.ArrayList(u8), id: u31) anyerror!void {
            try h2.encodeWindowUpdate(gpa, w, id, 1);
            @memset(w.items[w.items.len - 4 ..], 0);
        }
        fn creditThenReset(gpa: Allocator, w: *std.ArrayList(u8), id: u31) anyerror!void {
            try h2.encodeWindowUpdate(gpa, w, id, 5);
            try h2.encodeRstStream(gpa, w, id, .cancel);
        }
    };
};

test "mux: over HTTP/2 a stream error ends a response left open, and its owner hears of it" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const three = head("POST", "/", &.{.{ .name = "content-length", .value = "3" }});
    const with = LeftOpen.with;
    for ([_]LeftOpen.Setup{
        // The declared length holds for a body nobody reads too (RFC 9113 §8.1.1).
        .{ .fields = three, .late = with.tooMuch },
        .{ .fields = three, .late = with.tooLittle },
        .{ .fields = three, .late = with.tooLittleAndTrailers },
        // A trailer section that is none.
        .{ .late = with.pseudoTrailer },
        // One the frame layer finds.
        .{ .late = with.noIncrement },
        .{ .late = with.noIncrement, .whole = true },
    }, 0..) |x, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try testing.expectEqualStrings(":status=200 | open, fifteen o | reset malformed", try LeftOpen.run(arena, x));
        try testing.expectEqual(@as(?u62, 1), LeftOpen.closed);
        try testing.expectEqual(@as(usize, 0), LeftOpen.open);
    }
    try testing.expectEqualStrings(":status=200 | open, fifteen o", try LeftOpen.run(arena, .{ .fields = three, .late = with.exactly }));
    try testing.expectEqual(@as(usize, 1), LeftOpen.open);
}

test "mux: over HTTP/2 a stream reset while the last octets before a detach wait for room is not kept" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    for ([_]bool{ false, true }) |whole| {
        _ = try LeftOpen.run(arena_state.allocator(), .{ .window = 10, .whole = whole, .late = LeftOpen.with.creditThenReset });
        try testing.expectEqual(@as(usize, 0), LeftOpen.open);
    }
}

test "mux: over HTTP/2 without a hook a response nobody could go on with is ended" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    for ([_]bool{ false, true }) |whole| {
        errdefer std.debug.print("whole {}\n", .{whole});
        const text = try LeftOpen.run(arena_state.allocator(), .{ .hook = false, .whole = whole, .late = LeftOpen.with.nothing });
        try testing.expectEqualStrings(if (whole) ":status=200 | open, fifteen o | end" else ":status=200 | open, fifteen o | end | stop", text);
    }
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

    // One trailer section is all there is.
    try c.request(8, post, .{ .complete = false });
    try c.finish(8, &.{.{ .name = "x-sum", .value = "1" }});
    try testing.expectEqualStrings("1", c.jobs.getPtr(8).?.trailers.?.fields[0].value);
    try c.finish(8, &.{.{ .name = "x-sum", .value = "2" }});
    try testing.expectEqual(@as(?Code, .message_error), c.out.getPtr(8).?.reset);
    try testing.expect(!c.jobs.contains(8));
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

fn announceLater(g: *mux.Gate) void {
    testing.io.sleep(.fromMilliseconds(20), .awake) catch {};
    g.lock();
    g.announce();
    g.unlock();
}

/// Ends the session as `Session` does, once a waiter is parked (on a futex that is seen; on an Io it is given 20 ms).
fn goneLater(g: *mux.Gate, with_io: bool) void {
    if (with_io) testing.io.sleep(.fromMilliseconds(20), .awake) catch {};
    while (!with_io) {
        g.lock();
        const parked = g.parked;
        g.release();
        if (parked != 0) break;
        std.Thread.yield() catch {};
    }
    g.gone.store(true, .release);
    g.lock();
    g.announce();
    g.unlock();
}

test "mux: Gate.waitUntil ends at its deadline and not before, returns for progress, and says when the session is gone; parked on a futex and on an Io" {
    var threads: Threads = .{};
    defer threads.join();
    for ([_]bool{ false, true }) |with_io| {
        errdefer std.debug.print("with an Io: {}\n", .{with_io});
        var d = threads.dispatcher();
        if (with_io) d.io = testing.io;
        var g: mux.Gate = .init(d);
        // A deadline that is here already.
        try testing.expectError(error.Timeout, g.waitUntil(0, g.deadlineIn(0)));
        // One 30 ms away, as a caller waits: again after every return, until it says so.
        const began = std.Io.Clock.awake.now(testing.io).nanoseconds;
        const soon = g.deadlineIn(30);
        try testing.expect(soon.nanoseconds - began >= 30 * std.time.ns_per_ms);
        var returns: u32 = 0;
        const ended = while (true) : (returns += 1) g.waitUntil(0, soon) catch |err| break err;
        try testing.expectEqual(error.Timeout, ended);
        try testing.expect(std.Io.Clock.awake.now(testing.io).nanoseconds >= soon.nanoseconds);
        try testing.expectEqual(@as(u32, 0), g.parked);
        // It slept: a return for nothing is allowed, a loop of them that burns the 30 ms is not.
        try testing.expect(returns < 100);
        // Progress made before the call: at once, with a deadline far away.
        g.lock();
        g.announce();
        g.unlock();
        try g.waitUntil(0, g.deadlineIn(60_000));
        // Progress made by another thread while it waits.
        const seen = g.ticket();
        const far = g.deadlineIn(60_000);
        const other = try std.Thread.spawn(.{}, announceLater, .{&g});
        while (g.ticket() == seen) try g.waitUntil(seen, far);
        other.join();
        try testing.expectEqual(@as(u32, 0), g.parked);
        // The session goes while it waits: that very call says so.
        const last = g.ticket();
        const ender = try std.Thread.spawn(.{}, goneLater, .{ &g, with_io });
        const parked = g.waitUntil(last, far);
        ender.join();
        try testing.expectError(error.Closed, parked);
        // Nobody is left who would make any progress: said at once, not when the minute is over.
        const before = std.Io.Clock.awake.now(testing.io).nanoseconds;
        try testing.expectError(error.Closed, g.waitUntil(g.ticket(), g.deadlineIn(60_000)));
        try testing.expect(std.Io.Clock.awake.now(testing.io).nanoseconds - before < 30 * std.time.ns_per_s);
    }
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

test "mux: of fields a session has checked, what the head is made of, a host and a length are looked at all the same" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const method: F = .{ .name = ":method", .value = "GET" };
    const scheme: F = .{ .name = ":scheme", .value = "https" };
    const path: F = .{ .name = ":path", .value = "/" };
    const authority: F = .{ .name = ":authority", .value = "a.example" };
    const x: F = .{ .name = "x", .value = "y" };
    for ([_]struct { []const F, bool }{
        .{ &.{ method, scheme, path, authority, x }, false },
        .{ &.{ method, scheme, path, authority, .{ .name = "host", .value = "A.example" }, .{ .name = "content-length", .value = "0" } }, false },
        .{ &.{ method, scheme, path, authority, .{ .name = "", .value = "y" } }, true },
        .{ &.{ method, scheme, path, x, authority }, true },
        .{ &.{ method, scheme, path, authority, .{ .name = ":status", .value = "200" } }, true },
        .{ &.{ method, scheme, path, authority, .{ .name = ":protocol", .value = "websocket" } }, true },
        .{ &.{ method, method, scheme, path, authority }, true },
        .{ &.{ scheme, path, authority }, true },
        .{ &.{ method, path, authority }, true },
        .{ &.{ method, scheme, authority }, true },
        .{ &.{ method, scheme, path }, true },
        .{ &.{ method, scheme, path, .{ .name = ":authority", .value = "a,b" } }, true },
        .{ &.{ method, scheme, path, .{ .name = "host", .value = "a/b" } }, true },
        .{ &.{ method, scheme, path, authority, .{ .name = "host", .value = "b.example" } }, true },
        .{ &.{ method, scheme, path, authority, .{ .name = "content-length", .value = "+0" } }, true },
        .{ &.{ method, scheme, path, authority, .{ .name = "content-length", .value = "0" }, .{ .name = "content-length", .value = "1" } }, true },
        .{ &.{ method, scheme, path, authority, .{ .name = "content-length", .value = "1" } }, true },
        .{ &.{ method, scheme, .{ .name = ":path", .value = "x" }, authority }, true },
    }, 0..) |c, i| {
        const got = try mux.checkHead(arena_state.allocator(), c[0], .{ .allow_connect = false, .decode_gzip = false, .body_len = 0, .needs_authority = true, .fields_checked = true });
        errdefer std.debug.print("case {d}: {any}\n", .{ i, got });
        try testing.expectEqual(c[1], got == .malformed);
        if (!c[1]) try testing.expect(got == .ok);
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

test "mux: a body that lost octets for want of memory never ends as a whole one" {
    const T = struct {
        var how: ?anyerror = null;
        var len: usize = 0;

        fn late(req: *Server.Request, _: *Server.ResponseWriter) anyerror!void {
            const p = Probe.of(req);
            _ = p.entered.fetchAdd(1, .release);
            until(&p.go, 1);
            len = 0;
            while (req.reader().takeByte()) |_| len += 1 else |err| how = err;
        }
    };
    var probe: Probe = .{};
    var threads: Threads = .{};
    defer threads.join();
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var opts = options(waiting, &probe);
    opts.handler = T.late;
    opts.dispatcher = threads.dispatcher();
    var c: Conn = .init(failing.allocator(), opts);
    defer c.deinit();
    defer Conn.core.drain(&c);
    c.room = 100;
    try c.request(0, head("POST", "/r", &.{}), .{ .complete = false });
    _ = try c.step();
    until(&probe.entered, 1);
    c.data(0, "abc");
    // More than the first piece left room for: it is not kept.
    c.starved = &failing;
    c.data(0, &(@as([4096]u8, @splat('x'))));
    c.starved = null;
    // What comes behind the gap is not the body's next piece.
    c.data(0, "de");
    try c.finish(0, &.{});
    probe.go.store(1, .release);
    try c.settle();
    try testing.expectEqual(@as(usize, 3), T.len);
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), T.how);
}

// ── what time ends over HTTP/2 ──────────────────────────────────────────────

/// A client whose octets come in steps, the clock moved on before each.
const Timed = struct {
    var clock_ns: i96 = 0;

    fn read(_: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
        return .fromNanoseconds(clock_ns);
    }

    const Step = struct {
        /// Nanoseconds since the step before.
        after: i96 = 0,
        /// Handlers that have entered by then.
        entered: u32 = 0,
        /// `/some` takes that many octets first, or `/leaves` returns.
        take: u32 = 0,
        /// A handler waits for its body first.
        read: bool = false,
        /// A handler waits for room in the client's window first.
        starved: bool = false,
        /// What `Waits.received` has to say before it.
        received: ?usize = null,
        send: []const u8 = ping,
    };

    const second = std.time.ns_per_s;
    const hour = 3600 * second;
    const ping = "\x00\x00\x08\x06\x00\x00\x00\x00\x00" ++ "12345678";
    const window = 65_535;

    steps: []const Step,
    next: usize = 0,
    entered: std.atomic.Value(u32) = .init(0),
    go: std.atomic.Value(u32) = .init(0),
    taken: std.atomic.Value(u32) = .init(0),
    over: std.atomic.Value(bool) = .init(false),
    waits: h2_server.Waits = .{},
    miscount: ?struct { step: usize, is: usize, is_due: usize } = null,
    reader: Reader,

    fn stream(r: *Reader, w: *Writer, _: std.Io.Limit) Reader.StreamError!usize {
        const t: *Timed = @alignCast(@fieldParentPtr("reader", r));
        if (t.next == t.steps.len) {
            t.over.store(true, .release);
            return error.EndOfStream;
        }
        const step = t.steps[t.next];
        if (step.received) |n| {
            const is = t.waits.received.load(.monotonic);
            if (is != n and t.miscount == null) t.miscount = .{ .step = t.next, .is = is, .is_due = n };
        }
        t.next += 1;
        until(&t.entered, step.entered);
        const all = t.go.fetchAdd(step.take, .release) + step.take;
        until(&t.taken, all);
        while (step.read and !t.waits.state.load(.monotonic).body) std.Thread.yield() catch {};
        while (step.starved and !t.waits.state.load(.monotonic).credit) std.Thread.yield() catch {};
        clock_ns += step.after;
        try w.writeAll(step.send);
        return step.send.len;
    }

    fn site(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const t: *Timed = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/work")) clock_ns += hour;
        if (std.mem.eql(u8, req.path, "/early")) return;
        if (std.mem.eql(u8, req.path, "/own-much")) {
            // More than the client's window takes, its body never looked at.
            const part: [window + 1000]u8 = @splat('m');
            return rw.writeAll(&part);
        }
        if (std.mem.eql(u8, req.path, "/count") or std.mem.eql(u8, req.path, "/read") or std.mem.eql(u8, req.path, "/work") or
            std.mem.startsWith(u8, req.path, "/own-"))
            return rw.writer().print("{d}", .{try req.reader().discardRemaining()});
        const some = std.mem.eql(u8, req.path, "/some");
        _ = t.entered.fetchAdd(1, .release);
        var had: u32 = 0;
        const start = std.Io.Clock.awake.now(testing.io);
        while (!t.over.load(.acquire)) : (std.Thread.yield() catch {}) {
            // The client never gets to its end if the connection broke off.
            if (start.durationTo(std.Io.Clock.awake.now(testing.io)).toSeconds() > 30) return error.LeftAlone;
            if (std.mem.eql(u8, req.path, "/idle") or t.go.load(.acquire) == had) continue;
            had += 1;
            if (some) {
                // Past the reader's buffer, which would take more.
                var one: [1]u8 = undefined;
                var w: Writer = .fixed(&one);
                try testing.expectEqual(@as(usize, 1), try req.reader().stream(&w, .limited(1)));
            }
            _ = t.taken.fetchAdd(1, .release);
            if (!some) break;
        }
    }

    fn streamed(_: ?*anyopaque, preview: mux.RequestPreview) bool {
        return !std.mem.eql(u8, preview.path(), "/count") and !std.mem.eql(u8, preview.path(), "/own-count");
    }

    /// `Options.body_limits`, when set: what `/own-count` (collected) and
    /// `/own-read` (read by its handler) have in place of the connection's.
    var own: ?mux.BodyLimits = null;
    /// `Options.max_body_bytes`.
    var max_body: ?u64 = 1 << 20;

    /// How often `ownLimits` was asked.
    var asked: u32 = 0;

    fn ownLimits(_: ?*anyopaque, preview: mux.RequestPreview) mux.BodyLimits {
        asked += 1;
        return if (std.mem.startsWith(u8, preview.path(), "/own-")) own.? else .{};
    }

    /// What the client sees of each request in `ids`, after all of `steps`.
    fn answers(arena: Allocator, limits: h2_server.Limits, steps: []const Step, ids: []const u31) ![]const u8 {
        return answersOf(arena, limits, steps, ids, true);
    }

    fn answersOf(arena: Allocator, limits: h2_server.Limits, steps: []const Step, ids: []const u31, dispatched: bool) ![]const u8 {
        clock_ns = 0;
        var vtable = testing.io.vtable.*;
        vtable.now = read;
        const io: std.Io = .{ .userdata = testing.io.userdata, .vtable = &vtable };
        var t: Timed = .{ .steps = steps, .reader = .{
            .vtable = &.{ .stream = stream },
            .buffer = try arena.alloc(u8, 256 * 1024),
            .seek = 0,
            .end = 0,
        } };
        var threads: Threads = .{ .io = io };
        defer threads.join();
        var d = threads.dispatcher();
        d.max_concurrent_handlers = 2;
        h2_server.test_clock = io;
        defer h2_server.test_clock = null;
        var out: Writer.Allocating = .init(arena);
        h2_server.serve(testing.allocator, .{
            .handler = site,
            .context = &t,
            .stream_request = streamed,
            .body_limits = if (own != null) ownLimits else null,
            .max_body_bytes = max_body,
            .dispatcher = if (dispatched) d else null,
            .waits = if (limits.body_rate != 0) &t.waits else null,
            .limits = limits,
        }, &t.reader, &out.writer);
        if (t.miscount) |m| {
            std.debug.print("before step {d}: {d} octets counted, {d} came\n", .{ m.step, m.is, m.is_due });
            return error.Miscounted;
        }
        var peer: Peer = .init(.{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        for (0..8) |_| _ = try peer.conn.startStream(&peer.wire, get("/", &.{}), false);
        var text: Writer.Allocating = .init(arena);
        for (ids, 0..) |id, i| {
            if (i == 0) {
                try peer.conn.recv(out.written(), &peer.wire, &peer.events);
                // They last until the next `recv`.
                for (peer.events.items) |*ev| if (ev.* == .data) {
                    ev.data.data = try arena.dupe(u8, ev.data.data);
                };
            }
            try text.writer.print("{s}{d}: {s}", .{ if (i == 0) "" else ", ", id, try (try peer.answer(arena, id, "")).text(arena) });
        }
        for (peer.events.items) |ev| if (ev == .goaway) try text.writer.print(", goaway {t}", .{ev.goaway.code});
        return text.written();
    }

    /// `n` octets of a body, in frames.
    inline fn data(comptime id: u31, comptime n: usize, comptime end: bool) []const u8 {
        return comptime blk: {
            @setEvalBranchQuota(1_000_000);
            var out: []const u8 = "";
            var left = n;
            while (true) {
                const len = @min(left, 16_384);
                left -= len;
                const zeros: [len]u8 = @splat('0');
                out = out ++ std.mem.toBytes(std.mem.nativeToBig(u32, @as(u32, len) << 8))[0..3] ++ [_]u8{ 0, if (end and left == 0) 1 else 0 } ++
                    std.mem.toBytes(std.mem.nativeToBig(u32, id)) ++ zeros;
                if (left == 0) break;
            }
            break :blk out;
        };
    }

    /// The head of a request, its fields without a table.
    inline fn open(comptime id: u31, comptime method: []const u8, comptime path: []const u8, comptime end: bool) []const u8 {
        return openWith(id, method, path, &.{}, end);
    }

    /// `open` with more fields.
    inline fn openWith(comptime id: u31, comptime method: []const u8, comptime path: []const u8, comptime more: []const F, comptime end: bool) []const u8 {
        return comptime blk: {
            var block: []const u8 = "";
            for (head(method, path, more)) |f|
                block = block ++ [_]u8{ 0, f.name.len } ++ f.name ++ [_]u8{f.value.len} ++ f.value;
            break :blk [_]u8{ 0, 0, block.len, 1, if (end) 5 else 4 } ++ std.mem.toBytes(std.mem.nativeToBig(u32, id)) ++ block;
        };
    }

    const hello = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
};

test "mux: over HTTP/2 a body the server collects may stand still for body_timeout" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const post = Timed.hello ++ Timed.open(1, "POST", "/count", false);
    const limits: h2_server.Limits = .{ .body_timeout = 100 };
    for ([_]struct { steps: []const Timed.Step, late: []const u8 = "1: reset canceled" }{
        .{ .steps = &.{ .{ .send = post }, .{ .after = 99 }, .{ .after = 1 } } },
        // An octet starts the time again, a frame without one does not.
        .{ .steps = &.{ .{ .send = post }, .{ .after = 60, .send = Timed.data(1, 1, false) }, .{ .after = 99 }, .{ .after = 1 } } },
        .{ .steps = &.{ .{ .send = post }, .{ .after = 60, .send = Timed.data(1, 0, false) }, .{ .after = 39 }, .{ .after = 1 } } },
        // One that ends has all the time there is, and so has one without a limit.
        .{ .steps = &.{ .{ .send = post ++ Timed.data(1, 3, true) }, .{ .after = 1000 } }, .late = "1: :status=200 content-length=1 | 3 | end" },
        // Another stream's octets are not its own.
        .{ .steps = &.{ .{ .send = post ++ Timed.open(3, "POST", "/count", false) }, .{ .after = 99, .send = Timed.data(3, 5, false) }, .{ .after = 1 } } },
    }, 0..) |x, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try testing.expectEqualStrings(x.late, try Timed.answers(arena, limits, x.steps, &.{1}));
        if (i != 3) try testing.expectEqualStrings("1: ", try Timed.answers(arena, limits, x.steps[0 .. x.steps.len - 1], &.{1}));
    }
    const ages: []const Timed.Step = &.{ .{ .send = post }, .{ .after = std.math.maxInt(u64) }, .{ .send = Timed.data(1, 3, true) } };
    try testing.expectEqualStrings("1: :status=200 content-length=1 | 3 | end", try Timed.answers(arena, .{ .body_timeout = 0 }, ages, &.{1}));
    try testing.expectEqual(@as(u64, 60 * std.time.ns_per_s), (h2_server.Limits{}).body_timeout);
}

test "mux: over HTTP/2 a body has to bring body_rate over each body_timeout" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // Ten octets in each second.
    const limits: h2_server.Limits = .{ .body_timeout = Timed.second, .body_rate = 10 };
    const late = "1: reset canceled";
    const tenth = Timed.second / 10;
    const T = Timed;
    // Collected, and read by a handler: one rule.
    inline for (.{ "/count", "/read" }) |path| {
        const post = T.hello ++ comptime T.open(1, "POST", path, false);
        const long = comptime T.data(1, 30, false);
        const padded = "\x00\x00\x1f\x00\x08\x00\x00\x00\x01\x15" ++ "123456789" ++ @as([21]u8, @splat(0));
        for ([_]struct { steps: []const T.Step, ends: []const u8 = late }{
            // Nine octets at once or one at a time are too few, ten are enough;
            // the next second begins at nothing.
            .{ .steps = &.{ .{ .read = true, .send = T.data(1, 9, false) }, .{ .after = T.second } } },
            .{ .steps = &.{ .{ .read = true, .send = T.data(1, 5, false) }, .{ .after = 9 * tenth, .send = T.data(1, 4, false) }, .{ .after = tenth } } },
            .{ .steps = &.{ .{ .read = true, .send = T.data(1, 9, false) }, .{ .after = 9 * tenth, .send = T.data(1, 1, false) }, .{ .after = tenth }, .{ .after = T.second } } },
            .{ .steps = &.{ .{ .read = true, .send = T.data(1, 10, false) }, .{ .after = T.second, .send = T.data(1, 10, false) }, .{ .after = T.second - 1, .send = T.data(1, 1, true) } }, .ends = "1: :status=200 content-length=2 | 21 | end" },
            // They count when they are here, not when their frame is whole; what
            // fills a frame up does not.
            .{ .steps = &.{ .{ .read = true, .send = long[0..17] }, .{ .after = T.second, .send = long[17..18] } } },
            .{ .steps = &.{ .{ .read = true, .send = long[0..19] }, .{ .after = T.second, .send = long[19..29] }, .{ .after = T.second, .send = long[29..] }, .{ .send = T.data(1, 0, true) } }, .ends = "1: :status=200 content-length=2 | 30 | end" },
            .{ .steps = &.{ .{ .read = true, .send = padded[0..25] }, .{ .after = T.second, .send = padded[25..] } } },
            // The end needs no rate.
            .{ .steps = &.{ .{ .read = true, .send = T.data(1, 1, false) }, .{ .after = T.second - 1, .send = T.data(1, 0, true) }, .{ .after = T.hour } }, .ends = "1: :status=200 content-length=1 | 1 | end" },
        }, 0..) |x, i| {
            errdefer std.debug.print("{s}, case {d}\n", .{ path, i });
            // (The first step is met once the head is taken.)
            const all = try std.mem.concat(arena, T.Step, &.{ &.{.{ .send = post }}, x.steps });
            try testing.expectEqualStrings(x.ends, try T.answersOf(arena, limits, all, &.{1}, false));
        }
    }
    // The connection goes on, and with a dispatcher the clock of a handler that
    // waits runs as well.
    const get_3 = T.open(3, "GET", "/count", true);
    for ([_]bool{ true, false }) |dispatched| {
        const steps: []const T.Step = &.{ .{ .send = T.hello ++ T.open(1, "POST", "/read", false) }, .{ .read = true, .after = T.second }, .{ .send = get_3 } };
        try testing.expectEqualStrings(late ++ ", 3: :status=200 content-length=1 | 0 | end", try T.answersOf(arena, limits, steps, &.{ 1, 3 }, dispatched));
        const soon: []const T.Step = &.{ steps[0], .{ .read = true, .after = T.second - 1 }, .{ .send = T.data(1, 2, true) } };
        try testing.expectEqualStrings("1: :status=200 content-length=1 | 2 | end", try T.answersOf(arena, limits, soon, &.{1}, dispatched));
    }
    // Without a limit there is no rate, and without a rate a handler waits by
    // other rules.
    for ([_]h2_server.Limits{ .{ .body_timeout = 0, .body_rate = 10 }, .{ .body_timeout = T.second } }) |none| {
        const steps: []const T.Step = &.{ .{ .send = T.hello ++ T.open(1, "POST", "/read", false) }, .{ .after = T.hour }, .{ .send = T.data(1, 2, true) } };
        try testing.expectEqualStrings("1: :status=200 content-length=1 | 2 | end", try T.answersOf(arena, none, steps, &.{1}, false));
    }
    try testing.expectEqual(0, (h2_server.Limits{}).body_rate);
}

test "mux: over HTTP/2 body_limits takes a route's body out of the clock, collected or read, and the route beside it is late as ever" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = Timed;
    const late = "1: reset canceled";
    const whole = "1: :status=200 content-length=1 | 2 | end";
    T.own = .{ .timeout = 0 };
    defer T.own = null;
    // With a rate and without one. A body its handler reads has a clock only
    // with a rate, so without one only the collected body is late.
    for ([_]u32{ 10, 0 }) |rate| {
        const limits: h2_server.Limits = .{ .body_timeout = T.second, .body_rate = rate };
        inline for (.{ "/own-count", "/own-read", "/count", "/read" }, .{ false, false, true, true }) |path, timed| {
            errdefer std.debug.print("rate {d}, {s}\n", .{ rate, path });
            // Without a dispatcher every step after the head is read from within
            // the handler's wait for its body, where a handler reads it.
            const steps: []const T.Step = &.{
                .{ .send = T.hello ++ comptime T.open(1, "POST", path, false) },
                .{ .after = T.hour },
                .{ .after = T.hour },
                .{ .send = T.data(1, 2, true) },
            };
            const ends = if (timed and (rate != 0 or comptime std.mem.eql(u8, path, "/count"))) late else whole;
            try testing.expectEqualStrings(ends, try T.answersOf(arena, limits, steps, &.{1}, false));
        }
    }
    // With a dispatcher: the connection is read by its own task, an hour at a
    // time, while both handlers wait; the one beside is ended, this one not.
    const limits: h2_server.Limits = .{ .body_timeout = T.second, .body_rate = 10 };
    const both: []const T.Step = &.{
        .{ .send = T.hello ++ T.open(1, "POST", "/own-read", false) ++ T.open(3, "POST", "/read", false) },
        .{ .read = true, .after = T.hour },
        .{ .after = T.hour },
        .{ .send = T.data(1, 2, true) },
    };
    try testing.expectEqualStrings(whole ++ ", 3: reset canceled", try T.answersOf(arena, limits, both, &.{ 1, 3 }, true));

    // Asked once for a request that may bring a body, and not for one whose
    // head ends it.
    T.asked = 0;
    const ended: []const T.Step = &.{.{ .send = T.hello ++ T.open(1, "GET", "/own-count", true) }};
    try testing.expectEqualStrings("1: :status=200 content-length=1 | 0 | end", try T.answersOf(arena, limits, ended, &.{1}, false));
    try testing.expectEqual(@as(u32, 0), T.asked);
    const two: []const T.Step = &.{.{ .send = T.hello ++ T.open(1, "POST", "/own-count", false) ++ T.open(3, "POST", "/count", false) ++ T.data(1, 2, true) ++ T.data(3, 2, true) }};
    try testing.expectEqualStrings(whole ++ ", 3: :status=200 content-length=1 | 2 | end", try T.answersOf(arena, limits, two, &.{ 1, 3 }, false));
    try testing.expectEqual(@as(u32, 2), T.asked);

    // Only the wait for its body is left out of the count. A handler of such
    // a route that waits for room in the client's window is counted as any
    // other is (`Waits.State.credit`): the second step waits to see it.
    const much: []const T.Step = &.{ .{ .send = T.hello ++ T.open(1, "POST", "/own-much", false) }, .{ .starved = true } };
    try testing.expect(std.mem.startsWith(u8, try T.answersOf(arena, limits, much, &.{1}, true), "1: :status=200"));
    // And a route with a time of its own, not zero, owes its body as ever
    // (`Waits.State.body`).
    T.own = .{ .timeout = 2 * T.second };
    const owed: []const T.Step = &.{ .{ .send = T.hello ++ T.open(1, "POST", "/own-read", false) }, .{ .read = true, .send = T.data(1, 2, true) } };
    try testing.expectEqualStrings(whole, try T.answersOf(arena, limits, owed, &.{1}, false));
}

test "mux: over HTTP/2 body_limits gives a route a rate where the connection has none, and a longer time" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = Timed;
    const late = "1: reset canceled";
    defer T.own = null;
    const tenth = T.second / 10;
    // No rate for the connection, ten octets a second for the route.
    T.own = .{ .rate = 10 };
    const no_rate: h2_server.Limits = .{ .body_timeout = T.second };
    inline for (.{ "/own-count", "/own-read" }) |path| {
        errdefer std.debug.print("{s}\n", .{path});
        const first: T.Step = .{ .send = T.hello ++ comptime T.open(1, "POST", path, false) };
        // Nine octets in the second, in two pieces: without a rate the second
        // piece would begin the time of a collected body again.
        const few: []const T.Step = &.{ first, .{ .send = T.data(1, 5, false) }, .{ .after = 9 * tenth, .send = T.data(1, 4, false) }, .{ .after = tenth } };
        try testing.expectEqualStrings(late, try T.answersOf(arena, no_rate, few, &.{1}, false));
        const enough: []const T.Step = &.{
            first,
            .{ .send = T.data(1, 10, false) },
            .{ .after = T.second, .send = T.data(1, 10, false) },
            .{ .after = T.second - 1, .send = T.data(1, 1, true) },
        };
        try testing.expectEqualStrings("1: :status=200 content-length=2 | 21 | end", try T.answersOf(arena, no_rate, enough, &.{1}, false));
    }
    // The route beside it: one octet, then an hour for a handler that reads.
    const beside: []const T.Step = &.{
        .{ .send = T.hello ++ T.open(1, "POST", "/read", false) },
        .{ .send = T.data(1, 1, false) },
        .{ .after = T.hour },
        .{ .send = T.data(1, 1, true) },
    };
    try testing.expectEqualStrings("1: :status=200 content-length=1 | 2 | end", try T.answersOf(arena, no_rate, beside, &.{1}, false));

    // A hundred for the connection, a thousand for the route.
    T.own = .{ .timeout = 1000 };
    const short: h2_server.Limits = .{ .body_timeout = 100 };
    const own_head: T.Step = .{ .send = T.hello ++ T.open(1, "POST", "/own-count", false) };
    try testing.expectEqualStrings("1: ", try T.answers(arena, short, &.{ own_head, .{ .after = 999 } }, &.{1}));
    try testing.expectEqualStrings(late, try T.answers(arena, short, &.{ own_head, .{ .after = 999 }, .{ .after = 1 } }, &.{1}));
    const other_head: T.Step = .{ .send = T.hello ++ T.open(1, "POST", "/count", false) };
    try testing.expectEqualStrings(late, try T.answers(arena, short, &.{ other_head, .{ .after = 100 } }, &.{1}));
    // And a time where the connection has none.
    T.own = .{ .timeout = 100 };
    const none: h2_server.Limits = .{ .body_timeout = 0 };
    try testing.expectEqualStrings(late, try T.answers(arena, none, &.{ own_head, .{ .after = 100 } }, &.{1}));
    try testing.expectEqualStrings("1: ", try T.answers(arena, none, &.{ own_head, .{ .after = 99 } }, &.{1}));
    try testing.expectEqualStrings("1: ", try T.answers(arena, none, &.{ other_head, .{ .after = T.hour } }, &.{1}));

    // Ten octets a second for the connection, no rate for the route: an octet
    // now and then is enough for its collected body, not for the other's.
    T.own = .{ .rate = 0 };
    const rated: h2_server.Limits = .{ .body_timeout = T.second, .body_rate = 10 };
    inline for (.{ "/own-count", "/count" }, .{ "1: :status=200 content-length=1 | 3 | end", late }) |path, ends| {
        const drips: []const T.Step = &.{
            .{ .send = T.hello ++ comptime T.open(1, "POST", path, false) },
            .{ .send = T.data(1, 1, false) },
            .{ .after = 9 * tenth, .send = T.data(1, 1, false) },
            .{ .after = 9 * tenth, .send = T.data(1, 1, false) },
            .{ .send = T.data(1, 0, true) },
        };
        try testing.expectEqualStrings(ends, try T.answersOf(arena, rated, drips, &.{1}, false));
    }
}

test "mux: over HTTP/2 body_limits.max_bytes holds a route's body to its own limit, and the connection's sum to the larger one" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = Timed;
    defer T.own = null;
    defer T.max_body = 1 << 20;
    const Case = struct { conn: ?u64, own: u64, octets: usize, fits: bool };
    inline for (.{ "/own-count", "/own-read" }) |path| inline for ([_]Case{
        .{ .conn = 1 << 20, .own = 8, .octets = 8, .fits = true },
        .{ .conn = 1 << 20, .own = 8, .octets = 9, .fits = false },
        .{ .conn = 1000, .own = 2000, .octets = 2000, .fits = true },
        .{ .conn = 1000, .own = 2000, .octets = 2001, .fits = false },
        .{ .conn = 1000, .own = std.math.maxInt(u64), .octets = 5000, .fits = true },
        .{ .conn = null, .own = 8, .octets = 9, .fits = false },
    }, 0..) |case, i| {
        errdefer std.debug.print("{s}, case {d}\n", .{ path, i });
        T.own = .{ .max_bytes = case.own };
        T.max_body = case.conn;
        const steps: []const T.Step = &.{.{ .send = T.hello ++ comptime T.open(1, "POST", path, false) ++ T.data(1, case.octets, true) }};
        const text = try T.answersOf(arena, .{}, steps, &.{1}, false);
        if (case.fits) {
            const want = comptime std.fmt.comptimePrint("1: :status=200 content-length={d} | {d} | end", .{ std.fmt.count("{d}", .{case.octets}), case.octets });
            try testing.expectEqualStrings(want, text);
        } else {
            try testing.expect(std.mem.startsWith(u8, text, "1: :status=413 "));
        }
    };

    // Two collected bodies on one connection whose limit is 1000. The route
    // with 2000 holds 1500: that is within its own. The other route's body,
    // ten octets, puts the sum over the connection's limit and is refused,
    // and over HTTP/2 a 413 for a body over the limit ends the connection,
    // the larger body with it: such a route is to be read as it arrives.
    T.own = .{ .max_bytes = 2000 };
    T.max_body = 1000;
    const large: []const T.Step = &.{
        .{ .send = T.hello ++ T.open(1, "POST", "/own-count", false) ++ T.open(3, "POST", "/count", false) ++ T.data(1, 1500, false) },
        .{ .send = T.data(3, 10, true) },
        .{ .send = T.data(1, 500, true) },
    };
    const held = try T.answersOf(arena, .{}, large, &.{ 1, 3 }, false);
    errdefer std.debug.print("{s}\n", .{held});
    try testing.expect(std.mem.find(u8, held, "3: :status=413 ") != null);
    try testing.expect(std.mem.endsWith(u8, held, ", goaway no_error"));
    try testing.expect(std.mem.find(u8, held, "1: :status=200") == null);
    // The route with eight beside 900 of the other: both are within their own,
    // and the sum within the connection's.
    T.own = .{ .max_bytes = 8 };
    const small: []const T.Step = &.{
        .{ .send = T.hello ++ T.open(1, "POST", "/count", false) ++ T.open(3, "POST", "/own-count", false) ++ T.data(1, 900, false) },
        .{ .send = T.data(3, 8, true) },
        .{ .send = T.data(1, 100, true) },
    };
    try testing.expectEqualStrings(
        "1: :status=200 content-length=4 | 1000 | end, 3: :status=200 content-length=1 | 8 | end",
        try T.answersOf(arena, .{}, small, &.{ 1, 3 }, false),
    );
}

test "mux: over HTTP/2 a content-length over a body's limit is answered at the head, and the connection goes on" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = Timed;
    defer T.own = null;
    defer T.max_body = 1 << 20;
    // A route's own limit and the connection's, a body the server collects and
    // one its handler reads. No octet of the first request's body is sent
    // before its answer is looked for; the second request is served after it.
    const Case = struct { path: []const u8, own: ?u64, conn: ?u64 };
    inline for ([_]Case{
        .{ .path = "/own-count", .own = 8, .conn = 1 << 20 },
        .{ .path = "/own-read", .own = 8, .conn = 1 << 20 },
        .{ .path = "/own-read", .own = 8, .conn = null },
        .{ .path = "/count", .own = null, .conn = 8 },
        .{ .path = "/read", .own = null, .conn = 8 },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        T.own = if (case.own) |most| .{ .max_bytes = most } else null;
        T.max_body = case.conn;
        const over = comptime T.openWith(1, "POST", case.path, &.{.{ .name = "content-length", .value = "9" }}, false);
        const steps: []const T.Step = &.{
            .{ .send = T.hello ++ over ++ comptime T.open(3, "POST", "/count", false) ++ T.data(3, 4, true) },
            // What comes of the refused one all the same is dropped.
            .{ .send = T.data(1, 9, true) },
        };
        const text = try T.answersOf(arena, .{}, steps, &.{ 1, 3 }, false);
        errdefer std.debug.print("{s}\n", .{text});
        try testing.expect(std.mem.startsWith(u8, text, "1: :status=413 "));
        // Its answer ends, then the peer is told to send no more of it (RST_STREAM, NO_ERROR).
        try testing.expect(std.mem.find(u8, text, " | end | stop, 3: ") != null);
        try testing.expect(std.mem.endsWith(u8, text, "3: :status=200 content-length=1 | 4 | end"));

        // As much as the limit is no more than it.
        const fits = comptime T.openWith(1, "POST", case.path, &.{.{ .name = "content-length", .value = "8" }}, false);
        try testing.expectEqualStrings(
            "1: :status=200 content-length=1 | 8 | end",
            try T.answersOf(arena, .{}, &.{.{ .send = T.hello ++ fits ++ T.data(1, 8, true) }}, &.{1}, false),
        );
    }

    // Without a limit a length is only a length, and a route that has none
    // on a connection with one is not held to the connection's.
    T.own = .{ .max_bytes = std.math.maxInt(u64) };
    T.max_body = 8;
    const free = comptime T.openWith(1, "POST", "/own-read", &.{.{ .name = "content-length", .value = "5000" }}, false);
    try testing.expectEqualStrings(
        "1: :status=200 content-length=4 | 5000 | end",
        try T.answersOf(arena, .{}, &.{.{ .send = T.hello ++ free ++ T.data(1, 5000, true) }}, &.{1}, false),
    );

    T.own = .{ .max_bytes = 8 };
    T.max_body = 1 << 20;
    // A request that its head ends brings no body, whatever it declares: it
    // is not refused for that length, it is malformed (a reset, no answer).
    inline for (.{ "/own-count", "/own-read" }) |path| {
        const ended = comptime T.openWith(1, "POST", path, &.{.{ .name = "content-length", .value = "9" }}, true);
        try testing.expectEqualStrings("1: reset malformed", try T.answersOf(arena, .{}, &.{.{ .send = T.hello ++ ended }}, &.{1}, false));

        // The whole request in one write, as a client sends a small one: its
        // end is taken in before it is answered, and its octets, which were
        // dropped uncounted, do not make it a short one. Nothing is left to
        // stop either.
        const over = comptime T.openWith(1, "POST", path, &.{.{ .name = "content-length", .value = "9" }}, false);
        const whole = try T.answersOf(arena, .{}, &.{.{ .send = T.hello ++ over ++ T.data(1, 9, true) }}, &.{1}, false);
        errdefer std.debug.print("{s}\n", .{whole});
        try testing.expect(std.mem.startsWith(u8, whole, "1: :status=413 "));
        try testing.expect(std.mem.endsWith(u8, whole, " | end"));
        // Fewer octets than it declared, then its end: still the 413.
        const fewer = try T.answersOf(arena, .{}, &.{.{ .send = T.hello ++ over ++ T.data(1, 2, true) }}, &.{1}, false);
        try testing.expectEqualStrings(whole, fewer);
        // And more of them.
        const more = try T.answersOf(arena, .{}, &.{.{ .send = T.hello ++ over ++ T.data(1, 12, true) }}, &.{1}, false);
        try testing.expectEqualStrings(whole, more);

        // A head that is no request is not answered, whatever it declares.
        const bad = comptime T.openWith(1, "POST", path, &.{
            .{ .name = "content-length", .value = "9" },
            .{ .name = "connection", .value = "close" },
        }, false);
        try testing.expectEqualStrings("1: reset malformed", try T.answersOf(arena, .{}, &.{.{ .send = T.hello ++ bad }}, &.{1}, false));
    }

    // With a dispatcher the refusal comes from a worker: the same answer.
    const threaded: []const T.Step = &.{
        .{ .send = T.hello ++ comptime T.openWith(1, "POST", "/own-read", &.{.{ .name = "content-length", .value = "9" }}, false) },
        .{ .send = comptime T.open(3, "POST", "/count", false) ++ T.data(3, 4, true) },
    };
    const text = try T.answersOf(arena, .{}, threaded, &.{ 1, 3 }, true);
    errdefer std.debug.print("{s}\n", .{text});
    try testing.expect(std.mem.startsWith(u8, text, "1: :status=413 "));
    try testing.expect(std.mem.endsWith(u8, text, "3: :status=200 content-length=1 | 4 | end"));
}

test "mux: over HTTP/2 the time of a body is the time somebody waits for it and there is room" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = Timed;
    for ([_]u32{ 0, 10 }) |rate| {
        errdefer std.debug.print("rate {d}\n", .{rate});
        const limits: h2_server.Limits = .{ .body_timeout = T.second, .body_rate = rate };
        // Another request's handler has the connection for an hour, then the
        // client still has all of its second.
        const busy: []const T.Step = &.{
            .{ .send = T.hello ++ T.open(1, "POST", "/count", false) },
            .{ .send = T.open(3, "GET", "/work", true) },
            .{ .after = T.second - 1 },
            .{ .send = T.data(1, 2, true) },
        };
        try testing.expectEqualStrings("1: :status=200 content-length=1 | 2 | end", try T.answersOf(arena, limits, busy, &.{1}, false));
        const slow: []const T.Step = &.{ busy[0], busy[1], busy[2], .{ .after = 1 } };
        try testing.expectEqualStrings("1: reset canceled", try T.answersOf(arena, limits, slow, &.{1}, false));
        // A handler that does something else.
        const idle: []const T.Step = &.{ .{ .send = T.hello ++ T.open(1, "POST", "/idle", false) }, .{ .entered = 1, .after = T.hour }, .{ .after = T.hour } };
        try testing.expect(std.mem.find(u8, try T.answers(arena, limits, idle, &.{1}), "canceled") == null);
        // Our own window is shut, by octets of another request.
        var shut = limits;
        shut.max_unread = 0;
        shut.unread_timeout = 0;
        const held: []const T.Step = &.{
            .{ .send = T.hello ++ T.open(1, "POST", "/idle", false) ++ T.open(3, "POST", "/count", false) },
            .{ .entered = 1, .send = T.data(1, T.window, false) },
            .{ .after = T.hour },
            .{ .after = T.hour },
        };
        try testing.expectEqualStrings("3: ", try T.answers(arena, shut, held, &.{3}));
    }
}

test "mux: over HTTP/2 the end of a frame of a stream we reset is not counted against the next stream" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = Timed;
    const long = comptime T.data(1, 30, false);
    // Its handler answers without reading, a part of the frame is here. Default limits.
    const early: []const T.Step = &.{
        .{ .send = T.hello ++ T.open(1, "POST", "/early", false) ++ long[0..19] },
        .{ .send = long[19..] ++ T.open(3, "POST", "/count", false) ++ T.data(3, 1, true) },
    };
    try testing.expectEqualStrings("3: :status=200 content-length=1 | 1 | end", try T.answersOf(arena, .{}, early, &.{3}, false));
}

test "mux: over HTTP/2 the end of a frame of a body that was late is not counted against the next stream" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = Timed;
    const long = comptime T.data(1, 30, false);
    const late: []const T.Step = &.{
        .{ .send = T.hello ++ T.open(1, "POST", "/count", false) },
        .{ .send = long[0..10] },
        .{ .after = T.second, .send = long[10..11] },
        .{ .send = long[11..] ++ T.open(3, "POST", "/count", false) ++ T.data(3, 1, true) },
    };
    const limits: h2_server.Limits = .{ .body_timeout = T.second, .body_rate = 10 };
    try testing.expectEqualStrings("1: reset canceled, 3: :status=200 content-length=1 | 1 | end", try T.answersOf(arena, limits, late, &.{ 1, 3 }, false));
}

/// A connection made of a seed: up to eight uploads whose frames take turns, cut
/// into reads anywhere, some answered before their body came (the server resets
/// them), some reset by their client, some late.
const Cut = struct {
    const Upload = struct {
        early: bool,
        opened: bool = false,
        /// Nothing of it counts any more.
        gone: bool = false,
        complete: bool = false,
        sent: usize = 0,
        ended: bool = false,
    };
    const Frame = struct { upload: usize, kind: enum { open, data, last, reset }, end: usize, data: [2]usize = .{ 0, 0 } };

    fn run(arena: Allocator, seed: u64) !void {
        var prng: std.Random.DefaultPrng = .init(seed);
        const r = prng.random();
        var uploads: [8]Upload = undefined;
        const n = r.intRangeAtMost(usize, 1, uploads.len);
        for (uploads[0..n]) |*u| u.* = .{ .early = r.uintLessThan(u8, 3) == 0 };
        var wire: std.ArrayList(u8) = .empty;
        var frames: std.ArrayList(Frame) = .empty;
        try wire.appendSlice(arena, Timed.hello);
        var begun: usize = 0;
        for (0..r.intRangeAtMost(usize, n, 40)) |_| {
            const i = if (begun < n and r.boolean()) begun else if (begun == 0) 0 else r.uintLessThan(usize, begun);
            const u = &uploads[i];
            const at = wire.items.len;
            const id = std.mem.toBytes(std.mem.nativeToBig(u32, @intCast(2 * i + 1)));
            if (i == begun) {
                begun += 1;
                const request = if (u.early) comptime Timed.open(1, "POST", "/early", false) else comptime Timed.open(1, "POST", "/count", false);
                try wire.appendSlice(arena, request);
                wire.items[at + 5 ..][0..4].* = id;
                try frames.append(arena, .{ .upload = i, .kind = .open, .end = wire.items.len });
            } else if (u.ended) {
                continue;
            } else if (r.uintLessThan(u8, 12) == 0) {
                u.ended = true;
                try wire.appendSlice(arena, "\x00\x00\x04\x03\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x08");
                wire.items[at + 5 ..][0..4].* = id;
                try frames.append(arena, .{ .upload = i, .kind = .reset, .end = wire.items.len });
            } else {
                const len = r.uintAtMost(usize, if (r.uintLessThan(u8, 8) == 0) 3000 else 60);
                const pad: ?u8 = if (r.uintLessThan(u8, 4) == 0) r.int(u8) else null;
                u.ended = r.uintLessThan(u8, 5) == 0;
                u.sent += len;
                const all = len + if (pad) |p| @as(usize, p) + 1 else 0;
                try wire.appendSlice(arena, &.{ 0, @intCast(all >> 8), @truncate(all), 0, @as(u8, if (u.ended) 1 else 0) | @as(u8, if (pad != null) 8 else 0) });
                try wire.appendSlice(arena, &id);
                if (pad) |p| try wire.append(arena, p);
                const from = wire.items.len;
                try wire.appendNTimes(arena, '0', all - @intFromBool(pad != null));
                try frames.append(arena, .{ .upload = i, .kind = if (u.ended) .last else .data, .end = wire.items.len, .data = .{ from, from + len } });
            }
        }

        // Read by read, what a session has to have counted by then.
        var steps: std.ArrayList(Timed.Step) = .empty;
        const small = r.boolean();
        var at: usize = 0;
        var came: usize = 0;
        while (at < wire.items.len) {
            const to = @min(wire.items.len, at + 1 + r.uintLessThan(usize, if (small and at > Timed.hello.len) 24 else 600));
            const late = r.uintLessThan(u8, 16) == 0;
            try steps.append(arena, .{ .received = came, .after = if (late) Timed.second else 0, .send = wire.items[at..to] });
            const before = uploads;
            for (frames.items) |f| {
                const u = &uploads[f.upload];
                if (!u.gone) came += @min(f.data[1], to) -| @max(f.data[0], at);
                if (f.end > to or f.end <= at) continue;
                switch (f.kind) {
                    .open => u.opened = true,
                    .data => {},
                    .last => u.complete = true,
                    .reset => u.gone = true,
                }
            }
            for (uploads[0..n], before[0..n]) |*u, was| {
                if (u.opened and !u.complete and (u.early or (late and was.opened))) u.gone = true;
            }
            at = to;
        }
        try steps.append(arena, .{ .received = came });
        var ids: std.ArrayList(u31) = .empty;
        var text: Writer.Allocating = .init(arena);
        for (uploads[0..n], 0..) |u, i| if (u.complete and !u.gone and !u.early) {
            const id: u31 = @intCast(2 * i + 1);
            try text.writer.print("{s}{d}: :status=200 content-length={d} | {d} | end", .{ if (ids.items.len == 0) "" else ", ", id, std.fmt.count("{d}", .{u.sent}), u.sent });
            try ids.append(arena, id);
        };
        // Late is who was waited for at a step that takes a second.
        const limits: h2_server.Limits = .{ .body_timeout = Timed.second, .body_rate = 1_000_000 };
        try testing.expectEqualStrings(text.written(), try Timed.answersOf(arena, limits, steps.items, ids.items, false));
    }
};

test "mux: over HTTP/2 the octets of bodies are counted once each, for their own stream, however they are cut" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    for (0..2000) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        try Cut.run(arena_state.allocator(), seed);
        _ = arena_state.reset(.retain_capacity);
    }
}

test "mux: over HTTP/2 octets nobody takes may shut the window for unread_timeout" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const limits: h2_server.Limits = .{ .max_unread = 0, .unread_timeout = 100, .body_timeout = 0 };
    const all = Timed.window;
    const idle = Timed.hello ++ Timed.open(1, "POST", "/idle", false);
    const some = Timed.hello ++ Timed.open(1, "POST", "/some", false);
    for ([_]struct { steps: []const Timed.Step, ids: []const u31 = &.{1}, late: []const u8 = "1: reset canceled" }{
        // The handler still runs when its octets are given back: the next
        // request gets the whole window.
        .{
            .steps = &.{ .{ .send = idle }, .{ .entered = 1, .send = Timed.data(1, all, false) }, .{ .after = 99 }, .{ .after = 1 }, .{ .send = Timed.open(3, "POST", "/count", false) ++ Timed.data(3, all, true) } },
            .ids = &.{ 1, 3 },
            .late = "1: reset canceled, 3: :status=200 content-length=5 | 65535 | end",
        },
        // The time runs from when the handler began, or took an octet, or the
        // window was open.
        .{ .steps = &.{ .{ .send = some }, .{ .entered = 1, .send = Timed.data(1, all, false) }, .{ .after = 99 }, .{ .take = 1, .after = 1, .send = Timed.data(1, 1, false) }, .{ .after = 99 }, .{ .after = 1 } } },
        .{ .steps = &.{ .{ .send = idle }, .{ .send = Timed.data(1, all - 1, false) ++ Timed.open(3, "POST", "/some", false) ++ Timed.data(3, 1, false) }, .{ .entered = 2, .after = 99 }, .{ .take = 1, .after = 1, .send = Timed.data(3, 1, false) }, .{ .after = 99 }, .{ .after = 1 } } },
        // One that waits for a handler.
        .{
            .steps = &.{ .{ .send = Timed.hello ++ Timed.open(1, "GET", "/leaves", true) ++ Timed.open(3, "GET", "/leaves", true) }, .{ .entered = 2, .send = Timed.open(5, "POST", "/idle", false) ++ Timed.data(5, all, false) }, .{ .after = 99 }, .{ .after = 1 } },
            .ids = &.{5},
            .late = "5: reset refused",
        },
    }, 0..) |x, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try testing.expectEqualStrings(x.late, try Timed.answers(arena, limits, x.steps, x.ids));
        const cut = x.steps.len - @as(usize, if (i == 0) 2 else 1);
        const before = try Timed.answers(arena, limits, x.steps[0..cut], x.ids[0..1]);
        try testing.expect(std.mem.find(u8, before, "canceled") == null and std.mem.find(u8, before, "refused") == null);
    }
    // One that gets its handler has its time from there.
    const late: []const Timed.Step = &.{
        .{ .send = Timed.hello ++ Timed.open(1, "GET", "/leaves", true) ++ Timed.open(3, "GET", "/idle", true) },
        .{ .entered = 2, .send = Timed.open(5, "POST", "/idle", false) ++ Timed.data(5, all, false) },
        .{ .after = 99, .take = 1 },
        .{ .entered = 3 },
        .{ .after = 99 },
        .{ .after = 1 },
    };
    try testing.expectEqualStrings("5: reset canceled", try Timed.answers(arena, limits, late, &.{5}));
    const before = try Timed.answers(arena, limits, late[0..5], &.{5});
    try testing.expect(std.mem.find(u8, before, "reset canceled") == null);
    // With an octet of room in the window, or without a limit, for ever. The
    // window is never shut without `max_unread`.
    for ([_]struct { h2_server.Limits, []const u8 }{ .{ limits, Timed.data(1, all - 1, false) }, .{ .{ .max_unread = 0, .unread_timeout = 0 }, Timed.data(1, all, false) }, .{ .{ .unread_timeout = 100 }, Timed.data(1, all, false) } }) |x| {
        const steps: []const Timed.Step = &.{ .{ .send = idle }, .{ .entered = 1, .send = x[1] }, .{ .after = std.math.maxInt(u64) }, .{} };
        const text = try Timed.answers(arena, x[0], steps, &.{1});
        try testing.expect(std.mem.find(u8, text, "canceled") == null);
    }
    try testing.expectEqual(@as(u64, 60 * std.time.ns_per_s), (h2_server.Limits{}).unread_timeout);
}

test "mux: over HTTP/2 the window octets nobody takes shut is opened by what the others gave back" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    // 20 000 are too few to be told while the window has more than that; then
    // the other request takes the rest of it.
    const steps: []const Timed.Step = &.{
        .{ .send = Timed.hello ++ Timed.open(1, "POST", "/idle", false) ++ Timed.open(3, "POST", "/count", false) ++ Timed.data(3, 20_000, true) },
        .{ .entered = 1, .send = Timed.data(1, Timed.window - 20_000, false) },
        .{ .send = Timed.open(5, "POST", "/count", false) ++ Timed.data(5, 20_000, true) },
    };
    try testing.expectEqualStrings(
        "3: :status=200 content-length=5 | 20000 | end, 5: :status=200 content-length=5 | 20000 | end",
        try Timed.answers(arena_state.allocator(), .{ .max_unread = 0 }, steps, &.{ 3, 5 }),
    );
}

test "mux: over HTTP/2 the clocks hold without a dispatcher as well" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = struct {
        fn floods(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const zeros: [70_000]u8 = @splat('0');
            try rw.writeAll(&zeros);
        }
    };
    // A body that stops; a handler that waits for room and leaves its own unread.
    for ([_][]const u8{ Timed.open(1, "POST", "/count", false), Timed.open(1, "POST", "/x", false) ++ Timed.data(1, Timed.window, false) }) |req| {
        var in: Reader = .fixed(try std.mem.concat(arena, u8, &.{ Timed.hello, req }));
        // One ping for each read: the buffer of `Slow` holds one of them.
        var slow: Slow = .init(&in, try arena.alloc(u8, 70_000));
        var out: Writer.Allocating = .init(arena);
        h2_server.serve(testing.allocator, .{
            .handler = T.floods,
            .stream_request = Timed.streamed,
            .limits = .{ .body_timeout = 1, .max_unread = 0, .unread_timeout = 1 },
        }, &slow.reader, &out.writer);
        var peer: Peer = .init(.{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        _ = try peer.conn.startStream(&peer.wire, get("/", &.{}), false);
        const text = try (try peer.answer(arena, 1, out.written())).text(arena);
        try testing.expect(std.mem.endsWith(u8, text, "reset canceled"));
    }
}

/// All of `first` in one read, then a ping for each of three reads, some time
/// after the one before.
const Slow = struct {
    first: *Reader,
    pings: u32 = 0,
    reader: Reader,

    fn init(first: *Reader, buffer: []u8) Slow {
        return .{ .first = first, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    fn stream(r: *Reader, w: *Writer, _: std.Io.Limit) Reader.StreamError!usize {
        const s: *Slow = @alignCast(@fieldParentPtr("reader", r));
        const whole = s.first.buffered();
        if (whole.len != 0) {
            try w.writeAll(whole);
            s.first.toss(whole.len);
            return whole.len;
        }
        if (s.pings == 3) return error.EndOfStream;
        s.pings += 1;
        testing.io.sleep(.fromMicroseconds(100), .awake) catch return error.ReadFailed;
        try w.writeAll(Timed.ping);
        return Timed.ping.len;
    }
};

test "mux: every form of `:protocol` (RFC 8441, 4; RFC 9220, 3)" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const connect: F = .{ .name = ":method", .value = "CONNECT" };
    const websocket: F = .{ .name = ":protocol", .value = "websocket" };
    const scheme: F = .{ .name = ":scheme", .value = "https" };
    const path: F = .{ .name = ":path", .value = "/chat?a=1" };
    const authority: F = .{ .name = ":authority", .value = "a.example" };
    const Want = union(enum) { ok, malformed, status: u16 };
    const good = [_]F{ connect, websocket, scheme, path, authority };
    for ([_]struct { []const F, Want }{
        .{ &good, .ok },
        .{ &.{ authority, path, scheme, websocket, connect }, .ok },
        .{ &.{ connect, .{ .name = ":protocol", .value = "WebSocket" }, scheme, path, authority }, .ok },
        // The authority may come as Host, as a GET's may (RFC 9113, 8.3.1).
        .{ &.{ connect, websocket, scheme, path, .{ .name = "host", .value = "a.example" } }, .ok },
        // With CONNECT only, and then with all four.
        .{ &.{ .{ .name = ":method", .value = "GET" }, websocket, scheme, path, authority }, .malformed },
        .{ &.{ websocket, scheme, path, authority }, .malformed },
        .{ &.{ connect, websocket, path, authority }, .malformed },
        .{ &.{ connect, websocket, scheme, authority }, .malformed },
        .{ &.{ connect, websocket, scheme, path }, .malformed },
        .{ &.{ connect, websocket, scheme, path, .{ .name = ":authority", .value = "" } }, .malformed },
        .{ &.{ connect, websocket, authority }, .malformed },
        // Once, before the fields, and a token.
        .{ &.{ connect, websocket, websocket, scheme, path, authority }, .malformed },
        .{ &.{ connect, scheme, path, authority, .{ .name = "x", .value = "y" }, websocket }, .malformed },
        .{ &.{ connect, .{ .name = ":protocol", .value = "" }, scheme, path, authority }, .malformed },
        .{ &.{ connect, .{ .name = ":protocol", .value = "web socket" }, scheme, path, authority }, .malformed },
        .{ &.{ connect, .{ .name = ":protocol", .value = "websocket," }, scheme, path, authority }, .malformed },
        // A protocol of others is well-formed.
        .{ &.{ connect, .{ .name = ":protocol", .value = "connect-udp" }, scheme, path, authority }, .{ .status = 501 } },
    }, 0..) |c, i| {
        errdefer std.debug.print("form {d}\n", .{i});
        for ([_]bool{ false, true }) |h3| for ([_]bool{ false, true }) |allow_connect| for ([_]bool{ false, true }) |websockets| {
            const got = try mux.checkHead(arena_state.allocator(), c[0], .{
                .allow_connect = allow_connect,
                .websocket = websockets,
                .decode_gzip = false,
                .body_len = null,
                .needs_authority = h3,
            });
            if (!websockets) {
                try testing.expect(got == .malformed);
                continue;
            }
            switch (c[1]) {
                .ok => {
                    try testing.expectEqual(http.Method.get, got.ok.method);
                    try testing.expectEqualStrings("GET", got.ok.method_token);
                    try testing.expectEqualStrings("/chat", got.ok.path);
                    try testing.expectEqualStrings("a=1", got.ok.query);
                    try testing.expectEqualStrings("a.example", got.ok.authority.?);
                    try testing.expect(std.ascii.eqlIgnoreCase("websocket", got.ok.connect_protocol.?));
                },
                .malformed => try testing.expect(got == .malformed),
                .status => |status| try testing.expectEqual(status, got.status),
            }
        };
    }
    // Named protocols are taken as `websocket` is, whatever the case; the others are not, and `websocket`
    // is not taken by being left out of the list.
    for ([_]struct { []const u8, bool, ?[]const u8 }{
        .{ "connect-udp", false, "connect-udp" },
        .{ "Connect-UDP", true, "Connect-UDP" },
        .{ "connect-ip", false, null },
        .{ "websocket", false, null },
        .{ "websocket", true, "websocket" },
    }) |c| {
        const got = try mux.checkHead(arena_state.allocator(), &.{ connect, .{ .name = ":protocol", .value = c[0] }, scheme, path, authority }, .{ .allow_connect = false, .websocket = c[1], .connect_protocols = &.{ "other", "connect-udp" }, .decode_gzip = false, .body_len = null, .needs_authority = true });
        if (c[2]) |name| {
            try testing.expectEqualStrings(name, got.ok.connect_protocol.?);
            try testing.expectEqual(http.Method.get, got.ok.method);
        } else try testing.expectEqual(@as(u16, 501), got.status);
    }
    // A plain CONNECT stays what it was, whichever of the two is on.
    for ([_]bool{ false, true }) |allow_connect| {
        const got = try mux.checkHead(arena_state.allocator(), &.{ connect, authority }, .{ .allow_connect = allow_connect, .websocket = true, .decode_gzip = false, .body_len = null, .needs_authority = true });
        if (allow_connect) try testing.expectEqual(null, got.ok.connect_protocol) else try testing.expectEqual(@as(u16, 501), got.status);
    }
}
