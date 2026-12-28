// SPDX-License-Identifier: MIT

//! `zig build bench-http3` — the server side of this module against nghttp3
//! (https://github.com/ngtcp2/nghttp3, MIT, v1.20.0 with its sfparse). The
//! reference is not vendored:
//!
//!   modules/http3/tools/peers.sh
//!   NGHTTP3_DIR=.interop-peers/http3/nghttp3 zig build bench-http3
//!
//! nghttp3 is the HTTP/3 layer alone: stream octets in, stream octets out. The
//! pair on this side is `http3.Session` in the server role over `Wire`, a
//! transport in memory with no packets and no cryptography. Both sides get the
//! same client octets, prepared here, and both copy what they send into one
//! buffer per stream. One op is one request (`conc8`: eight at once) on a
//! connection that stays, or (`start`) a whole connection start: the object,
//! its control and QPACK streams, the client's read, and teardown.
//! `_st`: static table only. `_dyn`: a dynamic table of 4096 octets both ways,
//! 100 blocked streams, every response that refers to it acknowledged.
//!
//! Each request: 12 header fields (POST: 1 KiB of body); each answer: 8 fields
//! and the named body. What differs:
//!   * the application here gets the fields as a `HeaderList` it frees;
//!     nghttp3 calls back once a field with counted strings;
//!   * body octets of a request are copied out by `readBody` here, and once by
//!     the C program's data callback; a response body is handed over by
//!     pointer on both sides and copied once, into the send buffer;
//!   * this side cuts a response into DATA frames of 16 KiB, nghttp3 sends one;
//!   * both check a message that is read; this side also checks the response
//!     head it is given to send (`sendHead`);
//!   * `Session` is given a counter for a clock, nghttp3 likewise;
//!   * without a dynamic table this side opens its control stream only, nghttp3
//!     opens its two QPACK streams too (`start_st`); with one the two encoders
//!     insert differently, and the octets sent (printed) differ;
//!   * the Zig side allocates from `smp_allocator`, the C side from glibc.
//!
//! `info` rows: `server_*` is `http3.ServerConnection` with a handler (jobs, the
//! interface of `http`, header values, staging) against the same nghttp3 row;
//! `wire_*` is the transport calls alone, the share of `Wire` in both.
//!
//! The count of a row is header fields read + request body + response body.
//! A row is named `<layer>:<workload>`; arguments select by substring.

const std = @import("std");
const bench = @import("benchkit");
const Work = bench.Work(Op);
const http3 = @import("http3");
const qpack = @import("qpack");
const http = @import("http");

const Allocator = std.mem.Allocator;
const transport = http3.transport;
const StreamId = transport.StreamId;
const bench_name = "bench-http3";
const work_dir = ".zig-cache/bench-http3";
const capacity = 4096;
const blocked = 100;
const slots = 8;
const out_cap = 72 * 1024;

var req_body: [1024]u8 = @splat('u');
var resp_body: [64 * 1024]u8 = @splat('b');

// ── the client's octets ─────────────────────────────────────────────────

const F = qpack.Field;
const request_id = "5f0c1a7e-93b2-4d8e-a1c4-7e2b9d6f0a11";

fn requestFields(post: bool) [12]F {
    return .{
        .{ .name = ":method", .value = if (post) "POST" else "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = ":path", .value = if (post) "/api/v1/items" else "/api/v1/items?page=2" },
        .{ .name = "user-agent", .value = "Mozilla/5.0 (X11; Linux x86_64) bench/1.0" },
        .{ .name = "accept", .value = "text/html,application/json;q=0.9,*/*;q=0.8" },
        .{ .name = "accept-encoding", .value = "gzip, deflate, br" },
        .{ .name = "accept-language", .value = "en-US,en;q=0.5" },
        .{ .name = "cookie", .value = "session=8f14e45fceea167a5a36dedd4bea2543" },
        if (post) .{ .name = "content-type", .value = "application/json" } else .{ .name = "referer", .value = "https://www.example.com/" },
        if (post) .{ .name = "content-length", .value = "1024" } else .{ .name = "cache-control", .value = "no-cache" },
        .{ .name = "x-request-id", .value = request_id },
    };
}

fn responseFields(length: []const u8) [8]F {
    return .{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/json" },
        .{ .name = "content-length", .value = length },
        .{ .name = "cache-control", .value = "no-store" },
        .{ .name = "server", .value = "bench/1.0" },
        .{ .name = "date", .value = "Sun, 27 Dec 2026 12:00:00 GMT" },
        .{ .name = "etag", .value = "\"33a64df551425fcc\"" },
        .{ .name = "x-request-id", .value = request_id },
    };
}

fn putVarint(gpa: Allocator, list: *std.ArrayList(u8), v: u64) !void {
    if (v < 64) return list.append(gpa, @intCast(v));
    if (v < 16384) {
        var two: [2]u8 = undefined;
        std.mem.writeInt(u16, &two, @intCast(v | 0x4000), .big);
        return list.appendSlice(gpa, &two);
    }
    var four: [4]u8 = undefined;
    std.mem.writeInt(u32, &four, @intCast(v | 0x8000_0000), .big);
    return list.appendSlice(gpa, &four);
}

fn putFrame(gpa: Allocator, list: *std.ArrayList(u8), kind: u64, payload: []const u8) !void {
    try putVarint(gpa, list, kind);
    try putVarint(gpa, list, payload.len);
    try list.appendSlice(gpa, payload);
}

const Client = struct {
    ctrl: []const u8,
    enc: []const u8,
    dec: []const u8,
    get: []const u8,
    post: []const u8,
};

/// A Section Acknowledgment (RFC 9204 4.4.1).
fn acknowledgment(buf: *[12]u8, stream: u64) []const u8 {
    if (stream < 127) {
        buf[0] = 0x80 | @as(u8, @intCast(stream));
        return buf[0..1];
    }
    buf[0] = 0xff;
    var v = stream - 127;
    var n: usize = 1;
    while (v >= 128) : (n += 1) {
        buf[n] = 0x80 | @as(u8, @truncate(v));
        v >>= 7;
    }
    buf[n] = @intCast(v);
    return buf[0 .. n + 1];
}

/// The client's streams. With the table, everything is inserted before the
/// requests are written, so that every request is the same octets.
fn prepare(arena: Allocator, dyn: bool) !Client {
    var ctrl: std.ArrayList(u8) = .empty;
    var settings: std.ArrayList(u8) = .empty;
    if (dyn) {
        try putVarint(arena, &settings, 1);
        try putVarint(arena, &settings, capacity);
        try putVarint(arena, &settings, 7);
        try putVarint(arena, &settings, blocked);
    }
    try ctrl.append(arena, 0);
    try putFrame(arena, &ctrl, 4, settings.items);

    var e: qpack.Encoder = .init(arena, .{
        .policy = if (dyn) .dynamic_blocking else .static_only,
        .max_table_capacity = capacity,
    });
    defer e.deinit();
    var enc: std.ArrayList(u8) = .empty;
    try enc.append(arena, 2);
    try e.setPeerSettings(.{ .max_table_capacity = if (dyn) capacity else 0, .max_blocked_streams = if (dyn) blocked else 0 }, &enc);

    var sections: [2][]const u8 = undefined;
    var stream: u64 = 0;
    for ([_]bool{ false, true }, 0..) |post, i| {
        const fields = requestFields(post);
        var last: std.ArrayList(u8) = .empty;
        var sec: std.ArrayList(u8) = .empty;
        var steady = false;
        for (0..6) |_| {
            sec.clearRetainingCapacity();
            const before = enc.items.len;
            try e.encodeSection(@intCast(stream), &fields, &sec, &enc);
            if (sec.items[0] != 0) {
                var buf: [12]u8 = undefined;
                try e.feedDecoderStream(acknowledgment(&buf, stream));
            }
            stream += 4;
            steady = enc.items.len == before and std.mem.eql(u8, sec.items, last.items);
            if (steady) break;
            last.clearRetainingCapacity();
            try last.appendSlice(arena, sec.items);
        }
        if (!steady) return error.SectionNotSteady;
        var request: std.ArrayList(u8) = .empty;
        try putFrame(arena, &request, 1, sec.items);
        if (post) try putFrame(arena, &request, 0, &req_body);
        sections[i] = request.items;
    }
    return .{ .ctrl = ctrl.items, .enc = enc.items, .dec = &.{3}, .get = sections[0], .post = sections[1] };
}

// ── the transport in memory ─────────────────────────────────────────────

const Wire = struct {
    pub const caps: transport.Caps = .{
        .borrowed_write = false,
        .priorities = false,
        .per_stream_backpressure = true,
        .wide_error_codes = true,
    };

    const Slot = struct {
        id: u62 = 0,
        in: []const u8 = &.{},
        at: usize = 0,
        out: []u8 = &.{},
        len: usize = 0,
        fin: bool = false,
        done: bool = true,
        answered: bool = false,
        /// The client has not ended the stream (the memory rows).
        unfinished: bool = false,
    };
    const In = struct { bytes: []const u8 = &.{}, at: usize = 0 };

    events: [64]transport.Event = undefined,
    head: usize = 0,
    tail: usize = 0,
    bidi: [slots]Slot = @splat(.{}),
    /// The client's streams 2, 6, 10.
    uni: [3]In = @splat(.{}),
    /// What we sent on our streams 3, 7, 11.
    uni_out: []u8,
    uni_len: usize = 0,
    sent: usize = 0,
    opened_bidi: u62 = 0,
    accepted_bidi: u62 = 0,
    accepted_uni: u62 = 0,
    offered_uni: u62 = 0,
    own_uni: u62 = 0,

    fn push(w: *Wire, e: transport.Event) void {
        w.events[w.tail % w.events.len] = e;
        w.tail += 1;
    }

    fn id(n: u62) StreamId {
        return @fromBackingInt(n);
    }

    fn slotOf(w: *Wire, s: StreamId) *Slot {
        return &w.bidi[(@backingInt(s) >> 2) % slots];
    }

    /// The next request of the client, complete.
    fn open(w: *Wire, bytes: []const u8) *Slot {
        const n = w.opened_bidi * 4;
        const s = &w.bidi[w.opened_bidi % slots];
        s.* = .{ .id = n, .in = bytes, .out = s.out, .done = false };
        w.opened_bidi += 1;
        w.push(.{ .stream_opened = .bidi });
        w.push(.{ .readable = id(n) });
        return s;
    }

    fn openPeer(w: *Wire, c: *const Client) void {
        w.uni = .{ .{ .bytes = c.ctrl }, .{ .bytes = c.enc }, .{ .bytes = c.dec } };
        w.offered_uni = 3;
        w.push(.{ .stream_opened = .uni });
        for ([_]u62{ 2, 6, 10 }) |n| w.push(.{ .readable = id(n) });
    }

    pub fn event(w: *Wire) ?transport.Event {
        if (w.head == w.tail) return null;
        defer w.head += 1;
        return w.events[w.head % w.events.len];
    }
    pub fn acceptStream(w: *Wire, dir: transport.Dir) transport.AcceptError!?StreamId {
        if (dir == .bidi) {
            if (w.accepted_bidi == w.opened_bidi) return null;
            defer w.accepted_bidi += 1;
            return id(w.accepted_bidi * 4);
        }
        if (w.accepted_uni == w.offered_uni) return null;
        defer w.accepted_uni += 1;
        return id(w.accepted_uni * 4 + 2);
    }
    pub fn openStream(w: *Wire, _: transport.Dir) transport.OpenError!StreamId {
        defer w.own_uni += 1;
        return id(w.own_uni * 4 + 3);
    }
    pub fn peek(w: *Wire, s: StreamId) transport.ReadError!transport.Readable {
        const n = @backingInt(s);
        if (n & 3 == 2) {
            const u = &w.uni[n >> 2];
            return .{ .bytes = u.bytes[u.at..], .fin = false };
        }
        const x = w.slotOf(s);
        if (x.id != n) return error.UnknownStream;
        return .{ .bytes = x.in[x.at..], .fin = !x.unfinished };
    }
    pub fn consume(w: *Wire, s: StreamId, len: usize) void {
        const n = @backingInt(s);
        if (n & 3 == 2) w.uni[n >> 2].at += len else w.slotOf(s).at += len;
    }
    pub fn write(w: *Wire, s: StreamId, bytes: []const u8) transport.WriteError!usize {
        w.sent += bytes.len;
        if (@backingInt(s) & 3 == 0) {
            const x = w.slotOf(s);
            @memcpy(x.out[x.len..][0..bytes.len], bytes);
            x.len += bytes.len;
        } else {
            if (w.uni_len + bytes.len > w.uni_out.len) w.uni_len = 0;
            @memcpy(w.uni_out[w.uni_len..][0..bytes.len], bytes);
            w.uni_len += bytes.len;
        }
        return bytes.len;
    }
    pub fn finish(w: *Wire, s: StreamId) transport.FinishError!void {
        w.slotOf(s).fin = true;
    }
    pub fn reset(_: *Wire, _: StreamId, code: u62) void {
        std.debug.panic("{s}: stream reset with {d}", .{ bench_name, code });
    }
    pub fn stopSending(_: *Wire, _: StreamId, code: u62) void {
        std.debug.panic("{s}: stop_sending with {d}", .{ bench_name, code });
    }
    pub fn setPriority(_: *Wire, _: StreamId, _: transport.Priority) void {}
    pub fn close(_: *Wire, code: u62, reason: []const u8) void {
        std.debug.panic("{s}: connection closed with {d} {s}", .{ bench_name, code, reason });
    }
    pub fn alpn(_: *const Wire) []const u8 {
        return "h3";
    }
    pub fn peer(_: *const Wire) ?transport.Address {
        return null;
    }
    pub fn earlyData(_: *const Wire) bool {
        return false;
    }
    pub fn keepAlive(_: *Wire, _: bool) void {}
};

// ── our two sides ───────────────────────────────────────────────────────

const Session = http3.Session(Wire);
const Server = http3.ServerConnection(Wire);

const Kind = enum {
    get100,
    get1k,
    get64k,
    post1k,
    conc8,
    start,

    fn requests(k: Kind) usize {
        return if (k == .conc8) 8 else 1;
    }
    fn length(k: Kind) usize {
        return switch (k) {
            .get100, .post1k, .start => 100,
            .get1k => 1024,
            .get64k => 64 * 1024,
            .conc8 => 16 * 1024,
        };
    }
    fn lengthText(k: Kind) []const u8 {
        return switch (k) {
            .get100, .post1k, .start => "100",
            .get1k => "1024",
            .get64k => "65536",
            .conc8 => "16384",
        };
    }
};

const Layer = enum { session, server, wire };
const Op = struct { layer: Layer, kind: Kind, dyn: bool };

/// The handler queue of `ServerConnection`: run on this thread between turns.
const Tasks = struct {
    queue: [32]http.mux.Task = undefined,
    n: usize = 0,

    fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const t: *Tasks = @ptrCast(@alignCast(ctx));
        if (t.n == t.queue.len) return false;
        t.queue[t.n] = task;
        t.n += 1;
        return true;
    }
    fn work(t: *Tasks) bool {
        if (t.n == 0) return false;
        var i: usize = 0;
        while (i < t.n) : (i += 1) t.queue[i].func(t.queue[i].ctx);
        t.n = 0;
        return true;
    }
};

var handled: struct { kind: Kind = .get100, requests: usize = 0, body_in: usize = 0 } = .{};

fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    handled.requests += 1;
    if (req.method == .post) {
        var buf: [16 * 1024]u8 = undefined;
        const r = req.reader();
        while (true) {
            const n = try r.readSliceShort(&buf);
            handled.body_in += n;
            if (n < buf.len) break;
        }
    }
    const fields = responseFields(handled.kind.lengthText());
    for (fields[1..]) |f| try rw.setHeader(f.name, f.value);
    try rw.writeAll(resp_body[0..handled.kind.length()]);
}

const Ctx = struct {
    gpa: Allocator,
    clients: [2]Client,
    wire: Wire,
    now: u64 = 0,
    op: Op = undefined,
    /// The op the standing connection was made for.
    made: ?Op = null,
    session: Session = undefined,
    server: Server = undefined,
    tasks: Tasks = .{},
    conn_gpa: Allocator,
    /// Octets of a response head of each side, for the `wire` rows.
    head_len: usize = 80,
    head_fields: usize = 0,
    body_in: usize = 0,
    settings_seen: usize = 0,
    ack_buf: [slots * 12]u8 = undefined,

    fn client(x: *Ctx) *const Client {
        return &x.clients[@intFromBool(x.op.dyn)];
    }

    fn resetWire(x: *Ctx) void {
        var out: [slots][]u8 = undefined;
        for (&out, &x.wire.bidi) |*o, *s| o.* = s.out;
        x.wire = .{ .uni_out = x.wire.uni_out };
        for (out, &x.wire.bidi) |o, *s| s.out = o;
    }

    fn drop(x: *Ctx) void {
        const op = x.made orelse return;
        switch (op.layer) {
            .session => x.session.deinit(),
            .server => {
                x.server.deinit();
                _ = x.tasks.work();
            },
            .wire => {},
        }
        x.made = null;
    }

    fn make(x: *Ctx) !void {
        x.resetWire();
        const table: u32 = if (x.op.dyn) capacity else 0;
        const limits: http3.Limits = .{
            .max_field_section_size = 16 * 1024,
            .qpack_max_table_capacity = table,
            .qpack_max_blocked_streams = if (x.op.dyn) blocked else 0,
            .encoder_table_capacity = table,
        };
        switch (x.op.layer) {
            .session => {
                x.session = .init(x.conn_gpa, .server, limits);
                x.wire.openPeer(x.client());
                try x.turnSession(0);
            },
            .server => {
                try x.server.init(x.conn_gpa, .{
                    .handler = handler,
                    .limits = limits,
                    .dispatcher = .{ .ctx = &x.tasks, .spawn = Tasks.spawn, .max_concurrent_handlers = slots },
                    .max_requests = std.math.maxInt(u32),
                    .max_staged_stream = 1 << 20,
                    .max_staged = 32 << 20,
                });
                x.wire.openPeer(x.client());
                x.driveServer();
            },
            .wire => {},
        }
        x.made = x.op;
    }

    /// The application of the session side: every event, answers included.
    fn turnSession(x: *Ctx, expect: usize) !void {
        const s = &x.session;
        const q = &x.wire;
        const length = x.op.kind.length();
        var answered: usize = 0;
        while (true) {
            x.now += std.time.ns_per_us;
            while (q.event()) |e| s.handle(q, e, x.now);
            while (s.next(q, x.now)) |ev| switch (ev) {
                .head => |v| {
                    var fields = v.fields;
                    x.head_fields += fields.fields.len;
                    fields.deinit(x.conn_gpa);
                    if (v.end) {
                        try x.answer(v.id, length);
                        answered += 1;
                    }
                },
                .body => |sid| {
                    var buf: [16 * 1024]u8 = undefined;
                    while (true) {
                        const n = try s.readBody(q, sid, &buf, x.now);
                        if (n == 0) break;
                        x.body_in += n;
                        std.mem.doNotOptimizeAway(&buf);
                    }
                },
                .end => |sid| if (!q.slotOf(sid).answered) {
                    try x.answer(sid, length);
                    answered += 1;
                },
                .settings => x.settings_seen += 1,
                .delivered, .writable => {},
                else => return error.UnexpectedEvent,
            };
            if (!x.deliver()) break;
        }
        if (answered != expect) return error.NotAnswered;
    }

    fn answer(x: *Ctx, sid: StreamId, length: usize) !void {
        x.wire.slotOf(sid).answered = true;
        const fields = responseFields(x.op.kind.lengthText());
        try x.session.sendHead(&x.wire, sid, &fields, false, x.now);
        if (try x.session.sendData(&x.wire, sid, resp_body[0..length], true, x.now) != length) return error.ShortWrite;
    }

    /// The network's answer to what was finished: it arrived, and a response
    /// that referred to the table is acknowledged. False: nothing new.
    fn deliver(x: *Ctx) bool {
        var any = false;
        var acks: usize = 0;
        for (&x.wire.bidi) |*s| {
            if (s.done or !s.fin) continue;
            s.done = true;
            any = true;
            x.wire.push(.{ .stream_done = Wire.id(s.id) });
            if (x.op.dyn and referred(s.out[0..s.len])) {
                var buf: [12]u8 = undefined;
                const a = acknowledgment(&buf, s.id);
                @memcpy(x.ack_buf[acks..][0..a.len], a);
                acks += a.len;
            }
        }
        if (acks != 0) {
            x.wire.uni[2] = .{ .bytes = x.ack_buf[0..acks] };
            x.wire.push(.{ .readable = Wire.id(10) });
        }
        return any;
    }

    fn referred(out: []const u8) bool {
        if (out.len < 3 or out[0] != 1) return false;
        const at = 1 + (@as(usize, 1) << @intCast(out[1] >> 6));
        return out[at] != 0;
    }

    fn driveServer(x: *Ctx) void {
        while (true) {
            x.now += std.time.ns_per_us;
            while (x.server.drive(&x.wire, x.now) == .again) {}
            if (x.tasks.work()) continue;
            if (!x.deliver()) break;
        }
    }

    fn requestOctets(x: *Ctx) []const u8 {
        const c = x.client();
        return if (x.op.kind == .post1k) c.post else c.get;
    }

    fn run(x: *Ctx) !usize {
        const kind = x.op.kind;
        const count = kind.requests() * (12 + kind.length() + @as(usize, if (kind == .post1k) req_body.len else 0));
        if (kind == .start) {
            x.drop();
            x.settings_seen = 0;
            try x.make();
            // `ServerConnection` keeps the settings to itself: that it read
            // the client's three streams and wrote its own stands for them.
            const q = &x.wire;
            const read = q.accepted_uni == 3 and q.uni[0].at == q.uni[0].bytes.len and q.own_uni != 0 and q.sent != 0;
            const seen: usize = if (x.op.layer == .server) @intFromBool(read) else x.settings_seen;
            x.drop();
            return seen;
        }
        if (x.made == null or !std.meta.eql(x.made.?, x.op)) {
            x.drop();
            try x.make();
        }
        const request = x.requestOctets();
        x.head_fields = 0;
        x.body_in = 0;
        handled = .{ .kind = kind };
        for (0..kind.requests()) |_| {
            const slot = x.wire.open(request);
            std.mem.doNotOptimizeAway(slot);
        }
        switch (x.op.layer) {
            .session => {
                try x.turnSession(kind.requests());
                if (x.head_fields != 12 * kind.requests()) return error.Fields;
                if (x.body_in != (if (kind == .post1k) req_body.len else 0)) return error.Body;
            },
            .server => {
                x.driveServer();
                if (handled.requests != kind.requests()) return error.NotAnswered;
                if (handled.body_in != (if (kind == .post1k) req_body.len else 0)) return error.Body;
            },
            .wire => try x.wireOnly(),
        }
        var i: usize = 0;
        while (i < kind.requests()) : (i += 1) {
            const s = &x.wire.bidi[(x.wire.opened_bidi - 1 - i) % slots];
            if (!s.fin or s.len <= kind.length()) return error.Response;
        }
        return count;
    }

    /// The transport calls of one turn of requests, with no protocol.
    fn wireOnly(x: *Ctx) !void {
        const q = &x.wire;
        const length = x.op.kind.length();
        while (q.event()) |e| std.mem.doNotOptimizeAway(e);
        while (try q.acceptStream(.bidi)) |sid| {
            const r = try q.peek(sid);
            std.mem.doNotOptimizeAway(r.bytes.ptr);
            q.consume(sid, r.bytes.len);
            _ = try q.write(sid, resp_body[0..x.head_len]);
            var done: usize = 0;
            while (done < length) {
                const n = @min(length - done, 16 * 1024);
                _ = try q.write(sid, resp_body[0..if (n < 64) 2 else 3]);
                _ = try q.write(sid, resp_body[done..][0..n]);
                done += n;
            }
            try q.finish(sid);
        }
        _ = x.deliverWire();
        while (q.event()) |e| std.mem.doNotOptimizeAway(e);
    }

    fn deliverWire(x: *Ctx) bool {
        for (&x.wire.bidi) |*s| {
            if (s.done or !s.fin) continue;
            s.done = true;
            x.wire.push(.{ .stream_done = Wire.id(s.id) });
        }
        return true;
    }
};

fn once(x: *Ctx) usize {
    return x.run() catch |e| std.debug.panic("{s}: {t} {t} dyn={}: {t}", .{ bench_name, x.op.layer, x.op.kind, x.op.dyn, e });
}

// ── memory ──────────────────────────────────────────────────────────────

const Live = struct {
    inner: Allocator,
    bytes: usize = 0,
    count: usize = 0,
    large: usize = 0,

    fn allocator(c: *Live) Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(p: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Live = @ptrCast(@alignCast(p));
        const m = c.inner.rawAlloc(n, a, ra) orelse return null;
        c.bytes += n;
        c.count += 1;
        c.large += @intFromBool(n >= 32 * 1024);
        return m;
    }
    fn resize(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const c: *Live = @ptrCast(@alignCast(p));
        if (!c.inner.rawResize(m, a, n, ra)) return false;
        c.bytes = c.bytes - m.len + n;
        return true;
    }
    fn remap(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const c: *Live = @ptrCast(@alignCast(p));
        const q = c.inner.rawRemap(m, a, n, ra) orelse return null;
        c.bytes = c.bytes - m.len + n;
        return q;
    }
    fn free(p: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Live = @ptrCast(@alignCast(p));
        c.bytes -= m.len;
        c.inner.rawFree(m, a, ra);
    }
};

/// Heap of a connection with nothing to do, and with one request whose stream
/// the client has not ended (the session: head read and freed).
fn memory(x: *Ctx, layer: Layer, dyn: bool) ![2]usize {
    var live: Live = .{ .inner = x.gpa };
    const usual = x.conn_gpa;
    x.conn_gpa = live.allocator();
    defer x.conn_gpa = usual;
    x.op = .{ .layer = layer, .kind = .get100, .dyn = dyn };
    x.drop();
    try x.make();
    const idle = live.bytes;
    // A request the client is still sending: all its octets, no FIN.
    const slot = x.wire.open(x.requestOctets());
    slot.answered = true;
    slot.unfinished = true;
    var open_bytes: usize = 0;
    switch (layer) {
        .session => {
            while (x.wire.event()) |e| x.session.handle(&x.wire, e, x.now);
            while (x.session.next(&x.wire, x.now)) |ev| switch (ev) {
                .head => |v| {
                    var fields = v.fields;
                    fields.deinit(x.conn_gpa);
                },
                else => {},
            };
        },
        .server => {
            while (x.server.drive(&x.wire, x.now) == .again) {}
        },
        .wire => unreachable,
    }
    open_bytes = live.bytes;
    // The handler, queued or not, has to run before the connection may go.
    if (layer == .server) {
        x.server.abandon();
        _ = x.tasks.work();
    }
    x.drop();
    return .{ idle, open_bytes };
}

/// Allocations one op of a standing connection makes, and how many of them
/// are of 32 KiB or more (`smp_allocator` maps and unmaps those each time).
fn allocations(x: *Ctx, layer: Layer, kind: Kind, dyn: bool) ![2]f64 {
    var live: Live = .{ .inner = x.gpa };
    const usual = x.conn_gpa;
    x.conn_gpa = live.allocator();
    defer x.conn_gpa = usual;
    x.drop();
    x.op = .{ .layer = layer, .kind = kind, .dyn = dyn };
    for (0..200) |_| _ = try x.run();
    live.count = 0;
    live.large = 0;
    for (0..1000) |_| _ = try x.run();
    x.drop();
    return .{ @as(f64, @floatFromInt(live.count)) / 1000, @as(f64, @floatFromInt(live.large)) / 1000 };
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    const nghttp3 = init.environ_map.get("NGHTTP3_DIR") orelse {
        std.debug.print("{s}: run modules/http3/tools/peers.sh and set NGHTTP3_DIR\n", .{bench_name});
        return 2;
    };
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    const gpa = std.heap.smp_allocator;
    var ctx: Ctx = .{
        .gpa = gpa,
        .conn_gpa = gpa,
        .clients = .{ try prepare(arena, false), try prepare(arena, true) },
        .wire = .{ .uni_out = try arena.alloc(u8, out_cap) },
    };
    for (&ctx.wire.bidi) |*s| s.out = try arena.alloc(u8, out_cap);

    var bin: std.ArrayList(u8) = .empty;
    for (ctx.clients) |c| for ([_][]const u8{ c.ctrl, c.enc, c.dec, c.get, c.post }) |b| {
        var word: [4]u8 = undefined;
        std.mem.writeInt(u32, &word, @intCast(b.len), .little);
        try bin.appendSlice(arena, &word);
        try bin.appendSlice(arena, b);
    };
    try dir.writeFile(io, .{ .sub_path = "wire.bin", .data = bin.items });

    var libs: std.ArrayList([]const u8) = .empty;
    for ([_][]const u8{ "balloc", "buf", "callbacks", "conn", "conv", "debug", "err", "frame", "gaptr", "http", "idtr", "ksl", "map", "mem", "objalloc", "opl", "pq", "qpack", "qpack_huffman", "qpack_huffman_data", "range", "ratelim", "rcbuf", "ringbuf", "settings", "stream", "str", "tnode", "unreachable", "vec", "version" }) |name|
        try libs.append(arena, try arena.print("{s}/lib/nghttp3_{s}.c", .{ nghttp3, name }));
    try libs.appendSlice(arena, &.{
        try arena.print("{s}/lib/sfparse/sfparse.c", .{nghttp3}),
        try arena.print("-I{s}/lib", .{nghttp3}),
        try arena.print("-I{s}/lib/includes", .{nghttp3}),
        "-DNDEBUG",
        "-DNGHTTP3_STATICLIB",
        "-DHAVE_ARPA_INET_H",
        "-DHAVE_ENDIAN_H",
        "-DHAVE_BE64TOH",
    });
    const src = "modules/http3/tools/c_bench/foreign_bench.c";
    const c_exe = try bench.buildForeign(arena, io, bench_name, &.{ "zig", "cc" }, abs, src, libs.items);
    try bench.foreignOnce(arena, io, bench_name, c_exe, abs, "interop");

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;

    for ([_]bool{ false, true }) |dyn| {
        const x = ctx.clients[@intFromBool(dyn)];
        try w.print("client octets {s}: GET {d}, POST {d}, control {d}, encoder {d}\n", .{ if (dyn) "dyn" else "st", x.get.len, x.post.len, x.ctrl.len, x.enc.len });
    }
    const sizes = try dir.readFileAlloc(io, "ref_sizes.txt", arena, .limited(1 << 12));
    var lines = std.mem.tokenizeScalar(u8, sizes, '\n');
    while (lines.next()) |line| {
        var parts = std.mem.tokenizeScalar(u8, line, ' ');
        const name = parts.next() orelse return error.BadForeignOutput;
        const theirs = try std.fmt.parseInt(usize, parts.next() orelse return error.BadForeignOutput, 10);
        const count = try std.fmt.parseInt(usize, parts.next() orelse return error.BadForeignOutput, 10);
        const cut = std.mem.findScalarLast(u8, name, '_') orelse return error.BadForeignOutput;
        const kind = std.meta.stringToEnum(Kind, name[0..cut]) orelse return error.BadForeignOutput;
        var sent: [2]usize = undefined;
        for ([_]Layer{ .session, .server }, &sent) |layer, *out| {
            ctx.op = .{ .layer = layer, .kind = kind, .dyn = std.mem.eql(u8, name[cut + 1 ..], "dyn") };
            for (0..200) |_| _ = try ctx.run();
            ctx.wire.sent = 0;
            if (try ctx.run() != count) return error.CountMismatch;
            out.* = ctx.wire.sent;
            ctx.drop();
        }
        try w.print("octets sent {s}: session {d}, server {d}, nghttp3 {d}\n", .{ name, sent[0], sent[1], theirs });
    }
    const ref_memory = try dir.readFileAlloc(io, "ref_memory.txt", arena, .limited(1 << 10));
    try w.print("memory, octets of heap, idle / one open request (nghttp3: all of it on the heap):\n", .{});
    var mem_lines = std.mem.tokenizeScalar(u8, ref_memory, '\n');
    for ([_]bool{ false, true }) |dyn| {
        const s = try memory(&ctx, .session, dyn);
        const v = try memory(&ctx, .server, dyn);
        try w.print("  {s}: session {d} + {d} / {d} + {d}; server {d} + {d} / {d} + {d}; nghttp3 (idle open) {s}\n", .{
            if (dyn) "dyn" else "st",
            @sizeOf(Session),
            s[0],
            @sizeOf(Session),
            s[1],
            @sizeOf(Server),
            v[0],
            @sizeOf(Server),
            v[1],
            std.mem.trimStart(u8, mem_lines.next() orelse return error.BadForeignOutput, "stdyn "),
        });
    }
    try w.print("allocations per op, ours (of them 32 KiB or more):\n", .{});
    for ([_]Kind{ .get100, .get64k, .post1k, .conc8 }) |kind| {
        const a = try allocations(&ctx, .session, kind, false);
        const b = try allocations(&ctx, .session, kind, true);
        const c = try allocations(&ctx, .server, kind, false);
        const d = try allocations(&ctx, .server, kind, true);
        try w.print("  {t}: session st {d:.1} ({d:.1}), dyn {d:.1} ({d:.1}); server st {d:.1} ({d:.1}), dyn {d:.1} ({d:.1})\n", .{ kind, a[0], a[1], b[0], b[1], c[0], c[1], d[0], d[1] });
    }
    try w.flush();

    var ws: std.ArrayList(Work) = .empty;
    for ([_]Layer{ .session, .server, .wire }) |layer| {
        for ([_]bool{ false, true }) |dyn| {
            for (std.enums.values(Kind)) |kind| {
                if (layer == .wire and (dyn or kind == .start)) continue;
                const ref = try arena.print("{t}_{s}", .{ kind, if (dyn) "dyn" else "st" });
                const name = try arena.print("{t}:{s}", .{ layer, ref });
                try ws.append(arena, .{ .name = name, .op = .{ .layer = layer, .kind = kind, .dyn = dyn }, .ref = ref, .info = layer != .session });
            }
        }
    }
    const summary = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{c_exe}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, ws.items, w);
    ctx.drop();
    try w.print("reference: {s}\nsession/nghttp3: worst {d:.3}, best {d:.3}\n", .{ std.mem.trimEnd(u8, summary.banner, "\n"), summary.worst_ref, summary.best_ref });
    try w.flush();
    return 0;
}
