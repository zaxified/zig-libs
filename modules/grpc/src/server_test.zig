// SPDX-License-Identifier: MIT

//! Offline tests for the gRPC server, driven at the **HTTP/2 frame level**.
//!
//! The client's self-tests could only ever check "our framer and our deframer
//! agree", which is invisible to any mutation that stays consistent between
//! the two. The server has a stronger offline oracle available, and this file
//! uses it: an `h2.Connection` in client role sits on the other end of
//! `h2_server.serve`, so every assertion here is about *frames actually
//! produced* — how many HEADERS blocks, which one carried END_STREAM, whether
//! a DATA frame exists at all.
//!
//! That is what makes the Trailers-Only tests real. "Is `grpc-status` in the
//! headers or the trailers?" is not a question about field values — both
//! spellings use the same field name — it is a question about how many field
//! blocks the response has and where END_STREAM sits. Only a frame-level peer
//! can see it, and every mutation of the two response paths dies here.

const std = @import("std");
const http = @import("http");
const pb = @import("protobuf");

const server = @import("server.zig");
const frame = @import("frame.zig");
const compress = @import("compress.zig");
const status_mod = @import("status.zig");

const h2 = http.h2;
const hpack = http.hpack;
const testing = std.testing;
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

// ── the schema under test ───────────────────────────────────────────────────

const EchoRequest = struct {
    text: []const u8 = "",
    count: i32 = 0,
    blob: []const u8 = "",
    pub const pb_fields = .{
        .text = pb.Field{ .number = 1, .kind = .string },
        .count = pb.Field{ .number = 2, .kind = .int32 },
        .blob = pb.Field{ .number = 3, .kind = .bytes },
    };
};

const EchoReply = struct {
    text: []const u8 = "",
    index: i32 = 0,
    blob: []const u8 = "",
    pub const pb_fields = .{
        .text = pb.Field{ .number = 1, .kind = .string },
        .index = pb.Field{ .number = 2, .kind = .int32 },
        .blob = pb.Field{ .number = 3, .kind = .bytes },
    };
};

const M = server.Methods(EchoRequest, EchoReply);

// ── the service under test ──────────────────────────────────────────────────

fn unaryImpl(c: *server.Call, req: EchoRequest) anyerror!EchoReply {
    return .{
        .text = try c.arena.print("echo:{s}", .{req.text}),
        .index = req.count,
        .blob = req.blob,
    };
}

fn serverStreamImpl(s: *M.Stream, req: EchoRequest) anyerror!void {
    var i: i32 = 0;
    while (i < req.count) : (i += 1) {
        try s.send(.{
            .text = try s.call.arena.print("{s}-{d}", .{ req.text, i }),
            .index = i,
        });
    }
}

fn clientStreamImpl(s: *M.Stream) anyerror!EchoReply {
    var parts: std.ArrayList([]const u8) = .empty;
    var n: i32 = 0;
    while (try s.receive()) |*r| {
        defer @constCast(r).deinit();
        try parts.append(s.call.arena, try s.call.arena.dupe(u8, r.value.text));
        n += 1;
    }
    return .{
        .text = try std.mem.join(s.call.arena, "|", parts.items),
        .index = n,
    };
}

fn bidiImpl(s: *M.Stream) anyerror!void {
    var i: i32 = 0;
    while (try s.receive()) |*r| {
        defer @constCast(r).deinit();
        try s.send(.{
            .text = try s.call.arena.print("re:{s}", .{r.value.text}),
            .index = i,
        });
        i += 1;
    }
}

/// Fails before anything has gone out → a Trailers-Only response.
fn failImpl(c: *server.Call, req: EchoRequest) anyerror!EchoReply {
    return c.fail(@fromBackingInt(@intCast(@as(u32, @intCast(req.count)))), req.text);
}

/// Sends `count` messages and THEN fails → the status lands in a real
/// trailer section, which is the other half of the contract.
fn streamFailImpl(s: *M.Stream, req: EchoRequest) anyerror!void {
    var i: i32 = 0;
    while (i < req.count) : (i += 1) {
        try s.send(.{ .text = "partial", .index = i });
    }
    return s.call.failFmt(.data_loss, "gave up after {d}", .{req.count});
}

/// A *successful* call that produces no message at all. The reference
/// implementation answers Trailers-Only here too — "nothing has been sent
/// yet" is the whole rule, and it does not care whether the status is OK.
fn emptyImpl(s: *M.Stream, req: EchoRequest) anyerror!void {
    _ = s;
    _ = req;
}

fn earlyHeadImpl(c: *server.Call, _: EchoRequest) anyerror!EchoReply {
    try c.sendInitialMetadata();
    return .{ .text = "later" };
}

fn metaImpl(c: *server.Call, req: EchoRequest) anyerror!EchoReply {
    _ = req;
    const probe = c.metadataValue("x-probe") orelse "-";
    const bin_copy: []const u8 = if (try c.metadataValueDecoded("x-probe-bin")) |d| blk: {
        defer d.deinit(c.gpa);
        break :blk try c.arena.dupe(u8, d.bytes);
    } else "";

    try c.addInitialMetadata(.{ .name = "x-echo", .value = probe });
    try c.addInitialMetadata(.{ .name = "x-echo-bin", .value = bin_copy });
    try c.declareTrailingMetadata(&.{ "x-tail", "x-tail-bin" });
    try c.setTrailingMetadata(.{ .name = "x-tail", .value = probe });
    try c.setTrailingMetadata(.{ .name = "x-tail-bin", .value = bin_copy });
    return .{ .text = probe, .index = @intCast(bin_copy.len), .blob = bin_copy };
}

/// Drives one of the three handler-facing metadata gates with a
/// caller-forged reserved name (`grpc-status`), selected by `req.count`:
/// 1 = `addInitialMetadata`, 2 = `declareTrailingMetadata`,
/// 3 = `setTrailingMetadata`. Each must refuse with `error.ReservedMetadata`
/// — a handler cannot forge the framing fields through any of the three
/// entry points, not just through the pure `isReserved` helper.
fn reservedMetaImpl(c: *server.Call, req: EchoRequest) anyerror!EchoReply {
    switch (req.count) {
        1 => try c.addInitialMetadata(.{ .name = "grpc-status", .value = "0" }),
        2 => try c.declareTrailingMetadata(&.{"grpc-status"}),
        3 => {
            try c.declareTrailingMetadata(&.{"x-tail"});
            try c.setTrailingMetadata(.{ .name = "grpc-status", .value = "0" });
        },
        else => {},
    }
    return .{ .text = "unreachable" };
}

/// Reports the deadline the client asked for, in milliseconds remaining
/// (−1 when there is none). The clock is injected, so this is exact.
fn deadlineImpl(c: *server.Call, req: EchoRequest) anyerror!EchoReply {
    _ = req;
    const left = c.remaining();
    return .{
        .text = "deadline",
        .index = if (left) |ns| @intCast(ns / std.time.ns_per_ms) else -1,
    };
}

fn bigImpl(c: *server.Call, req: EchoRequest) anyerror!EchoReply {
    const n: usize = @intCast(@max(0, req.count));
    const blob = try c.arena.alloc(u8, n);
    @memset(blob, 0x5a);
    return .{ .text = "big", .index = req.count, .blob = blob };
}

/// Declares a normal trailing-metadata name and then sets a value sized by
/// `req.count`. Large enough and it will not fit the response writer's 4 KiB
/// header/trailer copy store, so `finish`'s `setTrailer` fails on it — the
/// silent-drop site this fixture exists to reach. The handler itself succeeds,
/// which is the point: without an escalation the client sees `grpc-status: 0`
/// on a response whose promised metadata was thrown away.
fn fatMetaImpl(c: *server.Call, req: EchoRequest) anyerror!EchoReply {
    const n: usize = @intCast(@max(0, req.count));
    const big = try c.arena.alloc(u8, n);
    @memset(big, 'x');
    try c.declareTrailingMetadata(&.{"x-tail"});
    try c.setTrailingMetadata(.{ .name = "x-tail", .value = big });
    return .{ .text = "fat" };
}

/// The untyped escape hatch: bytes in, bytes out, no protobuf.
fn rawImpl(c: *server.Call) anyerror!void {
    while (try c.receive()) |msg| {
        const copy = try c.arena.dupe(u8, msg);
        try c.send(copy);
    }
}

const echo_service: server.Service = .{
    .name = "echo.Echo",
    .methods = &.{
        M.unary("Unary", unaryImpl),
        M.serverStreaming("ServerStream", serverStreamImpl),
        M.clientStreaming("ClientStream", clientStreamImpl),
        M.bidiStreaming("Bidi", bidiImpl),
        M.unary("Fail", failImpl),
        M.serverStreaming("StreamFail", streamFailImpl),
        M.serverStreaming("Empty", emptyImpl),
        M.unary("Meta", metaImpl),
        M.unary("EarlyHead", earlyHeadImpl),
        M.unary("ReservedMeta", reservedMetaImpl),
        M.unary("Deadline", deadlineImpl),
        M.unary("Big", bigImpl),
        M.unary("FatMeta", fatMetaImpl),
        server.Method.raw("Raw", rawImpl),
    },
};

const other_service: server.Service = .{ .name = "other.Svc", .methods = &.{} };

// ── a frozen clock, so deadline tests are exact rather than flaky ───────────

const FakeClock = struct {
    ns: u64 = 1_000_000_000,
    /// Advance by this much on every reading. Zero = a frozen clock, so a
    /// "how much time is left?" assertion is exact rather than approximate;
    /// non-zero makes time pass *between* the engine's own two readings,
    /// which is the only way to expire a deadline the server itself computed
    /// (`now + grpc-timeout`) without sleeping.
    step: u64 = 0,
    fn nowFn(ctx: ?*anyopaque) u64 {
        const f: *FakeClock = @ptrCast(@alignCast(ctx.?));
        const v = f.ns;
        f.ns += f.step;
        return v;
    }
    fn clock(f: *FakeClock) server.Clock {
        return .{ .ctx = f, .nowFn = nowFn };
    }
};

// ── the frame-level peer ────────────────────────────────────────────────────

/// One response stream as the peer saw it — **frame counts and END_STREAM
/// placement**, not just field values. This is the part that can tell
/// Trailers-Only from a trailer section.
const Collected = struct {
    status: u16 = 0,
    headers: ?hpack.HeaderList = null,
    /// A SECOND HEADERS frame on the stream = the trailer section (§8.1).
    trailers: ?hpack.HeaderList = null,
    body: std.ArrayList(u8) = .empty,
    data_frames: u32 = 0,
    headers_end_stream: bool = false,
    data_end_stream: bool = false,
    trailers_end_stream: bool = false,
    end: bool = false,
    rst: ?h2.ErrorCode = null,

    fn header(c: *const Collected, name: []const u8) ?[]const u8 {
        const hl = c.headers orelse return null;
        for (hl.fields) |f| {
            if (std.mem.eql(u8, f.name, name)) return f.value;
        }
        return null;
    }

    fn trailer(c: *const Collected, name: []const u8) ?[]const u8 {
        const hl = c.trailers orelse return null;
        for (hl.fields) |f| {
            if (std.mem.eql(u8, f.name, name)) return f.value;
        }
        return null;
    }

    /// Whether the response is **Trailers-Only**: one field block carrying
    /// END_STREAM, no DATA frame, no second field block. Every clause is
    /// load-bearing — a response with the right fields in the wrong number
    /// of frames is a different response.
    fn isTrailersOnly(c: *const Collected) bool {
        return c.headers_end_stream and c.data_frames == 0 and c.trailers == null;
    }

    /// The length-prefixed messages in the body.
    fn messages(c: *const Collected, gpa: Allocator, out: *std.ArrayList([]const u8)) !void {
        var d: frame.Deframer = .{ .max_recv_message_size = 8 * 1024 * 1024 };
        defer d.deinit(gpa);
        try d.push(gpa, c.body.items);
        while (try d.next()) |m| try out.append(gpa, try gpa.dupe(u8, m));
        try d.endOfStream();
    }

    fn deinit(c: *Collected, gpa: Allocator) void {
        if (c.headers) |*hl| hl.deinit(gpa);
        if (c.trailers) |*hl| hl.deinit(gpa);
        c.body.deinit(gpa);
    }
};

const TestPeer = struct {
    gpa: Allocator,
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,
    resps: std.AutoArrayHashMapUnmanaged(u31, Collected) = .empty,
    goaway: ?h2.ErrorCode = null,

    fn init(gpa: Allocator) TestPeer {
        return .{ .gpa = gpa, .conn = .init(gpa, .client, .{ .settings = .{} }) };
    }

    fn deinit(p: *TestPeer) void {
        for (p.resps.values()) |*c| c.deinit(p.gpa);
        p.resps.deinit(p.gpa);
        p.events.deinit(p.gpa);
        p.wire.deinit(p.gpa);
        p.conn.deinit();
    }

    fn feed(p: *TestPeer, bytes: []const u8) !void {
        try p.conn.recv(bytes, &p.wire, &p.events);
        for (p.events.items) |*ev| switch (ev.*) {
            .headers => |*hd| {
                const g = try p.resps.getOrPut(p.gpa, hd.stream_id);
                if (!g.found_existing) g.value_ptr.* = .{};
                if (g.value_ptr.headers == null) {
                    g.value_ptr.headers = hd.headers;
                    g.value_ptr.headers_end_stream = hd.end_stream;
                    if (g.value_ptr.header(":status")) |v|
                        g.value_ptr.status = std.fmt.parseInt(u16, v, 10) catch 0;
                } else if (g.value_ptr.trailers == null) {
                    g.value_ptr.trailers = hd.headers;
                    g.value_ptr.trailers_end_stream = hd.end_stream;
                } else hd.headers.deinit(p.gpa);
                if (hd.end_stream) g.value_ptr.end = true;
            },
            .data => |d| {
                const g = try p.resps.getOrPut(p.gpa, d.stream_id);
                if (!g.found_existing) g.value_ptr.* = .{};
                try g.value_ptr.body.appendSlice(p.gpa, d.data);
                g.value_ptr.data_frames += 1;
                if (d.end_stream) {
                    g.value_ptr.data_end_stream = true;
                    g.value_ptr.end = true;
                }
            },
            .stream_reset => |r| {
                const g = try p.resps.getOrPut(p.gpa, r.stream_id);
                if (!g.found_existing) g.value_ptr.* = .{};
                g.value_ptr.rst = r.code;
                g.value_ptr.end = true;
            },
            .goaway => |g| p.goaway = g.code,
            else => {},
        };
        p.events.clearRetainingCapacity();
    }

    fn resp(p: *TestPeer, sid: u31) *Collected {
        return p.resps.getPtr(sid).?;
    }
};

fn grpcFields(path: []const u8) [6]hpack.Field {
    return .{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "te", .value = "trailers" },
        .{ .name = "content-type", .value = "application/grpc+proto" },
    };
}

var out_buf: [512 * 1024]u8 = undefined;

/// Run the gRPC router offline over the bytes the peer has staged.
fn runOffline(peer: *TestPeer, router: *server.Router) !void {
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer = .fixed(&out_buf);
    http.h2_server.serve(testing.allocator, router.h2ServerOptions(.{
        .handler = server.handleHttp,
    }), &in, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
}

/// Stage a whole request (head + one framed message + END_STREAM).
fn startCall(peer: *TestPeer, path: []const u8, msgs: []const []const u8) !u31 {
    const fields = grpcFields(path);
    const sid = try peer.conn.startStream(&peer.wire, &fields, msgs.len == 0);
    for (msgs, 0..) |m, i| {
        const framed = try frame.encodeAlloc(testing.allocator, m);
        defer testing.allocator.free(framed);
        try peer.conn.sendData(&peer.wire, sid, framed, i + 1 == msgs.len);
    }
    return sid;
}

fn encodeReq(gpa: Allocator, req: EchoRequest) ![]u8 {
    return pb.encodeAlloc(gpa, req, .{});
}

fn defaultRouter() server.Router {
    return .{ .gpa = testing.allocator, .services = &.{ echo_service, other_service } };
}

test "finish: trailing metadata that cannot be written turns the RPC INTERNAL, never a silent OK" {
    const gpa = testing.allocator;

    // Control arm first: a small trailing-metadata value fits, so the RPC is
    // OK and the metadata actually arrives. Without this the assertion below
    // could be satisfied by the fixture simply never working.
    {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        try peer.conn.sendPreface(&peer.wire);
        const req = try encodeReq(gpa, .{ .count = 8 });
        defer gpa.free(req);
        const sid = try startCall(&peer, "/echo.Echo/FatMeta", &.{req});
        try runOffline(&peer, &router);
        const r = peer.resp(sid);
        try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
        try testing.expectEqualStrings(strRepeat("x", 8), r.trailer("x-tail").?);
    }

    // The arm that matters: the value cannot fit the copy store, so
    // `setTrailer` fails and the metadata is gone. It used to be swallowed by
    // a bare `catch {}` and the client was told `grpc-status: 0` — a
    // successful RPC that quietly lost what it promised to send. `commitHead`
    // already treats the SAME failure on `initial_md` as `error.BadMetadata`;
    // this makes `finish` agree, through the only channel it has left.
    {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        try peer.conn.sendPreface(&peer.wire);
        const req = try encodeReq(gpa, .{ .count = 4000 });
        defer gpa.free(req);
        const sid = try startCall(&peer, "/echo.Echo/FatMeta", &.{req});
        try runOffline(&peer, &router);
        const r = peer.resp(sid);
        try testing.expectEqualStrings("13", r.trailer("grpc-status").?); // INTERNAL
        try testing.expectEqual(@as(?[]const u8, null), r.trailer("x-tail"));
    }
}

// ── the happy path, and where the status lives on it ────────────────────────

/// How many times the server writes to its transport for `calls` calls that
/// arrive together.
fn writesFor(path: []const u8, calls: usize) !usize {
    const Counting = struct {
        n: usize = 0,
        writer: Writer,

        fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const c: *@This() = @alignCast(@fieldParentPtr("writer", w));
            c.n += 1;
            w.end = 0;
            return Writer.countSplat(data, splat);
        }
    };
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .text = "hi", .count = 1 });
    defer gpa.free(req);
    for (0..calls) |_| _ = try startCall(&peer, path, &.{req});
    var in: Reader = .fixed(peer.wire.items);
    var buf: [16 * 1024]u8 = undefined;
    var out: Counting = .{ .writer = .{ .vtable = &.{ .drain = Counting.drain }, .buffer = &buf } };
    http.h2_server.serve(gpa, router.h2ServerOptions(.{ .handler = server.handleHttp }), &in, &out.writer);
    return out.n;
}

test "server: the only reply of a call leaves in one write with its status" {
    const before = try writesFor("/echo.Echo/Unary", 1);
    // Without a dispatcher calls answered in a row share even that write.
    try testing.expectEqual(before, try writesFor("/echo.Echo/Unary", 3));
    try testing.expectEqual(before, try writesFor("/echo.Echo/ClientStream", 3));
    // Initial metadata sent by hand is out before the reply is made.
    try testing.expectEqual(before + 1, try writesFor("/echo.Echo/EarlyHead", 1));
    // A reply of a stream is out before the next one is made.
    try testing.expectEqual(before + 1, try writesFor("/echo.Echo/ServerStream", 1));
}

test "server: a unary call answers HEADERS, DATA, then a TRAILER section" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .text = "hi", .count = 7, .blob = "\x00\xff" });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/Unary", &.{req});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("application/grpc+proto", r.header("content-type").?);

    // ── the framing, which is the actual claim ──
    // Three things must all hold, and each one dies to a different mutation:
    try testing.expect(!r.headers_end_stream); // the head is not the end…
    try testing.expect(r.data_frames > 0); // …a body followed…
    try testing.expect(!r.data_end_stream); // …END_STREAM did NOT ride it…
    try testing.expect(r.trailers_end_stream); // …it rode the trailer section.
    try testing.expect(!r.isTrailersOnly());

    // `grpc-status` is a TRAILER here, and must not also be a header —
    // putting it in the head is the mutation this pair exists for.
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    try testing.expectEqual(@as(?[]const u8, null), r.header("grpc-status"));

    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    var decoded = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer decoded.deinit();
    try testing.expectEqualStrings("echo:hi", decoded.value.text);
    try testing.expectEqual(@as(i32, 7), decoded.value.index);
    try testing.expectEqualSlices(u8, "\x00\xff", decoded.value.blob);
}

test "server: the length prefix is big-endian on the wire, byte for byte" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    // The untyped method echoes bytes, so the response body is exactly a
    // 5-byte prefix plus the payload and can be asserted literally. A
    // little-endian length is consistent between our framer and our
    // deframer and therefore invisible to a round trip — but not to this.
    const sid = try startCall(&peer, "/echo.Echo/Raw", &.{"ABC"});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x00, 0x00, 0x00, 0x03, 'A', 'B', 'C' },
        r.body.items,
    );
}

test "server: server-streaming sends N messages, then one trailer section" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .text = "tick", .count = 5 });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/ServerStream", &.{req});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expect(!r.isTrailersOnly());
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    // Each reply was pushed out on its own: a server-streaming response
    // that arrives as one frame at the end is not a stream.
    try testing.expect(r.data_frames >= 5);

    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 5), msgs.items.len);
    for (msgs.items, 0..) |m, i| {
        var d = try pb.decode(EchoReply, gpa, m, .{});
        defer d.deinit();
        var name: [16]u8 = undefined;
        try testing.expectEqualStrings(
            try std.mem.print(&name, "tick-{d}", .{i}),
            d.value.text,
        );
    }
}

test "server: client-streaming folds every request message into one reply" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const a = try encodeReq(gpa, .{ .text = "a" });
    defer gpa.free(a);
    const b = try encodeReq(gpa, .{ .text = "bb" });
    defer gpa.free(b);
    const c = try encodeReq(gpa, .{ .text = "ccc" });
    defer gpa.free(c);
    const sid = try startCall(&peer, "/echo.Echo/ClientStream", &.{ a, b, c });
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    var d = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer d.deinit();
    try testing.expectEqualStrings("a|bb|ccc", d.value.text);
    try testing.expectEqual(@as(i32, 3), d.value.index);
}

test "server: bidirectional answers every request message" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const one = try encodeReq(gpa, .{ .text = "one" });
    defer gpa.free(one);
    const two = try encodeReq(gpa, .{ .text = "two" });
    defer gpa.free(two);
    const sid = try startCall(&peer, "/echo.Echo/Bidi", &.{ one, two });
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 2), msgs.items.len);
    var d0 = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer d0.deinit();
    try testing.expectEqualStrings("re:one", d0.value.text);
    var d1 = try pb.decode(EchoReply, gpa, msgs.items[1], .{});
    defer d1.deinit();
    try testing.expectEqualStrings("re:two", d1.value.text);
}

// ── Trailers-Only: the subtle one ───────────────────────────────────────────

test "server: an error before any message is a Trailers-Only response" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const detail = "boom\nline two \xe2\x98\x83 100% done";
    const req = try encodeReq(gpa, .{
        .text = detail,
        .count = @backingInt(status_mod.Status.permission_denied),
    });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/Fail", &.{req});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), r.status);

    // ── the whole point ──
    // ONE field block, END_STREAM on it, and nothing else on the stream.
    // Emitting an empty DATA frame, or a second (trailer) field block with
    // the same fields in it, would leave every field value below unchanged
    // and would still be the wrong response.
    try testing.expect(r.isTrailersOnly());
    try testing.expect(r.headers_end_stream);
    try testing.expectEqual(@as(u32, 0), r.data_frames);
    try testing.expect(r.trailers == null);
    try testing.expect(!r.data_end_stream);
    try testing.expectEqual(@as(usize, 0), r.body.items.len);

    // The status is a HEADER here — the same field name, a different place.
    try testing.expectEqualStrings("7", r.header("grpc-status").?);
    try testing.expectEqualStrings("application/grpc+proto", r.header("content-type").?);
    // …and it must not ALSO be advertised as a trailer: `Trailer:` in the
    // head is what `declareTrailers` emits, and reaching that call is
    // exactly the mutation that turns this into the wrong shape.
    try testing.expectEqual(@as(?[]const u8, null), r.header("trailer"));

    // The message is percent-encoded per the ABNF: the raw bytes above are
    // not legal in a field value.
    const raw = r.header("grpc-message").?;
    try testing.expect(std.mem.findScalar(u8, raw, '\n') == null);
    var dec: [128]u8 = undefined;
    try testing.expectEqualStrings(detail, status_mod.decodeMessage(raw, &dec));
}

test "server: a SUCCESSFUL call with no message is Trailers-Only too" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    // A server-streaming method that yields nothing. The rule is "nothing
    // has been sent yet", not "the call failed" — a server that reserved
    // Trailers-Only for errors would send an empty DATA frame plus a
    // trailer section here, which no field-value assertion would notice.
    const req = try encodeReq(gpa, .{ .count = 0 });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/Empty", &.{req});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expect(r.isTrailersOnly());
    try testing.expectEqualStrings("0", r.header("grpc-status").?);
    try testing.expectEqual(@as(?[]const u8, null), r.header("grpc-message"));
}

test "server: messages then an error puts the status in a real trailer section" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .count = 3 });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/StreamFail", &.{req});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    // Not Trailers-Only: three messages already went out, so the status has
    // nowhere to live but the trailer section.
    try testing.expect(!r.isTrailersOnly());
    try testing.expect(r.trailers != null);
    try testing.expect(r.trailers_end_stream);
    try testing.expect(!r.data_end_stream);
    try testing.expectEqualStrings("15", r.trailer("grpc-status").?); // DATA_LOSS
    var dec: [64]u8 = undefined;
    try testing.expectEqualStrings(
        "gave up after 3",
        status_mod.decodeMessage(r.trailer("grpc-message").?, &dec),
    );

    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 3), msgs.items.len);
}

// ── request validation ──────────────────────────────────────────────────────

test "server: a non-POST request is 405, not a gRPC status" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const fields = [_]hpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo.Echo/Unary" },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "content-type", .value = "application/grpc" },
    };
    const sid = try peer.conn.startStream(&peer.wire, &fields, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 405), r.status);
    try testing.expectEqualStrings("POST", r.header("allow").?);
    // A gRPC error is HTTP 200; answering one here would let a non-gRPC
    // HTTP/2 client read the failure as a success.
    try testing.expectEqual(@as(?[]const u8, null), r.header("grpc-status"));
}

test "server: a non-gRPC content-type is 415" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const fields = [_]hpack.Field{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo.Echo/Unary" },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "content-type", .value = "application/json" },
    };
    // With a body or without one, and with one whose end never comes: nobody
    // collects it, since there is no `max_body_bytes` to bound that.
    const sids = [_]u31{
        try peer.conn.startStream(&peer.wire, &fields, true),
        try peer.conn.startStream(&peer.wire, &fields, false),
    };
    try peer.conn.sendData(&peer.wire, sids[1], "{}", false);
    try runOffline(&peer, &router);

    for (sids) |sid| {
        const r = peer.resp(sid);
        try testing.expectEqual(@as(u16, 415), r.status);
        try testing.expectEqual(@as(?[]const u8, null), r.header("grpc-status"));
    }
}

test "server: an unknown service or method is UNIMPLEMENTED, Trailers-Only" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const no_svc = try startCall(&peer, "/nope.Nope/Unary", &.{""});
    const no_mth = try startCall(&peer, "/echo.Echo/Missing", &.{""});
    const malformed = try startCall(&peer, "/justonesegment", &.{""});
    const empty_method = try startCall(&peer, "/echo.Echo/", &.{""});
    try runOffline(&peer, &router);

    for ([_]u31{ no_svc, no_mth, malformed, empty_method }) |sid| {
        const r = peer.resp(sid);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expect(r.isTrailersOnly());
        try testing.expectEqualStrings("12", r.header("grpc-status").?);
    }
    // The messages distinguish the three reasons.
    var dec: [128]u8 = undefined;
    try testing.expectEqualStrings(
        "unknown service nope.Nope",
        status_mod.decodeMessage(peer.resp(no_svc).header("grpc-message").?, &dec),
    );
    try testing.expectEqualStrings(
        "unknown method Missing for service echo.Echo",
        status_mod.decodeMessage(peer.resp(no_mth).header("grpc-message").?, &dec),
    );
}

test "server: with two services of one name the first answers, the later one is never reached" {
    // `Router.services` names are meant to be unique (grpc-go refuses a second registration; the
    // router here is a slice the caller writes, so there is no registration to refuse). The rule
    // is the documented first-wins: a method only the later duplicate has is UNIMPLEMENTED.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    const later: server.Service = .{ .name = "echo.Echo", .methods = &.{M.unary("OnlyLater", unaryImpl)} };
    var router: server.Router = .{ .gpa = testing.allocator, .services = &.{ echo_service, later } };

    try peer.conn.sendPreface(&peer.wire);
    const first = try startCall(&peer, "/echo.Echo/Unary", &.{""});
    const shadowed = try startCall(&peer, "/echo.Echo/OnlyLater", &.{""});
    try runOffline(&peer, &router);

    try testing.expectEqualStrings("0", peer.resp(first).trailer("grpc-status").?);
    const r = peer.resp(shadowed);
    try testing.expect(r.isTrailersOnly());
    try testing.expectEqualStrings("12", r.header("grpc-status").?); // UNIMPLEMENTED
}

test "server: a request compressed with an encoding that is not enabled is UNIMPLEMENTED + accept-encoding" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const fields = [_]hpack.Field{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo.Echo/Unary" },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "grpc-encoding", .value = "snappy" },
    };
    const sid = try peer.conn.startStream(&peer.wire, &fields, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expect(r.isTrailersOnly());
    try testing.expectEqualStrings("12", r.header("grpc-status").?);
    // The compression spec: the answer has to say what WOULD work.
    try testing.expectEqualStrings("gzip,deflate,identity", r.header("grpc-accept-encoding").?);
}

// ── gRPC-Web ────────────────────────────────────────────────────────────────

/// One request with `content_type` and `body` (already in the wire form of the flavour).
fn webCall(peer: *TestPeer, path: []const u8, content_type: []const u8, body: []const u8) !u31 {
    var fields = grpcFields(path);
    fields[5] = .{ .name = "content-type", .value = content_type };
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    try peer.conn.sendData(&peer.wire, sid, body, true);
    return sid;
}

/// The message frames of a gRPC-Web response body and its trailer frame's text.
fn webSplit(gpa: Allocator, body: []const u8, msgs: *std.ArrayList([]const u8)) ![]const u8 {
    var trailer: []const u8 = "";
    var at: usize = 0;
    while (at < body.len) {
        const h = frame.parseHeader(body[at..][0..frame.header_len]);
        const payload = body[at + frame.header_len ..][0..h.length];
        if (body[at] == 0x80) {
            trailer = try gpa.dupe(u8, payload);
        } else try msgs.append(gpa, try gpa.dupe(u8, payload));
        at += frame.header_len + h.length;
    }
    return trailer;
}

test "gRPC-Web: a binary unary call answers messages and a trailer FRAME, no HTTP trailers" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .text = "web", .count = 4 });
    defer gpa.free(req);
    const framed = try frame.encodeAlloc(gpa, req);
    defer gpa.free(framed);
    const ok = try webCall(&peer, "/echo.Echo/Unary", "application/grpc-web+proto", framed);
    const missing = try webCall(&peer, "/echo.Echo/Nope", "application/grpc-web", "");
    try runOffline(&peer, &router);

    const r = peer.resp(ok);
    try testing.expectEqualStrings("application/grpc-web+proto", r.header("content-type").?);
    try testing.expectEqual(@as(?[]const u8, null), r.trailer("grpc-status"));
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    const trailer = try webSplit(gpa, r.body.items, &msgs);
    defer gpa.free(trailer);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    var decoded = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer decoded.deinit();
    try testing.expectEqualStrings("echo:web", decoded.value.text);
    try testing.expectEqualStrings("grpc-status: 0\r\n", trailer);

    // An error with no message sent: still HTTP 200, the status only in the body.
    const rm = peer.resp(missing);
    try testing.expectEqual(@as(u16, 200), rm.status);
    try testing.expectEqual(@as(?[]const u8, null), rm.header("grpc-status"));
    var none: std.ArrayList([]const u8) = .empty;
    defer none.deinit(gpa);
    const t2 = try webSplit(gpa, rm.body.items, &none);
    defer gpa.free(t2);
    try testing.expect(std.mem.startsWith(u8, t2, "grpc-status: 12\r\ngrpc-message: unknown method Nope for service echo.Echo\r\n"));
}

test "gRPC-Web: grpc-web-text is base64 both ways, and bad base64 is refused" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .text = "txt", .count = 9 });
    defer gpa.free(req);
    const framed = try frame.encodeAlloc(gpa, req);
    defer gpa.free(framed);
    const b64 = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(framed.len));
    defer gpa.free(b64);
    _ = std.base64.standard.Encoder.encode(b64, framed);
    const ok = try webCall(&peer, "/echo.Echo/Unary", "application/grpc-web-text", b64);
    const bad = try webCall(&peer, "/echo.Echo/Unary", "application/grpc-web-text+proto", "!!!!");
    try runOffline(&peer, &router);

    const r = peer.resp(ok);
    try testing.expectEqualStrings("application/grpc-web-text", r.header("content-type").?);
    const plain = try gpa.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(r.body.items));
    defer gpa.free(plain);
    try std.base64.standard.Decoder.decode(plain, r.body.items);
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    const trailer = try webSplit(gpa, plain, &msgs);
    defer gpa.free(trailer);
    var decoded = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer decoded.deinit();
    try testing.expectEqualStrings("echo:txt", decoded.value.text);
    try testing.expectEqual(@as(i32, 9), decoded.value.index);
    try testing.expectEqualStrings("grpc-status: 0\r\n", trailer);

    var none: std.ArrayList([]const u8) = .empty;
    defer none.deinit(gpa);
    const rb = peer.resp(bad);
    const plain2 = try gpa.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(rb.body.items));
    defer gpa.free(plain2);
    try std.base64.standard.Decoder.decode(plain2, rb.body.items);
    const t2 = try webSplit(gpa, plain2, &none);
    defer gpa.free(t2);
    try testing.expect(std.mem.startsWith(u8, t2, "grpc-status: 13\r\n")); // INTERNAL
}

// ── status details ──────────────────────────────────────────────────────────

fn detailsImpl(c: *server.Call) anyerror!void {
    try c.setStatusDetails("\x08\x05\x12\x03abc");
    return c.fail(.not_found, "gone");
}

fn detailsAfterSendImpl(c: *server.Call) anyerror!void {
    try c.send("one");
    try c.setStatusDetails("\x08\x05");
    return c.fail(.not_found, "late");
}

const details_service: server.Service = .{
    .name = "det.Svc",
    .methods = &.{ server.Method.raw("Early", detailsImpl), server.Method.raw("Late", detailsAfterSendImpl) },
};

test "server: setStatusDetails sends grpc-status-details-bin, as a header when Trailers-Only and as a trailer after the head" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router: server.Router = .{ .gpa = gpa, .services = &.{details_service} };
    try peer.conn.sendPreface(&peer.wire);
    const early = try startCall(&peer, "/det.Svc/Early", &.{"go"});
    const late = try startCall(&peer, "/det.Svc/Late", &.{"go"});
    try runOffline(&peer, &router);
    const re = peer.resp(early);
    try testing.expect(re.isTrailersOnly());
    // `\x08\x05\x12\x03abc` in unpadded base64.
    try testing.expectEqualStrings("CAUSA2FiYw", re.header("grpc-status-details-bin").?);
    try testing.expectEqualStrings("5", re.header("grpc-status").?);
    const rl = peer.resp(late);
    try testing.expectEqualStrings("5", rl.trailer("grpc-status").?);
    try testing.expectEqualStrings("CAU", rl.trailer("grpc-status-details-bin").?);
}

// ── interceptors ────────────────────────────────────────────────────────────

var ic_log: [16]u8 = undefined;
var ic_len: usize = 0;
var ic_status: status_mod.Status = .ok;
var ic_method_buf: [32]u8 = undefined;
var ic_method: []const u8 = "";
var ic_sent: usize = 0;

fn icNote(ch: u8) void {
    ic_log[ic_len] = ch;
    ic_len += 1;
}

fn icBeforeA(_: ?*anyopaque, _: *server.Call) anyerror!void {
    icNote('a');
}

fn icAuth(_: ?*anyopaque, c: *server.Call) anyerror!void {
    icNote('b');
    const token = c.metadataValue("authorization") orelse return c.fail(.unauthenticated, "no token");
    if (!std.mem.eql(u8, token, "Bearer ok")) return error.PermissionDenied;
}

fn icBeforeC(_: ?*anyopaque, _: *server.Call) anyerror!void {
    icNote('c');
}

fn icAfterA(_: ?*anyopaque, c: *server.Call) void {
    icNote('A');
    ic_status = c.status;
    @memcpy(ic_method_buf[0..c.method.len], c.method);
    ic_method = ic_method_buf[0..c.method.len];
    ic_sent = c.messages_sent;
}

fn icAfterC(_: ?*anyopaque, _: *server.Call) void {
    icNote('C');
}

fn icCall(token: ?[]const u8, path: []const u8) !struct { peer: TestPeer, sid: u31 } {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    errdefer peer.deinit();
    const ics = [_]server.Interceptor{
        .{ .before = icBeforeA, .after = icAfterA },
        .{ .before = icAuth },
        .{ .before = icBeforeC, .after = icAfterC },
    };
    var router: server.Router = .{ .gpa = gpa, .services = &.{echo_service}, .interceptors = &ics };
    try peer.conn.sendPreface(&peer.wire);
    const base = grpcFields(path);
    var fields: [7]hpack.Field = undefined;
    @memcpy(fields[0..6], &base);
    var n: usize = 6;
    if (token) |t| {
        fields[n] = .{ .name = "authorization", .value = t };
        n += 1;
    }
    const sid = try peer.conn.startStream(&peer.wire, fields[0..n], false);
    const req = try encodeReq(gpa, .{ .text = "x" });
    defer gpa.free(req);
    const framed = try frame.encodeAlloc(gpa, req);
    defer gpa.free(framed);
    try peer.conn.sendData(&peer.wire, sid, framed, true);
    ic_len = 0;
    try runOffline(&peer, &router);
    return .{ .peer = peer, .sid = sid };
}

test "interceptors: before runs in order and can reject; after runs in reverse for every call" {
    // Accepted: a b c, handler, then C A.
    {
        var r = try icCall("Bearer ok", "/echo.Echo/Unary");
        defer r.peer.deinit();
        try testing.expectEqualStrings("abcCA", ic_log[0..ic_len]);
        try testing.expectEqualStrings("0", r.peer.resp(r.sid).trailer("grpc-status").?);
        try testing.expectEqual(status_mod.Status.ok, ic_status);
        try testing.expectEqualStrings("Unary", ic_method);
        try testing.expectEqual(@as(usize, 1), ic_sent);
    }
    // No token: the second hook fails the call with its own message; c never
    // runs and neither does the handler; both after hooks still see it.
    {
        var r = try icCall(null, "/echo.Echo/Unary");
        defer r.peer.deinit();
        try testing.expectEqualStrings("abCA", ic_log[0..ic_len]);
        const resp = r.peer.resp(r.sid);
        try testing.expect(resp.isTrailersOnly());
        try testing.expectEqualStrings("16", resp.header("grpc-status").?);
        try testing.expectEqualStrings("no token", resp.header("grpc-message").?);
        try testing.expectEqual(status_mod.Status.unauthenticated, ic_status);
        try testing.expectEqual(@as(usize, 0), ic_sent);
    }
    // A plain StatusError maps to its status.
    {
        var r = try icCall("Bearer wrong", "/echo.Echo/Unary");
        defer r.peer.deinit();
        try testing.expectEqualStrings("7", r.peer.resp(r.sid).header("grpc-status").?);
    }
    // An unknown method never reaches `before`, but is still reported.
    {
        var r = try icCall("Bearer ok", "/echo.Echo/Nope");
        defer r.peer.deinit();
        try testing.expectEqualStrings("CA", ic_log[0..ic_len]);
        try testing.expectEqualStrings("12", r.peer.resp(r.sid).header("grpc-status").?);
    }
}

// ── concurrent handlers ─────────────────────────────────────────────────────

var pool_gate: std.atomic.Value(bool) = .init(false);

fn gateWaitImpl(c: *server.Call) anyerror!void {
    var spins: u32 = 0;
    while (!pool_gate.load(.acquire)) {
        spins += 1;
        if (spins > 20_000_000) return error.TimedOut;
        std.Thread.yield() catch {};
    }
    try c.send("waited");
}

fn gateOpenImpl(c: *server.Call) anyerror!void {
    pool_gate.store(true, .release);
    try c.send("opened");
}

const pool_service: server.Service = .{
    .name = "pool.Svc",
    .methods = &.{ server.Method.raw("Wait", gateWaitImpl), server.Method.raw("Open", gateOpenImpl) },
};

test "server: with Router.pool a handler that waits does not hold up the stream behind it" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var hp = try server.HandlerPool.init(gpa, threaded.io(), .{ .workers = 2 });
    defer hp.deinit();

    pool_gate.store(false, .release);
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router: server.Router = .{ .gpa = gpa, .services = &.{pool_service}, .pool = hp };
    try peer.conn.sendPreface(&peer.wire);
    // `Wait` first: sequentially it would spin until it gives up, and `Open`
    // behind it would never run.
    const waiting = try startCall(&peer, "/pool.Svc/Wait", &.{"go"});
    const opening = try startCall(&peer, "/pool.Svc/Open", &.{"go"});
    try runOffline(&peer, &router);
    try testing.expectEqualStrings("0", peer.resp(opening).trailer("grpc-status").?);
    try testing.expectEqualStrings("0", peer.resp(waiting).trailer("grpc-status").?);
}

test "server: Router.pool is installed unless the caller brought a dispatcher" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var hp = try server.HandlerPool.init(gpa, threaded.io(), .{ .workers = 1, .per_connection = 3 });
    defer hp.deinit();
    var router: server.Router = .{ .gpa = gpa, .services = &.{}, .pool = hp };
    const o = router.h2ServerOptions(.{ .handler = server.handleHttp });
    try testing.expectEqual(@as(u32, 3), o.dispatcher.?.max_concurrent_handlers);
    var plain: server.Router = .{ .gpa = gpa, .services = &.{} };
    try testing.expect(plain.h2ServerOptions(.{ .handler = server.handleHttp }).dispatcher == null);
}

// ── message compression ─────────────────────────────────────────────────────

/// A request with `grpc-encoding: enc` (and `accept` as `grpc-accept-encoding`
/// when given) carrying `payload` as ONE message whose compressed flag is set
/// and whose body is `payload` compressed with `enc`.
fn startCompressedCall(peer: *TestPeer, enc: compress.Encoding, accept: ?[]const u8, payload: []const u8) !u31 {
    const gpa = testing.allocator;
    const base = grpcFields("/echo.Echo/Unary");
    var fields: [8]hpack.Field = undefined;
    @memcpy(fields[0..6], &base);
    var n: usize = 6;
    fields[n] = .{ .name = "grpc-encoding", .value = enc.name() };
    n += 1;
    if (accept) |a| {
        fields[n] = .{ .name = "grpc-accept-encoding", .value = a };
        n += 1;
    }
    const sid = try peer.conn.startStream(&peer.wire, fields[0..n], false);
    const body = try compress.compress(gpa, enc, payload);
    defer gpa.free(body);
    const framed = try gpa.alloc(u8, frame.header_len + body.len);
    defer gpa.free(framed);
    frame.writeHeader(framed[0..frame.header_len], true, @intCast(body.len));
    @memcpy(framed[frame.header_len..], body);
    try peer.conn.sendData(&peer.wire, sid, framed, true);
    return sid;
}

test "server: a gzip or deflate request message is inflated and answered" {
    const gpa = testing.allocator;
    for ([_]compress.Encoding{ .gzip, .deflate }) |enc| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        try peer.conn.sendPreface(&peer.wire);
        const req = try encodeReq(gpa, .{ .text = "squeeze me squeeze me squeeze me", .count = 3 });
        defer gpa.free(req);
        const sid = try startCompressedCall(&peer, enc, null, req);
        try runOffline(&peer, &router);
        const r = peer.resp(sid);
        try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
        // Nothing asked for a compressed answer: identity, flag clear.
        try testing.expectEqual(@as(?[]const u8, null), r.header("grpc-encoding"));
        try testing.expectEqualStrings("gzip,deflate,identity", r.header("grpc-accept-encoding").?);
        var msgs: std.ArrayList([]const u8) = .empty;
        defer {
            for (msgs.items) |m| gpa.free(m);
            msgs.deinit(gpa);
        }
        try r.messages(gpa, &msgs);
        var decoded = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
        defer decoded.deinit();
        try testing.expectEqualStrings("echo:squeeze me squeeze me squeeze me", decoded.value.text);
    }
}

test "server: a decompression bomb is RESOURCE_EXHAUSTED, bounded by the inflated size" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    router.options.max_recv_message_size = 64 * 1024;
    try peer.conn.sendPreface(&peer.wire);
    const zeros = try gpa.alloc(u8, 4 * 1024 * 1024);
    defer gpa.free(zeros);
    @memset(zeros, 0);
    // Valid protobuf prefix is irrelevant: it must not get that far.
    const sid = try startCompressedCall(&peer, .gzip, null, zeros);
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("8", (r.trailer("grpc-status") orelse r.header("grpc-status")).?); // RESOURCE_EXHAUSTED
}

test "server: a corrupt compressed message is INTERNAL, and a compressed flag under identity is refused" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const base = grpcFields("/echo.Echo/Unary");
    var fields: [7]hpack.Field = undefined;
    @memcpy(fields[0..6], &base);
    fields[6] = .{ .name = "grpc-encoding", .value = "gzip" };
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    try peer.conn.sendData(&peer.wire, sid, &.{ 1, 0, 0, 0, 5, 'n', 'o', 't', 'g', 'z' }, true);
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("13", (r.trailer("grpc-status") orelse r.header("grpc-status")).?); // INTERNAL
}

test "server: send_encoding compresses responses only for a client that accepts it" {
    const gpa = testing.allocator;
    for ([_]?[]const u8{ "identity, gzip", null }) |accept| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        router.options.send_encoding = .gzip;
        try peer.conn.sendPreface(&peer.wire);
        const base = grpcFields("/echo.Echo/Unary");
        var fields: [7]hpack.Field = undefined;
        @memcpy(fields[0..6], &base);
        fields[6] = .{ .name = "grpc-accept-encoding", .value = accept orelse "identity" };
        const sid = try peer.conn.startStream(&peer.wire, fields[0..7], false);
        const req = try encodeReq(gpa, .{ .text = "ask", .count = 1 });
        defer gpa.free(req);
        const framed = try frame.encodeAlloc(gpa, req);
        defer gpa.free(framed);
        try peer.conn.sendData(&peer.wire, sid, framed, true);
        try runOffline(&peer, &router);
        const r = peer.resp(sid);
        try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
        const body = r.body.items;
        const h = frame.parseHeader(body[0..frame.header_len]);
        if (accept != null) {
            try testing.expectEqualStrings("gzip", r.header("grpc-encoding").?);
            try testing.expect(h.compressed);
            const plain = try compress.decompress(gpa, .gzip, body[frame.header_len..][0..h.length], 1 << 16);
            defer gpa.free(plain);
            var decoded = try pb.decode(EchoReply, gpa, plain, .{});
            defer decoded.deinit();
            try testing.expectEqualStrings("echo:ask", decoded.value.text);
        } else {
            try testing.expectEqual(@as(?[]const u8, null), r.header("grpc-encoding"));
            try testing.expect(!h.compressed);
        }
    }
}

test "server: a message carrying the compressed flag is refused, not decoded" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const fields = grpcFields("/echo.Echo/Unary");
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    // Compressed flag set, but no `grpc-encoding` was negotiated: the bytes
    // must not reach the protobuf decoder as if they were plain.
    try peer.conn.sendData(&peer.wire, sid, &.{ 1, 0, 0, 0, 3, 'x', 'y', 'z' }, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expect(r.isTrailersOnly());
    try testing.expectEqualStrings("12", r.header("grpc-status").?); // UNIMPLEMENTED
}

// ── the receive limit, adversarially ────────────────────────────────────────

test "server: a request frame claiming 4 GiB fails RESOURCE_EXHAUSTED, buffering nothing" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    router.options.max_recv_message_size = 64 * 1024;

    try peer.conn.sendPreface(&peer.wire);
    const fields = grpcFields("/echo.Echo/Unary");
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    // Five bytes. The claim is 4 GiB; the testing allocator would notice an
    // implementation that believed it.
    try peer.conn.sendData(&peer.wire, sid, &.{ 0, 0xff, 0xff, 0xff, 0xff }, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expect(r.isTrailersOnly());
    try testing.expectEqualStrings("8", r.header("grpc-status").?); // RESOURCE_EXHAUSTED
}

test "server: one byte over the receive limit is over the limit" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    router.options.max_recv_message_size = 1024;

    try peer.conn.sendPreface(&peer.wire);

    // Exactly at the limit: accepted. The `Raw` method echoes it back.
    const at = try gpa.alloc(u8, 1024);
    defer gpa.free(at);
    @memset(at, 'a');
    const ok_sid = try startCall(&peer, "/echo.Echo/Raw", &.{at});

    // One byte more: refused, and the refusal happens at the 5-byte header,
    // before the payload it promises has any chance to be buffered.
    const over = try gpa.alloc(u8, 1025);
    defer gpa.free(over);
    @memset(over, 'b');
    const bad_sid = try startCall(&peer, "/echo.Echo/Raw", &.{over});

    try runOffline(&peer, &router);

    try testing.expectEqualStrings("0", peer.resp(ok_sid).trailer("grpc-status").?);
    const bad = peer.resp(bad_sid);
    try testing.expect(bad.isTrailersOnly());
    try testing.expectEqualStrings("8", bad.header("grpc-status").?);
}

test "server: the limit is a MESSAGE bound, not a per-read one" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    router.options.max_recv_message_size = 4096;
    router.options.read_chunk = 64; // far smaller than one message

    try peer.conn.sendPreface(&peer.wire);
    const body = try gpa.alloc(u8, 4000);
    defer gpa.free(body);
    @memset(body, 'z');
    const sid = try startCall(&peer, "/echo.Echo/Raw", &.{body});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    try testing.expectEqualSlices(u8, body, msgs.items[0]);
}

test "server: a request that stops mid-message is truncated, not short" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const fields = grpcFields("/echo.Echo/Raw");
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    // A header promising six bytes, followed by five and END_STREAM.
    try peer.conn.sendData(&peer.wire, sid, &.{ 0, 0, 0, 0, 6, 'a', 'b', 'c', 'd', 'e' }, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    // The five bytes must not surface as a message; the call fails.
    try testing.expectEqualStrings("13", r.header("grpc-status").?); // INTERNAL
}

// ── metadata ────────────────────────────────────────────────────────────────

test "server: initial and trailing metadata land in their own sections" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    const raw = [_]u8{ 0x00, 0x01, 0xfe, 0xff, 0x0a, 0x25 };
    var fields: [8]hpack.Field = undefined;
    @memcpy(fields[0..6], &grpcFields("/echo.Echo/Meta"));
    fields[6] = .{ .name = "x-probe", .value = "probe-value" };
    fields[7] = .{ .name = "x-probe-bin", .value = "AAH+/wol" }; // base64 of `raw`
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    const req = try encodeReq(gpa, .{});
    defer gpa.free(req);
    const framed = try frame.encodeAlloc(gpa, req);
    defer gpa.free(framed);
    try peer.conn.sendData(&peer.wire, sid, framed, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqualStrings("probe-value", r.header("x-echo").?);
    try testing.expectEqualStrings("AAH+/wol", r.header("x-echo-bin").?);
    // Trailing metadata is in the TRAILER section, not the head — that is
    // what "trailing" means, and the distinction is invisible to a lookup
    // that searches both.
    try testing.expectEqualStrings("probe-value", r.trailer("x-tail").?);
    try testing.expectEqualStrings("AAH+/wol", r.trailer("x-tail-bin").?);
    try testing.expectEqual(@as(?[]const u8, null), r.header("x-tail"));

    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    var d = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer d.deinit();
    try testing.expectEqualSlices(u8, &raw, d.value.blob);
}

test "server: a handler cannot forge a reserved field" {
    // The gate `addInitialMetadata` / `setTrailingMetadata` apply. Its
    // wire-level consequence is that no handler can put a second
    // `grpc-status` next to the real one, however it spells the name.
    const md = @import("metadata.zig");
    try testing.expect(md.isReserved("grpc-status"));
    try testing.expect(md.isReserved("GRPC-Status"));
    try testing.expect(md.isReserved("content-type"));
    try testing.expect(!md.isReserved("x-tail"));
}

test "server: each of the three handler-facing metadata gates actually refuses" {
    // The test above only checks the pure `isReserved` predicate — it never
    // calls through `addInitialMetadata` / `declareTrailingMetadata` /
    // `setTrailingMetadata` themselves, so a missing `isReserved` check at
    // any one of those three call sites is invisible to it. Drive each gate
    // through a real handler and confirm the forged field turns the call
    // into an INTERNAL error at the wire, per `statusForError`.
    const gpa = testing.allocator;
    var router = defaultRouter();

    for ([_]i32{ 1, 2, 3 }) |mode| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const req = try encodeReq(gpa, .{ .count = mode });
        defer gpa.free(req);
        const sid = try startCall(&peer, "/echo.Echo/ReservedMeta", &.{req});
        try runOffline(&peer, &router);

        const r = peer.resp(sid);
        try testing.expect(r.isTrailersOnly());
        try testing.expectEqualStrings("13", r.header("grpc-status").?); // INTERNAL
    }
}

// ── deadlines ───────────────────────────────────────────────────────────────

test "server: grpc-timeout is parsed and surfaced to the handler" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var fake: FakeClock = .{};
    var router = defaultRouter();
    router.options.clock = fake.clock();

    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{});
    defer gpa.free(req);
    const framed = try frame.encodeAlloc(gpa, req);
    defer gpa.free(framed);

    var with: [7]hpack.Field = undefined;
    @memcpy(with[0..6], &grpcFields("/echo.Echo/Deadline"));
    with[6] = .{ .name = "grpc-timeout", .value = "30S" };
    const sid_with = try peer.conn.startStream(&peer.wire, &with, false);
    try peer.conn.sendData(&peer.wire, sid_with, framed, true);

    const sid_without = try startCall(&peer, "/echo.Echo/Deadline", &.{req});
    try runOffline(&peer, &router);

    // The clock never moved, so the remaining time is exactly the timeout.
    try testing.expectEqual(@as(i32, 30_000), try replyIndex(gpa, peer.resp(sid_with)));
    try testing.expectEqual(@as(i32, -1), try replyIndex(gpa, peer.resp(sid_without)));
}

test "server: a deadline already in the past fails DEADLINE_EXCEEDED before the handler runs" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    // A second passes between every reading of the clock. The server
    // computes the deadline as `now + grpc-timeout` when it decodes the
    // head, so nothing a test does *before* the server runs can expire it —
    // time has to move between the engine's own two readings. Deterministic,
    // and no test sleeps for a second.
    var fake: FakeClock = .{ .step = std.time.ns_per_s };
    var router = defaultRouter();
    router.options.clock = fake.clock();

    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{});
    defer gpa.free(req);
    const framed = try frame.encodeAlloc(gpa, req);
    defer gpa.free(framed);
    var f: [7]hpack.Field = undefined;
    @memcpy(f[0..6], &grpcFields("/echo.Echo/Deadline"));
    f[6] = .{ .name = "grpc-timeout", .value = "1n" };
    const sid = try peer.conn.startStream(&peer.wire, &f, false);
    try peer.conn.sendData(&peer.wire, sid, framed, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expect(r.isTrailersOnly());
    try testing.expectEqualStrings("4", r.header("grpc-status").?); // DEADLINE_EXCEEDED
}

test "server: a malformed grpc-timeout is refused, not ignored" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    var f: [7]hpack.Field = undefined;
    @memcpy(f[0..6], &grpcFields("/echo.Echo/Deadline"));
    // Nine digits: the spec allows at most eight.
    f[6] = .{ .name = "grpc-timeout", .value = "123456789S" };
    const sid = try peer.conn.startStream(&peer.wire, &f, true);
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expect(r.isTrailersOnly());
    // Silently dropping it would run a call the client believes is bounded.
    try testing.expectEqualStrings("13", r.header("grpc-status").?); // INTERNAL
}

fn replyIndex(gpa: Allocator, r: *Collected) !i32 {
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    var d = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer d.deinit();
    return d.value.index;
}

// ── a big reply, split across DATA frames by flow control ───────────────────

test "server: a large reply is split across DATA frames and reassembles exactly" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    // 48 KiB is several times the peer's 16 KiB default max frame size, so
    // the one message provably arrives in pieces.
    const want: i32 = 48 * 1024;
    const req = try encodeReq(gpa, .{ .count = want });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/Big", &.{req});
    try runOffline(&peer, &router);

    const r = peer.resp(sid);
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    try testing.expect(r.data_frames > 1);
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    var d = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
    defer d.deinit();
    try testing.expectEqual(@as(usize, @intCast(want)), d.value.blob.len);
    for (d.value.blob) |b| try testing.expectEqual(@as(u8, 0x5a), b);
}

// ── unit tests for the small decisions ──────────────────────────────────────

test "server: path splitting is exactly /{Service}/{Method}" {
    const s = server.splitPath("/echo.Echo/Unary").?;
    try testing.expectEqualStrings("echo.Echo", s.service);
    try testing.expectEqualStrings("Unary", s.method);
    try testing.expectEqual(@as(?server.PathSplit, null), server.splitPath(""));
    try testing.expectEqual(@as(?server.PathSplit, null), server.splitPath("/"));
    try testing.expectEqual(@as(?server.PathSplit, null), server.splitPath("/onlyone"));
    try testing.expectEqual(@as(?server.PathSplit, null), server.splitPath("/svc/"));
    try testing.expectEqual(@as(?server.PathSplit, null), server.splitPath("//m"));
    try testing.expectEqual(@as(?server.PathSplit, null), server.splitPath("echo.Echo/Unary"));
    try testing.expectEqual(@as(?server.PathSplit, null), server.splitPath("/a/b/c"));
}

test "server: the response content-type echoes the request's grpc flavour" {
    try testing.expectEqualStrings("application/grpc", server.grpcContentType("application/grpc").?);
    try testing.expectEqualStrings(
        "application/grpc+proto",
        server.grpcContentType("application/grpc+proto").?,
    );
    try testing.expectEqualStrings(
        "application/grpc+json",
        server.grpcContentType("application/grpc+json").?,
    );
    // Parameters are dropped from the echo, not carried back.
    try testing.expectEqualStrings(
        "application/grpc",
        server.grpcContentType("application/grpc; charset=utf-8").?,
    );
    try testing.expectEqual(@as(?[]const u8, null), server.grpcContentType("application/grpcweb"));
    try testing.expectEqual(@as(?[]const u8, null), server.grpcContentType("text/plain"));
    try testing.expectEqual(@as(?[]const u8, null), server.grpcContentType(""));
}

test "server: grpc-timeout converts to nanoseconds without losing the unit" {
    try testing.expectEqual(@as(u64, 30 * std.time.ns_per_s), server.timeoutNanos(.{ .value = 30, .unit = .seconds }));
    try testing.expectEqual(@as(u64, 30 * std.time.ns_per_s), server.timeoutNanos(.{ .value = 30_000, .unit = .milliseconds }));
    try testing.expectEqual(@as(u64, std.time.ns_per_hour), server.timeoutNanos(.{ .value = 1, .unit = .hours }));
    try testing.expectEqual(@as(u64, 1), server.timeoutNanos(.{ .value = 1, .unit = .nanoseconds }));
}

test "server: every StatusError keeps its own code on the way out" {
    inline for (@typeInfo(status_mod.StatusError).error_set.error_names.?) |e| {
        const se: status_mod.StatusError = @field(status_mod.StatusError, e);
        try testing.expectEqual(status_mod.fromError(se), server.statusForError(se));
    }
    // An error that is not a status is UNKNOWN — the code that exists for
    // exactly this — never a silent OK.
    try testing.expectEqual(status_mod.Status.unknown, server.statusForError(error.SomethingElse));
    try testing.expectEqual(status_mod.Status.resource_exhausted, server.statusForError(error.OutOfMemory));
    try testing.expectEqual(status_mod.Status.resource_exhausted, server.statusForError(error.MessageTooLarge));
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── grpc.health.v1 ──────────────────────────────────────────────────────────

const health_mod = @import("health.zig");

fn healthCall(
    peer: *TestPeer,
    router: *server.Router,
    method: []const u8,
    service: []const u8,
) !u31 {
    const req = try pb.encodeAlloc(testing.allocator, health_mod.HealthCheckRequest{ .service = service }, .{});
    defer testing.allocator.free(req);
    var path: [64]u8 = undefined;
    const sid = try startCall(peer, try std.mem.print(&path, "/grpc.health.v1.Health/{s}", .{method}), &.{req});
    try runOffline(peer, router);
    return sid;
}

fn healthStatuses(r: *const Collected, out: *std.ArrayList(health_mod.ServingStatus)) !void {
    const gpa = testing.allocator;
    var msgs: std.ArrayList([]const u8) = .empty;
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    try r.messages(gpa, &msgs);
    for (msgs.items) |m| {
        var d = try pb.decode(health_mod.HealthCheckResponse, gpa, m, .{});
        defer d.deinit();
        try out.append(gpa, d.value.status);
    }
}

test "health: wire encoding of the standard messages (field numbers and enum values)" {
    const gpa = testing.allocator;
    const req = try pb.encodeAlloc(gpa, health_mod.HealthCheckRequest{ .service = "a" }, .{});
    defer gpa.free(req);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x01, 'a' }, req);
    const rep = try pb.encodeAlloc(gpa, health_mod.HealthCheckResponse{ .status = .service_unknown }, .{});
    defer gpa.free(rep);
    try testing.expectEqualSlices(u8, &.{ 0x08, 0x03 }, rep);
}

test "health: Check answers overall, known and unknown services" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var h = health_mod.Health.init(threaded.io(), gpa);
    defer h.deinit();
    try h.set("echo.Echo", .serving);
    try h.set("db", .not_serving);

    var router: server.Router = .{
        .gpa = gpa,
        .context = &h,
        .services = &.{ health_mod.service_from_context, echo_service },
    };
    const Case = struct { svc: []const u8, want: ?health_mod.ServingStatus };
    for ([_]Case{
        .{ .svc = "", .want = .serving }, // overall starts SERVING
        .{ .svc = "echo.Echo", .want = .serving },
        .{ .svc = "db", .want = .not_serving },
        .{ .svc = "nope", .want = null }, // NOT_FOUND
    }) |cs| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try healthCall(&peer, &router, "Check", cs.svc);
        const r = peer.resp(sid);
        if (cs.want) |w| {
            try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
            var got: std.ArrayList(health_mod.ServingStatus) = .empty;
            defer got.deinit(gpa);
            try healthStatuses(r, &got);
            try testing.expectEqualSlices(health_mod.ServingStatus, &.{w}, got.items);
        } else {
            try testing.expect(r.isTrailersOnly());
            try testing.expectEqualStrings("5", r.header("grpc-status").?); // NOT_FOUND
        }
    }

    // Overall status changes, and a removed service is NOT_FOUND again.
    try h.set("", .not_serving);
    try testing.expectEqual(@as(?health_mod.ServingStatus, .not_serving), h.get(""));
    h.remove("db");
    try testing.expectEqual(@as(?health_mod.ServingStatus, null), h.get("db"));
    h.remove("");
    try testing.expectEqual(@as(?health_mod.ServingStatus, .serving), h.get(""));
}

const WatchDriver = struct {
    h: *health_mod.Health,
    fn waitDelivered(d: *WatchDriver, n: u64) void {
        while (true) {
            d.h.mutex.lockUncancelable(d.h.io);
            const got = d.h.delivered;
            d.h.mutex.unlock(d.h.io);
            if (got >= n) return;
            d.h.io.sleep(.fromMilliseconds(1), .awake) catch return;
        }
    }
    fn run(d: *WatchDriver) void {
        d.waitDelivered(1); // initial SERVING went out
        d.h.set("svc", .not_serving) catch return;
        d.waitDelivered(2);
        d.h.set("svc", .serving) catch return;
        d.waitDelivered(3);
        d.h.shutdown();
    }
};

test "health: Watch streams the current status, then each change, then ends on shutdown" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var h = health_mod.Health.init(threaded.io(), gpa);
    defer h.deinit();
    try h.set("svc", .serving);
    var router: server.Router = .{
        .gpa = gpa,
        .context = &h,
        .services = &.{health_mod.service_from_context},
    };
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    var drv: WatchDriver = .{ .h = &h };
    const t = try std.Thread.spawn(.{}, WatchDriver.run, .{&drv});
    const sid = try healthCall(&peer, &router, "Watch", "svc");
    t.join();

    const r = peer.resp(sid);
    try testing.expect(!r.isTrailersOnly());
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    var got: std.ArrayList(health_mod.ServingStatus) = .empty;
    defer got.deinit(gpa);
    try healthStatuses(r, &got);
    // serving, the change to not_serving, back to serving, then shutdown's
    // NOT_SERVING; one message per distinct status, none repeated.
    try testing.expectEqualSlices(health_mod.ServingStatus, &.{
        .serving, .not_serving, .serving, .not_serving,
    }, got.items);
}

var gone_asked_before: bool = true;

fn goneBefore(_: ?*anyopaque, c: *server.Call) anyerror!void {
    // The stream is alive here (its reset is behind it on the wire, or never
    // comes): the first question starts the watch and answers no.
    gone_asked_before = c.clientGone();
}

test "Call.clientGone: false where nothing can watch (HTTP/2 without a pool)" {
    const gpa = testing.allocator;
    // Without a pool the connection's task runs the handler itself: nothing
    // reads the wire meanwhile, the answer is "not known to be gone".
    {
        const ics = [_]server.Interceptor{.{ .before = goneBefore }};
        var router: server.Router = .{ .gpa = gpa, .services = &.{echo_service}, .interceptors = &ics };
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        gone_asked_before = true;
        const req = try encodeReq(gpa, .{ .text = "x" });
        defer gpa.free(req);
        const sid = try startCall(&peer, "/echo.Echo/Unary", &.{req});
        try runOffline(&peer, &router);
        try testing.expect(!gone_asked_before);
        try testing.expectEqualStrings("0", peer.resp(sid).trailer("grpc-status").?);
    }
}

test "health: Watch of an unregistered service streams SERVICE_UNKNOWN, not an error" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var h = health_mod.Health.init(threaded.io(), gpa);
    defer h.deinit();
    var router: server.Router = .{
        .gpa = gpa,
        .context = &h,
        .services = &.{health_mod.service_from_context},
    };
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const Stopper = struct {
        h: *health_mod.Health,
        fn run(s: *@This()) void {
            var d: WatchDriver = .{ .h = s.h };
            d.waitDelivered(1);
            s.h.shutdown();
        }
    };
    var st: Stopper = .{ .h = &h };
    const t = try std.Thread.spawn(.{}, Stopper.run, .{&st});
    const sid = try healthCall(&peer, &router, "Watch", "ghost");
    t.join();

    const r = peer.resp(sid);
    try testing.expectEqualStrings("0", r.trailer("grpc-status").?);
    var got: std.ArrayList(health_mod.ServingStatus) = .empty;
    defer got.deinit(gpa);
    try healthStatuses(r, &got);
    // First message SERVICE_UNKNOWN; shutdown does not register "ghost", so
    // it stays SERVICE_UNKNOWN (no second message).
    try testing.expectEqualSlices(health_mod.ServingStatus, &.{.service_unknown}, got.items);
}

test "health: set after shutdown is ignored" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var h = health_mod.Health.init(threaded.io(), gpa);
    defer h.deinit();
    try h.set("a", .serving);
    h.shutdown();
    try h.set("a", .serving);
    try h.set("b", .serving);
    try testing.expectEqual(@as(?health_mod.ServingStatus, .not_serving), h.get("a"));
    try testing.expectEqual(@as(?health_mod.ServingStatus, null), h.get("b"));
    try testing.expectEqual(@as(?health_mod.ServingStatus, .not_serving), h.get(""));
}

// ── mutation run 2026-12-15 (grpc whole module) ─────────────────────────────

test "mutation: grpcContentType keeps the base and subtype and drops parameters" {
    // PROTOCOL-HTTP2.md: Content-Type → "application/grpc" [("+proto" / "+json" / {custom})]
    try testing.expectEqualStrings("application/grpc-web", grpcCt("application/grpc-web;charset=utf-8"));
    try testing.expectEqualStrings("application/grpc-web-text", grpcCt("application/grpc-web-text ;x"));
    try testing.expectEqualStrings("application/grpc+proto", grpcCt("application/grpc+proto;x=y"));
    try testing.expectEqualStrings("application/grpc+proto", grpcCt("application/grpc+proto x"));
    try testing.expectEqualStrings("application/grpc", grpcCt("application/grpc foo"));
    try testing.expectEqualStrings("application/grpc", grpcCt("application/grpc;charset=x"));
    try testing.expect(server.grpcContentType("application/grpcx") == null);
    try testing.expect(server.grpcContentType("application/json") == null);
}

fn grpcCt(ct: []const u8) []const u8 {
    return server.grpcContentType(ct).?;
}

test "mutation: timeoutNanos scales each unit" {
    const T = @import("call.zig").Timeout;
    const ns = std.time.ns_per_s;
    try testing.expectEqual(@as(u64, 3 * 3600 * ns), server.timeoutNanos(T.parse("3H").?));
    try testing.expectEqual(@as(u64, 3 * 60 * ns), server.timeoutNanos(T.parse("3M").?));
    try testing.expectEqual(@as(u64, 3 * ns), server.timeoutNanos(T.parse("3S").?));
    try testing.expectEqual(@as(u64, 3_000_000), server.timeoutNanos(T.parse("3m").?));
    try testing.expectEqual(@as(u64, 3_000), server.timeoutNanos(T.parse("3u").?));
    try testing.expectEqual(@as(u64, 3), server.timeoutNanos(T.parse("3n").?));
}

test "mutation: statusForError maps the engine's own faults" {
    try testing.expectEqual(status_mod.Status.resource_exhausted, server.statusForError(error.SendMessageTooLarge));
    try testing.expectEqual(status_mod.Status.resource_exhausted, server.statusForError(error.MessageTooLarge));
    try testing.expectEqual(status_mod.Status.internal, server.statusForError(error.RequestFailed));
    try testing.expectEqual(status_mod.Status.internal, server.statusForError(error.TruncatedRequest));
    try testing.expectEqual(status_mod.Status.unimplemented, server.statusForError(error.CompressedUnsupported));
    try testing.expectEqual(status_mod.Status.unknown, server.statusForError(error.SomethingElse));
}

// A service of raw handlers that expose what a `Call` knows.

fn infoImpl(c: *server.Call) anyerror!void {
    var buf: [96]u8 = undefined;
    const ns: u64 = if (c.callTimeout()) |t| server.timeoutNanos(t) else 0;
    try c.send(try std.mem.print(&buf, "{s}|{s}|{d}", .{ c.service, c.method, ns }));
}

fn silentImpl(c: *server.Call) anyerror!void {
    _ = c;
}

fn recvOnlyImpl(c: *server.Call) anyerror!void {
    while (try c.receive()) |_| {}
}

fn sendOnlyImpl(c: *server.Call) anyerror!void {
    var i: usize = 0;
    while (i < 4) : (i += 1) try c.send("x");
}

fn countImpl(c: *server.Call) anyerror!void {
    while (try c.receive()) |_| {}
    var buf: [16]u8 = undefined;
    try c.send(try std.mem.print(&buf, "{d}", .{c.messages_received}));
}

fn emptyMsgImpl(c: *server.Call) anyerror!void {
    try c.send("");
}

fn twoSizesImpl(c: *server.Call) anyerror!void {
    try c.send("abcd");
    try c.send("abcde");
}

const mut_service: server.Service = .{
    .name = "mut.Svc",
    .methods = &.{
        server.Method.raw("Info", infoImpl),
        server.Method.raw("Silent", silentImpl),
        server.Method.raw("RecvOnly", recvOnlyImpl),
        server.Method.raw("SendOnly", sendOnlyImpl),
        server.Method.raw("Count", countImpl),
        server.Method.raw("EmptyMsg", emptyMsgImpl),
        server.Method.raw("TwoSizes", twoSizesImpl),
    },
};

fn mutRouter() server.Router {
    return .{ .gpa = testing.allocator, .services = &.{mut_service} };
}

fn timedCall(peer: *TestPeer, path: []const u8, timeout: []const u8, msgs: []const []const u8) !u31 {
    var f: [7]hpack.Field = undefined;
    @memcpy(f[0..6], &grpcFields(path));
    f[6] = .{ .name = "grpc-timeout", .value = timeout };
    const sid = try peer.conn.startStream(&peer.wire, &f, false);
    for (msgs, 0..) |m, i| {
        const framed = try frame.encodeAlloc(testing.allocator, m);
        defer testing.allocator.free(framed);
        try peer.conn.sendData(&peer.wire, sid, framed, i + 1 == msgs.len);
    }
    if (msgs.len == 0) try peer.conn.sendData(&peer.wire, sid, "", true);
    return sid;
}

fn firstMessage(r: *const Collected, gpa: Allocator, out: *std.ArrayList([]const u8)) ![]const u8 {
    try r.messages(gpa, out);
    return out.items[0];
}

fn freeMsgs(gpa: Allocator, out: *std.ArrayList([]const u8)) void {
    for (out.items) |m| gpa.free(m);
    out.deinit(gpa);
}

test "mutation: the handler sees its service, method and timeout" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = mutRouter();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try timedCall(&peer, "/mut.Svc/Info", "7m", &.{"q"});
    try runOffline(&peer, &router);
    var msgs: std.ArrayList([]const u8) = .empty;
    defer freeMsgs(gpa, &msgs);
    try testing.expectEqualStrings("mut.Svc|Info|7000000", try firstMessage(peer.resp(sid), gpa, &msgs));
}

test "mutation: a passing deadline is noticed on receive, on send, and when the handler does nothing" {
    const gpa = testing.allocator;
    const cases = [_]struct { path: []const u8, timeout: []const u8 }{
        .{ .path = "/mut.Svc/RecvOnly", .timeout = "2S" },
        .{ .path = "/mut.Svc/SendOnly", .timeout = "2S" },
        .{ .path = "/mut.Svc/Silent", .timeout = "1S" },
    };
    for (cases) |cs| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var fake: FakeClock = .{ .step = std.time.ns_per_s };
        var router = mutRouter();
        router.options.clock = fake.clock();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try timedCall(&peer, cs.path, cs.timeout, &.{"a"});
        try runOffline(&peer, &router);
        const r = peer.resp(sid);
        const st = r.trailer("grpc-status") orelse r.header("grpc-status").?;
        try testing.expectEqualStrings("4", st); // DEADLINE_EXCEEDED
    }
}

test "mutation: messages_received counts every request message" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = mutRouter();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try startCall(&peer, "/mut.Svc/Count", &.{ "a", "bb", "ccc" });
    try runOffline(&peer, &router);
    var msgs: std.ArrayList([]const u8) = .empty;
    defer freeMsgs(gpa, &msgs);
    try testing.expectEqualStrings("3", try firstMessage(peer.resp(sid), gpa, &msgs));
}

test "mutation: max_send_message_size admits exactly its size" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = mutRouter();
    router.options.max_send_message_size = 4;
    try peer.conn.sendPreface(&peer.wire);
    const sid = try startCall(&peer, "/mut.Svc/TwoSizes", &.{"q"});
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("8", r.trailer("grpc-status").?); // RESOURCE_EXHAUSTED
    var msgs: std.ArrayList([]const u8) = .empty;
    defer freeMsgs(gpa, &msgs);
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    try testing.expectEqualStrings("abcd", msgs.items[0]);
}

test "mutation: an empty message is never compressed" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = mutRouter();
    router.options.send_encoding = .gzip;
    try peer.conn.sendPreface(&peer.wire);
    const base = grpcFields("/mut.Svc/EmptyMsg");
    var f: [7]hpack.Field = undefined;
    @memcpy(f[0..6], &base);
    f[6] = .{ .name = "grpc-accept-encoding", .value = "gzip" };
    const sid = try peer.conn.startStream(&peer.wire, &f, false);
    try peer.conn.sendData(&peer.wire, sid, "\x00\x00\x00\x00\x00", true);
    try runOffline(&peer, &router);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0 }, peer.resp(sid).body.items);
}

test "mutation: a gzip request is refused when gzip is not accepted" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    router.options.accept_encodings = .{ .gzip = false };
    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .text = "x" });
    defer gpa.free(req);
    const sid = try startCompressedCall(&peer, .gzip, null, req);
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("12", r.header("grpc-status") orelse r.trailer("grpc-status").?); // UNIMPLEMENTED
}

fn statusOf(r: *const Collected) []const u8 {
    return r.trailer("grpc-status") orelse r.header("grpc-status").?;
}

fn messageOf(r: *const Collected) []const u8 {
    return r.trailer("grpc-message") orelse r.header("grpc-message") orelse "";
}

/// One request to `path` whose single message frame has the compressed flag set
/// and carries `body` as is; `encoding` is the `grpc-encoding` the client names.
fn rawFrameCall(peer: *TestPeer, path: []const u8, encoding: []const u8, flag: u8, body: []const u8) !u31 {
    var f: [7]hpack.Field = undefined;
    @memcpy(f[0..6], &grpcFields(path));
    f[6] = .{ .name = "grpc-encoding", .value = encoding };
    const sid = try peer.conn.startStream(&peer.wire, &f, false);
    const gpa = testing.allocator;
    const framed = try gpa.alloc(u8, frame.header_len + body.len);
    defer gpa.free(framed);
    frame.writeHeader(framed[0..frame.header_len], flag != 0, @intCast(body.len));
    @memcpy(framed[frame.header_len..], body);
    try peer.conn.sendData(&peer.wire, sid, framed, true);
    return sid;
}

test "mutation: unary and server-streaming refuse a second request message" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "/echo.Echo/Unary", "/echo.Echo/ServerStream" }) |path| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        try peer.conn.sendPreface(&peer.wire);
        const a = try encodeReq(gpa, .{ .text = "a", .count = 1 });
        defer gpa.free(a);
        const sid = try startCall(&peer, path, &.{ a, a });
        try runOffline(&peer, &router);
        const r = peer.resp(sid);
        try testing.expectEqualStrings("13", statusOf(r)); // INTERNAL
        try testing.expect(std.mem.indexOf(u8, messageOf(r), "more than one message") != null);
    }
}

test "mutation: the inflated size limit is exact, and every inflated message is released" {
    const gpa = testing.allocator;
    const sizes = [_]struct { n: usize, status: []const u8 }{
        .{ .n = 64, .status = "0" },
        .{ .n = 65, .status = "8" }, // RESOURCE_EXHAUSTED
    };
    for (sizes) |sz| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        router.options.max_recv_message_size = 64; // above the gzip size of 64 'a', below the plain 65
        try peer.conn.sendPreface(&peer.wire);
        const plain = try gpa.alloc(u8, sz.n);
        defer gpa.free(plain);
        @memset(plain, 'a');
        const packed_body = try compress.compress(gpa, .gzip, plain);
        defer gpa.free(packed_body);
        const sid = try rawFrameCall(&peer, "/echo.Echo/Raw", "gzip", 1, packed_body);
        try runOffline(&peer, &router);
        try testing.expectEqualStrings(sz.status, statusOf(peer.resp(sid)));
    }
}

test "mutation: two compressed messages in one call are both inflated and freed" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const one = try compress.compress(gpa, .gzip, "first message");
    defer gpa.free(one);
    const two = try compress.compress(gpa, .gzip, "second message");
    defer gpa.free(two);
    var f: [7]hpack.Field = undefined;
    @memcpy(f[0..6], &grpcFields("/echo.Echo/Raw"));
    f[6] = .{ .name = "grpc-encoding", .value = "gzip" };
    const sid = try peer.conn.startStream(&peer.wire, &f, false);
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    for ([_][]const u8{ one, two }) |m| {
        var h: [frame.header_len]u8 = undefined;
        frame.writeHeader(&h, true, @intCast(m.len));
        try body.appendSlice(gpa, &h);
        try body.appendSlice(gpa, m);
    }
    try peer.conn.sendData(&peer.wire, sid, body.items, true);
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("0", statusOf(r));
    var msgs: std.ArrayList([]const u8) = .empty;
    defer freeMsgs(gpa, &msgs);
    try r.messages(gpa, &msgs);
    try testing.expectEqual(@as(usize, 2), msgs.items.len);
    try testing.expectEqualStrings("first message", msgs.items[0]);
    try testing.expectEqualStrings("second message", msgs.items[1]);
}

test "mutation: grpc-encoding identity does not license a compressed frame" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try rawFrameCall(&peer, "/echo.Echo/Raw", "identity", 1, "xyz");
    try runOffline(&peer, &router);
    try testing.expectEqualStrings("12", statusOf(peer.resp(sid))); // UNIMPLEMENTED
}

test "mutation: a request that stops mid-message is TruncatedRequest, binary and web-text" {
    const gpa = testing.allocator;
    {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = mutRouter();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try webCall(&peer, "/mut.Svc/Count", "application/grpc", "\x00\x00\x00\x00\x05ab");
        try runOffline(&peer, &router);
        const r = peer.resp(sid);
        try testing.expectEqualStrings("13", statusOf(r));
        try testing.expectEqualStrings("TruncatedRequest", messageOf(r));
    }
    {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = mutRouter();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try webCall(&peer, "/mut.Svc/Count", "application/grpc-web-text", "AAA");
        try runOffline(&peer, &router);
        var msgs: std.ArrayList([]const u8) = .empty;
        defer freeMsgs(gpa, &msgs);
        const text = peer.resp(sid).body.items; // grpc-web-text: the whole body is base64
        const raw = try gpa.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(text));
        defer gpa.free(raw);
        try std.base64.standard.Decoder.decode(raw, text);
        const trailer = try webSplit(gpa, raw, &msgs);
        defer gpa.free(trailer);
        try testing.expect(std.mem.indexOf(u8, trailer, "grpc-message: TruncatedRequest") != null);
    }
}

// ── mutation debt run 2026-12-16 (the 16 survivors of the whole run) ────────

fn bjRes(r: anyerror!void) []const u8 {
    return if (r) |_| "ok" else |e| @errorName(e);
}

/// After the head is out: initial metadata and trailer declarations are
/// refused (they ride in the head), a declared trailer is accepted, an
/// undeclared one is refused. The outcome travels in the status message.
fn bjLateMetaImpl(c: *server.Call) anyerror!void {
    try c.declareTrailingMetadata(&.{"x-ok"});
    try c.send("m");
    const a = bjRes(c.addInitialMetadata(.{ .name = "x-late", .value = "1" }));
    const d = bjRes(c.declareTrailingMetadata(&.{"x-late"}));
    const s_ok = bjRes(c.setTrailingMetadata(.{ .name = "x-ok", .value = "1" }));
    const s_bad = bjRes(c.setTrailingMetadata(.{ .name = "x-undeclared", .value = "1" }));
    return c.failFmt(.aborted, "{s}|{s}|{s}|{s}", .{ a, d, s_ok, s_bad });
}

/// A trailing-metadata value too large for the response writer's header
/// store, on a call that never sends a message (Trailers-Only).
fn bjFatHeadImpl(c: *server.Call) anyerror!void {
    const big = try c.arena.alloc(u8, 5000);
    @memset(big, 'x');
    try c.setTrailingMetadata(.{ .name = "x-tail", .value = big });
}

fn bjWebTrailerImpl(c: *server.Call) anyerror!void {
    try c.setStatusDetails("\x08\x05\x12\x03abc");
    try c.setTrailingMetadata(.{ .name = "x-tail", .value = "v1" });
    return c.fail(.not_found, "gone");
}

const bj_service: server.Service = .{
    .name = "bj.Svc",
    .methods = &.{
        server.Method.raw("LateMeta", bjLateMetaImpl),
        server.Method.raw("FatHead", bjFatHeadImpl),
        server.Method.raw("WebTrailer", bjWebTrailerImpl),
    },
};

fn bjRouter() server.Router {
    return .{ .gpa = testing.allocator, .services = &.{bj_service} };
}

test "mutBJ: after the head, initial metadata and trailer names are refused, a declared trailer is accepted, an undeclared one is not" {
    // Call API contract (server.zig docs): addInitialMetadata and
    // declareTrailingMetadata "must precede the first send"; a trailing field
    // must have been advertised once the head is out (RFC 9110 6.6.2).
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = bjRouter();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try startCall(&peer, "/bj.Svc/LateMeta", &.{"go"});
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("10", statusOf(r)); // ABORTED
    try testing.expectEqualStrings("ResponseFailed|ResponseFailed|ok|TrailerNotDeclared", messageOf(r));
    try testing.expectEqualStrings("1", r.trailer("x-ok").?);
}

test "mutBJ: Trailers-Only with metadata that does not fit is INTERNAL with the module's message" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = bjRouter();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try startCall(&peer, "/bj.Svc/FatHead", &.{"go"});
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expect(r.isTrailersOnly());
    try testing.expectEqualStrings("13", r.header("grpc-status").?); // INTERNAL, not the handler's OK
    try testing.expectEqualStrings("response metadata could not be written", r.header("grpc-message").?);
    try testing.expectEqual(@as(?[]const u8, null), r.header("x-tail"));
}

test "mutBJ: a trailer section that cannot hold the metadata carries the INTERNAL message too" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .count = 4000 });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/FatMeta", &.{req});
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("13", r.trailer("grpc-status").?);
    try testing.expectEqualStrings("response metadata could not be written", r.trailer("grpc-message").?);
}

fn bjWebText(gpa: Allocator, r: *const Collected) ![]u8 {
    const plain = try gpa.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(r.body.items));
    errdefer gpa.free(plain);
    try std.base64.standard.Decoder.decode(plain, r.body.items);
    return plain;
}

test "mutBJ: gRPC-Web has no trailer section: the head does not advertise one and the status frame carries details and trailing metadata" {
    // gRPC-Web protocol: the status and trailing metadata are a last frame
    // (flag 0x80) of `name: value\r\n` lines; there are no HTTP trailers.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = bjRouter();
    try peer.conn.sendPreface(&peer.wire);
    const framed = try frame.encodeAlloc(gpa, "go");
    defer gpa.free(framed);
    const sid = try webCall(&peer, "/bj.Svc/WebTrailer", "application/grpc-web+proto", framed);
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqual(@as(?hpack.HeaderList, null), r.trailers);
    try testing.expectEqual(@as(?[]const u8, null), r.header("trailer"));
    var none: std.ArrayList([]const u8) = .empty;
    defer none.deinit(gpa);
    const trailer = try webSplit(gpa, r.body.items, &none);
    defer gpa.free(trailer);
    try testing.expect(std.mem.startsWith(u8, trailer, "grpc-status: 5\r\n"));
    try testing.expect(std.mem.indexOf(u8, trailer, "grpc-message: gone\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, trailer, "grpc-status-details-bin: CAUSA2FiYw\r\n") != null); // \x08\x05\x12\x03abc
    try testing.expect(std.mem.indexOf(u8, trailer, "x-tail: v1\r\n") != null);
}

test "mutBJ: a gRPC-Web reply that sent a message has no HTTP trailer section either" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();
    try peer.conn.sendPreface(&peer.wire);
    const req = try encodeReq(gpa, .{ .text = "w", .count = 1 });
    defer gpa.free(req);
    const framed = try frame.encodeAlloc(gpa, req);
    defer gpa.free(framed);
    const sid = try webCall(&peer, "/echo.Echo/Unary", "application/grpc-web+proto", framed);
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqual(@as(?hpack.HeaderList, null), r.trailers);
    try testing.expectEqual(@as(?[]const u8, null), r.header("trailer"));
    var msgs: std.ArrayList([]const u8) = .empty;
    defer freeMsgs(gpa, &msgs);
    const trailer = try webSplit(gpa, r.body.items, &msgs);
    defer gpa.free(trailer);
    try testing.expectEqual(@as(usize, 1), msgs.items.len);
    try testing.expectEqualStrings("grpc-status: 0\r\n", trailer);
}

test "mutBJ: a read chunk below the frame header size still serves a call, binary and web-text" {
    const gpa = testing.allocator;
    for ([_]usize{ 0, 1 }) |chunk| {
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        router.options.read_chunk = chunk;
        try peer.conn.sendPreface(&peer.wire);
        const req = try encodeReq(gpa, .{ .text = "tiny", .count = 3 });
        defer gpa.free(req);
        const sid = try startCall(&peer, "/echo.Echo/Unary", &.{req});
        // grpc-web-text: base64 of the framed request, read one byte at a time.
        const framed = try frame.encodeAlloc(gpa, req);
        defer gpa.free(framed);
        const b64 = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(framed.len));
        defer gpa.free(b64);
        _ = std.base64.standard.Encoder.encode(b64, framed);
        const wsid = try webCall(&peer, "/echo.Echo/Unary", "application/grpc-web-text", b64);
        try runOffline(&peer, &router);

        const r = peer.resp(sid);
        try testing.expectEqualStrings("0", statusOf(r));
        var msgs: std.ArrayList([]const u8) = .empty;
        defer freeMsgs(gpa, &msgs);
        try r.messages(gpa, &msgs);
        try testing.expectEqual(@as(usize, 1), msgs.items.len);
        var d = try pb.decode(EchoReply, gpa, msgs.items[0], .{});
        defer d.deinit();
        try testing.expectEqualStrings("echo:tiny", d.value.text);

        const plain = try bjWebText(gpa, peer.resp(wsid));
        defer gpa.free(plain);
        var wmsgs: std.ArrayList([]const u8) = .empty;
        defer freeMsgs(gpa, &wmsgs);
        const trailer = try webSplit(gpa, plain, &wmsgs);
        defer gpa.free(trailer);
        try testing.expectEqualStrings("grpc-status: 0\r\n", trailer);
        try testing.expectEqual(@as(usize, 1), wmsgs.items.len);
        var wd = try pb.decode(EchoReply, gpa, wmsgs.items[0], .{});
        defer wd.deinit();
        try testing.expectEqualStrings("echo:tiny", wd.value.text);
        try testing.expectEqual(@as(i32, 3), wd.value.index);
    }
}

/// A clock that moves only when the test says so; read from the handler
/// thread and moved from the driver thread.
const BjClock = struct {
    ns: std.atomic.Value(u64) = .init(1_000_000_000),
    fn nowFn(ctx: ?*anyopaque) u64 {
        const f: *BjClock = @ptrCast(@alignCast(ctx.?));
        return f.ns.load(.acquire);
    }
    fn clock(f: *BjClock) server.Clock {
        return .{ .ctx = f, .nowFn = nowFn };
    }
};

test "mutBJ: Watch ends with DEADLINE_EXCEEDED when the call's deadline passes while it waits for a change" {
    // health-checking protocol: Watch streams until the RPC ends; the RPC's
    // deadline (grpc-timeout, PROTOCOL-HTTP2.md) ends it with DEADLINE_EXCEEDED.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var h = health_mod.Health.init(threaded.io(), gpa);
    defer h.deinit();
    try h.set("svc", .serving);
    var clk: BjClock = .{};
    var router: server.Router = .{
        .gpa = gpa,
        .context = &h,
        .services = &.{health_mod.service_from_context},
    };
    router.options.clock = clk.clock();
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const Mover = struct {
        h: *health_mod.Health,
        clk: *BjClock,
        fn run(m: *@This()) void {
            var d: WatchDriver = .{ .h = m.h };
            d.waitDelivered(1); // the initial SERVING went out, the call is waiting
            _ = m.clk.ns.fetchAdd(5 * std.time.ns_per_s, .acq_rel);
        }
    };
    var mv: Mover = .{ .h = &h, .clk = &clk };
    const t = try std.Thread.spawn(.{}, Mover.run, .{&mv});
    const req = try pb.encodeAlloc(gpa, health_mod.HealthCheckRequest{ .service = "svc" }, .{});
    defer gpa.free(req);
    const sid = try timedCall(&peer, "/grpc.health.v1.Health/Watch", "1S", &.{req});
    try runOffline(&peer, &router);
    t.join();

    const r = peer.resp(sid);
    try testing.expectEqualStrings("4", r.trailer("grpc-status").?); // DEADLINE_EXCEEDED
    var got: std.ArrayList(health_mod.ServingStatus) = .empty;
    defer got.deinit(gpa);
    try healthStatuses(r, &got);
    try testing.expectEqualSlices(health_mod.ServingStatus, &.{.serving}, got.items);
}

test "sweep server: a handler that fails with status OK answers UNKNOWN, not a trap" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var router = defaultRouter();

    try peer.conn.sendPreface(&peer.wire);
    // `failImpl` takes the status code from `count`: 0 is `.ok`.
    const req = try encodeReq(gpa, .{ .text = "nope", .count = 0 });
    defer gpa.free(req);
    const sid = try startCall(&peer, "/echo.Echo/Fail", &.{req});
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("2", r.header("grpc-status").?);
}

test "a status message with spaces around it arrives whole" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "  indented: ", " ", "   ", "plain" }) |text| {
        errdefer std.debug.print("message \"{s}\"\n", .{text});
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var router = defaultRouter();
        try peer.conn.sendPreface(&peer.wire);
        const req = try encodeReq(gpa, .{ .text = text, .count = 7 });
        defer gpa.free(req);
        const sid = try startCall(&peer, "/echo.Echo/Fail", &.{req});
        try runOffline(&peer, &router);
        var buf: [64]u8 = undefined;
        const got = status_mod.decodeMessage(peer.resp(sid).header("grpc-message").?, &buf);
        try testing.expectEqualStrings(text, got);
    }
}

// ── the server's own clocks and counts for a request ────────────────────────

/// A raw method that sets the deadline the test names, takes it away again
/// when told to, and counts the messages it was given.
const ReceiveClock = struct {
    var within: u64 = 0;
    var then_off: bool = false;
    var got: usize = 0;

    fn run(c: *server.Call) anyerror!void {
        got = 0;
        c.setReceiveDeadline(within);
        if (then_off) c.setReceiveDeadline(0);
        while (try c.receive()) |_| got += 1;
    }
};

const clock_service: server.Service = .{
    .name = "clock.Svc",
    .methods = &.{server.Method.raw("Within", ReceiveClock.run)},
};

const ClockedRun = struct {
    /// `grpc-status` of the answer.
    status: u8,
    /// How often the server read the clock.
    readings: u64,
};

/// One call without a `grpc-timeout`, on a clock that moves a second at
/// every reading: what the server does at its n-th reading is what it does n
/// seconds in. `joined` sends every message in one DATA frame.
fn clockedCall(path: []const u8, msgs: []const []const u8, joined: bool, options: server.Options) !ClockedRun {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa);
    defer peer.deinit();
    var fake: FakeClock = .{ .step = std.time.ns_per_s };
    const began = fake.ns;
    var router: server.Router = .{ .gpa = gpa, .services = &.{ echo_service, mut_service, clock_service } };
    router.options = options;
    router.options.clock = fake.clock();
    try peer.conn.sendPreface(&peer.wire);
    var sid: u31 = undefined;
    if (joined) {
        var all: std.ArrayList(u8) = .empty;
        defer all.deinit(gpa);
        for (msgs) |m| {
            const framed = try frame.encodeAlloc(gpa, m);
            defer gpa.free(framed);
            try all.appendSlice(gpa, framed);
        }
        sid = try peer.conn.startStream(&peer.wire, &grpcFields(path), false);
        try peer.conn.sendData(&peer.wire, sid, all.items, true);
    } else {
        sid = try startCall(&peer, path, msgs);
    }
    try runOffline(&peer, &router);
    const r = peer.resp(sid);
    const st = r.trailer("grpc-status") orelse r.header("grpc-status").?;
    return .{
        .status = try std.fmt.parseInt(u8, st, 10),
        .readings = (fake.ns - began) / std.time.ns_per_s,
    };
}

test "request_timeout_ns: the request of a unary or server-streaming call is late at the server's time for it, and a method that reads a stream has no such clock" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(u64, 60 * std.time.ns_per_s), (server.Options{}).request_timeout_ns);

    const blob: [300]u8 = @splat('a');
    const req = try encodeReq(gpa, .{ .text = "slow", .blob = &blob });
    defer gpa.free(req);

    for ([_][]const u8{ "/echo.Echo/Unary", "/echo.Echo/ServerStream" }) |path| {
        errdefer std.debug.print("path {s}\n", .{path});
        // The request comes in reads of 64 octets. One reading of the clock
        // sets the deadline, then each read of the request looks at it once.
        var o: server.Options = .{ .read_chunk = 64, .request_timeout_ns = std.time.ns_per_hour };
        const free = try clockedCall(path, &.{req}, false, o);
        try testing.expectEqual(@as(u8, 0), free.status);
        try testing.expect(free.readings >= 4);
        const looks = free.readings - 1;

        // The last look comes `looks` seconds after the deadline was set: a
        // time of that many seconds is over then, one second more is not.
        o.request_timeout_ns = looks * std.time.ns_per_s;
        try testing.expectEqual(@as(u8, 4), (try clockedCall(path, &.{req}, false, o)).status); // DEADLINE_EXCEEDED
        o.request_timeout_ns = (looks + 1) * std.time.ns_per_s;
        try testing.expectEqual(@as(u8, 0), (try clockedCall(path, &.{req}, false, o)).status);

        // 0: no clock, and none is read.
        o.request_timeout_ns = 0;
        const none = try clockedCall(path, &.{req}, false, o);
        try testing.expectEqual(@as(u8, 0), none.status);
        try testing.expectEqual(@as(u64, 0), none.readings);
    }

    for ([_][]const u8{ "/echo.Echo/ClientStream", "/echo.Echo/Bidi", "/echo.Echo/Raw" }) |path| {
        errdefer std.debug.print("path {s}\n", .{path});
        const r = try clockedCall(path, &.{ req, req }, false, .{ .read_chunk = 64, .request_timeout_ns = std.time.ns_per_s });
        try testing.expectEqual(@as(u8, 0), r.status);
        try testing.expectEqual(@as(u64, 0), r.readings);
    }
}

test "Call.setReceiveDeadline: a read past it fails the call, a message that is here is still handed over, and 0 takes it away" {
    // Both messages come in one DATA frame and one read. The deadline is set
    // at the first reading of the clock, two seconds ahead; the first
    // `receive` looks a second in and reads both, the second has its message
    // already, the third looks two seconds in. Neither a `grpc-timeout` nor
    // `enforce_deadline` has a say.
    ReceiveClock.within = 2 * std.time.ns_per_s;
    ReceiveClock.then_off = false;
    const late = try clockedCall("/clock.Svc/Within", &.{ "one", "two" }, true, .{ .enforce_deadline = false });
    try testing.expectEqual(@as(u8, 4), late.status);
    try testing.expectEqual(@as(usize, 2), ReceiveClock.got);
    try testing.expectEqual(@as(u64, 3), late.readings);

    ReceiveClock.then_off = true;
    const off = try clockedCall("/clock.Svc/Within", &.{ "one", "two" }, true, .{});
    try testing.expectEqual(@as(u8, 0), off.status);
    try testing.expectEqual(@as(usize, 2), ReceiveClock.got);
    try testing.expectEqual(@as(u64, 1), off.readings);

    ReceiveClock.within = 0;
    ReceiveClock.then_off = false;
    const never = try clockedCall("/clock.Svc/Within", &.{ "one", "two" }, true, .{});
    try testing.expectEqual(@as(u8, 0), never.status);
    try testing.expectEqual(@as(u64, 0), never.readings);
}

test "max_call_ns: a call's deadline is the earlier of its client's and the server's, and is enforced as the client's is" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(u64, 0), (server.Options{}).max_call_ns);

    const req = try encodeReq(gpa, .{});
    defer gpa.free(req);
    const cases = [_]struct { timeout: ?[]const u8, max_s: u64, left_ms: i32 }{
        .{ .timeout = null, .max_s = 0, .left_ms = -1 },
        .{ .timeout = null, .max_s = 5, .left_ms = 5_000 },
        .{ .timeout = "2S", .max_s = 5, .left_ms = 2_000 },
        .{ .timeout = "5S", .max_s = 5, .left_ms = 5_000 },
        .{ .timeout = "10S", .max_s = 5, .left_ms = 5_000 },
        .{ .timeout = "10S", .max_s = 0, .left_ms = 10_000 },
    };
    for (cases) |cs| {
        errdefer std.debug.print("timeout {?s}, max {d} s\n", .{ cs.timeout, cs.max_s });
        var peer: TestPeer = .init(gpa);
        defer peer.deinit();
        var fake: FakeClock = .{}; // stands still: what is left is exact
        var router = defaultRouter();
        router.options.clock = fake.clock();
        router.options.max_call_ns = cs.max_s * std.time.ns_per_s;
        try peer.conn.sendPreface(&peer.wire);
        const sid = if (cs.timeout) |t|
            try timedCall(&peer, "/echo.Echo/Deadline", t, &.{req})
        else
            try startCall(&peer, "/echo.Echo/Deadline", &.{req});
        try runOffline(&peer, &router);
        try testing.expectEqual(cs.left_ms, try replyIndex(gpa, peer.resp(sid)));
    }

    // On a clock that moves a second at every reading: set at the first, not
    // over at the second (before the handler), over at the third (its read).
    const ended = try clockedCall("/mut.Svc/RecvOnly", &.{"a"}, false, .{ .max_call_ns = 2 * std.time.ns_per_s });
    try testing.expectEqual(@as(u8, 4), ended.status);
    try testing.expectEqual(@as(u64, 3), ended.readings);
    // `enforce_deadline` off leaves it to the handler, as the client's.
    const left = try clockedCall("/mut.Svc/RecvOnly", &.{"a"}, false, .{
        .max_call_ns = 2 * std.time.ns_per_s,
        .enforce_deadline = false,
    });
    try testing.expectEqual(@as(u8, 0), left.status);
}

test "max_request_messages: the message after the last one allowed fails the call RESOURCE_EXHAUSTED" {
    try testing.expectEqual(@as(usize, 0), (server.Options{}).max_request_messages);
    const three = [_][]const u8{ "a", "bb", "ccc" };
    try testing.expectEqual(@as(u8, 0), (try clockedCall("/mut.Svc/Count", &three, false, .{})).status);
    try testing.expectEqual(@as(u8, 0), (try clockedCall("/mut.Svc/Count", &three, false, .{ .max_request_messages = 3 })).status);
    try testing.expectEqual(@as(u8, 8), (try clockedCall("/mut.Svc/Count", &three, false, .{ .max_request_messages = 2 })).status);
    try testing.expectEqual(@as(u8, 8), (try clockedCall("/mut.Svc/Count", &three, true, .{ .max_request_messages = 1 })).status);
}
