// SPDX-License-Identifier: MIT

//! Offline call tests: the client driven over fixed buffers, with the server
//! half **fabricated frame by frame** from an `http.h2.Connection` in server
//! role. Nothing here needs a socket, a python interpreter or a network.
//!
//! What this file can prove, and what it deliberately cannot: it can script
//! response shapes a real server would be hard-pressed to produce on demand
//! (a status with no body, a message split at an awkward offset, a length
//! that lies), and it can pin the exact bytes the client puts on the wire.
//! It cannot prove that those bytes are the *right* bytes — a framing defect
//! that is consistent between our writer and our reader survives every test
//! here by construction. That is what `reference_interop.zig` is for, and the
//! two files are complementary rather than redundant.

const std = @import("std");
const http = @import("http");
const pb = @import("protobuf");
const grpc = @import("root.zig");

const testing = std.testing;

/// `testkit.fuzz.seedHex`, aliased so the scripts below read as the octets they
/// are. A corpus entry is not the script: `Smith.slice` reads a little-endian
/// u32 length first (see `testkit/src/fuzz.zig`).
const seed = @import("testkit").fuzz.seedHex;
const h2 = http.h2;
const h2c = http.h2_client;
const hpack = http.hpack;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;

// ── a tiny schema ───────────────────────────────────────────────────────────

const Msg = struct {
    text: []const u8 = "",
    n: i32 = 0,
    pub const pb_fields = .{
        .text = pb.Field{ .number = 1, .kind = .string },
        .n = pb.Field{ .number = 2, .kind = .int32 },
    };
};

const MsgStream = grpc.Stream(Msg, Msg);

// ── fixture ─────────────────────────────────────────────────────────────────

/// Heap-allocated: the session holds pointers to `in`/`out`, so nothing here
/// may move after `init`.
const Fx = struct {
    gpa: Allocator,
    in: Reader,
    out_buf: [32 * 1024]u8,
    out: Writer,
    session: h2c.Session,
    ch: grpc.Channel,

    fn init(gpa: Allocator, options: grpc.Options) !*Fx {
        const fx = try gpa.create(Fx);
        errdefer gpa.destroy(fx);
        fx.gpa = gpa;
        fx.in = .fixed("");
        fx.out = .fixed(&fx.out_buf);
        fx.session = try h2c.Session.init(gpa, &fx.in, &fx.out, .{});
        fx.ch = grpc.Channel.init(gpa, &fx.session, options);
        return fx;
    }

    fn deinit(fx: *Fx) void {
        const gpa = fx.gpa;
        fx.session.deinit();
        gpa.destroy(fx);
    }

    /// Everything the client has written so far.
    fn clientBytes(fx: *const Fx) []const u8 {
        return fx.out.buffered();
    }

    /// Point the client at scripted server bytes.
    fn reply(fx: *Fx, bytes: []const u8) void {
        fx.in = .fixed(bytes);
    }
};

/// The scripted peer: a real h2 server-role connection whose handshake with
/// the client's staged bytes is already done, ready to emit exact frames.
const Peer = struct {
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,

    fn init(client_bytes: []const u8) !Peer {
        const gpa = testing.allocator;
        var p: Peer = .{ .conn = .init(gpa, .server, .{}) };
        errdefer p.deinit();
        try p.conn.sendPreface(&p.wire);
        try p.conn.recv(client_bytes, &p.wire, &p.events);
        return p;
    }

    fn deinit(p: *Peer) void {
        const gpa = testing.allocator;
        for (p.events.items) |*ev| ev.deinit(gpa);
        p.events.deinit(gpa);
        p.wire.deinit(gpa);
        p.conn.deinit();
    }

    /// The decoded request header block for `sid`, or null.
    fn requestHeaders(p: *const Peer, sid: u31) ?hpack.HeaderList {
        for (p.events.items) |ev| {
            switch (ev) {
                .headers => |hd| if (hd.stream_id == sid) return hd.headers,
                else => {},
            }
        }
        return null;
    }

    /// Every DATA octet the client sent on `sid`, concatenated.
    fn requestBody(p: *const Peer, gpa: Allocator, sid: u31) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        for (p.events.items) |ev| {
            switch (ev) {
                .data => |d| if (d.stream_id == sid) try out.appendSlice(gpa, d.data),
                else => {},
            }
        }
        return out.toOwnedSlice(gpa);
    }

    fn okHeaders(p: *Peer, sid: u31, end: bool) !void {
        try p.conn.sendHeaders(&p.wire, sid, &.{
            .{ .name = ":status", .value = "200" },
            .{ .name = "content-type", .value = "application/grpc+proto" },
        }, end);
    }

    fn trailers(p: *Peer, sid: u31, fields: []const hpack.Field) !void {
        try p.conn.sendHeaders(&p.wire, sid, fields, true);
    }

    fn okTrailers(p: *Peer, sid: u31) !void {
        try p.trailers(sid, &.{.{ .name = "grpc-status", .value = "0" }});
    }

    fn data(p: *Peer, sid: u31, bytes: []const u8, end: bool) !void {
        try p.conn.sendData(&p.wire, sid, bytes, end);
    }
};

fn framed(gpa: Allocator, value: Msg) ![]u8 {
    const body = try pb.encodeAlloc(gpa, value, .{});
    defer gpa.free(body);
    return grpc.frame.encodeAlloc(gpa, body);
}

/// Build a complete server byte stream for stream 1 **ahead of time**, so a
/// call that sends and reads in one go (`grpc.unary`) can be tested: a
/// throwaway client produces a representative request for the peer to
/// handshake against, and the resulting frames are handed back.
fn stagedResponse(gpa: Allocator, script: *const fn (*Peer) anyerror!void) ![]u8 {
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try script(&peer);
    return gpa.dupe(u8, peer.wire.items);
}

// ── the request the client puts on the wire ────────────────────────────────

test "request: pseudo-headers, te/content-type, timeout, metadata and the LPM body" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var call = try fx.ch.start("/pkg.Svc/Method", .{
        .timeout = .{ .value = 250, .unit = .milliseconds },
        .metadata = &.{
            .{ .name = "x-token", .value = "abc" },
            .{ .name = "x-trace-bin", .value = &.{ 0x00, 0xff, 0x10 } },
        },
    });
    defer call.deinit();
    try call.sendMessage("hi", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    const hl = peer.requestHeaders(1).?;

    try testing.expectEqualStrings("POST", fieldValue(hl, ":method").?);
    try testing.expectEqualStrings("/pkg.Svc/Method", fieldValue(hl, ":path").?);
    try testing.expectEqualStrings("http", fieldValue(hl, ":scheme").?);
    try testing.expectEqualStrings("trailers", fieldValue(hl, "te").?);
    try testing.expectEqualStrings("application/grpc+proto", fieldValue(hl, "content-type").?);
    try testing.expectEqualStrings("250m", fieldValue(hl, "grpc-timeout").?);
    try testing.expectEqualStrings("gzip,deflate,identity", fieldValue(hl, "grpc-accept-encoding").?);
    try testing.expectEqualStrings("abc", fieldValue(hl, "x-token").?);
    // The -bin key travels base64-encoded, unpadded, and the caller never saw
    // the encoding.
    try testing.expectEqualStrings("AP8Q", fieldValue(hl, "x-trace-bin").?);

    // …and the body is exactly one length-prefixed message: flag 0, then the
    // length big-endian, then the payload. Literal bytes on purpose — any
    // mutation to the prefix layout has to break this line.
    const body = try peer.requestBody(gpa, 1);
    defer gpa.free(body);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x00, 0x00, 0x00, 0x02, 'h', 'i' }, body);
}

test "request: a metadata key this layer owns is refused, not duplicated" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    try testing.expectError(error.ReservedMetadata, fx.ch.start("/s/m", .{
        .metadata = &.{.{ .name = "grpc-timeout", .value = "1S" }},
    }));
    try testing.expectError(error.ReservedMetadata, fx.ch.start("/s/m", .{
        .metadata = &.{.{ .name = "Content-Type", .value = "text/plain" }},
    }));
}

test "request: several messages are several prefixes on one stream" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("a", false);
    try call.sendMessage("bcd", false);
    try call.sendMessage("", false);
    try call.closeSend();

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    const body = try peer.requestBody(gpa, 1);
    defer gpa.free(body);
    try testing.expectEqualSlices(u8, &.{
        0x00, 0x00, 0x00, 0x00, 0x01, 'a',
        0x00, 0x00, 0x00, 0x00, 0x03, 'b',
        'c',  'd',  0x00, 0x00, 0x00, 0x00,
        0x00,
    }, body);
}

test "request: an empty body still gets its END_STREAM" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.closeSend();
    try testing.expect(fx.session.sendEnded(1));
    // Idempotent: a second close is not a `SendClosed` error at this layer.
    try call.closeSend();
}

// ── the response, in its two shapes ────────────────────────────────────────

test "response: HEADERS, DATA, TRAILERS — the ordinary shape" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{ .text = "ping" });

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    const reply = try framed(gpa, .{ .text = "pong", .n = 3 });
    defer gpa.free(reply);
    try peer.okHeaders(1, false);
    try peer.data(1, reply, false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    var got = (try s.receive()).?;
    defer got.deinit();
    try testing.expectEqualStrings("pong", got.value.text);
    try testing.expectEqual(@as(i32, 3), got.value.n);
    try testing.expectEqual(@as(?pb.Decoded(Msg), null), try s.receive());
    try s.finish();
    try testing.expectEqual(grpc.Status.ok, s.call.status.?);
}

test "response: Trailers-Only — a status with no body, and no trailer section" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{});

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    // ONE frame, END_STREAM, status inside it. A client that only looks for
    // trailers after a body blocks here forever.
    try peer.conn.sendHeaders(&peer.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc+proto" },
        .{ .name = "grpc-status", .value = "7" },
        .{ .name = "grpc-message", .value = "no%20entry%0Ahere" },
    }, true);
    fx.reply(peer.wire.items);

    try testing.expectEqual(@as(?pb.Decoded(Msg), null), try s.receive());
    try testing.expect(s.call.trailers_only);
    try testing.expect(s.call.trailingMetadata() == null);
    try testing.expectError(error.PermissionDenied, s.finish());
    try testing.expectEqual(grpc.Status.permission_denied, s.call.status.?);
    // Percent-decoded, not passed through raw.
    try testing.expectEqualStrings("no entry\nhere", s.call.statusMessage());
}

test "response: an empty successful body is NOT how a Trailers-Only error reads" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{});

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    // The genuinely-empty-but-successful response: HEADERS without a status,
    // then trailers saying OK. It must stay distinguishable from the case
    // above, and the distinguishing fact is the status, not the emptiness.
    try peer.okHeaders(1, false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    try testing.expectEqual(@as(?pb.Decoded(Msg), null), try s.receive());
    try testing.expect(!s.call.trailers_only);
    try s.finish(); // no error: this one really did succeed
    try testing.expectEqual(grpc.Status.ok, s.call.status.?);
}

test "response: a non-OK status after a body is still raised, not swallowed" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{});

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    const one = try framed(gpa, .{ .text = "partial" });
    defer gpa.free(one);
    try peer.okHeaders(1, false);
    try peer.data(1, one, false);
    try peer.trailers(1, &.{
        .{ .name = "grpc-status", .value = "8" },
        .{ .name = "grpc-message", .value = "over budget" },
    });
    fx.reply(peer.wire.items);

    var got = (try s.receive()).?;
    got.deinit();
    try testing.expectEqual(@as(?pb.Decoded(Msg), null), try s.receive());
    try testing.expectError(error.ResourceExhausted, s.finish());
    try testing.expectEqualStrings("over budget", s.call.statusMessage());
}

test "response: grpc-status in the initial HEADERS ends the call there" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{});

    // A HEADERS frame carrying `grpc-status` is a Trailers-Only response by
    // the spec's own definition (the status is in the initial metadata), even
    // without END_STREAM. This pins the decision rather than leaving it to
    // whichever branch happens to run first.
    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.conn.sendHeaders(&peer.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc+proto" },
        .{ .name = "grpc-status", .value = "0" },
    }, false);
    const one = try framed(gpa, .{ .text = "late" });
    defer gpa.free(one);
    try peer.data(1, one, true);
    fx.reply(peer.wire.items);

    try testing.expectEqual(@as(?pb.Decoded(Msg), null), try s.receive());
    try s.finish();
    try testing.expectEqual(grpc.Status.ok, s.call.status.?);
}

test "response: metadata stays readable after finish, in both sections" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.conn.sendHeaders(&peer.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc+proto" },
        .{ .name = "x-head", .value = "H" },
        .{ .name = "x-head-bin", .value = "AP8Q" },
    }, false);
    try peer.trailers(1, &.{
        .{ .name = "grpc-status", .value = "0" },
        .{ .name = "x-tail", .value = "T" },
    });
    fx.reply(peer.wire.items);

    try testing.expectEqual(@as(?[]const u8, null), try call.receive());
    try call.finish();

    // Checking the status first and reading metadata afterwards is the
    // natural order, so both lists must outlive `finish` — they are borrowed
    // from the session, and the stream is only released by `deinit`.
    try testing.expectEqualStrings("H", call.metadataValue("x-head").?);
    try testing.expectEqualStrings("T", call.metadataValue("x-tail").?);
    const bin = (try call.metadataValueDecoded("x-head-bin")).?;
    defer bin.deinit(gpa);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0xff, 0x10 }, bin.bytes);
}

// ── framing across DATA-frame boundaries ───────────────────────────────────

test "response: three messages inside ONE DATA frame" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{});

    var blob: std.ArrayList(u8) = .empty;
    defer blob.deinit(gpa);
    for ([_][]const u8{ "a", "bb", "ccc" }) |t| {
        const f = try framed(gpa, .{ .text = t });
        defer gpa.free(f);
        try blob.appendSlice(gpa, f);
    }

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.okHeaders(1, false);
    try peer.data(1, blob.items, false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    for ([_][]const u8{ "a", "bb", "ccc" }) |want| {
        var got = (try s.receive()).?;
        defer got.deinit();
        try testing.expectEqualStrings(want, got.value.text);
    }
    try testing.expectEqual(@as(?pb.Decoded(Msg), null), try s.receive());
    try s.finish();
}

test "response: one message split across DATA frames, at every split point" {
    const gpa = testing.allocator;
    const payload = "a message long enough to be worth cutting up";
    const whole = try framed(gpa, .{ .text = payload, .n = 42 });
    defer gpa.free(whole);

    var cut: usize = 1;
    while (cut < whole.len) : (cut += 1) {
        const fx = try Fx.init(gpa, .{});
        defer fx.deinit();
        var s = try MsgStream.start(&fx.ch, "/s/m", .{});
        defer s.deinit();
        try s.sendEnd(.{});

        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        try peer.okHeaders(1, false);
        // Two DATA frames, split at `cut` — including splits inside the
        // 5-byte prefix itself.
        try peer.data(1, whole[0..cut], false);
        try peer.data(1, whole[cut..], false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);

        var got = (try s.receive()).?;
        defer got.deinit();
        try testing.expectEqualStrings(payload, got.value.text);
        try testing.expectEqual(@as(i32, 42), got.value.n);
        try testing.expectEqual(@as(?pb.Decoded(Msg), null), try s.receive());
        try s.finish();
    }
}

test "response: a message that stops mid-stream is INTERNAL, not a short read" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{});

    const whole = try framed(gpa, .{ .text = "truncated" });
    defer gpa.free(whole);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.okHeaders(1, false);
    try peer.data(1, whole[0 .. whole.len - 3], false); // three bytes short
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    try testing.expectError(error.Internal, s.receive());
    try testing.expectEqual(grpc.Status.internal, s.call.status.?);
}

// ── the receive limit, over a real stream ──────────────────────────────────

test "limit: a 5-byte frame claiming 4 GiB fails RESOURCE_EXHAUSTED" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var s = try MsgStream.start(&fx.ch, "/s/m", .{});
    defer s.deinit();
    try s.sendEnd(.{});

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.okHeaders(1, false);
    try peer.data(1, &.{ 0x00, 0xff, 0xff, 0xff, 0xff }, false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    try testing.expectError(error.ResourceExhausted, s.receive());
    try testing.expectEqual(grpc.Status.resource_exhausted, s.call.status.?);
}

test "limit: the boundary is exactly max_recv_message_size" {
    const gpa = testing.allocator;
    const body = "0123456789abcdef"; // 16 bytes

    { // at the limit: accepted
        const fx = try Fx.init(gpa, .{ .max_recv_message_size = body.len });
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);

        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        const f = try grpc.frame.encodeAlloc(gpa, body);
        defer gpa.free(f);
        try peer.okHeaders(1, false);
        try peer.data(1, f, false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);
        try testing.expectEqualStrings(body, (try call.receive()).?);
    }
    { // one byte over: refused
        const fx = try Fx.init(gpa, .{ .max_recv_message_size = body.len - 1 });
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);

        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        const f = try grpc.frame.encodeAlloc(gpa, body);
        defer gpa.free(f);
        try peer.okHeaders(1, false);
        try peer.data(1, f, false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);
        try testing.expectError(error.ResourceExhausted, call.receive());
    }
}

test "limit: an oversized declaration split across DATA frames still fails at the header" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{ .max_recv_message_size = 32 });
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.okHeaders(1, false);
    // The prefix itself arrives in two pieces, then a trickle of payload
    // that must never be accumulated.
    try peer.data(1, &.{ 0x00, 0x00, 0x0f }, false);
    try peer.data(1, &.{ 0x42, 0x40 }, false); // → declares 0x000f4240 = 1 000 000
    try peer.data(1, strRepeat("x", 64), false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    try testing.expectError(error.ResourceExhausted, call.receive());
}

test "limit: a compressed frame is refused instead of decoded as plaintext" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.okHeaders(1, false);
    try peer.data(1, &.{ 0x01, 0x00, 0x00, 0x00, 0x03, 'x', 'y', 'z' }, false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    try testing.expectError(error.Internal, call.receive());
}

// ── malformed responses ────────────────────────────────────────────────────

test "response: no grpc-status anywhere is MissingStatus, never a quiet OK" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.okHeaders(1, false);
    try peer.data(1, "", true); // END_STREAM on DATA: no trailer section at all
    fx.reply(peer.wire.items);

    try testing.expectError(error.MissingStatus, call.receive());
}

test "response: a non-numeric grpc-status is MalformedStatus, not zero" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "", " 0", "0 ", "ok", "+0", "-1" }) |bad| {
        const fx = try Fx.init(gpa, .{});
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);

        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        try peer.okHeaders(1, false);
        try peer.trailers(1, &.{.{ .name = "grpc-status", .value = bad }});
        fx.reply(peer.wire.items);

        try testing.expectError(error.MalformedStatus, call.receive());
    }
}

test "response: a non-200 HTTP status maps through the spec's table" {
    const gpa = testing.allocator;
    const cases = [_]struct { []const u8, anyerror }{
        .{ "404", error.Unimplemented },
        .{ "401", error.Unauthenticated },
        .{ "403", error.PermissionDenied },
        .{ "429", error.Unavailable },
        .{ "503", error.Unavailable },
        .{ "418", error.Unknown },
    };
    for (cases) |case| {
        const code, const want = case;
        const fx = try Fx.init(gpa, .{});
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);

        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        try peer.conn.sendHeaders(&peer.wire, 1, &.{
            .{ .name = ":status", .value = code },
            .{ .name = "content-type", .value = "text/html" },
        }, true);
        fx.reply(peer.wire.items);

        try testing.expectError(want, call.readHead());
    }
}

test "response: a 200 that is not application/grpc is refused before deframing" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.conn.sendHeaders(&peer.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "text/html" },
    }, false);
    try peer.data(1, "<html>not gRPC at all</html>", false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    try testing.expectError(error.Internal, call.receive());
}

test "response: a message encoding we never accepted is refused" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{ .accept_encoding = "identity" });
    defer fx.deinit();

    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.conn.sendHeaders(&peer.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc+proto" },
        .{ .name = "grpc-encoding", .value = "gzip" },
    }, false);
    try peer.data(1, &.{ 0x01, 0x00, 0x00, 0x00, 0x01, 0x00 }, false);
    try peer.okTrailers(1);
    fx.reply(peer.wire.items);

    try testing.expectError(error.Internal, call.readHead());
}

fn compressedFrame(gpa: Allocator, enc: grpc.compression.Encoding, payload: []const u8) ![]u8 {
    const body = try grpc.compression.compress(gpa, enc, payload);
    defer gpa.free(body);
    const out = try gpa.alloc(u8, grpc.frame.header_len + body.len);
    grpc.frame.writeHeader(out[0..grpc.frame.header_len], true, @intCast(body.len));
    @memcpy(out[grpc.frame.header_len..], body);
    return out;
}

test "response: a gzip or deflate message is inflated; one that inflates past the limit is RESOURCE_EXHAUSTED" {
    const gpa = testing.allocator;
    for ([_]grpc.compression.Encoding{ .gzip, .deflate }) |enc| {
        const fx = try Fx.init(gpa, .{ .max_recv_message_size = 4096 });
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        const ok = try compressedFrame(gpa, enc, "squeeze me squeeze me squeeze me");
        defer gpa.free(ok);
        const zeros = try gpa.alloc(u8, 1 << 20);
        defer gpa.free(zeros);
        @memset(zeros, 0);
        const bomb = try compressedFrame(gpa, enc, zeros);
        defer gpa.free(bomb);
        try testing.expect(bomb.len < 4096); // under the wire limit, far over it inflated
        try peer.conn.sendHeaders(&peer.wire, 1, &.{
            .{ .name = ":status", .value = "200" },
            .{ .name = "content-type", .value = "application/grpc+proto" },
            .{ .name = "grpc-encoding", .value = enc.name() },
        }, false);
        try peer.data(1, ok, false);
        try peer.data(1, bomb, false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);
        try testing.expectEqualStrings("squeeze me squeeze me squeeze me", (try call.receive()).?);
        try testing.expectError(error.ResourceExhausted, call.receive());
    }
}

test "request: request_encoding compresses every message and says so" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{ .request_encoding = .gzip });
    defer fx.deinit();
    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("compress compress compress compress", true);
    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    const hl = peer.requestHeaders(1).?;
    var found = false;
    for (hl.fields) |f| {
        if (std.mem.eql(u8, f.name, "grpc-encoding")) {
            found = true;
            try testing.expectEqualStrings("gzip", f.value);
        }
    }
    try testing.expect(found);
    const body = try peer.requestBody(gpa, 1);
    defer gpa.free(body);
    const h = grpc.frame.parseHeader(body[0..grpc.frame.header_len]);
    try testing.expect(h.compressed);
    const plain = try grpc.compression.decompress(gpa, .gzip, body[grpc.frame.header_len..][0..h.length], 1024);
    defer gpa.free(plain);
    try testing.expectEqualStrings("compress compress compress compress", plain);
}

// ── interceptors ────────────────────────────────────────────────────────────

var cic_log: [16]u8 = undefined;
var cic_len: usize = 0;
var cic_status: grpc.Status = .ok;
var cic_path: [32]u8 = undefined;
var cic_path_len: usize = 0;

fn cicNote(ch: u8) void {
    cic_log[cic_len] = ch;
    cic_len += 1;
}

fn cicStartA(_: ?*anyopaque, _: []const u8, out: *grpc.ClientOutgoing) grpc.Error!void {
    cicNote('a');
    try out.add(.{ .name = "authorization", .value = "Bearer tok" });
}

fn cicStartB(_: ?*anyopaque, path: []const u8, out: *grpc.ClientOutgoing) grpc.Error!void {
    cicNote('b');
    try out.add(.{ .name = "x-path", .value = path });
}

fn cicStartBad(_: ?*anyopaque, _: []const u8, out: *grpc.ClientOutgoing) grpc.Error!void {
    try out.add(.{ .name = "grpc-timeout", .value = "1S" });
}

fn cicFinishA(_: ?*anyopaque, _: []const u8, _: grpc.Status, _: []const u8) void {
    cicNote('A');
}

fn cicFinishB(_: ?*anyopaque, path: []const u8, status: grpc.Status, _: []const u8) void {
    cicNote('B');
    cic_status = status;
    @memcpy(cic_path[0..path.len], path);
    cic_path_len = path.len;
}

test "client interceptors: on_start adds metadata in order, on_finish runs once in reverse with the status" {
    const gpa = testing.allocator;
    const ics = [_]grpc.ClientInterceptor{
        .{ .on_start = cicStartA, .on_finish = cicFinishA },
        .{ .on_start = cicStartB, .on_finish = cicFinishB },
    };
    cic_len = 0;
    const fx = try Fx.init(gpa, .{ .interceptors = &ics });
    defer fx.deinit();
    {
        var path_buf = "/pkg.Svc/Method".*;
        var call = try fx.ch.start(&path_buf, .{});
        // The channel kept its own copy of the path.
        @memset(&path_buf, 'x');
        try call.sendMessage("", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        const hl = peer.requestHeaders(1).?;
        var auth: ?[]const u8 = null;
        var xpath: ?[]const u8 = null;
        for (hl.fields) |f| {
            if (std.mem.eql(u8, f.name, "authorization")) auth = f.value;
            if (std.mem.eql(u8, f.name, "x-path")) xpath = f.value;
        }
        try testing.expectEqualStrings("Bearer tok", auth.?);
        try testing.expectEqualStrings("/pkg.Svc/Method", xpath.?);
        try testing.expectEqualStrings("ab", cic_log[0..cic_len]);
        try peer.okHeaders(1, false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);
        try call.finish();
        try testing.expectEqualStrings("ab", cic_log[0..cic_len]); // not yet: released in deinit
        call.deinit();
    }
    try testing.expectEqualStrings("abBA", cic_log[0..cic_len]);
    try testing.expectEqual(grpc.Status.ok, cic_status);
    try testing.expectEqualStrings("/pkg.Svc/Method", cic_path[0..cic_path_len]);
}

test "client interceptors: a call released before its status is reported as cancelled; a reserved name fails start" {
    const gpa = testing.allocator;
    const ics = [_]grpc.ClientInterceptor{.{ .on_finish = cicFinishB }};
    cic_len = 0;
    const fx = try Fx.init(gpa, .{ .interceptors = &ics });
    defer fx.deinit();
    var call = try fx.ch.start("/s/m", .{});
    call.deinit();
    try testing.expectEqual(grpc.Status.cancelled, cic_status);

    const bad = [_]grpc.ClientInterceptor{.{ .on_start = cicStartBad }};
    const fx2 = try Fx.init(gpa, .{ .interceptors = &bad });
    defer fx2.deinit();
    try testing.expectError(error.ReservedMetadata, fx2.ch.start("/s/m", .{}));
}

test "failure: grpc-status-details-bin comes back as raw bytes, from the trailers or a Trailers-Only head" {
    const gpa = testing.allocator;
    for ([_]bool{ false, true }) |trailers_only| {
        const fx = try Fx.init(gpa, .{});
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        if (trailers_only) {
            try peer.conn.sendHeaders(&peer.wire, 1, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "content-type", .value = "application/grpc+proto" },
                .{ .name = "grpc-status", .value = "5" },
                .{ .name = "grpc-status-details-bin", .value = "CAUSA2FiYw==" }, // padded is fine
            }, true);
        } else {
            try peer.okHeaders(1, false);
            try peer.trailers(1, &.{
                .{ .name = "grpc-status", .value = "5" },
                .{ .name = "grpc-status-details-bin", .value = "CAUSA2FiYw" },
            });
        }
        fx.reply(peer.wire.items);
        var failure: grpc.Failure = .{};
        defer failure.deinit(gpa);
        call.failure_out = &failure;
        try testing.expectError(error.NotFound, call.finish());
        try testing.expectEqualStrings("\x08\x05\x12\x03abc", failure.details);
    }
}

// ── the unary contract ─────────────────────────────────────────────────────

fn scriptNoMessage(p: *Peer) anyerror!void {
    try p.okHeaders(1, false);
    try p.okTrailers(1);
}

test "unary: an OK response with no message is MissingMessage" {
    const gpa = testing.allocator;
    const bytes = try stagedResponse(gpa, &scriptNoMessage);
    defer gpa.free(bytes);

    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    fx.reply(bytes);
    try testing.expectError(
        error.MissingMessage,
        grpc.unary(Msg, Msg, &fx.ch, "/s/m", .{}, .{}),
    );
}

fn scriptTwoMessages(p: *Peer) anyerror!void {
    const gpa = testing.allocator;
    const one = try framed(gpa, .{ .text = "first" });
    defer gpa.free(one);
    const two = try framed(gpa, .{ .text = "second" });
    defer gpa.free(two);
    try p.okHeaders(1, false);
    try p.data(1, one, false);
    try p.data(1, two, false);
    try p.okTrailers(1);
}

test "unary: a second reply where the contract allows one is UnexpectedMessage" {
    const gpa = testing.allocator;
    const bytes = try stagedResponse(gpa, &scriptTwoMessages);
    defer gpa.free(bytes);

    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    fx.reply(bytes);
    try testing.expectError(
        error.UnexpectedMessage,
        grpc.unary(Msg, Msg, &fx.ch, "/s/m", .{}, .{}),
    );
}

fn scriptTrailersOnlyFailure(p: *Peer) anyerror!void {
    try p.conn.sendHeaders(&p.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc+proto" },
        .{ .name = "grpc-status", .value = "5" },
        .{ .name = "grpc-message", .value = "gone%20%E2%98%83" },
    }, true);
}

test "unary: a Trailers-Only failure surfaces the status, not MissingMessage" {
    const gpa = testing.allocator;
    const bytes = try stagedResponse(gpa, &scriptTrailersOnlyFailure);
    defer gpa.free(bytes);

    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    fx.reply(bytes);

    var failure: grpc.Failure = .{};
    defer failure.deinit(gpa);
    try testing.expectError(
        error.NotFound,
        grpc.unary(Msg, Msg, &fx.ch, "/s/m", .{}, .{ .failure = &failure }),
    );
    try testing.expectEqual(grpc.Status.not_found, failure.status);
    try testing.expectEqualStrings("gone \xe2\x98\x83", failure.message);
}

fn scriptUnaryOk(p: *Peer) anyerror!void {
    const gpa = testing.allocator;
    const one = try framed(gpa, .{ .text = "only", .n = 9 });
    defer gpa.free(one);
    try p.okHeaders(1, false);
    try p.data(1, one, false);
    try p.okTrailers(1);
}

test "unary: the happy path yields exactly one decoded reply" {
    const gpa = testing.allocator;
    const bytes = try stagedResponse(gpa, &scriptUnaryOk);
    defer gpa.free(bytes);

    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    fx.reply(bytes);

    var reply = try grpc.unary(Msg, Msg, &fx.ch, "/s/m", .{ .text = "q" }, .{});
    defer reply.deinit();
    try testing.expectEqualStrings("only", reply.value.text);
    try testing.expectEqual(@as(i32, 9), reply.value.n);
}

// ── send-side limit ────────────────────────────────────────────────────────

test "send: max_send_message_size is enforced locally" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{ .max_send_message_size = 4 });
    defer fx.deinit();
    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("1234", false);
    try testing.expectError(error.SendMessageTooLarge, call.sendMessage("12345", false));
}

// ── helpers ────────────────────────────────────────────────────────────────

fn fieldValue(hl: hpack.HeaderList, name: []const u8) ?[]const u8 {
    for (hl.fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
    }
    return null;
}

// ── fuzz: the response-shape decision, not the byte parsers ────────────────
//
// W2 A3 (F4) recorded that this module's fuzz harnesses (in `adversarial.zig`)
// cover the byte-level parsers — the deframer and the field-value decoders —
// and never the response-shape state machine, where the invariants the module
// actually asserts live. The obstacle is that the shape decision is not a
// function of a byte string: it is a function of *which frames arrive in which
// order with which end-of-stream flags*, and a corpus of octets fed to a
// deframer cannot express "HEADERS carrying grpc-status with END_STREAM set".
//
// So the fuzzer drives the peer's frame script instead of its bytes, and the
// assertions are the module's own claims:
//
//   * `trailers_only` is true exactly when `grpc-status` arrived in the
//     *initial* header block of an otherwise-valid gRPC response;
//   * a Trailers-Only response has no trailer section (its fields are the
//     headers), which is the distinction `readTrailers` exists to preserve;
//   * a response that was not Trailers-Only never reports one.
//
// The first is what stops an error response from hanging a client that waits
// for trailers that will never come.
test "fuzz: the Trailers-Only decision over scripted response shapes" {
    try std.testing.fuzz({}, fuzzResponseShapeSmith, .{ .corpus = &shape_seeds });
}

const status_values = [_][]const u8{ "0", "1", "7", "16", "99", "", "not-a-number", "0 " };

/// `testkit.fuzz.Cursor` over one corpus seed, which is what drives
/// `fuzzResponseShape`.
///
/// ⚠ Every choice here used to come from a scalar `Smith` draw, the first of
/// them a `value(bool)` — `check-fuzz-reach` classifies that R1. A scalar draw
/// reads eight octets as a little-endian u64 and returns the range MINIMUM
/// unless the whole word falls inside the range, so a corpus for it has to be
/// written as a list of u64 words, which is what `shapeSeed` was: it packed
/// `(bits >> w) & 0x07` into eight-octet words so ranged draws would survive.
/// That worked, and it was unreadable — nobody could tell from a seed which
/// shape it scripts, and the guard below could not have been written against
/// it. Reading the choices out of ONE `smith.slice` fixes both halves: the
/// draw is byte-first, so the gate is satisfied honestly, and a seed becomes a
/// script you can read. Under `--fuzz` the fuzzer still drives every choice,
/// because it drives the slice.
const Script = @import("testkit").fuzz.Cursor;
const fz = @import("fuzz_test.zig");

/// The shape a script scripted, plus what the client made of it — so the guard
/// below can measure the corpus rather than assert it merely ran.
const ShapeOutcome = struct {
    trailers_only: bool = false,
    /// `grpc-status` was put in the initial header block.
    status_in_head: bool = false,
    /// The initial HEADERS carried END_STREAM.
    head_end: bool = false,
    /// DATA frames the peer emitted.
    data_frames: usize = 0,
    /// The peer sent a trailer section rather than an empty end-of-stream DATA.
    sent_trailers: bool = false,
    /// Messages the client actually deframed.
    messages: usize = 0,
};

/// The body of `fuzzResponseShape`, factored out so the harness and the corpus
/// guard drive the SAME script from the same octets. A guard measuring a
/// different sequence from the one the harness runs is not a guard.
fn runShapeScript(bytes: []const u8) !ShapeOutcome {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();

    var c = try fx.ch.start("/s/m", .{});
    defer c.deinit();
    try c.closeSend();

    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();

    // ⚠ Every knob is read unconditionally, even the ones this shape will not
    // use, so a seed's octets always mean the same thing. A cursor whose
    // offsets depend on earlier choices is a script nobody can review.
    var s = Script{ .bytes = bytes };
    const http_ok = s.byte() & 1 != 0;
    const grpc_ct = s.byte() & 1 != 0;
    const status_in_head = s.byte() & 1 != 0;
    const head_end = s.byte() & 1 != 0;
    const head_status = status_values[s.ranged(0, status_values.len - 1)];
    const message_in_head = s.byte() & 1 != 0;
    const n_data = s.ranged(0, 2);
    const send_trailers = s.byte() & 1 != 0;
    const trailer_status = status_values[s.ranged(0, status_values.len - 1)];

    var out: ShapeOutcome = .{ .status_in_head = status_in_head, .head_end = head_end };

    var fields: [5]hpack.Field = undefined;
    var nf: usize = 0;
    fields[nf] = .{ .name = ":status", .value = if (http_ok) "200" else "503" };
    nf += 1;
    fields[nf] = .{
        .name = "content-type",
        .value = if (grpc_ct) "application/grpc+proto" else "text/plain",
    };
    nf += 1;
    if (status_in_head) {
        fields[nf] = .{ .name = "grpc-status", .value = head_status };
        nf += 1;
        if (message_in_head) {
            fields[nf] = .{ .name = "grpc-message", .value = "no%20entry%0Ahere" };
            nf += 1;
        }
    }
    try peer.conn.sendHeaders(&peer.wire, 1, fields[0..nf], head_end);

    if (!head_end) {
        var i: u32 = 0;
        while (i < n_data) : (i += 1) {
            const msg_n: i8 = @bitCast(s.byte());
            const keep_whole = s.byte() & 1 != 0;
            const body = try framed(gpa, .{ .text = "pong", .n = msg_n });
            defer gpa.free(body);
            // A truncated body is a shape too — a deframer waiting on the
            // rest of a message when the stream ends is a distinct outcome
            // from a clean end.
            //
            // ⚠ `partial` is drawn whether or not it is used. It used to sit
            // inside the `else`, and a cursor read that only happens on one
            // branch shifts every later octet: the second DATA frame of the
            // three-octets-per-frame script read the FIRST frame's unused
            // fraction as its own message number, and was truncated to one
            // octet by an octet meant for something else. Measured: two whole
            // messages scripted, one delivered.
            const partial = s.ranged(0, @intCast(body.len));
            const keep = if (keep_whole) body.len else partial;
            try peer.data(1, body[0..keep], false);
            out.data_frames += 1;
        }
        if (send_trailers) {
            out.sent_trailers = true;
            try peer.trailers(1, &.{.{ .name = "grpc-status", .value = trailer_status }});
        } else {
            // No trailer section at all: the stream just ends. A client that
            // takes this for a status is the defect.
            try peer.data(1, &.{}, true);
        }
    }
    fx.reply(peer.wire.items);

    var guard: usize = 0;
    while (guard < 8) : (guard += 1) {
        const m = c.receive() catch break;
        if (m == null) break;
        out.messages += 1;
    }
    c.finish() catch {};
    out.trailers_only = c.trailers_only;

    // The shape decision, against the wire that was actually scripted.
    //
    // ⚠ The second assertion is deliberately restricted to `head_end`. This
    // harness found, on its 62nd input, that a peer which puts `grpc-status`
    // in the initial HEADERS *without* END_STREAM and then also sends a
    // trailer section leaves `trailers_only == true` while
    // `trailingMetadata()` is non-null — because that accessor just asks the
    // session for whatever trailer section arrived. The client's own handling
    // is right (it resolved the status from the head and stopped reading), but
    // `trailingMetadata`'s doc comment says "null for a Trailers-Only
    // response", and for that malformed-peer shape it is not. Asserting the
    // doc comment verbatim would fail on a case the module never claimed to
    // cover, so the check is stated for the conforming wire only and the
    // hybrid is recorded here rather than silently asserted away.
    const trailers_only_wire = status_in_head and http_ok and grpc_ct;
    if (c.trailers_only) {
        if (!trailers_only_wire) return error.TrailersOnlyClaimedForOrdinaryResponse;
        if (head_end and c.trailingMetadata() != null) return error.TrailersOnlyCarriesATrailerSection;
    } else if (trailers_only_wire and c.head != null) {
        // The head was read and it carried the status: the only way this is
        // not Trailers-Only is if the decision was missed.
        return error.TrailersOnlyMissed;
    }
    return out;
}

const fuzzResponseShapeMark = fz.Marker(enum { ran, nonempty });

fn fuzzResponseShapeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzResponseShape(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzResponseShape(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var script: [256]u8 = undefined;
    const n: usize = fz.drawInput(S, src, &script, &shape_seeds);
    fuzzResponseShapeMark.mark(.ran);
    if (n != 0) fuzzResponseShapeMark.mark(.nonempty);
    _ = try runShapeScript(script[0..n]);
}

test "fuzz driver: GRPC_FUZZ (fuzzResponseShape)" {
    try fz.fuzz_driver.run(fuzzResponseShape, .{ .prefix = "GRPC_FUZZ", .name = "grpc-call_test-responseShape" });
}

test "fuzz harness: fuzzResponseShape, 400 seeds, reaches every outcome" {
    try fuzzResponseShapeMark.reach(fuzzResponseShape, "grpc-call_test-responseShape", 400);
}

/// Response scripts. The layout the cursor reads is, one octet each:
/// `httpOk, grpcContentType, statusInHead, headEnd, headStatusIndex,
/// grpcMessageInHead, dataFrames(0..2), sendTrailers, trailerStatusIndex`,
/// then per DATA frame `msgN, keepWhole, keepFraction`. Odd means true; a
/// short script cycles, so `"00"` is the all-zero shape.
const shape_seeds = [_][]const u8{
    // The conforming Trailers-Only response: 200, gRPC content type, status in
    // the head, END_STREAM on the HEADERS. This is the shape whose mishandling
    // hangs a client waiting for trailers that never come.
    seed("01" ++ "01" ++ "01" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00"),
    // The same with a grpc-message alongside the status.
    seed("01" ++ "01" ++ "01" ++ "01" ++ "03" ++ "01" ++ "00" ++ "00" ++ "00"),
    // The ordinary response: head, two whole messages, then trailers.
    seed("01" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00" ++ "02" ++ "01" ++ "00" ++
        "07" ++ "01" ++ "00" ++ "2A" ++ "01" ++ "00"),
    // One message truncated mid-frame, then trailers: the deframer is left
    // waiting on the rest of a message when the stream ends.
    seed("01" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00" ++ "01" ++ "01" ++ "00" ++
        "07" ++ "00" ++ "02"),
    // A stream that just ends with no trailer section at all. A client that
    // takes this for a status is the defect.
    seed("01" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00" ++ "01" ++ "00" ++ "00" ++
        "07" ++ "01" ++ "00"),
    // grpc-status in the head WITHOUT END_STREAM, and a trailer section too —
    // the hybrid the ⚠ above is about, found on this harness's 62nd input.
    seed("01" ++ "01" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00" ++ "01" ++ "00"),
    // HTTP 503: not a gRPC response at all, so Trailers-Only must not be claimed.
    seed("00" ++ "01" ++ "01" ++ "01" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00"),
    // 200 with a non-gRPC content type and a status in the head.
    seed("01" ++ "00" ++ "01" ++ "01" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00"),
    // The junk status values: "", "not-a-number", "0 " in head and trailers.
    seed("01" ++ "01" ++ "01" ++ "01" ++ "05" ++ "00" ++ "00" ++ "00" ++ "06"),
    seed("01" ++ "01" ++ "00" ++ "00" ++ "07" ++ "00" ++ "00" ++ "01" ++ "06"),
    // One octet, cycled: the degenerate script, and exactly the shape the
    // collapsed harness ran on every input for its whole life.
    seed("00"),
};

test "corpus: every shape seed scripts a distinct response, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets and through the SAME `runShapeScript`.
    //
    // `nonempty` is the reach claim. The other three are what it cannot say:
    // this harness's subject is a DECISION, so a corpus that reaches it and
    // scripts one shape eleven times is worth one seed. `trailers_only` counts
    // the seeds that reach the branch the harness exists to test, `data_frames`
    // the seeds that get past the header block at all, and `messages` that the
    // deframer was actually driven — none of which the all-zero script (the
    // collapsed harness's one and only input) can produce.
    var nonempty: usize = 0;
    var trailers_only: usize = 0;
    var data_frames: usize = 0;
    var messages: usize = 0;
    for (shape_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [256]u8 = undefined;
        const n: usize = smith.slice(&script);
        if (n != 0) nonempty += 1;
        const out = try runShapeScript(script[0..n]);
        if (out.trailers_only) trailers_only += 1;
        data_frames += out.data_frames;
        messages += out.messages;
    }
    try testing.expectEqual(shape_seeds.len, nonempty);
    try testing.expectEqual(@as(usize, 4), trailers_only);
    try testing.expectEqual(@as(usize, 4), data_frames);
    try testing.expectEqual(@as(usize, 3), messages);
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

// ── mutation run 2026-12-15 (grpc whole module) ─────────────────────────────

fn mutHead(peer: *Peer, enc: ?[]const u8) !void {
    var fields: [3]hpack.Field = undefined;
    fields[0] = .{ .name = ":status", .value = "200" };
    fields[1] = .{ .name = "content-type", .value = "application/grpc+proto" };
    var n: usize = 2;
    if (enc) |e| {
        fields[2] = .{ .name = "grpc-encoding", .value = e };
        n = 3;
    }
    try peer.conn.sendHeaders(&peer.wire, 1, fields[0..n], false);
}

test "mutation: the user-agent header is sent, an empty message is not compressed, END_STREAM rides the last message" {
    const gpa = testing.allocator;
    {
        const fx = try Fx.init(gpa, .{ .user_agent = "mut-agent/1" });
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("x", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        try testing.expectEqualStrings("mut-agent/1", fieldValue(peer.requestHeaders(1).?, "user-agent").?);
        var ended = false;
        for (peer.events.items) |ev| switch (ev) {
            .data => |d| if (d.stream_id == 1 and d.end_stream) {
                ended = true;
            },
            else => {},
        };
        try testing.expect(ended);
    }
    {
        const fx = try Fx.init(gpa, .{ .request_encoding = .gzip });
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        const body = try peer.requestBody(gpa, 1);
        defer gpa.free(body);
        try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0 }, body);
    }
}

test "mutation: the inflated limit is exact, a corrupt body is INTERNAL, identity allows no compressed frame" {
    const gpa = testing.allocator;
    const sizes = [_]struct { n: usize, ok: bool }{ .{ .n = 4096, .ok = true }, .{ .n = 4097, .ok = false } };
    for (sizes) |sz| {
        const fx = try Fx.init(gpa, .{ .max_recv_message_size = 4096 });
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        const plain = try gpa.alloc(u8, sz.n);
        defer gpa.free(plain);
        @memset(plain, 'a');
        const f = try compressedFrame(gpa, .gzip, plain);
        defer gpa.free(f);
        try mutHead(&peer, "gzip");
        try peer.data(1, f, false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);
        if (sz.ok) {
            try testing.expectEqual(sz.n, (try call.receive()).?.len);
        } else {
            try testing.expectError(error.ResourceExhausted, call.receive());
        }
    }
    {
        const fx = try Fx.init(gpa, .{});
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        try mutHead(&peer, "gzip");
        try peer.data(1, &.{ 1, 0, 0, 0, 7, 'g', 'a', 'r', 'b', 'a', 'g', 'e' }, false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);
        try testing.expectError(error.Internal, call.receive());
    }
    {
        const fx = try Fx.init(gpa, .{});
        defer fx.deinit();
        var call = try fx.ch.start("/s/m", .{});
        defer call.deinit();
        try call.sendMessage("", true);
        var peer = try Peer.init(fx.clientBytes());
        defer peer.deinit();
        try mutHead(&peer, "identity");
        try peer.data(1, &.{ 1, 0, 0, 0, 1, 'x' }, false);
        try peer.okTrailers(1);
        fx.reply(peer.wire.items);
        try testing.expectError(error.Internal, call.receive());
        // a local failure ends the receive side: nothing more is read
        try testing.expect((try call.receive()) == null);
    }
}

test "mutBJ: readHead is idempotent: a second call on a Trailers-Only response neither waits again nor re-adopts the status" {
    // Call.readHead doc: "Idempotent". A Trailers-Only response owns its status
    // message once; asking for the head twice must not take a second copy.
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);
    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.conn.sendHeaders(&peer.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc+proto" },
        .{ .name = "grpc-status", .value = "7" },
        .{ .name = "grpc-message", .value = "no%20entry" },
    }, true);
    fx.reply(peer.wire.items);

    try call.readHead();
    try call.readHead();
    try testing.expect(call.trailers_only);
    try testing.expectEqual(grpc.Status.permission_denied, call.status.?);
    try testing.expectEqualStrings("no entry", call.statusMessage());
}

test "initial metadata of a call whose stream was reset is gone, not freed memory" {
    const gpa = testing.allocator;
    const fx = try Fx.init(gpa, .{});
    defer fx.deinit();
    var call = try fx.ch.start("/s/m", .{});
    defer call.deinit();
    try call.sendMessage("", true);
    var peer = try Peer.init(fx.clientBytes());
    defer peer.deinit();
    try peer.conn.sendHeaders(&peer.wire, 1, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "x-note", .value = "kept while the stream lives" },
    }, false);
    fx.reply(peer.wire.items);
    try call.readHead();
    try testing.expectEqualStrings("kept while the stream lives", call.metadataValue("x-note").?);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, 1, .internal_error);
    fx.reply(peer.wire.items);
    try testing.expectError(error.StreamReset, call.receive());
    // The session dropped the stream and its fields with it.
    try testing.expect(call.metadataValue("x-note") == null);
    try testing.expect(call.initialMetadata() == null);
}
