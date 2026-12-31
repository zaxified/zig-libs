// SPDX-License-Identifier: MIT

//! The stream table: rules of RFC 9000 §2 to §4, the bounds of the design (rows 6 to 9 and 21),
//! memory, allocation failure and the scheduler.

const std = @import("std");
const testing = std.testing;
const frame = @import("frame.zig");
const streams_mod = @import("streams.zig");
const transport_params = @import("transport_params.zig");
const Pool = @import("pool.zig").Pool;
const Streams = streams_mod.Streams;
const Config = streams_mod.Config;
const Record = streams_mod.Record;
const Event = streams_mod.Event;
const StreamId = streams_mod.StreamId;
const TransportError = @import("error_code.zig").TransportError;

fn sid(v: u62) StreamId {
    return @fromBackingInt(v);
}

fn data(v: u62, offset: u62, bytes: []const u8, fin: bool) frame.Frame {
    return .{ .stream = .{ .id = sid(v), .offset = offset, .data = bytes, .fin = fin } };
}

fn ok(s: *Streams, f: frame.Frame) !void {
    try testing.expectEqual(null, try s.onFrame(f, 8));
}

fn expectFault(code: TransportError, s: *Streams, f: frame.Frame) !void {
    // The type as received is the caller's: it comes back untouched.
    const got = (try s.onFrame(f, 0x0f)) orelse return error.NoFault;
    try testing.expectEqual(code, got.code);
    try testing.expectEqual(@as(u62, 0x0f), got.frame_type);
}

const big_peer: transport_params.Parameters = .{
    .initial_max_data = 1 << 30,
    .initial_max_stream_data_bidi_local = 1 << 20,
    .initial_max_stream_data_bidi_remote = 1 << 20,
    .initial_max_stream_data_uni = 1 << 20,
    .initial_max_streams_bidi = 1000,
    .initial_max_streams_uni = 1000,
};

/// One end with a peer that allows a lot.
const One = struct {
    pool: Pool,
    s: Streams,

    fn init(o: *One, gpa: std.mem.Allocator, side: streams_mod.Side, config: Config) void {
        o.pool = Pool.init(gpa, .{});
        o.s = Streams.init(&o.pool, side, config);
        o.s.setPeerLimits(&big_peer);
    }

    fn deinit(o: *One) void {
        o.s.deinit();
        o.pool.deinit();
    }
};

const Sent = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,
    record: Record = .empty,
    frames: [streams_mod.max_frames_per_packet]frame.Frame = undefined,
    n: usize = 0,

    fn write(p: *Sent, s: *Streams, max: usize) !void {
        const w = try s.writeFrames(p.buf[0..max], 0, 0);
        p.len = w.len;
        p.record = w.record;
        p.n = 0;
        try testing.expectEqual(w.len == 0, w.record.isEmpty());
        if (w.len == 0) return;
        var it = frame.Iterator.init(p.buf[0..w.len]);
        while (try it.next()) |f| {
            p.frames[p.n] = f;
            p.n += 1;
        }
    }

    fn expectKinds(p: *const Sent, want: []const frame.Kind) !void {
        try testing.expectEqual(want.len, p.n);
        for (want, p.frames[0..p.n]) |w, f| try testing.expectEqual(w, @as(frame.Kind, f));
    }
};

/// Writes one packet of at most `max` octets and reports it acknowledged.
fn flushOne(s: *Streams, p: *Sent, max: usize) !void {
    try p.write(s, max);
    try s.onAcked(p.record);
}

fn drainEvents(s: *Streams) void {
    while (s.event()) |_| {}
}

fn expectEvents(s: *Streams, want: []const Event) !void {
    for (want) |w| try testing.expectEqual(w, s.event() orelse return error.MissingEvent);
    try testing.expectEqual(null, s.event());
}

// Stream ids: 0 client bidi, 1 server bidi, 2 client uni, 3 server uni.

test "direction and existence of a stream (§19)" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    // Our unidirectional stream only sends, theirs only receives.
    _ = try s.openStream(.uni); // 3
    _ = try s.openStream(.bidi); // 1
    try expectFault(.stream_state_error, s, data(3, 0, "x", false));
    try expectFault(.stream_state_error, s, .{ .reset_stream = .{ .id = sid(3), .code = 1, .final_size = 0 } });
    try expectFault(.stream_state_error, s, .{ .stream_data_blocked = .{ .id = sid(3), .limit = 0 } });
    try expectFault(.stream_state_error, s, .{ .stop_sending = .{ .id = sid(2), .code = 1 } });
    try expectFault(.stream_state_error, s, .{ .max_stream_data = .{ .id = sid(2), .max = 1 } });
    // A stream of ours that was not opened.
    for ([_]u62{ 5, 7 }) |id| {
        try expectFault(.stream_state_error, s, .{ .max_stream_data = .{ .id = sid(id), .max = 1 } });
        try expectFault(.stream_state_error, s, .{ .stop_sending = .{ .id = sid(id), .code = 1 } });
    }
    try expectFault(.stream_state_error, s, data(5, 0, "x", false));
    try ok(s, data(1, 0, "x", false));
    try ok(s, .{ .stop_sending = .{ .id = sid(3), .code = 1 } });
    // Frames this module has nothing to do with.
    try ok(s, .ping);
    try ok(s, .{ .data_blocked = 5 });
    try ok(s, .{ .streams_blocked = .{ .dir = .bidi, .limit = 5 } });
}

test "row 6: the peer's stream count is limited, the limit counts streams not ids" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_streams_bidi = 3, .max_streams_uni = 2 });
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(8, 0, "x", false));
    try expectFault(.stream_limit_error, s, data(12, 0, "x", false));
    try ok(s, data(6, 0, "x", false));
    try expectFault(.stream_limit_error, s, data(10, 0, "x", false));
    try expectFault(.stream_limit_error, s, data(std.math.maxInt(u62) - 3, 0, "", false));
    // Opening 8 opened 0 and 4 too, without state for them.
    try testing.expectEqual(@as(usize, 1), s.kinds[0].list.items.len);
    try expectEvents(s, &.{ .{ .stream_opened = .bidi }, .{ .stream_opened = .uni }, .{ .readable = sid(8) }, .{ .readable = sid(6) } });
    for ([_]u62{ 0, 4, 8 }) |want| try testing.expectEqual(sid(want), (try s.acceptStream(.bidi)).?);
    try testing.expectEqual(null, try s.acceptStream(.bidi));
    try testing.expectEqual(@as(usize, 3), s.kinds[0].list.items.len);
}

test "row 7: every frame that opens a stream meets the same limit" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_streams_bidi = 1 });
    defer o.deinit();
    const s = &o.s;
    const beyond = [_]frame.Frame{
        data(4, 0, "x", false),
        .{ .reset_stream = .{ .id = sid(4), .code = 1, .final_size = 0 } },
        .{ .stop_sending = .{ .id = sid(4), .code = 1 } },
        .{ .max_stream_data = .{ .id = sid(4), .max = 1 } },
        .{ .stream_data_blocked = .{ .id = sid(4), .limit = 1 } },
    };
    for (beyond) |f| try expectFault(.stream_limit_error, s, f);
    try testing.expectEqual(@as(u64, 0), s.kinds[0].next);
    // And at the limit each of them opens.
    for (beyond) |f| {
        var p: One = undefined;
        p.init(testing.allocator, .server, .{ .max_streams_bidi = 2 });
        defer p.deinit();
        try ok(&p.s, f);
        try testing.expectEqual(@as(u64, 2), p.s.kinds[0].next);
        try testing.expectEqual(Event{ .stream_opened = .bidi }, p.s.event().?);
    }
}

test "row 8: one gap more than the window allows closes with INTERNAL_ERROR" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    for (0..1000) |i| try ok(&o.s, data(0, @intCast(2 * i + 1), "x", false));
    try testing.expectEqual(@as(u32, 1000), o.s.takeTinyFragments());
    try testing.expectEqual(@as(u32, 0), o.s.takeTinyFragments());
    try expectFault(.internal_error, &o.s, data(0, 2500, "x", false));
}

test "row 9: one octet over the stream's or the connection's limit" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 150, .stream_data_bidi_remote = 100, .stream_data_uni = 60 });
    defer o.deinit();
    const s = &o.s;
    const x: [101]u8 = @splat('x');
    try expectFault(.flow_control_error, s, data(0, 0, x[0..101], false));
    try expectFault(.flow_control_error, s, data(0, 101, "", false));
    try ok(s, data(0, 99, "x", false));
    try expectFault(.flow_control_error, s, data(2, 0, x[0..61], false));
    // 100 used by stream 0: 50 are left for stream 4.
    try expectFault(.flow_control_error, s, data(4, 50, "x", false));
    try ok(s, data(4, 49, "x", false));
    // Data below what was counted costs nothing.
    try ok(s, data(0, 0, x[0..100], false));
    try expectFault(.flow_control_error, s, data(2, 0, "x", false));
    try expectFault(.flow_control_error, s, .{ .reset_stream = .{ .id = sid(2), .code = 0, .final_size = 1 } });
    try expectFault(.flow_control_error, s, .{ .reset_stream = .{ .id = sid(0), .code = 0, .final_size = 101 } });
}

test "an empty frame without FIN uses no credit, however often it comes" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 150, .stream_data_bidi_remote = 100 });
    defer o.deinit();
    const s = &o.s;
    for (0..3) |_| try ok(s, data(0, 100, "", false));
    try testing.expectEqual(@as(u64, 0), s.recv_high);
    try expectEvents(s, &.{.{ .stream_opened = .bidi }});
}

test "final size: a FIN, a RESET_STREAM and data have to agree (§4.5)" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(0, 0, "abcd", false));
    try expectFault(.final_size_error, s, .{ .reset_stream = .{ .id = sid(0), .code = 0, .final_size = 3 } });
    try expectFault(.final_size_error, s, data(0, 0, "abc", true));
    try ok(s, data(0, 6, "", true));
    try expectFault(.final_size_error, s, data(0, 6, "x", false));
    try expectFault(.final_size_error, s, .{ .reset_stream = .{ .id = sid(0), .code = 0, .final_size = 7 } });
    try ok(s, .{ .reset_stream = .{ .id = sid(0), .code = 9, .final_size = 6 } });
    // After the reset the size still holds.
    try expectFault(.final_size_error, s, data(0, 4, "abc", false));
    try ok(s, data(0, 4, "ef", false));
    try expectFault(.final_size_error, s, .{ .reset_stream = .{ .id = sid(0), .code = 0, .final_size = 5 } });
}

test "receive: readable, peek, consume, and the end of the stream" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(2, 3, "def", false));
    try expectEvents(s, &.{.{ .stream_opened = .uni }});
    try ok(s, data(2, 0, "abc", false));
    try ok(s, data(2, 6, "g", false));
    // Once, until handled.
    try expectEvents(s, &.{.{ .readable = sid(2) }});
    try testing.expectEqualStrings("abcdefg", (try s.peek(sid(2))).bytes);
    // Received and not read is of what is held.
    try testing.expectEqual(7, s.holds());
    s.consume(sid(2), 7);
    try testing.expectEqual(0, s.holds());
    try testing.expectEqual(null, s.event());
    // A FIN after everything was read is news.
    try ok(s, data(2, 7, "", true));
    try expectEvents(s, &.{.{ .readable = sid(2) }});
    const got = try s.peek(sid(2));
    try testing.expect(got.fin and got.bytes.len == 0);
    // The same FIN again is not.
    try ok(s, data(2, 7, "", true));
    try testing.expectEqual(null, s.event());
    _ = try s.acceptStream(.uni);
    s.consume(sid(2), 0);
    try testing.expectError(error.UnknownStream, s.peek(sid(2)));
    // A closed stream takes late frames without a word.
    try ok(s, data(2, 0, "abc", false));
    try ok(s, data(2, 100, "abc", true));
    try testing.expectEqual(null, s.event());
    try testing.expectError(error.UnknownStream, s.peek(sid(6)));
    try testing.expectError(error.UnknownStream, s.peek(try s.openStream(.uni)));
}

test "RESET_STREAM received: event once, data dropped, credit back" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 1000, .stream_data_bidi_remote = 800 });
    defer o.deinit();
    const s = &o.s;
    const x: [300]u8 = @splat('x');
    try ok(s, data(0, 0, &x, false));
    s.consume(sid(0), 100);
    try ok(s, .{ .reset_stream = .{ .id = sid(0), .code = 7, .final_size = 700 } });
    try testing.expectEqual(@as(usize, 0), o.pool.used);
    try testing.expectError(error.Reset, s.peek(sid(0)));
    s.consume(sid(0), 5);
    try testing.expectEqual(@as(u64, 700), s.consumed);
    var p: Sent = .{};
    try flushOne(s, &p, 100);
    try p.expectKinds(&.{.max_data});
    try testing.expectEqual(@as(u62, 1700), p.frames[0].max_data);
    try expectEvents(s, &.{ .{ .stream_opened = .bidi }, .{ .stream_reset = .{ .id = sid(0), .code = 7 } } });
    // A second copy changes nothing.
    try ok(s, .{ .reset_stream = .{ .id = sid(0), .code = 8, .final_size = 700 } });
    try testing.expectEqual(null, s.event());
    try testing.expectEqual(@as(u64, 700), s.consumed);
}

test "RESET_STREAM after everything was read is ignored" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(0, 0, "abc", false));
    s.consume(sid(0), 3);
    try ok(s, data(0, 3, "", true));
    try ok(s, .{ .reset_stream = .{ .id = sid(0), .code = 7, .final_size = 3 } });
    try expectEvents(s, &.{ .{ .stream_opened = .bidi }, .{ .readable = sid(0) } });
    try testing.expect((try s.peek(sid(0))).fin);
}

test "stopSending: STOP_SENDING out, later data counted and dropped" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 1000 });
    defer o.deinit();
    const s = &o.s;
    const x: [300]u8 = @splat('x');
    try ok(s, data(0, 0, &x, false));
    s.stopSending(sid(0), 42);
    s.stopSending(sid(0), 43);
    try testing.expectEqual(@as(usize, 0), o.pool.used);
    try testing.expectError(error.UnknownStream, s.peek(sid(0)));
    s.consume(sid(0), 10);
    try testing.expectEqual(@as(u64, 300), s.consumed);
    try ok(s, data(0, 300, &x, false));
    try testing.expectEqual(@as(u64, 600), s.consumed);
    try testing.expectEqual(@as(usize, 0), o.pool.used);
    var p: Sent = .{};
    try p.write(s, 100);
    try p.expectKinds(&.{ .max_data, .stop_sending });
    try testing.expectEqual(@as(u62, 42), p.frames[1].stop_sending.code);
    // Lost: sent again.
    try s.onLost(p.record);
    try p.write(s, 100);
    try p.expectKinds(&.{ .max_data, .stop_sending });
    // The size becomes known; STOP_SENDING still has to arrive (RFC 9000 §3.5).
    try ok(s, data(0, 600, "", true));
    try s.onLost(p.record);
    try p.write(s, 100);
    try p.expectKinds(&.{ .max_data, .stop_sending });
    // Reading on after giving up ends nothing early.
    s.consume(sid(0), 0);
    try testing.expect(!s.kinds[0].list.items[0].flags.recv_done);
    try s.onAcked(p.record);
    try testing.expect(s.kinds[0].list.items[0].flags.recv_done);
}

test "stopSending with the size already known, and after a reset from the peer" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(2, 0, "abc", true));
    _ = try s.acceptStream(.uni);
    drainEvents(s);
    s.stopSending(sid(2), 1);
    var p: Sent = .{};
    try p.write(s, 100);
    // Nothing to stop; only the credit for the closed stream.
    try p.expectKinds(&.{.max_streams});
    try testing.expectEqual(@as(usize, 0), s.kinds[2].list.items.len);
    try ok(s, .{ .reset_stream = .{ .id = sid(6), .code = 1, .final_size = 4 } });
    _ = try s.acceptStream(.uni);
    s.stopSending(sid(6), 1);
    try testing.expectEqual(Event{ .stream_opened = .uni }, s.event().?);
    try testing.expectEqual(null, s.event());
    try testing.expectEqual(@as(usize, 0), s.kinds[2].list.items.len);
}

test "STOP_SENDING received: reset with the same code, writes refused" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const id = try s.openStream(.bidi);
    try testing.expectEqual(@as(usize, 5), try s.write(id, "hello"));
    var p: Sent = .{};
    try p.write(s, 100);
    try ok(s, .{ .stop_sending = .{ .id = id, .code = 11 } });
    try testing.expectError(error.Stopped, s.write(id, "more"));
    try testing.expectError(error.Stopped, s.writeBorrowed(id, "more", .{}));
    try testing.expectError(error.Stopped, s.finish(id));
    s.reset(id, 99);
    try expectEvents(s, &.{.{ .stop_sending = .{ .id = id, .code = 11 } }});
    var q: Sent = .{};
    try q.write(s, 100);
    try q.expectKinds(&.{.reset_stream});
    try testing.expectEqual(@as(u62, 11), q.frames[0].reset_stream.code);
    try testing.expectEqual(@as(u62, 5), q.frames[0].reset_stream.final_size);
    // Reports about the data of a reset stream change nothing; the reset is sent until it arrives.
    try s.onLost(p.record);
    try s.onLost(q.record);
    try q.write(s, 100);
    try q.expectKinds(&.{.reset_stream});
    try s.onAcked(q.record);
    try testing.expect(s.kinds[0].list.items[0].flags.send_done);
    try q.write(s, 100);
    try testing.expectEqual(@as(usize, 0), q.n);
    // STOP_SENDING again changes nothing.
    try ok(s, .{ .stop_sending = .{ .id = id, .code = 12 } });
    try testing.expectEqual(null, s.event());
}

test "send: done once everything and the FIN were acknowledged, then STOP_SENDING and reset are ignored" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const id = try s.openStream(.uni);
    _ = try s.write(id, "hello");
    var a: Sent = .{};
    try a.write(s, 100);
    try s.finish(id);
    try s.finish(id);
    try testing.expectError(error.Finished, s.write(id, "x"));
    var b: Sent = .{};
    try b.write(s, 100);
    try testing.expectEqual(@as(usize, 1), b.n);
    try testing.expect(b.frames[0].stream.fin and b.frames[0].stream.data.len == 0);
    try s.onAcked(b.record);
    try testing.expectEqual(null, s.event());
    try s.onAcked(a.record);
    try ok(s, .{ .stop_sending = .{ .id = id, .code = 1 } });
    s.reset(id, 1);
    try expectEvents(s, &.{.{ .stream_done = id }});
    try testing.expectError(error.UnknownStream, s.write(id, "x"));
    try testing.expectError(error.UnknownStream, s.finish(id));
    try testing.expectEqual(@as(usize, 0), o.pool.used);
    try a.write(s, 100);
    try testing.expectEqual(@as(usize, 0), a.n);
    const theirs: StreamId = sid(3);
    try ok(s, data(3, 0, "x", false));
    try testing.expectError(error.UnknownStream, s.write(theirs, "x"));
    try testing.expectError(error.UnknownStream, s.finish(theirs));
}

test "a lost FIN and lost data go out again; a late report of a lost packet is ignored" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const id = try s.openStream(.uni);
    _ = try s.write(id, "abcdefgh");
    try s.finish(id);
    var a: Sent = .{};
    try a.write(s, 100);
    try s.onLost(a.record);
    // Spurious loss: the record is spent.
    try s.onAcked(a.record);
    try testing.expectEqual(null, s.event());
    var b: Sent = .{};
    try b.write(s, 100);
    try testing.expectEqualStrings("abcdefgh", b.frames[0].stream.data);
    try testing.expect(b.frames[0].stream.fin);
    // A probe: the same again, and the record stays good.
    try s.retransmit(b.record);
    var c: Sent = .{};
    try c.write(s, 100);
    try testing.expectEqualStrings("abcdefgh", c.frames[0].stream.data);
    try s.onAcked(b.record);
    try expectEvents(s, &.{.{ .stream_done = id }});
    try s.onLost(c.record);
    try s.onAcked(c.record);
    try testing.expectEqual(@as(u32, 0), s.desc_live);
}

test "flow control towards the peer: blocked frames once per limit, a lower limit ignored" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    // Small limits instead of the generous ones.
    s.send_max = 0;
    s.send_max = 6;
    s.peer_uni = 4;
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    _ = try s.write(a, "0123456789");
    _ = try s.write(b, "0123456789");
    var p: Sent = .{};
    try p.write(s, 100);
    try p.expectKinds(&.{ .stream, .stream });
    try testing.expectEqualStrings("0123", p.frames[0].stream.data);
    try testing.expectEqualStrings("01", p.frames[1].stream.data);
    var q: Sent = .{};
    try q.write(s, 100);
    // a is blocked by its stream limit, b by the connection's.
    try q.expectKinds(&.{ .data_blocked, .stream_data_blocked });
    try testing.expectEqual(@as(u62, 6), q.frames[0].data_blocked);
    try testing.expectEqual(@as(u62, 4), q.frames[1].stream_data_blocked.limit);
    var r: Sent = .{};
    try r.write(s, 100);
    try testing.expectEqual(@as(usize, 0), r.n);
    try s.onLost(q.record);
    try r.write(s, 100);
    try r.expectKinds(&.{ .data_blocked, .stream_data_blocked });
    // Limits that do not rise change nothing.
    try ok(s, .{ .max_data = 5 });
    try ok(s, .{ .max_stream_data = .{ .id = a, .max = 3 } });
    try r.write(s, 100);
    try testing.expectEqual(@as(usize, 0), r.n);
    try ok(s, .{ .max_data = 100 });
    try ok(s, .{ .max_stream_data = .{ .id = a, .max = 8 } });
    try r.write(s, 100);
    // b stopped at 2 octets under its own limit of 4; a has room again up to 8.
    try r.expectKinds(&.{ .stream, .stream });
    try testing.expectEqualStrings("4567", r.frames[0].stream.data);
    try testing.expectEqualStrings("23", r.frames[1].stream.data);
}

test "windows: MAX_STREAM_DATA and MAX_DATA when half is used, growth when it happens fast" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 1600, .max_data_window = 10_000, .stream_data_uni = 1000, .max_stream_window = 3000 });
    defer o.deinit();
    const s = &o.s;
    var x: [3000]u8 = @splat('x');
    try ok(s, data(2, 0, x[0..500], false));
    var p: Sent = .{};
    try p.write(s, 100);
    // Nothing was consumed: no new limit.
    try testing.expectEqual(@as(usize, 0), p.n);
    s.consume(sid(2), 500);
    try p.write(s, 100);
    try testing.expectEqual(@as(usize, 0), p.n);
    try ok(s, data(2, 500, x[0..1], false));
    s.consume(sid(2), 1);
    try p.write(s, 100);
    try p.expectKinds(&.{.max_stream_data});
    try testing.expectEqual(@as(u62, 1501), p.frames[0].max_stream_data.max);
    var lost = p.record;
    try s.onLost(lost);
    try p.write(s, 100);
    try testing.expectEqual(@as(u62, 1501), p.frames[0].max_stream_data.max);
    lost = p.record;
    try ok(s, data(2, 501, x[0..499], false));
    try ok(s, data(2, 1000, x[0..501], false));
    // The connection has room for one window of 1600 so far.
    try expectFault(.flow_control_error, s, data(6, 0, x[0..100], false));
    s.consume(sid(2), 2000);
    // The update before was at time 0 and this one is inside two round trips: the stream's
    // window doubles, and the connection's follows.
    const w = try s.writeFrames(&p.buf, 100, 1000);
    var it = frame.Iterator.init(p.buf[0..w.len]);
    try testing.expectEqual(@as(u62, 3101), (try it.next()).?.max_data);
    try testing.expectEqual(@as(u62, 3501), (try it.next()).?.max_stream_data.max);
    try testing.expectEqual(null, try it.next());
    try p.write(s, 100);
    try p.expectKinds(&.{.max_data});
    try testing.expectEqual(@as(u62, 4501), p.frames[0].max_data);
    // A lost update that a later one replaced is not sent again.
    try s.onLost(lost);
    try p.write(s, 100);
    try testing.expectEqual(@as(usize, 0), p.n);
}

test "MAX_STREAMS: credit returns only for a stream that is fully finished" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_streams_bidi = 2 });
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(4, 0, "x", true));
    drainEvents(s);
    const a = (try s.acceptStream(.bidi)).?;
    var p: Sent = .{};
    // Read, but our side is open: no credit.
    s.consume(sid(4), 1);
    try ok(s, data(0, 0, "", true));
    drainEvents(s);
    s.consume(a, 0);
    try s.finish(a);
    try p.write(s, 100);
    try testing.expectEqual(@as(usize, 1), p.n);
    try testing.expectEqual(frame.Kind.stream, @as(frame.Kind, p.frames[0]));
    try s.onAcked(p.record);
    drainEvents(s);
    try testing.expectEqual(@as(usize, 1), s.kinds[0].list.items.len);
    try p.write(s, 100);
    try p.expectKinds(&.{.max_streams});
    try testing.expectEqual(@as(u62, 3), p.frames[0].max_streams.max);
    try s.onLost(p.record);
    try p.write(s, 100);
    try testing.expectEqual(@as(u62, 3), p.frames[0].max_streams.max);
    try ok(s, data(8, 0, "x", false));
    try expectFault(.stream_limit_error, s, data(12, 0, "x", false));
}

test "MAX_STREAMS waits for a quarter of the number while the peer has credit" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_streams_uni = 8 });
    defer o.deinit();
    const s = &o.s;
    var p: Sent = .{};
    for (0..2) |i| {
        try ok(s, data(@intCast(2 + 4 * i), 0, "x", true));
        const id = (try s.acceptStream(.uni)).?;
        drainEvents(s);
        s.consume(id, 1);
        try p.write(s, 100);
        try testing.expectEqual(i, p.n);
    }
    try testing.expectEqual(@as(u62, 10), p.frames[0].max_streams.max);
}

test "openStream: the peer's limit, STREAMS_BLOCKED once, streams_available" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.kinds[0].max = 1;
    try testing.expectEqual(sid(0), try s.openStream(.bidi));
    try testing.expectError(error.StreamLimit, s.openStream(.bidi));
    var p: Sent = .{};
    try p.write(s, 100);
    try p.expectKinds(&.{.streams_blocked});
    try testing.expectEqual(@as(u62, 1), p.frames[0].streams_blocked.limit);
    try testing.expectError(error.StreamLimit, s.openStream(.bidi));
    var q: Sent = .{};
    try q.write(s, 100);
    try testing.expectEqual(@as(usize, 0), q.n);
    try s.onLost(p.record);
    try q.write(s, 100);
    try q.expectKinds(&.{.streams_blocked});
    try ok(s, .{ .max_streams = .{ .dir = .bidi, .max = 1 } });
    try testing.expectEqual(null, s.event());
    try ok(s, .{ .max_streams = .{ .dir = .bidi, .max = 2 } });
    try s.onLost(q.record);
    try q.write(s, 100);
    try testing.expectEqual(@as(usize, 0), q.n);
    try expectEvents(s, &.{.{ .streams_available = .bidi }});
    try testing.expectEqual(sid(4), try s.openStream(.bidi));
}

test "row 21: the send caps, writable once, borrowed pieces not counted" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 3000, .send_conn_cap = 5000, .send_stream_share = 0 });
    defer o.deinit();
    const s = &o.s;
    const x: [6000]u8 = @splat('x');
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    try testing.expectEqual(@as(usize, 3000), try s.write(a, &x));
    try testing.expectEqual(@as(usize, 2000), try s.write(b, &x));
    try testing.expectEqual(@as(usize, 0), try s.write(b, &x));
    try testing.expectEqual(@as(usize, 6000), try s.writeBorrowed(b, &x, .{}));
    try testing.expectEqual(@as(u64, 5000), s.held);
    var p: Sent = .{};
    try p.write(s, 4096);
    var q: Sent = .{};
    try q.write(s, 4096);
    try testing.expectEqual(null, s.event());
    try s.onAcked(p.record);
    // 3000 octets of a are free: both short writers may go on, b against the connection's cap.
    try expectEvents(s, &.{ .{ .writable = a }, .{ .writable = b } });
    try s.onAcked(q.record);
    try testing.expectEqual(null, s.event());
}

fn ids(p: *const Sent, out: []u62) []const u62 {
    var n: usize = 0;
    for (p.frames[0..p.n]) |f| {
        out[n] = @backingInt(f.stream.id);
        n += 1;
    }
    return out[0..n];
}

/// The stream of each of the next `want.len` packets of one frame each.
fn expectOrder(s: *Streams, want: []const u62) !void {
    var p: Sent = .{};
    for (want) |w| {
        try flushOne(s, &p, 40);
        try testing.expectEqual(@as(usize, 1), p.n);
        try testing.expectEqual(w, @backingInt(p.frames[0].stream.id));
    }
}

test "priorities: urgency first, sequential by id, incremental in turns" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const x: [108]u8 = @splat('x');
    var id: [7]StreamId = undefined;
    for (&id) |*i| i.* = try s.openStream(.bidi); // 0 4 8 12 16 20 24
    for (id) |i| _ = try s.write(i, &x);
    s.setPriority(id[6], .{ .urgency = 0 });
    s.setPriority(id[2], .{ .urgency = 5, .incremental = true });
    s.setPriority(id[3], .{ .urgency = 5, .incremental = true });
    s.setPriority(id[5], .{ .urgency = 5 });
    s.setPriority(id[4], .{ .urgency = 5 });
    // 108 octets in packets of 40: 37, 36 and 35, three packets for one stream.
    try expectOrder(s, &.{ 24, 24, 24, 0, 0, 0, 4, 4, 4 });
    // Urgency 5: the two incremental ones and the sequential group take turns; in the group the
    // lower id goes first.
    // (The third frame of 8 counts towards the group's next turn although 8 is done by then.)
    try expectOrder(s, &.{ 8, 12, 16, 8, 12, 16, 8, 16, 12, 20, 20, 20 });
    var p: Sent = .{};
    try p.write(s, 100);
    try testing.expectEqual(@as(usize, 0), p.n);
}

test "sendProgress: what the peer has, and whether the rest waits for its turn or for the peer" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.peer_bidi_remote = 100;
    const a = try s.openStream(.bidi);
    const b = try s.openStream(.bidi);
    const x: [150]u8 = @splat('x');
    const Progress = streams_mod.SendProgress;
    try testing.expectEqual(Progress{ .given = 0, .acked = 0, .acked_all = 0, .waits = false, .turns = 0 }, s.sendProgress(a).?);
    _ = try s.write(a, x[0..30]);
    try s.finish(a);
    _ = try s.write(b, &x);
    try testing.expectEqual(Progress{ .given = 31, .acked = 0, .acked_all = 0, .waits = true, .turns = 0 }, s.sendProgress(a).?);
    // The first goes whole, the second had its turn and has more that could go.
    var one: Sent = .{};
    try one.write(s, 100);
    try testing.expectEqual(Progress{ .given = 31, .acked = 0, .acked_all = 0, .out_all = s.send_sent, .waits = false, .turns = 1 }, s.sendProgress(a).?);
    try testing.expect(s.out >= 30);
    try testing.expect(s.sendProgress(b).?.waits and s.sendProgress(b).?.turns == 0);
    // Now the second is at the end of what the peer lets it send: that is for the peer.
    var two: Sent = .{};
    try two.write(s, 200);
    try testing.expectEqual(Progress{ .given = 150, .acked = 0, .acked_all = 0, .out_all = 130, .waits = false, .turns = 1 }, s.sendProgress(b).?);
    // A gap in front counts for nothing yet.
    try s.onAcked(two.record);
    try testing.expectEqual(0, s.sendProgress(b).?.acked);
    try s.onLost(one.record);
    try testing.expect(s.sendProgress(a).?.waits and s.sendProgress(b).?.waits);
    var three: Sent = .{};
    try three.write(s, 200);
    try testing.expect(!s.sendProgress(a).?.waits and s.sendProgress(a).?.turns > 1 and s.sendProgress(b).?.turns > 1);
    try s.onAcked(three.record);
    try testing.expectEqual(100, s.sendProgress(b).?.acked);
    // All streams together, without the FIN, and those that are gone.
    try testing.expectEqual(130, s.sendProgress(b).?.acked_all);
    try testing.expectEqual(31, s.sendProgress(a).?.acked);
    try ok(s, .{ .max_stream_data = .{ .id = b, .max = 120 } });
    try testing.expect(s.sendProgress(b).?.waits);
    s.reset(b, 1);
    try testing.expectEqual(null, s.sendProgress(b));
    // Theirs alone, and never there.
    try testing.expectEqual(null, s.sendProgress(sid(3)));
    try testing.expectEqual(null, s.sendProgress(sid(400)));
}

test "sendProgress: what a reset gives up is under way no longer" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const a = try s.openStream(.bidi);
    _ = try s.write(a, "thirty octets that are on a way");
    const b = try s.openStream(.bidi);
    _ = try s.write(b, "and five more");
    var p: Sent = .{};
    try p.write(s, 200);
    try testing.expectEqual(31 + 13, s.sendProgress(b).?.out_all);
    s.reset(a, 1);
    try testing.expectEqual(13, s.sendProgress(b).?.out_all);
}

// Who writes "waited for its turn" must see that a stream got one, also when all it got was octets sent before and more
// of those are left: then nothing else about it changes.
test "sendProgress: a resend is a turn" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.peer_bidi_remote = 1000;
    const a = try s.openStream(.bidi);
    const x: [150]u8 = @splat('x');
    _ = try s.write(a, &x);
    var one: Sent = .{};
    try one.write(s, 200);
    try testing.expectEqual(1, s.sendProgress(a).?.turns);
    try s.onLost(one.record);
    var two: Sent = .{};
    try two.write(s, 100);
    try testing.expect(s.sendProgress(a).?.waits);
    try testing.expectEqual(2, s.sendProgress(a).?.turns);
}

test "priorities: a change moves a waiting stream, a sequential stream that gets data goes by id" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const a = try s.openStream(.bidi);
    const b = try s.openStream(.bidi);
    const c = try s.openStream(.bidi);
    _ = try s.write(c, "cc");
    _ = try s.write(a, "aa");
    _ = try s.write(b, "bb");
    var p: Sent = .{};
    try p.write(s, 200);
    var got: [8]u62 = undefined;
    try testing.expectEqualSlices(u62, &.{ 0, 4, 8 }, ids(&p, &got));
    try s.onAcked(p.record);
    _ = try s.write(a, "aa");
    _ = try s.write(b, "bb");
    s.setPriority(b, .{ .urgency = 1 });
    s.setPriority(b, .{ .urgency = 1 });
    try p.write(s, 200);
    try testing.expectEqualSlices(u62, &.{ 4, 0 }, ids(&p, &got));
    try testing.expectEqual(@as(u8, 0), s.ready);
}

test "priorities: sequential streams go out by id whatever order made them ready, and when some leave between" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    var id: [7]StreamId = undefined;
    for (&id) |*i| i.* = try s.openStream(.bidi); // 0 4 8 12 16 20 24
    // High ones first and the lowest last: in the heap streams hang under streams.
    for ([_]usize{ 5, 2, 6, 3, 1, 4, 0 }) |i| _ = try s.write(id[i], "dd");
    // One with streams under it leaves for another urgency; one goes to the incremental list and comes back.
    s.setPriority(id[2], .{ .urgency = 1 });
    s.setPriority(id[5], .{ .incremental = true });
    s.setPriority(id[5], .{});
    var p: Sent = .{};
    try p.write(s, 400);
    var got: [8]u62 = undefined;
    try testing.expectEqualSlices(u62, &.{ 8, 0, 4, 12, 16, 20, 24 }, ids(&p, &got));
    try testing.expectEqual(@as(u8, 0), s.ready);
}

test "tiny frames: a packet ends at 64 frames, not for lack of memory" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    for (0..150) |_| {
        const id = try s.openStream(.uni);
        _ = try s.write(id, "x");
        try s.finish(id);
    }
    var records: [3]Record = undefined;
    var p: Sent = .{};
    for (&records, [_]usize{ 64, 64, 22 }) |*r, want| {
        try p.write(s, 4096);
        try testing.expectEqual(want, p.n);
        r.* = p.record;
    }
    try testing.expectEqual(@as(u32, 150), s.desc_live);
    try testing.expect(s.wantsWrite() == false);
    for (records) |r| try s.onAcked(r);
    // The table is given back.
    try testing.expectEqual(@as(u32, 0), s.desc_live);
    try testing.expectEqual(@as(usize, 0), s.descs.capacity);
}

test "a packet too small for anything writes nothing and loses nothing" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const id = try s.openStream(.bidi);
    _ = try s.write(id, "abc");
    s.stopSending(id, 1);
    for (0..3) |n| {
        const w = try s.writeFrames(@as([4096]u8, @splat(0))[0..n].ptr[0..0], 0, 0);
        try testing.expectEqual(@as(usize, 0), w.len);
    }
    var p: Sent = .{};
    try p.write(s, 3);
    try p.expectKinds(&.{.stop_sending});
    try p.write(s, 3);
    try testing.expectEqual(@as(usize, 0), p.n);
    try testing.expect(s.wantsWrite());
    try p.write(s, 100);
    try testing.expectEqualStrings("abc", p.frames[0].stream.data);
}

test "transport parameters in and out" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var s = Streams.init(&pool, .client, .{ .max_data = 1, .stream_data_bidi_local = 2, .stream_data_bidi_remote = 3, .stream_data_uni = 4, .max_streams_bidi = 5, .max_streams_uni = 6 });
    defer s.deinit();
    var p: transport_params.Parameters = .{};
    s.transportParameters(&p);
    try testing.expectEqual(@as(u62, 1), p.initial_max_data);
    try testing.expectEqual(@as(u62, 2), p.initial_max_stream_data_bidi_local);
    try testing.expectEqual(@as(u62, 3), p.initial_max_stream_data_bidi_remote);
    try testing.expectEqual(@as(u62, 4), p.initial_max_stream_data_uni);
    try testing.expectEqual(@as(u62, 5), p.initial_max_streams_bidi);
    try testing.expectEqual(@as(u62, 6), p.initial_max_streams_uni);
    // Streams opened before the parameters came (0-RTT) get the raised limits.
    s.setPeerLimits(&.{ .initial_max_streams_bidi = 1, .initial_max_streams_uni = 1 });
    const bidi = try s.openStream(.bidi);
    const uni = try s.openStream(.uni);
    _ = try s.write(bidi, "abcdefgh");
    _ = try s.write(uni, "abcdefgh");
    var out: Sent = .{};
    try out.write(&s, 100);
    try out.expectKinds(&.{ .stream_data_blocked, .stream_data_blocked });
    // "Remote" is the limit for streams we open, "uni" for our unidirectional ones.
    s.setPeerLimits(&.{ .initial_max_data = 100, .initial_max_stream_data_bidi_local = 7, .initial_max_stream_data_bidi_remote = 3, .initial_max_stream_data_uni = 5 });
    try out.write(&s, 100);
    var lens: [2]usize = @splat(0);
    for (out.frames[0..out.n]) |f| if (f == .stream) {
        lens[@intCast(@backingInt(f.stream.id) >> 1)] = f.stream.data.len;
    };
    try testing.expectEqualSlices(usize, &.{ 3, 5 }, &lens);
    // And for a stream the peer opens it is "local".
    var server = Streams.init(&pool, .server, .{});
    defer server.deinit();
    server.setPeerLimits(&.{ .initial_max_data = 100, .initial_max_stream_data_bidi_local = 7, .initial_max_stream_data_bidi_remote = 3 });
    try ok(&server, data(0, 0, "x", false));
    _ = try server.write(sid(0), "abcdefghij");
    try out.write(&server, 100);
    try testing.expectEqual(@as(usize, 7), out.frames[0].stream.data.len);
}

test "a stream left without connection credit does not hold back a retransmission" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.send_max = 8;
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    const c = try s.openStream(.uni);
    _ = try s.write(a, "aaa");
    var first: Sent = .{};
    try first.write(s, 100);
    s.setPriority(a, .{ .urgency = 7 });
    s.setPriority(b, .{ .urgency = 0 });
    s.setPriority(c, .{ .urgency = 1 });
    // b takes the five octets of credit that are left; c waits in front of a.
    _ = try s.write(b, "bbbbb");
    _ = try s.write(c, "ccccc");
    try s.onLost(first.record);
    var p: Sent = .{};
    try p.write(s, 100);
    var got: [4]u62 = undefined;
    var n: usize = 0;
    for (p.frames[0..p.n]) |f| if (f == .stream) {
        got[n] = @backingInt(f.stream.id);
        n += 1;
    };
    try testing.expectEqualSlices(u62, &.{ 6, 2 }, got[0..n]);
    try ok(s, .{ .max_data = 100 });
    try p.write(s, 100);
    try testing.expectEqualStrings("ccccc", p.frames[0].stream.data);
}

test "no panic: values at the ends of their ranges, ids nobody knows, records nobody gave" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    const max = std.math.maxInt(u62);
    for ([_]streams_mod.Side{ .client, .server }) |side| {
        var s = Streams.init(&pool, side, .{ .max_data = std.math.maxInt(u64), .max_data_window = std.math.maxInt(u64) });
        defer s.deinit();
        s.setPeerLimits(&.{
            .initial_max_data = max,
            .initial_max_stream_data_bidi_local = max,
            .initial_max_stream_data_bidi_remote = max,
            .initial_max_stream_data_uni = max,
            .initial_max_streams_bidi = max,
            .initial_max_streams_uni = max,
        });
        _ = try s.openStream(.bidi);
        _ = try s.openStream(.uni);
        var buf: [1200]u8 = undefined;
        const ids_tried = [_]u62{ 0, 1, 2, 3, 4, 5, 6, 7, 400, 401, 402, 403, max - 3, max - 2, max - 1, max };
        for (ids_tried) |id| {
            for ([_]u62{ 0, 1, max }) |v| {
                _ = try s.onFrame(data(id, v, "", false), 8);
                _ = try s.onFrame(data(id, v -| 3, "abc", v == max), 8);
                _ = try s.onFrame(.{ .reset_stream = .{ .id = sid(id), .code = v, .final_size = v } }, 8);
                _ = try s.onFrame(.{ .stop_sending = .{ .id = sid(id), .code = v } }, 8);
                _ = try s.onFrame(.{ .max_stream_data = .{ .id = sid(id), .max = v } }, 8);
                _ = try s.onFrame(.{ .stream_data_blocked = .{ .id = sid(id), .limit = v } }, 8);
                _ = try s.onFrame(.{ .max_data = v }, 8);
                _ = try s.onFrame(.{ .max_streams = .{ .dir = .bidi, .max = v } }, 8);
                _ = try s.onFrame(.{ .max_streams = .{ .dir = .uni, .max = v } }, 8);
            }
            _ = s.peek(sid(id)) catch {};
            _ = s.write(sid(id), "abc") catch {};
            _ = s.writeBorrowed(sid(id), "", .{}) catch {};
            s.consume(sid(id), std.math.maxInt(usize));
            s.setPriority(sid(id), .{ .urgency = 7, .incremental = true });
            s.finish(sid(id)) catch {};
            _ = try s.writeFrames(&buf, std.math.maxInt(u64), std.math.maxInt(u64));
            _ = try s.writeFrames(buf[0..0], 0, 0);
            s.stopSending(sid(id), max);
            s.reset(sid(id), max);
        }
        while (true) {
            const w = try s.writeFrames(&buf, 0, 1);
            if (w.len == 0) break;
            // Records that were never given out, then the real one twice.
            for ([_]Record{ .empty, .{ .head = 0, .seq = 0 }, .{ .head = 0, .seq = 99 }, .{ .head = 1 << 30, .seq = 1 } }) |r| {
                try s.onAcked(r);
                try s.onLost(r);
                try s.retransmit(r);
            }
            try s.onAcked(w.record);
            try s.onAcked(w.record);
        }
        drainEvents(&s);
    }
}

// ── memory ──────────────────────────────────────────────────────────────

fn live(a: *const std.testing.FailingAllocator) usize {
    return a.allocated_bytes - a.freed_bytes;
}

test "memory: a stream is at most 264 octets of state" {
    var count = std.testing.FailingAllocator.init(testing.allocator, .{});
    var o: One = undefined;
    o.init(count.allocator(), .client, .{});
    defer o.deinit();
    const n = 1000;
    for (0..n) |_| _ = try o.s.openStream(.bidi);
    try testing.expect(live(&count) <= n * 264);
    try testing.expectEqual(@as(usize, 0), o.pool.used);
    // A peer's stream costs nothing until it is touched.
    const before = live(&count);
    try ok(&o.s, data(99 * 4 + 1, 0, "", false));
    try testing.expect(live(&count) - before <= 512);
}

test "memory of the whole connection: one octet at every chunk boundary of the window" {
    var count = std.testing.FailingAllocator.init(testing.allocator, .{});
    var o: One = undefined;
    o.init(count.allocator(), .server, .{});
    const window = 1 << 20;
    // Four streams of 256 KiB use the connection window up: 128 chunks of 2 KiB each.
    for (0..4) |k| {
        for (0..128) |i| try ok(&o.s, data(@intCast(4 * k), @intCast(i * 2048), "x", false));
    }
    try testing.expectEqual(@as(usize, 512), o.pool.used);
    // Per stream: the chunk list at 16 octets an entry, blocks of ranges, and the state.
    try testing.expect(live(&count) <= window + 4 * (128 * 16 + 3 * 1032 + 264) + 1024);
    // The connection closes: everything goes back, the pool keeps its cap of chunks.
    o.s.deinit();
    try testing.expectEqual(@as(usize, 0), o.pool.used);
    // The free chunks, and a few small blocks: at most `max_free` of each size.
    try testing.expect(live(&count) >= 64 * 2048);
    try testing.expect(live(&count) <= 64 * 2048 + 6 * 64 * Pool.small_max);
    o.pool.deinit();
    try testing.expectEqual(@as(usize, 0), live(&count));
}

test "memory of the whole connection: an octet on each of the 100 streams, far inside the windows" {
    var count = std.testing.FailingAllocator.init(testing.allocator, .{});
    var o: One = undefined;
    o.init(count.allocator(), .server, .{});
    defer o.deinit();
    for (0..100) |k| try ok(&o.s, data(@intCast(4 * k), 10_000, "x", false));
    try testing.expectEqual(@as(usize, 100), o.pool.used);
    // One chunk, one chunk entry, one block of ranges and the state for each.
    try testing.expect(live(&count) <= 100 * (2048 + 2 * 16 + 1032 + 16 * 8 + 64 + 264) + 2048);
}

test "memory of the whole connection: 1000 gaps on each of the 100 streams" {
    var count = std.testing.FailingAllocator.init(testing.allocator, .{});
    var o: One = undefined;
    o.init(count.allocator(), .server, .{});
    defer o.deinit();
    for (0..100) |k| {
        for (0..1000) |i| try ok(&o.s, data(@intCast(4 * k), @intCast(2 * i + 1), "x", false));
    }
    // 100 000 octets of data cost one chunk and 17 KiB of ranges per stream.
    try testing.expectEqual(@as(usize, 100), o.pool.used);
    try testing.expect(live(&count) <= 100 * (2048 + 17 * 1032 + 32 * 8 + 2 * 16 + 264) + 1024);
}

test "buffers are wiped before they are reused" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const id = try o.s.openStream(.uni);
    const secret: [1000]u8 = @splat('s');
    _ = try o.s.write(id, &secret);
    try ok(&o.s, data(1, 500, &secret, false));
    o.s.reset(id, 0);
    o.s.stopSending(sid(1), 0);
    var n = o.pool.free;
    var chunks: usize = 0;
    while (n) |node| : (n = node.next) {
        const c: [*]const u8 = @ptrCast(node);
        try testing.expectEqual(null, std.mem.findScalar(u8, c[@sizeOf(usize)..o.pool.chunk_size], 's'));
        chunks += 1;
    }
    try testing.expectEqual(@as(usize, 2), chunks);
}

test "a warm connection does not call the allocator per packet" {
    var count = std.testing.FailingAllocator.init(testing.allocator, .{});
    var o: One = undefined;
    o.init(count.allocator(), .client, .{});
    defer o.deinit();
    const s = &o.s;
    const x: [1150]u8 = @splat('x');
    var p: Sent = .{};
    var offset: u62 = 0;
    var warm: usize = 0;
    for (0..200) |i| {
        // A request and its answer, each on a stream that ends.
        const id = try s.openStream(.bidi);
        _ = try s.write(id, &x);
        try s.finish(id);
        try flushOne(s, &p, 1200);
        try ok(s, data(@backingInt(id), 0, &x, true));
        s.consume(id, x.len);
        drainEvents(s);
        offset += x.len;
        if (i == 50) warm = count.allocations;
    }
    try testing.expectEqual(warm, count.allocations);
    try testing.expectEqual(@as(usize, 0), s.kinds[0].list.items.len);
}

// ── allocation failure ──────────────────────────────────────────────────

/// A bit of everything. After `OutOfMemory` the caller only closes.
fn script(gpa: std.mem.Allocator) !void {
    var pool = Pool.init(gpa, .{ .chunk_size = 1024, .max_free = 1 });
    defer pool.deinit();
    var s = Streams.init(&pool, .server, .{});
    defer s.deinit();
    s.setPeerLimits(&big_peer);
    errdefer {
        // What a connection does on the way out: write, take reports, free.
        var buf: [256]u8 = undefined;
        if (s.writeFrames(&buf, 0, 0)) |w| s.onAcked(w.record) catch {} else |_| {}
        drainEvents(&s);
    }
    const x: [2500]u8 = @splat('x');
    for (0..3) |i| _ = try s.onFrame(data(@intCast(4 * i), 3000, "later", false), 8);
    _ = try s.onFrame(data(0, 10, "mid", false), 8);
    _ = try s.onFrame(data(0, 0, &x, false), 8);
    _ = try s.onFrame(.{ .reset_stream = .{ .id = sid(4), .code = 1, .final_size = 4000 } }, 8);
    _ = try s.acceptStream(.bidi);
    _ = try s.acceptStream(.bidi);
    _ = try s.acceptStream(.bidi);
    const u = try s.openStream(.uni);
    var done: usize = 0;
    while (done < x.len) done += try s.write(u, x[done..]);
    _ = try s.writeBorrowed(u, &x, .{});
    done = 0;
    while (done < x.len) done += try s.write(sid(0), x[done..]);
    try s.finish(u);
    var buf: [1200]u8 = undefined;
    var records: [8]Record = undefined;
    for (&records) |*r| r.* = (try s.writeFrames(&buf, 0, 0)).record;
    try s.onAcked(records[1]);
    try s.retransmit(records[4]);
    try s.onLost(records[0]);
    try s.onAcked(records[3]);
    try s.onLost(records[2]);
    for (records[4..]) |r| try s.onAcked(r);
    while (true) {
        const w = try s.writeFrames(&buf, 0, 0);
        if (w.len == 0) break;
        try s.onAcked(w.record);
    }
    drainEvents(&s);
}

test "allocation failure at every step leaves the streams good for closing" {
    try testing.checkAllAllocationFailures(testing.allocator, script, .{});
}

// ── one rule each: what a second report, a late frame or a changed mind must not do ──

/// A record of everything due now, not yet reported.
fn take(s: *Streams, max: usize) !Sent {
    var p: Sent = .{};
    try p.write(s, max);
    return p;
}

fn expectFrames(s: *Streams, want: []const frame.Kind) !void {
    var p: Sent = .{};
    try flushOne(s, &p, 4096);
    try p.expectKinds(want);
}

test "a full set of gaps still takes the octets in front of them" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    for (0..256) |i| try ok(&o.s, data(2, @intCast(2 * i + 2), "x", false));
    try ok(&o.s, data(2, 0, "y", false));
    try testing.expectEqualStrings("y", (try o.s.peek(sid(2))).bytes);
}

test "a reset stream sends no FIN, whatever happens to it later" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const id = try s.openStream(.uni);
    _ = try s.write(id, "abc");
    try s.finish(id);
    s.reset(id, 7);
    try expectFrames(s, &.{.reset_stream});
    const b = try s.openStream(.bidi);
    _ = try s.write(b, "abc");
    try s.finish(b);
    s.reset(b, 7);
    try expectFrames(s, &.{.reset_stream});
    s.setPriority(b, .{ .urgency = 1 });
    try ok(s, .{ .max_stream_data = .{ .id = b, .max = 1 << 21 } });
    try expectFrames(s, &.{});
}

test "STREAM_DATA_BLOCKED once for each limit" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .stream_data_bidi_local = 100 });
    defer o.deinit();
    const s = &o.s;
    s.peer_bidi_remote = 4;
    const id = try s.openStream(.bidi);
    _ = try s.write(id, "0123456789");
    try expectFrames(s, &.{.stream});
    try expectFrames(s, &.{.stream_data_blocked});
    _ = try s.write(id, "more");
    try expectFrames(s, &.{});
    // Another control frame of the stream does not take the old one along.
    const x: [60]u8 = @splat('x');
    try ok(s, data(0, 0, &x, false));
    s.consume(id, x.len);
    try expectFrames(s, &.{.max_stream_data});
    try ok(s, .{ .max_stream_data = .{ .id = id, .max = 8 } });
    try expectFrames(s, &.{.stream});
    try expectFrames(s, &.{.stream_data_blocked});
}

test "limits raised by the peer's parameters: a queued blocked frame is dropped, the next limit is reported again" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.peer_uni = 4;
    const a = try s.openStream(.uni);
    _ = try s.write(a, "0123456789");
    try expectFrames(s, &.{.stream});
    // The blocked frame is still queued when the limit rises.
    s.setPeerLimits(&big_peer);
    try expectFrames(s, &.{.stream});

    s.peer_uni = 4;
    const b = try s.openStream(.uni);
    _ = try s.write(b, "0123456789");
    try expectFrames(s, &.{.stream});
    try expectFrames(s, &.{.stream_data_blocked});
    var params = big_peer;
    params.initial_max_stream_data_uni = 8;
    s.peer_uni = 4;
    s.setPeerLimits(&params);
    try expectFrames(s, &.{.stream});
    var p: Sent = .{};
    try flushOne(s, &p, 4096);
    try p.expectKinds(&.{.stream_data_blocked});
    try testing.expectEqual(@as(u62, 8), p.frames[0].stream_data_blocked.limit);
}

test "DATA_BLOCKED once for each limit, and not when nobody waits any more" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.send_max = 4;
    const a = try s.openStream(.uni);
    _ = try s.write(a, "0123456789");
    try expectFrames(s, &.{.stream});
    try expectFrames(s, &.{.data_blocked});
    const b = try s.openStream(.uni);
    _ = try s.write(b, "abc");
    try expectFrames(s, &.{});
    try ok(s, .{ .max_data = 8 });
    try expectFrames(s, &.{.stream});
    try expectFrames(s, &.{.data_blocked});
    // Blocked again, then everybody gives up before the frame is written.
    try ok(s, .{ .max_data = 9 });
    var p: Sent = .{};
    try p.write(s, 4096);
    try p.expectKinds(&.{.stream});
    _ = try s.write(b, "zz");
    s.reset(a, 0);
    s.reset(b, 0);
    try expectFrames(s, &.{ .reset_stream, .reset_stream });
}

test "a lost blocked frame of an old limit is not sent again" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.send_max = 4;
    s.peer_uni = 1 << 20;
    const a = try s.openStream(.uni);
    _ = try s.write(a, "0123456789abcdef");
    try expectFrames(s, &.{.stream});
    const old = try take(s, 4096);
    try old.expectKinds(&.{.data_blocked});
    try ok(s, .{ .max_data = 8 });
    try expectFrames(s, &.{.stream});
    try expectFrames(s, &.{.data_blocked});
    try s.onLost(old.record);
    try expectFrames(s, &.{});

    s.send_max = 1 << 30;
    s.peer_uni = 4;
    const b = try s.openStream(.uni);
    _ = try s.write(b, "0123456789abcdef");
    var p: Sent = .{};
    while (true) {
        try p.write(s, 4096);
        if (p.n == 1 and p.frames[0] == .stream_data_blocked) break;
        try s.onAcked(p.record);
        if (p.n == 0) return error.NotBlocked;
    }
    try ok(s, .{ .max_stream_data = .{ .id = b, .max = 8 } });
    try expectFrames(s, &.{.stream});
    try expectFrames(s, &.{.stream_data_blocked});
    try s.onLost(p.record);
    try expectFrames(s, &.{});
}

test "incremental streams keep their turn when they get more to send" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const x: [100]u8 = @splat('x');
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    s.setPriority(a, .{ .incremental = true });
    s.setPriority(b, .{ .incremental = true });
    _ = try s.write(a, &x);
    _ = try s.write(b, &x);
    try expectOrder(s, &.{2});
    _ = try s.write(b, &x);
    try expectOrder(s, &.{ 6, 2 });
}

test "a change of the incremental flag alone counts" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const x: [200]u8 = @splat('x');
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    _ = try s.write(a, &x);
    _ = try s.write(b, &x);
    s.setPriority(a, .{ .incremental = true });
    try expectOrder(s, &.{ 2, 6, 2, 6 });
}

test "no readable event for what was already read or given up" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(0, 0, "abc", true));
    s.consume(sid(0), 3); // peer's stream, not yet accepted
    try ok(s, data(4, 0, "abc", false));
    s.stopSending(sid(4), 0);
    try expectEvents(s, &.{.{ .stream_opened = .bidi }});
}

test "no STOP_SENDING when everything arrived, no window update once the size is known or reading stopped" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .stream_data_bidi_remote = 100 });
    defer o.deinit();
    const s = &o.s;
    const x: [80]u8 = @splat('x');
    try ok(s, data(0, 0, "a", true));
    s.stopSending(sid(0), 0);
    try expectFrames(s, &.{});

    try ok(s, data(4, 0, &x, false));
    s.stopSending(sid(4), 0);
    s.consume(sid(4), 0);
    try expectFrames(s, &.{.stop_sending});

    try ok(s, data(8, 0, &x, false));
    s.consume(sid(8), x.len);
    try testing.expect(s.wantsWrite()); // only a window update is owed
    try ok(s, data(8, 80, "", true));
    try expectFrames(s, &.{});
}

test "a lost window update: the same limit again, none for a stream no longer read" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .stream_data_uni = 1000, .max_stream_window = 3000 });
    defer o.deinit();
    const s = &o.s;
    const x: [600]u8 = @splat('x');
    try ok(s, data(2, 0, &x, false));
    s.consume(sid(2), x.len);
    var buf: [100]u8 = undefined;
    const first = try s.writeFrames(&buf, 1000, 100);
    var it = frame.Iterator.init(buf[0..first.len]);
    try testing.expectEqual(@as(u62, 1600), (try it.next()).?.max_stream_data.max);
    try s.onLost(first.record);
    const again = try s.writeFrames(&buf, 1001, 100);
    it = frame.Iterator.init(buf[0..again.len]);
    try testing.expectEqual(@as(u62, 1600), (try it.next()).?.max_stream_data.max);
    s.stopSending(sid(2), 0);
    try expectFrames(s, &.{.stop_sending});
    try s.onLost(again.record);
    try expectFrames(s, &.{});
}

test "a lost MAX_DATA that a newer one replaced is not sent again" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 1000 });
    defer o.deinit();
    const s = &o.s;
    const x: [600]u8 = @splat('x');
    try ok(s, data(2, 0, &x, false));
    s.consume(sid(2), x.len);
    const old = try take(s, 100);
    try old.expectKinds(&.{.max_data});
    try ok(s, data(2, 600, &x, false));
    s.consume(sid(2), x.len);
    try expectFrames(s, &.{.max_data});
    try s.onLost(old.record);
    try expectFrames(s, &.{});
}

/// A peer's bidirectional stream opened, read to its end, answered and acknowledged.
fn finishPeerStream(s: *Streams, id: u62) !void {
    try ok(s, data(id, 0, "", true));
    while (try s.acceptStream(.bidi)) |_| {}
    s.consume(sid(id), 0);
    try s.finish(sid(id));
    var p: Sent = .{};
    try flushOne(s, &p, 100);
    drainEvents(s);
}

test "MAX_STREAMS: owed when new streams eat the last credit, a replaced one is not repeated" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_streams_bidi = 8 });
    defer o.deinit();
    const s = &o.s;
    try finishPeerStream(s, 0);
    try expectFrames(s, &.{});
    try ok(s, data(28, 0, "x", false));
    try testing.expect(s.wantsWrite()); // only MAX_STREAMS is owed
    const old = try take(s, 100);
    try old.expectKinds(&.{.max_streams});
    try testing.expectEqual(@as(u62, 9), old.frames[0].max_streams.max);
    while (try s.acceptStream(.bidi)) |_| {}
    try finishPeerStream(s, 4);
    var p: Sent = .{};
    try flushOne(s, &p, 100);
    try s.onLost(old.record);
    try expectFrames(s, &.{});
}

test "MAX_STREAMS that arrives in time takes STREAMS_BLOCKED back" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var s = Streams.init(&pool, .client, .{});
    defer s.deinit();
    var params = big_peer;
    params.initial_max_streams_uni = 1;
    s.setPeerLimits(&params);
    _ = try s.openStream(.uni);
    try testing.expectError(error.StreamLimit, s.openStream(.uni));
    try testing.expect(s.wantsWrite()); // only STREAMS_BLOCKED is owed
    try ok(&s, .{ .max_streams = .{ .dir = .uni, .max = 5 } });
    try expectFrames(&s, &.{});
}

test "send caps: the stream's cap counts what it holds, borrowed octets go out, nothing is nothing" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 3000 });
    defer o.deinit();
    const s = &o.s;
    const x: [2000]u8 = @splat('x');
    const a = try s.openStream(.uni);
    try testing.expectEqual(@as(usize, 2000), try s.write(a, &x));
    try testing.expectEqual(@as(usize, 1000), try s.write(a, &x));
    const b = try s.openStream(.uni);
    try testing.expectEqual(@as(usize, 0), try s.writeBorrowed(b, "", .{}));
    try testing.expectEqual(@as(usize, 3), try s.writeBorrowed(b, "abc", .{}));
    var p: Sent = .{};
    try flushOne(s, &p, 4096);
    try p.expectKinds(&.{ .stream, .stream });
    try testing.expectEqualStrings("abc", p.frames[1].stream.data);
}

test "send caps: a stream holds two congestion windows where that is more than its cap, as far as its credit and the connection's cap go" {
    const x: [40_000]u8 = @splat('x');
    {
        var o: One = undefined;
        o.init(testing.allocator, .client, .{ .send_stream_cap = 3000 });
        defer o.deinit();
        const s = &o.s;
        const a = try s.openStream(.uni);
        // A window whose double is below the cap changes nothing.
        s.windowIs(1000);
        try testing.expectEqual(@as(usize, 3000), try s.write(a, &x));
        // A larger one: 2 * 5000 in all. The writer is told by the acknowledgement that made the window grow.
        s.windowIs(5000);
        try testing.expectEqual(@as(usize, 7000), try s.write(a, &x));
        try testing.expectEqual(@as(usize, 0), try s.write(a, &x));
        // It shrank: nothing more, and nothing is taken back.
        s.windowIs(2000);
        try testing.expectEqual(@as(usize, 0), try s.write(a, &x));
        try testing.expectEqual(@as(u64, 10_000), s.held);
        // What is acknowledged makes room up to the bound of the moment only (a chunk is freed whole, so three packets).
        for (0..3) |_| {
            const sent = try take(s, 1200);
            try s.onAcked(sent.record);
        }
        try testing.expectEqual(@as(usize, 0), try s.write(a, &x));
        s.windowIs(5000);
        try testing.expect(try s.write(a, &x) > 1000);
        try testing.expectEqual(@as(u64, 10_000), s.held);
    }
    {
        // The peer's credit for the stream: 6000 octets. Past the cap only what that lets go.
        var o: One = undefined;
        o.pool = Pool.init(testing.allocator, .{});
        o.s = Streams.init(&o.pool, .client, .{ .send_stream_cap = 3000 });
        defer o.deinit();
        var peer = big_peer;
        peer.initial_max_stream_data_uni = 6000;
        o.s.setPeerLimits(&peer);
        o.s.windowIs(50_000);
        const a = try o.s.openStream(.uni);
        // In two pieces: what it holds already counts with the credit that is left.
        try testing.expectEqual(@as(usize, 4000), try o.s.write(a, x[0..4000]));
        try testing.expectEqual(@as(usize, 2000), try o.s.write(a, &x));
        try testing.expectEqual(@as(usize, 0), try o.s.write(a, &x));
        // A peer that gives no credit at all gets the cap to hold, as ever.
        peer.initial_max_stream_data_uni = 0;
        var n: One = undefined;
        n.pool = Pool.init(testing.allocator, .{});
        n.s = Streams.init(&n.pool, .client, .{ .send_stream_cap = 3000 });
        defer n.deinit();
        n.s.setPeerLimits(&peer);
        n.s.windowIs(50_000);
        const b = try n.s.openStream(.uni);
        try testing.expectEqual(@as(usize, 3000), try n.s.write(b, &x));
    }
    {
        // All streams together: `send_conn_cap`, whatever the window.
        var o: One = undefined;
        o.init(testing.allocator, .client, .{ .send_stream_cap = 3000, .send_conn_cap = 8000, .send_stream_share = 0 });
        defer o.deinit();
        o.s.windowIs(50_000);
        const a = try o.s.openStream(.uni);
        try testing.expectEqual(@as(usize, 8000), try o.s.write(a, &x));
    }
}

test "writable: once, and only when there is room" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 3000 });
    defer o.deinit();
    const s = &o.s;
    const x: [6000]u8 = @splat('x');
    const a = try s.openStream(.uni);
    try testing.expectEqual(@as(usize, 3000), try s.write(a, &x));
    const one = try take(s, 1200);
    const two = try take(s, 1200);
    const three = try take(s, 1200);
    // Out of order: nothing is free yet.
    try s.onAcked(two.record);
    try expectEvents(s, &.{});
    try s.onAcked(one.record);
    try expectEvents(s, &.{.{ .writable = a }});
    try s.onAcked(three.record);
    try expectEvents(s, &.{});
}

test "writers waiting for the connection's cap are told when another stream frees it" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_conn_cap = 3000, .send_stream_share = 0 });
    defer o.deinit();
    const s = &o.s;
    const x: [3000]u8 = @splat('x');
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    _ = try s.write(b, &x);
    try testing.expectEqual(@as(usize, 0), try s.write(a, &x));
    var p: Sent = .{};
    try flushOne(s, &p, 4096);
    try expectEvents(s, &.{.{ .writable = a }});
    _ = try s.write(b, &x);
    try testing.expectEqual(@as(usize, 0), try s.write(a, &x));
    s.reset(b, 0);
    try expectEvents(s, &.{.{ .writable = a }});
}

test "writers waiting for the connection's cap are told in the order they came" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_conn_cap = 3000, .send_stream_share = 0 });
    defer o.deinit();
    const s = &o.s;
    const x: [2000]u8 = @splat('x');
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    const c = try s.openStream(.uni);
    s.setPriority(b, .{ .urgency = 0 });
    try testing.expectEqual(@as(usize, 1000), try s.write(b, x[0..1000]));
    try testing.expectEqual(@as(usize, 2000), try s.write(c, &x));
    try testing.expectEqual(@as(usize, 0), try s.write(a, &x));
    try testing.expectEqual(@as(usize, 0), try s.write(b, &x));
    // The octets of b make the room; a came first.
    var p: Sent = .{};
    try flushOne(s, &p, 1030);
    try testing.expectEqual(@as(u64, 2000), s.held);
    try expectEvents(s, &.{ .{ .writable = a }, .{ .writable = b } });
}

/// Fills the connection's cap with streams whose peer takes nothing.
fn fillCap(s: *Streams, hogs: []StreamId) !void {
    const x: [64 << 10]u8 = @splat('h');
    for (hogs) |*h| {
        h.* = try s.openStream(.uni);
        while (try s.write(h.*, &x) == x.len) {}
    }
    try testing.expect(s.held >= s.config.send_conn_cap);
}

test "a small answer goes out beside streams that filled the connection's cap" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    var hogs: [16]StreamId = undefined;
    try fillCap(s, &hogs);
    const small: [1000]u8 = @splat('s');
    try testing.expectEqual(small.len, try s.write(try s.openStream(.uni), &small));
}

test "the share of a stream: how much, who is told when room comes back, and the most all hold" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 4000, .send_conn_cap = 8000, .send_stream_share = 1000 });
    defer o.deinit();
    const s = &o.s;
    var hogs: [2]StreamId = undefined;
    try fillCap(s, &hogs);
    const x: [3000]u8 = @splat('x');
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    s.setPriority(a, .{ .urgency = 0 });
    s.setPriority(b, .{ .urgency = 1 });
    try testing.expectEqual(@as(usize, 1000), try s.write(a, &x));
    try testing.expectEqual(@as(usize, 1000), try s.write(b, &x));
    try testing.expectEqual(@as(usize, 0), try s.write(a, x[0..1]));
    try testing.expectEqual(@as(u64, 10_000), s.held);

    // The peer takes a's octets and a few of b's: only a is told, and has its share again.
    var p: Sent = .{};
    try flushOne(s, &p, 1030);
    try testing.expectEqual(a, p.frames[0].stream.id);
    try testing.expectEqual(@as(usize, 1000), p.frames[0].stream.data.len);
    try expectEvents(s, &.{.{ .writable = a }});
    try testing.expectEqual(@as(usize, 1000), try s.write(a, &x));
    try testing.expectEqual(@as(u64, 10_000), s.held);
    // Room above its share is nobody's while the others hold more than the cap.
    s.reset(b, 0);
    try expectEvents(s, &.{});
    // The cap has room again: for a. The other hog is at its own cap.
    s.reset(hogs[0], 0);
    try expectEvents(s, &.{.{ .writable = a }});
    // Never above the stream's own cap.
    try testing.expectEqual(@as(usize, 3000), try s.write(a, &x));
    try testing.expectEqual(@as(usize, 0), try s.write(a, &x));
}

test "a reset stream is never writable" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 3000, .send_conn_cap = 100, .send_stream_share = 0 });
    defer o.deinit();
    const s = &o.s;
    const x: [200]u8 = @splat('x');
    const a = try s.openStream(.uni);
    const b = try s.openStream(.uni);
    _ = try s.write(b, x[0..50]);
    try testing.expectEqual(@as(usize, 50), try s.write(a, &x));
    s.reset(a, 0);
    try expectEvents(s, &.{});
    // Writable already queued when the reset comes.
    const c = try s.openStream(.uni);
    _ = try s.write(c, &x);
    var p: Sent = .{};
    try flushOne(s, &p, 4096);
    s.reset(c, 0);
    try expectEvents(s, &.{});
}

test "RESET_STREAM and STOP_SENDING are written once, each on its own" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const a = try s.openStream(.bidi);
    s.reset(a, 0);
    // Written but not acknowledged: the flag has to be cleared by the writing.
    const written = try take(s, 100);
    try written.expectKinds(&.{.reset_stream});
    s.stopSending(a, 0);
    try expectFrames(s, &.{.stop_sending});
    const b = try s.openStream(.bidi);
    s.stopSending(b, 0);
    try expectFrames(s, &.{.stop_sending});
    s.reset(b, 0);
    try expectFrames(s, &.{.reset_stream});
}

test "an acknowledged reset is not sent again for a late loss of its first copy" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const a = try s.openStream(.bidi);
    s.reset(a, 0);
    const first = try take(s, 100);
    try s.retransmit(first.record);
    try expectFrames(s, &.{.reset_stream});
    try s.onLost(first.record);
    try expectFrames(s, &.{});
}

test "reports after the fact: no done after a reset, nothing left to send after everything was acknowledged" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const a = try s.openStream(.uni);
    _ = try s.write(a, "abc");
    try s.finish(a);
    const sent = try take(s, 100);
    s.reset(a, 0);
    try s.onAcked(sent.record);
    try expectEvents(s, &.{});
    try expectFrames(s, &.{.reset_stream});

    const b = try s.openStream(.uni);
    _ = try s.write(b, "abc");
    try s.finish(b);
    const probe = try take(s, 100);
    try s.retransmit(probe.record);
    try s.onAcked(probe.record);
    try testing.expect(!s.wantsWrite());
}

test "the table of frames in flight does not grow while packets keep being acknowledged" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const a = try s.openStream(.uni);
    var previous: Record = .empty;
    for (0..200) |_| {
        _ = try s.write(a, "0123456789");
        var p: Sent = .{};
        try p.write(s, 100);
        try s.onAcked(previous);
        previous = p.record;
    }
    try testing.expect(s.descs.items.len <= 4);
}

test "a finished stream is not writable, and leaves no turn behind" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_conn_cap = 100, .send_stream_share = 0 });
    defer o.deinit();
    const s = &o.s;
    const x: [200]u8 = @splat('x');
    const a = try s.openStream(.uni);
    try testing.expectEqual(@as(usize, 100), try s.write(a, &x));
    try s.finish(a);
    var p: Sent = .{};
    try flushOne(s, &p, 4096);
    try expectEvents(s, &.{.{ .stream_done = a }});

    // A packet filled to its last octet leaves nothing to say.
    const b = try s.openStream(.uni);
    _ = try s.write(b, "0123456789");
    try p.write(s, 4096);
    const len = p.len;
    const c = try s.openStream(.uni);
    _ = try s.write(c, "0123456789");
    try p.write(s, len);
    try testing.expectEqual(len, p.len);
    try testing.expect(!s.wantsWrite());
}

test "a stream whose octets are all acknowledged is not writable, whether it was told so before or waited" {
    const x: [5000]u8 = @splat('x');
    for ([_]bool{ true, false }) |looks| {
        var o: One = undefined;
        o.init(testing.allocator, .client, .{ .send_stream_cap = 4096 });
        defer o.deinit();
        const s = &o.s;
        const a = try s.openStream(.bidi);
        try testing.expectEqual(@as(usize, 4096), try s.write(a, &x));
        try s.finish(a);
        var sent: [4]Sent = undefined;
        for (&sent) |*p| try p.write(s, 1200);
        try testing.expect(!s.wantsWrite());
        // Room comes back before the last octets do.
        for (sent[0..3]) |*p| try s.onAcked(p.record);
        if (looks) try expectEvents(s, &.{.{ .writable = a }});
        try s.onAcked(sent[3].record);
        try expectEvents(s, &.{.{ .stream_done = a }});
    }
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 100 });
    defer o.deinit();
    const s = &o.s;
    const b = try s.openStream(.bidi);
    try testing.expectEqual(@as(usize, 100), try s.write(b, &x));
    try s.finish(b);
    var p: Sent = .{};
    try flushOne(s, &p, 1200);
    try expectEvents(s, &.{.{ .stream_done = b }});
    // Credit wakes a writer under pressure, but not one that has written all. The answer is still to come, so the stream is there.
    o.pool.pressed = true;
    try ok(s, .{ .max_stream_data = .{ .id = b, .max = 1 << 50 } });
    try expectEvents(s, &.{});
}

test "windows above what a varint holds are clamped" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var s = Streams.init(&pool, .client, .{ .max_data = std.math.maxInt(u64), .max_data_window = std.math.maxInt(u64) });
    defer s.deinit();
    var p: transport_params.Parameters = .{};
    s.transportParameters(&p);
    try testing.expectEqual(@as(u64, std.math.maxInt(u62)), p.initial_max_data);
}

// ── defects a review of the stream layer found ──

fn pattern(offset: u64) u8 {
    return @truncate(offset % 251);
}

test "an honest peer on a lossy path: every second of 5200 packets lost, then sent again" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 8 << 20, .stream_data_uni = 6 << 20 });
    defer o.deinit();
    const s = &o.s;
    const len = 1150;
    const packets = 5200;
    var buf: [len]u8 = undefined;
    for ([_]usize{ 0, 1 }) |half| {
        var i: usize = half;
        while (i < packets) : (i += 2) {
            const at = i * len;
            for (&buf, 0..) |*b, j| b.* = pattern(at + j);
            try ok(s, data(2, @intCast(at), &buf, i == packets - 1));
        }
    }
    var at: u64 = 0;
    while (at < packets * len) {
        const r = try s.peek(sid(2));
        try testing.expect(r.bytes.len != 0);
        for (r.bytes, 0..) |b, j| try testing.expectEqual(pattern(at + j), b);
        at += r.bytes.len;
        s.consume(sid(2), r.bytes.len);
    }
}

/// Octets each of three streams got while the peer raises MAX_DATA by 100 at a time.
fn shares(incremental: bool) ![3]u64 {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.send_max = 100;
    const x: [2000]u8 = @splat('x');
    for (0..3) |_| {
        const id = try s.openStream(.uni);
        s.setPriority(id, .{ .incremental = incremental });
        _ = try s.write(id, &x);
    }
    var got: [3]u64 = @splat(0);
    var p: Sent = .{};
    var max: u62 = 100;
    for (0..12) |_| {
        while (true) {
            try flushOne(s, &p, 1200);
            if (p.n == 0) break;
            for (p.frames[0..p.n]) |f| if (f == .stream) {
                got[@intCast(@backingInt(f.stream.id) >> 2)] += f.stream.data.len;
            };
        }
        max += 100;
        try ok(s, .{ .max_data = max });
    }
    return got;
}

test "an allowance: past it three streams at a time hold 4096 octets each, in turn, and who waits is told" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 40_000, .send_conn_cap = 50_000, .send_stream_share = 10_000 });
    defer o.deinit();
    const s = &o.s;
    var p: Sent = .{};
    const bytes: [60_000]u8 = @splat('x');
    var all: [8]StreamId = undefined;
    for (&all) |*id| {
        id.* = try s.openStream(.bidi);
        s.setPriority(id.*, .{ .incremental = true });
    }
    try testing.expectEqual(@as(usize, 30_000), try s.write(all[0], bytes[0..30_000]));
    // What is held beside the streams is in it.
    s.others = 5000;
    o.pool.allowance = 40_000;
    try testing.expectEqual(@as(usize, 5000), try s.write(all[1], bytes[0..5000]));
    try testing.expectEqual(@as(u8, 0), s.past);
    o.pool.allowance = 0;
    try testing.expectEqual(@as(usize, 0), try s.write(all[0], &bytes));
    for (all[2..5]) |id| try testing.expectEqual(@as(usize, 4096), try s.write(id, &bytes));
    for (all[5..]) |id| try testing.expectEqual(@as(usize, 0), try s.write(id, &bytes));
    try testing.expectEqual(@as(u8, 3), s.past);
    try testing.expectEqual(@as(u64, 35_000 + 3 * 4096), s.held);
    // The peer takes what there is. Everybody has turn after turn, though all of them always want more.
    var got: [8]usize = @splat(0);
    for (0..400) |_| {
        try flushOne(s, &p, 1200);
        while (s.event()) |ev| {
            const at = std.mem.findScalar(StreamId, &all, ev.writable).?;
            got[at] += try s.write(ev.writable, &bytes);
            try testing.expect(s.past <= 3);
        }
        try testing.expect(s.held <= 35_000 + 3 * 4096);
    }
    for (got[2..]) |n| try testing.expect(n >= 8 * 4096);
    try testing.expect(s.held <= 3 * 4096);
    // With more to have it is as before.
    o.pool.allowance = std.math.maxInt(u64);
    while (s.held != 0) {
        try flushOne(s, &p, 1200);
        while (s.event()) |_| {}
    }
    try testing.expectEqual(@as(u8, 0), s.past);
    try testing.expectEqual(@as(usize, 40_000), try s.write(all[7], &bytes));
    while (s.held != 0) try flushOne(s, &p, 1200);
    drainEvents(s);
}

test "an allowance: a stream that is reset past it makes place for another one" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    o.pool.allowance = 0;
    const bytes: [5000]u8 = @splat('x');
    var all: [4]StreamId = undefined;
    for (&all) |*id| id.* = try s.openStream(.bidi);
    for (all[0..3]) |id| try testing.expectEqual(@as(usize, 4096), try s.write(id, &bytes));
    try testing.expectEqual(@as(usize, 0), try s.write(all[3], &bytes));
    s.reset(all[1], 1);
    try expectEvents(s, &.{.{ .writable = all[3] }});
    try testing.expectEqual(@as(usize, 4096), try s.write(all[3], &bytes));
    try testing.expectEqual(@as(u8, 3), s.past);
}

/// A pressed pool, a peer with these limits and a stream with as much as it may hold: `want` octets.
fn pressedWriter(o: *One, conn: u62, stream: u62, window: u64, want: usize) !StreamId {
    o.pool = Pool.init(testing.allocator, .{});
    o.pool.pressed = true;
    o.s = Streams.init(&o.pool, .server, .{});
    errdefer o.deinit();
    var peer = big_peer;
    peer.initial_max_data = conn;
    peer.initial_max_stream_data_uni = stream;
    o.s.setPeerLimits(&peer);
    o.s.windowIs(window);
    const bytes: [200_000]u8 = @splat('x');
    const id = try o.s.openStream(.uni);
    try testing.expectEqual(want, try o.s.write(id, &bytes));
    try testing.expectEqual(@as(usize, 0), try o.s.write(id, &bytes));
    try expectEvents(&o.s, &.{});
    return id;
}

test "a pressed pool: a writer holds two windows, or what it has credit for, and 16 KiB; each thing that makes room wakes it alone" {
    const ahead = streams_mod.ahead;
    const bytes: [200_000]u8 = @splat('x');
    var p: Sent = .{};
    var o: One = undefined;
    {
        // An acknowledgement.
        const id = try pressedWriter(&o, 1 << 30, 1 << 20, 10_000, 20_000 + ahead);
        defer o.deinit();
        try p.write(&o.s, 2100);
        try expectEvents(&o.s, &.{});
        try testing.expectEqual(@as(usize, 0), try o.s.write(id, &bytes));
        try o.s.onAcked(p.record);
        try expectEvents(&o.s, &.{.{ .writable = id }});
        try testing.expect(try o.s.write(id, &bytes) > 1000);
        try testing.expectEqual(@as(u64, 20_000 + ahead), o.s.held);
    }
    {
        // A window that grew; one that shrank wakes nobody.
        const id = try pressedWriter(&o, 1 << 30, 1 << 20, 10_000, 20_000 + ahead);
        defer o.deinit();
        o.s.windowIs(9000);
        try expectEvents(&o.s, &.{});
        o.s.windowIs(15_000);
        try expectEvents(&o.s, &.{.{ .writable = id }});
        try testing.expectEqual(@as(usize, 10_000), try o.s.write(id, &bytes));
    }
    {
        // Credit of the connection. What was sent of it changes nothing.
        const id = try pressedWriter(&o, 5000, 1 << 20, 100_000, 5000 + ahead);
        defer o.deinit();
        for (0..6) |_| try p.write(&o.s, 1200);
        try testing.expectEqual(@as(u64, 5000), o.s.send_sent);
        try testing.expectEqual(@as(usize, 0), try o.s.write(id, &bytes));
        try expectEvents(&o.s, &.{});
        try ok(&o.s, .{ .max_data = 12_000 });
        try expectEvents(&o.s, &.{.{ .writable = id }});
        try testing.expectEqual(@as(usize, 7000), try o.s.write(id, &bytes));
    }
    {
        // Credit of the stream. Another one with credit goes on meanwhile, one without has to wait.
        const id = try pressedWriter(&o, 1 << 30, 5000, 100_000, 5000 + ahead);
        defer o.deinit();
        const other = try o.s.openStream(.uni);
        try testing.expectEqual(@as(usize, 5000), try o.s.write(other, &bytes));
        try expectEvents(&o.s, &.{});
        try ok(&o.s, .{ .max_stream_data = .{ .id = id, .max = 12_000 } });
        // Both: what is ahead is for all of them.
        try expectEvents(&o.s, &.{ .{ .writable = id }, .{ .writable = other } });
        try testing.expectEqual(@as(usize, 7000), try o.s.write(id, &bytes));
        try testing.expectEqual(@as(usize, 0), try o.s.write(other, &bytes));
        o.s.reset(id, 0);
        try testing.expectEqual(@as(u64, 0), o.s.beyond);
        try testing.expectEqual(@as(u64, 5000), o.s.unsent);
        try expectEvents(&o.s, &.{.{ .writable = other }});
        try testing.expectEqual(@as(usize, ahead), try o.s.write(other, &bytes));
    }
    {
        // The end of the pressure.
        const id = try pressedWriter(&o, 5000, 1 << 20, 10_000, 5000 + ahead);
        defer o.deinit();
        o.pool.pressed = false;
        try testing.expect(o.s.hasWaiters());
        o.s.relieved();
        try expectEvents(&o.s, &.{.{ .writable = id }});
        try testing.expect(try o.s.write(id, &bytes) > 100_000);
    }
}

test "past its allowance a writer with nothing under way is woken by credit of its stream, pressed or not" {
    for ([_]bool{ true, false }) |pressed| {
        var o: One = undefined;
        o.pool = Pool.init(testing.allocator, .{});
        o.s = Streams.init(&o.pool, .server, .{});
        defer o.deinit();
        const s = &o.s;
        s.setPeerLimits(&.{ .initial_max_data = 1 << 20, .initial_max_stream_data_bidi_local = 4096, .initial_max_streams_bidi = 10 });
        // What the connection holds beside this answer, an upload of its own for example, is all it may.
        o.pool.allowance = 100_000;
        o.pool.pressed = pressed;
        s.others = 100_000;
        const id = sid(0);
        try ok(s, data(0, 0, "x", true));
        while (s.event()) |_| {}
        const bytes: [20_000]u8 = @splat('x');
        try testing.expectEqual(@as(usize, 4096), try s.write(id, &bytes));
        var p: Sent = .{};
        while (s.held != 0) try flushOne(s, &p, 1200);
        while (s.event()) |_| try testing.expectEqual(@as(usize, 0), try s.write(id, &bytes));
        // No acknowledgement comes any more. The client reads.
        try ok(s, .{ .max_stream_data = .{ .id = id, .max = 40_000 } });
        try expectEvents(s, &.{.{ .writable = id }});
        try testing.expectEqual(@as(usize, 4096), try s.write(id, &bytes));
    }
}

test "an allowance: what is received and not read is of it" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    o.pool.allowance = 100_000;
    const upload: [1000]u8 = @splat('u');
    for (0..60) |k| try ok(s, data(0, @intCast(1000 * k), &upload, false));
    const bytes: [200_000]u8 = @splat('x');
    try testing.expectEqual(@as(usize, 40_000), try s.write(sid(0), &bytes));
}

test "a pressed pool: a writer takes no more than it has credit for and 16 KiB, however large its share is" {
    var o: One = undefined;
    o.pool = Pool.init(testing.allocator, .{});
    o.pool.pressed = true;
    // The windows would take more than the cap of the connection: it is the cap that counts, and the pressure.
    o.s = Streams.init(&o.pool, .server, .{ .send_conn_cap = 100_000, .send_stream_share = 60_000 });
    defer o.deinit();
    const s = &o.s;
    var peer = big_peer;
    peer.initial_max_stream_data_uni = 5000;
    s.setPeerLimits(&peer);
    s.windowIs(100_000);
    const bytes: [200_000]u8 = @splat('x');
    const id = try s.openStream(.uni);
    try testing.expectEqual(@as(usize, 5000 + streams_mod.ahead), try s.write(id, &bytes));
}

test "an allowance: the only writer past it that waits is topped up as the peer takes what it holds" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    o.pool.allowance = 0;
    const bytes: [10_000]u8 = @splat('x');
    const id = try s.openStream(.bidi);
    try testing.expectEqual(@as(usize, 4096), try s.write(id, &bytes));
    var p: Sent = .{};
    // Half of it, and a chunk is free again.
    try flushOne(s, &p, 1200);
    try flushOne(s, &p, 1200);
    try testing.expect(s.held != 0);
    try expectEvents(s, &.{.{ .writable = id }});
    try testing.expect(try s.write(id, &bytes) > 0);
}

test "a stream that holds all it may by its own cap does not stand in line for the connection's" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 8000, .send_conn_cap = 100_000 });
    defer o.deinit();
    const s = &o.s;
    o.pool.allowance = 50_000;
    const bytes: [20_000]u8 = @splat('x');
    const id = try s.openStream(.bidi);
    try testing.expectEqual(@as(usize, 8000), try s.write(id, &bytes));
    try testing.expect(!s.hasWaiters());
    var p: Sent = .{};
    for (0..10) |_| try p.write(s, 1200);
    try testing.expectEqual(@as(u64, 8000), s.send_sent);
    try testing.expect(!s.sendProgress(id).?.waits);
}

test "sendProgress: a writer in line that has used up the peer's credit waits for the peer, not for its turn" {
    var o: One = undefined;
    const id = try pressedWriter(&o, 1 << 30, 5000, 100_000, 5000 + streams_mod.ahead);
    defer o.deinit();
    try testing.expect(o.s.hasWaiters());
    try testing.expect(o.s.sendProgress(id).?.waits);
    var p: Sent = .{};
    for (0..10) |_| try p.write(&o.s, 1200);
    try testing.expectEqual(@as(u64, 5000), o.s.send_sent);
    try testing.expect(!o.s.sendProgress(id).?.waits);
}

test "a writer that could not be put in line for lack of memory is still told when the peer's credit or the end of the pressure makes room" {
    var peer = big_peer;
    peer.initial_max_stream_data_uni = 5000;
    const bytes: [200_000]u8 = @splat('x');
    var reached: usize = 0;
    for (0..64) |k| {
        for ([_]bool{ true, false }) |by_credit| {
            var failing: std.testing.FailingAllocator = .init(testing.allocator, .{});
            var o: One = undefined;
            o.pool = Pool.init(failing.allocator(), .{});
            o.pool.pressed = true;
            o.s = Streams.init(&o.pool, .server, .{});
            defer o.deinit();
            const s = &o.s;
            s.setPeerLimits(&peer);
            s.windowIs(100_000);
            const id = try s.openStream(.uni);
            failing.fail_index = failing.alloc_index + k;
            failing.resize_fail_index = failing.resize_index;
            const n = s.write(id, &bytes) catch 0;
            failing.fail_index = std.math.maxInt(usize);
            failing.resize_fail_index = std.math.maxInt(usize);
            // All of it was taken, and nothing but the place in the line was refused.
            if (n != 5000 + streams_mod.ahead or s.hasWaiters()) continue;
            reached += 1;
            if (by_credit) {
                try ok(s, .{ .max_stream_data = .{ .id = id, .max = 40_000 } });
            } else {
                // An acknowledgement while the pressure lasts: still no room, so it goes in line now.
                var p: Sent = .{};
                try flushOne(s, &p, 1200);
                try expectEvents(s, &.{});
                o.pool.pressed = false;
                s.relieved();
            }
            try expectEvents(s, &.{.{ .writable = id }});
        }
    }
    try testing.expect(reached >= 2);
}

test "an allowance: a window does not grow past it, to be given all at once when there is more again" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 30_000, .max_data_window = 1 << 20, .stream_data_bidi_remote = 24_000, .max_stream_window = 1 << 20 });
    defer o.deinit();
    const s = &o.s;
    o.pool.allowance = 40_000;
    const bytes: [1000]u8 = @splat('y');
    var at: u62 = 0;
    for (0..200) |i| {
        try ok(s, data(0, at, &bytes, false));
        if (i == 0) while (try s.acceptStream(.bidi)) |_| {};
        at += bytes.len;
        s.consume(sid(0), bytes.len);
        var buf: [1200]u8 = undefined;
        const w = try s.writeFrames(&buf, 1000 + i, 1 << 30);
        try s.onAcked(w.record);
    }
    try testing.expect(s.kinds[0].list.items[0].window.size <= 40_000);
    try testing.expect(s.window.size <= 40_000);
}

test "past its allowance a peer gets less credit for what waits, down to half" {
    for ([_][2]u64{ .{ 0, 16 << 10 }, .{ 5000, (16 << 10) - 5000 }, .{ 100_000, 8 << 10 } }) |x| {
        var o: One = undefined;
        o.init(testing.allocator, .server, .{ .max_data = 16 << 10, .stream_data_bidi_remote = 16 << 10 });
        defer o.deinit();
        const s = &o.s;
        o.pool.allowance = 0;
        s.waits(x[0]);
        try ok(s, .{ .reset_stream = .{ .id = sid(0), .code = 7, .final_size = 16_000 } });
        var p: Sent = .{};
        try flushOne(s, &p, 100);
        try p.expectKinds(&.{.max_data});
        try testing.expectEqual(@as(u62, @intCast(16_000 + x[1])), p.frames[0].max_data);
        drainEvents(s);
    }
}

test "past its allowance and without pressure, writers that wait for credit of the connection go on when it comes" {
    var o: One = undefined;
    o.pool = Pool.init(testing.allocator, .{});
    o.s = Streams.init(&o.pool, .server, .{});
    defer o.deinit();
    const s = &o.s;
    s.setPeerLimits(&.{ .initial_max_data = 4096, .initial_max_stream_data_uni = 1 << 20, .initial_max_streams_uni = 10 });
    o.pool.allowance = 100_000;
    s.others = 100_000;
    const bytes: [20_000]u8 = @splat('x');
    var all: [6]StreamId = undefined;
    var left: [6]usize = @splat(bytes.len);
    for (&all, &left) |*id, *n| {
        id.* = try s.openStream(.uni);
        n.* -= try s.write(id.*, &bytes);
    }
    var p: Sent = .{};
    for (1..60) |k| {
        for (0..20) |_| {
            try flushOne(s, &p, 1200);
            while (s.event()) |e| {
                const i = std.mem.findScalar(StreamId, &all, e.writable).?;
                left[i] -= try s.write(all[i], bytes[0..left[i]]);
            }
        }
        try ok(s, .{ .max_data = @intCast(4096 * (k + 1)) });
    }
    try testing.expectEqual(@as([6]usize, @splat(0)), left);
}

test "a pressed pool: many streams without credit hold 16 KiB together, and one the peer reads goes through all the same" {
    var o: One = undefined;
    const first = try pressedWriter(&o, 1 << 30, 2000, 12_000, 2000 + streams_mod.ahead);
    defer o.deinit();
    const bytes: [50_000]u8 = @splat('x');
    var all: [60]StreamId = undefined;
    all[0] = first;
    for (all[1..]) |*id| {
        id.* = try o.s.openStream(.uni);
        _ = try o.s.write(id.*, &bytes);
    }
    var p: Sent = .{};
    for (0..500) |_| {
        try flushOne(&o.s, &p, 1200);
        while (o.s.event()) |ev| _ = try o.s.write(ev.writable, &bytes);
    }
    // One chunk has octets of both sorts.
    try testing.expect(o.s.held <= streams_mod.ahead + 2048);
    const sent = o.s.send_sent;
    // The peer comes to read the last of them.
    try ok(&o.s, .{ .max_stream_data = .{ .id = all[59], .max = 1 << 19 } });
    for (0..500) |_| {
        while (o.s.event()) |ev| _ = try o.s.write(ev.writable, &bytes);
        try flushOne(&o.s, &p, 1200);
    }
    try testing.expect(o.s.send_sent - sent > 400_000);
}

test "an allowance: windows grow no further, and streams nobody reads do not stop the one that is read" {
    for ([_]u64{ 40_000, 0 }) |credit| {
        var o: One = undefined;
        o.init(testing.allocator, .server, .{ .max_data = 200_000, .max_data_window = 1 << 20, .stream_data_bidi_remote = 24_000, .max_stream_window = 1 << 20 });
        defer o.deinit();
        const s = &o.s;
        const bytes: [1000]u8 = @splat('y');
        // Four wait for somebody who reads them, with more than one may hold.
        for (1..5) |k| for (0..24) |i| try ok(s, data(@intCast(4 * k), @intCast(i * 1000), &bytes, false));
        o.pool.allowance = credit;
        while (try s.acceptStream(.bidi)) |_| {}
        var at: u62 = 0;
        for (0..200) |i| {
            // No word of being blocked, as the peer need not say it.
            if (at + bytes.len > if (i != 0) s.kinds[0].list.items[0].window.limit else 24_000) return error.Stuck;
            try ok(s, data(0, at, &bytes, false));
            if (i == 0) while (try s.acceptStream(.bidi)) |_| {};
            at += bytes.len;
            s.consume(sid(0), bytes.len);
            var buf: [1200]u8 = undefined;
            const w = try s.writeFrames(&buf, 1000 + i, 1 << 30);
            try s.onAcked(w.record);
            const x = s.kinds[0].list.items[0];
            try testing.expect(x.window.limit <= @max(24_000, at + @max(credit, 8192)));
            try testing.expect(s.window.limit <= @max(200_000, s.consumed + @max(credit, 96_000 + (16 << 10))));
        }
    }
}

test "first windows for less: all by one factor, and none of no use" {
    const c: Config = .{ .max_data = 16_000_000, .stream_data_bidi_local = 100_000, .stream_data_bidi_remote = 140_000, .stream_data_uni = 1000 };
    try testing.expect(c.within(16_000_000) == null);
    const x = c.within(1_600_000).?;
    try testing.expectEqual([4]u64{ 1_600_000, 10_000, 14_000, 1000 }, [4]u64{ x.max_data, x.stream_data_bidi_local, x.stream_data_bidi_remote, x.stream_data_uni });
    try testing.expectEqual(@as(u32, 1024), c.within(16_384).?.stream_data_bidi_remote);
}

test "streams share a connection credit that comes in drops" {
    const inc = try shares(true);
    for (inc) |n| try testing.expectEqual(@as(u64, 400), n);
    // Not incremental: the lowest id gets everything.
    const seq = try shares(false);
    try testing.expectEqualSlices(u64, &.{ 1200, 0, 0 }, &seq);
}

test "writers waiting for the connection cap get their turn" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{ .send_stream_cap = 4096, .send_conn_cap = 8192, .send_stream_share = 0 });
    defer o.deinit();
    const s = &o.s;
    // Twice the stream cap: every write is short, so every stream asks again.
    const x: [8192]u8 = @splat('x');
    var took: [8]u64 = @splat(0);
    for (0..8) |i| took[i] += try s.write(try s.openStream(.uni), &x);
    var p: Sent = .{};
    for (0..400) |_| {
        try flushOne(s, &p, 1200);
        while (s.event()) |e| switch (e) {
            .writable => |id| took[@intCast(@backingInt(id) >> 2)] += try s.write(id, &x),
            else => {},
        };
    }
    for (took) |n| try testing.expect(n > 8192);
}

test "a body borrowed behind small headers does not take a chunk per header" {
    var counting = std.testing.FailingAllocator.init(testing.allocator, .{});
    var o: One = undefined;
    o.init(counting.allocator(), .client, .{});
    defer o.deinit();
    const s = &o.s;
    const body: [16384]u8 = @splat('b');
    const id = try s.openStream(.uni);
    // A gigabyte of body, and a reader that acknowledges nothing.
    for (0..65536) |_| {
        try testing.expectEqual(@as(usize, 3), try s.write(id, "hdr"));
        _ = try s.writeBorrowed(id, &body, .{});
    }
    try testing.expect(o.pool.used <= 65536 * 3 / o.pool.chunk_size + 2);
    // Everything live: the headers, and at most 100 octets to note each of the 131072 pieces. A
    // chunk for each header would be five times this.
    try testing.expect(counting.allocated_bytes - counting.freed_bytes <= 65536 * 2 * 100);
}

test "STOP_SENDING also when the size is known but not everything arrived" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    try ok(&o.s, data(0, 100, "x", true));
    o.s.stopSending(sid(0), 5);
    try expectFrames(&o.s, &.{.stop_sending});
}

test "a write cut short by lack of memory is followed by writable" {
    const x: [5000]u8 = @splat('x');
    var partial: usize = 0;
    for (0..8) |k| {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{});
        var o: One = undefined;
        o.init(failing.allocator(), .client, .{});
        defer o.deinit();
        const id = try o.s.openStream(.uni);
        failing.fail_index = failing.alloc_index + k;
        const n = o.s.write(id, &x) catch continue;
        failing.fail_index = std.math.maxInt(usize);
        if (n == x.len) continue;
        partial += 1;
        var p: Sent = .{};
        while (true) {
            try flushOne(&o.s, &p, 1200);
            if (p.n == 0) break;
        }
        try testing.expectEqual(Event{ .writable = id }, o.s.event().?);
    }
    try testing.expect(partial != 0);
}

test "octets written before a failed insert are wiped" {
    const secret: [5000]u8 = @splat('s');
    for (0..8) |k| {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = k });
        var o: One = undefined;
        o.init(failing.allocator(), .server, .{});
        defer o.deinit();
        _ = o.s.onFrame(data(2, 0, &secret, false), 8) catch {};
        o.s.stopSending(sid(2), 0);
        var node = o.pool.free;
        while (node) |n| : (node = n.next) {
            const c: [*]const u8 = @ptrCast(n);
            try testing.expectEqual(null, std.mem.findScalar(u8, c[@sizeOf(usize)..o.pool.chunk_size], 's'));
        }
    }
}

/// No released chunk may still hold an `'s'`; the first word of a free chunk is the list's.
fn expectWiped(pool: *const Pool) !void {
    var node = pool.free;
    while (node) |n| : (node = n.next) {
        const c: [*]const u8 = @ptrCast(n);
        try testing.expectEqual(null, std.mem.findScalar(u8, c[@sizeOf(usize)..pool.chunk_size], 's'));
    }
}

test "consumed octets are wiped, also the chunks released in front of a gap" {
    const secret: [9000]u8 = @splat('s');
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(2, 0, &secret, false));
    try ok(s, data(2, 20000, &secret, true));
    while (true) {
        const r = try s.peek(sid(2));
        if (r.bytes.len == 0) break;
        s.consume(sid(2), r.bytes.len);
    }
    try expectWiped(&o.pool);
    s.stopSending(sid(2), 0);
    try testing.expectEqual(@as(u32, 0), o.pool.used);
    try expectWiped(&o.pool);
}

test "a frame refused for lack of memory is accepted whole when it comes again" {
    const len = 9000;
    var body: [len]u8 = undefined;
    for (&body, 0..) |*b, i| b.* = pattern(i);
    var failed: usize = 0;
    for (0..24) |k| {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{});
        var o: One = undefined;
        o.init(failing.allocator(), .server, .{});
        defer o.deinit();
        const s = &o.s;
        // A gap in front, so that the second frame goes through the range bookkeeping.
        try ok(s, data(2, len - 100, body[len - 100 ..], true));
        failing.fail_index = failing.alloc_index + k;
        const high = s.recv_high;
        if (s.onFrame(data(2, 0, body[0 .. len - 100], false), 8)) |fault| {
            try testing.expectEqual(null, fault);
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(high, s.recv_high);
            failed += 1;
            failing.fail_index = std.math.maxInt(usize);
            try ok(s, data(2, 0, body[0 .. len - 100], false));
        }
        var at: usize = 0;
        while (at < len) {
            const r = try s.peek(sid(2));
            try testing.expect(r.bytes.len != 0);
            for (r.bytes, 0..) |b, i| try testing.expectEqual(body[at + i], b);
            at += r.bytes.len;
            s.consume(sid(2), r.bytes.len);
        }
        try testing.expectEqual(@as(u32, 0), o.pool.used);
    }
    try testing.expect(failed != 0);
}

test "writes cut short by lack of memory leave the connection's count the sum of the streams'" {
    const x: [3000]u8 = @splat('x');
    for (0..16) |k| {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{});
        var o: One = undefined;
        o.init(failing.allocator(), .client, .{});
        defer o.deinit();
        const s = &o.s;
        const a = try s.openStream(.uni);
        const b = try s.openStream(.uni);
        failing.fail_index = failing.alloc_index + k;
        var taken: u64 = 0;
        for ([_]StreamId{ a, b, a, b }) |id| taken += s.write(id, &x) catch 0;
        try testing.expectEqual(taken, s.held);
        failing.fail_index = std.math.maxInt(usize);
        var p: Sent = .{};
        var sent: u64 = 0;
        while (true) {
            try flushOne(s, &p, 1200);
            if (p.n == 0) break;
            for (p.frames[0..p.n]) |f| if (f == .stream) {
                sent += f.stream.data.len;
            };
        }
        try testing.expectEqual(taken, sent);
        try testing.expectEqual(@as(u64, 0), s.held);
    }
}

const Releases = struct {
    n: usize = 0,

    fn release(ctx: ?*anyopaque, _: []const u8) void {
        const r: *Releases = @ptrCast(@alignCast(ctx.?));
        r.n += 1;
    }
};

test "rejected 0-RTT: every stream is gone, borrowed pieces come back once, old records match nothing" {
    var releases: Releases = .{};
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    const a = try s.openStream(.bidi);
    _ = try s.write(a, "early");
    _ = try s.writeBorrowed(a, "borrowed", .{ .ctx = &releases, .func = Releases.release });
    try s.finish(a);
    var old: Sent = .{};
    try old.write(s, 1200);
    try testing.expect(!old.record.isEmpty());

    var small = big_peer;
    small.initial_max_data = 10;
    small.initial_max_streams_bidi = 1;
    s.rejectEarlyData(&small);
    try testing.expectEqual(@as(usize, 1), releases.n);
    try testing.expectEqual(null, s.event());
    try testing.expect(!s.wantsWrite());
    try testing.expectEqual(@as(u64, 0), s.held);

    // The same id again: what was sent early must not count for it.
    try testing.expectEqual(a, try s.openStream(.bidi));
    try testing.expectError(error.StreamLimit, s.openStream(.bidi));
    _ = try s.write(a, "a longer second attempt");
    try s.finish(a);
    var new: Sent = .{};
    try new.write(s, 1200);
    drainEvents(s);
    // The record from before is not the one just written, though it was made alike: reporting it
    // does nothing, and the new one can still be lost and sent again.
    try s.onAcked(old.record);
    try testing.expectEqual(null, s.event());
    try s.onLost(old.record);
    try s.onLost(new.record);
    var again: Sent = .{};
    try again.write(s, 1200);
    var sent: usize = 0;
    for (again.frames[0..again.n]) |f| if (f == .stream) {
        // The handshake's credit, not the one in force before.
        try testing.expectEqualStrings("a longer s", f.stream.data);
        sent += 1;
    };
    try testing.expectEqual(@as(usize, 1), sent);
    try testing.expectEqual(@as(usize, 1), releases.n);
}

test "accepted 0-RTT: a limit below the remembered one is refused" {
    const names = [_][]const u8{
        "initial_max_data",
        "initial_max_stream_data_bidi_local",
        "initial_max_stream_data_bidi_remote",
        "initial_max_stream_data_uni",
        "initial_max_streams_bidi",
        "initial_max_streams_uni",
    };
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    inline for (names) |name| {
        var lower = big_peer;
        @field(lower, name) -= 1;
        try testing.expectError(error.LimitReduced, o.s.acceptEarlyData(&big_peer, &lower));
    }
    var higher = big_peer;
    higher.initial_max_data += 1;
    try o.s.acceptEarlyData(&big_peer, &higher);
    try testing.expectEqual(higher.initial_max_data, o.s.send_max);
}

test "with the credit used up there is nothing to write, with data waiting or without" {
    var o: One = undefined;
    o.init(testing.allocator, .client, .{});
    defer o.deinit();
    const s = &o.s;
    s.send_max = 3;
    const id = try s.openStream(.uni);
    _ = try s.write(id, "abc");
    var p: Sent = .{};
    try flushOne(s, &p, 1200);
    // Used up and nothing waiting: nobody is blocked.
    try testing.expect(!s.wantsWrite());
    _ = try s.write(id, "def");
    try testing.expect(s.wantsWrite());
    try flushOne(s, &p, 1200);
    try p.expectKinds(&.{.data_blocked});
    // Said once; the data stays where it is.
    try testing.expect(!s.wantsWrite());
}

test "a lost copy of an acknowledged STOP_SENDING is not sent again" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{});
    defer o.deinit();
    const s = &o.s;
    try ok(s, data(0, 0, "x", false));
    s.stopSending(sid(0), 5);
    var first: Sent = .{};
    try first.write(s, 1200);
    try first.expectKinds(&.{.stop_sending});
    try s.retransmit(first.record);
    var probe: Sent = .{};
    try probe.write(s, 1200);
    try probe.expectKinds(&.{.stop_sending});
    try s.onAcked(probe.record);
    try s.onLost(first.record);
    try testing.expect(!s.wantsWrite());
}

test "small writes one after another make one piece, not one each" {
    var counting = std.testing.FailingAllocator.init(testing.allocator, .{});
    var o: One = undefined;
    o.init(counting.allocator(), .client, .{});
    defer o.deinit();
    const id = try o.s.openStream(.uni);
    for (0..8192) |_| try testing.expectEqual(@as(usize, 1), try o.s.write(id, "x"));
    // Four chunks of octets; a note for each write would be hundreds of kilobytes.
    try testing.expect(counting.allocated_bytes - counting.freed_bytes <= 32 << 10);
}

test "octets nobody reads take credit, but the other streams go on" {
    // The client writes on two streams; the server holds the first unread, and reads the second.
    for ([_]usize{ 0, 499, 501, 700, 999 }) |held| {
        for ([_]bool{ true, false }) |says_blocked| {
            // A peer that says nothing when it is blocked may stop when over 7/8 are held.
            if (!says_blocked and held > 875) continue;
            var o: One = undefined;
            o.init(testing.allocator, .server, .{ .max_data = 1000, .max_data_window = 1000, .stream_data_uni = 1 << 20 });
            defer o.deinit();
            const s = &o.s;
            const x: [1000]u8 = @splat('x');
            try ok(s, data(2, 0, x[0..held], false));
            var limit: usize = 1000;
            var sent: usize = 0;
            var rounds: usize = 0;
            while (sent < 20_000) : (rounds += 1) {
                try testing.expect(rounds < 20_000);
                const n = @min(limit - held - sent, 1000);
                if (n != 0) try ok(s, data(6, @intCast(sent), x[0..n], false));
                sent += n;
                if (says_blocked) try ok(s, .{ .data_blocked = @intCast(limit) });
                // Read in small steps: the last one alone would not raise the limit.
                while (true) {
                    const got = (try s.peek(sid(6))).bytes.len;
                    if (got == 0) break;
                    s.consume(sid(6), @min(got, 100));
                }
                var p: Sent = .{};
                try flushOne(s, &p, 1000);
                const before = limit;
                for (p.frames[0..p.n]) |f| switch (f) {
                    .max_data => |v| limit = @intCast(v),
                    else => {},
                };
                if (limit == before) return error.Standstill;
                try testing.expect(limit <= sent + 1000);
            }
        }
    }
}

test "one stream: a reader that waits for more than half of its window gets it" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .stream_data_uni = 1000, .max_stream_window = 1000 });
    defer o.deinit();
    const s = &o.s;
    const x: [1000]u8 = @splat('x');
    var p: Sent = .{};
    // 300 read, 700 held because the reader needs 750 in one piece.
    try ok(s, data(2, 0, &x, false));
    s.consume(sid(2), 300);
    try flushOne(s, &p, 1000);
    try p.expectKinds(&.{.max_stream_data});
    try testing.expectEqual(@as(u62, 1300), p.frames[0].max_stream_data.max);
    // A gain under an eighth waits for the peer's word, and an old limit is no word.
    s.consume(sid(2), 50);
    try ok(s, data(2, 1000, x[0..300], false));
    try testing.expect(!s.wantsWrite());
    try ok(s, .{ .stream_data_blocked = .{ .id = sid(2), .limit = 1000 } });
    try testing.expect(!s.wantsWrite());
    try ok(s, .{ .stream_data_blocked = .{ .id = sid(2), .limit = 1300 } });
    try flushOne(s, &p, 1000);
    try p.expectKinds(&.{.max_stream_data});
    try testing.expectEqual(@as(u62, 1350), p.frames[0].max_stream_data.max);
    // Its word counts once.
    s.consume(sid(2), 1);
    try testing.expect(!s.wantsWrite());
    // Given up: no more credit, whatever the peer says.
    s.stopSending(sid(2), 7);
    try flushOne(s, &p, 1000);
    try p.expectKinds(&.{.stop_sending});
    try ok(s, .{ .stream_data_blocked = .{ .id = sid(2), .limit = 1350 } });
    try testing.expect(!s.wantsWrite());
}

test "a blocked peer: the word counts once, for the current limit, also after the reader has stopped" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 1000, .max_data_window = 1000, .stream_data_uni = 1 << 20 });
    defer o.deinit();
    const s = &o.s;
    const x: [1000]u8 = @splat('x');
    var p: Sent = .{};
    try ok(s, data(2, 0, &x, false));
    s.consume(sid(2), 50);
    try testing.expect(!s.wantsWrite());
    try ok(s, .{ .data_blocked = 999 });
    try testing.expect(!s.wantsWrite());
    try ok(s, .{ .data_blocked = 1000 });
    try flushOne(s, &p, 1000);
    try p.expectKinds(&.{.max_data});
    try testing.expectEqual(@as(u62, 1050), p.frames[0].max_data);
    s.consume(sid(2), 50);
    try testing.expect(!s.wantsWrite());
}

test "no window update for a stream whose size is known, with a gap in it" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .stream_data_uni = 1000, .max_stream_window = 1000 });
    defer o.deinit();
    const s = &o.s;
    const x: [1000]u8 = @splat('x');
    try ok(s, data(2, 900, x[0..100], true));
    try ok(s, data(2, 0, x[0..600], false));
    s.consume(sid(2), 600);
    try ok(s, .{ .stream_data_blocked = .{ .id = sid(2), .limit = 1000 } });
    try testing.expect(!s.wantsWrite());
}

test "the limit is due on arrival too, when the reader has already stopped" {
    var o: One = undefined;
    o.init(testing.allocator, .server, .{ .max_data = 1000, .max_data_window = 1000, .stream_data_uni = 1000, .max_stream_window = 1000 });
    defer o.deinit();
    const s = &o.s;
    const x: [1000]u8 = @splat('x');
    try ok(s, data(2, 0, x[0..500], false));
    s.consume(sid(2), 200);
    try testing.expect(!s.wantsWrite());
    try ok(s, data(2, 500, x[0..300], false));
    try testing.expect(!s.wantsWrite());
    try ok(s, data(2, 800, x[0..1], false));
    var p: Sent = .{};
    try flushOne(s, &p, 1000);
    try p.expectKinds(&.{ .max_data, .max_stream_data });
    try testing.expectEqual(@as(u62, 1200), p.frames[0].max_data);
    try testing.expectEqual(@as(u62, 1200), p.frames[1].max_stream_data.max);
}
