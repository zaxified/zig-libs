// SPDX-License-Identifier: MIT

//! Frame refusals with the code each maps to, the ACK range arithmetic, the header-only writers and
//! the space computations.

const std = @import("std");
const testing = std.testing;
const frame = @import("frame.zig");
const varint = @import("varint.zig");
const types = @import("types.zig");
const Frame = frame.Frame;

fn refuses(err: frame.Error, bytes: []const u8) !void {
    try testing.expectError(err, frame.parse(bytes));
}

test "refusals, and the transport error each closes with" {
    try refuses(error.NoFrames, "");
    // PING written in two octets: the type is not in its shortest form.
    try refuses(error.NonMinimalType, &.{ 0x40, 0x01 });
    try refuses(error.NonMinimalType, &.{ 0x80, 0, 0, 0x3f });
    try refuses(error.UnknownFrame, &.{ 0x40, 0x40 });
    try refuses(error.Truncated, &.{0x40});
    try refuses(error.UnknownFrame, &.{0x20});
    try refuses(error.UnknownFrame, &.{0x2f});
    try refuses(error.UnknownFrame, &.{0x32});
    try refuses(error.UnknownFrame, &.{0x3f});
    // A DATAGRAM whose length runs past the payload.
    try refuses(error.Truncated, &.{ 0x31, 2, 1 });
    try refuses(error.Truncated, &.{0x31});
    try testing.expectEqual(.frame_encoding_error, frame.code(error.Truncated));
    try testing.expectEqual(.frame_encoding_error, frame.code(error.UnknownFrame));
    try testing.expectEqual(.frame_encoding_error, frame.code(error.FrameEncoding));
    try testing.expectEqual(.protocol_violation, frame.code(error.NonMinimalType));
    try testing.expectEqual(.protocol_violation, frame.code(error.NoFrames));
}

test "field ranges of §19" {
    // NEW_TOKEN without a token.
    try refuses(error.FrameEncoding, &.{ 0x07, 0 });
    // MAX_STREAMS and STREAMS_BLOCKED: 2^60 is the last value.
    for ([_]u8{ 0x12, 0x13, 0x16, 0x17 }) |t| {
        var buf = [_]u8{ t, 0xd0, 0, 0, 0, 0, 0, 0, 0 };
        _ = try frame.parse(&buf);
        buf[8] = 1;
        try refuses(error.FrameEncoding, &buf);
    }
    // NEW_CONNECTION_ID: retire_prior_to above the sequence number, a CID of 0 and of 21 octets.
    var ncid: [2 + 1 + 1 + 21 + 16]u8 = @splat(0);
    ncid[0] = 0x18;
    ncid[1] = 3;
    ncid[2] = 4;
    ncid[3] = 8;
    try refuses(error.FrameEncoding, &ncid);
    ncid[2] = 3;
    _ = try frame.parse(&ncid);
    for ([_]u8{ 0, 21, 255 }) |len| {
        ncid[3] = len;
        try refuses(error.FrameEncoding, &ncid);
    }
    for ([_]u8{ 1, 20 }) |len| {
        ncid[3] = len;
        try testing.expectEqual(@as(usize, len), (try frame.parse(&ncid)).frame.new_connection_id.cid.len);
    }
    // STREAM and CRYPTO: offset plus length may reach 2^62-1 and no further.
    const top = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe };
    try refuses(error.FrameEncoding, &([_]u8{0x06} ++ top ++ [_]u8{ 2, 0, 0 }));
    _ = try frame.parse(&([_]u8{0x06} ++ top ++ [_]u8{ 1, 0 }));
    try refuses(error.FrameEncoding, &([_]u8{ 0x0e, 0 } ++ top ++ [_]u8{ 2, 0, 0 }));
    _ = try frame.parse(&([_]u8{ 0x0e, 0 } ++ top ++ [_]u8{ 1, 0 }));
    try refuses(error.FrameEncoding, &([_]u8{ 0x0c, 0 } ++ top ++ [_]u8{ 0, 0 }));
    // Lengths beyond the payload.
    try refuses(error.Truncated, &.{ 0x06, 0, 2, 0 });
    try refuses(error.Truncated, &.{ 0x0a, 0, 2, 0 });
    try refuses(error.Truncated, &.{ 0x1c, 0, 0, 1 });
    try refuses(error.Truncated, &.{ 0x1d, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff });
}

test "ACK: ranges may not run under zero, and the count may not exceed the pairs present" {
    // largest 10, first range 11.
    try refuses(error.FrameEncoding, &.{ 0x02, 10, 0, 0, 11 });
    _ = try frame.parse(&.{ 0x02, 10, 0, 0, 10 });
    // After smallest 2 only gap 0 fits (largest 0).
    _ = try frame.parse(&.{ 0x02, 10, 0, 1, 8, 0, 0 });
    try refuses(error.FrameEncoding, &.{ 0x02, 10, 0, 1, 8, 1, 0 });
    try refuses(error.FrameEncoding, &.{ 0x02, 10, 0, 1, 8, 0, 1 });
    try refuses(error.FrameEncoding, &.{ 0x02, 10, 0, 1, 9, 0, 0 });
    try refuses(error.Truncated, &.{ 0x02, 10, 0, 2, 0, 0, 0 });
    try refuses(error.Truncated, &.{ 0x02, 10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0 });
    try refuses(error.Truncated, &.{ 0x03, 10, 0, 0, 0, 1, 2 });
    const p = try frame.parse(&.{ 0x02, 10, 0, 1, 2, 3, 1 });
    var it = p.frame.ack.ranges();
    try testing.expectEqualDeep(@as(?frame.Range, .{ .smallest = 8, .largest = 10 }), it.next());
    try testing.expectEqualDeep(@as(?frame.Range, .{ .smallest = 2, .largest = 3 }), it.next());
    try testing.expectEqual(@as(?frame.Range, null), it.next());
}

test "writeAck refuses ranges that overlap, touch, are reversed or are none" {
    var out: [64]u8 = undefined;
    const bad = [_][]const frame.Range{
        &.{},
        &.{.{ .smallest = 2, .largest = 1 }},
        &.{ .{ .smallest = 5, .largest = 9 }, .{ .smallest = 4, .largest = 4 } },
        &.{ .{ .smallest = 5, .largest = 9 }, .{ .smallest = 5, .largest = 5 } },
        &.{ .{ .smallest = 1, .largest = 9 }, .{ .smallest = 0, .largest = 0 } },
        &.{ .{ .smallest = 0, .largest = 9 }, .{ .smallest = 0, .largest = 0 } },
        &.{ .{ .smallest = 1, .largest = 1 }, .{ .smallest = 5, .largest = 5 } },
    };
    for (bad) |r| {
        try testing.expectError(error.Unencodable, frame.writeAck(&out, 0, r, null));
        try testing.expectError(error.Unencodable, frame.ackLen(0, r, null));
    }
    // One number apart: the gap field is 0.
    const close = [_]frame.Range{ .{ .smallest = 2, .largest = 2 }, .{ .smallest = 0, .largest = 0 } };
    const n = try frame.writeAck(&out, 0, &close, null);
    try testing.expectEqualSlices(u8, &.{ 0x02, 2, 0, 1, 0, 0, 0 }, out[0..n]);
    try testing.expectError(error.BufferTooShort, frame.writeAck(out[0 .. n - 1], 0, &close, null));
}

test "write refuses what parse refuses" {
    var out: [128]u8 = undefined;
    const long: [21]u8 = @splat(0);
    const bad = [_]Frame{
        .{ .ack = .{ .largest = 1, .delay = 0, .first_range = 2 } },
        .{ .ack = .{ .largest = 9, .delay = 0, .first_range = 0, .tail = &.{8} } },
        .{ .ack = .{ .largest = 9, .delay = 0, .first_range = 0, .tail = &.{0x40} } },
        .{ .ack = .{ .largest = 9, .delay = 0, .first_range = 0, .tail = &.{ 8, 0 } } },
        .{ .crypto = .{ .offset = varint.max, .data = "x" } },
        .{ .stream = .{ .id = @fromBackingInt(0), .offset = varint.max, .data = "x" } },
        .{ .new_token = "" },
        .{ .max_streams = .{ .dir = .bidi, .max = frame.max_streams_limit + 1 } },
        .{ .streams_blocked = .{ .dir = .uni, .limit = frame.max_streams_limit + 1 } },
        .{ .new_connection_id = .{ .sequence = 0, .retire_prior_to = 0, .cid = "", .reset_token = @splat(0) } },
        .{ .new_connection_id = .{ .sequence = 0, .retire_prior_to = 0, .cid = &long, .reset_token = @splat(0) } },
        .{ .new_connection_id = .{ .sequence = 0, .retire_prior_to = 1, .cid = "a", .reset_token = @splat(0) } },
    };
    for (bad) |f| try testing.expectError(error.Unencodable, f.write(&out));
    try testing.expectError(error.Unencodable, frame.writeStreamHeader(&out, @fromBackingInt(0), varint.max, 1, false));
    try testing.expectError(error.Unencodable, frame.writeCryptoHeader(&out, varint.max, 1));
    try testing.expectEqual(@as(usize, 11), try frame.writeStreamHeader(&out, @fromBackingInt(0), varint.max, 0, false));
    try testing.expectError(error.BufferTooShort, (Frame{ .max_data = 64 }).write(out[0..2]));
    try testing.expectError(error.BufferTooShort, (Frame{ .padding = 3 }).write(out[0..2]));
    try testing.expectEqual(@as(usize, 3), try (Frame{ .padding = 3 }).write(out[0..3]));
}

test "padding is one value, and the iterator walks a payload" {
    var buf: [64]u8 = @splat(0);
    buf[5] = 0x01;
    buf[6] = 0x1e;
    var it = frame.Iterator.init(buf[0..10]);
    try testing.expectEqual(@as(usize, 5), (try it.next()).?.padding);
    try testing.expectEqual(frame.Kind.ping, (try it.next()).?);
    try testing.expectEqual(frame.Kind.handshake_done, (try it.next()).?);
    try testing.expectEqual(@as(usize, 3), (try it.next()).?.padding);
    try testing.expectEqual(@as(?Frame, null), try it.next());

    var empty = frame.Iterator.init("");
    try testing.expectError(error.NoFrames, empty.next());
    try testing.expectEqual(@as(?Frame, null), try empty.next());

    var bad = frame.Iterator.init(&.{ 0x01, 0x20, 0x01 });
    _ = try bad.next();
    try testing.expectError(error.UnknownFrame, bad.next());
    try testing.expectEqual(@as(?Frame, null), try bad.next());
}

/// Header plus data of a STREAM frame carrying `d` octets.
fn streamTotal(id: types.StreamId, offset: u62, d: usize, explicit: bool) !usize {
    var out: [32]u8 = undefined;
    return d + try frame.writeStreamHeader(&out, id, offset, if (explicit) d else null, false);
}

fn checkSpace(space: usize, id: types.StreamId, offset: u62) !void {
    for ([_]bool{ false, true }) |explicit| {
        if (frame.maxStreamData(space, id, offset, explicit)) |d| {
            try testing.expect(try streamTotal(id, offset, d, explicit) <= space);
            try testing.expect(try streamTotal(id, offset, d + 1, explicit) > space);
        } else {
            try testing.expect(try streamTotal(id, offset, 0, explicit) > space);
        }
    }
    var out: [32]u8 = undefined;
    if (frame.maxCryptoData(space, offset)) |d| {
        try testing.expect(d + try frame.writeCryptoHeader(&out, offset, d) <= space);
        try testing.expect(d + 1 + try frame.writeCryptoHeader(&out, offset, d + 1) > space);
    } else {
        try testing.expect(try frame.writeCryptoHeader(&out, offset, 0) > space);
    }
}

test "maxStreamData and maxCryptoData give the most that fits, at every varint boundary" {
    const ids = [_]u62{ 0, 64, 16384, 1 << 30 };
    const offsets = [_]u62{ 0, 1, 64, 16384, 1 << 30 };
    for (ids) |i| for (offsets) |offset| {
        const id: types.StreamId = @fromBackingInt(i);
        for (0..200) |space| try checkSpace(space, id, offset);
        for (16300..16500) |space| try checkSpace(space, id, offset);
        for ((1 << 30) - 40..(1 << 30) + 40) |space| try checkSpace(space, id, offset);
    };
    // The offset caps the data before the space does.
    const zero: types.StreamId = @fromBackingInt(0);
    try testing.expectEqual(@as(?usize, 10), frame.maxStreamData(1000, zero, varint.max - 10, true));
    try testing.expectEqual(@as(?usize, 10), frame.maxStreamData(1000, zero, varint.max - 10, false));
    try testing.expectEqual(@as(?usize, 0), frame.maxCryptoData(1000, varint.max));
    try testing.expectEqual(@as(?usize, 63), frame.maxCryptoData(1 + 1 + 65, 0));
}

test "a header written alone, with the data behind it, is the frame" {
    var a: [64]u8 = undefined;
    var b: [64]u8 = undefined;
    const id: types.StreamId = @fromBackingInt(70);
    for ([_]u62{ 0, 77 }) |offset| {
        for ([_]bool{ false, true }) |last| {
            const h = try frame.writeStreamHeader(&a, id, offset, if (last) null else 5, true);
            @memcpy(a[h..][0..5], "hello");
            const n = try (Frame{ .stream = .{ .id = id, .offset = offset, .data = "hello", .fin = true, .last = last } }).write(&b);
            try testing.expectEqualSlices(u8, b[0..n], a[0 .. h + 5]);
            try testing.expectEqual(last, (try frame.parse(a[0 .. h + 5])).frame.stream.last);
        }
        const h = try frame.writeCryptoHeader(&a, offset, 5);
        @memcpy(a[h..][0..5], "hello");
        const n = try (Frame{ .crypto = .{ .offset = offset, .data = "hello" } }).write(&b);
        try testing.expectEqualSlices(u8, b[0..n], a[0 .. h + 5]);
    }
}

test "a run of padding ends at the first other octet, wherever it stands" {
    var buf: [40]u8 = @splat(0);
    for (1..buf.len + 1) |len| {
        try testing.expectEqual(len, (try frame.parse(buf[0..len])).len);
        for (1..len) |at| {
            buf[at] = 1;
            const p = try frame.parse(buf[0..len]);
            try testing.expectEqual(at, p.len);
            try testing.expectEqual(at, p.frame.padding);
            buf[at] = 0;
        }
    }
}

test "the iterator says which frame type it met, and each kind has its lowest" {
    // STREAM with all three bits, ACK with ECN, an unknown type, a type written too long.
    var it = frame.Iterator.init(&.{ 0x01, 0x13, 0x00, 0x0f, 4, 0, 0 });
    _ = try it.next();
    try testing.expectEqual(@as(u62, 0x01), it.frameType());
    _ = try it.next();
    try testing.expectEqual(@as(u62, 0x13), it.frameType());
    _ = try it.next();
    try testing.expectEqual(@as(u62, 0x0f), it.frameType());
    for ([_]struct { b: []const u8, t: u62, err: frame.Error }{
        .{ .b = &.{ 0x40, 0x41 }, .t = 0x41, .err = error.UnknownFrame },
        .{ .b = &.{ 0x40, 0x01 }, .t = 0x01, .err = error.NonMinimalType },
        .{ .b = &.{0x21}, .t = 0x21, .err = error.UnknownFrame },
        .{ .b = &.{0x40}, .t = 0, .err = error.Truncated },
        .{ .b = "", .t = 0, .err = error.NoFrames },
    }) |c| {
        var bad = frame.Iterator.init(c.b);
        try testing.expectError(c.err, bad.next());
        try testing.expectEqual(c.t, bad.frameType());
    }
    const lowest = [_]u62{ 0, 1, 2, 4, 5, 6, 7, 8, 0x10, 0x11, 0x12, 0x14, 0x15, 0x16, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x30, 0xaf, 0x1f };
    for (std.enums.values(frame.Kind), lowest) |k, want| try testing.expectEqual(want, k.wireType());
}

test "ACK_FREQUENCY and IMMEDIATE_ACK of draft-ietf-quic-ack-frequency-14: the type in two octets, four numbers, and back" {
    // 0xaf does not fit one octet of a varint: 0x40 0xaf. Sequence 5, 10 packets, 25 ms, a distance of 3.
    const wire = [_]u8{ 0x40, 0xaf, 5, 10, 0x80, 0x00, 0x61, 0xa8, 3, 0x1f, 0x01 };
    var it = frame.Iterator.init(&wire);
    const f = (try it.next()).?;
    try testing.expectEqual(@as(u62, 0xaf), it.frameType());
    try testing.expectEqualDeep(frame.AckFrequency{ .sequence = 5, .eliciting_threshold = 10, .max_ack_delay_us = 25_000, .reordering_threshold = 3 }, f.ack_frequency);
    try testing.expectEqual(Frame.immediate_ack, (try it.next()).?);
    try testing.expectEqual(@as(u62, 0x1f), it.frameType());
    try testing.expectEqual(Frame.ping, (try it.next()).?);
    try testing.expectEqual(@as(?Frame, null), try it.next());

    var buf: [16]u8 = undefined;
    const n = try f.write(&buf);
    try testing.expectEqual(f.encodedLen(), n);
    try testing.expectEqualSlices(u8, wire[0..9], buf[0..n]);
    try testing.expectEqualSlices(u8, &.{0x1f}, buf[0..try (@as(Frame, .immediate_ack)).write(&buf)]);
    // Every number is one of 62 bits; none has a range of its own here, the connection knows what it said.
    const most: Frame = .{ .ack_frequency = .{ .sequence = varint.max, .eliciting_threshold = varint.max, .max_ack_delay_us = varint.max, .reordering_threshold = 0 } };
    var long: [40]u8 = undefined;
    const m = try most.write(&long);
    try testing.expectEqual(@as(usize, 2 + 8 + 8 + 8 + 1), m);
    try testing.expectEqualDeep(most, (try frame.parse(long[0..m])).frame);

    // Each field that ends early, the type in four octets, and the neighbours of the type.
    for (1..9) |len| try refuses(error.Truncated, wire[0..len]);
    try refuses(error.NonMinimalType, &.{ 0x80, 0, 0, 0xaf, 5, 10, 1, 3 });
    try refuses(error.UnknownFrame, &.{ 0x40, 0xae, 5, 10, 1, 3 });
    try refuses(error.UnknownFrame, &.{ 0x40, 0xb0, 5, 10, 1, 3 });
    try testing.expectError(error.BufferTooShort, f.write(buf[0..8]));
}

test "DATAGRAM of RFC 9221 in both forms, parsed and written again" {
    // With a length, the frame ends where it says; without, at the end of the payload.
    const with = try frame.parse(&.{ 0x31, 2, 'a', 'b', 0x01 });
    try testing.expectEqual(@as(usize, 4), with.len);
    try testing.expectEqualStrings("ab", with.frame.datagram.data);
    try testing.expect(!with.frame.datagram.last);
    const rest = try frame.parse(&.{ 0x30, 'a', 'b', 0x01 });
    try testing.expectEqual(@as(usize, 4), rest.len);
    try testing.expectEqualSlices(u8, &.{ 'a', 'b', 0x01 }, rest.frame.datagram.data);
    try testing.expect(rest.frame.datagram.last);
    var buf: [16]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 0x31, 0 }, buf[0..try (frame.Frame{ .datagram = .{ .data = "" } }).write(&buf)]);
    try testing.expectEqualSlices(u8, &.{ 0x30, 'x' }, buf[0..try (frame.Frame{ .datagram = .{ .data = "x", .last = true } }).write(&buf)]);
}
