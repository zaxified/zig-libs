// SPDX-License-Identifier: MIT

//! The frames of RFC 9000 §19. `parse` gives slices of its input and allocates nothing; a parsed
//! frame written again gives the shortest encoding of the same frame. Whether a frame may stand in
//! the packet it came in is `rules.allowed`, asked by the caller.
//!
//! A sender that builds packets in place writes only the header of a STREAM or CRYPTO frame
//! (`writeStreamHeader`, `writeCryptoHeader`) and puts the data behind it itself; `maxStreamData`
//! and `maxCryptoData` say how much of it fits.
//!
//! DATAGRAM (RFC 9221) is read and written here; whether one may come is for the caller, who knows what
//! was said in the transport parameters.

const std = @import("std");
const varint = @import("varint.zig");
const cursor = @import("cursor.zig");
const types = @import("types.zig");
const TransportError = @import("error_code.zig").TransportError;
const In = cursor.In;
const Out = cursor.Out;
const StreamId = types.StreamId;
const Dir = types.Dir;

/// The highest stream count MAX_STREAMS or STREAMS_BLOCKED may name (§19.11).
pub const max_streams_limit: u62 = 1 << 60;

pub const Kind = enum {
    padding,
    ping,
    ack,
    reset_stream,
    stop_sending,
    crypto,
    new_token,
    stream,
    max_data,
    max_stream_data,
    max_streams,
    data_blocked,
    stream_data_blocked,
    streams_blocked,
    new_connection_id,
    retire_connection_id,
    path_challenge,
    path_response,
    /// CONNECTION_CLOSE of type 0x1c.
    connection_close,
    /// CONNECTION_CLOSE of type 0x1d.
    application_close,
    handshake_done,
    /// RFC 9221.
    datagram,
    /// draft-ietf-quic-ack-frequency-14 §4: how the receiver of the frame is asked to acknowledge.
    ack_frequency,
    /// The same draft, §5: an acknowledgement of this packet at once.
    immediate_ack,

    /// The lowest frame type of the kind, for the Frame Type field of CONNECTION_CLOSE (§19.19)
    /// when the frame was not received. A received one has its exact type in `Iterator.frameType`.
    pub fn wireType(k: Kind) u62 {
        return switch (k) {
            .padding => 0x00,
            .ping => 0x01,
            .ack => 0x02,
            .reset_stream => 0x04,
            .stop_sending => 0x05,
            .crypto => 0x06,
            .new_token => 0x07,
            .stream => 0x08,
            .max_data => 0x10,
            .max_stream_data => 0x11,
            .max_streams => 0x12,
            .data_blocked => 0x14,
            .stream_data_blocked => 0x15,
            .streams_blocked => 0x16,
            .new_connection_id => 0x18,
            .retire_connection_id => 0x19,
            .path_challenge => 0x1a,
            .path_response => 0x1b,
            .connection_close => 0x1c,
            .application_close => 0x1d,
            .handshake_done => 0x1e,
            .datagram => 0x30,
            .ack_frequency => ack_frequency_type,
            .immediate_ack => 0x1f,
        };
    }
};

/// Packet numbers `smallest` to `largest`, both included.
pub const Range = struct { smallest: u62, largest: u62 };

pub const EcnCounts = struct { ect0: u62, ect1: u62, ce: u62 };

pub const Ack = struct {
    largest: u62,
    /// As on the wire: microseconds divided by 2^ack_delay_exponent of the sender.
    delay: u62,
    first_range: u62,
    /// The (gap, length) pairs after the first range, still encoded. Borrowed from the input.
    tail: []const u8 = &.{},
    ecn: ?EcnCounts = null,

    /// The acknowledged ranges, highest first. Nothing is stored: it walks the octets.
    pub fn ranges(a: *const Ack) RangeIterator {
        return .{ .in = .{ .buf = a.tail }, .first = .{
            .smallest = a.largest -| a.first_range,
            .largest = a.largest,
        } };
    }
};

pub const RangeIterator = struct {
    in: In,
    first: ?Range,
    smallest: u62 = 0,

    pub fn next(it: *RangeIterator) ?Range {
        if (it.first) |r| {
            it.first = null;
            it.smallest = r.smallest;
            return r;
        }
        if (it.in.left() == 0) return null;
        // `parse` has checked every pair; an `Ack` built by hand with bad octets ends here.
        const gap = it.in.int() catch return null;
        const length = it.in.int() catch return null;
        const r = step(it.smallest, gap, length) orelse return null;
        it.smallest = r.smallest;
        return r;
    }
};

/// The range after one that ends at `below` (§19.3.1), null if it would go under zero.
fn step(below: u62, gap: u62, length: u62) ?Range {
    if (gap > below or below - gap < 2) return null;
    const largest = below - gap - 2;
    if (length > largest) return null;
    return .{ .smallest = largest - length, .largest = largest };
}

pub const ResetStream = struct { id: StreamId, code: u62, final_size: u62 };
pub const StopSending = struct { id: StreamId, code: u62 };
pub const Crypto = struct { offset: u62, data: []const u8 };

pub const Stream = struct {
    id: StreamId,
    offset: u62 = 0,
    data: []const u8,
    fin: bool = false,
    /// True when the frame has no Length field: the data runs to the end of the packet. `parse` says
    /// which form it saw; a writer may set it only for the last frame of a packet.
    last: bool = false,
};

pub const MaxStreamData = struct { id: StreamId, max: u62 };
pub const MaxStreams = struct { dir: Dir, max: u62 };
pub const StreamDataBlocked = struct { id: StreamId, limit: u62 };
pub const StreamsBlocked = struct { dir: Dir, limit: u62 };

pub const NewConnectionId = struct {
    sequence: u62,
    retire_prior_to: u62,
    /// 1 to 20 octets.
    cid: []const u8,
    reset_token: [16]u8,
};

pub const ConnectionClose = struct {
    code: TransportError,
    /// The type of the frame that caused the error, 0 if none is named.
    frame_type: u62 = 0,
    reason: []const u8 = &.{},
};

pub const ApplicationClose = struct { code: u62, reason: []const u8 = &.{} };

/// DATAGRAM (RFC 9221 §4).
pub const Datagram = struct {
    data: []const u8,
    /// True when the frame has no Length field (type 0x30): the data runs to the end of the packet.
    /// `parse` says which form it saw; a writer may set it only for the last frame of a packet.
    last: bool = false,
};

/// ACK_FREQUENCY (draft-ietf-quic-ack-frequency-14 §4). The codepoint is the draft's, provisional.
pub const ack_frequency_type = 0xaf;

pub const AckFrequency = struct {
    /// Rising; a frame whose number is not above the largest one seen is ignored.
    sequence: u62,
    /// Ack-eliciting packets taken without an acknowledgement: one more brings it. 1 is what RFC 9000 does.
    eliciting_threshold: u62,
    /// Microseconds: the new `max_ack_delay` of the receiver of the frame.
    max_ack_delay_us: u62,
    /// How far behind a missing packet has to be before the gap is acknowledged at once. 1 is what
    /// RFC 9000 does, 0: never for a gap.
    reordering_threshold: u62,
};

pub const Frame = union(Kind) {
    /// Consecutive PADDING octets, as one value.
    padding: usize,
    ping,
    ack: Ack,
    reset_stream: ResetStream,
    stop_sending: StopSending,
    crypto: Crypto,
    new_token: []const u8,
    stream: Stream,
    max_data: u62,
    max_stream_data: MaxStreamData,
    max_streams: MaxStreams,
    data_blocked: u62,
    stream_data_blocked: StreamDataBlocked,
    streams_blocked: StreamsBlocked,
    new_connection_id: NewConnectionId,
    retire_connection_id: u62,
    path_challenge: [8]u8,
    path_response: [8]u8,
    connection_close: ConnectionClose,
    application_close: ApplicationClose,
    handshake_done,
    datagram: Datagram,
    ack_frequency: AckFrequency,
    immediate_ack,

    /// Octets `write` takes for a frame it accepts.
    pub fn encodedLen(f: *const Frame) usize {
        var out: Out = .{ .buf = null };
        // A counting `Out` never runs short.
        encode(f, &out) catch |err| switch (err) {
            error.BufferTooShort, error.Unencodable => {},
        };
        return out.pos;
    }

    /// Writes the frame at the start of `buf` and returns its length. `Unencodable` for a value
    /// `parse` would refuse.
    pub fn write(f: *const Frame, buf: []u8) WriteError!usize {
        try validate(f);
        var out: Out = .{ .buf = buf };
        try encode(f, &out);
        return out.pos;
    }
};

pub const WriteError = error{ BufferTooShort, Unencodable };

fn validate(f: *const Frame) error{Unencodable}!void {
    const ok = switch (f.*) {
        .ack => |*a| ackValid(a),
        .crypto => |c| c.data.len <= varint.max - c.offset,
        .stream => |s| s.data.len <= varint.max - s.offset,
        .new_token => |t| t.len != 0,
        .max_streams => |m| m.max <= max_streams_limit,
        .streams_blocked => |m| m.limit <= max_streams_limit,
        .new_connection_id => |n| n.cid.len >= 1 and n.cid.len <= types.max_cid_len and n.retire_prior_to <= n.sequence,
        else => true,
    };
    if (!ok) return error.Unencodable;
}

/// The first range fits under `largest` and the tail decodes to the end without running under zero.
fn ackValid(a: *const Ack) bool {
    if (a.first_range > a.largest) return false;
    var in: In = .{ .buf = a.tail };
    var below = a.largest - a.first_range;
    while (in.left() > 0) {
        const gap = in.int() catch return false;
        const length = in.int() catch return false;
        below = (step(below, gap, length) orelse return false).smallest;
    }
    return true;
}

fn encodeAck(out: *Out, delay: u62, it: anytype, ecn: ?EcnCounts) WriteError!void {
    var counter = it;
    const first = counter.next() orelse return error.Unencodable;
    var count: u62 = 0;
    while (counter.next()) |_| count += 1;

    var walk = it;
    _ = walk.next();
    try out.byte(if (ecn == null) 0x02 else 0x03);
    try out.int(first.largest);
    try out.int(delay);
    try out.int(count);
    try out.int(first.largest - first.smallest);
    var below = first.smallest;
    while (walk.next()) |r| {
        try out.int(below - r.largest - 2);
        try out.int(r.largest - r.smallest);
        below = r.smallest;
    }
    if (ecn) |e| {
        try out.int(e.ect0);
        try out.int(e.ect1);
        try out.int(e.ce);
    }
}

const SliceRanges = struct {
    ranges: []const Range,
    i: usize = 0,

    fn next(it: *SliceRanges) ?Range {
        if (it.i == it.ranges.len) return null;
        defer it.i += 1;
        return it.ranges[it.i];
    }
};

/// Highest first, each at least one unacknowledged number below the one before.
fn rangesValid(ranges: []const Range) bool {
    if (ranges.len == 0) return false;
    for (ranges, 0..) |r, i| {
        if (r.smallest > r.largest) return false;
        if (i > 0 and (ranges[i - 1].smallest < 2 or r.largest > ranges[i - 1].smallest - 2)) return false;
    }
    return true;
}

/// Writes an ACK frame for `ranges`: highest first, not touching one another. A caller short of
/// room passes a shorter slice.
pub fn writeAck(buf: []u8, delay: u62, ranges: []const Range, ecn: ?EcnCounts) WriteError!usize {
    if (!rangesValid(ranges)) return error.Unencodable;
    var out: Out = .{ .buf = buf };
    try encodeAck(&out, delay, SliceRanges{ .ranges = ranges }, ecn);
    return out.pos;
}

/// The length `writeAck` would return, `Unencodable` for the same ranges it refuses.
pub fn ackLen(delay: u62, ranges: []const Range, ecn: ?EcnCounts) error{Unencodable}!usize {
    if (!rangesValid(ranges)) return error.Unencodable;
    var out: Out = .{ .buf = null };
    encodeAck(&out, delay, SliceRanges{ .ranges = ranges }, ecn) catch |err| switch (err) {
        error.Unencodable, error.BufferTooShort => return error.Unencodable,
    };
    return out.pos;
}

fn streamHeader(out: *Out, id: StreamId, offset: u62, len: ?u62, fin: bool) Out.Error!void {
    var t: u8 = 0x08;
    if (offset != 0) t |= 0x04;
    if (len != null) t |= 0x02;
    if (fin) t |= 0x01;
    try out.byte(t);
    try out.int(@backingInt(id));
    if (offset != 0) try out.int(offset);
    if (len) |n| try out.int(n);
}

fn cryptoHeader(out: *Out, offset: u62, len: u62) Out.Error!void {
    try out.byte(0x06);
    try out.int(offset);
    try out.int(len);
}

/// Writes everything of a STREAM frame before its data and returns that length. With `len` the data
/// written behind it has to be exactly `len` octets; with null the frame has no Length field and the
/// data runs to the end of the packet. `Unencodable` if `offset + len` passes 2^62-1.
pub fn writeStreamHeader(buf: []u8, id: StreamId, offset: u62, len: ?usize, fin: bool) WriteError!usize {
    const n: ?u62 = if (len) |l| blk: {
        if (l > varint.max - offset) return error.Unencodable;
        break :blk @intCast(l);
    } else null;
    var out: Out = .{ .buf = buf };
    try streamHeader(&out, id, offset, n, fin);
    return out.pos;
}

/// The same for a CRYPTO frame, which always has a Length.
pub fn writeCryptoHeader(buf: []u8, offset: u62, len: usize) WriteError!usize {
    if (len > varint.max - offset) return error.Unencodable;
    var out: Out = .{ .buf = buf };
    try cryptoHeader(&out, offset, @intCast(len));
    return out.pos;
}

/// The most data of a STREAM frame that fits, header included, into `space` octets: with a Length
/// field if `explicit`, else up to the end of the packet. Null when not even the header of an empty
/// frame fits.
pub fn maxStreamData(space: usize, id: StreamId, offset: u62, explicit: bool) ?usize {
    var out: Out = .{ .buf = null };
    // A counting `Out` never runs short.
    streamHeader(&out, id, offset, null, false) catch |err| switch (err) {
        error.BufferTooShort => return null,
    };
    if (space < out.pos) return null;
    const avail = space - out.pos;
    const most = if (explicit) withLength(avail) orelse return null else avail;
    return @intCast(@min(most, varint.max - offset));
}

/// The same for a CRYPTO frame.
pub fn maxCryptoData(space: usize, offset: u62) ?usize {
    const head = 1 + varint.len(offset);
    if (space < head) return null;
    const most = withLength(space - head) orelse return null;
    return @intCast(@min(most, varint.max - offset));
}

/// The largest `n` with `varint.len(n) + n <= avail`, null if `avail` is 0.
fn withLength(avail: usize) ?u64 {
    var best: ?u64 = null;
    const forms = [_]struct { width: u64, cap: u64 }{
        .{ .width = 1, .cap = (1 << 6) - 1 },
        .{ .width = 2, .cap = (1 << 14) - 1 },
        .{ .width = 4, .cap = (1 << 30) - 1 },
        .{ .width = 8, .cap = varint.max },
    };
    for (forms) |form| {
        if (avail < form.width) break;
        const n = @min(avail - form.width, form.cap);
        best = if (best) |b| @max(b, n) else n;
    }
    return best;
}

fn encode(f: *const Frame, out: *Out) WriteError!void {
    switch (f.*) {
        .padding => |n| try out.zeros(n),
        .ping => try out.byte(0x01),
        .ack => |*a| try encodeAck(out, a.delay, a.ranges(), a.ecn),
        .reset_stream => |r| {
            try out.byte(0x04);
            try out.int(@backingInt(r.id));
            try out.int(r.code);
            try out.int(r.final_size);
        },
        .stop_sending => |s| {
            try out.byte(0x05);
            try out.int(@backingInt(s.id));
            try out.int(s.code);
        },
        .crypto => |c| {
            try cryptoHeader(out, c.offset, @intCast(c.data.len));
            try out.bytes(c.data);
        },
        .new_token => |t| {
            try out.byte(0x07);
            try out.int(@intCast(t.len));
            try out.bytes(t);
        },
        .stream => |s| {
            try streamHeader(out, s.id, s.offset, if (s.last) null else @intCast(s.data.len), s.fin);
            try out.bytes(s.data);
        },
        .max_data => |v| {
            try out.byte(0x10);
            try out.int(v);
        },
        .max_stream_data => |m| {
            try out.byte(0x11);
            try out.int(@backingInt(m.id));
            try out.int(m.max);
        },
        .max_streams => |m| {
            try out.byte(if (m.dir == .bidi) 0x12 else 0x13);
            try out.int(m.max);
        },
        .data_blocked => |v| {
            try out.byte(0x14);
            try out.int(v);
        },
        .stream_data_blocked => |b| {
            try out.byte(0x15);
            try out.int(@backingInt(b.id));
            try out.int(b.limit);
        },
        .streams_blocked => |b| {
            try out.byte(if (b.dir == .bidi) 0x16 else 0x17);
            try out.int(b.limit);
        },
        .new_connection_id => |n| {
            try out.byte(0x18);
            try out.int(n.sequence);
            try out.int(n.retire_prior_to);
            try out.byte(@truncate(n.cid.len));
            try out.bytes(n.cid);
            try out.bytes(&n.reset_token);
        },
        .retire_connection_id => |v| {
            try out.byte(0x19);
            try out.int(v);
        },
        .path_challenge => |d| {
            try out.byte(0x1a);
            try out.bytes(&d);
        },
        .path_response => |d| {
            try out.byte(0x1b);
            try out.bytes(&d);
        },
        .connection_close => |c| {
            try out.byte(0x1c);
            try out.int(@backingInt(c.code));
            try out.int(c.frame_type);
            try out.int(@intCast(c.reason.len));
            try out.bytes(c.reason);
        },
        .application_close => |c| {
            try out.byte(0x1d);
            try out.int(c.code);
            try out.int(@intCast(c.reason.len));
            try out.bytes(c.reason);
        },
        .handshake_done => try out.byte(0x1e),
        .datagram => |d| {
            try out.byte(if (d.last) 0x30 else 0x31);
            if (!d.last) try out.int(@intCast(d.data.len));
            try out.bytes(d.data);
        },
        .ack_frequency => |a| {
            try out.int(ack_frequency_type);
            try out.int(a.sequence);
            try out.int(a.eliciting_threshold);
            try out.int(a.max_ack_delay_us);
            try out.int(a.reordering_threshold);
        },
        .immediate_ack => try out.byte(0x1f),
    }
}

/// What `parse` and `Iterator` refuse. All of it is met after the AEAD tag was checked, so each
/// closes the connection, with the code `code` names.
pub const Error = error{
    /// The payload ends inside the frame: FRAME_ENCODING_ERROR (§12.4).
    Truncated,
    /// A frame type this endpoint does not know: FRAME_ENCODING_ERROR (§12.4).
    UnknownFrame,
    /// A frame type not in its shortest encoding: PROTOCOL_VIOLATION (§12.4 allows it).
    NonMinimalType,
    /// A field outside what §19 allows: FRAME_ENCODING_ERROR.
    FrameEncoding,
    /// A packet payload without any frame: PROTOCOL_VIOLATION (§12.4). Only `Iterator` and `parse`
    /// of an empty buffer report it.
    NoFrames,
};

/// The code a connection closes with after `err`.
pub fn code(err: Error) TransportError {
    return switch (err) {
        error.Truncated, error.UnknownFrame, error.FrameEncoding => .frame_encoding_error,
        error.NonMinimalType, error.NoFrames => .protocol_violation,
    };
}

pub const Parsed = struct { frame: Frame, len: usize };

/// Reads the frame at the start of `buf`. `NoFrames` if `buf` is empty.
pub fn parse(buf: []const u8) Error!Parsed {
    if (buf.len == 0) return error.NoFrames;
    var in: In = .{ .buf = buf };
    const t = buf[0];
    if (t >= 0x40) {
        const r = try varint.read(buf);
        if (varint.len(r.value) < r.len) return error.NonMinimalType;
        if (r.value != ack_frequency_type) return error.UnknownFrame;
        in.pos = r.len;
        const f: Frame = .{ .ack_frequency = .{
            .sequence = try in.int(),
            .eliciting_threshold = try in.int(),
            .max_ack_delay_us = try in.int(),
            .reordering_threshold = try in.int(),
        } };
        return .{ .frame = f, .len = in.pos };
    }
    in.pos = 1;
    const f: Frame = switch (t) {
        0x00 => blk: {
            const n = zeroRun(buf);
            in.pos = n;
            break :blk .{ .padding = n };
        },
        0x01 => .ping,
        0x02, 0x03 => .{ .ack = try parseAck(&in, t == 0x03) },
        0x04 => .{ .reset_stream = .{
            .id = @fromBackingInt(try in.int()),
            .code = try in.int(),
            .final_size = try in.int(),
        } },
        0x05 => .{ .stop_sending = .{ .id = @fromBackingInt(try in.int()), .code = try in.int() } },
        0x06 => blk: {
            const offset = try in.int();
            const data = try in.bytes(try in.int());
            if (data.len > varint.max - offset) return error.FrameEncoding;
            break :blk .{ .crypto = .{ .offset = offset, .data = data } };
        },
        0x07 => blk: {
            const token = try in.bytes(try in.int());
            if (token.len == 0) return error.FrameEncoding;
            break :blk .{ .new_token = token };
        },
        0x08...0x0f => blk: {
            const id: StreamId = @fromBackingInt(try in.int());
            const offset: u62 = if (t & 0x04 != 0) try in.int() else 0;
            const last = t & 0x02 == 0;
            const data = if (last) in.rest() else try in.bytes(try in.int());
            if (data.len > varint.max - offset) return error.FrameEncoding;
            break :blk .{ .stream = .{ .id = id, .offset = offset, .data = data, .fin = t & 0x01 != 0, .last = last } };
        },
        0x10 => .{ .max_data = try in.int() },
        0x11 => .{ .max_stream_data = .{ .id = @fromBackingInt(try in.int()), .max = try in.int() } },
        0x12, 0x13 => blk: {
            const max = try in.int();
            if (max > max_streams_limit) return error.FrameEncoding;
            break :blk .{ .max_streams = .{ .dir = if (t == 0x12) .bidi else .uni, .max = max } };
        },
        0x14 => .{ .data_blocked = try in.int() },
        0x15 => .{ .stream_data_blocked = .{ .id = @fromBackingInt(try in.int()), .limit = try in.int() } },
        0x16, 0x17 => blk: {
            const limit = try in.int();
            if (limit > max_streams_limit) return error.FrameEncoding;
            break :blk .{ .streams_blocked = .{ .dir = if (t == 0x16) .bidi else .uni, .limit = limit } };
        },
        0x18 => blk: {
            const sequence = try in.int();
            const retire = try in.int();
            if (retire > sequence) return error.FrameEncoding;
            const n = try in.byte();
            if (n < 1 or n > types.max_cid_len) return error.FrameEncoding;
            const cid = try in.bytes(n);
            break :blk .{ .new_connection_id = .{
                .sequence = sequence,
                .retire_prior_to = retire,
                .cid = cid,
                .reset_token = (try in.array(16)).*,
            } };
        },
        0x19 => .{ .retire_connection_id = try in.int() },
        0x1a => .{ .path_challenge = (try in.array(8)).* },
        0x1b => .{ .path_response = (try in.array(8)).* },
        0x1c => blk: {
            const c: TransportError = @fromBackingInt(try in.int());
            const frame_type = try in.int();
            const reason = try in.bytes(try in.int());
            break :blk .{ .connection_close = .{ .code = c, .frame_type = frame_type, .reason = reason } };
        },
        0x1d => blk: {
            const c = try in.int();
            const reason = try in.bytes(try in.int());
            break :blk .{ .application_close = .{ .code = c, .reason = reason } };
        },
        0x1e => .handshake_done,
        0x1f => .immediate_ack,
        0x30 => .{ .datagram = .{ .data = in.rest(), .last = true } },
        0x31 => .{ .datagram = .{ .data = try in.bytes(try in.int()) } },
        else => return error.UnknownFrame,
    };
    return .{ .frame = f, .len = in.pos };
}

/// The number of zero octets at the start of `buf`. Eight at a time: a padded Initial is mostly zeros.
fn zeroRun(buf: []const u8) usize {
    var n: usize = 0;
    while (buf.len - n >= 8 and std.mem.readInt(u64, buf[n..][0..8], .little) == 0) n += 8;
    while (n < buf.len and buf[n] == 0) n += 1;
    return n;
}

fn parseAck(in: *In, with_ecn: bool) Error!Ack {
    const largest = try in.int();
    const delay = try in.int();
    var count = try in.int();
    const first = try in.int();
    if (first > largest) return error.FrameEncoding;
    const start = in.pos;
    var below = largest - first;
    // `count` comes from the wire, but each turn takes at least two octets or ends the loop.
    while (count > 0) : (count -= 1) {
        const gap = try in.int();
        const length = try in.int();
        below = (step(below, gap, length) orelse return error.FrameEncoding).smallest;
    }
    var ack: Ack = .{ .largest = largest, .delay = delay, .first_range = first, .tail = in.buf[start..in.pos] };
    if (with_ecn) ack.ecn = .{ .ect0 = try in.int(), .ect1 = try in.int(), .ce = try in.int() };
    return ack;
}

/// The frames of one packet payload, after protection was removed.
pub const Iterator = struct {
    payload: []const u8,
    pos: usize = 0,
    done: bool = false,
    /// Where the frame `next` returned or refused last begins.
    last: usize = 0,

    pub fn init(payload: []const u8) Iterator {
        return .{ .payload = payload };
    }

    /// The next frame, null after the last. An error ends the walk: the connection closes.
    pub fn next(it: *Iterator) Error!?Frame {
        if (it.done or (it.pos != 0 and it.pos >= it.payload.len)) return null;
        it.last = it.pos;
        const p = parse(it.payload[it.pos..]) catch |err| {
            it.done = true;
            return err;
        };
        it.pos += p.len;
        return p.frame;
    }

    /// The frame type, as received, of the frame `next` returned or refused last: what
    /// CONNECTION_CLOSE names when `rules.allowed` says no, or after an error. 0 where there is
    /// none to read.
    pub fn frameType(it: *const Iterator) u62 {
        const r = varint.read(it.payload[it.last..]) catch return 0;
        return r.value;
    }
};
