// SPDX-License-Identifier: MIT

//! The streaming replication protocol's own messages, carried in CopyData
//! during START_REPLICATION (PostgreSQL documentation, "Streaming Replication
//! Protocol"): from the server XLogData (`w`) and the primary keepalive
//! (`k`); to the server the standby status update (`r`) and hot standby
//! feedback (`h`). All integers big-endian; times are microseconds since
//! 2000-01-01 00:00 UTC (the server's `TimestampTz`).

const std = @import("std");
const pg = @import("pg");
const Lsn = @import("lsn.zig").Lsn;

pub const Error = error{
    /// A message too short or too long for its kind.
    MalformedMessage,
    /// A first byte this protocol does not define.
    UnknownMessage,
};

/// Microseconds between 1970-01-01 and 2000-01-01 (the server's epoch).
pub const pg_epoch_unix_us: i64 = 946_684_800 * std.time.us_per_s;

/// A server time (`TimestampTz`) as microseconds since 1970-01-01 UTC.
pub fn toUnixMicros(t: i64) i64 {
    return t +| pg_epoch_unix_us;
}

/// Microseconds since 1970-01-01 UTC as a server time.
pub fn fromUnixMicros(us: i64) i64 {
    return us -| pg_epoch_unix_us;
}

/// The real-time clock now, as a server time (what a status update carries).
pub fn now(io: std.Io) i64 {
    const ts = std.Io.Clock.real.now(io);
    return fromUnixMicros(@intCast(@divFloor(ts.nanoseconds, std.time.ns_per_us)));
}

/// `w`: WAL data. `data` is borrowed from the message: for a logical slot,
/// one output-plugin message (`pgoutput.Decoder`); for a physical one, raw
/// WAL starting at `wal_start`.
pub const XLogData = struct {
    wal_start: Lsn,
    /// The end of WAL on the server when this was sent.
    server_wal_end: Lsn,
    server_time: i64,
    data: []const u8,
};

/// `k`: the server is alive; with `reply_requested` it wants a status update
/// at once (else it ends the connection at `wal_sender_timeout`).
pub const PrimaryKeepalive = struct {
    server_wal_end: Lsn,
    server_time: i64,
    reply_requested: bool,
};

pub const ServerMessage = union(enum) {
    xlog_data: XLogData,
    keepalive: PrimaryKeepalive,
};

/// One CopyData message from the server (`pg.conn.CopyBoth.next`).
pub fn parse(msg: []const u8) Error!ServerMessage {
    if (msg.len == 0) return error.MalformedMessage;
    switch (msg[0]) {
        'w' => {
            if (msg.len < 25) return error.MalformedMessage;
            return .{ .xlog_data = .{
                .wal_start = .fromInt(be(u64, msg[1..9])),
                .server_wal_end = .fromInt(be(u64, msg[9..17])),
                .server_time = be(i64, msg[17..25]),
                .data = msg[25..],
            } };
        },
        'k' => {
            if (msg.len != 18) return error.MalformedMessage;
            return .{
                .keepalive = .{
                    .server_wal_end = .fromInt(be(u64, msg[1..9])),
                    .server_time = be(i64, msg[9..17]),
                    // A boolean byte: any non-zero value asks (as the server's
                    // own walreceiver reads it).
                    .reply_requested = msg[17] != 0,
                },
            };
        },
        else => return error.UnknownMessage,
    }
}

fn be(comptime T: type, b: *const [@sizeOf(T)]u8) T {
    return std.mem.readInt(T, b, .big);
}

/// Sends `m` (a `StandbyStatus` or `HotStandbyFeedback`) on the stream as
/// one CopyData message. The server reads one message per CopyData, so two
/// encoded into one flush lose the second: this flushes each.
pub fn send(cb: *pg.conn.CopyBoth, m: anytype) std.Io.Writer.Error!void {
    try m.encode(cb.writer());
    try cb.writer().flush();
}

/// `r`: how far this client has written, flushed and applied the stream.
/// The server may recycle WAL (and a logical slot advances) up to `flush`.
/// `Lsn.invalid` for a location the client does not track.
pub const StandbyStatus = struct {
    write: Lsn,
    flush: Lsn,
    apply: Lsn,
    /// `stream.now(io)`.
    client_time: i64,
    /// Ask the server to answer with a keepalive at once.
    reply_requested: bool = false,

    pub const len = 34;

    /// The message's bytes (`send` writes and flushes it as one message).
    pub fn encode(s: StandbyStatus, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var b: [len]u8 = undefined;
        b[0] = 'r';
        std.mem.writeInt(u64, b[1..9], s.write.toInt(), .big);
        std.mem.writeInt(u64, b[9..17], s.flush.toInt(), .big);
        std.mem.writeInt(u64, b[17..25], s.apply.toInt(), .big);
        std.mem.writeInt(i64, b[25..33], s.client_time, .big);
        b[33] = @intFromBool(s.reply_requested);
        try w.writeAll(&b);
    }
};

/// `h`: a physical standby's oldest transaction still needed (zeros stop
/// the feedback).
pub const HotStandbyFeedback = struct {
    client_time: i64,
    xmin: u32 = 0,
    xmin_epoch: u32 = 0,
    catalog_xmin: u32 = 0,
    catalog_xmin_epoch: u32 = 0,

    pub const len = 25;

    pub fn encode(h: HotStandbyFeedback, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var b: [len]u8 = undefined;
        b[0] = 'h';
        std.mem.writeInt(i64, b[1..9], h.client_time, .big);
        std.mem.writeInt(u32, b[9..13], h.xmin, .big);
        std.mem.writeInt(u32, b[13..17], h.xmin_epoch, .big);
        std.mem.writeInt(u32, b[17..21], h.catalog_xmin, .big);
        std.mem.writeInt(u32, b[21..25], h.catalog_xmin_epoch, .big);
        try w.writeAll(&b);
    }
};

const testing = std.testing;

fn zeros(comptime n: usize) [n]u8 {
    return @splat(0);
}

fn ones(comptime n: usize) [n]u8 {
    return @splat(0xff);
}

test "parse: XLogData and keepalive, each field where the protocol puts it" {
    const w = "w" ++ "\x00\x00\x00\x16\xb3\x74\xd8\x48" ++ "\x00\x00\x00\x16\xb3\x74\xd9\x00" ++ "\x00\x02\xb6\x3f\x8a\x9c\x5e\x10" ++ "BEGIN";
    const x = (try parse(w)).xlog_data;
    try testing.expectEqual(@as(u64, 0x16_B374D848), x.wal_start.toInt());
    try testing.expectEqual(@as(u64, 0x16_B374D900), x.server_wal_end.toInt());
    try testing.expectEqual(@as(i64, 0x0002b63f8a9c5e10), x.server_time);
    try testing.expectEqualStrings("BEGIN", x.data);
    // No payload is an empty one.
    try testing.expectEqual(@as(usize, 0), (try parse(w[0..25])).xlog_data.data.len);

    const k = "k" ++ "\x00\x00\x00\x01\x00\x00\x00\x02" ++ "\xff\xff\xff\xff\xff\xff\xff\xfe" ++ "\x01";
    const ka = (try parse(k)).keepalive;
    try testing.expectEqual(@as(u64, 0x1_00000002), ka.server_wal_end.toInt());
    try testing.expectEqual(@as(i64, -2), ka.server_time);
    try testing.expect(ka.reply_requested);
    try testing.expect(!(try parse(k[0..17] ++ "\x00")).keepalive.reply_requested);
}

test "parse: wrong lengths and unknown kinds are refused; any non-zero reply byte asks" {
    const k = "k" ++ zeros(16) ++ "\x00";
    try testing.expectError(error.MalformedMessage, parse(""));
    try testing.expectError(error.MalformedMessage, parse("w" ++ zeros(23)));
    try testing.expectError(error.MalformedMessage, parse(k[0..17]));
    try testing.expectError(error.MalformedMessage, parse(k ++ "\x00"));
    try testing.expect((try parse(k[0..17] ++ "\x02")).keepalive.reply_requested);
    try testing.expectError(error.UnknownMessage, parse("r" ++ zeros(33)));
}

test "StandbyStatus and HotStandbyFeedback: the bytes the server reads" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try (StandbyStatus{
        .write = .fromInt(0x1_00000003),
        .flush = .fromInt(0x1_00000002),
        .apply = .invalid,
        .client_time = 0x0102030405060708,
        .reply_requested = true,
    }).encode(&w);
    try testing.expectEqualSlices(u8, "r" ++ "\x00\x00\x00\x01\x00\x00\x00\x03" ++ "\x00\x00\x00\x01\x00\x00\x00\x02" ++ zeros(8) ++
        "\x01\x02\x03\x04\x05\x06\x07\x08" ++ "\x01", w.buffered());
    try testing.expectEqual(@as(usize, StandbyStatus.len), w.buffered().len);
    w = .fixed(&buf);
    try (HotStandbyFeedback{ .client_time = -1, .xmin = 7, .xmin_epoch = 1, .catalog_xmin = 5, .catalog_xmin_epoch = 2 }).encode(&w);
    try testing.expectEqualSlices(u8, "h" ++ ones(8) ++ "\x00\x00\x00\x07" ++ "\x00\x00\x00\x01" ++ "\x00\x00\x00\x05" ++ "\x00\x00\x00\x02", w.buffered());
}

test "server time: the 2000-01-01 epoch" {
    try testing.expectEqual(@as(i64, 946_684_800_000_000), toUnixMicros(0));
    try testing.expectEqual(@as(i64, 0), fromUnixMicros(946_684_800_000_000));
    // 2026-12-03 00:00:00 UTC.
    try testing.expectEqual(@as(i64, 1_796_256_000_000_000), toUnixMicros(fromUnixMicros(1_796_256_000_000_000)));
}

test "server time: out-of-range values saturate, never wrap" {
    try testing.expectEqual(std.math.maxInt(i64), toUnixMicros(std.math.maxInt(i64)));
    try testing.expectEqual(std.math.minInt(i64), fromUnixMicros(std.math.minInt(i64)));
}

test "now: the real clock as a server time (between 2023 and 2096 in Unix microseconds)" {
    const t = toUnixMicros(now(testing.io));
    try testing.expect(t > 1_700_000_000_000_000 and t < 4_000_000_000_000_000);
}
