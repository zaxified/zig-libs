// SPDX-License-Identifier: MIT

//! The plain types every part of the transport shares.

const std = @import("std");

/// Nanoseconds on a monotonic clock whose epoch the caller picks. The library never reads a clock.
pub const Instant = u64;

/// Plain data: address and port.
pub const Address = std.Io.net.IpAddress;

/// Octets of the IP and UDP headers around a payload to or from `a`. A socket for both families writes IPv4 as
/// ::ffff:a.b.c.d. Options and extension headers, which hardly anybody sends, are not known here.
pub fn headerOctets(a: *const Address) u8 {
    return switch (a.*) {
        .ip4 => 20 + 8,
        .ip6 => |x| if (std.mem.eql(u8, x.bytes[0..12], "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")) 20 + 8 else 40 + 8,
    };
}

/// How much is left of what all connections together may hold (`endpoint.Ceiling`): `tight` from three quarters on, `full`
/// from the whole on.
pub const Pressure = enum(u8) { easy, tight, full };

pub const Side = enum(u1) {
    client = 0,
    server = 1,

    pub fn peer(s: Side) Side {
        return if (s == .client) .server else .client;
    }
};

pub const Dir = enum(u1) { bidi = 0, uni = 1 };

/// The ECN field of the IP header (RFC 3168).
pub const Ecn = enum(u2) { not_ect = 0, ect1 = 1, ect0 = 2, ce = 3 };

/// A stream identifier (RFC 9000 §2.1): the low bit is the initiator, the next one the direction,
/// the rest the number of the stream among those of its kind.
pub const StreamId = enum(u62) {
    _,

    pub fn init(side: Side, direction: Dir, number: u60) StreamId {
        return @fromBackingInt(@as(u62, number) << 2 | @as(u62, @backingInt(direction)) << 1 | @backingInt(side));
    }

    pub fn initiator(id: StreamId) Side {
        return @fromBackingInt(@as(u1, @truncate(@backingInt(id))));
    }

    pub fn dir(id: StreamId) Dir {
        return @fromBackingInt(@as(u1, @truncate(@backingInt(id) >> 1)));
    }

    pub fn index(id: StreamId) u60 {
        return @intCast(@backingInt(id) >> 2);
    }
};

/// The longest connection ID of QUIC version 1 and 2 (RFC 9000 §17.2).
pub const max_cid_len = 20;

/// A connection ID held by value, for state that outlives the datagram it came in. The parsers give
/// slices of the input instead.
pub const Cid = struct {
    buf: [max_cid_len]u8 = @splat(0),
    len: u8 = 0,

    pub fn init(bytes: []const u8) error{CidTooLong}!Cid {
        if (bytes.len > max_cid_len) return error.CidTooLong;
        var c: Cid = .{ .len = @intCast(bytes.len) };
        @memcpy(c.buf[0..bytes.len], bytes);
        return c;
    }

    pub fn slice(c: *const Cid) []const u8 {
        return c.buf[0..@min(c.len, max_cid_len)];
    }

    pub fn eql(a: *const Cid, b: []const u8) bool {
        return std.mem.eql(u8, a.slice(), b);
    }
};

const testing = std.testing;

test "stream ids: RFC 9000 table 1 types and the counting" {
    // 0x00 client bidi, 0x01 server bidi, 0x02 client uni, 0x03 server uni.
    const want = [_]struct { s: Side, d: Dir }{
        .{ .s = .client, .d = .bidi }, .{ .s = .server, .d = .bidi },
        .{ .s = .client, .d = .uni },  .{ .s = .server, .d = .uni },
    };
    for (want, 0..) |w, i| {
        const id: StreamId = @fromBackingInt(@intCast(i));
        try testing.expectEqual(w.s, id.initiator());
        try testing.expectEqual(w.d, id.dir());
        try testing.expectEqual(@as(u60, 0), id.index());
        try testing.expectEqual(id, StreamId.init(w.s, w.d, 0));
    }
    const id = StreamId.init(.server, .uni, 5);
    try testing.expectEqual(@as(u62, 23), @backingInt(id));
    try testing.expectEqual(@as(u60, 5), id.index());
    const last = StreamId.init(.server, .uni, std.math.maxInt(u60));
    try testing.expectEqual(@as(u62, std.math.maxInt(u62)), @backingInt(last));
    try testing.expectEqual(Side.client, Side.server.peer());
    try testing.expectEqual(Side.server, Side.client.peer());
}

test "Cid holds 0 to 20 octets" {
    const long: [21]u8 = @splat(7);
    try testing.expectError(error.CidTooLong, Cid.init(&long));
    const c = try Cid.init(long[0..20]);
    try testing.expectEqualSlices(u8, long[0..20], c.slice());
    try testing.expect(c.eql(long[0..20]));
    try testing.expect(!c.eql(long[0..19]));
    const none = try Cid.init("");
    try testing.expectEqual(@as(usize, 0), none.slice().len);
}
