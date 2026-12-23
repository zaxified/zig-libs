// SPDX-License-Identifier: MIT

//! Packet numbers on the wire (RFC 9000 §17.1, appendix A.2 and A.3): 1 to 4 octets of the low bits
//! of a 62-bit number, chosen and recovered relative to what the peer is known to have.

const std = @import("std");

pub const max: u62 = std.math.maxInt(u62);

pub const Error = error{
    /// The number is not above `largest_acked`, or so far above it that four octets cannot say which
    /// one is meant: the sender has to stop (RFC 9000 §12.3).
    PacketNumberOutOfRange,
    BufferTooShort,
};

/// Octets for `full` when `largest_acked` is the highest packet number of the same space the peer
/// acknowledged, null if it acknowledged none (RFC 9000 appendix A.2).
pub fn encodedLen(full: u62, largest_acked: ?u62) Error!u3 {
    const unacked: u64 = if (largest_acked) |a| blk: {
        if (full <= a) return error.PacketNumberOutOfRange;
        break :blk full - a;
    } else @as(u64, full) + 1;
    // The encoding has to cover a window at least twice the number of unacknowledged packets.
    var n: u3 = 1;
    while (n <= 4) : (n += 1) {
        if (unacked <= @as(u64, 1) << (8 * @as(u6, n) - 1)) return n;
    }
    return error.PacketNumberOutOfRange;
}

/// Writes the low `n` octets of `full` (`n` from 1 to 4).
pub fn write(out: []u8, full: u62, n: u3) Error!void {
    if (n < 1 or n > 4) return error.PacketNumberOutOfRange;
    if (out.len < n) return error.BufferTooShort;
    var v: u64 = full;
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        out[i] = @truncate(v);
        v >>= 8;
    }
}

/// The value of the 1 to 4 octets of a packet number, header protection removed.
pub fn read(octets: []const u8) Error!u32 {
    if (octets.len < 1 or octets.len > 4) return error.PacketNumberOutOfRange;
    var v: u32 = 0;
    for (octets) |b| v = v << 8 | b;
    return v;
}

/// `decode` from the octets themselves: after `headerprot.remove` they are
/// `bytes[pn_offset..][0..removed.pn_len]`.
pub fn decodeBytes(largest: ?u62, octets: []const u8) Error!u62 {
    const truncated = try read(octets);
    return decode(largest, truncated, @intCast(octets.len));
}

/// Recovers the full number from the `n` octets `truncated` (RFC 9000 appendix A.3). `largest` is the
/// highest number processed in the same space, null if none. An `n` outside 1..4 is taken as 4.
pub fn decode(largest: ?u62, truncated: u32, n: u3) u62 {
    const octets: u6 = if (n < 1 or n > 4) 4 else n;
    const expected: u64 = if (largest) |l| @as(u64, l) + 1 else 0;
    const window: u64 = @as(u64, 1) << (8 * octets);
    const half = window / 2;
    const candidate = (expected & ~(window - 1)) | (truncated & (window - 1));
    if (candidate + half <= expected and candidate + window <= max) return @intCast(candidate + window);
    if (candidate > expected + half and candidate >= window) return @intCast(candidate - window);
    return @intCast(@min(candidate, max));
}

const testing = std.testing;

test "RFC 9000 appendix A.2: sending 0xac5c02 and 0xace8fe with 0xabe8b3 acknowledged" {
    try testing.expectEqual(@as(u3, 2), try encodedLen(0xac5c02, 0xabe8b3));
    try testing.expectEqual(@as(u3, 3), try encodedLen(0xace8fe, 0xabe8b3));
    var out: [4]u8 = undefined;
    try write(&out, 0xac5c02, 2);
    try testing.expectEqualSlices(u8, &.{ 0x5c, 0x02 }, out[0..2]);
}

test "RFC 9000 appendix A.3: 0x9b32 after 0xa82f30ea" {
    try testing.expectEqual(@as(u62, 0xa82f9b32), decode(0xa82f30ea, 0x9b32, 2));
}

test "encodedLen at every width boundary and past the last" {
    try testing.expectEqual(@as(u3, 1), try encodedLen(0, null));
    try testing.expectEqual(@as(u3, 1), try encodedLen(127, null));
    try testing.expectEqual(@as(u3, 2), try encodedLen(128, null));
    try testing.expectEqual(@as(u3, 1), try encodedLen(1000 + 128, 1000));
    try testing.expectEqual(@as(u3, 2), try encodedLen(1000 + 129, 1000));
    try testing.expectEqual(@as(u3, 2), try encodedLen(32768, 0));
    try testing.expectEqual(@as(u3, 3), try encodedLen(32769, 0));
    try testing.expectEqual(@as(u3, 3), try encodedLen(1 << 23, 0));
    try testing.expectEqual(@as(u3, 4), try encodedLen((1 << 23) + 1, 0));
    try testing.expectEqual(@as(u3, 4), try encodedLen(1 << 31, 0));
    try testing.expectError(error.PacketNumberOutOfRange, encodedLen((1 << 31) + 1, 0));
    try testing.expectError(error.PacketNumberOutOfRange, encodedLen(5, 5));
    try testing.expectError(error.PacketNumberOutOfRange, encodedLen(4, 5));
    try testing.expectError(error.PacketNumberOutOfRange, encodedLen(max, null));
    var out: [4]u8 = undefined;
    try testing.expectError(error.PacketNumberOutOfRange, write(&out, 1, 0));
    try testing.expectError(error.PacketNumberOutOfRange, write(&out, 1, 5));
    try testing.expectError(error.BufferTooShort, write(out[0..1], 1, 2));
}

test "decode: the window is centred on the expected number, and stays inside 0..2^62-1" {
    // Expected 0x1000: a one-octet value up to half a window below wraps down.
    try testing.expectEqual(@as(u62, 0x0fff), decode(0x0fff, 0xff, 1));
    try testing.expectEqual(@as(u62, 0x1000), decode(0x0fff, 0x00, 1));
    try testing.expectEqual(@as(u62, 0x107f), decode(0x0fff, 0x7f, 1));
    try testing.expectEqual(@as(u62, 0x1080), decode(0x0fff, 0x80, 1));
    try testing.expectEqual(@as(u62, 0x0f81), decode(0x0fff, 0x81, 1));
    // Nothing received: the truncated value itself.
    try testing.expectEqual(@as(u62, 0), decode(null, 0, 1));
    try testing.expectEqual(@as(u62, 0xff), decode(null, 0xff, 1));
    // Near the top the upward step is not taken.
    try testing.expectEqual(@as(u62, max - 0xff), decode(max - 1, 0x00, 1));
    try testing.expectEqual(@as(u62, max), decode(max, 0xff, 1));
    // Exactly half a window below the expected number steps up.
    try testing.expectEqual(@as(u62, 0x1100), decode(0x107f, 0x00, 1));
    // The number after the last one does not exist: the last is given.
    try testing.expectEqual(@as(u62, max), decode(max, 0x00, 1));
    try testing.expectEqual(@as(u62, 0x12345678), decode(null, 0x12345678, 0));
}

test "read and decodeBytes take one to four octets" {
    try testing.expectEqual(@as(u32, 0x9b), try read(&.{0x9b}));
    try testing.expectEqual(@as(u32, 0x01020304), try read(&.{ 1, 2, 3, 4 }));
    try testing.expectError(error.PacketNumberOutOfRange, read(""));
    try testing.expectError(error.PacketNumberOutOfRange, read(&.{ 1, 2, 3, 4, 5 }));
    try testing.expectEqual(@as(u62, 0xa82f9b32), try decodeBytes(0xa82f30ea, &.{ 0x9b, 0x32 }));
    try testing.expectError(error.PacketNumberOutOfRange, decodeBytes(null, ""));
}

test "what encodedLen chooses, decode recovers, for reordered receivers" {
    var prng = std.Random.DefaultPrng.init(9000);
    const r = prng.random();
    for (0..20_000) |_| {
        const acked = r.intRangeAtMost(u62, 0, max - (1 << 32));
        const gap = @as(u62, 1) << r.intRangeAtMost(u5, 0, 30);
        const full = acked + 1 + r.uintLessThan(u62, gap);
        const n = try encodedLen(full, acked);
        var buf: [4]u8 = @splat(0);
        try write(&buf, full, n);
        var t: u32 = 0;
        for (buf[0..n]) |b| t = t << 8 | b;
        // The receiver has seen anything from the acknowledged packet to the one before this.
        for ([_]u62{ acked, full - 1 }) |largest|
            try testing.expectEqual(full, decode(largest, t, n));
    }
}
