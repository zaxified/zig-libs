// SPDX-License-Identifier: MIT

//! The HTTP Datagram of a UDP tunnel (RFC 9298 sections 4 and 5): a Context ID, then the payload. Context ID 0 is a
//! UDP payload as it is; every other one belongs to an extension that would have to register it first, and none is
//! known here, so such a datagram is dropped.

const std = @import("std");
const quic = @import("quic");

/// The longest payload UDP has (section 5).
pub const max_payload = 65527;

/// What `wrap` puts in front of a payload: Context ID 0 in one octet.
pub const prefix_len = 1;

/// The most a Context ID takes in front of a payload that was received.
pub const max_prefix_len = 8;

pub const Unwrapped = union(enum) {
    /// A UDP payload, which may be empty. Points into the datagram.
    udp: []const u8,
    /// A Context ID nobody registered: to be dropped (section 5).
    unknown: u62,
    /// No whole Context ID: not a datagram of this protocol.
    malformed,
    /// A UDP payload longer than UDP has: the stream is to be aborted (section 5).
    too_long,
};

/// Reads one HTTP Datagram payload, as it came in a QUIC datagram or in a DATAGRAM capsule.
pub fn unwrap(datagram: []const u8) Unwrapped {
    const id = quic.varint.read(datagram) catch return .malformed;
    if (id.value != 0) return .{ .unknown = id.value };
    const payload = datagram[id.len..];
    if (payload.len > max_payload) return .too_long;
    return .{ .udp = payload };
}

/// What a datagram is that is not read whole (a capsule longer than a buffer).
pub const Kind = enum {
    /// A UDP payload.
    udp,
    /// A UDP payload longer than UDP has: the stream is aborted, as for `Unwrapped.too_long`.
    too_long,
    /// Of another Context ID, or without a whole one: dropped.
    other,
};

/// `first` is the beginning of the datagram, `max_prefix_len` octets of it or all it has; `len` is the length of
/// the whole.
pub fn kind(first: []const u8, len: u64) Kind {
    const id = quic.varint.read(first) catch return .other;
    if (id.value != 0) return .other;
    return if (len - id.len > max_payload) .too_long else .udp;
}

/// The HTTP Datagram payload for the UDP payload `payload`, in `out`: `prefix_len` octets longer.
pub fn wrap(out: []u8, payload: []const u8) error{ NoSpaceLeft, PayloadTooLong }![]u8 {
    if (payload.len > max_payload) return error.PayloadTooLong;
    if (out.len < prefix_len + payload.len) return error.NoSpaceLeft;
    out[0] = 0;
    @memcpy(out[prefix_len..][0..payload.len], payload);
    return out[0 .. prefix_len + payload.len];
}

const testing = std.testing;

test "a UDP payload has Context ID 0 in front, however long that is written; another ID is told apart" {
    var buf: [16]u8 = undefined;
    try testing.expectEqualSlices(u8, "\x00abc", try wrap(&buf, "abc"));
    try testing.expectEqualSlices(u8, "\x00", try wrap(&buf, ""));
    try testing.expectEqualSlices(u8, "\x00abc", try wrap(buf[0..4], "abc"));
    try testing.expectError(error.NoSpaceLeft, wrap(buf[0..3], "abc"));
    try testing.expectError(error.NoSpaceLeft, wrap(buf[0..0], ""));

    try testing.expectEqualStrings("abc", unwrap("\x00abc").udp);
    try testing.expectEqualStrings("", unwrap("\x00").udp);
    // RFC 9000 section 16: the same 0 in two, four and eight octets.
    try testing.expectEqualStrings("abc", unwrap("\x40\x00abc").udp);
    try testing.expectEqualStrings("abc", unwrap("\x80\x00\x00\x00abc").udp);
    try testing.expectEqualStrings("a", unwrap("\xc0\x00\x00\x00\x00\x00\x00\x00a").udp);
    try testing.expectEqual(@as(u62, 1), unwrap("\x01abc").unknown);
    try testing.expectEqual(@as(u62, 2), unwrap("\x02").unknown);
    // RFC 9000 appendix A.1: 0x7bbd is 15293, and the largest of all.
    try testing.expectEqual(@as(u62, 15293), unwrap("\x7b\xbdxyz").unknown);
    try testing.expectEqual(@as(u62, std.math.maxInt(u62)), unwrap("\xff\xff\xff\xff\xff\xff\xff\xff").unknown);
    try testing.expectEqual(Unwrapped.malformed, unwrap(""));
    try testing.expectEqual(Unwrapped.malformed, unwrap("\x40"));
    try testing.expectEqual(Unwrapped.malformed, unwrap("\xc0\x00\x00\x00\x00\x00\x00"));
}

test "a payload longer than UDP has is refused on both ways" {
    const gpa = testing.allocator;
    const long = try gpa.alloc(u8, max_prefix_len + max_payload + 1);
    defer gpa.free(long);
    @memset(long, 0);
    const out = try gpa.alloc(u8, long.len + 1);
    defer gpa.free(out);
    try testing.expectEqual(65527 + 1, (try wrap(out, long[0..65527])).len);
    try testing.expectError(error.PayloadTooLong, wrap(out, long[0..65528]));
    try testing.expectEqual(65527, unwrap(long[0 .. 1 + 65527]).udp.len);
    try testing.expectEqual(Unwrapped.too_long, unwrap(long[0 .. 1 + 65528]));
    // The length is the payload's, not the datagram's: a longer Context ID in front does not count.
    long[0] = 0xc0;
    try testing.expectEqual(65527, unwrap(long[0 .. 8 + 65527]).udp.len);
    try testing.expectEqual(Unwrapped.too_long, unwrap(long[0 .. 8 + 65528]));
}

test "the first octets of a datagram that is not read whole say whether it is too long for UDP or only one to skip" {
    // Context ID 0 in one octet: the payload is one octet shorter than the whole.
    try testing.expectEqual(Kind.udp, kind("\x00rest", 1 + 65527));
    try testing.expectEqual(Kind.too_long, kind("\x00rest", 1 + 65528));
    try testing.expectEqual(Kind.udp, kind("\x00", 1));
    // In eight octets.
    try testing.expectEqual(Kind.udp, kind("\xc0\x00\x00\x00\x00\x00\x00\x00", 8 + 65527));
    try testing.expectEqual(Kind.too_long, kind("\xc0\x00\x00\x00\x00\x00\x00\x00", 8 + 65528));
    // Another Context ID is dropped however long it is; so is what has no whole Context ID.
    try testing.expectEqual(Kind.other, kind("\x05rest", 1 << 40));
    try testing.expectEqual(Kind.other, kind("\x40\x01rest", 1 << 40));
    try testing.expectEqual(Kind.other, kind("\xc0\x00\x00", 3));
    try testing.expectEqual(Kind.other, kind("", 0));
}
