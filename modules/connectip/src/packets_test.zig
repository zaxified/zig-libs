// SPDX-License-Identifier: MIT

//! IP packets for the tests, written by hand: headers as RFC 791 and RFC 8200 draw them, with the checksums a host
//! would check.

const std = @import("std");

/// The Internet checksum (RFC 1071) of `bytes`: 0 over a header that holds its own.
pub fn checksum(bytes: []const u8) u16 {
    return ~fold(add(0, bytes));
}

fn add(start: u32, bytes: []const u8) u32 {
    var sum = start;
    var i: usize = 0;
    while (i + 1 < bytes.len) : (i += 2) sum += std.mem.readInt(u16, bytes[i..][0..2], .big);
    if (i < bytes.len) sum += @as(u32, bytes[i]) << 8;
    return sum;
}

fn fold(sum: u32) u16 {
    var s = sum;
    while (s >> 16 != 0) s = (s & 0xffff) + (s >> 16);
    return @intCast(s);
}

/// Writes the header checksum of the IPv4 packet `p` anew.
pub fn seal4(p: []u8) void {
    p[10] = 0;
    p[11] = 0;
    std.mem.writeInt(u16, p[10..12], checksum(p[0..20]), .big);
}

/// An IPv4 packet of `protocol` with `payload`, TTL 64, Don't Fragment set.
pub fn ip4(buf: []u8, src: [4]u8, dst: [4]u8, protocol: u8, payload: []const u8) []u8 {
    const p = buf[0 .. 20 + payload.len];
    @memset(p[0..20], 0);
    p[0] = 0x45;
    std.mem.writeInt(u16, p[2..4], @intCast(p.len), .big);
    p[6] = 0x40;
    p[8] = 64;
    p[9] = protocol;
    p[12..16].* = src;
    p[16..20].* = dst;
    @memcpy(p[20..], payload);
    seal4(p);
    return p;
}

/// A UDP datagram in an IPv4 packet, with the checksum over the pseudo-header.
pub fn udp4(buf: []u8, src: [4]u8, dst: [4]u8, from: u16, to: u16, payload: []const u8) []u8 {
    var udp: [8 + 2048]u8 = undefined;
    const len: u16 = @intCast(8 + payload.len);
    std.mem.writeInt(u16, udp[0..2], from, .big);
    std.mem.writeInt(u16, udp[2..4], to, .big);
    std.mem.writeInt(u16, udp[4..6], len, .big);
    udp[6] = 0;
    udp[7] = 0;
    @memcpy(udp[8..][0..payload.len], payload);
    var pseudo: [12]u8 = undefined;
    pseudo[0..4].* = src;
    pseudo[4..8].* = dst;
    pseudo[8] = 0;
    pseudo[9] = 17;
    std.mem.writeInt(u16, pseudo[10..12], len, .big);
    const sum = ~fold(add(add(0, &pseudo), udp[0..len]));
    std.mem.writeInt(u16, udp[6..8], if (sum == 0) 0xffff else sum, .big);
    return ip4(buf, src, dst, 17, udp[0..len]);
}

/// An ICMP echo request (type 8) or reply (type 0) in an IPv4 packet.
pub fn echo4(buf: []u8, src: [4]u8, dst: [4]u8, kind: u8, id: u16, seq: u16, data: []const u8) []u8 {
    var icmp: [8 + 256]u8 = undefined;
    icmp[0] = kind;
    icmp[1] = 0;
    icmp[2] = 0;
    icmp[3] = 0;
    std.mem.writeInt(u16, icmp[4..6], id, .big);
    std.mem.writeInt(u16, icmp[6..8], seq, .big);
    @memcpy(icmp[8..][0..data.len], data);
    std.mem.writeInt(u16, icmp[2..4], checksum(icmp[0 .. 8 + data.len]), .big);
    return ip4(buf, src, dst, 1, icmp[0 .. 8 + data.len]);
}

/// One extension header of an IPv6 packet: its number, and how many octets it takes.
pub const Extension = struct { kind: u8, len: u8 };

/// An IPv6 packet, hop limit 64, with `extensions` in front of a payload of `protocol`. The extension headers are
/// filled with zeros but for the two octets every one has: the next header, and its own length in the units of
/// its kind.
pub fn ip6(buf: []u8, src: [16]u8, dst: [16]u8, protocol: u8, extensions: []const Extension, payload: []const u8) []u8 {
    var total: usize = 40 + payload.len;
    for (extensions) |e| total += e.len;
    const p = buf[0..total];
    @memset(p, 0);
    p[0] = 0x60;
    std.mem.writeInt(u16, p[4..6], @intCast(total - 40), .big);
    p[6] = if (extensions.len == 0) protocol else extensions[0].kind;
    p[7] = 64;
    p[8..24].* = src;
    p[24..40].* = dst;
    var at: usize = 40;
    for (extensions, 0..) |e, i| {
        p[at] = if (i + 1 < extensions.len) extensions[i + 1].kind else protocol;
        p[at + 1] = switch (e.kind) {
            44 => 0,
            51 => e.len / 4 - 2,
            else => e.len / 8 - 1,
        };
        at += e.len;
    }
    @memcpy(p[at..], payload);
    return p;
}

/// The UDP payload of an IPv4 packet that `udp4` wrote, and its two ports.
pub const Udp = struct { from: u16, to: u16, payload: []const u8 };

pub fn readUdp4(p: []const u8) ?Udp {
    if (p.len < 28 or p[0] != 0x45 or p[9] != 17) return null;
    return .{
        .from = std.mem.readInt(u16, p[20..22], .big),
        .to = std.mem.readInt(u16, p[22..24], .big),
        .payload = p[28..],
    };
}

test "the checksum of the header of RFC 1071's kind is zero over itself, and the example of the RFC adds up" {
    // RFC 1071 section 3: the octets 00 01 f2 03 f4 f5 f6 f7 sum to ddf2 (with the carry folded in).
    try std.testing.expectEqual(0xddf2, fold(add(0, &.{ 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7 })));
    try std.testing.expectEqual(~@as(u16, 0xddf2), checksum(&.{ 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7 }));
    // An odd octet counts as the high half of a word.
    try std.testing.expectEqual(0x0100, fold(add(0, &.{0x01})));
    var buf: [64]u8 = undefined;
    const p = udp4(&buf, .{ 10, 0, 0, 1 }, .{ 10, 0, 0, 2 }, 7, 9, "abc");
    try std.testing.expectEqual(0, checksum(p[0..20]));
    try std.testing.expectEqual(31, p.len);
    const udp = readUdp4(p).?;
    try std.testing.expectEqual(7, udp.from);
    try std.testing.expectEqual(9, udp.to);
    try std.testing.expectEqualStrings("abc", udp.payload);
}
