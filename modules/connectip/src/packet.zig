// SPDX-License-Identifier: MIT

//! What a tunnel has to know of an IP packet to forward it (RFC 9484 section 7.2): where it is from, where it goes,
//! which protocol it carries, and how many hops it has left. A packet is whole: from the version to the last octet
//! of its payload, and its own length says exactly that. Checksums are not looked at: whoever receives the packet
//! checks them, and a tunnel is a link.

const std = @import("std");
const netaddr = @import("netaddr");
const Ip = netaddr.Ip;

/// The longest packet either family has without a jumbogram.
pub const max_len = 65535;

pub const Header = struct {
    src: Ip,
    dst: Ip,
    /// The protocol the packet carries. Of IPv6: the first header in the chain that is no extension header (RFC
    /// 9484 section 4.8), or the header a later fragment says it continues.
    protocol: u8,
    /// The TTL, or the Hop Limit.
    hops: u8,
};

pub const Error = error{
    /// Not IPv4 or IPv6, shorter than its header, of another length than it says, or with a chain of extension
    /// headers that runs past its end.
    Malformed,
};

pub fn parse(packet: []const u8) Error!Header {
    if (packet.len == 0) return error.Malformed;
    return switch (packet[0] >> 4) {
        4 => parse4(packet),
        6 => parse6(packet),
        else => error.Malformed,
    };
}

fn parse4(p: []const u8) Error!Header {
    if (p.len < 20) return error.Malformed;
    const header_len = @as(usize, p[0] & 0x0f) * 4;
    if (header_len < 20 or header_len > p.len) return error.Malformed;
    if (std.mem.readInt(u16, p[2..4], .big) != p.len) return error.Malformed;
    return .{ .src = .{ .v4 = p[12..16].* }, .dst = .{ .v4 = p[16..20].* }, .protocol = p[9], .hops = p[8] };
}

/// More extension headers than this in one packet are malformed: RFC 8200 section 4.1 has each kind once, the
/// destination options twice.
const max_extensions = 8;

fn parse6(p: []const u8) Error!Header {
    if (p.len < 40) return error.Malformed;
    if (@as(usize, std.mem.readInt(u16, p[4..6], .big)) + 40 != p.len) return error.Malformed;
    var next = p[6];
    var at: usize = 40;
    var walked: usize = 0;
    while (true) {
        const len: usize = switch (next) {
            // Hop-by-hop options, routing, destination options, mobility, HIP, Shim6: all of one form, counted in
            // eight octets beyond the first eight (RFC 8200 section 4, RFC 6564).
            0, 43, 60, 135, 139, 140 => if (p.len - at < 2) return error.Malformed else (@as(usize, p[at + 1]) + 1) * 8,
            // A fragment. A later one does not hold the header it names, so the walk ends there.
            44 => 8,
            // Authentication: counted in four octets beyond the first eight (RFC 4302 section 2.2).
            51 => if (p.len - at < 2) return error.Malformed else (@as(usize, p[at + 1]) + 2) * 4,
            else => break,
        };
        if (walked == max_extensions) return error.Malformed;
        walked += 1;
        if (p.len - at < len) return error.Malformed;
        const later_fragment = next == 44 and std.mem.readInt(u16, p[at + 2 ..][0..2], .big) & 0xfff8 != 0;
        next = p[at];
        at += len;
        if (later_fragment) break;
    }
    return .{ .src = .{ .v6 = p[8..24].* }, .dst = .{ .v6 = p[24..40].* }, .protocol = next, .hops = p[7] };
}

/// Takes one hop from a packet that `parse` took, as a router does before it sends a packet on (RFC 9484 section
/// 7.2: before it goes into the tunnel, and not when it comes out of one). False when it has none to give: such a packet is not forwarded. The header
/// checksum of IPv4 follows (RFC 1624).
pub fn takeHop(packet: []u8) bool {
    if (packet[0] >> 4 == 6) {
        if (packet[7] <= 1) return false;
        packet[7] -= 1;
        return true;
    }
    if (packet[8] <= 1) return false;
    const old = std.mem.readInt(u16, packet[8..10], .big);
    packet[8] -= 1;
    const new = std.mem.readInt(u16, packet[8..10], .big);
    // HC' = ~(~HC + ~m + m'), in ones' complement arithmetic.
    var sum: u32 = @as(u32, ~std.mem.readInt(u16, packet[10..12], .big)) + @as(u16, ~old) + new;
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    std.mem.writeInt(u16, packet[10..12], ~@as(u16, @intCast(sum)), .big);
    return true;
}

/// True for an address that no packet is forwarded from or to, whatever the routes say (RFC 9484 section 7.2:
/// what is of one link is not forwarded beyond it): link-local and multicast addresses, the broadcast address of
/// IPv4, and the loopback and unspecified addresses, which are of no link at all.
pub fn staysOnLink(ip: Ip) bool {
    return ip.isLinkLocalUnicast() or ip.isMulticast() or ip.isLoopback() or ip.isUnspecified() or ip.eql(.{ .v4 = @splat(0xff) });
}

const testing = std.testing;
const make = @import("packets_test.zig");

test "link-local, multicast, broadcast, loopback and unspecified addresses stay where they are" {
    for ([_][]const u8{ "169.254.1.1", "224.0.0.1", "239.255.255.250", "255.255.255.255", "127.0.0.1", "127.255.0.9", "0.0.0.0", "fe80::1", "ff02::1", "ff0e::1", "::1", "::" }) |text| {
        errdefer std.debug.print("  {s}\n", .{text});
        try testing.expect(staysOnLink(netaddr.parseIp(text).?));
    }
    for ([_][]const u8{ "10.0.0.1", "192.0.2.255", "169.253.255.255", "223.255.255.255", "255.255.255.254", "126.255.255.255", "128.0.0.1", "0.0.0.1", "2001:db8::1", "fec0::1", "::2" }) |text| {
        errdefer std.debug.print("  {s}\n", .{text});
        try testing.expect(!staysOnLink(netaddr.parseIp(text).?));
    }
}

test "an IPv4 packet gives its ends, its protocol and its TTL; the length it says is the length it has" {
    var buf: [128]u8 = undefined;
    const p = make.udp4(&buf, .{ 192, 0, 2, 1 }, .{ 198, 51, 100, 7 }, 1000, 53, "query");
    const h = try parse(p);
    try testing.expect(h.src.eql(.{ .v4 = .{ 192, 0, 2, 1 } }));
    try testing.expect(h.dst.eql(.{ .v4 = .{ 198, 51, 100, 7 } }));
    try testing.expectEqual(17, h.protocol);
    try testing.expectEqual(64, h.hops);
    // One octet more or less than the header says.
    try testing.expectError(error.Malformed, parse(p[0 .. p.len - 1]));
    try testing.expectError(error.Malformed, parse(buf[0 .. p.len + 1]));
    try testing.expectError(error.Malformed, parse(""));
    try testing.expectError(error.Malformed, parse(p[0..19]));
    // A header of 20 octets alone is a packet.
    var bare = p[0..20].*;
    std.mem.writeInt(u16, bare[2..4], 20, .big);
    _ = try parse(&bare);
    // A header length below five words, and one beyond the packet.
    bare[0] = 0x44;
    try testing.expectError(error.Malformed, parse(&bare));
    bare[0] = 0x46;
    try testing.expectError(error.Malformed, parse(&bare));
    // With options: 24 octets of header in a packet of 24.
    var options: [24]u8 = @splat(0);
    @memcpy(options[0..20], p[0..20]);
    options[0] = 0x46;
    std.mem.writeInt(u16, options[2..4], 24, .big);
    try testing.expectEqual(17, (try parse(&options)).protocol);
    // Another version.
    bare[0] = 0x55;
    try testing.expectError(error.Malformed, parse(&bare));
    bare[0] = 0x05;
    try testing.expectError(error.Malformed, parse(&bare));
}

test "an IPv6 packet gives its ends and its hop limit, and its protocol through the chain of extension headers" {
    var buf: [256]u8 = undefined;
    const src = netaddr.parseIp6("2001:db8::1").?;
    const dst = netaddr.parseIp6("2001:db8::2").?;
    const plain = make.ip6(&buf, src, dst, 17, &.{}, "payload!");
    var h = try parse(plain);
    try testing.expect(h.src.eql(.{ .v6 = src }));
    try testing.expect(h.dst.eql(.{ .v6 = dst }));
    try testing.expectEqual(17, h.protocol);
    try testing.expectEqual(64, h.hops);
    try testing.expectError(error.Malformed, parse(plain[0 .. plain.len - 1]));
    try testing.expectError(error.Malformed, parse(buf[0 .. plain.len + 1]));
    try testing.expectError(error.Malformed, parse(plain[0..39]));

    // Hop-by-hop options of 16 octets, then a routing header of 8, then TCP.
    const chain = make.ip6(&buf, src, dst, 6, &.{ .{ .kind = 0, .len = 16 }, .{ .kind = 43, .len = 8 } }, "segment");
    try testing.expectEqual(6, (try parse(chain)).protocol);
    // Authentication counts in words of four: 12 octets are (1 + 2) * 4.
    const auth = make.ip6(&buf, src, dst, 58, &.{.{ .kind = 51, .len = 12 }}, "echo");
    try testing.expectEqual(58, (try parse(auth)).protocol);
    // And it is walked past by that length: what follows it is found.
    const auth_then = make.ip6(&buf, src, dst, 17, &.{ .{ .kind = 51, .len = 12 }, .{ .kind = 60, .len = 8 } }, "behind");
    try testing.expectEqual(17, (try parse(auth_then)).protocol);
    // Mobility, HIP and Shim6 have the form of the options headers.
    const newer = make.ip6(&buf, src, dst, 17, &.{ .{ .kind = 135, .len = 8 }, .{ .kind = 139, .len = 16 }, .{ .kind = 140, .len = 8 } }, "x");
    try testing.expectEqual(17, (try parse(newer)).protocol);
    // Only a fragment header has an offset: the same two octets of an options header are options.
    const options = make.ip6(&buf, src, dst, 17, &.{ .{ .kind = 0, .len = 8 }, .{ .kind = 43, .len = 8 } }, "x");
    options[42] = 0x01; // PadN
    options[43] = 0x04;
    try testing.expectEqual(17, (try parse(options)).protocol);
    // The first fragment holds what it names; a later one does not, and the walk ends at what it names.
    const first = make.ip6(&buf, src, dst, 17, &.{ .{ .kind = 44, .len = 8 }, .{ .kind = 60, .len = 8 } }, "x");
    try testing.expectEqual(17, (try parse(first)).protocol);
    // The fragment header is the first extension: its offset is in the third and fourth octet.
    first[42] = 0x00;
    first[43] = 0x08;
    try testing.expectEqual(60, (try parse(first)).protocol);
    // The three low bits are flags, not an offset.
    first[43] = 0x07;
    try testing.expectEqual(17, (try parse(first)).protocol);
    // ESP cannot be read past, and "no next header" is what it says.
    try testing.expectEqual(50, (try parse(make.ip6(&buf, src, dst, 50, &.{.{ .kind = 60, .len = 8 }}, "sealed"))).protocol);
    try testing.expectEqual(59, (try parse(make.ip6(&buf, src, dst, 59, &.{}, ""))).protocol);
}

test "a chain of extension headers that runs past the packet, or has no end, is malformed" {
    var buf: [256]u8 = undefined;
    const src = netaddr.parseIp6("2001:db8::1").?;
    const dst = netaddr.parseIp6("2001:db8::2").?;
    // The length of an options header reaches beyond the packet.
    const p = make.ip6(&buf, src, dst, 17, &.{.{ .kind = 60, .len = 8 }}, "");
    var long = p[0..48].*;
    long[41] = 1;
    try testing.expectError(error.Malformed, parse(&long));
    // The packet ends where an extension header would begin, and one octet into it.
    var cut: [41]u8 = undefined;
    @memcpy(cut[0..40], p[0..40]);
    std.mem.writeInt(u16, cut[4..6], 0, .big);
    try testing.expectError(error.Malformed, parse(cut[0..40]));
    std.mem.writeInt(u16, cut[4..6], 1, .big);
    cut[40] = 17;
    try testing.expectError(error.Malformed, parse(&cut));
    cut[6] = 51;
    try testing.expectError(error.Malformed, parse(&cut));
    // A fragment header cut short.
    var fragment: [44]u8 = undefined;
    @memcpy(fragment[0..40], p[0..40]);
    fragment[6] = 44;
    std.mem.writeInt(u16, fragment[4..6], 4, .big);
    try testing.expectError(error.Malformed, parse(&fragment));
    // Eight extension headers are walked, a ninth is one too many.
    const eight: [8]make.Extension = @splat(.{ .kind = 60, .len = 8 });
    try testing.expectEqual(17, (try parse(make.ip6(&buf, src, dst, 17, &eight, "ok"))).protocol);
    const nine: [9]make.Extension = @splat(.{ .kind = 60, .len = 8 });
    try testing.expectError(error.Malformed, parse(make.ip6(&buf, src, dst, 17, &nine, "ok")));
    // The ninth is one too many also where the walk would end at it: a later fragment. As the eighth it is the end.
    var with_fragment = nine;
    with_fragment[8] = .{ .kind = 44, .len = 8 };
    const ninth = make.ip6(&buf, src, dst, 17, &with_fragment, "ok");
    ninth[40 + 8 * 8 + 2] = 0x01;
    try testing.expectError(error.Malformed, parse(ninth));
    with_fragment[7] = .{ .kind = 44, .len = 8 };
    const eighth = make.ip6(&buf, src, dst, 17, with_fragment[0..8], "ok");
    eighth[40 + 7 * 8 + 2] = 0x01;
    try testing.expectEqual(17, (try parse(eighth)).protocol);
}

test "taking a hop keeps the IPv4 header checksum right, whatever the header holds, and stops at the last hop" {
    var buf: [128]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(0x9484);
    const random = prng.random();
    for (0..2000) |_| {
        var src: [4]u8 = undefined;
        var dst: [4]u8 = undefined;
        random.bytes(&src);
        random.bytes(&dst);
        const p = make.udp4(&buf, src, dst, random.int(u16), random.int(u16), "data");
        p[1] = random.int(u8);
        std.mem.writeInt(u16, p[4..6], random.int(u16), .big);
        p[8] = random.intRangeAtMost(u8, 2, 255);
        p[9] = random.int(u8);
        make.seal4(p);
        try testing.expectEqual(0, make.checksum(p[0..20]));
        const ttl = p[8];
        try testing.expect(takeHop(p));
        try testing.expectEqual(ttl - 1, p[8]);
        try testing.expectEqual(0, make.checksum(p[0..20]));
    }
    const p = make.udp4(&buf, .{ 10, 0, 0, 1 }, .{ 10, 0, 0, 2 }, 1, 2, "");
    for ([_]u8{ 0, 1 }) |ttl| {
        p[8] = ttl;
        make.seal4(p);
        const before = p[0..20].*;
        try testing.expect(!takeHop(p));
        try testing.expectEqualSlices(u8, &before, p[0..20]);
    }
    p[8] = 2;
    try testing.expect(takeHop(p));
    try testing.expectEqual(1, p[8]);
}

test "taking a hop from an IPv6 packet lowers its hop limit and nothing else" {
    var buf: [128]u8 = undefined;
    const p = make.ip6(&buf, netaddr.parseIp6("2001:db8::1").?, netaddr.parseIp6("2001:db8::2").?, 17, &.{}, "data");
    var before_buf: [128]u8 = undefined;
    const before = before_buf[0..p.len];
    @memcpy(before, p);
    try testing.expect(takeHop(p));
    try testing.expectEqual(63, p[7]);
    p[7] = 64;
    try testing.expectEqualSlices(u8, before, p);
    for ([_]u8{ 0, 1 }) |hops| {
        p[7] = hops;
        try testing.expect(!takeHop(p));
        try testing.expectEqual(hops, p[7]);
    }
    p[7] = 2;
    try testing.expect(takeHop(p));
    try testing.expectEqual(1, p[7]);
}
