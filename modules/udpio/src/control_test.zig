// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const linux = std.os.linux;
const control = @import("control.zig");
const IpAddress = std.Io.net.IpAddress;

const header_len = @sizeOf(linux.cmsghdr);

/// One control message appended to `out` at `at`, as the kernel lays it out.
fn put(out: []u8, at: usize, level: i32, kind: i32, data: []const u8) usize {
    const len = header_len + data.len;
    const space = std.mem.alignForward(usize, len, linux.cmsg_align);
    @memset(out[at..][0..space], 0);
    std.mem.writeInt(usize, out[at..][0..@sizeOf(usize)], len, .native);
    std.mem.writeInt(i32, out[at + @sizeOf(usize) ..][0..4], level, .native);
    std.mem.writeInt(i32, out[at + @sizeOf(usize) + 4 ..][0..4], kind, .native);
    @memcpy(out[at + header_len ..][0..data.len], data);
    return at + space;
}

fn int(v: u32) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .native);
    return b;
}

fn v4Info(ifindex: u32, spec: [4]u8, addr: [4]u8) [12]u8 {
    return int(ifindex) ++ spec ++ addr;
}

const mapped: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 2 };

test "decode: every message the module asks the kernel for" {
    var b: [control.receive_control_len]u8 = undefined;
    var n = put(&b, 0, linux.SOL.IP, linux.IP.PKTINFO, &v4Info(7, .{ 9, 9, 9, 9 }, .{ 127, 0, 0, 2 }));
    n = put(&b, n, linux.SOL.IP, linux.IP.TOS, &.{0xfd});
    n = put(&b, n, linux.IPPROTO.UDP, linux.UDP.GRO, &int(1200));
    n = put(&b, n, linux.SOL.SOCKET, linux.SO.RXQ_OVFL, &int(41));
    const m = control.decodeControl(b[0..n]);
    try testing.expectEqual(@as(u32, 7), m.ifindex);
    try testing.expectEqualDeep(IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 0 } }, m.local.?);
    try testing.expectEqual(control.Ecn.ect1, m.ecn.?);
    try testing.expectEqual(@as(u16, 1200), m.segment_size);
    try testing.expectEqual(@as(u32, 41), m.drops.?);
    try testing.expect(!m.malformed);
}

test "decode: IPv6 forms, and the IPv6 address wins over the IPv4 one in either order" {
    var v6: [20]u8 = undefined;
    v6[0..16].* = mapped;
    v6[16..20].* = int(3);
    var b: [control.receive_control_len]u8 = undefined;
    for ([_]bool{ false, true }) |v6_first| {
        var n: usize = 0;
        if (v6_first) n = put(&b, n, linux.SOL.IPV6, linux.IPV6.PKTINFO, &v6);
        n = put(&b, n, linux.SOL.IP, linux.IP.PKTINFO, &v4Info(1, @splat(0), .{ 127, 0, 0, 2 }));
        if (!v6_first) n = put(&b, n, linux.SOL.IPV6, linux.IPV6.PKTINFO, &v6);
        n = put(&b, n, linux.SOL.IPV6, linux.IPV6.TCLASS, &int(0x2b));
        const m = control.decodeControl(b[0..n]);
        try testing.expectEqualDeep(IpAddress{ .ip6 = .{ .bytes = mapped, .port = 0 } }, m.local.?);
        try testing.expectEqual(@as(u32, 3), m.ifindex);
        try testing.expectEqual(control.Ecn.ce, m.ecn.?);
    }
}

test "decode: GRO size of 2 octets, an impossible one ignored, short data ignored" {
    var b: [256]u8 = undefined;
    var two: [2]u8 = undefined;
    std.mem.writeInt(u16, &two, 900, .native);
    var n = put(&b, 0, linux.IPPROTO.UDP, linux.UDP.GRO, &two);
    try testing.expectEqual(@as(u16, 900), control.decodeControl(b[0..n]).segment_size);
    n = put(&b, 0, linux.IPPROTO.UDP, linux.UDP.GRO, &int(65536));
    try testing.expectEqual(@as(u16, 0), control.decodeControl(b[0..n]).segment_size);
    n = put(&b, 0, linux.IPPROTO.UDP, linux.UDP.GRO, &int(65535));
    try testing.expectEqual(@as(u16, 65535), control.decodeControl(b[0..n]).segment_size);
    n = put(&b, 0, linux.IPPROTO.UDP, linux.UDP.GRO, &.{7});
    try testing.expectEqual(@as(u16, 0), control.decodeControl(b[0..n]).segment_size);
    // Data one octet short of its structure.
    n = put(&b, 0, linux.SOL.IP, linux.IP.PKTINFO, &@as([11]u8, @splat(1)));
    n = put(&b, n, linux.SOL.IP, linux.IP.TOS, &.{});
    n = put(&b, n, linux.SOL.SOCKET, linux.SO.RXQ_OVFL, &.{ 1, 2, 3 });
    const m = control.decodeControl(b[0..n]);
    try testing.expectEqualDeep(control.Meta{}, m);
    n = put(&b, 0, linux.SOL.IPV6, linux.IPV6.PKTINFO, &@as([19]u8, @splat(1)));
    n = put(&b, n, linux.SOL.IPV6, linux.IPV6.TCLASS, &.{ 3, 3, 3 });
    try testing.expectEqualDeep(control.Meta{}, control.decodeControl(b[0..n]));
}

test "decode: unknown messages are skipped, a bad header ends the walk and says so" {
    var b: [256]u8 = undefined;
    var n = put(&b, 0, 999, 1, "abc");
    n = put(&b, n, linux.SOL.IP, 999, "abc");
    n = put(&b, n, linux.SOL.IPV6, 999, "abc");
    n = put(&b, n, linux.IPPROTO.UDP, 999, "abcd");
    n = put(&b, n, linux.SOL.SOCKET, 999, "abcd");
    const good = n;
    n = put(&b, n, linux.SOL.IP, linux.IP.TOS, &.{2});
    try testing.expectEqual(control.Ecn.ect0, control.decodeControl(b[0..n]).ecn.?);
    try testing.expect(!control.decodeControl(b[0..n]).malformed);
    // A length below a header, and one past the buffer.
    for ([_]usize{ 0, header_len - 1, n - good + 1, std.math.maxInt(usize) }) |bad| {
        std.mem.writeInt(usize, b[good..][0..@sizeOf(usize)], bad, .native);
        const m = control.decodeControl(b[0..n]);
        try testing.expect(m.malformed);
        try testing.expectEqual(@as(?control.Ecn, null), m.ecn);
    }
    // Exactly the rest of the buffer is well formed.
    std.mem.writeInt(usize, b[good..][0..@sizeOf(usize)], n - good, .native);
    try testing.expect(!control.decodeControl(b[0..n]).malformed);
}

test "decode: every prefix and every start alignment gives an answer" {
    var b: [130]u8 = undefined;
    var n = put(&b, 1, linux.SOL.IP, linux.IP.TOS, &.{3});
    n = put(&b, n, linux.IPPROTO.UDP, linux.UDP.GRO, &int(5));
    // `put` wrote at offset 1: the walk must not care.
    const m = control.decodeControl(b[1..n]);
    try testing.expectEqual(control.Ecn.ce, m.ecn.?);
    try testing.expectEqual(@as(u16, 5), m.segment_size);
    for (0..n) |len| _ = control.decodeControl(b[0..len]);
}

fn ip4(bytes: [4]u8) IpAddress {
    return .{ .ip4 = .{ .bytes = bytes, .port = 443 } };
}

test "encode: IPv4 layout" {
    if (builtin.cpu.arch.endian() != .little or @bitSizeOf(usize) != 64) return error.SkipZigTest;
    var out: control.SendControl align(linux.cmsg_align) = undefined;
    const got = try control.encodeControl(&out, .{
        .to = &ip4(.{ 10, 0, 0, 1 }),
        .data = "aaaabbbb",
        .segment_size = 4,
        .source = ip4(.{ 127, 0, 0, 3 }),
        .ifindex = 2,
        .ecn = .ect0,
    });
    const want = [_]u8{
        28, 0, 0, 0, 0,   0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, // len 28, SOL_IP, IP_PKTINFO
        2,  0, 0, 0, 127, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0,
        20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, // IP_TOS
        2,  0, 0, 0, 0, 0, 0, 0,
        18, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 0, 103, 0, 0, 0, // UDP_SEGMENT
        4,  0, 0, 0, 0, 0, 0, 0,
    };
    try testing.expectEqualSlices(u8, &want, got);
}

test "encode: nothing asked, nothing written" {
    var out: control.SendControl align(linux.cmsg_align) = undefined;
    const to = ip4(.{ 10, 0, 0, 1 });
    for ([_]control.Outgoing{
        .{ .to = &to, .data = "abc" },
        .{ .to = &to, .data = "abc", .segment_size = 3 },
        .{ .to = &to, .data = "abc", .segment_size = 9 },
    }) |m| try testing.expectEqual(@as(usize, 0), (try control.encodeControl(&out, m)).len);
    try testing.expect((try control.encodeControl(&out, .{ .to = &to, .data = "abcd", .segment_size = 3 })).len != 0);
}

test "encode: an interface alone asks for PKTINFO with no source" {
    var out: control.SendControl align(linux.cmsg_align) = undefined;
    const to = ip4(.{ 10, 0, 0, 1 });
    const got = try control.encodeControl(&out, .{ .to = &to, .data = "", .ifindex = 5 });
    const m = control.decodeControl(got);
    try testing.expectEqual(@as(u32, 5), m.ifindex);
    try testing.expectEqualDeep(IpAddress{ .ip4 = .{ .bytes = @splat(0), .port = 0 } }, m.local.?);
}

test "encode: IPv6 destination takes the IPv6 messages, a mapped one the IPv4 messages" {
    var out: control.SendControl align(linux.cmsg_align) = undefined;
    const v6: IpAddress = .{ .ip6 = .{ .bytes = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 1 } };
    const src: IpAddress = .{ .ip6 = .{ .bytes = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, .port = 0 } };
    const got = try control.encodeControl(&out, .{ .to = &v6, .data = "x", .source = src, .ifindex = 4, .ecn = .ce });
    const m = control.decodeControl(got);
    try testing.expectEqualDeep(src, m.local.?);
    try testing.expectEqual(@as(u32, 4), m.ifindex);
    try testing.expectEqual(control.Ecn.ce, m.ecn.?);
    try testing.expectEqual(linux.SOL.IPV6, std.mem.readInt(i32, got[@sizeOf(usize)..][0..4], .native));

    const map: IpAddress = .{ .ip6 = .{ .bytes = mapped, .port = 1 } };
    const v4_bytes: [4]u8 = .{ 127, 0, 0, 2 };
    for ([_]IpAddress{ map, ip4(v4_bytes) }) |source| {
        const g = try control.encodeControl(&out, .{ .to = &map, .data = "x", .source = source, .ecn = .ect0 });
        try testing.expectEqual(linux.SOL.IP, std.mem.readInt(i32, g[@sizeOf(usize)..][0..4], .native));
        // The send side names the source in `spec_dst`, the second word.
        try testing.expectEqualSlices(u8, &v4_bytes, g[header_len + 4 ..][0..4]);
        try testing.expectEqual(control.Ecn.ect0, control.decodeControl(g).ecn.?);
    }
}

test "encode: source of the other family is refused" {
    var out: control.SendControl align(linux.cmsg_align) = undefined;
    const a = ip4(.{ 1, 2, 3, 4 });
    const b: IpAddress = .{ .ip6 = .{ .bytes = @splat(1), .port = 0 } };
    try testing.expectError(error.AddressFamilyMismatch, control.encodeControl(&out, .{ .to = &a, .data = "", .source = b }));
    try testing.expectError(error.AddressFamilyMismatch, control.encodeControl(&out, .{ .to = &b, .data = "", .source = a }));
}

test "v4Of" {
    try testing.expectEqual(@as(?[4]u8, .{ 127, 0, 0, 2 }), control.v4Of(.{ .ip6 = .{ .bytes = mapped, .port = 0 } }));
    var almost = mapped;
    almost[9] = 1;
    try testing.expectEqual(@as(?[4]u8, null), control.v4Of(.{ .ip6 = .{ .bytes = almost, .port = 0 } }));
}
