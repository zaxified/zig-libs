// SPDX-License-Identifier: MIT
//! Tests of `encap.zig`. The `gold_*` bytes are the `RTM_NEWROUTE` requests
//! iproute2 6.19.0 sent (captured on an `nlmon` tap in a user+network
//! namespace, only `nlmsg_seq` normalised to 1), one per command quoted next
//! to each:
//!
//!   unshare -rn sh -c 'ip link add d0 type dummy; ip link set d0 up;
//!     sysctl -q net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.d0.seg6_enabled=1;
//!     ip -6 route add 2001:db8:9::/64 encap seg6 mode encap segs 2001:db8::10,2001:db8::11 dev d0'
//!
//! The MPLS kernel modules cannot be loaded here (the kernel refuses the
//! route), so MPLS is checked against the bytes alone; SRv6 routes were also
//! accepted by the kernel and read back (`root.zig` netns test).

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const native_endian = builtin.cpu.arch.endian();

const root = @import("root.zig");
const encap = @import("encap.zig");
const codec = @import("codec.zig");
const Encap = encap.Encap;

fn hex(comptime h: []const u8) [h.len / 2]u8 {
    var out: [h.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, h) catch unreachable;
    return out;
}

const seg10 = hex("20010db8000000000000000000000010");
const seg11 = hex("20010db8000000000000000000000011");
const seg20 = hex("20010db8000000000000000000000020");
const seg21 = hex("20010db8000000000000000000000021");
const nh6 = hex("20010db8000000000000000000000005");

fn dst6(third: u8, last: u8) [16]u8 {
    var d: [16]u8 = @splat(0);
    d[0] = 0x20;
    d[1] = 0x01;
    d[2] = 0x0d;
    d[3] = 0xb8;
    d[5] = third;
    d[15] = last;
    return d;
}

/// Build with iproute2's flags (`NLM_F_REQUEST|ACK|EXCL|CREATE`) and seq 1.
fn build(spec: root.RouteSpec) ![]u8 {
    return root.builders.route(testing.allocator, 1, root.RTM_NEWROUTE, (root.Create{}).flags(), spec);
}

fn expectGold(comptime h: []const u8, spec: root.RouteSpec) !void {
    if (native_endian != .little) return error.SkipZigTest; // golden bytes are LE
    const want = hex(h);
    const got = try build(spec);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &want, got);
}

fn seg6Spec(dst: *const [16]u8, plen: u8, e: Encap) root.RouteSpec {
    return .{ .dst = dst, .dst_prefixlen = plen, .encap = e, .oif = 11 };
}

test "build: seg6 encap == `ip -6 route add 2001:db8:9::/64 encap seg6 mode encap segs 2001:db8::10,2001:db8::11 dev d0`" {
    const dst = dst6(9, 0);
    try expectGold("740000001800050601000000000000000a400000fe030001000000001400010020010db8000900000000000000000000340016803000010001000000000404010100000020010db800000000000000000000001120010db80000000000000000000000100600150005000000080004000b000000", seg6Spec(&dst, 64, .{ .seg6 = .{ .mode = .encap, .segments = &.{ seg10, seg11 } } }));
}

test "build: seg6 inline (placeholder segment) == `ip -6 route add 2001:db8:9::/64 encap seg6 mode inline segs 2001:db8::10 dev d0`" {
    const dst = dst6(9, 0);
    try expectGold("740000001800050601000000000000000a400000fe030001000000001400010020010db800090000000000000000000034001680300001000000000000040401010000000000000000000000000000000000000020010db80000000000000000000000100600150005000000080004000b000000", seg6Spec(&dst, 64, .{ .seg6 = .{ .mode = .inline_, .segments = &.{seg10} } }));
}

test "build: seg6 l2encap == `ip -6 route add 2001:db8:9::/64 encap seg6 mode l2encap segs 2001:db8::10 dev d0`" {
    const dst = dst6(9, 0);
    try expectGold("640000001800050601000000000000000a400000fe030001000000001400010020010db8000900000000000000000000240016802000010002000000000204000000000020010db80000000000000000000000100600150005000000080004000b000000", seg6Spec(&dst, 64, .{ .seg6 = .{ .mode = .l2encap, .segments = &.{seg10} } }));
}

test "build: seg6 encap.red == `ip -6 route add 2001:db8:9::/64 encap seg6 mode encap.red segs 2001:db8::10,2001:db8::11 dev d0`" {
    const dst = dst6(9, 0);
    try expectGold("740000001800050601000000000000000a400000fe030001000000001400010020010db8000900000000000000000000340016803000010003000000000404010100000020010db800000000000000000000001120010db80000000000000000000000100600150005000000080004000b000000", seg6Spec(&dst, 64, .{ .seg6 = .{ .mode = .encap_red, .segments = &.{ seg10, seg11 } } }));
}

test "build: seg6local End == `ip -6 route add 2001:db8:a::1/128 encap seg6local action End dev d0`" {
    const dst = dst6(0xa, 1);
    try expectGold("4c0000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000010c00168008000100010000000600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end } }));
}

test "build: seg6local End.X nh6 == `ip -6 route add 2001:db8:a::2/128 encap seg6local action End.X nh6 2001:db8::5 dev d0`" {
    const dst = dst6(0xa, 2);
    try expectGold("600000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000022000168008000100020000001400050020010db80000000000000000000000050600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_x, .nh6 = nh6 } }));
}

test "build: seg6local End.DX4 nh4 == `ip -6 route add 2001:db8:a::3/128 encap seg6local action End.DX4 nh4 10.0.0.1 dev d0`" {
    const dst = dst6(0xa, 3);
    try expectGold("540000001800050601000000000000000a800000fe030001000000001400010020010db8000a00000000000000000003140016800800010006000000080004000a0000010600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_dx4, .nh4 = .{ 10, 0, 0, 1 } } }));
}

test "build: seg6local End.T table == `ip -6 route add 2001:db8:a::4/128 encap seg6local action End.T table 100 dev d0`" {
    const dst = dst6(0xa, 4);
    try expectGold("540000001800050601000000000000000a800000fe030001000000001400010020010db8000a0000000000000000000414001680080001000300000008000300640000000600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_t, .table = 100 } }));
}

test "build: seg6local End.DT6 table == `ip -6 route add 2001:db8:a::5/128 encap seg6local action End.DT6 table 100 dev d0`" {
    const dst = dst6(0xa, 5);
    try expectGold("540000001800050601000000000000000a800000fe030001000000001400010020010db8000a0000000000000000000514001680080001000700000008000300640000000600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_dt6, .table = 100 } }));
}

test "build: seg6local End.DX2 oif == `ip -6 route add 2001:db8:a::6/128 encap seg6local action End.DX2 oif d0 dev d0`" {
    const dst = dst6(0xa, 6);
    try expectGold("540000001800050601000000000000000a800000fe030001000000001400010020010db8000a00000000000000000006140016800800010004000000080007000b0000000600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_dx2, .oif = 11 } }));
}

test "build: seg6local End.B6 srh (placeholder segment) == `ip -6 route add 2001:db8:a::7/128 encap seg6local action End.B6 srh segs 2001:db8::20 dev d0`" {
    const dst = dst6(0xa, 7);
    try expectGold("780000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000073800168008000100090000002c00020000040401010000000000000000000000000000000000000020010db80000000000000000000000200600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_b6, .srh = &.{seg20} } }));
}

test "build: seg6local End.B6.Encaps srh, one segment == `ip -6 route add 2001:db8:a::7/128 encap seg6local action End.B6.Encaps srh segs 2001:db8::20 dev d0`" {
    const dst = dst6(0xa, 7);
    try expectGold("680000001800050601000000000000000a800000fe030001000000001400010020010db8000a0000000000000000000728001680080001000a0000001c000200000204000000000020010db80000000000000000000000200600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_b6_encaps, .srh = &.{seg20} } }));
}

test "build: seg6local End.B6.Encaps srh, two segments == `ip -6 route add 2001:db8:a::7/128 encap seg6local action End.B6.Encaps srh segs 2001:db8::20,2001:db8::21 dev d0`" {
    const dst = dst6(0xa, 7);
    try expectGold("780000001800050601000000000000000a800000fe030001000000001400010020010db8000a0000000000000000000738001680080001000a0000002c000200000404010100000020010db800000000000000000000002120010db80000000000000000000000200600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_b6_encaps, .srh = &.{ seg20, seg21 } } }));
}

test "build: seg6local End.DX6 nh6 count == `ip -6 route add 2001:db8:a::8/128 encap seg6local action End.DX6 nh6 2001:db8::5 count dev d0`" {
    const dst = dst6(0xa, 8);
    try expectGold("880000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000084800168008000100050000001400050020010db800000000000000000000000528000a800c00020000000000000000000c00030000000000000000000c00040000000000000000000600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_dx6, .nh6 = nh6, .counters = true } }));
}

test "build: seg6local End.DT4 vrftable == `ip -6 route add 2001:db8:a::9/128 encap seg6local action End.DT4 vrftable 100 dev d0`" {
    const dst = dst6(0xa, 9);
    try expectGold("540000001800050601000000000000000a800000fe030001000000001400010020010db8000a0000000000000000000914001680080001000800000008000900640000000600150007000000080004000b000000", seg6Spec(&dst, 128, .{ .seg6local = .{ .action = .end_dt4, .vrftable = 100 } }));
}

const mpls_dst = [4]u8{ 10, 1, 0, 0 };

test "build: MPLS == `ip route add 10.1.0.0/24 encap mpls 100/200 ttl 7 dev d0`" {
    try expectGold("4c00000018000506010000000000000002180000fe03fd0100000000080001000a010000180016800c00010000064000000c810005000200070000000600150001000000080004000b000000", .{
        .dst = &mpls_dst,
        .dst_prefixlen = 24,
        .scope = root.RT_SCOPE.LINK,
        .encap = .{ .mpls = .{ .labels = &.{ 100, 200 }, .ttl = 7 } },
        .oif = 11,
    });
}

test "build: MPLS == `ip route add 10.1.0.0/24 encap mpls 100 dev d0`" {
    try expectGold("4000000018000506010000000000000002180000fe03fd0100000000080001000a0100000c00168008000100000641000600150001000000080004000b000000", .{
        .dst = &mpls_dst,
        .dst_prefixlen = 24,
        .scope = root.RT_SCOPE.LINK,
        .encap = .{ .mpls = .{ .labels = &.{100} } },
        .oif = 11,
    });
}

test "build: MPLS == `ip route add 10.1.0.0/24 encap mpls 100/200 via 10.0.0.1 dev d0`" {
    try expectGold("4c00000018000506010000000000000002180000fe03000100000000080001000a010000100016800c00010000064000000c81000600150001000000080005000a000001080004000b000000", .{
        .dst = &mpls_dst,
        .dst_prefixlen = 24,
        .encap = .{ .mpls = .{ .labels = &.{ 100, 200 } } },
        .gateway = &.{ 10, 0, 0, 1 },
        .oif = 11,
    });
}

test "build: a hop's encap == `ip route add 10.1.0.0/24 nexthop encap mpls 100 via 10.0.0.1 dev d0 nexthop via 10.0.0.2 dev d0 weight 2`" {
    try expectGold("5c00000018000506010000000000000002180000fe03000100000000080001000a01000038000900240000000b0000000c00168008000100000641000600150001000000080005000a000001100000010b000000080005000a000002", .{
        .dst = &mpls_dst,
        .dst_prefixlen = 24,
        .hops = &.{
            .{ .oif = 11, .gateway = &.{ 10, 0, 0, 1 }, .encap = .{ .mpls = .{ .labels = &.{100} } } },
            .{ .oif = 11, .gateway = &.{ 10, 0, 0, 2 }, .weight = 2 },
        },
    });
}

test "build: `raw` carrying the attributes of a typed encap is that encap, byte for byte" {
    if (native_endian != .little) return error.SkipZigTest;
    // The nested payload of `encap mpls 100`: MPLS_IPTUNNEL_DST with one entry.
    const attrs = hex("0800010000064100");
    try expectGold("4000000018000506010000000000000002180000fe03fd0100000000080001000a0100000c00168008000100000641000600150001000000080004000b000000", .{
        .dst = &mpls_dst,
        .dst_prefixlen = 24,
        .scope = root.RT_SCOPE.LINK,
        .encap = .{ .raw = .{ .encap_type = encap.LWTUNNEL_ENCAP.MPLS, .attrs = &attrs } },
        .oif = 11,
    });
}

fn parsed(comptime h: []const u8) !root.Route {
    const bytes = hex(h);
    return (try root.parseRoute(bytes[16..])).?;
}

test "parse: the iproute2 encap requests read back as what was asked for" {
    const e = (try parsed("740000001800050601000000000000000a400000fe030001000000001400010020010db8000900000000000000000000340016803000010001000000000404010100000020010db800000000000000000000001120010db80000000000000000000000100600150005000000080004000b000000")).encap.seg6;
    try testing.expectEqual(@as(u32, 1), e.mode);
    try testing.expectEqual(@as(u16, 2), e.count);
    try testing.expectEqualSlices(u8, &seg10, &e.segments[0]); // `ip route` order
    try testing.expectEqualSlices(u8, &seg11, &e.segments[1]);

    const inl = (try parsed("740000001800050601000000000000000a400000fe030001000000001400010020010db800090000000000000000000034001680300001000000000000040401010000000000000000000000000000000000000020010db80000000000000000000000100600150005000000080004000b000000")).encap.seg6;
    try testing.expectEqual(@as(u32, 0), inl.mode);
    try testing.expectEqual(@as(u16, 2), inl.count); // the placeholder is a segment
    try testing.expectEqualSlices(u8, &seg10, &inl.segments[0]);
    try testing.expectEqualSlices(u8, &(@as([16]u8, @splat(0))), &inl.segments[1]);

    const x = (try parsed("600000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000022000168008000100020000001400050020010db80000000000000000000000050600150007000000080004000b000000")).encap.seg6local;
    try testing.expectEqual(@as(u32, 2), x.action);
    try testing.expectEqualSlices(u8, &nh6, &x.nh6.?);
    try testing.expect(x.table == null and x.nh4 == null and !x.counters and !x.has_srh);

    const dx6 = (try parsed("880000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000084800168008000100050000001400050020010db800000000000000000000000528000a800c00020000000000000000000c00030000000000000000000c00040000000000000000000600150007000000080004000b000000")).encap.seg6local;
    try testing.expect(dx6.counters and dx6.action == 5);

    const b6 = (try parsed("780000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000073800168008000100090000002c00020000040401010000000000000000000000000000000000000020010db80000000000000000000000200600150007000000080004000b000000")).encap.seg6local;
    try testing.expect(b6.has_srh and b6.action == 9);

    const t = (try parsed("540000001800050601000000000000000a800000fe030001000000001400010020010db8000a0000000000000000000414001680080001000300000008000300640000000600150007000000080004000b000000")).encap.seg6local;
    try testing.expectEqual(@as(?u32, 100), t.table);

    const m = (try parsed("4c00000018000506010000000000000002180000fe03fd0100000000080001000a010000180016800c00010000064000000c810005000200070000000600150001000000080004000b000000")).encap.mpls;
    try testing.expectEqual(@as(u16, 2), m.count);
    try testing.expectEqualSlices(u32, &.{ 100, 200 }, m.labelSlice());
    try testing.expectEqual(@as(?u8, 7), m.ttl);

    // A hop's own encap.
    const r = try parsed("5c00000018000506010000000000000002180000fe03000100000000080001000a01000038000900240000000b0000000c00168008000100000641000600150001000000080005000a000001100000010b000000080005000a000002");
    try testing.expectEqual(@as(u16, 2), r.hop_count);
    try testing.expectEqualSlices(u32, &.{100}, r.hops[0].encap.mpls.labelSlice());
    try testing.expect(r.hops[1].encap == .none);
    try testing.expect(r.encap == .none);
}

test "parse: an unknown or unparsable encap is `other` / empty, never an error" {
    const other = encap.parseEncap(encap.LWTUNNEL_ENCAP.BPF, "\x04\x00\x01\x00");
    try testing.expectEqual(@as(u16, 6), other.other);
    try testing.expect(encap.parseEncap(encap.LWTUNNEL_ENCAP.NONE, "junk") == .none);
    // MPLS with a stack that is not a multiple of four bytes keeps whole entries.
    const odd = encap.parseEncap(encap.LWTUNNEL_ENCAP.MPLS, "\x0b\x00\x01\x00\x00\x06\x41\x00\xff\xff\xff");
    try testing.expectEqual(@as(u16, 1), odd.mpls.count);
    try testing.expectEqual(@as(u32, 100), odd.mpls.labels[0]);
    // An SRH shorter than its header is ignored.
    const short = encap.parseEncap(encap.LWTUNNEL_ENCAP.SEG6, "\x08\x00\x01\x00\x01\x00\x00\x00");
    try testing.expectEqual(@as(u16, 0), short.seg6.count);
    // More labels / segments than the record keeps are counted, not stored.
    var stack: [20 * 4]u8 = undefined;
    for (0..20) |i| std.mem.writeInt(u32, stack[i * 4 ..][0..4], @as(u32, @intCast(i + 1)) << 12, .big);
    var buf: [4 + stack.len]u8 = undefined;
    std.mem.writeInt(u16, buf[0..2], buf.len, native_endian);
    std.mem.writeInt(u16, buf[2..4], 1, native_endian);
    @memcpy(buf[4..], &stack);
    const many = encap.parseEncap(encap.LWTUNNEL_ENCAP.MPLS, &buf);
    try testing.expectEqual(@as(u16, 20), many.mpls.count);
    try testing.expectEqual(@as(usize, encap.max_info_labels), many.mpls.labelSlice().len);
    try testing.expectEqual(@as(u32, 8), many.mpls.labels[7]);
}

test "parse: every truncation of every captured request is an error or a value, never a crash" {
    const all = .{
        hex("740000001800050601000000000000000a400000fe030001000000001400010020010db8000900000000000000000000340016803000010001000000000404010100000020010db800000000000000000000001120010db80000000000000000000000100600150005000000080004000b000000"), hex("780000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000073800168008000100090000002c00020000040401010000000000000000000000000000000000000020010db80000000000000000000000200600150007000000080004000b000000"), hex("4c00000018000506010000000000000002180000fe03fd0100000000080001000a010000180016800c00010000064000000c810005000200070000000600150001000000080004000b000000"), hex("5c00000018000506010000000000000002180000fe03000100000000080001000a01000038000900240000000b0000000c00168008000100000641000600150001000000080005000a000001100000010b000000080005000a000002"), hex("880000001800050601000000000000000a800000fe030001000000001400010020010db8000a000000000000000000084800168008000100050000001400050020010db800000000000000000000000528000a800c00020000000000000000000c00030000000000000000000c00040000000000000000000600150007000000080004000b000000"),
    };
    inline for (all) |bytes| {
        var n: usize = 16;
        while (n <= bytes.len) : (n += 1) _ = root.parseRoute(bytes[16..n]) catch {};
    }
}

test "build: Encap refusals (InvalidEncap) on a route and on a hop" {
    const gpa = testing.allocator;
    const dst = [4]u8{ 10, 1, 0, 0 };
    const too_many_labels: [encap.max_mpls_labels + 1]u32 = @splat(16);
    const too_many_segs: [encap.max_segments + 1][16]u8 = @splat(seg10);
    const bad_attrs = [_]u8{ 0xff, 0xff, 1, 0 }; // an attribute claiming 65535 bytes
    const cases = [_]Encap{
        .{ .mpls = .{ .labels = &.{} } },
        .{ .mpls = .{ .labels = &too_many_labels } },
        .{ .mpls = .{ .labels = &.{0x100000} } },
        .{ .seg6 = .{ .segments = &.{} } },
        .{ .seg6 = .{ .segments = &too_many_segs } },
        .{ .seg6local = .{ .action = .end_b6, .srh = &.{} } },
        .{ .raw = .{ .encap_type = 6, .attrs = &bad_attrs } },
    };
    for (cases) |c| {
        try testing.expectError(error.InvalidEncap, root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .oif = 1, .encap = c }));
        try testing.expectError(error.InvalidEncap, root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .hops = &.{.{ .oif = 1, .encap = c }} }));
    }
    // The limits themselves are accepted.
    const max_labels: [encap.max_mpls_labels]u32 = @splat(0xfffff);
    const ok = try root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .oif = 1, .encap = .{ .mpls = .{ .labels = &max_labels } } });
    gpa.free(ok);
    const max_segs: [encap.max_segments][16]u8 = @splat(seg10);
    const ok2 = try root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .oif = 1, .encap = .{ .seg6 = .{ .segments = &max_segs } } });
    gpa.free(ok2);
}

fn bigAttr(comptime len: usize) [len]u8 {
    var a: [len]u8 = @splat(0);
    std.mem.writeInt(u16, a[0..2], len, native_endian);
    std.mem.writeInt(u16, a[2..4], 1, native_endian);
    return a;
}

test "build: oversized raw encap is AttrTooLong (route, hop, sum of hops), the largest that fits is accepted" {
    const gpa = testing.allocator;
    const dst = [4]u8{ 10, 1, 0, 0 };
    // One attribute of 65528 bytes (4-aligned): the nest is 65532, with the type attribute the route still fits.
    const fits = bigAttr(65528);
    const ok = try root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .oif = 1, .encap = .{ .raw = .{ .encap_type = 6, .attrs = &fits } } });
    gpa.free(ok);
    // 65532 + the 4-byte nest header does not fit a u16.
    const over = bigAttr(65532);
    try testing.expectError(error.AttrTooLong, root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .oif = 1, .encap = .{ .raw = .{ .encap_type = 6, .attrs = &over } } }));
    // The 65528-byte encap fits the route but not a hop (rtnh_len = 8 + 65532 + 8).
    try testing.expectError(error.AttrTooLong, root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .hops = &.{.{ .oif = 1, .encap = .{ .raw = .{ .encap_type = 6, .attrs = &fits } } }} }));
    // Each hop is fine (about 30 KiB), the sum is not (RTA_MULTIPATH is a u16 too).
    const half = bigAttr(30000);
    const hop: root.HopSpec = .{ .oif = 1, .encap = .{ .raw = .{ .encap_type = 6, .attrs = &half } } };
    const one = try root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .hops = &.{hop} });
    gpa.free(one);
    try testing.expectError(error.AttrTooLong, root.builders.route(gpa, 1, root.RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .hops = &.{ hop, hop, hop } }));
}

test "build: the SRH tag is big-endian at bytes 6..8 of the header (RFC 8754 section 2)" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try encap.appendEncap(gpa, &list, .{ .seg6 = .{ .segments = &.{seg10}, .tag = 0x1234 } });
    // RTA_ENCAP header (4) + SEG6_IPTUNNEL_SRH header (4) + mode (4) + SRH.
    const srh = list.items[12..];
    try testing.expectEqual(@as(u8, 0x12), srh[6]);
    try testing.expectEqual(@as(u8, 0x34), srh[7]);
    // And it reads back.
    const info = encap.parseEncap(encap.LWTUNNEL_ENCAP.SEG6, list.items[4..]);
    try testing.expectEqual(@as(u16, 0x1234), info.seg6.tag);
}

test "build and parse: seg6local iif, oif, vrftable and nh4 survive a round trip; wrong widths are ignored" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try encap.appendEncap(gpa, &list, .{ .seg6local = .{ .action = .end_dt46, .iif = 3, .oif = 4, .vrftable = 5, .table = 6, .nh4 = .{ 1, 2, 3, 4 } } });
    const info = encap.parseEncap(encap.LWTUNNEL_ENCAP.SEG6_LOCAL, list.items[4..]).seg6local;
    try testing.expectEqual(@as(u32, 16), info.action);
    try testing.expectEqual(@as(?u32, 3), info.iif);
    try testing.expectEqual(@as(?u32, 4), info.oif);
    try testing.expectEqual(@as(?u32, 5), info.vrftable);
    try testing.expectEqual(@as(?u32, 6), info.table);
    try testing.expectEqual(@as(?[4]u8, .{ 1, 2, 3, 4 }), info.nh4);
    // A 5-byte NH4 and a 17-byte NH6 are not addresses.
    var bad: std.ArrayList(u8) = .empty;
    defer bad.deinit(gpa);
    try codec.appendAttr(gpa, &bad, 4, &.{ 1, 2, 3, 4, 5 });
    try codec.appendAttr(gpa, &bad, 5, &@as([17]u8, @splat(1)));
    const none = encap.parseEncap(encap.LWTUNNEL_ENCAP.SEG6_LOCAL, bad.items).seg6local;
    try testing.expect(none.nh4 == null and none.nh6 == null);
}

test "parse: an SRH with a header and no segments keeps its mode" {
    // mode 1 (encap) + 8 header bytes, no segment.
    var payload: [4 + 4 + 8]u8 = @splat(0);
    std.mem.writeInt(u16, payload[0..2], payload.len, native_endian);
    std.mem.writeInt(u16, payload[2..4], 1, native_endian);
    std.mem.writeInt(u32, payload[4..8], 1, native_endian);
    const info = encap.parseEncap(encap.LWTUNNEL_ENCAP.SEG6, &payload).seg6;
    try testing.expectEqual(@as(u32, 1), info.mode);
    try testing.expectEqual(@as(u16, 0), info.count);
}
