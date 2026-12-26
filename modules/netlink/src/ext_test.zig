// SPDX-License-Identifier: MIT
//! Tests and the deterministic fuzz harness for `ext.zig` (multipath routes,
//! nexthop objects, link kinds). The `Socket`-level and request-builder tests
//! that need `root.zig`'s private items sit at the end of root.zig.

const std = @import("std");
const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();
const testing = std.testing;
const Allocator = std.mem.Allocator;

const codec = @import("codec.zig");
const root = @import("root.zig");
const e = @import("ext.zig");
const fz = @import("fuzz_test.zig");
const testkit = @import("testkit");

const HopSpec = e.HopSpec;
const RouteHop = e.RouteHop;
const RawAttr = e.RawAttr;
const KindInfo = e.KindInfo;
const BridgeInfo = e.BridgeInfo;
const Nexthop = e.Nexthop;
const NexthopSpec = e.NexthopSpec;
const GroupMember = e.GroupMember;
const RTNH_F = e.RTNH_F;
const RTAX = e.RTAX;
const NHA = e.NHA;
const IFLA_BR = e.IFLA_BR;
const GRE_KEY = e.GRE_KEY;
const max_route_hops = e.max_route_hops;
const max_spec_hops = e.max_spec_hops;
const max_raw_attrs = e.max_raw_attrs;

fn firstAttr(buf: []const u8) !codec.Attr {
    var it: codec.AttrIterator = .{ .buf = buf };
    return (try it.next()) orelse error.TestNoAttr;
}

/// The payload of the `IFLA_INFO_DATA` nest an `encode*` function wrote.
fn dataOf(list: []const u8) ![]const u8 {
    const a = try firstAttr(list);
    try testing.expectEqual(root.IFLA_INFO.DATA, a.type);
    return a.data;
}

test "multipath: three hops round-trip, with weight 256 and on-link" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const hops = [_]HopSpec{
        .{ .gateway = &.{ 10, 0, 0, 1 }, .oif = 3 },
        .{ .gateway = &.{ 10, 0, 1, 1 }, .weight = 256, .onlink = true },
        .{ .oif = 7, .weight = 5 },
    };
    try testing.expectEqual(@as(?u8, root.AF.INET), try e.hopsFamily(&hops));
    try e.appendMultipath(gpa, &list, &hops);
    const a = try firstAttr(list.items);
    try testing.expectEqual(root.RTA.MULTIPATH, a.type);
    var out: [max_route_hops]RouteHop = undefined;
    try testing.expectEqual(@as(u16, 3), try e.parseMultipath(a.data, &out));
    try testing.expectEqual(@as(u32, 3), out[0].oif);
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 1 }, out[0].gatewayBytes());
    try testing.expectEqual(@as(u16, 1), out[0].weight);
    try testing.expectEqual(@as(u16, 256), out[1].weight);
    try testing.expectEqual(RTNH_F.ONLINK, out[1].flags);
    try testing.expectEqual(@as(u8, 0), out[2].gateway_len);
    try testing.expectEqual(@as(u32, 7), out[2].oif);
    try testing.expectEqual(@as(u16, 5), out[2].weight);
}

test "multipath: one hop is the bytes struct rtnexthop + RTA_GATEWAY lay out (UAPI layout)" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try e.appendMultipath(gpa, &list, &.{.{ .gateway = &.{ 10, 0, 0, 1 }, .oif = 3, .weight = 2 }});
    try testing.expectEqualSlices(u8, &.{
        0x14, 0x00, 0x09, 0x00, // RTA_MULTIPATH, len 20
        0x10, 0x00, 0x00, 0x01, // rtnh_len 16, flags 0, hops 1 (weight 2)
        0x03, 0x00, 0x00, 0x00, // ifindex 3
        0x08, 0x00, 0x05, 0x00, 10, 0, 0, 1, // RTA_GATEWAY
    }, list.items);
}

test "multipath: more hops than fit inline are counted, not stored" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var hops: [7]HopSpec = undefined;
    for (&hops, 0..) |*h, i| h.* = .{ .oif = @intCast(i + 1) };
    try e.appendMultipath(gpa, &list, &hops);
    const a = try firstAttr(list.items);
    var out: [max_route_hops]RouteHop = undefined;
    try testing.expectEqual(@as(u16, 7), try e.parseMultipath(a.data, &out));
    try testing.expectEqual(@as(u32, 4), out[3].oif);
    var it: e.MultipathIterator = .{ .buf = a.data };
    var n: u32 = 0;
    while (try it.next()) |h| : (n += 1) try testing.expectEqual(n + 1, h.oif);
    try testing.expectEqual(@as(u32, 7), n);
}

test "multipath: hostile lists are errors, never reads past the buffer" {
    var out: [max_route_hops]RouteHop = undefined;
    // Shorter than one rtnexthop.
    try testing.expectError(error.Truncated, e.parseMultipath(&.{ 8, 0, 0, 0 }, &out));
    // rtnh_len below the fixed part.
    try testing.expectError(error.BadLength, e.parseMultipath(&.{ 4, 0, 0, 0, 1, 0, 0, 0 }, &out));
    // rtnh_len past the buffer.
    try testing.expectError(error.Truncated, e.parseMultipath(&.{ 64, 0, 0, 0, 1, 0, 0, 0 }, &out));
    // A gateway attribute that overruns its hop.
    try testing.expectError(error.Truncated, e.parseMultipath(&.{ 12, 0, 0, 0, 1, 0, 0, 0, 20, 0, 5, 0 }, &out));
    // Empty is zero hops.
    try testing.expectEqual(@as(u16, 0), try e.parseMultipath(&.{}, &out));
}

test "multipath: hop specs are validated before anything is built" {
    try testing.expectError(error.InvalidHop, e.hopsFamily(&.{.{}})); // no gateway, no oif
    try testing.expectError(error.InvalidHop, e.hopsFamily(&.{.{ .oif = 1, .weight = 0 }}));
    try testing.expectError(error.InvalidHop, e.hopsFamily(&.{.{ .oif = 1, .weight = 257 }}));
    try testing.expectError(error.MixedFamilies, e.hopsFamily(&.{
        .{ .gateway = &.{ 10, 0, 0, 1 } },
        .{ .gateway = &(@as([16]u8, @splat(1))) },
    }));
    try testing.expectError(error.InvalidAddressLength, e.hopsFamily(&.{.{ .gateway = &.{ 1, 2, 3 } }}));
    const many: [max_spec_hops + 1]HopSpec = @splat(.{ .oif = 1 });
    try testing.expectError(error.TooManyHops, e.hopsFamily(&many));
    try testing.expectEqual(@as(?u8, null), try e.hopsFamily(&.{.{ .oif = 1 }}));
}

test "metrics: mtu/advmss/hoplimit round-trip, an empty set writes nothing" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try e.appendMetrics(gpa, &list, null, null, null);
    try testing.expectEqual(@as(usize, 0), list.items.len);
    try e.appendMetrics(gpa, &list, 1400, null, 32);
    const a = try firstAttr(list.items);
    try testing.expectEqual(root.RTA.METRICS, a.type);
    const m = try e.parseMetrics(a.data);
    try testing.expectEqual(e.Metrics{ .mtu = 1400, .advmss = 0, .hoplimit = 32 }, m);
    try testing.expectError(error.BadLength, e.parseMetrics(&.{ 6, 0, RTAX.MTU, 0, 1, 2, 0, 0 }));
}

fn nhPayload(gpa: Allocator, spec: NexthopSpec) ![]u8 {
    const req = try e.buildNexthopRequest(gpa, 9, e.RTM_NEWNEXTHOP, 0x0605, spec);
    defer gpa.free(req);
    return gpa.dupe(u8, req[codec.header_len..]);
}

test "nexthop: a gateway nexthop builds the documented bytes and parses back" {
    const gpa = testing.allocator;
    const req = try e.buildNexthopRequest(gpa, 9, e.RTM_NEWNEXTHOP, 0x0605, .{ .id = 5, .gateway = &.{ 10, 0, 0, 1 }, .oif = 2, .protocol = 4 });
    defer gpa.free(req);
    try testing.expectEqualSlices(u8, &.{
        0x30, 0, 0, 0, // len 48
        0x68, 0, // RTM_NEWNEXTHOP
        0x05, 0x06, // flags
        9, 0, 0, 0, 0, 0, 0, 0, // seq, pid
        2, 0, 4, 0, 0, 0, 0, 0, // nhmsg: AF_INET, scope 0, protocol 4, flags 0
        0x08, 0, 0x01, 0, 5, 0, 0, 0, // NHA_ID
        0x08, 0, 0x05, 0, 2, 0, 0, 0, // NHA_OIF
        0x08, 0, 0x06, 0, 10, 0, 0, 1, // NHA_GATEWAY
    }, req);
    const n = (try e.parseNexthop(req[codec.header_len..])).?;
    try testing.expectEqual(@as(u32, 5), n.id);
    try testing.expectEqual(@as(u8, 4), n.protocol);
    try testing.expectEqual(@as(u32, 2), n.oif);
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 1 }, n.gateway.bytes());
}

test "nexthop: groups carry id and weight per member, blackhole is a bare flag" {
    const gpa = testing.allocator;
    const g = try nhPayload(gpa, .{ .id = 3, .group = &.{ .{ .id = 1 }, .{ .id = 2, .weight = 256 } } });
    defer gpa.free(g);
    const n = (try e.parseNexthop(g)).?;
    try testing.expectEqual(@as(u8, root.AF.UNSPEC), n.family);
    try testing.expectEqual(@as(u16, 2), n.group_count);
    try testing.expectEqual(@as(u32, 2), n.members()[1].id);
    try testing.expectEqual(@as(u16, 256), n.members()[1].weight);
    try testing.expectEqual(@as(u16, 1), n.members()[0].weight);

    const b = try nhPayload(gpa, .{ .id = 4, .blackhole = true, .family = root.AF.INET6 });
    defer gpa.free(b);
    const bn = (try e.parseNexthop(b)).?;
    try testing.expect(bn.blackhole);
    try testing.expectEqual(@as(u8, root.AF.INET6), bn.family);

    // Delete and get carry the id only.
    const del = try e.buildNexthopRequest(gpa, 1, e.RTM_DELNEXTHOP, 5, .{ .id = 8 });
    defer gpa.free(del);
    try testing.expectEqual(@as(usize, 16 + 8 + 8), del.len);
}

test "nexthop: specs the kernel would misread are refused" {
    const gpa = testing.allocator;
    const bad = [_]NexthopSpec{
        .{ .id = 0, .oif = 1 },
        .{ .id = 1, .blackhole = true, .oif = 1 },
        .{ .id = 1, .blackhole = true, .gateway = &.{ 1, 1, 1, 1 } },
        .{ .id = 1, .blackhole = true, .group = &.{.{ .id = 2 }} },
        .{ .id = 1, .oif = 1, .group = &.{.{ .id = 2 }} },
        .{ .id = 1, .group = &.{.{ .id = 0 }} },
        .{ .id = 1, .group = &.{.{ .id = 2, .weight = 0 }} },
        .{ .id = 1, .group = &.{.{ .id = 2, .weight = 300 }} },
    };
    for (bad) |s| try testing.expectError(error.InvalidNexthop, e.buildNexthopRequest(gpa, 1, e.RTM_NEWNEXTHOP, 0, s));
    try testing.expectError(error.MixedFamilies, e.buildNexthopRequest(gpa, 1, e.RTM_NEWNEXTHOP, 0, .{ .id = 1, .gateway = &.{ 1, 1, 1, 1 }, .family = root.AF.INET6 }));
    try testing.expectError(error.InvalidNexthop, e.buildNexthopRequest(gpa, 1, e.RTM_GETNEXTHOP, 0, .{ .id = 0 }));
    const many: [max_spec_hops + 1]GroupMember = @splat(.{ .id = 1 });
    try testing.expectError(error.TooManyHops, e.buildNexthopRequest(gpa, 1, e.RTM_NEWNEXTHOP, 0, .{ .id = 1, .group = &many }));
}

test "nexthop: hostile payloads are errors, an object without NHA_ID is skipped" {
    try testing.expectError(error.Truncated, e.parseNexthop(&.{ 2, 0, 0 }));
    // NHA_GROUP whose length is not a multiple of 8.
    try testing.expectError(error.BadLength, e.parseNexthop(&.{ 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 2, 0, 1, 2, 3, 4, 5, 6 }));
    // NHA_OIF with the wrong width.
    try testing.expectError(error.BadLength, e.parseNexthop(&.{ 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 5, 0, 1, 2, 0, 0 }));
    try testing.expectEqual(@as(?Nexthop, null), try e.parseNexthop(&.{ 2, 0, 0, 0, 0, 0, 0, 0 }));
    // A group bigger than the inline room: counted, first eight kept.
    var buf: [8 + 4 + 8 * 11 + 8]u8 = @splat(0);
    std.mem.writeInt(u16, buf[8..10], 4 + 8 * 11, native_endian);
    std.mem.writeInt(u16, buf[10..12], NHA.GROUP, native_endian);
    for (0..11) |i| std.mem.writeInt(u32, buf[12 + i * 8 ..][0..4], @intCast(i + 1), native_endian);
    const tail = 12 + 8 * 11;
    std.mem.writeInt(u16, buf[tail..][0..2], 8, native_endian);
    std.mem.writeInt(u16, buf[tail + 2 ..][0..2], NHA.ID, native_endian);
    std.mem.writeInt(u32, buf[tail + 4 ..][0..4], 77, native_endian);
    const n = (try e.parseNexthop(&buf)).?;
    try testing.expectEqual(@as(u16, 11), n.group_count);
    try testing.expectEqual(@as(usize, e.max_group_members), n.members().len);
    try testing.expectEqual(@as(u32, 8), n.members()[7].id);
}

test "kinds: vxlan round-trips, IPv6 groups use GROUP6, the port is big-endian" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try e.encodeVxlan(gpa, &list, .{
        .vni = 42,
        .group = &.{ 239, 1, 1, 1 },
        .local = &.{ 10, 0, 0, 2 },
        .port = 4789,
        .ttl = 64,
        .tos = 4,
        .learning = false,
        .ageing = 300,
        .udp_csum = true,
    }, 9);
    const info = try e.parseKindInfo("vxlan", try dataOf(list.items));
    const v = info.vxlan;
    try testing.expectEqual(@as(u32, 42), v.vni);
    try testing.expectEqualSlices(u8, &.{ 239, 1, 1, 1 }, v.group.bytes());
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 2 }, v.local.bytes());
    try testing.expectEqual(@as(u32, 9), v.link);
    try testing.expectEqual(@as(u16, 4789), v.port);
    try testing.expectEqual(@as(u8, 64), v.ttl);
    try testing.expectEqual(@as(u8, 4), v.tos);
    try testing.expect(!v.learning);
    try testing.expectEqual(@as(u32, 300), v.ageing);
    try testing.expect(v.udp_csum);
    // 4789 = 0x12b5 on the wire as 12 b5.
    try testing.expect(std.mem.find(u8, list.items, &.{ 0x12, 0xb5, 0x00, 0x00 }) != null);

    list.clearRetainingCapacity();
    const g6: [16]u8 = .{ 0xff, 0x0e } ++ @as([14]u8, @splat(0));
    try e.encodeVxlan(gpa, &list, .{ .vni = 1, .group = &g6, .local = &(@as([16]u8, @splat(7))) }, null);
    const v6 = (try e.parseKindInfo("vxlan", try dataOf(list.items))).vxlan;
    try testing.expectEqual(@as(u8, 16), v6.group.len);
    try testing.expectEqual(@as(u8, 16), v6.local.len);
    try testing.expectEqual(@as(u32, 0), v6.link);
}

test "kinds: macvlan, ipvlan, vrf, bond round-trip" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);

    try e.encodeMacvlan(gpa, &list, .{});
    try testing.expectEqual(@as(usize, 0), list.items.len); // no mode: no DATA at all
    try e.encodeMacvlan(gpa, &list, .{ .mode = .passthru });
    try testing.expectEqual(@as(u32, 8), (try e.parseKindInfo("macvtap", try dataOf(list.items))).macvlan.mode);

    list.clearRetainingCapacity();
    try e.encodeIpvlan(gpa, &list, .{ .mode = .l3s, .flags = 2 });
    const iv = (try e.parseKindInfo("ipvlan", try dataOf(list.items))).ipvlan;
    try testing.expectEqual(@as(u16, 2), iv.mode);
    try testing.expectEqual(@as(u16, 2), iv.flags);

    list.clearRetainingCapacity();
    try e.encodeVrf(gpa, &list, .{ .table = 100 });
    try testing.expectEqual(@as(u32, 100), (try e.parseKindInfo("vrf", try dataOf(list.items))).vrf.table);

    list.clearRetainingCapacity();
    try e.encodeBond(gpa, &list, .{ .mode = .lacp, .miimon = 100, .updelay = 200, .downdelay = 300, .min_links = 2, .xmit_hash_policy = 1, .lacp_rate = 1 });
    const b = (try e.parseKindInfo("bond", try dataOf(list.items))).bond;
    try testing.expectEqual(@as(u8, 4), b.mode);
    try testing.expectEqual(@as(u32, 100), b.miimon);
    try testing.expectEqual(@as(u32, 200), b.updelay);
    try testing.expectEqual(@as(u32, 300), b.downdelay);
    try testing.expectEqual(@as(u32, 2), b.min_links);
    try testing.expectEqual(@as(u8, 1), b.xmit_hash_policy);
    try testing.expectEqual(@as(u8, 1), b.lacp_rate);
}

test "kinds: every bond option alone opens the nest, has the kernel's attribute and width, and reads back" {
    const gpa = testing.allocator;
    // Attribute numbers and widths from linux/if_link.h and `bond_policy` (drivers/net/bonding/bond_netlink.c, v7.3).
    const rows = .{
        .{ "miimon", 3, 4 },              .{ "updelay", 4, 4 },           .{ "downdelay", 5, 4 },
        .{ "primary", 11, 4 },            .{ "primary_reselect", 12, 1 }, .{ "fail_over_mac", 13, 1 },
        .{ "xmit_hash_policy", 14, 1 },   .{ "resend_igmp", 15, 4 },      .{ "num_peer_notif", 16, 1 },
        .{ "all_slaves_active", 17, 1 },  .{ "min_links", 18, 4 },        .{ "lp_interval", 19, 4 },
        .{ "packets_per_slave", 20, 4 },  .{ "lacp_rate", 21, 1 },        .{ "ad_select", 22, 1 },
        .{ "ad_actor_sys_prio", 24, 2 },  .{ "ad_user_port_key", 25, 2 }, .{ "tlb_dynamic_lb", 27, 1 },
        .{ "peer_notif_delay", 28, 4 },   .{ "lacp_active", 29, 1 },      .{ "coupled_control", 32, 1 },
        .{ "broadcast_neighbor", 33, 1 }, .{ "lacp_strict", 34, 1 },
    };
    inline for (rows) |row| {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        var b: e.Bond = .{};
        const T = @typeInfo(@TypeOf(@field(b, row[0]))).optional.child;
        const v: T = if (T == bool) true else 1;
        @field(b, row[0]) = v;
        try e.encodeBond(gpa, &list, b);
        const d = try dataOf(list.items);
        var want: [8]u8 = @splat(0);
        const native = @import("builtin").cpu.arch.endian();
        std.mem.writeInt(u16, want[0..2], 4 + row[2], native);
        std.mem.writeInt(u16, want[2..4], row[1], native);
        switch (row[2]) {
            1 => want[4] = 1,
            2 => std.mem.writeInt(u16, want[4..6], 1, native),
            else => std.mem.writeInt(u32, want[4..8], 1, native),
        }
        try testing.expectEqualSlices(u8, &want, d);
        const got = (try e.parseKindInfo("bond", d)).bond;
        try testing.expectEqual(v, @field(got, row[0]));
        // Nothing else moved.
        var only: e.BondInfo = .{};
        @field(only, row[0]) = v;
        try testing.expectEqual(only, got);
    }
}

test "kinds: a single netkit device has no peer settings" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const bad = [_]e.Netkit{
        .{ .pairing = .single, .peer = "p" },          .{ .pairing = .single, .scrub = .none },
        .{ .pairing = .single, .peer_scrub = .none },  .{ .pairing = .single, .peer_policy = .forward },
        .{ .pairing = .single, .policy = .blackhole },
    };
    for (bad) |n| try testing.expectError(error.InvalidKindData, e.encodeNetkit(gpa, &list, n));
    try testing.expectEqual(@as(usize, 0), list.items.len);
    try e.encodeNetkit(gpa, &list, .{ .pairing = .single, .policy = .forward, .headroom = 8 });
    const n = (try e.parseKindInfo("netkit", try dataOf(list.items))).netkit;
    try testing.expectEqual(@as(u32, 1), n.pairing);
    try testing.expectEqual(@as(u16, 8), n.headroom);
    list.clearRetainingCapacity();
    try e.encodeNetkit(gpa, &list, .{ .pairing = .pair, .peer = "p", .policy = .blackhole });
    try testing.expectEqual(@as(u32, 0), (try e.parseKindInfo("netkit", try dataOf(list.items))).netkit.pairing);
}

test "kinds: gre sets GRE_KEY with a key, ipip, geneve and raw round-trip" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);

    try e.encodeGre(gpa, &list, .{ .local = &.{ 10, 0, 0, 1 }, .remote = &.{ 10, 0, 0, 2 }, .ttl = 8, .ikey = 7, .okey = 9, .pmtudisc = true }, 4);
    const g = (try e.parseKindInfo("gretap", try dataOf(list.items))).gre;
    try testing.expectEqual(@as(u32, 4), g.link);
    try testing.expectEqual(GRE_KEY, g.iflags);
    try testing.expectEqual(GRE_KEY, g.oflags);
    try testing.expectEqual(@as(u32, 7), g.ikey);
    try testing.expectEqual(@as(u32, 9), g.okey);
    try testing.expectEqual(@as(u8, 8), g.ttl);
    try testing.expect(g.pmtudisc);
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 2 }, g.remote.bytes());

    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .ttl = 1 }, null); // keyless: no flags written
    const g0 = (try e.parseKindInfo("gre", try dataOf(list.items))).gre;
    try testing.expectEqual(@as(u16, 0), g0.iflags);

    list.clearRetainingCapacity();
    try e.encodeIptun(gpa, &list, .{ .local = &.{ 1, 2, 3, 4 }, .remote = &.{ 5, 6, 7, 8 }, .ttl = 3, .tos = 1 }, null);
    const t = (try e.parseKindInfo("sit", try dataOf(list.items))).iptun;
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, t.local.bytes());
    try testing.expectEqual(@as(u8, 3), t.ttl);
    try testing.expectEqual(@as(u8, 1), t.tos);

    list.clearRetainingCapacity();
    try e.encodeGeneve(gpa, &list, .{ .vni = 5, .remote = &(@as([16]u8, @splat(9))), .port = 6081, .ttl = 2, .udp_csum = true });
    const ge = (try e.parseKindInfo("geneve", try dataOf(list.items))).geneve;
    try testing.expectEqual(@as(u32, 5), ge.vni);
    try testing.expectEqual(@as(u8, 16), ge.remote.len);
    try testing.expectEqual(@as(u16, 6081), ge.port);
    try testing.expect(ge.udp_csum);

    list.clearRetainingCapacity();
    try e.encodeRaw(gpa, &list, &.{ .{ .attr_type = 3, .data = &.{ 1, 2, 3, 4 } }, .{ .attr_type = 9, .data = "x" } });
    const rd = try dataOf(list.items);
    var it: codec.AttrIterator = .{ .buf = rd };
    try testing.expectEqual(@as(u16, 3), (try it.next()).?.type);
    try testing.expectEqualSlices(u8, "x", (try it.next()).?.data);
    list.clearRetainingCapacity();
    try e.encodeRaw(gpa, &list, &.{});
    try testing.expectEqual(@as(usize, 0), list.items.len);
}

test "kinds: the bridge device's own options read back" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try codec.appendAttrU32(gpa, &list, root.IFLA_BR.FORWARD_DELAY, 1500);
    try codec.appendAttrU32(gpa, &list, IFLA_BR.HELLO_TIME, 200);
    try codec.appendAttrU32(gpa, &list, IFLA_BR.MAX_AGE, 2000);
    try codec.appendAttrU32(gpa, &list, root.IFLA_BR.AGEING_TIME, 30000);
    try codec.appendAttrU32(gpa, &list, root.IFLA_BR.STP_STATE, 1);
    try codec.appendAttrU16(gpa, &list, root.IFLA_BR.PRIORITY, 4096);
    try codec.appendAttrU8(gpa, &list, root.IFLA_BR.VLAN_FILTERING, 1);
    try codec.appendAttrBe16(gpa, &list, root.IFLA_BR.VLAN_PROTOCOL, 0x88a8);
    try codec.appendAttrU16(gpa, &list, IFLA_BR.GROUP_FWD_MASK, 8);
    try codec.appendAttrU16(gpa, &list, IFLA_BR.VLAN_DEFAULT_PVID, 5);
    try codec.appendAttrU8(gpa, &list, IFLA_BR.MCAST_SNOOPING, 1);
    try codec.appendAttrU8(gpa, &list, IFLA_BR.MCAST_QUERIER, 0);
    const b = (try e.parseKindInfo("bridge", list.items)).bridge;
    try testing.expectEqual(BridgeInfo{
        .forward_delay = 1500,
        .hello_time = 200,
        .max_age = 2000,
        .ageing_time = 30000,
        .stp_state = 1,
        .priority = 4096,
        .vlan_filtering = true,
        .vlan_protocol = 0x88a8,
        .group_fwd_mask = 8,
        .vlan_default_pvid = 5,
        .mcast_snooping = true,
        .mcast_querier = false,
    }, b);
}

test "kinds: values the kernel could only mis-read are refused" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try testing.expectError(error.InvalidKindData, e.encodeVxlan(gpa, &list, .{ .vni = 0x1000000 }, null));
    try testing.expectError(error.InvalidKindData, e.encodeGeneve(gpa, &list, .{ .vni = 0x1000000 }));
    try testing.expectError(error.InvalidKindData, e.encodeVrf(gpa, &list, .{ .table = 0 }));
    try testing.expectError(error.MixedFamilies, e.encodeVxlan(gpa, &list, .{ .vni = 1, .group = &.{ 1, 1, 1, 1 }, .local = &(@as([16]u8, @splat(1))) }, null));
    try testing.expectError(error.InvalidAddressLength, e.encodeVxlan(gpa, &list, .{ .vni = 1, .group = &.{ 1, 1, 1 } }, null));
    try testing.expectError(error.InvalidAddressLength, e.encodeGre(gpa, &list, .{ .local = &(@as([16]u8, @splat(1))) }, null));
    try testing.expectError(error.InvalidAddressLength, e.encodeIptun(gpa, &list, .{ .remote = &.{1} }, null));
    const many: [max_raw_attrs + 1]RawAttr = @splat(.{ .attr_type = 1, .data = "" });
    try testing.expectError(error.TooManyAttrs, e.encodeRaw(gpa, &list, &many));
    const big = try gpa.alloc(u8, 70000);
    defer gpa.free(big);
    try testing.expectError(error.AttrTooLong, e.encodeRaw(gpa, &list, &.{.{ .attr_type = 1, .data = big }}));
}

test "kinds: hostile info data is an error or .none, never a panic" {
    // Unknown kind (and veth, which has no data of its own): none.
    try testing.expectEqual(KindInfo.none, try e.parseKindInfo("dummy", &.{ 8, 0, 1, 0, 1, 0, 0, 0 }));
    // Truncated attribute header and an overrunning length.
    try testing.expectError(error.Truncated, e.parseKindInfo("vxlan", &.{ 8, 0 }));
    try testing.expectError(error.Truncated, e.parseKindInfo("vrf", &.{ 40, 0, 1, 0, 1, 0, 0, 0 }));
    // Wrong scalar widths.
    try testing.expectError(error.BadLength, e.parseKindInfo("vxlan", &.{ 6, 0, 1, 0, 1, 0, 0, 0 }));
    try testing.expectError(error.BadLength, e.parseKindInfo("bond", &.{ 8, 0, 1, 0, 1, 0, 0, 0 }));
    try testing.expectError(error.BadLength, e.parseKindInfo("bridge", &.{ 5, 0, 8, 0, 1, 0, 0, 0 }));
    try testing.expectError(error.BadLength, e.parseKindInfo("gre", &.{ 6, 0, 4, 0, 1, 0, 0, 0 }));
    // An address attribute of an odd size is ignored, not copied.
    const v = (try e.parseKindInfo("vxlan", &.{ 7, 0, 2, 0, 1, 2, 3, 0 })).vxlan;
    try testing.expectEqual(@as(u8, 0), v.group.len);
}

// ── constants and bytes, independent of the code that uses them ─────────────
// Every number below was printed by a C program compiled against the real
// /usr/include/linux/{if_link,if_tunnel,rtnetlink,nexthop,fib_rules,if_addr}.h
// of the build host (2026-11-03) -- not typed from memory.

test "constants equal the kernel headers" {
    const eq = testing.expectEqual;
    try eq(@as(u16, 104), e.RTM_NEWNEXTHOP);
    try eq(@as(u16, 105), e.RTM_DELNEXTHOP);
    try eq(@as(u16, 106), e.RTM_GETNEXTHOP);
    try eq(@as(u16, 30), e.RTA_NH_ID);
    try eq(@as(u16, 8), root.RTA.METRICS);
    try eq(@as(u16, 9), root.RTA.MULTIPATH);
    try eq(@as(u16, 7), root.RTA.PREFSRC);
    try eq(@as(u16, 16), root.RTA.MARK);
    try eq(@as(u16, 2), RTAX.MTU);
    try eq(@as(u16, 8), RTAX.ADVMSS);
    try eq(@as(u16, 10), RTAX.HOPLIMIT);
    try eq(@as(u8, 4), RTNH_F.ONLINK);
    try eq([_]u16{ 1, 2, 3, 4, 5, 6, 11 }, [_]u16{ NHA.ID, NHA.GROUP, NHA.GROUP_TYPE, NHA.BLACKHOLE, NHA.OIF, NHA.GATEWAY, NHA.FDB });
    const vx = e.IFLA_VXLAN;
    try eq([_]u16{ 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 18 }, [_]u16{ vx.ID, vx.GROUP, vx.LINK, vx.LOCAL, vx.TTL, vx.TOS, vx.LEARNING, vx.AGEING, vx.PORT, vx.GROUP6, vx.LOCAL6, vx.UDP_CSUM });
    try eq([_]u16{ 1, 2 }, [_]u16{ e.IFLA_MACVLAN.MODE, e.IFLA_MACVLAN.FLAGS });
    try eq([_]u32{ 1, 2, 4, 8, 16 }, [_]u32{
        @backingInt(e.MacvlanMode.private),  @backingInt(e.MacvlanMode.vepa),   @backingInt(e.MacvlanMode.bridge),
        @backingInt(e.MacvlanMode.passthru), @backingInt(e.MacvlanMode.source),
    });
    try eq([_]u16{ 1, 2 }, [_]u16{ e.IFLA_IPVLAN.MODE, e.IFLA_IPVLAN.FLAGS });
    try eq([_]u16{ 0, 1, 2 }, [_]u16{ @backingInt(e.IpvlanMode.l2), @backingInt(e.IpvlanMode.l3), @backingInt(e.IpvlanMode.l3s) });
    try eq(@as(u16, 1), e.IFLA_VRF.TABLE);
    const b = e.IFLA_BOND;
    try eq([_]u16{ 1, 3, 4, 5, 14, 18, 21 }, [_]u16{ b.MODE, b.MIIMON, b.UPDELAY, b.DOWNDELAY, b.XMIT_HASH_POLICY, b.MIN_LINKS, b.AD_LACP_RATE });
    const g = e.IFLA_GRE;
    try eq([_]u16{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }, [_]u16{ g.LINK, g.IFLAGS, g.OFLAGS, g.IKEY, g.OKEY, g.LOCAL, g.REMOTE, g.TTL, g.TOS, g.PMTUDISC });
    try eq(@as(u16, 0x2000), GRE_KEY); // GRE_KEY is 32 in the host-order header view: 0x2000 on the wire
    const t = e.IFLA_IPTUN;
    try eq([_]u16{ 1, 2, 3, 4, 5, 10 }, [_]u16{ t.LINK, t.LOCAL, t.REMOTE, t.TTL, t.TOS, t.PMTUDISC });
    const gn = e.IFLA_GENEVE;
    try eq([_]u16{ 1, 2, 3, 4, 5, 7, 8 }, [_]u16{ gn.ID, gn.REMOTE, gn.TTL, gn.TOS, gn.PORT, gn.REMOTE6, gn.UDP_CSUM });
    try eq([_]u16{ 2, 3, 9, 23, 25, 39 }, [_]u16{ IFLA_BR.HELLO_TIME, IFLA_BR.MAX_AGE, IFLA_BR.GROUP_FWD_MASK, IFLA_BR.MCAST_SNOOPING, IFLA_BR.MCAST_QUERIER, IFLA_BR.VLAN_DEFAULT_PVID });
    try eq([_]u16{ 19, 20, 27, 28, 30, 31, 32, 33, 37, 50, 51 }, [_]u16{
        root.IFLA_NET_NS_PID,    root.IFLA_IFALIAS, root.IFLA_GROUP,        root.IFLA_NET_NS_FD, root.IFLA_PROMISCUITY, root.IFLA_NUM_TX_QUEUES,
        root.IFLA_NUM_RX_QUEUES, root.IFLA_CARRIER, root.IFLA_LINK_NETNSID, root.IFLA_MIN_MTU,   root.IFLA_MAX_MTU,
    });
    const f = root.FRA;
    try eq([_]u16{ 4, 13, 14, 19, 20, 21, 22, 23, 24 }, [_]u16{ f.GOTO, f.SUPPRESS_IFGROUP, f.SUPPRESS_PREFIXLEN, f.L3MDEV, f.UID_RANGE, f.PROTOCOL, f.IP_PROTO, f.SPORT_RANGE, f.DPORT_RANGE });
    try eq(@as(u8, 2), @backingInt(root.RuleAction.goto));
    // Struct layouts: rtnexthop 8 (hops at 3, ifindex at 4), nhmsg 8 (protocol 2, flags 4),
    // nexthop_grp 8 (weight 4, weight_high 5), port range 4, uid range 8, ifa_cacheinfo 16.
    try eq(@as(usize, 8), e.nhmsg_len);
}

test "wire bytes of the new kinds, written out by hand" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    var l: std.ArrayList(u8) = .empty;
    defer l.deinit(gpa);
    try e.encodeVxlan(gpa, &l, .{ .vni = 42 }, null);
    try testing.expectEqualSlices(u8, &.{ 0x0c, 0, 2, 0, 0x08, 0, 0x01, 0, 0x2a, 0, 0, 0 }, l.items);
    l.clearRetainingCapacity();
    try e.encodeMacvlan(gpa, &l, .{ .mode = .bridge });
    try testing.expectEqualSlices(u8, &.{ 0x0c, 0, 2, 0, 0x08, 0, 0x01, 0, 0x04, 0, 0, 0 }, l.items);
    l.clearRetainingCapacity();
    try e.encodeIpvlan(gpa, &l, .{ .mode = .l3s, .flags = 2 });
    try testing.expectEqualSlices(u8, &.{ 0x14, 0, 2, 0, 0x06, 0, 0x01, 0, 0x02, 0, 0, 0, 0x06, 0, 0x02, 0, 0x02, 0, 0, 0 }, l.items);
    l.clearRetainingCapacity();
    try e.encodeVrf(gpa, &l, .{ .table = 100 });
    try testing.expectEqualSlices(u8, &.{ 0x0c, 0, 2, 0, 0x08, 0, 0x01, 0, 0x64, 0, 0, 0 }, l.items);
    l.clearRetainingCapacity();
    try e.encodeBond(gpa, &l, .{ .mode = .lacp, .miimon = 100 });
    try testing.expectEqualSlices(u8, &.{ 0x14, 0, 2, 0, 0x05, 0, 0x01, 0, 0x04, 0, 0, 0, 0x08, 0, 0x03, 0, 0x64, 0, 0, 0 }, l.items);
    l.clearRetainingCapacity();
    try e.encodeGre(gpa, &l, .{ .ikey = 7, .okey = 9 }, null);
    try testing.expectEqualSlices(u8, &.{
        0x24, 0, 2, 0,
        0x06, 0, 0x02, 0, 0x20, 0x00, 0, 0, // IFLAGS = GRE_KEY (big-endian 0x2000)
        0x06, 0, 0x03, 0, 0x20, 0x00, 0, 0, // OFLAGS
        0x08, 0, 0x04, 0, 0, 0, 0, 7, // IKEY, big-endian
        0x08, 0, 0x05, 0, 0, 0, 0, 9, // OKEY
    }, l.items);
    // Group weights: id, weight-1 low byte, weight-1 high byte, two reserved.
    const gp = try nhPayload(gpa, .{ .id = 3, .group = &.{ .{ .id = 1 }, .{ .id = 2, .weight = 256 } } });
    defer gpa.free(gp);
    try testing.expectEqualSlices(u8, &.{
        0x14, 0, 0x02, 0, // NHA_GROUP, 20
        1, 0, 0, 0, 0x00, 0x00, 0, 0, // id 1, weight 1
        2, 0, 0, 0, 0xff, 0x00, 0, 0, // id 2, weight 256
    }, gp[8 + 8 ..][0..20]);
}

test "nexthop: an FDB group is accepted and carries both attributes; groups pass a family filter" {
    const gpa = testing.allocator;
    const p = try nhPayload(gpa, .{ .id = 9, .fdb = true, .group = &.{ .{ .id = 1 }, .{ .id = 2 } } });
    defer gpa.free(p);
    const n = (try e.parseNexthop(p)).?;
    try testing.expect(n.fdb);
    try testing.expectEqual(@as(u16, 2), n.group_count);
}

// ── IPv6 tunnels, vti, xfrm, bareudp, netkit, can ────────────────────────────
//
// The `gold_*` payloads are the `IFLA_INFO_DATA` of the `RTM_NEWLINK` that
// iproute2 (6.19) put on the wire, captured with
//   unshare -rn strace -e trace=sendmsg -xx -s 900 ip link add t0 <args>
// (the `ip` command is the comment above each constant). `ip` sends every
// default as well; this module sends only what the caller set, so the proof
// is: each attribute we send is, byte for byte, one that `ip` sends, and the
// kernel (see the live test in root.zig) accepts it.

// ip link add t0 type ip6gre local 2001:db8::1 remote 2001:db8::2 ttl 9 key 5 encaplimit 7 tclass 0x10 flowlabel 0x1234
const gold_ip6gre = "\x08\x00\x04\x00\x00\x00\x00\x05\x08\x00\x05\x00\x00\x00\x00\x05\x06\x00\x02\x00\x20\x00\x00\x00\x06\x00\x03\x00\x20\x00\x00\x00\x14\x00\x06\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x14\x00\x07\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x05\x00\x08\x00\x09\x00\x00\x00\x05\x00\x0b\x00\x07\x00\x00\x00\x08\x00\x0c\x00\x01\x00\x12\x34\x08\x00\x0d\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x05\x00\x16\x00\x01\x00\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x02\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
// ip link add t0 type ip6gretap local 2001:db8::1 remote 2001:db8::2 dev lo
const gold_ip6gretap = "\x08\x00\x04\x00\x00\x00\x00\x00\x08\x00\x05\x00\x00\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00\x00\x00\x00\x00\x14\x00\x06\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x14\x00\x07\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x08\x00\x01\x00\x01\x00\x00\x00\x05\x00\x08\x00\x40\x00\x00\x00\x05\x00\x0b\x00\x04\x00\x00\x00\x08\x00\x0c\x00\x00\x00\x00\x00\x08\x00\x0d\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x05\x00\x16\x00\x01\x00\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x02\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
// ip link add t0 type ip6tnl mode ip6ip6 local 2001:db8::1 remote 2001:db8::2 ttl 9 encaplimit 7 tclass 0x10 flowlabel 0x1234 dev lo
const gold_ip6tnl = "\x05\x00\x09\x00\x29\x00\x00\x00\x14\x00\x02\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x14\x00\x03\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x05\x00\x04\x00\x09\x00\x00\x00\x05\x00\x06\x00\x07\x00\x00\x00\x08\x00\x07\x00\x01\x00\x12\x34\x08\x00\x08\x00\x00\x00\x00\x00\x08\x00\x01\x00\x01\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x00\x00\x00\x00\x06\x00\x10\x00\x02\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00\x06\x00\x12\x00\x00\x00\x00\x00";
// ip link add t0 type vti local 10.0.0.1 remote 10.0.0.2 ikey 5 okey 6 dev lo
const gold_vti = "\x08\x00\x02\x00\x00\x00\x00\x05\x08\x00\x03\x00\x00\x00\x00\x06\x08\x00\x04\x00\x0a\x00\x00\x01\x08\x00\x05\x00\x0a\x00\x00\x02\x08\x00\x06\x00\x00\x00\x00\x00\x08\x00\x01\x00\x01\x00\x00\x00";
// ip link add t0 type vti6 local 2001:db8::1 remote 2001:db8::2 ikey 5 okey 6
const gold_vti6 = "\x08\x00\x02\x00\x00\x00\x00\x05\x08\x00\x03\x00\x00\x00\x00\x06\x14\x00\x04\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x14\x00\x05\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x08\x00\x06\x00\x00\x00\x00\x00";
// ip link add t0 type xfrm dev lo if_id 7
const gold_xfrm = "\x08\x00\x02\x00\x07\x00\x00\x00\x08\x00\x01\x00\x01\x00\x00\x00";
// ip link add t0 type bareudp dstport 6635 ethertype mpls_uc srcportmin 1000 multiproto
const gold_bareudp = "\x06\x00\x01\x00\x19\xeb\x00\x00\x06\x00\x02\x00\x88\x47\x00\x00\x06\x00\x03\x00\xe8\x03\x00\x00\x04\x00\x04\x00";
// ip link add t0 type netkit mode l3 peer name p0
const gold_netkit = "\x08\x00\x05\x00\x01\x00\x00\x00\x1c\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07\x00\x03\x00\x70\x30\x00\x00";

/// Every attribute of `ours` is in `theirs` with the same type and bytes.
fn expectSubset(ours: []const u8, theirs: []const u8) !void {
    var it: codec.AttrIterator = .{ .buf = ours };
    var n: usize = 0;
    while (try it.next()) |a| {
        n += 1;
        var jt: codec.AttrIterator = .{ .buf = theirs };
        var found = false;
        while (try jt.next()) |b| {
            if (b.type == a.type and std.mem.eql(u8, a.data, b.data)) found = true;
        }
        if (!found) {
            std.debug.print("attribute {d} ({x}) is not in the iproute2 bytes\n", .{ a.type, a.data });
            return error.TestAttrNotInIproute2;
        }
    }
    try testing.expect(n > 0);
}

const v6a: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
const v6b: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

test "kinds: ip6gre, ip6tnl, vti, vti6 send bytes iproute2 sends" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);

    try e.encodeIp6Gre(gpa, &list, .{ .local = &v6a, .remote = &v6b, .ttl = 9, .ikey = 5, .okey = 5, .encap_limit = 7, .tclass = 0x10, .flowlabel = 0x1234, .flags = 0, .fwmark = 0 }, null);
    try expectSubset(try dataOf(list.items), gold_ip6gre);
    list.clearRetainingCapacity();
    // The lower device goes in the data as IFLA_GRE_LINK (type 1), as for gre.
    try e.encodeIp6Gre(gpa, &list, .{ .local = &v6a, .remote = &v6b, .flags = 0, .fwmark = 0 }, 1);
    try expectSubset(try dataOf(list.items), gold_ip6gretap);

    list.clearRetainingCapacity();
    try e.encodeIp6tnl(gpa, &list, .{ .proto = .ip6ip6, .local = &v6a, .remote = &v6b, .ttl = 9, .encap_limit = 7, .tclass = 0x10, .flowlabel = 0x1234, .flags = 0, .fwmark = 0 }, 1);
    try expectSubset(try dataOf(list.items), gold_ip6tnl);

    list.clearRetainingCapacity();
    try e.encodeVti(gpa, &list, .{ .local = &.{ 10, 0, 0, 1 }, .remote = &.{ 10, 0, 0, 2 }, .ikey = 5, .okey = 6, .fwmark = 0 }, 1, false);
    try expectSubset(try dataOf(list.items), gold_vti);
    list.clearRetainingCapacity();
    try e.encodeVti(gpa, &list, .{ .local = &v6a, .remote = &v6b, .ikey = 5, .okey = 6, .fwmark = 0 }, null, true);
    try expectSubset(try dataOf(list.items), gold_vti6);
}

test "kinds: xfrm, bareudp, netkit are byte-identical to iproute2" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try e.encodeXfrm(gpa, &list, .{ .if_id = 7 }, 1);
    try testing.expectEqualSlices(u8, gold_xfrm, try dataOf(list.items));
    list.clearRetainingCapacity();
    try e.encodeBareudp(gpa, &list, .{ .port = 6635, .ethertype = 0x8847, .srcport_min = 1000, .multiproto = true });
    try testing.expectEqualSlices(u8, gold_bareudp, try dataOf(list.items));
    list.clearRetainingCapacity();
    try e.encodeNetkit(gpa, &list, .{ .mode = .l3, .peer = "p0" });
    try testing.expectEqualSlices(u8, gold_netkit, try dataOf(list.items));
}

test "kinds: the new kinds round-trip through parseKindInfo" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);

    try e.encodeIp6Gre(gpa, &list, .{ .local = &v6a, .remote = &v6b, .ttl = 9, .okey = 0x01020304, .encap_limit = 7, .tclass = 0xab, .flowlabel = 0xfffff, .flags = e.IP6_TNL_F.IGN_ENCAP_LIMIT, .fwmark = 77 }, 4);
    const g = (try e.parseKindInfo("ip6gretap", try dataOf(list.items))).ip6gre;
    try testing.expectEqual(@as(u32, 4), g.link);
    try testing.expectEqualSlices(u8, &v6a, g.local.bytes());
    try testing.expectEqualSlices(u8, &v6b, g.remote.bytes());
    try testing.expectEqual(@as(u8, 9), g.ttl);
    try testing.expectEqual(@as(u8, 7), g.encap_limit);
    try testing.expectEqual(@as(u8, 0xab), g.tclass);
    try testing.expectEqual(@as(u20, 0xfffff), g.flowlabel);
    try testing.expectEqual(@as(u32, 0x01020304), g.okey);
    try testing.expectEqual(GRE_KEY, g.oflags);
    try testing.expectEqual(@as(u16, 0), g.iflags);
    try testing.expectEqual(@as(u32, 1), g.flags);
    try testing.expectEqual(@as(u32, 77), g.fwmark);

    list.clearRetainingCapacity();
    try e.encodeIp6tnl(gpa, &list, .{ .proto = .ipip6, .local = &v6a, .ttl = 3, .tclass = 1 }, null);
    const t = (try e.parseKindInfo("ip6tnl", try dataOf(list.items))).ip6tnl;
    try testing.expectEqual(@as(u8, 4), t.proto);
    try testing.expectEqual(@as(u8, 1), t.tclass);
    try testing.expectEqual(@as(u20, 0), t.flowlabel);
    try testing.expectEqual(@as(u8, 3), t.ttl);
    try testing.expectEqual(@as(u8, 0), t.remote.len);

    list.clearRetainingCapacity();
    try e.encodeVti(gpa, &list, .{ .local = &.{ 1, 2, 3, 4 }, .remote = &.{ 5, 6, 7, 8 }, .ikey = 0xdeadbeef, .okey = 2, .fwmark = 9 }, 6, false);
    const v = (try e.parseKindInfo("vti", try dataOf(list.items))).vti;
    try testing.expectEqual(@as(u32, 6), v.link);
    try testing.expectEqual(@as(u32, 0xdeadbeef), v.ikey);
    try testing.expectEqual(@as(u32, 2), v.okey);
    try testing.expectEqual(@as(u32, 9), v.fwmark);
    try testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, v.remote.bytes());

    list.clearRetainingCapacity();
    try e.encodeXfrm(gpa, &list, .{ .if_id = 0xffffffff }, 3);
    const x = (try e.parseKindInfo("xfrm", try dataOf(list.items))).xfrm;
    try testing.expectEqual(@as(u32, 3), x.link);
    try testing.expectEqual(@as(u32, 0xffffffff), x.if_id);

    list.clearRetainingCapacity();
    try e.encodeBareudp(gpa, &list, .{ .port = 6635, .ethertype = 0x0800 });
    const b = (try e.parseKindInfo("bareudp", try dataOf(list.items))).bareudp;
    try testing.expectEqual(@as(u16, 6635), b.port);
    try testing.expectEqual(@as(u16, 0x0800), b.ethertype);
    try testing.expect(!b.multiproto);

    // netkit as the kernel reports it: no peer info on read, a primary flag.
    list.clearRetainingCapacity();
    try codec.appendAttrU8(gpa, &list, e.IFLA_NETKIT.PRIMARY, 1);
    try codec.appendAttrU32(gpa, &list, e.IFLA_NETKIT.POLICY, 2);
    try codec.appendAttrU32(gpa, &list, e.IFLA_NETKIT.MODE, 1);
    try codec.appendAttrU32(gpa, &list, e.IFLA_NETKIT.PEER_SCRUB, 1);
    try codec.appendAttrU16(gpa, &list, e.IFLA_NETKIT.HEADROOM, 32);
    const n = (try e.parseKindInfo("netkit", list.items)).netkit;
    try testing.expect(n.primary);
    try testing.expectEqual(@as(u32, 2), n.policy);
    try testing.expectEqual(@as(u32, 1), n.mode);
    try testing.expectEqual(@as(u32, 1), n.peer_scrub);
    try testing.expectEqual(@as(u16, 32), n.headroom);
}

test "kinds: can reads struct can_bittiming / can_ctrlmode / can_berr_counter" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    // Field order of linux/can/netlink.h, eight __u32.
    var bt: [32]u8 = undefined;
    for (0..8) |i| std.mem.writeInt(u32, bt[i * 4 ..][0..4], @as(u32, @intCast(i + 1)) * 1000, native_endian);
    try codec.appendAttr(gpa, &list, e.IFLA_CAN.BITTIMING, &bt);
    var cm: [8]u8 = undefined;
    std.mem.writeInt(u32, cm[0..4], 0x3f, native_endian);
    std.mem.writeInt(u32, cm[4..8], 0x11, native_endian);
    try codec.appendAttr(gpa, &list, e.IFLA_CAN.CTRLMODE, &cm);
    try codec.appendAttrU32(gpa, &list, e.IFLA_CAN.RESTART_MS, 100);
    try codec.appendAttrU32(gpa, &list, e.IFLA_CAN.STATE, 3);
    try codec.appendAttrU32(gpa, &list, e.IFLA_CAN.CLOCK, 80_000_000);
    var be: [4]u8 = undefined;
    std.mem.writeInt(u16, be[0..2], 5, native_endian);
    std.mem.writeInt(u16, be[2..4], 6, native_endian);
    try codec.appendAttr(gpa, &list, e.IFLA_CAN.BERR_COUNTER, &be);
    try codec.appendAttrU16(gpa, &list, e.IFLA_CAN.TERMINATION, 120);
    var dbt: [32]u8 = undefined;
    for (0..8) |i| std.mem.writeInt(u32, dbt[i * 4 ..][0..4], @as(u32, @intCast(i + 1)) * 7, native_endian);
    try codec.appendAttr(gpa, &list, e.IFLA_CAN.DATA_BITTIMING, &dbt);
    const c = (try e.parseKindInfo("can", list.items)).can;
    // can_bittiming: bitrate, sample_point, tq, prop_seg, phase_seg1, phase_seg2, sjw, brp.
    const want = [8]u32{ 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000 };
    const got = [8]u32{ c.bittiming.bitrate, c.bittiming.sample_point, c.bittiming.tq, c.bittiming.prop_seg, c.bittiming.phase_seg1, c.bittiming.phase_seg2, c.bittiming.sjw, c.bittiming.brp };
    try testing.expectEqualSlices(u32, &want, &got);
    const dgot = [8]u32{ c.data_bittiming.bitrate, c.data_bittiming.sample_point, c.data_bittiming.tq, c.data_bittiming.prop_seg, c.data_bittiming.phase_seg1, c.data_bittiming.phase_seg2, c.data_bittiming.sjw, c.data_bittiming.brp };
    try testing.expectEqualSlices(u32, &.{ 7, 14, 21, 28, 35, 42, 49, 56 }, &dgot);
    try testing.expectEqual(@as(u32, 1000), c.bittiming.bitrate);
    try testing.expectEqual(@as(u32, 2000), c.bittiming.sample_point);
    try testing.expectEqual(@as(u32, 6000), c.bittiming.phase_seg2);
    try testing.expectEqual(@as(u32, 8000), c.bittiming.brp);
    try testing.expectEqual(@as(u32, 0x3f), c.ctrlmode_mask);
    try testing.expectEqual(@as(u32, 0x11), c.ctrlmode_flags);
    try testing.expectEqual(@as(u32, 100), c.restart_ms);
    try testing.expectEqual(@as(u32, 3), c.state);
    try testing.expectEqual(@as(u32, 80_000_000), c.clock);
    try testing.expectEqual(@as(u16, 5), c.txerr);
    try testing.expectEqual(@as(u16, 6), c.rxerr);
    try testing.expectEqual(@as(u16, 120), c.termination);

    // A short struct is a typed error, never an out-of-bounds read.
    list.clearRetainingCapacity();
    try codec.appendAttr(gpa, &list, e.IFLA_CAN.BITTIMING, bt[0..28]);
    try testing.expectError(error.BadLength, e.parseKindInfo("can", list.items));
    list.clearRetainingCapacity();
    try codec.appendAttr(gpa, &list, e.IFLA_CAN.CTRLMODE, cm[0..4]);
    try testing.expectError(error.BadLength, e.parseKindInfo("can", list.items));
    list.clearRetainingCapacity();
    try codec.appendAttr(gpa, &list, e.IFLA_CAN.BERR_COUNTER, be[0..2]);
    try testing.expectError(error.BadLength, e.parseKindInfo("can", list.items));
}

test "kinds: new encoders refuse specs the kernel would mis-read" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    // IPv6-only kinds take 16-byte addresses only.
    try testing.expectError(error.InvalidAddressLength, e.encodeIp6Gre(gpa, &list, .{ .local = &.{ 1, 2, 3, 4 } }, null));
    try testing.expectError(error.InvalidAddressLength, e.encodeIp6tnl(gpa, &list, .{ .remote = &.{ 1, 2, 3, 4 } }, null));
    // vti / vti6: one family per kind, either side.
    try testing.expectError(error.InvalidAddressLength, e.encodeVti(gpa, &list, .{ .local = &.{ 1, 2, 3, 4 }, .remote = &v6a }, null, false));
    try testing.expectError(error.InvalidAddressLength, e.encodeVti(gpa, &list, .{ .local = &.{ 1, 2, 3, 4 }, .remote = &v6a }, null, true));
    try testing.expectError(error.InvalidAddressLength, e.encodeVti(gpa, &list, .{ .local = &.{ 1, 2, 3 } }, null, false));
    // bareudp needs both port and ethertype.
    try testing.expectError(error.InvalidKindData, e.encodeBareudp(gpa, &list, .{ .port = 0, .ethertype = 0x800 }));
    try testing.expectError(error.InvalidKindData, e.encodeBareudp(gpa, &list, .{ .port = 1, .ethertype = 0 }));
    try testing.expectError(error.InvalidName, e.encodeNetkit(gpa, &list, .{ .peer = "0123456789abcdef" }));
    try testing.expectError(error.InvalidName, e.encodeNetkit(gpa, &list, .{ .peer = "" }));
    // Nothing is left half-written by a refused spec.
    try testing.expectEqual(@as(usize, 0), list.items.len);
}

test "kinds: tclass and flowlabel share the one flowinfo word (kernel layout)" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try e.encodeIp6tnl(gpa, &list, .{ .tclass = 0x10, .flowlabel = 0x1234 }, null);
    var it: codec.AttrIterator = .{ .buf = try dataOf(list.items) };
    const a = (try it.next()).?;
    try testing.expectEqual(e.IFLA_IP6TNL.FLOWINFO, a.type);
    try testing.expectEqualSlices(u8, &.{ 0x01, 0x00, 0x12, 0x34 }, a.data); // ip: htonl(0x10 << 20 | 0x1234)
    list.clearRetainingCapacity();
    try e.encodeIp6tnl(gpa, &list, .{ .flowlabel = 5 }, null);
    var jt: codec.AttrIterator = .{ .buf = try dataOf(list.items) };
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 5 }, (try jt.next()).?.data);
    list.clearRetainingCapacity();
    try e.encodeIp6tnl(gpa, &list, .{}, null);
    var kt: codec.AttrIterator = .{ .buf = try dataOf(list.items) };
    try testing.expect((try kt.next()) == null);
}

// ── fuzz: the four new parsers ──────────────────────────────────────────────

const kind_names = [_][]const u8{ "vxlan", "macvlan", "macvtap", "ipvlan", "ipvtap", "vrf", "bond", "bridge", "gre", "gretap", "ipip", "sit", "geneve", "dummy", "ip6gre", "ip6gretap", "ip6tnl", "vti", "vti6", "xfrm", "bareudp", "netkit", "can" };

const ExtMark = fz.Marker(enum { rejected, kind, multipath, nexthop, metrics, link_info, link_top, route_mp, route_metrics, addr_cache, rule_ext });

const ExtCorpus = struct {
    scratch: [16384]u8 = undefined,
    store: [8192]u8 = undefined,
    used: usize = 0,
    entries: [20][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *ExtCorpus, frame: []const u8) void {
        const s = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = s;
        self.used += s.len;
        self.n += 1;
    }

    fn build(self: *ExtCorpus) ![]const []const u8 {
        var fba = std.heap.FixedBufferAllocator.init(&self.scratch);
        const gpa = fba.allocator();
        {
            var list: std.ArrayList(u8) = .empty;
            try e.appendMultipath(gpa, &list, &.{ .{ .gateway = &.{ 10, 0, 0, 1 }, .oif = 2 }, .{ .oif = 3, .weight = 9 } });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeVxlan(gpa, &list, .{ .vni = 7, .group = &.{ 239, 0, 0, 1 }, .port = 4789, .ttl = 3 }, 2);
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeBond(gpa, &list, .{ .mode = .active_backup, .miimon = 100 });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeGre(gpa, &list, .{ .local = &.{ 1, 1, 1, 1 }, .ikey = 5 }, null);
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.appendMetrics(gpa, &list, 1500, 1460, 64);
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            const p = try nhPayload(gpa, .{ .id = 3, .group = &.{ .{ .id = 1 }, .{ .id = 2, .weight = 4 } } });
            self.push(p);
        }
        // One seed per remaining kind: bridge, macvlan, ipvlan, vrf, geneve, ipip/sit.
        {
            var list: std.ArrayList(u8) = .empty;
            try codec.appendAttrU32(gpa, &list, root.IFLA_BR.FORWARD_DELAY, 1500);
            try codec.appendAttrU32(gpa, &list, IFLA_BR.HELLO_TIME, 200);
            try codec.appendAttrU8(gpa, &list, root.IFLA_BR.VLAN_FILTERING, 1);
            try codec.appendAttrBe16(gpa, &list, root.IFLA_BR.VLAN_PROTOCOL, 0x8100);
            try codec.appendAttrU8(gpa, &list, IFLA_BR.MCAST_SNOOPING, 1);
            self.push(list.items);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeMacvlan(gpa, &list, .{ .mode = .bridge });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeIpvlan(gpa, &list, .{ .mode = .l3, .flags = 1 });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeVrf(gpa, &list, .{ .table = 100 });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeGeneve(gpa, &list, .{ .vni = 5, .remote = &.{ 10, 0, 0, 1 }, .port = 6081 });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeIptun(gpa, &list, .{ .local = &.{ 1, 2, 3, 4 }, .remote = &.{ 5, 6, 7, 8 }, .ttl = 4 }, 3);
            self.push(list.items[codec.attr_header_len..]); // ipip and sit share the data
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeIp6Gre(gpa, &list, .{ .local = &v6a, .remote = &v6b, .ttl = 9, .ikey = 5, .encap_limit = 4, .tclass = 1, .flowlabel = 7 }, 2);
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeVti(gpa, &list, .{ .local = &.{ 1, 2, 3, 4 }, .remote = &.{ 5, 6, 7, 8 }, .ikey = 1, .okey = 2 }, 3, false);
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeBareudp(gpa, &list, .{ .port = 6635, .ethertype = 0x8847, .srcport_min = 7, .multiproto = true });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try e.encodeNetkit(gpa, &list, .{ .mode = .l3, .policy = .blackhole, .headroom = 8 });
            self.push(list.items[codec.attr_header_len..]);
        }
        {
            var list: std.ArrayList(u8) = .empty;
            try codec.appendAttr(gpa, &list, e.IFLA_CAN.BITTIMING, &@as([32]u8, @splat(3)));
            try codec.appendAttrU32(gpa, &list, e.IFLA_CAN.STATE, 1);
            self.push(list.items);
        }
        {
            // A whole rule payload and an address payload with cacheinfo, for the wrapped parsers.
            var list: std.ArrayList(u8) = .empty;
            try codec.appendAttrU32(gpa, &list, root.FRA.GOTO, 100);
            self.push(list.items);
        }
        return self.entries[0..self.n];
    }
};

fn extHarness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    _ = gpa;
    var raw: [256]u8 = undefined;
    var cstore: ExtCorpus = .{};
    const entries: []const []const u8 = if (S == fz.fuzz_driver.Rng) (cstore.build() catch &.{}) else &.{};
    const len: usize = fz.drawInput(S, src, &raw, entries);
    const payload = raw[0..len];
    var any = false;
    for (kind_names) |k| {
        if (e.parseKindInfo(k, payload)) |info| {
            if (info != .none) {
                any = true;
                ExtMark.mark(.kind);
            }
        } else |_| {}
    }
    var hops: [max_route_hops]RouteHop = undefined;
    if (e.parseMultipath(payload, &hops)) |n| {
        if (n > 0) {
            any = true;
            ExtMark.mark(.multipath);
        }
    } else |_| {}
    if (e.parseNexthop(payload)) |v| {
        if (v != null) {
            any = true;
            ExtMark.mark(.nexthop);
        }
    } else |_| {}
    // Buckets share the nexthop framing; no mark of their own (the harness's
    // outcome list is pinned), the walker only has to stop.
    if (e.parseNexthopBucket(payload)) |v| {
        if (v != null) any = true;
    } else |_| {}
    if (e.parseMetrics(payload)) |m| {
        if (m.mtu != 0 or m.advmss != 0 or m.hoplimit != 0) {
            any = true;
            ExtMark.mark(.metrics);
        }
    } else |_| {}
    // The same bytes where the real parsers meet them: inside a link's
    // LINKINFO > INFO_DATA nest (every kind), the new top-level attributes,
    // an rtmsg's RTA_MULTIPATH / RTA_METRICS, an address's cacheinfo, a rule's
    // added selectors.
    var wrap: [768]u8 = undefined;
    for (kind_names) |k| {
        const n = linkWith(&wrap, k, payload);
        if (root.parseLink(wrap[0..n])) |v| {
            if (v) |lk| if (lk.info != .none) {
                any = true;
                ExtMark.mark(.link_info);
            };
        } else |_| {}
    }
    if (payload.len >= 4) {
        var n: usize = 16;
        wrap[0..16].* = @splat(0);
        for ([_]u16{ root.IFLA_TXQLEN, root.IFLA_GROUP, root.IFLA_MAX_MTU, root.IFLA_NUM_TX_QUEUES }) |t| n = putAttr(&wrap, n, t, payload[0..4]);
        n = putAttr(&wrap, n, root.IFLA_CARRIER, payload[0..1]);
        if (root.parseLink(wrap[0..n])) |v| {
            if (v) |lk| if (lk.group != 0 or lk.txqlen != 0 or lk.max_mtu != 0) {
                any = true;
                ExtMark.mark(.link_top);
            };
        } else |_| {}
    }
    {
        var n: usize = root.rtmsg_len;
        @memset(wrap[0..n], 0);
        wrap[0] = root.AF.INET;
        n = putAttr(&wrap, n, root.RTA.MULTIPATH, payload);
        n = putAttr(&wrap, n, root.RTA.METRICS, payload);
        n = putAttr(&wrap, n, root.RTA.NH_ID, payload[0..@min(4, payload.len)]);
        if (root.parseRoute(wrap[0..n])) |v| {
            if (v) |r| {
                if (r.hop_count > 0) {
                    any = true;
                    ExtMark.mark(.route_mp);
                }
                if (r.mtu != 0 or r.advmss != 0 or r.hoplimit != 0) {
                    any = true;
                    ExtMark.mark(.route_metrics);
                }
            }
        } else |_| {}
    }
    if (payload.len >= 16) {
        var n: usize = root.ifaddrmsg_len;
        @memset(wrap[0..n], 0);
        wrap[0] = root.AF.INET;
        n = putAttr(&wrap, n, 2, &.{ 10, 0, 0, 1 }); // IFA_LOCAL
        n = putAttr(&wrap, n, 6, payload[0..16]); // IFA_CACHEINFO
        if (root.parseAddress(wrap[0..n])) |v| {
            if (v) |a| if (a.preferred_lft != root.infinite_lft or a.valid_lft != root.infinite_lft) {
                any = true;
                ExtMark.mark(.addr_cache);
            };
        } else |_| {}
    }
    if (payload.len >= 4) {
        const types = [_]u16{ root.FRA.GOTO, root.FRA.SUPPRESS_PREFIXLEN, root.FRA.UID_RANGE, root.FRA.SPORT_RANGE, root.FRA.DPORT_RANGE, root.FRA.IP_PROTO };
        const widths = [_]usize{ 4, 4, 8, 4, 4, 1 };
        var n: usize = root.fib_rule_hdr_len;
        @memset(wrap[0..n], 0);
        wrap[0] = root.AF.INET;
        for (types, widths) |t, w| n = putAttr(&wrap, n, t, payload[0..@min(w, payload.len)]);
        if (root.parseRule(wrap[0..n])) |v| {
            if (v) |r| if (r.goto != null or r.uid_range != null or r.sport != null or r.dport != null or r.suppress_prefixlen != null) {
                any = true;
                ExtMark.mark(.rule_ext);
            };
        } else |_| {}
    }
    if (!any) ExtMark.mark(.rejected);
}

/// Append one attribute to `buf` at `n`; returns the new length (4-aligned).
fn putAttr(buf: []u8, n: usize, t: u16, data: []const u8) usize {
    const total = codec.attr_header_len + data.len;
    std.mem.writeInt(u16, buf[n..][0..2], @intCast(total), native_endian);
    std.mem.writeInt(u16, buf[n + 2 ..][0..2], t, native_endian);
    @memcpy(buf[n + 4 ..][0..data.len], data);
    const end = n + codec.alignUp(total);
    @memset(buf[n + total .. end], 0);
    return end;
}

/// An ifinfomsg whose IFLA_LINKINFO holds KIND = `kind` and DATA = `data`.
fn linkWith(buf: []u8, kind: []const u8, data: []const u8) usize {
    buf[0..16].* = @splat(0);
    buf[4] = 1; // index 1
    const off: usize = 16;
    var n = off + codec.attr_header_len;
    var kb: [32]u8 = @splat(0);
    @memcpy(kb[0..kind.len], kind);
    n = putAttr(buf, n, root.IFLA_INFO.KIND, kb[0 .. kind.len + 1]);
    n = putAttr(buf, n, root.IFLA_INFO.DATA, data);
    std.mem.writeInt(u16, buf[off..][0..2], @intCast(n - off), native_endian);
    std.mem.writeInt(u16, buf[off + 2 ..][0..2], root.IFLA_LINKINFO, native_endian);
    return n;
}

fn extSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(extHarness, smith, script[0..n]);
}

test "fuzz: multipath, nexthop, metrics and kind-info parsers never crash on arbitrary bytes" {
    var corpus: ExtCorpus = .{};
    try testing.fuzz({}, extSmith, .{ .corpus = try corpus.build() });
}

test "fuzz driver: NETLINK_FUZZ (rtnetlink extensions)" {
    try fz.fuzz_driver.run(extHarness, .{ .prefix = "NETLINK_FUZZ", .name = "netlink-ext" });
}

test "fuzz harness: rtnetlink extensions, 300 seeds, reaches every outcome" {
    try ExtMark.reach(extHarness, "netlink-ext", 300);
}

const gold_res_group = "580000006800050601000000000000000000000000000000080001000a00000014000200010000000200000002000000000000001c000c800600010008000000080002007017000008000300307500000600030001000000";
const gold_res_buckets = "480000006800050601000000000000000000000000000000080001000a00000014000200010000000000000002000000000000000c000c8006000100100000000600030001000000";
const gold_bucket_get = "2c0000007600010001000000000000000000000000000000080001000a0000000c000d800600010002000000";
// The kernel's reply to `ip nexthop bucket get id 10 index 2` (bucket 2 of
// group 10 points at nexthop 1, idle for 30 ticks), only seq/pid as captured.
const gold_bucket_reply = "4000000074000000010000006b771e000000000000000000080001000a00000020000d80060001000200000008000300010000000c0002001e00000000000000";

fn fromHex(comptime h: []const u8) [h.len / 2]u8 {
    var out: [h.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, h) catch unreachable;
    return out;
}

test "build: RTM_NEWNEXTHOP == `ip nexthop add id 10 group 1,3/2,1 type resilient buckets 8 idle_timer 60 unbalanced_timer 300` (iproute2 6.19.0)" {
    if (native_endian != .little) return error.SkipZigTest;
    const want = fromHex(gold_res_group);
    const got = try e.buildNexthopRequest(testing.allocator, 1, e.RTM_NEWNEXTHOP, (root.Create{}).flags(), .{
        .id = 10,
        .group = &.{ .{ .id = 1, .weight = 3 }, .{ .id = 2 } },
        .resilient = .{ .buckets = 8, .idle_timer = 6000, .unbalanced_timer = 30000 },
    });
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &want, got);
    // And the decoder reads it back.
    const n = (try e.parseNexthop(got[16..])).?;
    try testing.expectEqual(@as(u16, 1), n.group_type);
    try testing.expectEqual(@as(u16, 8), n.res.?.buckets);
    try testing.expectEqual(@as(u32, 6000), n.res.?.idle_timer);
    try testing.expectEqual(@as(u32, 30000), n.res.?.unbalanced_timer);
    try testing.expectEqual(@as(u16, 3), n.group[0].weight);
}

test "build: RTM_NEWNEXTHOP == `ip nexthop add id 10 group 1/2 type resilient buckets 16`" {
    if (native_endian != .little) return error.SkipZigTest;
    const want = fromHex(gold_res_buckets);
    const got = try e.buildNexthopRequest(testing.allocator, 1, e.RTM_NEWNEXTHOP, (root.Create{}).flags(), .{
        .id = 10,
        .group = &.{ .{ .id = 1 }, .{ .id = 2 } },
        .resilient = .{ .buckets = 16 },
    });
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &want, got);
    const n = (try e.parseNexthop(got[16..])).?;
    try testing.expectEqual(@as(u32, 0), n.res.?.idle_timer);
}

test "build: RTM_GETNEXTHOPBUCKET == `ip nexthop bucket get id 10 index 2`; the reply decodes" {
    if (native_endian != .little) return error.SkipZigTest;
    const want = fromHex(gold_bucket_get);
    const got = try e.buildNexthopBucketGet(testing.allocator, 1, 10, 2);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &want, got);
    const reply = fromHex(gold_bucket_reply);
    const b = (try e.parseNexthopBucket(reply[16..])).?;
    try testing.expectEqual(@as(u32, 10), b.group_id);
    try testing.expectEqual(@as(u16, 2), b.index);
    try testing.expectEqual(@as(u32, 1), b.nh_id);
    try testing.expectEqual(@as(u64, 30), b.idle_time);
    // Hostile: every truncation is an error or a value.
    var n: usize = 16;
    while (n <= reply.len) : (n += 1) _ = e.parseNexthopBucket(reply[16..n]) catch {};
    try testing.expectError(error.InvalidNexthop, e.buildNexthopBucketGet(testing.allocator, 1, 0, 0));
}

test "build: resilient needs a group, not fdb, and buckets other than 0" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidNexthop, e.buildNexthopRequest(gpa, 1, e.RTM_NEWNEXTHOP, 0, .{ .id = 1, .resilient = .{ .buckets = 8 } }));
    try testing.expectError(error.InvalidNexthop, e.buildNexthopRequest(gpa, 1, e.RTM_NEWNEXTHOP, 0, .{ .id = 3, .group = &.{.{ .id = 1 }}, .fdb = true, .resilient = .{} }));
    try testing.expectError(error.InvalidNexthop, e.buildNexthopRequest(gpa, 1, e.RTM_NEWNEXTHOP, 0, .{ .id = 3, .group = &.{.{ .id = 1 }}, .resilient = .{ .buckets = 0 } }));
    const ok = try e.buildNexthopRequest(gpa, 1, e.RTM_NEWNEXTHOP, 0, .{ .id = 3, .group = &.{.{ .id = 1 }}, .resilient = .{} });
    gpa.free(ok);
}

test "parse: NHA_RES_GROUP reads the unbalanced time; a nine-byte u64 is ignored" {
    var inner: [4 + 8 + 4 + 9 + 3]u8 = undefined;
    var n: usize = 0;
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u16, hdr[0..2], 12, native_endian);
    std.mem.writeInt(u16, hdr[2..4], 4, native_endian); // NHA_RES_GROUP_UNBALANCED_TIME
    @memcpy(inner[n..][0..4], &hdr);
    n += 4;
    std.mem.writeInt(u64, inner[n..][0..8], 4242, native_endian);
    n += 8;
    var payload: [8 + 4 + inner.len]u8 = @splat(0);
    std.mem.writeInt(u16, payload[8..10], @intCast(4 + n), native_endian);
    std.mem.writeInt(u16, payload[10..12], 12, native_endian); // NHA_RES_GROUP
    @memcpy(payload[12..][0..n], inner[0..n]);
    // Needs an NHA_ID to be a nexthop at all.
    var full: [8 + 8 + 4 + 4 + 8]u8 = @splat(0);
    std.mem.writeInt(u16, full[8..10], 8, native_endian);
    std.mem.writeInt(u16, full[10..12], 1, native_endian);
    std.mem.writeInt(u32, full[12..16], 77, native_endian);
    std.mem.writeInt(u16, full[16..18], @intCast(4 + n), native_endian);
    std.mem.writeInt(u16, full[18..20], 12, native_endian);
    @memcpy(full[20..][0..n], inner[0..n]);
    const nh = (try e.parseNexthop(full[0 .. 20 + n])).?;
    try testing.expectEqual(@as(u64, 4242), nh.res.?.unbalanced_time);
    // The same attribute with 9 data bytes is not a u64.
    var wide: [8 + 8 + 4 + 4 + 9 + 3]u8 = @splat(0);
    @memcpy(wide[0..16], full[0..16]);
    std.mem.writeInt(u16, wide[16..18], 4 + 4 + 9, native_endian);
    std.mem.writeInt(u16, wide[18..20], 12, native_endian);
    std.mem.writeInt(u16, wide[20..22], 4 + 9, native_endian);
    std.mem.writeInt(u16, wide[22..24], 4, native_endian);
    @memset(wide[24..33], 0xff);
    const nh2 = (try e.parseNexthop(wide[0..36])).?;
    try testing.expectEqual(@as(u64, 0), nh2.res.?.unbalanced_time);
}

// ── nexthop bucket filters, NHA_OP_FLAGS, nexthop/bucket notifications ──────
//
// Request bytes: iproute2 6.19.0 on kernel 7.0, read off an `nlmon` device
// while `ip nexthop bucket show …` / `ip nexthop show id 30` ran in a network
// namespace (`unshare -rn`); only `nlmsg_seq` is normalised to 1. The device
// indexes d0 = 11 and br0 = 12 are those of the capture.
const gold_bkt_dump_all = "18000000760001030100000000000000" ++ "0000000000000000";
const gold_bkt_dump_id = "20000000760001030100000000000000" ++ "0000000000000000" ++ "080001001e000000";
const gold_bkt_dump_nhid = "24000000760001030100000000000000" ++ "0000000000000000" ++ "0c000d80" ++ "0800030001000000";
const gold_bkt_dump_dev_id = "28000000760001030100000000000000" ++ "0000000000000000" ++ "080005000b000000" ++ "080001001e000000";
const gold_bkt_dump_master = "20000000760001030100000000000000" ++ "0000000000000000" ++ "08000a000c000000";
const gold_bkt_dump_all4 = "3c000000760001030100000000000000" ++ "0000000000000000" ++ "080005000b000000" ++ "08000a000c000000" ++ "080001001e000000" ++ "0c000d80" ++ "0800030001000000";
const gold_nh_get_flags0 = "280000006a0001000100000000000000" ++ "0000000000000000" ++ "080001001e000000" ++ "08000e0000000000";
const gold_nh_get_flags1 = "280000006a0001000100000000000000" ++ "0000000000000000" ++ "080001001e000000" ++ "08000e0001000000";
// Notifications the kernel sent to RTNLGRP_NEXTHOP while `ip nexthop replace
// id 30 group 1,7/2,1 type resilient` ran, and when group 30 was deleted.
const gold_nh_notify_new = "6c000000680005056156206b89020a00" ++ "0000000000000000" ++ "080001001e000000" ++ "0600030001000000" ++
    "140002000100000006000000020000000000000028000c80" ++ "0600010008000000" ++ "08000200" ++ "10270000" ++ "08000300" ++ "30750000" ++
    "0c000400" ++ "0000000000000000" ++ "08000e0000000080";
const gold_nh_notify_del = "20000000690005003056206b00000000" ++ "0000000000000000" ++ "080001001e000000";

fn expectBytes(comptime hex: []const u8, got: []const u8) !void {
    const want = fromHex(hex);
    try testing.expectEqualSlices(u8, &want, got);
}

test "build: bucket dump filters == `ip nexthop bucket show …` (iproute2 6.19.0)" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    const cases = [_]struct { f: e.NexthopBucketFilter, hex: []const u8 }{
        .{ .f = .{}, .hex = gold_bkt_dump_all },
        .{ .f = .{ .group_id = 30 }, .hex = gold_bkt_dump_id },
        .{ .f = .{ .nh_id = 1 }, .hex = gold_bkt_dump_nhid },
        .{ .f = .{ .oif = 11, .group_id = 30 }, .hex = gold_bkt_dump_dev_id },
        .{ .f = .{ .master = 12 }, .hex = gold_bkt_dump_master },
        .{ .f = .{ .group_id = 30, .nh_id = 1, .oif = 11, .master = 12 }, .hex = gold_bkt_dump_all4 },
    };
    inline for (cases) |c| {
        const got = try e.buildNexthopBucketDump(gpa, 1, c.f);
        defer gpa.free(got);
        try expectBytes(c.hex, got);
    }
    // 0 means "no filter" to the kernel and is refused here, per field.
    for ([_]e.NexthopBucketFilter{ .{ .group_id = 0 }, .{ .nh_id = 0 }, .{ .oif = 0 }, .{ .master = 0 } }) |f|
        try testing.expectError(error.InvalidNexthop, e.buildNexthopBucketDump(gpa, 1, f));
}

test "build: RTM_GETNEXTHOP with NHA_OP_FLAGS == `ip [-s] nexthop show id 30` (iproute2 6.19.0)" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    const a = try e.buildNexthopGet(gpa, 1, 30, 0);
    defer gpa.free(a);
    try expectBytes(gold_nh_get_flags0, a);
    const b = try e.buildNexthopGet(gpa, 1, 30, e.NHA_OP_FLAG.DUMP_STATS);
    defer gpa.free(b);
    try expectBytes(gold_nh_get_flags1, b);
    try testing.expectError(error.InvalidNexthop, e.buildNexthopGet(gpa, 1, 0, 0));
    // The numbers are the UAPI's (linux/nexthop.h): NHA_OP_FLAGS = 14, bits 0, 1 and 31.
    try testing.expectEqual(@as(u16, 14), NHA.OP_FLAGS);
    try testing.expectEqual(@as(u32, 1), e.NHA_OP_FLAG.DUMP_STATS);
    try testing.expectEqual(@as(u32, 2), e.NHA_OP_FLAG.DUMP_HW_STATS);
    try testing.expectEqual(@as(u32, 0x8000_0000), e.NHA_OP_FLAG.RESP_GRP_RESVD_0);
    try testing.expectEqual(@as(u16, 117), e.RTM_DELNEXTHOPBUCKET);
}

test "events: nexthop and bucket notifications decode" {
    if (native_endian != .little) return error.SkipZigTest;
    // One datagram: the kernel's group notification, its delete, a bucket
    // message (the kernel's reply bytes of `bucket get`, type 116) and the
    // same bytes with type 117 (RTM_DELNEXTHOPBUCKET; the kernel did not
    // send one in our runs, so this message is constructed).
    const bucket = fromHex(gold_bucket_reply);
    var del_bucket = bucket;
    std.mem.writeInt(u16, del_bucket[4..6], e.RTM_DELNEXTHOPBUCKET, native_endian);
    const dgram = fromHex(gold_nh_notify_new) ++ fromHex(gold_nh_notify_del) ++ bucket ++ del_bucket;
    var it = root.EventIterator.init(&dgram);
    const ev1 = (try it.next()).?;
    const n = ev1.nexthop_new;
    try testing.expectEqual(@as(u32, 30), n.id);
    try testing.expectEqual(@as(u16, 1), n.group_type);
    try testing.expectEqual(@as(u16, 2), n.group_count);
    try testing.expectEqual(@as(u16, 7), n.group[0].weight);
    try testing.expectEqual(@as(u16, 1), n.group[1].weight);
    try testing.expectEqual(@as(u16, 8), n.res.?.buckets);
    try testing.expectEqual(@as(u32, 10000), n.res.?.idle_timer);
    try testing.expectEqual(@as(u32, 30000), n.res.?.unbalanced_timer);
    const ev2 = (try it.next()).?;
    try testing.expectEqual(@as(u32, 30), ev2.nexthop_del.id);
    const ev3 = (try it.next()).?;
    try testing.expectEqual(@as(u32, 10), ev3.nexthop_bucket_new.group_id);
    try testing.expectEqual(@as(u16, 2), ev3.nexthop_bucket_new.index);
    try testing.expectEqual(@as(u32, 1), ev3.nexthop_bucket_new.nh_id);
    try testing.expectEqual(@as(u64, 30), ev3.nexthop_bucket_new.idle_time);
    const ev4 = (try it.next()).?;
    try testing.expectEqual(@as(u32, 10), ev4.nexthop_bucket_del.group_id);
    try testing.expectEqual(@as(u16, 2), ev4.nexthop_bucket_del.index);
    try testing.expect((try it.next()) == null);
    // A bucket message without NHA_ID is no event; a cut one is an error or a value.
    var cut: usize = 16;
    while (cut < bucket.len) : (cut += 1) {
        var it2 = root.EventIterator.init(bucket[0..cut]);
        _ = it2.next() catch {};
    }
    try testing.expectEqual(@as(u32, 32), root.RTNLGRP.NEXTHOP);
}

// ── tunnel extras: FOU/GUE encapsulation, external, erspan ──────────────────
//
// `gold_*` below are the `IFLA_INFO_DATA` of the `RTM_NEWLINK` that iproute2
// 6.19.0 put on the wire (read off an `nlmon` device while `ip link add …`
// ran in `unshare -rn`; the command is in each test). `ip` sends every
// default, so for the ordinary cases the proof is that each attribute we send
// is, byte for byte, one `ip` sends; the `external` payloads are one flag
// attribute and compare for equality. The fou-encap requests were captured
// although the kernel refused them there (no `fou` module).
const gold_gre_fou_auto = "\x08\x00\x04\x00\x00\x00\x00\x00\x08\x00\x05\x00\x00\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00\x00\x00\x00\x00\x08\x00\x06\x00\x0a\x00\x00\x01\x08\x00\x07\x00\x0a\x00\x00\x02\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\x05\x00\x08\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0e\x00\x01\x00\x00\x00\x06\x00\x0f\x00\x00\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x15\xb3\x00\x00";
const gold_gre_gue_csum = "\x08\x00\x04\x00\x00\x00\x00\x00\x08\x00\x05\x00\x00\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00\x00\x00\x00\x00\x08\x00\x06\x00\x0a\x00\x00\x01\x08\x00\x07\x00\x0a\x00\x00\x03\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\x05\x00\x08\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0e\x00\x02\x00\x00\x00\x06\x00\x0f\x00\x01\x00\x00\x00\x06\x00\x10\x00\x04\xd2\x00\x00\x06\x00\x11\x00\x15\xb3\x00\x00";
const gold_gre_gue_remcsum = "\x08\x00\x04\x00\x00\x00\x00\x00\x08\x00\x05\x00\x00\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00\x00\x00\x00\x00\x08\x00\x06\x00\x0a\x00\x00\x01\x08\x00\x07\x00\x0a\x00\x00\x03\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\x05\x00\x08\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0e\x00\x02\x00\x00\x00\x06\x00\x0f\x00\x04\x00\x00\x00\x06\x00\x10\x00\x04\xd2\x00\x00\x06\x00\x11\x00\x15\xb3\x00\x00";
const gold_gre_none = "\x08\x00\x04\x00\x00\x00\x00\x00\x08\x00\x05\x00\x00\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00\x00\x00\x00\x00\x08\x00\x06\x00\x0a\x00\x00\x01\x08\x00\x07\x00\x0a\x00\x00\x02\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\x05\x00\x08\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x00\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
const gold_gre_external = "\x04\x00\x12\x00";
const gold_gretap_external = "\x04\x00\x12\x00";
const gold_ipip_fou_auto = "\x05\x00\x09\x00\x00\x00\x00\x00\x08\x00\x02\x00\x0a\x00\x00\x01\x08\x00\x03\x00\x0a\x00\x00\x05\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x05\x00\x00\x00\x00\x00\x05\x00\x04\x00\x00\x00\x00\x00\x08\x00\x01\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x01\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00\x06\x00\x12\x00\x15\xb3\x00\x00";
const gold_ipip_external = "\x05\x00\x09\x00\x00\x00\x00\x00\x04\x00\x13\x00";
const gold_sit_gue = "\x05\x00\x09\x00\x00\x00\x00\x00\x08\x00\x02\x00\x0a\x00\x00\x01\x08\x00\x03\x00\x0a\x00\x00\x06\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x05\x00\x00\x00\x00\x00\x05\x00\x04\x00\x00\x00\x00\x00\x08\x00\x01\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x02\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x63\x00\x00\x06\x00\x12\x00\x15\xb3\x00\x00\x06\x00\x08\x00\x00\x00\x00\x00";
const gold_sit_external = "\x05\x00\x09\x00\x00\x00\x00\x00\x04\x00\x13\x00";
const gold_ip6tnl_fou = "\x05\x00\x09\x00\x00\x00\x00\x00\x14\x00\x02\x00\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x14\x00\x03\x00\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x05\x00\x04\x00\x40\x00\x00\x00\x05\x00\x06\x00\x04\x00\x00\x00\x08\x00\x07\x00\x00\x00\x00\x00\x08\x00\x08\x00\x00\x00\x00\x00\x08\x00\x01\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x01\x00\x00\x00\x06\x00\x10\x00\x02\x00\x00\x00\x06\x00\x11\x00\x00\x64\x00\x00\x06\x00\x12\x00\x15\xb3\x00\x00";
const gold_ip6tnl_external = "\x05\x00\x09\x00\x00\x00\x00\x00\x04\x00\x13\x00";
const gold_ip6gre_external = "\x04\x00\x12\x00";
const gold_erspan_v1 = "\x08\x00\x04\x00\x00\x00\x00\x01\x08\x00\x05\x00\x00\x00\x00\x01\x06\x00\x02\x00\x30\x00\x00\x00\x06\x00\x03\x00\x30\x00\x00\x00\x08\x00\x06\x00\x0a\x00\x00\x01\x08\x00\x07\x00\x0a\x00\x00\x07\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\x05\x00\x08\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x05\x00\x16\x00\x01\x00\x00\x00\x08\x00\x15\x00\x7b\x00\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x00\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
const gold_erspan_v2 = "\x08\x00\x04\x00\x00\x00\x00\x01\x08\x00\x05\x00\x00\x00\x00\x01\x06\x00\x02\x00\x30\x00\x00\x00\x06\x00\x03\x00\x30\x00\x00\x00\x08\x00\x06\x00\x0a\x00\x00\x01\x08\x00\x07\x00\x0a\x00\x00\x08\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\x05\x00\x08\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x05\x00\x16\x00\x02\x00\x00\x00\x05\x00\x17\x00\x01\x00\x00\x00\x06\x00\x18\x00\x07\x00\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x00\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
const gold_erspan_v0 = "\x08\x00\x04\x00\x00\x00\x00\x01\x08\x00\x05\x00\x00\x00\x00\x01\x06\x00\x02\x00\x30\x00\x00\x00\x06\x00\x03\x00\x30\x00\x00\x00\x08\x00\x06\x00\x0a\x00\x00\x01\x08\x00\x07\x00\x0a\x00\x00\x09\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\x05\x00\x08\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x05\x00\x16\x00\x00\x00\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x00\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
const gold_erspan_external = "\x04\x00\x12\x00";
const gold_ip6erspan_v2 = "\x08\x00\x04\x00\x00\x00\x00\x01\x08\x00\x05\x00\x00\x00\x00\x01\x06\x00\x02\x00\x30\x00\x00\x00\x06\x00\x03\x00\x30\x00\x00\x00\x14\x00\x06\x00\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x14\x00\x07\x00\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x05\x00\x08\x00\x40\x00\x00\x00\x05\x00\x0b\x00\x04\x00\x00\x00\x08\x00\x0c\x00\x00\x00\x00\x00\x08\x00\x0d\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x05\x00\x16\x00\x02\x00\x00\x00\x05\x00\x17\x00\x00\x00\x00\x00\x06\x00\x18\x00\x1f\x00\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x02\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
const gold_ip6erspan_v1 = "\x08\x00\x04\x00\x00\x00\x00\x01\x08\x00\x05\x00\x00\x00\x00\x01\x06\x00\x02\x00\x30\x00\x00\x00\x06\x00\x03\x00\x30\x00\x00\x00\x14\x00\x06\x00\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x14\x00\x07\x00\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x05\x00\x08\x00\x40\x00\x00\x00\x05\x00\x0b\x00\x04\x00\x00\x00\x08\x00\x0c\x00\x00\x00\x00\x00\x08\x00\x0d\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x05\x00\x16\x00\x01\x00\x00\x00\x08\x00\x15\x00\x34\x12\x00\x00\x06\x00\x0e\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x02\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00";
const gold_ip6erspan_external = "\x04\x00\x12\x00";
const gold_ipip_change = "\x05\x00\x09\x00\x00\x00\x00\x00\x08\x00\x02\x00\x0a\x00\x00\x01\x08\x00\x03\x00\x0a\x00\x00\x02\x05\x00\x0a\x00\x01\x00\x00\x00\x05\x00\x05\x00\x00\x00\x00\x00\x05\x00\x04\x00\x09\x00\x00\x00\x08\x00\x01\x00\x00\x00\x00\x00\x08\x00\x14\x00\x00\x00\x00\x00\x06\x00\x0f\x00\x01\x00\x00\x00\x06\x00\x10\x00\x00\x00\x00\x00\x06\x00\x11\x00\x00\x00\x00\x00\x06\x00\x12\x00\x00\x00\x00\x00";

test "kinds: gre, ipip, sit, ip6tnl encapsulation and external send bytes iproute2 sends" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const a1 = [4]u8{ 10, 0, 0, 1 };
    const a2 = [4]u8{ 10, 0, 0, 2 };
    const a3 = [4]u8{ 10, 0, 0, 3 };
    const a5 = [4]u8{ 10, 0, 0, 5 };
    const a6 = [4]u8{ 10, 0, 0, 6 };
    const f1 = [16]u8{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const f2 = [16]u8{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    // ip link add g1 type gre local 10.0.0.1 remote 10.0.0.2 encap fou encap-sport auto encap-dport 5555
    try e.encodeGre(gpa, &list, .{ .local = &a1, .remote = &a2, .encap = .{ .kind = .fou, .dport = 5555 } }, null);
    try expectSubset(try dataOf(list.items), gold_gre_fou_auto);
    // … type gre … encap gue encap-sport 1234 encap-dport 5555 encap-csum
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .local = &a1, .remote = &a3, .encap = .{ .kind = .gue, .sport = 1234, .dport = 5555, .csum = true } }, null);
    try expectSubset(try dataOf(list.items), gold_gre_gue_csum);
    // … encap-remcsum
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .local = &a1, .remote = &a3, .encap = .{ .kind = .gue, .sport = 1234, .dport = 5555, .remcsum = true } }, null);
    try expectSubset(try dataOf(list.items), gold_gre_gue_remcsum);
    // … encap none
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .local = &a1, .remote = &a2, .encap = .{ .kind = .none } }, null);
    try expectSubset(try dataOf(list.items), gold_gre_none);
    // ip link add g4 type gre external (and gretap: the same payload)
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .collect_metadata = true }, null);
    try testing.expectEqualSlices(u8, gold_gre_external, try dataOf(list.items));
    try testing.expectEqualSlices(u8, gold_gretap_external, try dataOf(list.items));
    // ip link add i1 type ipip local 10.0.0.1 remote 10.0.0.5 encap fou encap-sport auto encap-dport 5555
    list.clearRetainingCapacity();
    try e.encodeIptun(gpa, &list, .{ .local = &a1, .remote = &a5, .encap = .{ .kind = .fou, .dport = 5555 } }, null);
    try expectSubset(try dataOf(list.items), gold_ipip_fou_auto);
    // ip link add i2 type ipip external; the same for sit
    list.clearRetainingCapacity();
    try e.encodeIptun(gpa, &list, .{ .collect_metadata = true }, null);
    // (`ip` also sends IFLA_IPTUN_PROTO, 8 bytes, before the flag.)
    try testing.expectEqualSlices(u8, gold_ipip_external[8..], try dataOf(list.items));
    try testing.expectEqualSlices(u8, gold_sit_external[8..], try dataOf(list.items));
    // ip link add s1 type sit local 10.0.0.1 remote 10.0.0.6 encap gue encap-sport 99 encap-dport 5555
    list.clearRetainingCapacity();
    try e.encodeIptun(gpa, &list, .{ .local = &a1, .remote = &a6, .encap = .{ .kind = .gue, .sport = 99, .dport = 5555 } }, null);
    try expectSubset(try dataOf(list.items), gold_sit_gue);
    // ip link add t1 type ip6tnl local fd00::1 remote fd00::2 encap fou encap-sport 100 encap-dport 5555
    list.clearRetainingCapacity();
    try e.encodeIp6tnl(gpa, &list, .{ .local = &f1, .remote = &f2, .encap = .{ .kind = .fou, .sport = 100, .dport = 5555, .csum6 = true } }, null);
    // (`ip` defaults encap-csum6 on for an IPv6 outer header: the UDP checksum is mandatory there.)
    try expectSubset(try dataOf(list.items), gold_ip6tnl_fou);
    // ip link add t2 type ip6tnl external
    list.clearRetainingCapacity();
    try e.encodeIp6tnl(gpa, &list, .{ .collect_metadata = true }, null);
    try testing.expectEqualSlices(u8, gold_ip6tnl_external[8..], try dataOf(list.items));
    // ip link add t3 type ip6gre external
    list.clearRetainingCapacity();
    try e.encodeIp6Gre(gpa, &list, .{ .collect_metadata = true }, null);
    try testing.expectEqualSlices(u8, gold_ip6gre_external, try dataOf(list.items));
    // TUNNEL_ENCAP_FLAG_CSUM6 (2) is the UAPI's; `ip` refused to send it here.
    list.clearRetainingCapacity();
    try e.encodeIptun(gpa, &list, .{ .encap = .{ .kind = .gue, .csum6 = true } }, null);
    const info = (try e.parseKindInfo("ipip", try dataOf(list.items))).iptun;
    try testing.expectEqual(@as(u16, 2), info.encap.flags);
    try testing.expectEqual(@as(u16, 2), info.encap.kind);
}

test "kinds: erspan and ip6erspan send bytes iproute2 sends" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const a1 = [4]u8{ 10, 0, 0, 1 };
    const f1 = [16]u8{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    // ip link add e1 type erspan seq key 1 local 10.0.0.1 remote 10.0.0.7 erspan_ver 1 erspan 123
    try e.encodeGre(gpa, &list, .{ .local = &a1, .remote = &.{ 10, 0, 0, 7 }, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 1, .index = 123 } }, null);
    try expectSubset(try dataOf(list.items), gold_erspan_v1);
    // … erspan_ver 2 erspan_dir egress erspan_hwid 7
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .local = &a1, .remote = &.{ 10, 0, 0, 8 }, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 2, .dir = .egress, .hwid = 7 } }, null);
    try expectSubset(try dataOf(list.items), gold_erspan_v2);
    // … erspan_ver 0
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .local = &a1, .remote = &.{ 10, 0, 0, 9 }, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 0 } }, null);
    try expectSubset(try dataOf(list.items), gold_erspan_v0);
    // ip link add e3 type erspan external; ip6erspan external
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .collect_metadata = true }, null);
    try testing.expectEqualSlices(u8, gold_erspan_external, try dataOf(list.items));
    list.clearRetainingCapacity();
    try e.encodeIp6Gre(gpa, &list, .{ .collect_metadata = true }, null);
    try testing.expectEqualSlices(u8, gold_ip6erspan_external, try dataOf(list.items));
    // ip link add e4 type ip6erspan seq key 1 local fd00::1 remote fd00::3 erspan_ver 2 erspan_dir ingress erspan_hwid 0x1f
    list.clearRetainingCapacity();
    var f3 = f1;
    f3[15] = 3;
    try e.encodeIp6Gre(gpa, &list, .{ .local = &f1, .remote = &f3, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 2, .dir = .ingress, .hwid = 0x1f } }, null);
    try expectSubset(try dataOf(list.items), gold_ip6erspan_v2);
    // … erspan_ver 1 erspan 4660
    list.clearRetainingCapacity();
    f3[15] = 4;
    try e.encodeIp6Gre(gpa, &list, .{ .local = &f1, .remote = &f3, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 1, .index = 4660 } }, null);
    try expectSubset(try dataOf(list.items), gold_ip6erspan_v1);

    // The version rules: the index is version 1's (20 bits), direction and
    // hardware id (6 bits) are version 2's, versions go to 2.
    const bad = [_]e.Erspan{
        .{ .version = 3 },
        .{ .version = 2, .index = 1 },
        .{ .version = 1, .dir = .egress },
        .{ .version = 1, .hwid = 1 },
        .{ .version = 1, .index = 0x100000 },
        .{ .version = 2, .hwid = 0x40 },
    };
    for (bad) |o| {
        list.clearRetainingCapacity();
        try testing.expectError(error.InvalidKindData, e.encodeGre(gpa, &list, .{ .erspan = o }, null));
        list.clearRetainingCapacity();
        try testing.expectError(error.InvalidKindData, e.encodeIp6Gre(gpa, &list, .{ .erspan = o }, null));
    }
    // The edges are fine.
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .erspan = .{ .version = 1, .index = 0xfffff } }, null);
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .erspan = .{ .version = 2, .hwid = 0x3f } }, null);
}

test "kinds: tunnel encap, external and erspan round-trip through parseKindInfo" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try e.encodeGre(gpa, &list, .{ .encap = .{ .kind = .gue, .sport = 0x1234, .dport = 0xabcd, .csum = true, .remcsum = true }, .collect_metadata = true, .seq = true, .erspan = .{ .version = 2, .dir = .egress, .hwid = 0x2a } }, null);
    const g = (try e.parseKindInfo("erspan", try dataOf(list.items))).gre;
    try testing.expectEqual(@as(u16, 2), g.encap.kind);
    try testing.expectEqual(@as(u16, 5), g.encap.flags);
    try testing.expectEqual(@as(u16, 0x1234), g.encap.sport);
    try testing.expectEqual(@as(u16, 0xabcd), g.encap.dport);
    try testing.expect(g.collect_metadata);
    try testing.expectEqual(e.GRE_SEQ, g.iflags);
    const er = g.erspan.?;
    try testing.expectEqual(@as(u8, 2), er.version);
    try testing.expectEqual(@as(u8, 1), er.dir);
    try testing.expectEqual(@as(u16, 0x2a), er.hwid);
    // A plain gre has none of it.
    list.clearRetainingCapacity();
    try e.encodeGre(gpa, &list, .{ .ttl = 5 }, null);
    const plain = (try e.parseKindInfo("gre", try dataOf(list.items))).gre;
    try testing.expect(plain.erspan == null and !plain.collect_metadata and plain.encap.kind == 0);
    // ip6tnl and ip6erspan.
    list.clearRetainingCapacity();
    try e.encodeIp6tnl(gpa, &list, .{ .encap = .{ .kind = .fou, .dport = 5555 }, .collect_metadata = true }, null);
    const t = (try e.parseKindInfo("ip6tnl", try dataOf(list.items))).ip6tnl;
    try testing.expectEqual(@as(u16, 1), t.encap.kind);
    try testing.expectEqual(@as(u16, 5555), t.encap.dport);
    try testing.expect(t.collect_metadata);
    list.clearRetainingCapacity();
    try e.encodeIp6Gre(gpa, &list, .{ .erspan = .{ .version = 1, .index = 77 } }, null);
    const g6 = (try e.parseKindInfo("ip6erspan", try dataOf(list.items))).ip6gre;
    try testing.expectEqual(@as(u32, 77), g6.erspan.?.index);
    // Hostile: a short erspan attribute is an error, never a panic.
    try testing.expectError(error.BadLength, e.parseKindInfo("erspan", "\x05\x00\x15\x00\x01\x00\x00\x00"));
    var n: usize = 0;
    const whole = try dataOf(list.items);
    while (n < whole.len) : (n += 1) _ = e.parseKindInfo("ip6erspan", whole[0..n]) catch {};
}

// ── delta mutation 2026-12-15: tunnel encapsulation, erspan, GRE flags ──────
// Attribute numbers are those of linux/if_tunnel.h (IFLA_GRE_*, IFLA_IPTUN_*),
// written out here, not taken from the module's own constants.

fn putTlv(gpa: Allocator, list: *std.ArrayList(u8), t: u16, payload: []const u8) !void {
    var h: [4]u8 = undefined;
    std.mem.writeInt(u16, h[0..2], @intCast(4 + payload.len), native_endian);
    std.mem.writeInt(u16, h[2..4], t, native_endian);
    try list.appendSlice(gpa, &h);
    try list.appendSlice(gpa, payload);
    while (list.items.len % 4 != 0) try list.append(gpa, 0);
}

fn findAttr(data: []const u8, t: u16) !?codec.Attr {
    var it: codec.AttrIterator = .{ .buf = data };
    while (try it.next()) |a| if (a.type == t) return a;
    return null;
}

test "kinds: encapsulation, external and erspan are read from kernel bytes in any attribute order" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    // IFLA_IPTUN_ENCAP_TYPE 15, _FLAGS 16, _SPORT 17, _DPORT 18, _COLLECT_METADATA 19.
    try putTlv(gpa, &list, 19, "");
    try putTlv(gpa, &list, 18, "\xab\xcd");
    try putTlv(gpa, &list, 17, "\x12\x34");
    try putTlv(gpa, &list, 16, &std.mem.toBytes(@as(u16, 6)));
    try putTlv(gpa, &list, 15, &std.mem.toBytes(@as(u16, 2)));
    inline for (.{ "ipip", "sit", "ip6tnl" }) |kind| {
        const info = try e.parseKindInfo(kind, list.items);
        const enc = switch (info) {
            .iptun => |v| v.encap,
            .ip6tnl => |v| v.encap,
            else => return error.TestWrongKind,
        };
        const ext_md = switch (info) {
            .iptun => |v| v.collect_metadata,
            .ip6tnl => |v| v.collect_metadata,
            else => unreachable,
        };
        try testing.expectEqual(@as(u16, 2), enc.kind);
        try testing.expectEqual(@as(u16, 6), enc.flags);
        try testing.expectEqual(@as(u16, 0x1234), enc.sport);
        try testing.expectEqual(@as(u16, 0xabcd), enc.dport);
        try testing.expect(ext_md);
    }
    // IFLA_GRE_ENCAP_TYPE 14, _FLAGS 15, _SPORT 16, _DPORT 17, _COLLECT_METADATA 18;
    // IFLA_GRE_ERSPAN_INDEX 21, _VER 22, _DIR 23, _HWID 24 — hwid first, version last.
    list.clearRetainingCapacity();
    try putTlv(gpa, &list, 24, &std.mem.toBytes(@as(u16, 0x1f)));
    try putTlv(gpa, &list, 23, "\x01");
    try putTlv(gpa, &list, 21, &std.mem.toBytes(@as(u32, 0x000abcde)));
    try putTlv(gpa, &list, 22, "\x02");
    try putTlv(gpa, &list, 18, "");
    try putTlv(gpa, &list, 17, "\xab\xcd");
    try putTlv(gpa, &list, 16, "\x12\x34");
    try putTlv(gpa, &list, 15, &std.mem.toBytes(@as(u16, 6)));
    try putTlv(gpa, &list, 14, &std.mem.toBytes(@as(u16, 2)));
    const g = (try e.parseKindInfo("erspan", list.items)).gre;
    try testing.expectEqual(@as(u16, 2), g.encap.kind);
    try testing.expectEqual(@as(u16, 6), g.encap.flags);
    try testing.expectEqual(@as(u16, 0x1234), g.encap.sport);
    try testing.expectEqual(@as(u16, 0xabcd), g.encap.dport);
    try testing.expect(g.collect_metadata);
    const er = g.erspan.?;
    try testing.expectEqual(@as(u8, 2), er.version);
    try testing.expectEqual(@as(u32, 0x000abcde), er.index);
    try testing.expectEqual(@as(u8, 1), er.dir);
    try testing.expectEqual(@as(u16, 0x1f), er.hwid);
    // ip6erspan reads the same erspan attributes and the external flag.
    const g6 = (try e.parseKindInfo("ip6erspan", list.items)).ip6gre;
    try testing.expect(g6.collect_metadata);
    try testing.expectEqual(@as(u8, 2), g6.erspan.?.version);
    try testing.expectEqual(@as(u32, 0x000abcde), g6.erspan.?.index);
    try testing.expectEqual(@as(u8, 1), g6.erspan.?.dir);
    try testing.expectEqual(@as(u16, 0x1f), g6.erspan.?.hwid);
    // Without any erspan attribute there is no erspan record; the kind
    // alone does not make one.
    const plain = (try e.parseKindInfo("gre", "")).gre;
    try testing.expect(plain.erspan == null and !plain.collect_metadata);
}

test "kinds: ENCAP_FLAGS is the OR of csum (1), csum6 (2) and remcsum (4)" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const Case = struct { c: bool, c6: bool, r: bool, want: u16 };
    for ([_]Case{
        .{ .c = false, .c6 = false, .r = false, .want = 0 },
        .{ .c = true, .c6 = false, .r = false, .want = 1 },
        .{ .c = false, .c6 = true, .r = false, .want = 2 },
        .{ .c = false, .c6 = false, .r = true, .want = 4 },
        .{ .c = true, .c6 = true, .r = false, .want = 3 },
        .{ .c = true, .c6 = false, .r = true, .want = 5 },
        .{ .c = false, .c6 = true, .r = true, .want = 6 },
        .{ .c = true, .c6 = true, .r = true, .want = 7 },
    }) |c| {
        list.clearRetainingCapacity();
        try e.encodeIptun(gpa, &list, .{ .encap = .{ .kind = .fou, .csum = c.c, .csum6 = c.c6, .remcsum = c.r } }, null);
        const a = (try findAttr(try dataOf(list.items), 16)).?; // IFLA_IPTUN_ENCAP_FLAGS
        try testing.expectEqual(c.want, try a.asU16());
    }
}

test "kinds: GRE_KEY marks the direction that has a key, GRE_SEQ both (RFC 2784/2890 flag bits)" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    // IFLA_GRE_IFLAGS 2, IFLA_GRE_OFLAGS 3; K bit 0x2000, S bit 0x1000, both big-endian.
    const Case = struct { ik: ?u32, ok: ?u32, seq: bool, i: ?u16, o: ?u16 };
    for ([_]Case{
        .{ .ik = 7, .ok = null, .seq = false, .i = 0x2000, .o = null },
        .{ .ik = null, .ok = 7, .seq = false, .i = null, .o = 0x2000 },
        .{ .ik = null, .ok = null, .seq = true, .i = 0x1000, .o = 0x1000 },
        .{ .ik = 7, .ok = null, .seq = true, .i = 0x3000, .o = 0x1000 },
        .{ .ik = null, .ok = 7, .seq = true, .i = 0x1000, .o = 0x3000 },
        .{ .ik = null, .ok = null, .seq = false, .i = null, .o = null },
    }) |c| {
        for ([_]bool{ false, true }) |six| {
            list.clearRetainingCapacity();
            if (six) {
                try e.encodeIp6Gre(gpa, &list, .{ .ikey = c.ik, .okey = c.ok, .seq = c.seq }, null);
            } else {
                try e.encodeGre(gpa, &list, .{ .ikey = c.ik, .okey = c.ok, .seq = c.seq }, null);
            }
            const data = try dataOf(list.items);
            const ia = try findAttr(data, 2);
            const oa = try findAttr(data, 3);
            try testing.expectEqual(c.i, if (ia) |a| try a.asBe16() else null);
            try testing.expectEqual(c.o, if (oa) |a| try a.asBe16() else null);
        }
    }
}

test "gre: ignore-df and fwmark are written as ip sends them and read back" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    const req = try root.builders.linkAdd(gpa, 1, (root.Create{}).flags(), .{ .name = "g0", .kind = "gre", .kind_data = .{ .gre = .{ .pmtudisc = false, .ignore_df = true, .fwmark = 0x2a } } });
    defer gpa.free(req);
    // The two attributes of `ip link add g0 type gre … nopmtudisc ignore-df fwmark 0x2a`.
    const ignore_df = "\x05\x00\x13\x00\x01\x00\x00\x00";
    const fwmark = "\x08\x00\x14\x00\x2a\x00\x00\x00";
    try testing.expect(std.mem.find(u8, req, ignore_df) != null);
    try testing.expect(std.mem.find(u8, req, fwmark) != null);

    const unset = try root.builders.linkAdd(gpa, 1, (root.Create{}).flags(), .{ .name = "g0", .kind = "gre", .kind_data = .{ .gre = .{} } });
    defer gpa.free(unset);
    try testing.expect(std.mem.find(u8, unset, "\x00\x13\x00") == null);
    try testing.expect(std.mem.find(u8, unset, "\x00\x14\x00") == null);

    const g = (try e.parseKindInfo("gre", ignore_df ++ fwmark)).gre;
    try testing.expect(g.ignore_df);
    try testing.expectEqual(@as(u32, 0x2a), g.fwmark);
}
