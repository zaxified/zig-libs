// SPDX-License-Identifier: MIT
//! Tests of `vf.zig`. The golden bytes are the `RTM_NEWLINK` requests iproute2
//! 6.19.0 sent for the quoted command (nlmon tap in `unshare -rn`, a dummy
//! device `d0` of ifindex 11; the kernel answers EOPNOTSUPP, the request is
//! what is compared; only `nlmsg_seq` normalised to 1). A device with SR-IOV
//! hardware is needed to see the kernel accept them; none is available here.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const native_endian = builtin.cpu.arch.endian();

const root = @import("root.zig");
const vf = @import("vf.zig");
const codec = @import("codec.zig");

fn hex(comptime h: []const u8) [h.len / 2]u8 {
    var out: [h.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, h) catch unreachable;
    return out;
}

fn expectGold(comptime h: []const u8, spec: vf.VfSpec) !void {
    if (native_endian != .little) return error.SkipZigTest;
    const want = hex(h);
    const got = try root.builders.linkSet(testing.allocator, 1, 11, .{ .vf = spec });
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &want, got);
}

const mac6 = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 mac 00:11:22:33:44:55`" {
    try expectGold("50000000100005000100000000000000000000000b0000000000000000000000300016002c00010028000100010000000011223344550000000000000000000000000000000000000000000000000000", .{ .vf = 1, .mac = &mac6 });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 vlan 100 qos 3`" {
    try expectGold("38000000100005000100000000000000000000000b0000000000000000000000180016001400010010000200010000006400000003000000", .{ .vf = 1, .vlan = .{ .id = 100, .qos = 3 } });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 vlan 100 [proto 802.1q]`" {
    try expectGold("38000000100005000100000000000000000000000b0000000000000000000000180016001400010010000200010000006400000000000000", .{ .vf = 1, .vlan = .{ .id = 100, .ethertype = 0x8100 } });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 vlan 100 proto 802.1ad`" {
    try expectGold("40000000100005000100000000000000000000000b0000000000000000000000200016001c00010018000c001400010001000000640000000000000088a80000", .{ .vf = 1, .vlan = .{ .id = 100, .ethertype = 0x88a8 } });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 spoofchk on`" {
    try expectGold("34000000100005000100000000000000000000000b000000000000000000000014001600100001000c0004000100000001000000", .{ .vf = 1, .spoofchk = true });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 trust on`" {
    try expectGold("34000000100005000100000000000000000000000b000000000000000000000014001600100001000c0009000100000001000000", .{ .vf = 1, .trust = true });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 state enable`" {
    try expectGold("34000000100005000100000000000000000000000b000000000000000000000014001600100001000c0005000100000001000000", .{ .vf = 1, .link_state = .enable });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 state auto`" {
    try expectGold("34000000100005000100000000000000000000000b000000000000000000000014001600100001000c0005000100000000000000", .{ .vf = 1, .link_state = .auto });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 max_tx_rate 1000 min_tx_rate 100`" {
    try expectGold("38000000100005000100000000000000000000000b00000000000000000000001800160014000100100006000100000064000000e8030000", .{ .vf = 1, .max_tx_rate = 1000, .min_tx_rate = 100 });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 rate 500`" {
    try expectGold("34000000100005000100000000000000000000000b000000000000000000000014001600100001000c00030001000000f4010000", .{ .vf = 1, .tx_rate = 500 });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 query_rss on`" {
    try expectGold("34000000100005000100000000000000000000000b000000000000000000000014001600100001000c0007000100000001000000", .{ .vf = 1, .rss_query_en = true });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 mac 00:11:22:33:44:55 vlan 5 spoofchk off`" {
    try expectGold("6c000000100005000100000000000000000000000b00000000000000000000004c0016004800010028000100010000000011223344550000000000000000000000000000000000000000000000000000100002000100000005000000000000000c0004000100000000000000", .{ .vf = 1, .mac = &mac6, .vlan = .{ .id = 5 }, .spoofchk = false });
}
test "build: RTM_NEWLINK == `ip link set dev d0 vf 1 spoofchk off trust off`" {
    try expectGold("40000000100005000100000000000000000000000b0000000000000000000000200016001c0001000c00040001000000000000000c0009000100000000000000", .{ .vf = 1, .spoofchk = false, .trust = false });
}

test "build: VfSpec refusals" {
    const gpa = testing.allocator;
    const long: [33]u8 = @splat(1);
    const cases = [_]vf.VfSpec{
        .{ .vf = 0, .mac = &.{} },
        .{ .vf = 0, .mac = &long },
        .{ .vf = 0, .broadcast = &long },
        .{ .vf = 0, .vlan = .{ .id = 4096 } },
        .{ .vf = 0, .vlan = .{ .id = 1, .qos = 8 } },
        .{ .vf = 0, .vlan = .{ .id = 1, .ethertype = 0x0800 } },
    };
    for (cases) |c| try testing.expect(std.meta.isError(root.builders.linkSet(gpa, 1, 11, .{ .vf = c })));
    try testing.expectError(error.NothingToChange, root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 3 } }));
    // The bounds themselves are accepted.
    const m32: [32]u8 = @splat(2);
    const ok = try root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 0xffff_ffff, .mac = &m32, .broadcast = &m32, .vlan = .{ .id = 4095, .qos = 7 } } });
    gpa.free(ok);
}

fn firstVf(req: []const u8) !vf.VfInfo {
    // header 16 + ifinfomsg 16, then the attributes.
    var it: codec.AttrIterator = .{ .buf = req[32..] };
    while (try it.next()) |a| if (a.type == vf.IFLA_VFINFO_LIST) {
        var vi = vf.VfIterator.init(a.data);
        return (try vi.next()).?;
    };
    return error.NoVfList;
}

test "parse: what the builder sends reads back, setting by setting" {
    const gpa = testing.allocator;
    const m32: [32]u8 = @splat(7);
    const spec: vf.VfSpec = .{ .vf = 9, .mac = &mac6, .vlan = .{ .id = 100, .qos = 5, .ethertype = 0x88a8 }, .tx_rate = 11, .min_tx_rate = 12, .max_tx_rate = 13, .spoofchk = true, .link_state = .disable, .rss_query_en = false, .trust = true, .broadcast = &m32 };
    const req = try root.builders.linkSet(gpa, 1, 11, .{ .vf = spec });
    defer gpa.free(req);
    const v = try firstVf(req);
    try testing.expectEqual(@as(u32, 9), v.vf);
    try testing.expectEqualSlices(u8, &mac6, v.mac.?[0..6]);
    try testing.expectEqual(@as(u16, 100), v.vlan.?.id);
    try testing.expectEqual(@as(u8, 5), v.vlan.?.qos);
    try testing.expectEqual(@as(u16, 0x88a8), v.vlan.?.ethertype);
    try testing.expectEqual(@as(u16, 1), v.vlan_list_count);
    try testing.expectEqual(@as(?u32, 11), v.tx_rate);
    try testing.expectEqual(@as(?u32, 12), v.min_tx_rate);
    try testing.expectEqual(@as(?u32, 13), v.max_tx_rate);
    try testing.expectEqual(@as(?bool, true), v.spoofchk);
    try testing.expectEqual(@as(?vf.LinkState, .disable), v.link_state);
    try testing.expectEqual(@as(?bool, false), v.rss_query_en);
    try testing.expectEqual(@as(?bool, true), v.trust);
    try testing.expectEqualSlices(u8, &m32, &v.broadcast.?);
    // The plain VLAN attribute reads back with the default ethertype.
    const req2 = try root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 1, .vlan = .{ .id = 7 } } });
    defer gpa.free(req2);
    const v2 = try firstVf(req2);
    try testing.expectEqual(@as(u16, 0x8100), v2.vlan.?.ethertype);
    try testing.expectEqual(@as(u16, 0), v2.vlan_list_count);
}

test "parse: wrong-width settings are skipped, truncations never crash" {
    const gpa = testing.allocator;
    var inner: std.ArrayList(u8) = .empty;
    defer inner.deinit(gpa);
    try codec.appendAttr(gpa, &inner, 4, &.{ 1, 0, 0, 0, 1, 0, 0 }); // SPOOFCHK, 7 bytes
    try codec.appendAttr(gpa, &inner, 9, &.{ 1, 0, 0, 0, 1, 0, 0, 0 }); // TRUST, ok
    var outer: std.ArrayList(u8) = .empty;
    defer outer.deinit(gpa);
    try codec.appendAttr(gpa, &outer, 1, inner.items);
    var vi = vf.VfIterator.init(outer.items);
    const v = (try vi.next()).?;
    try testing.expect(v.spoofchk == null);
    try testing.expectEqual(@as(?bool, true), v.trust);
    try testing.expect((try vi.next()) == null);
    var n: usize = 0;
    while (n <= outer.items.len) : (n += 1) {
        var it = vf.VfIterator.init(outer.items[0..n]);
        while (it.next() catch null) |_| {}
    }
}

test "build: VfSpec with only a broadcast or only a minimum rate is complete; an empty broadcast is refused" {
    const gpa = testing.allocator;
    try testing.expect(std.meta.isError(root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 0, .broadcast = &.{} } })));
    const b = try root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 0, .broadcast = &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } } });
    defer gpa.free(b);
    // Minimum rate alone is sent as IFLA_VF_RATE with a zero maximum.
    const r = try root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 4, .min_tx_rate = 7 } });
    defer gpa.free(r);
    const v = try firstVf(r);
    try testing.expectEqual(@as(?u32, 7), v.min_tx_rate);
    try testing.expectEqual(@as(?u32, 0), v.max_tx_rate);
}

fn walk(gpa: std.mem.Allocator, attrs: []const struct { t: u16, d: []const u8 }) !vf.VfInfo {
    var inner: std.ArrayList(u8) = .empty;
    defer inner.deinit(gpa);
    for (attrs) |a| try codec.appendAttr(gpa, &inner, a.t, a.d);
    var outer: std.ArrayList(u8) = .empty;
    defer outer.deinit(gpa);
    try codec.appendAttr(gpa, &outer, 7, &.{ 1, 2, 3, 4 }); // not an IFLA_VF_INFO: skipped
    try codec.appendAttr(gpa, &outer, 1, inner.items);
    var it = vf.VfIterator.init(outer.items);
    return (try it.next()).?;
}

test "parse: widths are strict, plain VLAN beats the list, a short list entry is ignored" {
    const gpa = testing.allocator;
    const z: [40]u8 = @splat(0);
    // One byte too many on every fixed-size setting: all ignored.
    const v = try walk(gpa, &.{
        .{ .t = 1, .d = z[0..37] }, // MAC 36 + 1
        .{ .t = 13, .d = z[0..33] }, // BROADCAST 32 + 1
        .{ .t = 2, .d = z[0..13] }, // VLAN 12 + 1
        .{ .t = 3, .d = z[0..9] }, // TX_RATE 8 + 1
        .{ .t = 6, .d = z[0..13] }, // RATE 12 + 1
        .{ .t = 4, .d = z[0..9] },
        .{ .t = 5, .d = z[0..9] },
        .{ .t = 7, .d = z[0..9] },
        .{ .t = 9, .d = z[0..9] },
    });
    try testing.expect(v.mac == null and v.broadcast == null and v.vlan == null and v.tx_rate == null and
        v.min_tx_rate == null and v.spoofchk == null and v.link_state == null and v.rss_query_en == null and v.trust == null);

    // The QoS of a plain VLAN attribute is word 2 (not the id).
    var vl: [12]u8 = undefined;
    std.mem.writeInt(u32, vl[0..4], 1, native_endian);
    std.mem.writeInt(u32, vl[4..8], 100, native_endian);
    std.mem.writeInt(u32, vl[8..12], 3, native_endian);
    const p = try walk(gpa, &.{.{ .t = 2, .d = &vl }});
    try testing.expectEqual(@as(u8, 3), p.vlan.?.qos);

    // Both IFLA_VF_VLAN and a list: the plain one stays.
    var entry: [16]u8 = @splat(0);
    std.mem.writeInt(u32, entry[4..8], 200, native_endian);
    std.mem.writeInt(u16, entry[12..14], 0x88a8, .big);
    var lst: std.ArrayList(u8) = .empty;
    defer lst.deinit(gpa);
    try codec.appendAttr(gpa, &lst, 1, &entry);
    const both = try walk(gpa, &.{ .{ .t = 2, .d = &vl }, .{ .t = 12, .d = lst.items } });
    try testing.expectEqual(@as(u16, 100), both.vlan.?.id);
    try testing.expectEqual(@as(u16, 1), both.vlan_list_count);

    // A list entry without the ethertype field (12 bytes) is skipped, not read past.
    var short: std.ArrayList(u8) = .empty;
    defer short.deinit(gpa);
    try codec.appendAttr(gpa, &short, 1, entry[0..12]);
    const s = try walk(gpa, &.{.{ .t = 12, .d = short.items }});
    try testing.expect(s.vlan == null);
    try testing.expectEqual(@as(u16, 0), s.vlan_list_count);
}
