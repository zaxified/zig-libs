// SPDX-License-Identifier: MIT
//! Tests of `vf.zig`. The golden bytes are the `RTM_NEWLINK` requests iproute2
//! 6.19.0 sent for the quoted command (nlmon tap in `unshare -rn`, a dummy
//! device `d0` of ifindex 11; the kernel answers EOPNOTSUPP, the request is
//! what is compared; only `nlmsg_seq` normalised to 1). The kernel's acceptance
//! was seen on `netdevsim` in the VM lane: the last tests of this file.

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
        .{ .vf = 0, .vlan = .{ .id = 4096 } },
        .{ .vf = 0, .vlan = .{ .id = 1, .qos = 8 } },
        .{ .vf = 0, .vlan = .{ .id = 1, .ethertype = 0x0800 } },
    };
    for (cases) |c| try testing.expect(std.meta.isError(root.builders.linkSet(gpa, 1, 11, .{ .vf = c })));
    try testing.expectError(error.NothingToChange, root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 3 } }));
    // The bounds themselves are accepted.
    const m32: [32]u8 = @splat(2);
    const ok = try root.builders.linkSet(gpa, 1, 11, .{ .vf = .{ .vf = 0xffff_ffff, .mac = &m32, .vlan = .{ .id = 4095, .qos = 7 } } });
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
    const spec: vf.VfSpec = .{ .vf = 9, .mac = &mac6, .vlan = .{ .id = 100, .qos = 5, .ethertype = 0x88a8 }, .tx_rate = 11, .min_tx_rate = 12, .max_tx_rate = 13, .spoofchk = true, .link_state = .disable, .rss_query_en = false, .trust = true };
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
    try testing.expect(v.broadcast == null); // never sent, see VfSpec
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

test "read: a reported IFLA_VF_BROADCAST decodes; a VfSpec has no way to send one" {
    const gpa = testing.allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    const outer = try codec.nestBegin(gpa, &buf, vf.IFLA_VFINFO_LIST);
    const inner = try codec.nestBegin(gpa, &buf, 1);
    var addr: [32]u8 = @splat(0);
    @memset(addr[0..6], 0xff);
    try codec.appendAttr(gpa, &buf, 13, &addr); // IFLA_VF_BROADCAST
    try codec.nestEnd(&buf, inner);
    try codec.nestEnd(&buf, outer);
    var it: codec.AttrIterator = .{ .buf = buf.items };
    const a = (try it.next()).?;
    var vi = vf.VfIterator.init(a.data);
    const got = (try vi.next()).?;
    try testing.expectEqualSlices(u8, &addr, &got.broadcast.?);
    try testing.expect(!@hasField(vf.VfSpec, "broadcast"));
}

test "build: a minimum rate alone is complete" {
    const gpa = testing.allocator;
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

// `ip link show dev d0` (iproute2 6.19.0): RTM_GETLINK by name with
// IFLA_EXT_MASK = RTEXT_FILTER_VF | RTEXT_FILTER_SKIP_STATS (9) first.
test "read side: the request is what iproute2 sends" {
    if (native_endian != .little) return error.SkipZigTest;
    const want = hex("30000000120001000100000000000000" ++ "00000000000000000000000000000000" ++ "08001d00" ++ "09000000" ++ "07000300" ++ "64300000");
    const got = try root.builders.linkVfGet(testing.allocator, 1, 0, "d0");
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &want, got);
    // By index: the same message without the name, the index in ifinfomsg.
    const byi = try root.builders.linkVfGet(testing.allocator, 1, 11, null);
    defer testing.allocator.free(byi);
    try testing.expectEqual(@as(usize, 32 + 8), byi.len);
    try testing.expectEqual(@as(u32, 11), std.mem.readInt(u32, byi[20..24], .little));
    const long: [16]u8 = @splat('a');
    try testing.expectError(error.InvalidName, root.builders.linkVfGet(testing.allocator, 1, 0, &long));
}

test "read side: NUM_VF and the VF list decode, a missing list is empty, junk is refused" {
    const gpa = testing.allocator;
    // A link reply's attributes: IFLA_NUM_VF, then the list the builder makes
    // for a VF with a VLAN, a MAC and a trust flag.
    const spec: vf.VfSpec = .{ .vf = 2, .mac = &mac6, .vlan = .{ .id = 7, .qos = 1 }, .trust = true };
    const req = try root.builders.linkSet(gpa, 1, 11, .{ .vf = spec });
    defer gpa.free(req);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try codec.appendAttrU32(gpa, &buf, vf.IFLA_NUM_VF, 3);
    try buf.appendSlice(gpa, req[32..]);
    var l = try vf.parseVfList(gpa, buf.items);
    defer l.deinit(gpa);
    try testing.expectEqual(@as(u32, 3), l.num_vf);
    try testing.expectEqual(@as(usize, 1), l.vfs.len);
    try testing.expectEqual(@as(u32, 2), l.vfs[0].vf);
    try testing.expectEqual(@as(u16, 7), l.vfs[0].vlan.?.id);
    try testing.expectEqual(@as(?bool, true), l.vfs[0].trust);

    var none = try vf.parseVfList(gpa, "");
    defer none.deinit(gpa);
    try testing.expectEqual(@as(u32, 0), none.num_vf);
    try testing.expectEqual(@as(usize, 0), none.vfs.len);
    // A truncated frame is an error, and nothing leaks (testing.allocator).
    try testing.expectError(error.Truncated, vf.parseVfList(gpa, buf.items[0 .. buf.items.len - 3]));
}

// ── live: a real SR-IOV device (VM lane, netdevsim) ─────────────────────────
//
// `NETLINK_VF_DEV=<device>` names a device with at least two VFs; without it the
// test skips (a dev host has no such device, and `unshare -rn` cannot make one).
// The guest recipe is in SPEC.md ("SR-IOV VF settings on a live kernel").

fn dumpHex(label: []const u8, b: []const u8) void {
    std.debug.print("VFLIVE {s} ({d} bytes) ", .{ label, b.len });
    for (b) |x| std.debug.print("{x:0>2}", .{x});
    std.debug.print("\n", .{});
}

fn printVf(label: []const u8, v: vf.VfInfo) void {
    std.debug.print("VFLIVE {s}: vf={d}", .{ label, v.vf });
    if (v.mac) |m| std.debug.print(" mac={x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}", .{ m[0], m[1], m[2], m[3], m[4], m[5] });
    if (v.vlan) |l| std.debug.print(" vlan={d} qos={d} proto=0x{x}", .{ l.id, l.qos, l.ethertype });
    std.debug.print(" vlan_list={d}", .{v.vlan_list_count});
    if (v.tx_rate) |x| std.debug.print(" tx_rate={d}", .{x});
    if (v.min_tx_rate) |x| std.debug.print(" min_tx_rate={d}", .{x});
    if (v.max_tx_rate) |x| std.debug.print(" max_tx_rate={d}", .{x});
    if (v.spoofchk) |x| std.debug.print(" spoofchk={}", .{x});
    if (v.link_state) |x| std.debug.print(" link_state={s}", .{@tagName(x)});
    if (v.rss_query_en) |x| std.debug.print(" rss_query_en={}", .{x});
    if (v.trust) |x| std.debug.print(" trust={}", .{x});
    if (v.broadcast) |m| std.debug.print(" broadcast={x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}", .{ m[0], m[1], m[2], m[3], m[4], m[5] });
    std.debug.print("\n", .{});
}

fn liveSet(nl: *root.Socket, ifindex: u32, label: []const u8, spec: vf.VfSpec) void {
    if (nl.linkSet(ifindex, .{ .vf = spec })) |_| {
        std.debug.print("VFLIVE set {s}: ok\n", .{label});
    } else |err| {
        std.debug.print("VFLIVE set {s}: {s} errno={d} ext=\"{s}\"\n", .{ label, @errorName(err), nl.lastErrorCode(), nl.lastErrorMessage() });
    }
}

fn liveRead(gpa: std.mem.Allocator, nl: *root.Socket, ifindex: u32, label: []const u8, which: u32) !vf.VfInfo {
    var l = try nl.linkVfs(ifindex, null);
    defer l.deinit(gpa);
    std.debug.print("VFLIVE read {s}: num_vf={d} listed={d}\n", .{ label, l.num_vf, l.vfs.len });
    try testing.expectEqual(@as(u32, 2), l.num_vf);
    for (l.vfs) |v| if (v.vf == which) {
        printVf(label, v);
        return v;
    };
    return error.VfNotListed;
}

test "live: SR-IOV settings round trip on a device with VFs" {
    const gpa = testing.allocator;
    const dev = testing.environ.getPosix("NETLINK_VF_DEV") orelse return error.SkipZigTest;
    var nl = try root.Socket.open(gpa);
    defer nl.close();
    const link = try nl.linkByName(dev);
    const ix = link.index;

    // Raw reply, for the golden.
    {
        const req = try root.builders.linkVfGet(gpa, nl.nextSeq(), ix, null);
        defer gpa.free(req);
        try nl.send(req);
        const dg = try nl.recvDatagramStrict();
        dumpHex("GETLINK reply (initial)", dg);
    }
    _ = try liveRead(gpa, &nl, ix, "initial vf1", 1);

    const m1 = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const m2 = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x66 };
    liveSet(&nl, ix, "mac", .{ .vf = 1, .mac = &m1 });
    try testing.expectEqualSlices(u8, &m1, (try liveRead(gpa, &nl, ix, "after mac", 1)).mac.?[0..6]);
    liveSet(&nl, ix, "vlan 100 qos 3", .{ .vf = 1, .vlan = .{ .id = 100, .qos = 3 } });
    {
        const v = try liveRead(gpa, &nl, ix, "after vlan", 1);
        try testing.expectEqual(@as(u16, 100), v.vlan.?.id);
        try testing.expectEqual(@as(u8, 3), v.vlan.?.qos);
        try testing.expectEqual(@as(u16, 0x8100), v.vlan.?.ethertype);
    }
    liveSet(&nl, ix, "vlan 200 qos 2 proto 802.1ad", .{ .vf = 1, .vlan = .{ .id = 200, .qos = 2, .ethertype = 0x88a8 } });
    {
        const v = try liveRead(gpa, &nl, ix, "after vlan 88a8", 1);
        try testing.expectEqual(@as(u16, 200), v.vlan.?.id);
        try testing.expectEqual(@as(u8, 2), v.vlan.?.qos);
        try testing.expectEqual(@as(u16, 0x88a8), v.vlan.?.ethertype);
    }
    liveSet(&nl, ix, "vlan 0", .{ .vf = 1, .vlan = .{ .id = 0 } });
    try testing.expectEqual(@as(u16, 0), (try liveRead(gpa, &nl, ix, "after vlan 0", 1)).vlan.?.id);
    liveSet(&nl, ix, "tx_rate 500", .{ .vf = 1, .tx_rate = 500 });
    {
        // The kernel maps the old single rate onto the maximum.
        const v = try liveRead(gpa, &nl, ix, "after tx_rate", 1);
        try testing.expectEqual(@as(?u32, 500), v.tx_rate);
        try testing.expectEqual(@as(?u32, 500), v.max_tx_rate);
    }
    liveSet(&nl, ix, "max_tx_rate 1000", .{ .vf = 1, .max_tx_rate = 1000 });
    try testing.expectEqual(@as(?u32, 1000), (try liveRead(gpa, &nl, ix, "after max_tx_rate", 1)).max_tx_rate);
    liveSet(&nl, ix, "min_tx_rate 100 max 1000", .{ .vf = 1, .min_tx_rate = 100, .max_tx_rate = 1000 });
    {
        const v = try liveRead(gpa, &nl, ix, "after min+max", 1);
        try testing.expectEqual(@as(?u32, 100), v.min_tx_rate);
        try testing.expectEqual(@as(?u32, 1000), v.max_tx_rate);
    }
    liveSet(&nl, ix, "spoofchk on", .{ .vf = 1, .spoofchk = true });
    try testing.expectEqual(@as(?bool, true), (try liveRead(gpa, &nl, ix, "after spoofchk", 1)).spoofchk);
    liveSet(&nl, ix, "state enable", .{ .vf = 1, .link_state = .enable });
    try testing.expectEqual(@as(?vf.LinkState, .enable), (try liveRead(gpa, &nl, ix, "after state enable", 1)).link_state);
    liveSet(&nl, ix, "state disable", .{ .vf = 1, .link_state = .disable });
    try testing.expectEqual(@as(?vf.LinkState, .disable), (try liveRead(gpa, &nl, ix, "after state disable", 1)).link_state);
    liveSet(&nl, ix, "state auto", .{ .vf = 1, .link_state = .auto });
    try testing.expectEqual(@as(?vf.LinkState, .auto), (try liveRead(gpa, &nl, ix, "after state auto", 1)).link_state);
    liveSet(&nl, ix, "rss_query_en on", .{ .vf = 1, .rss_query_en = true });
    try testing.expectEqual(@as(?bool, true), (try liveRead(gpa, &nl, ix, "after rss_query_en", 1)).rss_query_en);
    liveSet(&nl, ix, "trust on", .{ .vf = 1, .trust = true });
    try testing.expectEqual(@as(?bool, true), (try liveRead(gpa, &nl, ix, "after trust", 1)).trust);

    // All at once on VF 0.
    liveSet(&nl, ix, "all on vf0", .{ .vf = 0, .mac = &m2, .vlan = .{ .id = 300, .qos = 5 }, .max_tx_rate = 900, .spoofchk = true, .link_state = .disable, .rss_query_en = true, .trust = true });
    {
        const v = try liveRead(gpa, &nl, ix, "after all vf0", 0);
        try testing.expectEqualSlices(u8, &m2, v.mac.?[0..6]);
        try testing.expectEqual(@as(u16, 300), v.vlan.?.id);
        try testing.expectEqual(@as(u8, 5), v.vlan.?.qos);
        try testing.expectEqual(@as(?u32, 900), v.max_tx_rate);
        try testing.expectEqual(@as(?bool, true), v.spoofchk);
        try testing.expectEqual(@as(?vf.LinkState, .disable), v.link_state);
        try testing.expectEqual(@as(?bool, true), v.rss_query_en);
        try testing.expectEqual(@as(?bool, true), v.trust);
    }
    // VF 1 kept its own settings: a set on VF 0 does not leak.
    try testing.expectEqual(@as(?u32, 100), (try liveRead(gpa, &nl, ix, "final vf1", 1)).min_tx_rate);

    // IFLA_VF_BROADCAST by hand: RTM_NEWLINK + IFLA_VFINFO_LIST > IFLA_VF_INFO > attr 13.
    {
        var b: std.ArrayList(u8) = .empty;
        defer b.deinit(gpa);
        const seq = nl.nextSeq();
        try b.appendNTimes(gpa, 0, 32);
        std.mem.writeInt(u16, b.items[4..6], root.RTM_NEWLINK, native_endian);
        std.mem.writeInt(u16, b.items[6..8], 0x0005, native_endian); // REQUEST|ACK
        std.mem.writeInt(u32, b.items[8..12], seq, native_endian);
        std.mem.writeInt(u32, b.items[20..24], ix, native_endian);
        const outer = try codec.nestBegin(gpa, &b, vf.IFLA_VFINFO_LIST);
        const inner = try codec.nestBegin(gpa, &b, 1);
        var addr: [32]u8 = @splat(0);
        @memset(addr[0..6], 0xff);
        try codec.appendAttr(gpa, &b, 13, &addr);
        try codec.nestEnd(&b, inner);
        try codec.nestEnd(&b, outer);
        std.mem.writeInt(u32, b.items[0..4], @intCast(b.items.len), native_endian);
        dumpHex("hand-built IFLA_VF_BROADCAST request", b.items);
        if (nl.requestAck(b.items, seq)) |_| {
            std.debug.print("VFLIVE broadcast set: ok (accepted)\n", .{});
            return error.BroadcastAccepted;
        } else |err| {
            try testing.expectEqual(@as(i32, -22), nl.lastErrorCode());
            std.debug.print("VFLIVE broadcast set: {s} errno={d} ext=\"{s}\"\n", .{ @errorName(err), nl.lastErrorCode(), nl.lastErrorMessage() });
        }
        // Mixed with a real setting: does a known setting next to it still apply?
        var c: std.ArrayList(u8) = .empty;
        defer c.deinit(gpa);
        const seq2 = nl.nextSeq();
        try c.appendNTimes(gpa, 0, 32);
        std.mem.writeInt(u16, c.items[4..6], root.RTM_NEWLINK, native_endian);
        std.mem.writeInt(u16, c.items[6..8], 0x0005, native_endian);
        std.mem.writeInt(u32, c.items[8..12], seq2, native_endian);
        std.mem.writeInt(u32, c.items[20..24], ix, native_endian);
        const outer2 = try codec.nestBegin(gpa, &c, vf.IFLA_VFINFO_LIST);
        const inner2 = try codec.nestBegin(gpa, &c, 1);
        try codec.appendAttr(gpa, &c, 13, &addr);
        var tr: [8]u8 = undefined;
        std.mem.writeInt(u32, tr[0..4], 1, native_endian);
        std.mem.writeInt(u32, tr[4..8], 0, native_endian);
        try codec.appendAttr(gpa, &c, 9, &tr); // TRUST off on vf 1
        try codec.nestEnd(&c, inner2);
        try codec.nestEnd(&c, outer2);
        std.mem.writeInt(u32, c.items[0..4], @intCast(c.items.len), native_endian);
        if (nl.requestAck(c.items, seq2)) |_| {
            std.debug.print("VFLIVE broadcast+trust set: ok\n", .{});
        } else |err| {
            std.debug.print("VFLIVE broadcast+trust set: {s} errno={d} ext=\"{s}\"\n", .{ @errorName(err), nl.lastErrorCode(), nl.lastErrorMessage() });
        }
        // The refused request changed nothing, the real setting beside it included.
        try testing.expectEqual(@as(?bool, true), (try liveRead(gpa, &nl, ix, "after broadcast+trust vf1", 1)).trust);
    }
    // The reply frozen as a golden below: VF 1 with an 802.1ad VLAN.
    liveSet(&nl, ix, "vlan 200 qos 2 proto 802.1ad (again)", .{ .vf = 1, .vlan = .{ .id = 200, .qos = 2, .ethertype = 0x88a8 } });
    {
        const req = try root.builders.linkVfGet(gpa, nl.nextSeq(), ix, null);
        defer gpa.free(req);
        try nl.send(req);
        const dg = try nl.recvDatagramStrict();
        dumpHex("GETLINK reply (final)", dg);
    }
}

// ── a real kernel reply (netdevsim, Linux 6.12.96) ───────────────────────────
//
// The `RTM_NEWLINK` the kernel sent for `RTM_GETLINK` + `IFLA_EXT_MASK = 9` on
// a `netdevsim` port with two VFs, after the live test above had set them (VM
// lane, a throwaway `-snapshot` guest; netdevsim built out of tree there, see
// SPEC.md). Only two things were edited: the port's random MAC became
// 02:00:00:00:00:01 and `nlmsg_seq`/`nlmsg_pid` became 1/0. The VF addresses
// are made up (00:11:22:33:44:xx). The expected values below are what
// `ip -d link show dev eni1np1` (iproute2 6.15.0) printed for this very state:
//
//   vf 0 link/ether 00:11:22:33:44:66 brd ff:ff:ff:ff:ff:ff, vlan 300, qos 5, tx rate 900 (Mbps), max_tx_rate 900Mbps, spoof checking on, link-state disable, trust on, query_rss on
//   vf 1 link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff, vlan 200, qos 2, vlan protocol 802.1ad, tx rate 1000 (Mbps), max_tx_rate 1000Mbps, min_tx_rate 100Mbps, spoof checking on, link-state auto, trust on, query_rss on
const live_reply_hex = ("34060000100000000100000000000000000001000300000043000100000000000c000300656e69316e70310008000d00e80300000500100000000000" ++
    "050011000000000008000400dc050000080032004400000008003300ffff000008001b000000000008001e000000000008003d000000000008001f00" ++
    "0100000008002800ffff0000080029000000010008003a000000010008003f0000000100080040000000010008003b000000010008003c00ffff0000" ++
    "08002000010000000500210001000000080023000000000008002f0000000000080030000000000005002700000000000a0001000200000000010000" ++
    "0a000200ffffffffffff0000070026007031000024002400ff1040320d1b535612ad2d8d737a06f4ea78e48d1bff21f003b762066bd8afc6cc001700" ++
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004000000" ++
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
    "000000000000000000000000000000000000000064000700000000000000000000000000000000000000000000000000000000000400000000000000" ++
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
    "08001500020000008c011600c40001002800010000000000001122334466000000000000000000000000000000000000000000000000000024000d00" ++
    "ffffffffffff000000000000000000000000000000000000000000000000000010000200000000002c01000005000000100006000000000000000000" ++
    "840300000c00030000000000840300000c00040000000000010000000c00050000000000020000000c00070000000000010000000c00090000000000" ++
    "0100000018000c0014000100000000002c0100000500000081000000c400010028000100010000000011223344550000000000000000000000000000" ++
    "00000000000000000000000024000d00ffffffffffff00000000000000000000000000000000000000000000000000001000020001000000c8000000" ++
    "02000000100006000100000064000000e80300000c00030001000000e80300000c00040001000000010000000c00050001000000000000000c000700" ++
    "01000000010000000c000900010000000100000018000c001400010001000000c80000000200000088a800000c002b0005000200000000000c000600" ++
    "6e6f717565756500bc011a008c0002008800010000000000000000000000000001000000010000000100000001000000020000000000000000000000" ++
    "000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000" ++
    "0000000010270000e803000000000000000000000000000000000000010000002c010a00080001000000008014000500ffff0000750b000088840000" ++
    "e8030000f00002000000000040000000dc05000000000000010000000100000001000000ffffffffa00f0000e803000000000000803a090080510100" ++
    "0300000058020000100000000000000001000000010000000100000060ea000000000000000000000000000000000000000000000000000001000000" ++
    "000000000000000010270000e80300000100000000000000000000000100000000000000000000000100000000000000000000000000000000000000" ++
    "80ee360000000000000000000100000000000000000000000000000000000000000000000004000000000000ffff0000ffffffff0100000000000000" ++
    "000000001400070000000000000000000000000000000000050008000000000024000e00000000000000000000000000000000000000000000000000" ++
    "00000000000000000f0038006e657464657673696d3100000e0039006e657464657673696d0000002c003e800e0001006e657464657673696d000000" ++
    "0f0002006e657464657673696d310000080003000000000004004180");

test "read side: a real kernel reply with two VFs decodes to what `ip -d link show` printed" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    var live_reply: [live_reply_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&live_reply, live_reply_hex);
    var it: codec.MessageIterator = .{ .buf = &live_reply };
    const m = (try it.next()).?;
    try testing.expectEqual(root.RTM_NEWLINK, m.type);
    try testing.expect((try it.next()) == null);
    var l = try vf.parseVfList(gpa, m.payload[16..]);
    defer l.deinit(gpa);
    try testing.expectEqual(@as(u32, 2), l.num_vf);
    try testing.expectEqual(@as(usize, 2), l.vfs.len);
    const bc: [6]u8 = @splat(0xff);
    const a = l.vfs[0];
    try testing.expectEqual(@as(u32, 0), a.vf);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x66 }, a.mac.?[0..6]);
    try testing.expectEqualSlices(u8, &bc, a.broadcast.?[0..6]);
    try testing.expectEqual(@as(u16, 300), a.vlan.?.id);
    try testing.expectEqual(@as(u8, 5), a.vlan.?.qos);
    try testing.expectEqual(@as(u16, 0x8100), a.vlan.?.ethertype);
    try testing.expectEqual(@as(?u32, 900), a.tx_rate);
    try testing.expectEqual(@as(?u32, 900), a.max_tx_rate);
    try testing.expectEqual(@as(?u32, 0), a.min_tx_rate);
    try testing.expectEqual(@as(?bool, true), a.spoofchk);
    try testing.expectEqual(@as(?vf.LinkState, .disable), a.link_state);
    try testing.expectEqual(@as(?bool, true), a.trust);
    try testing.expectEqual(@as(?bool, true), a.rss_query_en);
    const b = l.vfs[1];
    try testing.expectEqual(@as(u32, 1), b.vf);
    try testing.expectEqualSlices(u8, &mac6, b.mac.?[0..6]);
    try testing.expectEqual(@as(u16, 200), b.vlan.?.id);
    try testing.expectEqual(@as(u8, 2), b.vlan.?.qos);
    try testing.expectEqual(@as(u16, 0x88a8), b.vlan.?.ethertype); // the kernel sends IFLA_VF_VLAN and the list; the list has the protocol
    try testing.expectEqual(@as(u16, 1), b.vlan_list_count);
    try testing.expectEqual(@as(?u32, 1000), b.tx_rate);
    try testing.expectEqual(@as(?u32, 1000), b.max_tx_rate);
    try testing.expectEqual(@as(?u32, 100), b.min_tx_rate);
    try testing.expectEqual(@as(?bool, true), b.spoofchk);
    try testing.expectEqual(@as(?vf.LinkState, .auto), b.link_state);
    try testing.expectEqual(@as(?bool, true), b.trust);
    try testing.expectEqual(@as(?bool, true), b.rss_query_en);
}

test "parse: the list's ethertype applies only to the same id and QoS" {
    const gpa = testing.allocator;
    var vl: [12]u8 = undefined;
    std.mem.writeInt(u32, vl[0..4], 1, native_endian);
    std.mem.writeInt(u32, vl[4..8], 100, native_endian);
    std.mem.writeInt(u32, vl[8..12], 3, native_endian);
    var entry: [16]u8 = @splat(0);
    std.mem.writeInt(u32, entry[4..8], 100, native_endian);
    std.mem.writeInt(u32, entry[8..12], 3, native_endian);
    std.mem.writeInt(u16, entry[12..14], 0x88a8, .big);
    var lst: std.ArrayList(u8) = .empty;
    defer lst.deinit(gpa);
    try codec.appendAttr(gpa, &lst, 1, &entry);
    // Same id and QoS, the list after the plain attribute, and before it.
    const after = try walk(gpa, &.{ .{ .t = 2, .d = &vl }, .{ .t = 12, .d = lst.items } });
    try testing.expectEqual(@as(u16, 0x88a8), after.vlan.?.ethertype);
    const before = try walk(gpa, &.{ .{ .t = 12, .d = lst.items }, .{ .t = 2, .d = &vl } });
    try testing.expectEqual(@as(u16, 0x88a8), before.vlan.?.ethertype);
    // A different QoS, or a different id: the plain attribute stays 802.1Q.
    std.mem.writeInt(u32, entry[8..12], 4, native_endian);
    var l2: std.ArrayList(u8) = .empty;
    defer l2.deinit(gpa);
    try codec.appendAttr(gpa, &l2, 1, &entry);
    const q = try walk(gpa, &.{ .{ .t = 2, .d = &vl }, .{ .t = 12, .d = l2.items } });
    try testing.expectEqual(@as(u16, 0x8100), q.vlan.?.ethertype);
    std.mem.writeInt(u32, entry[8..12], 3, native_endian);
    std.mem.writeInt(u32, entry[4..8], 101, native_endian);
    var l3: std.ArrayList(u8) = .empty;
    defer l3.deinit(gpa);
    try codec.appendAttr(gpa, &l3, 1, &entry);
    const d = try walk(gpa, &.{ .{ .t = 2, .d = &vl }, .{ .t = 12, .d = l3.items } });
    try testing.expectEqual(@as(u16, 0x8100), d.vlan.?.ethertype);
    try testing.expectEqual(@as(u16, 100), d.vlan.?.id);
}

test "parse: NUM_VF of the wrong width is refused, deinit leaves an empty list" {
    const gpa = testing.allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try codec.appendAttr(gpa, &buf, vf.IFLA_NUM_VF, &.{ 1, 0, 0 });
    try testing.expect(std.meta.isError(vf.parseVfList(gpa, buf.items)));
    var l = try vf.parseVfList(gpa, "");
    l.num_vf = 9;
    l.vfs = try gpa.alloc(vf.VfInfo, 2);
    l.deinit(gpa);
    try testing.expectEqual(@as(u32, 0), l.num_vf);
    try testing.expectEqual(@as(usize, 0), l.vfs.len);
}

/// `n` empty IFLA_VF_INFO entries (4 bytes each, so 4097 fit one 16-bit
/// attribute length), then `tail`.
fn manyVfs(gpa: std.mem.Allocator, buf: *std.ArrayList(u8), n: usize, tail: []const u8) !void {
    const outer = try codec.nestBegin(gpa, buf, vf.IFLA_VFINFO_LIST);
    var i: usize = 0;
    while (i < n) : (i += 1) try codec.appendAttr(gpa, buf, 1, "");
    try buf.appendSlice(gpa, tail);
    try codec.nestEnd(buf, outer);
}

test "parse: at most max_vfs entries are decoded, and the rest of the list is not even walked" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(usize, 4096), vf.max_vfs);
    for ([_]usize{ 4095, 4096, 4097 }) |n| {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try manyVfs(gpa, &buf, n, "");
        var l = try vf.parseVfList(gpa, buf.items);
        defer l.deinit(gpa);
        try testing.expectEqual(@min(n, 4096), l.vfs.len);
    }
    // A 4097th entry, then a header that claims more bytes than the list has:
    // the walk stops at the limit and never reaches the broken tail.
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try manyVfs(gpa, &buf, 4097, &.{ 200, 0, 1, 0 });
    var l = try vf.parseVfList(gpa, buf.items);
    defer l.deinit(gpa);
    try testing.expectEqual(@as(usize, 4096), l.vfs.len);
    // Exactly 4096 entries leave the tail to be read: an error.
    var buf1: std.ArrayList(u8) = .empty;
    defer buf1.deinit(gpa);
    try manyVfs(gpa, &buf1, 4096, &.{ 200, 0, 1, 0 });
    try testing.expect(std.meta.isError(vf.parseVfList(gpa, buf1.items)));
    // The same broken tail after fewer entries is an error.
    var buf2: std.ArrayList(u8) = .empty;
    defer buf2.deinit(gpa);
    try manyVfs(gpa, &buf2, 3, &.{ 200, 0, 1, 0 });
    try testing.expect(std.meta.isError(vf.parseVfList(gpa, buf2.items)));
}

test "parse: with two list entries the first one gives the ethertype" {
    const gpa = testing.allocator;
    var vl: [12]u8 = undefined;
    std.mem.writeInt(u32, vl[0..4], 1, native_endian);
    std.mem.writeInt(u32, vl[4..8], 100, native_endian);
    std.mem.writeInt(u32, vl[8..12], 3, native_endian);
    var e1: [16]u8 = @splat(0);
    std.mem.writeInt(u32, e1[4..8], 100, native_endian);
    std.mem.writeInt(u32, e1[8..12], 3, native_endian);
    std.mem.writeInt(u16, e1[12..14], 0x88a8, .big);
    var e2 = e1;
    std.mem.writeInt(u16, e2[12..14], 0x8100, .big);
    var lst: std.ArrayList(u8) = .empty;
    defer lst.deinit(gpa);
    try codec.appendAttr(gpa, &lst, 1, &e1);
    try codec.appendAttr(gpa, &lst, 1, &e2);
    const v = try walk(gpa, &.{ .{ .t = 2, .d = &vl }, .{ .t = 12, .d = lst.items } });
    try testing.expectEqual(@as(u16, 0x88a8), v.vlan.?.ethertype);
    try testing.expectEqual(@as(u16, 2), v.vlan_list_count);
    // Without the plain attribute the first entry is the VLAN.
    const w = try walk(gpa, &.{.{ .t = 12, .d = lst.items }});
    try testing.expectEqual(@as(u16, 0x88a8), w.vlan.?.ethertype);
}
