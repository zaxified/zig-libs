// SPDX-License-Identifier: MIT
//! vf — SR-IOV virtual-function settings of a physical function's link
//! (`ip link set dev PF vf N mac|vlan|qos|rate|spoofchk|state|trust|…`):
//! `IFLA_VFINFO_LIST` > `IFLA_VF_INFO` > `IFLA_VF_*` (linux/if_link.h — ABI
//! facts only, see NOTICE), builder and decoder as pure functions.
//!
//! The kernel only honours these on a device whose driver has SR-IOV ops; the
//! live round trip ran on `netdevsim` in the VM lane (see SPEC). The request
//! bytes are diffed against iproute2 6.19.0 and a real reply is frozen
//! (`vf_test.zig`).

const std = @import("std");
const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();

const codec = @import("codec.zig");
const root = @import("root.zig");
const BuildError = root.BuildError;
const Allocator = std.mem.Allocator;

pub const IFLA_VFINFO_LIST: u16 = 22;
pub const IFLA_NUM_VF: u16 = 21;
const IFLA_VF_INFO: u16 = 1;
/// Attribute numbers inside `IFLA_VF_INFO`.
const IFLA_VF = struct {
    const MAC: u16 = 1;
    const VLAN: u16 = 2;
    const TX_RATE: u16 = 3;
    const SPOOFCHK: u16 = 4;
    const LINK_STATE: u16 = 5;
    const RATE: u16 = 6;
    const RSS_QUERY_EN: u16 = 7;
    const TRUST: u16 = 9;
    const VLAN_LIST: u16 = 12;
    const BROADCAST: u16 = 13;
};
const IFLA_VF_VLAN_INFO: u16 = 1;
/// `struct ifla_vf_mac` / `ifla_vf_broadcast` (reported only) carry a 32-byte address field.
pub const vf_addr_len = 32;
pub const max_vlan = 4095;

/// `IFLA_VF_LINK_STATE_*`.
pub const LinkState = enum(u32) { auto = 0, enable = 1, disable = 2, _ };

/// One virtual function to configure; `null` leaves a setting alone.
pub const VfSpec = struct {
    /// The VF index (`vf N`).
    vf: u32,
    /// The VF's link-layer address, 1…32 bytes (`mac`).
    mac: ?[]const u8 = null,
    /// `vlan N [qos Q] [proto P]`: VLAN id 0…4095 (0 removes), qos 0…7.
    /// `ethertype` `0x88a8` goes through `IFLA_VF_VLAN_LIST` (as iproute2
    /// does); `0x8100` or null through `IFLA_VF_VLAN`.
    vlan: ?Vlan = null,
    /// `rate N`: the old single maximum, Mbit/s (`IFLA_VF_TX_RATE`).
    tx_rate: ?u32 = null,
    /// `min_tx_rate` / `max_tx_rate`, Mbit/s (`IFLA_VF_RATE`; a missing one is 0).
    min_tx_rate: ?u32 = null,
    max_tx_rate: ?u32 = null,
    spoofchk: ?bool = null,
    link_state: ?LinkState = null,
    /// `query_rss on|off`.
    rss_query_en: ?bool = null,
    trust: ?bool = null,
    // No `broadcast`: `IFLA_VF_BROADCAST` is report-only (`VfInfo.broadcast`).
    // The kernel's `do_setvfinfo` has no case for it and iproute2 has no
    // option to set it, so a field here would be accepted and do nothing.

    pub const Vlan = struct {
        id: u16,
        qos: u8 = 0,
        /// 0x8100 (default) or 0x88a8.
        ethertype: u16 = 0x8100,
    };
};

/// Refuse what the kernel would: an address of 0 or more than 32 bytes, a VLAN
/// above 4095, a QoS above 7, an ethertype other than 802.1Q / 802.1ad, or a
/// spec that sets nothing.
pub fn check(s: VfSpec) BuildError!void {
    if (s.mac) |m| if (m.len == 0 or m.len > vf_addr_len) return error.InvalidLinkAddress;
    if (s.vlan) |v| {
        if (v.id > max_vlan or v.qos > 7) return error.InvalidVf;
        if (v.ethertype != 0x8100 and v.ethertype != 0x88a8) return error.InvalidVf;
    }
    if (s.mac == null and s.vlan == null and s.tx_rate == null and s.min_tx_rate == null and
        s.max_tx_rate == null and s.spoofchk == null and s.link_state == null and
        s.rss_query_en == null and s.trust == null) return error.NothingToChange;
}

fn u32s(comptime n: usize, vals: [n]u32) [n * 4]u8 {
    var out: [n * 4]u8 = undefined;
    inline for (vals, 0..) |v, i| std.mem.writeInt(u32, out[i * 4 ..][0..4], v, native_endian);
    return out;
}

/// Append `IFLA_VFINFO_LIST` for `s`: one `IFLA_VF_INFO` with the settings in
/// the order of the attribute numbers.
pub fn appendVfInfoList(gpa: Allocator, list: *std.ArrayList(u8), s: VfSpec) BuildError!void {
    try check(s);
    const outer = try codec.nestBegin(gpa, list, IFLA_VFINFO_LIST);
    const inner = try codec.nestBegin(gpa, list, IFLA_VF_INFO);
    if (s.mac) |m| {
        var buf: [4 + vf_addr_len]u8 = @splat(0);
        std.mem.writeInt(u32, buf[0..4], s.vf, native_endian);
        @memcpy(buf[4..][0..m.len], m);
        try codec.appendAttr(gpa, list, IFLA_VF.MAC, &buf);
    }
    if (s.vlan) |v| {
        if (v.ethertype == 0x88a8) {
            const lst = try codec.nestBegin(gpa, list, IFLA_VF.VLAN_LIST);
            var buf: [16]u8 = @splat(0);
            @memcpy(buf[0..12], &u32s(3, .{ s.vf, v.id, v.qos }));
            std.mem.writeInt(u16, buf[12..14], v.ethertype, .big);
            try codec.appendAttr(gpa, list, IFLA_VF_VLAN_INFO, &buf);
            try codec.nestEnd(list, lst);
        } else {
            try codec.appendAttr(gpa, list, IFLA_VF.VLAN, &u32s(3, .{ s.vf, v.id, v.qos }));
        }
    }
    if (s.tx_rate) |r| try codec.appendAttr(gpa, list, IFLA_VF.TX_RATE, &u32s(2, .{ s.vf, r }));
    if (s.min_tx_rate != null or s.max_tx_rate != null)
        try codec.appendAttr(gpa, list, IFLA_VF.RATE, &u32s(3, .{ s.vf, s.min_tx_rate orelse 0, s.max_tx_rate orelse 0 }));
    if (s.spoofchk) |b| try codec.appendAttr(gpa, list, IFLA_VF.SPOOFCHK, &u32s(2, .{ s.vf, @intFromBool(b) }));
    if (s.link_state) |st| try codec.appendAttr(gpa, list, IFLA_VF.LINK_STATE, &u32s(2, .{ s.vf, @backingInt(st) }));
    if (s.rss_query_en) |b| try codec.appendAttr(gpa, list, IFLA_VF.RSS_QUERY_EN, &u32s(2, .{ s.vf, @intFromBool(b) }));
    if (s.trust) |b| try codec.appendAttr(gpa, list, IFLA_VF.TRUST, &u32s(2, .{ s.vf, @intFromBool(b) }));
    try codec.nestEnd(list, inner);
    try codec.nestEnd(list, outer);
}

// ── reading ─────────────────────────────────────────────────────────────────

/// One VF as the kernel reports it in `IFLA_VFINFO_LIST` (a setting the driver
/// does not report stays null).
pub const VfInfo = struct {
    vf: u32 = 0,
    /// The 32-byte `ifla_vf_mac` field (an Ethernet address is its first 6).
    mac: ?[vf_addr_len]u8 = null,
    vlan: ?VfSpec.Vlan = null,
    /// `IFLA_VF_VLAN_LIST` entries seen (QinQ); the first one is `vlan`
    /// when `IFLA_VF_VLAN` is absent.
    vlan_list_count: u16 = 0,
    tx_rate: ?u32 = null,
    min_tx_rate: ?u32 = null,
    max_tx_rate: ?u32 = null,
    spoofchk: ?bool = null,
    link_state: ?LinkState = null,
    rss_query_en: ?bool = null,
    trust: ?bool = null,
    broadcast: ?[vf_addr_len]u8 = null,
};

/// `RTEXT_FILTER_*` bits of `IFLA_EXT_MASK` (linux/rtnetlink.h).
pub const RTEXT_FILTER_VF: u32 = 1;
pub const RTEXT_FILTER_SKIP_STATS: u32 = 8;
/// `IFLA_EXT_MASK`.
pub const IFLA_EXT_MASK: u16 = 29;
/// Most VFs one `linkVfs` reply is decoded into; more are ignored (the
/// kernel's own limit is far below, `IFLA_NUM_VF` still reports the real count).
pub const max_vfs: usize = 4096;

/// The VF view of one link reply: `IFLA_NUM_VF` and the `IFLA_VFINFO_LIST`.
pub const VfList = struct {
    /// `IFLA_NUM_VF` (0 when the attribute is absent).
    num_vf: u32 = 0,
    vfs: []VfInfo = &.{},

    pub fn deinit(self: *VfList, gpa: std.mem.Allocator) void {
        gpa.free(self.vfs);
        self.* = .{};
    }
};

/// Decode the attributes of one `RTM_NEWLINK` (the bytes after the
/// `ifinfomsg`) into its VF list. Bounded by `max_vfs`.
pub fn parseVfList(gpa: std.mem.Allocator, attrs: []const u8) (codec.Error || error{OutOfMemory})!VfList {
    var out: std.ArrayList(VfInfo) = .empty;
    errdefer out.deinit(gpa);
    var n: u32 = 0;
    var it: codec.AttrIterator = .{ .buf = attrs };
    while (try it.next()) |a| switch (a.type) {
        IFLA_NUM_VF => n = try a.asU32(),
        IFLA_VFINFO_LIST => {
            var vi = VfIterator.init(a.data);
            while (try vi.next()) |v| {
                if (out.items.len >= max_vfs) break;
                try out.append(gpa, v);
            }
        },
        else => {},
    };
    return .{ .num_vf = n, .vfs = try out.toOwnedSlice(gpa) };
}

/// Walks the payload of `IFLA_VFINFO_LIST`; each step is one `IFLA_VF_INFO`.
/// A malformed inner attribute (wrong width) is skipped, a malformed frame
/// ends the walk with the codec's error.
pub const VfIterator = struct {
    it: codec.AttrIterator,

    pub fn init(list_payload: []const u8) VfIterator {
        return .{ .it = .{ .buf = list_payload } };
    }

    pub fn next(self: *VfIterator) codec.Error!?VfInfo {
        while (try self.it.next()) |a| {
            if (a.type != IFLA_VF_INFO) continue;
            var v: VfInfo = .{};
            var inner = a.nested();
            var first_listed: ?VfSpec.Vlan = null;
            while (try inner.next()) |x| readOne(&v, x, &first_listed);
            // A kernel reports the same VLAN twice: `IFLA_VF_VLAN` (id and QoS
            // only) and `IFLA_VF_VLAN_LIST` (with the ethertype). When the list's
            // first entry names the same id and QoS, its ethertype is the VF's
            // (seen on netdevsim: an 802.1ad VLAN reads back as 0x88a8).
            if (v.vlan) |*p| {
                if (first_listed) |l| if (l.id == p.id and l.qos == p.qos) {
                    p.ethertype = l.ethertype;
                };
            }
            return v;
        }
        return null;
    }
};

fn word(d: []const u8, i: usize) u32 {
    return std.mem.readInt(u32, d[i * 4 ..][0..4], native_endian);
}

fn readOne(v: *VfInfo, x: codec.Attr, first_listed: *?VfSpec.Vlan) void {
    const d = x.data;
    switch (x.type) {
        IFLA_VF.MAC => if (d.len == 4 + vf_addr_len) {
            v.vf = word(d, 0);
            v.mac = d[4..][0..vf_addr_len].*;
        },
        IFLA_VF.BROADCAST => if (d.len == vf_addr_len) {
            v.broadcast = d[0..vf_addr_len].*;
        },
        IFLA_VF.VLAN => if (d.len == 12) {
            v.vf = word(d, 0);
            v.vlan = .{ .id = @truncate(word(d, 1)), .qos = @truncate(word(d, 2)) };
        },
        IFLA_VF.VLAN_LIST => {
            var it = x.nested();
            while (it.next() catch null) |e| if (e.type == IFLA_VF_VLAN_INFO and e.data.len >= 14) {
                v.vlan_list_count +|= 1;
                const entry: VfSpec.Vlan = .{
                    .id = @truncate(word(e.data, 1)),
                    .qos = @truncate(word(e.data, 2)),
                    .ethertype = std.mem.readInt(u16, e.data[12..14], .big),
                };
                if (first_listed.* == null) first_listed.* = entry;
                if (v.vlan == null) v.vlan = entry;
            };
        },
        IFLA_VF.TX_RATE => if (d.len == 8) {
            v.vf = word(d, 0);
            v.tx_rate = word(d, 1);
        },
        IFLA_VF.RATE => if (d.len == 12) {
            v.vf = word(d, 0);
            v.min_tx_rate = word(d, 1);
            v.max_tx_rate = word(d, 2);
        },
        IFLA_VF.SPOOFCHK => if (d.len == 8) {
            v.vf = word(d, 0);
            v.spoofchk = word(d, 1) != 0;
        },
        IFLA_VF.LINK_STATE => if (d.len == 8) {
            v.vf = word(d, 0);
            v.link_state = @fromBackingInt(@intCast(word(d, 1)));
        },
        IFLA_VF.RSS_QUERY_EN => if (d.len == 8) {
            v.vf = word(d, 0);
            v.rss_query_en = word(d, 1) != 0;
        },
        IFLA_VF.TRUST => if (d.len == 8) {
            v.vf = word(d, 0);
            v.trust = word(d, 1) != 0;
        },
        else => {},
    }
}
