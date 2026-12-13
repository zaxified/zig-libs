// SPDX-License-Identifier: MIT
//! encap — lightweight-tunnel encapsulation of a route (`RTA_ENCAP` +
//! `RTA_ENCAP_TYPE`, `ip route add … encap mpls|seg6|seg6local …`): the
//! builders and the read-back, as pure functions over byte buffers.
//!
//! Three encapsulations are typed (MPLS, SRv6 `seg6`, SRv6 `seg6local`); any
//! other type (BPF, ILA, IP tunnel, RPL, IOAM6, …) goes through `Encap.raw`
//! with the nested attributes as the caller encoded them. Constants are the
//! kernel UAPI numbers (linux/lwtunnel.h, mpls_iptunnel.h, seg6_iptunnel.h,
//! seg6_local.h — ABI facts only, see NOTICE). Every attribute sent here was
//! diffed against iproute2 6.19.0 (`encap_test.zig` goldens).

const std = @import("std");
const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();

const codec = @import("codec.zig");
const root = @import("root.zig");
const BuildError = root.BuildError;
const Allocator = std.mem.Allocator;

/// `LWTUNNEL_ENCAP_*` (linux/lwtunnel.h): the value of `RTA_ENCAP_TYPE`.
pub const LWTUNNEL_ENCAP = struct {
    pub const NONE: u16 = 0;
    pub const MPLS: u16 = 1;
    pub const IP: u16 = 2;
    pub const ILA: u16 = 3;
    pub const IP6: u16 = 4;
    pub const SEG6: u16 = 5;
    pub const BPF: u16 = 6;
    pub const SEG6_LOCAL: u16 = 7;
    pub const RPL: u16 = 8;
    pub const IOAM6: u16 = 9;
    pub const XFRM: u16 = 10;
};

/// Attribute numbers inside the nested `RTA_ENCAP`.
const MPLS_IPTUNNEL_DST: u16 = 1;
const MPLS_IPTUNNEL_TTL: u16 = 2;
const SEG6_IPTUNNEL_SRH: u16 = 1;
const SEG6_LOCAL = struct {
    const ACTION: u16 = 1;
    const SRH: u16 = 2;
    const TABLE: u16 = 3;
    const NH4: u16 = 4;
    const NH6: u16 = 5;
    const IIF: u16 = 6;
    const OIF: u16 = 7;
    const VRFTABLE: u16 = 9;
    const COUNTERS: u16 = 10;
};
/// The counter attributes inside `SEG6_LOCAL_COUNTERS` (all u64).
const SEG6_LOCAL_CNT_PACKETS: u16 = 2;
const SEG6_LOCAL_CNT_BYTES: u16 = 3;
const SEG6_LOCAL_CNT_ERRORS: u16 = 4;

/// `MAX_NEW_LABELS` of the kernel's MPLS stack.
pub const max_mpls_labels = 30;
/// Segments in one SRH the builder accepts (the kernel's limit is a 255-byte
/// `hdrlen`, i.e. 127; 64 keeps one request well below a page).
pub const max_segments = 64;
/// How many labels / segments a read-back record keeps; the total is counted.
pub const max_info_labels = 8;
pub const max_info_segments = 8;

/// `struct ipv6_sr_hdr` is 8 bytes, a segment 16.
const srh_len = 8;
/// `SEG6_IPTUN_MODE_*`.
pub const Seg6Mode = enum(u32) { inline_ = 0, encap = 1, l2encap = 2, encap_red = 3, l2encap_red = 4 };

/// `SEG6_LOCAL_ACTION_*` (`ip route … encap seg6local action NAME`).
pub const Seg6Action = enum(u32) {
    end = 1,
    end_x = 2,
    end_t = 3,
    end_dx2 = 4,
    end_dx6 = 5,
    end_dx4 = 6,
    end_dt6 = 7,
    end_dt4 = 8,
    end_b6 = 9,
    end_b6_encaps = 10,
    end_bm = 11,
    end_s = 12,
    end_as = 13,
    end_am = 14,
    end_bpf = 15,
    end_dt46 = 16,
    _,
};

/// `encap mpls LABEL[/LABEL…] [ttl N]`.
pub const Mpls = struct {
    /// 1…`max_mpls_labels` labels, each 0…0xfffff, outermost first.
    labels: []const u32,
    ttl: ?u8 = null,
};

/// `encap seg6 mode MODE segs S1,S2,…` (the SRH is built here).
pub const Seg6 = struct {
    mode: Seg6Mode = .encap,
    /// The segments in `ip route` order (the first is the first one visited);
    /// 1…`max_segments`. In `inline_` mode the placeholder for the original
    /// destination is appended, as iproute2 does, so a dump shows one more.
    segments: []const [16]u8,
    /// `ipv6_sr_hdr.tag`.
    tag: u16 = 0,
};

/// `encap seg6local action A [option]` — only the options that action takes.
pub const Seg6Local = struct {
    action: Seg6Action,
    /// `srh segs S1,S2` (End.B6, End.B6.Encaps); `End.B6` appends the
    /// placeholder segment like `Seg6.inline_`.
    srh: ?[]const [16]u8 = null,
    /// `table N` (End.T, End.DT6, End.DT46…).
    table: ?u32 = null,
    nh4: ?[4]u8 = null,
    nh6: ?[16]u8 = null,
    /// `iif` / `oif` interface indexes.
    iif: ?u32 = null,
    oif: ?u32 = null,
    /// `vrftable N` (End.DT4, End.DT46).
    vrftable: ?u32 = null,
    /// `count`: ask for the three per-route counters.
    counters: bool = false,
};

/// The encapsulation of a route or a hop.
pub const Encap = union(enum) {
    mpls: Mpls,
    seg6: Seg6,
    seg6local: Seg6Local,
    /// Any `RTA_ENCAP_TYPE`, with the nested attributes already encoded
    /// (`attrs` must be a well-formed attribute list; e.g. `encap bpf`).
    raw: struct { encap_type: u16, attrs: []const u8 },
};

// ── building ────────────────────────────────────────────────────────────────

fn checkSegments(segs: []const [16]u8) BuildError!void {
    if (segs.len == 0 or segs.len > max_segments) return error.InvalidEncap;
}

/// Check an `Encap` without building it. A raw attribute list too long for
/// the nest (or, in a hop, for `rtnh_len`) is `error.AttrTooLong` from the
/// builder, not from here.
pub fn check(e: Encap) BuildError!void {
    switch (e) {
        .mpls => |m| {
            if (m.labels.len == 0 or m.labels.len > max_mpls_labels) return error.InvalidEncap;
            for (m.labels) |l| if (l > 0xfffff) return error.InvalidEncap;
        },
        .seg6 => |s| try checkSegments(s.segments),
        .seg6local => |l| {
            if (l.srh) |s| try checkSegments(s);
        },
        .raw => |r| {
            var it: codec.AttrIterator = .{ .buf = r.attrs };
            while (it.next() catch return error.InvalidEncap) |_| {}
        },
    }
}

fn encapType(e: Encap) u16 {
    return switch (e) {
        .mpls => LWTUNNEL_ENCAP.MPLS,
        .seg6 => LWTUNNEL_ENCAP.SEG6,
        .seg6local => LWTUNNEL_ENCAP.SEG6_LOCAL,
        .raw => |r| r.encap_type,
    };
}

/// Append an SRH (`struct ipv6_sr_hdr` + the segments in wire order, i.e.
/// reversed) for `segs` given in `ip route` order; `placeholder` adds the
/// zero segment of the original destination at the end of `segs`.
fn appendSrh(gpa: Allocator, buf: *std.ArrayList(u8), segs: []const [16]u8, placeholder: bool, tag: u16) BuildError!void {
    const n = segs.len + @intFromBool(placeholder);
    var hdr: [srh_len]u8 = @splat(0);
    hdr[1] = @intCast(2 * n); // hdr_ext_len: 8-byte units without the first 8
    hdr[2] = 4; // IPV6_SRCRT_TYPE_4
    hdr[3] = @intCast(n - 1); // segments_left
    hdr[4] = @intCast(n - 1); // first_segment (last_entry)
    std.mem.writeInt(u16, hdr[6..8], tag, .big);
    try buf.appendSlice(gpa, &hdr);
    if (placeholder) try buf.appendNTimes(gpa, 0, 16);
    var i = segs.len;
    while (i > 0) {
        i -= 1;
        try buf.appendSlice(gpa, &segs[i]);
    }
}

/// Append `RTA_ENCAP` (nested) and `RTA_ENCAP_TYPE` for `e` — in that order,
/// which is iproute2's.
pub fn appendEncap(gpa: Allocator, list: *std.ArrayList(u8), e: Encap) BuildError!void {
    try check(e);
    const nest = try codec.nestBegin(gpa, list, root.RTA.ENCAP | codec.NLA_F_NESTED);
    switch (e) {
        .mpls => |m| {
            var stack: [max_mpls_labels * 4]u8 = undefined;
            for (m.labels, 0..) |l, i| {
                const bos: u32 = if (i + 1 == m.labels.len) 0x100 else 0;
                std.mem.writeInt(u32, stack[i * 4 ..][0..4], (l << 12) | bos, .big);
            }
            try codec.appendAttr(gpa, list, MPLS_IPTUNNEL_DST, stack[0 .. m.labels.len * 4]);
            if (m.ttl) |t| try codec.appendAttrU8(gpa, list, MPLS_IPTUNNEL_TTL, t);
        },
        .seg6 => |s| {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(gpa);
            var mode: [4]u8 = undefined;
            std.mem.writeInt(u32, &mode, @backingInt(s.mode), native_endian);
            try buf.appendSlice(gpa, &mode);
            try appendSrh(gpa, &buf, s.segments, s.mode == .inline_, s.tag);
            try codec.appendAttr(gpa, list, SEG6_IPTUNNEL_SRH, buf.items);
        },
        .seg6local => |l| {
            try codec.appendAttrU32(gpa, list, SEG6_LOCAL.ACTION, @backingInt(l.action));
            if (l.srh) |segs| {
                var buf: std.ArrayList(u8) = .empty;
                defer buf.deinit(gpa);
                try appendSrh(gpa, &buf, segs, l.action == .end_b6, 0);
                try codec.appendAttr(gpa, list, SEG6_LOCAL.SRH, buf.items);
            }
            if (l.table) |v| try codec.appendAttrU32(gpa, list, SEG6_LOCAL.TABLE, v);
            if (l.nh4) |v| try codec.appendAttr(gpa, list, SEG6_LOCAL.NH4, &v);
            if (l.nh6) |v| try codec.appendAttr(gpa, list, SEG6_LOCAL.NH6, &v);
            if (l.iif) |v| try codec.appendAttrU32(gpa, list, SEG6_LOCAL.IIF, v);
            if (l.oif) |v| try codec.appendAttrU32(gpa, list, SEG6_LOCAL.OIF, v);
            if (l.vrftable) |v| try codec.appendAttrU32(gpa, list, SEG6_LOCAL.VRFTABLE, v);
            if (l.counters) {
                const cn = try codec.nestBegin(gpa, list, SEG6_LOCAL.COUNTERS | codec.NLA_F_NESTED);
                for ([_]u16{ SEG6_LOCAL_CNT_PACKETS, SEG6_LOCAL_CNT_BYTES, SEG6_LOCAL_CNT_ERRORS }) |t|
                    try codec.appendAttrU64(gpa, list, t, 0);
                try codec.nestEnd(list, cn);
            }
        },
        .raw => |r| try list.appendSlice(gpa, r.attrs),
    }
    try codec.nestEnd(list, nest);
    try codec.appendAttrU16(gpa, list, root.RTA.ENCAP_TYPE, encapType(e));
}

// ── reading ─────────────────────────────────────────────────────────────────

pub const MplsInfo = struct {
    /// The first `max_info_labels` label values (outermost first); `count` is the total.
    labels: [max_info_labels]u32 = @splat(0),
    count: u16 = 0,
    ttl: ?u8 = null,

    pub fn labelSlice(m: *const MplsInfo) []const u32 {
        return m.labels[0..@min(m.count, max_info_labels)];
    }
};

pub const Seg6Info = struct {
    mode: u32 = 0,
    /// The first `max_info_segments` segments in `ip route` order (the reverse
    /// of the wire); `count` is the total, placeholder included.
    segments: [max_info_segments][16]u8 = @splat(@splat(0)),
    count: u16 = 0,
    tag: u16 = 0,

    pub fn segmentSlice(s: *const Seg6Info) []const [16]u8 {
        return s.segments[0..@min(s.count, max_info_segments)];
    }
};

pub const Seg6LocalInfo = struct {
    action: u32 = 0,
    table: ?u32 = null,
    nh4: ?[4]u8 = null,
    nh6: ?[16]u8 = null,
    iif: ?u32 = null,
    oif: ?u32 = null,
    vrftable: ?u32 = null,
    /// An `SRH` attribute is present (End.B6…); its segments are not decoded.
    has_srh: bool = false,
    counters: bool = false,
};

/// What `RTA_ENCAP` of a route or hop said.
pub const EncapInfo = union(enum) {
    none,
    mpls: MplsInfo,
    seg6: Seg6Info,
    seg6local: Seg6LocalInfo,
    /// A type this module does not decode (the `RTA_ENCAP_TYPE` value).
    other: u16,
};

/// Decode `RTA_ENCAP_TYPE` + the payload of `RTA_ENCAP`. Never fails: a
/// malformed payload decodes to what could be read (`EncapInfo.other` when
/// the type is unknown or the payload useless), never an error.
pub fn parseEncap(encap_type: u16, payload: []const u8) EncapInfo {
    switch (encap_type) {
        LWTUNNEL_ENCAP.NONE => return .none,
        LWTUNNEL_ENCAP.MPLS => {
            var m: MplsInfo = .{};
            var it: codec.AttrIterator = .{ .buf = payload };
            while (it.next() catch null) |a| switch (a.type) {
                MPLS_IPTUNNEL_DST => {
                    const n = a.data.len / 4;
                    m.count = @intCast(@min(n, std.math.maxInt(u16)));
                    for (0..@min(n, max_info_labels)) |i|
                        m.labels[i] = std.mem.readInt(u32, a.data[i * 4 ..][0..4], .big) >> 12;
                },
                MPLS_IPTUNNEL_TTL => m.ttl = a.asU8() catch null,
                else => {},
            };
            return .{ .mpls = m };
        },
        LWTUNNEL_ENCAP.SEG6 => {
            var s: Seg6Info = .{};
            var it: codec.AttrIterator = .{ .buf = payload };
            while (it.next() catch null) |a| if (a.type == SEG6_IPTUNNEL_SRH and a.data.len >= 4 + srh_len) {
                s.mode = std.mem.readInt(u32, a.data[0..4], native_endian);
                readSrh(a.data[4..], &s.segments, &s.count, &s.tag);
            };
            return .{ .seg6 = s };
        },
        LWTUNNEL_ENCAP.SEG6_LOCAL => {
            var l: Seg6LocalInfo = .{};
            var it: codec.AttrIterator = .{ .buf = payload };
            while (it.next() catch null) |a| switch (a.type) {
                SEG6_LOCAL.ACTION => l.action = a.asU32() catch 0,
                SEG6_LOCAL.SRH => l.has_srh = true,
                SEG6_LOCAL.TABLE => l.table = a.asU32() catch null,
                SEG6_LOCAL.NH4 => if (a.data.len == 4) {
                    l.nh4 = a.data[0..4].*;
                },
                SEG6_LOCAL.NH6 => if (a.data.len == 16) {
                    l.nh6 = a.data[0..16].*;
                },
                SEG6_LOCAL.IIF => l.iif = a.asU32() catch null,
                SEG6_LOCAL.OIF => l.oif = a.asU32() catch null,
                SEG6_LOCAL.VRFTABLE => l.vrftable = a.asU32() catch null,
                SEG6_LOCAL.COUNTERS => l.counters = true,
                else => {},
            };
            return .{ .seg6local = l };
        },
        else => return .{ .other = encap_type },
    }
}

/// Decode an SRH: `data` = `struct ipv6_sr_hdr` + segments. The segment count
/// comes from the bytes that are actually there, not from `hdr_ext_len`.
fn readSrh(data: []const u8, segs: *[max_info_segments][16]u8, count: *u16, tag: *u16) void {
    tag.* = std.mem.readInt(u16, data[6..8], .big);
    const n = (data.len - srh_len) / 16;
    count.* = @intCast(@min(n, std.math.maxInt(u16)));
    for (0..@min(n, max_info_segments)) |i| {
        const wire = n - 1 - i; // reversed: ip order
        segs[i] = data[srh_len + wire * 16 ..][0..16].*;
    }
}
