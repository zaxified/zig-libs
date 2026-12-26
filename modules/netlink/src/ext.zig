// SPDX-License-Identifier: MIT
//! ext — the rtnetlink surface added on 2026-11-02 for survey parity with
//! iproute2 / vishvananda-netlink / rust-netlink: multipath routes and route
//! metrics, nexthop objects (`ip nexthop`), the link kinds beyond veth/VLAN
//! (vxlan, macvlan/macvtap, ipvlan/ipvtap, vrf, bond, gre/gretap, ipip/sit,
//! geneve, plus a raw escape hatch for any other kind), and the read-back of
//! each kind's `IFLA_INFO_DATA` (including the bridge device's own options).
//!
//! Like `bridge.zig` this is a pure builder/parser layer: functions over byte
//! buffers, no I/O. The `Socket` methods that send them live in `root.zig`.
//! Constants are the kernel UAPI numbers (linux/if_link.h, if_tunnel.h,
//! rtnetlink.h, nexthop.h — ABI facts only, see NOTICE).
//!
//! Everything that parses kernel bytes is bounds-checked and fuzzed
//! (`NETLINK_FUZZ`, harness `netlink-ext`); every builder returns an error for
//! a spec the kernel could only mis-read, never asserts.

const std = @import("std");
const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();

const codec = @import("codec.zig");
const root = @import("root.zig");
const encap = @import("encap.zig");
const BuildError = root.BuildError;
const Allocator = std.mem.Allocator;

// ── kernel UAPI constants ───────────────────────────────────────────────────

/// Nexthop object messages (linux/rtnetlink.h).
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;
/// Resilient-group bucket messages (linux/rtnetlink.h).
pub const RTM_NEWNEXTHOPBUCKET: u16 = 116;
pub const RTM_DELNEXTHOPBUCKET: u16 = 117;
pub const RTM_GETNEXTHOPBUCKET: u16 = 118;

/// `struct nhmsg` (linux/nexthop.h): family, scope, protocol, resvd (u8
/// each), flags (u32).
pub const nhmsg_len = 8;

/// `RTA_*` additions (linux/rtnetlink.h).
pub const RTA_NH_ID: u16 = 30;

/// `RTAX_*` (linux/rtnetlink.h) — inside `RTA_METRICS`.
pub const RTAX = struct {
    pub const MTU: u16 = 2;
    pub const ADVMSS: u16 = 8;
    pub const HOPLIMIT: u16 = 10;
};

/// `RTNH_F_*` — `rtnexthop.rtnh_flags` and `nhmsg.nh_flags`.
pub const RTNH_F = struct {
    pub const DEAD: u8 = 1;
    pub const PERVASIVE: u8 = 2;
    pub const ONLINK: u8 = 4;
    pub const OFFLOAD: u8 = 8;
    pub const LINKDOWN: u8 = 16;
    pub const UNRESOLVED: u8 = 32;
};

/// `NHA_*` (linux/nexthop.h).
pub const NHA = struct {
    pub const ID: u16 = 1;
    pub const GROUP: u16 = 2;
    pub const GROUP_TYPE: u16 = 3;
    pub const BLACKHOLE: u16 = 4;
    pub const OIF: u16 = 5;
    pub const GATEWAY: u16 = 6;
    pub const MASTER: u16 = 10;
    pub const FDB: u16 = 11;
    pub const RES_GROUP: u16 = 12;
    pub const RES_BUCKET: u16 = 13;
    pub const OP_FLAGS: u16 = 14;
};

/// `NHA_OP_FLAG_*` (linux/nexthop.h): the bits of `NHA_OP_FLAGS`.
pub const NHA_OP_FLAG = struct {
    /// Ask for the group's per-member packet counters (`ip -s nexthop show`).
    pub const DUMP_STATS: u32 = 1 << 0;
    pub const DUMP_HW_STATS: u32 = 1 << 1;
    /// Set by the kernel in a response: the reserved fields of `nexthop_grp` are cleared.
    pub const RESP_GRP_RESVD_0: u32 = 1 << 31;
};

/// `NHA_RES_GROUP_*`.
const NHA_RES_GROUP = struct {
    const BUCKETS: u16 = 1;
    const IDLE_TIMER: u16 = 2;
    const UNBALANCED_TIMER: u16 = 3;
    const UNBALANCED_TIME: u16 = 4;
};

/// `NHA_RES_BUCKET_*`.
const NHA_RES_BUCKET = struct {
    const INDEX: u16 = 1;
    const IDLE_TIME: u16 = 2;
    const NH_ID: u16 = 3;
};

pub const IFLA_VXLAN = struct {
    pub const ID: u16 = 1;
    pub const GROUP: u16 = 2;
    pub const LINK: u16 = 3;
    pub const LOCAL: u16 = 4;
    pub const TTL: u16 = 5;
    pub const TOS: u16 = 6;
    pub const LEARNING: u16 = 7;
    pub const AGEING: u16 = 8;
    pub const PORT: u16 = 15;
    pub const GROUP6: u16 = 16;
    pub const LOCAL6: u16 = 17;
    pub const UDP_CSUM: u16 = 18;
};

pub const IFLA_MACVLAN = struct {
    pub const MODE: u16 = 1;
    pub const FLAGS: u16 = 2;
};

pub const IFLA_IPVLAN = struct {
    pub const MODE: u16 = 1;
    pub const FLAGS: u16 = 2;
};

pub const IFLA_VRF = struct {
    pub const TABLE: u16 = 1;
};

pub const IFLA_BOND = struct {
    pub const MODE: u16 = 1;
    pub const MIIMON: u16 = 3;
    pub const UPDELAY: u16 = 4;
    pub const DOWNDELAY: u16 = 5;
    pub const PRIMARY: u16 = 11;
    pub const PRIMARY_RESELECT: u16 = 12;
    pub const FAIL_OVER_MAC: u16 = 13;
    pub const XMIT_HASH_POLICY: u16 = 14;
    pub const RESEND_IGMP: u16 = 15;
    pub const NUM_PEER_NOTIF: u16 = 16;
    pub const ALL_SLAVES_ACTIVE: u16 = 17;
    pub const MIN_LINKS: u16 = 18;
    pub const LP_INTERVAL: u16 = 19;
    pub const PACKETS_PER_SLAVE: u16 = 20;
    pub const AD_LACP_RATE: u16 = 21;
    pub const AD_SELECT: u16 = 22;
    pub const AD_ACTOR_SYS_PRIO: u16 = 24;
    pub const AD_USER_PORT_KEY: u16 = 25;
    pub const TLB_DYNAMIC_LB: u16 = 27;
    pub const PEER_NOTIF_DELAY: u16 = 28;
    /// Linux 5.15.
    pub const AD_LACP_ACTIVE: u16 = 29;
    /// Linux 6.9.
    pub const COUPLED_CONTROL: u16 = 32;
    /// Linux 6.17.
    pub const BROADCAST_NEIGH: u16 = 33;
    /// Linux 7.2.
    pub const LACP_STRICT: u16 = 34;
};

/// `IFLA_GRE_*` (linux/if_tunnel.h).
pub const IFLA_GRE = struct {
    pub const LINK: u16 = 1;
    pub const IFLAGS: u16 = 2;
    pub const OFLAGS: u16 = 3;
    pub const IKEY: u16 = 4;
    pub const OKEY: u16 = 5;
    pub const LOCAL: u16 = 6;
    pub const REMOTE: u16 = 7;
    pub const TTL: u16 = 8;
    pub const TOS: u16 = 9;
    pub const PMTUDISC: u16 = 10;
    pub const ENCAP_TYPE: u16 = 14;
    pub const ENCAP_FLAGS: u16 = 15;
    pub const ENCAP_SPORT: u16 = 16;
    pub const ENCAP_DPORT: u16 = 17;
    pub const COLLECT_METADATA: u16 = 18;
    pub const IGNORE_DF: u16 = 19;
    pub const FWMARK: u16 = 20;
    pub const ERSPAN_INDEX: u16 = 21;
    pub const ERSPAN_VER: u16 = 22;
    pub const ERSPAN_DIR: u16 = 23;
    pub const ERSPAN_HWID: u16 = 24;
};

/// `GRE_KEY` (linux/if_tunnel.h), the host-order value of the big-endian flag.
pub const GRE_KEY: u16 = 0x2000;
/// `GRE_SEQ` (linux/if_tunnel.h), likewise.
pub const GRE_SEQ: u16 = 0x1000;

/// `IFLA_IPTUN_*` (linux/if_tunnel.h) — ipip and sit.
pub const IFLA_IPTUN = struct {
    pub const LINK: u16 = 1;
    pub const LOCAL: u16 = 2;
    pub const REMOTE: u16 = 3;
    pub const TTL: u16 = 4;
    pub const TOS: u16 = 5;
    pub const PMTUDISC: u16 = 10;
    pub const ENCAP_TYPE: u16 = 15;
    pub const ENCAP_FLAGS: u16 = 16;
    pub const ENCAP_SPORT: u16 = 17;
    pub const ENCAP_DPORT: u16 = 18;
    pub const COLLECT_METADATA: u16 = 19;
};

/// `TUNNEL_ENCAP_*` (linux/if_tunnel.h) of the IP tunnels. The kernel's fourth
/// value, MPLS, belongs to lightweight tunnels and is refused by these devices.
pub const TunnelEncapType = enum(u16) { none = 0, fou = 1, gue = 2 };

/// `TUNNEL_ENCAP_FLAG_*`.
pub const TUNNEL_ENCAP_FLAG = struct {
    pub const CSUM: u16 = 1 << 0;
    pub const CSUM6: u16 = 1 << 1;
    pub const REMCSUM: u16 = 1 << 2;
};

/// `encap fou|gue|none [encap-sport P|auto] [encap-dport P] [encap-csum]
/// [encap-csum6] [encap-remcsum]` of `ip link add … type gre|ipip|sit|ip6tnl`.
/// All four attributes are sent, as `ip` does; a null port is 0 (the kernel
/// picks the source port, "auto"). Needs the kernel's `fou` module for
/// `fou`/`gue`: without it the kernel answers EINVAL.
pub const TunnelEncap = struct {
    kind: TunnelEncapType,
    sport: ?u16 = null,
    dport: ?u16 = null,
    csum: bool = false,
    csum6: bool = false,
    remcsum: bool = false,
};

/// `IFLA_GRE_ERSPAN_*`: `erspan_ver 0|1|2 [erspan INDEX] [erspan_dir
/// ingress|egress] [erspan_hwid ID]`. Version 1 takes the index (20 bits),
/// version 2 the direction and the 6-bit hardware id; version 0 none.
pub const ErspanDir = enum(u8) { ingress = 0, egress = 1 };
pub const Erspan = struct {
    version: u8,
    index: ?u32 = null,
    dir: ?ErspanDir = null,
    hwid: ?u8 = null,
};

pub const IFLA_GENEVE = struct {
    pub const ID: u16 = 1;
    pub const REMOTE: u16 = 2;
    pub const TTL: u16 = 3;
    pub const TOS: u16 = 4;
    pub const PORT: u16 = 5;
    pub const REMOTE6: u16 = 7;
    pub const UDP_CSUM: u16 = 8;
};

/// `IFLA_GRE_*` beyond the IPv4 set, used by ip6gre/ip6gretap
/// (linux/if_tunnel.h).
pub const IFLA_GRE6 = struct {
    pub const ENCAP_LIMIT: u16 = 11;
    pub const FLOWINFO: u16 = 12;
    pub const FLAGS: u16 = 13;
    pub const FWMARK: u16 = 20;
};

/// `IFLA_IPTUN_*` beyond the IPv4 set, used by ip6tnl (linux/if_tunnel.h).
pub const IFLA_IP6TNL = struct {
    pub const ENCAP_LIMIT: u16 = 6;
    pub const FLOWINFO: u16 = 7;
    pub const FLAGS: u16 = 8;
    pub const PROTO: u16 = 9;
    pub const FWMARK: u16 = 20;
};

/// `IP6_TNL_F_*` (linux/ip6_tunnel.h): `IFLA_GRE_FLAGS` / `IFLA_IPTUN_FLAGS`
/// of the IPv6 tunnels.
pub const IP6_TNL_F = struct {
    pub const IGN_ENCAP_LIMIT: u32 = 0x1;
    pub const USE_ORIG_TCLASS: u32 = 0x2;
    pub const USE_ORIG_FLOWLABEL: u32 = 0x4;
    pub const MIP6_DEV: u32 = 0x8;
    pub const RCV_DSCP_COPY: u32 = 0x10;
    pub const USE_ORIG_FWMARK: u32 = 0x20;
    pub const ALLOW_LOCAL_REMOTE: u32 = 0x40;
};

/// `IFLA_VTI_*` (linux/if_tunnel.h) — vti and vti6.
pub const IFLA_VTI = struct {
    pub const LINK: u16 = 1;
    pub const IKEY: u16 = 2;
    pub const OKEY: u16 = 3;
    pub const LOCAL: u16 = 4;
    pub const REMOTE: u16 = 5;
    pub const FWMARK: u16 = 6;
};

/// `IFLA_XFRM_*` (linux/if_link.h).
pub const IFLA_XFRM = struct {
    pub const LINK: u16 = 1;
    pub const IF_ID: u16 = 2;
};

/// `IFLA_BAREUDP_*` (linux/if_link.h).
pub const IFLA_BAREUDP = struct {
    pub const PORT: u16 = 1;
    pub const ETHERTYPE: u16 = 2;
    pub const SRCPORT_MIN: u16 = 3;
    pub const MULTIPROTO_MODE: u16 = 4;
};

/// `IFLA_NETKIT_*` (linux/if_link.h).
pub const IFLA_NETKIT = struct {
    pub const PEER_INFO: u16 = 1;
    pub const PRIMARY: u16 = 2;
    pub const POLICY: u16 = 3;
    pub const PEER_POLICY: u16 = 4;
    pub const MODE: u16 = 5;
    pub const SCRUB: u16 = 6;
    pub const PEER_SCRUB: u16 = 7;
    pub const HEADROOM: u16 = 8;
    pub const TAILROOM: u16 = 9;
    /// Linux 7.1.
    pub const PAIRING: u16 = 10;
};

/// `IFLA_CAN_*` (linux/can/netlink.h).
pub const IFLA_CAN = struct {
    pub const BITTIMING: u16 = 1;
    pub const CLOCK: u16 = 3;
    pub const STATE: u16 = 4;
    pub const CTRLMODE: u16 = 5;
    pub const RESTART_MS: u16 = 6;
    pub const BERR_COUNTER: u16 = 8;
    pub const DATA_BITTIMING: u16 = 9;
    pub const TERMINATION: u16 = 11;
};

/// `IFLA_BR_*` beyond the ones `bridge.IFLA_BR` already names.
pub const IFLA_BR = struct {
    pub const HELLO_TIME: u16 = 2;
    pub const MAX_AGE: u16 = 3;
    pub const GROUP_FWD_MASK: u16 = 9;
    pub const MCAST_SNOOPING: u16 = 23;
    pub const MCAST_QUERIER: u16 = 25;
    pub const VLAN_DEFAULT_PVID: u16 = 39;
};

// ── small shared helpers ────────────────────────────────────────────────────

/// An IPv4 (4) or IPv6 (16) address as plain data.
pub const IpAddr = struct {
    buf: [16]u8 = @splat(0),
    len: u8 = 0,

    pub fn bytes(a: *const IpAddr) []const u8 {
        return a.buf[0..a.len];
    }

    fn fromAttr(data: []const u8) IpAddr {
        var a: IpAddr = .{};
        if (data.len == 4 or data.len == 16) {
            @memcpy(a.buf[0..data.len], data);
            a.len = @intCast(data.len);
        }
        return a;
    }
};

fn famOf(addr: []const u8) BuildError!u8 {
    return switch (addr.len) {
        4 => root.AF.INET,
        16 => root.AF.INET6,
        else => error.InvalidAddressLength,
    };
}

fn merge(cur: ?u8, addr: ?[]const u8) BuildError!?u8 {
    const a = addr orelse return cur;
    const f = try famOf(a);
    const c = cur orelse return f;
    if (c != f) return error.MixedFamilies;
    return c;
}

fn put(gpa: Allocator, list: *std.ArrayList(u8), t: u16, data: []const u8) BuildError!void {
    try codec.appendAttr(gpa, list, t, data);
}

fn putBool(gpa: Allocator, list: *std.ArrayList(u8), t: u16, v: bool) BuildError!void {
    try codec.appendAttrU8(gpa, list, t, @intFromBool(v));
}

fn readBool(a: codec.Attr) codec.Error!bool {
    return (try a.asU8()) != 0;
}

// ── multipath routes ────────────────────────────────────────────────────────

/// How many hops of a multipath route `Route` carries inline. The count of
/// all hops is `Route.hop_count`; `MultipathIterator` walks every one of them
/// from the raw `RTA_MULTIPATH` bytes for a caller that needs more.
pub const max_route_hops = 4;

/// Most hops one `RouteSpec`/`NexthopSpec` group may carry (a message must
/// stay far below the 64 KiB attribute limit; iproute2/the kernel allow 256
/// for a resilient group, this module asks for no more).
pub const max_spec_hops = 128;

/// `struct rtnexthop` (linux/rtnetlink.h): u16 len, u8 flags, u8 hops,
/// i32 ifindex.
const rtnh_len = 8;

/// One hop of a multipath route, decoded from `struct rtnexthop`.
pub const RouteHop = struct {
    oif: u32 = 0,
    /// `RTNH_F.*` (ONLINK, DEAD, LINKDOWN…).
    flags: u8 = 0,
    /// `rtnh_hops + 1`, 1…256 (`ip route … nexthop … weight N`).
    weight: u16 = 1,
    gateway: [16]u8 = @splat(0),
    gateway_len: u8 = 0,
    /// `RTA_VIA` of the hop (`nexthop via inet6 …`); `via_len` 0 when absent.
    via_family: u16 = 0,
    via: [16]u8 = @splat(0),
    via_len: u8 = 0,
    /// `RTA_ENCAP` of the hop (`nexthop encap mpls …`); `.none` when absent.
    encap: encap.EncapInfo = .none,

    pub fn gatewayBytes(h: *const RouteHop) []const u8 {
        return h.gateway[0..h.gateway_len];
    }

    pub fn viaBytes(h: *const RouteHop) []const u8 {
        return h.via[0..h.via_len];
    }
};

/// `RTA_VIA` (`struct rtvia`: u16 family, then the address): a next-hop
/// address whose family may differ from the route's.
pub const Via = struct {
    /// `AF.INET` (4-byte address) or `AF.INET6` (16 bytes).
    family: u8,
    addr: []const u8,
};

/// Refuse a `Via` the kernel would: a family other than INET/INET6 or an
/// address of the wrong length for it.
pub fn checkVia(v: Via) BuildError!void {
    const want: usize = switch (v.family) {
        root.AF.INET => 4,
        root.AF.INET6 => 16,
        else => return error.InvalidAddressLength,
    };
    if (v.addr.len != want) return error.InvalidAddressLength;
}

/// Append `RTA_VIA` (checks its own input).
pub fn appendVia(gpa: Allocator, list: *std.ArrayList(u8), v: Via) BuildError!void {
    try checkVia(v);
    var buf: [2 + 16]u8 = undefined;
    std.mem.writeInt(u16, buf[0..2], v.family, native_endian);
    @memcpy(buf[2..][0..v.addr.len], v.addr);
    try put(gpa, list, root.RTA.VIA, buf[0 .. 2 + v.addr.len]);
}

/// A decoded `RTA_VIA`: the family and the first 16 bytes of the address.
pub const ViaRead = struct { family: u16, addr: [16]u8, len: u8 };

/// Decode an `RTA_VIA` payload: needs the family and at least one address
/// byte; an address longer than 16 bytes keeps its first 16.
pub fn parseVia(data: []const u8) ?ViaRead {
    if (data.len < 3) return null;
    var v: ViaRead = .{ .family = std.mem.readInt(u16, data[0..2], native_endian), .addr = @splat(0), .len = 0 };
    const n = @min(data.len - 2, 16);
    @memcpy(v.addr[0..n], data[2..][0..n]);
    v.len = @intCast(n);
    return v;
}

/// Walks the `struct rtnexthop` list inside an `RTA_MULTIPATH` attribute.
/// Every length is checked against what remains; a step advances at least
/// `rtnh_len` bytes, so N bytes cost at most N/8 steps.
pub const MultipathIterator = struct {
    buf: []const u8,
    off: usize = 0,

    pub fn next(it: *MultipathIterator) codec.Error!?RouteHop {
        if (it.off >= it.buf.len) return null;
        const rest = it.buf[it.off..];
        if (rest.len < rtnh_len) return error.Truncated;
        const len: usize = std.mem.readInt(u16, rest[0..2], native_endian);
        if (len < rtnh_len) return error.BadLength;
        if (len > rest.len) return error.Truncated;
        var h: RouteHop = .{
            .flags = rest[2],
            .weight = @as(u16, rest[3]) + 1,
            .oif = @bitCast(std.mem.readInt(i32, rest[4..8], native_endian)),
        };
        var ai: codec.AttrIterator = .{ .buf = rest[rtnh_len..len] };
        var encap_type: u16 = 0;
        var encap_payload: ?[]const u8 = null;
        while (try ai.next()) |a| {
            if (a.type == root.RTA.ENCAP_TYPE) encap_type = a.asU16() catch 0;
            if (a.type == root.RTA.ENCAP) encap_payload = a.data;
            if (a.type == root.RTA.GATEWAY and (a.data.len == 4 or a.data.len == 16)) {
                @memcpy(h.gateway[0..a.data.len], a.data);
                h.gateway_len = @intCast(a.data.len);
            } else if (a.type == root.RTA.VIA) {
                if (parseVia(a.data)) |v| {
                    h.via_family = v.family;
                    h.via = v.addr;
                    h.via_len = v.len;
                }
            }
        }
        if (encap_payload) |p| h.encap = encap.parseEncap(encap_type, p);
        it.off += @min(codec.alignUp(len), rest.len);
        return h;
    }
};

/// Decode an `RTA_MULTIPATH` payload: the first `max_route_hops` hops go to
/// `out`, the return value is the number of ALL hops (saturating at 65535).
pub fn parseMultipath(data: []const u8, out: *[max_route_hops]RouteHop) codec.Error!u16 {
    var it: MultipathIterator = .{ .buf = data };
    var n: u16 = 0;
    while (try it.next()) |h| {
        if (n < max_route_hops) out[n] = h;
        n +|= 1;
    }
    return n;
}

/// One hop of a multipath route to install (`ip route add … nexthop via G
/// dev D weight W`).
pub const HopSpec = struct {
    /// Output interface; 0 = let the kernel resolve it from the gateway.
    oif: u32 = 0,
    gateway: ?[]const u8 = null,
    /// `RTA_VIA` of the hop; excludes `gateway`.
    via: ?Via = null,
    /// `RTA_ENCAP` of the hop (`nexthop encap mpls 100 via …`).
    encap: ?encap.Encap = null,
    /// 1…256.
    weight: u16 = 1,
    /// `RTNH_F_ONLINK`: the gateway is on-link even when no prefix says so.
    onlink: bool = false,
};

/// Check a hop list and return the family its gateways imply (null when none
/// has a gateway). Pure; no allocation.
pub fn hopsFamily(hops: []const HopSpec) BuildError!?u8 {
    if (hops.len > max_spec_hops) return error.TooManyHops;
    var fam: ?u8 = null;
    for (hops) |h| {
        if (h.weight < 1 or h.weight > 256) return error.InvalidHop;
        if (h.gateway == null and h.via == null and h.oif == 0) return error.InvalidHop;
        if (h.via) |v| {
            try checkVia(v);
            if (h.gateway != null) return error.InvalidHop;
        }
        fam = try merge(fam, h.gateway);
    }
    return fam;
}

/// Append `RTA_MULTIPATH` for `hops`; refuses what `hopsFamily` refuses.
pub fn appendMultipath(gpa: Allocator, list: *std.ArrayList(u8), hops: []const HopSpec) BuildError!void {
    // Public, so it checks for itself: weights, gateway lengths and the hop
    // count are what the casts below rely on.
    _ = try hopsFamily(hops);
    const nest = try codec.nestBegin(gpa, list, root.RTA.MULTIPATH);
    for (hops) |h| {
        const start = list.items.len;
        var hdr: [rtnh_len]u8 = @splat(0);
        hdr[2] = if (h.onlink) RTNH_F.ONLINK else 0;
        hdr[3] = @intCast(h.weight - 1);
        std.mem.writeInt(i32, hdr[4..8], @bitCast(h.oif), native_endian);
        try list.appendSlice(gpa, &hdr);
        if (h.encap) |e| try encap.appendEncap(gpa, list, e);
        if (h.gateway) |g| try put(gpa, list, root.RTA.GATEWAY, g);
        if (h.via) |v| try appendVia(gpa, list, v);
        // rtnh_len covers the header and the attributes, which are 4-aligned.
        // `rtnh_len` is a u16: a hop (an encap of tens of KiB) can outgrow it.
        const hop_len = std.math.cast(u16, list.items.len - start) orelse return error.AttrTooLong;
        std.mem.writeInt(u16, list.items[start..][0..2], hop_len, native_endian);
    }
    try codec.nestEnd(list, nest);
}

/// Append `RTA_METRICS` when any metric is set.
pub fn appendMetrics(gpa: Allocator, list: *std.ArrayList(u8), mtu: ?u32, advmss: ?u32, hoplimit: ?u32) BuildError!void {
    if (mtu == null and advmss == null and hoplimit == null) return;
    const nest = try codec.nestBegin(gpa, list, root.RTA.METRICS);
    if (mtu) |v| try codec.appendAttrU32(gpa, list, RTAX.MTU, v);
    if (advmss) |v| try codec.appendAttrU32(gpa, list, RTAX.ADVMSS, v);
    if (hoplimit) |v| try codec.appendAttrU32(gpa, list, RTAX.HOPLIMIT, v);
    try codec.nestEnd(list, nest);
}

/// The metrics `Route` reads back.
pub const Metrics = struct {
    mtu: u32 = 0,
    advmss: u32 = 0,
    hoplimit: u32 = 0,
};

/// Decode an `RTA_METRICS` payload (only the three this module models).
pub fn parseMetrics(data: []const u8) codec.Error!Metrics {
    var m: Metrics = .{};
    var it: codec.AttrIterator = .{ .buf = data };
    while (try it.next()) |a| switch (a.type) {
        RTAX.MTU => m.mtu = try a.asU32(),
        RTAX.ADVMSS => m.advmss = try a.asU32(),
        RTAX.HOPLIMIT => m.hoplimit = try a.asU32(),
        else => {},
    };
    return m;
}

// ── nexthop objects ─────────────────────────────────────────────────────────

/// How many members of a nexthop group `Nexthop` carries inline; the total is
/// `Nexthop.group_count`.
pub const max_group_members = 8;

/// A member of a nexthop group: another nexthop's id and its share.
pub const GroupMember = struct {
    id: u32,
    /// 1…256 (`ip nexthop add id 3 group 1,2/10,3`).
    weight: u16 = 1,
};

/// One nexthop object (`RTM_NEWNEXTHOP` → `struct nhmsg` + `NHA_*`).
pub const Nexthop = struct {
    id: u32,
    family: u8,
    protocol: u8 = 0,
    scope: u8 = 0,
    /// `nhmsg.nh_flags` (`RTNH_F.*`).
    flags: u32 = 0,
    oif: u32 = 0,
    gateway: IpAddr = .{},
    blackhole: bool = false,
    fdb: bool = false,
    /// `NHA_GROUP_TYPE`: 0 = hash-threshold multipath, 1 = resilient.
    group_type: u16 = 0,
    /// `NHA_RES_GROUP` of a resilient group (`group_type == 1`).
    res: ?ResilientInfo = null,
    group: [max_group_members]GroupMember = @splat(.{ .id = 0 }),
    /// Number of members of ALL the group (>= those in `group`).
    group_count: u16 = 0,

    /// The inline members.
    pub fn members(n: *const Nexthop) []const GroupMember {
        return n.group[0..@min(n.group_count, max_group_members)];
    }
};

/// `NHA_RES_GROUP` of a resilient group as the kernel reports it.
pub const ResilientInfo = struct {
    buckets: u16 = 0,
    /// Idle timer and unbalanced timer, in `USER_HZ` ticks (1/100 s).
    idle_timer: u32 = 0,
    unbalanced_timer: u32 = 0,
    /// Ticks since the group was last found unbalanced (0 = balanced).
    unbalanced_time: u64 = 0,
};

/// A host-order u64 attribute; 0 when the width is wrong.
fn u64Of(a: codec.Attr) u64 {
    if (a.data.len != 8) return 0;
    return std.mem.readInt(u64, a.data[0..8], native_endian);
}

fn parseResilient(data: []const u8) ResilientInfo {
    var r: ResilientInfo = .{};
    var it: codec.AttrIterator = .{ .buf = data };
    while (it.next() catch null) |a| switch (a.type) {
        NHA_RES_GROUP.BUCKETS => r.buckets = a.asU16() catch 0,
        NHA_RES_GROUP.IDLE_TIMER => r.idle_timer = a.asU32() catch 0,
        NHA_RES_GROUP.UNBALANCED_TIMER => r.unbalanced_timer = a.asU32() catch 0,
        NHA_RES_GROUP.UNBALANCED_TIME => r.unbalanced_time = u64Of(a),
        else => {},
    };
    return r;
}

/// One bucket of a resilient group (`RTM_NEWNEXTHOPBUCKET`).
pub const NexthopBucket = struct {
    /// The group the bucket belongs to (`NHA_ID`).
    group_id: u32,
    index: u16 = 0,
    /// The nexthop the bucket currently points at.
    nh_id: u32 = 0,
    /// Ticks (1/100 s) since the bucket last carried traffic.
    idle_time: u64 = 0,
};

/// Decode an `RTM_NEWNEXTHOPBUCKET` payload; null without `NHA_ID`.
pub fn parseNexthopBucket(payload: []const u8) codec.Error!?NexthopBucket {
    if (payload.len < nhmsg_len) return error.Truncated;
    var b: NexthopBucket = .{ .group_id = 0 };
    var have_id = false;
    var it: codec.AttrIterator = .{ .buf = payload[nhmsg_len..] };
    while (try it.next()) |a| switch (a.type) {
        NHA.ID => {
            b.group_id = try a.asU32();
            have_id = true;
        },
        NHA.RES_BUCKET => {
            var inner = a.nested();
            while (inner.next() catch null) |x| switch (x.type) {
                NHA_RES_BUCKET.INDEX => b.index = x.asU16() catch 0,
                NHA_RES_BUCKET.IDLE_TIME => b.idle_time = u64Of(x),
                NHA_RES_BUCKET.NH_ID => b.nh_id = x.asU32() catch 0,
                else => {},
            };
        },
        else => {},
    };
    if (!have_id) return null;
    return b;
}

/// `RTM_GETNEXTHOPBUCKET` for one bucket (`ip nexthop bucket get id G index I`).
pub fn buildNexthopBucketGet(gpa: Allocator, seq: u32, group_id: u32, index: u16) BuildError![]u8 {
    if (group_id == 0) return error.InvalidNexthop;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, RTM_GETNEXTHOPBUCKET, codec.NLM_F_REQUEST, seq, 0);
    const fixed: [nhmsg_len]u8 = @splat(0);
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttrU32(gpa, &list, NHA.ID, group_id);
    const nest = try codec.nestBegin(gpa, &list, NHA.RES_BUCKET | codec.NLA_F_NESTED);
    try codec.appendAttrU16(gpa, &list, NHA_RES_BUCKET.INDEX, index);
    try codec.nestEnd(&list, nest);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Kernel-side filters of the bucket dump (`ip nexthop bucket show [id G]
/// [nhid N] [dev D] [master M]`); every one given must match.
pub const NexthopBucketFilter = struct {
    /// Only the buckets of this group (`NHA_ID`).
    group_id: ?u32 = null,
    /// Only the buckets pointing at this nexthop (`NHA_RES_BUCKET` > `NHA_RES_BUCKET_NH_ID`).
    nh_id: ?u32 = null,
    /// Only buckets whose nexthop uses this device (`NHA_OIF`).
    oif: ?u32 = null,
    /// Only buckets whose nexthop uses a device enslaved to this master (`NHA_MASTER`).
    master: ?u32 = null,
};

/// `RTM_GETNEXTHOPBUCKET` as a dump, with the kernel's filter attributes in
/// iproute2's order (`NHA_OIF`, `NHA_MASTER`, `NHA_ID`, then the nested
/// `NHA_RES_BUCKET`). A zero id filter is refused (0 is "none" for the kernel).
pub fn buildNexthopBucketDump(gpa: Allocator, seq: u32, f: NexthopBucketFilter) BuildError![]u8 {
    if (f.group_id == 0 or f.nh_id == 0 or f.oif == 0 or f.master == 0) return error.InvalidNexthop;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, RTM_GETNEXTHOPBUCKET, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, seq, 0);
    const fixed: [nhmsg_len]u8 = @splat(0);
    try codec.appendPadded(gpa, &list, &fixed);
    if (f.oif) |v| try codec.appendAttrU32(gpa, &list, NHA.OIF, v);
    if (f.master) |v| try codec.appendAttrU32(gpa, &list, NHA.MASTER, v);
    if (f.group_id) |v| try codec.appendAttrU32(gpa, &list, NHA.ID, v);
    if (f.nh_id) |v| {
        const nest = try codec.nestBegin(gpa, &list, NHA.RES_BUCKET | codec.NLA_F_NESTED);
        try codec.appendAttrU32(gpa, &list, NHA_RES_BUCKET.NH_ID, v);
        try codec.nestEnd(&list, nest);
    }
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// `RTM_GETNEXTHOP` for one id carrying `NHA_OP_FLAGS` (`ip nexthop show id N`
/// sends it with 0, `ip -s` with `NHA_OP_FLAG.DUMP_STATS`). Kernels before the
/// attribute (6.9) may refuse it under strict checking, so the plain
/// `buildNexthopRequest` get does not send it. The kernel reports a
/// resilient group's `unbalanced_time` either way.
pub fn buildNexthopGet(gpa: Allocator, seq: u32, id: u32, op_flags: u32) BuildError![]u8 {
    if (id == 0) return error.InvalidNexthop;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, RTM_GETNEXTHOP, codec.NLM_F_REQUEST, seq, 0);
    const fixed: [nhmsg_len]u8 = @splat(0);
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttrU32(gpa, &list, NHA.ID, id);
    try codec.appendAttrU32(gpa, &list, NHA.OP_FLAGS, op_flags);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Decode an `RTM_NEWNEXTHOP` payload.
pub fn parseNexthop(payload: []const u8) codec.Error!?Nexthop {
    if (payload.len < nhmsg_len) return error.Truncated;
    var n: Nexthop = .{
        .id = 0,
        .family = payload[0],
        .scope = payload[1],
        .protocol = payload[2],
        .flags = std.mem.readInt(u32, payload[4..8], native_endian),
    };
    var have_id = false;
    var it: codec.AttrIterator = .{ .buf = payload[nhmsg_len..] };
    while (try it.next()) |a| switch (a.type) {
        NHA.ID => {
            n.id = try a.asU32();
            have_id = true;
        },
        NHA.GROUP => {
            if (a.data.len % 8 != 0) return error.BadLength;
            const total = a.data.len / 8;
            n.group_count = @intCast(@min(total, std.math.maxInt(u16)));
            for (0..@min(total, max_group_members)) |i| {
                const e = a.data[i * 8 ..][0..8];
                // struct nexthop_grp: u32 id, u8 weight, u8 weight_high, u16 resvd.
                n.group[i] = .{
                    .id = std.mem.readInt(u32, e[0..4], native_endian),
                    .weight = (@as(u16, e[5]) << 8 | e[4]) +| 1,
                };
            }
        },
        NHA.GROUP_TYPE => n.group_type = try a.asU16(),
        NHA.RES_GROUP => n.res = parseResilient(a.data),
        NHA.BLACKHOLE => n.blackhole = true,
        NHA.OIF => n.oif = try a.asU32(),
        NHA.GATEWAY => n.gateway = IpAddr.fromAttr(a.data),
        NHA.FDB => n.fdb = true,
        else => {},
    };
    if (!have_id) return null;
    return n;
}

/// `type resilient …` of a nexthop group.
pub const ResilientSpec = struct {
    /// Number of buckets (`buckets N`); the kernel needs one at creation.
    buckets: ?u16 = null,
    /// `idle_timer` / `unbalanced_timer` in `USER_HZ` ticks (1/100 s: `idle_timer 60`
    /// of `ip` is 6000 here).
    idle_timer: ?u32 = null,
    unbalanced_timer: ?u32 = null,
};

/// A nexthop object to install (`ip nexthop add id N …`).
pub const NexthopSpec = struct {
    /// Non-zero; routes refer to it with `RouteSpec.nhid`.
    id: u32,
    gateway: ?[]const u8 = null,
    oif: ?u32 = null,
    /// `blackhole`: drops. Excludes gateway, oif and group.
    blackhole: bool = false,
    /// `fdb`: a nexthop for bridge/VXLAN FDB entries.
    fdb: bool = false,
    onlink: bool = false,
    /// Make the group resilient (`type resilient buckets N idle_timer T unbalanced_timer T`); needs `group`.
    resilient: ?ResilientSpec = null,
    /// A group of other nexthops (hash-threshold multipath). Excludes
    /// gateway, oif and blackhole; with `fdb` it is an FDB group (its
    /// members must be FDB nexthops).
    group: []const GroupMember = &.{},
    /// Derived from the gateway when null; IPv4 when nothing implies one
    /// (groups always go out as `AF_UNSPEC`).
    family: ?u8 = null,
    /// `nhmsg.nh_protocol` (`RTPROT.*`); the kernel records it as given.
    protocol: u8 = 0,
};

/// Validate a `NexthopSpec` and return the family byte its message carries.
pub fn nexthopFamily(spec: NexthopSpec) BuildError!u8 {
    if (spec.id == 0) return error.InvalidNexthop;
    const has_group = spec.group.len != 0;
    if (spec.blackhole and (spec.gateway != null or spec.oif != null or has_group)) return error.InvalidNexthop;
    if (has_group and (spec.gateway != null or spec.oif != null)) return error.InvalidNexthop;
    if (spec.resilient) |r| {
        if (!has_group or spec.fdb) return error.InvalidNexthop;
        if (r.buckets) |b| if (b == 0) return error.InvalidNexthop;
    }
    if (spec.group.len > max_spec_hops) return error.TooManyHops;
    for (spec.group) |g| {
        if (g.id == 0 or g.weight < 1 or g.weight > 256) return error.InvalidNexthop;
    }
    if (has_group) return root.AF.UNSPEC;
    const derived = try merge(null, spec.gateway);
    if (spec.family) |f| {
        if (derived) |d| if (d != f) return error.MixedFamilies;
        return f;
    }
    return derived orelse root.AF.INET;
}

/// Build `RTM_NEWNEXTHOP`/`RTM_DELNEXTHOP`/`RTM_GETNEXTHOP` for one id. For
/// a delete or a get only `spec.id` is sent.
pub fn buildNexthopRequest(gpa: Allocator, seq: u32, msg_type: u16, flags: u16, spec: NexthopSpec) BuildError![]u8 {
    const is_new = msg_type == RTM_NEWNEXTHOP;
    const family: u8 = if (is_new) try nexthopFamily(spec) else blk: {
        if (spec.id == 0) return error.InvalidNexthop;
        break :blk root.AF.UNSPEC;
    };

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, flags, seq, 0);
    var fixed: [nhmsg_len]u8 = @splat(0);
    fixed[0] = family;
    if (is_new) {
        fixed[2] = spec.protocol;
        if (spec.onlink) std.mem.writeInt(u32, fixed[4..8], RTNH_F.ONLINK, native_endian);
    }
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttrU32(gpa, &list, NHA.ID, spec.id);
    if (is_new) {
        if (spec.group.len != 0) {
            const nest = try codec.nestBegin(gpa, &list, NHA.GROUP);
            for (spec.group) |g| {
                var e: [8]u8 = @splat(0);
                std.mem.writeInt(u32, e[0..4], g.id, native_endian);
                e[4] = @intCast((g.weight - 1) & 0xff);
                e[5] = @intCast((g.weight - 1) >> 8);
                try list.appendSlice(gpa, &e);
            }
            try codec.nestEnd(&list, nest);
            if (spec.resilient) |r| {
                const rn = try codec.nestBegin(gpa, &list, NHA.RES_GROUP | codec.NLA_F_NESTED);
                if (r.buckets) |b| try codec.appendAttrU16(gpa, &list, NHA_RES_GROUP.BUCKETS, b);
                if (r.idle_timer) |t| try codec.appendAttrU32(gpa, &list, NHA_RES_GROUP.IDLE_TIMER, t);
                if (r.unbalanced_timer) |t| try codec.appendAttrU32(gpa, &list, NHA_RES_GROUP.UNBALANCED_TIMER, t);
                try codec.nestEnd(&list, rn);
                try codec.appendAttrU16(gpa, &list, NHA.GROUP_TYPE, 1);
            }
        }
        if (spec.blackhole) try put(gpa, &list, NHA.BLACKHOLE, &.{});
        if (spec.oif) |o| try codec.appendAttrU32(gpa, &list, NHA.OIF, o);
        if (spec.gateway) |g| try put(gpa, &list, NHA.GATEWAY, g);
        if (spec.fdb) try put(gpa, &list, NHA.FDB, &.{});
    }
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

// ── link kinds: write side ──────────────────────────────────────────────────

/// `ip link add … type vxlan id VNI [group|remote A] [local A] [dev D]
/// [dstport P] [ttl T] [learning|nolearning]`. The lower device is
/// `LinkAddSpec.parent`, sent as `IFLA_VXLAN_LINK`.
pub const Vxlan = struct {
    /// 24-bit VXLAN network identifier.
    vni: u32,
    /// Multicast group or unicast remote (4 or 16 bytes).
    group: ?[]const u8 = null,
    local: ?[]const u8 = null,
    /// UDP destination port (host order; sent big-endian). The kernel's
    /// default is 8472.
    port: ?u16 = null,
    ttl: ?u8 = null,
    tos: ?u8 = null,
    learning: ?bool = null,
    /// FDB ageing, seconds.
    ageing: ?u32 = null,
    udp_csum: ?bool = null,
};

pub const MacvlanMode = enum(u32) {
    private = 1,
    vepa = 2,
    bridge = 4,
    passthru = 8,
    source = 16,
};

/// "macvlan" and "macvtap" share their data. The lower device is
/// `LinkAddSpec.parent` and is required.
pub const Macvlan = struct {
    mode: ?MacvlanMode = null,
};

pub const IpvlanMode = enum(u16) { l2 = 0, l3 = 1, l3s = 2 };

/// "ipvlan" and "ipvtap". `flags`: `IPVLAN_F_PRIVATE` (1), `IPVLAN_F_VEPA` (2).
pub const Ipvlan = struct {
    mode: ?IpvlanMode = null,
    flags: ?u16 = null,
};

/// "vrf": the routing table the device owns (non-zero).
pub const Vrf = struct {
    table: u32,
};

pub const BondMode = enum(u8) {
    balance_rr = 0,
    active_backup = 1,
    balance_xor = 2,
    broadcast = 3,
    lacp = 4,
    balance_tlb = 5,
    balance_alb = 6,
};

/// "bond". Intervals are milliseconds. A kernel ignores an attribute it is too
/// old for (`IFLA_BOND` has the versions); `BondInfo` shows what it took. The
/// kernel refuses an option its mode does not have. Not typed: the ARP and NS
/// link monitors, `use_carrier` (fixed to 1 since Linux 6.18) and
/// `ad_actor_system`.
pub const Bond = struct {
    mode: ?BondMode = null,
    miimon: ?u32 = null,
    updelay: ?u32 = null,
    downdelay: ?u32 = null,
    min_links: ?u32 = null,
    /// `xmit_hash_policy` (0 = layer2, 1 = layer3+4, 2 = layer2+3, …).
    xmit_hash_policy: ?u8 = null,
    /// 802.3ad: 0 = slow, 1 = fast.
    lacp_rate: ?u8 = null,
    /// 802.3ad: whether to send LACPDUs on its own (`lacp_active`).
    lacp_active: ?bool = null,
    /// 802.3ad: use only ports that have a LACP partner; when false, one port
    /// carries traffic even if none has (`lacp_strict`, Linux 7.2).
    lacp_strict: ?bool = null,
    /// 802.3ad: collecting and distributing change together (`coupled_control`).
    coupled_control: ?bool = null,
    /// 802.3ad: send ARP and ND out of every port (`broadcast_neighbor`).
    broadcast_neighbor: ?bool = null,
    /// 802.3ad: 0 = stable, 1 = bandwidth, 2 = count.
    ad_select: ?u8 = null,
    /// 802.3ad: 1..65535.
    ad_actor_sys_prio: ?u16 = null,
    /// 802.3ad: 0..1023.
    ad_user_port_key: ?u16 = null,
    /// Interface index of the preferred port. The kernel remembers a device
    /// that is not in the bond yet by its name, but reports it once it is.
    primary: ?u32 = null,
    /// 0 = always, 1 = better, 2 = failure.
    primary_reselect: ?u8 = null,
    /// 0 = none, 1 = active, 2 = follow.
    fail_over_mac: ?u8 = null,
    resend_igmp: ?u32 = null,
    /// Gratuitous ARP and unsolicited NA packets after a failover.
    num_peer_notif: ?u8 = null,
    peer_notif_delay: ?u32 = null,
    all_slaves_active: ?bool = null,
    /// Seconds between learning packets.
    lp_interval: ?u32 = null,
    /// balance-rr: packets per port before the next one; 0 = at random.
    packets_per_slave: ?u32 = null,
    tlb_dynamic_lb: ?bool = null,
};

/// Every member of `Bond` and `BondInfo` with its attribute.
const bond_attrs = .{
    .{ "mode", IFLA_BOND.MODE },
    .{ "miimon", IFLA_BOND.MIIMON },
    .{ "updelay", IFLA_BOND.UPDELAY },
    .{ "downdelay", IFLA_BOND.DOWNDELAY },
    .{ "xmit_hash_policy", IFLA_BOND.XMIT_HASH_POLICY },
    .{ "min_links", IFLA_BOND.MIN_LINKS },
    .{ "lacp_rate", IFLA_BOND.AD_LACP_RATE },
    .{ "lacp_active", IFLA_BOND.AD_LACP_ACTIVE },
    .{ "lacp_strict", IFLA_BOND.LACP_STRICT },
    .{ "coupled_control", IFLA_BOND.COUPLED_CONTROL },
    .{ "broadcast_neighbor", IFLA_BOND.BROADCAST_NEIGH },
    .{ "ad_select", IFLA_BOND.AD_SELECT },
    .{ "ad_actor_sys_prio", IFLA_BOND.AD_ACTOR_SYS_PRIO },
    .{ "ad_user_port_key", IFLA_BOND.AD_USER_PORT_KEY },
    .{ "primary", IFLA_BOND.PRIMARY },
    .{ "primary_reselect", IFLA_BOND.PRIMARY_RESELECT },
    .{ "fail_over_mac", IFLA_BOND.FAIL_OVER_MAC },
    .{ "resend_igmp", IFLA_BOND.RESEND_IGMP },
    .{ "num_peer_notif", IFLA_BOND.NUM_PEER_NOTIF },
    .{ "peer_notif_delay", IFLA_BOND.PEER_NOTIF_DELAY },
    .{ "all_slaves_active", IFLA_BOND.ALL_SLAVES_ACTIVE },
    .{ "lp_interval", IFLA_BOND.LP_INTERVAL },
    .{ "packets_per_slave", IFLA_BOND.PACKETS_PER_SLAVE },
    .{ "tlb_dynamic_lb", IFLA_BOND.TLB_DYNAMIC_LB },
};

comptime {
    // A member without an attribute would be dropped in silence.
    std.debug.assert(@typeInfo(Bond).@"struct".field_names.len == bond_attrs.len);
    std.debug.assert(@typeInfo(BondInfo).@"struct".field_names.len == bond_attrs.len);
}

/// "gre", "gretap" and "erspan" over IPv4 (4-byte addresses). The lower device is
/// `LinkAddSpec.parent`, sent as `IFLA_GRE_LINK`. A key sets the
/// matching `GRE_KEY` flag, as `ip` does.
pub const Gre = struct {
    local: ?[]const u8 = null,
    remote: ?[]const u8 = null,
    ttl: ?u8 = null,
    tos: ?u8 = null,
    ikey: ?u32 = null,
    okey: ?u32 = null,
    pmtudisc: ?bool = null,
    /// `ignore-df`: send a packet that has DF set even when it is larger than
    /// the tunnel MTU. The kernel accepts it only with `pmtudisc = false`.
    ignore_df: ?bool = null,
    /// `fwmark`: the mark of the encapsulated packets, for policy routing.
    fwmark: ?u32 = null,
    /// `seq`: sequence numbers in both directions (`GRE_SEQ` in both flag words).
    seq: bool = false,
    /// `encap fou|gue …`.
    encap: ?TunnelEncap = null,
    /// `external`: the device takes its tunnel parameters from per-packet
    /// metadata (`IFLA_GRE_COLLECT_METADATA`).
    collect_metadata: bool = false,
    /// Kind "erspan" only (`KindData.accepts` refuses it elsewhere).
    erspan: ?Erspan = null,
};

/// "ipip" and "sit" over IPv4 (4-byte addresses).
pub const Iptun = struct {
    local: ?[]const u8 = null,
    remote: ?[]const u8 = null,
    ttl: ?u8 = null,
    tos: ?u8 = null,
    pmtudisc: ?bool = null,
    encap: ?TunnelEncap = null,
    /// `external` (`IFLA_IPTUN_COLLECT_METADATA`).
    collect_metadata: bool = false,
};

/// "geneve": 24-bit VNI, optional remote (4 or 16 bytes).
pub const Geneve = struct {
    vni: u32,
    remote: ?[]const u8 = null,
    ttl: ?u8 = null,
    tos: ?u8 = null,
    port: ?u16 = null,
    udp_csum: ?bool = null,
};

/// One raw attribute of an `IFLA_INFO_DATA` for a kind this module does not
/// type (`KindData.raw`). `data` is sent as given, in the byte order the kind
/// expects.
pub const RawAttr = struct {
    attr_type: u16,
    data: []const u8,
};

/// Most raw attributes one `KindData.raw` may carry.
pub const max_raw_attrs = 64;

fn dataBegin(gpa: Allocator, list: *std.ArrayList(u8)) BuildError!usize {
    return codec.nestBegin(gpa, list, root.IFLA_INFO.DATA);
}

fn checkAddr(a: ?[]const u8, want4: bool) BuildError!void {
    const x = a orelse return;
    if (want4) {
        if (x.len != 4) return error.InvalidAddressLength;
    } else _ = try famOf(x);
}

pub fn encodeVxlan(gpa: Allocator, list: *std.ArrayList(u8), v: Vxlan, link: ?u32) BuildError!void {
    if (v.vni > 0xffffff) return error.InvalidKindData;
    _ = try merge(try merge(null, v.group), v.local);
    const d = try dataBegin(gpa, list);
    try codec.appendAttrU32(gpa, list, IFLA_VXLAN.ID, v.vni);
    if (v.group) |g| try put(gpa, list, if (g.len == 4) IFLA_VXLAN.GROUP else IFLA_VXLAN.GROUP6, g);
    if (v.local) |l| try put(gpa, list, if (l.len == 4) IFLA_VXLAN.LOCAL else IFLA_VXLAN.LOCAL6, l);
    if (link) |l| try codec.appendAttrU32(gpa, list, IFLA_VXLAN.LINK, l);
    if (v.ttl) |t| try codec.appendAttrU8(gpa, list, IFLA_VXLAN.TTL, t);
    if (v.tos) |t| try codec.appendAttrU8(gpa, list, IFLA_VXLAN.TOS, t);
    if (v.learning) |b| try putBool(gpa, list, IFLA_VXLAN.LEARNING, b);
    if (v.ageing) |a| try codec.appendAttrU32(gpa, list, IFLA_VXLAN.AGEING, a);
    if (v.port) |p| try codec.appendAttrBe16(gpa, list, IFLA_VXLAN.PORT, p);
    if (v.udp_csum) |b| try putBool(gpa, list, IFLA_VXLAN.UDP_CSUM, b);
    try codec.nestEnd(list, d);
}

pub fn encodeMacvlan(gpa: Allocator, list: *std.ArrayList(u8), m: Macvlan) BuildError!void {
    const mode = m.mode orelse return;
    const d = try dataBegin(gpa, list);
    try codec.appendAttrU32(gpa, list, IFLA_MACVLAN.MODE, @backingInt(mode));
    try codec.nestEnd(list, d);
}

pub fn encodeIpvlan(gpa: Allocator, list: *std.ArrayList(u8), v: Ipvlan) BuildError!void {
    if (v.mode == null and v.flags == null) return;
    const d = try dataBegin(gpa, list);
    if (v.mode) |m| try codec.appendAttrU16(gpa, list, IFLA_IPVLAN.MODE, @backingInt(m));
    if (v.flags) |f| try codec.appendAttrU16(gpa, list, IFLA_IPVLAN.FLAGS, f);
    try codec.nestEnd(list, d);
}

pub fn encodeVrf(gpa: Allocator, list: *std.ArrayList(u8), v: Vrf) BuildError!void {
    if (v.table == 0) return error.InvalidKindData;
    const d = try dataBegin(gpa, list);
    try codec.appendAttrU32(gpa, list, IFLA_VRF.TABLE, v.table);
    try codec.nestEnd(list, d);
}

pub fn encodeBond(gpa: Allocator, list: *std.ArrayList(u8), b: Bond) BuildError!void {
    var any = false;
    inline for (bond_attrs) |m| any = any or @field(b, m[0]) != null;
    if (!any) return;
    const d = try dataBegin(gpa, list);
    inline for (bond_attrs) |m| if (@field(b, m[0])) |v| switch (@TypeOf(v)) {
        BondMode => try codec.appendAttrU8(gpa, list, m[1], @backingInt(v)),
        bool => try putBool(gpa, list, m[1], v),
        u8 => try codec.appendAttrU8(gpa, list, m[1], v),
        u16 => try codec.appendAttrU16(gpa, list, m[1], v),
        u32 => try codec.appendAttrU32(gpa, list, m[1], v),
        else => comptime unreachable,
    };
    try codec.nestEnd(list, d);
}

/// The GRE flag word of one direction: the key bit and the sequence bit.
fn greFlags(key: ?u32, seq: bool) u16 {
    return (if (key != null) GRE_KEY else 0) | (if (seq) GRE_SEQ else 0);
}

fn encodeErspan(gpa: Allocator, list: *std.ArrayList(u8), o: Erspan) BuildError!void {
    if (o.version > 2) return error.InvalidKindData;
    // Version 1 has the index, version 2 the direction and hardware id.
    if (o.index != null and (o.version != 1 or o.index.? > 0xfffff)) return error.InvalidKindData;
    if ((o.dir != null or o.hwid != null) and o.version != 2) return error.InvalidKindData;
    if (o.hwid != null and o.hwid.? > 0x3f) return error.InvalidKindData;
    try codec.appendAttrU8(gpa, list, IFLA_GRE.ERSPAN_VER, o.version);
    if (o.index) |v| try codec.appendAttrU32(gpa, list, IFLA_GRE.ERSPAN_INDEX, v);
    if (o.dir) |v| try codec.appendAttrU8(gpa, list, IFLA_GRE.ERSPAN_DIR, @backingInt(v));
    if (o.hwid) |v| try codec.appendAttrU16(gpa, list, IFLA_GRE.ERSPAN_HWID, v);
}

fn encodeEncap(gpa: Allocator, list: *std.ArrayList(u8), e: TunnelEncap, comptime A: type) BuildError!void {
    var flags: u16 = 0;
    if (e.csum) flags |= TUNNEL_ENCAP_FLAG.CSUM;
    if (e.csum6) flags |= TUNNEL_ENCAP_FLAG.CSUM6;
    if (e.remcsum) flags |= TUNNEL_ENCAP_FLAG.REMCSUM;
    try codec.appendAttrU16(gpa, list, A.ENCAP_TYPE, @backingInt(e.kind));
    try codec.appendAttrU16(gpa, list, A.ENCAP_FLAGS, flags);
    try codec.appendAttrBe16(gpa, list, A.ENCAP_SPORT, e.sport orelse 0);
    try codec.appendAttrBe16(gpa, list, A.ENCAP_DPORT, e.dport orelse 0);
}

pub fn encodeGre(gpa: Allocator, list: *std.ArrayList(u8), g: Gre, link: ?u32) BuildError!void {
    try checkAddr(g.local, true);
    try checkAddr(g.remote, true);
    const d = try dataBegin(gpa, list);
    if (link) |l| try codec.appendAttrU32(gpa, list, IFLA_GRE.LINK, l);
    if (greFlags(g.ikey, g.seq) != 0) try codec.appendAttrBe16(gpa, list, IFLA_GRE.IFLAGS, greFlags(g.ikey, g.seq));
    if (greFlags(g.okey, g.seq) != 0) try codec.appendAttrBe16(gpa, list, IFLA_GRE.OFLAGS, greFlags(g.okey, g.seq));
    if (g.ikey) |k| try codec.appendAttrBe32(gpa, list, IFLA_GRE.IKEY, k);
    if (g.okey) |k| try codec.appendAttrBe32(gpa, list, IFLA_GRE.OKEY, k);
    if (g.local) |a| try put(gpa, list, IFLA_GRE.LOCAL, a);
    if (g.remote) |a| try put(gpa, list, IFLA_GRE.REMOTE, a);
    if (g.ttl) |v| try codec.appendAttrU8(gpa, list, IFLA_GRE.TTL, v);
    if (g.tos) |v| try codec.appendAttrU8(gpa, list, IFLA_GRE.TOS, v);
    if (g.pmtudisc) |v| try putBool(gpa, list, IFLA_GRE.PMTUDISC, v);
    if (g.ignore_df) |v| try putBool(gpa, list, IFLA_GRE.IGNORE_DF, v);
    if (g.fwmark) |v| try codec.appendAttrU32(gpa, list, IFLA_GRE.FWMARK, v);
    if (g.erspan) |o| try encodeErspan(gpa, list, o);
    if (g.encap) |e| try encodeEncap(gpa, list, e, IFLA_GRE);
    if (g.collect_metadata) try put(gpa, list, IFLA_GRE.COLLECT_METADATA, &.{});
    try codec.nestEnd(list, d);
}

pub fn encodeIptun(gpa: Allocator, list: *std.ArrayList(u8), t: Iptun, link: ?u32) BuildError!void {
    try checkAddr(t.local, true);
    try checkAddr(t.remote, true);
    const d = try dataBegin(gpa, list);
    if (link) |l| try codec.appendAttrU32(gpa, list, IFLA_IPTUN.LINK, l);
    if (t.local) |a| try put(gpa, list, IFLA_IPTUN.LOCAL, a);
    if (t.remote) |a| try put(gpa, list, IFLA_IPTUN.REMOTE, a);
    if (t.ttl) |v| try codec.appendAttrU8(gpa, list, IFLA_IPTUN.TTL, v);
    if (t.tos) |v| try codec.appendAttrU8(gpa, list, IFLA_IPTUN.TOS, v);
    if (t.pmtudisc) |v| try putBool(gpa, list, IFLA_IPTUN.PMTUDISC, v);
    if (t.encap) |e| try encodeEncap(gpa, list, e, IFLA_IPTUN);
    if (t.collect_metadata) try put(gpa, list, IFLA_IPTUN.COLLECT_METADATA, &.{});
    try codec.nestEnd(list, d);
}

pub fn encodeGeneve(gpa: Allocator, list: *std.ArrayList(u8), g: Geneve) BuildError!void {
    if (g.vni > 0xffffff) return error.InvalidKindData;
    try checkAddr(g.remote, false);
    const d = try dataBegin(gpa, list);
    try codec.appendAttrU32(gpa, list, IFLA_GENEVE.ID, g.vni);
    if (g.remote) |r| try put(gpa, list, if (r.len == 4) IFLA_GENEVE.REMOTE else IFLA_GENEVE.REMOTE6, r);
    if (g.ttl) |v| try codec.appendAttrU8(gpa, list, IFLA_GENEVE.TTL, v);
    if (g.tos) |v| try codec.appendAttrU8(gpa, list, IFLA_GENEVE.TOS, v);
    if (g.port) |p| try codec.appendAttrBe16(gpa, list, IFLA_GENEVE.PORT, p);
    if (g.udp_csum) |v| try putBool(gpa, list, IFLA_GENEVE.UDP_CSUM, v);
    try codec.nestEnd(list, d);
}

// ── link kinds: IPv6 tunnels, vti, xfrm, bareudp, netkit ────────────────────

fn check6(a: ?[]const u8) BuildError!void {
    const x = a orelse return;
    if (x.len != 16) return error.InvalidAddressLength;
}

/// tclass (8 bits) and flow label (20 bits) as the kernel's one `__be32`
/// flowinfo word (`ip … tclass T flowlabel L`).
fn flowinfo(tclass: ?u8, flowlabel: ?u20) ?u32 {
    if (tclass == null and flowlabel == null) return null;
    return (@as(u32, tclass orelse 0) << 20) | @as(u32, flowlabel orelse 0);
}

/// "ip6gre" and "ip6gretap": GRE over IPv6 (16-byte addresses). The lower
/// device is `LinkAddSpec.parent`, sent as `IFLA_GRE_LINK`. A key sets the
/// matching `GRE_KEY` flag, as `ip` does. Unset members are not sent, and the
/// kernel's own default then applies. Measured on Linux 7.0: hop limit 0
/// (taken from the route), **encapsulation limit 0** (an option with value 0
/// is added to every packet), no flow label. `ip` sends `ttl` 64 and
/// `encap_limit` 4 when not told otherwise; set them for that behaviour, or
/// `flags = IP6_TNL_F.IGN_ENCAP_LIMIT` for `encaplimit none`.
pub const Ip6Gre = struct {
    local: ?[]const u8 = null,
    remote: ?[]const u8 = null,
    /// Hop limit.
    ttl: ?u8 = null,
    encap_limit: ?u8 = null,
    tclass: ?u8 = null,
    flowlabel: ?u20 = null,
    ikey: ?u32 = null,
    okey: ?u32 = null,
    /// `IP6_TNL_F_*` (`IFLA_GRE_FLAGS`).
    flags: ?u32 = null,
    fwmark: ?u32 = null,
    /// `seq`: sequence numbers in both directions.
    seq: bool = false,
    /// `external` (`IFLA_GRE_COLLECT_METADATA`).
    collect_metadata: bool = false,
    /// Kind "ip6erspan" only.
    erspan: ?Erspan = null,
};

/// `IFLA_IPTUN_PROTO` of an ip6tnl device: what it carries (`ip … mode`).
pub const Ip6tnlProto = enum(u8) {
    any = 0,
    /// "ipip6": IPv4 in IPv6.
    ipip6 = 4,
    /// "ip6ip6": IPv6 in IPv6.
    ip6ip6 = 41,
    /// "mplsip6".
    mplsip6 = 137,
};

/// "ip6tnl": IPv4/IPv6/MPLS over IPv6. The lower device is
/// `LinkAddSpec.parent`, sent as `IFLA_IPTUN_LINK`. Unset members are not
/// sent: the kernel then uses `proto = any`, hop limit 0 and encapsulation
/// limit 0 (measured on Linux 7.0; `ip` sends `ip6ip6`, 64 and 4).
pub const Ip6tnl = struct {
    proto: ?Ip6tnlProto = null,
    local: ?[]const u8 = null,
    remote: ?[]const u8 = null,
    ttl: ?u8 = null,
    encap_limit: ?u8 = null,
    tclass: ?u8 = null,
    flowlabel: ?u20 = null,
    /// `IP6_TNL_F_*` (`IFLA_IPTUN_FLAGS`).
    flags: ?u32 = null,
    fwmark: ?u32 = null,
    encap: ?TunnelEncap = null,
    /// `external` (`IFLA_IPTUN_COLLECT_METADATA`).
    collect_metadata: bool = false,
};

/// "vti" (4-byte addresses) and "vti6" (16-byte addresses; the other length is
/// `error.InvalidAddressLength`): the IPsec virtual tunnel interface. Keys are the `ip … key K` / `ikey` / `okey` values. The
/// lower device is `LinkAddSpec.parent`, sent as `IFLA_VTI_LINK`.
pub const Vti = struct {
    local: ?[]const u8 = null,
    remote: ?[]const u8 = null,
    ikey: ?u32 = null,
    okey: ?u32 = null,
    fwmark: ?u32 = null,
};

/// "xfrm": an XFRM interface (`ip link add … type xfrm dev D if_id N`). The
/// lower device is required: `LinkAddSpec.parent`, sent as `IFLA_XFRM_LINK`.
pub const Xfrm = struct {
    if_id: u32,
};

/// "bareudp": UDP tunnel carrying a bare L3 payload (MPLS, IP). The kernel
/// requires both `port` and `ethertype`.
pub const Bareudp = struct {
    /// UDP destination port, host order.
    port: u16,
    /// Payload EtherType, host order (0x8847 MPLS unicast, 0x0800 IPv4).
    ethertype: u16,
    /// Lowest source port the device picks from.
    srcport_min: ?u16 = null,
    /// Also carry the sibling protocol (IPv4+IPv6, MPLS uc+mc).
    multiproto: bool = false,
};

pub const NetkitMode = enum(u32) { l2 = 0, l3 = 1 };

/// What a netkit device does with a packet when no BPF program decides:
/// `NETKIT_PASS` / `NETKIT_DROP`.
pub const NetkitPolicy = enum(u32) { forward = 0, blackhole = 2 };

pub const NetkitScrub = enum(u32) { none = 0, default = 1 };

/// `NETKIT_DEVICE_PAIR` / `NETKIT_DEVICE_SINGLE` (Linux 7.1).
pub const NetkitPairing = enum(u32) { pair = 0, single = 1 };

/// "netkit": a BPF-programmable device pair (`ip link add … type netkit
/// [mode l2|l3] [peer name N]`). Both ends are created by the one request.
pub const Netkit = struct {
    /// Name of the peer device (1..15 characters); null lets the kernel pick.
    peer: ?[]const u8 = null,
    mode: ?NetkitMode = null,
    policy: ?NetkitPolicy = null,
    peer_policy: ?NetkitPolicy = null,
    scrub: ?NetkitScrub = null,
    peer_scrub: ?NetkitScrub = null,
    headroom: ?u16 = null,
    tailroom: ?u16 = null,
    /// `.single`: one device without a peer (Linux 7.1; an older kernel ignores
    /// the attribute and makes a pair). It has no peer settings and no
    /// `policy` but `.forward`: `error.InvalidKindData` otherwise.
    pairing: ?NetkitPairing = null,
};

pub fn encodeIp6Gre(gpa: Allocator, list: *std.ArrayList(u8), g: Ip6Gre, link: ?u32) BuildError!void {
    try check6(g.local);
    try check6(g.remote);
    const d = try dataBegin(gpa, list);
    if (link) |l| try codec.appendAttrU32(gpa, list, IFLA_GRE.LINK, l);
    if (greFlags(g.ikey, g.seq) != 0) try codec.appendAttrBe16(gpa, list, IFLA_GRE.IFLAGS, greFlags(g.ikey, g.seq));
    if (greFlags(g.okey, g.seq) != 0) try codec.appendAttrBe16(gpa, list, IFLA_GRE.OFLAGS, greFlags(g.okey, g.seq));
    if (g.ikey) |k| try codec.appendAttrBe32(gpa, list, IFLA_GRE.IKEY, k);
    if (g.okey) |k| try codec.appendAttrBe32(gpa, list, IFLA_GRE.OKEY, k);
    if (g.local) |a| try put(gpa, list, IFLA_GRE.LOCAL, a);
    if (g.remote) |a| try put(gpa, list, IFLA_GRE.REMOTE, a);
    if (g.ttl) |v| try codec.appendAttrU8(gpa, list, IFLA_GRE.TTL, v);
    if (g.encap_limit) |v| try codec.appendAttrU8(gpa, list, IFLA_GRE6.ENCAP_LIMIT, v);
    if (flowinfo(g.tclass, g.flowlabel)) |v| try codec.appendAttrBe32(gpa, list, IFLA_GRE6.FLOWINFO, v);
    if (g.flags) |v| try codec.appendAttrU32(gpa, list, IFLA_GRE6.FLAGS, v);
    if (g.fwmark) |v| try codec.appendAttrU32(gpa, list, IFLA_GRE6.FWMARK, v);
    if (g.erspan) |o| try encodeErspan(gpa, list, o);
    if (g.collect_metadata) try put(gpa, list, IFLA_GRE.COLLECT_METADATA, &.{});
    try codec.nestEnd(list, d);
}

pub fn encodeIp6tnl(gpa: Allocator, list: *std.ArrayList(u8), t: Ip6tnl, link: ?u32) BuildError!void {
    try check6(t.local);
    try check6(t.remote);
    const d = try dataBegin(gpa, list);
    if (link) |l| try codec.appendAttrU32(gpa, list, IFLA_IPTUN.LINK, l);
    if (t.proto) |p| try codec.appendAttrU8(gpa, list, IFLA_IP6TNL.PROTO, @backingInt(p));
    if (t.local) |a| try put(gpa, list, IFLA_IPTUN.LOCAL, a);
    if (t.remote) |a| try put(gpa, list, IFLA_IPTUN.REMOTE, a);
    if (t.ttl) |v| try codec.appendAttrU8(gpa, list, IFLA_IPTUN.TTL, v);
    if (t.encap_limit) |v| try codec.appendAttrU8(gpa, list, IFLA_IP6TNL.ENCAP_LIMIT, v);
    if (flowinfo(t.tclass, t.flowlabel)) |v| try codec.appendAttrBe32(gpa, list, IFLA_IP6TNL.FLOWINFO, v);
    if (t.flags) |v| try codec.appendAttrU32(gpa, list, IFLA_IP6TNL.FLAGS, v);
    if (t.fwmark) |v| try codec.appendAttrU32(gpa, list, IFLA_IP6TNL.FWMARK, v);
    if (t.encap) |e| try encodeEncap(gpa, list, e, IFLA_IPTUN);
    if (t.collect_metadata) try put(gpa, list, IFLA_IPTUN.COLLECT_METADATA, &.{});
    try codec.nestEnd(list, d);
}

/// `v6` is the kind: "vti6" takes 16-byte addresses, "vti" 4-byte ones. The
/// kernel does not enforce it for "vti" (its attribute policy is a minimum
/// length: a 16-byte address is accepted and its first four bytes used), so
/// this refuses the mismatch with `error.InvalidAddressLength`.
pub fn encodeVti(gpa: Allocator, list: *std.ArrayList(u8), v: Vti, link: ?u32, v6: bool) BuildError!void {
    try checkAddr(v.local, !v6);
    try checkAddr(v.remote, !v6);
    if (v6) {
        try check6(v.local);
        try check6(v.remote);
    }
    const d = try dataBegin(gpa, list);
    if (link) |l| try codec.appendAttrU32(gpa, list, IFLA_VTI.LINK, l);
    if (v.ikey) |k| try codec.appendAttrBe32(gpa, list, IFLA_VTI.IKEY, k);
    if (v.okey) |k| try codec.appendAttrBe32(gpa, list, IFLA_VTI.OKEY, k);
    if (v.local) |a| try put(gpa, list, IFLA_VTI.LOCAL, a);
    if (v.remote) |a| try put(gpa, list, IFLA_VTI.REMOTE, a);
    if (v.fwmark) |m| try codec.appendAttrU32(gpa, list, IFLA_VTI.FWMARK, m);
    try codec.nestEnd(list, d);
}

pub fn encodeXfrm(gpa: Allocator, list: *std.ArrayList(u8), x: Xfrm, link: ?u32) BuildError!void {
    const d = try dataBegin(gpa, list);
    try codec.appendAttrU32(gpa, list, IFLA_XFRM.IF_ID, x.if_id);
    if (link) |l| try codec.appendAttrU32(gpa, list, IFLA_XFRM.LINK, l);
    try codec.nestEnd(list, d);
}

pub fn encodeBareudp(gpa: Allocator, list: *std.ArrayList(u8), b: Bareudp) BuildError!void {
    if (b.port == 0 or b.ethertype == 0) return error.InvalidKindData;
    const d = try dataBegin(gpa, list);
    try codec.appendAttrBe16(gpa, list, IFLA_BAREUDP.PORT, b.port);
    try codec.appendAttrBe16(gpa, list, IFLA_BAREUDP.ETHERTYPE, b.ethertype);
    if (b.srcport_min) |p| try codec.appendAttrU16(gpa, list, IFLA_BAREUDP.SRCPORT_MIN, p);
    if (b.multiproto) try put(gpa, list, IFLA_BAREUDP.MULTIPROTO_MODE, &.{});
    try codec.nestEnd(list, d);
}

/// `peer` is the `ifinfomsg` + `IFLA_IFNAME` body of `IFLA_NETKIT_PEER_INFO`,
/// the same shape as veth's `VETH_INFO_PEER`.
pub fn encodeNetkit(gpa: Allocator, list: *std.ArrayList(u8), n: Netkit) BuildError!void {
    if (n.peer) |p| if (p.len == 0 or p.len > 15) return error.InvalidName;
    // The kernel's own rule; it answers EOPNOTSUPP.
    if (n.pairing == .single and (n.peer != null or n.scrub != null or n.peer_scrub != null or
        n.peer_policy != null or (n.policy orelse .forward) != .forward)) return error.InvalidKindData;
    const d = try dataBegin(gpa, list);
    if (n.mode) |m| try codec.appendAttrU32(gpa, list, IFLA_NETKIT.MODE, @backingInt(m));
    if (n.peer) |p| {
        const peer = try codec.nestBegin(gpa, list, IFLA_NETKIT.PEER_INFO);
        const zero: [16]u8 = @splat(0); // struct ifinfomsg, all zero
        try codec.appendPadded(gpa, list, &zero);
        try codec.appendAttrString(gpa, list, root.IFLA_IFNAME, p);
        try codec.nestEnd(list, peer);
    }
    if (n.policy) |v| try codec.appendAttrU32(gpa, list, IFLA_NETKIT.POLICY, @backingInt(v));
    if (n.peer_policy) |v| try codec.appendAttrU32(gpa, list, IFLA_NETKIT.PEER_POLICY, @backingInt(v));
    if (n.scrub) |v| try codec.appendAttrU32(gpa, list, IFLA_NETKIT.SCRUB, @backingInt(v));
    if (n.peer_scrub) |v| try codec.appendAttrU32(gpa, list, IFLA_NETKIT.PEER_SCRUB, @backingInt(v));
    if (n.headroom) |v| try codec.appendAttrU16(gpa, list, IFLA_NETKIT.HEADROOM, v);
    if (n.tailroom) |v| try codec.appendAttrU16(gpa, list, IFLA_NETKIT.TAILROOM, v);
    if (n.pairing) |v| try codec.appendAttrU32(gpa, list, IFLA_NETKIT.PAIRING, @backingInt(v));
    try codec.nestEnd(list, d);
}

pub fn encodeRaw(gpa: Allocator, list: *std.ArrayList(u8), attrs: []const RawAttr) BuildError!void {
    if (attrs.len > max_raw_attrs) return error.TooManyAttrs;
    if (attrs.len == 0) return;
    const d = try dataBegin(gpa, list);
    for (attrs) |a| try put(gpa, list, a.attr_type, a.data);
    try codec.nestEnd(list, d);
}

// ── link kinds: read side ───────────────────────────────────────────────────

pub const VxlanInfo = struct {
    vni: u32 = 0,
    group: IpAddr = .{},
    local: IpAddr = .{},
    /// `IFLA_VXLAN_LINK`; 0 when absent.
    link: u32 = 0,
    port: u16 = 0,
    ttl: u8 = 0,
    tos: u8 = 0,
    learning: bool = false,
    ageing: u32 = 0,
    udp_csum: bool = false,
};

pub const MacvlanInfo = struct {
    /// `MacvlanMode` value (`@intFromEnum` of an unknown value is not safe,
    /// so the raw number is kept).
    mode: u32 = 0,
};

pub const IpvlanInfo = struct {
    mode: u16 = 0,
    flags: u16 = 0,
};

pub const VrfInfo = struct {
    table: u32 = 0,
};

pub const BondInfo = struct {
    mode: u8 = 0,
    miimon: u32 = 0,
    updelay: u32 = 0,
    downdelay: u32 = 0,
    min_links: u32 = 0,
    xmit_hash_policy: u8 = 0,
    lacp_rate: u8 = 0,
    /// These three are false on a kernel that does not have the option yet.
    lacp_strict: bool = false,
    coupled_control: bool = false,
    broadcast_neighbor: bool = false,
    lacp_active: bool = false,
    ad_select: u8 = 0,
    /// The kernel sends these two to a reader with `CAP_NET_ADMIN` only.
    ad_actor_sys_prio: u16 = 0,
    ad_user_port_key: u16 = 0,
    /// Interface index; 0 when there is none.
    primary: u32 = 0,
    primary_reselect: u8 = 0,
    fail_over_mac: u8 = 0,
    resend_igmp: u32 = 0,
    num_peer_notif: u8 = 0,
    peer_notif_delay: u32 = 0,
    all_slaves_active: bool = false,
    lp_interval: u32 = 0,
    packets_per_slave: u32 = 0,
    tlb_dynamic_lb: bool = false,
};

/// The options of a bridge device (`ip -d link show br0`). Times are the
/// kernel's centiseconds.
pub const BridgeInfo = struct {
    forward_delay: u32 = 0,
    hello_time: u32 = 0,
    max_age: u32 = 0,
    ageing_time: u32 = 0,
    stp_state: u32 = 0,
    priority: u16 = 0,
    vlan_filtering: bool = false,
    /// Host order: 0x8100 or 0x88a8.
    vlan_protocol: u16 = 0,
    group_fwd_mask: u16 = 0,
    vlan_default_pvid: u16 = 0,
    mcast_snooping: bool = false,
    mcast_querier: bool = false,
};

/// `IFLA_*_ENCAP_*` as the kernel reports them (ports in host order; `kind`
/// is the raw `TUNNEL_ENCAP_*` number, 0 = none).
pub const TunnelEncapInfo = struct {
    kind: u16 = 0,
    flags: u16 = 0,
    sport: u16 = 0,
    dport: u16 = 0,
};

/// `IFLA_GRE_ERSPAN_*` of an erspan / ip6erspan device. Only the fields of
/// the device's version are meaningful (see `Erspan`).
pub const ErspanInfo = struct {
    version: u8 = 0,
    index: u32 = 0,
    dir: u8 = 0,
    hwid: u16 = 0,
};

pub const GreInfo = struct {
    link: u32 = 0,
    local: IpAddr = .{},
    remote: IpAddr = .{},
    ttl: u8 = 0,
    tos: u8 = 0,
    /// Host order; valid when the `GRE_KEY` bit is in `iflags`/`oflags`.
    ikey: u32 = 0,
    okey: u32 = 0,
    iflags: u16 = 0,
    oflags: u16 = 0,
    pmtudisc: bool = false,
    ignore_df: bool = false,
    /// 0 = no mark.
    fwmark: u32 = 0,
    encap: TunnelEncapInfo = .{},
    collect_metadata: bool = false,
    /// Set on an erspan device.
    erspan: ?ErspanInfo = null,
};

pub const IptunInfo = struct {
    link: u32 = 0,
    local: IpAddr = .{},
    remote: IpAddr = .{},
    ttl: u8 = 0,
    tos: u8 = 0,
    pmtudisc: bool = false,
    encap: TunnelEncapInfo = .{},
    collect_metadata: bool = false,
};

pub const GeneveInfo = struct {
    vni: u32 = 0,
    remote: IpAddr = .{},
    ttl: u8 = 0,
    tos: u8 = 0,
    port: u16 = 0,
    udp_csum: bool = false,
};

pub const Ip6GreInfo = struct {
    link: u32 = 0,
    local: IpAddr = .{},
    remote: IpAddr = .{},
    ttl: u8 = 0,
    encap_limit: u8 = 0,
    tclass: u8 = 0,
    flowlabel: u20 = 0,
    /// Host order; valid when the `GRE_KEY` bit is in `iflags`/`oflags`.
    ikey: u32 = 0,
    okey: u32 = 0,
    iflags: u16 = 0,
    oflags: u16 = 0,
    flags: u32 = 0,
    fwmark: u32 = 0,
    collect_metadata: bool = false,
    /// Set on an ip6erspan device.
    erspan: ?ErspanInfo = null,
};

pub const Ip6tnlInfo = struct {
    link: u32 = 0,
    /// `IFLA_IPTUN_PROTO` as the kernel sent it (see `Ip6tnlProto`).
    proto: u8 = 0,
    local: IpAddr = .{},
    remote: IpAddr = .{},
    ttl: u8 = 0,
    encap_limit: u8 = 0,
    tclass: u8 = 0,
    flowlabel: u20 = 0,
    flags: u32 = 0,
    fwmark: u32 = 0,
    encap: TunnelEncapInfo = .{},
    collect_metadata: bool = false,
};

/// vti and vti6. Keys in host order.
pub const VtiInfo = struct {
    link: u32 = 0,
    local: IpAddr = .{},
    remote: IpAddr = .{},
    ikey: u32 = 0,
    okey: u32 = 0,
    fwmark: u32 = 0,
};

pub const XfrmInfo = struct {
    link: u32 = 0,
    if_id: u32 = 0,
};

pub const BareudpInfo = struct {
    port: u16 = 0,
    ethertype: u16 = 0,
    srcport_min: u16 = 0,
    multiproto: bool = false,
};

/// The raw numbers are kept (`NetkitMode`, `NetkitPolicy`, `NetkitScrub`
/// values); an unknown one is not an error.
pub const NetkitInfo = struct {
    mode: u32 = 0,
    /// `IFLA_NETKIT_PRIMARY`: this end is the primary one.
    primary: bool = false,
    policy: u32 = 0,
    peer_policy: u32 = 0,
    scrub: u32 = 0,
    peer_scrub: u32 = 0,
    headroom: u16 = 0,
    tailroom: u16 = 0,
    /// A `NetkitPairing` value.
    pairing: u32 = 0,
};

/// `struct can_bittiming` (linux/can/netlink.h), 8 × u32.
pub const CanBitTiming = struct {
    bitrate: u32 = 0,
    sample_point: u32 = 0,
    tq: u32 = 0,
    prop_seg: u32 = 0,
    phase_seg1: u32 = 0,
    phase_seg2: u32 = 0,
    sjw: u32 = 0,
    brp: u32 = 0,

    pub const wire_len = 32;

    fn parse(data: []const u8) codec.Error!CanBitTiming {
        if (data.len != wire_len) return error.BadLength;
        var f: [8]u32 = undefined;
        for (&f, 0..) |*x, i| x.* = std.mem.readInt(u32, data[i * 4 ..][0..4], native_endian);
        return .{
            .bitrate = f[0],
            .sample_point = f[1],
            .tq = f[2],
            .prop_seg = f[3],
            .phase_seg1 = f[4],
            .phase_seg2 = f[5],
            .sjw = f[6],
            .brp = f[7],
        };
    }
};

/// A CAN device's `IFLA_INFO_DATA` (kind "can"; "vcan" has none). Read side
/// only: the kernel creates "can" devices through hardware drivers, never
/// through `RTM_NEWLINK`.
pub const CanInfo = struct {
    bittiming: CanBitTiming = .{},
    data_bittiming: CanBitTiming = .{},
    /// `IFLA_CAN_CTRLMODE`: `mask` of the supported/changed bits and `flags`.
    ctrlmode_mask: u32 = 0,
    ctrlmode_flags: u32 = 0,
    restart_ms: u32 = 0,
    /// `can_state` (0 error-active … 5 sleeping).
    state: u32 = 0,
    /// Clock frequency, Hz.
    clock: u32 = 0,
    txerr: u16 = 0,
    rxerr: u16 = 0,
    /// Bus termination, ohms (0 = off).
    termination: u16 = 0,
};

/// A link's decoded `IFLA_INFO_DATA`, selected by its `IFLA_INFO_KIND`
/// ("vlan" keeps its own `Link.vlan_id`/`vlan_protocol`; veth has no data).
pub const KindInfo = union(enum) {
    none,
    vxlan: VxlanInfo,
    macvlan: MacvlanInfo,
    ipvlan: IpvlanInfo,
    vrf: VrfInfo,
    bond: BondInfo,
    bridge: BridgeInfo,
    gre: GreInfo,
    iptun: IptunInfo,
    geneve: GeneveInfo,
    ip6gre: Ip6GreInfo,
    ip6tnl: Ip6tnlInfo,
    vti: VtiInfo,
    xfrm: XfrmInfo,
    bareudp: BareudpInfo,
    netkit: NetkitInfo,
    can: CanInfo,
};

/// One `IFLA_GRE_ERSPAN_*` attribute into `e` (created on the first one);
/// anything else is ignored.
fn parseErspanAttr(e: *?ErspanInfo, a: codec.Attr) codec.Error!void {
    switch (a.type) {
        IFLA_GRE.ERSPAN_VER => {
            if (e.* == null) e.* = .{};
            e.*.?.version = try a.asU8();
        },
        IFLA_GRE.ERSPAN_INDEX => {
            if (e.* == null) e.* = .{};
            e.*.?.index = try a.asU32();
        },
        IFLA_GRE.ERSPAN_DIR => {
            if (e.* == null) e.* = .{};
            e.*.?.dir = try a.asU8();
        },
        IFLA_GRE.ERSPAN_HWID => {
            if (e.* == null) e.* = .{};
            e.*.?.hwid = try a.asU16();
        },
        else => {},
    }
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

/// Decode `data` (the payload of `IFLA_INFO_DATA`) for `kind`. A kind this
/// module does not type yields `.none`; malformed bytes of a typed kind are
/// `error.Truncated`/`error.BadLength`, never a panic.
pub fn parseKindInfo(kind: []const u8, data: []const u8) codec.Error!KindInfo {
    var it: codec.AttrIterator = .{ .buf = data };
    if (eql(kind, "vxlan")) {
        var v: VxlanInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_VXLAN.ID => v.vni = try a.asU32(),
            IFLA_VXLAN.GROUP, IFLA_VXLAN.GROUP6 => v.group = IpAddr.fromAttr(a.data),
            IFLA_VXLAN.LOCAL, IFLA_VXLAN.LOCAL6 => v.local = IpAddr.fromAttr(a.data),
            IFLA_VXLAN.LINK => v.link = try a.asU32(),
            IFLA_VXLAN.TTL => v.ttl = try a.asU8(),
            IFLA_VXLAN.TOS => v.tos = try a.asU8(),
            IFLA_VXLAN.LEARNING => v.learning = try readBool(a),
            IFLA_VXLAN.AGEING => v.ageing = try a.asU32(),
            IFLA_VXLAN.PORT => v.port = try a.asBe16(),
            IFLA_VXLAN.UDP_CSUM => v.udp_csum = try readBool(a),
            else => {},
        };
        return .{ .vxlan = v };
    }
    if (eql(kind, "macvlan") or eql(kind, "macvtap")) {
        var v: MacvlanInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_MACVLAN.MODE => v.mode = try a.asU32(),
            else => {},
        };
        return .{ .macvlan = v };
    }
    if (eql(kind, "ipvlan") or eql(kind, "ipvtap")) {
        var v: IpvlanInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_IPVLAN.MODE => v.mode = try a.asU16(),
            IFLA_IPVLAN.FLAGS => v.flags = try a.asU16(),
            else => {},
        };
        return .{ .ipvlan = v };
    }
    if (eql(kind, "vrf")) {
        var v: VrfInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_VRF.TABLE => v.table = try a.asU32(),
            else => {},
        };
        return .{ .vrf = v };
    }
    if (eql(kind, "bond")) {
        var v: BondInfo = .{};
        while (try it.next()) |a| {
            inline for (bond_attrs) |m| if (a.type == m[1]) {
                const f = &@field(v, m[0]);
                f.* = switch (@TypeOf(f.*)) {
                    bool => try readBool(a),
                    u8 => try a.asU8(),
                    u16 => try a.asU16(),
                    u32 => try a.asU32(),
                    else => comptime unreachable,
                };
            };
        }
        return .{ .bond = v };
    }
    if (eql(kind, "bridge")) {
        var v: BridgeInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_BR.HELLO_TIME => v.hello_time = try a.asU32(),
            IFLA_BR.MAX_AGE => v.max_age = try a.asU32(),
            root.IFLA_BR.FORWARD_DELAY => v.forward_delay = try a.asU32(),
            root.IFLA_BR.AGEING_TIME => v.ageing_time = try a.asU32(),
            root.IFLA_BR.STP_STATE => v.stp_state = try a.asU32(),
            root.IFLA_BR.PRIORITY => v.priority = try a.asU16(),
            root.IFLA_BR.VLAN_FILTERING => v.vlan_filtering = try readBool(a),
            root.IFLA_BR.VLAN_PROTOCOL => v.vlan_protocol = try a.asBe16(),
            IFLA_BR.GROUP_FWD_MASK => v.group_fwd_mask = try a.asU16(),
            IFLA_BR.VLAN_DEFAULT_PVID => v.vlan_default_pvid = try a.asU16(),
            IFLA_BR.MCAST_SNOOPING => v.mcast_snooping = try readBool(a),
            IFLA_BR.MCAST_QUERIER => v.mcast_querier = try readBool(a),
            else => {},
        };
        return .{ .bridge = v };
    }
    if (eql(kind, "gre") or eql(kind, "gretap") or eql(kind, "erspan")) {
        var v: GreInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_GRE.LINK => v.link = try a.asU32(),
            IFLA_GRE.IFLAGS => v.iflags = try a.asBe16(),
            IFLA_GRE.OFLAGS => v.oflags = try a.asBe16(),
            IFLA_GRE.IKEY => v.ikey = try a.asBe32(),
            IFLA_GRE.OKEY => v.okey = try a.asBe32(),
            IFLA_GRE.LOCAL => v.local = IpAddr.fromAttr(a.data),
            IFLA_GRE.REMOTE => v.remote = IpAddr.fromAttr(a.data),
            IFLA_GRE.TTL => v.ttl = try a.asU8(),
            IFLA_GRE.TOS => v.tos = try a.asU8(),
            IFLA_GRE.PMTUDISC => v.pmtudisc = try readBool(a),
            IFLA_GRE.IGNORE_DF => v.ignore_df = try readBool(a),
            IFLA_GRE.FWMARK => v.fwmark = try a.asU32(),
            IFLA_GRE.ENCAP_TYPE => v.encap.kind = try a.asU16(),
            IFLA_GRE.ENCAP_FLAGS => v.encap.flags = try a.asU16(),
            IFLA_GRE.ENCAP_SPORT => v.encap.sport = try a.asBe16(),
            IFLA_GRE.ENCAP_DPORT => v.encap.dport = try a.asBe16(),
            IFLA_GRE.COLLECT_METADATA => v.collect_metadata = true,
            else => try parseErspanAttr(&v.erspan, a),
        };
        return .{ .gre = v };
    }
    if (eql(kind, "ipip") or eql(kind, "sit")) {
        var v: IptunInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_IPTUN.LINK => v.link = try a.asU32(),
            IFLA_IPTUN.LOCAL => v.local = IpAddr.fromAttr(a.data),
            IFLA_IPTUN.REMOTE => v.remote = IpAddr.fromAttr(a.data),
            IFLA_IPTUN.TTL => v.ttl = try a.asU8(),
            IFLA_IPTUN.TOS => v.tos = try a.asU8(),
            IFLA_IPTUN.PMTUDISC => v.pmtudisc = try readBool(a),
            IFLA_IPTUN.ENCAP_TYPE => v.encap.kind = try a.asU16(),
            IFLA_IPTUN.ENCAP_FLAGS => v.encap.flags = try a.asU16(),
            IFLA_IPTUN.ENCAP_SPORT => v.encap.sport = try a.asBe16(),
            IFLA_IPTUN.ENCAP_DPORT => v.encap.dport = try a.asBe16(),
            IFLA_IPTUN.COLLECT_METADATA => v.collect_metadata = true,
            else => {},
        };
        return .{ .iptun = v };
    }
    if (eql(kind, "geneve")) {
        var v: GeneveInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_GENEVE.ID => v.vni = try a.asU32(),
            IFLA_GENEVE.REMOTE, IFLA_GENEVE.REMOTE6 => v.remote = IpAddr.fromAttr(a.data),
            IFLA_GENEVE.TTL => v.ttl = try a.asU8(),
            IFLA_GENEVE.TOS => v.tos = try a.asU8(),
            IFLA_GENEVE.PORT => v.port = try a.asBe16(),
            IFLA_GENEVE.UDP_CSUM => v.udp_csum = try readBool(a),
            else => {},
        };
        return .{ .geneve = v };
    }
    if (eql(kind, "ip6gre") or eql(kind, "ip6gretap") or eql(kind, "ip6erspan")) {
        var v: Ip6GreInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_GRE.LINK => v.link = try a.asU32(),
            IFLA_GRE.IFLAGS => v.iflags = try a.asBe16(),
            IFLA_GRE.OFLAGS => v.oflags = try a.asBe16(),
            IFLA_GRE.IKEY => v.ikey = try a.asBe32(),
            IFLA_GRE.OKEY => v.okey = try a.asBe32(),
            IFLA_GRE.LOCAL => v.local = IpAddr.fromAttr(a.data),
            IFLA_GRE.REMOTE => v.remote = IpAddr.fromAttr(a.data),
            IFLA_GRE.TTL => v.ttl = try a.asU8(),
            IFLA_GRE6.ENCAP_LIMIT => v.encap_limit = try a.asU8(),
            IFLA_GRE6.FLOWINFO => {
                const w = try a.asBe32();
                v.tclass = @truncate(w >> 20);
                v.flowlabel = @truncate(w);
            },
            IFLA_GRE6.FLAGS => v.flags = try a.asU32(),
            IFLA_GRE6.FWMARK => v.fwmark = try a.asU32(),
            IFLA_GRE.COLLECT_METADATA => v.collect_metadata = true,
            else => try parseErspanAttr(&v.erspan, a),
        };
        return .{ .ip6gre = v };
    }
    if (eql(kind, "ip6tnl")) {
        var v: Ip6tnlInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_IPTUN.LINK => v.link = try a.asU32(),
            IFLA_IPTUN.LOCAL => v.local = IpAddr.fromAttr(a.data),
            IFLA_IPTUN.REMOTE => v.remote = IpAddr.fromAttr(a.data),
            IFLA_IPTUN.TTL => v.ttl = try a.asU8(),
            IFLA_IP6TNL.ENCAP_LIMIT => v.encap_limit = try a.asU8(),
            IFLA_IP6TNL.FLOWINFO => {
                const w = try a.asBe32();
                v.tclass = @truncate(w >> 20);
                v.flowlabel = @truncate(w);
            },
            IFLA_IP6TNL.FLAGS => v.flags = try a.asU32(),
            IFLA_IP6TNL.PROTO => v.proto = try a.asU8(),
            IFLA_IP6TNL.FWMARK => v.fwmark = try a.asU32(),
            IFLA_IPTUN.ENCAP_TYPE => v.encap.kind = try a.asU16(),
            IFLA_IPTUN.ENCAP_FLAGS => v.encap.flags = try a.asU16(),
            IFLA_IPTUN.ENCAP_SPORT => v.encap.sport = try a.asBe16(),
            IFLA_IPTUN.ENCAP_DPORT => v.encap.dport = try a.asBe16(),
            IFLA_IPTUN.COLLECT_METADATA => v.collect_metadata = true,
            else => {},
        };
        return .{ .ip6tnl = v };
    }
    if (eql(kind, "vti") or eql(kind, "vti6")) {
        var v: VtiInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_VTI.LINK => v.link = try a.asU32(),
            IFLA_VTI.IKEY => v.ikey = try a.asBe32(),
            IFLA_VTI.OKEY => v.okey = try a.asBe32(),
            IFLA_VTI.LOCAL => v.local = IpAddr.fromAttr(a.data),
            IFLA_VTI.REMOTE => v.remote = IpAddr.fromAttr(a.data),
            IFLA_VTI.FWMARK => v.fwmark = try a.asU32(),
            else => {},
        };
        return .{ .vti = v };
    }
    if (eql(kind, "xfrm")) {
        var v: XfrmInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_XFRM.LINK => v.link = try a.asU32(),
            IFLA_XFRM.IF_ID => v.if_id = try a.asU32(),
            else => {},
        };
        return .{ .xfrm = v };
    }
    if (eql(kind, "bareudp")) {
        var v: BareudpInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_BAREUDP.PORT => v.port = try a.asBe16(),
            IFLA_BAREUDP.ETHERTYPE => v.ethertype = try a.asBe16(),
            IFLA_BAREUDP.SRCPORT_MIN => v.srcport_min = try a.asU16(),
            IFLA_BAREUDP.MULTIPROTO_MODE => v.multiproto = true,
            else => {},
        };
        return .{ .bareudp = v };
    }
    if (eql(kind, "netkit")) {
        var v: NetkitInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_NETKIT.PRIMARY => v.primary = try readBool(a),
            IFLA_NETKIT.POLICY => v.policy = try a.asU32(),
            IFLA_NETKIT.PEER_POLICY => v.peer_policy = try a.asU32(),
            IFLA_NETKIT.MODE => v.mode = try a.asU32(),
            IFLA_NETKIT.SCRUB => v.scrub = try a.asU32(),
            IFLA_NETKIT.PEER_SCRUB => v.peer_scrub = try a.asU32(),
            IFLA_NETKIT.HEADROOM => v.headroom = try a.asU16(),
            IFLA_NETKIT.TAILROOM => v.tailroom = try a.asU16(),
            IFLA_NETKIT.PAIRING => v.pairing = try a.asU32(),
            else => {},
        };
        return .{ .netkit = v };
    }
    if (eql(kind, "can")) {
        var v: CanInfo = .{};
        while (try it.next()) |a| switch (a.type) {
            IFLA_CAN.BITTIMING => v.bittiming = try CanBitTiming.parse(a.data),
            IFLA_CAN.DATA_BITTIMING => v.data_bittiming = try CanBitTiming.parse(a.data),
            IFLA_CAN.CTRLMODE => {
                if (a.data.len != 8) return error.BadLength;
                v.ctrlmode_mask = std.mem.readInt(u32, a.data[0..4], native_endian);
                v.ctrlmode_flags = std.mem.readInt(u32, a.data[4..8], native_endian);
            },
            IFLA_CAN.RESTART_MS => v.restart_ms = try a.asU32(),
            IFLA_CAN.STATE => v.state = try a.asU32(),
            IFLA_CAN.CLOCK => v.clock = try a.asU32(),
            IFLA_CAN.BERR_COUNTER => {
                if (a.data.len != 4) return error.BadLength;
                v.txerr = std.mem.readInt(u16, a.data[0..2], native_endian);
                v.rxerr = std.mem.readInt(u16, a.data[2..4], native_endian);
            },
            IFLA_CAN.TERMINATION => v.termination = try a.asU16(),
            else => {},
        };
        return .{ .can = v };
    }
    return .none;
}
