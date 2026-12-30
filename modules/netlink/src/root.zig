// SPDX-License-Identifier: MIT
//! netlink — pure-Zig rtnetlink transport + query API over `NETLINK_ROUTE`.
//!
//! Enumerate links, addresses, routes, and neighbors straight from the kernel
//! control plane — no `ip`/`ss` shell-outs, no `/proc/net` parsing, no libc.
//! All syscalls go through `std.os.linux` (errno-encoded raw syscalls), so the
//! module is Linux-only by design (see `meta.platform`).
//!
//! RTM_GET* dumps are unprivileged: none of the query calls need root.
//!
//! ```zig
//! var nl = try netlink.Socket.open(gpa);
//! defer nl.close();
//! const ls = try nl.links(); // []Link, free with gpa.free(ls)
//! for (ls) |l| std.debug.print("{d}: {s} mtu {d}\n", .{ l.index, l.name(), l.mtu });
//! ```
//!
//! Write ops (`RTM_NEW*`/`RTM_DEL*`) are supported too — addresses, routes,
//! links (admin up/down, MTU, rename, MAC, virtual-device create/delete) and
//! neighbors. They need **CAP_NET_ADMIN**; every request carries `NLM_F_ACK`
//! and the `NLMSG_ERROR` reply is mapped to a typed Zig error, with the
//! kernel's extended-ACK reason string surfaced via `Socket.lastErrorMessage`.
//!
//! ```zig
//! try nl.linkSet(ifindex, .{ .up = true });
//! try nl.addressAdd(.{ .ifindex = ifindex, .local = &.{ 10, 0, 0, 1 }, .prefixlen = 24 }, .{});
//! try nl.routeAdd(.{ .dst = &.{ 10, 9, 0, 0 }, .dst_prefixlen = 24, .oif = ifindex,
//!                    .scope = netlink.RT_SCOPE.LINK }, .{});
//! ```
//!
//! Linux **bridges** are covered too (`bridge.zig`, re-exported as
//! `netlink.bridge`): create/configure a bridge device, enslave ports, manage
//! the forwarding database, VLAN filtering (incl. VID ranges) and bridge-port
//! options — everything `ip link … type bridge`, `bridge fdb`, `bridge vlan`
//! and `bridge link set` do.
//!
//! ```zig
//! try nl.bridgeAdd(.{ .name = "br0", .vlan_filtering = true, .up = true }, .{});
//! try nl.portEnslave(veth_index, br_index);
//! try nl.bridgeVlanAdd(veth_index, .{ .vid = 10, .pvid = true, .untagged = true });
//! try nl.fdbAdd(.{ .ifindex = veth_index, .lladdr = &mac, .vlan = 10 }, .{});
//! ```
//!
//! **This module is also the repo's shared netlink transport.**
//! `Socket.openProtocol(gpa, protocol)` / `openProtocolGroups(gpa, protocol,
//! groups)` bind the same socket on any netlink protocol
//! (`NETLINK.NETFILTER`, `NETLINK.GENERIC`, …), optionally subscribing to
//! multicast groups; `Socket.open` is the unchanged `NETLINK_ROUTE`
//! shorthand. Bind, kernel port-id capture, `NETLINK_EXT_ACK`, sequence
//! allocation (`nextSeq`), `send`, the `MSG_PEEK|MSG_TRUNC` receive-sizing
//! loop (`recvDatagram`/`recvDatagramStrict`), the extended-ACK capture and
//! the write+ACK engine (`requestAck`/`awaitAckStrict`) therefore exist once
//! — the sibling `conntrack`, `nftables` and `tc` modules sit on them with
//! their own message builders instead of re-implementing the syscall
//! discipline. The typed rtnetlink ops below apply only to a `NETLINK_ROUTE`
//! socket.
//!
//! Still out of scope: multicast event monitoring on the rtnetlink side
//! (typed `RTNLGRP_*` vocabulary + an event decoder; the group *bind* already
//! works via `openProtocolGroups`), tc/qdisc (the sibling `tc` module),
//! conntrack (the sibling `conntrack` module), and — within the bridge
//! surface — MDB/multicast snooping, VXLAN device creation, VLAN tunnels and
//! MRP/CFM/MST (see SPEC.md for the full deferred list).
//!
//! The wire codec (message framing + rtattr TLV walking) lives in
//! `codec.zig`, is platform-independent, golden-tested and fuzzed; every
//! length in a reply is bounds-checked, so a malformed or hostile buffer
//! yields an error — never a panic or an out-of-bounds read.

const std = @import("std");
const builtin = @import("builtin");

// Skip diagnostics are opt-in: `zig build test` must be silent on
// success (any stderr triggers the build runner's `failed command:`
// line even when the step succeeded), while the skip *count* still
// shows up in the summary regardless. Set ZIG_LIBS_VERBOSE_SKIP to any
// non-empty value to see the reasons. Shared with 25 other modules that
// had their own copy of this: `testkit` is a TEST-ONLY dep (build.zig's
// `test_deps`), so it is absent from the module a consumer imports.
const testkit = @import("testkit");
const verboseSkip = testkit.verboseSkip;
const linux = std.os.linux;
const native_endian = builtin.cpu.arch.endian();

pub const codec = @import("codec.zig");
pub const Message = codec.Message;
pub const MessageIterator = codec.MessageIterator;
pub const Attr = codec.Attr;
pub const AttrIterator = codec.AttrIterator;
/// The shared multi-part dump triage — see `codec.classifyDumpMessage`. Other
/// netlink protocols (`NETLINK_NETFILTER`, `NETLINK_GENERIC`) drive their own
/// sockets through it.
pub const DumpStep = codec.DumpStep;
pub const classifyDumpMessage = codec.classifyDumpMessage;

/// `AF_BRIDGE` extensions: bridge devices, FDB entries, VLAN filtering and
/// bridge-port options. The builders/parsers live there; the `Socket` methods
/// that drive them are further down this file.
pub const bridge = @import("bridge.zig");

/// Multipath routes, nexthop objects and the link kinds beyond veth/VLAN
/// (vxlan, macvlan, ipvlan, vrf, bond, gre, ipip, geneve) — builders and
/// parsers; the `Socket` methods are further down this file.
pub const ext = @import("ext.zig");
pub const RouteHop = ext.RouteHop;
pub const HopSpec = ext.HopSpec;
pub const Via = ext.Via;

/// Lightweight-tunnel encapsulation of routes and hops (MPLS, SRv6).
pub const encap = @import("encap.zig");

/// SR-IOV virtual-function settings (`ip link set dev PF vf N …`).
pub const vf = @import("vf.zig");
pub const VfSpec = vf.VfSpec;
pub const VfInfo = vf.VfInfo;
pub const VfList = vf.VfList;
pub const Encap = encap.Encap;
pub const EncapInfo = encap.EncapInfo;
pub const MultipathIterator = ext.MultipathIterator;
pub const Nexthop = ext.Nexthop;
pub const NexthopBucket = ext.NexthopBucket;
pub const NexthopBucketFilter = ext.NexthopBucketFilter;
pub const ResilientSpec = ext.ResilientSpec;
pub const NexthopSpec = ext.NexthopSpec;
pub const GroupMember = ext.GroupMember;
pub const KindInfo = ext.KindInfo;
pub const RawAttr = ext.RawAttr;
pub const IpAddr = ext.IpAddr;
pub const BridgeSpec = bridge.BridgeSpec;
pub const FdbSpec = bridge.FdbSpec;
pub const FdbFilter = bridge.FdbFilter;
pub const FdbEntry = bridge.FdbEntry;
pub const VlanSpec = bridge.VlanSpec;
pub const VlanEntry = bridge.VlanEntry;
pub const BrportChange = bridge.BrportChange;
pub const BrportInfo = bridge.BrportInfo;
pub const BridgeWriteError = bridge.WriteError;
pub const BRIDGE_VLAN_INFO = bridge.BRIDGE_VLAN_INFO;
pub const BRIDGE_FLAGS = bridge.BRIDGE_FLAGS;
pub const BR_STATE = bridge.BR_STATE;
pub const IFLA_BR = bridge.IFLA_BR;
pub const IFLA_BRPORT = bridge.IFLA_BRPORT;
pub const IFLA_BRIDGE = bridge.IFLA_BRIDGE;
pub const RTEXT_FILTER = bridge.RTEXT_FILTER;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "rtnetlink read **and** write — dumps (links/addresses/routes/neighbors) and RTM_NEW*/DEL* writes; byte-exact vs iproute2 goldens + netns round-trip",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "**linux**",
    .targets = .{ .linux64, .linux32 },
    .platform = .linux, // AF_NETLINK raw syscalls — conscious ceiling
    .role = .client,
    .concurrency = .reentrant, // no globals; one Socket per thread/loop
    .model_after = "libmnl (framing/validation) + vishvananda/netlink (typed queries); wire per kernel UAPI",
    .deps = .{}, // std only — keep this a dependency-free foundation
};

// ── kernel UAPI constants ───────────────────────────────────────────────────
// Names come from std.os.linux where it has them (NetlinkMessageType, IFLA,
// IFA, NLM_F_*); the rest are defined here from the kernel UAPI header noted
// on each declaration.

/// rtnetlink message types (std.os.linux.NetlinkMessageType values).
pub const RTM_NEWLINK: u16 = @backingInt(linux.NetlinkMessageType.RTM_NEWLINK);
pub const RTM_GETLINK: u16 = @backingInt(linux.NetlinkMessageType.RTM_GETLINK);
pub const RTM_NEWADDR: u16 = @backingInt(linux.NetlinkMessageType.RTM_NEWADDR);
pub const RTM_GETADDR: u16 = @backingInt(linux.NetlinkMessageType.RTM_GETADDR);
pub const RTM_NEWROUTE: u16 = @backingInt(linux.NetlinkMessageType.RTM_NEWROUTE);
pub const RTM_GETROUTE: u16 = @backingInt(linux.NetlinkMessageType.RTM_GETROUTE);
pub const RTM_NEWNEIGH: u16 = @backingInt(linux.NetlinkMessageType.RTM_NEWNEIGH);
pub const RTM_GETNEIGH: u16 = @backingInt(linux.NetlinkMessageType.RTM_GETNEIGH);
pub const RTM_DELLINK: u16 = @backingInt(linux.NetlinkMessageType.RTM_DELLINK);
pub const RTM_DELADDR: u16 = @backingInt(linux.NetlinkMessageType.RTM_DELADDR);
pub const RTM_DELROUTE: u16 = @backingInt(linux.NetlinkMessageType.RTM_DELROUTE);
pub const RTM_DELNEIGH: u16 = @backingInt(linux.NetlinkMessageType.RTM_DELNEIGH);
/// `RTM_SETLINK` — the AF_BRIDGE "change link state" message (`bridge vlan`,
/// `bridge link set`). Re-exported from `bridge` for symmetry with the rest.
pub const RTM_SETLINK: u16 = bridge.RTM_SETLINK;

/// `NETLINK_EXT_ACK` (linux/netlink.h, Linux >= 4.12) — socket option asking
/// the kernel to attach a reason string to `NLMSG_ERROR` replies.
pub const NETLINK_EXT_ACK: u32 = 11;

/// Fixed per-family header sizes (kernel UAPI):
/// sizeof(struct ifinfomsg), linux/rtnetlink.h.
pub const ifinfomsg_len = 16;
/// sizeof(struct ifaddrmsg), linux/if_addr.h.
pub const ifaddrmsg_len = 8;
/// sizeof(struct rtmsg), linux/rtnetlink.h.
pub const rtmsg_len = 12;
/// sizeof(struct ndmsg), linux/neighbour.h.
pub const ndmsg_len = 12;

/// IFNAMSIZ (linux/if.h) — interface names incl. NUL.
pub const ifnamsiz = 16;

/// Address families for `Filter.family` (linux/socket.h AF_*).
pub const AF = struct {
    pub const UNSPEC: u8 = 0;
    pub const INET: u8 = 2;
    pub const INET6: u8 = 10;
    /// `AF_BRIDGE` — the family of FDB entries and bridge VLAN/port requests.
    pub const BRIDGE: u8 = 7;
};

/// Link flags for `Link.flags` (linux/if.h IFF_*; extended bits >= 0x10000
/// are only visible via netlink, not via SIOCGIFFLAGS).
pub const IFF = struct {
    pub const UP: u32 = 0x1;
    pub const BROADCAST: u32 = 0x2;
    pub const DEBUG: u32 = 0x4;
    pub const LOOPBACK: u32 = 0x8;
    pub const POINTOPOINT: u32 = 0x10;
    pub const NOTRAILERS: u32 = 0x20;
    pub const RUNNING: u32 = 0x40;
    pub const NOARP: u32 = 0x80;
    pub const PROMISC: u32 = 0x100;
    pub const ALLMULTI: u32 = 0x200;
    pub const MASTER: u32 = 0x400;
    pub const SLAVE: u32 = 0x800;
    pub const MULTICAST: u32 = 0x1000;
    pub const PORTSEL: u32 = 0x2000;
    pub const AUTOMEDIA: u32 = 0x4000;
    pub const DYNAMIC: u32 = 0x8000;
    pub const LOWER_UP: u32 = 0x10000;
    pub const DORMANT: u32 = 0x20000;
    pub const ECHO: u32 = 0x40000;
};

/// Route attribute types (linux/rtnetlink.h enum rtattr_type_t).
pub const RTA = struct {
    pub const UNSPEC: u16 = 0;
    pub const DST: u16 = 1;
    pub const SRC: u16 = 2;
    pub const IIF: u16 = 3;
    pub const OIF: u16 = 4;
    pub const GATEWAY: u16 = 5;
    pub const PRIORITY: u16 = 6;
    pub const PREFSRC: u16 = 7;
    pub const METRICS: u16 = 8;
    pub const MULTIPATH: u16 = 9;
    pub const FLOW: u16 = 11;
    pub const CACHEINFO: u16 = 12;
    pub const TABLE: u16 = 15;
    pub const MARK: u16 = 16;
    pub const VIA: u16 = 18;
    pub const ENCAP_TYPE: u16 = 21;
    pub const ENCAP: u16 = 22;
    pub const EXPIRES: u16 = 23;
    pub const NH_ID: u16 = 30;
};

/// Neighbor attribute types (linux/neighbour.h enum, NDA_*).
pub const NDA = struct {
    pub const UNSPEC: u16 = 0;
    pub const DST: u16 = 1;
    pub const LLADDR: u16 = 2;
    pub const CACHEINFO: u16 = 3;
    pub const PROBES: u16 = 4;
    pub const VLAN: u16 = 5;
    pub const PORT: u16 = 6;
    pub const VNI: u16 = 7;
    pub const IFINDEX: u16 = 8;
    pub const MASTER: u16 = 9;
    pub const LINK_NETNSID: u16 = 10;
    pub const SRC_VNI: u16 = 11;
    pub const PROTOCOL: u16 = 12;
    pub const NH_ID: u16 = 13;
    pub const FDB_EXT_ATTRS: u16 = 14;
    pub const FLAGS_EXT: u16 = 15;
};

/// Neighbor cache entry states for `Neighbor.state` (linux/neighbour.h
/// NUD_*) — a bitmask.
pub const NUD = struct {
    pub const NONE: u16 = 0x00;
    pub const INCOMPLETE: u16 = 0x01;
    pub const REACHABLE: u16 = 0x02;
    pub const STALE: u16 = 0x04;
    pub const DELAY: u16 = 0x08;
    pub const PROBE: u16 = 0x10;
    pub const FAILED: u16 = 0x20;
    pub const NOARP: u16 = 0x40;
    pub const PERMANENT: u16 = 0x80;
};

/// Default eligible-state mask for `Socket.neighborFlush` — established from
/// iproute2's own source, not guessed: `ip/ipneigh.c` `do_show_or_flush()`
/// sets `filter.state = ~(NUD_PERMANENT|NUD_NOARP);` as the baseline (no
/// `nud` argument) before the flush dump-and-delete loop runs. Ported
/// verbatim as a bitmask: every NUD.* state is eligible EXCEPT an entry whose
/// ENTIRE state is made up of PERMANENT and/or NOARP bits — a static ARP
/// entry (PERMANENT) or a static/no-ARP entry (NOARP, or the PERMANENT|NOARP
/// combination `bridge fdb add … master` uses) is therefore never touched by
/// the default flush. This is the mask that stops a naive bulk flush from
/// silently deleting static ARP entries — see SPEC.md "Neighbour flush" for
/// the full provenance and the two points where this module deliberately
/// does NOT replicate iproute2's CLI-only behaviour (both in the safer
/// direction: this module deletes a strict subset of what iproute2's default
/// pass would).
pub const NEIGHBOR_FLUSH_DEFAULT_STATE: u16 = ~(NUD.PERMANENT | NUD.NOARP);

/// Routing table ids for `Route.table` (linux/rtnetlink.h rt_class_t).
pub const RT_TABLE = struct {
    pub const UNSPEC: u32 = 0;
    pub const COMPAT: u32 = 252;
    pub const DEFAULT: u32 = 253;
    pub const MAIN: u32 = 254;
    pub const LOCAL: u32 = 255;
};

/// Address/route scopes (linux/rtnetlink.h rt_scope_t).
pub const RT_SCOPE = struct {
    pub const UNIVERSE: u8 = 0;
    pub const SITE: u8 = 200;
    pub const LINK: u8 = 253;
    pub const HOST: u8 = 254;
    pub const NOWHERE: u8 = 255;
};

/// Route types for `Route.rtype` (linux/rtnetlink.h RTN_*).
pub const RTN = struct {
    pub const UNSPEC: u8 = 0;
    pub const UNICAST: u8 = 1;
    pub const LOCAL: u8 = 2;
    pub const BROADCAST: u8 = 3;
    pub const ANYCAST: u8 = 4;
    pub const MULTICAST: u8 = 5;
    pub const BLACKHOLE: u8 = 6;
    pub const UNREACHABLE: u8 = 7;
    pub const PROHIBIT: u8 = 8;
    pub const THROW: u8 = 9;
    pub const NAT: u8 = 10;
};

/// Routing protocol ids for `RouteSpec.protocol` (linux/rtnetlink.h RTPROT_*)
/// — "who installed this route". `ip route add` uses BOOT by default.
pub const RTPROT = struct {
    pub const UNSPEC: u8 = 0;
    pub const REDIRECT: u8 = 1;
    pub const KERNEL: u8 = 2;
    pub const BOOT: u8 = 3;
    pub const STATIC: u8 = 4;
    pub const RA: u8 = 9;
    pub const DHCP: u8 = 16;
};

/// Address flags (linux/if_addr.h IFA_F_*). Values <= 0xff fit the legacy
/// `ifaddrmsg.ifa_flags` byte; anything above needs `AddressSpec.flags32`
/// (the `IFA_FLAGS` attribute, Linux >= 4.4).
pub const IFA_F = struct {
    pub const SECONDARY: u32 = 0x01;
    pub const TEMPORARY: u32 = SECONDARY;
    pub const NODAD: u32 = 0x02;
    pub const OPTIMISTIC: u32 = 0x04;
    pub const DADFAILED: u32 = 0x08;
    pub const HOMEADDRESS: u32 = 0x10;
    pub const DEPRECATED: u32 = 0x20;
    pub const TENTATIVE: u32 = 0x40;
    pub const PERMANENT: u32 = 0x80;
    pub const MANAGETEMPADDR: u32 = 0x100;
    pub const NOPREFIXROUTE: u32 = 0x200;
    pub const MCAUTOJOIN: u32 = 0x400;
    pub const STABLE_PRIVACY: u32 = 0x800;
};

/// Neighbor entry flags (linux/neighbour.h NTF_*).
pub const NTF = struct {
    pub const USE: u8 = 0x01;
    pub const SELF: u8 = 0x02;
    pub const MASTER: u8 = 0x04;
    pub const PROXY: u8 = 0x08;
    pub const EXT_LEARNED: u8 = 0x10;
    pub const OFFLOADED: u8 = 0x20;
    pub const STICKY: u8 = 0x40;
    pub const ROUTER: u8 = 0x80;
};

/// Attributes nested inside `IFLA_LINKINFO` (linux/if_link.h IFLA_INFO_*),
/// used when creating a virtual device (`LinkAddSpec.kind`).
pub const IFLA_INFO = struct {
    pub const UNSPEC: u16 = 0;
    pub const KIND: u16 = 1;
    pub const DATA: u16 = 2;
    pub const XSTATS: u16 = 3;
    pub const SLAVE_KIND: u16 = 4;
    pub const SLAVE_DATA: u16 = 5;
};

// Attribute types taken from std.os.linux enums. Public so the bridge
// builders (and sibling modules) encode the same attribute numbers.
pub const IFLA_ADDRESS: u16 = @backingInt(linux.IFLA.ADDRESS);
pub const IFLA_IFNAME: u16 = @backingInt(linux.IFLA.IFNAME);
pub const IFLA_MTU: u16 = @backingInt(linux.IFLA.MTU);
pub const IFLA_TXQLEN: u16 = @backingInt(linux.IFLA.TXQLEN);
pub const IFLA_LINKINFO: u16 = @backingInt(linux.IFLA.LINKINFO);
/// `IFLA_MASTER` — the bridge/bond an interface is enslaved to (0 = release).
pub const IFLA_MASTER: u16 = bridge.IFLA_MASTER;
/// `IFLA_LINK` — the lower device: a VLAN's parent, a veth's peer.
pub const IFLA_LINK: u16 = 5;
/// `IFLA_OPERSTATE` — RFC 2863 operational state (`IF_OPER`), a u8.
pub const IFLA_OPERSTATE: u16 = 16;
/// `IFLA_STATS64` — `struct rtnl_link_stats64`.
pub const IFLA_STATS64: u16 = 23;
/// More top-level `IFLA_*` (linux/if_link.h).
pub const IFLA_NET_NS_PID: u16 = 19;
pub const IFLA_IFALIAS: u16 = 20;
pub const IFLA_GROUP: u16 = 27;
pub const IFLA_NET_NS_FD: u16 = 28;
pub const IFLA_PROMISCUITY: u16 = 30;
pub const IFLA_NUM_TX_QUEUES: u16 = 31;
pub const IFLA_NUM_RX_QUEUES: u16 = 32;
pub const IFLA_CARRIER: u16 = 33;
/// 4 or 8 bytes (`nla_put_uint`); Linux 6.13.
pub const IFLA_MAX_PACING_OFFLOAD_HORIZON: u16 = 66;
/// Linux 6.18, read only.
pub const IFLA_HEADROOM: u16 = 68;
pub const IFLA_TAILROOM: u16 = 69;
pub const IFLA_LINK_NETNSID: u16 = 37;
pub const IFLA_MIN_MTU: u16 = 50;
pub const IFLA_MAX_MTU: u16 = 51;
/// Nest of link properties; the one property is `IFLA_ALT_IFNAME`.
pub const IFLA_PROP_LIST: u16 = 52;
pub const IFLA_ALT_IFNAME: u16 = 53;
/// `ALTIFNAMSIZ` (linux/if.h): an alternative name with its NUL.
pub const altifnamsiz = 128;

/// Add / delete a link property (`ip link property add|del`; Linux 5.5).
pub const RTM_NEWLINKPROP: u16 = 108;
pub const RTM_DELLINKPROP: u16 = 109;

/// IPv6 address labels (`ip addrlabel`), source address selection (RFC 6724).
pub const RTM_NEWADDRLABEL: u16 = 72;
pub const RTM_DELADDRLABEL: u16 = 73;
pub const RTM_GETADDRLABEL: u16 = 74;
/// `struct ifaddrlblmsg` (linux/if_addrlabel.h): u8 family, u8 reserved,
/// u8 prefixlen, u8 flags, u32 index, u32 seq.
pub const ifaddrlblmsg_len = 12;
/// `IFAL_*` (linux/if_addrlabel.h).
pub const IFAL = struct {
    pub const ADDRESS: u16 = 1;
    pub const LABEL: u16 = 2;
};

/// `IF_OPER_*` (linux/if.h) — what `ip link` prints as `state …`.
pub const IF_OPER = struct {
    pub const UNKNOWN: u8 = 0;
    pub const NOTPRESENT: u8 = 1;
    pub const DOWN: u8 = 2;
    pub const LOWERLAYERDOWN: u8 = 3;
    pub const TESTING: u8 = 4;
    pub const DORMANT: u8 = 5;
    pub const UP: u8 = 6;
};

/// `IFLA_VLAN_*` (linux/if_link.h), inside `IFLA_INFO_DATA` of a "vlan".
pub const IFLA_VLAN = struct {
    pub const ID: u16 = 1;
    pub const PROTOCOL: u16 = 5;
};

/// `VETH_INFO_PEER` (linux/veth.h): inside a "veth"'s `IFLA_INFO_DATA`, a
/// whole `struct ifinfomsg` + `IFLA_*` attributes describing the peer.
pub const VETH_INFO_PEER: u16 = 1;

/// Policy-routing messages (linux/rtnetlink.h).
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

/// `struct fib_rule_hdr` (linux/fib_rules.h): family, dst_len, src_len, tos,
/// table, res1, res2, action (u8 each), flags (u32).
pub const fib_rule_hdr_len = 12;

/// `enum fib_rule_attr` (linux/fib_rules.h) — the subset this module speaks.
pub const FRA = struct {
    pub const DST: u16 = 1;
    pub const SRC: u16 = 2;
    pub const IIFNAME: u16 = 3;
    pub const PRIORITY: u16 = 6;
    pub const FWMARK: u16 = 10;
    pub const TABLE: u16 = 15;
    pub const FWMASK: u16 = 16;
    pub const OIFNAME: u16 = 17;
    pub const GOTO: u16 = 4;
    pub const SUPPRESS_IFGROUP: u16 = 13;
    pub const SUPPRESS_PREFIXLEN: u16 = 14;
    pub const L3MDEV: u16 = 19;
    pub const UID_RANGE: u16 = 20;
    pub const PROTOCOL: u16 = 21;
    pub const IP_PROTO: u16 = 22;
    pub const SPORT_RANGE: u16 = 23;
    pub const DPORT_RANGE: u16 = 24;
};

/// `FIB_RULE_INVERT` — `ip rule add not …`.
pub const FIB_RULE_INVERT: u32 = 0x2;

/// `FR_ACT_*` — what a matching rule does.
pub const RuleAction = enum(u8) {
    to_table = 1,
    goto = 2,
    nop = 3,
    blackhole = 6,
    @"unreachable" = 7,
    prohibit = 8,
    _,
};

/// `RTNLGRP_*` (linux/rtnetlink.h) — the multicast groups `ip monitor`
/// listens on. Pass a set of them to `rtnlGroupMask`.
pub const RTNLGRP = struct {
    pub const LINK: u32 = 1;
    pub const NEIGH: u32 = 3;
    pub const IPV4_IFADDR: u32 = 5;
    pub const IPV4_ROUTE: u32 = 7;
    pub const IPV4_RULE: u32 = 8;
    pub const IPV6_IFADDR: u32 = 9;
    pub const IPV6_ROUTE: u32 = 11;
    pub const IPV6_RULE: u32 = 19;
    /// Nexthop objects and resilient-group buckets (`RTM_*NEXTHOP*`).
    pub const NEXTHOP: u32 = 32;
};

/// The legacy `nl_groups` bit set for these groups: group *n* is bit *n-1*.
/// Groups above 32 cannot be expressed in it (`error.GroupOutOfRange`; they
/// need `NETLINK_ADD_MEMBERSHIP`, which no group listed in `RTNLGRP` does).
pub fn rtnlGroupMask(groups: []const u32) error{GroupOutOfRange}!u32 {
    var mask: u32 = 0;
    for (groups) |g| {
        if (g == 0 or g > 32) return error.GroupOutOfRange;
        mask |= @as(u32, 1) << @intCast(g - 1);
    }
    return mask;
}

const ifla_address = IFLA_ADDRESS;
const ifla_ifname = IFLA_IFNAME;
const ifla_mtu = IFLA_MTU;
const ifla_txqlen = IFLA_TXQLEN;
const ifla_linkinfo = IFLA_LINKINFO;
const ifa_address: u16 = @backingInt(linux.IFA.ADDRESS);
const ifa_local: u16 = @backingInt(linux.IFA.LOCAL);
const ifa_label: u16 = @backingInt(linux.IFA.LABEL);
const ifa_broadcast: u16 = @backingInt(linux.IFA.BROADCAST);
const ifa_flags_attr: u16 = @backingInt(linux.IFA.FLAGS);
const ifa_cacheinfo: u16 = 6; // IFA_CACHEINFO (linux/if_addr.h)

// ── typed results ───────────────────────────────────────────────────────────
// All result types are plain data (fixed inline buffers, no pointers), so an
// owned slice frees with a single `gpa.free(slice)`.

/// One network interface (RTM_GETLINK → struct ifinfomsg + IFLA_* attrs).
pub const Link = struct {
    /// Kernel interface index (`lo` is 1).
    index: u32,
    /// IFF_* bitmask, incl. extended bits (IFF.LOWER_UP…).
    flags: u32,
    /// Hardware type (ARPHRD_*; 1 = ether, 772 = loopback).
    hw_type: u16,
    /// 0 when the kernel did not report an MTU.
    mtu: u32,
    /// Present when IFLA_ADDRESS is a 6-byte EUI-48 (null for loopback/tun
    /// and exotic link layers such as InfiniBand).
    mac: ?[6]u8,
    name_buf: [ifnamsiz]u8 = @splat(0),
    name_len: u8 = 0,
    /// `IFLA_LINK`: the lower device's index (a VLAN's parent, a veth's
    /// peer); 0 when absent.
    parent: u32 = 0,
    /// `IFLA_MASTER`: the bridge/bond this port belongs to; 0 when none.
    master: u32 = 0,
    /// `IFLA_OPERSTATE` (`IF_OPER.*`); `IF_OPER.UNKNOWN` when absent.
    operstate: u8 = IF_OPER.UNKNOWN,
    /// `IFLA_INFO_KIND` ("veth", "vlan", "bridge", …); empty for a physical
    /// device or a kind longer than the buffer (none such exists today).
    kind_buf: [kind_max]u8 = @splat(0),
    kind_len: u8 = 0,
    /// For a "vlan": `IFLA_VLAN_ID` and `IFLA_VLAN_PROTOCOL` (host order,
    /// 0x8100 = 802.1Q, 0x88a8 = 802.1ad).
    vlan_id: ?u16 = null,
    vlan_protocol: ?u16 = null,
    /// `IFLA_STATS64` counters (`ip -s link`); null when the kernel sent none.
    stats: ?LinkStats = null,
    /// `IFLA_TXQLEN`, `IFLA_GROUP`, `IFLA_NUM_TX_QUEUES`/`_RX_QUEUES`,
    /// `IFLA_MIN_MTU`/`_MAX_MTU`, `IFLA_PROMISCUITY`; 0 when absent.
    txqlen: u32 = 0,
    group: u32 = 0,
    num_tx_queues: u32 = 0,
    num_rx_queues: u32 = 0,
    min_mtu: u32 = 0,
    max_mtu: u32 = 0,
    promiscuity: u32 = 0,
    /// `IFLA_HEADROOM` / `IFLA_TAILROOM`: bytes the device wants free around a
    /// packet; null before Linux 6.18.
    headroom: ?u16 = null,
    tailroom: ?u16 = null,
    /// `IFLA_MAX_PACING_OFFLOAD_HORIZON`: how far ahead, in nanoseconds, the
    /// device can take a packet's departure time; 0 = it cannot pace. Null
    /// before Linux 6.13.
    max_pacing_offload_horizon: ?u64 = null,
    /// `IFLA_CARRIER`; null when the kernel sent none.
    carrier: ?bool = null,
    /// `IFLA_LINK_NETNSID`: the peer's network namespace id (a veth whose
    /// other end lives in another namespace); null when absent.
    link_netnsid: ?i32 = null,
    /// The decoded `IFLA_INFO_DATA` of vxlan, macvlan/macvtap, ipvlan/ipvtap,
    /// vrf, bond, bridge, gre/gretap, ipip/sit, geneve, ip6gre/ip6gretap,
    /// ip6tnl, vti/vti6, xfrm, bareudp, netkit and can links; `.none`
    /// for other kinds (a "vlan" keeps `vlan_id`/`vlan_protocol`).
    info: ext.KindInfo = .none,
    /// The `IFLA_ALT_IFNAME`s of `IFLA_PROP_LIST`, each followed by a NUL; see
    /// `altNames`.
    alt_buf: [alt_buf_len]u8 = @splat(0),
    alt_len: u8 = 0,
    /// How many alternative names the kernel reported: more than `altNames`
    /// yields when they do not all fit `alt_buf`.
    alt_count: u16 = 0,

    pub const kind_max = 24;
    /// Room for one alternative name of any length, or several short ones.
    pub const alt_buf_len = altifnamsiz;

    /// The alternative names (`ip link`'s `altname` lines), in kernel order.
    /// A name that does not fit what is left of `alt_buf` is skipped, never
    /// cut; `alt_count` still counts it. `Socket.linkByName` finds a link by
    /// any of them, stored here or not.
    pub fn altNames(l: *const Link) std.mem.TokenIterator(u8, .scalar) {
        return std.mem.tokenizeScalar(u8, l.alt_buf[0..l.alt_len], 0);
    }

    /// Interface name ("lo", "eth0", …).
    pub fn name(l: *const Link) []const u8 {
        return l.name_buf[0..l.name_len];
    }

    /// rtnl_link kind; "" for a device without one.
    pub fn kind(l: *const Link) []const u8 {
        return l.kind_buf[0..l.kind_len];
    }
};

/// The first ten counters of `struct rtnl_link_stats64` (linux/if_link.h) —
/// the ones `ip -s link` prints. Their offsets have been fixed since the
/// struct appeared (later kernels only append fields).
pub const LinkStats = struct {
    rx_packets: u64,
    tx_packets: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_dropped: u64,
    tx_dropped: u64,
    multicast: u64,
    collisions: u64,

    /// Bytes of `rtnl_link_stats64` this decodes (10 × u64).
    pub const wire_len = 80;
};

/// `INFINITY_LIFE_TIME` (kernel-internal net/addrconf.h, no UAPI name): an
/// address that never expires.
pub const infinite_lft: u32 = 0xffffffff;

/// One interface address (RTM_GETADDR → struct ifaddrmsg + IFA_* attrs).
/// Plain `{family, bytes, prefix, ifindex}` by design — no dependency on a
/// higher-level IP type, so `netlink` stays foundation-grade.
pub const Address = struct {
    /// AF.INET or AF.INET6.
    family: u8,
    /// CIDR prefix length.
    prefixlen: u8,
    /// RT_SCOPE.* value.
    scope: u8,
    /// IFA_F_* flags (the legacy u8 from struct ifaddrmsg).
    flags: u8,
    /// Owning interface index.
    ifindex: u32,
    addr: [16]u8 = @splat(0),
    /// Valid bytes in `addr`: 4 (IPv4) or 16 (IPv6).
    addr_len: u8 = 0,
    label_buf: [ifnamsiz]u8 = @splat(0),
    label_len: u8 = 0,
    /// `IFA_CACHEINFO` lifetimes in seconds; `infinite_lft` (0xffffffff) is
    /// "forever" and what an address without the attribute reports.
    preferred_lft: u32 = infinite_lft,
    valid_lft: u32 = infinite_lft,
    /// The full 32-bit `IFA_FLAGS` (the legacy `flags` byte holds only the
    /// low eight bits); 0 when the kernel sent none.
    flags32: u32 = 0,

    /// The address bytes (4 or 16). For IPv4 this is IFA_LOCAL when present
    /// (the interface's own address on peer-to-peer links), else IFA_ADDRESS
    /// — the same preference iproute2 applies.
    pub fn bytes(a: *const Address) []const u8 {
        return a.addr[0..a.addr_len];
    }

    /// IFA_LABEL (IPv4 only, usually the interface name); may be empty.
    pub fn label(a: *const Address) []const u8 {
        return a.label_buf[0..a.label_len];
    }
};

/// One entry of the IPv6 address label table (RTM_GETADDRLABEL → struct
/// ifaddrlblmsg + IFAL_* attrs).
pub const AddrLabel = struct {
    /// AF.INET6.
    family: u8,
    prefix: [16]u8,
    prefixlen: u8,
    /// Interface the entry is limited to; 0 = every interface.
    ifindex: u32,
    label: u32,
};

/// An entry to add or delete with `Socket.addrLabelAdd` / `addrLabelDel`.
pub const AddrLabelSpec = struct {
    prefix: [16]u8,
    prefixlen: u8,
    /// The kernel refuses 0xffffffff. A delete matches on prefix, length and
    /// interface only.
    label: u32,
    ifindex: u32 = 0,
};

/// One routing-table entry (RTM_GETROUTE → struct rtmsg + RTA_* attrs).
pub const Route = struct {
    /// AF.INET or AF.INET6.
    family: u8,
    /// Destination prefix length; 0 with `dst_len == 0` = default route.
    dst_prefixlen: u8,
    /// RTPROT_* (2 = kernel, 3 = boot, 4 = static, 16 = dhcp…).
    protocol: u8,
    /// RT_SCOPE.* value.
    scope: u8,
    /// RTN.* route type (unicast, local, broadcast…).
    rtype: u8,
    /// Routing table id (RTA_TABLE when present, else the u8 rtm_table —
    /// tables > 255 only fit in the attribute; RT_TABLE.MAIN = 254).
    table: u32,
    dst: [16]u8 = @splat(0),
    /// Valid bytes in `dst` (0 = no RTA_DST, i.e. default route).
    dst_len: u8 = 0,
    gateway: [16]u8 = @splat(0),
    /// Valid bytes in `gateway` (0 = directly connected).
    gateway_len: u8 = 0,
    /// Output interface index (RTA_OIF); 0 when absent.
    oif: u32 = 0,
    /// Route priority/metric (RTA_PRIORITY); 0 when absent.
    priority: u32 = 0,
    /// `RTA_PREFSRC` (`src` in `ip route`); `prefsrc_len` 0 when absent.
    prefsrc: [16]u8 = @splat(0),
    prefsrc_len: u8 = 0,
    /// `rtm_src_len` and `RTA_SRC` (`from PREFIX` of a source-specific route);
    /// `src_len` 0 when there is no `RTA_SRC`.
    src_prefixlen: u8 = 0,
    src: [16]u8 = @splat(0),
    src_len: u8 = 0,
    /// `RTA_VIA` (`via inet6 ADDR` of an IPv4 route, or any family): the
    /// address family (`AF.INET`/`AF.INET6`, or another value the kernel
    /// reports, e.g. `AF_PACKET` for MPLS) and the first 16 bytes of the
    /// address; `via_len` 0 when there is no `RTA_VIA`.
    via_family: u16 = 0,
    via: [16]u8 = @splat(0),
    via_len: u8 = 0,
    /// `RTA_ENCAP`, decoded (`.none` when absent).
    encap: encap.EncapInfo = .none,
    /// `rtm_tos` and `rtm_flags` (`RTM_F_*`; `RTNH_F_ONLINK` etc. of a
    /// single-nexthop route).
    tos: u8 = 0,
    flags: u32 = 0,
    /// `RTA_NH_ID`: the nexthop object the route uses; 0 when none.
    nhid: u32 = 0,
    /// `RTA_METRICS` that `RouteSpec` can set; 0 when absent.
    mtu: u32 = 0,
    advmss: u32 = 0,
    hoplimit: u32 = 0,
    /// Number of hops of an `RTA_MULTIPATH` route (0 for a plain route);
    /// the first `max_route_hops` (4) are in `hops`, the rest are counted
    /// but not stored — `MultipathIterator` decodes all of them from the
    /// raw attribute for a caller that needs more.
    hop_count: u16 = 0,
    hops: [ext.max_route_hops]ext.RouteHop = @splat(.{}),

    pub fn dstBytes(r: *const Route) []const u8 {
        return r.dst[0..r.dst_len];
    }

    pub fn prefsrcBytes(r: *const Route) []const u8 {
        return r.prefsrc[0..r.prefsrc_len];
    }

    /// The stored hops of a multipath route (at most `max_route_hops`).
    pub fn hopSlice(r: *const Route) []const ext.RouteHop {
        return r.hops[0..@min(r.hop_count, ext.max_route_hops)];
    }

    pub fn gatewayBytes(r: *const Route) []const u8 {
        return r.gateway[0..r.gateway_len];
    }

    pub fn srcBytes(r: *const Route) []const u8 {
        return r.src[0..r.src_len];
    }

    pub fn viaBytes(r: *const Route) []const u8 {
        return r.via[0..r.via_len];
    }
};

/// One neighbor (ARP/NDP) cache entry (RTM_GETNEIGH → struct ndmsg + NDA_*).
pub const Neighbor = struct {
    /// AF.INET or AF.INET6.
    family: u8,
    /// Interface index the entry lives on.
    ifindex: u32,
    /// NUD.* state bitmask (REACHABLE, STALE, PERMANENT…).
    state: u16,
    /// NTF_* flags (linux/neighbour.h).
    flags: u8,
    /// RTN.* type (unicast, broadcast…).
    ntype: u8,
    dst: [16]u8 = @splat(0),
    /// Valid bytes in `dst`: 4 or 16 (0 when the kernel sent none).
    dst_len: u8 = 0,
    /// Link-layer address; 6 bytes for Ethernet, up to 32 for exotic media
    /// (InfiniBand GIDs are 20).
    lladdr: [32]u8 = @splat(0),
    lladdr_len: u8 = 0,

    pub fn dstBytes(n: *const Neighbor) []const u8 {
        return n.dst[0..n.dst_len];
    }

    pub fn lladdrBytes(n: *const Neighbor) []const u8 {
        return n.lladdr[0..n.lladdr_len];
    }
};

/// Optional dump scoping. `family` is applied kernel-side (the family byte of
/// the request's fixed header — supported by rtnetlink for address, route and
/// neighbor dumps) *and* re-checked client-side as a belt-and-braces measure.
/// `ifindex` is filtered client-side: kernel-side ifindex scoping needs
/// NETLINK_GET_STRICT_CHK (Linux ≥ 4.20 opt-in), which this module does not
/// require. For routes, `ifindex` matches the output interface (RTA_OIF).
pub const Filter = struct {
    family: ?u8 = null,
    ifindex: ?u32 = null,
    /// A lower dump cap than `max_dump_records`: the dump ends with
    /// `error.TooManyMessages` once it brings more payload messages than this
    /// (counted before the client-side `ifindex` filter, as the
    /// `max_dump_records` cap is) or keeps more items. Bounds the memory one
    /// dump may take (see SPEC *Memory per dump record*). A value above
    /// `max_dump_records` is `max_dump_records`.
    max_records: ?u32 = null,
};

// ── payload parsers (pure, offline-testable, fuzzed) ────────────────────────
// Each takes one message payload (fixed header + attrs) and returns the typed
// entry, null for a degenerate entry worth skipping, or a codec error for
// malformed bytes. They only copy — nothing borrows from the input buffer.

/// Parse an RTM_NEWLINK payload (struct ifinfomsg + IFLA_* attributes).
pub fn parseLink(payload: []const u8) codec.Error!?Link {
    if (payload.len < ifinfomsg_len) return error.Truncated;
    var l: Link = .{
        // struct ifinfomsg (linux/rtnetlink.h): u8 family, u8 pad,
        // u16 type, i32 index, u32 flags, u32 change.
        .index = @bitCast(std.mem.readInt(i32, payload[4..8], native_endian)),
        .flags = std.mem.readInt(u32, payload[8..12], native_endian),
        .hw_type = std.mem.readInt(u16, payload[2..4], native_endian),
        .mtu = 0,
        .mac = null,
    };
    var it: codec.AttrIterator = .{ .buf = payload[ifinfomsg_len..] };
    while (try it.next()) |a| switch (a.type) {
        ifla_ifname => {
            const s = a.asString();
            if (s.len > l.name_buf.len) return error.BadLength;
            @memcpy(l.name_buf[0..s.len], s);
            l.name_len = @intCast(s.len);
        },
        ifla_mtu => l.mtu = try a.asU32(),
        ifla_address => {
            if (a.data.len == 6) l.mac = a.data[0..6].*;
        },
        IFLA_LINK => l.parent = @bitCast(try a.asI32()),
        IFLA_MASTER => l.master = try a.asU32(),
        IFLA_OPERSTATE => l.operstate = try a.asU8(),
        IFLA_TXQLEN => l.txqlen = a.asU32() catch l.txqlen,
        IFLA_GROUP => l.group = a.asU32() catch l.group,
        IFLA_NUM_TX_QUEUES => l.num_tx_queues = a.asU32() catch l.num_tx_queues,
        IFLA_NUM_RX_QUEUES => l.num_rx_queues = a.asU32() catch l.num_rx_queues,
        IFLA_MIN_MTU => l.min_mtu = a.asU32() catch l.min_mtu,
        IFLA_MAX_MTU => l.max_mtu = a.asU32() catch l.max_mtu,
        // Extra detail: a malformed list ends it, it never fails the record.
        IFLA_PROP_LIST => {
            var pi = a.nested();
            while (pi.next() catch null) |pa| {
                if (pa.type != IFLA_ALT_IFNAME) continue;
                const s = pa.asString();
                if (s.len == 0) continue;
                l.alt_count +|= 1;
                const used: usize = l.alt_len;
                if (s.len < l.alt_buf.len - used) {
                    @memcpy(l.alt_buf[used..][0..s.len], s);
                    l.alt_buf[used + s.len] = 0;
                    l.alt_len = @intCast(used + s.len + 1);
                }
            }
        },
        IFLA_PROMISCUITY => l.promiscuity = a.asU32() catch l.promiscuity,
        IFLA_HEADROOM => l.headroom = a.asU16() catch l.headroom,
        IFLA_TAILROOM => l.tailroom = a.asU16() catch l.tailroom,
        IFLA_MAX_PACING_OFFLOAD_HORIZON => l.max_pacing_offload_horizon = switch (a.data.len) {
            4 => std.mem.readInt(u32, a.data[0..4], native_endian),
            8 => std.mem.readInt(u64, a.data[0..8], native_endian),
            else => l.max_pacing_offload_horizon,
        },
        IFLA_CARRIER => if (a.asU8()) |v| {
            l.carrier = v != 0;
        } else |_| {},
        IFLA_LINK_NETNSID => if (a.asI32()) |v| {
            l.link_netnsid = v;
        } else |_| {},
        IFLA_STATS64 => {
            if (a.data.len < LinkStats.wire_len) return error.BadLength;
            var v: [10]u64 = undefined;
            for (&v, 0..) |*x, i| x.* = std.mem.readInt(u64, a.data[i * 8 ..][0..8], native_endian);
            l.stats = .{
                .rx_packets = v[0],
                .tx_packets = v[1],
                .rx_bytes = v[2],
                .tx_bytes = v[3],
                .rx_errors = v[4],
                .tx_errors = v[5],
                .rx_dropped = v[6],
                .tx_dropped = v[7],
                .multicast = v[8],
                .collisions = v[9],
            };
        },
        ifla_linkinfo => {
            // KIND is read first; DATA is interpreted only once the kind is
            // known, whatever order the two arrive in.
            var info_data: ?[]const u8 = null;
            var li = a.nested();
            while (try li.next()) |ia| switch (ia.type) {
                IFLA_INFO.KIND => {
                    const k = ia.asString();
                    if (k.len <= l.kind_buf.len) {
                        @memcpy(l.kind_buf[0..k.len], k);
                        l.kind_len = @intCast(k.len);
                    }
                },
                IFLA_INFO.DATA => info_data = ia.data,
                else => {},
            };
            if (info_data) |d| {
                if (std.mem.eql(u8, l.kind(), "vlan")) {
                    var vi: codec.AttrIterator = .{ .buf = d };
                    while (try vi.next()) |va| switch (va.type) {
                        IFLA_VLAN.ID => l.vlan_id = try va.asU16(),
                        // __be16 on the wire (`802.1ad` → 88 a8).
                        IFLA_VLAN.PROTOCOL => l.vlan_protocol = std.mem.bigToNative(u16, try va.asU16()),
                        else => {},
                    };
                } else l.info = ext.parseKindInfo(l.kind(), d) catch .none; // extra detail: never fails the record
            }
        },
        else => {},
    };
    return l;
}

/// Parse an RTM_NEWADDRLABEL payload (struct ifaddrlblmsg + IFAL_*).
/// Returns null for an entry without a 16-byte prefix or without a label.
pub fn parseAddrLabel(payload: []const u8) codec.Error!?AddrLabel {
    if (payload.len < ifaddrlblmsg_len) return error.Truncated;
    var prefix: ?[16]u8 = null;
    var label: ?u32 = null;
    var it: codec.AttrIterator = .{ .buf = payload[ifaddrlblmsg_len..] };
    while (try it.next()) |a| switch (a.type) {
        IFAL.ADDRESS => if (a.data.len == 16) {
            prefix = a.data[0..16].*;
        },
        IFAL.LABEL => label = try a.asU32(),
        else => {},
    };
    return .{
        .family = payload[0],
        .prefix = prefix orelse return null,
        .prefixlen = payload[2],
        .ifindex = std.mem.readInt(u32, payload[4..8], native_endian),
        .label = label orelse return null,
    };
}

/// Parse an RTM_NEWADDR payload (struct ifaddrmsg + IFA_* attributes).
/// Returns null for an entry carrying no usable address.
pub fn parseAddress(payload: []const u8) codec.Error!?Address {
    if (payload.len < ifaddrmsg_len) return error.Truncated;
    // struct ifaddrmsg (linux/if_addr.h): u8 family, u8 prefixlen, u8 flags,
    // u8 scope, u32 index.
    var a: Address = .{
        .family = payload[0],
        .prefixlen = payload[1],
        .flags = payload[2],
        .scope = payload[3],
        .ifindex = std.mem.readInt(u32, payload[4..8], native_endian),
    };
    var fallback: ?[]const u8 = null; // IFA_ADDRESS, used when no IFA_LOCAL
    var it: codec.AttrIterator = .{ .buf = payload[ifaddrmsg_len..] };
    while (try it.next()) |attr| switch (attr.type) {
        ifa_local => if (ipLen(attr.data.len)) {
            @memcpy(a.addr[0..attr.data.len], attr.data);
            a.addr_len = @intCast(attr.data.len);
        },
        ifa_address => if (ipLen(attr.data.len)) {
            fallback = attr.data;
        },
        ifa_label => {
            const s = attr.asString();
            if (s.len > a.label_buf.len) return error.BadLength;
            @memcpy(a.label_buf[0..s.len], s);
            a.label_len = @intCast(s.len);
        },
        ifa_cacheinfo => {
            // struct ifa_cacheinfo: u32 prefered, valid, cstamp, tstamp.
            // Extra detail: a short one is ignored, it never fails the record.
            if (attr.data.len >= 16) {
                a.preferred_lft = std.mem.readInt(u32, attr.data[0..4], native_endian);
                a.valid_lft = std.mem.readInt(u32, attr.data[4..8], native_endian);
            }
        },
        ifa_flags_attr => a.flags32 = attr.asU32() catch 0,
        else => {},
    };
    if (a.addr_len == 0) {
        const fb = fallback orelse return null; // no address at all — skip
        @memcpy(a.addr[0..fb.len], fb);
        a.addr_len = @intCast(fb.len);
    }
    return a;
}

/// Parse an RTM_NEWROUTE payload (struct rtmsg + RTA_* attributes).
pub fn parseRoute(payload: []const u8) codec.Error!?Route {
    if (payload.len < rtmsg_len) return error.Truncated;
    // struct rtmsg (linux/rtnetlink.h): u8 family, dst_len, src_len, tos,
    // table, protocol, scope, type; u32 flags.
    var r: Route = .{
        .family = payload[0],
        .dst_prefixlen = payload[1],
        .src_prefixlen = payload[2],
        .protocol = payload[5],
        .scope = payload[6],
        .rtype = payload[7],
        .table = payload[4],
        .tos = payload[3],
        .flags = std.mem.readInt(u32, payload[8..12], native_endian),
    };
    var it: codec.AttrIterator = .{ .buf = payload[rtmsg_len..] };
    var encap_type: u16 = 0;
    var encap_payload: ?[]const u8 = null;
    while (try it.next()) |a| switch (a.type) {
        RTA.DST => if (ipLen(a.data.len)) {
            @memcpy(r.dst[0..a.data.len], a.data);
            r.dst_len = @intCast(a.data.len);
        },
        RTA.GATEWAY => if (ipLen(a.data.len)) {
            @memcpy(r.gateway[0..a.data.len], a.data);
            r.gateway_len = @intCast(a.data.len);
        },
        RTA.SRC => if (ipLen(a.data.len)) {
            @memcpy(r.src[0..a.data.len], a.data);
            r.src_len = @intCast(a.data.len);
        },
        RTA.VIA => if (ext.parseVia(a.data)) |v| {
            r.via_family = v.family;
            r.via = v.addr;
            r.via_len = v.len;
        },
        RTA.ENCAP_TYPE => encap_type = a.asU16() catch 0,
        RTA.ENCAP => encap_payload = a.data,
        RTA.OIF => r.oif = @bitCast(try a.asI32()),
        RTA.PRIORITY => r.priority = try a.asU32(),
        RTA.TABLE => r.table = try a.asU32(),
        RTA.PREFSRC => if (ipLen(a.data.len)) {
            @memcpy(r.prefsrc[0..a.data.len], a.data);
            r.prefsrc_len = @intCast(a.data.len);
        },
        RTA.NH_ID => r.nhid = a.asU32() catch 0,
        // Extra detail (metrics, hops): a malformed one leaves the fields
        // unset, it never fails the record.
        RTA.METRICS => if (ext.parseMetrics(a.data)) |m| {
            r.mtu = m.mtu;
            r.advmss = m.advmss;
            r.hoplimit = m.hoplimit;
        } else |_| {},
        RTA.MULTIPATH => {
            var tmp: [ext.max_route_hops]ext.RouteHop = @splat(.{});
            if (ext.parseMultipath(a.data, &tmp)) |n| {
                r.hop_count = n;
                r.hops = tmp;
            } else |_| {}
        },
        else => {},
    };
    if (encap_payload) |p| r.encap = encap.parseEncap(encap_type, p);
    return r;
}

/// Parse an RTM_NEWNEIGH payload (struct ndmsg + NDA_* attributes).
pub fn parseNeighbor(payload: []const u8) codec.Error!?Neighbor {
    if (payload.len < ndmsg_len) return error.Truncated;
    // struct ndmsg (linux/neighbour.h): u8 family, u8 pad1, u16 pad2,
    // i32 ifindex, u16 state, u8 flags, u8 type.
    var n: Neighbor = .{
        .family = payload[0],
        .ifindex = @bitCast(std.mem.readInt(i32, payload[4..8], native_endian)),
        .state = std.mem.readInt(u16, payload[8..10], native_endian),
        .flags = payload[10],
        .ntype = payload[11],
    };
    var it: codec.AttrIterator = .{ .buf = payload[ndmsg_len..] };
    while (try it.next()) |a| switch (a.type) {
        NDA.DST => if (ipLen(a.data.len)) {
            @memcpy(n.dst[0..a.data.len], a.data);
            n.dst_len = @intCast(a.data.len);
        },
        NDA.LLADDR => if (a.data.len > 0 and a.data.len <= n.lladdr.len) {
            @memcpy(n.lladdr[0..a.data.len], a.data);
            n.lladdr_len = @intCast(a.data.len);
        },
        else => {},
    };
    return n;
}

/// One policy-routing rule (`RTM_GETRULE` → struct fib_rule_hdr + FRA_*).
pub const Rule = struct {
    family: u8,
    /// Selector prefix lengths (0 = "from all" / "to all").
    src_len: u8,
    dst_len: u8,
    tos: u8,
    /// `RuleAction` value (1 = lookup a table).
    action: u8,
    /// `FIB_RULE_*` flags (`FIB_RULE_INVERT` = `not`).
    flags: u32,
    /// Table id: `FRA_TABLE` when present, else the u8 in the header.
    table: u32,
    /// Rule preference (`ip rule … priority`); 0 for the `local` rule.
    priority: u32 = 0,
    fwmark: ?u32 = null,
    fwmask: ?u32 = null,
    src: [16]u8 = @splat(0),
    src_addr_len: u8 = 0,
    dst: [16]u8 = @splat(0),
    dst_addr_len: u8 = 0,
    iif_buf: [ifnamsiz]u8 = @splat(0),
    iif_len: u8 = 0,
    oif_buf: [ifnamsiz]u8 = @splat(0),
    oif_len: u8 = 0,
    /// `FRA_GOTO`: the target priority of a `goto` rule.
    goto: ?u32 = null,
    /// `suppress_prefixlength` / `suppress_ifgroup`.
    suppress_prefixlen: ?u32 = null,
    suppress_ifgroup: ?u32 = null,
    /// `FRA_L3MDEV`: `l3mdev` rule (VRF).
    l3mdev: bool = false,
    uid_range: ?UidRange = null,
    /// `FRA_PROTOCOL` (who installed the rule), `FRA_IP_PROTO`; 0 when absent.
    protocol: u8 = 0,
    ipproto: u8 = 0,
    sport: ?PortRange = null,
    dport: ?PortRange = null,

    pub fn srcBytes(r: *const Rule) []const u8 {
        return r.src[0..r.src_addr_len];
    }
    pub fn dstBytes(r: *const Rule) []const u8 {
        return r.dst[0..r.dst_addr_len];
    }
    pub fn iifname(r: *const Rule) []const u8 {
        return r.iif_buf[0..r.iif_len];
    }
    pub fn oifname(r: *const Rule) []const u8 {
        return r.oif_buf[0..r.oif_len];
    }
};

/// `uidrange START-END` of a rule (`struct fib_rule_uid_range`).
pub const UidRange = struct { start: u32, end: u32 };

/// `sport`/`dport` range of a rule (`struct fib_rule_port_range`, host order).
pub const PortRange = struct { start: u16, end: u16 };

fn readPortRange(a: codec.Attr) codec.Error!PortRange {
    if (a.data.len != 4) return error.BadLength;
    return .{
        .start = std.mem.readInt(u16, a.data[0..2], native_endian),
        .end = std.mem.readInt(u16, a.data[2..4], native_endian),
    };
}

/// Parse an RTM_NEWRULE payload (struct fib_rule_hdr + FRA_* attributes).
pub fn parseRule(payload: []const u8) codec.Error!?Rule {
    if (payload.len < fib_rule_hdr_len) return error.Truncated;
    var r: Rule = .{
        .family = payload[0],
        .dst_len = payload[1],
        .src_len = payload[2],
        .tos = payload[3],
        .table = payload[4],
        .action = payload[7],
        .flags = std.mem.readInt(u32, payload[8..12], native_endian),
    };
    var it: codec.AttrIterator = .{ .buf = payload[fib_rule_hdr_len..] };
    while (try it.next()) |a| switch (a.type) {
        FRA.SRC => if (ipLen(a.data.len)) {
            @memcpy(r.src[0..a.data.len], a.data);
            r.src_addr_len = @intCast(a.data.len);
        },
        FRA.DST => if (ipLen(a.data.len)) {
            @memcpy(r.dst[0..a.data.len], a.data);
            r.dst_addr_len = @intCast(a.data.len);
        },
        FRA.IIFNAME => {
            const n = a.asString();
            if (n.len > r.iif_buf.len) return error.BadLength;
            @memcpy(r.iif_buf[0..n.len], n);
            r.iif_len = @intCast(n.len);
        },
        FRA.OIFNAME => {
            const n = a.asString();
            if (n.len > r.oif_buf.len) return error.BadLength;
            @memcpy(r.oif_buf[0..n.len], n);
            r.oif_len = @intCast(n.len);
        },
        FRA.PRIORITY => r.priority = try a.asU32(),
        FRA.FWMARK => r.fwmark = try a.asU32(),
        FRA.FWMASK => r.fwmask = try a.asU32(),
        FRA.TABLE => r.table = try a.asU32(),
        FRA.GOTO => r.goto = a.asU32() catch null,
        FRA.SUPPRESS_PREFIXLEN => r.suppress_prefixlen = a.asU32() catch null,
        FRA.SUPPRESS_IFGROUP => r.suppress_ifgroup = a.asU32() catch null,
        FRA.L3MDEV => r.l3mdev = if (a.asU8()) |v| v != 0 else |_| false,
        FRA.PROTOCOL => r.protocol = a.asU8() catch 0,
        FRA.IP_PROTO => r.ipproto = a.asU8() catch 0,
        FRA.UID_RANGE => {
            if (a.data.len == 8) r.uid_range = .{
                .start = std.mem.readInt(u32, a.data[0..4], native_endian),
                .end = std.mem.readInt(u32, a.data[4..8], native_endian),
            };
        },
        FRA.SPORT_RANGE => r.sport = readPortRange(a) catch null,
        FRA.DPORT_RANGE => r.dport = readPortRange(a) catch null,
        else => {},
    };
    return r;
}

// ── multicast events (`ip monitor`) ─────────────────────────────────────────

/// One rtnetlink notification, decoded with the same parsers the dumps use.
pub const Event = union(enum) {
    link_new: Link,
    link_del: Link,
    addr_new: Address,
    addr_del: Address,
    route_new: Route,
    route_del: Route,
    neigh_new: Neighbor,
    neigh_del: Neighbor,
    rule_new: Rule,
    rule_del: Rule,
    nexthop_new: Nexthop,
    nexthop_del: Nexthop,
    /// A resilient group's bucket changed (`RTNLGRP.NEXTHOP`).
    nexthop_bucket_new: NexthopBucket,
    nexthop_bucket_del: NexthopBucket,
};

/// Decode one message of a monitor stream. Null for a message type that is
/// not an event this module models (`NLMSG_DONE`, `RTM_NEWQDISC`, …) and for
/// a degenerate entry the matching parser skips (an address without one).
/// A malformed event is an error, exactly as in a dump.
pub fn parseEvent(m: codec.Message) codec.Error!?Event {
    return switch (m.type) {
        RTM_NEWLINK => if (try parseLink(m.payload)) |v| .{ .link_new = v } else null,
        RTM_DELLINK => if (try parseLink(m.payload)) |v| .{ .link_del = v } else null,
        RTM_NEWADDR => if (try parseAddress(m.payload)) |v| .{ .addr_new = v } else null,
        RTM_DELADDR => if (try parseAddress(m.payload)) |v| .{ .addr_del = v } else null,
        RTM_NEWROUTE => if (try parseRoute(m.payload)) |v| .{ .route_new = v } else null,
        RTM_DELROUTE => if (try parseRoute(m.payload)) |v| .{ .route_del = v } else null,
        RTM_NEWNEIGH => if (try parseNeighbor(m.payload)) |v| .{ .neigh_new = v } else null,
        RTM_DELNEIGH => if (try parseNeighbor(m.payload)) |v| .{ .neigh_del = v } else null,
        RTM_NEWRULE => if (try parseRule(m.payload)) |v| .{ .rule_new = v } else null,
        RTM_DELRULE => if (try parseRule(m.payload)) |v| .{ .rule_del = v } else null,
        ext.RTM_NEWNEXTHOP => if (try ext.parseNexthop(m.payload)) |v| .{ .nexthop_new = v } else null,
        ext.RTM_DELNEXTHOP => if (try ext.parseNexthop(m.payload)) |v| .{ .nexthop_del = v } else null,
        ext.RTM_NEWNEXTHOPBUCKET => if (try ext.parseNexthopBucket(m.payload)) |v| .{ .nexthop_bucket_new = v } else null,
        ext.RTM_DELNEXTHOPBUCKET => if (try ext.parseNexthopBucket(m.payload)) |v| .{ .nexthop_bucket_del = v } else null,
        else => null,
    };
}

/// The events in one received datagram (`Socket.recvEvents`). Borrows the
/// datagram: finish iterating before the next receive.
pub const EventIterator = struct {
    msgs: codec.MessageIterator,

    pub fn init(datagram: []const u8) EventIterator {
        return .{ .msgs = .{ .buf = datagram } };
    }

    pub fn next(it: *EventIterator) codec.Error!?Event {
        while (try it.msgs.next()) |m| {
            if (try parseEvent(m)) |e| return e;
        }
        return null;
    }
};

/// True for the two IP payload sizes rtnetlink carries. Attributes with any
/// other length are ignored rather than rejected (defensive: kernels never
/// send them, and dropping one odd attribute beats failing a whole dump).
fn ipLen(n: usize) bool {
    return n == 4 or n == 16;
}

// ── client-side filter predicates ───────────────────────────────────────────

fn matchLink(_: Link, _: Filter) bool {
    return true;
}

fn matchAddress(a: Address, f: Filter) bool {
    if (f.family) |fam| if (a.family != fam) return false;
    if (f.ifindex) |ifi| if (a.ifindex != ifi) return false;
    return true;
}

fn matchRoute(r: Route, f: Filter) bool {
    if (f.family) |fam| if (r.family != fam) return false;
    if (f.ifindex) |ifi| if (r.oif != ifi) return false;
    return true;
}

fn matchAnyNexthop(_: Nexthop, _: Filter) bool {
    return true;
}

fn matchNexthop(n: Nexthop, f: Filter) bool {
    // A group is sent as AF_UNSPEC (it has no family of its own): it passes.
    if (f.family) |fam| if (n.family != fam and !(n.family == AF.UNSPEC and n.group_count > 0)) return false;
    return true;
}

fn matchRule(r: Rule, f: Filter) bool {
    if (f.family) |fam| if (r.family != fam) return false;
    return true;
}

fn matchAddrLabel(l: AddrLabel, f: Filter) bool {
    if (f.family) |fam| if (l.family != fam) return false;
    return true;
}

fn matchNeighbor(n: Neighbor, f: Filter) bool {
    if (f.family) |fam| if (n.family != fam) return false;
    if (f.ifindex) |ifi| if (n.ifindex != ifi) return false;
    return true;
}

/// `Socket.neighborFlush`'s per-entry verdict: plain bitwise-AND against
/// `mask`, matching iproute2's `filter.state & r->ndm_state` test in
/// `ip/ipneigh.c print_neigh()`. An entry is eligible when ANY of its NUD.*
/// bits intersect `mask` — so an entry is exempt only when its state is
/// entirely made up of bits `mask` excludes (PERMANENT/NOARP, under the
/// default mask). A bare NUD.NONE (state == 0) entry is never eligible under
/// this test regardless of `mask` — see `NEIGHBOR_FLUSH_DEFAULT_STATE`'s doc
/// comment for why that is a deliberate, safe divergence from iproute2's
/// default CLI pass rather than an oversight.
fn neighborFlushEligible(state: u16, mask: u16) bool {
    return state & mask != 0;
}

// ── write requests: specs ───────────────────────────────────────────────────
// Input structs for the RTM_NEW*/RTM_DEL* builders. Addresses are raw byte
// slices (4 = IPv4, 16 = IPv6) for the same reason the result types are: no
// dependency on a higher-level IP type.

/// Creation semantics for an `*Add` call, mapped onto the kernel's
/// "modifiers to NEW request" flags. `NLM_F_CREATE` is always set; this picks
/// what happens when the entry already exists.
pub const Create = struct {
    /// `NLM_F_EXCL` — fail with `error.Exists` instead of touching an
    /// existing entry. Ignored when `replace` is set (the kernel rejects the
    /// combination).
    exclusive: bool = true,
    /// `NLM_F_REPLACE` — overwrite an existing entry.
    replace: bool = false,
    /// `NLM_F_APPEND` — routes only: add a nexthop rather than replacing the
    /// existing route for the same prefix.
    append: bool = false,

    /// The `nlmsghdr.nlmsg_flags` these options encode — public so sibling
    /// modules building their own requests get identical semantics.
    pub fn flags(c: Create) u16 {
        var f: u16 = codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_CREATE;
        if (c.replace) {
            f |= codec.NLM_F_REPLACE;
        } else if (c.exclusive) {
            f |= codec.NLM_F_EXCL;
        }
        if (c.append) f |= codec.NLM_F_APPEND;
        return f;
    }
};

/// An interface address for `Socket.addressAdd`/`.addressDel`
/// (`RTM_NEWADDR`/`RTM_DELADDR` → struct ifaddrmsg + IFA_* attributes).
pub const AddressSpec = struct {
    /// Interface to add the address to.
    ifindex: u32,
    /// The interface's own address, 4 (IPv4) or 16 (IPv6) bytes — `IFA_LOCAL`.
    local: []const u8,
    /// CIDR prefix length.
    prefixlen: u8,
    /// Peer address on a point-to-point link (`IFA_ADDRESS`). When null the
    /// encoder repeats `local`, exactly like `ip addr add` on ordinary links.
    peer: ?[]const u8 = null,
    /// `IFA_BROADCAST` (IPv4 only; the kernel derives none by itself).
    broadcast: ?[]const u8 = null,
    /// `IFA_LABEL` — an IPv4 alias label, which must start with the interface
    /// name (kernel rule); omitted when null.
    label: ?[]const u8 = null,
    /// RT_SCOPE.* — UNIVERSE for a normal address, HOST for a loopback one.
    scope: u8 = RT_SCOPE.UNIVERSE,
    /// Legacy 8-bit `ifaddrmsg.ifa_flags` (IFA_F.* values <= 0xff).
    flags: u8 = 0,
    /// `IFA_FLAGS` attribute for the full 32-bit flag set (Linux >= 4.4);
    /// supersedes `flags` when set.
    flags32: ?u32 = null,
    /// AF.INET/AF.INET6; derived from `local.len` when null.
    family: ?u8 = null,
    /// `IFA_CACHEINFO` lifetimes in seconds (`preferred_lft`/`valid_lft` of
    /// `ip addr add`); both are sent when either is set, the other as
    /// `infinite_lft`. The kernel refuses preferred > valid.
    preferred_lft: ?u32 = null,
    valid_lft: ?u32 = null,
};

/// A route for `Socket.routeAdd`/`.routeDel` (`RTM_NEWROUTE`/`RTM_DELROUTE`
/// → struct rtmsg + RTA_* attributes). Omitting `dst` with
/// `dst_prefixlen == 0` is a default route (then `family` must be derivable
/// from `gateway`/`prefsrc`, or given explicitly).
pub const RouteSpec = struct {
    dst: ?[]const u8 = null,
    dst_prefixlen: u8 = 0,
    /// `RTA_GATEWAY` — a via-address; omit for a directly connected route
    /// (then `scope` is normally `RT_SCOPE.LINK`).
    gateway: ?[]const u8 = null,
    /// `RTA_VIA` — a via-address of ANY of the two IP families, independent of
    /// the route's own (`ip route add 10.9.0.0/24 via inet6 fe80::1 dev d0`).
    /// Excludes `gateway`, `hops` and `nhid` (`error.RouteConflict`).
    via: ?Via = null,
    /// `RTA_ENCAP` / `RTA_ENCAP_TYPE`: `ip route add … encap mpls|seg6|seg6local …`.
    encap: ?Encap = null,
    /// `RTA_SRC` — `from SRC/src_prefixlen`, a source-specific route (IPv6;
    /// the kernel refuses it for IPv4). `rtm_src_len` is `src_prefixlen`, by
    /// default the full address length.
    src: ?[]const u8 = null,
    src_prefixlen: ?u8 = null,
    /// `RTA_PREFSRC` — preferred source address for locally generated traffic.
    prefsrc: ?[]const u8 = null,
    /// `RTA_OIF` — output interface index.
    oif: ?u32 = null,
    /// `RTA_PRIORITY` — the route metric.
    priority: ?u32 = null,
    /// Table id. Values <= 255 go in `rtmsg.rtm_table`; larger ids go in the
    /// `RTA_TABLE` attribute with `rtm_table = RT_TABLE.UNSPEC`, like iproute2.
    table: u32 = RT_TABLE.MAIN,
    protocol: u8 = RTPROT.BOOT,
    /// RT_SCOPE.* — UNIVERSE with a gateway, LINK for on-link routes.
    scope: u8 = RT_SCOPE.UNIVERSE,
    /// RTN.* route type (UNICAST, BLACKHOLE, UNREACHABLE…).
    rtype: u8 = RTN.UNICAST,
    /// RTM_F_* route flags (`rtmsg.rtm_flags`); 0 for an ordinary route.
    rt_flags: u32 = 0,
    /// AF.INET/AF.INET6; derived from the address fields when null.
    family: ?u8 = null,
    /// Multipath (ECMP) route: `ip route add … nexthop via A weight W
    /// nexthop via B`. Excludes `gateway`, `oif` and `nhid`
    /// (`error.RouteConflict`). Add with `Create.append` to add a hop to an
    /// existing route.
    hops: []const HopSpec = &.{},
    /// `RTA_NH_ID`: use the nexthop object with this id (`ip route add …
    /// nhid N`). Excludes `gateway`, `oif` and `hops`.
    nhid: ?u32 = null,
    /// `RTA_METRICS`: `mtu`, `advmss`, `hoplimit` of `ip route add … mtu N`.
    mtu: ?u32 = null,
    advmss: ?u32 = null,
    hoplimit: ?u32 = null,
    /// `rtm_tos`.
    tos: u8 = 0,
};

/// A route lookup for `Socket.routeGet` (`ip route get DST [from SRC]
/// [oif N] [mark M]`): which route, source address and interface the kernel
/// would use for one destination.
pub const RouteLookup = struct {
    /// The destination host, 4 or 16 bytes.
    dst: []const u8,
    /// `from`: a source address of the same family.
    src: ?[]const u8 = null,
    oif: ?u32 = null,
    /// `RTA_MARK` — the firewall mark the lookup is made with.
    mark: ?u32 = null,
    tos: u8 = 0,
};

/// A link modification for `Socket.linkSet` (`RTM_NEWLINK` without
/// `NLM_F_CREATE` — the "change an existing device" form).
///
/// **The `ifi_change` mask is the classic rtnetlink footgun**: the kernel
/// applies `new = (old & ~change) | (flags & change)`, so a request must set
/// in `ifi_change` exactly the IFF_* bits it intends to touch and no others.
/// This encoder never sets a bit in the mask that the caller did not ask for:
/// `up` contributes only `IFF_UP`, and `flags`/`flags_mask` are the raw
/// escape hatch for everything else. A change with no flag bits and no
/// attributes is rejected (`error.NothingToChange`) rather than sent as a
/// silent no-op.
pub const LinkChange = struct {
    /// Admin state: true → up, false → down, null → leave alone.
    up: ?bool = null,
    /// `IFLA_MTU`.
    mtu: ?u32 = null,
    /// `IFLA_IFNAME` — rename the device.
    name: ?[]const u8 = null,
    /// `IFLA_ADDRESS` — set the link-layer address (6 bytes for Ethernet).
    mac: ?[]const u8 = null,
    /// `IFLA_TXQLEN`.
    txqlen: ?u32 = null,
    /// `IFLA_MASTER` — enslave the device to this bridge/bond ifindex; 0
    /// releases it (`ip link set … nomaster`). See `Socket.portEnslave`.
    master: ?u32 = null,
    /// `IFLA_NET_NS_FD` / `IFLA_NET_NS_PID` — move the device into the network
    /// namespace behind this fd (`ip link set … netns NAME`) or process.
    /// Mutually exclusive: fd wins.
    netns_fd: ?i32 = null,
    netns_pid: ?u32 = null,
    /// `IFLA_GROUP` (`ip link set … group N`).
    group: ?u32 = null,
    /// `IFLA_IFALIAS` (`ip link set … alias TEXT`), at most 255 bytes; the
    /// empty string clears it.
    alias: ?[]const u8 = null,
    /// SR-IOV settings of ONE virtual function (`ip link set dev PF vf N …`),
    /// `IFLA_VFINFO_LIST`; needs a driver with SR-IOV ops.
    vf: ?VfSpec = null,
    /// `ip link set dev X type KIND …`: `IFLA_LINKINFO` with the kind and its
    /// `kind_data`, to change a device's kind-specific settings (a tunnel's
    /// TTL, a bond's mode). The kernel refuses a kind that is not the
    /// device's; `kind_data` must agree with `kind` (`error.KindDataMismatch`),
    /// and a kind without `kind` is refused the same way. Only the members
    /// the data sets are sent, but a kernel may reset the others to their
    /// defaults on a change (tunnels do): `ip` sends them all.
    kind: ?[]const u8 = null,
    kind_data: KindData = .none,
    /// The tunnel's lower device (`ip link set dev X type gre … dev P`): the
    /// `IFLA_*_LINK` inside the kind data, for the kinds that carry it there
    /// (vxlan, gre, ipip/sit, ip6gre, ip6tnl, vti, xfrm). **Give it when the
    /// device has one**: the kernel builds a tunnel's changed parameters from
    /// zero, so a change without it unbinds the device from its lower
    /// device, whatever else it sets. Refused (`error.KindDataMismatch`)
    /// without `kind`, and for a kind whose lower device is not in its data.
    kind_parent: ?u32 = null,
    /// Raw IFF_* values to apply, gated by `flags_mask`.
    flags: u32 = 0,
    /// Raw `ifi_change` bits — which IFF_* bits `flags` may change.
    flags_mask: u32 = 0,
};

/// A virtual device to create with `Socket.linkAdd` (`RTM_NEWLINK` with
/// `NLM_F_CREATE` + `IFLA_LINKINFO`/`IFLA_INFO_KIND`).
pub const LinkAddSpec = struct {
    /// Device name (`IFLA_IFNAME`), 1..15 characters.
    name: []const u8,
    /// rtnl_link kind: "dummy", "veth", "bridge", "vlan", "vxlan"… The kernel
    /// answers `error.NotSupported` when no such link type is registered.
    kind: []const u8,
    mtu: ?u32 = null,
    mac: ?[]const u8 = null,
    /// Bring the device up in the same request (`ifi_flags`/`ifi_change` =
    /// IFF_UP).
    up: bool = false,
    /// `IFLA_LINK` — the lower device. Required for a "vlan".
    parent: ?u32 = null,
    /// Kind-specific `IFLA_INFO_DATA`; must agree with `kind`
    /// (`error.KindDataMismatch`).
    kind_data: KindData = .none,
};

/// `IFLA_INFO_DATA` for the kinds this module models.
pub const KindData = union(enum) {
    none,
    /// `ip link add <name> type veth peer name <peer>` — both ends are
    /// created by the one request.
    veth: struct { peer: []const u8 },
    /// `ip link add link <parent> name <name> type vlan id <id> [protocol …]`.
    /// `id` is 0…4094 (4095 is reserved, 802.1Q §9.6); null `protocol` lets
    /// the kernel default to 802.1Q, as `ip` does when none is given.
    vlan: struct { id: u16, protocol: ?VlanProtocol = null },
    /// `type vxlan` (kind "vxlan"); see `ext.Vxlan`.
    vxlan: ext.Vxlan,
    /// `type macvlan` / `macvtap` (kinds "macvlan", "macvtap"); needs `parent`.
    macvlan: ext.Macvlan,
    /// `type ipvlan` / `ipvtap`; needs `parent`.
    ipvlan: ext.Ipvlan,
    /// `type vrf table N`.
    vrf: ext.Vrf,
    /// `type bond …`.
    bond: ext.Bond,
    /// `type gre` / `gretap` over IPv4.
    gre: ext.Gre,
    /// `type ipip` / `sit` over IPv4.
    iptun: ext.Iptun,
    /// `type geneve`.
    geneve: ext.Geneve,
    /// `type ip6gre` / `ip6gretap` over IPv6.
    ip6gre: ext.Ip6Gre,
    /// `type ip6tnl`.
    ip6tnl: ext.Ip6tnl,
    /// `type vti` (IPv4 addresses) / `vti6` (IPv6 addresses).
    vti: ext.Vti,
    /// `type xfrm dev D if_id N`; needs `parent`.
    xfrm: ext.Xfrm,
    /// `type bareudp`.
    bareudp: ext.Bareudp,
    /// `type netkit`: both ends are created by the one request.
    netkit: ext.Netkit,
    /// Any other kind: the attributes of its `IFLA_INFO_DATA`, sent as given
    /// (the escape hatch for kinds this module does not type: erspan, fou
    /// tunnels, …). `kind` is free. "ifb" and "vcan" have no data: `.none`.
    raw: []const ext.RawAttr,

    fn accepts(d: KindData, kind: []const u8) bool {
        const eq = std.mem.eql;
        return switch (d) {
            .none, .raw => true,
            .veth => eq(u8, kind, "veth"),
            .vlan => eq(u8, kind, "vlan"),
            .vxlan => eq(u8, kind, "vxlan"),
            .macvlan => eq(u8, kind, "macvlan") or eq(u8, kind, "macvtap"),
            .ipvlan => eq(u8, kind, "ipvlan") or eq(u8, kind, "ipvtap"),
            .vrf => eq(u8, kind, "vrf"),
            .bond => eq(u8, kind, "bond"),
            .gre => |g| eq(u8, kind, "erspan") or (g.erspan == null and (eq(u8, kind, "gre") or eq(u8, kind, "gretap"))),
            .iptun => eq(u8, kind, "ipip") or eq(u8, kind, "sit"),
            .geneve => eq(u8, kind, "geneve"),
            .ip6gre => |g| eq(u8, kind, "ip6erspan") or (g.erspan == null and (eq(u8, kind, "ip6gre") or eq(u8, kind, "ip6gretap"))),
            .ip6tnl => eq(u8, kind, "ip6tnl"),
            .vti => eq(u8, kind, "vti") or eq(u8, kind, "vti6"),
            .xfrm => eq(u8, kind, "xfrm"),
            .bareudp => eq(u8, kind, "bareudp"),
            .netkit => eq(u8, kind, "netkit"),
        };
    }

    /// Kinds whose lower device travels inside their own data rather than as
    /// the top-level `IFLA_LINK`.
    fn parentInData(d: KindData) bool {
        return switch (d) {
            .vxlan, .gre, .iptun, .ip6gre, .ip6tnl, .vti, .xfrm => true,
            else => false,
        };
    }
};

/// VLAN tag protocol (the TPID), host order.
pub const VlanProtocol = enum(u16) {
    dot1q = 0x8100,
    dot1ad = 0x88a8,
};

/// A policy-routing rule for `Socket.ruleAdd`/`ruleDel` (`ip rule`).
pub const RuleSpec = struct {
    /// AF.INET/AF.INET6; derived from `src`/`dst` when null, required when
    /// neither is given (`ip` defaults to IPv4 there; this module asks).
    family: ?u8 = null,
    /// `from <src>/<src_len>`; `src_len` defaults to the full address.
    src: ?[]const u8 = null,
    src_len: ?u8 = null,
    /// `to <dst>/<dst_len>`.
    dst: ?[]const u8 = null,
    dst_len: ?u8 = null,
    iifname: ?[]const u8 = null,
    oifname: ?[]const u8 = null,
    fwmark: ?u32 = null,
    fwmask: ?u32 = null,
    /// `priority` (the rule's preference); the kernel picks one when null.
    priority: ?u32 = null,
    /// `table`/`lookup`. ≤ 255 travels in the header, larger in `FRA_TABLE`.
    table: ?u32 = null,
    /// Null: `to_table` for an add (what `ip rule add … table` sends), and
    /// "any" (0) for a delete, which matches on the fields given.
    action: ?RuleAction = null,
    /// `not` — invert the selector.
    invert: bool = false,
    /// `tos`/`dsfield` (`fib_rule_hdr.tos`).
    tos: u8 = 0,
    /// `goto PRIORITY`: the target rule; implies `action = .goto` when no
    /// action is given.
    goto: ?u32 = null,
    /// `suppress_prefixlength N` / `suppress_ifgroup N`.
    suppress_prefixlength: ?u32 = null,
    suppress_ifgroup: ?u32 = null,
    /// `l3mdev` — look up the VRF table of the incoming device.
    l3mdev: bool = false,
    /// `uidrange START-END`.
    uidrange: ?UidRange = null,
    /// `protocol N` — who installed the rule (`RTPROT.*`).
    protocol: ?u8 = null,
    /// `ipproto N`, `sport A-B`, `dport A-B`.
    ipproto: ?u8 = null,
    sport: ?PortRange = null,
    dport: ?PortRange = null,
};

/// A neighbour (ARP/NDP) entry for `Socket.neighborAdd`/`.neighborDel`
/// (`RTM_NEWNEIGH`/`RTM_DELNEIGH` → struct ndmsg + NDA_* attributes).
pub const NeighborSpec = struct {
    ifindex: u32,
    /// `NDA_DST` — the IP being resolved (4 or 16 bytes).
    dst: []const u8,
    /// `NDA_LLADDR` — the link-layer address it maps to; required for a
    /// PERMANENT entry, omitted for a delete.
    lladdr: ?[]const u8 = null,
    /// NUD.* state; PERMANENT is what `ip neigh add … nud permanent` sends.
    state: u16 = NUD.PERMANENT,
    /// NTF.* flags.
    flags: u8 = 0,
    /// RTN.* type; 0 (RTN.UNSPEC) matches iproute2.
    ntype: u8 = RTN.UNSPEC,
    /// AF.INET/AF.INET6; derived from `dst.len` when null.
    family: ?u8 = null,
};

/// Scoping + state selector for `Socket.neighborFlush`. `family`/`ifindex`
/// have the same client/kernel-side split as `Filter`. `state_mask` is what
/// `ip neigh flush`'s `nud <state>` selector overrides — the default is
/// `NEIGHBOR_FLUSH_DEFAULT_STATE` (iproute2 parity: PERMANENT/NOARP
/// exempted), but nothing forces that: pass `NUD.PERMANENT` (or any other
/// explicit combination, including `~@as(u16, 0)` for "every state") to
/// reach entries the default deliberately spares. The exemption is a
/// *default*, not a refusal.
pub const NeighborFlushFilter = struct {
    family: ?u8 = null,
    ifindex: ?u32 = null,
    state_mask: u16 = NEIGHBOR_FLUSH_DEFAULT_STATE,
};

/// Outcome of `Socket.neighborFlush`.
pub const FlushResult = struct {
    /// Entries the kernel confirmed deleted.
    deleted: usize = 0,
    /// Entries that matched the filter but were already gone by the time the
    /// delete reached the kernel (`error.NotFound` — ENOENT/ESRCH). Normal:
    /// the neighbour table is live and can change between the dump and the
    /// delete. Counted, not raised, so it never fails the flush.
    raced: usize = 0,
    /// Set when a delete failed for a reason OTHER than the entry having
    /// already vanished (`raced` covers that case) — e.g. `error.AccessDenied`
    /// if CAP_NET_ADMIN is lost partway through, or `error.Busy`. The loop
    /// stops at that entry, but `deleted`/`raced` above still count real
    /// deletions that already happened by then — those are not undone by the
    /// entry that failed. Same shape as `traceroute`'s `Trace.transport_err`:
    /// "eight good hops then a send failure" is an answer, not nothing, and a
    /// caller that only checks the return value for success/failure (instead
    /// of also reading `stopped`) would otherwise have no way to learn how
    /// far a destructive bulk operation actually got. `null` means every
    /// eligible entry was reached (deleted or raced) with no delete failure.
    stopped: ?WriteError = null,
    /// Dumped entries that were eligible by state but could never have been
    /// deleted at all: `error.MixedFamilies` from `buildNeighborRequest`,
    /// e.g. an `AF_BRIDGE` VXLAN FDB entry whose `NDA_DST` is a tunnel
    /// endpoint IP, not an address in the entry's own family. Same shape as
    /// the `dst_len == 0` degenerate-entry skip right above this loop: a
    /// delete-build error that is a property of the entry itself, not a
    /// kernel condition, so it is skipped rather than treated like
    /// `stopped` — one such entry must not stop a destructive bulk flush
    /// over the regular ARP/NDP entries that follow it in the dump.
    skipped: usize = 0,
};

/// `Socket.neighborFlush` fails outright only before it has deleted
/// anything: the initial dump (`Socket.neighbors`). Once the delete loop is
/// running, an entry's delete failure — other than `error.NotFound`, which
/// is a normal dump/delete race folded into `FlushResult.raced` — is
/// recorded in `FlushResult.stopped` instead of being raised, so the counts
/// already accumulated are never discarded. See `FlushResult.stopped`.
pub const FlushError = DumpError;

/// Per-entry outcome classifier for `Socket.neighborFlush`'s delete loop —
/// pulled out of the loop body so the skip-vs-stop decision is
/// unit-testable without a live netlink socket. Mutates `result` and
/// reports whether the loop should skip this entry and keep going, or stop
/// (`FlushResult.stopped` is set by this call in that case).
fn classifyFlushDelete(result: *FlushResult, err: WriteError) enum { skip, stop } {
    return switch (err) {
        error.NotFound => blk: {
            result.raced += 1;
            break :blk .skip;
        },
        error.MixedFamilies => blk: {
            result.skipped += 1;
            break :blk .skip;
        },
        else => blk: {
            result.stopped = err;
            break :blk .stop;
        },
    };
}

// ── write requests: builders (pure, offline-testable) ───────────────────────

pub const BuildError = error{
    OutOfMemory,
    /// An address slice was neither 4 (IPv4) nor 16 (IPv6) bytes.
    InvalidAddressLength,
    /// Two address fields of one request had different families.
    MixedFamilies,
    /// Nothing in the request implied an address family and none was given.
    FamilyRequired,
    /// An interface name/label was empty or >= IFNAMSIZ.
    InvalidName,
    /// A link-layer address was empty or longer than 32 bytes.
    InvalidLinkAddress,
    /// A `LinkChange` that would change nothing (empty `ifi_change`, no
    /// attributes) — rejected rather than sent as a silent no-op.
    NothingToChange,
    /// A prefix length longer than its address (`/33` on IPv4).
    InvalidPrefixLength,
    /// A VLAN id above 4094.
    InvalidVlanId,
    /// A kind that needs a lower device ("vlan") was given no `parent`.
    ParentRequired,
    /// `LinkAddSpec.kind_data` describes a different kind than `kind`.
    KindDataMismatch,
    /// A kind-data value the kernel could only mis-read (a VNI above 24 bits,
    /// a VRF without a table, …).
    InvalidKindData,
    /// More raw `IFLA_INFO_DATA` attributes than `ext.max_raw_attrs`.
    TooManyAttrs,
    /// A multipath hop without a gateway and an interface, or a weight
    /// outside 1…256.
    InvalidHop,
    /// A `VfSpec` the kernel would refuse (VLAN above 4095, QoS above 7, an
    /// ethertype other than 802.1Q / 802.1ad).
    InvalidVf,
    /// An `Encap` the kernel would refuse: no or too many MPLS labels or SRH
    /// segments, a label above 20 bits, a raw attribute list that is not one.
    InvalidEncap,
    /// More hops (or group members) than `ext.max_spec_hops`.
    TooManyHops,
    /// A route that mixes `hops`, `nhid`, `gateway` and `oif` — the kernel
    /// takes exactly one of the three ways to name a nexthop.
    RouteConflict,
    /// A nexthop object spec the kernel would refuse or misread: id 0,
    /// blackhole or group mixed with a gateway/oif, a bad group member.
    InvalidNexthop,
    /// A port/uid range whose start is above its end.
    InvalidRange,
    /// A nested attribute grew past what an `nlattr` length can express
    /// (65535 bytes), so the request cannot be sent as one message. Raised by
    /// `codec.nestEnd`; see its doc comment for why refusing beats truncating.
    AttrTooLong,
};

/// Family implied by an address length (4 → INET, 16 → INET6).
fn familyOf(addr: []const u8) BuildError!u8 {
    return switch (addr.len) {
        4 => AF.INET,
        16 => AF.INET6,
        else => error.InvalidAddressLength,
    };
}

/// Fold one optional address into the family being derived, checking that all
/// addresses in a request agree.
fn mergeFamily(current: ?u8, addr: ?[]const u8) BuildError!?u8 {
    const a = addr orelse return current;
    const fam = try familyOf(a);
    const cur = current orelse return fam;
    if (cur != fam) return error.MixedFamilies;
    return cur;
}

fn checkName(s: []const u8) BuildError!void {
    if (s.len == 0 or s.len >= ifnamsiz) return error.InvalidName;
}

fn checkAltName(s: []const u8) BuildError!void {
    if (s.len == 0 or s.len >= altifnamsiz or std.mem.findScalar(u8, s, 0) != null) return error.InvalidName;
}

fn checkLinkAddr(s: []const u8) BuildError!void {
    if (s.len == 0 or s.len > 32) return error.InvalidLinkAddress;
}

/// `codec.appendAttr` for payloads whose length is statically bounded well
/// under 64 KiB — the `AttrTooLong` arm is unreachable for every caller here
/// (names are < 16 bytes, addresses <= 16, link addresses <= 32).
fn appendAttrChecked(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    attr_type: u16,
    data: []const u8,
) std.mem.Allocator.Error!void {
    std.debug.assert(data.len <= std.math.maxInt(u16) - codec.attr_header_len);
    codec.appendAttr(gpa, list, attr_type, data) catch |err| switch (err) {
        error.AttrTooLong => unreachable,
        error.OutOfMemory => return error.OutOfMemory,
    };
}

fn appendAttrStringChecked(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    attr_type: u16,
    s: []const u8,
) std.mem.Allocator.Error!void {
    std.debug.assert(s.len < std.math.maxInt(u16) - codec.attr_header_len);
    codec.appendAttrString(gpa, list, attr_type, s) catch |err| switch (err) {
        error.AttrTooLong => unreachable,
        error.OutOfMemory => return error.OutOfMemory,
    };
}

/// Build an `RTM_NEWADDR`/`RTM_DELADDR` request. Wire layout (verified
/// against `strace -e sendmsg ip addr add 10.11.12.1/24 dev lo`, see SPEC.md):
/// nlmsghdr | ifaddrmsg{family, prefixlen, flags, scope, index} | IFA_LOCAL |
/// IFA_ADDRESS | [IFA_BROADCAST] | [IFA_LABEL] | [IFA_FLAGS].
fn buildAddressRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    msg_type: u16,
    flags: u16,
    spec: AddressSpec,
) BuildError![]u8 {
    var family = try familyOf(spec.local);
    family = (try mergeFamily(family, spec.peer)).?;
    if (spec.broadcast) |b| if (b.len != spec.local.len) return error.MixedFamilies;
    if (spec.family) |f| if (f != family) return error.MixedFamilies;
    if (spec.label) |l| try checkName(l);
    const max_prefix: u8 = if (family == AF.INET6) 128 else 32;
    if (spec.prefixlen > max_prefix) return error.InvalidAddressLength;

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, flags, seq, 0);

    var fixed: [ifaddrmsg_len]u8 = @splat(0);
    fixed[0] = family;
    fixed[1] = spec.prefixlen;
    fixed[2] = spec.flags;
    fixed[3] = spec.scope;
    std.mem.writeInt(u32, fixed[4..8], spec.ifindex, native_endian);
    try codec.appendPadded(gpa, &list, &fixed);

    try appendAttrChecked(gpa, &list, ifa_local, spec.local);
    try appendAttrChecked(gpa, &list, ifa_address, spec.peer orelse spec.local);
    if (spec.broadcast) |b| try appendAttrChecked(gpa, &list, ifa_broadcast, b);
    if (spec.label) |l| try appendAttrStringChecked(gpa, &list, ifa_label, l);
    if (spec.flags32) |f| try codec.appendAttrU32(gpa, &list, ifa_flags_attr, f);
    if (spec.preferred_lft != null or spec.valid_lft != null) {
        var ci: [16]u8 = @splat(0); // cstamp/tstamp stay 0 on a request
        std.mem.writeInt(u32, ci[0..4], spec.preferred_lft orelse infinite_lft, native_endian);
        std.mem.writeInt(u32, ci[4..8], spec.valid_lft orelse infinite_lft, native_endian);
        try appendAttrChecked(gpa, &list, ifa_cacheinfo, &ci);
    }

    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build an `RTM_NEWROUTE`/`RTM_DELROUTE` request. Wire layout (verified
/// against `strace -e sendmsg ip route add …`): nlmsghdr | rtmsg{family,
/// dst_len, src_len, tos, table, protocol, scope, type, flags} | [RTA_DST] |
/// [RTA_GATEWAY] | [RTA_OIF] | [RTA_PREFSRC] | [RTA_PRIORITY] | [RTA_TABLE].
fn buildRouteRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    msg_type: u16,
    flags: u16,
    spec: RouteSpec,
) BuildError![]u8 {
    var family: ?u8 = spec.family;
    family = try mergeFamily(family, spec.dst);
    family = try mergeFamily(family, spec.gateway);
    family = try mergeFamily(family, spec.prefsrc);
    family = try mergeFamily(family, spec.src);
    if (spec.nhid != null and (spec.gateway != null or spec.oif != null)) return error.RouteConflict;
    if (spec.via) |v| {
        try ext.checkVia(v);
        if (spec.gateway != null or spec.nhid != null or spec.hops.len != 0) return error.RouteConflict;
    }
    if (spec.hops.len != 0) {
        if (spec.gateway != null or spec.oif != null or spec.nhid != null) return error.RouteConflict;
        if (try ext.hopsFamily(spec.hops)) |hf| {
            if (family) |f| if (f != hf) return error.MixedFamilies;
            family = hf;
        }
    }
    const fam = family orelse return error.FamilyRequired;
    const max_prefix: u8 = if (fam == AF.INET6) 128 else 32;
    if (spec.dst_prefixlen > max_prefix) return error.InvalidAddressLength;
    const src_len: u8 = if (spec.src != null) spec.src_prefixlen orelse max_prefix else 0;
    if (spec.src == null and spec.src_prefixlen != null) return error.RouteConflict;
    if (src_len > max_prefix) return error.InvalidAddressLength;

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, flags, seq, 0);

    var fixed: [rtmsg_len]u8 = @splat(0);
    fixed[0] = fam;
    fixed[1] = spec.dst_prefixlen;
    fixed[2] = src_len;
    fixed[3] = spec.tos;
    fixed[4] = if (spec.table <= 255) @intCast(spec.table) else @intCast(RT_TABLE.UNSPEC);
    fixed[5] = spec.protocol;
    fixed[6] = spec.scope;
    fixed[7] = spec.rtype;
    std.mem.writeInt(u32, fixed[8..12], spec.rt_flags, native_endian);
    try codec.appendPadded(gpa, &list, &fixed);

    if (spec.dst) |d| try appendAttrChecked(gpa, &list, RTA.DST, d);
    if (spec.src) |s| try appendAttrChecked(gpa, &list, RTA.SRC, s);
    // iproute2 puts the encapsulation before the next hop.
    if (spec.encap) |e| try encap.appendEncap(gpa, &list, e);
    if (spec.gateway) |g| try appendAttrChecked(gpa, &list, RTA.GATEWAY, g);
    if (spec.via) |v| try ext.appendVia(gpa, &list, v);
    if (spec.oif) |o| try codec.appendAttrU32(gpa, &list, RTA.OIF, o);
    if (spec.prefsrc) |p| try appendAttrChecked(gpa, &list, RTA.PREFSRC, p);
    if (spec.priority) |p| try codec.appendAttrU32(gpa, &list, RTA.PRIORITY, p);
    try ext.appendMetrics(gpa, &list, spec.mtu, spec.advmss, spec.hoplimit);
    if (spec.table > 255) try codec.appendAttrU32(gpa, &list, RTA.TABLE, spec.table);
    if (spec.nhid) |id| try codec.appendAttrU32(gpa, &list, RTA.NH_ID, id);
    if (spec.hops.len != 0) try ext.appendMultipath(gpa, &list, spec.hops);

    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build the `RTM_NEWLINK` "modify an existing device" request. See
/// `LinkChange` for the `ifi_change` mask discipline.
fn buildLinkSetRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    ifindex: u32,
    change: LinkChange,
) BuildError![]u8 {
    if (change.name) |n| try checkName(n);
    if (change.mac) |m| try checkLinkAddr(m);
    if (change.alias) |a| if (a.len > 255) return error.InvalidName;
    if (change.vf) |v| try vf.check(v);
    if (change.kind) |k| {
        try checkName(k);
        if (!change.kind_data.accepts(k)) return error.KindDataMismatch;
    } else if (change.kind_data != .none or change.kind_parent != null) return error.KindDataMismatch;
    if (change.kind_parent != null and !change.kind_data.parentInData()) return error.KindDataMismatch;

    var mask: u32 = change.flags_mask;
    var value: u32 = change.flags & change.flags_mask;
    if (change.up) |up| {
        mask |= IFF.UP;
        value = (value & ~IFF.UP) | (if (up) IFF.UP else 0);
    }
    const has_attrs = change.mtu != null or change.name != null or
        change.mac != null or change.txqlen != null or change.master != null or
        change.netns_fd != null or change.netns_pid != null or change.group != null or change.alias != null or
        change.vf != null or change.kind != null;
    if (mask == 0 and !has_attrs) return error.NothingToChange;

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(
        gpa,
        &list,
        RTM_NEWLINK,
        codec.NLM_F_REQUEST | codec.NLM_F_ACK,
        seq,
        0,
    );
    try appendIfinfomsg(gpa, &list, ifindex, value, mask);

    if (change.mtu) |m| try codec.appendAttrU32(gpa, &list, ifla_mtu, m);
    if (change.txqlen) |t| try codec.appendAttrU32(gpa, &list, ifla_txqlen, t);
    if (change.mac) |m| try appendAttrChecked(gpa, &list, ifla_address, m);
    if (change.name) |n| try appendAttrStringChecked(gpa, &list, ifla_ifname, n);
    // IFLA_MASTER last: with nothing else set this reproduces `ip link set dev
    // X master Y` / `… nomaster` byte-for-byte.
    if (change.master) |m| try codec.appendAttrU32(gpa, &list, IFLA_MASTER, m);
    if (change.group) |g| try codec.appendAttrU32(gpa, &list, IFLA_GROUP, g);
    if (change.alias) |a| try appendAttrStringChecked(gpa, &list, IFLA_IFALIAS, a);
    if (change.vf) |v| try vf.appendVfInfoList(gpa, &list, v);
    if (change.kind) |k| try appendLinkInfo(gpa, &list, k, change.kind_data, change.kind_parent);
    if (change.netns_fd) |fd| {
        try codec.appendAttrU32(gpa, &list, IFLA_NET_NS_FD, @bitCast(fd));
    } else if (change.netns_pid) |pid| {
        try codec.appendAttrU32(gpa, &list, IFLA_NET_NS_PID, pid);
    }

    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// `IFLA_LINKINFO { IFLA_INFO_KIND, IFLA_INFO_DATA }` of a create or a change.
fn appendLinkInfo(gpa: std.mem.Allocator, list: *std.ArrayList(u8), kind: []const u8, kind_data: KindData, parent: ?u32) BuildError!void {
    const nest = try codec.nestBegin(gpa, list, ifla_linkinfo);
    try appendAttrStringChecked(gpa, list, IFLA_INFO.KIND, kind);
    switch (kind_data) {
        .none => {},
        .veth => |v| {
            // VETH_INFO_PEER carries a whole peer link request body: a zeroed
            // ifinfomsg, then the peer's IFLA_IFNAME. `ip` sets no
            // NLA_F_NESTED on either level, and neither does this.
            const data = try codec.nestBegin(gpa, list, IFLA_INFO.DATA);
            const peer = try codec.nestBegin(gpa, list, VETH_INFO_PEER);
            try appendIfinfomsg(gpa, list, 0, 0, 0);
            try appendAttrStringChecked(gpa, list, ifla_ifname, v.peer);
            try codec.nestEnd(list, peer);
            try codec.nestEnd(list, data);
        },
        .vlan => |v| {
            const data = try codec.nestBegin(gpa, list, IFLA_INFO.DATA);
            // PROTOCOL (when given) precedes ID, and is __be16 (captured
            // `protocol 802.1ad` → 88 a8).
            if (v.protocol) |pr| try codec.appendAttrBe16(gpa, list, IFLA_VLAN.PROTOCOL, @backingInt(pr));
            try codec.appendAttrU16(gpa, list, IFLA_VLAN.ID, v.id);
            try codec.nestEnd(list, data);
        },
        .vxlan => |v| try ext.encodeVxlan(gpa, list, v, parent),
        .macvlan => |v| try ext.encodeMacvlan(gpa, list, v),
        .ipvlan => |v| try ext.encodeIpvlan(gpa, list, v),
        .vrf => |v| try ext.encodeVrf(gpa, list, v),
        .bond => |v| try ext.encodeBond(gpa, list, v),
        .gre => |v| try ext.encodeGre(gpa, list, v, parent),
        .iptun => |v| try ext.encodeIptun(gpa, list, v, parent),
        .geneve => |v| try ext.encodeGeneve(gpa, list, v),
        .ip6gre => |v| try ext.encodeIp6Gre(gpa, list, v, parent),
        .ip6tnl => |v| try ext.encodeIp6tnl(gpa, list, v, parent),
        .vti => |v| try ext.encodeVti(gpa, list, v, parent, std.mem.eql(u8, kind, "vti6")),
        .xfrm => |v| try ext.encodeXfrm(gpa, list, v, parent),
        .bareudp => |v| try ext.encodeBareudp(gpa, list, v),
        .netkit => |v| try ext.encodeNetkit(gpa, list, v),
        .raw => |v| try ext.encodeRaw(gpa, list, v),
    }
    try codec.nestEnd(list, nest);
}

/// Build the `RTM_NEWLINK` "create a virtual device" request. Wire layout
/// (verified against `strace -e sendmsg ip link add name zdum0 type dummy`):
/// nlmsghdr | ifinfomsg{index 0} | IFLA_IFNAME | IFLA_LINKINFO{IFLA_INFO_KIND}.
/// The nest carries no `NLA_F_NESTED` bit — matching iproute2; the kernel's
/// validator ignores it either way.
fn buildLinkAddRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    flags: u16,
    spec: LinkAddSpec,
) BuildError![]u8 {
    try checkName(spec.name);
    try checkName(spec.kind);
    if (spec.mac) |m| try checkLinkAddr(m);
    if (!spec.kind_data.accepts(spec.kind)) return error.KindDataMismatch;
    switch (spec.kind_data) {
        .none, .vxlan, .vrf, .bond, .gre, .iptun, .geneve, .raw => {},
        .ip6gre, .ip6tnl, .vti, .bareudp, .netkit => {},
        .xfrm => if (spec.parent == null) return error.ParentRequired,
        .macvlan, .ipvlan => if (spec.parent == null) return error.ParentRequired,
        .veth => |v| try checkName(v.peer),
        .vlan => |v| {
            if (v.id > 4094) return error.InvalidVlanId;
            if (spec.parent == null) return error.ParentRequired;
        },
    }

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, RTM_NEWLINK, flags, seq, 0);
    const up_bit: u32 = if (spec.up) IFF.UP else 0;
    try appendIfinfomsg(gpa, &list, 0, up_bit, up_bit);

    // `ip link add link zv0 name zv0.10 type vlan id 10` sends IFLA_LINK
    // before IFLA_IFNAME (captured; see the test).
    if (spec.parent) |p| if (!spec.kind_data.parentInData()) try codec.appendAttrU32(gpa, &list, IFLA_LINK, p);
    try appendAttrStringChecked(gpa, &list, ifla_ifname, spec.name);
    if (spec.mtu) |m| try codec.appendAttrU32(gpa, &list, ifla_mtu, m);
    if (spec.mac) |m| try appendAttrChecked(gpa, &list, ifla_address, m);
    try appendLinkInfo(gpa, &list, spec.kind, spec.kind_data, spec.parent);

    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build an `RTM_DELLINK` request (index only — `ip link del` sends exactly
/// nlmsghdr + ifinfomsg with `ifi_change = 0`).
fn buildLinkDelRequest(gpa: std.mem.Allocator, seq: u32, ifindex: u32) BuildError![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(
        gpa,
        &list,
        RTM_DELLINK,
        codec.NLM_F_REQUEST | codec.NLM_F_ACK,
        seq,
        0,
    );
    try appendIfinfomsg(gpa, &list, ifindex, 0, 0);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build the single-route lookup `ip route get` sends: `RTM_GETROUTE` without
/// `NLM_F_DUMP`, a host-length `rtmsg` and `RTA_DST` [`RTA_SRC`] [`RTA_OIF`]
/// [`RTA_MARK`].
fn buildRouteGetRequest(gpa: std.mem.Allocator, seq: u32, spec: RouteLookup) BuildError![]u8 {
    const fam = try familyOf(spec.dst);
    if (spec.src) |s| if ((try familyOf(s)) != fam) return error.MixedFamilies;
    const host_bits: u8 = if (fam == AF.INET6) 128 else 32;

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, RTM_GETROUTE, codec.NLM_F_REQUEST, seq, 0);
    var fixed: [rtmsg_len]u8 = @splat(0);
    fixed[0] = fam;
    fixed[1] = host_bits;
    fixed[2] = if (spec.src != null) host_bits else 0;
    fixed[3] = spec.tos;
    try codec.appendPadded(gpa, &list, &fixed);
    try appendAttrChecked(gpa, &list, RTA.DST, spec.dst);
    if (spec.src) |a| try appendAttrChecked(gpa, &list, RTA.SRC, a);
    if (spec.oif) |o| try codec.appendAttrU32(gpa, &list, RTA.OIF, o);
    if (spec.mark) |m| try codec.appendAttrU32(gpa, &list, RTA.MARK, m);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build the single-link lookup (`ip link show dev NAME`): `RTM_GETLINK`
/// without `NLM_F_DUMP`, by `ifindex` (when non-zero) or by `IFLA_IFNAME`.
fn buildLinkGetRequest(gpa: std.mem.Allocator, seq: u32, ifindex: u32, name: ?[]const u8) BuildError![]u8 {
    if (name) |n| try checkAltName(n);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, RTM_GETLINK, codec.NLM_F_REQUEST, seq, 0);
    try appendIfinfomsg(gpa, &list, ifindex, 0, 0);
    // The kernel resolves an alternative name given as IFLA_IFNAME too, but
    // IFLA_IFNAME is limited to IFNAMSIZ; `ip` switches on the length as well.
    if (name) |n| try appendAttrStringChecked(gpa, &list, if (n.len < ifnamsiz) ifla_ifname else IFLA_ALT_IFNAME, n);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build an `RTM_NEWLINKPROP` / `RTM_DELLINKPROP` request for one alternative
/// name: nlmsghdr | ifinfomsg | IFLA_PROP_LIST { IFLA_ALT_IFNAME }.
fn buildAltNameRequest(gpa: std.mem.Allocator, seq: u32, msg_type: u16, flags: u16, ifindex: u32, name: []const u8) BuildError![]u8 {
    try checkAltName(name);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, flags, seq, 0);
    try appendIfinfomsg(gpa, &list, ifindex, 0, 0);
    const nest = try codec.nestBegin(gpa, &list, IFLA_PROP_LIST | codec.NLA_F_NESTED);
    try appendAttrStringChecked(gpa, &list, IFLA_ALT_IFNAME, name);
    try codec.nestEnd(&list, nest);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build an `RTM_NEWADDRLABEL` / `RTM_DELADDRLABEL` request: nlmsghdr |
/// ifaddrlblmsg | IFAL_LABEL | IFAL_ADDRESS (the order `ip addrlabel` sends).
fn buildAddrLabelRequest(gpa: std.mem.Allocator, seq: u32, msg_type: u16, flags: u16, spec: AddrLabelSpec) BuildError![]u8 {
    if (spec.prefixlen > 128) return error.InvalidPrefixLength;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, flags, seq, 0);
    var fixed: [ifaddrlblmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET6;
    fixed[2] = spec.prefixlen;
    std.mem.writeInt(u32, fixed[4..8], spec.ifindex, native_endian);
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttrU32(gpa, &list, IFAL.LABEL, spec.label);
    try appendAttrChecked(gpa, &list, IFAL.ADDRESS, &spec.prefix);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build the `RTM_GETLINK` request that asks for one link with its SR-IOV
/// VF list: `IFLA_EXT_MASK = RTEXT_FILTER_VF | RTEXT_FILTER_SKIP_STATS` (9,
/// what `ip -d link show dev X` sends) first, then the name when given.
/// Verified against an iproute2 6.19.0 capture.
fn buildLinkVfGetRequest(gpa: std.mem.Allocator, seq: u32, ifindex: u32, name: ?[]const u8) BuildError![]u8 {
    if (name) |n| try checkName(n);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, RTM_GETLINK, codec.NLM_F_REQUEST, seq, 0);
    try appendIfinfomsg(gpa, &list, ifindex, 0, 0);
    try codec.appendAttrU32(gpa, &list, vf.IFLA_EXT_MASK, vf.RTEXT_FILTER_VF | vf.RTEXT_FILTER_SKIP_STATS);
    if (name) |n| try appendAttrStringChecked(gpa, &list, ifla_ifname, n);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// Build an `RTM_NEWRULE`/`RTM_DELRULE` request: nlmsghdr | fib_rule_hdr |
/// FRA_SRC | FRA_DST | FRA_IIFNAME | FRA_OIFNAME | FRA_FWMARK | FRA_FWMASK |
/// FRA_PRIORITY | FRA_TABLE (each only when set). Verified against
/// `strace -e sendmsg ip rule add …` / `ip rule del priority …`.
fn buildRuleRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    msg_type: u16,
    flags: u16,
    spec: RuleSpec,
) BuildError![]u8 {
    var fam = try mergeFamily(null, spec.src);
    fam = try mergeFamily(fam, spec.dst);
    if (spec.family) |f| {
        if (fam) |d| if (d != f) return error.MixedFamilies;
        fam = f;
    }
    const family = fam orelse return error.FamilyRequired;
    const max_len: u8 = if (family == AF.INET6) 128 else 32;
    const src_len: u8 = if (spec.src) |_| spec.src_len orelse max_len else 0;
    const dst_len: u8 = if (spec.dst) |_| spec.dst_len orelse max_len else 0;
    if (src_len > max_len or dst_len > max_len) return error.InvalidPrefixLength;
    if (spec.iifname) |n| try checkName(n);
    if (spec.oifname) |n| try checkName(n);
    const table = spec.table orelse 0;
    if (spec.uidrange) |r| if (r.start > r.end) return error.InvalidRange;
    if (spec.sport) |r| if (r.start > r.end) return error.InvalidRange;
    if (spec.dport) |r| if (r.start > r.end) return error.InvalidRange;
    const default_action: u8 = if (msg_type != RTM_NEWRULE)
        0
    else if (spec.goto != null)
        @backingInt(RuleAction.goto)
    else
        @backingInt(RuleAction.to_table);

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, flags, seq, 0);
    var fixed: [fib_rule_hdr_len]u8 = @splat(0);
    fixed[0] = family;
    fixed[1] = dst_len;
    fixed[2] = src_len;
    fixed[3] = spec.tos;
    fixed[4] = if (table <= 255) @intCast(table) else @intCast(RT_TABLE.UNSPEC);
    fixed[7] = if (spec.action) |a| @backingInt(a) else default_action;
    std.mem.writeInt(u32, fixed[8..12], if (spec.invert) FIB_RULE_INVERT else 0, native_endian);
    try codec.appendPadded(gpa, &list, &fixed);
    if (spec.src) |a| try codec.appendAttr(gpa, &list, FRA.SRC, a);
    if (spec.dst) |a| try codec.appendAttr(gpa, &list, FRA.DST, a);
    if (spec.iifname) |n| try appendAttrStringChecked(gpa, &list, FRA.IIFNAME, n);
    if (spec.oifname) |n| try appendAttrStringChecked(gpa, &list, FRA.OIFNAME, n);
    if (spec.fwmark) |m| try codec.appendAttrU32(gpa, &list, FRA.FWMARK, m);
    if (spec.fwmask) |m| try codec.appendAttrU32(gpa, &list, FRA.FWMASK, m);
    if (spec.priority) |p| try codec.appendAttrU32(gpa, &list, FRA.PRIORITY, p);
    if (table > 255) try codec.appendAttrU32(gpa, &list, FRA.TABLE, table);
    if (spec.goto) |g| try codec.appendAttrU32(gpa, &list, FRA.GOTO, g);
    if (spec.suppress_prefixlength) |v| try codec.appendAttrU32(gpa, &list, FRA.SUPPRESS_PREFIXLEN, v);
    if (spec.suppress_ifgroup) |v| try codec.appendAttrU32(gpa, &list, FRA.SUPPRESS_IFGROUP, v);
    if (spec.l3mdev) try codec.appendAttrU8(gpa, &list, FRA.L3MDEV, 1);
    if (spec.protocol) |v| try codec.appendAttrU8(gpa, &list, FRA.PROTOCOL, v);
    if (spec.ipproto) |v| try codec.appendAttrU8(gpa, &list, FRA.IP_PROTO, v);
    if (spec.uidrange) |r| {
        var raw: [8]u8 = undefined;
        std.mem.writeInt(u32, raw[0..4], r.start, native_endian);
        std.mem.writeInt(u32, raw[4..8], r.end, native_endian);
        try appendAttrChecked(gpa, &list, FRA.UID_RANGE, &raw);
    }
    inline for (.{ .{ spec.sport, FRA.SPORT_RANGE }, .{ spec.dport, FRA.DPORT_RANGE } }) |pr| {
        if (pr[0]) |r| {
            var raw: [4]u8 = undefined;
            std.mem.writeInt(u16, raw[0..2], r.start, native_endian);
            std.mem.writeInt(u16, raw[2..4], r.end, native_endian);
            try appendAttrChecked(gpa, &list, pr[1], &raw);
        }
    }
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// struct ifinfomsg: u8 family, u8 pad, u16 type, i32 index, u32 flags,
/// u32 change. Family/type stay 0 (AF_UNSPEC/ARPHRD_NETROM) exactly as
/// iproute2 sends them.
fn appendIfinfomsg(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    ifindex: u32,
    flags: u32,
    change: u32,
) std.mem.Allocator.Error!void {
    var fixed: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, fixed[4..8], @bitCast(ifindex), native_endian);
    std.mem.writeInt(u32, fixed[8..12], flags, native_endian);
    std.mem.writeInt(u32, fixed[12..16], change, native_endian);
    try codec.appendPadded(gpa, list, &fixed);
}

/// Build an `RTM_NEWNEIGH`/`RTM_DELNEIGH` request. Wire layout (verified
/// against `strace -e sendmsg ip neigh add … lladdr … nud permanent`):
/// nlmsghdr | ndmsg{family, pad, ifindex, state, flags, type} | NDA_DST |
/// [NDA_LLADDR].
fn buildNeighborRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    msg_type: u16,
    flags: u16,
    spec: NeighborSpec,
) BuildError![]u8 {
    const family = try familyOf(spec.dst);
    if (spec.family) |f| if (f != family) return error.MixedFamilies;
    if (spec.lladdr) |l| try checkLinkAddr(l);

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, flags, seq, 0);

    var fixed: [ndmsg_len]u8 = @splat(0);
    fixed[0] = family;
    std.mem.writeInt(i32, fixed[4..8], @bitCast(spec.ifindex), native_endian);
    std.mem.writeInt(u16, fixed[8..10], spec.state, native_endian);
    fixed[10] = spec.flags;
    fixed[11] = spec.ntype;
    try codec.appendPadded(gpa, &list, &fixed);

    try appendAttrChecked(gpa, &list, NDA.DST, spec.dst);
    if (spec.lladdr) |l| try appendAttrChecked(gpa, &list, NDA.LLADDR, l);

    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// The request builders as pure functions: each returns one complete netlink
/// message (owned, free with `gpa.free`) without touching a socket, for a
/// caller that sends through its own transport (`Socket.nextSeq` +
/// `Socket.requestAck`, or `Socket.send` + `recvDatagram`), batches several
/// requests, or wants to inspect the bytes. `Socket`'s write methods are these
/// plus the send and the ACK wait, so the bytes are identical.
///
/// `msg_type` is `RTM_NEWROUTE`/`RTM_DELROUTE` (and likewise per family) and
/// `flags` the `nlmsg_flags` of `Create.flags()` for an add, or
/// `NLM_F_REQUEST | NLM_F_ACK` for a delete.
pub const builders = struct {
    pub const address = buildAddressRequest;
    pub const route = buildRouteRequest;
    pub const linkSet = buildLinkSetRequest;
    pub const linkAdd = buildLinkAddRequest;
    pub const linkDel = buildLinkDelRequest;
    pub const rule = buildRuleRequest;
    pub const neighbor = buildNeighborRequest;
    pub const routeGet = buildRouteGetRequest;
    pub const linkGet = buildLinkGetRequest;
    pub const altName = buildAltNameRequest;
    pub const addrLabel = buildAddrLabelRequest;
    pub const linkVfGet = buildLinkVfGetRequest;
};

// ── errno mapping ───────────────────────────────────────────────────────────

/// Map the negative errno of an NLMSG_ERROR reply onto the dump error set.
/// (The codec keeps the exact code — `Message.errorCode` — for callers doing
/// custom queries.)
pub fn errorFromCode(code: i32) DumpError {
    if (code >= 0 or code == std.math.minInt(i32)) return error.Unexpected;
    return switch (@as(u32, @intCast(-code))) {
        @backingInt(linux.E.PERM), @backingInt(linux.E.ACCES) => error.AccessDenied,
        @backingInt(linux.E.INVAL), @backingInt(linux.E.OPNOTSUPP) => error.InvalidRequest,
        @backingInt(linux.E.NOBUFS), @backingInt(linux.E.NOMEM) => error.SystemResources,
        else => error.Unexpected,
    };
}

/// Transport failures shared by the dump and write paths.
pub const RequestError = error{
    OutOfMemory,
    SendFailed,
    RecvFailed,
    SystemResources,
    /// A reply failed wire-format validation (bounds/length checks).
    MalformedReply,
    /// Missing CAP_NET_ADMIN (EPERM/EACCES) — every write op needs it.
    AccessDenied,
    /// The entry already exists and the request was exclusive (EEXIST).
    Exists,
    /// No such entry to delete (ENOENT/ESRCH).
    NotFound,
    /// No such interface (ENODEV) — e.g. a stale ifindex.
    NoSuchDevice,
    /// The address is not on this interface, or is not assignable
    /// (EADDRNOTAVAIL) — typically a delete of an address that is not there.
    AddressNotAvailable,
    /// The nexthop is not reachable (ENETUNREACH/EHOSTUNREACH) — e.g. a
    /// gateway outside every configured prefix.
    NetworkUnreachable,
    /// The device is not operationally up (ENETDOWN), so the request cannot
    /// take effect: the kernel's `br_set_port_state` refuses anything but
    /// `BR_STATE_DISABLED` unless `netif_oper_up()` holds for the port, and a
    /// veth whose peer is still down never satisfies that.
    ///
    /// Distinct from `NoSuchDevice` (there *is* a device) and from
    /// `NetworkUnreachable` (that is about routing, not link state). This
    /// mapping was missing: the single most ordinary way a bridge-port state
    /// change fails arrived as `error.Unexpected`, which says nothing, and
    /// SPEC.md recorded that as deliberate on the grounds that widening the
    /// shared table would disturb the sibling modules composing this set.
    /// It does not — adding a member to a Zig error set is source-compatible,
    /// and the sibling `nl80211` had already mapped the identical errno to its
    /// own `NetworkDown` for the identical reason.
    NetworkDown,
    /// The device or entry is busy (EBUSY).
    Busy,
    /// The kernel rejected the request's shape (EINVAL).
    InvalidRequest,
    /// The kernel lacks this feature: unknown link kind, unsupported family
    /// (EOPNOTSUPP/EAFNOSUPPORT/EPROTONOSUPPORT).
    NotSupported,
    /// The reply loop consumed `max_await_messages` netlink messages without
    /// ever seeing the `NLMSG_ERROR` that terminates it. See that constant:
    /// `awaitAckStrict` used to loop forever in this case.
    TooManyMessages,
    Unexpected,
};

/// Everything a write op can fail with: message construction + transport +
/// the kernel's mapped errno.
pub const WriteError = RequestError || BuildError;

/// What the single-object lookups (`routeGet`, `linkByName`, `nexthopGet`)
/// can fail with: the same set as a write.
pub const LookupError = WriteError;

/// Map the negative errno of an `NLMSG_ERROR` reply onto `RequestError`. The
/// exact code stays available via `codec.Message.errorCode`, and the kernel's
/// reason string via `Socket.lastErrorMessage`.
pub fn writeErrorFromCode(code: i32) RequestError {
    if (code >= 0 or code == std.math.minInt(i32)) return error.Unexpected;
    return switch (@as(u32, @intCast(-code))) {
        @backingInt(linux.E.PERM), @backingInt(linux.E.ACCES) => error.AccessDenied,
        @backingInt(linux.E.EXIST) => error.Exists,
        @backingInt(linux.E.NOENT), @backingInt(linux.E.SRCH) => error.NotFound,
        @backingInt(linux.E.NODEV) => error.NoSuchDevice,
        @backingInt(linux.E.ADDRNOTAVAIL) => error.AddressNotAvailable,
        @backingInt(linux.E.NETUNREACH), @backingInt(linux.E.HOSTUNREACH) => error.NetworkUnreachable,
        @backingInt(linux.E.NETDOWN) => error.NetworkDown,
        @backingInt(linux.E.BUSY) => error.Busy,
        @backingInt(linux.E.INVAL) => error.InvalidRequest,
        @backingInt(linux.E.OPNOTSUPP),
        @backingInt(linux.E.AFNOSUPPORT),
        @backingInt(linux.E.PROTONOSUPPORT),
        => error.NotSupported,
        @backingInt(linux.E.NOBUFS), @backingInt(linux.E.NOMEM) => error.SystemResources,
        else => error.Unexpected,
    };
}

// ── socket transport ────────────────────────────────────────────────────────

pub const OpenError = error{
    OutOfMemory,
    AccessDenied,
    /// Kernel without AF_NETLINK/NETLINK_ROUTE support.
    ProtocolNotSupported,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    SystemResources,
    Unexpected,
};

pub const DumpError = error{
    OutOfMemory,
    SendFailed,
    RecvFailed,
    SystemResources,
    /// A reply failed wire-format validation (bounds/length checks).
    MalformedReply,
    /// The kernel signalled NLM_F_DUMP_INTR on every retry — the tables were
    /// changing faster than they could be dumped.
    InconsistentDump,
    AccessDenied,
    InvalidRequest,
    /// One dump attempt consumed `max_dump_messages` datagrams without ever
    /// reaching `NLMSG_DONE` (the dump loops used to run forever in this
    /// case), or delivered more than `max_dump_records` (4 Mi) payload
    /// messages. Ask the kernel a narrower question (a filter) instead.
    TooManyMessages,
    Unexpected,
};

const initial_recv_buf_len = 8192; // libmnl's MNL_SOCKET_BUFFER_SIZE ceiling
const max_recv_buf_len = 1 << 24; // hard cap on receive-buffer growth
const max_dump_attempts = 4; // NLM_F_DUMP_INTR restarts before giving up
/// Datagrams from a non-kernel sender that one `recvDatagramLimit` call
/// discards before it gives up with `error.ForeignDatagramLimit` (sweep GZ REV).
/// Only a CAP_NET_ADMIN peer in the same network namespace can address our
/// port id, and a legitimate peer never does, so the cap is generous. The
/// receive timeout (`SO_RCVTIMEO`) restarts on every `recvfrom`, hence the
/// worst case of one call is `max_foreign_datagrams` x the timeout (unbounded
/// without the cap).
const max_foreign_datagrams: u32 = 64;

/// Ceiling on how many netlink messages one dump attempt may consume before
/// giving up with `error.TooManyMessages`, and the same for the ACK wait
/// (`max_await_messages`). Same rationale as the identical constants in the
/// `conntrack`/`ethtool`/`devlink`/`nl80211` clients that sit on this
/// transport: `recvDatagramStrict` drops every datagram whose sender pid is
/// not 0, so the kernel is the only verified sender on this socket and these
/// are robustness ceilings against a malfunctioning kernel/driver, not
/// attacker-facing bounds. Without them a peer that never sends `NLMSG_DONE`
/// (or, on the write path, never sends the `NLMSG_ERROR` ACK) spins the
/// caller forever with no timeout and no budget — and this is the rtnetlink
/// engine behind links, addresses, routes, neighbours and the bridge ops, so
/// the exposure is wider than all four of those clients combined.
///
/// 65536 is generous for every real dump: the largest rtnetlink dumps on a
/// busy host (a full neighbour or route table) arrive in far fewer messages,
/// and a dump that genuinely needs more is better served by a filtered
/// request than by an unbounded loop.
const max_dump_messages: u32 = 65536;
/// Ceiling on the number of netlink messages carrying a payload record (not
/// NOOP/foreign/control) that one dump attempt may consume before giving up
/// with `error.TooManyMessages` (sweep NL-1). `max_dump_messages` above counts
/// datagrams, each up to `max_recv_buf_len` (16 MiB), so by itself it bounds
/// time but not the memory the collected items take; 4 Mi records is ~4x the
/// largest tables seen on real routers (a full IPv4 BGP table is ~1 M routes).
/// Documented on `DumpError.TooManyMessages`.
pub const max_dump_records: u32 = 1 << 22;
const max_await_messages: u32 = 65536;
/// Cap on the kernel's extended-ACK reason string kept per socket; real ones
/// are short sentences ("Unknown device type"), and a longer one is truncated
/// rather than allocated for.
const ext_ack_msg_max = 256;

/// The subset of `RequestError` the receive path can raise; both `DumpError`
/// and `RequestError` are supersets, so the shared helpers below work for the
/// dump and the write path alike.
pub const RecvError = error{
    OutOfMemory,
    RecvFailed,
    SystemResources,
    MalformedReply,
};

/// `RecvError` with the two conditions the rtnetlink paths deliberately fold
/// away kept apart — see `Socket.recvDatagramStrict`:
///
/// * `Overrun` — the kernel dropped messages because the socket's receive
///   queue was full (`ENOBUFS`, or an `NLMSG_OVERRUN` control message). On an
///   **event** socket that means events were lost and the caller must re-dump
///   to resynchronise; `recvDatagram` cannot express that and reports
///   `SystemResources`.
/// * `WouldBlock` — nothing to read on a non-blocking socket, or
///   `setRecvTimeout` expired (`EAGAIN`). `recvDatagram` reports `RecvFailed`.
/// * `ForeignDatagramLimit` — more than `max_foreign_datagrams` datagrams from
///   a non-kernel sender arrived inside one receive call (a CAP_NET_ADMIN peer
///   in the same netns flooding our port id). It is an error, never "nothing
///   to read": a caller that reads `WouldBlock` as "no reply = success" must
///   not see a flood as success. `recvDatagram` folds it into `RecvFailed`.
pub const StrictRecvError = RecvError || error{ Overrun, WouldBlock, ForeignDatagramLimit };

/// `RequestError` with `Overrun`/`WouldBlock` kept apart — see
/// `Socket.awaitAckStrict`.
pub const StrictRequestError = RequestError || error{ Overrun, WouldBlock, ForeignDatagramLimit };

/// The subset of `RequestError` the send path can raise.
pub const SendError = error{
    SendFailed,
    SystemResources,
    AccessDenied,
};

/// A blocking netlink socket — `NETLINK_ROUTE` by default (`open`), any other
/// netlink protocol via `openProtocol`/`openProtocolGroups`. One instance per
/// thread/loop; no shared state. All slices returned by the query methods are
/// allocated with the allocator passed to `open` and free with a single
/// `gpa.free(slice)`.
///
/// This struct is also **the module's shared netlink transport**: socket
/// creation, bind, port-id capture, `NETLINK_EXT_ACK`, the sequence counter,
/// the `MSG_PEEK|MSG_TRUNC` receive-sizing loop, the extended-ACK capture and
/// the ACK/error engine live here once, and the sibling netlink families
/// (`conntrack`, `nftables`, `tc`) sit on it instead of re-implementing them.
/// The typed rtnetlink helpers below (`links`, `routes`, `addressAdd`, the
/// bridge ops, …) are **only meaningful on a `NETLINK_ROUTE` socket**; on a
/// socket opened with `openProtocol` use the raw seam — `nextSeq`, `send`,
/// `recvDatagram`/`recvDatagramStrict`, `classifyDumpMessage`, `requestAck`/
/// `awaitAckStrict` — plus that family's own message builders.
/// The "is this datagram really from the kernel" test used by
/// `Socket.recvDatagramStrict`. Fail CLOSED: an `msg_namelen` under
/// `sizeof(sockaddr_nl)` means `pid` may not have been written by the
/// kernel at all, so it cannot be trusted to decide "this is the kernel" —
/// an undersized address is treated the same as a non-kernel sender rather
/// than falling through and accepting the datagram. Not live on today's ABI
/// (the kernel always writes the full 12-byte `sockaddr_nl`), but a future
/// struct grow (e.g. an `nl_pad`-style field) must not silently flip this
/// into fail-open — see the mutation test right below `familyOf`'s tests
/// for the ladder that pins it.
fn isVerifiedKernelSender(namelen: linux.socklen_t, pid: u32) bool {
    return namelen >= @sizeOf(linux.sockaddr.nl) and pid == 0;
}

pub const Socket = struct {
    gpa: std.mem.Allocator,
    fd: i32,
    /// Kernel-assigned netlink port id (from getsockname after bind);
    /// replies are matched against it.
    portid: u32,
    seq: u32,
    /// Receive buffer; grown on demand (MSG_PEEK|MSG_TRUNC size probe).
    buf: []u8,
    /// Last extended-ACK reason string from the kernel (see
    /// `lastErrorMessage`), copied out of the receive buffer so it survives
    /// the next request.
    ext_ack_buf: [ext_ack_msg_max]u8 = @splat(0),
    ext_ack_len: usize = 0,
    /// Errno carried by the most recent `NLMSG_ERROR` reply (see
    /// `lastErrorCode`), kept next to the reason string because the two answer
    /// the same question and only one of them is ever populated by the kernel.
    last_errno: i32 = 0,

    /// Open an `NETLINK_ROUTE` socket — the rtnetlink shorthand for
    /// `openProtocol(gpa, linux.NETLINK.ROUTE)`, and the only form that makes
    /// the typed helpers below usable.
    pub fn open(gpa: std.mem.Allocator) OpenError!Socket {
        return openProtocolGroups(gpa, linux.NETLINK.ROUTE, 0);
    }

    /// Open a socket on any netlink protocol — `linux.NETLINK.NETFILTER`
    /// (nfnetlink: conntrack, nf_tables), `linux.NETLINK.GENERIC`,
    /// `linux.NETLINK.ROUTE`, … — with no multicast subscription. The typed
    /// rtnetlink ops on this struct then do not apply; drive the family's own
    /// messages over `nextSeq`/`send`/`recvDatagram`/`requestAck`.
    pub fn openProtocol(gpa: std.mem.Allocator, protocol: u32) OpenError!Socket {
        return openProtocolGroups(gpa, protocol, 0);
    }

    /// `openProtocol` plus a multicast subscription: `groups` is the legacy
    /// 32-bit `sockaddr_nl.nl_groups` **bit set**, so a kernel group numbered
    /// *n* is bit *n-1* (e.g. conntrack's `NFNLGRP_CONNTRACK_NEW` = 1 is
    /// `1 << 0`). Whether a group needs a privilege is the protocol's choice:
    /// nfnetlink's want `CAP_NET_ADMIN` in the network namespace and answer
    /// `error.AccessDenied` without it; rtnetlink's (`RTNLGRP`, what `ip
    /// monitor` hears) are open to every process.
    pub fn openProtocolGroups(gpa: std.mem.Allocator, protocol: u32, groups: u32) OpenError!Socket {
        if (comptime builtin.os.tag != .linux)
            @compileError("netlink.Socket is Linux-only (AF_NETLINK raw syscalls)");

        const rc = linux.socket(
            linux.AF.NETLINK,
            linux.SOCK.RAW | linux.SOCK.CLOEXEC,
            protocol,
        );
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .ACCES, .PERM => return error.AccessDenied,
            .AFNOSUPPORT, .PROTONOSUPPORT => return error.ProtocolNotSupported,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOBUFS, .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);

        // pid 0 = let the kernel assign a unique port id.
        const sa: linux.sockaddr.nl = .{ .pid = 0, .groups = groups };
        switch (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.nl)))) {
            .SUCCESS => {},
            // Only reachable with `groups != 0`: the kernel permission-checks
            // the multicast subscription, not the port-id bind.
            .ACCES, .PERM => return error.AccessDenied,
            .NOBUFS, .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
        var bound: linux.sockaddr.nl = .{ .pid = 0, .groups = 0 };
        var blen: linux.socklen_t = @sizeOf(linux.sockaddr.nl);
        switch (linux.errno(linux.getsockname(fd, @ptrCast(&bound), &blen))) {
            .SUCCESS => {},
            else => return error.Unexpected,
        }

        // Ask for extended ACKs so a rejected write carries the kernel's
        // reason string. Best-effort: pre-4.12 kernels answer ENOPROTOOPT and
        // everything else keeps working, just without the message.
        const on: u32 = 1;
        _ = linux.setsockopt(
            fd,
            linux.SOL.NETLINK,
            NETLINK_EXT_ACK,
            @ptrCast(&on),
            @sizeOf(u32),
        );

        const buf = try gpa.alloc(u8, initial_recv_buf_len);
        return .{ .gpa = gpa, .fd = fd, .portid = bound.pid, .seq = 0, .buf = buf };
    }

    pub fn close(self: *Socket) void {
        self.gpa.free(self.buf);
        _ = linux.close(self.fd);
        self.* = undefined;
    }

    /// The raw file descriptor, for poll/epoll integration or
    /// `fcntl(O_NONBLOCK)`. Do not close it — that is `close`'s job.
    pub fn handle(self: *const Socket) i32 {
        return self.fd;
    }

    /// Bound how long a receive may block (`SO_RCVTIMEO`); 0 restores the
    /// default of blocking forever. A timeout surfaces as
    /// `StrictRecvError.WouldBlock` from `recvDatagramStrict`, and as
    /// `RecvError.RecvFailed` from `recvDatagram`.
    pub fn setRecvTimeout(self: *Socket, millis: u32) error{Unexpected}!void {
        const tv: linux.timeval = .{
            .sec = @intCast(millis / 1000),
            .usec = @intCast((millis % 1000) * 1000),
        };
        return switch (linux.errno(linux.setsockopt(
            self.fd,
            linux.SOL.SOCKET,
            linux.SO.RCVTIMEO,
            @ptrCast(&tv),
            @sizeOf(linux.timeval),
        ))) {
            .SUCCESS => {},
            else => error.Unexpected,
        };
    }

    /// Dump all network interfaces.
    pub fn links(self: *Socket) DumpError![]Link {
        return self.dump(Link, parseLink, matchLink, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{});
    }

    /// Dump interface addresses, optionally scoped (see `Filter`).
    pub fn addresses(self: *Socket, filter: Filter) DumpError![]Address {
        return self.dump(Address, parseAddress, matchAddress, RTM_GETADDR, RTM_NEWADDR, ifaddrmsg_len, filter);
    }

    /// Dump routing-table entries, optionally scoped (`Filter.ifindex`
    /// matches the output interface).
    pub fn routes(self: *Socket, filter: Filter) DumpError![]Route {
        return self.dump(Route, parseRoute, matchRoute, RTM_GETROUTE, RTM_NEWROUTE, rtmsg_len, filter);
    }

    /// Dump the neighbor (ARP/NDP) table, optionally scoped.
    pub fn neighbors(self: *Socket, filter: Filter) DumpError![]Neighbor {
        return self.dump(Neighbor, parseNeighbor, matchNeighbor, RTM_GETNEIGH, RTM_NEWNEIGH, ndmsg_len, filter);
    }

    // ── write ops (RTM_NEW*/RTM_DEL*; all need CAP_NET_ADMIN) ───────────────
    // Each builds one request, sends it with NLM_F_ACK and waits for the
    // NLMSG_ERROR reply: errno 0 = success, anything else = a typed error
    // (plus the kernel's reason string in `lastErrorMessage`).

    /// Add an IPv4/IPv6 address to an interface (`RTM_NEWADDR`).
    pub fn addressAdd(self: *Socket, spec: AddressSpec, opts: Create) WriteError!void {
        return self.writeOp(try buildAddressRequest(
            self.gpa,
            self.nextSeq(),
            RTM_NEWADDR,
            opts.flags(),
            spec,
        ));
    }

    /// Remove an address from an interface (`RTM_DELADDR`). Only `ifindex`,
    /// `local`/`peer` and `prefixlen` are matched by the kernel.
    pub fn addressDel(self: *Socket, spec: AddressSpec) WriteError!void {
        return self.writeOp(try buildAddressRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELADDR,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            spec,
        ));
    }

    /// Install a route (`RTM_NEWROUTE`).
    pub fn routeAdd(self: *Socket, spec: RouteSpec, opts: Create) WriteError!void {
        return self.writeOp(try buildRouteRequest(
            self.gpa,
            self.nextSeq(),
            RTM_NEWROUTE,
            opts.flags(),
            spec,
        ));
    }

    /// Remove a route (`RTM_DELROUTE`); the kernel matches on
    /// family/dst/prefixlen plus whatever else the spec pins down.
    pub fn routeDel(self: *Socket, spec: RouteSpec) WriteError!void {
        return self.writeOp(try buildRouteRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELROUTE,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            spec,
        ));
    }

    /// Change an existing interface: admin up/down, MTU, name, MAC, txqlen
    /// (`RTM_NEWLINK` without `NLM_F_CREATE`). See `LinkChange` for the
    /// `ifi_change` mask rules.
    pub fn linkSet(self: *Socket, ifindex: u32, change: LinkChange) WriteError!void {
        return self.writeOp(try buildLinkSetRequest(self.gpa, self.nextSeq(), ifindex, change));
    }

    /// Give an interface one more name (`ip link property add dev X altname
    /// NAME`, `RTM_NEWLINKPROP`; Linux 5.5), up to 127 bytes. `error.Exists`
    /// when some link already has the name.
    pub fn linkAltNameAdd(self: *Socket, ifindex: u32, name: []const u8) WriteError!void {
        return self.writeOp(try buildAltNameRequest(
            self.gpa,
            self.nextSeq(),
            RTM_NEWLINKPROP,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_EXCL | codec.NLM_F_CREATE | codec.NLM_F_APPEND,
            ifindex,
            name,
        ));
    }

    /// Take an alternative name away (`RTM_DELLINKPROP`).
    pub fn linkAltNameDel(self: *Socket, ifindex: u32, name: []const u8) WriteError!void {
        return self.writeOp(try buildAltNameRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELLINKPROP,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            ifindex,
            name,
        ));
    }

    /// Dump the IPv6 address label table (`ip addrlabel list`).
    pub fn addrLabels(self: *Socket) DumpError![]AddrLabel {
        return self.dump(AddrLabel, parseAddrLabel, matchAddrLabel, RTM_GETADDRLABEL, RTM_NEWADDRLABEL, ifaddrlblmsg_len, .{ .family = AF.INET6 });
    }

    /// Add an address label (`ip addrlabel add prefix P/N label L [dev X]`).
    pub fn addrLabelAdd(self: *Socket, spec: AddrLabelSpec, opts: Create) WriteError!void {
        return self.writeOp(try buildAddrLabelRequest(self.gpa, self.nextSeq(), RTM_NEWADDRLABEL, opts.flags(), spec));
    }

    /// Delete an address label (`ip addrlabel del`).
    pub fn addrLabelDel(self: *Socket, spec: AddrLabelSpec) WriteError!void {
        return self.writeOp(try buildAddrLabelRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELADDRLABEL,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            spec,
        ));
    }

    /// Admin-up an interface — `linkSet(ifindex, .{ .up = true })`.
    pub fn linkUp(self: *Socket, ifindex: u32) WriteError!void {
        return self.linkSet(ifindex, .{ .up = true });
    }

    /// Admin-down an interface — `linkSet(ifindex, .{ .up = false })`.
    pub fn linkDown(self: *Socket, ifindex: u32) WriteError!void {
        return self.linkSet(ifindex, .{ .up = false });
    }

    /// Create a virtual device of the given kind ("dummy", "veth", "bridge",
    /// "vlan"…) — `RTM_NEWLINK` with `NLM_F_CREATE` + `IFLA_LINKINFO`, plus
    /// the kind's `IFLA_INFO_DATA` for a veth peer or a VLAN (`KindData`).
    pub fn linkAdd(self: *Socket, spec: LinkAddSpec, opts: Create) WriteError!void {
        return self.writeOp(try buildLinkAddRequest(
            self.gpa,
            self.nextSeq(),
            opts.flags(),
            spec,
        ));
    }

    /// Add a policy-routing rule (`ip rule add`, `RTM_NEWRULE`).
    pub fn ruleAdd(self: *Socket, spec: RuleSpec, opts: Create) WriteError!void {
        return self.writeOp(try buildRuleRequest(self.gpa, self.nextSeq(), RTM_NEWRULE, opts.flags(), spec));
    }

    /// Delete the first rule matching every field `spec` sets (`ip rule del`).
    pub fn ruleDel(self: *Socket, spec: RuleSpec) WriteError!void {
        return self.writeOp(try buildRuleRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELRULE,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            spec,
        ));
    }

    /// Dump the policy-routing rules (`ip rule show`). `filter.family`
    /// selects IPv4 or IPv6 kernel-side; AF_UNSPEC (null) returns both.
    pub fn rules(self: *Socket, filter: Filter) DumpError![]Rule {
        return self.dump(Rule, parseRule, matchRule, RTM_GETRULE, RTM_NEWRULE, fib_rule_hdr_len, filter);
    }

    /// `ip route get`: the route, source address (`Route.prefsrc`) and output
    /// interface the kernel would pick for one destination. A destination
    /// with no route is `error.NetworkUnreachable`.
    pub fn routeGet(self: *Socket, spec: RouteLookup) LookupError!Route {
        return self.getOp(Route, parseRoute, try buildRouteGetRequest(self.gpa, self.nextSeq(), spec), RTM_NEWROUTE);
    }

    /// One link by name or alternative name (`ip link show dev NAME`, up to
    /// 127 bytes) without dumping them all; `error.NoSuchDevice` when there is
    /// none.
    pub fn linkByName(self: *Socket, name: []const u8) LookupError!Link {
        return self.getOp(Link, parseLink, try buildLinkGetRequest(self.gpa, self.nextSeq(), 0, name), RTM_NEWLINK);
    }

    /// One link by index; `error.NoSuchDevice` when there is none.
    pub fn linkByIndex(self: *Socket, ifindex: u32) LookupError!Link {
        return self.getOp(Link, parseLink, try buildLinkGetRequest(self.gpa, self.nextSeq(), ifindex, null), RTM_NEWLINK);
    }

    /// The SR-IOV VF list of one device (`ip -d link show dev NAME`'s
    /// "vf N" lines): `RTM_GETLINK` with `IFLA_EXT_MASK = RTEXT_FILTER_VF`,
    /// decoded from `IFLA_VFINFO_LIST`. Look the device up by `name` or, when
    /// that is null, by `ifindex`. A device without VFs gives an empty list
    /// (`num_vf` 0); free the result with `VfList.deinit`.
    pub fn linkVfs(self: *Socket, ifindex: u32, name: ?[]const u8) LookupError!vf.VfList {
        self.ext_ack_len = 0;
        self.last_errno = 0;
        return linkVfsOver(self, self.gpa, ifindex, name);
    }

    /// Create a nexthop object (`ip nexthop add id N …`, `RTM_NEWNEXTHOP`;
    /// needs Linux 5.3 and `CAP_NET_ADMIN`). Routes use it with
    /// `RouteSpec.nhid`.
    pub fn nexthopAdd(self: *Socket, spec: NexthopSpec, opts: Create) WriteError!void {
        return self.writeOp(try ext.buildNexthopRequest(self.gpa, self.nextSeq(), ext.RTM_NEWNEXTHOP, opts.flags(), spec));
    }

    /// Delete the nexthop object with this id (`ip nexthop del id N`). The
    /// kernel also removes the routes and groups that use it.
    pub fn nexthopDel(self: *Socket, id: u32) WriteError!void {
        return self.writeOp(try ext.buildNexthopRequest(
            self.gpa,
            self.nextSeq(),
            ext.RTM_DELNEXTHOP,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            .{ .id = id },
        ));
    }

    /// One nexthop object by id (`ip nexthop get id N`); `error.NotFound`
    /// when there is none.
    pub fn nexthopGet(self: *Socket, id: u32) LookupError!Nexthop {
        return self.getOp(Nexthop, ext.parseNexthop, try ext.buildNexthopRequest(
            self.gpa,
            self.nextSeq(),
            ext.RTM_GETNEXTHOP,
            codec.NLM_F_REQUEST,
            .{ .id = id },
        ), ext.RTM_NEWNEXTHOP);
    }

    /// One bucket of a resilient nexthop group (`ip nexthop bucket get id G
    /// index I`); `error.NotFound` when there is none.
    pub fn nexthopBucketGet(self: *Socket, group_id: u32, index: u16) LookupError!NexthopBucket {
        return self.getOp(NexthopBucket, ext.parseNexthopBucket, try ext.buildNexthopBucketGet(
            self.gpa,
            self.nextSeq(),
            group_id,
            index,
        ), ext.RTM_NEWNEXTHOPBUCKET);
    }

    /// Dump the buckets of every resilient group (`ip nexthop bucket show`),
    /// or only those of `group_id` (sent to the kernel as its `NHA_ID` filter).
    pub fn nexthopBuckets(self: *Socket, group_id: ?u32) DumpError![]NexthopBucket {
        return self.nexthopBucketsFiltered(.{ .group_id = group_id });
    }

    /// `nexthopBuckets` with all of the kernel's filters (`ip nexthop bucket
    /// show [id G] [nhid N] [dev D] [master M]`): the kernel applies them, a
    /// 0 in any of them is `error.InvalidRequest`, and a group that does not exist is an empty result (the kernel's ENOENT). A kernel that ignores a
    /// filter would hand back more; the group filter is checked again here.
    pub fn nexthopBucketsFiltered(self: *Socket, filter: NexthopBucketFilter) DumpError![]NexthopBucket {
        const req = ext.buildNexthopBucketDump(self.gpa, self.nextSeq(), filter) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRequest,
        };
        defer self.gpa.free(req);
        const all = self.dumpCollect(NexthopBucket, collectBucket, req, ext.RTM_NEWNEXTHOPBUCKET) catch |err| {
            // The kernel answers a group id that does not exist with ENOENT;
            // as before the filter moved to the kernel, that is no buckets.
            if (err == error.Unexpected and filter.group_id != null and self.last_errno == -@as(i32, @intCast(@backingInt(linux.E.NOENT))))
                return self.gpa.alloc(NexthopBucket, 0);
            return err;
        };
        const want = filter.group_id orelse return all;
        defer self.gpa.free(all);
        var kept: std.ArrayList(NexthopBucket) = .empty;
        errdefer kept.deinit(self.gpa);
        for (all) |b| if (b.group_id == want) try kept.append(self.gpa, b);
        return kept.toOwnedSlice(self.gpa);
    }

    /// `nexthopGet` with `NHA_OP_FLAGS` (`ext.NHA_OP_FLAG`) in the request, the
    /// bytes `ip nexthop show id N` sends (flags 0). A resilient group's
    /// `unbalanced_time` is filled by `nexthopGet` too.
    pub fn nexthopGetWithFlags(self: *Socket, id: u32, op_flags: u32) LookupError!Nexthop {
        const req = ext.buildNexthopGet(self.gpa, self.nextSeq(), id, op_flags) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRequest,
        };
        return self.getOp(Nexthop, ext.parseNexthop, req, ext.RTM_NEWNEXTHOP);
    }

    /// Dump the nexthop objects (`ip nexthop show`); `filter.family` applies
    /// client-side (a group, which has no family, always passes). A kernel without nexthop objects answers
    /// `error.InvalidRequest` (EOPNOTSUPP).
    pub fn nexthops(self: *Socket, filter: Filter) DumpError![]Nexthop {
        // The kernel's own family filter drops groups, and a group has no
        // family; so ask for everything and filter here (groups pass).
        const all = try self.dump(Nexthop, ext.parseNexthop, matchAnyNexthop, ext.RTM_GETNEXTHOP, ext.RTM_NEWNEXTHOP, ext.nhmsg_len, .{});
        if (filter.family == null) return all;
        defer self.gpa.free(all);
        var kept: std.ArrayList(Nexthop) = .empty;
        errdefer kept.deinit(self.gpa);
        for (all) |n| if (matchNexthop(n, filter)) try kept.append(self.gpa, n);
        return kept.toOwnedSlice(self.gpa);
    }

    /// An rtnetlink socket subscribed to `mask` (`rtnlGroupMask`) — what
    /// `ip monitor` opens. Read it with `recvEvents`. Needs no privilege for
    /// the groups in `RTNLGRP`.
    pub fn openMonitor(gpa: std.mem.Allocator, mask: u32) OpenError!Socket {
        return openProtocolGroups(gpa, linux.NETLINK.ROUTE, mask);
    }

    /// Block for the next notification datagram and iterate its events.
    /// `error.Overrun` means the kernel dropped notifications (the socket
    /// buffer filled): the caller's view is stale and must be rebuilt with a
    /// dump — exactly what `ip monitor` reports as "lost". The iterator
    /// borrows the receive buffer until the next receive.
    pub fn recvEvents(self: *Socket) StrictRecvError!EventIterator {
        return EventIterator.init(try self.recvDatagramStrict());
    }

    /// Delete an interface by index (`RTM_DELLINK`) — virtual devices only;
    /// the kernel answers EOPNOTSUPP (`error.NotSupported`) for real NICs.
    pub fn linkDel(self: *Socket, ifindex: u32) WriteError!void {
        return self.writeOp(try buildLinkDelRequest(self.gpa, self.nextSeq(), ifindex));
    }

    /// Add a neighbour (ARP/NDP) entry (`RTM_NEWNEIGH`).
    pub fn neighborAdd(self: *Socket, spec: NeighborSpec, opts: Create) WriteError!void {
        return self.writeOp(try buildNeighborRequest(
            self.gpa,
            self.nextSeq(),
            RTM_NEWNEIGH,
            opts.flags(),
            spec,
        ));
    }

    /// Remove a neighbour entry (`RTM_DELNEIGH`).
    pub fn neighborDel(self: *Socket, spec: NeighborSpec) WriteError!void {
        return self.writeOp(try buildNeighborRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELNEIGH,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            spec,
        ));
    }

    /// Bulk-delete neighbour entries: dump the table, then `neighborDel`
    /// every entry `filter` selects. This is what `ip neigh flush` is —
    /// iproute2 has no flush *message*, only this loop, and getting its
    /// default state exemption wrong means silently deleting static ARP
    /// entries (see `NEIGHBOR_FLUSH_DEFAULT_STATE`). `filter.family`/
    /// `.ifindex` scope the dump exactly like `neighbors()`;
    /// `filter.state_mask` (default `NEIGHBOR_FLUSH_DEFAULT_STATE`) decides
    /// which NUD.* states are eligible — pass `NUD.PERMANENT` explicitly to
    /// reach entries the default spares on purpose.
    ///
    /// An entry vanishing between the dump and the delete (another actor
    /// deleting it, the kernel's own cache eviction) is a normal race, not a
    /// failure: it surfaces as `error.NotFound` from the delete, which this
    /// loop catches and counts in `FlushResult.raced` instead of aborting.
    /// Any *operational* delete failure (e.g. `error.AccessDenied` if
    /// CAP_NET_ADMIN is lost mid-flush, or `error.Busy`) stops the loop but
    /// is recorded in `FlushResult.stopped` rather than raised — see that
    /// field, and `FlushError`, for why: this is a destructive bulk
    /// operation, and a caller that lost CAP_NET_ADMIN partway through needs
    /// to know how many entries were already deleted, not just that
    /// something went wrong. A delete-BUILD failure that is a property of
    /// the dumped entry itself, not a kernel condition — `error
    /// .MixedFamilies` from an `AF_BRIDGE` VXLAN FDB entry whose `NDA_DST`
    /// is a tunnel endpoint IP — is counted in `FlushResult.skipped` and the
    /// loop continues, same as the `dst_len == 0` skip right below: one such
    /// entry must not stop the flush over the regular entries after it.
    pub fn neighborFlush(self: *Socket, filter: NeighborFlushFilter) FlushError!FlushResult {
        const entries = try self.neighbors(.{ .family = filter.family, .ifindex = filter.ifindex });
        defer self.gpa.free(entries);

        var result: FlushResult = .{};
        for (entries) |n| {
            if (!neighborFlushEligible(n.state, filter.state_mask)) continue;
            // A dumped entry with no NDA_DST is degenerate (never seen from a
            // real kernel for RTM_GETNEIGH, but the codec does not assume
            // that) — skip it rather than letting a delete-build error abort
            // the whole flush over one entry that was never a real key.
            if (n.dst_len == 0) continue;
            const outcome = self.neighborDel(.{
                .ifindex = n.ifindex,
                .dst = n.dstBytes(),
                .family = n.family,
            });
            if (outcome) |_| {
                result.deleted += 1;
            } else |err| switch (classifyFlushDelete(&result, err)) {
                .skip => continue,
                .stop => break,
            }
        }
        return result;
    }

    // ── AF_BRIDGE ops (see bridge.zig for the wire encoding) ────────────────

    /// Create a bridge device (`RTM_NEWLINK` + `IFLA_INFO_KIND = "bridge"`),
    /// optionally setting the `IFLA_BR_*` options in the same request. Delete
    /// it again with `linkDel`.
    pub fn bridgeAdd(self: *Socket, spec: BridgeSpec, opts: Create) BridgeWriteError!void {
        return self.writeOpBridge(try bridge.buildBridgeAddRequest(
            self.gpa,
            self.nextSeq(),
            opts.flags(),
            spec,
        ));
    }

    /// Enslave an interface to a bridge (or bond) — `IFLA_MASTER`.
    pub fn portEnslave(self: *Socket, ifindex: u32, master: u32) WriteError!void {
        return self.linkSet(ifindex, .{ .master = master });
    }

    /// Detach an interface from its bridge (`ip link set … nomaster`).
    pub fn portRelease(self: *Socket, ifindex: u32) WriteError!void {
        return self.linkSet(ifindex, .{ .master = 0 });
    }

    /// Add a forwarding-database entry (`RTM_NEWNEIGH`, `ndm_family =
    /// AF_BRIDGE`) — the `bridge fdb add` operation.
    pub fn fdbAdd(self: *Socket, spec: FdbSpec, opts: Create) BridgeWriteError!void {
        return self.writeOpBridge(try bridge.buildFdbRequest(
            self.gpa,
            self.nextSeq(),
            RTM_NEWNEIGH,
            opts.flags(),
            spec,
        ));
    }

    /// Remove a forwarding-database entry (`RTM_DELNEIGH`). The kernel matches
    /// on ifindex + MAC + VLAN; the rest of the spec is ignored.
    pub fn fdbDel(self: *Socket, spec: FdbSpec) BridgeWriteError!void {
        return self.writeOpBridge(try bridge.buildFdbRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELNEIGH,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK,
            spec,
        ));
    }

    /// Dump the bridge forwarding database (`bridge fdb show`). Both filters
    /// are applied kernel-side. Free the result with `gpa.free(entries)`.
    pub fn fdbEntries(self: *Socket, filter: FdbFilter) DumpError![]FdbEntry {
        const req = bridge.buildFdbDumpRequest(self.gpa, self.nextSeq(), filter) catch
            return error.OutOfMemory;
        defer self.gpa.free(req);
        return self.dumpCollect(FdbEntry, collectFdb, req, RTM_NEWNEIGH);
    }

    /// Add a VLAN — or an inclusive VID range — to a bridge port
    /// (`bridge vlan add`). Requires `vlan_filtering` on the bridge.
    pub fn bridgeVlanAdd(self: *Socket, ifindex: u32, spec: VlanSpec) BridgeWriteError!void {
        return self.writeOpBridge(try bridge.buildVlanRequest(
            self.gpa,
            self.nextSeq(),
            RTM_SETLINK,
            ifindex,
            spec,
        ));
    }

    /// Remove a VLAN (or VID range) from a bridge port (`bridge vlan del`).
    pub fn bridgeVlanDel(self: *Socket, ifindex: u32, spec: VlanSpec) BridgeWriteError!void {
        return self.writeOpBridge(try bridge.buildVlanRequest(
            self.gpa,
            self.nextSeq(),
            RTM_DELLINK,
            ifindex,
            spec,
        ));
    }

    /// Dump per-port VLAN configuration (`bridge vlan show`) — `RTM_GETLINK`
    /// with `IFLA_EXT_MASK = RTEXT_FILTER_BRVLAN`, decoding `IFLA_AF_SPEC`.
    /// `Filter.ifindex` scopes the result client-side; `Filter.family` is
    /// ignored (the dump is AF_BRIDGE by construction).
    pub fn bridgeVlans(self: *Socket, filter: Filter) DumpError![]VlanEntry {
        const req = bridge.buildVlanDumpRequest(
            self.gpa,
            self.nextSeq(),
            bridge.RTEXT_FILTER.BRVLAN,
        ) catch return error.OutOfMemory;
        defer self.gpa.free(req);
        const all = try self.dumpCollect(VlanEntry, collectVlans, req, RTM_NEWLINK);
        const want = filter.ifindex orelse return all;
        defer self.gpa.free(all);
        var kept: std.ArrayList(VlanEntry) = .empty;
        errdefer kept.deinit(self.gpa);
        for (all) |v| if (v.ifindex == want) try kept.append(self.gpa, v);
        return kept.toOwnedSlice(self.gpa);
    }

    /// Change bridge-port options (`bridge link set`) — STP state, learning,
    /// flooding, isolation… `RTM_SETLINK` with a nested `IFLA_PROTINFO`.
    pub fn brportSet(self: *Socket, ifindex: u32, change: BrportChange) BridgeWriteError!void {
        return self.writeOpBridge(try bridge.buildBrportRequest(
            self.gpa,
            self.nextSeq(),
            ifindex,
            change,
        ));
    }

    /// Read one interface's bridge-port state (`IFLA_MASTER` + the
    /// `IFLA_BRPORT_*` block). Null when the interface is not a bridge port
    /// or does not exist. Implemented over the plain link dump, so it needs
    /// no privilege.
    pub fn brportInfo(self: *Socket, ifindex: u32) DumpError!?BrportInfo {
        const ports = try self.brportInfos();
        defer self.gpa.free(ports);
        for (ports) |p| if (p.ifindex == ifindex) return p;
        return null;
    }

    /// Every bridge port on the system with its `IFLA_BRPORT_*` state — the
    /// `bridge link show` dump. Free with `gpa.free(ports)`.
    pub fn brportInfos(self: *Socket) DumpError![]BrportInfo {
        const req = bridge.buildBrportDumpRequest(self.gpa, self.nextSeq()) catch
            return error.OutOfMemory;
        defer self.gpa.free(req);
        return self.dumpCollect(BrportInfo, collectBrport, req, RTM_NEWLINK);
    }

    /// The kernel's reason for the last failed write, from the extended ACK
    /// (`NLMSGERR_ATTR_MSG`) — e.g. "Unknown device type". Empty when the
    /// kernel attached none (pre-4.12 kernel, or an errno with no message).
    /// Valid until the next request on this socket.
    pub fn lastErrorMessage(self: *const Socket) []const u8 {
        return self.ext_ack_buf[0..self.ext_ack_len];
    }

    /// The raw negative errno the kernel put in the last `NLMSG_ERROR` on this
    /// socket (0 when it was an ACK). The typed errors above are a lossy
    /// projection of it — every errno outside the mapped set folds onto
    /// `error.Unexpected`, which by itself says nothing about what happened —
    /// so a caller diagnosing an unexpected failure needs this number.
    /// Valid until the next request on this socket.
    pub fn lastErrorCode(self: *const Socket) i32 {
        return self.last_errno;
    }

    /// Allocate the next sequence number. Public so sibling modules that build
    /// their own rtnetlink messages (tc, conntrack…) can drive `requestAck`.
    pub fn nextSeq(self: *Socket) u32 {
        self.seq +%= 1;
        if (self.seq == 0) self.seq = 1;
        return self.seq;
    }

    /// Send a fully-built request (which must carry `seq` and `NLM_F_ACK`) and
    /// wait for its ACK. The generic write+ACK engine behind every op above.
    pub fn requestAck(self: *Socket, request: []const u8, seq: u32) RequestError!void {
        try self.send(request);
        return self.awaitAck(seq);
    }

    /// Send an owned single-object request (no ACK asked for), wait for the
    /// reply of type `reply_type` and decode it; an `NLMSG_ERROR` is mapped
    /// like a write's. Frees `request`.
    fn getOp(
        self: *Socket,
        comptime T: type,
        comptime parseFn: fn ([]const u8) codec.Error!?T,
        request: []u8,
        reply_type: u16,
    ) LookupError!T {
        defer self.gpa.free(request);
        const seq = self.seq;
        try self.send(request);
        self.ext_ack_len = 0;
        self.last_errno = 0;
        return getOver(T, parseFn, self, seq, reply_type) catch |err| switch (err) {
            error.Overrun => error.SystemResources,
            error.WouldBlock, error.ForeignDatagramLimit => error.RecvFailed,
            else => |e| e,
        };
    }

    /// Send an owned request buffer, await its ACK, then free it.
    fn writeOp(self: *Socket, request: []u8) WriteError!void {
        defer self.gpa.free(request);
        // The seq was taken from `nextSeq` when the request was built, and no
        // other request can have been sent in between (one Socket per thread).
        return self.requestAck(request, self.seq);
    }

    /// `writeOp` for the bridge ops — same engine, wider build-error set.
    fn writeOpBridge(self: *Socket, request: []u8) BridgeWriteError!void {
        defer self.gpa.free(request);
        return self.requestAck(request, self.seq);
    }

    /// Wait for the `NLMSG_ERROR` reply to `seq`: errno 0 = ACK (success),
    /// anything else = a mapped error. Replies for other ports/sequences (a
    /// stale dump, another process addressing our port id) are skipped;
    /// non-error messages carrying our seq (an `NLM_F_ECHO` copy) are ignored
    /// until the ACK itself arrives.
    fn awaitAck(self: *Socket, seq: u32) RequestError!void {
        return self.awaitAckStrict(seq) catch |err| switch (err) {
            // The rtnetlink path has no separate vocabulary for these two;
            // they fold onto what this socket has always reported.
            error.Overrun => error.SystemResources,
            error.WouldBlock, error.ForeignDatagramLimit => error.RecvFailed,
            else => |e| e,
        };
    }

    /// `awaitAck` for callers that need `Overrun`/`WouldBlock` kept apart —
    /// the nfnetlink families (`conntrack`, `nftables`), where a full receive
    /// queue means *lost events* rather than a generic resource failure and a
    /// `setRecvTimeout` expiry is a normal outcome.
    ///
    /// Waits for the `NLMSG_ERROR` reply to `seq`: errno 0 = ACK (success),
    /// anything else = a mapped error (`writeErrorFromCode`), with the
    /// kernel's reason string captured into `lastErrorMessage`. Replies for
    /// other ports/sequences (a stale dump, a multicast event, another process
    /// addressing our port id) are skipped; non-error messages carrying our
    /// seq (an `NLM_F_ECHO` copy) are ignored until the ACK itself arrives.
    /// Bounded by `max_await_messages`: a kernel that never answers this `seq`
    /// with an `NLMSG_ERROR` used to spin this loop forever (no budget, no
    /// timeout). `awaitAckOver` is the bounded engine, factored out so a
    /// scripted transport can drive it without a real socket.
    pub fn awaitAckStrict(self: *Socket, seq: u32) StrictRequestError!void {
        self.ext_ack_len = 0;
        self.last_errno = 0;
        return awaitAckOver(self, seq);
    }

    /// This socket's kernel-assigned netlink port id. Present so `Socket`
    /// satisfies the `transport` shape the reply engines below are written
    /// against (`recvDatagram`/`recvDatagramStrict`, `portId`, `captureExtAck`,
    /// `send`, `nextSeq`, `sendDumpRequest`).
    pub fn portId(self: *const Socket) u32 {
        return self.portid;
    }

    /// Copy the extended-ACK reason string (if any) out of the reply buffer,
    /// truncating at `ext_ack_msg_max`. Never fails: a malformed ext-ack just
    /// leaves the message empty — the errno mapping is what callers act on.
    ///
    /// Public because the families that drive their own reply loops over this
    /// transport (`conntrack`, `nftables`) must be able to record the reason
    /// string for the errors they map themselves.
    pub fn captureExtAck(self: *Socket, m: codec.Message) void {
        self.ext_ack_len = 0;
        self.last_errno = m.errorCode() catch 0;
        const msg = (m.errorMessage() catch return) orelse return;
        const n = @min(msg.len, self.ext_ack_buf.len);
        @memcpy(self.ext_ack_buf[0..n], msg[0..n]);
        self.ext_ack_len = n;
    }

    /// The dump engine: send NLM_F_REQUEST|NLM_F_DUMP, then assemble
    /// multi-part replies until NLMSG_DONE (or an NLMSG_ERROR mapped to a
    /// Zig error). Replies are matched on (portid, seq) — anything stale or
    /// foreign is skipped, which also self-heals the queue after an aborted
    /// earlier dump. NLM_F_DUMP_INTR restarts the dump with a fresh sequence
    /// number, mirroring libnl's NLE_DUMP_INTR handling.
    ///
    /// The engine itself is `dumpOver`, a free function over `transport:
    /// anytype`, so the reply discipline can be driven by a scripted transport
    /// in the tests — which is the only way to reach the restart and the
    /// message-budget paths deterministically (a live kernel neither sets
    /// `NLM_F_DUMP_INTR` on a quiet host nor withholds `NLMSG_DONE`).
    fn dump(
        self: *Socket,
        comptime T: type,
        comptime parseFn: fn ([]const u8) codec.Error!?T,
        comptime matchFn: fn (T, Filter) bool,
        msg_type: u16,
        reply_type: u16,
        fixed_len: usize,
        filter: Filter,
    ) DumpError![]T {
        return dumpOver(T, parseFn, matchFn, self.gpa, self, msg_type, reply_type, fixed_len, filter);
    }

    /// The dump engine for pre-built requests, used by the AF_BRIDGE dumps
    /// whose request carries attributes (`NDA_MASTER`, `IFLA_EXT_MASK`) that
    /// `sendDumpRequest`'s bare fixed header cannot express. Same reply
    /// discipline as `dump`: match on (portid, seq), assemble multi-part
    /// replies until NLMSG_DONE, restart on NLM_F_DUMP_INTR with a fresh
    /// sequence number, patched into an owned copy (the caller's request is
    /// never written).
    ///
    /// Unlike `dump`, `collectFn` may append any number of items per message,
    /// which is what a VLAN dump needs (one message lists a whole port).
    fn dumpCollect(
        self: *Socket,
        comptime T: type,
        comptime collectFn: fn (std.mem.Allocator, *std.ArrayList(T), []const u8) DumpError!void,
        request: []const u8,
        reply_type: u16,
    ) DumpError![]T {
        return dumpCollectOver(T, collectFn, self.gpa, self, request, reply_type);
    }

    /// Emit one dump request: nlmsghdr + a zeroed fixed family header with
    /// only the family byte set (offset 0 in ifinfomsg/ifaddrmsg/rtmsg/ndmsg
    /// alike). Sending the full fixed header — not the 1-byte rtgenmsg some
    /// legacy dumpers use — keeps NETLINK_GET_STRICT_CHK kernels happy while
    /// remaining compatible with old ones (iproute2 does the same).
    fn sendDumpRequest(self: *Socket, msg_type: u16, fixed_len: usize, family: u8) DumpError!u32 {
        const seq = self.nextSeq();
        var req: [codec.header_len + ifinfomsg_len]u8 = undefined;
        try self.send(dumpRequest(&req, seq, msg_type, fixed_len, family));
        return seq;
    }

    /// Send one complete, pre-built netlink message to the kernel (pid 0),
    /// retrying on EINTR.
    ///
    /// Together with `recvDatagram` this is the module's **raw transport
    /// seam**: it lets a caller drive a message type this module does not
    /// model (`tc`'s `RTM_GET*` dumps, a custom `RTM_*` request) over the same
    /// bound socket, instead of reaching for `handle()` and re-implementing
    /// the syscall loops. Sequence numbers come from `nextSeq`; the reply
    /// triage is `codec.classifyDumpMessage`.
    pub fn send(self: *Socket, msg: []const u8) SendError!void {
        const dst: linux.sockaddr.nl = .{ .pid = 0, .groups = 0 };
        while (true) {
            const rc = linux.sendto(self.fd, msg.ptr, msg.len, 0, @ptrCast(&dst), @sizeOf(linux.sockaddr.nl));
            switch (linux.errno(rc)) {
                .SUCCESS => return,
                .INTR => continue,
                .NOBUFS, .NOMEM => return error.SystemResources,
                .ACCES, .PERM => return error.AccessDenied,
                else => return error.SendFailed,
            }
        }
    }

    /// Receive one whole datagram, growing `self.buf` as needed: a
    /// MSG_PEEK|MSG_TRUNC probe reports the true datagram size without
    /// consuming it, so nothing is ever lost to truncation. Datagrams not
    /// sent by the kernel (sender pid != 0) are dropped — rtnetlink answers
    /// only ever come from the kernel (an unprivileged process cannot unicast
    /// to a NETLINK_ROUTE/NETFILTER socket: no `NL_CFG_F_NONROOT_SEND`; only a
    /// CAP_NET_ADMIN sender in the same netns can address our
    /// port id.
    ///
    /// The returned slice borrows this socket's receive buffer and stays valid
    /// only until the next call on the socket. The other half of the raw
    /// transport seam — see `send`.
    pub fn recvDatagram(self: *Socket) RecvError![]const u8 {
        return self.recvDatagramStrict() catch |err| switch (err) {
            // ENOBUFS and EAGAIN have always surfaced this way on the
            // rtnetlink path, which subscribes to no multicast group and sets
            // no receive timeout; `recvDatagramStrict` keeps them apart.
            error.Overrun => error.SystemResources,
            error.WouldBlock, error.ForeignDatagramLimit => error.RecvFailed,
            else => |e| e,
        };
    }

    /// `recvDatagram` for callers that need `Overrun` (`ENOBUFS` — the kernel
    /// dropped messages, so an event stream must be resynchronised by
    /// re-dumping) and `WouldBlock` (`EAGAIN` — nothing queued, or
    /// `setRecvTimeout` expired) reported as themselves. Same buffer-growth
    /// and kernel-sender discipline as `recvDatagram`.
    pub fn recvDatagramStrict(self: *Socket) StrictRecvError![]const u8 {
        return self.recvDatagramLimit(max_recv_buf_len);
    }

    /// Datagrams whose sender is not the kernel are discarded. Who can send
    /// them: only a CAP_NET_ADMIN peer in the same netns that addresses our
    /// port id. At most `max_foreign_datagrams` (64) are discarded per call;
    /// the next one ends the call with `error.ForeignDatagramLimit` (distinct
    /// from `WouldBlock`, which some callers read as "no reply = success"),
    /// which `recvDatagram` folds to `RecvFailed`, so a flood cannot hold a
    /// reply loop here. Worst case of one call: 64 x
    /// `SO_RCVTIMEO` (the timeout restarts per `recvfrom`; a single absolute
    /// deadline is in the SPEC backlog).
    ///
    /// `recvDatagramStrict` with the buffer-growth ceiling as a parameter (the
    /// test seam: a datagram above 16 MiB cannot be queued by an unprivileged
    /// test). A datagram larger than `max_len` is DISCARDED from the queue
    /// before `MalformedReply` is returned — it was only peeked, and leaving it
    /// there made every later receive on the socket fail the same way
    /// (sweep NL-2).
    fn recvDatagramLimit(self: *Socket, max_len: usize) StrictRecvError![]const u8 {
        var foreign: u32 = 0;
        while (true) {
            const prc = linux.recvfrom(
                self.fd,
                self.buf.ptr,
                self.buf.len,
                linux.MSG.PEEK | linux.MSG.TRUNC,
                null,
                null,
            );
            switch (linux.errno(prc)) {
                .SUCCESS => {},
                .INTR => continue,
                // ENOBUFS is the kernel reporting dropped messages; it is
                // raised once and the socket keeps working afterwards.
                .NOBUFS => return error.Overrun,
                .AGAIN => return error.WouldBlock,
                .NOMEM => return error.SystemResources,
                else => return error.RecvFailed,
            }
            if (prc > self.buf.len) {
                if (prc > max_len) {
                    // Length 0 + flags 0: consumes and drops the datagram.
                    _ = linux.recvfrom(self.fd, self.buf.ptr, 0, 0, null, null);
                    return error.MalformedReply;
                }
                const new_len = std.mem.alignForward(usize, prc, initial_recv_buf_len);
                self.buf = self.gpa.realloc(self.buf, new_len) catch return error.OutOfMemory;
                continue; // re-probe; the datagram is still queued
            }

            var src: linux.sockaddr.nl = .{ .pid = 0, .groups = 0 };
            var slen: linux.socklen_t = @sizeOf(linux.sockaddr.nl);
            const rc = linux.recvfrom(self.fd, self.buf.ptr, self.buf.len, 0, @ptrCast(&src), &slen);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                .NOBUFS => return error.Overrun,
                .AGAIN => return error.WouldBlock,
                .NOMEM => return error.SystemResources,
                else => return error.RecvFailed,
            }
            if (!isVerifiedKernelSender(slen, src.pid)) {
                // sweep GZ REV: a flood of foreign datagrams must not keep
                // the caller in this loop (and `SO_RCVTIMEO` restarts on
                // each `recvfrom`). The datagram itself is already consumed.
                foreign += 1;
                if (foreign > max_foreign_datagrams) return error.ForeignDatagramLimit;
                continue;
            }
            return self.buf[0..rc];
        }
    }
};

// ── reply engines (free functions over a `transport`) ───────────────────────
//
// `Socket` defines `recvDatagram()`, `recvDatagramStrict()`, `portId()`,
// `captureExtAck(msg)`, `send(bytes)`, `nextSeq()` and `sendDumpRequest(…)`
// precisely so it satisfies the shapes below; the `ScriptedTransport` fixture
// in the tests satisfies the same shapes without a real socket, which is the
// only way to drive the restart and message-budget paths deterministically.

/// The engine behind `Socket.linkVfs`, over any transport with the shapes
/// of `ScriptedTransport` (so the reply discipline is testable without a
/// kernel): send the request, take the `RTM_NEWLINK` of our sequence number,
/// map an `NLMSG_ERROR` / `NLMSG_DONE` to the typed error.
fn linkVfsOver(transport: anytype, gpa: std.mem.Allocator, ifindex: u32, name: ?[]const u8) LookupError!vf.VfList {
    const req = try buildLinkVfGetRequest(gpa, transport.nextSeq(), ifindex, name);
    defer gpa.free(req);
    const seq = transport.seq;
    try transport.send(req);
    var msgs: u32 = 0;
    while (true) {
        if (msgs >= max_await_messages) return error.RecvFailed;
        const dgram = transport.recvDatagramStrict() catch |err| switch (err) {
            error.Overrun => return error.SystemResources,
            error.WouldBlock, error.ForeignDatagramLimit => return error.RecvFailed,
            else => |e| return e,
        };
        msgs += 1;
        var it: codec.MessageIterator = .{ .buf = dgram };
        while (it.next() catch return error.MalformedReply) |m| {
            if (m.pid != transport.portId() or m.seq != seq) continue;
            if (m.type == RTM_NEWLINK) {
                if (m.payload.len < ifinfomsg_len) return error.MalformedReply;
                return vf.parseVfList(gpa, m.payload[ifinfomsg_len..]) catch |err| switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.MalformedReply,
                };
            }
            switch (m.type) {
                codec.NLMSG_ERROR => {
                    const code = m.errorCode() catch return error.MalformedReply;
                    transport.captureExtAck(m);
                    if (code == 0) return error.NotFound;
                    return writeErrorFromCode(code);
                },
                codec.NLMSG_OVERRUN => return error.SystemResources,
                codec.NLMSG_DONE => return error.NotFound,
                codec.NLMSG_NOOP => {},
                else => return error.MalformedReply,
            }
        }
    }
}

/// The body of `Socket.awaitAckStrict`, bounded by `max_await_messages`.
/// `transport` must offer `recvDatagramStrict()`, `portId()` and
/// `captureExtAck(msg)`.
fn awaitAckOver(transport: anytype, seq: u32) StrictRequestError!void {
    var msgs: u32 = 0;
    while (true) {
        if (msgs >= max_await_messages) return error.TooManyMessages;
        const dgram = try transport.recvDatagramStrict();
        msgs += 1;
        var it: codec.MessageIterator = .{ .buf = dgram };
        while (it.next() catch return error.MalformedReply) |m| {
            if (m.pid != transport.portId() or m.seq != seq) continue;
            switch (m.type) {
                codec.NLMSG_ERROR => {
                    const code = m.errorCode() catch return error.MalformedReply;
                    transport.captureExtAck(m);
                    if (code == 0) return; // ACK
                    return writeErrorFromCode(code);
                },
                codec.NLMSG_OVERRUN => return error.Overrun,
                else => {}, // NOOP / echo — keep waiting for the ACK
            }
        }
    }
}

/// The body of `Socket.getOp`: wait for the reply to `seq` (the one message of
/// type `reply_type`, or an `NLMSG_ERROR`), bounded by `max_await_messages`.
/// A bare ACK without a reply is `error.NotFound`.
fn getOver(
    comptime T: type,
    comptime parseFn: fn ([]const u8) codec.Error!?T,
    transport: anytype,
    seq: u32,
    reply_type: u16,
) StrictRequestError!T {
    var msgs: u32 = 0;
    while (true) {
        if (msgs >= max_await_messages) return error.TooManyMessages;
        const dgram = try transport.recvDatagramStrict();
        msgs += 1;
        var it: codec.MessageIterator = .{ .buf = dgram };
        while (it.next() catch return error.MalformedReply) |m| {
            if (m.pid != transport.portId() or m.seq != seq) continue;
            if (m.type == reply_type) {
                const v = parseFn(m.payload) catch return error.MalformedReply;
                return v orelse error.MalformedReply;
            }
            switch (m.type) {
                codec.NLMSG_ERROR => {
                    const code = m.errorCode() catch return error.MalformedReply;
                    transport.captureExtAck(m);
                    if (code == 0) return error.NotFound;
                    return writeErrorFromCode(code);
                },
                codec.NLMSG_OVERRUN => return error.Overrun,
                // The kernel ends a dump this way; a single-object request
                // never gets one. Waiting on would block a socket that has no
                // receive timeout.
                codec.NLMSG_DONE => return error.NotFound,
                codec.NLMSG_NOOP => {},
                else => return error.MalformedReply, // an answer of a type nobody asked for
            }
        }
    }
}

/// How one pass of the multi-part reply loop ended, when it did not fail.
const DumpPass = enum { done, restart };

/// The receive half shared by `dumpOver` and `dumpCollectOver`: consume
/// multi-part replies for `seq` until `NLMSG_DONE` (`.done`), an error, or
/// `max_dump_messages` datagrams (`error.TooManyMessages`).
/// `transport` must offer `recvDatagram()` and `portId()`.
///
/// `NLM_F_DUMP_INTR` does NOT end the pass at once: the kernel keeps the
/// interrupted dump running (`cb_running`) and answers a new request with
/// `-EBUSY` until it has reached its `NLMSG_DONE`. So the pass marks itself
/// interrupted, discards the rest of that dump (still inside the datagram
/// budget) and only at its DONE returns `.restart`; an error ends it as
/// usual (sweep REV-2). The record cap counts messages AND produced items
/// (one message may decode to many items, sweep REV-4).
fn collectDumpPass(
    comptime T: type,
    comptime Ctx: type,
    comptime recordFn: fn (std.mem.Allocator, *std.ArrayList(T), []const u8, Ctx) DumpError!void,
    gpa: std.mem.Allocator,
    transport: anytype,
    out: *std.ArrayList(T),
    seq: u32,
    reply_type: u16,
    ctx: Ctx,
    max_records: u32,
) DumpError!DumpPass {
    var msgs: u32 = 0;
    var records: u32 = 0;
    var interrupted = false;
    while (true) {
        if (msgs >= max_dump_messages) return error.TooManyMessages;
        const dgram = try transport.recvDatagram();
        msgs += 1;
        var it: codec.MessageIterator = .{ .buf = dgram };
        while (it.next() catch return error.MalformedReply) |m| {
            var step = codec.classifyDumpMessage(m, transport.portId(), seq);
            if (step == .restart) {
                interrupted = true;
                // The flag can sit on the terminating message itself: judge
                // that one without it, or the drain would never see its end.
                if (m.type == codec.NLMSG_DONE or m.type == codec.NLMSG_ERROR) {
                    var plain = m;
                    plain.flags &= ~codec.NLM_F_DUMP_INTR;
                    step = codec.classifyDumpMessage(plain, transport.portId(), seq);
                }
            }
            switch (step) {
                .skip => {},
                .restart => {}, // still draining the interrupted dump
                .done => return if (interrupted) .restart else .done,
                .failed => |code| {
                    // Same capture as the ACK path: a failed dump carries an
                    // errno and often a reason string too, and without this
                    // both were dropped on the floor.
                    transport.captureExtAck(m);
                    return errorFromCode(code);
                },
                .overrun => return error.SystemResources,
                .malformed => return error.MalformedReply,
                .record => |rec| {
                    if (interrupted) continue; // discarded: the dump is restarted
                    if (records >= max_records) return error.TooManyMessages;
                    records += 1;
                    if (rec.type != reply_type) continue;
                    try recordFn(gpa, out, rec.payload, ctx);
                    if (out.items.len > max_records) return error.TooManyMessages;
                },
            }
        }
    }
}

/// The bytes of a plain dump request: nlmsghdr plus a fixed header of
/// `fixed_len` bytes, all zero but the family.
fn dumpRequest(req: *[codec.header_len + ifinfomsg_len]u8, seq: u32, msg_type: u16, fixed_len: usize, family: u8) []const u8 {
    req.* = @splat(0);
    const total = codec.header_len + fixed_len; // fixed headers are 4-aligned
    std.debug.assert(total <= req.len);
    std.mem.writeInt(u32, req[0..4], @intCast(total), native_endian);
    std.mem.writeInt(u16, req[4..6], msg_type, native_endian);
    std.mem.writeInt(u16, req[6..8], codec.NLM_F_REQUEST | codec.NLM_F_DUMP, native_endian);
    std.mem.writeInt(u32, req[8..12], seq, native_endian);
    // nlmsg_pid stays 0: the kernel routes replies by socket, and fills
    // the reply pid with our bound portid (libmnl requests do the same).
    req[codec.header_len] = family;
    return req[0..total];
}

/// The engine behind `Socket.dump`. `transport` must additionally offer
/// `sendDumpRequest(msg_type, fixed_len, family)`.
///
/// **Ownership**: `out` is declared once, *outside* the retry loop, and the
/// single `errdefer` is its only destructor; a restart calls
/// `clearRetainingCapacity` rather than `deinit`. Deinit-ing on restart and
/// then returning `error.InconsistentDump` on the next line freed the same
/// buffer twice, because `continue :retry` does not run an errdefer but the
/// `return` does (`std.ArrayList.deinit` leaves `self.* = undefined`, so the
/// second free is on a garbage pointer).
fn dumpOver(
    comptime T: type,
    comptime parseFn: fn ([]const u8) codec.Error!?T,
    comptime matchFn: fn (T, Filter) bool,
    gpa: std.mem.Allocator,
    transport: anytype,
    msg_type: u16,
    reply_type: u16,
    fixed_len: usize,
    filter: Filter,
) DumpError![]T {
    const rec = struct {
        fn record(a: std.mem.Allocator, out: *std.ArrayList(T), payload: []const u8, f: Filter) DumpError!void {
            const parsed = parseFn(payload) catch return error.MalformedReply;
            if (parsed) |item| if (matchFn(item, f)) try out.append(a, item);
        }
    }.record;

    var out: std.ArrayList(T) = .empty;
    errdefer out.deinit(gpa);
    var attempt: usize = 0;
    while (true) {
        attempt += 1;
        const seq = try transport.sendDumpRequest(msg_type, fixed_len, filter.family orelse AF.UNSPEC);
        out.clearRetainingCapacity();
        const cap = @min(filter.max_records orelse max_dump_records, max_dump_records);
        switch (try collectDumpPass(T, Filter, rec, gpa, transport, &out, seq, reply_type, filter, cap)) {
            .done => return out.toOwnedSlice(gpa),
            .restart => if (attempt >= max_dump_attempts) return error.InconsistentDump,
        }
    }
}

/// The engine behind `Socket.dumpCollect`. `transport` must additionally offer
/// `send(bytes)` and `nextSeq()`. Same ownership discipline as `dumpOver`.
fn dumpCollectOver(
    comptime T: type,
    comptime collectFn: fn (std.mem.Allocator, *std.ArrayList(T), []const u8) DumpError!void,
    gpa: std.mem.Allocator,
    transport: anytype,
    request: []const u8,
    reply_type: u16,
) DumpError![]T {
    if (request.len < codec.header_len) return error.InvalidRequest;
    const rec = struct {
        fn record(a: std.mem.Allocator, out: *std.ArrayList(T), payload: []const u8, _: void) DumpError!void {
            return collectFn(a, out, payload);
        }
    }.record;

    var seq = std.mem.readInt(u32, request[8..12], native_endian);
    var out: std.ArrayList(T) = .empty;
    errdefer out.deinit(gpa);
    // A restart needs a fresh seq in the request; it is patched into an owned
    // copy — the caller's buffer is never written (sweep REV-6).
    var fresh: ?[]u8 = null;
    defer if (fresh) |f| gpa.free(f);
    var cur = request;
    var attempt: usize = 0;
    while (true) {
        attempt += 1;
        try transport.send(cur);
        out.clearRetainingCapacity();
        switch (try collectDumpPass(T, void, rec, gpa, transport, &out, seq, reply_type, {}, max_dump_records)) {
            .done => return out.toOwnedSlice(gpa),
            .restart => {
                if (attempt >= max_dump_attempts) return error.InconsistentDump;
                if (fresh == null) fresh = try gpa.dupe(u8, request);
                seq = transport.nextSeq();
                std.mem.writeInt(u32, fresh.?[8..12], seq, native_endian);
                cur = fresh.?;
            },
        }
    }
}

// ── AF_BRIDGE dump collectors (glue between `dumpCollect` and `bridge`) ─────

fn collectFdb(
    gpa: std.mem.Allocator,
    out: *std.ArrayList(FdbEntry),
    payload: []const u8,
) DumpError!void {
    const e = bridge.parseFdb(payload) catch return error.MalformedReply;
    if (e) |entry| try out.append(gpa, entry);
}

fn collectVlans(
    gpa: std.mem.Allocator,
    out: *std.ArrayList(VlanEntry),
    payload: []const u8,
) DumpError!void {
    bridge.parseVlans(gpa, out, payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedReply,
    };
}

fn collectBucket(
    gpa: std.mem.Allocator,
    out: *std.ArrayList(NexthopBucket),
    payload: []const u8,
) DumpError!void {
    const b = ext.parseNexthopBucket(payload) catch return error.MalformedReply;
    if (b) |v| try out.append(gpa, v);
}

fn collectBrport(
    gpa: std.mem.Allocator,
    out: *std.ArrayList(BrportInfo),
    payload: []const u8,
) DumpError!void {
    const p = bridge.parseBrport(payload) catch return error.MalformedReply;
    if (p) |info| try out.append(gpa, info);
}

// ── offline tests: parsers over canned buffers ──────────────────────────────

const testing = std.testing;

// Build a canned RTM_NEW* payload: fixed header bytes + encoded attributes.
fn cannedPayload(
    gpa: std.mem.Allocator,
    fixed: []const u8,
    comptime build: fn (std.mem.Allocator, *std.ArrayList(u8)) anyerror!void,
) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try codec.appendPadded(gpa, &list, fixed);
    try build(gpa, &list);
    return list.toOwnedSlice(gpa);
}

test "parseLink: canned lo message" {
    const fixed = blk: {
        var f: [ifinfomsg_len]u8 = @splat(0);
        std.mem.writeInt(u16, f[2..4], 772, native_endian); // ARPHRD_LOOPBACK
        std.mem.writeInt(i32, f[4..8], 1, native_endian); // index
        std.mem.writeInt(u32, f[8..12], IFF.UP | IFF.LOOPBACK | IFF.RUNNING, native_endian);
        break :blk f;
    };
    const payload = try cannedPayload(testing.allocator, &fixed, struct {
        fn build(gpa: std.mem.Allocator, list: *std.ArrayList(u8)) !void {
            try codec.appendAttrString(gpa, list, ifla_ifname, "lo");
            try codec.appendAttrU32(gpa, list, ifla_mtu, 65536);
            try codec.appendAttr(gpa, list, ifla_address, &@as([6]u8, @splat(0)));
            try codec.appendAttrU32(gpa, list, 999, 1); // unknown attr — ignored
        }
    }.build);
    defer testing.allocator.free(payload);

    const l = (try parseLink(payload)).?;
    try testing.expectEqual(@as(u32, 1), l.index);
    try testing.expectEqualStrings("lo", l.name());
    try testing.expectEqual(@as(u32, 65536), l.mtu);
    try testing.expectEqual(@as(u16, 772), l.hw_type);
    try testing.expect(l.flags & IFF.LOOPBACK != 0);
    try testing.expectEqual([6]u8{ 0, 0, 0, 0, 0, 0 }, l.mac.?);
}

test "parseLink: truncated fixed header and hostile attrs error out" {
    try testing.expectError(error.Truncated, parseLink(&@as([8]u8, @splat(0))));
    // Attr whose declared length overruns the payload.
    var bad: [ifinfomsg_len + 4]u8 = @splat(0);
    std.mem.writeInt(u16, bad[ifinfomsg_len..][0..2], 200, native_endian);
    std.mem.writeInt(u16, bad[ifinfomsg_len + 2 ..][0..2], ifla_mtu, native_endian);
    try testing.expectError(error.Truncated, parseLink(&bad));
    // MTU attribute with the wrong scalar size.
    var short: [ifinfomsg_len + 8]u8 = @splat(0);
    std.mem.writeInt(u16, short[ifinfomsg_len..][0..2], 6, native_endian);
    std.mem.writeInt(u16, short[ifinfomsg_len + 2 ..][0..2], ifla_mtu, native_endian);
    try testing.expectError(error.BadLength, parseLink(&short));
}

test "parseAddress: IFA_LOCAL preferred over IFA_ADDRESS, label kept" {
    var fixed: [ifaddrmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET;
    fixed[1] = 8; // prefixlen
    fixed[3] = RT_SCOPE.HOST;
    std.mem.writeInt(u32, fixed[4..8], 1, native_endian); // ifindex
    const payload = try cannedPayload(testing.allocator, &fixed, struct {
        fn build(gpa: std.mem.Allocator, list: *std.ArrayList(u8)) !void {
            try codec.appendAttr(gpa, list, ifa_address, &.{ 10, 0, 0, 2 }); // peer
            try codec.appendAttr(gpa, list, ifa_local, &.{ 127, 0, 0, 1 });
            try codec.appendAttrString(gpa, list, ifa_label, "lo");
        }
    }.build);
    defer testing.allocator.free(payload);

    const a = (try parseAddress(payload)).?;
    try testing.expectEqual(AF.INET, a.family);
    try testing.expectEqual(@as(u8, 8), a.prefixlen);
    try testing.expectEqual(@as(u32, 1), a.ifindex);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, a.bytes());
    try testing.expectEqualStrings("lo", a.label());
}

test "parseAddress: IFA_ADDRESS fallback, and null when no address" {
    var fixed: [ifaddrmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET6;
    fixed[1] = 128;
    const v6 = try cannedPayload(testing.allocator, &fixed, struct {
        fn build(gpa: std.mem.Allocator, list: *std.ArrayList(u8)) !void {
            const loopback6 = @as([15]u8, @splat(0)) ++ [_]u8{1};
            try codec.appendAttr(gpa, list, ifa_address, &loopback6);
        }
    }.build);
    defer testing.allocator.free(v6);
    const a = (try parseAddress(v6)).?;
    try testing.expectEqual(@as(u8, 16), a.addr_len);
    try testing.expectEqual(@as(u8, 1), a.bytes()[15]);

    // Entry with no address attribute at all is skipped (null).
    try testing.expectEqual(@as(?Address, null), try parseAddress(&fixed));
}

test "parseRoute: default route + RTA_TABLE override" {
    var fixed: [rtmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET;
    fixed[4] = @intCast(RT_TABLE.COMPAT); // rtm_table, overridden by attr
    fixed[5] = 3; // RTPROT_BOOT
    fixed[7] = RTN.UNICAST;
    const payload = try cannedPayload(testing.allocator, &fixed, struct {
        fn build(gpa: std.mem.Allocator, list: *std.ArrayList(u8)) !void {
            try codec.appendAttr(gpa, list, RTA.GATEWAY, &.{ 192, 168, 1, 1 });
            try codec.appendAttrU32(gpa, list, RTA.OIF, 2);
            try codec.appendAttrU32(gpa, list, RTA.PRIORITY, 100);
            try codec.appendAttrU32(gpa, list, RTA.TABLE, RT_TABLE.MAIN);
        }
    }.build);
    defer testing.allocator.free(payload);

    const r = (try parseRoute(payload)).?;
    try testing.expectEqual(AF.INET, r.family);
    try testing.expectEqual(@as(u8, 0), r.dst_prefixlen);
    try testing.expectEqual(@as(u8, 0), r.dst_len); // default route: no RTA_DST
    try testing.expectEqualSlices(u8, &.{ 192, 168, 1, 1 }, r.gatewayBytes());
    try testing.expectEqual(@as(u32, 2), r.oif);
    try testing.expectEqual(@as(u32, 100), r.priority);
    try testing.expectEqual(RT_TABLE.MAIN, r.table);
    try testing.expectEqual(RTN.UNICAST, r.rtype);
}

test "parseNeighbor: dst + lladdr + state" {
    var fixed: [ndmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET;
    std.mem.writeInt(i32, fixed[4..8], 2, native_endian); // ifindex
    std.mem.writeInt(u16, fixed[8..10], NUD.REACHABLE, native_endian);
    const payload = try cannedPayload(testing.allocator, &fixed, struct {
        fn build(gpa: std.mem.Allocator, list: *std.ArrayList(u8)) !void {
            try codec.appendAttr(gpa, list, NDA.DST, &.{ 192, 168, 1, 254 });
            try codec.appendAttr(gpa, list, NDA.LLADDR, &.{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 });
        }
    }.build);
    defer testing.allocator.free(payload);

    const n = (try parseNeighbor(payload)).?;
    try testing.expectEqual(AF.INET, n.family);
    try testing.expectEqual(@as(u32, 2), n.ifindex);
    try testing.expectEqual(NUD.REACHABLE, n.state);
    try testing.expectEqualSlices(u8, &.{ 192, 168, 1, 254 }, n.dstBytes());
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 }, n.lladdrBytes());
}

test "filters: family and ifindex predicates" {
    const a: Address = .{ .family = AF.INET, .prefixlen = 8, .scope = 0, .flags = 0, .ifindex = 1 };
    try testing.expect(matchAddress(a, .{}));
    try testing.expect(matchAddress(a, .{ .family = AF.INET }));
    try testing.expect(!matchAddress(a, .{ .family = AF.INET6 }));
    try testing.expect(matchAddress(a, .{ .ifindex = 1 }));
    try testing.expect(!matchAddress(a, .{ .family = AF.INET, .ifindex = 9 }));

    const r: Route = .{ .family = AF.INET6, .dst_prefixlen = 0, .protocol = 0, .scope = 0, .rtype = 0, .table = 254, .oif = 3 };
    try testing.expect(matchRoute(r, .{ .family = AF.INET6, .ifindex = 3 }));
    try testing.expect(!matchRoute(r, .{ .ifindex = 4 }));

    const n: Neighbor = .{ .family = AF.INET, .ifindex = 2, .state = NUD.STALE, .flags = 0, .ntype = 0 };
    try testing.expect(matchNeighbor(n, .{ .ifindex = 2 }));
    try testing.expect(!matchNeighbor(n, .{ .family = AF.INET6 }));
}

test "isVerifiedKernelSender: rejects an undersized address regardless of pid" {
    const full = @sizeOf(linux.sockaddr.nl);
    // Positive control: full-size address, pid 0 — this MUST pass, or the
    // socket could never accept a single genuine kernel reply.
    try testing.expect(isVerifiedKernelSender(full, 0));

    // Boundary ladder on namelen, pid held at the kernel's own value (0).
    try testing.expect(!isVerifiedKernelSender(0, 0));
    try testing.expect(!isVerifiedKernelSender(full - 4, 0));
    try testing.expect(!isVerifiedKernelSender(full - 1, 0));
    try testing.expect(isVerifiedKernelSender(full, 0));
    try testing.expect(isVerifiedKernelSender(full + 1, 0));

    // pid must still gate a full-size address (unrelated axis).
    try testing.expect(!isVerifiedKernelSender(full, 1));
    try testing.expect(!isVerifiedKernelSender(full, 0xFFFF_FFFF));

    // ⛔ The exact fail-open case the audit found (A3): an undersized
    // address carrying a nonzero (spoofed-looking) pid. The pre-fix formula
    // was `namelen >= full and pid != 0 -> reject`, so its ACCEPT condition
    // was the negation: `namelen < full or pid == 0` — which is true here,
    // so the old code accepted this datagram. The fixed predicate must not.
    try testing.expect(!isVerifiedKernelSender(full - 1, 7));

    // RED→GREEN: the literal pre-fix formula, kept here as a mutation
    // witness rather than reintroduced at the call site. 3/3 of the cases
    // above that the fix newly rejects were accepted by this old formula.
    const oldAccepts = struct {
        fn f(namelen: linux.socklen_t, pid: u32) bool {
            return !(namelen >= @sizeOf(linux.sockaddr.nl) and pid != 0);
        }
    }.f;
    try testing.expect(oldAccepts(0, 0));
    try testing.expect(oldAccepts(full - 4, 0));
    try testing.expect(oldAccepts(full - 1, 7)); // the spoofed-looking case above
    // And the old formula agrees with the new one on the cases that were
    // never the bug (full-size address, pid axis):
    try testing.expectEqual(isVerifiedKernelSender(full, 0), oldAccepts(full, 0));
    try testing.expectEqual(!isVerifiedKernelSender(full, 1), !oldAccepts(full, 1));
}

test "classifyFlushDelete: a MixedFamilies entry is skipped, not stopped" {
    var result: FlushResult = .{};
    try testing.expectEqual(.skip, classifyFlushDelete(&result, error.MixedFamilies));
    try testing.expectEqual(@as(usize, 1), result.skipped);
    try testing.expect(result.stopped == null);
    try testing.expectEqual(@as(usize, 0), result.raced);
}

test "classifyFlushDelete: an operational failure still stops the loop" {
    var result: FlushResult = .{};
    try testing.expectEqual(.stop, classifyFlushDelete(&result, error.AccessDenied));
    try testing.expect(result.stopped != null);
    try testing.expectEqual(@as(usize, 0), result.skipped);
}

test "classifyFlushDelete: RED->GREEN -- one VXLAN FDB entry no longer aborts the flush" {
    // Simulates the exact shape the audit found (A4): a dump mixing one
    // AF_BRIDGE VXLAN FDB entry (family mismatch -> MixedFamilies from
    // buildNeighborRequest) among ordinary ARP/NDP entries. Pre-fix,
    // MixedFamilies fell into the loop's `else` arm and stopped it; every
    // entry after the bad one was silently never reached even though
    // nothing about THEM failed — precisely the "destructive bulk operation
    // that SPEC.md:244 claims to have handled" failure the audit named.
    const errs = [_]?WriteError{ null, error.MixedFamilies, null, error.NotFound, null };

    // GREEN: today's classifier (MixedFamilies -> .skip).
    var result: FlushResult = .{};
    var processed: usize = 0;
    for (errs) |maybe_err| {
        processed += 1;
        if (maybe_err) |err| {
            switch (classifyFlushDelete(&result, err)) {
                .skip => continue,
                .stop => break,
            }
        }
        result.deleted += 1;
    }
    try testing.expectEqual(errs.len, processed); // every entry in the dump was reached
    try testing.expectEqual(@as(usize, 3), result.deleted);
    try testing.expectEqual(@as(usize, 1), result.raced);
    try testing.expectEqual(@as(usize, 1), result.skipped);
    try testing.expect(result.stopped == null);

    // RED witness: the pre-fix classifier, MixedFamilies routed to `else`
    // exactly like it was in the loop before this fix.
    const oldClassify = struct {
        fn f(r: *FlushResult, err: WriteError) enum { skip, stop } {
            return switch (err) {
                error.NotFound => blk: {
                    r.raced += 1;
                    break :blk .skip;
                },
                else => blk: {
                    r.stopped = err;
                    break :blk .stop;
                },
            };
        }
    }.f;
    var old_result: FlushResult = .{};
    var old_processed: usize = 0;
    for (errs) |maybe_err| {
        old_processed += 1;
        if (maybe_err) |err| {
            switch (oldClassify(&old_result, err)) {
                .skip => continue,
                .stop => break,
            }
        }
        old_result.deleted += 1;
    }
    // RED: the loop stopped at the 2nd entry (the MixedFamilies one) — the
    // trailing 3 entries (1 raced-but-skippable + 2 legitimately deletable)
    // were never reached at all.
    try testing.expectEqual(@as(usize, 2), old_processed);
    try testing.expectEqual(@as(usize, 1), old_result.deleted);
    try testing.expect(old_result.stopped != null);
}

test "live: a spoofed non-kernel sender is rejected (A2 -- the guard that had no test)" {
    // A2: "only the kernel is a verified sender" is the reason FIVE other
    // modules' reply loops carry no bound against an adversary — and the
    // audit found that deleting the check left all 95 (now more) netlink
    // tests green, because none of them drove two real sockets against each
    // other. This one does: a second, ordinary AF_NETLINK socket ("the
    // attacker") sends a forged NLMSG_ERROR straight at the victim's own
    // port id. The kernel cannot be made to report that message's sender
    // pid as 0 — pid 0 is reserved and unbindable by userland — so the
    // guard has a real, non-spoofable signal to check. Needs only an
    // ordinary unprivileged AF_NETLINK socket (no CAP_NET_ADMIN): skip
    // gracefully if even that is refused (e.g. a locked-down sandbox).
    var victim = Socket.open(testing.allocator) catch |err| switch (err) {
        error.AccessDenied, error.ProtocolNotSupported => return error.SkipZigTest,
        else => return err,
    };
    defer victim.close();
    try victim.setRecvTimeout(200);

    const arc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, linux.NETLINK.ROUTE);
    switch (linux.errno(arc)) {
        .SUCCESS => {},
        else => return error.SkipZigTest,
    }
    const attacker_fd: i32 = @intCast(arc);
    defer _ = linux.close(attacker_fd);
    const asa: linux.sockaddr.nl = .{ .pid = 0, .groups = 0 }; // autobind: kernel picks a nonzero pid
    switch (linux.errno(linux.bind(attacker_fd, @ptrCast(&asa), @sizeOf(linux.sockaddr.nl)))) {
        .SUCCESS => {},
        else => return error.SkipZigTest,
    }

    // A minimal, syntactically-valid nlmsghdr forged as a bare ACK
    // (NLMSG_ERROR, errno = 0) for seq 1. Content is irrelevant to this
    // test — only that it is a real datagram from a real, non-kernel fd.
    var forged: [codec.header_len + 4]u8 = @splat(0);
    std.mem.writeInt(u32, forged[0..4], forged.len, native_endian);
    std.mem.writeInt(u16, forged[4..6], codec.NLMSG_ERROR, native_endian);
    std.mem.writeInt(u32, forged[8..12], 1, native_endian); // seq

    const dst: linux.sockaddr.nl = .{ .pid = victim.portId(), .groups = 0 };
    const src_rc = linux.sendto(attacker_fd, &forged, forged.len, 0, @ptrCast(&dst), @sizeOf(linux.sockaddr.nl));
    switch (linux.errno(src_rc)) {
        .SUCCESS => {},
        else => return error.SkipZigTest,
    }

    // GREEN: the forged datagram is never handed to the caller — the guard
    // filters it out client-side and the receive times out instead of
    // returning attacker-controlled bytes.
    try testing.expectError(error.WouldBlock, victim.recvDatagramStrict());
}

test "NEIGHBOR_FLUSH_DEFAULT_STATE: pins the iproute2-parity mask" {
    // Established from iproute2 ip/ipneigh.c do_show_or_flush():
    // `filter.state = ~(NUD_PERMANENT|NUD_NOARP);` is the default flush
    // filter (no `nud` argument given). This test is the executable form of
    // that parity claim — it must fail if anyone edits the mask.
    try testing.expectEqual(@as(u16, 0xFF3F), NEIGHBOR_FLUSH_DEFAULT_STATE);
    try testing.expectEqual(~@as(u16, NUD.PERMANENT | NUD.NOARP), NEIGHBOR_FLUSH_DEFAULT_STATE);
}

test "neighborFlushEligible: exempts only PERMANENT/NOARP under the default mask" {
    const mask = NEIGHBOR_FLUSH_DEFAULT_STATE;

    // Exempt: entries whose entire state is PERMANENT and/or NOARP —
    // exactly the static-ARP and static-FDB shapes this function exists to
    // protect (SPEC.md: `bridge fdb add … master` = PERMANENT|NOARP).
    try testing.expect(!neighborFlushEligible(NUD.PERMANENT, mask));
    try testing.expect(!neighborFlushEligible(NUD.NOARP, mask));
    try testing.expect(!neighborFlushEligible(NUD.PERMANENT | NUD.NOARP, mask));

    // Eligible: every other named NUD.* state, including a state that also
    // carries the NOARP bit alongside a non-exempt one (`bridge fdb add …
    // master static` = REACHABLE|NOARP — the NOARP bit alone does not save
    // it because REACHABLE still intersects the mask).
    try testing.expect(neighborFlushEligible(NUD.INCOMPLETE, mask));
    try testing.expect(neighborFlushEligible(NUD.REACHABLE, mask));
    try testing.expect(neighborFlushEligible(NUD.STALE, mask));
    try testing.expect(neighborFlushEligible(NUD.DELAY, mask));
    try testing.expect(neighborFlushEligible(NUD.PROBE, mask));
    try testing.expect(neighborFlushEligible(NUD.FAILED, mask));
    try testing.expect(neighborFlushEligible(NUD.REACHABLE | NUD.NOARP, mask));

    // NUD.NONE (state == 0) is never eligible under a plain bitwise-AND test,
    // regardless of mask — the documented, deliberate (and safe) divergence
    // from iproute2's default CLI pass; see NEIGHBOR_FLUSH_DEFAULT_STATE.
    try testing.expect(!neighborFlushEligible(NUD.NONE, mask));
    try testing.expect(!neighborFlushEligible(NUD.NONE, ~@as(u16, 0)));

    // An explicit override CAN target what the default exempts — the
    // exemption is a default, not a refusal.
    try testing.expect(neighborFlushEligible(NUD.PERMANENT, NUD.PERMANENT));
}

test "errorFromCode maps NLMSG_ERROR errnos" {
    try testing.expectEqual(error.AccessDenied, errorFromCode(-@as(i32, @backingInt(linux.E.PERM))));
    try testing.expectEqual(error.AccessDenied, errorFromCode(-@as(i32, @backingInt(linux.E.ACCES))));
    try testing.expectEqual(error.InvalidRequest, errorFromCode(-@as(i32, @backingInt(linux.E.INVAL))));
    try testing.expectEqual(error.SystemResources, errorFromCode(-@as(i32, @backingInt(linux.E.NOBUFS))));
    try testing.expectEqual(error.Unexpected, errorFromCode(-9999));
    // Non-errors / degenerate values must not be misread.
    try testing.expectEqual(error.Unexpected, errorFromCode(0));
    try testing.expectEqual(error.Unexpected, errorFromCode(7));
    try testing.expectEqual(error.Unexpected, errorFromCode(std.math.minInt(i32)));
}

// ── byte-exact request construction ─────────────────────────────────────────
// The expected bytes below are the exact requests iproute2 puts on the wire,
// captured with
//   unshare -rn strace -f -e trace=sendmsg -xx -s 300 ip <cmd>
// on Linux 7.0 / iproute2, and cross-checked field-by-field against the kernel
// UAPI headers (linux/rtnetlink.h, linux/if_addr.h, linux/neighbour.h,
// linux/if_link.h). Each test cites the exact `ip` command it mirrors.

fn expectRequestBytes(actual: []const u8, expected: []const u8) !void {
    try testing.expectEqual(expected.len, actual.len);
    try testing.expectEqualSlices(u8, expected, actual);
    // The declared nlmsg_len must always match the real buffer length.
    try testing.expectEqual(
        @as(u32, @intCast(actual.len)),
        std.mem.readInt(u32, actual[0..4], native_endian),
    );
}

test "build: RTM_NEWADDR == `ip addr add 10.11.12.1/24 dev lo`" {
    if (native_endian != .little) return error.SkipZigTest; // golden bytes are LE
    const req = try buildAddressRequest(testing.allocator, 1, RTM_NEWADDR, (Create{}).flags(), .{
        .ifindex = 1,
        .local = &.{ 10, 11, 12, 1 },
        .prefixlen = 24,
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{
        0x28, 0x00, 0x00, 0x00, // nlmsg_len = 40
        0x14, 0x00, // nlmsg_type = RTM_NEWADDR (20)
        0x05, 0x06, // NLM_F_REQUEST|ACK|EXCL|CREATE = 0x0605
        0x01, 0x00, 0x00, 0x00, // nlmsg_seq
        0x00, 0x00, 0x00, 0x00, // nlmsg_pid
        0x02, 0x18, 0x00, 0x00, // ifaddrmsg: AF_INET, /24, flags 0, scope UNIVERSE
        0x01, 0x00, 0x00, 0x00, // ifa_index = 1
        0x08, 0x00, 0x02, 0x00, 10, 11, 12, 1, // IFA_LOCAL
        0x08, 0x00, 0x01, 0x00, 10, 11, 12, 1, // IFA_ADDRESS (repeats local)
    });
}

test "build: RTM_DELADDR drops CREATE/EXCL, keeps REQUEST|ACK" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildAddressRequest(
        testing.allocator,
        7,
        RTM_DELADDR,
        codec.NLM_F_REQUEST | codec.NLM_F_ACK,
        .{ .ifindex = 2, .local = &.{ 10, 11, 12, 1 }, .prefixlen = 24 },
    );
    defer testing.allocator.free(req);
    try testing.expectEqual(RTM_DELADDR, std.mem.readInt(u16, req[4..6], native_endian));
    try testing.expectEqual(
        @as(u16, codec.NLM_F_REQUEST | codec.NLM_F_ACK),
        std.mem.readInt(u16, req[6..8], native_endian),
    );
    try testing.expectEqual(@as(usize, 40), req.len);
}

test "build: IPv6 address with scope/flags/label/broadcast attributes" {
    const v6 = [_]u8{ 0xfd, 0, 0, 0 } ++ @as([11]u8, @splat(0)) ++ [_]u8{1};
    const req = try buildAddressRequest(testing.allocator, 1, RTM_NEWADDR, (Create{}).flags(), .{
        .ifindex = 3,
        .local = &v6,
        .prefixlen = 64,
        .scope = RT_SCOPE.UNIVERSE,
        .flags32 = IFA_F.NODAD | IFA_F.NOPREFIXROUTE,
    });
    defer testing.allocator.free(req);
    // 16 hdr + 8 ifaddrmsg + 2*(4+16) + (4+4) IFA_FLAGS = 72
    try testing.expectEqual(@as(usize, 72), req.len);
    try testing.expectEqual(AF.INET6, req[codec.header_len]);
    try testing.expectEqual(@as(u8, 64), req[codec.header_len + 1]);

    // Mixed families and bad lengths are rejected before any allocation.
    try testing.expectError(error.InvalidAddressLength, buildAddressRequest(
        testing.allocator,
        1,
        RTM_NEWADDR,
        0,
        .{ .ifindex = 1, .local = &.{ 1, 2, 3 }, .prefixlen = 24 },
    ));
    try testing.expectError(error.MixedFamilies, buildAddressRequest(
        testing.allocator,
        1,
        RTM_NEWADDR,
        0,
        .{ .ifindex = 1, .local = &.{ 10, 0, 0, 1 }, .prefixlen = 24, .peer = &v6 },
    ));
    try testing.expectError(error.InvalidName, buildAddressRequest(
        testing.allocator,
        1,
        RTM_NEWADDR,
        0,
        .{ .ifindex = 1, .local = &.{ 10, 0, 0, 1 }, .prefixlen = 24, .label = "an-interface-label-way-too-long" },
    ));
    // A prefix wider than the family allows never reaches the kernel.
    try testing.expectError(error.InvalidAddressLength, buildAddressRequest(
        testing.allocator,
        1,
        RTM_NEWADDR,
        0,
        .{ .ifindex = 1, .local = &.{ 10, 0, 0, 1 }, .prefixlen = 64 },
    ));
}

test "build: RTM_NEWROUTE == `ip route add 10.99.0.0/24 dev lo scope link`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &.{ 10, 99, 0, 0 },
        .dst_prefixlen = 24,
        .oif = 1,
        .scope = RT_SCOPE.LINK,
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{
        0x2c, 0x00, 0x00, 0x00, // nlmsg_len = 44
        0x18, 0x00, // RTM_NEWROUTE (24)
        0x05, 0x06, // REQUEST|ACK|EXCL|CREATE
        0x01, 0x00, 0x00, 0x00, // nlmsg_seq
        0x00, 0x00, 0x00, 0x00, // nlmsg_pid
        // rtmsg: AF_INET, dst_len 24, src_len 0, tos 0,
        //        table MAIN(254), proto BOOT(3), scope LINK(253), type UNICAST(1)
        0x02, 0x18, 0x00, 0x00, // family/dst_len/src_len/tos
        0xfe, 0x03, 0xfd, 0x01, // table/protocol/scope/type
        0x00, 0x00, 0x00, 0x00, // rtm_flags
        0x08, 0x00, 0x01, 0x00, 10, 99, 0, 0, // RTA_DST
        0x08, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, // RTA_OIF
    });
}

test "build: RTM_NEWROUTE == `ip route add 10.9.0.0/24 via inet6 fe80::1 dev d0` (RTA_VIA, bytes from iproute2 6.19.0)" {
    if (native_endian != .little) return error.SkipZigTest;
    const fe80_1 = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const req = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &.{ 10, 9, 0, 0 },
        .dst_prefixlen = 24,
        .via = .{ .family = AF.INET6, .addr = &fe80_1 },
        .oif = 11,
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{ 0x44, 0x00, 0x00, 0x00, 0x18, 0x00, 0x05, 0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x18, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x0a, 0x09, 0x00, 0x00, 0x16, 0x00, 0x12, 0x00, 0x0a, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x0b, 0x00, 0x00, 0x00 });
}

test "build: RTM_NEWROUTE == `ip -6 route add 2001:db8:5::/48 from 2001:db8:1::/48 via 2001:db8::1 dev d0` (RTA_SRC, rtm_src_len)" {
    if (native_endian != .little) return error.SkipZigTest;
    const dst = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const src = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const gw = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const req = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &dst,
        .dst_prefixlen = 48,
        .src = &src,
        .src_prefixlen = 48,
        .gateway = &gw,
        .oif = 11,
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{ 0x60, 0x00, 0x00, 0x00, 0x18, 0x00, 0x05, 0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x30, 0x30, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x05, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x04, 0x00, 0x0b, 0x00, 0x00, 0x00 });
}

test "build: RTM_NEWROUTE == `ip -6 route add 2001:db8:5::/48 via inet 10.0.0.1 dev d0` (RTA_VIA of the other family)" {
    if (native_endian != .little) return error.SkipZigTest;
    const dst = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const req = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &dst,
        .dst_prefixlen = 48,
        .via = .{ .family = AF.INET, .addr = &.{ 10, 0, 0, 1 } },
        .oif = 11,
    });
    defer testing.allocator.free(req);
    const want = [_]u8{ 0x44, 0x00, 0x00, 0x00, 0x18, 0x00, 0x05, 0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x30, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x12, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x0b, 0x00, 0x00, 0x00 };
    try expectRequestBytes(req, &want);
}

test "build: RTA_VIA conflicts with nhid and hops on their own; a hop takes via or gateway, not both, and via alone is a hop" {
    const gpa = testing.allocator;
    const a4 = [4]u8{ 1, 2, 3, 4 };
    const dst = [4]u8{ 10, 9, 0, 0 };
    // No `oif`, no `gateway`: only the via/nhid and via/hops rules can refuse.
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .via = .{ .family = AF.INET, .addr = &a4 }, .nhid = 5 }));
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .via = .{ .family = AF.INET, .addr = &a4 }, .hops = &.{.{ .oif = 1 }} }));
    try testing.expectError(error.InvalidHop, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .hops = &.{.{ .oif = 1, .gateway = &a4, .via = .{ .family = AF.INET, .addr = &a4 } }} }));
    // A hop with only a via (no interface, no gateway) is complete.
    const ok = try buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = &dst, .dst_prefixlen = 24, .hops = &.{.{ .via = .{ .family = AF.INET, .addr = &a4 } }} });
    gpa.free(ok);
}

test "build: RTA_VIA argument checks and conflicts" {
    const gpa = testing.allocator;
    const a6: [16]u8 = @splat(0);
    const base: RouteSpec = .{ .dst = &.{ 10, 9, 0, 0 }, .dst_prefixlen = 24, .oif = 1 };
    var s = base;
    s.via = .{ .family = AF.INET6, .addr = a6[0..4] };
    try testing.expectError(error.InvalidAddressLength, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, s));
    s.via = .{ .family = AF.INET, .addr = &a6 };
    try testing.expectError(error.InvalidAddressLength, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, s));
    s.via = .{ .family = 99, .addr = a6[0..4] };
    try testing.expectError(error.InvalidAddressLength, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, s));
    s.via = .{ .family = AF.INET, .addr = a6[0..4] };
    s.gateway = &.{ 1, 2, 3, 4 };
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, s));
    s.gateway = null;
    s.nhid = 5;
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, s));
    // `src_prefixlen` without `src`, and a prefix wider than the family.
    var t = base;
    t.src_prefixlen = 8;
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, t));
    t.src = &.{ 10, 0, 0, 0 };
    t.src_prefixlen = 33;
    try testing.expectError(error.InvalidAddressLength, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, t));
    // The source family must agree with the route's.
    t.src = &a6;
    t.src_prefixlen = null;
    try testing.expectError(error.MixedFamilies, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, t));
}

test "build: multipath hops with RTA_VIA == `ip route add 10.9.0.0/24 nexthop via inet6 fe80::1 dev d0 weight 1 nexthop via inet6 fe80::2 dev d0 weight 3`" {
    if (native_endian != .little) return error.SkipZigTest;
    const g1 = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const g2 = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    const hops = [_]HopSpec{
        .{ .oif = 11, .via = .{ .family = AF.INET6, .addr = &g1 }, .weight = 1 },
        .{ .oif = 11, .via = .{ .family = AF.INET6, .addr = &g2 }, .weight = 3 },
    };
    const req = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &.{ 10, 9, 0, 0 },
        .dst_prefixlen = 24,
        .hops = &hops,
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{ 0x68, 0x00, 0x00, 0x00, 0x18, 0x00, 0x05, 0x06, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x18, 0x00, 0x00, 0xfe, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x0a, 0x09, 0x00, 0x00, 0x44, 0x00, 0x09, 0x00, 0x20, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x16, 0x00, 0x12, 0x00, 0x0a, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x02, 0x0b, 0x00, 0x00, 0x00, 0x16, 0x00, 0x12, 0x00, 0x0a, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00 });
    // And the decoder reads the same bytes back.
    const route = (try parseRoute(req[16..])).?;
    try testing.expectEqual(@as(u16, 2), route.hop_count);
    const h = route.hopSlice();
    try testing.expectEqual(@as(u16, 3), h[1].weight);
    try testing.expectEqual(@as(u16, AF.INET6), h[1].via_family);
    try testing.expectEqualSlices(u8, &g2, h[1].viaBytes());
    try testing.expectEqual(@as(u8, 0), h[1].gateway_len);
}

test "parse: RTA_VIA / RTA_SRC on a route, short and long vias" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try list.appendSlice(gpa, &.{ AF.INET6, 64, 48, 0, 254, 3, 0, 1, 0, 0, 0, 0 });
    try codec.appendAttr(gpa, &list, RTA.SRC, &.{ 0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 });
    // family AF_INET + 4 bytes
    try codec.appendAttr(gpa, &list, RTA.VIA, &.{ 2, 0, 1, 2, 3, 4 });
    var r = (try parseRoute(list.items)).?;
    try testing.expectEqual(@as(u8, 48), r.src_prefixlen);
    try testing.expectEqual(@as(u8, 16), r.src_len);
    try testing.expectEqual(@as(u16, 2), r.via_family);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, r.viaBytes());
    // A via longer than 16 address bytes keeps the first 16; a via with no
    // address byte is ignored.
    list.shrinkRetainingCapacity(12 + 20);
    try codec.appendAttr(gpa, &list, RTA.VIA, &(.{ 17, 0 } ++ @as([20]u8, @splat(9))));
    r = (try parseRoute(list.items)).?;
    try testing.expectEqual(@as(u8, 16), r.via_len);
    try testing.expectEqual(@as(u16, 17), r.via_family);
    list.shrinkRetainingCapacity(12 + 20);
    try codec.appendAttr(gpa, &list, RTA.VIA, &.{ 2, 0 });
    r = (try parseRoute(list.items)).?;
    try testing.expectEqual(@as(u8, 0), r.via_len);
    try testing.expectEqual(@as(u16, 0), r.via_family);
}

test "build: RTM_NEWROUTE == `ip route add 10.98.0.0/24 via 10.11.12.9 dev lo`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &.{ 10, 98, 0, 0 },
        .dst_prefixlen = 24,
        .gateway = &.{ 10, 11, 12, 9 },
        .oif = 1,
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{
        0x34, 0x00, 0x00, 0x00, // nlmsg_len = 52
        0x18, 0x00, 0x05, 0x06,
        0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x02, 0x18, 0x00, 0x00,
        0xfe, 0x03, 0x00, 0x01, // scope UNIVERSE with a gateway
        0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 10, 98, 0, 0, // RTA_DST
        0x08, 0x00, 0x05, 0x00, 10, 11, 12, 9, // RTA_GATEWAY
        0x08, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, // RTA_OIF
    });
}

test "build: route table > 255 moves to RTA_TABLE, family derivation, validation" {
    const req = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &.{ 10, 97, 0, 0 },
        .dst_prefixlen = 24,
        .oif = 2,
        .table = 1000,
        .priority = 100,
    });
    defer testing.allocator.free(req);
    try testing.expectEqual(@as(u8, @intCast(RT_TABLE.UNSPEC)), req[codec.header_len + 4]);
    var it: codec.AttrIterator = .{ .buf = req[codec.header_len + rtmsg_len ..] };
    var saw_table = false;
    var saw_priority = false;
    while (try it.next()) |a| switch (a.type) {
        RTA.TABLE => {
            saw_table = true;
            try testing.expectEqual(@as(u32, 1000), try a.asU32());
        },
        RTA.PRIORITY => {
            saw_priority = true;
            try testing.expectEqual(@as(u32, 100), try a.asU32());
        },
        else => {},
    };
    try testing.expect(saw_table and saw_priority);

    // A default route with no addresses at all cannot imply a family.
    try testing.expectError(error.FamilyRequired, buildRouteRequest(
        testing.allocator,
        1,
        RTM_NEWROUTE,
        0,
        .{},
    ));
    // …but an explicit family (blackhole default route) is fine.
    const bh = try buildRouteRequest(testing.allocator, 1, RTM_NEWROUTE, 0, .{
        .family = AF.INET6,
        .rtype = RTN.BLACKHOLE,
    });
    defer testing.allocator.free(bh);
    try testing.expectEqual(@as(usize, codec.header_len + rtmsg_len), bh.len);
    try testing.expectEqual(RTN.BLACKHOLE, bh[codec.header_len + 7]);
    // A prefix length beyond the family's width is rejected.
    try testing.expectError(error.InvalidAddressLength, buildRouteRequest(
        testing.allocator,
        1,
        RTM_NEWROUTE,
        0,
        .{ .dst = &.{ 10, 0, 0, 0 }, .dst_prefixlen = 64 },
    ));
    // Gateway of a different family than the destination.
    try testing.expectError(error.MixedFamilies, buildRouteRequest(
        testing.allocator,
        1,
        RTM_NEWROUTE,
        0,
        .{ .dst = &.{ 10, 0, 0, 0 }, .dst_prefixlen = 8, .gateway = &(@as([16]u8, @splat(0))) },
    ));
}

test "build: RTM_NEWLINK admin up == `ip link set lo up` (ifi_change = IFF_UP only)" {
    if (native_endian != .little) return error.SkipZigTest;
    const up = try buildLinkSetRequest(testing.allocator, 1, 1, .{ .up = true });
    defer testing.allocator.free(up);
    try expectRequestBytes(up, &.{
        0x20, 0x00, 0x00, 0x00, // nlmsg_len = 32
        0x10, 0x00, // RTM_NEWLINK (16) — no NLM_F_CREATE for a change
        0x05, 0x00, // REQUEST|ACK
        0x01, 0x00, 0x00, 0x00, // nlmsg_seq
        0x00, 0x00, 0x00, 0x00, // nlmsg_pid
        0x00, 0x00, 0x00, 0x00, // ifinfomsg: family AF_UNSPEC, pad, type 0
        0x01, 0x00, 0x00, 0x00, // ifi_index = 1
        0x01, 0x00, 0x00, 0x00, // ifi_flags = IFF_UP
        0x01, 0x00, 0x00, 0x00, // ifi_change = IFF_UP  ← only the bit we touch
    });

    // Down = same mask, cleared value. Never 0xffffffff, which would apply
    // every IFF_* bit in ifi_flags at once.
    const down = try buildLinkSetRequest(testing.allocator, 1, 1, .{ .up = false });
    defer testing.allocator.free(down);
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, down[24..28], native_endian));
    try testing.expectEqual(IFF.UP, std.mem.readInt(u32, down[28..32], native_endian));
}

test "build: link MTU/name/mac change leaves ifi_change empty" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildLinkSetRequest(testing.allocator, 1, 4, .{
        .mtu = 1400,
        .name = "eth9",
        .mac = &.{ 0x02, 0, 0, 0, 0, 1 },
        .txqlen = 500,
    });
    defer testing.allocator.free(req);
    // No flag bit was requested → no IFF_* is touched at all.
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, req[24..28], native_endian));
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, req[28..32], native_endian));
    var it: codec.AttrIterator = .{ .buf = req[codec.header_len + ifinfomsg_len ..] };
    try testing.expectEqual(@as(u32, 1400), try (try it.next()).?.asU32()); // IFLA_MTU
    try testing.expectEqual(@as(u32, 500), try (try it.next()).?.asU32()); // IFLA_TXQLEN
    try testing.expectEqualSlices(u8, &.{ 0x02, 0, 0, 0, 0, 1 }, (try it.next()).?.data);
    try testing.expectEqualStrings("eth9", (try it.next()).?.asString());

    // The raw escape hatch only ever sets the bits the caller listed.
    const promisc = try buildLinkSetRequest(testing.allocator, 1, 4, .{
        .flags = IFF.PROMISC,
        .flags_mask = IFF.PROMISC,
        .up = true,
    });
    defer testing.allocator.free(promisc);
    try testing.expectEqual(IFF.PROMISC | IFF.UP, std.mem.readInt(u32, promisc[24..28], native_endian));
    try testing.expectEqual(IFF.PROMISC | IFF.UP, std.mem.readInt(u32, promisc[28..32], native_endian));

    // A request that would change nothing is refused, not sent as a no-op.
    try testing.expectError(error.NothingToChange, buildLinkSetRequest(testing.allocator, 1, 4, .{}));
    try testing.expectError(error.InvalidName, buildLinkSetRequest(
        testing.allocator,
        1,
        4,
        .{ .name = "an-interface-name-too-long" },
    ));
}

test "build: RTM_NEWLINK create == `ip link add name zdum0 type dummy`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildLinkAddRequest(testing.allocator, 1, (Create{}).flags(), .{
        .name = "zdum0",
        .kind = "dummy",
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{
        0x3c, 0x00, 0x00, 0x00, // nlmsg_len = 60
        0x10, 0x00, // RTM_NEWLINK
        0x05, 0x06, // REQUEST|ACK|EXCL|CREATE
        0x01, 0x00, 0x00, 0x00, // nlmsg_seq
        0x00, 0x00, 0x00, 0x00, // nlmsg_pid
        0x00, 0x00, 0x00, 0x00, // ifinfomsg: family AF_UNSPEC, pad, type 0
        0x00, 0x00, 0x00, 0x00, // ifi_index = 0 (the kernel picks one)
        0x00, 0x00, 0x00, 0x00, // ifi_flags = 0 (device comes up DOWN)
        0x00, 0x00, 0x00, 0x00, // ifi_change = 0
        0x0a, 0x00, 0x03, 0x00, 'z', 'd', 'u', 'm', '0', 0x00, 0x00, 0x00, // IFLA_IFNAME
        0x10, 0x00, 0x12, 0x00, // IFLA_LINKINFO, len 16 (covers the inner pad)
        0x0a, 0x00, 0x01, 0x00, 'd', 'u', 'm', 'm', 'y', 0x00, 0x00, 0x00, // IFLA_INFO_KIND
    });

    // `up = true` sets both ifi_flags and ifi_change to exactly IFF_UP.
    const up = try buildLinkAddRequest(testing.allocator, 1, (Create{}).flags(), .{
        .name = "zdum1",
        .kind = "dummy",
        .up = true,
    });
    defer testing.allocator.free(up);
    try testing.expectEqual(IFF.UP, std.mem.readInt(u32, up[24..28], native_endian));
    try testing.expectEqual(IFF.UP, std.mem.readInt(u32, up[28..32], native_endian));
    try testing.expectError(error.InvalidName, buildLinkAddRequest(
        testing.allocator,
        1,
        0,
        .{ .name = "", .kind = "dummy" },
    ));
}

test "build: RTM_DELLINK == `ip link del zdum0`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildLinkDelRequest(testing.allocator, 1, 2);
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{
        0x20, 0x00, 0x00, 0x00, // nlmsg_len = 32
        0x11, 0x00, // RTM_DELLINK (17)
        0x05, 0x00, // REQUEST|ACK
        0x01, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, // ifi_index = 2
        0x00, 0x00, 0x00, 0x00, // ifi_flags = 0
        0x00, 0x00, 0x00, 0x00, // ifi_change = 0
    });
}

test "build: IFLA_MASTER == `ip link set dev veth0 master br0` / `… nomaster`" {
    if (native_endian != .little) return error.SkipZigTest;
    const enslave = try buildLinkSetRequest(testing.allocator, 1, 4, .{ .master = 6 });
    defer testing.allocator.free(enslave);
    try expectRequestBytes(enslave, &.{
        0x28, 0x00, 0x00, 0x00, // nlmsg_len = 40
        0x10, 0x00, // RTM_NEWLINK (16)
        0x05, 0x00, // REQUEST|ACK
        0x01, 0x00, 0x00, 0x00, // nlmsg_seq
        0x00, 0x00, 0x00, 0x00, // nlmsg_pid
        0x00, 0x00, 0x00, 0x00, // ifinfomsg: AF_UNSPEC (not AF_BRIDGE here)
        0x04, 0x00, 0x00, 0x00, // ifi_index = 4
        0x00, 0x00, 0x00, 0x00, // ifi_flags = 0
        0x00, 0x00, 0x00, 0x00, // ifi_change = 0 — no IFF_* bit is touched
        0x08, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x00, 0x00, // IFLA_MASTER = 6
    });

    // `nomaster` is the same message with IFLA_MASTER = 0 — and it must not
    // trip the "nothing to change" guard.
    const release = try buildLinkSetRequest(testing.allocator, 1, 4, .{ .master = 0 });
    defer testing.allocator.free(release);
    try testing.expectEqual(@as(usize, 40), release.len);
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, release[36..40], native_endian));
}

test "build: RTM_NEWNEIGH == `ip neigh add … lladdr … dev lo nud permanent`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildNeighborRequest(testing.allocator, 1, RTM_NEWNEIGH, (Create{}).flags(), .{
        .ifindex = 1,
        .dst = &.{ 10, 11, 12, 55 },
        .lladdr = &.{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 },
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{
        0x30, 0x00, 0x00, 0x00, // nlmsg_len = 48
        0x1c, 0x00, // RTM_NEWNEIGH (28)
        0x05, 0x06, // REQUEST|ACK|EXCL|CREATE
        0x01, 0x00, 0x00, 0x00, // nlmsg_seq
        0x00, 0x00, 0x00, 0x00, // nlmsg_pid
        0x02, 0x00, 0x00, 0x00, // ndmsg: AF_INET + pads
        0x01, 0x00, 0x00, 0x00, // ndm_ifindex = 1
        0x80, 0x00, // ndm_state = NUD_PERMANENT
        0x00, // ndm_flags
        0x00, // ndm_type = RTN_UNSPEC
        0x08, 0x00, 0x01, 0x00, 10, 11, 12, 55, // NDA_DST
        0x0a, 0x00, 0x02, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x00, 0x00, // NDA_LLADDR
    });

    // Delete: same shape without the link-layer address.
    const del = try buildNeighborRequest(
        testing.allocator,
        2,
        RTM_DELNEIGH,
        codec.NLM_F_REQUEST | codec.NLM_F_ACK,
        .{ .ifindex = 1, .dst = &.{ 10, 11, 12, 55 } },
    );
    defer testing.allocator.free(del);
    try testing.expectEqual(@as(usize, 36), del.len);
    try testing.expectEqual(RTM_DELNEIGH, std.mem.readInt(u16, del[4..6], native_endian));
    try testing.expectError(error.InvalidAddressLength, buildNeighborRequest(
        testing.allocator,
        1,
        RTM_NEWNEIGH,
        0,
        .{ .ifindex = 1, .dst = &.{ 1, 2, 3, 4, 5 } },
    ));
}

test "build: Create option flags map onto NLM_F_* modifiers" {
    try testing.expectEqual(
        @as(u16, codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_CREATE | codec.NLM_F_EXCL),
        (Create{}).flags(),
    );
    try testing.expectEqual(
        @as(u16, codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_CREATE | codec.NLM_F_REPLACE),
        (Create{ .replace = true }).flags(),
    );
    // EXCL and REPLACE are mutually exclusive — replace wins.
    try testing.expectEqual(
        @as(u16, 0),
        (Create{ .replace = true, .exclusive = true }).flags() & codec.NLM_F_EXCL,
    );
    try testing.expectEqual(
        @as(u16, codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_CREATE | codec.NLM_F_APPEND),
        (Create{ .exclusive = false, .append = true }).flags(),
    );
}

test "writeErrorFromCode maps the write-path errnos" {
    try testing.expectEqual(error.AccessDenied, writeErrorFromCode(-@as(i32, @backingInt(linux.E.PERM))));
    try testing.expectEqual(error.Exists, writeErrorFromCode(-@as(i32, @backingInt(linux.E.EXIST))));
    try testing.expectEqual(error.NotFound, writeErrorFromCode(-@as(i32, @backingInt(linux.E.NOENT))));
    try testing.expectEqual(error.NoSuchDevice, writeErrorFromCode(-@as(i32, @backingInt(linux.E.NODEV))));
    try testing.expectEqual(
        error.AddressNotAvailable,
        writeErrorFromCode(-@as(i32, @backingInt(linux.E.ADDRNOTAVAIL))),
    );
    try testing.expectEqual(
        error.NetworkUnreachable,
        writeErrorFromCode(-@as(i32, @backingInt(linux.E.NETUNREACH))),
    );
    try testing.expectEqual(
        error.NetworkDown,
        writeErrorFromCode(-@as(i32, @backingInt(linux.E.NETDOWN))),
    );
    try testing.expectEqual(error.Busy, writeErrorFromCode(-@as(i32, @backingInt(linux.E.BUSY))));
    try testing.expectEqual(error.InvalidRequest, writeErrorFromCode(-@as(i32, @backingInt(linux.E.INVAL))));
    try testing.expectEqual(error.NotSupported, writeErrorFromCode(-@as(i32, @backingInt(linux.E.OPNOTSUPP))));
    try testing.expectEqual(error.SystemResources, writeErrorFromCode(-@as(i32, @backingInt(linux.E.NOMEM))));
    try testing.expectEqual(error.Unexpected, writeErrorFromCode(-9999));
    // Degenerate values must never be misread as a specific failure.
    try testing.expectEqual(error.Unexpected, writeErrorFromCode(0));
    try testing.expectEqual(error.Unexpected, writeErrorFromCode(7));
    try testing.expectEqual(error.Unexpected, writeErrorFromCode(std.math.minInt(i32)));
}

/// Address bytes plus the six knobs `builderHarness` draws after them, in the
/// exact order it draws them. The layout is the draw sequence: a
/// `testkit.fuzz` slice seed (u32 length + bytes), then one little-endian u64
/// per knob.
///
/// ⚠ A knob word only survives if it lies inside the range its draw asks for —
/// `valueRangeAtMost` returns the range MINIMUM otherwise. `prefix` is drawn
/// as `u8`, so a word above 255 there reads back as 0.
const BuilderSeed = struct {
    addr: []const u8,
    prefix: u64,
    ifindex: u64,
    table: u64,
    mtu: u64,
    flags: u64,
    flags_mask: u64,
};

const builder_seeds = [_]BuilderSeed{
    // An IPv4 host address on ifindex 2, main table, a 1500-byte MTU.
    .{ .addr = &.{ 192, 168, 1, 10 }, .prefix = 24, .ifindex = 2, .table = 254, .mtu = 1500, .flags = IFF.UP, .flags_mask = IFF.UP },
    // IPv6, /64, jumbo MTU.
    .{ .addr = &[_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ [_]u8{1}, .prefix = 64, .ifindex = 3, .table = 254, .mtu = 9000, .flags = 0, .flags_mask = 0 },
    // A 6-byte MAC: too short for an address, the right length for `mac`.
    .{ .addr = &.{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 }, .prefix = 0, .ifindex = 1, .table = 0, .mtu = 68, .flags = 0, .flags_mask = 0xffffffff },
    // 0.0.0.0 with a prefix past any family's. (The *empty* address needs no
    // seed: the test runner replays one round of `in = ""` after the corpus,
    // and that is exactly it — a seed for it would only spend the one check
    // that catches a seed too long for the buffer, which reads back empty too.)
    .{ .addr = &.{ 0, 0, 0, 0 }, .prefix = 255, .ifindex = 0, .table = 0, .mtu = 0, .flags = 0, .flags_mask = 0 },
    // 16 octets with a /32 prefix — an IPv6-length address claiming an IPv4
    // prefix, the mismatch a builder has to refuse rather than truncate.
    .{ .addr = &@as([16]u8, @splat(0xff)), .prefix = 32, .ifindex = 0xffffffff, .table = 0xffffffff, .mtu = 0xffffffff, .flags = 0xffffffff, .flags_mask = 0 },
};

/// Serialise `builder_seeds` into the byte strings `Smith` reads.
const BuilderCorpus = struct {
    store: [builder_seeds.len * (4 + 16 + 6 * 8)]u8 = undefined,
    entries: [builder_seeds.len][]const u8 = undefined,

    fn build(self: *BuilderCorpus) []const []const u8 {
        var used: usize = 0;
        for (&self.entries, builder_seeds) |*out, sd| {
            const head = testkit.fuzz.seedInto(self.store[used..], sd.addr);
            var at = used + head.len;
            for ([_]u64{ sd.prefix, sd.ifindex, sd.table, sd.mtu, sd.flags, sd.flags_mask }) |w| {
                std.mem.writeInt(u64, self.store[at..][0..8], w, .little);
                at += 8;
            }
            out.* = self.store[used..at];
            used = at;
        }
        return &self.entries;
    }
};

const fz = @import("fuzz_test.zig");
const BuildMark = fz.Marker(enum { address, route, neighbor, link_set, refused });
const ParseMark = fz.Marker(enum { rejected, link, address, route, neighbor });

test "fuzz: request builders never crash on arbitrary spec bytes" {
    var corpus: BuilderCorpus = .{};
    try testing.fuzz({}, builderHarnessSmith, .{ .corpus = corpus.build() });
}

fn builderHarnessSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(builderHarness, smith, script[0..n]);
}

fn builderHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var run: BuilderRun = .{};
    try driveBuilders(S, src, &run, gpa);
    if (run.built[0]) BuildMark.mark(.address);
    if (run.built[1]) BuildMark.mark(.route);
    if (run.built[2]) BuildMark.mark(.neighbor);
    if (run.built[3]) BuildMark.mark(.link_set);
    if (run.accepted < 4) BuildMark.mark(.refused);
}

test "fuzz driver: NETLINK_FUZZ (rtnetlink builders)" {
    try fz.fuzz_driver.run(builderHarness, .{ .prefix = "NETLINK_FUZZ", .name = "netlink-builders" });
}

test "fuzz harness: rtnetlink builders, 300 seeds, reaches every outcome" {
    try BuildMark.reach(builderHarness, "netlink-builders", 300);
}

/// What one pass of `driveBuilders` drew and what came of it. The harness
/// discards it; the corpus guard below reads it.
const BuilderRun = struct {
    addr: [16]u8 = undefined,
    addr_len: usize = 0,
    prefix: u8 = 0,
    ifindex: u32 = 0,
    /// The four knobs drawn inside the builder calls rather than ahead of
    /// them. They reach no validation — they are attribute payload — but they
    /// are knobs behind the byte draw all the same, and the guard pins them so
    /// a draw inserted ahead of them cannot silently shift the whole tail.
    table: u32 = 0,
    mtu: u32 = 0,
    flags: u32 = 0,
    flags_mask: u32 = 0,
    /// Which of the four builders returned a request rather than an error.
    /// ⛔ Pinning only the TOTAL hides a builder that never builds at all:
    /// `bridge.zig`'s sibling harness scored 13 of 25 while two of its five
    /// builders had never once returned a request.
    built: [4]bool = @splat(false),
    /// How many of the four builders returned a request rather than an error.
    accepted: usize = 0,
};

/// ⭐ The harness body, factored out so the corpus guard below drives the SAME
/// draw sequence rather than a paraphrase of it. A guard that measures a
/// different sequence from the one the fuzzer runs is not a guard.
fn driveBuilders(comptime S: type, smith: *S, run: *BuilderRun, gpa: std.mem.Allocator) !void {
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(addr.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `alen` was 0 for every seed: every builder below was called with an
    // EMPTY address, an empty gateway and an empty link-layer address, with the
    // drawn octets sitting unread in `addr`. Measured 2026-09-07 over the
    // corpus above, toggling only this draw: **1 of 5 seeds non-empty and 1 of
    // 20 builds accepted before, 5 of 5 non-empty and 15 of 20 accepted
    // after.** (The 1 is not luck the fix removed: `valueRangeAtMost(u8, 0, 16)`
    // returns the drawn word when it happens to land in 0..16, and for one seed
    // the eight octets after the address did.)
    run.addr_len = smith.slice(&run.addr);
    const a = run.addr[0..run.addr_len];
    run.prefix = smith.valueRangeAtMost(u8, 0, 255);
    run.ifindex = smith.valueRangeAtMost(u32, 0, std.math.maxInt(u32));
    const prefix = run.prefix;
    const ifindex = run.ifindex;

    if (buildAddressRequest(gpa, 1, RTM_NEWADDR, 0, .{
        .ifindex = ifindex,
        .local = a,
        .prefixlen = prefix,
    })) |req| {
        run.accepted += 1;
        run.built[0] = true;
        gpa.free(req);
    } else |_| {}
    run.table = smith.valueRangeAtMost(u32, 0, std.math.maxInt(u32));
    if (buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{
        .dst = a,
        .dst_prefixlen = prefix,
        .oif = ifindex,
        .table = run.table,
    })) |req| {
        run.accepted += 1;
        run.built[1] = true;
        gpa.free(req);
    } else |_| {}
    // The same bytes as an MPLS label stack, an SRH segment list, a raw
    // attribute list and an `seg6local` next hop.
    {
        const labels = [_]u32{ ifindex, run.table };
        const segs: []const [16]u8 = if (a.len == 16) &.{a[0..16].*} else &.{};
        const specs = [_]Encap{
            .{ .mpls = .{ .labels = &labels, .ttl = @truncate(ifindex) } },
            .{ .seg6 = .{ .mode = .inline_, .segments = segs, .tag = @truncate(ifindex) } },
            .{ .seg6local = .{ .action = .end_b6, .srh = segs, .nh6 = if (a.len == 16) a[0..16].* else null, .nh4 = if (a.len == 4) a[0..4].* else null } },
            .{ .raw = .{ .encap_type = @truncate(ifindex), .attrs = a } },
        };
        for (specs) |e| {
            if (buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = a, .dst_prefixlen = prefix, .oif = ifindex, .encap = e })) |req| gpa.free(req) else |_| {}
            if (buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = a, .dst_prefixlen = prefix, .hops = &.{.{ .oif = 1, .encap = e }} })) |req| gpa.free(req) else |_| {}
        }
    }
    // The same bytes as a VF address and VLAN.
    if (buildLinkSetRequest(gpa, 1, ifindex, .{ .vf = .{
        .vf = ifindex,
        .mac = a,
        .vlan = .{ .id = @truncate(run.table), .qos = @truncate(prefix), .ethertype = if (prefix & 1 == 0) 0x8100 else 0x88a8 },
    } })) |req| gpa.free(req) else |_| {}
    // The same bytes as a source prefix and as a via address of either family.
    for ([_]u8{ AF.INET, AF.INET6 }) |vfam| {
        if (buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{
            .dst = a,
            .dst_prefixlen = prefix,
            .src = a,
            .src_prefixlen = prefix,
            .hops = &.{.{ .oif = 1, .via = .{ .family = vfam, .addr = a } }},
        })) |req| gpa.free(req) else |_| {}
        if (buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{
            .dst = a,
            .dst_prefixlen = prefix,
            .src = a,
            .src_prefixlen = prefix,
            .via = .{ .family = vfam, .addr = a },
        })) |req| gpa.free(req) else |_| {}
    }
    if (buildNeighborRequest(gpa, 1, RTM_NEWNEIGH, 0, .{
        .ifindex = ifindex,
        .dst = a,
        .lladdr = a,
    })) |req| {
        run.accepted += 1;
        run.built[2] = true;
        gpa.free(req);
    } else |_| {}
    run.mtu = smith.valueRangeAtMost(u32, 0, std.math.maxInt(u32));
    if (buildLinkSetRequest(gpa, 1, ifindex, .{
        .mtu = run.mtu,
        .mac = a,
        .flags = blk: {
            run.flags = smith.valueRangeAtMost(u32, 0, std.math.maxInt(u32));
            break :blk run.flags;
        },
        .flags_mask = blk: {
            run.flags_mask = smith.valueRangeAtMost(u32, 0, std.math.maxInt(u32));
            break :blk run.flags_mask;
        },
    })) |req| {
        run.accepted += 1;
        run.built[3] = true;
        gpa.free(req);
    } else |_| {}
}

test "corpus: every builder seed reaches the builders, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus and the SAME draw sequence the harness gets. `nonempty` is
    // the reach claim — and the only thing that notices a seed grown past the
    // 16-octet buffer, which `Smith.slice` reads back as the EMPTY one,
    // silently. `accepted` is pinned, not asserted `> 0`: a corpus every
    // builder refuses would exercise nothing but the refusal path, and a later
    // edit that changes what builds has to come and change this number.
    //
    // `knobs` is the third: it checks the words after the address arrived as
    // written, and would notice a draw being inserted or reordered ahead of
    // them — after which every knob in this file would silently be its range
    // minimum again while the address kept arriving intact.
    var corpus: BuilderCorpus = .{};
    const entries = corpus.build();

    var nonempty: usize = 0;
    var accepted: usize = 0;
    var knobs: usize = 0;
    var built: [4]usize = @splat(0);
    for (entries, builder_seeds) |sd, spec| {
        var smith: std.testing.Smith = .{ .in = sd };
        var run: BuilderRun = .{};
        try driveBuilders(std.testing.Smith, &smith, &run, testing.allocator);
        if (run.addr_len != 0) nonempty += 1;
        try testing.expectEqualSlices(u8, spec.addr, run.addr[0..run.addr_len]);
        if (run.prefix == spec.prefix and run.ifindex == spec.ifindex and
            run.table == spec.table and run.mtu == spec.mtu and
            run.flags == spec.flags and run.flags_mask == spec.flags_mask) knobs += 1;
        for (&built, run.built) |*acc, b| acc.* += @intFromBool(b);
        accepted += run.accepted;
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(entries.len, knobs);
    // Per builder: address, route, neighbour, link-set. Pinned separately
    // because a total cannot show a builder that never builds.
    try testing.expectEqual([4]usize{ 3, 3, 4, 5 }, built);
    try testing.expectEqual(@as(usize, 15), accepted);
}

test "wire constants agree with std.os.linux" {
    try testing.expectEqual(@as(u16, @backingInt(linux.NetlinkMessageType.DONE)), codec.NLMSG_DONE);
    try testing.expectEqual(@as(u16, @backingInt(linux.NetlinkMessageType.ERROR)), codec.NLMSG_ERROR);
    try testing.expectEqual(@as(u16, linux.NLM_F_REQUEST), codec.NLM_F_REQUEST);
    try testing.expectEqual(@as(u16, linux.NLM_F_DUMP), codec.NLM_F_DUMP);
    try testing.expectEqual(@as(u16, linux.NLM_F_DUMP_INTR), codec.NLM_F_DUMP_INTR);
    try testing.expectEqual(@sizeOf(linux.nlmsghdr), codec.header_len);
    try testing.expectEqual(@sizeOf(linux.ifinfomsg), ifinfomsg_len);
    try testing.expectEqual(@as(u16, 18), RTM_GETLINK);
    try testing.expectEqual(@as(u16, 22), RTM_GETADDR);
    try testing.expectEqual(@as(u16, 26), RTM_GETROUTE);
    try testing.expectEqual(@as(u16, 30), RTM_GETNEIGH);
    // Write path (linux/rtnetlink.h).
    try testing.expectEqual(@as(u16, 16), RTM_NEWLINK);
    try testing.expectEqual(@as(u16, 17), RTM_DELLINK);
    try testing.expectEqual(@as(u16, 20), RTM_NEWADDR);
    try testing.expectEqual(@as(u16, 21), RTM_DELADDR);
    try testing.expectEqual(@as(u16, 24), RTM_NEWROUTE);
    try testing.expectEqual(@as(u16, 25), RTM_DELROUTE);
    try testing.expectEqual(@as(u16, 28), RTM_NEWNEIGH);
    try testing.expectEqual(@as(u16, 29), RTM_DELNEIGH);
    try testing.expectEqual(@as(u16, 0x100), codec.NLM_F_REPLACE);
    try testing.expectEqual(@as(u16, 0x200), codec.NLM_F_EXCL);
    try testing.expectEqual(@as(u16, 0x400), codec.NLM_F_CREATE);
    try testing.expectEqual(@as(u16, 0x800), codec.NLM_F_APPEND);
    try testing.expectEqual(@as(u16, 18), ifla_linkinfo);
}

/// RTM_NEW* payloads (fixed family header + rtattrs, the nlmsghdr already
/// stripped) for `fuzzParsers`, in the format `Smith.slice` reads.
///
/// ⭐ Built at run time by `codec`'s own encoders, exactly as the value tests
/// above build theirs, rather than quoted as hex: every length and every
/// scalar in an rtattr is **host** byte order, so a hex corpus would be a
/// little-endian one and the pinned counts below would be false on a
/// big-endian target instead of failing there.
const ParserCorpus = struct {
    scratch: [4096]u8 = undefined,
    store: [4096]u8 = undefined,
    used: usize = 0,
    entries: [11][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *ParserCorpus, frame: []const u8) void {
        const s = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = s;
        self.used += s.len;
        self.n += 1;
    }

    fn build(self: *ParserCorpus) ![]const []const u8 {
        var fba = std.heap.FixedBufferAllocator.init(&self.scratch);
        const gpa = fba.allocator();

        // A loopback link: ifinfomsg + IFLA_IFNAME/MTU/ADDRESS.
        {
            var f: [ifinfomsg_len]u8 = @splat(0);
            std.mem.writeInt(u16, f[2..4], 772, native_endian); // ARPHRD_LOOPBACK
            std.mem.writeInt(i32, f[4..8], 1, native_endian);
            std.mem.writeInt(u32, f[8..12], IFF.UP | IFF.LOOPBACK | IFF.RUNNING, native_endian);
            var list: std.ArrayList(u8) = .empty;
            try codec.appendPadded(gpa, &list, &f);
            try codec.appendAttrString(gpa, &list, ifla_ifname, "lo");
            try codec.appendAttrU32(gpa, &list, ifla_mtu, 65536);
            try codec.appendAttr(gpa, &list, ifla_address, &@as([6]u8, @splat(0)));
            try codec.appendAttrU32(gpa, &list, 999, 1); // unknown attr — ignored
            self.push(list.items);
        }
        // An IPv4 address with IFA_LOCAL, IFA_ADDRESS (peer) and IFA_LABEL.
        {
            var f: [ifaddrmsg_len]u8 = @splat(0);
            f[0] = AF.INET;
            f[1] = 8;
            f[3] = RT_SCOPE.HOST;
            std.mem.writeInt(u32, f[4..8], 1, native_endian);
            var list: std.ArrayList(u8) = .empty;
            try codec.appendPadded(gpa, &list, &f);
            try codec.appendAttr(gpa, &list, ifa_address, &.{ 10, 0, 0, 2 });
            try codec.appendAttr(gpa, &list, ifa_local, &.{ 127, 0, 0, 1 });
            try codec.appendAttrString(gpa, &list, ifa_label, "lo");
            self.push(list.items);
        }
        // An IPv6 address with IFA_ADDRESS only, and the same fixed header with
        // no address attribute at all — the entry a caller must skip.
        {
            var f: [ifaddrmsg_len]u8 = @splat(0);
            f[0] = AF.INET6;
            f[1] = 128;
            var list: std.ArrayList(u8) = .empty;
            try codec.appendPadded(gpa, &list, &f);
            try codec.appendAttr(gpa, &list, ifa_address, &(@as([15]u8, @splat(0)) ++ [_]u8{1}));
            self.push(list.items);
            self.push(&f);
        }
        // A default route with a gateway, and the RTA_TABLE override.
        {
            var f: [rtmsg_len]u8 = @splat(0);
            f[0] = AF.INET;
            f[4] = @intCast(RT_TABLE.COMPAT);
            f[5] = 3; // RTPROT_BOOT
            f[7] = RTN.UNICAST;
            var list: std.ArrayList(u8) = .empty;
            try codec.appendPadded(gpa, &list, &f);
            try codec.appendAttr(gpa, &list, RTA.GATEWAY, &.{ 192, 168, 1, 1 });
            try codec.appendAttrU32(gpa, &list, RTA.OIF, 2);
            try codec.appendAttrU32(gpa, &list, RTA.PRIORITY, 100);
            try codec.appendAttrU32(gpa, &list, RTA.TABLE, RT_TABLE.MAIN);
            self.push(list.items);
        }
        // A source-specific IPv6 route (RTA_SRC, rtm_src_len) and an IPv4 route
        // through an IPv6 next hop (RTA_VIA), one plain and one inside a hop.
        {
            var f: [rtmsg_len]u8 = @splat(0);
            f[0] = AF.INET;
            f[1] = 24;
            f[2] = 48;
            f[4] = @intCast(RT_TABLE.MAIN);
            f[7] = RTN.UNICAST;
            var list: std.ArrayList(u8) = .empty;
            try codec.appendPadded(gpa, &list, &f);
            try codec.appendAttr(gpa, &list, RTA.SRC, &@as([16]u8, @splat(0x20)));
            var via: [18]u8 = @splat(1);
            std.mem.writeInt(u16, via[0..2], AF.INET6, native_endian);
            try codec.appendAttr(gpa, &list, RTA.VIA, &via);
            const nest = try codec.nestBegin(gpa, &list, RTA.MULTIPATH);
            var hop: [8]u8 = @splat(0);
            std.mem.writeInt(u16, hop[0..2], 8 + 4 + 20, native_endian);
            try list.appendSlice(gpa, &hop);
            try codec.appendAttr(gpa, &list, RTA.VIA, &via);
            try codec.nestEnd(&list, nest);
            self.push(list.items);
        }
        // An IPv6 route with an SRv6 encapsulation: type, then the nested SRH
        // (mode + `ipv6_sr_hdr` + two segments), and a hop with an MPLS stack.
        {
            var f: [rtmsg_len]u8 = @splat(0);
            f[0] = AF.INET6;
            f[1] = 64;
            f[4] = @intCast(RT_TABLE.MAIN);
            f[7] = RTN.UNICAST;
            var list: std.ArrayList(u8) = .empty;
            try codec.appendPadded(gpa, &list, &f);
            try encap.appendEncap(gpa, &list, .{ .seg6 = .{ .segments = &.{ @as([16]u8, @splat(1)), @as([16]u8, @splat(2)) } } });
            const nest = try codec.nestBegin(gpa, &list, RTA.MULTIPATH);
            var hop: [8]u8 = @splat(0);
            std.mem.writeInt(u16, hop[0..2], 8 + 12 + 8, native_endian);
            try list.appendSlice(gpa, &hop);
            try encap.appendEncap(gpa, &list, .{ .mpls = .{ .labels = &.{100} } });
            try codec.nestEnd(&list, nest);
            self.push(list.items);
        }
        // A reachable neighbour with both a destination and a link-layer addr.
        {
            var f: [ndmsg_len]u8 = @splat(0);
            f[0] = AF.INET;
            std.mem.writeInt(i32, f[4..8], 2, native_endian);
            std.mem.writeInt(u16, f[8..10], NUD.REACHABLE, native_endian);
            var list: std.ArrayList(u8) = .empty;
            try codec.appendPadded(gpa, &list, &f);
            try codec.appendAttr(gpa, &list, NDA.DST, &.{ 192, 168, 1, 254 });
            try codec.appendAttr(gpa, &list, NDA.LLADDR, &.{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 });
            self.push(list.items);
        }
        // ── the refusals ───────────────────────────────────────────────────
        // Eight octets: shorter than every fixed header here but ndmsg's.
        self.push(&@as([8]u8, @splat(0)));
        // An attribute whose declared length overruns the payload.
        {
            var bad: [ifinfomsg_len + 4]u8 = @splat(0);
            std.mem.writeInt(u16, bad[ifinfomsg_len..][0..2], 200, native_endian);
            std.mem.writeInt(u16, bad[ifinfomsg_len + 2 ..][0..2], ifla_mtu, native_endian);
            self.push(&bad);
        }
        // IFLA_MTU with the wrong scalar width.
        {
            var short: [ifinfomsg_len + 8]u8 = @splat(0);
            std.mem.writeInt(u16, short[ifinfomsg_len..][0..2], 6, native_endian);
            std.mem.writeInt(u16, short[ifinfomsg_len + 2 ..][0..2], ifla_mtu, native_endian);
            self.push(&short);
        }
        return self.entries[0..self.n];
    }
};

test "fuzz: typed parsers never crash on arbitrary payloads" {
    var corpus: ParserCorpus = .{};
    try testing.fuzz({}, fuzzParsersSmith, .{ .corpus = try corpus.build() });
}

test "fuzz driver: NETLINK_FUZZ (rtnetlink parsers)" {
    try fz.fuzz_driver.run(fuzzParsers, .{ .prefix = "NETLINK_FUZZ", .name = "netlink-parsers" });
}

test "fuzz harness: rtnetlink parsers, 300 seeds, reaches every outcome" {
    try ParseMark.reach(fuzzParsers, "netlink-parsers", 300);
}

fn fuzzParsersSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzParsers, smith, script[0..n]);
}

fn fuzzParsers(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [256]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(raw.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and all four parsers were handed an empty
    // payload with the message sitting unread in `raw`. Measured 2026-09-07
    // over the corpus above: **0 of 9 seeds non-empty and 0 of 36 (seed,
    // parser) pairs parsed before, 9 of 9 non-empty and 10 of 36 after.**
    var cstore: ParserCorpus = .{};
    const entries: []const []const u8 = if (S == fz.fuzz_driver.Rng) (cstore.build() catch &.{}) else &.{};
    const len: usize = fz.drawInput(S, smith, &raw, entries);
    const payload = raw[0..len];
    var any = false;
    if (parseLink(payload)) |v| {
        if (v != null) {
            any = true;
            ParseMark.mark(.link);
        }
    } else |_| {}
    if (parseAddress(payload)) |v| {
        if (v != null) {
            any = true;
            ParseMark.mark(.address);
        }
    } else |_| {}
    if (parseRoute(payload)) |v| {
        if (v != null) {
            any = true;
            ParseMark.mark(.route);
        }
    } else |_| {}
    if (parseNeighbor(payload)) |v| {
        if (v != null) {
            any = true;
            ParseMark.mark(.neighbor);
        }
    } else |_| {}
    {
        // The VF list walker over the same bytes (it must stop, never crash).
        var vit = vf.VfIterator.init(payload);
        while (vit.next() catch null) |_| {}
    }
    if (!any) ParseMark.mark(.rejected);
}

test "corpus: every parser seed reaches the parsers, and the accepted count is pinned" {
    // ⭐ The measurement, executable rather than in a comment, over the SAME
    // corpus the harness gets. `nonempty` is the reach claim and the only check
    // that catches a seed grown past the 256-octet buffer (`Smith.slice` reads
    // that back as the empty one). `parsed` counts the payloads a parser turned
    // into a record — pinned, not `> 0`: acceptance is not reach, and a corpus
    // of nothing but refusals would exercise nothing but the refusal path.
    //
    // Four parsers over one payload, so the number is per (seed, parser) pair
    // out of 11 x 4 = 44 — an rtnetlink payload is legal input to more than one
    // of them, and pinning the total notices any of the four changing.
    var corpus: ParserCorpus = .{};
    const entries = try corpus.build();

    var nonempty: usize = 0;
    var parsed: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [256]u8 = undefined;
        const len: usize = smith.slice(&raw);
        if (len != 0) nonempty += 1;
        const payload = raw[0..len];
        if (parseLink(payload)) |v| {
            if (v != null) parsed += 1;
        } else |_| {}
        if (parseAddress(payload)) |v| {
            if (v != null) parsed += 1;
        } else |_| {}
        if (parseRoute(payload)) |v| {
            if (v != null) parsed += 1;
        } else |_| {}
        if (parseNeighbor(payload)) |v| {
            if (v != null) parsed += 1;
        } else |_| {}
    }
    // The encap seed really decodes through the parsers it is meant for.
    var seg6_seeds: usize = 0;
    var mpls_hops: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [256]u8 = undefined;
        const len: usize = smith.slice(&raw);
        const rt = (parseRoute(raw[0..len]) catch null) orelse continue;
        if (rt.encap == .seg6 and rt.encap.seg6.count == 2) seg6_seeds += 1;
        if (rt.hop_count == 1 and rt.hops[0].encap == .mpls) mpls_hops += 1;
    }
    try testing.expectEqual(@as(usize, 1), seg6_seeds);
    try testing.expectEqual(@as(usize, 1), mpls_hops);
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(@as(usize, 15), parsed);
}

// ── reply-engine regression tests (scripted transport, no kernel) ──────────
//
// The defect these pin: `awaitAckStrict`, `dump` and `dumpCollect` all ran a
// `while (true)` receive loop with **no message budget and no timeout**, so a
// peer that answers but never sends the terminating message (`NLMSG_ERROR` on
// the write path, `NLMSG_DONE` on the dump path) spun the caller forever. This
// is the same defect that was bounded in the `conntrack`/`devlink`/`ethtool`/
// `nl80211` clients, but here it is the rtnetlink engine behind links,
// addresses, routes, neighbours and the bridge ops.
//
// `filler` below is what makes these tests bite: the transport returns the
// same non-terminating datagram *forever*, so the unbounded loop is a genuine
// hang (proven by running the suite under `timeout`), not a finite script that
// would end in `RecvFailed` and let an unbounded loop pass.

/// One 16-byte netlink message with no payload.
fn cannedMessage(msg_type: u16, flags: u16, seq: u32, pid: u32) [codec.header_len]u8 {
    var m: [codec.header_len]u8 = @splat(0);
    std.mem.writeInt(u32, m[0..4], codec.header_len, native_endian);
    std.mem.writeInt(u16, m[4..6], msg_type, native_endian);
    std.mem.writeInt(u16, m[6..8], flags, native_endian);
    std.mem.writeInt(u32, m[8..12], seq, native_endian);
    std.mem.writeInt(u32, m[12..16], pid, native_endian);
    return m;
}

test "addrlabel: the dump request is byte-equal to ip addrlabel list" {
    if (native_endian != .little) return error.SkipZigTest; // golden bytes are LE
    var req: [codec.header_len + ifinfomsg_len]u8 = @splat(0xaa);
    try testing.expectEqualSlices(u8, "\x1c\x00\x00\x00\x4a\x00\x01\x03\x01\x00\x00\x00\x00\x00\x00\x00" ++
        "\x0a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", dumpRequest(&req, 1, RTM_GETADDRLABEL, ifaddrlblmsg_len, AF.INET6));
}

test "addrLabels: the kernel answers the dump with its table" {
    var nl = Socket.open(testing.allocator) catch |err| switch (err) {
        error.AccessDenied, error.ProtocolNotSupported => return error.SkipZigTest,
        else => return err,
    };
    defer nl.close();
    try nl.setRecvTimeout(1000);
    const labels = try nl.addrLabels();
    defer testing.allocator.free(labels);
    // A namespace without the default rows would have none; the request is
    // what is under test, so an empty table passes.
    for (labels) |l| try testing.expectEqual(@as(u8, AF.INET6), l.family);
}

/// A transport that satisfies the shapes `awaitAckOver`, `dumpOver` and
/// `dumpCollectOver` are written against, without a socket. Scripted
/// datagrams are delivered in order; once they run out, `filler` is returned
/// forever (and `null` means "the engine asked for more than the scenario
/// scripted", surfaced as an error rather than as a hang).
const ScriptedTransport = struct {
    script: []const []const u8 = &.{},
    filler: ?[]const u8 = null,
    pos: usize = 0,
    /// How many datagrams the engine consumed, and how many requests it sent.
    recvs: usize = 0,
    requests: usize = 0,
    /// The identity the canned datagrams carry, so they match instead of
    /// being skipped as stale.
    pid: u32,
    seq: u32,
    /// When set, every receive fails with this instead of delivering.
    fail: ?StrictRecvError = null,

    fn nextSeq(self: *ScriptedTransport) u32 {
        return self.seq;
    }
    fn portId(self: *const ScriptedTransport) u32 {
        return self.pid;
    }
    fn captureExtAck(_: *ScriptedTransport, _: codec.Message) void {}
    fn send(self: *ScriptedTransport, _: []const u8) SendError!void {
        self.requests += 1;
    }
    fn sendDumpRequest(self: *ScriptedTransport, _: u16, _: usize, _: u8) DumpError!u32 {
        self.requests += 1;
        return self.seq;
    }
    fn recvDatagram(self: *ScriptedTransport) RecvError![]const u8 {
        self.recvs += 1;
        if (self.pos < self.script.len) {
            defer self.pos += 1;
            return self.script[self.pos];
        }
        return self.filler orelse error.RecvFailed;
    }
    fn recvDatagramStrict(self: *ScriptedTransport) StrictRecvError![]const u8 {
        if (self.fail) |e| return e;
        return self.recvDatagram();
    }
};

test "the dump/ACK/ext-ack budgets are the delivered magnitudes, not just any value" {
    // Pinned literally (not via the constants themselves), per the audit's
    // F2 finding: the two tests below assert `t.recvs == max_dump_messages`
    // etc., which follows the constant wherever it goes and would stay
    // green through a shrink that silently breaks a large legitimate dump,
    // or a grow that quietly re-opens the spin-forever DoS `a77c388` closed.
    try testing.expectEqual(@as(u32, 65536), max_dump_messages);
    try testing.expectEqual(@as(u32, 65536), max_await_messages);
    try testing.expectEqual(@as(usize, 256), ext_ack_msg_max);
}

test "awaitAckStrict gives up instead of spinning when the ACK never arrives" {
    // A NOOP addressed to us on our own sequence: matched, then ignored by the
    // `else` arm, forever. Without a budget this loop never returns.
    const noop = cannedMessage(codec.NLMSG_NOOP, 0, 42, 7);
    var t: ScriptedTransport = .{ .filler = &noop, .pid = 7, .seq = 42 };
    try testing.expectError(error.TooManyMessages, awaitAckOver(&t, 42));
    try testing.expectEqual(@as(usize, max_await_messages), t.recvs);
}

test "the dump engine gives up instead of spinning when NLMSG_DONE never arrives" {
    const noop = cannedMessage(codec.NLMSG_NOOP, codec.NLM_F_MULTI, 42, 7);
    var t: ScriptedTransport = .{ .filler = &noop, .pid = 7, .seq = 42 };
    try testing.expectError(error.TooManyMessages, dumpOver(
        Link,
        parseLink,
        matchLink,
        testing.allocator,
        &t,
        RTM_GETLINK,
        RTM_NEWLINK,
        ifinfomsg_len,
        .{},
    ));
    try testing.expectEqual(@as(usize, max_dump_messages), t.recvs);
    // One request, not a retry storm: the budget ends the attempt outright.
    try testing.expectEqual(@as(usize, 1), t.requests);
}

test "the pre-built-request dump engine gives up on an endless reply stream too" {
    const noop = cannedMessage(codec.NLMSG_NOOP, codec.NLM_F_MULTI, 42, 7);
    var t: ScriptedTransport = .{ .filler = &noop, .pid = 7, .seq = 42 };
    var request = cannedMessage(RTM_GETNEIGH, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, 42, 0);
    try testing.expectError(error.TooManyMessages, dumpCollectOver(
        FdbEntry,
        collectFdb,
        testing.allocator,
        &t,
        &request,
        RTM_NEWNEIGH,
    ));
    try testing.expectEqual(@as(usize, max_dump_messages), t.recvs);
}

test "an exhausted NLM_F_DUMP_INTR retry budget frees the accumulator exactly once" {
    // One datagram carrying a usable RTM_NEWLINK record *and then* a
    // DUMP_INTR-flagged NLMSG_DONE: the engine appends an item (so the
    // accumulator owns a heap buffer) and is then told to restart, every
    // attempt, until `max_dump_attempts` is spent. The old shape deinit-ed
    // `out` in the restart arm and then returned `error.InconsistentDump` on
    // the next line, which ran the errdefer over an already-freed,
    // `undefined`-stamped ArrayList — a double free the testing allocator
    // cannot survive.
    var dgram: std.ArrayList(u8) = .empty;
    defer dgram.deinit(testing.allocator);
    const rec = try codec.appendHeader(testing.allocator, &dgram, RTM_NEWLINK, codec.NLM_F_MULTI, 42, 7);
    var fixed: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, fixed[4..8], 1, native_endian); // index 1, so parseLink yields a Link
    try codec.appendPadded(testing.allocator, &dgram, &fixed);
    codec.finishHeader(&dgram, rec);
    const fin = try codec.appendHeader(testing.allocator, &dgram, codec.NLMSG_DONE, codec.NLM_F_DUMP_INTR, 42, 7);
    codec.finishHeader(&dgram, fin);

    var t: ScriptedTransport = .{ .filler = dgram.items, .pid = 7, .seq = 42 };
    try testing.expectError(error.InconsistentDump, dumpOver(
        Link,
        parseLink,
        matchLink,
        testing.allocator,
        &t,
        RTM_GETLINK,
        RTM_NEWLINK,
        ifinfomsg_len,
        .{},
    ));
    try testing.expectEqual(@as(usize, max_dump_attempts), t.requests);
}

// ── integration tests (real kernel; RTM_GET* dumps need no root) ────────────
// Skipped only when a NETLINK_ROUTE socket cannot be opened at all.

fn openOrSkip() !Socket {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    return Socket.open(testing.allocator) catch return error.SkipZigTest;
}

test "integration: link dump contains lo (index 1, LOOPBACK)" {
    var nl = try openOrSkip();
    defer nl.close();
    const ls = try nl.links();
    defer testing.allocator.free(ls);
    try testing.expect(ls.len >= 1);
    const lo = for (ls) |*l| {
        if (std.mem.eql(u8, l.name(), "lo")) break l;
    } else return error.TestExpectedLoopback;
    try testing.expectEqual(@as(u32, 1), lo.index);
    try testing.expect(lo.flags & IFF.LOOPBACK != 0);
    try testing.expect(lo.mtu > 0);
}

test "integration: address dump has a loopback address on lo" {
    var nl = try openOrSkip();
    defer nl.close();
    const addrs = try nl.addresses(.{});
    defer testing.allocator.free(addrs);
    var found = false;
    for (addrs) |*a| {
        const is_v4_loop = a.family == AF.INET and std.mem.eql(u8, a.bytes(), &.{ 127, 0, 0, 1 });
        const is_v6_loop = a.family == AF.INET6 and
            std.mem.eql(u8, a.bytes(), &(@as([15]u8, @splat(0)) ++ [_]u8{1}));
        if (is_v4_loop or is_v6_loop) {
            try testing.expectEqual(@as(u32, 1), a.ifindex);
            found = true;
        }
        // Structural validity for every entry.
        try testing.expect(a.addr_len == 4 or a.addr_len == 16);
    }
    if (!found and addrs.len == 0) {
        // A fresh network namespace (`unshare -rn zig build test-netlink`)
        // starts with `lo` down and unaddressed — the kernel really does
        // report nothing, which is not a failure of this module.
        if (verboseSkip()) std.debug.print(
            "SKIPPED (loopback address): the namespace has no addresses at all\n",
            .{},
        );
        return error.SkipZigTest;
    }
    try testing.expect(found);
}

test "integration: family + ifindex scoping" {
    var nl = try openOrSkip();
    defer nl.close();
    const v4 = try nl.addresses(.{ .family = AF.INET });
    defer testing.allocator.free(v4);
    for (v4) |a| try testing.expectEqual(AF.INET, a.family);

    const lo_only = try nl.addresses(.{ .ifindex = 1 });
    defer testing.allocator.free(lo_only);
    for (lo_only) |a| try testing.expectEqual(@as(u32, 1), a.ifindex);
}

test "integration: route dump parses and is structurally valid" {
    var nl = try openOrSkip();
    defer nl.close();
    const rs = try nl.routes(.{});
    defer testing.allocator.free(rs);
    for (rs) |r| {
        try testing.expect(r.family == AF.INET or r.family == AF.INET6 or r.family > 10);
        try testing.expect(r.dst_len == 0 or r.dst_len == 4 or r.dst_len == 16);
        try testing.expect(r.gateway_len == 0 or r.gateway_len == 4 or r.gateway_len == 16);
    }
    const v6 = try nl.routes(.{ .family = AF.INET6 });
    defer testing.allocator.free(v6);
    for (v6) |r| try testing.expectEqual(AF.INET6, r.family);
}

test "integration: neighbor dump parses and is structurally valid" {
    var nl = try openOrSkip();
    defer nl.close();
    const ns = try nl.neighbors(.{});
    defer testing.allocator.free(ns);
    for (ns) |n| {
        try testing.expect(n.dst_len == 0 or n.dst_len == 4 or n.dst_len == 16);
        try testing.expect(n.lladdr_len <= 32);
    }
}

test "integration: sequential dumps on one socket stay in sync" {
    var nl = try openOrSkip();
    defer nl.close();
    // Exercises seq matching + queue hygiene across several requests.
    const l1 = try nl.links();
    testing.allocator.free(l1);
    const a1 = try nl.addresses(.{});
    testing.allocator.free(a1);
    const l2 = try nl.links();
    defer testing.allocator.free(l2);
    try testing.expect(l2.len >= 1);
}

test "integration: openProtocol binds a non-rtnetlink protocol on the same transport" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // The whole point of the protocol parameter: the sibling nfnetlink and
    // generic families (`conntrack`, `nftables`, `genetlink`'s ground) get a
    // bound socket with a kernel-assigned port id, EXT_ACK and a receive
    // buffer without re-implementing any of it.
    var nf = Socket.openProtocol(testing.allocator, linux.NETLINK.NETFILTER) catch
        return error.SkipZigTest;
    defer nf.close();
    try testing.expect(nf.portid != 0);
    try testing.expect(nf.handle() >= 0);
    try testing.expectEqual(@as(u32, 1), nf.nextSeq());

    // A ROUTE socket opened alongside it is independent (port ids are unique
    // per protocol, not across protocols, so the two may well coincide) and
    // the rtnetlink shorthand still behaves exactly as before.
    var rt = try openOrSkip();
    defer rt.close();
    try testing.expect(rt.handle() != nf.handle());
    const ls = try rt.links();
    testing.allocator.free(ls);

    // A receive timeout on the nfnetlink socket surfaces as WouldBlock through
    // the strict seam (nothing will ever be sent to it here).
    try nf.setRecvTimeout(50);
    try testing.expectError(error.WouldBlock, nf.recvDatagramStrict());
    // …and folds onto RecvFailed through the rtnetlink-shaped one.
    try testing.expectError(error.RecvFailed, nf.recvDatagram());
}

test "integration: a write to a nonexistent interface surfaces a mapped error" {
    var nl = try openOrSkip();
    defer nl.close();
    // Unprivileged this is EPERM, privileged it is ENODEV — either way it must
    // come back as a typed error, never as a silent success.
    if (nl.addressAdd(.{
        .ifindex = 0x7fff_fff0,
        .local = &.{ 10, 254, 0, 1 },
        .prefixlen = 24,
    }, .{})) |_| {
        return error.TestExpectedWriteToFail;
    } else |err| switch (err) {
        error.AccessDenied, error.NoSuchDevice, error.NotFound, error.InvalidRequest => {},
        else => return err,
    }
    // Whatever the kernel said, the socket stays usable for the next request.
    const ls = try nl.links();
    testing.allocator.free(ls);
}

test "integration: build-time validation rejects bad specs before any syscall" {
    var nl = try openOrSkip();
    defer nl.close();
    try testing.expectError(error.InvalidAddressLength, nl.addressAdd(.{
        .ifindex = 1,
        .local = &.{ 1, 2, 3, 4, 5, 6 },
        .prefixlen = 24,
    }, .{}));
    try testing.expectError(error.NothingToChange, nl.linkSet(1, .{}));
    try testing.expectError(error.FamilyRequired, nl.routeDel(.{}));
}

// ── live write→read round-trip inside a private network namespace ───────────
//
// Real writes need CAP_NET_ADMIN, so the whole scenario runs in a forked child
// that first isolates itself with `unshare(CLONE_NEWUSER|CLONE_NEWNET)` — the
// programmatic form of `unshare -rn`. Nothing here can touch the host's
// interfaces, addresses or routes: the namespace (and everything created in
// it) is destroyed when the child exits. When namespaces are unavailable
// (hardened kernel, restricted container, non-Linux) the child reports
// `netns_skip` and the test SKIPS — it never fails for lack of privilege.
// Running the suite under an outer `unshare -rn` or as root works too.

const netns_skip: u8 = 77; // "no netns/privileges here" — not a failure
const netns_fail: u8 = 1;
/// Interface created inside the child's namespace; never visible to the host.
const netns_dev = "nltest0";

/// The call the netns child is currently making. The child cannot fail a Zig
/// assertion — it exits with a status byte — so the only record of what went
/// wrong is what it prints, and `@errorName(err)` alone is not a record:
/// `error.Unexpected` is precisely the case where the errno was not one this
/// module maps, i.e. the case where the error name carries no information.
/// Set before each kernel call so a failure names the call that produced it.
var netns_step: []const u8 = "(none)";

fn netnsStep(name: []const u8) void {
    netns_step = name;
}

/// `"EINVAL"` for -22, and never a panic: `linux.E` is an exhaustive enum, so
/// `@enumFromInt` on an errno it does not list is illegal behaviour — and an
/// errno the enum does not list is exactly the input this function exists for.
fn errnoName(code: i32) []const u8 {
    if (code >= 0 or code == std.math.minInt(i32)) return "-";
    const n: u32 = @intCast(-code);
    const info = @typeInfo(linux.E).@"enum";
    inline for (info.field_names, info.field_values) |name, value| {
        if (value == n) return name;
    }
    return "?";
}

/// Print everything the child knows about a failure before it exits: the call
/// it was making, the Zig error, the kernel's raw errno with its symbolic name,
/// and the extended-ACK reason string. Called from the round-trip wrappers,
/// which are the last scope still holding the socket those last two live on.
fn netnsReport(scope: []const u8, err: anyerror, nl: *const Socket) void {
    const code = nl.lastErrorCode();
    // EPERM is not a failure here — the caller turns it into a skip — so say
    // that, and say it only when skips are being shown. Printing "failed" for
    // an outcome that is a skip is wrong twice over: it misdescribes the run,
    // and the gate driver treats ANY stderr from a step that exited 0 as a
    // failure, so this line alone turned a correctly-skipping CI lane red
    // after the skip itself had already been fixed.
    if (err == error.AccessDenied) {
        if (verboseSkip()) std.debug.print(
            "SKIPPED (netns {s} round-trip): step={s} denied by the kernel (EPERM) — " ++
                "the namespace was granted but carries no capability here\n",
            .{ scope, netns_step },
        );
        return;
    }
    std.debug.print(
        "netns {s} round-trip failed: step={s} err={s} errno={d} ({s}) ext_ack='{s}'\n",
        .{ scope, netns_step, @errorName(err), code, errnoName(code), nl.lastErrorMessage() },
    );
}

test "integration (netns): link/address/route/neighbor write→read round-trip" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const rc = linux.fork();
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        else => {
            if (verboseSkip()) std.debug.print("SKIPPED (netns round-trip): fork() not permitted\n", .{});
            return error.SkipZigTest;
        },
    }
    if (rc == 0) {
        // Child. Exits without unwinding, so it never touches the parent's
        // test state or allocator.
        var code: u8 = netns_skip;
        // A namespace this process was ALLOWED TO CREATE but has no
        // capability inside is still "no privilege here", not a defect. CI
        // found this: a GitHub runner lets `enterNetns` succeed and then
        // denies `linkAdd(dummy)` and `bridgeAdd` with EPERM, so both tests
        // failed the build for lack of privilege — the one thing the comment
        // above `netns_skip` promises they never do. Clone-time refusal was
        // mapped to a skip; refusal one call later was not.
        if (enterNetns()) {
            if (netnsRoundTrip()) |_| {
                code = 0;
            } else |err| {
                code = switch (err) {
                    error.AccessDenied => netns_skip,
                    else => netns_fail,
                };
            }
        }
        linux.exit_group(code);
    }

    const pid: i32 = @intCast(rc);
    var status: u32 = 0;
    while (true) {
        const wrc = linux.waitpid(pid, @ptrCast(&status), 0);
        switch (linux.errno(wrc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.TestUnexpectedResult,
        }
    }
    if (status & 0x7f != 0) return error.TestChildKilledBySignal; // WIFEXITED
    switch (@as(u8, @truncate(status >> 8))) {
        0 => {},
        netns_skip => {
            if (verboseSkip()) std.debug.print(
                "SKIPPED (netns round-trip): no CLONE_NEWUSER/CLONE_NEWNET here — " ++
                    "re-run as root or under `unshare -rn` for live write coverage\n",
                .{},
            );
            return error.SkipZigTest;
        },
        else => return error.TestNetnsRoundTripFailed,
    }
}

/// Move the calling (child) process into a throw-away network namespace.
/// First choice is a user+network namespace, which needs no privilege at all
/// on a stock kernel; if user namespaces are off but we already have
/// CAP_SYS_ADMIN (root, or an outer `unshare -rn`), a plain netns unshare is
/// enough. Returns false when neither is possible.
fn enterNetns() bool {
    const uid = linux.getuid();
    const gid = linux.getgid();
    if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNET)) == .SUCCESS) {
        // Map ourselves to root inside the new user namespace (what
        // `unshare -r` does). Best-effort: CAP_NET_ADMIN in the new namespace
        // is already granted by the unshare itself.
        writeProcFile("/proc/self/setgroups", "deny");
        var buf: [64]u8 = undefined;
        if (std.mem.print(&buf, "0 {d} 1", .{uid})) |m| {
            writeProcFile("/proc/self/uid_map", m);
        } else |_| {}
        var gbuf: [64]u8 = undefined;
        if (std.mem.print(&gbuf, "0 {d} 1", .{gid})) |m| {
            writeProcFile("/proc/self/gid_map", m);
        } else |_| {}
        return true;
    }
    return linux.errno(linux.unshare(linux.CLONE.NEWNET)) == .SUCCESS;
}

fn writeProcFile(path: [*:0]const u8, data: []const u8) void {
    const rc = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    _ = linux.write(fd, data.ptr, data.len);
}

fn findLink(nl: *Socket, name: []const u8) !?Link {
    const ls = try nl.links();
    defer std.heap.page_allocator.free(ls); // global-alloc-ok: called only from the fork()'d child of the netns integration tests below, which never returns into the parent's test/allocator state
    for (ls) |l| if (std.mem.eql(u8, l.name(), name)) return l;
    return null;
}

/// The full write→read cycle, executed inside the child's own namespace: every
/// write is verified by reading the state back through this module's own dump
/// path. Uses the page allocator (raw mmap) — no lock a fork could have caught
/// mid-flight.
fn netnsRoundTrip() !void {
    netnsStep("Socket.open");
    var nl = Socket.open(std.heap.page_allocator) catch |err| { // global-alloc-ok: fork()'d child, never returns into the parent's test/allocator state (see doc comment above)
        if (err != error.AccessDenied) std.debug.print("netns link/address/route round-trip failed: step={s} err={s}\n", .{ netns_step, @errorName(err) });
        return err;
    };
    defer nl.close();
    // The report needs the socket the errno and the reason string live on, so
    // it is made here rather than in the caller — which has already lost it.
    return netnsRoundTripOn(&nl) catch |err| {
        netnsReport("link/address/route", err, &nl);
        return err;
    };
}

fn netnsRoundTripOn(nl: *Socket) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: called only from netnsRoundTrip, the fork()'d child of a netns integration test

    // 1. Create a dummy device. If the kernel has no dummy driver, fall back
    //    to `lo` — which exists in every fresh namespace, down and unaddressed.
    var created = true;
    netnsStep("linkAdd(dummy)");
    nl.linkAdd(.{ .name = netns_dev, .kind = "dummy" }, .{}) catch |err| switch (err) {
        error.NotSupported, error.InvalidRequest, error.NotFound => created = false,
        else => return err,
    };
    const dev = if (created)
        (try findLink(nl, netns_dev)) orelse return error.TestDummyNotFound
    else
        (try findLink(nl, "lo")) orelse return error.TestLoopbackNotFound;
    const ifindex = dev.index;

    // 2. Admin up + MTU, verified through RTM_GETLINK.
    netnsStep("linkUp");
    try nl.linkUp(ifindex);
    netnsStep("linkSet(mtu)");
    try nl.linkSet(ifindex, .{ .mtu = 1400 });
    {
        const l = (try findLink(nl, if (created) netns_dev else "lo")).?;
        if (l.flags & IFF.UP == 0) return error.TestLinkNotUp;
        if (l.mtu != 1400) return error.TestMtuNotApplied;
    }

    // 3. Address add, verified through RTM_GETADDR.
    const ip: [4]u8 = .{ 10, 11, 12, 1 };
    netnsStep("addressAdd");
    try nl.addressAdd(.{ .ifindex = ifindex, .local = &ip, .prefixlen = 24 }, .{});
    {
        const addrs = try nl.addresses(.{ .ifindex = ifindex, .family = AF.INET });
        defer gpa.free(addrs);
        var found = false;
        for (addrs) |a| {
            if (std.mem.eql(u8, a.bytes(), &ip) and a.prefixlen == 24) found = true;
        }
        if (!found) return error.TestAddressNotFound;
    }
    // Re-adding the same address must hit NLM_F_EXCL.
    try expectWriteError(error.Exists, nl.addressAdd(
        .{ .ifindex = ifindex, .local = &ip, .prefixlen = 24 },
        .{},
    ));

    // 4. Route add (on-link, scope LINK), verified through RTM_GETROUTE.
    const dst: [4]u8 = .{ 10, 99, 0, 0 };
    netnsStep("routeAdd");
    try nl.routeAdd(.{
        .dst = &dst,
        .dst_prefixlen = 24,
        .oif = ifindex,
        .scope = RT_SCOPE.LINK,
    }, .{});
    {
        const rs = try nl.routes(.{ .ifindex = ifindex, .family = AF.INET });
        defer gpa.free(rs);
        var found = false;
        for (rs) |r| {
            if (std.mem.eql(u8, r.dstBytes(), &dst) and r.dst_prefixlen == 24) found = true;
        }
        if (!found) return error.TestRouteNotFound;
    }

    // 5. Neighbour add, verified through RTM_GETNEIGH.
    const neigh_ip: [4]u8 = .{ 10, 11, 12, 55 };
    const lladdr: [6]u8 = .{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
    var neigh_supported = true;
    netnsStep("neighborAdd");
    nl.neighborAdd(.{
        .ifindex = ifindex,
        .dst = &neigh_ip,
        .lladdr = &lladdr,
    }, .{}) catch |err| switch (err) {
        // `lo` has no link-layer addressing to speak of on some kernels.
        error.NotSupported, error.InvalidRequest => neigh_supported = false,
        else => return err,
    };
    if (neigh_supported) {
        const ns = try nl.neighbors(.{ .ifindex = ifindex, .family = AF.INET });
        defer gpa.free(ns);
        var found = false;
        for (ns) |n| {
            if (std.mem.eql(u8, n.dstBytes(), &neigh_ip) and
                std.mem.eql(u8, n.lladdrBytes(), &lladdr)) found = true;
        }
        if (!found) return error.TestNeighborNotFound;

        // 5b. neighborFlush: a second, STALE entry must be deleted by the
        //     default flush filter; the PERMANENT entry added above must
        //     survive it — the exact behaviour NEIGHBOR_FLUSH_DEFAULT_STATE
        //     exists to guarantee (see SPEC.md "Neighbour flush").
        const stale_ip: [4]u8 = .{ 10, 11, 12, 57 };
        const stale_lladdr: [6]u8 = .{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x02 };
        var stale_supported = true;
        netnsStep("neighborAdd(STALE, for flush)");
        nl.neighborAdd(.{
            .ifindex = ifindex,
            .dst = &stale_ip,
            .lladdr = &stale_lladdr,
            .state = NUD.STALE,
        }, .{}) catch |err| switch (err) {
            error.NotSupported, error.InvalidRequest => stale_supported = false,
            else => return err,
        };
        if (stale_supported) {
            netnsStep("neighborFlush");
            const flushed = try nl.neighborFlush(.{ .ifindex = ifindex, .family = AF.INET });
            if (flushed.deleted == 0) return error.TestFlushDeletedNothing;
            if (flushed.raced != 0) return error.TestFlushUnexpectedRace;
            if (flushed.stopped != null) return error.TestFlushUnexpectedStop;

            const after = try nl.neighbors(.{ .ifindex = ifindex, .family = AF.INET });
            defer gpa.free(after);
            var permanent_survived = false;
            var stale_gone = true;
            for (after) |n| {
                if (std.mem.eql(u8, n.dstBytes(), &neigh_ip)) permanent_survived = true;
                if (std.mem.eql(u8, n.dstBytes(), &stale_ip)) stale_gone = false;
            }
            if (!permanent_survived) return error.TestFlushDeletedPermanent;
            if (!stale_gone) return error.TestFlushLeftStaleEntry;
        }

        try nl.neighborDel(.{ .ifindex = ifindex, .dst = &neigh_ip });
    }

    // 6. Error paths with real privileges: mapped errno + the kernel's
    //    extended-ACK reason string where it provides one.
    try expectWriteError(error.NoSuchDevice, nl.addressAdd(
        .{ .ifindex = 0x7fff_fff0, .local = &.{ 10, 254, 0, 1 }, .prefixlen = 24 },
        .{},
    ));
    try expectWriteError(error.NotSupported, nl.linkAdd(
        .{ .name = "nlbogus0", .kind = "nosuchkind" },
        .{},
    ));
    // Extended ACK is best-effort (needs Linux >= 4.12) — when present it must
    // be a non-empty, bounded string.
    if (nl.lastErrorMessage().len > nl.ext_ack_buf.len) return error.TestExtAckOverrun;
    try expectWriteError(error.AddressNotAvailable, nl.addressDel(
        .{ .ifindex = ifindex, .local = &.{ 10, 11, 12, 200 }, .prefixlen = 24 },
    ));

    // 7. Tear everything down again and verify each removal.
    netnsStep("routeDel");
    try nl.routeDel(.{ .dst = &dst, .dst_prefixlen = 24, .oif = ifindex, .scope = RT_SCOPE.LINK });
    {
        const rs = try nl.routes(.{ .ifindex = ifindex, .family = AF.INET });
        defer gpa.free(rs);
        for (rs) |r| {
            if (std.mem.eql(u8, r.dstBytes(), &dst)) return error.TestRouteNotRemoved;
        }
    }
    netnsStep("addressDel");
    try nl.addressDel(.{ .ifindex = ifindex, .local = &ip, .prefixlen = 24 });
    {
        const addrs = try nl.addresses(.{ .ifindex = ifindex, .family = AF.INET });
        defer gpa.free(addrs);
        for (addrs) |a| {
            if (std.mem.eql(u8, a.bytes(), &ip)) return error.TestAddressNotRemoved;
        }
    }
    netnsStep("linkDown");
    try nl.linkDown(ifindex);
    {
        const l = (try findLink(nl, if (created) netns_dev else "lo")).?;
        if (l.flags & IFF.UP != 0) return error.TestLinkStillUp;
    }
    if (created) {
        netnsStep("linkDel(dummy)");
        try nl.linkDel(ifindex);
        if (try findLink(nl, netns_dev) != null) return error.TestLinkNotDeleted;
    }
}

// ── live AF_BRIDGE round-trip inside a private network namespace ────────────
//
// Same harness as above: a forked child isolates itself with
// `unshare(CLONE_NEWUSER|CLONE_NEWNET)`, builds a bridge + veth pair there and
// exercises the whole bridge surface against the real kernel. It SKIPS (never
// fails) when namespaces or the veth/bridge drivers are unavailable.

const netns_bridge = "nlbr0";
const netns_veth_a = "nlveth0";

test "integration (netns): bridge/FDB/VLAN/brport write→read round-trip" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const rc = linux.fork();
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        else => {
            if (verboseSkip()) std.debug.print("SKIPPED (netns bridge round-trip): fork() not permitted\n", .{});
            return error.SkipZigTest;
        },
    }
    if (rc == 0) {
        var code: u8 = netns_skip;
        if (enterNetns()) {
            // The failure report is printed by `netnsBridgeRoundTrip` itself,
            // which is the only scope that still holds the socket the errno
            // and the reason string live on.
            if (netnsBridgeRoundTrip()) |ok| {
                code = if (ok) 0 else netns_skip;
            } else |err| {
                // Same as the round-trip test above: a namespace we were let
                // into but hold no capability in is "no privilege here".
                code = switch (err) {
                    error.AccessDenied => netns_skip,
                    else => netns_fail,
                };
            }
        }
        linux.exit_group(code);
    }

    const pid: i32 = @intCast(rc);
    var status: u32 = 0;
    while (true) {
        const wrc = linux.waitpid(pid, @ptrCast(&status), 0);
        switch (linux.errno(wrc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.TestUnexpectedResult,
        }
    }
    if (status & 0x7f != 0) return error.TestChildKilledBySignal;
    switch (@as(u8, @truncate(status >> 8))) {
        0 => {},
        netns_skip => {
            if (verboseSkip()) std.debug.print(
                "SKIPPED (netns bridge round-trip): no CLONE_NEWUSER/CLONE_NEWNET or no " ++
                    "bridge/veth driver here — re-run as root or under `unshare -rn` " ++
                    "for live bridge coverage\n",
                .{},
            );
            return error.SkipZigTest;
        },
        else => return error.TestNetnsBridgeRoundTripFailed,
    }
}

/// A second, independent bound on `waitOperUp` so a clock that refuses to
/// advance cannot turn it into an infinite loop: one poll is one
/// `RTM_GETLINK` dump, ~90 µs on this host, so this is ~18 s of polling.
const oper_up_max_polls: u32 = 200_000;

/// Block until the kernel reports `IFF_RUNNING` on `ifindex`.
///
/// `IFF_RUNNING` is not a flag anyone sets: `dev_get_flags` derives it from
/// `netif_oper_up(dev)`, which is the exact predicate `br_set_port_state`
/// requires before it will accept anything but `BR_STATE_DISABLED` — it
/// answers `ENETDOWN` otherwise. So this waits on the kernel's own documented
/// precondition for the next call, and is not a retry of a call that failed.
///
/// The wait is needed because the two halves of "the link is up" are not
/// published together. `RTM_SETLINK IFF_UP` applies the *admin* state before
/// its ACK, but the *operational* state that follows the resulting carrier
/// change is published by the kernel's `linkwatch` **workqueue**, i.e. by a
/// worker thread that has to be scheduled. On an idle host it lands within
/// microseconds; measured on this host under the netns lane's ten parallel
/// test binaries plus CPU load it lands 0.5–2.8 ms later, while this test
/// enslaves the port and asks for `FORWARDING` about 250 µs after admin-up.
/// That gap was the whole flake — 8 failures in 120 loaded lane runs, every
/// one of them `ENETDOWN` at `brportSet(FORWARDING)`, and 0 in 60 idle runs.
///
/// Bounded, and a timeout is a **failure**, not a skip: a veth pair with both
/// ends admin-up that never becomes operationally up is a real defect. The
/// bound is three orders of magnitude above the worst latency measured.
fn waitOperUp(nl: *Socket, ifindex: u32) !void {
    const timeout_ns: i128 = 10_000_000_000; // 10 s
    const started = monotonicNanos();
    var polls: u32 = 0;
    while (polls < oper_up_max_polls) : (polls += 1) {
        const ls = try nl.links();
        defer std.heap.page_allocator.free(ls); // global-alloc-ok: called only from the fork()'d child of a netns bridge integration test
        for (ls) |l| {
            if (l.index == ifindex and l.flags & IFF.RUNNING != 0) return;
        }
        if (monotonicNanos() - started > timeout_ns) break;
    }
    return error.TestPortNeverCameOperUp;
}

fn monotonicNanos() i128 {
    var ts: std.posix.timespec = undefined;
    if (std.posix.errno(std.posix.system.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) return 0;
    return @as(i128, ts.sec) * 1_000_000_000 + ts.nsec;
}

/// The devices the namespace already held before this test created anything.
///
/// ⛔ **A fresh netns is not empty**, which is what the previous version of the
/// code below assumed in prose: *"a fresh netns holds exactly `lo`, the bridge,
/// the port and the peer"*. When the tunnel modules are loaded, the kernel
/// auto-creates `sit0`, `gre0`, `gretap0` and `erspan0` in EVERY new namespace.
/// Measured on a 7.0 kernel, 2026-09-07: `unshare -rn ip link show` lists
/// **five** devices, not one — so `upAllButLoopback` found four candidates for
/// "the veth peer", its own guard fired, and this integration test failed with
/// `TestAmbiguousVethPeer` on a host where nothing was wrong with the module.
///
/// The guard was right to exist and right to fire — the assumption behind it was
/// the defect. Two of the four are `ARPHRD_ETHER` with an all-zero MAC, so no
/// property of a single link separates them from a veth end; what does separate
/// them is WHEN they appeared. Hence a snapshot rather than a filter.
const NetnsPreexisting = struct {
    idx: [16]u32 = @splat(0),
    len: usize = 0,

    fn capture(nl: *Socket) !NetnsPreexisting {
        var out: NetnsPreexisting = .{};
        const ls = try nl.links();
        defer std.heap.page_allocator.free(ls); // global-alloc-ok: fork()'d child of a netns integration test
        for (ls) |l| {
            if (out.len == out.idx.len) return error.TestTooManyPreexistingLinks;
            out.idx[out.len] = l.index;
            out.len += 1;
        }
        return out;
    }

    fn holds(self: *const NetnsPreexisting, index: u32) bool {
        return std.mem.findScalar(u32, self.idx[0..self.len], index) != null;
    }
};

/// Admin-up the bridge, the port and the veth peer, and return the peer's index.
///
/// The peer is the one device that is neither the bridge nor the port and was
/// not already in the namespace — its name is kernel-generated, so it cannot be
/// looked up, and (see `NetnsPreexisting`) it cannot be told apart from an
/// auto-created tunnel device by any property of the link itself.
///
/// The "exactly one candidate" check is kept: if a second new device ever
/// appeared, the old code silently kept the last one it walked past, and the
/// "deleting one end takes the peer with it" check at the end of the round-trip
/// would then have been asserting something about the wrong device.
fn upAllButLoopback(nl: *Socket, pre: *const NetnsPreexisting, br_index: u32, port_index: u32) !?u32 {
    const ls = try nl.links();
    defer std.heap.page_allocator.free(ls); // global-alloc-ok: called only from the fork()'d child of a netns bridge integration test
    var peer: ?u32 = null;
    for (ls) |l| {
        if (l.flags & IFF.LOOPBACK != 0) continue;
        const is_ours = l.index == br_index or l.index == port_index or !pre.holds(l.index);
        if (!is_ours) continue;
        try nl.linkUp(l.index);
        if (l.index != br_index and l.index != port_index) {
            if (peer != null) return error.TestAmbiguousVethPeer;
            peer = l.index;
        }
    }
    return peer;
}

/// Returns false (→ SKIP) when the kernel has no bridge or veth driver;
/// an error means a real failure of this module.
fn netnsBridgeRoundTrip() !bool {
    netnsStep("Socket.open");
    var nl = Socket.open(std.heap.page_allocator) catch |err| { // global-alloc-ok: fork()'d child, never returns into the parent's test/allocator state
        if (err != error.AccessDenied) std.debug.print("netns bridge round-trip failed: step={s} err={s}\n", .{ netns_step, @errorName(err) });
        return err;
    };
    defer nl.close();
    return netnsBridgeRoundTripOn(&nl) catch |err| {
        netnsReport("bridge", err, &nl);
        return err;
    };
}

fn netnsBridgeRoundTripOn(nl: *Socket) !bool {
    const gpa = std.heap.page_allocator; // global-alloc-ok: called only from netnsBridgeRoundTrip, the fork()'d child of a netns integration test

    // ⛔ Snapshot BEFORE creating anything: a fresh netns already holds the
    // kernel's auto-created tunnel devices on any host with those modules
    // loaded. See `NetnsPreexisting`.
    netnsStep("capturePreexisting");
    const pre = try NetnsPreexisting.capture(nl);

    // 1. Bridge with VLAN filtering on, plus a veth pair to enslave.
    netnsStep("bridgeAdd");
    nl.bridgeAdd(.{
        .name = netns_bridge,
        .vlan_filtering = true,
        .forward_delay = 0,
        .stp_state = 0,
        .up = true,
    }, .{}) catch |err| switch (err) {
        error.NotSupported, error.InvalidRequest, error.NotFound => return false,
        else => return err,
    };
    netnsStep("findLink(bridge)");
    const br = (try findLink(nl, netns_bridge)) orelse return error.TestBridgeNotFound;
    netnsStep("linkAdd(veth)");
    nl.linkAdd(.{ .name = netns_veth_a, .kind = "veth" }, .{}) catch |err| switch (err) {
        error.NotSupported, error.InvalidRequest, error.NotFound => return false,
        else => return err,
    };
    netnsStep("findLink(veth)");
    const port = (try findLink(nl, netns_veth_a)) orelse return error.TestVethNotFound;
    // Both ends of the pair must be up, or the port has no carrier and the
    // kernel answers ENETDOWN to a FORWARDING state change. The peer's name is
    // kernel-generated, so bring every non-loopback device up.
    netnsStep("upAllButLoopback");
    const peer = try upAllButLoopback(nl, &pre, br.index, port.index);
    // …and admin-up is only half of it: the operational state the bridge
    // actually checks is published asynchronously. See `waitOperUp`.
    netnsStep("waitOperUp(port)");
    try waitOperUp(nl, port.index);

    // 2. Enslave, verified through IFLA_MASTER in a link dump.
    netnsStep("portEnslave");
    try nl.portEnslave(port.index, br.index);
    {
        netnsStep("brportInfo(after enslave)");
        const info = (try nl.brportInfo(port.index)) orelse return error.TestPortNotEnslaved;
        if (info.master != br.index) return error.TestWrongMaster;
    }

    // 3. Bridge-port options, verified through IFLA_PROTINFO.
    netnsStep("brportSet(FORWARDING)");
    try nl.brportSet(port.index, .{
        .state = BR_STATE.FORWARDING,
        .learning = false,
        .unicast_flood = false,
        .isolated = true,
    });
    {
        netnsStep("brportInfo(after brportSet)");
        const info = (try nl.brportInfo(port.index)).?;
        if (info.state != BR_STATE.FORWARDING) return error.TestBrportStateNotApplied;
        if (info.learning != false) return error.TestBrportLearningNotApplied;
        if (info.unicast_flood != false) return error.TestBrportFloodNotApplied;
        if (info.isolated != true) return error.TestBrportIsolatedNotApplied;
    }
    try expectBridgeError(error.NothingToChange, nl.brportSet(port.index, .{}));

    // 4. VLANs: a single PVID/untagged VLAN plus a range, read back through
    //    the RTEXT_FILTER_BRVLAN dump.
    netnsStep("bridgeVlanAdd");
    try nl.bridgeVlanAdd(port.index, .{ .vid = 10, .pvid = true, .untagged = true });
    try nl.bridgeVlanAdd(port.index, .{ .vid = 100, .vid_end = 200 });
    {
        netnsStep("bridgeVlans");
        const vlans = try nl.bridgeVlans(.{ .ifindex = port.index });
        defer gpa.free(vlans);
        var saw_pvid = false;
        var covered: u32 = 0;
        for (vlans) |v| {
            if (v.ifindex != port.index) return error.TestVlanWrongPort;
            if (v.vid_end < v.vid) return error.TestVlanInvertedRange;
            if (v.contains(10) and v.isPvid() and v.isUntagged()) saw_pvid = true;
            if (v.vid >= 100 and v.vid_end <= 200) covered += v.count();
        }
        if (!saw_pvid) return error.TestPvidNotFound;
        if (covered != 101) return error.TestVlanRangeNotFound;
    }
    // Building a bad VLAN spec never reaches the kernel.
    try expectBridgeError(error.InvalidVlanId, nl.bridgeVlanAdd(port.index, .{ .vid = 4095 }));
    try expectBridgeError(
        error.InvalidVlanRange,
        nl.bridgeVlanAdd(port.index, .{ .vid = 200, .vid_end = 100 }),
    );

    // 5. FDB: add a static entry in the master's database, read it back, then
    //    a self entry, then delete both.
    const mac: [6]u8 = .{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    netnsStep("fdbAdd");
    try nl.fdbAdd(.{
        .ifindex = port.index,
        .lladdr = &mac,
        .vlan = 10,
        .state = NUD.REACHABLE | NUD.NOARP,
    }, .{});
    {
        netnsStep("fdbEntries(ifindex)");
        const fdb = try nl.fdbEntries(.{ .ifindex = port.index });
        defer gpa.free(fdb);
        var found = false;
        for (fdb) |e| {
            if (std.mem.eql(u8, e.lladdrBytes(), &mac) and e.vlan == @as(?u16, 10)) {
                if (e.master != br.index) return error.TestFdbWrongMaster;
                found = true;
            }
        }
        if (!found) return error.TestFdbEntryNotFound;
    }
    // Kernel-side `bridge fdb show br <bridge>` scoping returns the same entry.
    {
        netnsStep("fdbEntries(master)");
        const fdb = try nl.fdbEntries(.{ .master = br.index });
        defer gpa.free(fdb);
        var found = false;
        for (fdb) |e| {
            if (std.mem.eql(u8, e.lladdrBytes(), &mac)) found = true;
        }
        if (!found) return error.TestFdbMasterFilterFailed;
    }
    // Re-adding the same entry exclusively must hit NLM_F_EXCL.
    try expectBridgeError(error.Exists, nl.fdbAdd(.{
        .ifindex = port.index,
        .lladdr = &mac,
        .vlan = 10,
        .state = NUD.REACHABLE | NUD.NOARP,
    }, .{}));

    netnsStep("fdbDel");
    try nl.fdbDel(.{ .ifindex = port.index, .lladdr = &mac, .vlan = 10 });
    {
        const fdb = try nl.fdbEntries(.{ .ifindex = port.index });
        defer gpa.free(fdb);
        for (fdb) |e| {
            if (std.mem.eql(u8, e.lladdrBytes(), &mac) and e.vlan == @as(?u16, 10))
                return error.TestFdbEntryNotRemoved;
        }
    }

    // 6. Tear the VLANs down and verify they are gone.
    netnsStep("bridgeVlanDel");
    try nl.bridgeVlanDel(port.index, .{ .vid = 100, .vid_end = 200 });
    try nl.bridgeVlanDel(port.index, .{ .vid = 10 });
    {
        const vlans = try nl.bridgeVlans(.{ .ifindex = port.index });
        defer gpa.free(vlans);
        for (vlans) |v| {
            if (v.contains(10) or v.contains(150)) return error.TestVlanNotRemoved;
        }
    }

    // 7. Release the port and delete both devices.
    netnsStep("portRelease");
    try nl.portRelease(port.index);
    {
        const info = try nl.brportInfo(port.index);
        if (info != null and info.?.master != null) return error.TestPortStillEnslaved;
    }
    netnsStep("linkDel(veth)");
    try nl.linkDel(port.index);
    if (try findLink(nl, netns_veth_a) != null) return error.TestVethNotDeleted;
    // Deleting one end of a veth pair takes the peer with it.
    if (peer) |p| {
        const ls = try nl.links();
        defer gpa.free(ls);
        for (ls) |l| if (l.index == p) return error.TestVethPeerNotDeleted;
    }
    netnsStep("linkDel(bridge)");
    try nl.linkDel(br.index);
    if (try findLink(nl, netns_bridge) != null) return error.TestBridgeNotDeleted;
    return true;
}

fn expectBridgeError(expected: anyerror, actual: BridgeWriteError!void) !void {
    if (actual) |_| {
        return error.TestExpectedWriteToFail;
    } else |err| {
        if (err != expected) {
            std.debug.print("expected {s}, got {s}\n", .{ @errorName(expected), @errorName(err) });
            return error.TestWrongWriteError;
        }
    }
}

fn expectWriteError(expected: anyerror, actual: WriteError!void) !void {
    if (actual) |_| {
        return error.TestExpectedWriteToFail;
    } else |err| {
        if (err != expected) {
            std.debug.print("expected {s}, got {s}\n", .{ @errorName(expected), @errorName(err) });
            return error.TestWrongWriteError;
        }
    }
}

// ── 2026-10-04: kind data, rules, stats, events ─────────────────────────────
// Expected request bytes below are rebuilt from `strace -e sendmsg` of
// iproute2 (`unshare -rn`, Linux 7.0, 2026-10-04): strace decoded every field
// (`{ifi_family=AF_UNSPEC, …}`, `[{nla_len=8, nla_type=IFLA_LINK}, 3]`, the
// raw `IFLA_INFO_DATA` bytes), and each line below is one of those fields.
// nlmsg_seq is 1 here; `ip` used a time-derived one.

test "build: veth == `ip link add zv0 type veth peer name zv1`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildLinkAddRequest(testing.allocator, 1, (Create{}).flags(), .{
        .name = "zv0",
        .kind = "veth",
        .kind_data = .{ .veth = .{ .peer = "zv1" } },
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &(.{
        0x58, 0x00, 0x00, 0x00, 0x10, 0x00, 0x05, 0x06, // len 88, RTM_NEWLINK, REQ|ACK|EXCL|CREATE
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // seq, pid
    } ++ @as([16]u8, @splat(0)) ++ .{ // ifinfomsg, all zero
        0x08, 0x00, 0x03, 0x00, 'z', 'v', '0', 0x00, // IFLA_IFNAME
        0x30, 0x00, 0x12, 0x00, // IFLA_LINKINFO, 48
        0x09, 0x00, 0x01, 0x00, 'v', 'e', 't', 'h', 0x00, 0x00, 0x00, 0x00, // IFLA_INFO_KIND
        0x20, 0x00, 0x02, 0x00, // IFLA_INFO_DATA, 32
        0x1c, 0x00, 0x01, 0x00, // VETH_INFO_PEER, 28 (no NLA_F_NESTED, as `ip` sends it)
    } ++ @as([16]u8, @splat(0)) ++ .{ // the peer's ifinfomsg
        0x08, 0x00, 0x03, 0x00, 'z', 'v', '1', 0x00, // the peer's IFLA_IFNAME
    }));
}

test "build: vlan == `ip link add link zv0 name zv0.10 type vlan id 10` (zv0 = 3)" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildLinkAddRequest(testing.allocator, 1, (Create{}).flags(), .{
        .name = "zv0.10",
        .kind = "vlan",
        .parent = 3,
        .kind_data = .{ .vlan = .{ .id = 10 } },
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &(.{
        0x50, 0x00, 0x00, 0x00, 0x10, 0x00, 0x05, 0x06,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    } ++ @as([16]u8, @splat(0)) ++ .{
        0x08, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, // IFLA_LINK = 3, BEFORE the name
        0x0b, 0x00, 0x03, 0x00, 'z', 'v', '0', '.', '1', '0', 0x00, 0x00, // IFLA_IFNAME
        0x1c, 0x00, 0x12, 0x00, // IFLA_LINKINFO, 28
        0x09, 0x00, 0x01, 0x00,
        'v',  'l',  'a',  'n',
        0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, // IFLA_INFO_DATA
        0x06, 0x00, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x00, // IFLA_VLAN_ID = 10 (host u16)
    }));
}

test "build: vlan 802.1ad == `… type vlan protocol 802.1ad id 20`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildLinkAddRequest(testing.allocator, 1, (Create{}).flags(), .{
        .name = "zv0.20",
        .kind = "vlan",
        .parent = 3,
        .kind_data = .{ .vlan = .{ .id = 20, .protocol = .dot1ad } },
    });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &(.{
        0x58, 0x00, 0x00, 0x00, 0x10, 0x00, 0x05, 0x06,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    } ++ @as([16]u8, @splat(0)) ++ .{
        0x08, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x03, 0x00, 'z',  'v',  '0',  '.',
        '2',  '0',  0x00, 0x00,
        0x24, 0x00, 0x12, 0x00, // IFLA_LINKINFO, 36
        0x09, 0x00, 0x01, 0x00,
        'v',  'l',  'a',  'n',
        0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x02, 0x00, // IFLA_INFO_DATA, 20
        0x06, 0x00, 0x05, 0x00, 0x88, 0xa8, 0x00, 0x00, // IFLA_VLAN_PROTOCOL, __be16 0x88a8
        0x06, 0x00, 0x01, 0x00, 0x14, 0x00, 0x00, 0x00, // IFLA_VLAN_ID = 20
    }));
}

test "build: kind data is validated before anything is sent" {
    const gpa = testing.allocator;
    const f = (Create{}).flags();
    // 4095 is reserved (802.1Q); the kernel's own check is `id >= 0xfff`.
    try testing.expectError(error.InvalidVlanId, buildLinkAddRequest(gpa, 1, f, .{
        .name = "v",
        .kind = "vlan",
        .parent = 3,
        .kind_data = .{ .vlan = .{ .id = 4095 } },
    }));
    // …while 4094 is the last valid id.
    const ok = try buildLinkAddRequest(gpa, 1, f, .{
        .name = "v",
        .kind = "vlan",
        .parent = 3,
        .kind_data = .{ .vlan = .{ .id = 4094 } },
    });
    gpa.free(ok);
    try testing.expectError(error.ParentRequired, buildLinkAddRequest(gpa, 1, f, .{
        .name = "v",
        .kind = "vlan",
        .kind_data = .{ .vlan = .{ .id = 1 } },
    }));
    try testing.expectError(error.KindDataMismatch, buildLinkAddRequest(gpa, 1, f, .{
        .name = "v",
        .kind = "dummy",
        .kind_data = .{ .veth = .{ .peer = "p" } },
    }));
    try testing.expectError(error.InvalidName, buildLinkAddRequest(gpa, 1, f, .{
        .name = "v",
        .kind = "veth",
        .kind_data = .{ .veth = .{ .peer = "a-name-too-long!" } },
    }));
}

fn ruleReq(spec: RuleSpec) ![]u8 {
    return buildRuleRequest(testing.allocator, 1, RTM_NEWRULE, (Create{}).flags(), spec);
}

test "build: RTM_NEWRULE == `ip rule add from 10.0.0.0/8 table 100 priority 1000`" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try ruleReq(.{ .src = &.{ 10, 0, 0, 0 }, .src_len = 8, .table = 100, .priority = 1000 });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &.{
        0x2c, 0x00, 0x00, 0x00, 0x20, 0x00, 0x05, 0x06, // len 44, RTM_NEWRULE (32)
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x08, 0x00, 0x64, 0x00, 0x00, 0x01, // AF_INET, dst 0, src /8, tos 0, table 100, action TO_TBL
        0x00, 0x00, 0x00, 0x00, // flags
        0x08, 0x00, 0x02, 0x00, 10, 0, 0, 0, // FRA_SRC
        0x08, 0x00, 0x06, 0x00, 0xe8, 0x03, 0x00, 0x00, // FRA_PRIORITY 1000
    });
}

test "build: rule selectors == `ip rule add to …/24 lookup 200`, `fwmark 0x10`, `iif zv0`" {
    if (native_endian != .little) return error.SkipZigTest;
    const to = try ruleReq(.{ .dst = &.{ 192, 0, 2, 0 }, .dst_len = 24, .table = 200, .priority = 1001 });
    defer testing.allocator.free(to);
    try testing.expectEqualSlices(u8, &.{
        0x02, 0x18, 0x00, 0x00, 0xc8, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x01, 0x00, 192,  0,    2,    0, // FRA_DST
        0x08, 0x00, 0x06, 0x00, 0xe9, 0x03, 0x00, 0x00,
    }, to[16..]);
    const fw = try ruleReq(.{ .family = AF.INET, .fwmark = 0x10, .table = 101, .priority = 1002 });
    defer testing.allocator.free(fw);
    try testing.expectEqualSlices(u8, &.{
        0x02, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0a, 0x00, 0x10, 0x00, 0x00, 0x00, // FRA_FWMARK
        0x08, 0x00, 0x06, 0x00, 0xea, 0x03, 0x00, 0x00,
    }, fw[16..]);
    const iif = try ruleReq(.{ .family = AF.INET, .iifname = "zv0", .table = 102, .priority = 1003 });
    defer testing.allocator.free(iif);
    try testing.expectEqualSlices(u8, &.{
        0x02, 0x00, 0x00, 0x00, 0x66, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 'z',  'v',  '0',  0x00, // FRA_IIFNAME
        0x08, 0x00, 0x06, 0x00, 0xeb, 0x03, 0x00, 0x00,
    }, iif[16..]);
}

test "build: IPv6 rule == `ip -6 rule add from 2001:db8::/32 table 103 priority 1004`" {
    if (native_endian != .little) return error.SkipZigTest;
    const a: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0));
    const req = try ruleReq(.{ .src = &a, .src_len = 32, .table = 103, .priority = 1004 });
    defer testing.allocator.free(req);
    try expectRequestBytes(req, &(.{
        0x38, 0x00, 0x00, 0x00, 0x20, 0x00, 0x05, 0x06,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x20, 0x00, 0x67, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // AF_INET6, src /32
        0x14, 0x00, 0x02, 0x00,
    } ++ a ++ .{ 0x08, 0x00, 0x06, 0x00, 0xec, 0x03, 0x00, 0x00 }));
}

test "build: RTM_DELRULE == `ip rule del priority 1000` (action and table 0 = any)" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try buildRuleRequest(testing.allocator, 1, RTM_DELRULE, codec.NLM_F_REQUEST | codec.NLM_F_ACK, .{
        .family = AF.INET,
        .priority = 1000,
    });
    defer testing.allocator.free(req);
    // The captured hex dump, byte for byte (seq aside).
    try expectRequestBytes(req, &.{
        0x24, 0x00, 0x00, 0x00, 0x21, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00,
        0xe8, 0x03, 0x00, 0x00,
    });
}

test "build: rule table > 255 moves to FRA_TABLE; bad specs are refused" {
    if (native_endian != .little) return error.SkipZigTest;
    const req = try ruleReq(.{ .family = AF.INET, .table = 1000, .invert = true, .fwmark = 1, .fwmask = 0xff });
    defer testing.allocator.free(req);
    try testing.expectEqual(@as(u8, 0), req[16 + 4]); // header table = RT_TABLE_UNSPEC
    try testing.expectEqual(FIB_RULE_INVERT, std.mem.readInt(u32, req[24..28], native_endian));
    const r = (try parseRule(req[16..])).?;
    try testing.expectEqual(@as(u32, 1000), r.table);
    try testing.expectEqual(@as(?u32, 0xff), r.fwmask);
    try testing.expectEqual(FIB_RULE_INVERT, r.flags);
    // Same 255/256 split as routes: 255 still fits the header.
    const t255 = try ruleReq(.{ .family = AF.INET, .table = 255 });
    defer testing.allocator.free(t255);
    try testing.expectEqual(@as(u8, 255), t255[16 + 4]);
    try testing.expectEqual(@as(usize, 16 + 12), t255.len);

    try testing.expectError(error.FamilyRequired, ruleReq(.{ .table = 100 }));
    try testing.expectError(error.InvalidPrefixLength, ruleReq(.{ .src = &.{ 10, 0, 0, 0 }, .src_len = 33 }));
    try testing.expectError(error.InvalidPrefixLength, ruleReq(.{ .dst = &(@as([16]u8, @splat(0))), .dst_len = 129 }));
    try testing.expectError(error.MixedFamilies, ruleReq(.{ .family = AF.INET6, .src = &.{ 10, 0, 0, 0 } }));
    try testing.expectError(error.MixedFamilies, ruleReq(.{ .src = &.{ 10, 0, 0, 0 }, .dst = &(@as([16]u8, @splat(0))) }));
    try testing.expectError(error.InvalidName, ruleReq(.{ .family = AF.INET, .oifname = "" }));
    // A /32 default: `from 10.1.2.3` with no length means the one host.
    const host = try ruleReq(.{ .src = &.{ 10, 1, 2, 3 } });
    defer testing.allocator.free(host);
    try testing.expectEqual(@as(u8, 32), host[16 + 2]);
}

test "parseRule: every selector reads back; hostile lengths are refused" {
    const a: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0));
    const req = try ruleReq(.{
        .dst = &a,
        .dst_len = 48,
        .iifname = "eth0",
        .oifname = "wg0",
        .fwmark = 7,
        .priority = 42,
        .table = 9,
        .action = .blackhole,
    });
    defer testing.allocator.free(req);
    const r = (try parseRule(req[16..])).?;
    try testing.expectEqual(AF.INET6, r.family);
    try testing.expectEqual(@as(u8, 48), r.dst_len);
    try testing.expectEqualSlices(u8, &a, r.dstBytes());
    try testing.expectEqualStrings("eth0", r.iifname());
    try testing.expectEqualStrings("wg0", r.oifname());
    try testing.expectEqual(@as(?u32, 7), r.fwmark);
    try testing.expectEqual(@as(u32, 42), r.priority);
    try testing.expectEqual(@as(u32, 9), r.table);
    try testing.expectEqual(@backingInt(RuleAction.blackhole), r.action);
    try testing.expectEqual(@as(usize, 0), r.srcBytes().len);

    try testing.expectError(error.Truncated, parseRule(&.{ 2, 0, 0 }));
    // FRA_PRIORITY with a 2-byte value.
    const bad = @as([12]u8, @splat(0)) ++ [_]u8{ 0x06, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00 };
    try testing.expectError(error.BadLength, parseRule(&bad));
    // An IIFNAME longer than IFNAMSIZ.
    const long = @as([12]u8, @splat(0)) ++ [_]u8{ 0x18, 0x00, 0x03, 0x00 } ++ @as([20]u8, @splat('x'));
    try testing.expectError(error.BadLength, parseRule(&long));
}

/// An RTM_NEWLINK payload: ifinfomsg + the given attribute bytes.
fn linkPayload(buf: *[256]u8, attrs: []const u8) []const u8 {
    @memset(buf, 0);
    std.mem.writeInt(i32, buf[4..8], 7, native_endian);
    @memcpy(buf[ifinfomsg_len..][0..attrs.len], attrs);
    return buf[0 .. ifinfomsg_len + attrs.len];
}

test "parseLink: kind, vlan data, parent, master, operstate and stats64" {
    if (native_endian != .little) return error.SkipZigTest;
    var stats: [LinkStats.wire_len + 8]u8 = @splat(0); // longer than decoded: newer kernels append
    for (0..10) |i| std.mem.writeInt(u64, stats[i * 8 ..][0..8], 100 + i, .little);
    const attrs = [_]u8{
        0x08, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, // IFLA_LINK = 3
        0x08, 0x00, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, // IFLA_MASTER = 9
        0x05, 0x00, 0x10, 0x00, 0x06, 0x00, 0x00, 0x00, // IFLA_OPERSTATE = UP
        0x24, 0x00, 0x12, 0x80, // IFLA_LINKINFO (kernel sets NLA_F_NESTED), 36
        0x09, 0x00, 0x01, 0x00,
        'v',  'l',  'a',  'n',
        0x00, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x02, 0x80,
        0x06, 0x00, 0x05, 0x00,
        0x88, 0xa8, 0x00, 0x00,
        0x06, 0x00, 0x01, 0x00,
        0x14, 0x00, 0x00, 0x00,
        0x5c, 0x00, 0x17, 0x00, // IFLA_STATS64, 4 + 88
    } ++ stats;
    var pb: [256]u8 = undefined;
    const l = (try parseLink(linkPayload(&pb, &attrs))).?;
    try testing.expectEqual(@as(u32, 3), l.parent);
    try testing.expectEqual(@as(u32, 9), l.master);
    try testing.expectEqual(IF_OPER.UP, l.operstate);
    try testing.expectEqualStrings("vlan", l.kind());
    try testing.expectEqual(@as(?u16, 20), l.vlan_id);
    try testing.expectEqual(@as(?u16, 0x88a8), l.vlan_protocol);
    // rtnl_link_stats64 order: rx_packets, tx_packets, rx_bytes, tx_bytes,
    // rx_errors, tx_errors, rx_dropped, tx_dropped, multicast, collisions.
    const st = l.stats.?;
    try testing.expectEqual(@as(u64, 100), st.rx_packets);
    try testing.expectEqual(@as(u64, 101), st.tx_packets);
    try testing.expectEqual(@as(u64, 102), st.rx_bytes);
    try testing.expectEqual(@as(u64, 103), st.tx_bytes);
    try testing.expectEqual(@as(u64, 104), st.rx_errors);
    try testing.expectEqual(@as(u64, 105), st.tx_errors);
    try testing.expectEqual(@as(u64, 106), st.rx_dropped);
    try testing.expectEqual(@as(u64, 107), st.tx_dropped);
    try testing.expectEqual(@as(u64, 108), st.multicast);
    try testing.expectEqual(@as(u64, 109), st.collisions);
}

test "parseLink: vlan data of another kind is ignored; short stats are refused" {
    var pb: [256]u8 = undefined;
    // A "veth" whose INFO_DATA happens to hold type-1 attributes must not be
    // read as a VLAN id.
    const veth = [_]u8{
        0x1c, 0x00, 0x12, 0x00,
        0x09, 0x00, 0x01, 0x00,
        'v',  'e',  't',  'h',
        0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00,
        0x06, 0x00, 0x01, 0x00,
        0x0a, 0x00, 0x00, 0x00,
    };
    const lv = (try parseLink(linkPayload(&pb, &veth))).?;
    try testing.expectEqualStrings("veth", lv.kind());
    try testing.expectEqual(@as(?u16, null), lv.vlan_id);
    // DATA before KIND still decodes (the kind is applied after the walk).
    const swapped = [_]u8{
        0x1c, 0x00, 0x12, 0x00,
        0x0c, 0x00, 0x02, 0x00,
        0x06, 0x00, 0x01, 0x00,
        0x0a, 0x00, 0x00, 0x00,
        0x09, 0x00, 0x01, 0x00,
        'v',  'l',  'a',  'n',
        0x00, 0x00, 0x00, 0x00,
    };
    const ls = (try parseLink(linkPayload(&pb, &swapped))).?;
    try testing.expectEqual(@as(?u16, 10), ls.vlan_id);
    // Exactly the ten decoded counters (80 bytes) is enough — the bound is
    // what is READ, not the size of today's struct (mutation 2026-10-04).
    const exact = [_]u8{ 0x54, 0x00, 0x17, 0x00 } ++ @as([72]u8, @splat(0)) ++ [_]u8{ 9, 0, 0, 0, 0, 0, 0, 0 };
    const le = (try parseLink(linkPayload(&pb, &exact))).?;
    try testing.expectEqual(@as(u64, 9), le.stats.?.collisions);
    // 72 bytes of stats: one u64 short of the ten decoded counters.
    const short = [_]u8{ 0x4c, 0x00, 0x17, 0x00 } ++ @as([72]u8, @splat(0));
    try testing.expectError(error.BadLength, parseLink(linkPayload(&pb, &short)));
    // A kind longer than the buffer leaves kind empty rather than failing
    // the whole dump.
    const long_kind = [_]u8{ 0x24, 0x00, 0x12, 0x00, 0x20, 0x00, 0x01, 0x00 } ++ @as([28]u8, @splat('k'));
    const lk = (try parseLink(linkPayload(&pb, &long_kind))).?;
    try testing.expectEqual(@as(usize, 0), lk.kind().len);
    // A kind exactly at the buffer size is kept.
    const max_kind = [_]u8{ 0x20, 0x00, 0x12, 0x00, 0x1c, 0x00, 0x01, 0x00 } ++ @as([Link.kind_max]u8, @splat('k'));
    const lm = (try parseLink(linkPayload(&pb, &max_kind))).?;
    try testing.expectEqual(@as(usize, Link.kind_max), lm.kind().len);
}

test "matchRule re-checks the family client-side (the documented belt and braces)" {
    const r6: Rule = .{ .family = AF.INET6, .src_len = 0, .dst_len = 0, .tos = 0, .action = 1, .flags = 0, .table = 254 };
    try testing.expect(!matchRule(r6, .{ .family = AF.INET }));
    try testing.expect(matchRule(r6, .{ .family = AF.INET6 }));
    try testing.expect(matchRule(r6, .{}));
}

test "rtnlGroupMask: group n is bit n-1; 0 and > 32 are refused" {
    // RTNLGRP_LINK = 1 → bit 0, RTNLGRP_IPV4_IFADDR = 5 → bit 4,
    // RTNLGRP_IPV6_RULE = 19 → bit 18 (linux/rtnetlink.h).
    try testing.expectEqual(@as(u32, 0x11), try rtnlGroupMask(&.{ RTNLGRP.LINK, RTNLGRP.IPV4_IFADDR }));
    try testing.expectEqual(@as(u32, 1 << 18), try rtnlGroupMask(&.{RTNLGRP.IPV6_RULE}));
    try testing.expectEqual(@as(u32, 1 << 31), try rtnlGroupMask(&.{32}));
    try testing.expectEqual(@as(u32, 0), try rtnlGroupMask(&.{}));
    try testing.expectError(error.GroupOutOfRange, rtnlGroupMask(&.{0}));
    try testing.expectError(error.GroupOutOfRange, rtnlGroupMask(&.{33}));
}

test "EventIterator: typed events from one datagram, other messages skipped" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    var dg: std.ArrayList(u8) = .empty;
    defer dg.deinit(gpa);
    // RTM_NEWLINK for ifindex 7 named "zv0".
    const h1 = try codec.appendHeader(gpa, &dg, RTM_NEWLINK, 0, 0, 0);
    try appendIfinfomsg(gpa, &dg, 7, 0, 0);
    try codec.appendAttrString(gpa, &dg, ifla_ifname, "zv0");
    codec.finishHeader(&dg, h1);
    // A message type no event models (RTM_NEWQDISC = 36): skipped.
    const h2 = try codec.appendHeader(gpa, &dg, 36, 0, 0, 0);
    try codec.appendPadded(gpa, &dg, &(@as([20]u8, @splat(0))));
    codec.finishHeader(&dg, h2);
    // RTM_DELADDR 10.0.0.1/24 on 7.
    const h3 = try codec.appendHeader(gpa, &dg, RTM_DELADDR, 0, 0, 0);
    try codec.appendPadded(gpa, &dg, &.{ AF.INET, 24, 0, 0, 7, 0, 0, 0 });
    try codec.appendAttr(gpa, &dg, ifa_local, &.{ 10, 0, 0, 1 });
    codec.finishHeader(&dg, h3);
    // A NEWADDR carrying no address: the parser's degenerate entry → skipped.
    const h4 = try codec.appendHeader(gpa, &dg, RTM_NEWADDR, 0, 0, 0);
    try codec.appendPadded(gpa, &dg, &.{ AF.INET, 24, 0, 0, 7, 0, 0, 0 });
    codec.finishHeader(&dg, h4);
    // RTM_DELLINK for ifindex 8: a removal, not an addition.
    const h6 = try codec.appendHeader(gpa, &dg, RTM_DELLINK, 0, 0, 0);
    try appendIfinfomsg(gpa, &dg, 8, 0, 0);
    codec.finishHeader(&dg, h6);
    // RTM_DELRULE priority 5.
    const h5 = try codec.appendHeader(gpa, &dg, RTM_DELRULE, 0, 0, 0);
    try codec.appendPadded(gpa, &dg, &.{ AF.INET, 0, 0, 0, 100, 0, 0, 1, 0, 0, 0, 0 });
    try codec.appendAttrU32(gpa, &dg, FRA.PRIORITY, 5);
    codec.finishHeader(&dg, h5);

    var it = EventIterator.init(dg.items);
    const e1 = (try it.next()).?;
    try testing.expectEqualStrings("zv0", e1.link_new.name());
    try testing.expectEqual(@as(u32, 7), e1.link_new.index);
    const e2 = (try it.next()).?;
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 1 }, e2.addr_del.bytes());
    const e3 = (try it.next()).?;
    try testing.expectEqual(@as(u32, 8), e3.link_del.index);
    const e4 = (try it.next()).?;
    try testing.expectEqual(@as(u32, 5), e4.rule_del.priority);
    try testing.expect((try it.next()) == null);

    // A malformed event is an error, not silently skipped.
    var bad: std.ArrayList(u8) = .empty;
    defer bad.deinit(gpa);
    const hb = try codec.appendHeader(gpa, &bad, RTM_NEWLINK, 0, 0, 0);
    try codec.appendPadded(gpa, &bad, &.{ 0, 0, 0, 0 }); // ifinfomsg cut short
    codec.finishHeader(&bad, hb);
    var bit = EventIterator.init(bad.items);
    try testing.expectError(error.Truncated, bit.next());
}

test "integration: an rtnetlink monitor socket opens without privilege" {
    // `ip monitor` runs as any user: rtnetlink lets unprivileged sockets
    // join its multicast groups. A refusal here would make openMonitor
    // useless for the daemons it exists for.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var m = try Socket.openMonitor(testing.allocator, try rtnlGroupMask(&.{
        RTNLGRP.LINK, RTNLGRP.IPV4_IFADDR, RTNLGRP.IPV6_IFADDR, RTNLGRP.IPV4_ROUTE, RTNLGRP.NEIGH,
    }));
    m.close();
}

test "integration (netns): veth/vlan kind data, rules, lo stats and link events" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const rc = linux.fork();
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        else => return error.SkipZigTest,
    }
    if (rc == 0) {
        var code: u8 = netns_skip;
        if (enterNetns()) {
            if (netnsCoreRoundTrip()) |_| {
                code = 0;
            } else |err| {
                code = switch (err) {
                    error.AccessDenied => netns_skip,
                    else => netns_fail,
                };
            }
        }
        linux.exit_group(code);
    }
    const pid: i32 = @intCast(rc);
    var status: u32 = 0;
    while (true) {
        const wrc = linux.waitpid(pid, @ptrCast(&status), 0);
        switch (linux.errno(wrc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.TestUnexpectedResult,
        }
    }
    if (status & 0x7f != 0) return error.TestChildKilledBySignal;
    switch (@as(u8, @truncate(status >> 8))) {
        0 => {},
        netns_skip => {
            if (verboseSkip()) std.debug.print("SKIPPED (netns core round-trip): no netns here\n", .{});
            return error.SkipZigTest;
        },
        else => return error.TestNetnsRoundTripFailed,
    }
}

fn netnsCoreRoundTrip() !void {
    netnsStep("Socket.open");
    var nl = try Socket.open(std.heap.page_allocator); // global-alloc-ok: fork()'d child of a netns integration test
    defer nl.close();
    return netnsCoreOn(&nl) catch |err| {
        netnsReport("veth/vlan/rule/stats/events", err, &nl);
        return err;
    };
}

fn netnsCoreOn(nl: *Socket) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: fork()'d child of a netns integration test

    // Subscribe BEFORE the changes, so their notifications are queued.
    netnsStep("openMonitor");
    var mon = try Socket.openMonitor(gpa, try rtnlGroupMask(&.{ RTNLGRP.LINK, RTNLGRP.IPV4_RULE }));
    defer mon.close();
    try mon.setRecvTimeout(2000);

    // 1. veth pair: both ends from one request.
    netnsStep("linkAdd(veth)");
    nl.linkAdd(.{ .name = "zv0", .kind = "veth", .kind_data = .{ .veth = .{ .peer = "zv1" } } }, .{}) catch |err| switch (err) {
        // No veth driver in this kernel: nothing below can run.
        error.NotSupported => return error.AccessDenied,
        else => return err,
    };
    const v0 = (try findLink(nl, "zv0")) orelse return error.TestVethMissing;
    const v1 = (try findLink(nl, "zv1")) orelse return error.TestVethPeerMissing;
    if (!std.mem.eql(u8, v0.kind(), "veth") or !std.mem.eql(u8, v1.kind(), "veth")) return error.TestVethKind;
    // Each end names the other as IFLA_LINK.
    if (v0.parent != v1.index or v1.parent != v0.index) return error.TestVethPeerIndex;

    // 2. an 802.1ad VLAN on zv0.
    netnsStep("linkAdd(vlan)");
    try nl.linkAdd(.{
        .name = "zv0.20",
        .kind = "vlan",
        .parent = v0.index,
        .kind_data = .{ .vlan = .{ .id = 20, .protocol = .dot1ad } },
    }, .{});
    const vl = (try findLink(nl, "zv0.20")) orelse return error.TestVlanMissing;
    if (!std.mem.eql(u8, vl.kind(), "vlan")) return error.TestVlanKind;
    if (vl.vlan_id != 20 or vl.vlan_protocol != 0x88a8) return error.TestVlanData;
    if (vl.parent != v0.index) return error.TestVlanParent;

    // 3. rules: add two, read them back, delete one by priority.
    netnsStep("ruleAdd");
    try nl.ruleAdd(.{ .src = &.{ 10, 0, 0, 0 }, .src_len = 8, .table = 100, .priority = 1000 }, .{});
    try nl.ruleAdd(.{ .family = AF.INET, .iifname = "zv0", .fwmark = 0x10, .table = 4000, .priority = 1001 }, .{});
    netnsStep("rules");
    var seen: u8 = 0;
    {
        const rs = try nl.rules(.{ .family = AF.INET });
        defer gpa.free(rs);
        for (rs) |r| switch (r.priority) {
            1000 => {
                if (r.table != 100 or r.src_len != 8 or r.srcBytes()[0] != 10) return error.TestRule1000;
                if (r.action != @backingInt(RuleAction.to_table)) return error.TestRuleAction;
                seen |= 1;
            },
            1001 => {
                // table 4000 > 255: it can only have come back via FRA_TABLE.
                if (r.table != 4000 or r.fwmark != 0x10 or !std.mem.eql(u8, r.iifname(), "zv0")) return error.TestRule1001;
                seen |= 2;
            },
            else => {},
        };
    }
    if (seen != 3) return error.TestRulesMissing;
    // The family filter reaches the kernel: an IPv6 rule stays out of an
    // AF_INET dump and shows up in an AF_INET6 one.
    try nl.ruleAdd(.{ .src = &(.{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0))), .src_len = 32, .table = 103, .priority = 1002 }, .{});
    {
        const r4 = try nl.rules(.{ .family = AF.INET });
        defer gpa.free(r4);
        for (r4) |r| if (r.priority == 1002) return error.TestRuleFamilyLeak;
        const r6 = try nl.rules(.{ .family = AF.INET6 });
        defer gpa.free(r6);
        var found6 = false;
        for (r6) |r| if (r.priority == 1002 and r.src_len == 32) {
            found6 = true;
        };
        if (!found6) return error.TestRule6Missing;
    }
    netnsStep("ruleDel");
    try nl.ruleDel(.{ .family = AF.INET, .priority = 1000 });
    {
        const rs = try nl.rules(.{ .family = AF.INET });
        defer gpa.free(rs);
        for (rs) |r| if (r.priority == 1000) return error.TestRuleNotDeleted;
    }

    // 4. stats: one datagram over lo shows up as tx AND rx on lo.
    netnsStep("lo stats");
    try nl.linkUp(1);
    const before = ((try findLink(nl, "lo")) orelse return error.TestNoLo).stats orelse return error.TestNoStats;
    {
        const fd_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(fd_rc) != .SUCCESS) return error.TestUdpSocket;
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);
        var sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 9), .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, 1 }) };
        if (linux.errno(linux.sendto(fd, "x", 1, 0, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS)
            return error.TestUdpSend;
    }
    const after = ((try findLink(nl, "lo")) orelse return error.TestNoLo).stats orelse return error.TestNoStats;
    // A loopback transmit is also a receive; 29 = IPv4 20 + UDP 8 + 1 byte.
    if (after.tx_packets < before.tx_packets + 1 or after.rx_packets < before.rx_packets + 1) return error.TestStatsPackets;
    if (after.tx_bytes < before.tx_bytes + 29) return error.TestStatsBytes;

    // 5. events: the monitor saw zv0's creation and the rule deletion.
    netnsStep("recvEvents");
    var saw_link = false;
    var saw_rule_del = false;
    var rounds: usize = 0;
    while (!(saw_link and saw_rule_del) and rounds < 64) : (rounds += 1) {
        var it = mon.recvEvents() catch |err| switch (err) {
            error.WouldBlock => break,
            else => return err,
        };
        while (try it.next()) |e| switch (e) {
            .link_new => |l| if (std.mem.eql(u8, l.name(), "zv0")) {
                saw_link = true;
            },
            .rule_del => |r| if (r.priority == 1000) {
                saw_rule_del = true;
            },
            else => {},
        };
    }
    if (!saw_link) return error.TestNoLinkEvent;
    if (!saw_rule_del) return error.TestNoRuleEvent;
}

test {
    _ = codec;
    _ = bridge;
    _ = ext;
    _ = @import("ext_test.zig");
    _ = @import("encap_test.zig");
    _ = @import("vf_test.zig");
    _ = fz;
    _ = @import("sweep_test.zig");
    _ = @import("mutation_test.zig");
}

// ── no-panic sweep wave GV (netlink): tests that need the private engines ───
// The public-API half lives in sweep_test.zig; these reach `collectDumpPass`
// and `recvDatagramLimit`, which are private.

test "collectDumpPass gives up after max_records payload messages, not after max_dump_messages datagrams (sweep NL-1)" {
    const rec_msg = cannedMessage(RTM_NEWADDR, codec.NLM_F_MULTI, 42, 7); // a record, but not the reply_type
    var t: ScriptedTransport = .{ .filler = &rec_msg, .pid = 7, .seq = 42 };
    const noop = struct {
        fn f(_: std.mem.Allocator, _: *std.ArrayList(Link), _: []const u8, _: void) DumpError!void {}
    }.f;
    var out: std.ArrayList(Link) = .empty;
    defer out.deinit(testing.allocator);
    try testing.expectError(error.TooManyMessages, collectDumpPass(
        Link,
        void,
        noop,
        testing.allocator,
        &t,
        &out,
        42,
        RTM_NEWLINK,
        {},
        10,
    ));
    // Ten records pass, the eleventh trips the cap: 11 one-message datagrams.
    try testing.expectEqual(@as(usize, 11), t.recvs);
}

test "the record cap is the delivered magnitude (sweep NL-1)" {
    try testing.expectEqual(@as(u32, 4194304), max_dump_records);
}

test "an oversize datagram is dropped from the queue, not left to poison every later receive (sweep NL-2)" {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS)
        return error.SkipZigTest;
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var sock: Socket = .{
        .gpa = testing.allocator,
        .fd = fds[0],
        .portid = 0,
        .seq = 0,
        .buf = try testing.allocator.alloc(u8, 16),
    };
    defer testing.allocator.free(sock.buf);
    const big: [64]u8 = @splat(0xab);
    try testing.expectEqual(@as(usize, 64), linux.write(fds[1], &big, big.len));
    try testing.expectError(error.MalformedReply, sock.recvDatagramLimit(32));
    // The queue must now be empty.
    var probe: [8]u8 = undefined;
    const rc = linux.recvfrom(fds[0], &probe, probe.len, linux.MSG.DONTWAIT, null, null);
    try testing.expectEqual(linux.E.AGAIN, linux.errno(rc));
}

// ── fix round (review GV-b): restart drain, item cap, owned request copy ────

/// A header-only message, or one with a 4-byte i32 payload (`code` non-null).
fn cannedWith(msg_type: u16, flags: u16, seq: u32, pid: u32, code: ?i32) [codec.header_len + 4]u8 {
    var m: [codec.header_len + 4]u8 = @splat(0);
    m[0..codec.header_len].* = cannedMessage(msg_type, flags, seq, pid);
    std.mem.writeInt(u32, m[0..4], m.len, native_endian);
    std.mem.writeInt(i32, m[codec.header_len..][0..4], code orelse 0, native_endian);
    return m;
}

/// A kernel that keeps an interrupted dump running: a request sent before the
/// previous dump's last datagram was delivered is answered with -EBUSY.
const BusyKernel = struct {
    dumps: []const []const []const u8,
    ndump: usize = 0,
    cur: []const []const u8 = &.{},
    pos: usize = 0,
    running: bool = false,
    cur_is_busy: bool = false,
    ebusy_hit: bool = false,
    busy_msg: [codec.header_len + 4]u8 = undefined,
    busy_script: [1][]const u8 = undefined,
    pid: u32,
    next: u32,
    requests: usize = 0,
    sent: [8]u32 = @splat(0),

    fn start(self: *BusyKernel, seq: u32) void {
        self.sent[self.requests] = seq;
        self.requests += 1;
        self.pos = 0;
        if (self.running) {
            self.ebusy_hit = true;
            self.cur_is_busy = true;
            self.busy_msg = cannedWith(codec.NLMSG_ERROR, 0, seq, self.pid, -16);
            self.busy_script = .{&self.busy_msg};
            self.cur = &self.busy_script;
        } else {
            self.cur_is_busy = false;
            self.cur = self.dumps[self.ndump];
            self.ndump += 1;
            self.running = true;
        }
    }
    fn nextSeq(self: *BusyKernel) u32 {
        self.next += 1;
        return self.next;
    }
    fn portId(self: *const BusyKernel) u32 {
        return self.pid;
    }
    fn captureExtAck(_: *BusyKernel, _: codec.Message) void {}
    fn send(self: *BusyKernel, req: []const u8) SendError!void {
        self.start(std.mem.readInt(u32, req[8..12], native_endian));
    }
    fn sendDumpRequest(self: *BusyKernel, _: u16, _: usize, _: u8) DumpError!u32 {
        const seq = self.nextSeq();
        self.start(seq);
        return seq;
    }
    fn recvDatagram(self: *BusyKernel) RecvError![]const u8 {
        if (self.pos >= self.cur.len) return error.RecvFailed;
        const d = self.cur[self.pos];
        self.pos += 1;
        if (self.pos == self.cur.len and !self.cur_is_busy) self.running = false;
        return d;
    }
};

test "a DUMP_INTR restart first drains the interrupted dump, else the kernel answers EBUSY (sweep REV-2)" {
    const intr = cannedWith(RTM_NEWLINK, codec.NLM_F_DUMP_INTR, 42, 7, null);
    const more = cannedWith(RTM_NEWLINK, codec.NLM_F_MULTI, 42, 7, null); // discarded
    const done1 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7, 0);
    const done2 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 43, 7, 0);
    const d1: []const []const u8 = &.{ &intr, &more, &done1 };
    const d2: []const []const u8 = &.{&done2};
    var k: BusyKernel = .{ .dumps = &.{ d1, d2 }, .pid = 7, .next = 41 };
    const got = try dumpOver(Link, parseLink, matchLink, testing.allocator, &k, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{});
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(usize, 0), got.len);
    try testing.expect(!k.ebusy_hit);
    try testing.expectEqual(@as(usize, 2), k.requests);
    try testing.expectEqual(@as(u32, 43), k.sent[1]);
}

test "the interrupted dump's terminating message may itself carry DUMP_INTR (sweep REV-2)" {
    const intr = cannedWith(RTM_NEWLINK, codec.NLM_F_DUMP_INTR, 42, 7, null);
    const done1 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, 42, 7, 0);
    const done2 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 43, 7, 0);
    const d1: []const []const u8 = &.{ &intr, &done1 };
    const d2: []const []const u8 = &.{&done2};
    var k: BusyKernel = .{ .dumps = &.{ d1, d2 }, .pid = 7, .next = 41 };
    const got = try dumpOver(Link, parseLink, matchLink, testing.allocator, &k, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{});
    defer testing.allocator.free(got);
    try testing.expect(!k.ebusy_hit);
    try testing.expectEqual(@as(usize, 2), k.requests);
}

test "an interrupted dump that ends in a DONE error returns that error (sweep REV-2)" {
    const intr = cannedWith(RTM_NEWLINK, codec.NLM_F_DUMP_INTR, 42, 7, null);
    const done1 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7, -12); // ENOMEM
    const d1: []const []const u8 = &.{ &intr, &done1 };
    var k: BusyKernel = .{ .dumps = &.{d1}, .pid = 7, .next = 41 };
    try testing.expectError(error.SystemResources, dumpOver(Link, parseLink, matchLink, testing.allocator, &k, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{}));
    try testing.expectEqual(@as(usize, 1), k.requests);
}

test "dumpCollectOver restarts on an owned copy: the caller's request is never written (sweep REV-6)" {
    const intr = cannedWith(RTM_NEWNEIGH, codec.NLM_F_DUMP_INTR, 42, 7, null);
    const done1 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7, 0);
    const done2 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 43, 7, 0);
    const d1: []const []const u8 = &.{ &intr, &done1 };
    const d2: []const []const u8 = &.{&done2};
    var k: BusyKernel = .{ .dumps = &.{ d1, d2 }, .pid = 7, .next = 42 };
    var request = cannedMessage(RTM_GETNEIGH, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, 42, 0);
    const original = request;
    const got = try dumpCollectOver(FdbEntry, collectFdb, testing.allocator, &k, &request, RTM_NEWNEIGH);
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &original, &request);
    try testing.expectEqual(@as(u32, 43), k.sent[1]); // ... yet the re-send carried the fresh seq
    try testing.expect(!k.ebusy_hit);
}

/// An all-zero `Link` (`Link.info` is a union, which `std.mem.zeroes` refuses).
const zero_link: Link = .{ .index = 0, .flags = 0, .hw_type = 0, .mtu = 0, .mac = null };

test "the record cap counts produced items, not only messages (sweep REV-4)" {
    const rec_msg = cannedMessage(RTM_NEWLINK, codec.NLM_F_MULTI, 42, 7);
    var t: ScriptedTransport = .{ .filler = &rec_msg, .pid = 7, .seq = 42 };
    const three = struct {
        fn f(a: std.mem.Allocator, out: *std.ArrayList(Link), _: []const u8, _: void) DumpError!void {
            for (0..3) |_| try out.append(a, zero_link);
        }
    }.f;
    var out: std.ArrayList(Link) = .empty;
    defer out.deinit(testing.allocator);
    try testing.expectError(error.TooManyMessages, collectDumpPass(Link, void, three, testing.allocator, &t, &out, 42, RTM_NEWLINK, {}, 10));
    // 3 items per message: the 4th message pushes the count to 12 > 10.
    try testing.expectEqual(@as(usize, 4), t.recvs);
}

// ── delta mutation audit GV-B: tests for the survivors ──────────────────────

fn nonblockingPair(fds: *[2]i32) !void {
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, fds)) != .SUCCESS)
        return error.SkipZigTest;
}

test "a datagram of exactly the ceiling is accepted, one past it is dropped (sweep audit GV-B1)" {
    var fds: [2]i32 = undefined;
    try nonblockingPair(&fds);
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var sock: Socket = .{ .gpa = testing.allocator, .fd = fds[0], .portid = 0, .seq = 0, .buf = try testing.allocator.alloc(u8, 16) };
    defer testing.allocator.free(sock.buf);
    const big: [64]u8 = @splat(0xab);
    try testing.expectEqual(@as(usize, 64), linux.write(fds[1], &big, big.len));
    // Accepted: the buffer grows and the datagram is read; a socketpair peer is
    // not a kernel sender, so it is skipped and the empty queue reports
    // WouldBlock — not MalformedReply.
    try testing.expectError(error.WouldBlock, sock.recvDatagramLimit(64));
    try testing.expect(sock.buf.len >= 64);
}

test "recvDatagramStrict grows its buffer for a datagram above the initial size (sweep audit GV-B2)" {
    var fds: [2]i32 = undefined;
    try nonblockingPair(&fds);
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var sock: Socket = .{ .gpa = testing.allocator, .fd = fds[0], .portid = 0, .seq = 0, .buf = try testing.allocator.alloc(u8, 16) };
    defer testing.allocator.free(sock.buf);
    const big: [20000]u8 = @splat(0xab);
    try testing.expectEqual(@as(usize, 20000), linux.write(fds[1], &big, big.len));
    try testing.expectError(error.WouldBlock, sock.recvDatagramStrict());
    try testing.expect(sock.buf.len >= 20000);
}

test "a dump of exactly max_records items is complete, one more trips the cap (sweep audit GV-B3)" {
    const rec_msg = cannedMessage(RTM_NEWLINK, codec.NLM_F_MULTI, 42, 7);
    const done = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7, 0);
    var script: [11][]const u8 = undefined;
    for (script[0..10]) |*s| s.* = &rec_msg;
    script[10] = &done;
    var t: ScriptedTransport = .{ .script = &script, .pid = 7, .seq = 42 };
    const one = struct {
        fn f(a: std.mem.Allocator, out: *std.ArrayList(Link), _: []const u8, _: void) DumpError!void {
            try out.append(a, zero_link);
        }
    }.f;
    var out: std.ArrayList(Link) = .empty;
    defer out.deinit(testing.allocator);
    try testing.expectEqual(DumpPass.done, try collectDumpPass(Link, void, one, testing.allocator, &t, &out, 42, RTM_NEWLINK, {}, 10));
    try testing.expectEqual(@as(usize, 10), out.items.len);
}

test "Filter.max_records: a dump of exactly the cap is complete, one more message is TooManyMessages" {
    var ok: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, ok[4..8], 1, native_endian);
    const gpa = testing.allocator;
    const m = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, &ok);
    defer gpa.free(m);
    const done = try lookupDatagram(gpa, codec.NLMSG_DONE, 42, 7, &.{});
    defer gpa.free(done);
    var script: [5][]const u8 = undefined;
    for (script[0..4]) |*x| x.* = m;
    script[4] = done;
    {
        var t: ScriptedTransport = .{ .script = &script, .pid = 7, .seq = 42 };
        const got = try dumpOver(Link, parseLink, matchLink, gpa, &t, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{ .max_records = 4 });
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 4), got.len);
    }
    {
        var t: ScriptedTransport = .{ .script = &script, .pid = 7, .seq = 42 };
        try testing.expectError(error.TooManyMessages, dumpOver(Link, parseLink, matchLink, gpa, &t, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{ .max_records = 3 }));
    }
    // Messages the client-side ifindex filter drops still count, as for the
    // default cap: 4 messages, none kept, cap 3.
    {
        var t: ScriptedTransport = .{ .script = &script, .pid = 7, .seq = 42 };
        try testing.expectError(error.TooManyMessages, dumpOver(Link, parseLink, matchLink, gpa, &t, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{ .max_records = 3, .ifindex = 99 }));
    }
    // null and a value above the default both mean the default.
    inline for (.{ @as(?u32, null), @as(?u32, std.math.maxInt(u32)) }) |cap| {
        var t: ScriptedTransport = .{ .script = &script, .pid = 7, .seq = 42 };
        const got = try dumpOver(Link, parseLink, matchLink, gpa, &t, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{ .max_records = cap });
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 4), got.len);
    }
}

test "the interrupted dump may end in an NLMSG_ERROR that carries DUMP_INTR (sweep audit GV-B4)" {
    const intr = cannedWith(RTM_NEWLINK, codec.NLM_F_DUMP_INTR, 42, 7, null);
    const ack1 = cannedWith(codec.NLMSG_ERROR, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, 42, 7, 0);
    const done2 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 43, 7, 0);
    const d1: []const []const u8 = &.{ &intr, &ack1 };
    const d2: []const []const u8 = &.{&done2};
    var k: BusyKernel = .{ .dumps = &.{ d1, d2 }, .pid = 7, .next = 41 };
    const got = try dumpOver(Link, parseLink, matchLink, testing.allocator, &k, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{});
    defer testing.allocator.free(got);
    try testing.expect(!k.ebusy_hit);
    try testing.expectEqual(@as(usize, 2), k.requests);
}

test "dumpCollectOver restarts twice on one owned copy, freeing it once (sweep audit GV-B5)" {
    const intr1 = cannedWith(RTM_NEWNEIGH, codec.NLM_F_DUMP_INTR, 42, 7, null);
    const done1 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7, 0);
    const intr2 = cannedWith(RTM_NEWNEIGH, codec.NLM_F_DUMP_INTR, 43, 7, null);
    const done2 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 43, 7, 0);
    const done3 = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 44, 7, 0);
    const d1: []const []const u8 = &.{ &intr1, &done1 };
    const d2: []const []const u8 = &.{ &intr2, &done2 };
    const d3: []const []const u8 = &.{&done3};
    var k: BusyKernel = .{ .dumps = &.{ d1, d2, d3 }, .pid = 7, .next = 42 };
    var request = cannedMessage(RTM_GETNEIGH, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, 42, 0);
    const got = try dumpCollectOver(FdbEntry, collectFdb, testing.allocator, &k, &request, RTM_NEWNEIGH);
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(usize, 3), k.requests);
    try testing.expectEqual(@as(u32, 44), k.sent[2]);
}

test "a flood of foreign datagrams ends the call after exactly max_foreign_datagrams + 1 of them (sweep GZ REV)" {
    // A socketpair peer is never a verified kernel sender (its address is
    // shorter than a sockaddr_nl), so every datagram written is foreign. An
    // unprivileged test cannot forge datagrams from a real AF_NETLINK peer
    // (EPERM), and no clock is needed here: all datagrams are queued before the
    // call, and the exact boundary is read off how many are LEFT afterwards.
    var fds: [2]i32 = undefined;
    try nonblockingPair(&fds);
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var sock: Socket = .{ .gpa = testing.allocator, .fd = fds[0], .portid = 0, .seq = 0, .buf = try testing.allocator.alloc(u8, 64) };
    defer testing.allocator.free(sock.buf);
    const total = max_foreign_datagrams + 3;
    const one: [8]u8 = @splat(0xab);
    for (0..total) |_| try testing.expectEqual(@as(usize, 8), linux.write(fds[1], &one, one.len));

    try testing.expectError(error.ForeignDatagramLimit, sock.recvDatagramStrict());
    // The cap consumed max_foreign_datagrams + 1 datagrams (64 skipped, the
    // 65th ended the call); the rest is still queued.
    var left: u32 = 0;
    var scratch: [8]u8 = undefined;
    while (linux.errno(linux.recvfrom(fds[0], &scratch, scratch.len, linux.MSG.DONTWAIT, null, null)) == .SUCCESS) left += 1;
    try testing.expectEqual(@as(u32, total - (max_foreign_datagrams + 1)), left);
    // The non-strict form reports the same condition as RecvFailed.
    for (0..max_foreign_datagrams + 1) |_| _ = linux.write(fds[1], &one, one.len);
    try testing.expectError(error.RecvFailed, sock.recvDatagram());
}

test "a foreign-datagram flood while waiting for an ACK is ForeignDatagramLimit, folded to RecvFailed by awaitAck (sweep audit GZ-B5)" {
    // Same socketpair seam as the recvDatagram test above: every datagram the
    // peer writes is foreign, so the ACK wait never sees a kernel reply.
    var fds: [2]i32 = undefined;
    try nonblockingPair(&fds);
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var sock: Socket = .{ .gpa = testing.allocator, .fd = fds[0], .portid = 0, .seq = 0, .buf = try testing.allocator.alloc(u8, 64) };
    defer testing.allocator.free(sock.buf);
    const one: [8]u8 = @splat(0xab);
    for (0..max_foreign_datagrams + 1) |_| try testing.expectEqual(@as(usize, 8), linux.write(fds[1], &one, one.len));
    try testing.expectError(error.ForeignDatagramLimit, sock.awaitAckStrict(1));
    for (0..max_foreign_datagrams + 1) |_| try testing.expectEqual(@as(usize, 8), linux.write(fds[1], &one, one.len));
    try testing.expectError(error.RecvFailed, sock.awaitAck(1));
}

// ── survey parity 2026-11-02: multipath, nexthops, kinds, lookups, rules ────
// Offline: every builder's bytes are read back through the module's own
// parsers (the layout is the kernel's UAPI; no iproute2 capture was taken for
// these, the live netns test below makes the kernel the judge).

fn linkRoundTrip(spec: LinkAddSpec) !Link {
    const req = try buildLinkAddRequest(testing.allocator, 1, (Create{}).flags(), spec);
    defer testing.allocator.free(req);
    return (try parseLink(req[codec.header_len..])).?;
}

test "routeAdd: multipath hops, metrics, tos and prefsrc build a message parseRoute reads back" {
    const gpa = testing.allocator;
    const req = try buildRouteRequest(gpa, 7, RTM_NEWROUTE, (Create{}).flags(), .{
        .dst = &.{ 10, 99, 0, 0 },
        .dst_prefixlen = 24,
        .prefsrc = &.{ 10, 20, 0, 1 },
        .tos = 4,
        .mtu = 1400,
        .advmss = 1360,
        .hoplimit = 9,
        .hops = &.{
            .{ .gateway = &.{ 10, 20, 0, 9 }, .oif = 3 },
            .{ .gateway = &.{ 10, 21, 0, 9 }, .weight = 3 },
        },
    });
    defer gpa.free(req);
    const r = (try parseRoute(req[codec.header_len..])).?;
    try testing.expectEqual(@as(u16, 2), r.hop_count);
    try testing.expectEqual(@as(usize, 2), r.hopSlice().len);
    try testing.expectEqual(@as(u32, 3), r.hops[0].oif);
    try testing.expectEqualSlices(u8, &.{ 10, 21, 0, 9 }, r.hops[1].gatewayBytes());
    try testing.expectEqual(@as(u16, 3), r.hops[1].weight);
    try testing.expectEqual(@as(u32, 1400), r.mtu);
    try testing.expectEqual(@as(u32, 1360), r.advmss);
    try testing.expectEqual(@as(u32, 9), r.hoplimit);
    try testing.expectEqual(@as(u8, 4), r.tos);
    try testing.expectEqualSlices(u8, &.{ 10, 20, 0, 1 }, r.prefsrcBytes());
    try testing.expectEqual(@as(u8, 0), r.gateway_len); // the hops carry the gateways
    try testing.expectEqual(@as(u32, 0), r.oif);
}

test "routeAdd: a hop-only IPv6 route derives its family, nhid-only routes carry RTA_NH_ID" {
    const gpa = testing.allocator;
    const gw6: [16]u8 = .{ 0xfe, 0x80 } ++ @as([13]u8, @splat(0)) ++ .{1};
    const a = try buildRouteRequest(gpa, 7, RTM_NEWROUTE, 0, .{ .hops = &.{.{ .gateway = &gw6, .oif = 2 }} });
    defer gpa.free(a);
    try testing.expectEqual(AF.INET6, (try parseRoute(a[codec.header_len..])).?.family);
    const b = try buildRouteRequest(gpa, 7, RTM_NEWROUTE, 0, .{ .dst = &.{ 10, 98, 0, 0 }, .dst_prefixlen = 24, .nhid = 77 });
    defer gpa.free(b);
    const r = (try parseRoute(b[codec.header_len..])).?;
    try testing.expectEqual(@as(u32, 77), r.nhid);
    try testing.expectEqual(@as(u16, 0), r.hop_count);
}

test "routeAdd: the three ways to name a nexthop never mix" {
    const gpa = testing.allocator;
    const dst: []const u8 = &.{ 10, 0, 0, 0 };
    const hop: []const HopSpec = &.{.{ .oif = 1 }};
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = dst, .hops = hop, .gateway = &.{ 10, 0, 0, 1 } }));
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = dst, .hops = hop, .oif = 2 }));
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = dst, .hops = hop, .nhid = 4 }));
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = dst, .nhid = 4, .oif = 2 }));
    try testing.expectError(error.RouteConflict, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = dst, .nhid = 4, .gateway = &.{ 10, 0, 0, 1 } }));
    // A hop of the wrong family against the destination.
    try testing.expectError(error.MixedFamilies, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{
        .dst = dst,
        .hops = &.{.{ .gateway = &(@as([16]u8, @splat(1))) }},
    }));
    try testing.expectError(error.InvalidHop, buildRouteRequest(gpa, 1, RTM_NEWROUTE, 0, .{ .dst = dst, .hops = &.{.{}} }));
}

test "parseRoute: a malformed RTA_MULTIPATH or RTA_METRICS leaves those fields unset, the record survives" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var fixed: [rtmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET;
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttrU32(gpa, &list, RTA.PRIORITY, 77);
    try codec.appendAttr(gpa, &list, RTA.MULTIPATH, &.{ 64, 0, 0, 0, 1, 0, 0, 0 });
    var r = (try parseRoute(list.items)).?;
    try testing.expectEqual(@as(u16, 0), r.hop_count);
    try testing.expectEqual(@as(u32, 77), r.priority);
    list.shrinkRetainingCapacity(rtmsg_len);
    try codec.appendAttr(gpa, &list, RTA.METRICS, &.{ 6, 0, 2, 0, 1, 2, 0, 0 });
    try codec.appendAttrU32(gpa, &list, RTA.NH_ID, 9);
    r = (try parseRoute(list.items)).?;
    try testing.expectEqual(@as(u32, 0), r.mtu);
    try testing.expectEqual(@as(u32, 9), r.nhid);
    // Malformed framing of the attribute list itself still fails.
    list.shrinkRetainingCapacity(rtmsg_len);
    try list.appendSlice(gpa, &.{ 200, 0, 1, 0 });
    try testing.expectError(error.Truncated, parseRoute(list.items));
}

test "routeGet/linkByName: the lookups are plain requests, not dumps" {
    const gpa = testing.allocator;
    const g = try buildRouteGetRequest(gpa, 3, .{ .dst = &.{ 192, 0, 2, 1 }, .src = &.{ 10, 0, 0, 1 }, .oif = 4, .mark = 0x20 });
    defer gpa.free(g);
    var mi: codec.MessageIterator = .{ .buf = g };
    const m = (try mi.next()).?;
    try testing.expectEqual(RTM_GETROUTE, m.type);
    try testing.expectEqual(codec.NLM_F_REQUEST, m.flags); // no NLM_F_DUMP, no ACK
    try testing.expectEqual(@as(u8, 32), m.payload[1]); // host route: dst_len
    try testing.expectEqual(@as(u8, 32), m.payload[2]); // src_len
    var it: codec.AttrIterator = .{ .buf = m.payload[rtmsg_len..] };
    try testing.expectEqual(RTA.DST, (try it.next()).?.type);
    try testing.expectEqual(RTA.SRC, (try it.next()).?.type);
    try testing.expectEqual(@as(u32, 4), try (try it.next()).?.asU32());
    try testing.expectEqual(@as(u32, 0x20), try (try it.next()).?.asU32());
    try testing.expectEqual(@as(?codec.Attr, null), try it.next());

    const v6 = try buildRouteGetRequest(gpa, 3, .{ .dst = &(@as([16]u8, @splat(2))) });
    defer gpa.free(v6);
    try testing.expectEqual(@as(u8, 128), v6[codec.header_len + 1]);
    try testing.expectError(error.MixedFamilies, buildRouteGetRequest(gpa, 3, .{ .dst = &.{ 1, 1, 1, 1 }, .src = &(@as([16]u8, @splat(2))) }));
    try testing.expectError(error.InvalidAddressLength, buildRouteGetRequest(gpa, 3, .{ .dst = &.{ 1, 1 } }));

    const l = try buildLinkGetRequest(gpa, 4, 0, "eth0");
    defer gpa.free(l);
    try testing.expectEqual(codec.NLM_F_REQUEST, std.mem.readInt(u16, l[6..8], native_endian));
    try testing.expectEqualSlices(u8, "eth0\x00", l[codec.header_len + ifinfomsg_len + 4 ..][0..5]);
    const li = try buildLinkGetRequest(gpa, 4, 9, null);
    defer gpa.free(li);
    try testing.expectEqual(@as(usize, codec.header_len + ifinfomsg_len), li.len);
    try testing.expectEqual(@as(u32, 9), std.mem.readInt(u32, li[codec.header_len + 4 ..][0..4], native_endian));
    try testing.expectError(error.InvalidName, buildLinkGetRequest(gpa, 4, 0, ""));
    const n128: [altifnamsiz]u8 = @splat('n'); // a link is found by an alternative name of up to 127 bytes
    try testing.expectError(error.InvalidName, buildLinkGetRequest(gpa, 4, 0, &n128));
}

test "linkAdd: vxlan keeps its lower device in its own data, macvlan at the top level" {
    const vx = try linkRoundTrip(.{
        .name = "vx0",
        .kind = "vxlan",
        .parent = 9,
        .kind_data = .{ .vxlan = .{ .vni = 42, .port = 4789, .local = &.{ 10, 0, 0, 1 }, .group = &.{ 10, 0, 0, 2 } } },
    });
    try testing.expectEqualStrings("vxlan", vx.kind());
    try testing.expectEqual(@as(u32, 0), vx.parent); // no top-level IFLA_LINK
    try testing.expectEqual(@as(u32, 9), vx.info.vxlan.link);
    try testing.expectEqual(@as(u32, 42), vx.info.vxlan.vni);
    try testing.expectEqual(@as(u16, 4789), vx.info.vxlan.port);

    const mv = try linkRoundTrip(.{ .name = "mv0", .kind = "macvtap", .parent = 4, .kind_data = .{ .macvlan = .{ .mode = .bridge } } });
    try testing.expectEqualStrings("macvtap", mv.kind());
    try testing.expectEqual(@as(u32, 4), mv.parent);
    try testing.expectEqual(@as(u32, 4), mv.info.macvlan.mode);

    const iv = try linkRoundTrip(.{ .name = "iv0", .kind = "ipvlan", .parent = 4, .kind_data = .{ .ipvlan = .{ .mode = .l3 } } });
    try testing.expectEqual(@as(u16, 1), iv.info.ipvlan.mode);
    const vrf = try linkRoundTrip(.{ .name = "vrf0", .kind = "vrf", .kind_data = .{ .vrf = .{ .table = 100 } } });
    try testing.expectEqual(@as(u32, 100), vrf.info.vrf.table);
    const bond = try linkRoundTrip(.{ .name = "bond0", .kind = "bond", .kind_data = .{ .bond = .{ .mode = .active_backup, .miimon = 100 } } });
    try testing.expectEqual(@as(u8, 1), bond.info.bond.mode);
    const gre = try linkRoundTrip(.{ .name = "gre0", .kind = "gretap", .parent = 2, .kind_data = .{ .gre = .{ .remote = &.{ 10, 0, 0, 2 }, .okey = 5 } } });
    try testing.expectEqual(@as(u32, 2), gre.info.gre.link);
    try testing.expectEqual(@as(u32, 5), gre.info.gre.okey);
    const ip = try linkRoundTrip(.{ .name = "ipip0", .kind = "ipip", .kind_data = .{ .iptun = .{ .local = &.{ 1, 2, 3, 4 } } } });
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, ip.info.iptun.local.bytes());
    const gn = try linkRoundTrip(.{ .name = "gn0", .kind = "geneve", .kind_data = .{ .geneve = .{ .vni = 3 } } });
    try testing.expectEqual(@as(u32, 3), gn.info.geneve.vni);
    // The raw escape hatch: a kind this module has no type for.
    const raw = try linkRoundTrip(.{ .name = "x0", .kind = "ip6erspan", .kind_data = .{ .raw = &.{.{ .attr_type = 1, .data = &.{ 0x12, 0xb5 } }} } });
    try testing.expectEqualStrings("ip6erspan", raw.kind());
    try testing.expectEqual(KindInfo.none, raw.info);
}

test "linkAdd: IPv6 tunnel, vti, xfrm, bareudp and netkit kinds check their kind and their lower device" {
    const gpa = testing.allocator;
    const f = (Create{}).flags();
    try testing.expectError(error.KindDataMismatch, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "gre", .kind_data = .{ .ip6gre = .{} } }));
    try testing.expectError(error.KindDataMismatch, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "ip6tnl", .kind_data = .{ .vti = .{} } }));
    try testing.expectError(error.KindDataMismatch, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "netkit", .kind_data = .{ .bareudp = .{ .port = 1, .ethertype = 2 } } }));
    try testing.expectError(error.ParentRequired, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "xfrm", .kind_data = .{ .xfrm = .{ .if_id = 1 } } }));

    // The lower device travels in the data, never as a top-level IFLA_LINK.
    const g = try linkRoundTrip(.{ .name = "g6", .kind = "ip6gre", .parent = 9, .kind_data = .{ .ip6gre = .{ .ttl = 3 } } });
    try testing.expectEqual(@as(u32, 0), g.parent);
    try testing.expectEqual(@as(u32, 9), g.info.ip6gre.link);
    const t = try linkRoundTrip(.{ .name = "t6", .kind = "ip6tnl", .parent = 8, .kind_data = .{ .ip6tnl = .{ .proto = .ipip6 } } });
    try testing.expectEqual(@as(u32, 8), t.info.ip6tnl.link);
    try testing.expectEqual(@as(u8, 4), t.info.ip6tnl.proto);
    const v = try linkRoundTrip(.{ .name = "v6", .kind = "vti6", .parent = 7, .kind_data = .{ .vti = .{ .ikey = 1 } } });
    try testing.expectEqual(@as(u32, 7), v.info.vti.link);
    try testing.expectEqual(@as(u32, 0), v.parent);
    const x = try linkRoundTrip(.{ .name = "x0", .kind = "xfrm", .parent = 6, .kind_data = .{ .xfrm = .{ .if_id = 5 } } });
    try testing.expectEqual(@as(u32, 0), x.parent);
    try testing.expectEqual(@as(u32, 6), x.info.xfrm.link);
    const n = try linkRoundTrip(.{ .name = "n0", .kind = "netkit", .kind_data = .{ .netkit = .{ .mode = .l2, .headroom = 4 } } });
    try testing.expectEqual(@as(u16, 4), n.info.netkit.headroom);
    // vti takes 4-byte addresses, vti6 16-byte ones; the kernel itself accepts
    // 16 bytes for "vti" and reads four of them, so the builder refuses.
    const a4: []const u8 = &.{ 10, 0, 0, 1 };
    const a6: []const u8 = &(@as([16]u8, @splat(1)));
    for ([_]ext.Vti{ .{ .local = a6, .remote = a6 }, .{ .local = a6 }, .{ .remote = a6 } }) |bad|
        try testing.expectError(error.InvalidAddressLength, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "vti", .kind_data = .{ .vti = bad } }));
    for ([_]ext.Vti{ .{ .local = a4, .remote = a4 }, .{ .local = a4 }, .{ .remote = a4 } }) |bad|
        try testing.expectError(error.InvalidAddressLength, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "vti6", .kind_data = .{ .vti = bad } }));
    const ok4 = try linkRoundTrip(.{ .name = "a", .kind = "vti", .kind_data = .{ .vti = .{ .local = a4 } } });
    try testing.expectEqual(@as(u8, 4), ok4.info.vti.local.len);
    const ok6 = try linkRoundTrip(.{ .name = "a", .kind = "vti6", .kind_data = .{ .vti = .{ .remote = a6 } } });
    try testing.expectEqual(@as(u8, 16), ok6.info.vti.remote.len);
    // ifb / vcan: no data at all.
    const ifb = try linkRoundTrip(.{ .name = "ifb0", .kind = "ifb" });
    try testing.expectEqualStrings("ifb", ifb.kind());
    try testing.expectEqual(KindInfo.none, ifb.info);
}

test "linkAdd: kind data must match the kind, lower-device kinds need a parent" {
    const gpa = testing.allocator;
    const f = (Create{}).flags();
    try testing.expectError(error.KindDataMismatch, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "vxlan", .kind_data = .{ .vrf = .{ .table = 1 } } }));
    try testing.expectError(error.KindDataMismatch, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "dummy", .kind_data = .{ .bond = .{} } }));
    try testing.expectError(error.ParentRequired, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "macvlan", .kind_data = .{ .macvlan = .{} } }));
    try testing.expectError(error.ParentRequired, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "ipvlan", .kind_data = .{ .ipvlan = .{} } }));
    try testing.expectError(error.InvalidKindData, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "vrf", .kind_data = .{ .vrf = .{ .table = 0 } } }));
    // A macvlan with no mode sends no data at all, like `ip link add … type macvlan`.
    const bare = try linkRoundTrip(.{ .name = "mv1", .kind = "macvlan", .parent = 1, .kind_data = .{ .macvlan = .{} } });
    try testing.expectEqual(KindInfo.none, bare.info);
}

test "bridgeAdd: the extra IFLA_BR options read back from the device's own info" {
    const gpa = testing.allocator;
    const req = try bridge.buildBridgeAddRequest(gpa, 1, (Create{}).flags(), .{
        .name = "br0",
        .forward_delay = 1500,
        .hello_time = 300,
        .max_age = 2500,
        .ageing_time = 20000,
        .priority = 4096,
        .vlan_filtering = true,
        .vlan_protocol = 0x88a8,
        .group_fwd_mask = 8,
        .mcast_snooping = false,
        .mcast_querier = true,
        .vlan_default_pvid = 7,
    });
    defer gpa.free(req);
    const l = (try parseLink(req[codec.header_len..])).?;
    const b = l.info.bridge;
    try testing.expectEqual(@as(u32, 1500), b.forward_delay);
    try testing.expectEqual(@as(u32, 300), b.hello_time);
    try testing.expectEqual(@as(u32, 2500), b.max_age);
    try testing.expectEqual(@as(u32, 20000), b.ageing_time);
    try testing.expectEqual(@as(u16, 4096), b.priority);
    try testing.expect(b.vlan_filtering);
    try testing.expectEqual(@as(u16, 0x88a8), b.vlan_protocol);
    try testing.expectEqual(@as(u16, 8), b.group_fwd_mask);
    try testing.expect(!b.mcast_snooping);
    try testing.expect(b.mcast_querier);
    try testing.expectEqual(@as(u16, 7), b.vlan_default_pvid);
}

test "ruleAdd: the extra selectors round-trip, goto implies its action" {
    const gpa = testing.allocator;
    const req = try buildRuleRequest(gpa, 1, RTM_NEWRULE, (Create{}).flags(), .{
        .src = &.{ 10, 50, 0, 0 },
        .src_len = 16,
        .table = 120,
        .priority = 2000,
        .tos = 4,
        .protocol = 12,
        .ipproto = 6,
        .sport = .{ .start = 1000, .end = 2000 },
        .dport = .{ .start = 80, .end = 80 },
        .uidrange = .{ .start = 1000, .end = 2000 },
        .suppress_prefixlength = 0,
        .suppress_ifgroup = 3,
        .l3mdev = true,
    });
    defer gpa.free(req);
    const r = (try parseRule(req[codec.header_len..])).?;
    try testing.expectEqual(@as(u8, 4), r.tos);
    try testing.expectEqual(@as(u8, 12), r.protocol);
    try testing.expectEqual(@as(u8, 6), r.ipproto);
    try testing.expectEqual(PortRange{ .start = 1000, .end = 2000 }, r.sport.?);
    try testing.expectEqual(PortRange{ .start = 80, .end = 80 }, r.dport.?);
    try testing.expectEqual(UidRange{ .start = 1000, .end = 2000 }, r.uid_range.?);
    try testing.expectEqual(@as(u32, 0), r.suppress_prefixlen.?);
    try testing.expectEqual(@as(u32, 3), r.suppress_ifgroup.?);
    try testing.expect(r.l3mdev);
    try testing.expectEqual(@as(u8, @backingInt(RuleAction.to_table)), r.action);

    const g = try buildRuleRequest(gpa, 1, RTM_NEWRULE, 0, .{ .family = AF.INET, .priority = 2001, .goto = 2005 });
    defer gpa.free(g);
    const gr = (try parseRule(g[codec.header_len..])).?;
    try testing.expectEqual(@as(u8, @backingInt(RuleAction.goto)), gr.action);
    try testing.expectEqual(@as(u32, 2005), gr.goto.?);
    // A delete sends "any" even with a goto selector.
    const d = try buildRuleRequest(gpa, 1, RTM_DELRULE, 0, .{ .family = AF.INET, .goto = 2005 });
    defer gpa.free(d);
    try testing.expectEqual(@as(u8, 0), (try parseRule(d[codec.header_len..])).?.action);
    // An unset selector adds nothing (the old requests are byte-for-byte unchanged).
    const plain = try buildRuleRequest(gpa, 1, RTM_NEWRULE, 0, .{ .family = AF.INET, .table = 5 });
    defer gpa.free(plain);
    try testing.expectEqual(@as(usize, codec.header_len + fib_rule_hdr_len), plain.len);
}

test "ruleAdd: an inverted port or uid range is refused, hostile ranges are errors" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidRange, buildRuleRequest(gpa, 1, RTM_NEWRULE, 0, .{ .family = AF.INET, .sport = .{ .start = 9, .end = 8 } }));
    try testing.expectError(error.InvalidRange, buildRuleRequest(gpa, 1, RTM_NEWRULE, 0, .{ .family = AF.INET, .dport = .{ .start = 9, .end = 8 } }));
    try testing.expectError(error.InvalidRange, buildRuleRequest(gpa, 1, RTM_NEWRULE, 0, .{ .family = AF.INET, .uidrange = .{ .start = 2, .end = 1 } }));
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var fixed: [fib_rule_hdr_len]u8 = @splat(0);
    fixed[0] = AF.INET;
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttr(gpa, &list, FRA.UID_RANGE, &.{ 1, 2, 3 });
    try codec.appendAttr(gpa, &list, FRA.SPORT_RANGE, &.{ 1, 2 });
    try codec.appendAttr(gpa, &list, FRA.GOTO, &.{1});
    const r = (try parseRule(list.items)).?; // extra detail: wrong widths leave the fields unset
    try testing.expect(r.uid_range == null and r.sport == null and r.goto == null);
}

test "addressAdd: lifetimes travel as IFA_CACHEINFO and read back" {
    const gpa = testing.allocator;
    const base: AddressSpec = .{ .ifindex = 2, .local = &.{ 10, 20, 0, 1 }, .prefixlen = 24 };
    var s = base;
    s.preferred_lft = 1800;
    s.valid_lft = 3600;
    const req = try buildAddressRequest(gpa, 1, RTM_NEWADDR, 0, s);
    defer gpa.free(req);
    const a = (try parseAddress(req[codec.header_len..])).?;
    try testing.expectEqual(@as(u32, 1800), a.preferred_lft);
    try testing.expectEqual(@as(u32, 3600), a.valid_lft);
    // One lifetime alone leaves the other infinite.
    s.preferred_lft = null;
    const req2 = try buildAddressRequest(gpa, 1, RTM_NEWADDR, 0, s);
    defer gpa.free(req2);
    const a2 = (try parseAddress(req2[codec.header_len..])).?;
    try testing.expectEqual(infinite_lft, a2.preferred_lft);
    try testing.expectEqual(@as(u32, 3600), a2.valid_lft);
    // No lifetime: no attribute, byte-for-byte the old request.
    const req3 = try buildAddressRequest(gpa, 1, RTM_NEWADDR, 0, base);
    defer gpa.free(req3);
    try testing.expectEqual(@as(usize, 40), req3.len);
    try testing.expectEqual(infinite_lft, (try parseAddress(req3[codec.header_len..])).?.valid_lft);
    // A short IFA_CACHEINFO is an error.
    var fixed: [ifaddrmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttr(gpa, &list, ifa_local, &.{ 1, 2, 3, 4 });
    try codec.appendAttr(gpa, &list, ifa_cacheinfo, &.{ 1, 2, 3, 4 });
    const short = (try parseAddress(list.items)).?;
    try testing.expectEqual(infinite_lft, short.valid_lft);
}

test "linkSet: group, alias and namespace moves build, and still refuse an empty change" {
    const gpa = testing.allocator;
    const req = try buildLinkSetRequest(gpa, 1, 5, .{ .group = 7, .alias = "uplink", .netns_pid = 4242 });
    defer gpa.free(req);
    const l = (try parseLink(req[codec.header_len..])).?;
    try testing.expectEqual(@as(u32, 7), l.group);
    var it: codec.AttrIterator = .{ .buf = req[codec.header_len + ifinfomsg_len ..] };
    var saw_alias = false;
    var pid: u32 = 0;
    while (try it.next()) |a| switch (a.type) {
        IFLA_IFALIAS => {
            try testing.expectEqualStrings("uplink", a.asString());
            saw_alias = true;
        },
        IFLA_NET_NS_PID => pid = try a.asU32(),
        else => {},
    };
    try testing.expect(saw_alias);
    try testing.expectEqual(@as(u32, 4242), pid);

    // The fd wins over the pid when both are given, and is sent as a u32.
    const fdreq = try buildLinkSetRequest(gpa, 1, 5, .{ .netns_fd = 9, .netns_pid = 1 });
    defer gpa.free(fdreq);
    var it2: codec.AttrIterator = .{ .buf = fdreq[codec.header_len + ifinfomsg_len ..] };
    const a0 = (try it2.next()).?;
    try testing.expectEqual(IFLA_NET_NS_FD, a0.type);
    try testing.expectEqual(@as(u32, 9), try a0.asU32());
    try testing.expectEqual(@as(?codec.Attr, null), try it2.next());

    const clear = try buildLinkSetRequest(gpa, 1, 5, .{ .alias = "" });
    gpa.free(clear);
    const long: [256]u8 = @splat('a');
    try testing.expectError(error.InvalidName, buildLinkSetRequest(gpa, 1, 5, .{ .alias = &long }));
    try testing.expectError(error.NothingToChange, buildLinkSetRequest(gpa, 1, 5, .{}));
}

/// The `IFLA_INFO_DATA` payload of an `RTM_NEWLINK` message.
fn infoDataOf(msg: []const u8) !?[]const u8 {
    var it: codec.AttrIterator = .{ .buf = msg[codec.header_len + ifinfomsg_len ..] };
    while (try it.next()) |a| if (a.type & 0x3fff == ifla_linkinfo) {
        var inner = a.nested();
        while (try inner.next()) |b| if (b.type == IFLA_INFO.DATA) return b.data;
    };
    return null;
}

// iproute2 6.19.0, read off an `nlmon` device in `unshare -rn`:
//   ip link set dev d1 type dummy                (ifindex 14)
//   ip link set dev u1 type ipip ttl 9           (ifindex 13; `ip` sends every attribute)
const gold_set_dummy = "30000000100005000100000000000000000000000e0000000000000000000000100012000a00010064756d6d79000000";
const gold_set_ipip = "94000000100005008e57206b00000000000000000d000000000000000000000074001200090001006970697000000000640002000500090000000000080002000a000001080003000a00000205000a0001000000050005000000000005000400090000000800010000000000080014000000000006000f0001000000060010000000000006001100000000000600120000000000";

//   ip link set dev gre9 type gre ttl 32 dev dd0   (gre9 ifindex 13, dd0 ifindex 12, created with
//   local 10.0.0.1 remote 10.0.0.2 ttl 5 dev dd0; `ip` sends every attribute, IFLA_GRE_LINK first)
const gold_set_gre_dev = "a8000000100005000100000000000000000000000d00000000000000000000008800120008000100677265007c0002000800040000000000080005000000000006000200000000000600030000000000080006000a000001080007000a00000205000a00010000000500090000000000080001000c0000000500080020000000080014000000000006000e000000000006000f000000000006001000000000000600110000000000";

test "linkSet with kind data: kind_parent is the tunnel's IFLA_GRE_LINK (iproute2 6.19.0)" {
    const gpa = testing.allocator;
    const req = try buildLinkSetRequest(gpa, 1, 13, .{ .kind = "gre", .kind_parent = 12, .kind_data = .{ .gre = .{ .local = &.{ 10, 0, 0, 1 }, .remote = &.{ 10, 0, 0, 2 }, .ttl = 32 } } });
    defer gpa.free(req);
    var theirs: [gold_set_gre_dev.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&theirs, gold_set_gre_dev);
    // Type, flags, seq and the ifinfomsg's family/type/index equal `ip`'s.
    try testing.expectEqualSlices(u8, theirs[4..16], req[4..16]);
    const our_data = (try infoDataOf(req)).?;
    const their_data = (try infoDataOf(&theirs)).?;
    var n: usize = 0;
    var saw_link = false;
    var it: codec.AttrIterator = .{ .buf = our_data };
    while (try it.next()) |a| {
        n += 1;
        var jt: codec.AttrIterator = .{ .buf = their_data };
        var found = false;
        while (try jt.next()) |b| if (b.type == a.type and std.mem.eql(u8, a.data, b.data)) {
            found = true;
        };
        try testing.expect(found);
        if (a.type == ext.IFLA_GRE.LINK) {
            saw_link = true;
            try testing.expectEqual(@as(u32, 12), std.mem.readInt(u32, a.data[0..4], native_endian));
        }
    }
    try testing.expect(saw_link);
    try testing.expectEqual(@as(usize, 4), n);
    // Without it the request carries no link attribute: that is what unbinds the device.
    const bare = try buildLinkSetRequest(gpa, 1, 13, .{ .kind = "gre", .kind_data = .{ .gre = .{ .ttl = 32 } } });
    defer gpa.free(bare);
    var bt: codec.AttrIterator = .{ .buf = (try infoDataOf(bare)).? };
    while (try bt.next()) |a| try testing.expect(a.type != ext.IFLA_GRE.LINK);
    // Refusals: no kind, or a kind whose lower device is not in its data.
    try testing.expectError(error.KindDataMismatch, buildLinkSetRequest(gpa, 1, 13, .{ .kind_parent = 12 }));
    try testing.expectError(error.KindDataMismatch, buildLinkSetRequest(gpa, 1, 13, .{ .kind = "dummy", .kind_parent = 12 }));
    try testing.expectError(error.KindDataMismatch, buildLinkSetRequest(gpa, 1, 13, .{ .kind = "vlan", .kind_parent = 12, .kind_data = .{ .vlan = .{ .id = 5 } } }));
}

test "linkSet with kind data: `ip link set dev X type KIND …` (iproute2 6.19.0)" {
    const gpa = testing.allocator;
    // A change that is only a kind: byte-identical to `ip` (seq normalised to 1).
    const dummy = try buildLinkSetRequest(gpa, 1, 14, .{ .kind = "dummy" });
    defer gpa.free(dummy);
    var want: [gold_set_dummy.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, gold_set_dummy);
    try testing.expectEqualSlices(u8, &want, dummy);
    // With data: every attribute we send is one `ip` sends, byte for byte.
    const ipip = try buildLinkSetRequest(gpa, 1, 13, .{ .kind = "ipip", .kind_data = .{ .iptun = .{ .ttl = 9, .local = &.{ 10, 0, 0, 1 } } } });
    defer gpa.free(ipip);
    var theirs: [gold_set_ipip.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&theirs, gold_set_ipip);
    const our_data = (try infoDataOf(ipip)).?;
    const their_data = (try infoDataOf(&theirs)).?;
    var n: usize = 0;
    var it: codec.AttrIterator = .{ .buf = our_data };
    while (try it.next()) |a| {
        n += 1;
        var jt: codec.AttrIterator = .{ .buf = their_data };
        var found = false;
        while (try jt.next()) |b| if (b.type == a.type and std.mem.eql(u8, a.data, b.data)) {
            found = true;
        };
        try testing.expect(found);
    }
    try testing.expectEqual(@as(usize, 2), n);
    // A flag-only change keeps its mask discipline next to a kind.
    const up = try buildLinkSetRequest(gpa, 1, 14, .{ .up = true, .kind = "dummy" });
    gpa.free(up);
    // Refusals: data without a kind, data of another kind.
    try testing.expectError(error.KindDataMismatch, buildLinkSetRequest(gpa, 1, 14, .{ .kind_data = .{ .iptun = .{ .ttl = 1 } } }));
    try testing.expectError(error.KindDataMismatch, buildLinkSetRequest(gpa, 1, 14, .{ .kind = "gre", .kind_data = .{ .iptun = .{ .ttl = 1 } } }));
    try testing.expectError(error.InvalidName, buildLinkSetRequest(gpa, 1, 14, .{ .kind = "" }));
    // erspan data needs an erspan kind, and the erspan kind accepts it.
    try testing.expectError(error.KindDataMismatch, buildLinkSetRequest(gpa, 1, 14, .{ .kind = "gre", .kind_data = .{ .gre = .{ .erspan = .{ .version = 1 } } } }));
    try testing.expectError(error.KindDataMismatch, buildLinkSetRequest(gpa, 1, 14, .{ .kind = "ip6gre", .kind_data = .{ .ip6gre = .{ .erspan = .{ .version = 1 } } } }));
    const er = try buildLinkSetRequest(gpa, 1, 14, .{ .kind = "erspan", .kind_data = .{ .gre = .{ .erspan = .{ .version = 1, .index = 5 } } } });
    gpa.free(er);
    const er6 = try buildLinkSetRequest(gpa, 1, 14, .{ .kind = "ip6erspan", .kind_data = .{ .ip6gre = .{ .erspan = .{ .version = 2 } } } });
    gpa.free(er6);
    // A device creation with erspan data under the plain gre kind is refused likewise.
    try testing.expectError(error.KindDataMismatch, buildLinkAddRequest(gpa, 1, 0, .{ .name = "e0", .kind = "gre", .kind_data = .{ .gre = .{ .erspan = .{ .version = 1 } } } }));
    // linkAdd still sends the same bytes as before the kind block moved into
    // `appendLinkInfo`: a dummy is `ip link add name zdum0 type dummy`.
    const add = try buildLinkAddRequest(gpa, 1, 0, .{ .name = "zdum0", .kind = "dummy" });
    defer gpa.free(add);
    try testing.expect(std.mem.indexOf(u8, add, "dummy") != null);
}

test "parseLink: the added top-level attributes and a hostile kind data" {
    const gpa = testing.allocator;
    var fixed: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, fixed[4..8], 3, native_endian);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try codec.appendPadded(gpa, &list, &fixed);
    try codec.appendAttrU32(gpa, &list, IFLA_TXQLEN, 1000);
    try codec.appendAttrU32(gpa, &list, IFLA_GROUP, 2);
    try codec.appendAttrU32(gpa, &list, IFLA_NUM_TX_QUEUES, 8);
    try codec.appendAttrU32(gpa, &list, IFLA_NUM_RX_QUEUES, 4);
    try codec.appendAttrU32(gpa, &list, IFLA_MIN_MTU, 68);
    try codec.appendAttrU32(gpa, &list, IFLA_MAX_MTU, 9000);
    try codec.appendAttrU32(gpa, &list, IFLA_PROMISCUITY, 1);
    try codec.appendAttrU8(gpa, &list, IFLA_CARRIER, 1);
    try codec.appendAttrU16(gpa, &list, IFLA_HEADROOM, 96);
    try codec.appendAttrU16(gpa, &list, IFLA_TAILROOM, 32);
    try codec.appendAttrU32(gpa, &list, IFLA_MAX_PACING_OFFLOAD_HORIZON, 4_000_000_000);
    try codec.appendAttr(gpa, &list, IFLA_LINK_NETNSID, &std.mem.toBytes(@as(i32, -1)));
    const l = (try parseLink(list.items)).?;
    try testing.expectEqual(@as(u32, 1000), l.txqlen);
    try testing.expectEqual(@as(u32, 2), l.group);
    try testing.expectEqual(@as(u32, 8), l.num_tx_queues);
    try testing.expectEqual(@as(u32, 4), l.num_rx_queues);
    try testing.expectEqual(@as(u32, 68), l.min_mtu);
    try testing.expectEqual(@as(u32, 9000), l.max_mtu);
    try testing.expectEqual(@as(u32, 1), l.promiscuity);
    try testing.expectEqual(@as(?bool, true), l.carrier);
    try testing.expectEqual(@as(?i32, -1), l.link_netnsid);
    try testing.expectEqual(@as(?u16, 96), l.headroom);
    try testing.expectEqual(@as(?u16, 32), l.tailroom);
    try testing.expectEqual(@as(?u64, 4_000_000_000), l.max_pacing_offload_horizon);
    // The kernel sends the horizon in 8 bytes when 4 are too few.
    list.shrinkRetainingCapacity(ifinfomsg_len);
    try codec.appendAttr(gpa, &list, IFLA_MAX_PACING_OFFLOAD_HORIZON, &std.mem.toBytes(@as(u64, 1 << 40)));
    const wide = (try parseLink(list.items)).?;
    try testing.expectEqual(@as(?u64, 1 << 40), wide.max_pacing_offload_horizon);
    try testing.expectEqual(@as(?u16, null), wide.headroom);
    // Neither width: no value, which is not the same as 0 ("cannot pace").
    list.shrinkRetainingCapacity(ifinfomsg_len);
    try codec.appendAttrU16(gpa, &list, IFLA_MAX_PACING_OFFLOAD_HORIZON, 7);
    try testing.expectEqual(@as(?u64, null), (try parseLink(list.items)).?.max_pacing_offload_horizon);
    // A bad width on any of them is an error, as for the older attributes.
    list.shrinkRetainingCapacity(ifinfomsg_len);
    try codec.appendAttrU16(gpa, &list, IFLA_GROUP, 2);
    try testing.expectEqual(@as(u32, 0), (try parseLink(list.items)).?.group);
    // A vxlan whose VNI attribute is the wrong width keeps the record, `info` is .none.
    list.shrinkRetainingCapacity(ifinfomsg_len);
    const li = try codec.nestBegin(gpa, &list, IFLA_LINKINFO);
    try codec.appendAttrString(gpa, &list, IFLA_INFO.KIND, "vxlan");
    const d = try codec.nestBegin(gpa, &list, IFLA_INFO.DATA);
    try codec.appendAttrU16(gpa, &list, ext.IFLA_VXLAN.ID, 1);
    try codec.nestEnd(&list, d);
    try codec.nestEnd(&list, li);
    const vx = (try parseLink(list.items)).?;
    try testing.expectEqualStrings("vxlan", vx.kind());
    try testing.expectEqual(KindInfo.none, vx.info);
}

test "a dump with one link carrying a wrong-width info member returns every link" {
    const gpa = testing.allocator;
    var good: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, good[4..8], 1, native_endian);
    var bad_list: std.ArrayList(u8) = .empty;
    defer bad_list.deinit(gpa);
    std.mem.writeInt(i32, good[4..8], 2, native_endian);
    try codec.appendPadded(gpa, &bad_list, &good);
    const li = try codec.nestBegin(gpa, &bad_list, IFLA_LINKINFO);
    try codec.appendAttrString(gpa, &bad_list, IFLA_INFO.KIND, "bond");
    const d = try codec.nestBegin(gpa, &bad_list, IFLA_INFO.DATA);
    try codec.appendAttrU16(gpa, &bad_list, ext.IFLA_BOND.MIIMON, 1); // u32 expected
    try codec.nestEnd(&bad_list, d);
    try codec.nestEnd(&bad_list, li);
    try codec.appendAttr(gpa, &bad_list, IFLA_MIN_MTU, &.{ 1, 2 }); // u32 expected
    var ok1: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, ok1[4..8], 1, native_endian);
    var ok3 = ok1;
    std.mem.writeInt(i32, ok3[4..8], 3, native_endian);
    const m1 = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, &ok1);
    defer gpa.free(m1);
    const m2 = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, bad_list.items);
    defer gpa.free(m2);
    const m3 = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, &ok3);
    defer gpa.free(m3);
    const done = try lookupDatagram(gpa, codec.NLMSG_DONE, 42, 7, &.{});
    defer gpa.free(done);
    var t: ScriptedTransport = .{ .script = &.{ m1, m2, m3, done }, .pid = 7, .seq = 42 };
    const out = try dumpOver(Link, parseLink, matchLink, gpa, &t, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{});
    defer gpa.free(out);
    try testing.expectEqual(@as(usize, 3), out.len);
    try testing.expectEqual(@as(u32, 2), out[1].index);
    try testing.expectEqual(KindInfo.none, out[1].info);
    try testing.expectEqual(@as(u32, 0), out[1].min_mtu);
}

test "a dump with a malformed RTA_METRICS or RTA_MULTIPATH on one route returns every route" {
    const gpa = testing.allocator;
    var fixed: [rtmsg_len]u8 = @splat(0);
    fixed[0] = AF.INET;
    var l: std.ArrayList(u8) = .empty;
    defer l.deinit(gpa);
    try codec.appendPadded(gpa, &l, &fixed);
    try codec.appendAttr(gpa, &l, RTA.METRICS, &.{ 6, 0, 2, 0, 1, 2, 0, 0 });
    try codec.appendAttr(gpa, &l, RTA.MULTIPATH, &.{ 64, 0, 0, 0, 1, 0, 0, 0 });
    const a = try lookupDatagram(gpa, RTM_NEWROUTE, 42, 7, &fixed);
    defer gpa.free(a);
    const b = try lookupDatagram(gpa, RTM_NEWROUTE, 42, 7, l.items);
    defer gpa.free(b);
    const done = try lookupDatagram(gpa, codec.NLMSG_DONE, 42, 7, &.{});
    defer gpa.free(done);
    var t: ScriptedTransport = .{ .script = &.{ a, b, a, done }, .pid = 7, .seq = 42 };
    const out = try dumpOver(Route, parseRoute, matchRoute, gpa, &t, RTM_GETROUTE, RTM_NEWROUTE, rtmsg_len, .{});
    defer gpa.free(out);
    try testing.expectEqual(@as(usize, 3), out.len);
}

test "getOver: NLMSG_DONE or an unasked-for type ends the wait instead of blocking" {
    const gpa = testing.allocator;
    const done = try lookupDatagram(gpa, codec.NLMSG_DONE, 42, 7, &.{});
    defer gpa.free(done);
    var t: ScriptedTransport = .{ .script = &.{done}, .pid = 7, .seq = 42 };
    try testing.expectError(error.NotFound, getOver(Link, parseLink, &t, 42, RTM_NEWLINK));
    const odd = try lookupDatagram(gpa, RTM_NEWADDR, 42, 7, &.{});
    defer gpa.free(odd);
    var t2: ScriptedTransport = .{ .script = &.{odd}, .pid = 7, .seq = 42 };
    try testing.expectError(error.MalformedReply, getOver(Link, parseLink, &t2, 42, RTM_NEWLINK));
    try testing.expectEqual(@as(usize, 1), t2.recvs);
}

/// A `RTM_NEWLINK` payload: a zero `ifinfomsg`, `IFLA_NUM_VF` and one VF with
/// a MAC, for the `linkVfsOver` tests.
fn vfLinkPayload(gpa: std.mem.Allocator, num_vf: u32, vf_index: u32) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(gpa);
    try l.appendNTimes(gpa, 0, ifinfomsg_len);
    try codec.appendAttrU32(gpa, &l, vf.IFLA_NUM_VF, num_vf);
    try vf.appendVfInfoList(gpa, &l, .{ .vf = vf_index, .mac = &.{ 0, 1, 2, 3, 4, 5 } });
    return l.toOwnedSlice(gpa);
}

test "linkVfsOver: the reply of our sequence number decodes, foreign ones are skipped, one request goes out" {
    const gpa = testing.allocator;
    const payload = try vfLinkPayload(gpa, 3, 2);
    defer gpa.free(payload);
    const other_seq = try lookupDatagram(gpa, RTM_NEWLINK, 41, 7, payload);
    defer gpa.free(other_seq);
    const other_pid = try lookupDatagram(gpa, RTM_NEWLINK, 42, 8, payload);
    defer gpa.free(other_pid);
    const noop = try lookupDatagram(gpa, codec.NLMSG_NOOP, 42, 7, &.{});
    defer gpa.free(noop);
    const good = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, payload);
    defer gpa.free(good);
    var t: ScriptedTransport = .{ .script = &.{ other_seq, other_pid, noop, good }, .pid = 7, .seq = 42 };
    var l = try linkVfsOver(&t, gpa, 5, null);
    defer l.deinit(gpa);
    try testing.expectEqual(@as(u32, 3), l.num_vf);
    try testing.expectEqual(@as(usize, 1), l.vfs.len);
    try testing.expectEqual(@as(u32, 2), l.vfs[0].vf);
    try testing.expectEqual(@as(usize, 1), t.requests);
    try testing.expectEqual(@as(usize, 4), t.recvs);
}

test "linkVfsOver: errors, DONE, OVERRUN, short and broken payloads, an odd type" {
    const gpa = testing.allocator;
    const cases = [_]struct { t: u16, payload: []const u8, want: anyerror }{
        .{ .t = codec.NLMSG_ERROR, .payload = &.{ 0xed, 0xff, 0xff, 0xff }, .want = error.NoSuchDevice }, // -19 ENODEV
        .{ .t = codec.NLMSG_ERROR, .payload = &.{ 0xf3, 0xff, 0xff, 0xff }, .want = error.AccessDenied }, // -13 EACCES
        .{ .t = codec.NLMSG_ERROR, .payload = &.{ 0, 0, 0, 0 }, .want = error.NotFound }, // an ACK is not a link
        .{ .t = codec.NLMSG_ERROR, .payload = &.{ 1, 2 }, .want = error.MalformedReply },
        .{ .t = codec.NLMSG_DONE, .payload = &.{}, .want = error.NotFound },
        .{ .t = codec.NLMSG_OVERRUN, .payload = &.{}, .want = error.SystemResources },
        .{ .t = RTM_NEWLINK, .payload = &.{ 0, 0, 0 }, .want = error.MalformedReply }, // shorter than an ifinfomsg
        .{ .t = RTM_NEWADDR, .payload = &.{}, .want = error.MalformedReply },
    };
    for (cases) |c| {
        const d = try lookupDatagram(gpa, c.t, 42, 7, c.payload);
        defer gpa.free(d);
        var t: ScriptedTransport = .{ .script = &.{d}, .pid = 7, .seq = 42 };
        try testing.expectError(c.want, linkVfsOver(&t, gpa, 5, "x0"));
        try testing.expectEqual(@as(usize, 1), t.recvs);
    }
    // An attribute that overruns its frame is a malformed reply, not a partial list.
    var bad: [ifinfomsg_len + 4]u8 = @splat(0);
    std.mem.writeInt(u16, bad[ifinfomsg_len..][0..2], 200, native_endian);
    const d = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, &bad);
    defer gpa.free(d);
    var t: ScriptedTransport = .{ .script = &.{d}, .pid = 7, .seq = 42 };
    try testing.expectError(error.MalformedReply, linkVfsOver(&t, gpa, 5, null));
    // A bad name never reaches the wire.
    var t2: ScriptedTransport = .{ .script = &.{}, .pid = 7, .seq = 42 };
    const long: [16]u8 = @splat('a');
    try testing.expectError(error.InvalidName, linkVfsOver(&t2, gpa, 0, &long));
    try testing.expectEqual(@as(usize, 0), t2.requests);
}

test "linkVfsOver: an ifinfomsg alone is an empty list, one byte less is malformed" {
    const gpa = testing.allocator;
    const z: [ifinfomsg_len]u8 = @splat(0);
    const ok = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, &z);
    defer gpa.free(ok);
    var t: ScriptedTransport = .{ .script = &.{ok}, .pid = 7, .seq = 42 };
    var l = try linkVfsOver(&t, gpa, 5, null);
    defer l.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), l.vfs.len);
    try testing.expectEqual(@as(u32, 0), l.num_vf);
    const short = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, z[0 .. ifinfomsg_len - 1]);
    defer gpa.free(short);
    var t2: ScriptedTransport = .{ .script = &.{short}, .pid = 7, .seq = 42 };
    try testing.expectError(error.MalformedReply, linkVfsOver(&t2, gpa, 5, null));
}

test "linkVfs forgets the previous call's error code and extended-ACK text" {
    // No socket behind it (fd -1): the send fails, but the stale state of the
    // call before is already cleared by then.
    var buf: [0]u8 = .{};
    var s: Socket = .{ .gpa = testing.allocator, .fd = -1, .portid = 0, .seq = 0, .buf = &buf };
    s.ext_ack_len = 3;
    s.last_errno = -99;
    try testing.expect(std.meta.isError(s.linkVfs(5, null)));
    try testing.expectEqual(@as(i32, 0), s.lastErrorCode());
    try testing.expectEqual(@as(usize, 0), s.lastErrorMessage().len);
}

test "linkVfsOver: a kernel that never answers ends at the message budget" {
    const gpa = testing.allocator;
    const noop = try lookupDatagram(gpa, codec.NLMSG_NOOP, 42, 7, &.{});
    defer gpa.free(noop);
    var t: ScriptedTransport = .{ .filler = noop, .pid = 7, .seq = 42 };
    try testing.expectError(error.RecvFailed, linkVfsOver(&t, gpa, 5, null));
    try testing.expectEqual(@as(usize, max_await_messages), t.recvs);
}

/// A `ScriptedTransport` that counts extended-ACK captures.
const CountingTransport = struct {
    inner: ScriptedTransport,
    /// Read by `linkVfsOver` as the request's sequence number.
    seq: u32,
    ext_acks: usize = 0,
    fn nextSeq(self: *CountingTransport) u32 {
        return self.inner.nextSeq();
    }
    fn portId(self: *const CountingTransport) u32 {
        return self.inner.portId();
    }
    fn captureExtAck(self: *CountingTransport, _: codec.Message) void {
        self.ext_acks += 1;
    }
    fn send(self: *CountingTransport, m: []const u8) SendError!void {
        return self.inner.send(m);
    }
    fn recvDatagramStrict(self: *CountingTransport) StrictRecvError![]const u8 {
        return self.inner.recvDatagramStrict();
    }
};

test "linkVfsOver: receive errors are mapped, an error reply's extended ACK is captured once" {
    const gpa = testing.allocator;
    const cases = [_]struct { e: StrictRecvError, want: anyerror }{
        .{ .e = error.Overrun, .want = error.SystemResources },
        .{ .e = error.WouldBlock, .want = error.RecvFailed },
        .{ .e = error.ForeignDatagramLimit, .want = error.RecvFailed },
        .{ .e = error.RecvFailed, .want = error.RecvFailed },
    };
    for (cases) |c| {
        var t: ScriptedTransport = .{ .pid = 7, .seq = 42, .fail = c.e };
        try testing.expectError(c.want, linkVfsOver(&t, gpa, 5, null));
    }
    // An out-of-memory while decoding is OutOfMemory, never a malformed reply,
    // and nothing leaks whichever allocation fails (testing.allocator checks).
    const payload = try vfLinkPayload(gpa, 3, 2);
    defer gpa.free(payload);
    const good = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, payload);
    defer gpa.free(good);
    var idx: usize = 0;
    var saw_oom = false;
    while (idx < 12) : (idx += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = idx });
        var t: ScriptedTransport = .{ .script = &.{good}, .pid = 7, .seq = 42 };
        if (linkVfsOver(&t, fa.allocator(), 5, null)) |l| {
            var l2 = l;
            l2.deinit(fa.allocator());
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            saw_oom = true;
        }
    }
    try testing.expect(saw_oom);

    // An NLMSG_ERROR hands its extended ACK to the transport, exactly once.
    const e = try lookupDatagram(gpa, codec.NLMSG_ERROR, 42, 7, &.{ 0xed, 0xff, 0xff, 0xff });
    defer gpa.free(e);
    var ct: CountingTransport = .{ .inner = .{ .script = &.{e}, .pid = 7, .seq = 42 }, .seq = 42 };
    try testing.expectError(error.NoSuchDevice, linkVfsOver(&ct, gpa, 5, null));
    try testing.expectEqual(@as(usize, 1), ct.ext_acks);
}

/// One datagram of one message, for the scripted lookups.
fn lookupDatagram(gpa: std.mem.Allocator, msg_type: u16, seq: u32, pid: u32, payload: []const u8) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(gpa);
    const h = try codec.appendHeader(gpa, &l, msg_type, 0, seq, pid);
    try l.appendSlice(gpa, payload);
    codec.finishHeader(&l, h);
    return l.toOwnedSlice(gpa);
}

fn errPayload(code: i32) [20]u8 {
    var p: [20]u8 = @splat(0);
    std.mem.writeInt(i32, p[0..4], code, native_endian);
    return p;
}

test "getOver: the reply of the matching seq is parsed, foreign ones are skipped" {
    const gpa = testing.allocator;
    var ifi: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, ifi[4..8], 5, native_endian);
    const stale = try lookupDatagram(gpa, RTM_NEWLINK, 41, 7, &ifi);
    defer gpa.free(stale);
    const other = try lookupDatagram(gpa, RTM_NEWLINK, 42, 9, &ifi); // wrong portid
    defer gpa.free(other);
    const good = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, &ifi);
    defer gpa.free(good);
    var t: ScriptedTransport = .{ .script = &.{ stale, other, good }, .pid = 7, .seq = 42 };
    const l = try getOver(Link, parseLink, &t, 42, RTM_NEWLINK);
    try testing.expectEqual(@as(u32, 5), l.index);
    try testing.expectEqual(@as(usize, 3), t.recvs);
}

test "getOver: errno replies map like a write's, a bare ACK is NotFound, junk is MalformedReply" {
    const gpa = testing.allocator;
    const cases = [_]struct { code: i32, want: anyerror }{
        .{ .code = -19, .want = error.NoSuchDevice }, // ENODEV
        .{ .code = -101, .want = error.NetworkUnreachable }, // ENETUNREACH
        .{ .code = -1, .want = error.AccessDenied },
        .{ .code = 0, .want = error.NotFound },
    };
    for (cases) |c| {
        const p = errPayload(c.code);
        const d = try lookupDatagram(gpa, codec.NLMSG_ERROR, 42, 7, &p);
        defer gpa.free(d);
        var t: ScriptedTransport = .{ .script = &.{d}, .pid = 7, .seq = 42 };
        try testing.expectError(c.want, getOver(Link, parseLink, &t, 42, RTM_NEWLINK));
    }
    const short = try lookupDatagram(gpa, RTM_NEWLINK, 42, 7, &.{ 1, 2, 3 });
    defer gpa.free(short);
    var t: ScriptedTransport = .{ .script = &.{short}, .pid = 7, .seq = 42 };
    try testing.expectError(error.MalformedReply, getOver(Link, parseLink, &t, 42, RTM_NEWLINK));
    const ov = try lookupDatagram(gpa, codec.NLMSG_OVERRUN, 42, 7, &.{});
    defer gpa.free(ov);
    var t2: ScriptedTransport = .{ .script = &.{ov}, .pid = 7, .seq = 42 };
    try testing.expectError(error.Overrun, getOver(Link, parseLink, &t2, 42, RTM_NEWLINK));
}

test "getOver gives up instead of spinning when no reply ever comes" {
    const noop = cannedMessage(codec.NLMSG_NOOP, 0, 42, 7);
    var t: ScriptedTransport = .{ .filler = &noop, .pid = 7, .seq = 42 };
    try testing.expectError(error.TooManyMessages, getOver(Link, parseLink, &t, 42, RTM_NEWLINK));
    try testing.expectEqual(@as(usize, max_await_messages), t.recvs);
}

// ── live: the kernel judges (netns child, like the other round-trips) ───────

test "integration (netns): multipath, nexthop objects, lookups, link kinds, rule selectors, lifetimes" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const rc = linux.fork();
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        else => return error.SkipZigTest,
    }
    if (rc == 0) {
        var code: u8 = netns_skip;
        if (enterNetns()) {
            if (netnsParityRoundTrip()) |_| {
                code = 0;
            } else |err| {
                code = switch (err) {
                    error.AccessDenied => netns_skip,
                    else => netns_fail,
                };
            }
        }
        linux.exit_group(code);
    }
    const pid: i32 = @intCast(rc);
    var status: u32 = 0;
    while (true) {
        const wrc = linux.waitpid(pid, @ptrCast(&status), 0);
        switch (linux.errno(wrc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.TestUnexpectedResult,
        }
    }
    if (status & 0x7f != 0) return error.TestChildKilledBySignal;
    switch (@as(u8, @truncate(status >> 8))) {
        0 => {},
        netns_skip => {
            if (verboseSkip()) std.debug.print("SKIPPED (netns parity round-trip): no netns here\n", .{});
            return error.SkipZigTest;
        },
        else => return error.TestNetnsRoundTripFailed,
    }
}

fn netnsParityRoundTrip() !void {
    netnsStep("Socket.open");
    var nl = try Socket.open(std.heap.page_allocator); // global-alloc-ok: fork()'d child of a netns integration test
    defer nl.close();
    return netnsParityOn(&nl) catch |err| {
        netnsReport("multipath/nexthop/kinds/rules", err, &nl);
        return err;
    };
}

/// `linkAdd` that reports "this kernel has no such driver" as `false`.
fn tryLinkAdd(nl: *Socket, spec: LinkAddSpec) !bool {
    netnsStep(spec.kind);
    nl.linkAdd(spec, .{}) catch |err| switch (err) {
        error.NotSupported => return false,
        else => return err,
    };
    return true;
}

fn netnsParityOn(nl: *Socket) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: fork()'d child of a netns integration test

    // Two dummy devices with an address each, addresses with lifetimes.
    netnsStep("linkAdd(dummy)");
    for ([_][]const u8{ "g20", "g21" }) |n| {
        nl.linkAdd(.{ .name = n, .kind = "dummy", .up = true }, .{}) catch |err| switch (err) {
            error.NotSupported => return error.AccessDenied, // no dummy driver: nothing below can run
            else => return err,
        };
    }
    const d0 = (try findLink(nl, "g20")) orelse return error.TestNoDummy;
    const d1 = (try findLink(nl, "g21")) orelse return error.TestNoDummy;
    // `up` at creation is not always applied by the time the next request
    // arrives; nexthop objects insist the device is up.
    netnsStep("linkUp");
    try nl.linkUp(1); // a blackhole nexthop lives on lo, which a new namespace starts with down
    try nl.linkUp(d0.index);
    try nl.linkUp(d1.index);
    netnsStep("waitOperUp");
    try waitOperUp(nl, d0.index);
    try waitOperUp(nl, d1.index);
    netnsStep("linkVfs(dummy)");
    {
        // A dummy device has no VFs: the reply parses and the list is empty,
        // by name and by index, and an absent device is NoSuchDevice.
        var a = try nl.linkVfs(0, "g20");
        defer a.deinit(gpa);
        var b = try nl.linkVfs(d0.index, null);
        defer b.deinit(gpa);
        try testing.expectEqual(@as(u32, 0), a.num_vf);
        try testing.expectEqual(@as(usize, 0), b.vfs.len);
        try testing.expectError(error.NoSuchDevice, nl.linkVfs(0, "nonexist0"));
    }
    netnsStep("addressAdd(lifetimes)");
    try nl.addressAdd(.{ .ifindex = d0.index, .local = &.{ 10, 20, 0, 1 }, .prefixlen = 24, .preferred_lft = 1800, .valid_lft = 3600 }, .{});
    try nl.addressAdd(.{ .ifindex = d1.index, .local = &.{ 10, 21, 0, 1 }, .prefixlen = 24 }, .{});
    {
        const as = try nl.addresses(.{ .family = AF.INET, .ifindex = d0.index });
        defer gpa.free(as);
        var found = false;
        for (as) |a| if (std.mem.eql(u8, a.bytes(), &.{ 10, 20, 0, 1 })) {
            found = true;
            // The kernel counts them down: still within the requested window.
            if (a.valid_lft > 3600 or a.valid_lft < 3000) return error.TestValidLft;
            if (a.preferred_lft > 1800 or a.preferred_lft < 1200) return error.TestPreferredLft;
        };
        if (!found) return error.TestAddrMissing;
        const as1 = try nl.addresses(.{ .family = AF.INET, .ifindex = d1.index });
        defer gpa.free(as1);
        for (as1) |a| if (std.mem.eql(u8, a.bytes(), &.{ 10, 21, 0, 1 }) and a.valid_lft != infinite_lft) return error.TestInfiniteLft;
    }

    // Single-object lookups, group/alias changes.
    netnsStep("linkSet(group,alias)");
    try nl.linkSet(d0.index, .{ .group = 7, .alias = "uplink" });
    netnsStep("linkByName");
    const by_name = try nl.linkByName("g20");
    if (by_name.index != d0.index or by_name.group != 7) return error.TestLinkByName;
    const by_index = try nl.linkByIndex(d1.index);
    if (!std.mem.eql(u8, by_index.name(), "g21")) return error.TestLinkByIndex;
    if (nl.linkByName("g2-nope")) |_| return error.TestLinkByNameGhost else |err| if (err != error.NoSuchDevice) return err;

    // Multipath route with metrics, read back hop by hop.
    netnsStep("routeAdd(multipath)");
    try nl.routeAdd(.{
        .dst = &.{ 10, 99, 0, 0 },
        .dst_prefixlen = 24,
        .mtu = 1400,
        .hops = &.{
            .{ .gateway = &.{ 10, 20, 0, 9 }, .oif = d0.index },
            .{ .gateway = &.{ 10, 21, 0, 9 }, .oif = d1.index, .weight = 3 },
        },
    }, .{});
    {
        const rs = try nl.routes(.{ .family = AF.INET });
        defer gpa.free(rs);
        var found = false;
        for (rs) |r| if (r.dst_len == 4 and r.dstBytes()[1] == 99) {
            found = true;
            if (r.hop_count != 2) return error.TestHopCount;
            if (!std.mem.eql(u8, r.hops[0].gatewayBytes(), &.{ 10, 20, 0, 9 }) or r.hops[0].oif != d0.index) return error.TestHop0;
            if (r.hops[1].weight != 3 or r.hops[1].oif != d1.index) return error.TestHop1;
            if (r.mtu != 1400) return error.TestRouteMtu;
        };
        if (!found) return error.TestMultipathMissing;
    }
    // RTA_VIA (an IPv4 route through an IPv6 next hop), a hop with RTA_VIA,
    // and RTA_SRC (a source-specific IPv6 route), created and read back.
    netnsStep("routeAdd(via, src)");
    {
        const ll1 = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        const ll2 = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
        try nl.routeAdd(.{ .dst = &.{ 10, 97, 0, 0 }, .dst_prefixlen = 24, .via = .{ .family = AF.INET6, .addr = &ll1 }, .oif = d0.index }, .{});
        try nl.routeAdd(.{
            .dst = &.{ 10, 96, 0, 0 },
            .dst_prefixlen = 24,
            .hops = &.{
                .{ .oif = d0.index, .via = .{ .family = AF.INET6, .addr = &ll1 } },
                .{ .oif = d1.index, .via = .{ .family = AF.INET6, .addr = &ll2 }, .weight = 2 },
            },
        }, .{});
        const dst6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        const src6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        const subtrees = nl.routeAdd(.{ .dst = &dst6, .dst_prefixlen = 48, .src = &src6, .src_prefixlen = 48, .gateway = &ll1, .oif = d0.index }, .{});
        const rs = try nl.routes(.{ .family = AF.INET });
        defer gpa.free(rs);
        var seen_via = false;
        var seen_hops = false;
        for (rs) |r| if (r.dst_len == 4 and r.dstBytes()[1] == 97) {
            seen_via = true;
            if (r.via_family != AF.INET6 or !std.mem.eql(u8, r.viaBytes(), &ll1) or r.gateway_len != 0) return error.TestRouteVia;
        } else if (r.dst_len == 4 and r.dstBytes()[1] == 96) {
            seen_hops = true;
            if (r.hop_count != 2 or r.hops[1].weight != 2 or r.hops[1].via_family != AF.INET6 or
                !std.mem.eql(u8, r.hops[1].viaBytes(), &ll2)) return error.TestHopVia;
        };
        if (!seen_via or !seen_hops) return error.TestViaMissing;
        if (subtrees) {
            const rs6 = try nl.routes(.{ .family = AF.INET6 });
            defer gpa.free(rs6);
            var seen_src = false;
            for (rs6) |r| if (r.dst_prefixlen == 48 and r.dst_len == 16 and r.dst[5] == 5) {
                seen_src = true;
                if (r.src_prefixlen != 48 or !std.mem.eql(u8, r.srcBytes(), &src6)) return error.TestRouteSrc;
            };
            if (!seen_src) return error.TestSrcMissing;
        } else |err| switch (err) {
            // Kernel built without CONFIG_IPV6_SUBTREES.
            error.NotSupported, error.InvalidRequest => {},
            else => return err,
        }
    }
    // SRv6 encapsulation routes (seg6, seg6local), created and read back.
    netnsStep("routeAdd(seg6)");
    seg6: {
        const s10 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };
        const s11 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11 };
        const nh = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 };
        const base: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        var e1 = base;
        e1[15] = 1;
        var e2 = base;
        e2[15] = 2;
        var e3 = base;
        e3[15] = 3;
        nl.routeAdd(.{ .dst = &base, .dst_prefixlen = 64, .oif = d0.index, .encap = .{ .seg6 = .{ .mode = .encap, .segments = &.{ s10, s11 } } } }, .{}) catch |err| switch (err) {
            error.NotSupported, error.InvalidRequest => break :seg6, // no CONFIG_IPV6_SEG6_LWTUNNEL
            else => return err,
        };
        try nl.routeAdd(.{ .dst = &e1, .dst_prefixlen = 128, .oif = d0.index, .encap = .{ .seg6local = .{ .action = .end_x, .nh6 = nh } } }, .{});
        try nl.routeAdd(.{ .dst = &e2, .dst_prefixlen = 128, .oif = d0.index, .encap = .{ .seg6local = .{ .action = .end_t, .table = 100 } } }, .{});
        try nl.routeAdd(.{ .dst = &e3, .dst_prefixlen = 128, .oif = d0.index, .encap = .{ .seg6local = .{ .action = .end_dx6, .nh6 = nh, .counters = true } } }, .{});
        const rs6 = try nl.routes(.{ .family = AF.INET6 });
        defer gpa.free(rs6);
        var seen: u8 = 0;
        for (rs6) |r| if (r.dst_len == 16 and r.dst[5] == 0x0c and r.dst[4] == 0) {
            switch (r.encap) {
                .seg6 => |e| {
                    if (r.dst[15] != 0 or e.mode != 1 or e.count != 2 or e.tag != 0) return error.TestSeg6;
                    // `ip` order: the first segment visited first.
                    if (!std.mem.eql(u8, &e.segments[0], &s10) or !std.mem.eql(u8, &e.segments[1], &s11)) return error.TestSeg6Segments;
                    seen |= 1;
                },
                .seg6local => |e| switch (r.dst[15]) {
                    1 => {
                        if (e.action != 2 or !std.mem.eql(u8, &e.nh6.?, &nh)) return error.TestEndX;
                        seen |= 2;
                    },
                    2 => {
                        if (e.action != 3 or e.table != 100) return error.TestEndT;
                        seen |= 4;
                    },
                    3 => {
                        if (e.action != 5 or !e.counters) return error.TestEndDx6;
                        seen |= 8;
                    },
                    else => {},
                },
                else => return error.TestEncapKind,
            }
        };
        if (seen != 15) return error.TestSeg6Missing;
    }
    netnsStep("routeGet");
    const via = try nl.routeGet(.{ .dst = &.{ 10, 20, 0, 77 } });
    if (via.oif != d0.index or !std.mem.eql(u8, via.prefsrcBytes(), &.{ 10, 20, 0, 1 })) return error.TestRouteGet;
    if (nl.routeGet(.{ .dst = &.{ 192, 0, 2, 1 } })) |_| return error.TestRouteGetGhost else |err| if (err != error.NetworkUnreachable) return err;

    // Nexthop objects (Linux 5.3+): skipped, not failed, where absent.
    netnsStep("nexthopAdd");
    nexthops: {
        nl.nexthopAdd(.{ .id = 1, .gateway = &.{ 10, 20, 0, 9 }, .oif = d0.index }, .{}) catch |err| switch (err) {
            error.NotSupported, error.InvalidRequest => break :nexthops,
            else => return err,
        };
        netnsStep("nexthopAdd(2)");
        try nl.nexthopAdd(.{ .id = 2, .gateway = &.{ 10, 21, 0, 9 }, .oif = d1.index }, .{});
        netnsStep("nexthopAdd(group)");
        try nl.nexthopAdd(.{ .id = 3, .group = &.{ .{ .id = 1 }, .{ .id = 2, .weight = 4 } } }, .{});
        netnsStep("nexthopAdd(resilient)");
        resilient: {
            nl.nexthopAdd(.{ .id = 30, .group = &.{ .{ .id = 1, .weight = 3 }, .{ .id = 2 } }, .resilient = .{ .buckets = 8, .idle_timer = 6000, .unbalanced_timer = 30000 } }, .{}) catch |err| switch (err) {
                error.NotSupported, error.InvalidRequest => break :resilient, // kernel before 5.13
                else => return err,
            };
            const rg = try nl.nexthopGet(30);
            const info = rg.res orelse return error.TestResilientMissing;
            if (rg.group_type != 1 or info.buckets != 8 or info.idle_timer != 6000 or info.unbalanced_timer != 30000) return error.TestResilientArgs;
            const bs = try nl.nexthopBuckets(30);
            defer gpa.free(bs);
            if (bs.len != 8) return error.TestBucketCount;
            var on1: usize = 0;
            for (bs, 0..) |b, i| {
                if (b.group_id != 30 or b.index != i) return error.TestBucketIndex;
                if (b.nh_id == 1) on1 += 1 else if (b.nh_id != 2) return error.TestBucketNh;
            }
            // Weight 3:1 over 8 buckets: 6 of them on nexthop 1.
            if (on1 != 6) return error.TestBucketWeights;
            const one = try nl.nexthopBucketGet(30, 5);
            if (one.index != 5 or one.group_id != 30 or one.nh_id != bs[5].nh_id) return error.TestBucketGet;
            // The kernel's own bucket filters (`ip nexthop bucket show nhid N / dev D`).
            netnsStep("nexthopBucketsFiltered");
            {
                const on_nh1 = try nl.nexthopBucketsFiltered(.{ .group_id = 30, .nh_id = 1 });
                defer gpa.free(on_nh1);
                if (on_nh1.len != 6) return error.TestBucketFilterNh;
                for (on_nh1) |b| if (b.nh_id != 1 or b.group_id != 30) return error.TestBucketFilterNh;
                const on_nh2 = try nl.nexthopBucketsFiltered(.{ .nh_id = 2 });
                defer gpa.free(on_nh2);
                if (on_nh2.len != 2) return error.TestBucketFilterNh2;
                // Nexthop 1 leaves through d0, nexthop 2 through d1.
                const on_d1 = try nl.nexthopBucketsFiltered(.{ .oif = d1.index });
                defer gpa.free(on_d1);
                if (on_d1.len != 2) return error.TestBucketFilterOif;
                for (on_d1) |b| if (b.nh_id != 2) return error.TestBucketFilterOif;
                const none = try nl.nexthopBucketsFiltered(.{ .group_id = 31 });
                defer gpa.free(none);
                if (none.len != 0) return error.TestBucketFilterNone;
                if (nl.nexthopBucketsFiltered(.{ .nh_id = 0 })) |x| {
                    gpa.free(x);
                    return error.TestBucketFilterZero;
                } else |err| if (err != error.InvalidRequest) return err;
            }
            // Unbalance the group: make every bucket busy with route lookups
            // through it, then replace it with other weights. Busy buckets
            // cannot move, so the kernel counts the time since it was found
            // unbalanced, and reports it with or without `NHA_OP_FLAGS`.
            netnsStep("nexthop notifications + unbalanced_time");
            unbalanced: {
                try nl.routeAdd(.{ .dst = &.{ 10, 95, 0, 0 }, .dst_prefixlen = 24, .nhid = 30 }, .{});
                var nmon = try Socket.openMonitor(gpa, try rtnlGroupMask(&.{RTNLGRP.NEXTHOP}));
                defer nmon.close();
                try nmon.setRecvTimeout(2000);
                for (1..201) |i| _ = try nl.routeGet(.{ .dst = &.{ 10, 95, 0, @intCast(i) } });
                try nl.nexthopAdd(.{ .id = 30, .group = &.{ .{ .id = 1, .weight = 7 }, .{ .id = 2 } }, .resilient = .{} }, .{ .replace = true });
                var seen_new = false;
                var rounds: usize = 0;
                while (!seen_new and rounds < 8) : (rounds += 1) {
                    var it = nmon.recvEvents() catch |err| switch (err) {
                        error.WouldBlock => break,
                        else => return err,
                    };
                    while (try it.next()) |ev| switch (ev) {
                        .nexthop_new => |nh| if (nh.id == 30) {
                            if (nh.group_type != 1 or nh.group_count != 2 or nh.group[0].weight != 7) return error.TestNexthopEvent;
                            seen_new = true;
                        },
                        else => {},
                    };
                }
                if (!seen_new) return error.TestNoNexthopEvent;
                _ = linux.nanosleep(&.{ .sec = 0, .nsec = 100_000_000 }, null);
                const plain = try nl.nexthopGet(30);
                const flagged = try nl.nexthopGetWithFlags(30, 0);
                const pr = plain.res orelse return error.TestResilientMissing;
                const fr = flagged.res orelse return error.TestResilientMissing;
                // Busy buckets stay put: unbalanced, for at least the 100 ms slept (10 ticks).
                if (pr.unbalanced_time < 10 or fr.unbalanced_time < 10) return error.TestUnbalancedTime;
                try nl.nexthopDel(30);
                try nl.nexthopAdd(.{ .id = 30, .group = &.{ .{ .id = 1, .weight = 3 }, .{ .id = 2 } }, .resilient = .{ .buckets = 8, .idle_timer = 6000, .unbalanced_timer = 30000 } }, .{});
                break :unbalanced;
            }
        }
        netnsStep("nexthopAdd(blackhole)");
        try nl.nexthopAdd(.{ .id = 4, .blackhole = true }, .{});
        netnsStep("nexthopAdd(fdb)");
        const fdb_members = fdb: {
            nl.nexthopAdd(.{ .id = 11, .gateway = &.{ 10, 30, 0, 1 }, .fdb = true }, .{}) catch |err| switch (err) {
                error.InvalidRequest, error.NotSupported => break :fdb false,
                else => return err,
            };
            try nl.nexthopAdd(.{ .id = 12, .gateway = &.{ 10, 30, 0, 2 }, .fdb = true }, .{});
            // The kernel takes a group of FDB nexthops marked fdb.
            netnsStep("nexthopAdd(fdb group)");
            try nl.nexthopAdd(.{ .id = 13, .fdb = true, .group = &.{ .{ .id = 11 }, .{ .id = 12 } } }, .{});
            const fg = try nl.nexthopGet(13);
            if (!fg.fdb or fg.group_count != 2) return error.TestFdbGroup;
            break :fdb true;
        };
        netnsStep("nexthopGet");
        const g = try nl.nexthopGet(3);
        if (g.group_count != 2 or g.members()[1].id != 2 or g.members()[1].weight != 4) return error.TestNexthopGroup;
        const one = try nl.nexthopGet(1);
        if (one.oif != d0.index or !std.mem.eql(u8, one.gateway.bytes(), &.{ 10, 20, 0, 9 })) return error.TestNexthopOne;
        if (!(try nl.nexthopGet(4)).blackhole) return error.TestNexthopBlackhole;
        netnsStep("nexthops");
        {
            const all = try nl.nexthops(.{});
            defer gpa.free(all);
            if (all.len < 4) return error.TestNexthopDump;
        }
        {
            // A group has no family of its own (AF_UNSPEC): a family filter keeps it.
            const v4 = try nl.nexthops(.{ .family = AF.INET });
            defer gpa.free(v4);
            var saw_group = false;
            var saw_gw = false;
            for (v4) |n| {
                if (n.id == 3) saw_group = true;
                if (n.id == 1) saw_gw = true;
            }
            if (!saw_group or !saw_gw) return error.TestNexthopFamilyFilter;
        }
        netnsStep("routeAdd(nhid)");
        try nl.routeAdd(.{ .dst = &.{ 10, 98, 0, 0 }, .dst_prefixlen = 24, .nhid = 3 }, .{});
        {
            const rs = try nl.routes(.{ .family = AF.INET });
            defer gpa.free(rs);
            var found = false;
            for (rs) |r| if (r.dst_len == 4 and r.dstBytes()[1] == 98) {
                found = true;
                if (r.nhid != 3) return error.TestNhid;
            };
            if (!found) return error.TestNhidRouteMissing;
        }
        netnsStep("nexthopDel");
        try nl.nexthopDel(3); // takes the route with it
        {
            const rs = try nl.routes(.{ .family = AF.INET });
            defer gpa.free(rs);
            for (rs) |r| if (r.dst_len == 4 and r.dstBytes()[1] == 98) return error.TestNhidRouteSurvived;
        }
        if (nl.nexthopGet(3)) |_| return error.TestNexthopGhost else |err| if (err != error.NotFound) return err;
        try nl.nexthopDel(1);
        try nl.nexthopDel(2);
        try nl.nexthopDel(4);
        if (fdb_members) {
            try nl.nexthopDel(13);
            try nl.nexthopDel(11);
            try nl.nexthopDel(12);
        }
    }

    // Link kinds: each is created, read back and compared; a missing driver
    // skips that kind only.
    var made: u32 = 0;
    if (try tryLinkAdd(nl, .{ .name = "g2vrf", .kind = "vrf", .kind_data = .{ .vrf = .{ .table = 100 } } })) {
        const l = (try findLink(nl, "g2vrf")) orelse return error.TestVrfMissing;
        if (l.info != .vrf or l.info.vrf.table != 100) return error.TestVrf;
        made += 1;
    }
    if (try tryLinkAdd(nl, .{
        .name = "g2vx",
        .kind = "vxlan",
        .parent = d0.index,
        .kind_data = .{ .vxlan = .{ .vni = 42, .port = 4789, .ttl = 7, .group = &.{ 10, 20, 0, 9 }, .local = &.{ 10, 20, 0, 1 } } },
    })) {
        const l = (try findLink(nl, "g2vx")) orelse return error.TestVxlanMissing;
        if (l.info != .vxlan) return error.TestVxlanInfo;
        const v = l.info.vxlan;
        if (v.vni != 42 or v.port != 4789 or v.ttl != 7 or v.link != d0.index) return error.TestVxlan;
        if (!std.mem.eql(u8, v.group.bytes(), &.{ 10, 20, 0, 9 })) return error.TestVxlanGroup;
        made += 1;
    }
    if (try tryLinkAdd(nl, .{ .name = "g2mv", .kind = "macvlan", .parent = d0.index, .kind_data = .{ .macvlan = .{ .mode = .bridge } } })) {
        const l = (try findLink(nl, "g2mv")) orelse return error.TestMacvlanMissing;
        if (l.info != .macvlan or l.info.macvlan.mode != 4 or l.parent != d0.index) return error.TestMacvlan;
        made += 1;
    }
    if (try tryLinkAdd(nl, .{ .name = "g2iv", .kind = "ipvlan", .parent = d1.index, .kind_data = .{ .ipvlan = .{ .mode = .l3 } } })) {
        const l = (try findLink(nl, "g2iv")) orelse return error.TestIpvlanMissing;
        if (l.info != .ipvlan or l.info.ipvlan.mode != 1) return error.TestIpvlan;
        made += 1;
    }
    if (try tryLinkAdd(nl, .{ .name = "g2bond", .kind = "bond", .kind_data = .{ .bond = .{ .mode = .active_backup, .miimon = 100 } } })) {
        const l = (try findLink(nl, "g2bond")) orelse return error.TestBondMissing;
        if (l.info != .bond or l.info.bond.mode != 1 or l.info.bond.miimon != 100) return error.TestBond;
        made += 1;
        // Newer than the namespace's kernel: null, else what the kernel measured (a bond adds none).
        if (l.max_pacing_offload_horizon) |h| if (h != 0) return error.TestPacing;
        if (l.headroom) |h| if (h > 1024) return error.TestHeadroom;

        // LACP options: the ones every kernel here has are checked, the three newer ones when it took them.
        const lacp: ext.Bond = .{
            .mode = .lacp,
            .lacp_rate = 1,
            .lacp_active = false,
            .lacp_strict = true,
            .ad_select = 1,
            .broadcast_neighbor = true,
            .coupled_control = false,
            .min_links = 2,
            .all_slaves_active = true,
            .resend_igmp = 3,
            .lp_interval = 7,
        };
        if (!try tryLinkAdd(nl, .{ .name = "g2lacp", .kind = "bond", .kind_data = .{ .bond = lacp } })) return error.TestBondLacp;
        const b = ((try findLink(nl, "g2lacp")) orelse return error.TestBondMissing).info.bond;
        if (b.mode != 4 or b.lacp_rate != 1 or b.lacp_active or b.ad_select != 1 or b.min_links != 2 or
            !b.all_slaves_active or b.resend_igmp != 3 or b.lp_interval != 7) return error.TestBondLacp;
        if (b.coupled_control) return error.TestBondCoupled;
        if (verboseSkip()) std.debug.print("bond: lacp_strict {} broadcast_neighbor {}\n", .{ b.lacp_strict, b.broadcast_neighbor });
        // The kernel refuses an 802.3ad option in another mode.
        if (nl.linkAdd(.{ .name = "g2bad", .kind = "bond", .kind_data = .{ .bond = .{ .mode = .active_backup, .lacp_rate = 1 } } }, .{})) |_|
            return error.TestBondModeRule
        else |_| {}
        const ab: ext.Bond = .{ .mode = .active_backup, .miimon = 100, .primary = d0.index, .primary_reselect = 2, .fail_over_mac = 1, .num_peer_notif = 4, .peer_notif_delay = 200 };
        if (!try tryLinkAdd(nl, .{ .name = "g2ab", .kind = "bond", .kind_data = .{ .bond = ab } })) return error.TestBondBackup;
        const c = ((try findLink(nl, "g2ab")) orelse return error.TestBondMissing).info.bond;
        if (c.primary_reselect != 2 or c.fail_over_mac != 1 or c.num_peer_notif != 4 or c.peer_notif_delay != 200) return error.TestBondBackup;
    }
    if (try tryLinkAdd(nl, .{
        .name = "g2gre",
        .kind = "gretap",
        .kind_data = .{ .gre = .{ .local = &.{ 10, 20, 0, 1 }, .remote = &.{ 10, 20, 0, 9 }, .ttl = 5, .ikey = 7, .okey = 8 } },
    })) {
        const l = (try findLink(nl, "g2gre")) orelse return error.TestGreMissing;
        if (l.info != .gre) return error.TestGreInfo;
        const g = l.info.gre;
        if (g.ttl != 5 or g.ikey != 7 or g.okey != 8 or g.iflags & ext.GRE_KEY == 0) return error.TestGre;
        if (!std.mem.eql(u8, g.remote.bytes(), &.{ 10, 20, 0, 9 })) return error.TestGreRemote;
        made += 1;
    }
    if (try tryLinkAdd(nl, .{
        .name = "g2ipip",
        .kind = "ipip",
        .kind_data = .{ .iptun = .{ .local = &.{ 10, 21, 0, 1 }, .remote = &.{ 10, 21, 0, 9 }, .ttl = 9 } },
    })) {
        const l = (try findLink(nl, "g2ipip")) orelse return error.TestIpipMissing;
        if (l.info != .iptun or l.info.iptun.ttl != 9) return error.TestIpip;
        made += 1;
    }
    if (try tryLinkAdd(nl, .{
        .name = "g2gn",
        .kind = "geneve",
        .kind_data = .{ .geneve = .{ .vni = 9, .remote = &.{ 10, 21, 0, 9 }, .port = 6081 } },
    })) {
        const l = (try findLink(nl, "g2gn")) orelse return error.TestGeneveMissing;
        if (l.info != .geneve or l.info.geneve.vni != 9 or l.info.geneve.port != 6081) return error.TestGeneve;
        made += 1;
    }
    // IPv6 tunnels, vti, xfrm, bareudp, netkit: created in the namespace, read back by the kernel's own
    // answer; each skipped alone when the driver is missing.
    {
        const a6: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        const b6: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
        var made_new: u32 = 0;
        if (try tryLinkAdd(nl, .{
            .name = "g3gre6",
            .kind = "ip6gretap",
            .kind_data = .{ .ip6gre = .{ .local = &a6, .remote = &b6, .ttl = 9, .ikey = 5, .okey = 6, .encap_limit = 7, .tclass = 0x10, .flowlabel = 0x1234 } },
        })) {
            const l = (try findLink(nl, "g3gre6")) orelse return error.TestIp6greMissing;
            if (l.info != .ip6gre) return error.TestIp6greInfo;
            const g = l.info.ip6gre;
            if (g.ttl != 9 or g.encap_limit != 7 or g.tclass != 0x10 or g.flowlabel != 0x1234) return error.TestIp6gre;
            if (g.ikey != 5 or g.okey != 6 or g.iflags & ext.GRE_KEY == 0) return error.TestIp6greKeys;
            if (!std.mem.eql(u8, g.local.bytes(), &a6) or !std.mem.eql(u8, g.remote.bytes(), &b6)) return error.TestIp6greAddr;
            made_new += 1;
        }
        if (try tryLinkAdd(nl, .{ .name = "g3gre6a", .kind = "ip6gre", .parent = d0.index, .kind_data = .{ .ip6gre = .{ .local = &a6, .remote = &b6 } } })) {
            const l = (try findLink(nl, "g3gre6a")) orelse return error.TestIp6greMissing;
            if (l.info != .ip6gre or l.info.ip6gre.link != d0.index) return error.TestIp6greLink;
            made_new += 1;
        }
        if (try tryLinkAdd(nl, .{
            .name = "g3tnl6",
            .kind = "ip6tnl",
            .kind_data = .{ .ip6tnl = .{ .proto = .ip6ip6, .local = &a6, .remote = &b6, .ttl = 9, .encap_limit = 7, .tclass = 0x10, .flowlabel = 0x1234 } },
        })) {
            const l = (try findLink(nl, "g3tnl6")) orelse return error.TestIp6tnlMissing;
            if (l.info != .ip6tnl) return error.TestIp6tnlInfo;
            const t = l.info.ip6tnl;
            if (t.proto != 41 or t.ttl != 9 or t.encap_limit != 7 or t.tclass != 0x10 or t.flowlabel != 0x1234) return error.TestIp6tnl;
            if (!std.mem.eql(u8, t.remote.bytes(), &b6)) return error.TestIp6tnlRemote;
            made_new += 1;
        }
        if (try tryLinkAdd(nl, .{ .name = "g3vti", .kind = "vti", .kind_data = .{ .vti = .{ .local = &.{ 10, 30, 0, 1 }, .remote = &.{ 10, 30, 0, 2 }, .ikey = 5, .okey = 6 } } })) {
            const l = (try findLink(nl, "g3vti")) orelse return error.TestVtiMissing;
            if (l.info != .vti or l.info.vti.ikey != 5 or l.info.vti.okey != 6) return error.TestVti;
            if (!std.mem.eql(u8, l.info.vti.remote.bytes(), &.{ 10, 30, 0, 2 })) return error.TestVtiRemote;
            made_new += 1;
        }
        if (try tryLinkAdd(nl, .{ .name = "g3vti6", .kind = "vti6", .kind_data = .{ .vti = .{ .local = &a6, .remote = &b6, .ikey = 7, .okey = 8 } } })) {
            const l = (try findLink(nl, "g3vti6")) orelse return error.TestVti6Missing;
            if (l.info != .vti or l.info.vti.ikey != 7 or l.info.vti.okey != 8 or l.info.vti.remote.len != 16) return error.TestVti6;
            made_new += 1;
        }
        if (try tryLinkAdd(nl, .{ .name = "g3xfrm", .kind = "xfrm", .parent = d0.index, .kind_data = .{ .xfrm = .{ .if_id = 77 } } })) {
            const l = (try findLink(nl, "g3xfrm")) orelse return error.TestXfrmMissing;
            if (l.info != .xfrm or l.info.xfrm.if_id != 77 or l.info.xfrm.link != d0.index) return error.TestXfrm;
            made_new += 1;
        }
        if (try tryLinkAdd(nl, .{ .name = "g3bu", .kind = "bareudp", .kind_data = .{ .bareudp = .{ .port = 6635, .ethertype = 0x8847, .srcport_min = 1000, .multiproto = true } } })) {
            const l = (try findLink(nl, "g3bu")) orelse return error.TestBareudpMissing;
            if (l.info != .bareudp) return error.TestBareudpInfo;
            const b = l.info.bareudp;
            if (b.port != 6635 or b.ethertype != 0x8847 or b.srcport_min != 1000 or !b.multiproto) return error.TestBareudp;
            made_new += 1;
        }
        if (try tryLinkAdd(nl, .{ .name = "g3nk", .kind = "netkit", .kind_data = .{ .netkit = .{ .peer = "g3nkp", .mode = .l3, .policy = .blackhole, .peer_policy = .forward, .peer_scrub = .none } } })) {
            const l = (try findLink(nl, "g3nk")) orelse return error.TestNetkitMissing;
            if (l.info != .netkit) return error.TestNetkitInfo;
            const n = l.info.netkit;
            if (n.mode != 1 or n.policy != 2 or n.peer_policy != 0 or n.peer_scrub != 0 or !n.primary) return error.TestNetkit;
            // The one request made the peer, too.
            const peer = (try findLink(nl, "g3nkp")) orelse return error.TestNetkitPeerMissing;
            if (peer.info != .netkit or peer.info.netkit.primary) return error.TestNetkitPeer;
            made_new += 1;
            if (try tryLinkAdd(nl, .{ .name = "g3nk1", .kind = "netkit", .kind_data = .{ .netkit = .{ .mode = .l3, .headroom = 96, .tailroom = 32, .pairing = .single } } })) {
                const one = (try findLink(nl, "g3nk1")) orelse return error.TestNetkitMissing;
                if (one.info.netkit.headroom != 96 or one.info.netkit.tailroom != 32) return error.TestNetkitRoom;
                if (one.headroom) |h| if (h != 96 or one.tailroom.? != 32) return error.TestLinkRoom;
                // A kernel before 7.1 made a pair of it.
                const single = one.info.netkit.pairing == 1;
                if (single and one.parent != 0) return error.TestNetkitSingle;
                if (verboseSkip()) std.debug.print("netkit: single {}, link headroom {?d}\n", .{ single, one.headroom });
            }
        }
        // Tunnel extras (2026-12-14): `external`, `encap none`, erspan, the
        // read-back of each, and a change of kind data.
        netnsStep("tunnel extras");
        {
            const l4 = [4]u8{ 10, 41, 0, 1 };
            const r4 = [4]u8{ 10, 41, 0, 2 };
            for ([_]struct { name: []const u8, kind: []const u8, data: KindData }{
                .{ .name = "g4gx", .kind = "gre", .data = .{ .gre = .{ .collect_metadata = true } } },
                .{ .name = "g4gtx", .kind = "gretap", .data = .{ .gre = .{ .collect_metadata = true } } },
                .{ .name = "g4ex", .kind = "erspan", .data = .{ .gre = .{ .collect_metadata = true } } },
                .{ .name = "g4ipx", .kind = "ipip", .data = .{ .iptun = .{ .collect_metadata = true } } },
                .{ .name = "g4t6x", .kind = "ip6tnl", .data = .{ .ip6tnl = .{ .collect_metadata = true } } },
                .{ .name = "g4g6x", .kind = "ip6gre", .data = .{ .ip6gre = .{ .collect_metadata = true } } },
                .{ .name = "g4e6x", .kind = "ip6erspan", .data = .{ .ip6gre = .{ .collect_metadata = true } } },
            }) |c| {
                netnsStep(c.name);
                nl.linkAdd(.{ .name = c.name, .kind = c.kind, .kind_data = c.data }, .{}) catch |err| switch (err) {
                    error.NotSupported => continue,
                    else => return err,
                };
                const l = (try findLink(nl, c.name)) orelse return error.TestExternalMissing;
                const external = switch (l.info) {
                    .gre => |g| g.collect_metadata,
                    .iptun => |g| g.collect_metadata,
                    .ip6tnl => |g| g.collect_metadata,
                    .ip6gre => |g| g.collect_metadata,
                    else => return error.TestExternalInfo,
                };
                if (!external) return error.TestExternal;
                try nl.linkDel(l.index);
                made_new += 1;
            }
            // `sit … external` and `ip6gretap … external` collide with the
            // fallback devices every namespace has (sit0, ip6gre0): EEXIST, as for `ip`.
            for ([_]struct { name: []const u8, kind: []const u8, data: KindData }{
                .{ .name = "g4sx", .kind = "sit", .data = .{ .iptun = .{ .collect_metadata = true } } },
                .{ .name = "g4g6tx", .kind = "ip6gretap", .data = .{ .ip6gre = .{ .collect_metadata = true } } },
            }) |c| {
                nl.linkAdd(.{ .name = c.name, .kind = c.kind, .kind_data = c.data }, .{}) catch |err| switch (err) {
                    error.Exists, error.InvalidRequest, error.NotSupported => continue,
                    else => return err,
                };
                try nl.linkDel((try findLink(nl, c.name)).?.index); // a newer kernel takes it
            }
            // `encap none` is accepted and reads back as none; fou and gue need the
            // `fou` module: the kernel answers EINVAL without it (as it does `ip`).
            if (try tryLinkAdd(nl, .{ .name = "g4en", .kind = "gre", .kind_data = .{ .gre = .{ .local = &l4, .remote = &r4, .encap = .{ .kind = .none } } } })) {
                const l = (try findLink(nl, "g4en")) orelse return error.TestEncapMissing;
                if (l.info != .gre or l.info.gre.encap.kind != 0 or l.info.gre.collect_metadata) return error.TestEncapNone;
                try nl.linkDel(l.index);
                made_new += 1;
            }
            for ([_]ext.TunnelEncapType{ .fou, .gue }) |et| {
                nl.linkAdd(.{ .name = "g4fou", .kind = "ipip", .kind_data = .{ .iptun = .{ .local = &l4, .remote = &r4, .encap = .{ .kind = et, .sport = 4000, .dport = 5555, .csum = true } } } }, .{}) catch |err| switch (err) {
                    error.InvalidRequest, error.NotSupported => continue, // no `fou` module
                    else => return err,
                };
                const l = (try findLink(nl, "g4fou")) orelse return error.TestEncapMissing;
                const info = l.info.iptun;
                if (info.encap.kind != @backingInt(et) or info.encap.sport != 4000 or info.encap.dport != 5555 or info.encap.flags != 1) return error.TestEncapFou;
                try nl.linkDel(l.index);
            }
            if (try tryLinkAdd(nl, .{ .name = "g4er1", .kind = "erspan", .kind_data = .{ .gre = .{ .local = &l4, .remote = &r4, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 1, .index = 123 } } } })) {
                const l = (try findLink(nl, "g4er1")) orelse return error.TestErspanMissing;
                const er = (if (l.info == .gre) l.info.gre.erspan else null) orelse return error.TestErspanInfo;
                if (er.version != 1 or er.index != 123 or l.info.gre.iflags != (ext.GRE_KEY | ext.GRE_SEQ)) return error.TestErspan1;
                made_new += 1;
            }
            if (try tryLinkAdd(nl, .{ .name = "g4er2", .kind = "erspan", .kind_data = .{ .gre = .{ .local = &l4, .remote = &.{ 10, 41, 0, 3 }, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 2, .dir = .egress, .hwid = 7 } } } })) {
                const l = (try findLink(nl, "g4er2")) orelse return error.TestErspanMissing;
                const er = (if (l.info == .gre) l.info.gre.erspan else null) orelse return error.TestErspanInfo;
                if (er.version != 2 or er.dir != 1 or er.hwid != 7) return error.TestErspan2;
                made_new += 1;
            }
            var c6 = b6;
            c6[15] = 0x77; // not the endpoints of the ip6gre tunnels above
            if (try tryLinkAdd(nl, .{ .name = "g4er6", .kind = "ip6erspan", .kind_data = .{ .ip6gre = .{ .local = &a6, .remote = &c6, .ikey = 1, .okey = 1, .seq = true, .erspan = .{ .version = 2, .dir = .ingress, .hwid = 0x1f } } } })) {
                const l = (try findLink(nl, "g4er6")) orelse return error.TestErspanMissing;
                const er = (if (l.info == .ip6gre) l.info.ip6gre.erspan else null) orelse return error.TestErspanInfo;
                if (er.version != 2 or er.dir != 0 or er.hwid != 0x1f) return error.TestErspan6;
                made_new += 1;
            }
            // Change kind data of an existing device.
            if (try tryLinkAdd(nl, .{ .name = "g4chg", .kind = "gre", .kind_data = .{ .gre = .{ .local = &l4, .remote = &r4, .ttl = 5 } } })) {
                const l = (try findLink(nl, "g4chg")) orelse return error.TestChgMissing;
                if (l.info.gre.ttl != 5) return error.TestChgBase;
                netnsStep("linkSet(kind data)");
                // A change reapplies every attribute of the data: give the tunnel's endpoints again.
                try nl.linkSet(l.index, .{ .kind = "gre", .kind_data = .{ .gre = .{ .local = &l4, .remote = &r4, .ttl = 7 } } });
                const after = (try findLink(nl, "g4chg")) orelse return error.TestChgMissing;
                if (after.info.gre.ttl != 7 or !std.mem.eql(u8, after.info.gre.remote.bytes(), &r4)) return error.TestChgTtl;
                // The lower device: a change that names it keeps it, one that does not
                // leaves the device unbound (the kernel builds the parameters from zero).
                var rp = r4;
                rp[3] +%= 50; // other endpoints than g4chg's, or the kernel answers EEXIST
                if (try tryLinkAdd(nl, .{ .name = "g4par", .kind = "gre", .parent = d0.index, .kind_data = .{ .gre = .{ .local = &l4, .remote = &rp, .ttl = 5 } } })) {
                    const pl = (try findLink(nl, "g4par")) orelse return error.TestChgMissing;
                    if (pl.info.gre.link != d0.index) return error.TestParentBase;
                    try nl.linkSet(pl.index, .{ .kind = "gre", .kind_parent = d0.index, .kind_data = .{ .gre = .{ .local = &l4, .remote = &rp, .ttl = 9 } } });
                    const kept = (try findLink(nl, "g4par")) orelse return error.TestChgMissing;
                    if (kept.info.gre.ttl != 9 or kept.info.gre.link != d0.index) return error.TestParentKept;
                    try nl.linkSet(pl.index, .{ .kind = "gre", .kind_data = .{ .gre = .{ .local = &l4, .remote = &rp, .ttl = 11 } } });
                    const lost = (try findLink(nl, "g4par")) orelse return error.TestChgMissing;
                    // Measured on kernel 7.0: the device is unbound, the rest of the change applied.
                    if (lost.info.gre.ttl != 11 or lost.info.gre.link != 0) return error.TestParentLost;
                    try nl.linkDel(pl.index);
                }
                // The kernel refuses another device's kind.
                if (nl.linkSet(l.index, .{ .kind = "ipip", .kind_data = .{ .iptun = .{ .ttl = 3 } } })) |_| return error.TestChgWrongKind else |err| switch (err) {
                    error.InvalidRequest, error.NotSupported => {},
                    else => return err,
                }
                made_new += 1;
            }
        }
        // ifb and vcan have no data: `.none` creates them, the kind names them.
        for ([_][]const u8{ "ifb", "vcan" }) |k| {
            if (try tryLinkAdd(nl, .{ .name = "g3none", .kind = k })) {
                const l = (try findLink(nl, "g3none")) orelse return error.TestNoneKindMissing;
                if (!std.mem.eql(u8, l.kind(), k) or l.info != .none) return error.TestNoneKind;
                try nl.linkDel(l.index);
                made_new += 1;
            }
        }
        if (verboseSkip()) std.debug.print("netns IPv6 tunnels/vti/xfrm/bareudp/netkit/ifb/vcan: {d} of 10 link kinds available here\n", .{made_new});
    }
    netnsStep("bridgeAdd(options)");
    nl.bridgeAdd(.{ .name = "g2br", .hello_time = 300, .max_age = 2500, .group_fwd_mask = 8, .mcast_snooping = false }, .{}) catch |err| switch (err) {
        error.NotSupported => {},
        else => return err,
    };
    if (try findLink(nl, "g2br")) |l| {
        if (l.info != .bridge) return error.TestBridgeInfo;
        const b = l.info.bridge;
        if (b.hello_time != 300 or b.max_age != 2500 or b.group_fwd_mask != 8 or b.mcast_snooping) return error.TestBridgeOptions;
        made += 1;
    }
    if (verboseSkip()) std.debug.print("netns parity: {d} of 9 optional link kinds available here\n", .{made});

    // Rule selectors, read back; a goto pair.
    netnsStep("ruleAdd(selectors)");
    try nl.ruleAdd(.{
        .src = &.{ 10, 50, 0, 0 },
        .src_len = 16,
        .table = 120,
        .priority = 2000,
        .tos = 4,
        .ipproto = 6,
        .sport = .{ .start = 1000, .end = 2000 },
        .dport = .{ .start = 80, .end = 80 },
        .uidrange = .{ .start = 0, .end = 0 }, // the namespace maps only uid 0
        .suppress_prefixlength = 0,
    }, .{});
    try nl.ruleAdd(.{ .family = AF.INET, .priority = 2001, .goto = 2005 }, .{});
    try nl.ruleAdd(.{ .family = AF.INET, .priority = 2005, .table = 121 }, .{});
    {
        const rs = try nl.rules(.{ .family = AF.INET });
        defer gpa.free(rs);
        var seen: u8 = 0;
        for (rs) |r| switch (r.priority) {
            2000 => {
                if (r.tos != 4 or r.ipproto != 6 or r.suppress_prefixlen != 0) return error.TestRuleScalars;
                const sp = r.sport orelse return error.TestRuleSport;
                const dp = r.dport orelse return error.TestRuleDport;
                const ur = r.uid_range orelse return error.TestRuleUid;
                if (sp.start != 1000 or sp.end != 2000 or dp.start != 80 or dp.end != 80) return error.TestRulePorts;
                if (ur.start != 0 or ur.end != 0) return error.TestRuleUidRange;
                seen |= 1;
            },
            2001 => {
                if (r.action != @backingInt(RuleAction.goto) or r.goto != 2005) return error.TestRuleGoto;
                seen |= 2;
            },
            else => {},
        };
        if (seen != 3) return error.TestRuleSelectorsMissing;
    }
    try nl.ruleDel(.{ .family = AF.INET, .priority = 2000 });
    try nl.ruleDel(.{ .family = AF.INET, .priority = 2001 });
    try nl.ruleDel(.{ .family = AF.INET, .priority = 2005 });
}

// ── review fixes 2026-11-03: builder sweep, sizes, lookups fuzz ─────────────

test "builders: degenerate specs are errors or values, never a panic (review sweep)" {
    const gpa = testing.allocator;
    const f = (Create{}).flags();
    const a255: [255]u8 = @splat('a');
    const a256: [256]u8 = @splat('a');
    const n15: [15]u8 = @splat('n');
    const n16: [16]u8 = @splat('n');
    const big = try gpa.alloc(u8, 70_000);
    defer gpa.free(big);
    @memset(big, 7);
    const addrs = [_][]const u8{ &.{}, &.{1}, &.{ 1, 2, 3, 4 }, &(@as([16]u8, @splat(2))), &(@as([17]u8, @splat(2))), big };

    // Aliases: 255 is the limit, 256 refused; empty clears.
    gpa.free(try buildLinkSetRequest(gpa, 1, 1, .{ .alias = &a255 }));
    try testing.expectError(error.InvalidName, buildLinkSetRequest(gpa, 1, 1, .{ .alias = &a256 }));
    // Names: 15 is the limit, 16 refused, in every builder that takes one.
    gpa.free(try buildLinkSetRequest(gpa, 1, 1, .{ .name = &n15 }));
    try testing.expectError(error.InvalidName, buildLinkSetRequest(gpa, 1, 1, .{ .name = &n16 }));
    try testing.expectError(error.InvalidName, buildLinkAddRequest(gpa, 1, f, .{ .name = &n16, .kind = "dummy" }));
    try testing.expectError(error.InvalidName, buildLinkAddRequest(gpa, 1, f, .{ .name = "x", .kind = &n16 }));
    try testing.expectError(error.InvalidName, buildRuleRequest(gpa, 1, RTM_NEWRULE, f, .{ .family = AF.INET, .iifname = &n16 }));
    // The lookup also takes an alternative name: 127 is its limit.
    const n127: [altifnamsiz - 1]u8 = @splat('n');
    const n128: [altifnamsiz]u8 = @splat('n');
    gpa.free(try buildLinkGetRequest(gpa, 1, 0, &n127));
    try testing.expectError(error.InvalidName, buildLinkGetRequest(gpa, 1, 0, &n128));

    // Hop weights 0 and 257, a hop with nothing in it, hop lists past the limit.
    const dst: []const u8 = &.{ 10, 0, 0, 0 };
    try testing.expectError(error.InvalidHop, buildRouteRequest(gpa, 1, RTM_NEWROUTE, f, .{ .dst = dst, .hops = &.{.{ .oif = 1, .weight = 0 }} }));
    try testing.expectError(error.InvalidHop, buildRouteRequest(gpa, 1, RTM_NEWROUTE, f, .{ .dst = dst, .hops = &.{.{ .oif = 1, .weight = 257 }} }));
    try testing.expectError(error.InvalidHop, buildRouteRequest(gpa, 1, RTM_NEWROUTE, f, .{ .dst = dst, .hops = &.{.{ .weight = 65535 }} }));
    const too_many: [ext.max_spec_hops + 1]HopSpec = @splat(.{ .oif = 1 });
    try testing.expectError(error.TooManyHops, buildRouteRequest(gpa, 1, RTM_NEWROUTE, f, .{ .dst = dst, .hops = &too_many }));

    // Every address-shaped input with every odd length, in each builder.
    for (addrs) |ad| {
        if (buildRouteRequest(gpa, 1, RTM_NEWROUTE, f, .{ .dst = ad, .gateway = ad, .prefsrc = ad })) |r| gpa.free(r) else |_| {}
        if (buildRouteRequest(gpa, 1, RTM_NEWROUTE, f, .{ .dst = dst, .hops = &.{.{ .gateway = ad, .oif = 0xffff_ffff, .weight = 256 }} })) |r| gpa.free(r) else |_| {}
        if (buildRouteGetRequest(gpa, 1, .{ .dst = ad, .src = ad, .oif = 0xffff_ffff, .mark = 0xffff_ffff })) |r| gpa.free(r) else |_| {}
        if (buildRuleRequest(gpa, 1, RTM_NEWRULE, f, .{ .src = ad, .dst = ad, .src_len = 255, .dst_len = 255, .table = 0xffff_ffff })) |r| gpa.free(r) else |_| {}
        if (buildLinkAddRequest(gpa, 1, f, .{ .name = "x", .kind = "vxlan", .parent = 0xffff_ffff, .kind_data = .{ .vxlan = .{ .vni = 0xffffff, .group = ad, .local = ad } } })) |r| gpa.free(r) else |_| {}
        if (buildLinkAddRequest(gpa, 1, f, .{ .name = "x", .kind = "gre", .kind_data = .{ .gre = .{ .local = ad, .remote = ad } } })) |r| gpa.free(r) else |_| {}
        if (buildLinkSetRequest(gpa, 1, 1, .{ .mac = ad, .alias = ad })) |r| gpa.free(r) else |_| {}
        if (buildAddressRequest(gpa, 1, RTM_NEWADDR, f, .{ .ifindex = 1, .local = ad, .prefixlen = 255, .peer = ad, .broadcast = ad })) |r| gpa.free(r) else |_| {}
    }
    // Ranges and raw data at their edges.
    try testing.expectError(error.InvalidRange, buildRuleRequest(gpa, 1, RTM_NEWRULE, f, .{ .family = AF.INET, .sport = .{ .start = 65535, .end = 0 } }));
    const fat: [ext.max_raw_attrs]ext.RawAttr = @splat(.{ .attr_type = 1, .data = big[0..2000] });
    try testing.expectError(error.AttrTooLong, buildLinkAddRequest(gpa, 1, f, .{ .name = "x", .kind = "foo", .kind_data = .{ .raw = &fat } }));
    const huge: [1]ext.RawAttr = .{.{ .attr_type = 1, .data = big }};
    try testing.expectError(error.AttrTooLong, buildLinkAddRequest(gpa, 1, f, .{ .name = "x", .kind = "foo", .kind_data = .{ .raw = &huge } }));
}

test "sizes: Link, Route, Address, Nexthop (printed for the card)" {
    // Old sizes (main, measured 2026-11-03): see SPEC "Memory per dump record".
    try testing.expect(@sizeOf(Link) < 1024 and @sizeOf(Route) < 1024 and @sizeOf(Address) < 256 and @sizeOf(Nexthop) < 512);
    if (verboseSkip()) std.debug.print("sizeOf Link={d} Route={d} Address={d} Neighbor={d} Rule={d} Nexthop={d}\n", .{
        @sizeOf(Link), @sizeOf(Route), @sizeOf(Address), @sizeOf(Neighbor), @sizeOf(Rule), @sizeOf(Nexthop),
    });
}

// Fuzz: the single-object reply engine (`getOver`) over one random datagram.
const LookupMark = fz.Marker(enum { reply, errno, done, noop, malformed });

fn lookupHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [200]u8 = undefined;
    var len: usize = fz.drawInput(S, src, &raw, &.{});
    const types = [_]u16{ RTM_NEWLINK, codec.NLMSG_ERROR, codec.NLMSG_DONE, codec.NLMSG_NOOP, codec.NLMSG_OVERRUN, RTM_NEWADDR };
    const t = types[src.index(types.len)];
    // Half the reply payloads are a bare ifinfomsg, so the happy path is reached.
    if (t == RTM_NEWLINK and src.value(bool)) {
        len = ifinfomsg_len;
        @memset(raw[0..len], 0);
    }
    var dgram: [codec.header_len + 200]u8 = undefined;
    const total = codec.header_len + len;
    dgram[0..codec.header_len].* = cannedMessage(t, 0, 42, 7);
    std.mem.writeInt(u32, dgram[0..4], @intCast(total), native_endian);
    @memcpy(dgram[codec.header_len..total], raw[0..len]);
    var tr: ScriptedTransport = .{ .script = &.{dgram[0..total]}, .pid = 7, .seq = 42 };
    if (getOver(Link, parseLink, &tr, 42, RTM_NEWLINK)) |_| {
        LookupMark.mark(.reply);
    } else |err| {
        if (err == error.MalformedReply) {
            LookupMark.mark(.malformed);
        } else switch (t) {
            codec.NLMSG_ERROR => LookupMark.mark(.errno),
            codec.NLMSG_DONE => LookupMark.mark(.done),
            else => LookupMark.mark(.noop), // skipped, then the scripted socket ran dry
        }
    }
}

fn lookupSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(lookupHarness, smith, script[0..n]);
}

test "fuzz: getOver never crashes on an arbitrary reply datagram" {
    try testing.fuzz({}, lookupSmith, .{});
}

test "fuzz driver: NETLINK_FUZZ (single-object lookups)" {
    try fz.fuzz_driver.run(lookupHarness, .{ .prefix = "NETLINK_FUZZ", .name = "netlink-lookup" });
}

test "fuzz harness: single-object lookups, 300 seeds, reaches every outcome" {
    try LookupMark.reach(lookupHarness, "netlink-lookup", 300);
}

// ── 2026-11-27 whole-module mutation run: tests of the private items ────────
// The public-API half is mutation_test.zig. Expected values come from the
// framing rules (nlmsghdr, NLMSG_*, RFC 3549 §2.3) and the documented
// contracts of the engines, never from the engines' own output.

/// A scripted transport that also records what the engines did to it.
const MutT = struct {
    script: []const []const u8 = &.{},
    pos: usize = 0,
    pid: u32 = 7,
    seq: u32 = 42,
    captures: usize = 0,
    sends: usize = 0,
    family: u8 = 0xee,

    fn nextSeq(self: *MutT) u32 {
        return self.seq;
    }
    fn portId(self: *const MutT) u32 {
        return self.pid;
    }
    fn captureExtAck(self: *MutT, _: codec.Message) void {
        self.captures += 1;
    }
    fn send(self: *MutT, _: []const u8) SendError!void {
        self.sends += 1;
    }
    fn sendDumpRequest(self: *MutT, _: u16, _: usize, family: u8) DumpError!u32 {
        self.sends += 1;
        self.family = family;
        return self.seq;
    }
    fn recvDatagram(self: *MutT) RecvError![]const u8 {
        if (self.pos < self.script.len) {
            defer self.pos += 1;
            return self.script[self.pos];
        }
        return error.RecvFailed;
    }
    fn recvDatagramStrict(self: *MutT) StrictRecvError![]const u8 {
        return self.recvDatagram();
    }
};

/// One message (seq 42, pid 7) carrying `payload` padded to 4 bytes.
fn mutMsg(msg_type: u16, flags: u16, payload: []const u8) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(testing.allocator);
    const h = try codec.appendHeader(testing.allocator, &l, msg_type, flags, 42, 7);
    try codec.appendPadded(testing.allocator, &l, payload);
    codec.finishHeader(&l, h);
    return l.toOwnedSlice(testing.allocator);
}

fn mutLinkPayload(index: i32) [ifinfomsg_len]u8 {
    var p: [ifinfomsg_len]u8 = @splat(0);
    std.mem.writeInt(i32, p[4..8], index, native_endian);
    return p;
}

test "mutation 2026-11-27: client-side predicates exclude other families and interfaces" {
    const r: Route = .{ .family = AF.INET, .dst_prefixlen = 0, .protocol = 0, .scope = 0, .rtype = 0, .table = 254, .oif = 5 };
    try testing.expect(!matchRoute(r, .{ .family = AF.INET6 }));
    try testing.expect(matchRoute(r, .{ .family = AF.INET, .ifindex = 5 }));
    try testing.expect(!matchRoute(r, .{ .ifindex = 6 }));
    const n: Neighbor = .{ .family = AF.INET, .ifindex = 3, .state = 0, .flags = 0, .ntype = 0 };
    try testing.expect(!matchNeighbor(n, .{ .family = AF.INET6 }));
    try testing.expect(!matchNeighbor(n, .{ .ifindex = 4 }));
    try testing.expect(matchNeighbor(n, .{ .family = AF.INET, .ifindex = 3 }));
    const a: Address = .{ .family = AF.INET, .prefixlen = 8, .scope = 0, .flags = 0, .ifindex = 3 };
    try testing.expect(!matchAddress(a, .{ .family = AF.INET6 }));
    try testing.expect(!matchAddress(a, .{ .ifindex = 4 }));
    try testing.expect(matchAddress(a, .{ .family = AF.INET, .ifindex = 3 }));
    // A nexthop group (no family of its own) passes any family filter; nothing else with AF_UNSPEC does.
    const grp: Nexthop = .{ .id = 1, .family = AF.UNSPEC, .group_count = 2 };
    const plain: Nexthop = .{ .id = 2, .family = AF.INET };
    const unspec_nogroup: Nexthop = .{ .id = 3, .family = AF.UNSPEC };
    const inet_with_members: Nexthop = .{ .id = 4, .family = AF.INET, .group_count = 2 };
    try testing.expect(matchNexthop(grp, .{ .family = AF.INET6 }));
    try testing.expect(matchNexthop(plain, .{ .family = AF.INET }));
    try testing.expect(!matchNexthop(plain, .{ .family = AF.INET6 }));
    try testing.expect(!matchNexthop(unspec_nogroup, .{ .family = AF.INET6 }));
    try testing.expect(!matchNexthop(inet_with_members, .{ .family = AF.INET6 }));
    try testing.expect(matchNexthop(plain, .{}));
}

test "mutation 2026-11-27: Socket.nextSeq counts up and never hands out 0" {
    var buf: [0]u8 = .{};
    var s: Socket = .{ .gpa = testing.allocator, .fd = -1, .portid = 0, .seq = 0xfffffffe, .buf = &buf };
    try testing.expectEqual(@as(u32, 0xffffffff), s.nextSeq());
    try testing.expectEqual(@as(u32, 1), s.nextSeq()); // wrapped through 0
    try testing.expectEqual(@as(u32, 2), s.nextSeq());
}

test "mutation 2026-11-27: captureExtAck keeps the reason and errno, resets stale ones, truncates long ones" {
    var buf: [0]u8 = .{};
    var s: Socket = .{ .gpa = testing.allocator, .fd = -1, .portid = 0, .seq = 0, .buf = &buf };
    var l: std.ArrayList(u8) = .empty;
    defer l.deinit(testing.allocator);
    var fixed: [20]u8 = @splat(0);
    std.mem.writeInt(i32, fixed[0..4], -22, native_endian);
    std.mem.writeInt(u32, fixed[4..8], codec.header_len, native_endian);
    try l.appendSlice(testing.allocator, &fixed);
    try codec.appendAttrString(testing.allocator, &l, codec.NLMSGERR_ATTR.MSG, "Unknown device type");
    var m: codec.Message = .{ .type = codec.NLMSG_ERROR, .flags = codec.NLM_F_ACK_TLVS | codec.NLM_F_CAPPED, .seq = 1, .pid = 2, .payload = l.items };
    s.ext_ack_len = 3;
    s.last_errno = 99;
    s.captureExtAck(m);
    try testing.expectEqualStrings("Unknown device type", s.lastErrorMessage());
    try testing.expectEqual(@as(i32, -22), s.lastErrorCode());
    // A reply without TLVs: the old reason is gone, the errno is the new one.
    var bare: [20]u8 = @splat(0);
    std.mem.writeInt(i32, bare[0..4], -1, native_endian);
    m.flags = 0;
    m.payload = &bare;
    s.captureExtAck(m);
    try testing.expectEqual(@as(usize, 0), s.lastErrorMessage().len);
    try testing.expectEqual(@as(i32, -1), s.lastErrorCode());
    // A reason longer than the buffer is cut at ext_ack_msg_max, not refused.
    var long: std.ArrayList(u8) = .empty;
    defer long.deinit(testing.allocator);
    try long.appendSlice(testing.allocator, &fixed);
    const text: [300]u8 = @splat('x');
    try codec.appendAttrString(testing.allocator, &long, codec.NLMSGERR_ATTR.MSG, &text);
    m.flags = codec.NLM_F_ACK_TLVS | codec.NLM_F_CAPPED;
    m.payload = long.items;
    s.captureExtAck(m);
    try testing.expectEqual(@as(usize, ext_ack_msg_max), s.lastErrorMessage().len);
    try testing.expectEqualStrings(text[0..ext_ack_msg_max], s.lastErrorMessage());
}

test "mutation 2026-11-27: setRecvTimeout stores seconds and microseconds separately" {
    var s = Socket.open(testing.allocator) catch return error.SkipZigTest;
    defer s.close();
    try s.setRecvTimeout(1500);
    var tv: linux.timeval = undefined;
    var len: linux.socklen_t = @sizeOf(linux.timeval);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(s.fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, @ptrCast(&tv), &len)));
    try testing.expectEqual(@as(@TypeOf(tv.sec), 1), tv.sec);
    try testing.expectEqual(@as(@TypeOf(tv.usec), 500_000), tv.usec);
}

test "mutation 2026-11-27: the reply loops forget the previous request's errno and reason" {
    var s = Socket.open(testing.allocator) catch return error.SkipZigTest;
    defer s.close();
    try s.setRecvTimeout(50);
    // awaitAckStrict with nothing in flight: nothing arrives, the timeout is WouldBlock.
    s.last_errno = -5;
    s.ext_ack_len = 3;
    try testing.expectError(error.WouldBlock, s.awaitAckStrict(12345));
    try testing.expectEqual(@as(i32, 0), s.lastErrorCode());
    try testing.expectEqual(@as(usize, 0), s.lastErrorMessage().len);
    // getOp: an NLMSG_NOOP without NLM_F_REQUEST is never answered by the kernel.
    s.last_errno = -5;
    s.ext_ack_len = 3;
    const req = try testing.allocator.dupe(u8, &cannedMessage(codec.NLMSG_NOOP, 0, s.nextSeq(), 0));
    try testing.expectError(error.RecvFailed, s.getOp(Link, parseLink, req, RTM_NEWLINK));
    try testing.expectEqual(@as(i32, 0), s.lastErrorCode());
    try testing.expectEqual(@as(usize, 0), s.lastErrorMessage().len);
}

test "mutation 2026-11-27: the receive buffer grows only past its length, in whole 8 KiB steps" {
    var fds: [2]i32 = undefined;
    try nonblockingPair(&fds);
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var sock: Socket = .{ .gpa = testing.allocator, .fd = fds[0], .portid = 0, .seq = 0, .buf = try testing.allocator.alloc(u8, 64) };
    defer testing.allocator.free(sock.buf);
    // A datagram of exactly the buffer length fits: no growth.
    const exact: [64]u8 = @splat(0xab);
    try testing.expectEqual(@as(usize, 64), linux.write(fds[1], &exact, exact.len));
    try testing.expectError(error.WouldBlock, sock.recvDatagramLimit(1 << 20));
    try testing.expectEqual(@as(usize, 64), sock.buf.len);
    // One above grows to the next multiple of the initial size (8 KiB).
    const more: [65]u8 = @splat(0xab);
    try testing.expectEqual(@as(usize, 65), linux.write(fds[1], &more, more.len));
    try testing.expectError(error.WouldBlock, sock.recvDatagramLimit(1 << 20));
    try testing.expectEqual(@as(usize, initial_recv_buf_len), sock.buf.len);
    const big: [9000]u8 = @splat(0xab);
    try testing.expectEqual(@as(usize, 9000), linux.write(fds[1], &big, big.len));
    try testing.expectError(error.WouldBlock, sock.recvDatagramLimit(1 << 20));
    try testing.expectEqual(@as(usize, 2 * initial_recv_buf_len), sock.buf.len);
}

test "mutation 2026-11-27: awaitAckOver: framing errors, foreign replies, control messages" {
    const gpa_ = testing.allocator;
    const trunc = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const s1 = [_][]const u8{&trunc};
    var t1: MutT = .{ .script = &s1 };
    try testing.expectError(error.MalformedReply, awaitAckOver(&t1, 42));
    // A reply for another pid, then for another seq, then ours: both foreign ones are skipped.
    const f_pid = cannedWith(codec.NLMSG_ERROR, 0, 42, 9, -1);
    const f_seq = cannedWith(codec.NLMSG_ERROR, 0, 41, 7, -1);
    const ack = cannedWith(codec.NLMSG_ERROR, 0, 42, 7, 0);
    const s2 = [_][]const u8{ &f_pid, &f_seq, &ack };
    var t2: MutT = .{ .script = &s2 };
    try awaitAckOver(&t2, 42);
    try testing.expectEqual(@as(usize, 3), t2.pos);
    try testing.expectEqual(@as(usize, 1), t2.captures);
    // An NLMSG_ERROR without its errno is malformed, never an ACK.
    const noerrno = cannedMessage(codec.NLMSG_ERROR, 0, 42, 7);
    const s3 = [_][]const u8{&noerrno};
    var t3: MutT = .{ .script = &s3 };
    try testing.expectError(error.MalformedReply, awaitAckOver(&t3, 42));
    // NLMSG_OVERRUN is reported as itself; a mapped errno is returned with its extended ACK captured.
    const ov = cannedMessage(codec.NLMSG_OVERRUN, 0, 42, 7);
    const s4 = [_][]const u8{&ov};
    var t4: MutT = .{ .script = &s4 };
    try testing.expectError(error.Overrun, awaitAckOver(&t4, 42));
    const exists = cannedWith(codec.NLMSG_ERROR, 0, 42, 7, -@as(i32, @intCast(@backingInt(linux.E.EXIST))));
    const s5 = [_][]const u8{&exists};
    var t5: MutT = .{ .script = &s5 };
    try testing.expectError(error.Exists, awaitAckOver(&t5, 42));
    try testing.expectEqual(@as(usize, 1), t5.captures);
    _ = gpa_;
}

test "mutation 2026-11-27: getOver: framing errors, a null parse, the extended ACK" {
    const trunc = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const s1 = [_][]const u8{&trunc};
    var t1: MutT = .{ .script = &s1 };
    try testing.expectError(error.MalformedReply, getOver(Link, parseLink, &t1, 42, RTM_NEWLINK));
    // A reply that parses to "nothing usable" (an address record without an address) is malformed.
    const noaddr = try mutMsg(RTM_NEWADDR, 0, &([_]u8{ 2, 24, 0, 0, 1, 0, 0, 0 }));
    defer testing.allocator.free(noaddr);
    const s2 = [_][]const u8{noaddr};
    var t2: MutT = .{ .script = &s2 };
    try testing.expectError(error.MalformedReply, getOver(Address, parseAddress, &t2, 42, RTM_NEWADDR));
    // An NLMSG_ERROR without an errno is malformed; with one, the extended ACK is captured.
    const noerrno = cannedMessage(codec.NLMSG_ERROR, 0, 42, 7);
    const s3 = [_][]const u8{&noerrno};
    var t3: MutT = .{ .script = &s3 };
    try testing.expectError(error.MalformedReply, getOver(Link, parseLink, &t3, 42, RTM_NEWLINK));
    const nodev = cannedWith(codec.NLMSG_ERROR, 0, 42, 7, -@as(i32, @intCast(@backingInt(linux.E.NODEV))));
    const s4 = [_][]const u8{&nodev};
    var t4: MutT = .{ .script = &s4 };
    try testing.expectError(error.NoSuchDevice, getOver(Link, parseLink, &t4, 42, RTM_NEWLINK));
    try testing.expectEqual(@as(usize, 1), t4.captures);
}

const mut_keep = struct {
    fn rec(a: std.mem.Allocator, out: *std.ArrayList(Link), payload: []const u8, _: void) DumpError!void {
        const l = (parseLink(payload) catch return error.MalformedReply) orelse return;
        try out.append(a, l);
    }
};

test "mutation 2026-11-27: collectDumpPass: framing, control messages, foreign record types" {
    var out: std.ArrayList(Link) = .empty;
    defer out.deinit(testing.allocator);
    const trunc = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const s1 = [_][]const u8{&trunc};
    var t1: MutT = .{ .script = &s1 };
    try testing.expectError(error.MalformedReply, collectDumpPass(Link, void, mut_keep.rec, testing.allocator, &t1, &out, 42, RTM_NEWLINK, {}, 100));
    // A DONE carrying a negative errno fails the dump and captures the extended ACK.
    const failed = cannedWith(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7, -@as(i32, @intCast(@backingInt(linux.E.NOMEM))));
    const s2 = [_][]const u8{&failed};
    var t2: MutT = .{ .script = &s2 };
    try testing.expectError(error.SystemResources, collectDumpPass(Link, void, mut_keep.rec, testing.allocator, &t2, &out, 42, RTM_NEWLINK, {}, 100));
    try testing.expectEqual(@as(usize, 1), t2.captures);
    const ov = cannedMessage(codec.NLMSG_OVERRUN, 0, 42, 7);
    const s3 = [_][]const u8{&ov};
    var t3: MutT = .{ .script = &s3 };
    try testing.expectError(error.SystemResources, collectDumpPass(Link, void, mut_keep.rec, testing.allocator, &t3, &out, 42, RTM_NEWLINK, {}, 100));
    const noerrno = cannedMessage(codec.NLMSG_ERROR, 0, 42, 7);
    const s4 = [_][]const u8{&noerrno};
    var t4: MutT = .{ .script = &s4 };
    try testing.expectError(error.MalformedReply, collectDumpPass(Link, void, mut_keep.rec, testing.allocator, &t4, &out, 42, RTM_NEWLINK, {}, 100));
    // A payload message of a type nobody asked for is skipped, not handed to the record function.
    const lp = mutLinkPayload(5);
    const other = try mutMsg(RTM_NEWADDR, codec.NLM_F_MULTI, &lp);
    defer testing.allocator.free(other);
    const done = cannedMessage(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7);
    const s5 = [_][]const u8{ other, &done };
    var t5: MutT = .{ .script = &s5 };
    try testing.expectEqual(DumpPass.done, try collectDumpPass(Link, void, mut_keep.rec, testing.allocator, &t5, &out, 42, RTM_NEWLINK, {}, 100));
    try testing.expectEqual(@as(usize, 0), out.items.len);
}

test "mutation 2026-11-27: dumpOver: parse errors fail the dump, the client filter drops, the family goes out, a restart starts over" {
    const gpa_ = testing.allocator;
    // A record too short for its parser is a malformed reply, not an empty dump.
    const short = try mutMsg(RTM_NEWLINK, codec.NLM_F_MULTI, &.{ 1, 2, 3, 4 });
    defer gpa_.free(short);
    const done = cannedMessage(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7);
    const s1 = [_][]const u8{ short, &done };
    var t1: MutT = .{ .script = &s1 };
    try testing.expectError(error.MalformedReply, dumpOver(Link, parseLink, matchLink, gpa_, &t1, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{}));
    // The client-side filter drops what the family/interface filter excludes.
    const addr = try mutMsg(RTM_NEWADDR, codec.NLM_F_MULTI, &mutAddrPayload(2, 3, .{ 10, 0, 0, 1 }));
    defer gpa_.free(addr);
    const s2 = [_][]const u8{ addr, &done };
    var t2: MutT = .{ .script = &s2 };
    const none = try dumpOver(Address, parseAddress, matchAddress, gpa_, &t2, RTM_GETADDR, RTM_NEWADDR, ifaddrmsg_len, .{ .family = AF.INET6 });
    defer gpa_.free(none);
    try testing.expectEqual(@as(usize, 0), none.len);
    try testing.expectEqual(AF.INET6, t2.family);
    var t2b: MutT = .{ .script = &s2 };
    const one = try dumpOver(Address, parseAddress, matchAddress, gpa_, &t2b, RTM_GETADDR, RTM_NEWADDR, ifaddrmsg_len, .{ .family = AF.INET });
    defer gpa_.free(one);
    try testing.expectEqual(@as(usize, 1), one.len);
    try testing.expectEqual(AF.INET, t2b.family);
    var t2c: MutT = .{ .script = &s2 };
    const all = try dumpOver(Address, parseAddress, matchAddress, gpa_, &t2c, RTM_GETADDR, RTM_NEWADDR, ifaddrmsg_len, .{});
    defer gpa_.free(all);
    try testing.expectEqual(AF.UNSPEC, t2c.family);
    // A restart discards what the interrupted pass had collected.
    const l1p = mutLinkPayload(1);
    const l2p = mutLinkPayload(2);
    const rec1 = try mutMsg(RTM_NEWLINK, codec.NLM_F_MULTI, &l1p);
    defer gpa_.free(rec1);
    const rec2 = try mutMsg(RTM_NEWLINK, codec.NLM_F_MULTI, &l2p);
    defer gpa_.free(rec2);
    const intr = cannedMessage(codec.NLMSG_DONE, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, 42, 7);
    const d1 = try std.mem.concat(gpa_, u8, &.{ rec1, &intr });
    defer gpa_.free(d1);
    const d2 = try std.mem.concat(gpa_, u8, &.{ rec2, &done });
    defer gpa_.free(d2);
    const s3 = [_][]const u8{ d1, d2 };
    var t3: MutT = .{ .script = &s3 };
    const links = try dumpOver(Link, parseLink, matchLink, gpa_, &t3, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{});
    defer gpa_.free(links);
    try testing.expectEqual(@as(usize, 1), links.len);
    try testing.expectEqual(@as(u32, 2), links[0].index);
    try testing.expectEqual(@as(usize, 2), t3.sends);
}

fn mutAddrPayload(family: u8, ifindex: u32, addr: [4]u8) [16]u8 {
    var p: [16]u8 = @splat(0);
    p[0] = family;
    p[1] = 8;
    std.mem.writeInt(u32, p[4..8], ifindex, native_endian);
    // IFA_LOCAL, len 8
    std.mem.writeInt(u16, p[8..10], 8, native_endian);
    std.mem.writeInt(u16, p[10..12], ifa_local, native_endian);
    p[12..16].* = addr;
    return p;
}

test "mutation 2026-11-27: Filter.max_records above the global cap is the global cap" {
    // 4 Mi + 1 empty-payload records in ONE datagram; the parse and match are trivial,
    // so the item list stays at one byte per record.
    const n: usize = max_dump_records + 1;
    const buf = try testing.allocator.alloc(u8, n * codec.header_len);
    defer testing.allocator.free(buf);
    const one_msg = cannedMessage(RTM_NEWLINK, codec.NLM_F_MULTI, 42, 7);
    for (0..n) |i| @memcpy(buf[i * codec.header_len ..][0..codec.header_len], &one_msg);
    const triv = struct {
        fn parse(_: []const u8) codec.Error!?u8 {
            return 1;
        }
        fn match(_: u8, _: Filter) bool {
            return true;
        }
    };
    const s = [_][]const u8{buf};
    var t: MutT = .{ .script = &s };
    try testing.expectError(error.TooManyMessages, dumpOver(u8, triv.parse, triv.match, testing.allocator, &t, RTM_GETLINK, RTM_NEWLINK, ifinfomsg_len, .{ .max_records = std.math.maxInt(u32) }));
}

test "mutation 2026-11-27: dumpCollectOver: a short request is refused, restarts are bounded and start from scratch" {
    const gpa_ = testing.allocator;
    var short: [8]u8 = @splat(0);
    var t0: MutT = .{};
    try testing.expectError(error.InvalidRequest, dumpCollectOver(FdbEntry, collectFdb, gpa_, &t0, &short, RTM_NEWNEIGH));
    // Always interrupted: four attempts, then InconsistentDump.
    var request = cannedMessage(RTM_GETNEIGH, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, 42, 0);
    const intr = cannedMessage(codec.NLMSG_DONE, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, 42, 7);
    const s1 = [_][]const u8{ &intr, &intr, &intr, &intr, &intr, &intr };
    var t1: MutT = .{ .script = &s1 };
    try testing.expectError(error.InconsistentDump, dumpCollectOver(FdbEntry, collectFdb, gpa_, &t1, &request, RTM_NEWNEIGH));
    try testing.expectEqual(@as(usize, max_dump_attempts), t1.sends);
    // A restart drops the first pass's items.
    var fdb: [ndmsg_len]u8 = @splat(0);
    fdb[0] = AF.BRIDGE;
    const rec = try mutMsg(RTM_NEWNEIGH, codec.NLM_F_MULTI, &fdb);
    defer gpa_.free(rec);
    const done = cannedMessage(codec.NLMSG_DONE, codec.NLM_F_MULTI, 42, 7);
    const d1 = try std.mem.concat(gpa_, u8, &.{ rec, &intr });
    defer gpa_.free(d1);
    const d2 = try std.mem.concat(gpa_, u8, &.{ rec, &done });
    defer gpa_.free(d2);
    const s2 = [_][]const u8{ d1, d2 };
    var t2: MutT = .{ .script = &s2 };
    const got = try dumpCollectOver(FdbEntry, collectFdb, gpa_, &t2, &request, RTM_NEWNEIGH);
    defer gpa_.free(got);
    try testing.expectEqual(@as(usize, 1), got.len);
}

test "mutation 2026-11-27: the AF_BRIDGE collectors turn parse errors into MalformedReply" {
    const gpa_ = testing.allocator;
    var fo: std.ArrayList(FdbEntry) = .empty;
    defer fo.deinit(gpa_);
    try testing.expectError(error.MalformedReply, collectFdb(gpa_, &fo, &.{ 1, 2, 3 }));
    var bo: std.ArrayList(BrportInfo) = .empty;
    defer bo.deinit(gpa_);
    try testing.expectError(error.MalformedReply, collectBrport(gpa_, &bo, &.{ 1, 2, 3 }));
    var vo: std.ArrayList(VlanEntry) = .empty;
    defer vo.deinit(gpa_);
    try testing.expectError(error.MalformedReply, collectVlans(gpa_, &vo, &.{ 1, 2, 3 }));
    // A valid FDB record is appended.
    var fdb: [ndmsg_len]u8 = @splat(0);
    fdb[0] = AF.BRIDGE;
    try collectFdb(gpa_, &fo, &fdb);
    try testing.expectEqual(@as(usize, 1), fo.items.len);
    var bp: [ifinfomsg_len]u8 = @splat(0);
    bp[0] = AF.BRIDGE;
    var pi: std.ArrayList(u8) = .empty;
    defer pi.deinit(gpa_);
    try codec.appendPadded(gpa_, &pi, &bp);
    var inner: std.ArrayList(u8) = .empty;
    defer inner.deinit(gpa_);
    try codec.appendAttrU8(gpa_, &inner, bridge.IFLA_BRPORT.STATE, 3);
    try codec.appendAttr(gpa_, &pi, bridge.IFLA_PROTINFO, inner.items);
    try collectBrport(gpa_, &bo, pi.items);
    try testing.expectEqual(@as(usize, 1), bo.items.len);
}

// ── 2026-11-27 mutation run: write-op wiring that only a kernel can answer ───

test "mutation 2026-11-27: integration (netns): replace semantics, duplicate rules, neighbours, nexthop families, overrun mappings through the Socket ops" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const rc = linux.fork();
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        else => return error.SkipZigTest,
    }
    if (rc == 0) {
        var code: u8 = netns_skip;
        if (enterNetns()) {
            if (netnsMutationRoundTrip()) |_| {
                code = 0;
            } else |err| {
                code = switch (err) {
                    error.AccessDenied => netns_skip,
                    else => netns_fail,
                };
            }
        }
        linux.exit_group(code);
    }
    const pid: i32 = @intCast(rc);
    var status: u32 = 0;
    while (true) {
        const wrc = linux.waitpid(pid, @ptrCast(&status), 0);
        switch (linux.errno(wrc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.TestUnexpectedResult,
        }
    }
    if (status & 0x7f != 0) return error.TestChildKilledBySignal;
    switch (@as(u8, @truncate(status >> 8))) {
        0 => {},
        netns_skip => {
            if (verboseSkip()) std.debug.print("SKIPPED (netns mutation round-trip): no netns here\n", .{});
            return error.SkipZigTest;
        },
        else => return error.TestNetnsRoundTripFailed,
    }
}

fn netnsMutationRoundTrip() !void {
    netnsStep("Socket.open");
    var nl = try Socket.open(std.heap.page_allocator); // global-alloc-ok: fork()'d child of a netns integration test
    defer nl.close();
    return netnsMutationOn(&nl) catch |err| {
        netnsReport("mutation wiring", err, &nl);
        return err;
    };
}

fn netnsMutationOn(nl: *Socket) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: fork()'d child of a netns integration test
    netnsStep("linkAdd(dummy)");
    try nl.linkAdd(.{ .name = "nlm0", .kind = "dummy", .up = true }, .{});
    const dev = (try findLink(nl, "nlm0")) orelse return error.TestLinkMissing;

    // addressAdd: the default is exclusive (a second add is EEXIST), `.replace` updates in place.
    var spec: AddressSpec = .{ .ifindex = dev.index, .local = &.{ 10, 77, 0, 1 }, .prefixlen = 24 };
    netnsStep("addressAdd");
    try nl.addressAdd(spec, .{});
    netnsStep("addressAdd(again)");
    try expectWriteError(error.Exists, nl.addressAdd(spec, .{}));
    spec.valid_lft = 600;
    spec.preferred_lft = 300;
    netnsStep("addressAdd(replace)");
    try nl.addressAdd(spec, .{ .replace = true });
    const addrs = try nl.addresses(.{ .ifindex = dev.index, .family = AF.INET });
    defer gpa.free(addrs);
    var replaced = false;
    for (addrs) |a| {
        if (a.valid_lft == 600 and a.preferred_lft == 300) replaced = true;
    }
    if (!replaced) return error.TestReplaceNotApplied;

    // ruleAdd: the same rule twice is EEXIST with the default flags.
    const rule: RuleSpec = .{ .src = &.{ 10, 78, 0, 0 }, .src_len = 16, .table = 178, .priority = 17800 };
    netnsStep("ruleAdd");
    try nl.ruleAdd(rule, .{});
    netnsStep("ruleAdd(again)");
    try expectWriteError(error.Exists, nl.ruleAdd(rule, .{}));

    // neighborAdd / neighborDel on an ARP-capable device (a bridge): the add must succeed, the
    // delete must remove it. (A dummy device is IFF_NOARP and the kernel's strict delete check
    // answers EINVAL to a mis-typed request, which is why this is not tried on `nlm0`.)
    var br_ok = true;
    netnsStep("linkAdd(bridge)");
    nl.linkAdd(.{ .name = "nlm1", .kind = "bridge", .up = true }, .{}) catch |err| switch (err) {
        error.NotSupported => br_ok = false,
        else => return err,
    };
    if (br_ok) {
        const br = (try findLink(nl, "nlm1")) orelse return error.TestLinkMissing;
        const mac: [6]u8 = .{ 2, 0, 0, 0, 7, 7 };
        netnsStep("neighborAdd");
        try nl.neighborAdd(.{ .ifindex = br.index, .dst = &.{ 10, 77, 0, 9 }, .lladdr = &mac }, .{});
        const ns = try nl.neighbors(.{ .ifindex = br.index, .family = AF.INET });
        defer gpa.free(ns);
        var seen = false;
        for (ns) |n| {
            if (std.mem.eql(u8, n.dstBytes(), &.{ 10, 77, 0, 9 }) and std.mem.eql(u8, n.lladdrBytes(), &mac)) seen = true;
        }
        if (!seen) return error.TestNeighborNotFound;
        netnsStep("neighborDel");
        try nl.neighborDel(.{ .ifindex = br.index, .dst = &.{ 10, 77, 0, 9 } });
        const ns2 = try nl.neighbors(.{ .ifindex = br.index, .family = AF.INET });
        defer gpa.free(ns2);
        for (ns2) |n| {
            if (std.mem.eql(u8, n.dstBytes(), &.{ 10, 77, 0, 9 })) return error.TestNeighborNotDeleted;
        }
        // A flush of the AF_BRIDGE table over every state meets the bridge's FDB entries (a bridge
        // with a port has its own and the port's local entries, all PERMANENT): they carry no
        // NDA_DST, are skipped, and must not stop the flush.
        netnsStep("linkAdd(dummy port)");
        try nl.linkAdd(.{ .name = "nlm2", .kind = "dummy", .up = true }, .{});
        const port = (try findLink(nl, "nlm2")) orelse return error.TestLinkMissing;
        netnsStep("portEnslave");
        try nl.portEnslave(port.index, br.index);
        netnsStep("neighborFlush(all states)");
        const fr = try nl.neighborFlush(.{ .family = AF.BRIDGE, .state_mask = ~@as(u16, 0) });
        if (fr.stopped != null) return error.TestFlushStopped;
    }

    // nexthop objects: a gateway nexthop is IPv4, a group passes every family filter.
    // Support is probed with the dump (EOPNOTSUPP is `InvalidRequest` there); once the kernel
    // has nexthop objects, every add below must succeed.
    var nh_ok = true;
    netnsStep("nexthops(probe)");
    if (nl.nexthops(.{})) |probe| gpa.free(probe) else |err| switch (err) {
        error.InvalidRequest => nh_ok = false,
        else => return err,
    }
    if (nh_ok) {
        netnsStep("nexthopAdd");
        try nl.nexthopAdd(.{ .id = 61, .gateway = &.{ 10, 77, 0, 9 }, .oif = dev.index }, .{});
        netnsStep("nexthopAdd(group)");
        try nl.nexthopAdd(.{ .id = 63, .group = &.{.{ .id = 61 }} }, .{});
        netnsStep("nexthopGet");
        const got = try nl.nexthopGet(61);
        if (got.id != 61) return error.TestNexthopWrongId;
        const v4 = try nl.nexthops(.{ .family = AF.INET });
        defer gpa.free(v4);
        const v6 = try nl.nexthops(.{ .family = AF.INET6 });
        defer gpa.free(v6);
        const every = try nl.nexthops(.{});
        defer gpa.free(every);
        if (!hasNexthop(v4, 61) or !hasNexthop(v4, 63)) return error.TestNexthopFilterV4;
        if (hasNexthop(v6, 61) or !hasNexthop(v6, 63)) return error.TestNexthopFilterV6;
        if (!hasNexthop(every, 61) or !hasNexthop(every, 63)) return error.TestNexthopFilterAll;
    }

    try netnsOverrun(nl);
}

const overrun_names = [_][]const u8{ "nlo0", "nlo1", "nlo2", "nlo3", "nlo4", "nlo5", "nlo6", "nlo7" };

/// Create and delete a handful of dummy devices: every one of them is a multicast
/// notification for a monitor socket.
fn netnsBurst(nl: *Socket) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: fork()'d child of a netns integration test
    netnsStep("burst(linkAdd)");
    for (overrun_names) |n| try nl.linkAdd(.{ .name = n, .kind = "dummy" }, .{});
    netnsStep("burst(linkDel)");
    const ls = try nl.links();
    defer gpa.free(ls);
    for (ls) |l| {
        if (std.mem.startsWith(u8, l.name(), "nlo")) try nl.linkDel(l.index);
    }
}

fn netnsDrain(mon: *Socket) void {
    while (mon.recvDatagramStrict()) |_| {} else |_| {}
}

/// A monitor socket whose receive queue overflows: the kernel reports ENOBUFS once,
/// and each receive path maps it to its own vocabulary (`Overrun` strict, `SystemResources`
/// on the rtnetlink paths).
fn netnsOverrun(nl: *Socket) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: fork()'d child of a netns integration test
    netnsStep("openMonitor");
    var mon = try Socket.openMonitor(gpa, try rtnlGroupMask(&.{RTNLGRP.LINK}));
    defer mon.close();
    const small: u32 = 2304;
    _ = linux.setsockopt(mon.fd, linux.SOL.SOCKET, linux.SO.RCVBUF, @ptrCast(&small), @sizeOf(u32));
    try mon.setRecvTimeout(50);

    netnsStep("overrun(recvDatagramStrict)");
    try netnsBurst(nl);
    try testing.expectError(error.Overrun, mon.recvDatagramStrict());
    netnsDrain(&mon);

    netnsStep("overrun(recvDatagram)");
    try netnsBurst(nl);
    try testing.expectError(error.SystemResources, mon.recvDatagram());
    netnsDrain(&mon);

    netnsStep("overrun(awaitAck)");
    try netnsBurst(nl);
    try testing.expectError(error.SystemResources, mon.awaitAck(12345));
    netnsDrain(&mon);

    netnsStep("overrun(getOp)");
    try netnsBurst(nl);
    const req = try gpa.dupe(u8, &cannedMessage(codec.NLMSG_NOOP, 0, mon.nextSeq(), 0));
    try testing.expectError(error.SystemResources, mon.getOp(Link, parseLink, req, RTM_NEWLINK));
}

fn hasNexthop(list: []const Nexthop, id: u32) bool {
    for (list) |n| if (n.id == id) return true;
    return false;
}

test "link kinds: every member of the IPv6 tunnels, vti, xfrm, bareudp and netkit builds and reads back" {
    const gpa = testing.allocator;
    const a6: [16]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const b6: [16]u8 = .{ 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
    const f = (Create{}).flags();

    // Values are those of the iproute2 / kernel attributes (linux/if_tunnel.h,
    // linux/if_link.h); flowinfo is tclass << 20 | flow label.
    const g = try linkRoundTrip(.{ .name = "g6", .kind = "ip6gretap", .parent = 9, .kind_data = .{ .ip6gre = .{
        .local = &a6,
        .remote = &b6,
        .ttl = 11,
        .encap_limit = 12,
        .tclass = 0xA5,
        .flowlabel = 0x54321,
        .ikey = 0x01020304,
        .okey = 0x0a0b0c0d,
        .flags = 0x44,
        .fwmark = 0xdeadbeef,
    } } });
    const gi = g.info.ip6gre;
    try testing.expectEqual(@as(u32, 0), g.parent);
    try testing.expectEqual(@as(u32, 9), gi.link);
    try testing.expectEqualSlices(u8, &a6, gi.local.bytes());
    try testing.expectEqualSlices(u8, &b6, gi.remote.bytes());
    try testing.expectEqual(@as(u8, 11), gi.ttl);
    try testing.expectEqual(@as(u8, 12), gi.encap_limit);
    try testing.expectEqual(@as(u8, 0xA5), gi.tclass);
    try testing.expectEqual(@as(u20, 0x54321), gi.flowlabel);
    try testing.expectEqual(@as(u32, 0x01020304), gi.ikey);
    try testing.expectEqual(@as(u32, 0x0a0b0c0d), gi.okey);
    try testing.expectEqual(@as(u16, 0x2000), gi.iflags);
    try testing.expectEqual(@as(u16, 0x2000), gi.oflags);
    try testing.expectEqual(@as(u32, 0x44), gi.flags);
    try testing.expectEqual(@as(u32, 0xdeadbeef), gi.fwmark);
    // No key given: no GRE_KEY flag.
    const g0 = try linkRoundTrip(.{ .name = "g6", .kind = "ip6gre", .kind_data = .{ .ip6gre = .{ .ttl = 1 } } });
    try testing.expectEqual(@as(u16, 0), g0.info.ip6gre.iflags);
    try testing.expectEqual(@as(u16, 0), g0.info.ip6gre.oflags);

    const t = try linkRoundTrip(.{ .name = "t6", .kind = "ip6tnl", .parent = 8, .kind_data = .{ .ip6tnl = .{
        .proto = .mplsip6,
        .local = &a6,
        .remote = &b6,
        .ttl = 13,
        .encap_limit = 14,
        .tclass = 0x5A,
        .flowlabel = 0x0abcd,
        .flags = 0x42,
        .fwmark = 0x01020304,
    } } });
    const ti = t.info.ip6tnl;
    try testing.expectEqual(@as(u32, 0), t.parent);
    try testing.expectEqual(@as(u32, 8), ti.link);
    try testing.expectEqual(@as(u8, 137), ti.proto);
    try testing.expectEqualSlices(u8, &a6, ti.local.bytes());
    try testing.expectEqualSlices(u8, &b6, ti.remote.bytes());
    try testing.expectEqual(@as(u8, 13), ti.ttl);
    try testing.expectEqual(@as(u8, 14), ti.encap_limit);
    try testing.expectEqual(@as(u8, 0x5A), ti.tclass);
    try testing.expectEqual(@as(u20, 0x0abcd), ti.flowlabel);
    try testing.expectEqual(@as(u32, 0x42), ti.flags);
    try testing.expectEqual(@as(u32, 0x01020304), ti.fwmark);

    // A 4-byte address is no IPv6 address, on either side.
    const a4: []const u8 = &.{ 10, 0, 0, 1 };
    try testing.expectError(error.InvalidAddressLength, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "ip6gre", .kind_data = .{ .ip6gre = .{ .local = a4 } } }));
    try testing.expectError(error.InvalidAddressLength, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "ip6gre", .kind_data = .{ .ip6gre = .{ .remote = a4 } } }));
    try testing.expectError(error.InvalidAddressLength, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "ip6tnl", .kind_data = .{ .ip6tnl = .{ .local = a4 } } }));
    try testing.expectError(error.InvalidAddressLength, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "ip6tnl", .kind_data = .{ .ip6tnl = .{ .remote = a4 } } }));
    // Only a flow label, or only a traffic class, still sets the one word.
    const fl = try linkRoundTrip(.{ .name = "t6", .kind = "ip6tnl", .kind_data = .{ .ip6tnl = .{ .flowlabel = 0x12345 } } });
    try testing.expectEqual(@as(u20, 0x12345), fl.info.ip6tnl.flowlabel);
    try testing.expectEqual(@as(u8, 0), fl.info.ip6tnl.tclass);
    const tc = try linkRoundTrip(.{ .name = "t6", .kind = "ip6tnl", .kind_data = .{ .ip6tnl = .{ .tclass = 0x7f } } });
    try testing.expectEqual(@as(u8, 0x7f), tc.info.ip6tnl.tclass);
    try testing.expectEqual(@as(u20, 0), tc.info.ip6tnl.flowlabel);

    const v = try linkRoundTrip(.{ .name = "v4", .kind = "vti", .parent = 7, .kind_data = .{ .vti = .{
        .local = a4,
        .remote = &.{ 10, 0, 0, 2 },
        .ikey = 0x11223344,
        .okey = 0x55667788,
        .fwmark = 0x99aabbcc,
    } } });
    const vi = v.info.vti;
    try testing.expectEqual(@as(u32, 0), v.parent);
    try testing.expectEqual(@as(u32, 7), vi.link);
    try testing.expectEqualSlices(u8, a4, vi.local.bytes());
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 2 }, vi.remote.bytes());
    try testing.expectEqual(@as(u32, 0x11223344), vi.ikey);
    try testing.expectEqual(@as(u32, 0x55667788), vi.okey);
    try testing.expectEqual(@as(u32, 0x99aabbcc), vi.fwmark);
    const v6 = try linkRoundTrip(.{ .name = "v6", .kind = "vti6", .kind_data = .{ .vti = .{ .local = &a6, .remote = &b6 } } });
    try testing.expectEqualSlices(u8, &a6, v6.info.vti.local.bytes());
    try testing.expectEqualSlices(u8, &b6, v6.info.vti.remote.bytes());

    const x = try linkRoundTrip(.{ .name = "x0", .kind = "xfrm", .parent = 6, .kind_data = .{ .xfrm = .{ .if_id = 0x01020304 } } });
    try testing.expectEqual(@as(u32, 0x01020304), x.info.xfrm.if_id);
    try testing.expectEqual(@as(u32, 6), x.info.xfrm.link);

    // bareudp and netkit keep their lower device as the top-level IFLA_LINK.
    const b = try linkRoundTrip(.{ .name = "b0", .kind = "bareudp", .parent = 3, .kind_data = .{ .bareudp = .{ .port = 6635, .ethertype = 0x8847, .srcport_min = 1000, .multiproto = true } } });
    try testing.expectEqual(@as(u32, 3), b.parent);
    try testing.expectEqual(@as(u16, 6635), b.info.bareudp.port);
    try testing.expectEqual(@as(u16, 0x8847), b.info.bareudp.ethertype);
    try testing.expectEqual(@as(u16, 1000), b.info.bareudp.srcport_min);
    try testing.expect(b.info.bareudp.multiproto);
    const b1 = try linkRoundTrip(.{ .name = "b0", .kind = "bareudp", .kind_data = .{ .bareudp = .{ .port = 1, .ethertype = 2 } } });
    try testing.expect(!b1.info.bareudp.multiproto);
    try testing.expectError(error.InvalidKindData, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "bareudp", .kind_data = .{ .bareudp = .{ .port = 0, .ethertype = 2 } } }));
    try testing.expectError(error.InvalidKindData, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "bareudp", .kind_data = .{ .bareudp = .{ .port = 2, .ethertype = 0 } } }));

    const n = try linkRoundTrip(.{ .name = "n0", .kind = "netkit", .parent = 3, .kind_data = .{ .netkit = .{
        .peer = "123456789012345",
        .mode = .l3,
        .policy = .blackhole,
        .peer_policy = .blackhole,
        .scrub = .default,
        .peer_scrub = .default,
        .headroom = 0x0102,
        .tailroom = 0x0304,
    } } });
    const ni = n.info.netkit;
    try testing.expectEqual(@as(u32, 3), n.parent);
    try testing.expectEqual(@as(u32, 1), ni.mode);
    try testing.expectEqual(@as(u32, 2), ni.policy);
    try testing.expectEqual(@as(u32, 2), ni.peer_policy);
    try testing.expectEqual(@as(u32, 1), ni.scrub);
    try testing.expectEqual(@as(u32, 1), ni.peer_scrub);
    try testing.expectEqual(@as(u16, 0x0102), ni.headroom);
    try testing.expectEqual(@as(u16, 0x0304), ni.tailroom);
    try testing.expectError(error.InvalidName, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "netkit", .kind_data = .{ .netkit = .{ .peer = "1234567890123456" } } }));
    try testing.expectError(error.InvalidName, buildLinkAddRequest(gpa, 1, f, .{ .name = "a", .kind = "netkit", .kind_data = .{ .netkit = .{ .peer = "" } } }));
}

test "mutation 2026-12-15: nexthop requests that cannot be built are refused before the kernel is asked" {
    var s = Socket.open(testing.allocator) catch return error.SkipZigTest;
    defer s.close();
    try testing.expectError(error.InvalidRequest, s.nexthopGetWithFlags(0, 0));
    try testing.expectError(error.InvalidRequest, s.nexthopBucketsFiltered(.{ .nh_id = 0 }));
    // An allocation failure while building is OutOfMemory, not a bad request.
    const real = s.gpa;
    defer s.gpa = real;
    var f1 = testing.FailingAllocator.init(real, .{ .fail_index = 0 });
    s.gpa = f1.allocator();
    try testing.expectError(error.OutOfMemory, s.nexthopGetWithFlags(5, 0));
    var f2 = testing.FailingAllocator.init(real, .{ .fail_index = 0 });
    s.gpa = f2.allocator();
    try testing.expectError(error.OutOfMemory, s.nexthopBucketsFiltered(.{ .group_id = 5 }));
}

test "mutation 2026-12-15: collectBucket maps a payload shorter than nhmsg to MalformedReply and keeps nothing" {
    var out: std.ArrayList(NexthopBucket) = .empty;
    defer out.deinit(testing.allocator);
    try testing.expectError(error.MalformedReply, collectBucket(testing.allocator, &out, "\x00\x00\x00"));
    try testing.expectEqual(@as(usize, 0), out.items.len);
}

// ── link alternative names and address labels (2026-12-25) ──────────────────
// Request and reply bytes captured with `strace -xx` from iproute2 6.19.0 in
// `unshare -rn`; `nlmsg_seq` is normalised to 1.

test "altname: add and delete requests are byte-equal to ip link property" {
    if (native_endian != .little) return error.SkipZigTest; // golden bytes are LE
    const gpa = testing.allocator;
    const long = "alt-one-long-name-0123456789";
    const add = try buildAltNameRequest(gpa, 1, RTM_NEWLINKPROP, codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_EXCL | codec.NLM_F_CREATE | codec.NLM_F_APPEND, 2, long);
    defer gpa.free(add);
    try testing.expectEqualSlices(u8, "\x48\x00\x00\x00\x6c\x00\x05\x0e\x01\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x28\x00\x34\x80\x21\x00\x35\x00" ++ long ++ "\x00\x00\x00\x00", add);

    const del = try buildAltNameRequest(gpa, 1, RTM_DELLINKPROP, codec.NLM_F_REQUEST | codec.NLM_F_ACK, 2, "alt2");
    defer gpa.free(del);
    try testing.expectEqualSlices(u8, "\x30\x00\x00\x00\x6d\x00\x05\x00\x01\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x10\x00\x34\x80\x09\x00\x35\x00alt2\x00\x00\x00\x00", del);

    const max: [altifnamsiz]u8 = @splat('a');
    const ok = try buildAltNameRequest(gpa, 1, RTM_DELLINKPROP, 0, 2, max[0 .. altifnamsiz - 1]);
    gpa.free(ok);
    for ([_][]const u8{ "", &max, "a\x00b" }) |bad|
        try testing.expectError(error.InvalidName, buildAltNameRequest(gpa, 1, RTM_DELLINKPROP, 0, 2, bad));
}

test "linkByName: a name past IFNAMSIZ goes as IFLA_ALT_IFNAME" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    const long = "alt-one-long-name-0123456789";
    const req = try buildLinkGetRequest(gpa, 1, 0, long);
    defer gpa.free(req);
    try testing.expectEqualSlices(u8, "\x21\x00\x35\x00" ++ long ++ "\x00\x00\x00\x00", req[32..]);

    // 15 bytes is still an IFLA_IFNAME, 16 is not.
    const at = try buildLinkGetRequest(gpa, 1, 0, "abcdefghijklmno");
    defer gpa.free(at);
    try testing.expectEqual(IFLA_IFNAME, std.mem.readInt(u16, at[34..36], native_endian));
    const past = try buildLinkGetRequest(gpa, 1, 0, "abcdefghijklmnop");
    defer gpa.free(past);
    try testing.expectEqual(IFLA_ALT_IFNAME, std.mem.readInt(u16, past[34..36], native_endian));
}

test "parseLink: alternative names of IFLA_PROP_LIST" {
    if (native_endian != .little) return error.SkipZigTest;
    const long = "alt-one-long-name-0123456789";
    const head = "\x00\x00\x01\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x07\x00\x03\x00d0\x00\x00";
    const msg = head ++ "\x34\x00\x34\x80" ++ "\x21\x00\x35\x00" ++ long ++ "\x00\x00\x00\x00" ++ "\x09\x00\x35\x00alt2\x00\x00\x00\x00";
    const l = (try parseLink(msg)).?;
    try testing.expectEqual(@as(u16, 2), l.alt_count);
    var it = l.altNames();
    try testing.expectEqualStrings(long, it.next().?);
    try testing.expectEqualStrings("alt2", it.next().?);
    try testing.expect(it.next() == null);
    try testing.expectEqualStrings("d0", l.name());

    const none = (try parseLink(head)).?;
    try testing.expectEqual(@as(u16, 0), none.alt_count);
    var none_it = none.altNames();
    try testing.expect(none_it.next() == null);

    // A name that does not fit what is left is skipped whole and counted; a
    // shorter one after it is still stored. A broken list ends quietly.
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try list.appendSlice(gpa, head);
    const nest = try codec.nestBegin(gpa, &list, IFLA_PROP_LIST | codec.NLA_F_NESTED);
    const full: [altifnamsiz - 1]u8 = @splat('f');
    try codec.appendAttr(gpa, &list, IFLA_ALT_IFNAME, "\x00");
    try codec.appendAttr(gpa, &list, IFLA_IFNAME, "not-an-altname\x00"); // another property
    try codec.appendAttr(gpa, &list, IFLA_ALT_IFNAME, full[0..100] ++ "\x00");
    try codec.appendAttr(gpa, &list, IFLA_ALT_IFNAME, full[0..27] ++ "\x00"); // exactly one byte too long
    try codec.appendAttr(gpa, &list, IFLA_ALT_IFNAME, full[0..26] ++ "\x00"); // fills the buffer
    try codec.appendAttr(gpa, &list, IFLA_ALT_IFNAME, "z\x00");
    try list.appendSlice(gpa, "\x02\x00\x35\x00");
    try codec.nestEnd(&list, nest);
    const m = (try parseLink(list.items)).?;
    try testing.expectEqual(@as(u16, 4), m.alt_count);
    var mit = m.altNames();
    try testing.expectEqual(@as(usize, 100), mit.next().?.len);
    try testing.expectEqual(@as(usize, 26), mit.next().?.len);
    try testing.expect(mit.next() == null);
    try testing.expectEqual(@as(u8, Link.alt_buf_len), m.alt_len);
}

test "addrlabel: requests are byte-equal to ip addrlabel, replies decode" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    const spec: AddrLabelSpec = .{ .prefix = .{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0)), .prefixlen = 32, .label = 99, .ifindex = 2 };
    const body = "\x0a\x00\x20\x00\x02\x00\x00\x00\x00\x00\x00\x00" ++
        "\x08\x00\x02\x00\x63\x00\x00\x00" ++
        "\x14\x00\x01\x00\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    const add = try buildAddrLabelRequest(gpa, 1, RTM_NEWADDRLABEL, (Create{}).flags(), spec);
    defer gpa.free(add);
    try testing.expectEqualSlices(u8, "\x38\x00\x00\x00\x48\x00\x05\x06\x01\x00\x00\x00\x00\x00\x00\x00" ++ body, add);
    const del = try buildAddrLabelRequest(gpa, 1, RTM_DELADDRLABEL, codec.NLM_F_REQUEST | codec.NLM_F_ACK, spec);
    defer gpa.free(del);
    try testing.expectEqualSlices(u8, "\x38\x00\x00\x00\x49\x00\x05\x00\x01\x00\x00\x00\x00\x00\x00\x00" ++ body, del);

    var bad = spec;
    bad.prefixlen = 129;
    try testing.expectError(error.InvalidPrefixLength, buildAddrLabelRequest(gpa, 1, RTM_NEWADDRLABEL, 0, bad));
    bad.prefixlen = 128;
    gpa.free(try buildAddrLabelRequest(gpa, 1, RTM_NEWADDRLABEL, 0, bad));

    const got = (try parseAddrLabel(body)).?;
    try testing.expectEqual(@as(u8, 10), got.family);
    try testing.expectEqualSlices(u8, &spec.prefix, &got.prefix);
    try testing.expectEqual(@as(u8, 32), got.prefixlen);
    try testing.expectEqual(@as(u32, 2), got.ifindex);
    try testing.expectEqual(@as(u32, 99), got.label);
    try testing.expect(matchAddrLabel(got, .{}));
    try testing.expect(matchAddrLabel(got, .{ .family = AF.INET6 }));
    try testing.expect(!matchAddrLabel(got, .{ .family = AF.INET }));

    try testing.expectError(error.Truncated, parseAddrLabel(body[0 .. ifaddrlblmsg_len - 1]));
    try testing.expectEqual(@as(?AddrLabel, null), try parseAddrLabel(body[0..ifaddrlblmsg_len]));
    try testing.expectEqual(@as(?AddrLabel, null), try parseAddrLabel(body[0 .. ifaddrlblmsg_len + 8])); // label only
    try testing.expectEqual(@as(?AddrLabel, null), try parseAddrLabel(body[0..ifaddrlblmsg_len] ++ body[ifaddrlblmsg_len + 8 ..])); // address only
    try testing.expectError(error.BadLength, parseAddrLabel(body[0..ifaddrlblmsg_len] ++ "\x06\x00\x02\x00\x63\x00\x00\x00"));
    // An address that is not 16 bytes is no prefix, longer or shorter.
    const label_attr = body[ifaddrlblmsg_len..][0..8];
    try testing.expectEqual(@as(?AddrLabel, null), try parseAddrLabel(body[0..ifaddrlblmsg_len] ++ label_attr ++ "\x15\x00\x01\x00" ++ "0123456789abcdefg" ++ "\x00\x00\x00"));
}

test "addrLabelAdd: a refused request is answered, not ignored" {
    var nl = Socket.open(testing.allocator) catch |err| switch (err) {
        error.AccessDenied, error.ProtocolNotSupported => return error.SkipZigTest,
        else => return err,
    };
    defer nl.close();
    try nl.setRecvTimeout(1000);
    // The kernel accepts the label 0xffffffff from nobody, so nothing changes
    // even with CAP_NET_ADMIN (without it the answer is EPERM).
    const spec: AddrLabelSpec = .{ .prefix = @splat(0), .prefixlen = 128, .label = std.math.maxInt(u32) };
    if (nl.addrLabelAdd(spec, .{})) |_| return error.TestUnexpectedResult else |err| switch (err) {
        error.AccessDenied, error.InvalidRequest => {},
        else => return err,
    }
}
