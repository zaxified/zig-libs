# netlink

Pure-Zig **rtnetlink** transport + control API over `NETLINK_ROUTE`: enumerate
*and* configure links, addresses, routes, neighbors and Linux **bridges**
(FDB + VLAN filtering + port options) straight from the kernel control plane —
no `ip`/`bridge` shell-outs, no `/proc/net` parsing, no libc.

- No maintained pure-Zig netlink library exists.
- **Model after:** libmnl (minimal framing + validation discipline) and
  vishvananda/netlink (Go; typed dump queries). Wire format from the kernel
  UAPI headers and RFC 3549.
- **Platform:** linux (raw `std.os.linux` errno-encoded syscalls — a
  conscious ceiling). **Role:** client. **Concurrency:** reentrant (no
  globals; one `Socket` per thread/loop).
- **Deps:** none (std only) — the foundation of the sibling `genetlink`/`wireguard`
  modules and a way to retire `/proc/net` parsers.
- **Privileges:** RTM_GET* dumps are unprivileged; the write ops
  (`RTM_NEW*`/`RTM_DEL*`) need **CAP_NET_ADMIN**.

Provenance: clean-room from the kernel UAPI headers (`linux/netlink.h`,
`linux/rtnetlink.h`, `linux/if_link.h`, `linux/if_addr.h`,
`linux/neighbour.h`, `linux/if_bridge.h`, `linux/if.h`; GPL-2.0 WITH
Linux-syscall-note) and RFC 3549. The only committed files that are not source
are generated data, `tools/go_bench/go.mod` and `go.sum` (see below). No GPL header source is copied — only the
uncopyrightable ABI facts they document are used (numeric
message/attribute/flag constants, struct layouts). The operative mechanism is
the Linux-syscall-note exception itself: it explicitly states that using these
headers to make syscalls / interface with the kernel does not bring the
resulting work under the GPL, for userspace of ANY license — which is why this
module is cleanly MIT despite citing GPL-2.0 headers. Design references libmnl
(LGPL-2.1; validation/framing behavior only, no source consulted) and
vishvananda/netlink (Go, Apache-2.0; typed-query shape only) — original pure-Zig
implementation, no GPL/LGPL source ported.

Provenance of `tools/`: `tools/go_bench/go.mod` and `go.sum` were produced by
`go mod tidy` on 2026-11-02 for github.com/vishvananda/netlink v1.3.1
(Apache-2.0; its `netns` v0.0.5 and `golang.org/x/sys` v0.10.0 come with it);
nothing of that source is copied into this repository, the bench only calls it.

## API

```zig
const netlink = @import("netlink");

var nl = try netlink.Socket.open(gpa);
defer nl.close();

// Typed dumps — owned slices of plain structs; free with gpa.free(slice).
const ls = try nl.links();                                  // []Link
const as = try nl.addresses(.{ .family = netlink.AF.INET }); // []Address
const rs = try nl.routes(.{});                               // []Route
const ns = try nl.neighbors(.{ .ifindex = 2 });              // []Neighbor

for (ls) |l| _ = .{ l.index, l.name(), l.mtu, l.flags & netlink.IFF.UP, l.mac };
for (as) |a| _ = .{ a.family, a.bytes(), a.prefixlen, a.ifindex, a.label() };
for (rs) |r| _ = .{ r.table, r.dstBytes(), r.dst_prefixlen, r.gatewayBytes(), r.oif, r.priority };
for (ns) |n| _ = .{ n.dstBytes(), n.lladdrBytes(), n.state & netlink.NUD.REACHABLE };

// Write ops (RTM_NEW*/RTM_DEL*) — need CAP_NET_ADMIN. Every request carries
// NLM_F_ACK; the NLMSG_ERROR reply becomes a typed error, so a write never
// fails silently.
try nl.linkAdd(.{ .name = "dummy0", .kind = "dummy" }, .{});   // RTM_NEWLINK + LINKINFO
try nl.linkUp(ifindex);                                        // ifi_change = IFF_UP only
try nl.linkSet(ifindex, .{ .mtu = 1400, .name = "lab0" });     // attrs, ifi_change = 0
try nl.addressAdd(.{ .ifindex = ifindex, .local = &.{ 10, 11, 12, 1 },
                     .prefixlen = 24 }, .{});                  // .{} = CREATE|EXCL
try nl.routeAdd(.{ .dst = &.{ 10, 99, 0, 0 }, .dst_prefixlen = 24,
                   .oif = ifindex, .scope = netlink.RT_SCOPE.LINK }, .{});
try nl.neighborAdd(.{ .ifindex = ifindex, .dst = &.{ 10, 11, 12, 55 },
                      .lladdr = &.{ 0xde, 0xad, 0xbe, 0xef, 0, 1 } }, .{});
// …and the RTM_DEL* mirrors: addressDel / routeDel / neighborDel / linkDel.

// Bulk neighbour delete — the loop behind `ip neigh flush`, which iproute2
// has no single message for. Default state mask exempts PERMANENT/NOARP
// entries (static ARP), matching `ip neigh flush`'s own default; pass
// `state_mask` to reach them on purpose. See SPEC.md "Neighbour flush".
const flushed = try nl.neighborFlush(.{ .ifindex = ifindex, .family = netlink.AF.INET });
std.log.info("flushed {d} neighbours ({d} already gone)", .{ flushed.deleted, flushed.raced });

nl.routeAdd(bad_spec, .{}) catch |err| switch (err) {
    error.Exists, error.NoSuchDevice, error.NetworkUnreachable => {
        std.log.err("kernel said: {s}", .{nl.lastErrorMessage()}); // extended ACK
    },
    else => return err,
};
```

### Kind data, rules, counters, events

```zig
// veth pairs and VLANs (IFLA_INFO_DATA), read back with kind/parent/vlan_id.
try nl.linkAdd(.{ .name = "v0", .kind = "veth", .kind_data = .{ .veth = .{ .peer = "v1" } } }, .{});
try nl.linkAdd(.{ .name = "v0.20", .kind = "vlan", .parent = v0_index,
                  .kind_data = .{ .vlan = .{ .id = 20, .protocol = .dot1ad } } }, .{});
for (try nl.links()) |l| _ = .{ l.kind(), l.parent, l.master, l.operstate, l.vlan_id };

// `ip -s link`: IFLA_STATS64, decoded on every link dump.
if (l.stats) |s| _ = .{ s.rx_packets, s.tx_bytes, s.rx_dropped };

// `ip rule`: policy routing.
try nl.ruleAdd(.{ .src = &.{ 10, 0, 0, 0 }, .src_len = 8, .table = 100, .priority = 1000 }, .{});
const rules = try nl.rules(.{ .family = netlink.AF.INET });   // []Rule
try nl.ruleDel(.{ .family = netlink.AF.INET, .priority = 1000 });

// `ip monitor`: subscribe, then iterate typed events per datagram.
var mon = try netlink.Socket.openMonitor(gpa, try netlink.rtnlGroupMask(&.{
    netlink.RTNLGRP.LINK, netlink.RTNLGRP.IPV4_IFADDR, netlink.RTNLGRP.IPV4_ROUTE,
}));
defer mon.close();
while (true) {
    var it = mon.recvEvents() catch |err| switch (err) {
        error.Overrun => { /* events were lost: re-dump to resync */ continue; },
        else => return err,
    };
    while (try it.next()) |ev| switch (ev) {
        .link_new => |l| std.log.info("link {s} up={}", .{ l.name(), l.flags & netlink.IFF.UP != 0 }),
        .addr_del => |a| std.log.info("address gone on {d}", .{a.ifindex}),
        else => {},
    };
}
```

Monitoring needs no privilege (rtnetlink lets any user join its groups).

### Multipath, nexthops, lookups, more kinds

```zig
// ECMP route with weights and metrics; a hop-only route needs no gateway/oif at the top.
try nl.routeAdd(.{ .dst = &.{ 10, 99, 0, 0 }, .dst_prefixlen = 24, .mtu = 1400, .hops = &.{
    .{ .gateway = &.{ 10, 20, 0, 9 }, .oif = a }, .{ .gateway = &.{ 10, 21, 0, 9 }, .oif = b, .weight = 3 } } }, .{});
// Nexthop objects, a group of them, and a route that names the group.
try nl.nexthopAdd(.{ .id = 1, .gateway = &.{ 10, 20, 0, 9 }, .oif = a }, .{});
try nl.nexthopAdd(.{ .id = 3, .group = &.{ .{ .id = 1 }, .{ .id = 2, .weight = 4 } } }, .{});
try nl.routeAdd(.{ .dst = &.{ 10, 98, 0, 0 }, .dst_prefixlen = 24, .nhid = 3 }, .{});
const via = try nl.routeGet(.{ .dst = &.{ 10, 20, 0, 77 } });   // ip route get
const l = try nl.linkByName("eth0");                           // no full dump
try nl.linkAltNameAdd(l.index, "uplink-to-the-core-switch");     // ip link property add
var alt = (try nl.linkByName("uplink-to-the-core-switch")).altNames(); // while (alt.next()) |name| …
const doc_net = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0));
try nl.addrLabelAdd(.{ .prefix = doc_net, .prefixlen = 32, .label = 99 }, .{}); // ip addrlabel add
const labels = try nl.addrLabels();                            // free with gpa.free
try nl.linkAdd(.{ .name = "vx0", .kind = "vxlan", .parent = a,
    .kind_data = .{ .vxlan = .{ .vni = 42, .port = 4789 } } }, .{});
try nl.linkAdd(.{ .name = "gre1", .kind = "gre", .kind_data = .{ .gre = .{ .remote = &.{ 10, 0, 0, 2 },
    .pmtudisc = false, .ignore_df = true, .fwmark = 42 } } }, .{});
// l.info is .vxlan / .macvlan / .ipvlan / .vrf / .bond / .bridge / .gre / .iptun / .geneve
//        / .ip6gre / .ip6tnl / .vti / .xfrm / .bareudp / .netkit / .can
```

Kinds typed in `KindData`: veth, vlan, vxlan, macvlan/macvtap, ipvlan/ipvtap,
vrf, bond, gre/gretap, ipip/sit, geneve, ip6gre/ip6gretap, ip6tnl, vti/vti6,
xfrm, bareudp, netkit; ifb and vcan have no attributes (`.none`); "can" is read
back (`Link.info.can`) but cannot be created (only hardware drivers make it);
any other kind through `KindData.raw` (attributes as given). `Route.hops` keeps the first four hops
inline and counts the rest in `hop_count` (`MultipathIterator` walks all of
them from the raw bytes). `netlink.builders.route(...)` and its siblings build a
request without sending it, for a caller with its own transport. Rules take
`tos`, `goto`, `suppress_prefixlength`, `l3mdev`, `uidrange`, `ipproto`,
`sport`/`dport`; addresses take `preferred_lft`/`valid_lft`; `linkSet` takes
`group`, `alias`, `netns_fd`/`netns_pid`. Nexthop objects need Linux 5.3.
`RouteSpec.via` / `HopSpec.via` (`RTA_VIA`: an IPv4 route through an IPv6 next hop, `ip route add … via inet6 …`) and
`RouteSpec.src`/`src_prefixlen` (`RTA_SRC`, `ip -6 route add … from …`) are read back as `Route.via*` / `Route.src*`
/ `RouteHop.via*`.
`RouteSpec.encap` / `HopSpec.encap` (`ip route add … encap mpls|seg6|seg6local …`; `netlink.Encap`) builds MPLS label
stacks, SRv6 `seg6` (every mode; the SRH is built for you) and `seg6local` (every action's own options, `count`); any
other lightweight tunnel (BPF, ILA…) goes through `Encap.raw` with the nested attributes encoded by the caller. They read
back as `Route.encap` / `RouteHop.encap` (`EncapInfo`, segments in `ip route` order). MPLS needs the kernel's MPLS
modules, which a plain container often lacks.
`LinkChange.vf` (`VfSpec`) sets SR-IOV settings of one virtual function (`ip link set dev PF vf N mac|vlan|qos|proto|rate|min_tx_rate|max_tx_rate|spoofchk|state|trust|query_rss …`); `Socket.linkVfs(ifindex, name)` reads a device's VF list (`ip -d link show`); `netlink.vf.VfIterator` decodes an
`IFLA_VFINFO_LIST`. The kernel only accepts them on a device whose driver has SR-IOV ops.
`NexthopSpec.resilient` makes a nexthop group resilient (`type resilient buckets N idle_timer T unbalanced_timer T`,
timers in 1/100 s); `Nexthop.res` reads the arguments back and `nexthopBucketGet` / `nexthopBuckets` read the buckets.

### Bridges (AF_BRIDGE)

Everything `ip link … type bridge`, `bridge fdb`, `bridge vlan` and
`bridge link set` do — same socket, same ACK/ext-ACK discipline:

```zig
// 1. The bridge device itself (IFLA_LINKINFO/IFLA_INFO_DATA → IFLA_BR_*).
try nl.bridgeAdd(.{ .name = "br0", .vlan_filtering = true,
                    .stp_state = 1, .forward_delay = 100,
                    .ageing_time = 20000, .priority = 4096, .up = true }, .{});
try nl.portEnslave(veth_index, br_index);  // IFLA_MASTER
try nl.portRelease(veth_index);            // …nomaster

// 2. FDB — `bridge fdb add/del/show`, ndm_family = AF_BRIDGE.
try nl.fdbAdd(.{ .ifindex = veth_index, .lladdr = &mac, .vlan = 10,
                 .state = netlink.NUD.REACHABLE | netlink.NUD.NOARP,
                 .flags = netlink.NTF.MASTER }, .{});
const fdb = try nl.fdbEntries(.{ .master = br_index }); // []FdbEntry, kernel-filtered
for (fdb) |e| _ = .{ e.lladdrBytes(), e.vlan, e.master, e.isSelf(), e.isPermanent() };
try nl.fdbDel(.{ .ifindex = veth_index, .lladdr = &mac, .vlan = 10 });

// 3. VLAN filtering — IFLA_AF_SPEC/IFLA_BRIDGE_VLAN_INFO, ranges included.
try nl.bridgeVlanAdd(veth_index, .{ .vid = 10, .pvid = true, .untagged = true });
try nl.bridgeVlanAdd(veth_index, .{ .vid = 100, .vid_end = 200 });  // RANGE_BEGIN/END
try nl.bridgeVlanAdd(br_index,   .{ .vid = 20, .self = true });     // on the bridge itself
const vlans = try nl.bridgeVlans(.{ .ifindex = veth_index });       // []VlanEntry
for (vlans) |v| _ = .{ v.vid, v.vid_end, v.isPvid(), v.isUntagged(), v.count() };
try nl.bridgeVlanDel(veth_index, .{ .vid = 100, .vid_end = 200 });

// 4. Bridge-port options — IFLA_PROTINFO/IFLA_BRPORT_*.
try nl.brportSet(veth_index, .{ .state = netlink.BR_STATE.FORWARDING,
                                .learning = false, .unicast_flood = false,
                                .isolated = true });
const port = try nl.brportInfo(veth_index); // ?BrportInfo (state/learning/flood/…)
```

The builders and parsers behind these live in `netlink.bridge`
(`buildBridgeAddRequest`, `buildFdbRequest`, `buildFdbDumpRequest`,
`buildVlanRequest`, `buildVlanDumpRequest`, `buildBrportRequest`,
`buildBrportDumpRequest`, `parseFdb`, `parseVlans`, `parseBrport`) together
with the UAPI tables `IFLA_BR`, `IFLA_BRPORT`, `IFLA_BRIDGE`,
`BRIDGE_VLAN_INFO`, `BRIDGE_FLAGS`, `BR_STATE`, `RTEXT_FILTER` — all usable
standalone, without a socket.

Low-level, for custom queries and hand-built requests (all `pub`):
`netlink.codec` — bounds-checked `MessageIterator`/`AttrIterator`,
`Message.errorCode()` (NLMSG_ERROR → errno), `Message.errorMessage()`
(extended-ACK string), `Message.errorRequestSeq()` (which request of a batch
the kernel rejected), `appendHeader`/`appendAttr*`/`nestBegin`/`nestEnd`
encoders — plus `Socket.nextSeq()`/`Socket.requestAck()` (the write+ACK engine
sibling modules reuse), the typed payload parsers (`parseLink`,
`parseAddress`, `parseRoute`, `parseNeighbor`) and the UAPI constant tables
(`AF`, `IFF`, `RTA`, `NDA`, `NUD`, `RTN`, `RTPROT`, `NTF`, `IFA_F`,
`IFLA_INFO`, `RT_TABLE`, `RT_SCOPE`) and the `netlink.bridge` namespace.

Shared with the other netlink families (see SPEC.md § "Shared codec surface"):

- **Big-endian attribute accessors** — `Attr.asBe16/asBe32/asBe64` and
  `appendAttrBe16/appendAttrBe32/appendAttrBe64`, the network-byte-order twins
  of the host-order `asU16`/`asU32`/`appendAttrU*`. Every netfilter family
  (ctnetlink, nftables, nfqueue, nflog, cttimeout) needs them, because its
  integer attributes are network order *and* the kernel does not set
  `NLA_F_NET_BYTEORDER` on them.
- **`classifyDumpMessage(msg, portid, seq) DumpStep`** — the multi-part dump
  triage (stale/foreign reply, `NLM_F_DUMP_INTR` restart, `NLMSG_DONE`/`ERROR`/
  `NOOP`/`OVERRUN`, record). Pure and I/O-free, so a socket on another netlink
  protocol can share it; this module's own dumps are written on it.
- **`Socket.send` / `Socket.recvDatagram`** — the raw transport seam, for
  driving a message type this module does not model over the same bound
  socket. The received slice borrows the socket's buffer until the next call.
- **`Socket.openProtocol(gpa, protocol)` / `openProtocolGroups(gpa, protocol,
  groups)`** — the same socket on **any** netlink protocol
  (`NETLINK.NETFILTER`, `NETLINK.GENERIC`, …), optionally bound to multicast
  groups (legacy 32-bit mask: kernel group *n* = bit *n-1*). `Socket.open` is
  the unchanged `NETLINK_ROUTE` shorthand. This is what makes `Socket` the
  repo's **shared netlink transport**: bind, port-id capture,
  `NETLINK_EXT_ACK`, sequence allocation, the `MSG_PEEK|MSG_TRUNC`
  receive-sizing loop, extended-ACK capture and the ACK/error engine exist
  once, and `conntrack`, `nftables` and `tc` sit on them rather than keeping
  private copies. The typed rtnetlink ops below apply only to a
  `NETLINK_ROUTE` socket.
- **`Socket.recvDatagramStrict` / `Socket.awaitAckStrict`** — the same engines
  with `Overrun` (`ENOBUFS`: the kernel dropped messages, so an event stream
  must resynchronise) and `WouldBlock` (`EAGAIN`/`setRecvTimeout`) reported as
  themselves instead of folded into `SystemResources`/`RecvFailed`. The
  nfnetlink families need the distinction; rtnetlink never did.
- **`Socket.handle()` / `Socket.setRecvTimeout(ms)`** — poll/epoll integration
  and a `SO_RCVTIMEO` bound on blocking receives.

## Design notes

- **The attr walker is the security boundary.** Every `rta_len`/`nlmsg_len`
  is validated against the enclosing buffer before any slice is formed
  (mirroring `mnl_attr_ok`/`mnl_nlmsg_ok`); each step advances ≥ 4 bytes, so
  iteration is capped by construction. Malformed input → `error.Truncated` /
  `error.BadLength`, never a panic or OOB read. The walkers and the typed
  parsers are fuzzed (`std.testing.fuzz`).
- **Multi-part dumps:** `NLM_F_REQUEST|NLM_F_DUMP`, replies matched on
  (kernel-assigned portid, sequence number) and assembled until `NLMSG_DONE`;
  stale messages from an aborted earlier dump are skipped by the seq check.
  `NLM_F_DUMP_INTR` restarts the dump (up to 4 attempts), mirroring libnl.
- **Receive buffer** grows via a `MSG_PEEK|MSG_TRUNC` size probe (nothing is
  lost to truncation); datagrams whose sender pid != 0 (not the kernel) are
  dropped.
- **Scoping:** `Filter.family` is applied kernel-side (family byte of the
  request's fixed header) and re-checked client-side; `Filter.ifindex` is
  client-side only — kernel-side ifindex scoping would require
  `NETLINK_GET_STRICT_CHK` (Linux ≥ 4.20 opt-in). Dump requests carry the
  full fixed header (ifinfomsg/ifaddrmsg/rtmsg/ndmsg), not the legacy 1-byte
  rtgenmsg, for strict-check compatibility — same as modern iproute2.
  `Filter.max_records` lowers the dump cap (`max_dump_records`, 4 Mi) for a
  caller that bounds the memory one dump may take.
- **IPv4 addresses** prefer `IFA_LOCAL` over `IFA_ADDRESS` (the peer on
  point-to-point links), matching iproute2's display semantics.
- **Writes are ACKed, never fire-and-forget.** Each `RTM_NEW*`/`RTM_DEL*`
  carries `NLM_F_REQUEST|NLM_F_ACK` (+ `NLM_F_CREATE`/`EXCL`/`REPLACE`/
  `APPEND` per the `Create` options) and blocks for the `NLMSG_ERROR` reply:
  errno 0 = success, otherwise a typed error (`Exists`, `NotFound`,
  `NoSuchDevice`, `AddressNotAvailable`, `NetworkUnreachable`, `AccessDenied`,
  `InvalidRequest`, `NotSupported`, `Busy`…). `NETLINK_EXT_ACK` is enabled per
  socket, so the kernel's reason string is available from
  `lastErrorMessage()`. Specs are validated before any syscall
  (`InvalidAddressLength`, `MixedFamilies`, `FamilyRequired`, `InvalidName`).
- **`ifi_change` is never over-broad.** For link changes the kernel applies
  `new = (old & ~change) | (flags & change)`; `LinkChange.up` therefore puts
  *only* `IFF_UP` in the mask, attribute-only changes (MTU/name/MAC) send
  `ifi_change = 0`, and `flags`/`flags_mask` is the explicit escape hatch. An
  empty change is rejected (`error.NothingToChange`) rather than sent.
- **`neighborFlush` reproduces `ip neigh flush`'s default state exemption,
  not a blank slate.** iproute2 has no flush message — it dumps, then deletes
  one entry at a time, skipping any entry whose state is entirely
  `NUD.PERMANENT`/`NUD.NOARP` unless told otherwise
  (`NEIGHBOR_FLUSH_DEFAULT_STATE`, read from iproute2's own source — see
  SPEC.md). This module's `neighborFlush` does the same loop with the same
  default; an entry that vanishes mid-flush (`error.NotFound`) is counted in
  `FlushResult.raced`, not treated as a failure. A delete that fails for any
  other reason (e.g. `error.AccessDenied` if CAP_NET_ADMIN is lost partway
  through) stops the loop but does not lose the count: it is recorded in
  `FlushResult.stopped` alongside whatever `deleted`/`raced` already
  happened, instead of being raised and discarding the result — a lost
  capability mid-flush still leaves real deletions behind, and the caller
  needs to know how many.
- **AF_BRIDGE has three different message shapes**, and getting them wrong is
  the usual source of `EINVAL`. FDB entries are `RTM_*NEIGH` with
  `ndm_family = AF_BRIDGE` (`NDA_LLADDR`/`NDA_VLAN`/`NDA_MASTER`, and
  `NTF_SELF` vs `NTF_MASTER` picking the device's own FDB or the bridge's).
  VLANs are `RTM_SETLINK`/`RTM_DELLINK` with `ifi_family = AF_BRIDGE` and a
  nested `IFLA_AF_SPEC`; a range is *two* `IFLA_BRIDGE_VLAN_INFO` attributes
  flagged `RANGE_BEGIN`/`RANGE_END`, which `VlanEntry` collapses back into one
  `vid..vid_end` on decode. Port options are `RTM_SETLINK` with
  `IFLA_PROTINFO` — the one rtnetlink nest iproute2 *does* mark
  `NLA_F_NESTED`, and this encoder matches it. The dumps differ too: FDB uses
  `RTM_GETNEIGH` + `ndmsg{AF_BRIDGE}` (with `ndm_ifindex`/`NDA_MASTER` filtered
  kernel-side), VLANs use `RTM_GETLINK` + `IFLA_EXT_MASK = RTEXT_FILTER_BRVLAN`,
  and port state needs `RTM_GETLINK` with `ifi_family = AF_BRIDGE` — a plain
  `ip link show`-style dump carries no `IFLA_PROTINFO` at all.
- **VLAN specs are validated before the syscall:** VID must be 1..4094
  (`error.InvalidVlanId`), a range must be ascending and can never be a PVID
  (`error.InvalidVlanRange`), and `self`+`master` together is rejected.
- **A port must be *operationally* up before `FORWARDING`:** the kernel refuses
  any state but `BR_STATE_DISABLED` unless `netif_oper_up()` holds for the port,
  and answers `ENETDOWN` — `error.NetworkDown` — otherwise. Bringing both ends of
  a veth pair admin-up is not sufficient *at the moment the ACK arrives*: admin
  state is applied synchronously, but the operational state that follows the
  carrier change is published by the kernel's `linkwatch` workqueue and lands
  later — measured here at 0.5–2.8 ms later under load. Wait for `IFF_RUNNING`
  in a link dump (that flag *is* `netif_oper_up`) before setting the state.

## Not provided

Typed models for the bridge's multicast snooping (MDB), per-VLAN options, VLAN tunnel mapping and MRP/CFM/MST,
for link kinds beyond the ones listed above (they go through `KindData.raw`), for
XDP and typed BPF/ILA/IP-tunnel encap routes; qdiscs/filters (sibling `tc`), conntrack (`conntrack`, `nftables`) and other netlink
protocols' typed APIs; any non-Linux platform. The reasons are in SPEC.md *What is deliberately not done*;
open gaps are under *Open* and *Backlog / deferred* there.
