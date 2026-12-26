# netlink — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-26** — **ADDITIVE (source):** the rest of the scalar bond options on `ext.Bond` / `BondInfo` (`lacp_active`, `lacp_strict`, `coupled_control`, `broadcast_neighbor`, `ad_select`, `ad_actor_sys_prio`, `ad_user_port_key`, `primary`, `primary_reselect`, `fail_over_mac`, `resend_igmp`, `num_peer_notif`, `peer_notif_delay`, `all_slaves_active`, `lp_interval`, `packets_per_slave`, `tlb_dynamic_lb`); `ext.Netkit.pairing` (`.single`: no peer, Linux 7.1) and `NetkitInfo.pairing`; `Link.headroom` / `tailroom` / `max_pacing_offload_horizon` (`Link` grows from 440 to 464 bytes). An `ext.Bond` that sets the older options sends the same bytes as before.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** the plain dump request is built by one function; a byte test against `ip addrlabel list` (iproute2 6.19.0) and a live `addrLabels` dump.
- **2026-12-25** — **ADDITIVE (source):** link alternative names (`ip link property … altname`): `Link.altNames()` / `alt_count` (new fields: `Link` grows from 304 to 440 bytes), `Socket.linkAltNameAdd` / `linkAltNameDel`, `builders.altName`. **BEHAVIOURAL:** `Socket.linkByName` and `builders.linkGet` take a name of up to 127 bytes (a name of 16 or more was `error.InvalidName`; it now goes as `IFLA_ALT_IFNAME`), and refuse a NUL inside a name.
- **2026-12-25** — **ADDITIVE (source):** IPv6 address labels (`ip addrlabel`): `Socket.addrLabels` / `addrLabelAdd` / `addrLabelDel`, `AddrLabel`, `AddrLabelSpec`, `parseAddrLabel`, `builders.addrLabel`; request bytes equal to iproute2 6.19.0.
- **2026-12-25** — **ADDITIVE (source):** IPv4 GRE `ignore-df` and `fwmark`: `ext.Gre.ignore_df` / `fwmark` (gre, gretap, erspan; the kernel accepts `ignore_df` only with `pmtudisc = false`) and `GreInfo.ignore_df` / `fwmark` on the read side.
- **2026-12-14** — **ADDED:** tunnel extras: `ext.TunnelEncap` (`encap` on `Gre`, `Iptun`, `Ip6tnl`), `collect_metadata` on `Gre`, `Iptun`, `Ip6Gre`, `Ip6tnl`, erspan/ip6erspan (`Gre.seq`/`erspan`, `Ip6Gre.seq`/`erspan`, `ext.Erspan`), the matching read side (`encap`, `collect_metadata`, `erspan` in `GreInfo`, `IptunInfo`, `Ip6GreInfo`, `Ip6tnlInfo`), and `LinkChange.kind`/`kind_data`/`kind_parent` (the tunnel's lower device, `IFLA_*_LINK`; a change without it unbinds the device, measured live). `KindData.gre` also accepts the kind "erspan", `.ip6gre` "ip6erspan". Request bytes diffed against iproute2 6.19.0 and a live netns round trip; FOU/GUE not seen live (no `fou` module without root). Delta mutation: not yet run.
- **2026-12-14** — **ADDED:** resilient nexthop groups, the rest: `Socket.nexthopBucketsFiltered(NexthopBucketFilter)` (the kernel's `NHA_ID`/`NHA_OIF`/`NHA_MASTER`/`NHA_RES_BUCKET` dump filters; `nexthopBuckets` now sends the group filter to the kernel), `Socket.nexthopGetWithFlags` and `ext.buildNexthopGet` (`NHA_OP_FLAGS`, `NHA_OP_FLAG`), `Event.nexthop_new/_del/_bucket_new/_bucket_del` and `RTNLGRP.NEXTHOP`. Request bytes diffed against iproute2 6.19.0, a live round trip in a netns; `unbalanced_time` is read without the op flag (the 12-13 note said otherwise). Delta mutation: not yet run.
- **2026-12-13** — **BEHAVIOURAL, not breaking:** `VfInfo.vlan.ethertype` of a VF read with `Socket.linkVfs` / `vf.parseVfList` is now `0x88a8` for an 802.1ad VLAN (a kernel sends `IFLA_VF_VLAN` without the protocol and `IFLA_VF_VLAN_LIST` with it; the list's first entry with the same id and QoS now supplies the ethertype; it was always `0x8100` before). Found by the first live round trip on `netdevsim`. `Socket.linkVfs` otherwise behaves as before (its reply loop moved to a private `linkVfsOver`, tested with a scripted transport).
- **2026-12-13** — **ADDITIVE (source):** `Socket.linkVfs(ifindex, name)` returns the SR-IOV VF list of one device (`RTM_GETLINK`, `IFLA_EXT_MASK = RTEXT_FILTER_VF|SKIP_STATS`; `netlink.VfList{num_vf, vfs}`, `deinit`), request bytes equal to an iproute2 6.19.0 capture. **BREAKING (source, unreleased):** `VfSpec.broadcast` is removed (report-only attribute; `VfInfo.broadcast` stays).
- **2026-12-13** — **NO CONSUMER-VISIBLE CHANGE:** tests only: the delta mutation of the VF and resilient-group code (59 mutants, 0 open; 14 new tests' worth of assertions in `vf_test.zig` and `ext_test.zig`).
- **2026-12-13** — **ADDITIVE (source):** resilient nexthop groups. New `NexthopSpec.resilient` (`netlink.ResilientSpec`), `Nexthop.res` (`ResilientInfo`), `NexthopBucket`, `Socket.nexthopBucketGet` / `nexthopBuckets`, `ext.parseNexthopBucket` / `buildNexthopBucketGet`, `RTM_NEWNEXTHOPBUCKET`/`RTM_GETNEXTHOPBUCKET`, `NHA.RES_GROUP`/`RES_BUCKET`; `NexthopSpec` and `Nexthop` gain a field. Bytes equal iproute2 6.19.0; created and read back (buckets placed 3:1) in a netns.
- **2026-12-13** — **ADDITIVE (source):** SR-IOV VF settings. New `LinkChange.vf` (`netlink.VfSpec`: mac, vlan/qos/802.1ad, tx_rate, min/max_tx_rate, spoofchk, link_state, rss_query_en, trust; the report-only broadcast is `VfInfo.broadcast` only), `netlink.vf.VfIterator`/`VfInfo` for `IFLA_VFINFO_LIST`, `error.InvalidVf`; `LinkChange` gains a field (a positional initialiser stops compiling). Bytes equal iproute2 6.19.0 for 13 commands; the kernel side is untested (no SR-IOV device here).
- **2026-12-13** — **ADDITIVE (source), CONSUMER-VISIBLE:** `RTA_ENCAP`. New `netlink.encap` (`Encap` = `mpls` / `seg6` / `seg6local` / `raw`, `Seg6Mode`, `Seg6Action`, `EncapInfo`), `RouteSpec.encap` and `HopSpec.encap`, `Route.encap` and `RouteHop.encap` (new fields: a positional initialiser or an exhaustive `switch` over a `BuildError` stops compiling; `error.InvalidEncap` is new), `RTA.ENCAP`/`RTA.ENCAP_TYPE`. The SRH of `seg6` and `seg6local End.B6` is built (segments reversed on the wire, the placeholder for the original destination in `inline`/`End.B6`, as iproute2 does). 19 requests iproute2 6.19.0 sent are frozen in `src/encap_test.zig`; SRv6 routes are created and read back in a netns; MPLS is checked against the bytes only (no MPLS modules here).
- **2026-12-13** — **ADDITIVE (source):** `RTA_VIA` and `RTA_SRC` on routes. New `RouteSpec.via` / `HopSpec.via` (`netlink.Via{family, addr}`; INET/INET6 only, excludes `gateway`), `RouteSpec.src` / `src_prefixlen` (`rtm_src_len`), and `Route.via_family/via/via_len`, `Route.src/src_len/src_prefixlen`, `RouteHop.via*` with `viaBytes()`/`srcBytes()`. `Route` and `RouteHop` gain fields, so a positional initialiser stops compiling. `ext.checkVia`/`appendVia`/`parseVia`. Bytes equal iproute2 6.19.0 (`ip route add … via inet6 …`, `ip -6 route add … from … via …`, `nexthop via inet6`); read back in a netns.
- **2026-12-13** — **Delta mutation of the 2026-12-12 link kinds: 206/206 killed**; one read-back test with every member of ip6gre, ip6tnl, vti, xfrm, bareudp and netkit set, and all sixteen `can` timing fields checked. No code change.
- **2026-12-12** — **CONSUMER-VISIBLE (additive source, but):** new `KindData` variants `ip6gre` (ip6gre/ip6gretap), `ip6tnl`, `vti` (vti/vti6), `xfrm`, `bareudp`, `netkit` and new `KindInfo` variants of the same names plus `can` (read side), so an exhaustive `switch` over either stops compiling; new `ext.Ip6Gre`/`Ip6tnl`/`Vti`/`Xfrm`/`Bareudp`/`Netkit` specs, `encode*` functions and `*Info` records, `IFLA_*` / `IP6_TNL_F` constants. Each sent attribute matches iproute2 6.19 byte for byte and reads back identically through `ip -d -j`. `ifb`/`vcan` take `KindData.none`. "vti" refuses 16-byte and "vti6" 4-byte addresses (`error.InvalidAddressLength`): measured, the kernel reads four bytes of a 16-byte address for "vti" without an error, and rejects 4 bytes for "vti6".
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** first whole-module mutation run (1411/1420, 9 eq); 61 tests in `src/mutation_test.zig` and `src/root.zig`. Test only.
- **2026-11-20** — New `Filter.max_records` (default null = `max_dump_records`): a lower dump cap for `addresses`/`routes`/`neighbors`/`rules`, counted as the default cap is; past it the dump is `error.TooManyMessages`. Additive.
- **2026-11-08** — **NEW:** `codec.appendAttrU64` (host-order u64 rtattr), next to `appendAttrU32`; tc and devlink had private copies (duplicate-code pass).
- **2026-11-02** — **ADDITIVE:** `netlink.builders.*` (the request builders as pure functions: address, route, linkSet, linkAdd, linkDel, rule, neighbor, routeGet, linkGet); `tools/bench.zig` + `tools/go_bench` (ours/Go vishvananda/netlink 0.06-0.12x); SPEC survey 2026-11-02 (Scope parity), README section; uid-range live test uses the one uid the test namespace maps.
- **2026-11-03** — **CONSUMER-VISIBLE (review fixes):** extra-detail attributes no longer fail a record (see SPEC "Dump tolerance"); `ext.appendMultipath` validates its hops (weight 0/257 and odd gateway lengths were a panic); `getOver` ends on `NLMSG_DONE` (`NotFound`) and refuses an unasked-for type; nexthop FDB groups are accepted and `nexthops(.{ .family })` keeps groups; fuzz harnesses `netlink-ext` (every kind, wrapped in real LINKINFO/rtmsg/ifaddrmsg/rule payloads) and `netlink-lookup`; builder sweep; constants checked against the system headers.
- **2026-11-02** — **CONSUMER-VISIBLE (additive source, but):** new members in `BuildError` (so in `WriteError`/`LookupError`), new `KindData` variants (an exhaustive `switch` over it stops compiling), `Link` is no longer zeroable (`std.mem.zeroes(Link)`; `Link.info` is a union), `Address` has non-zero defaults (`preferred_lft`/`valid_lft` = `infinite_lft`), and the records grew (`Link` 168 -> 272 bytes, `Route` 52 -> 188, `Address` 44 -> 56). Otherwise **ADDITIVE API (survey parity):** multipath routes (`RouteSpec.hops`, `Route.hops`/`hop_count`, `MultipathIterator`), route metrics (`mtu`/`advmss`/`hoplimit`), `tos`, `nhid` and `prefsrc` read-back; nexthop objects (`nexthopAdd`/`nexthopDel`/`nexthopGet`/`nexthops`, `RouteSpec.nhid`); single lookups `routeGet` (`ip route get`), `linkByName`, `linkByIndex`; link kinds vxlan, macvlan/macvtap, ipvlan/ipvtap, vrf, bond, gre/gretap, ipip/sit, geneve plus `KindData.raw` for any other kind, each read back through `Link.info`, with the bridge device's own options; `BridgeSpec` hello/max-age/group-fwd-mask/mcast/default-pvid; rule selectors tos/goto/suppress/l3mdev/uidrange/protocol/ipproto/sport/dport (set and read back); address lifetimes (`preferred_lft`/`valid_lft`, `Address.flags32`); `LinkChange` group/alias/netns move; more `Link` fields (txqlen, group, queues, MTU range, carrier, link netns id). New `BuildError` members `InvalidHop`, `TooManyHops`, `RouteConflict`, `InvalidNexthop`, `InvalidKindData`, `TooManyAttrs`, `InvalidRange`. Build a `Link` with its required fields instead of `std.mem.zeroes`.
- **2026-10-31** — **API change (no-panic sweep § GZ):** `recvDatagramLimit` skips at most 64 datagrams from a non-kernel sender per call, then returns the new `error.ForeignDatagramLimit` (in `StrictRecvError` / `StrictRequestError`; the non-strict forms fold it into `RecvFailed`). A CAP_NET_ADMIN peer in the same netns could stretch a reply wait without bound before (each `recvfrom` restarted SO_RCVTIMEO).
- **2026-10-31** — **CONSUMER-VISIBLE:** no-panic sweep + blind review (§ GV). NLMSG_DONE carrying a negative errno (the kernel's `dump_done_errno`) is now a dump failure, not a complete (partial) list. NLM_F_DUMP_INTR drains the interrupted dump to its DONE before re-sending under a fresh seq (an immediate re-send got -EBUSY); the request is patched into an owned copy, the caller's buffer is no longer written (`dumpCollect`/`dumpCollectOver` take `[]const u8`). New `max_dump_records` (4 Mi produced items per dump, `error.TooManyMessages`), oversize datagrams (> 16 MiB) are dropped instead of blocking every later receive, `finishHeader` > 4 GiB is a checked panic (`codec.checkedMessageLen`), `VlanEntry.count` total.
- **2026-10-18** — Ported to Zig 0.17.0. `sockaddr.in` test address via `bytesToValue`; `@typeInfo` struct-of-arrays spellings; `waitpid` status pointer cast.
- **2026-10-09** — tests: deterministic fuzz driver `NETLINK_FUZZ` over the existing harnesses (codec walkers,
  rtnetlink builders and parsers, bridge builders and parsers).

- **2026-10-04** — mvp → core (survey 2026-09-30 backlog). ADDED: multicast **event monitoring**
  (`RTNLGRP`, `rtnlGroupMask`, `Socket.openMonitor`, `Socket.recvEvents` → `EventIterator` of
  typed `Event`s — link/addr/route/neigh/rule new/del — decoded by the dump parsers; `Overrun`
  = lost events, re-dump); **policy rules** (`RuleSpec`, `Socket.ruleAdd`/`ruleDel`/`rules`,
  `Rule`, `parseRule`; `FRA_TABLE` above 255 like routes); **kind data** for `linkAdd`
  (`LinkAddSpec.parent` = `IFLA_LINK`, `.kind_data = .veth{peer}` / `.vlan{id, protocol}`);
  **link read-back** of `kind()`, `parent`, `master`, `operstate`, `vlan_id`/`vlan_protocol` and
  `stats` (`IFLA_STATS64` → `LinkStats`, the ten counters `ip -s link` prints). Request bytes
  match `strace` of iproute2 (`ip link add … type veth|vlan`, `ip rule add|del`). New
  `BuildError` members `InvalidPrefixLength`, `InvalidVlanId`, `ParentRequired`,
  `KindDataMismatch` — ⚠ only an exhaustive `switch` over `BuildError`/`WriteError` notices
  (none in this repo or in the router-tool consumer). `Link` grew defaulted fields only (still plain data, one
  `gpa.free`). `linkAdd`'s doc no longer says kind data is out of scope. Mutation: 41 mutants,
  37 killed at once, 4 survivors killed by new tests. All nine direct dependents re-tested.

- **2026-09-10** — **BEHAVIOURAL, not breaking:** `recvDatagramStrict`'s
  "only the kernel is a verified sender" guard was fail-OPEN on an
  undersized `msg_namelen` (accepted the datagram instead of rejecting it);
  now fail-closed. Not observable on today's ABI (`sockaddr_nl` is a fixed
  12 bytes) — it only changes behaviour if that struct ever grows.
  `Socket.neighborFlush` also no longer aborts a bulk flush the first time it
  meets an `AF_BRIDGE` VXLAN FDB entry (`error.MixedFamilies`): that entry is
  now counted in a new `FlushResult.skipped` field and the flush continues
  over the regular entries after it, matching the `dst_len == 0` precedent
  SPEC.md already documents. `scripts/checks/check-uapi-consts.py`'s `netlink`
  entry now also scans `root.zig` (~90 constants), not just `bridge.zig`.


- **2026-09-07** — **The netns bridge integration test failed on any host with
  the tunnel modules loaded, and the module was fine.** `upAllButLoopback`
  identified the kernel-named veth peer positionally, resting on an assumption it
  stated in prose: *"a fresh netns holds exactly `lo`, the bridge, the port and
  the peer"*. It does not. The kernel auto-creates `sit0`, `gre0`, `gretap0` and
  `erspan0` in EVERY new namespace when those modules are loaded — measured on a
  7.0 kernel: `unshare -rn ip link show` lists **five** devices, not one. So the
  walk found four candidates, its own `TestAmbiguousVethPeer` guard fired, and the
  suite went red over the host's module list. ⭐ The guard was right to exist and
  right to fire; the assumption behind it was the defect. Two of the four
  auto-created devices are `ARPHRD_ETHER` with an all-zero MAC, so no property of
  a single link tells them from a veth end — what separates them is *when* they
  appeared, so the namespace is now snapshotted before anything is created and
  the peer is the one new device that is neither bridge nor port. Confirmed
  causal: emptying the snapshot reproduces the old failure exactly. Test-only.

- **2026-09-07** — **the five fuzz harnesses fetched their input and threw it away.** Each
  opened `smith.bytes(&buf)` and then sliced the buffer to
  `smith.valueRangeAtMost(u16, 0, buf.len)`. A `Smith` ranged draw reads eight input octets as
  a little-endian u64 and returns the range MINIMUM unless that u64 already lies inside the
  range, so the length was 0 for every seed and every decoder, walker and builder here ran on
  an empty slice with the seed sitting unread in the buffer. All five now draw with one
  `smith.slice(&buf)` call, and all five have a corpus — the walkers' and the typed parsers'
  built at run time by `codec`'s own encoders (netlink lengths and scalars are HOST byte
  order, so a hex corpus would be a little-endian one), the bridge parsers' quoted from the
  captures in the value tests. Measured, per harness, over its own corpus: `codec.fuzzWalkers`
  0 → 12 of 12 seeds non-empty and 0 → 9 messages / 12 attributes walked; `root.fuzzParsers`
  0 → 9 of 9 and 0 → 10 of 36 (seed, parser) pairs parsed; `root.fuzzBuilders` 1 → 5 of 5 and
  1 → 15 of 20 builds accepted; `bridge.fuzzParsers` 0 → 14 of 14 and 0 → 11 records;
  `bridge.fuzzBuilders` 0 → 5 of 5 and 5 → 13 of 25 builds accepted. Each harness now carries
  a corpus guard that pins those numbers.
- **2026-09-07** — two defects the collapse was hiding, both found by writing the guard.
  `codec.fuzzWalkers` drew its fixed-header skip with `valueRangeAtMost(u16, 0, 32)`, i.e.
  **always 0** — and every rtnetlink payload opens with an ifinfomsg/ifaddrmsg/rtmsg/ndmsg
  before its TLVs, so `Message.attrs(0)` stopped on that header's leading zero octets with
  `error.BadLength` and the attribute walker saw **0 attributes across the whole corpus** even
  after the buffer draw was fixed; the skip now comes from a full-width `smith.value(u64)` and
  is carried in each seed. `bridge.fuzzBuilders` gated every optional field on
  `smith.value(bool)`, a 1-bit draw that is likewise always its minimum — `false` — so `.mac`,
  `.dst` and every optional knob were null on every replayed seed and the mac buffer could not
  have reached `buildBridgeAddRequest` even with a perfect corpus; they are drawn with
  `smith.eos()` now, which reads one octet per decision.

- **2026-09-02** — **BREAKING: `codec.nestEnd` returns `error{AttrTooLong}!void`** (audit,
  drift campaign). It used to return `void` and close a nest with a bare
  `@intCast(list.items.len - off)` into the `nlattr`'s `u16` length — so a nest grown past
  65535 bytes was **silently truncated to its low sixteen bits** in ReleaseFast (a panic in
  Debug), the caller sent a message whose nest header covered a fraction of its payload, the
  kernel installed that fraction, and the send reported SUCCESS. Measured through `nftables`:
  6000 set elements asked for, batch committed, **1904 landed**, `lastFailure()` null. Its two
  siblings `appendAttr`/`appendAttrString` have always returned `AttrTooLong` for exactly this
  condition; the asymmetry was the defect, and a `void` return is what made it unreportable.
  Callers now `try` it (mechanical: 178 call sites across nine modules; `netlink`'s own
  `BuildError` and `bridge.BuildError` gained `AttrTooLong`, and `ethtool`/`nl80211`/`tc` map it
  onto their existing "request too large" errors the way they already map `appendAttr`'s).
  Splitting an over-large nest across several messages — what `nft(8)` does — is a caller's
  decision, so this layer refuses instead of guessing.

- **2026-08-18** — `Socket.neighborFlush(NeighborFlushFilter)`: the dump-then-delete loop
  behind `ip neigh flush`, which iproute2 has no single message for. Default state mask
  `NEIGHBOR_FLUSH_DEFAULT_STATE` (pinned by a unit test) reproduces iproute2's
  `filter.state = ~(NUD_PERMANENT|NUD_NOARP)` baseline (`ip/ipneigh.c`
  `do_show_or_flush()`), so `NUD.PERMANENT`/`NUD.NOARP` entries are exempt by default —
  `NeighborFlushFilter.state_mask` overrides this on purpose (`ip neigh flush`'s `nud`
  selector does the same). An entry vanishing between the dump and the delete
  (`error.NotFound`) is counted in `FlushResult.raced`, not raised. Security audit,
  same day: any other delete failure (e.g. `error.AccessDenied` if `CAP_NET_ADMIN` is
  lost mid-flush) used to abort and propagate, discarding `FlushResult` — a destructive
  bulk operation that could not say how far it got. Fixed to match `traceroute`'s
  `Trace.transport_err` precedent instead: `FlushError` now covers only failures with
  nothing yet deleted (the initial dump), and a mid-loop delete failure stops the loop
  and is recorded in the new `FlushResult.stopped` field alongside the real
  `deleted`/`raced` counts already accumulated, returned as a normal result rather than
  raised. See SPEC.md "Neighbour flush" for the two points where this deliberately does
  not replicate iproute2 (both in the safer direction), and for the full reasoning
  behind `stopped`.
- **2026-08-11** — Security audit: three findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on `libmnl` /
  `libnl` (framing + `mnl_nlmsg_ok`/`mnl_attr_ok`) (design reference, not a test
  anchor).
- **2026-07-22** — rtnetlink **writes**: `RTM_NEW*`/`RTM_DEL*` requests sent with
  `NLM_F_ACK` — `addressAdd`/`addressDel`, `routeAdd`/`routeDel`,
  `linkSet`/`linkUp`/`linkDown`/`linkAdd`/`linkDel`, `neighborAdd`/`neighborDel` — with
  `Create{ exclusive, replace, append }` mapping onto `NLM_F_CREATE`/`EXCL`/`REPLACE`/
  `APPEND`. The reply is matched on (portid, seq) and a non-zero errno becomes a typed
  error; `NETLINK_EXT_ACK` is set at `open` and the kernel's `NLMSGERR_ATTR_MSG` string is
  surfaced through `lastErrorMessage()`. `linkSet` keeps the `ifi_change` mask discipline
  — only the `IFF_*` bits the caller asked for are touched, and a change with nothing in it
  is `error.NothingToChange` rather than a silent no-op. The write engine itself is public
  (`nextSeq` + `requestAck`) so sibling modules can build their own requests on it, and
  `codec` gained `nestBegin`/`nestEnd` plus the `NLM_F_*` write modifiers.
- **2026-07-04** — New module: rtnetlink **dumps** — links / addresses / routes /
  neighbors over a pure-Zig netlink transport (sequence numbers, ACK/`NLMSG_ERROR` errno
  decoding, multi-part assembly) and a bounds-checked NLA/rtattr TLV codec. Read-only at
  this point: the module documented write ops (`RTM_NEW*`/`RTM_DEL*`) and multicast event
  monitoring as deliberately out of scope.
