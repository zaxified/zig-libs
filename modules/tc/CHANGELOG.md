# tc — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: the accessors of parsed values (`kind`, `name`, `data`, `helperName`, `cookie`) stay inside their buffers when a length field was set by hand past them.

- **2026-12-22** — **BREAKING:** `action.PeditMungeError` gains `OffsetOverflow`: `peditMunge` with `off + data.len` past `u32` panicked. An exhaustive `switch` over the set needs the new prong.
- **2026-12-22** — **Fix:** arguments that panicked: `redparams.maxPFor` with NaN, a negative or a huge probability (NaN and negative give 0), `redparams.stabFor` with `wlog` 0, `ticks` 0 or `scell_log` above 63, `ratespec.calcRateTable` with a `cell_log` override above 31 (now read as `max_cell_log`), `Psched.calcXmitTime` near the top of `u128`, and the default HTB burst of a rate near `u64`.

- **2026-12-21** — netem `reorder_gap` without `reorder_pct` is refused with the new
  `error.MissingReorderPercent`, as `tc` refuses it; it was sent as reordering with probability 0, which the
  kernel reads as none. `EncodeError` gains the error: an exhaustive `switch` over it needs the new prong.
- **2026-12-15** — **Fix (BEHAVIOURAL):** netem `reorder_pct` without `reorder_gap` sent gap 0, which the kernel treats as no reordering; it now sends 1 as `tc` does (captured from iproute2 6.19.0). An explicit `reorder_gap` is unchanged.
- **2026-11-21** — **API addition:** `redparams` (`deriveRed`, `deriveSfqRed`, `RedParams`, `RedDerived`, `SfqRedParams`, `wlogFor`, `plogFor`, `maxPFor`, `scellLogFor`, `stabFor`, `minBurst`): the `wlog`, `plog`, `scell_log`, 256-octet `stab` and `max_p` that `tc qdisc add … red` (and `sfq` with RED) computes from `limit`/`min`/`max`/`avpkt`/`burst`/`probability`/`bandwidth`, with `tc`'s defaults. Fitted as a black box against iproute2 6.19; every captured row in the tests agrees (`tools/red_oracle.py`). A `probability` above 1 is refused where `tc` wraps `max_p`.
- **2026-11-21** — **API addition:** five more action kinds: `ActionSpec.simple` / `.ctinfo` / `.gate` / `.bpf` / `.ife` (exports `Simple`, `Ctinfo`, `Gate`, `GateEntry`, `BpfAct`, `Ife`, `IfeMeta`, their `*Wire` readbacks in `Action.ext`, the `TCA_*` constants). The `bpf` action takes classic bytecode or an eBPF fd; `filter.BpfInsn` is now an alias of `action.BpfInsn` (the same fields). Source-breaking for an exhaustive `switch` over `ActionSpec`. 9 byte-exact goldens from iproute2 6.19.0 (`simple` has none: `tc` sends uninitialised bytes after its string; the eBPF `bpf` form none: it needs a loaded program).
- **2026-11-21** — **API addition:** more statistics. `Qdisc.xstats` / `Class.xstats: ?Xstats` decode the kind's own counters for `htb`, `hfsc`, `red`, `codel`, `fq_codel` (qdisc and class) and `cake` (`HtbXstats`, `HfscXstats`, `RedXstats`, `CodelXstats`, `FqCodelClassXstats`, `CakeStats` with a `CakeTinStats` per tin; `parseXstats`), from `TCA_XSTATS` or, where a kind sends only that, `TCA_STATS2`'s `TCA_STATS_APP` (cake). `action.Stats` gains `bps` / `pps` from the rate estimator. The cake and htb decoders are checked against the kernel's own dump in a network namespace (the figures `tc -s` prints). Not decoded: fq's `tc_fq_qd_stats`, filter statistics.
- **2026-11-21** — **API addition:** `QdiscTarget.stab` (`Stab`: overhead, link layer, mpu, mtu, tsize — the size table `tc qdisc … stab` builds is computed here and sent as `TCA_STAB`; `Qdisc.stab` reads it back), hfsc class service curves (`ClassSpec.hfsc`, `HfscClass`, `ServiceCurve`; `Class.hfsc`), `QdiscSpec.pfifo_fast` / `.pfifo_head_drop` and `Fq.defrate`. New `EncodeError.InvalidStab` (a size table with a zero `mtu` or `tsize`, or one that cannot fit an attribute), so an exhaustive `switch` over the qdisc `EncodeError` must handle it; source-breaking for an exhaustive `switch` over `QdiscSpec` or `ClassSpec` too. 17 byte-exact goldens from iproute2 6.19.0 (ten of them size tables over ATM, minimum-packet-unit and 16-bit-overflow cases).
- **2026-11-21** — **API addition:** netem loss models (`Netem.loss_model`: `gemodel`, `state`), `slot` / `slot_dist`, `delay_dist` (a caller-supplied table), 64-bit `rate` with `packet_overhead` / `cell_size` / `cell_overhead`, `ecn` and `prng_seed`, read back in `NetemWire` (exports `NetemLoss`, `NetemGe`, `NetemGi`, `NetemSlot`). **Behaviour change:** `Netem.rate_bytes_per_sec` is now `u64` (a rate past 32 bits goes out as `TCA_NETEM_RATE64` with `~0U` in the 32-bit field, as `tc` sends it); `percentToU32` rounds half to even like `tc` (70% is `0xb3333332`, was `0xb3333333`). 9 byte-exact goldens from iproute2 6.19.0.
- **2026-11-21** — **API addition:** chains and notifications. `Verdict.gotoChain` / `.jump` / `.chainIndex` / `.jumpCount` (`TC_ACT_GOTO_CHAIN`, `TC_ACT_JUMP`); `FilterTarget.chain` (`TCA_CHAIN` on `buildFilterSet*` / `buildFilterDel`) and `Filter.chain` on dumps; `message.buildChainAdd` / `buildChainDel` / `buildChainGet` with `ChainTarget` / `ChainTemplate`, `Socket.chainAdd` / `chainDel` / `chains` (`tc chain add|del|show`). New `tc.monitor`: `Monitor.open` joins `RTNLGRP_TC`, `Monitor.recv` / `EventIterator` decode qdisc, class, filter, chain and action notifications (`tc monitor`). 7 byte-exact goldens from iproute2 6.19.0; the monitor has a live test that passes under `unshare -rn`.
- **2026-11-21** — **API addition:** the `fw`, `route`, `basic` and `cgroup` classifiers (`FilterSpec.fw` / `.route` / `.basic` / `.cgroup`; exports `Fw`, `Route4`, `Basic`, `Cgroup`, `Ematch`, `EmCmp`, `emU32`, `route4Handle`, the `TCA_*` and `EM_*` constants; `Filter.fw` / `.route` / `.basic` / `.cgroup` on dumps, with their action lists) and `Bpf.fd` / `.name` (an already-loaded eBPF program by file descriptor; `Bpf.ops` now defaults to empty, `BpfWire` reads `name`, `id`, `tag`). Source-breaking for an exhaustive `switch` over `FilterSpec`. `error.BadBpfProgram` now also means "both or neither of `ops` and `fd`". 19 byte-exact goldens from iproute2 6.19.0 (none for the `bpf` fd form, which needs a loaded program); `tools/capture.sh` keeps quoted arguments.
- **2026-11-21** — **API addition:** u32 hash tables and the remaining u32 attributes: `U32.divisor` (a table-creation request sends the divisor alone), `.hash`/`.link` (`TCA_U32_HASH`/`LINK`, built with `htHandle`), `.mark` (`U32Mark`), `.indev`, `.flags` (`TCA_CLS_FLAGS`: `skip_hw`/`skip_sw`) and `.sel_flags` (`TC_U32.OFFSET`/`VAROFFSET`/`EAT`); `U32Wire` reads them and the selector's offset fields back. 8 byte-exact goldens from iproute2 6.19.0 (the `match mark` request has none: `tc` sends an uninitialised hit counter in it).
- **2026-11-21** — **Behaviour change (fix):** flower's SCTP port keys were encoded as attributes 27/28 (the tunnel IPv4 source keys); iproute2 6.19 sends 41/42, which are now `TCA_FLOWER.KEY_SCTP_SRC`/`KEY_SCTP_DST`. A flower filter on `ip_proto = sctp` with ports never matched before. **API addition:** flower keys beyond L2-L4 — `eth_dst`/`eth_src`, `vlan_*`/`cvlan_*`, `tcp_flags`, `ip_tos`, `ip_ttl`, `icmp_type`/`icmp_code`, `src_port_range`/`dst_port_range`, `indev`, `ct_state`/`ct_zone`/`ct_mark`/`ct_labels`, `arp_*`, `mpls_*`, `ip_flags`, `enc_*` (exports `Masked`, `MaskedWire`, `PortRange`, `FLOWER_CT`, `FLOWER_KEY_FLAGS`, the new `TCA_FLOWER` ids), read back in `FlowerWire`. A port range or ICMP key without the matching `ip_proto` is `error.PortWithoutProto`. 18 byte-exact goldens from iproute2 6.19.0 (`ct_label` has none: 6.19 sends an empty value).
- **2026-11-21** — **API addition:** eight more action kinds and the action-level attributes. `ActionSpec.connmark` / `.csum` / `.sample` / `.tunnel_key` / `.mpls` / `.nat` / `.pedit` / `.ct` (exports `Connmark`, `Csum`, `Sample`, `TunnelKey`, `Mpls`, `Nat`, `Pedit`, `PeditKey`, `Ct` and the `*Wire` readbacks, the `TCA_*` and flag constants); a dumped action carries the readback in the new `Action.ext` union. `peditMunge` splits a byte-range edit (`munge ip6 dst set …`, `retain`) into the 32-bit-word keys. Every spec struct gained `extra: Extra` (`TCA_ACT_HW_STATS`, `TCA_ACT_FLAGS`) and `Action` the readbacks `flags`, `hw_stats`, `used_hw_stats`, `in_hw_count`. `Skbedit.mask` and `.inherit_dsfield` (`mark N/MASK`, `inheritdsfield`) and `Vlan.eth_dst` / `.eth_src` (`push_eth`) are emitted and decoded. Source-breaking for code that switches exhaustively over `ActionSpec` (eight new variants) or builds `Action` by field list. 38 byte-exact goldens from iproute2 6.19.0 (`verify_goldens.py` reproduces them).
- **2026-11-17** — **API addition:** qdiscs `hfsc` (`default_class`) and `red` (`limit`/`qth_min`/`qth_max`/`wlog`/`plog`/`scell_log`/`stab`/`max_p`/`flags`): `QdiscSpec.hfsc` / `.red`, `Qdisc.hfsc` / `.red` (exports `Hfsc`, `HfscWire`, `Red`, `RedWire`, `qdisc.red_flag_*`). 6 byte-exact goldens from iproute2 6.19.0 (`verify_goldens.py` reproduces them). `buildQdiscSet` pads the options attribute after its length (hfsc's payload is two octets); no change for any other kind. The derived RED fields stay caller-supplied.
- **2026-11-17** — **API addition:** classic qdiscs `prio`, `pfifo`/`bfifo`, `sfq`, `codel` and `fq` (backlog 5; `hfsc` and `red` stay open): `QdiscSpec.prio` / `.pfifo` / `.bfifo` / `.sfq` / `.codel` / `.fq` (exports `Prio`, `Fifo`, `Sfq`, `SfqRed`, `Codel`, `Fq` and their `*Wire` readbacks), `Qdisc.prio` / `.fifo` / `.sfq` / `.codel` / `.fq` on dumps (a payload shorter than the kernel struct leaves the field null). `carriesOptions` is now per value: a limit-less `pfifo`/`bfifo` and an argument-less `sfq` send no `TCA_OPTIONS`, as `tc` does. New `EncodeError.InvalidPrioBands`. 20 byte-exact goldens from iproute2 6.19.0.
- **2026-11-17** — **API addition:** `matchall` and `bpf` classifiers (backlog 3): `FilterSpec.matchall` / `.bpf` (exports `Matchall`, `Bpf`, `BpfInsn`, `MatchallWire`, `BpfWire`), `Filter.matchall` / `Filter.bpf` and the action list of both on dumps. `bpf` carries an inline classic-BPF program (`bytecode`); the eBPF `obj`/`fd` forms are not modelled (no golden capturable without `bpf(2)`). New `EncodeError.BadBpfProgram` (empty or over 4096 instructions). 12 byte-exact goldens from iproute2 6.19.0.
- **2026-11-17** — **API addition:** `ingress` and `clsact` qdiscs (backlog 1): `QdiscSpec.ingress` / `.clsact` (exports `Ingress`, `Clsact`), kind only with no `TCA_OPTIONS` like `mq`. Byte-exact goldens captured from iproute2 6.19.0 (`tc qdisc add dev lo ingress|clsact`: handle `ffff:`, parent `Handle.ingress`/`.clsact`).
- **2026-11-17** — **API addition:** statistics on qdisc/class dumps (backlog 2). `Qdisc.stats` / `Class.stats: ?Stats` (bytes, packets, qlen, backlog, drops, requeues, overlimits, bps/pps, hw counters) decoded from `TCA_STATS2` (`PKT64` overrides the u32 packet count, `RATE_EST64` the u32 rate), falling back to legacy `TCA_STATS`; `Qdisc.fq_codel_xstats` from `TCA_XSTATS`. Null when the kernel sent none; short sub-attributes are skipped, a malformed nest is a codec error, never a panic. New exports `Stats`, `FqCodelXstats`. Offline tests only.
- **2026-11-09** — **Fix (no-panic):** an action kind longer than one netlink attribute (`ActionSpec.raw.kind`, `ActionRef.kind`, so `appendActionList`, `appendActionRefs` and `message.buildAction*`) returned through `unreachable` — a panic in safe builds, undefined behaviour in ReleaseFast. It is now `error.OptionsTooLong`, as the qdisc/class/filter kind already was (F8). Test in `action.zig`.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `appendAttrU64` copies in `action` and `qdisc` are now `netlink.codec.appendAttrU64` (duplicate-code pass).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written hex-digit switch is replaced by `std.fmt.charToDigit(c, 16)` (same digits accepted, both cases, same results).
- **2026-10-26** — **`u32_max_keys` is 255** (was 128): the limit is now derived from the UAPI (`tc_u32_sel.nkeys` is a `u8`), not an arbitrary cap; selectors with 129–255 keys are accepted. Provenance clean-up after two isolated reviews against iproute2 (see NOTICE): a verbatim iproute2 comment, pseudo-code of iproute2 functions and function-name attributions removed from comments; private `adjustSize` → `billedSize` (`std.math.divCeil`), tbf's latency limit computed by a `latencyBound` helper (same floating-point result). Wire bytes unchanged; goldens pass.

- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** `zig fmt` (0.17) rewrote `@intFromEnum`/`@enumFromInt` to `@backingInt`/`@fromBackingInt` in sources and tests; same values, same behaviour.
- **2026-10-18** — Ported to Zig 0.17.0. `optionalsSet` iterates `field_names`/`field_types`. Also: comptime `strRepeat` helper quota raised.
- **2026-10-10** — tests: deterministic fuzz driver `TC_FUZZ` over the existing harnesses (action, options, filter, dump); reach labels count real outcomes. No code or API change.
- **2026-10-10** — Fixed: `parseAction` panicked (invalid enum value) on an unknown gact probability type from the kernel/peer (`GactProb.decode` did `@enumFromInt` on the exhaustive `ProbType`; found by the new `TC_FUZZ` driver, seed 202). `ProbType` is now non-exhaustive (`_`), like `Verdict`; the raw value is carried through. Also: deterministic fuzz driver `TC_FUZZ` over the existing harnesses (action, options, filter, dump); reach labels count real outcomes.
- **2026-09-15** — **NO CONSUMER-VISIBLE CHANGE:** A1 F10 (performance pass). `htb`'s
  `rate`/`ceil` and `tbf`'s `rate`/`peakrate`, plus `police`'s `rate`/`peakrate`, each built
  two 256-entry rate tables even when both would come out byte-identical (the common
  `tc ... rate X ceil X` invocation, and any `rate`/`ceil` pair that both clamp to the same
  32-bit value). `calcRateTable`'s loop measured at ~98-100% of the whole request's build
  cost (A1 audit), so the second call now copies the first table's bytes and spec fields
  instead of recomputing them whenever the inputs that determine the table match. Same
  output, same public API, ~47% faster to build a request on the reuse path and unchanged
  on the path where `rate != ceil` (measured, see `A1/tc.md`'s F10 disposition).

- **2026-09-14** — **BEHAVIOURAL:** A1 F12 (round-2 decision: safe default plus a switch).
  A dump or request whose reply never came blocked in `recvDatagram` forever: the dump loops end
  only on `NLMSG_DONE`, an error or the restart cap, and nothing set `SO_RCVTIMEO`.
  `Socket.open`/`openWithPsched` now bound each receive by the new `default_recv_timeout_ms`
  (10 s); a timeout fails the request with `error.RecvFailed` (already in `RequestError`, no
  error-set change). Per receive, not per dump, so a long table is never cut off. New
  `Socket.setRecvTimeout(ms)` changes it, 0 blocks forever.

- **2026-09-10** — **BEHAVIOURAL, not breaking (mop-up pass):** three more `A1/tc.md`
  findings closed (F3, F4, F9); F6/F10/F12
  remain open (F10 deliberately, deferred to the campaign's perf pass; F12 needs a user
  decision — see the file's "Dispozice 2026-09-10 (mop-up)").
  - **F3:** four of the seven fault-injection points the audit named
    (`filter.zig`'s `TCA_U32_SEL` length, `qdisc.zig`'s `TCA_HTB_PARMS` length,
    `action.zig`'s `TCA_MIRRED_PARMS`/`TCA_POLICE_TBF` lengths) had zero coverage even after
    the 2026-09-07 fuzz-harness fix made the corpus reach real payloads — "never crashes" and
    "rejects a too-short attribute" are different claims, and three of these four turned out
    to be reachable out-of-bounds READS once the corpus could reach them (confirmed by
    disabling each guard: 3 of 4 crash the existing fuzz test outright, not just a new
    assertion). Four new permanent boundary tests pin all four; the other three named points
    (`copyKind`, the cookie `@min` clamp, the `keys_len` loop bound) were already either
    pinned or safe by construction.
  - **F4:** captured a real golden (`unshare -rn strace` against stock `iproute2-6.19.0`,
    `tc class add … htb rate 20gbit ceil 20gbit`, 2.5e9 B/s — inside `[2^31, 2^32)`, the band
    no existing golden covered) rather than fabricating bytes. `clampRate`'s
    `rate >= (1 << 32)` threshold and the separate `RATE64`-attach condition are two
    independent checks on the same constant; moving just the former to `(1 << 31)` (the
    audit's own proposed mutant) now fails exactly this one new golden and no other.
  - **F9:** `max_actions = 32` (`error.TooManyActions`) isn't always the real limit — a
    `police` action with `peakrate` set (two 1 KiB rate tables) hits `TCA_ACT_TAB`'s u16
    nest-length limit (`error.OptionsTooLong`) at 31 entries, before `max_actions` would ever
    fire. Already fail-closed either way; pinned the exact boundary as a test and added one
    clarifying sentence to `SPEC.md` — no change to the guard itself.
  - Touches `modules/tc/src/{qdisc,filter,action,goldens}.zig` and `SPEC.md`. No public
    signature changed.

- **2026-09-10** — **BEHAVIOURAL, not breaking:** `Socket.qdiscs`/`classes`/`filters`/`actions`
  could double-free their result buffer and crash the process after four consecutive
  `NLM_F_DUMP_INTR` replies from the kernel (concurrent `tc`/daemon churn on the same
  interface, not a malicious input) — fixed, no API change. `HtbClass`/`Tbf`/`Police`'s
  `cell_log`/`ccell_log`/`pcell_log` now reject values above 23 with the new
  `error.InvalidCellLog` (previously `>= 32` panicked in ReleaseSafe); `deriveCellLog` itself is
  now capped at the same 23 instead of silently overflowing its rate table for `mtu >= 2^31`.
  `buildQdiscSet`/`buildClassSet`/`buildFilterSetWith`/`buildFilterDel` return the existing
  `error.OptionsTooLong` for a `kind` string past netlink's attribute length limit instead of
  panicking; `Psched.calcXmitSize` saturates instead of trapping on an overflowing
  kernel-supplied `rate`/`ticks`/`tick_den` product. See A1/tc.md F1/F2/F5/F7/F8/F11 for the
  measured RED→GREEN of each.

- **2026-09-07** — All four fuzz targets were replaying an EMPTY payload. Each opened with
  `smith.bytes(&raw)` and then drew its length with `valueRangeAtMost`, which reads eight input
  octets as a little-endian u64 and returns the range minimum when fewer remain — so the length
  was 0 on every seed and the parsers were handed `""` with the reply sitting unread in `raw`.
  Five of the eight option parsers *succeed* on an empty attribute list, so the collapse read as
  health. Each target now draws with one `smith.slice(&buf)`, carries a corpus built by this
  module's own encoders, and is pinned by a guard measuring work done rather than acceptance
  (netem options parsed, kinds copied, wire optionals decoded, list entries walked, statistics
  counters read, dump messages framed). Buffers were raised 256 → 1024/4096/8192: an htb class
  options nest is over 2 KiB of rate tables, and a seed longer than the buffer reads back as the
  EMPTY one. Two knobs that were drawn *after* the byte draw — `parseAction`'s ordinal and
  `parseFilter`'s `tcmsg.info` — were 0 on every seed (ordinal 0 is `TCA_ACT_UNSPEC`, which the
  kernel refuses) and now travel in the seed's tail. Measured: 0 of 14/12/12/10 seeds non-empty
  before, all non-empty after. Nine mutations of kernel-response parser bounds that survived the
  green suite are now caught, three of them by an out-of-bounds panic in the harness itself.
  `root.fuzzParseQdisc` duplicated `qdisc.fuzzParseOptions`; it is now `fuzzDumpParse`, which
  walks a whole reply datagram through the framer, `classifyDumpMessage` and the parsers — the
  half of `Socket.dump` above the syscall, previously untested.

- **2026-09-02** — `codec.nestEnd` became fallible (`netlink`, audit: it used to truncate a nest
  longer than 65535 bytes silently). Its `AttrTooLong` is mapped here onto this module's existing
  "the request cannot be encoded" error at each call site, the way `appendAttr`'s already was.

- **2026-08-11** — Security audit: three findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified: Encode
  anchored by hand-derived golden bytes matching `linux/pkt_sched.h` + a live netns
  round-trip (`root.zig:954`, `unshare -rn`) that writes real netem and reads it.
- **2026-07-11** — New module: Traffic control over rtnetlink — qdiscs (`netem`, `htb`,
  `tbf`, `fq_codel`, `mq`, `cake`, `raw`), htb classes, `u32`/`flower` filters and the
  `gact`/`mirred`/`police`/`skbedit`/`vlan` action families.
