# rawsock — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Fix:** `Socket.stats().if_drops` looked the interface up by name each time, so after the bound interface was removed and another took its name it reported that one's counter. It is null unless the name still has the bound index.
- **2026-12-25** — **ADDITIVE:** `Socket.stats` also returns `if_drops`, the frames the bound interface dropped since `open` (`rx_dropped` in sysfs, libpcap's `ps_ifdrop`); null without `Options.iface`. The result type is now the named `Socket.Stats`, and `Socket` carries the baseline in a defaulted field.
- **2026-12-13** — Not visible from outside the module: a delta mutation run over the LLC, OSI and legacy words added oracle rows (tcpdump -r) and one test; no behaviour changed.
- **2026-12-13** — **ADDED:** filter words `llc [type]`, `stp`, `netbeui`, `iso [proto N]`, `clnp esis isis`, `l1 l2 iih lsp snp csnp psnp`, `ipx atalk aarp`, `decnet lat moprc mopdl sca`, and `fddi` / `tr` as spellings of `ether`. **FIXED:** `ether proto N` for N up to 1500 is an LLC SAP test and `ether proto 0x809b` / `0x80f3` also accept SNAP, as libpcap compiles them (they were plain EtherType tests, so 802.3 frames never matched); on PPP and over `pppoes` the DECnet protocol is 0x0027 as libpcap's; `ether src|dst host MAC` accepts the `host`. Verdicts of 144 expressions over 244 frames and 41 refusals from `tcpdump -r` (libpcap 1.10.6). `decnet host|src|dst|net` and these words off Ethernet stay `UnsupportedExpression`. Delta mutation: not yet run.

- **2026-12-11** — **NO CONSUMER-VISIBLE CHANGE:** the classic-BPF interpreter (`filter.run`) dispatches each opcode with its own `continue :sw` (threaded dispatch): 10-12 % fewer cycles on `filter_run`, same verdicts.

- **2026-11-28** — NO CONSUMER-VISIBLE CHANGE: the filter compiler's never-read `Parser.vlan_leaves` counter is removed (found by the 2026-11-27 mutation run).
- **2026-11-27** — **FIX:** `pcapng.Reader` reported a complete Section Header Block whose own length is under 28 bytes (the pcapng minimum) as `error.Truncated`; it is `error.BadBlock` now, and `Truncated` stays for input that ends before the block does. Found by the whole-module mutation run (1281/1370, 89 eq), which also added 36 inline tests.
- **2026-11-27** — **FIX (behaviour change):** `ip6 net ADDR/LEN` refused host bits only in the words the prefix touches; `ip6 net 2001:db8::1/32` compiled. It is now `Syntax` ("non-network bits set"), as libpcap 1.10.6 `pcap_compile` has it (all four words are checked).

- **2026-11-27** — **FIX (behaviour change, previously `Syntax`):** a bare `ip6 net ADDR` (no `/LEN`) is a /128 and compiles like `ip6 host ADDR`, as libpcap 1.10.6 `pcap_compile` does.

- **2026-11-27** — **FIX (behaviour change, previously `Syntax`):** an IPv4 dotted-quad part is decimal digits of any length whose value is at most 255 (`host 0001.2.3.4` is 1.2.3.4, `010` is ten, not octal; `1.2.3.0256` stays refused), in `host`, `net`, `net A mask M` and `arp host`, as libpcap 1.10.6 `pcap_compile` does.

- **2026-11-21** — **Behaviour change (previously `UnsupportedExpression`):** `geneve [vni]` compiles as libpcap does (outer IPv4 / IPv6 UDP 6081, Geneve version 0, VNI, then the primitives after it address the inner frame through scratch slots, MAC addresses included); a second `mpls` is the next label of the stack (`mpls 5 and mpls 7`, `mpls and mpls and ip`) and `pppoes and mpls` shifts by one label and takes a label number (before: no shift after it). 61 geneve and 108 mpls/pppoes rows checked against `tcpdump -r`; the kernel accepts the geneve programs.

- **2026-11-21** — **CONSUMER-VISIBLE (additive):** `ring.RingV2`, `ring.OptionsV2`, `ring.FrameV2`: an opt-in `TPACKET_V2` receive ring (one `tpacket2_hdr` frame per packet, the V3 ring's hostile-header checks, ticketed `release`, kernel packet/drop counters). `Ring` (V3) unchanged.

- **2026-11-21** — **BREAKING (enum widened):** `filter.Link` gains `ppp` (DLT_PPP 9: a 4-byte header, address, control and the PPP protocol; `Link.fromDlt(9)` names it). `compileOpts(..., .{ .link = .ppp })` compiles for a PPP savefile as libpcap does (IPv4 0x0021, IPv6 0x0057, ARP as is); an exhaustive `switch` over `Link` needs the new prong. 52 expression rows checked against `tcpdump -y PPP -r`.

- **2026-11-21** — **Behaviour change (previously `UnsupportedExpression`):** `mpls [N]` and `pppoes [N]` combine with other primitives as in libpcap: what follows is shifted (4 / 8 bytes), `ip` / `ip6` over MPLS are the bottom-of-stack bit and the version nibble, over PPPoE the PPP protocol field (0x0021 / 0x0057). `arp`, `vlan`, a second `mpls`, nesting and the live ancillary `vlan` form around them stay `UnsupportedExpression`; MAC addresses and `multicast` over PPPoE too (libpcap refuses them). 66 rows checked against `tcpdump -r`.

- **2026-11-21** — **CONSUMER-VISIBLE (additive):** `filter.compileInto(out, scratch, expr, opts)`: a compile with no allocator (caller-owned working buffer and output slice; `error.OutOfMemory` when either is too small), the same program as `compileOpts`. `compile`/`compileOpts` unchanged (internal `Scratch` buffer's overflow arena is now optional).

- **2026-11-20** — **Behaviour change:** a filter with more than `max_insns` comparisons that is also malformed is now `error.Syntax` (it used to be `FilterTooComplex` the moment the cap was passed, before the parser reached the error); a well-formed over-long filter is still `FilterTooComplex`. The parser keeps reading past the cap without building more nodes.
- **2026-11-20** — Behaviour change (source-breaking): `pcap.writeRecord` takes the file header's `snaplen` as a new third argument (after `precision`) and returns `error.InvalidRecord` for a record longer than `max(snaplen, default_snaplen)`; before, such a record was written and `pcap.Reader` then refused the file with `RecordTooLong`. Pass the `snaplen` given to `writeHeader` (`default_snaplen` for the default header).
- **2026-11-04** — **behaviour:** `Block.nextPacket` after `BadBlock` is null; before, a chain error let the next calls hand out a packet of that block, a header error repeated for ever. Dead first-pass branch in `vlan` deleted, stale comments fixed, `pcapng.Record.orig_len` and `Reader.order` documented, stack margin on the card.

- **2026-11-04** — delta audit of the grade-2 code (190 mutants over `filter.zig`, `ring.zig`, `pcapng.zig`; 68 survived the existing suite, 53 of them are now killed by 16 new tests and 15 are argued equivalent): the `Scratch` allocator's owner-following `resize`/`remap`, the vlan re-parse freeing a spilled first arena, spines of 1..20 chain links around the on-stack buffer, jumps of exactly 255/256 on both sides and a 4096-instruction program, offset/prefix/octet limits, the ancillary window edges, the scratch-slot 16 and short-load drops in `run`, `Block` header limits at their exact values (empty block, header-only packet, packed back to back, next header at the block's end, a stray `next_off`), a sticky ring failure, and the pcapng framing, option, resolution and Simple/obsolete Packet Block limits. Tests only; no production change.

- **2026-11-04** — card: Performance from a run of final code, source build 0.92× worst, the distro build stated as unsettled (1.14× and 1.03× in two runs); fuzz 200,000 per harness re-run on final code.
- **2026-11-04** — `filter.compile` allocates only its result for a typical filter: working memory in an 8 KiB stack buffer, then the arena. On 0.17 the arena was 40 % of a compile's cycles, and a per-call arena grows `smp_allocator` without bound (3.6 GB after 2 M compiles, the cause of four OOM-killed bench runs; no leak). Instructions per compile 101 k -> 85 k, fewer than libpcap (119 k). `genChain` no longer grows a list. Stack use of a compile rises by 8 KiB.
- **2026-11-04** — card: `**Known defects:** none recorded`; the known limits moved under their own heading (the catalog reads that field as a defect that makes a module unsafe to rely on, grade 5). Test count on the Hardening line corrected.
- **2026-11-04** — **BEHAVIOURAL, CONSUMER-VISIBLE:** fix round. `Options.null_byte_order` (a NULL savefile is read in the byte order of its capturing host, not the compiling one; `pcap.Reader.byteOrder` is now public); `inbound`, `outbound`, `ifindex N`, `pppoed`, `mpls [N]` and `pppoes [N]` (the last two alone only); `filter.runLiveMeta` / `LiveMeta` answer the kernel metadata words; the parser nesting bound drops from 64 to 16 and `Gen` walks left-deep chains with a loop (the deepest accepted input compiles in a 64 KiB stack: a 4096-term chain overflowed it in Debug before, `FilterTooComplex` is returned for nesting deeper than 16 now); `tools/protochain_probe.py` has a control and an exit status; the interop combined-vlan check proves a positive frame first; docs corrected (protochain reason, known defects, card: P2 rests on the source build, `fastest ?`).

- **2026-11-04** — Card and docs: Scope `parity` (surveyed 2026-11-04), Performance with the source-built and the distro libpcap, link/vlan/protochain verdicts, Compared-with rows for gopacket v1.7.5 and `pcap-file`; fuzz harness reaches the run-time vlan form on every target, the live-vlan test decodes libpcap's programs field by field (big-endian hosts).

- **2026-11-04** — Tests and tools only: 27-mutant schema run over the names/shorthand grammar, `Ring.init` limits and the new link/live-vlan/ticket code (all killed after two new tests: every protocol, EtherType, TCP-flag and ICMP-type name against its number; the size limits accepted at their exact edge); `bench-rawsock` links a source-built static libpcap (`LIBPCAP=...libpcap.a`), has `fixed <op> <N>` / `FIXED_REPS` runs for `perf stat`, info rows against the Rust `pcap-file` 2.0.0 crate (`tools/rust_bench`, `RUST_BENCH=<binary>`), and the Go side is gopacket v1.7.5; `tools/protochain_probe.py` shows the kernel refusing libpcap's `ip6 protochain` program.

- **2026-11-04** — **BREAKING (enum widened) + BEHAVIOURAL:** grade-2 parity pass. `filter.Link` gains `linux_sll2` (DLT 276, what tcpdump 4.99 uses for `-i any`), `bsd_null` (DLT 0, family word in host order) and `bsd_loop` (DLT 108, network order), with `Link.dlt` / `Link.fromDlt`; checked against `tcpdump -y NULL|LOOP|LINUX_SLL2` on savefiles (`src/testdata/link_oracle.zig`, recipe `tools/gen_link_oracle.py`). On NULL/LOOP `ip6` is the three AF_INET6 numbers a savefile holds (24, 28, 30), as libpcap compiles it for a file; Linux's 10 is not matched (same as libpcap). `Options.vlan_ancillary` now combines with other primitives (`vlan and ip`, `vlan 5 and tcp port 80`): libpcap's run-time form with the shift in M[0]; 42 libpcap live programs (`tcpdump -i lo -dd`) agree with ours over thousands of frame/metadata cases (`src/testdata/vlan_live.zig`); `ip and vlan 5` is the one expression where libpcap's own live program accepts nothing (not reproduced). The alone forms `vlan` / `vlan N` use the same code now: before, a frame whose kernel-stripped tag was not N but whose remaining in-frame tag was N matched (libpcap decides on the metadata alone). New `filter.runLive(prog, frame, vlan_tci)` gives a userspace verdict for such programs. `ring`: `Block` gains `ticket`; `Ring.release` accepts only the handle `next` gave out for the held block (a stale copy or a forged `Block` of the same index is `WrongBlock`); tests for the vlan status bits at the `struct tpacket3_hdr` offsets; the sequence fuzz harness checks a model of the cursor.

- **2026-11-03** — **BUG FIX:** `Ring.fromMap` refuses a `block_size` that is not a multiple of 4 with `BadSize`; it panicked on the unaligned status read. `validate` table gains a row where the scratch mask is carried through a `ret`.

- **2026-11-03** — Card: scope `core`, measured and mutation dates corrected to 2026-11-03, the mutant schema described under the Audit line.

- **2026-11-03** — **BEHAVIOURAL, not breaking; CONSUMER-VISIBLE:** fourth round. `filter.validate` now follows the kernel's scratch-memory pass exactly (a read after a `ret`, or reached by a jump that skipped the store, is `Uninitialised`; checked against the real kernel on 210 programs): programs `validate` accepted before may be refused now. `compile`: `net A mask M` takes any mask (libpcap does), TCP-flag and ICMP-type names are numbers wherever a number goes (`port tcp-syn`, `icmp[icmptype] = tcp-syn`), `net 10 mask M` is `Syntax` (libpcap), a negative link shift is `UnsupportedExpression` instead of a cast panic. `ring`: **BREAKING for round-3 callers of `ring`:** `Ring.release` returns `ReleaseError!void` (`Closed`, `NotHeld`, `WrongBlock`; a double or out-of-order release moves nothing), `next` after `deinit` is `Closed` and while a block is held `BlockHeld`, `deinit` is idempotent, `Packet.vlan_tpid`, `Ring.fromMap` (a ring over caller memory, for tests); a bad PACKET header is returned by `Block.nextPacket` and does NOT fail the ring (only a bad block header does; the round-3 entry said otherwise). `bench-rawsock -- ring` measures live delivery (see SPEC).

- **2026-11-03** — **CONSUMER-VISIBLE (additive):** new opt-in `rawsock.ring`: a `TPACKET_V3` receive ring (`Ring.init(sock, opts)`, `next`, `release`, `stats`, `deinit`; typed `InitError`: `BadSize`, `AccessDenied`, `RingUnsupported`, `OutOfMemory`; the kernel's packet/drop/freeze counters accumulated; block and packet headers read from the shared map are checked as hostile input, `BadBlock` is terminal). Sizes are bounded (block 4 KiB..16 MiB, 2..1024 blocks, 256 MiB total, checked in 64 bits). A program that does not name `ring` is byte-identical (the router-tool consumer probe, ReleaseSmall mips32: unchanged). Bench: a gopacket/pcapgo + x/net/bpf Go candidate (`tools/go_bench`); `filter_run` rows against Go's BPF VM.

- **2026-11-03** — **BEHAVIOURAL, not breaking; CONSUMER-VISIBLE:** third round. `vlan and ip`, `vlan 5 and tcp port 80` etc. now compile with libpcap's shift (every primitive after a `vlan` looks inside the tag; `vlan and vlan 5` the second tag); `vlan and ip` was `UnsupportedExpression`. New `filter.Options.link` (`.ethernet`, `.linux_sll`, `.raw`) and `filter.Link` for `tcpdump -i any` and raw-IP savefiles; `filter.compileOpts` takes it. The ancillary vlan form stays alone-only. Oracle: 169 tcpdump rows on a 32-frame corpus (QinQ and tagged-SYN frames added) plus 20 rows each for SLL and raw savefiles from `tcpdump -y`.

- **2026-11-03** — **BEHAVIOURAL, not breaking; CONSUMER-VISIBLE:** fix round on the grade-2 pass. (1) `filter.compile`: `and` and `or` now have EQUAL precedence, left to right, as pcap-filter(7) says (`tcp or udp and port 53` is `(tcp or udp) and port 53`; it used to bind `and` tighter, silently accepting every TCP frame): anyone with a mixed `and`/`or` filter without parentheses gets a different program. (2) Jumps over 255 instructions are widened through `ja` (a list of 33 `ip host` terms, 14 `tcp port` or 5 `port` terms used to be `FilterTooComplex`; now up to the kernel's 4096 instructions). (3) `filter.run` follows the kernel where it was probed on Linux 7.0: `X + k` wraps in 32 bits, a register shift count is masked to 5 bits, a constant shift of 32 or more drops; new `filter.validate` (the kernel's attach-time checks, `ValidateError`), `filter.usesAncillary`, `filter.ancillary_base`; negative or ancillary load offsets drop in `run` and work in the kernel. (4) New in `compile`: `vlan` / `vlan N` as the whole expression (`compileOpts` with `Options.vlan_ancillary` for a live socket), `icmp6`, `proto N`, `ip|ip6 proto \tcp`, `ether proto \ip`, `net 10`, `net A mask M`, `host a or b` shorthand, `tcp[tcpflags]`, `tcp-syn`... and `icmp-echo`... constants, spaces inside brackets, octal numbers; numbers now follow libpcap (`1_000` and `+5` are `Syntax`, as in libpcap; Zig's parser took them). Host and network names, `ip multicast`/`broadcast`, `protochain` are `UnsupportedExpression` (some were `Syntax`). `pcapng.Reader`: reads the obsolete Packet Block, refuses a Simple Packet Block longer than its block and an `if_tsresol` that is not one byte (as libpcap does), and an error is terminal (the same error again from every later `next`). No error set changed. Tests: 151-expression tcpdump oracle (mixed and/or, long lists, vlan, shorthand), 160-program differential of `run` against libpcap, fuzz harness for `run`, live attach of a ja-widened filter, BE-correct seed corpora (the two red s390x/MIPS seed tests now pass), host-order pcapng writer test.

- **2026-11-03** — **CONSUMER-VISIBLE (additive; one stricter behaviour):** grade-2 pass. `filter.compile` gains IPv6 `host`/`net`, bare `host`/`net`, `arp`/`rarp host`, `portrange`, `less`/`greater`/`len`, `broadcast`/`multicast` and offset expressions `ether|ip|ip6|arp|rarp|tcp|udp|icmp|sctp[off:size] & mask RELOP n` (previously `UnsupportedExpression`; no error set changed). New `rawsock.pcapng` (reader and writer). `filter.run` is rewritten as one switch over the opcode (2.2x to 1.05x libpcap's interpreter): it now drops a frame on an opcode the kernel would refuse at attach time (`ret` with the X source, `ldx` from the packet, `ld` size with `imm`, ...) where it used to execute a lenient reading; a scratch slot nothing stored to still reads 0. Tests: 100-expression tcpdump oracle on a 30-frame corpus, pcapng fixtures from `editcap`, fuzz harnesses for filter/pcap/pcapng, sweep tests; tools: `bench.zig` + `c_bench.c` (vs libpcap), `gen_filter_oracle.py`, `gen_pcapng_fixtures.py`; `interop-rawsock` also checks the interface lookups against `ip`.

- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GS). `filter.compile` no longer overflows the stack on a long `a and a and …` chain (parser leaf cap at `max_insns` and a code-generator depth cap of 512 → `FilterTooComplex`; a too-long input with a later syntax error now reports `FilterTooComplex`); `filter.run` jump arithmetic saturates (32-bit); cmsg scanners total on a huge `cmsg_len`; `pcap.Reader.next` total on a hand-set `pos`; an interface name containing NUL is `NoSuchInterface`. Docs: `Reader.next` does not check `orig_len >= incl_len`; a persistent `RecvFailed` must not be retried in a tight loop. Tests: `src/sweep_test.zig`.

- **2026-10-18** — Ported to Zig 0.17.0. ifreq union-bytes `@bitCast` of `[N]u8` <-> int replaced by `std.mem.toBytes`/`bytesToValue` (native memory order, as the kernel ABI). Also: comptime `strRepeat` helper quota raised.
- **2026-10-09** — tests: deterministic fuzz driver `RAWSOCK_FUZZ` over the existing harnesses (Ethernet header,
  hardware address, ARP reply).


- **2026-10-04** — mvp → core (survey 2026-09-30 backlog items 1–4 except the ring). ADDED
  `rawsock.filter`: `compile` (a pcap-filter(7) subset — `ip`/`ip6`/`arp`/`icmp`/`tcp`/`udp`/
  `sctp`, `ether src|dst|host|proto`, `ip [src|dst] host|net`, `ip proto`, `[tcp|udp|sctp]
  [src|dst] port`, `and`/`or`/`not`/parentheses — with libpcap's meaning, verified frame by frame
  against `tcpdump -r` on a 20-frame corpus for 35 expressions) and `run` (a classic-BPF
  interpreter with kernel semantics, itself checked against libpcap's own `tcpdump -dd`
  programs). `rawsock.pcap`: savefile writer/reader (µs/ns, either byte order) that reproduces
  `tcpdump -w` files byte for byte. `Options.timestamps` → `Frame.timestamp_ns`
  (`SO_TIMESTAMPNS`). `Socket.joinFanout` (`PACKET_FANOUT`, `FanoutMode`, defrag/rollover).
  `Frame.timestamp_ns` is a defaulted field and `Options.timestamps` is best-effort like
  `PACKET_AUXDATA` (null when the kernel refuses), so no error set changed — source-compatible. Mutation: 41 mutants, 35
  killed at once, 4 killed by new tests, 2 equivalent (removed: a dead step guard in `run`, a
  redundant empty-octet check in the IPv4 parser).

- **2026-09-10** — A1 fix campaign, second-pass fix queue (no consumers in-repo, P1
  applies): three more of the audit's sixteen findings closed (fourteen of sixteen total).
  **New, additive:** `Socket.open`'s `Options.filter` — a classic-BPF program attached as
  the very first thing done to the socket, before `bind`/`SO_RCVBUF`/`SO_RCVTIMEO`, closing
  the window where a `setFilter` call made after `open` returns can leave frames the filter
  would reject already queued and delivered anyway (measured: the pre-existing pattern —
  `open`, then `setFilter` — still leaks a frame sent in between; `Options.filter` does not,
  in three repeated runs) (F4). `recv` now uses `recvmsg` instead of `recvfrom`, requesting
  `PACKET_AUXDATA`, and `Frame` gained `vlan_tci: ?u16` — the 802.1Q tag the kernel strips
  before this module ever sees a frame (`EthHeader.ethertype`'s doc) is no longer simply
  gone: the byte-stripping and ethertype-rewrite this module already exhibited are now a
  permanent regression test (previously undocumented as *behavior*, only as prose), and the
  new `PACKET_AUXDATA` parser is unit-tested against a real captured kernel control message.
  ⚠ Live population of the tag value itself (`TP_STATUS_VLAN_VALID`) was never observed set
  by this kernel for a manually-injected loopback frame in an unprivileged netns — `vlan_tci`
  reads `null` in that live test, an environment limit disclosed in `A1/rawsock.md` F3, not a
  code defect (part of F3 — the doc-comment half was already fixed in the prior pass).
  **Bug fix, internal only (no behavior change):** `formatHwaddr` replaced `std.fmt.bufPrint`
  with a hand-rolled hex table — byte-identical output (pinned by the existing round-trip
  test plus a new 256-sample comparison against the old implementation), measured 69.78 ns
  to 2.74 ns per call in `ReleaseFast` (25.5x) (F11).
  Open, deferred: F10 (the `socket()`→`bind()` window — needs a second real interface to
  reproduce, `lo` alone doesn't give it one) and F12 as a whole (the remaining socket-path
  mutation survivors need the audit's own two-gate `mutate.py` harness, out of scope for a
  single slot). scripts/modtest rawsock: 28/35 (7 privileged skip without CAP_NET_RAW);
  under `unshare --user --map-root-user --net`: 35/35, Debug and ReleaseFast alike.

- **2026-09-10** — A1 fix campaign, first pass (no consumers in-repo, P1 applies): ten of the audit's
  sixteen findings closed. **New, additive:** `Frame.wire_len` via `MSG_TRUNC` — a frame
  longer than the caller's buffer used to be indistinguishable from one that fit exactly
  (F1); `Socket.stats()` (`PACKET_STATISTICS`) — a socket that silently dropped 98.9% of a
  burst returned the same `error.WouldBlock` as a quiet wire, with no way to tell them apart
  (F5); `Options.recv_buf_bytes` (`SO_RCVBUF`) — the only knob on the queue size that
  directly bounds F5's loss (F14); `arp.Reply.sender_is_eth_src` — the Ethernet source vs.
  ARP sender MAC comparison `arpwatch`-style spoof detection depends on, surfaced rather
  than decided for the caller (part of F2). **Input hardening** (P1, no consumer to break):
  `arp.parseReply` now validates RFC 826's `ar$hrd`/`ar$pro`/`ar$hln`/`ar$pln` — before this,
  a frame declaring `ar$pro = 0x86dd` (IPv6) with `ar$pln = 16` decoded the first four bytes
  of a 16-byte address as a bogus IPv4 one; live on a real segment, 16 of 23 forged replies
  like this were accepted (F2). `hwaddr()` now checks the interface's hardware-address
  family and returns `error.NotEthernet` for anything that isn't `ARPHRD_ETHER` — a `sit`
  tunnel's own 4-byte remote address used to come back dressed as a MAC, and `lo`/`gre0`
  came back as an all-zero MAC indistinguishable from a real one (F6). **Bug fixes:**
  `LinkAddr.halen` now reports the bytes actually copied (`<= hwaddr_len`), not the kernel's
  raw `sll_halen` verbatim — the doc's own suggested `la.hwaddr[0..la.halen]` panicked in
  Debug/ReleaseSafe and was UB in ReleaseFast on an oversized `sll_halen` (F7);
  `setRcvTimeout`'s `setsockopt` failure is no longer discarded — `Options.recv_timeout_ms`
  can now fail `open` with `error.TimeoutFailed` instead of silently leaving a socket that
  blocks forever (F13). **Test-only, no production change:** the interface-name length guard
  (`ifaceIndexOn`) and `ifaceName`'s NUL-termination are now exercised directly in the
  privilege-free part of the test gate, not only by the example in Debug mode (F16); a
  17-character hwaddr with a uniformly wrong separator closes the one missing vector for an
  already-working check (F15); `arp.parseReply` gained a length-boundary ladder and a full
  `oper` enumeration (0..15) narrowing two of the audit's un-killed mutation survivors (part
  of F12, not closed as a whole — the socket-path survivors are untested by a unit test and
  would need the audit's own two-gate mutation run). **Docs only:** `EthHeader.ethertype`'s
  and `etherTypeFilter`'s comments no longer claim Linux preserves an 802.1Q tag before
  delivery — measured against a real veth pair and `tcpdump` on the same wire, it doesn't
  (F3, doc half only — the tag stays invisible to this module); `Options.recv_timeout_ms`'s
  doc now says explicitly that it bounds one `recvfrom` call, not a caller's whole wait loop
  — measured 200 ms requested, 19.2 SECONDS actually waited against a flooding peer without
  an attached filter (F8, closed — the module's own answer, an in-kernel filter, was already
  correct; only the documentation gap remained).
  Open, deferred: F3's code half (`PACKET_AUXDATA`/`recvmsg`, a new `Frame.vlan_tci`), F4
  (the `setFilter` open→bind window), F10 (the `socket()`→`bind()` window), F11
  (`formatHwaddr` perf, WONTFIX-shaped), F12 as a whole (see above). Measured RED→GREEN for
  every closed item (mutation or a genuine live-socket run under `unshare --net`), and
  `-Doptimize=ReleaseFast` in both a plain and a network-namespaced lane, not just Debug.
  scripts/modtest rawsock: 27/32 (5 privileged skip without CAP_NET_RAW); under
  `unshare --user --map-root-user --net`: 32/32, Debug and ReleaseFast alike.

- **2026-09-07** — Test-only, no production change: two of the three fuzz targets had an
  entire arm that had never executed. `fuzzParseHwaddr` and `fuzzArpParseReply` both open
  with `smith.value(bool)` and neither had a corpus, so outside `--fuzz` the input was
  already exhausted and the draw returned FALSE every round. In `parseHwaddr` that meant
  only the "structurally-correct skeleton" arm ran - and inside it every `smith.index` was
  0 too, so the text built was always the same `"00:00:00:00:00:00"`; the raw-bytes arm,
  the length/separator gate, had never run at all. In `arp.parseReply` it was the other way
  round: only the raw-bytes arm ran and its own length draw was 0, so the single call the
  target ever made was `parseReply("")`, and the arm that starts from a REAL ARP reply and
  mutates it - the one that gets past the ethertype/oper checks so the sender IP/MAC
  extraction runs on hostile data - had never executed once. `fuzzEthHeaderParse` was the
  plain case: `bytes` plus a ranged length, so `parse` returned null off its
  `frame.len < 14` check every round. All three now draw bytes first, the two shape
  harnesses reading their choices out of that draw through `testkit.fuzz.Cursor`. Seeded
  from the module's own captured frames. Measured by the three new `corpus:` guards -
  Ethernet: 4 non-empty seeds, 3 parsed, **3 rewriting back to their own fourteen octets**;
  hwaddr: **7 raw-arm and 5 skeleton-arm runs**, 5 accepted, **4 distinct addresses**
  (1 at best before, and the raw arm 0); ARP: 4 raw-arm and **5 mutate-arm** runs, **8
  mutations applied**, 5 frames parsed - all of which were 0 before.

- **2026-08-18** — New: `ipv4Addr` / `ipv4Netmask` (`SIOCGIFADDR` / `SIOCGIFNETMASK`),
  following the exact `ifreq`-ioctl shape of `hwaddr`/`ifaceName`. Closes the last raw
  syscall a consumer had to hand-roll to learn its own subnet for an ARP sweep — the
  module previously stopped at the link layer (`SIOCGIFHWADDR`). Purely additive; no
  existing behavior changed.
- **2026-07-19** — Security audit: no findings. Modeled on `libpcap` (minimal AF_PACKET
  path) (design reference, not a test anchor).
- **2026-07-09** — New module: Linux AF_PACKET raw-frame capture + inject — BPF filter,
  promiscuous mode, typed frame decode.
