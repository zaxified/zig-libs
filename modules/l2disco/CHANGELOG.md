# l2disco — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **BEHAVIOURAL:** an option overload value other than 1, 2 or 3 (RFC 2132 §9.3) names no region; it was taken by its low bits, so `parse`, `concatOption` and `isFragmented` read `file`/`sname` on such a message.
- **2026-12-25** — **ADDITIVE:** `nd.RouterAdvertisement.snac_router`, the SNAC Router flag of an RA (RFC 10075): 0x02 of the flags octet (bit 6 of the IANA registry). The RFC's text places it in the RA Flags Extension option, whose bits RFC 5175 numbers from 8; the registry and OpenThread put it in the header.
- **2026-12-25** — **BEHAVIOURAL:** with option overload, `dhcp.Message.parse` also fills the typed fields from `file`, then `sname`, where the options field left them null (RFC 2131 §4.1); it used to show only the options field, unlike what a receiving host acts on.
- **2026-12-25** — **ADDITIVE:** captive portal (RFC 8910): `dhcp.Message.captive_portal` and `OptionCode.captive_portal` (114), `dhcp6.Message.captivePortal` (103), `nd.Message.captivePortal` (option 37).
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 delta mutation run.
- **2026-11-21** — ADDED `lldp` decoders and `Builder` methods for DCBX ETS configuration / recommendation (`EtsConfig`, `EtsRecommendation`), the 802.1Qbg draft EVB TLV (`Evb`, `EVB_CAP`), Cisco-OUI PoE (`CiscoPoe`) and the five Profinet TLVs (`ProfinetDelay`, `ProfinetPortStatus`, `ProfinetMrpPortStatus`, `ProfinetPtcpStatus`, chassis MAC), typed LLDP-MED location builders (`addMedCoordinate`, `addMedCivic`, `addMedElin`) and `dhcp.Builder.addLongOption` (RFC 3396 splitting) with `dhcp.Message.isFragmented`. **Source-breaking:** `lldp.OrgValue` has new variants (an exhaustive `switch` needs prongs) and `lldp.BuildError` a new value `InvalidValue`. **Behaviour change:** an org TLV of those OUIs/subtypes that used to decode to null (raw) now decodes typed.
- **2026-11-20** — **ADDED (additive):** `lldp.Builder.addPowerViaMdi` (802.3 subtype 2, with the 802.3at extension), `addMedLocation`, `addMedExtPower`, `addMedInventory` (typed counterparts of what the decoders read); `dhcp.Message.concatOption` and `dhcp.ConcatError` (RFC 3396 reassembly of a repeated or overloaded option into a caller buffer; the typed `Message` fields still hold the last instance); `dhcp6.Message.vendorOpts` with `VendorOpts`/`VendorOptsIterator` (option 17, RFC 8415 §21.17).
- **2026-11-18** — **API change (owner no-panic policy, security triage):** `dhcp.BuildError` gains `InvalidOptionCode` and `InvalidAddressList`. `dhcp.Builder.addOption` with code 0 or 255 and `addRouters`/`addDnsServers`/`addNtpServers` with an empty or non-multiple-of-4 list return them instead of a checked `@panic` (the builder is left untouched). A caller that matched `BuildError` exhaustively needs the two new arms. `Mac.format`, `Ip4List.at` and `Rdnss.at` keep their documented checked panics (accessors, see SPEC backlog). Delta mutation of the changed lines: 9 mutants, 9 killed. Card A1 again (cumulative 43/43).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `nd.checksum`, `cdp.compute` and `cdp.verify` (duplicate-code pass) use `icmp.checksum` instead of private sums; same results. New dependency: `icmp`.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written hex-digit switch is replaced by `std.fmt.charToDigit(c, 16)` (same digits accepted, both cases, same results).
- **2026-11-04** — **BREAKING (accessors added in this cycle, untagged):** `cdp.Frame.mtu`, `powerConsumptionMw`, `systemName`, `extendedTrust`, `untrustedCos`, `voipVlanReply`, `location` return `ParseError!?T`: a wrong size is `BadTlvValue`, no longer null, a walk error is no longer null, a repeated TLV is the last one as in `parse`. `dhcp6.Builder.end` removes the open option on `OptionTooLong`. Card: oracle counts, README's error sentence.

- **2026-11-04** — delta audit of the grade-2 wave (mutant schemata over dhcp6, lldp, cdp, dhcp: 154 mutants, 54 survived the old tests). Tests only, no code change: `sweep_test.zig` gains boundary tests for DUID minimum sizes and UUID length, terminal iterators, equal timers/lifetimes, IA address/prefix minimum sizes, Prefix Exclude limits, FQDN and domain label/name limits, Reconfigure values, Builder exact-fit and 65535 limits, a forged mark over zeroed bytes, coordinate raw field widths and per-field knowns, ELIN 25/26, civic header cut, short 802.1 TLVs, PFC bits, and CDP wrong-size accessors.

- **2026-11-04** — card: the `**Performance:**` line in the parsed form (like-for-like range first, library-path rows apart in its parentheses), grade regenerated. Numbers unchanged.
- **2026-11-04** — third review round. **BEHAVIOUR CHANGE (unreleased API, plus one released):** `dhcp.DomainSearchIterator.max_name_len` and `dhcp6.DomainListIterator.max_name_len` are 253, not 254 (RFC 1035 §2.3.4: 255 octets on the wire); a 254-character name that was accepted is now `BadOptionLength` (the router-tool consumer does not use the constant). `coordinate()` decides per field (resolution 0 or reserved = unknown field, not range-checked, accessor null; a reserved altitude keeps latitude and longitude) and no longer returns `Reserved`; `civic()` returns `Reserved` for `what` above 2 or a country code that is not two capital letters. dhcp6: `clientFqdn` returns `ClientFqdn{flags, name, partial}` and refuses bytes after the name; `vendorClass`/`userClass` became the iterators `vendorClasses()`/`userClasses()` (all instances); `reconfigureMessage` accepts only 5, 6, 11. ADDED: DCBX PFC and application priority (`OrgValue.pfc`, `.app_priority`), CDP `voipVlanReply`, `location`, `managementAddressIterator`, all anchored by tcpdump 4.99.6 in the oracle. Fuzz and sweep now walk options 15, 16, 19, 20, 39, 67 and every new CDP accessor, with reach labels; the Builder harness compares what it wrote.

- **2026-11-04** — more typed accessors (additive): dhcp6 `clientFqdn`, `vendorClass`, `userClass`, `reconfigureMessage`, `reconfigureAccept`, `IaPrefix.prefixExclude` (RFC 4704, 8415, 6603); cdp `Frame.mtu`, `powerConsumptionMw`, `systemName`, `extendedTrust`, `untrustedCos`. Benchmark: gopacket v1.7.5 pinned, insomniacslk/dhcp added as the DHCP alternative, the lldp row counts the 802.1/802.3/MED decode results.

- **2026-11-04** — review fixes. **BREAKING (additive-API of the same unreleased round):** `OrgValue` gained `protocol_identity`, `vid_usage_digest`, `management_vid` and `link_aggregation` (802.1 subtypes 4-7 and the deprecated 802.3 subtype 3; a real lldpd frame and a real 802.1AX frame in the capture suite now decode instead of returning null), so an exhaustive `switch` over `OrgValue` needs the new prongs. `MedLocation.coordinate()/civic()/elin()` return `LocationError!?T` (null = another format, error = `BadLength`/`Reserved`/`OutOfRange`; resolution above 34/30, altitude type above 2, latitude beyond 90 and longitude beyond 180 are refused with the RFC citations in the doc comments); `Coordinate.latitudeDegrees/longitudeDegrees/altitudeUnits` return null for resolution 0 / altitude type 0. dhcp6: domain names are limited to 253 characters (was 254; `DomainListIterator.max_name_len` is 253); `Builder.Mark` carries the option code and `Builder.end` checks it, bounds and that the option is still open (a forged mark is `BadMark`, never an overflow); `addClientId/addServerId` refuse what `Duid.parse` refuses (`BadDuid`); `Duid` accessors return null on short data; `IaAddr.isValid`, `IaPrefix.isValid`, `Ia.timersValid` flag what RFC 8415 §21.4/§21.6/§21.22 tell a client to discard (fields stay raw). Fuzz: the LLDP harness walks every location decoder over hostile LCIs, the dhcp6 harness walks DUID accessors, IA sub-options and relay peeling, a Builder harness round-trips hostile arguments, and reach is asserted per harness and per depth label.

- **2026-11-04** — benchmark and card: `tools/bench.zig` + `tools/go_bench/` (`zig build bench-l2disco`) pair six decode rows against gopacket v1.7.2 (worst 0.58x of the reference, counts agree); Scope parity (survey 2026-11-04, verdicts per gap in SPEC); README lists `dhcp6`. Docs and tools only, no code change.

- **2026-11-04** — grade 3 → 2 survey (gopacket v1.7.2). ADDED `dhcp6` (RFC 8415 DHCPv6): message and relay headers, option framing checked at parse, typed DUID / elapsed time / preference / rapid commit / status code / IA_NA / IA_TA / IA_PD with IA Address and IA Prefix / option request / DNS and SNTP servers / domain list accessors, iterative `Message.unwrap` for relay chains with a depth limit, and a `Builder` (nested options via `begin`/`end`). ADDED `lldp.MedLocation.coordinate()` / `civic()` / `elin()`: the LLDP-MED location content (RFC 3825 coordinates, RFC 4776 civic elements, ECS ELIN) that arrived as bytes before. Additive, nothing breaks. Oracle: `tools/tcpdump_oracle.py` gains three DHCPv6 frames and a coordinate frame read by tcpdump 4.99.6; fuzz harness, reach assertion and sweeps for the new inputs.

- **2026-10-31** — **BREAKING (small):** no-panic sweep + blind review (§ GX). `arp.Packet.encode` returns the new `arp.EncodeError = error{BufferTooSmall, InvalidLength}` instead of a panic (a parsed hlen=0 packet with a swapped-in MAC reached it); `Mac.format`, `nd.Rdnss.at`, `dhcp.Ip4List.at` and the `dhcp.Builder` router/DNS/NTP adders check caller input with a documented `@panic("l2disco: …")` (was `assert`/unchecked index), `dhcp.Builder.addOption` refuses codes 0 and 255 the same way; `dhcp.Builder.finish` checks `pad_to` before it changes state; the CDP checksum sums in u64 (u32 overflowed past 128 KiB); every option/TLV iterator (dhcp, cdp, nd, lldp) ends after its first error, so a `catch continue` loop terminates.


- **2026-10-18** — Ported to Zig 0.17.0. tests: `EnumSet.initEmpty()/initFull()` -> `.empty/.full`. Also: comptime `strRepeat` helper quota raised.
- **2026-10-09** — tests: deterministic fuzz driver `L2DISCO_FUZZ` over the existing harnesses (DHCP, LLDP, ARP, CDP parsers, each also over damaged corpus entries).

- **2026-10-06** — **FIX:** `lldp.PortId.text()` returned null for the `port_component` subtype and
  `ChassisId.text()` for its `port_component`, though both are an entPhysicalAlias string (IEEE 802.1AB):
  a neighbour naming its port that way showed no port at all. Both now return the text. Found by the
  new tcpdump oracle (`tools/tcpdump_oracle.py` → `src/tcpdump_oracle_test.zig`): 14 LLDP / CDP / DHCP
  frames reaching every decoded shape, checked against what tcpdump read in them (option 119 via
  dnspython), and the LLDP / CDP / DHCP Builders reproduce them byte for byte; the ARP encoder now
  reproduces the vendored real request too.

- **2026-10-04** — mvp → core (survey 2026-09-30 backlog). ADDED: LLDP-MED (TIA-1057
  capabilities, network policy, location, extended power, inventory), IEEE 802.3 power via MDI
  (with the 802.3at extension) and 802.1 port+protocol VLAN in `lldp.OrgSpecific.decode`, plus
  `Builder.addMedCapabilities`/`addMedNetworkPolicy`; DHCPv4 options 42, 43, 60, 66, 67, 82
  (`relayAgentInfo`), 119 (`domainSearch`, RFC 1035 compression with loop-proof backward-only
  pointers) and 121 (`classlessRoutes`) as `Message` fields with `Builder` support; new `nd`
  submodule (ICMPv6 Neighbor Discovery codec, checksum, NS/RS builders). Checked against
  tcpdump 4.99.6's decoders (LLDP-MED, DHCP, ND incl. "icmp6 sum ok") and RFC 3397's example.
  Options 82/119/121 are validated lazily by their iterators, so a malformed one never makes
  `Message.parse` fail (no behaviour change for existing callers). ⚠ `OrgValue` gained union
  members and `OptionCode` named values — only an exhaustive `switch` over `OrgValue` notices.
  Mutation: 34 mutants (final), all killed; 4 of them needed new tests.

- **2026-09-10** — **BEHAVIOURAL, not breaking:** `cdp.ParseOptions.tolerant_trailing_tlv`
  now only swallows a malformed trailing TLV when every byte from it to the end of the
  buffer is zero (real 802.3 padding); previously it tolerated a malformed TLV anywhere in
  the walk, so an early injected TLV silently dropped every TLV after it while parsing
  still reported success. `lldp.Lldpdu.skipped_optionals` now saturates at 65535 instead of
  wrapping past it on ≥131 KB of malformed `raw` input. `mac.Mac` gained
  `formatBuf(buf: *[text_len]u8) []const u8` alongside the existing `format(buf: []u8)`:
  the fixed-size pointer makes a too-small buffer a compile error in every build mode,
  where `format`'s `std.debug.assert` guard compiles out in ReleaseFast; `format` is
  unchanged and still there for callers that only have a slice.
- **2026-09-09** — Licensing correction, no code change. `NOTICE` said the vendored
  tcpdump captures "add no condition beyond MIT's own"; tcpdump is 3-clause BSD and its
  third clause — no use of the authors' names to endorse derived products — has no MIT
  counterpart. Now stated. Also recorded: an earlier audit pass read the missing
  copyright line above the reproduced clauses as a defect in this file. It is not —
  `the-tcpdump-group/tcpdump`'s own `LICENSE` is a 19-line file with no copyright notice
  at all (re-verified 2026-09-09), and this module reproduces captures, not the C sources
  that do carry Regents-of-UC notices. Inventing a line upstream does not publish would
  be inventing an attribution.
- **2026-09-07** — All four fuzz targets parsed an EMPTY frame. Each opened with
  `smith.bytes(&buf)` and then drew its length with `valueRangeAtMost`, which reads eight input
  octets as a little-endian u64 and returns the range minimum when fewer remain — so the length
  was 0 on every seed and every parser was handed `""` with the frame sitting unread in `buf`.
  For `lldp` that meant the `catch return` one line down took every round and the three
  iterators the target exists for had never executed at all. The `dhcp` harness stamped the magic
  cookie "in about half the cases … so the option walker past the cookie gate is actually
  reached"; it never was, twice over — the `boolWeighted` draw came after the input was spent and
  the `len >= header_len + 4` guard was false anyway, so the stamp never happened once. Each
  target now draws with one `smith.slice(&buf)`, carries a corpus of real frames plus the
  refusals a well-formed frame cannot reach, and is pinned by a guard counting work done —
  address octets sliced, TLVs walked, options decoded, management addresses read — because a
  four-octet CDP header, a 240-octet DHCP header with no options, and an LLDPDU carrying only its
  three mandatory TLVs are all legal, so an acceptance count reads as health while nothing walks.
  Two knobs that could only ever be their default now travel in the seed's tail: `cdp`'s
  `verify_checksum` (one seed makes the two settings disagree) and `lldp`'s `tolerant_optionals`
  (four do). Buffers were raised where the module's own largest frame did not fit. Verified by
  mutation: nine loosened bounds across the four parsers are now caught, five of them only after
  seeds were added that miss the limit by one or two octets rather than by thousands.

- **2026-08-18** — **BREAKING:** `lldp.Lldpdu.parse` now takes a second parameter,
  `opts: lldp.ParseOptions` (existing call sites become `Lldpdu.parse(bytes, .{})`), matching the
  `cdp.Frame.parse(bytes, opts)` shape already in this module. Adds `ParseOptions.tolerant_optionals`
  (default `false`, so the parse stays strict unless a caller opts in): when `true`, a malformed
  *optional* TLV (System Capabilities of the wrong length, an internally-inconsistent Management
  Address) is skipped instead of discarding the whole LLDPDU, and `Lldpdu.skipped_optionals` counts
  how many were dropped. A malformed *mandatory* TLV (Chassis ID / Port ID / TTL) or its ordering
  still always fails the parse, in both modes — relaxing mandatory-TLV ordering was considered and
  deliberately left out of scope (see SPEC.md's Backlog section). Prompted by a consumer running a
  second tolerant pass over the same `TlvIterator` after the typed parse, purely to recover a
  neighbour whose Chassis ID / Port ID were fine but whose optional TLVs were not.
- **2026-08-18** — `cdp.Frame.parse` gains `ParseOptions.tolerant_trailing_tlv` (default `false`):
  when `true`, a truncated or malformed *trailing* TLV — the shape real 802.3 zero-padding to the
  60-byte Ethernet minimum produces once the TLV walk reaches it — stops the walk and returns what
  parsed instead of failing the whole frame; the new `Frame.trailing_tlv_truncated` field reports
  whether this happened. Not BREAKING: `cdp.ParseOptions` already carried a defaulted field
  (`verify_checksum`), so every existing `Frame.parse(bytes, .{})` call site is source-compatible
  with the new one added alongside it.
- **2026-08-18** — README: added a prominent callout that `cdp.Frame.parse` verifies the RFC 1071
  checksum by default (correct, and staying that way) — real gear and most hand-rolled test frames
  emit a zero checksum, which needs `ParseOptions.verify_checksum = false` to parse. Previously this
  was only documented in a doc comment inside `cdp.zig`, not in the consumer-facing README.
- **2026-07-19** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on Wireshark
  dissectors / lldpd / isc-dhcp (design reference, not a test anchor).
- **2026-07-07** — New module: Layer-2 / neighbor discovery codec — LLDP (802.1AB) + CDP
  + ARP (RFC 826) + DHCP options (RFC 2131/2132) + MAC helper.
