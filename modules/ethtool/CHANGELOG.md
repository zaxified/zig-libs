# ethtool — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING:** `RequestError` gains `InconsistentDump`: a dump the kernel marks `NLM_F_DUMP_INTR` was returned as complete. Ask again.
- **2026-12-23** — Fix: an `NLMSG_DONE` that carries an errno (the dump died part way) is that error; the partial list was returned as complete.
- **2026-12-23** — Fix: a dump given up part way no longer makes the next one `Busy`: what is queued on the command socket is read off before a request is sent. Accessors of a hand-built struct stop at their buffer.
- **2026-12-23** — **BEHAVIOURAL:** `raw` refuses attributes the netlink length field cannot count with `InvalidRequest`.
- **2026-12-23** — **BEHAVIOURAL:** a bit name with a NUL (`appendNameList`, `appendNamedValues`) is `InvalidRequest`; it named the bit before the NUL. `DriverStats.name`/`value` panic on an index past `count()` in every build mode.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** first whole-module mutation run (737/781, 44 eq); 48 tests in `src/mutation_test.zig`, `client.zig` and `ioctl.zig`. Test only.
- **2026-11-21** — **NEW: PHY list and tunnel offload info.** `Ethtool.phy` (`Phy`) and `tunnelInfo` (`TunnelInfo`, `buildPhy`, `buildTunnelInfo`).
- **2026-11-21** — **NEW: timestamping configuration and TSINFO statistics.** `Ethtool.tsConfig` / `setTsConfig` (`TsConfig`, `TsConfigSet`), `tsInfoStats`; `TsInfo` gains the fields `stats`, `provider`, `source` and `phy_index` (`TsStats`, `TsProvider`).
- **2026-11-21** — **NEW: PLCA and MAC merge.** `Ethtool.plca` / `setPlca` / `plcaStatus` (`PlcaCfg`, `PlcaSet`, `PlcaStatus`) and `mm` / `setMm` (`Mm`, `MmSet`, `MmStats`, `MmVerifyStatus`), with their `build*` encoders.
- **2026-11-21** — **NEW: message level, PHC virtual clocks, FEC statistics and all-devices dumps.** `Ethtool.debug` / `setDebug` (`DEBUG_GET`/`SET`, `Debug`, `DebugSet`), `phcVclocks` (`PHC_VCLOCKS_GET`, `PhcVclocks`), `fecStats` (`FEC_GET` with the stats flag; `Fec` gains the field `stats`, `FecStats`, `FecCounter`, `buildFecWith`), and `linkInfoAll`, `linkStateAll`, `ringsAll`, `channelsAll` (an `NLM_F_DUMP` with an empty header nest). Source-breaking only for code that builds a `Fec` literal without field names.
- **2026-11-17** — **`RSS_GET` is a typed call** (additive, no break): `Ethtool.rss(target, context)` (`ethtool -x`) returns hash function mask, hash key, indirection table, context id and input xfrm; offline `buildRss`/`rss.parseRss` in new `rss.zig`, attribute constants `uapi.RSS`. Malformed attributes (wrong sizes, table not a multiple of 4 bytes, duplicates) are typed errors. Tests are hand-built reply buffers plus a live test that skips when the device answers `NotSupported`. `RSS_SET` and the `FLOW_HASH` nest stay on `raw`.
- **2026-11-16** — `uapi.WAKE` (added the same day, unreleased) is renamed `uapi.wake_bit`: its values are bit indices,
  not the kernel's `WAKE_*` masks, and check-uapi compared them as masks.
- **2026-11-16** — **`EEE`, `FEC`, `WOL`, `PRIVFLAGS` and `TSINFO_GET` are typed calls** (additive, no break): `Ethtool.eee`/`setEee`, `fec`/`setFec`, `wol`/`setWol`, `privflags`/`setPrivflags`, `tsInfo`, with offline `build*` encoders and decoders in new `eee_fec.zig`, `wol.zig`, `privflags.zig`, `tsinfo.zig`, attribute constants in `uapi` (`EEE`, `FEC`, `WOL`, `WAKE`, `PRIVFLAGS`, `TSINFO`) and `bitset.appendMasked`. WOL's `SOPASS` is wiped everywhere this module holds it (reply copy, socket receive buffer, request builder and sent datagram; `Wol.deinit` zeroes the secret it returned; `buildSetWol`'s result is the caller's to `wol.wipe`). Tests are decoder/encoder round trips built from the kernel's attribute layout; no new `strace` captures (`goldens.zig` unchanged). FEC_STATS and the TSINFO stats/provider nests stay on `raw`.


- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** `zig fmt` (0.17) rewrote `@intFromEnum`/`@enumFromInt` to `@backingInt`/`@fromBackingInt` in sources and tests; same values, same behaviour.
- **2026-10-10** — tests: deterministic fuzz driver `ETHTOOL_FUZZ` over the existing harnesses (notification + nlctrl groups, the RINGS/CHANNELS/COALESCE/PAUSE decoders, stats + string sets, bitset); reach labels count real outcomes. No code or API change.
- **2026-09-30** — **`ioctl.drvinfo()` and `ioctl.driverStats()`: `ethtool -i` and plain `ethtool -S`.**
  New `src/ioctl.zig`, exactly two `SIOCETHTOOL` entry points (`ETHTOOL_GDRVINFO`;
  `GSSET_INFO` + `GSTRINGS` + `GSTATS`) over `std.os.linux`, no libc. They have no netlink
  message, and the user decided (option B) to add just these two rather than leave the most
  used ethtool calls out. Typed errors (`InvalidInterfaceName` before any syscall,
  `NoSuchDevice`, `NotSupported`, `PermissionDenied`, ...); the counter count is bounded
  (65536) and re-checked, one retry then `StatsChanged`; scratch buffers are sized for the
  bound because the kernel copies out by its own count. Tests: hand-built reply images plus a
  live field-by-field comparison against the `ethtool` binary. No other ioctl command is
  added. Docs (README, SPEC §4, `root.zig` and `stats.zig` headers) no longer say "no ioctl".
- **2026-09-07** — **all four fuzz harnesses fetched their input and threw it away — and the
  collapse made them look perfect.** Each opened `smith.bytes(&raw)` and then sliced the buffer
  to `smith.valueRangeAtMost(u16, 0, raw.len)`; a `Smith` ranged draw reads eight input octets
  as a little-endian u64 and returns the range MINIMUM unless that word already lies inside the
  range, so the length was 0 for every seed and every decoder ran on an empty attribute list.
  ⛔ And an empty list is a **legal** reply throughout this module — `bitset.zig` even has a
  test called "empty bitset decodes to an empty set, not an error", and `params.zig` has
  "absent attributes stay null (n/a), they do not become zero". Measured with the old draws in
  place against the new corpora: `fuzzBitset` 10 of 10 "parsed", `fuzzParams` **36 of 36**
  (seed, decoder) pairs decoded, `fuzzStats` 8 of 8 twice over, `fuzzNotification` 5 of 5 — a
  clean sheet, with **0 bits set, 0 fields recovered, 0 statistics groups, 0 strings and 0
  mcast group ids.** All four now draw with one `smith.slice` call and carry a corpus built at
  run time by this module's own encoders (an ethtool attribute is a netlink TLV, whose length
  and scalars are HOST byte order). After: `fuzzBitset` 5 parsed and 11 bits set; `fuzzParams`
  15 pairs decoded and 22 fields recovered — the pair count went *down*, which is the point;
  `fuzzStats` 3 stats and 5 string-set replies, 3 groups and 2 strings; `fuzzNotification` 4
  parsed, 2 recognised as notifications and 1 group id. Each harness carries a corpus guard
  pinning both numbers.
- **2026-09-07** — two knob draws with the same defect. `client.fuzzNotification` drew the
  ethtool reply command with `valueRangeAtMost(u8, 0, 255)`, so `cmd` was **0 on every round**
  and `Notification.isNotification()` was false for every input the harness ever built.
  `bitset.fuzzBitset` drew its bit index with `valueRangeAtMost(u32, 0, 100_000)`, so `isSet`,
  `inMask` and `nameOf` were asked about **bit 0** every time — the one index that reaches no
  bounds arithmetic in any of the three. Both are full-width `smith.value(u64)` draws now and
  both travel in the seed.

- **2026-09-02** — Drift re-audit (W2, window `d163578..HEAD`). Six findings, all fixed:

  - **Breaking (error set):** the bitset encoders (`appendCompact`, `appendNameList`,
    `appendNamedValues`, `appendIndexedValues`) now return `bitset.BuildError`
    (`{OutOfMemory, InvalidRequest}`) instead of the decode-side `bitset.Error`. An encoder
    cannot meet a truncated message; it can only be handed arguments the wire format cannot
    express. Reporting those as `codec.Error.BadLength` made the client classify a
    caller-argument fault as `MalformedReply` — the *peer's* fault, for a request that was
    never sent. `client.mapParse` now takes the parsers' concrete error set instead of
    `anyerror`, so a build error can no longer reach it and a new error variant can no longer
    land silently on `MalformedReply`.
  - **Breaking (signature):** `features.SetResult.honouredByName` returns `?bool`. A compact
    `FEATURES_SET_REPLY` carries no names, so the question is unanswerable — it used to answer
    `true` (honoured) for every feature, including on a reply that had refused all of them.
    Same shape as its sibling `bitset.isSetByName`.
  - The C-10 device-echo binding now covers **every** path that collects a reply, not just
    `exchangeGet`: the SETs (`setLinkInfo`, `setLinkModes`, `setRings`, `setChannels`,
    `setCoalesce`, `setPause`, `setModulePowerPolicy`, `setFeaturesBy*`) and the three GETs that
    collect their own reply (`stats`, `stringSet`, `moduleEeprom`). A `*_SET_REPLY` is the
    message a caller reads to decide whether a change stuck, so it is exactly the one that must
    not be about another device. A test counts the two call sites against each other in the
    module's own source, so a new path cannot skip the check.
  - `parseEeprom` tracks the presence of `MODULE_EEPROM_DATA` with a flag, not with
    `data.len != 0` — a first `DATA` of length 0 let a second one through and silently win.
  - Tests: the repo-wide `codec.nestEnd` fix of 2026-09-02 was mapped at every call site here
    but driven past 65535 bytes by nothing, so deleting the whole guard left the suite green.
    Three encoders are now each pushed over the limit, and the compact-bitset ceiling is pinned
    at exactly `max_bits` and `max_bits + 1`.
  - Docs: `SPEC.md` and `goldens.zig` pointed at `client.zig`'s `setFeaturesImpl`, which the
    2026-08-24 refactor replaced with `features.buildSetFeaturesByName`/`ByIndex`.

  Out of scope but found here: `scripts/checks/check-uapi-consts.py` was resolving 207 of this
  module's 340 constants and silently skipping 120 — every reply/notification message id, every
  `StringSetId`, and the `Port`/`Duplex`/`MdiX`/`Transceiver`/`MasterSlave*` enums the reply
  decoders `@enumFromInt` into. All 120 turned out to be **correct**; the gate simply could not
  see them. It now resolves 325 of 340 with 2 unresolved (`I2C_ADDRESS_LOW`/`_HIGH`, which have
  no kernel spelling).

- **2026-09-02** — `codec.nestEnd` became fallible (`netlink`, audit: it used to truncate a nest
  longer than 65535 bytes silently). Its `AttrTooLong` is mapped here onto this module's existing
  "the request cannot be encoded" error at each call site, the way `appendAttr`'s already was.

- **2026-08-24** — Additive API: public offline request encoders, one per request-performing
  `Ethtool` method — `buildLinkInfo`, `buildSetLinkInfo`, `buildLinkModes`, `buildSetLinkModes`,
  `buildLinkState`, `buildRings`, `buildSetRings`, `buildChannels`, `buildSetChannels`,
  `buildCoalesce`, `buildSetCoalesce`, `buildPauseParams`, `buildSetPause`, `buildFeatures`,
  `buildSetFeaturesByName`, `buildSetFeaturesByIndex`, `buildStats`, `buildStringSet`,
  `buildModuleInfo`, `buildSetModulePowerPolicy`, `buildModuleEeprom`. Each returns a complete
  netlink datagram for a caller-supplied family id and sequence number. The sibling `nl80211`
  and `nftables` bindings already answered this way; `ethtool` did not. The client methods now
  call these encoders instead of assembling their own messages, so there is exactly one encoder
  per operation. `client.BitsetForm` is now an alias of the new `header.BitsetForm`; the shared
  `nlmsghdr`+`genlmsghdr` frame is `header.beginRequest`/`header.finishRequest`.
- **2026-08-06** — Security audit: five findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Verified: Genuine, and stronger than the
  module claims.
- **2026-07-22** — New module: Ethernet device control over the ethtool netlink family —
  link settings/state, ring/coalesce/pause/channel parameters, feature flags, per-queue
  and driver statistics, EEPROM/module info.
