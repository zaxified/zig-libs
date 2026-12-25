# nftables — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Fix:** without `CAP_NET_ADMIN`, `commit` could shrink a socket buffer whose size was above twice `net.core.wmem_max`/`rmem_max` (a raised default); it now leaves it.
- **2026-12-25** — **ADDITIVE:** JSON `Set.stmt` / `Map.stmt`: statements every element carries (`"stmt"`, e.g. a per-element counter), as the native backend already had.
- **2026-12-25** — **Fix:** `Socket.commit` of a large batch failed: `error.SendFailed` once the batch outgrew the send buffer (about 700 rules at the 212992-byte default), and with `ack` `error.Overrun` from a few hundred commands although the kernel had applied the batch (google/nftables #370). `commit` now grows the socket buffers to the batch (`SO_SNDBUFFORCE`/`SO_RCVBUFFORCE`, else the capped options). Without `CAP_NET_ADMIN` in the initial user namespace `net.core.wmem_max`/`rmem_max` still limit it, and `Overrun` does not mean rollback.
- **2026-12-14** — **BEHAVIOURAL, not breaking (fix):** `Ruleset.writeJson` / `toJson` keep their nesting depth and refusal (`TooDeep`, `DuplicateKey`) in the call, not in thread-locals: the state travels with the writer, so a writer that suspends in `std.Io` while another `writeJson` runs on the same thread, or that is resumed on another thread, no longer panics on a depth underflow or loses the refusal. The module has no thread-local left. Output bytes and the public API are unchanged. A value stringified straight through `std.json` (not via `writeJson`) is no longer limited to `max_json_depth` Expr/Stmt levels; JSON nesting beyond 128 levels is refused with `WriteFailed` there.
- **2026-11-21** — **Additive** (source-breaking only for code that switches exhaustively over `expr.Expr`): `Expr.queue` takes `sreg` (queue number from a register, `Program.queueTo`; `num` now defaults to 0), the new `Expr.bitwise_reg` (`expr.BoolOp`: register-register `and`/`or`/`xor`, decoded back typed instead of `.raw`), `wire.CtTimeoutView` / `ObjectInfo.ctTimeout` / `wire.decodeCtTimeout` (typed, allocation-free decode of a `ct timeout` object). Goldens captured from `nft` 1.1.6 for all of them; live tests for the parity additions.
- **2026-11-07** — **CONSUMER-VISIBLE FIXES** from the independent review: (1) `log` GROUP and QUEUE-THRESHOLD are 16-bit on the wire; the encoder sent 32-bit values (so `log group N` was group 0) and the decoder rejected real dumps; a value above 65535 is now `error.InvalidExpression`. (2) `Socket.getSetElems` returned after the first reply: the kernel answers each requested key separately, so the request now carries `NLM_F_ACK` and every reply is read. (3) `Ruleset.writeJson`/`toJson` return `error.TooDeep` (Expr/Stmt nesting past `max_json_depth` = 32) and `error.DuplicateKey` (a `ct timeout` state named twice) — the error sets of both grow, and `toJson` no longer reports a failed write as `OutOfMemory`. Decoders now have goldens from kernel dumps (`kernel_dumps.zig`) and the fuzz harnesses seed from them.
- **2026-11-07** — Scope parity, part 2. **Additive.** JSON backend: statements `mangle`, `queue`, `quota`/`quota_ref`, `dup`, `fwd`, `tproxy`, `synproxy`, `flow`, `notrack`, `ct_count`, `set_stmt` (dynamic sets), `last`, `vmap`; expressions `numgen`, `jhash`, `symhash`, `fib`, `rt`, `socket`, `exthdr`, `tcp_option`, `osf`, `vmap`/`map`, `elem`, `stmt` (verdict value for `[key, verdict]` map elements); objects `ct_timeout`, `ct_expectation`, `secmark`, `synproxy` — every shape checked with `nft -c -j`. Native: `expr.Expr.last` (golden), `Socket.getRule` / `wire.buildRuleGetRequest`. `Object`, `Stmt` and `Expr` gain members: an exhaustive `switch` over them in a consumer needs new arms.
- **2026-11-07** — `Socket.getGenId()` (`NFT_MSG_GETGEN`, the value `BatchOptions.gen_id` takes), `Socket.getSetElems(family, table, set, keys)` (`nft get element`: look keys up without dumping the set), `Socket.resetSetElems` (`nft reset set`); `wire.buildGenIdRequest`/`buildSetElemGetRequest`/`buildSetElemResetRequest`. `SetElemInfo` gains `userdata` and `expr`. Comparative bench against google/nftables v0.3.0 (`zig build bench-nftables`): encode 0.26x, typed decode 0.04x by wall time.
- **2026-11-07** — Event subscription (`nft monitor`): `Socket.openMonitor(gpa, wire.Group.NFTABLES)`, `Socket.nextEvents()` → `EventIterator` of `wire.Event` (`object`, `action`, borrowed `payload` for the matching `decode*`), `wire.eventOf`, `wire.decodeGenId`. Offline tests for events, `BatchOptions.gen_id`, concatenation helpers, `decodeObjectData` round-trips for every creatable object and the new set/chain/flowtable decoders.
- **2026-11-07** — Scope S3 → parity (survey 2026-11-07), part 1. **Additive** (no existing caller changes). Native: typed `expr.decodeExpr` (the inverse of `appendExpr`; unnameable values stay `.raw`); 20 new expressions with encoder, decoder, `Program` helpers and `nft`-captured goldens (`src/goldens2.zig`): `byteorder`, `bitshift`, `exthdr`, `fib`, `hash`, `numgen`, `range`, `rt`, `socket`, `notrack`, `dup`, `fwd`, `tproxy`, `synproxy`, `connlimit`, `dynset`, `osf`, `ct` set, `payload` set, `flow_offload`; `ObjectData` gains limit, ct helper, secmark, ct timeout, ct expectation, synproxy, connlimit (+ `decodeObjectData`); flowtables (`addFlowtable`/`deleteFlowtable`/`Socket.listFlowtables`); `destroy*`, `flushTable`, `flushSet`, `replaceRule`, `renameChain`; concatenated set keys (`SetSpec.key_concat`, `concatKey`, interval concatenation with `NFTA_SET_DESC_CONCAT`), anonymous/dynamic/object/expr set flags, set policy, gc-interval, per-element expiration, expression and catch-all elements, 20 more `SetDataType`s; table/chain flags, multi-device chains, `BatchOptions.gen_id`; `Socket.resetRules`/`resetObjects`. `ElemSetElem` order: TIMEOUT/EXPIRATION now precede KEY (as `nft`). JSON: map, element, counter/quota/limit/ct helper/flowtable objects, `insert`/`replace`/`destroy`/`rename`/`list`/`reset`.
- **2026-10-31** — **API change:** `socket.RecvError` gains netlink's `ForeignDatagramLimit`; `awaitBatchOver` treats it as an error in both acked and un-acked mode (un-acked silence = success would otherwise have reported a foreign flood as a committed batch).
- **2026-10-31** — **CONSUMER-VISIBLE:** no-panic sweep + blind review (§ GV). `commit` and dumps are bounded: 65536 datagrams per wait/attempt and 4 Mi produced items per dump → new `error.TooManyMessages` in `CommitError` and `DumpError` (a kernel that never answered spun forever). Batch ACKs outside the batch's seq window are skipped (a stale ACK could make a rejected commit look applied); un-acked batches keep reading past datagrams of only foreign messages. DUMP_INTR drains the old dump, then re-sends under a fresh seq; NLMSG_DONE with an errno fails the dump. `addSetElems` > 65535 elements → `AttrTooLong`; `Batch` command after `finish()` is a checked panic; `errorFromErrno(minInt)` fixed.
- **2026-10-18** — Ported to Zig 0.17.0. enum `@typeInfo` loop uses `field_names`/`field_values`; test sockaddr `addr` built with `std.mem.bytesToValue` (memory order). Also: comptime `strRepeat` helper quota raised.
- **2026-10-09** — tests: deterministic fuzz driver `NFTABLES_FUZZ` over the existing harnesses (object decoders,
  expression walker).


- **2026-10-04** — mvp → core (survey 2026-09-30 backlog). ADDED, native backend: verdict and
  data **maps** (`SetSpec.data`, `SetElem.verdict`, `Program.payloadVmap`/`tcpDportVmap`,
  decoded back as `SetInfo.data_type/data_len` and `SetElemInfo.verdict`); **named objects**
  (`Batch.addObject`/`deleteObject` for counters and quotas, `Socket.listObjects` with their
  values, `Program.counterRef`/`quotaRef`/`objref`); **interval helpers** (`wire.interval`,
  `wire.prefixInterval` → the start / last+1 `INTERVAL_END` pair, open-ended at the top of the
  key space); expressions **`reject`** (`icmp`/`icmpx`/`tcp_reset`), **`queue`**, **`redir`**
  (`Program.redirect`), anonymous **`quota`**; **IPv6 matches** (`ip6Saddr`/`ip6Daddr` and their
  `…Prefix` forms, `expr.ipv6MaskBytes`); `expr.decodeCounter` for per-rule counters in a dump;
  `SetElem.userdata`. 26 new byte-exact goldens captured from `nft` v1.1.6 plus a live test that
  pushes packets through them. FIXED: `Hook.ingress` in an `inet` table is NF_INET_INGRESS (5)
  instead of `error.UnsupportedHook` (only `inet`; ip/ip6/bridge still refuse it).
  `MetaKey.ibridgename`/`obridgename` now encode (17/18, grounded by capture) instead of
  `error.UnsupportedMetaKey`, and the JSON builder writes them as `ibrname`/`obrname` — it used to
  write `ibridgename`, which `nft -j` rejects. Encoding change: a `lookup` with a `dreg` now
  places DREG before SET, as `nft` does (no change without one). ⚠ Source-compatible except for
  exhaustive `switch`es over `expr.Expr` (new members `reject`/`queue`/`redir`/`quota`/`objref`)
  or over `BuildError` (new `InvalidQueueRange`, `ElemDataConflict`, `InvalidRange`).
  Mutation: 53 mutants, 48 killed at once, 5 survivors killed by new tests.

- **2026-09-07** — Both fuzz targets walked an empty attribute list. Each opened with
  `smith.bytes(&raw)` and then drew its length with `valueRangeAtMost`, which reads eight input
  octets as a little-endian u64 and returns the range minimum when fewer remain — so the length
  was 0 on every seed and the walkers were handed `""`. In `expr.fuzzExprWalk` that read as
  perfect health: an empty `NFTA_RULE_EXPRESSIONS` nest is a legal rule body, so the walk
  "completed" every round while the loop it is made of never executed once, and the
  `steps <= buf.len / 4 + 1` bound the target is built around was never evaluated.
  `wire.fuzzDecoders` was refused at `payload.len < nfgenmsg_len`, so neither the expression
  iterator nor the set-element iterator ran. Both now draw with one `smith.slice(&buf)` at 2048
  octets (a rule with real expressions and a set-element reply both run past the old 512, so a
  corpus of them would have read back EMPTY), carry corpora built by this module's own `Program`,
  `appendExpr` and attribute writers, and are pinned by guards counting expressions walked, inner
  attributes read, verdicts decoded, objects named, handles read and set elements yielded — a
  bare `nfgenmsg` is a legal reply that ALL FIVE decoders accept while returning structs of
  defaults, so an acceptance count is silent about whether anything was walked. Verified by
  mutation: `parseNfgenmsg`'s length gate and `ExprIterator`'s "not an expression element" skip
  are both caught.

- **2026-09-04** — **Four consistency tests and three live socket tests
  reported PASS where they meant SKIP.** `zig test` counts a bare `return;` as a
  pass, so a host that cannot open a `NETLINK_NETFILTER` socket saw
  `2/2 tests passed` while the run printed "SKIPPED". `liveSocket` now returns
  an error union instead of `?Socket`, so `orelse return;` — which swallowed the
  skip in a different function from the one that announced it — is `try`.
  Measured: the module went from 94 passing to **90 pass, 4 skip**. Found by the
  first audit of `testkit`; `scripts/checks/check-skip-as-pass.py` now refuses the
  shape.

- **2026-09-02** — **Audit (drift campaign): 1 CRITICAL (in `netlink`, reached from here), 2
  MEDIUM, 2 LOW, 2 doc.** The CRITICAL is `codec.nestEnd`'s silent nest-length truncation — see
  `netlink`'s entry; from here it meant `addSetElems` with ~4096 elements, or `addRule` with
  ~3277 expressions, **committed a partially-installed ruleset and reported success**. Refused
  now (`error.AttrTooLong`), with a regression test at 6000 elements.
  **MEDIUM — `ifnameCmp` trimmed an over-long interface name** into a `cmp` against its first 16
  bytes: since no Linux interface can be named that, a `drop` built this way never fired.
  `nft(8)` refuses the same input ("String exceeds maximum length of 16"); so does
  `ifnameBytes` now (`InterfaceNameTooLong`).
  **MEDIUM — `ipv4MaskBytes` accepted prefix lengths 33..63** and returned a mask anyway: `/33`
  came out as `80000000` in ReleaseFast, the mask of a `/1`. `InvalidPrefixLength` now;
  `ipPrefix` had always guarded it, the public helper beside it had not.
  **LOW — `payloadLookup` was missing the `max_value_len` bound** its two `cmp` siblings got when
  2026-08-11's F3 was fixed: the fix set was incomplete.
  **LOW — a `limit` rate wrapped when scaled by its unit**, producing a limit far TIGHTER than
  asked for (1 MiB/s for `(1 << 44) + 1` mbytes/s) with no error in ReleaseFast.
  **Docs:** `NF_NAT_RANGE_MAP_IPS`'s comment described behaviour this module does not have, and
  SPEC's "unanchored header offsets" backlog bullet had outlived its defect — a stale bullet
  makes a future auditor skip a check that now works. Every fix carries a test that goes red when
  the fix is reverted.

- **2026-08-18** — **BEHAVIOURAL, not breaking:** two API gaps closed after a
  consumer adopted the native read path and hit both. (1) `Socket.listTables`/
  `listChains`/`listSets`/`listRules`, and `wire.buildDumpRequest`/`buildRuleDumpRequest`,
  now take `family: ?Family` instead of `Family` — `null` sends `nfgen_family =
  NFPROTO_UNSPEC` (0), the same framing `nft list ruleset` uses to sweep every family in
  one request, instead of a caller walking all six itself (18 round trips down to 3 for a
  full table+chain+rule dump). Source-compatible: a concrete `Family` still coerces to the
  new optional at every existing call site, so no caller changes. Verified live in a netns:
  one `listTables(null)` call returns tables from two different families in a single dump
  (`socket.zig`'s new "unspec-family dump" test). Deliberately **not** widened to a plain
  `.unspec` member on `Family` itself — the enum is also the value type of every
  mutation-building call (`TableSpec.family`, `Batch.deleteTable`, `expr.Program.init`,
  `Hook.num`, …), where an unspecified family is meaningless or wrong, so adding it there
  would have made every one of those call sites accept a value that cannot be encoded
  correctly. `listSetElems` was left untouched: it already names one specific,
  already-resolved table/set, not a family-wide sweep. (2) `NFPROTO`, `NF` and `NFT` — the
  kernel constant structs `TableInfo.family`/`ChainInfo.family`/`RuleInfo.family`/
  `SetInfo.family` (raw `u8`) and `ChainInfo.policy` (raw `?i32`) are expressed in — are now
  re-exported from the module root, so a consumer decoding a dump no longer has to name
  `nftables.types` to interpret what `nftables.Socket` handed it back. Also added
  `Family.fromNfproto(u8) ?Family` and `Policy.fromVerdict(i32) ?Policy`, the exact reverse
  of `.nfproto()`/`.verdict()`, so a consumer can recover the typed enum (and its JSON
  schema token via `@tagName`) directly from a decoded byte. Did **not** add a general
  `familyName(u8)`/`verdictName(i32)` string-returning helper as the consumer suggested:
  `Family`'s tag names already are the canonical JSON schema tokens, so `fromNfproto` +
  `@tagName` covers that case with one source of truth rather than a second string table
  that could drift from it; `Policy.fromVerdict` covers the one verdict site
  (`ChainInfo.policy`) that is provably total (a base chain's policy is only ever
  accept/drop). A blanket verdict-code-to-string mapping across all of `NF`/`NFT` was
  rejected because it has no established canonical spelling in this module — e.g.
  `NFT.BREAK` names no JSON/schema token anywhere here (no `Stmt` variant corresponds to
  it), so any string chosen for it would be this module inventing a convention, not
  re-exposing an existing one; a consumer decoding the handful of verdict codes it actually
  sees is better placed to name them than a helper guessing at codes it may never encounter.
- **2026-08-11** — Security audit: three findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact JSON
  goldens for three rule shapes, plus a live check that the generated ruleset is
  accepted by a real `nft -c -j -f -`.
- **2026-07-07** — New module: Typed firewall-ruleset builder → libnftables JSON for
  `nft -j -f -` (families/chains/rules/sets, match + verdict statements).
