# l2forward — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-30** — **Fix (performance under churn) + ADDITIVE:** the FDB of an I-SID is an array hash map under a secret SipHash-1-3 key (`keyedhash`), not a `std.HashMap`. The old table left a tombstone for every entry that aged out or was forgotten and never rehashed: after 100 000 addresses had come and gone at 8192 entries a lookup that misses cost 77 µs instead of 29 ns (std 0.17.1, measured; SPEC § *The FDB under churn*), on the forwarding thread. Now a miss costs the same after any number of removals, and addresses prepared in advance cannot share a probe chain. New `Options.hash_key` (`null`: `keyedhash.Key.local()`). New dependency: `keyedhash`. `fdbIterator`'s order changes (none was promised). **BREAKING only for a `Table` built by a struct literal:** it needs `.hash_key` now (`Table.init` is unchanged).

- **2026-12-23** — Fix: `addMember` that fails no longer leaves behind an I-SID it created; `removeMember` and `tick` allocate nothing, so their FDB purge is no longer left partial when memory runs out.

- **2026-11-21** — ADDED the local-port dimension (a bridge learns the source port; Linux bridge FDB and Open vSwitch learn per port): `Port`, `Location` (`.pe` / `.port`), `Table.learnPort`, `learnStaticPort`, `lookupLocation`, `Ingress.access_port`, `Decision.local_port` and `Decision.filtered`. **Source-breaking:** `Decision` has two new variants (an exhaustive `switch` over it needs them) and `Table.FdbInfo.pe: PeId` is replaced by `location: Location`. Behaviour of existing calls is unchanged until a port is learned; then a unicast (also from the core) to that MAC is `local_port` instead of `unicast` / `local_only`.
- **2026-11-16** — `Table.learnStats()` / `resetLearnStats()` and `LearnStats`: saturating totals of every `learn` outcome
  (learned, refreshed, moved, duplicate_detected, denied_duplicate, static_pinned) and refusal (invalid source, unknown
  I-SID, FDB full, out of memory) — the FDB-change counters a bridge/EVPN daemon exports.
- **2026-11-16** — `Table.fdbIterator(isid, now)`: allocation-free FDB enumeration (`FdbInfo{mac, pe, age, static, quarantined, expired}`), each physically present entry once in unspecified order, unknown I-SID = empty; any table mutation invalidates a live iterator (documented). Additive, no behaviour change.
- **2026-10-10** — tests: deterministic fuzz driver `L2FORWARD_FUZZ` over the op-stream harness (generic over its choice source; driver prelude relearns one MAC from alternating PEs to reach the RFC 7432 duplicate-MAC quarantine), with new per-step oracles: each `learn` outcome fixes what `lookup` answers afterwards (learned/refreshed/moved bind the PE, quarantine resolves to nothing, a pin is unchanged), a unicast decision is the learned member, a flood is exactly the ascending member set and never replaces a known member unicast. No source change.
- **2026-09-10** — A1 F-C/F-F re-audited, not fixed: both were already
  addressed in `f83009e6` (SPEC.md "The quarantine's cost is the operator's
  to weigh" / "a live quarantine also survives ageing/tick", and the "MAC
  hijack" test), just not credited as fixed by that commit's own named list.
  Verified both properties still hold and added one more regression: two
  full hijack-then-quarantine cycles back to back cost the *same* fixed
  `max_mac_moves` frames each, with the FDB slot count never leaving 1 —
  the "indefinitely" in SPEC.md's own wording, measured rather than merely
  claimed. RED (temporarily dropped the quarantine-outlives-ageing guard in
  `isExpired`): both this new test and the pre-existing "MAC hijack" test
  fail (`fdbCount` 0 where 1 is expected) — 2 failing, 33/35 passing. GREEN
  (guard restored): 0 failing, 35/35 passing.

- **2026-09-07** — **`fuzzOps` executed ZERO operations, for the entire life of the
  harness.**

  Its first draw was `smith.valueRangeAtMost(u16, 0, 300)` for the op count. A ranged
  `Smith` draw reads eight input octets as a little-endian u64 and returns the range
  **minimum** unless that whole word already lies inside the range — and the target
  had no corpus, so outside `--fuzz` the runner replays one empty input. `n_ops` was
  therefore 0 and the loop body never ran: not one `learn`, not one cap check, not
  one `forward`. Everything the harness's comment claims — that it "presses on
  `TooManyIsids`/`TooManyMembers`/`FdbFull`/quarantine, not just the happy path", and
  that the `CoreIngressWasRelayed` check is "F1's whole point" — was true of code
  that never executed, and the target passed on every run because there was nothing
  in it to fail.

  The op stream now reads its choices from a `testkit.fuzz.Cursor` over one
  `smith.slice` draw — five octets per op (selector, I-SID, PE, MAC, time advance) —
  so a seed is a readable script, and under `--fuzz` the fuzzer still drives every
  choice because it drives the slice. Four scripts: filling one I-SID past every cap;
  four I-SIDs against `max_isids` = 3 followed by a core-ingress forward on each; a
  MAC relearned from four PEs inside the move window (the quarantine path); and
  learn → age → tick → remove.

  Measured 2026-09-07: **0 operations before, 39 after.** The degenerate empty script
  is kept as the last corpus entry and pinned at 0, so the "before" stays executable
  rather than remembered.

- **2026-09-03** — Drift re-audit (window `d163578..HEAD`, +944/-209 in `src/root.zig` — a rewrite
  of most of the module, not drift). The previous entry recorded only "seven findings fixed, one
  documented" and said nothing about the F1 `Ingress`/`local_only` rewrite, F3 (`UnknownIsid`), F5
  (mobility/quarantine) or F8 (`removeMember` purge) — including `learn`'s return type changing
  from `void` to `LearnOutcome`, a breaking change to a public contract that was invisible here.
  Recorded now, late. **BREAKING (minor):** `LearnError` gains `InvalidSourceMac`, and `forward`
  returns `.flood` rather than `.unicast` when the learned PE is not a member.

  ⭐ The rewrite came back **clean on memory safety and on tenant isolation of entries**: zero
  `unreachable` / `assert` / `.?` / `@intCast` in library code, no clock, no shared state — so
  there is no Debug-vs-ReleaseFast divergence to find, and 22 of 25 mutations went red naming a
  test. The C4 classification still fits: the new code is all state, no wire bytes. Nine behaviours
  were differential-tested against the **live Linux bridge FDB** in a user namespace; six agree
  (including reject-not-evict at the cap, no transmit-refresh of ageing, and a re-confirmed
  `ageing_time` 300 s), one is a documented deliberate difference, and two diverge — F-D below.

  - **HIGH, the attacker's own path was the expensive one.** On a full tenant with nothing
    expired, every frame carrying a novel source MAC paid a complete O(table) reclamation scan that
    reclaimed nothing and still returned `FdbFull` — which is exactly what a source-MAC flood
    drives. Measured at the shipped 8192-entry default: **77.6 us per rejected frame against 21 ns
    for a normal one**, so 6.6 Mbit/s of 64-byte frames saturates one core, and the accepted
    production shape gives one forwarding thread the whole `Table`. SPEC said a flood in one tenant
    "can never evict or starve another tenant's entries" — true of entries, false of the thread.
    Now at most one sweep per tick: expiry depends only on `now`, so a second sweep in the same
    tick cannot find anything the first did not.

  - **HIGH, a forwarding answer naming a PE outside the tenant.** `src_pe` reaches `learn` from
    `l2encap`'s `ingress_pe`, an unauthenticated header field this module already refuses to trust
    in `replicationSet` — but `learn` stored it verbatim as the answer `forward` returns, with no
    membership check. One spoofed frame black-holed a victim's unicast flow for a full
    `aging_ticks`, and if the id named a real PE the customer's frame left the I-SID's member set
    entirely; the outcome was a bare `.moved`, indistinguishable from real mobility. The module's
    own F8 reasoning says exactly this state is bad. Learning stays permissive (membership is
    control-plane and may converge later); the binding now happens at the decision, and a
    non-member answer floods — which still reaches the real station.

  - **MEDIUM, a group or all-zero SOURCE address was learned.** IEEE 802.1D's learning process
    refuses it and the Linux bridge drops the frame outright — verified live: of four
    broadcast-destination frames with sources `02:..`, `01:..`, `ff:..` and `00:..`, exactly one was
    forwarded and none learned. Here all five were learned, and every one is structurally
    unreachable by `forward` (a group destination is BUM *before* the lookup), so they were pure
    dead weight against the tenant's cap — a second free route to the full-table state.

  - **MEDIUM (test gap), the BUM-before-lookup ordering had no test at all.** SPEC states it as
    load-bearing; consulting the FDB for a group destination left 28/28 green. It was invisible
    precisely because of the finding above — nothing ever put a group address in the FDB. Pinned
    now via `learnStatic`, the control-plane route that still can.

  - **LOW (test gap), the move-window boundary** could be flipped from `<=` to `<` with the suite
    green, unlike the quarantine and ageing boundaries, which are both pinned.

  Doc: `aging_ticks = 0` does **not** make entries "immediately stale" (expiry is `age >
  aging_ticks`, so `now == learned_at` is fresh); the move window is **tumbling**, not "sliding" as
  SPEC and the field doc both said; `moveCount` is latched, not live, so a caller polling it as a
  current-rate signal reads a value that never decays; the quarantine flood is attacker-triggerable
  indefinitely at 5 frames per window and costs N-fold replication plus exposure of the victim's
  frames to every remote site, which SPEC described as if it were free; and the module models no
  port state, which the deferred list did not mention.


- **2026-08-06** — Security audit: seven findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Verified: The one anchorable constant
  *is* anchored.
- **2026-07-24** — New module: E-LAN edge forwarding table — per-I-SID customer-MAC
  learning (MAC → remote PE) with time-injected aging + the BUM ingress-replication set
  with split-horizon; forward decision.
