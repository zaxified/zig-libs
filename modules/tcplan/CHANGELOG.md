# tcplan — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: `mbit` saturates instead of overflowing; `htbRoot` / `mqParent` for CPU 65535 are a `@panic` in every build mode (undefined behaviour in ReleaseFast before). Docs: the quadratic checks.

- **2026-12-22** — **Fix (BEHAVIOURAL):** `compile` walks the topology without recursion, so a
  very deep topology no longer overflows the stack. `Match.overlaps` with a prefix length past
  the address compares the whole address instead of asserting. `HandleSpace.nextClassMinor` and
  `nextPrio` return `error.HandleExhausted` (existing member) for a CPU outside the space. No
  signature changed.
- **2026-12-16** — **Behaviour change:** `compile` refuses a node whose explicit `ceil_bps` is below its `rate_bps` with the new `Error.CeilBelowRate` (it used to compile a class that could never reach its guaranteed rate; `ceil_bps = 0` still means "= rate"). An exhaustive `switch` on `Error` needs the new prong.
- **2026-12-15** — Tests: whole-module mutation run (200 mutants, 188 killed, 12 eq); an all-pairs reference for `OverlappingMatch`, `create` pass-through and handle-collision tests added; no source change.
- **2026-10-06** — ADDED: several classifiers per subscriber and HTB class knobs. **BREAKING:**
  `Node.match` is now `[]const Match` (was `?Match`): write `.match = &.{m}` for one entry,
  `&.{v4, v6}` for a dual-stack circuit; each entry becomes one `flower` filter into the
  subscriber's single class, prios consecutive in slice order. ADDED: `Node.htb`
  (`HtbKnobs`: `burst`/`cburst`/`prio`/`quantum`, defaults unchanged), `htb_max_prio`,
  `Match.overlaps`/`prefixValid`, errors `OverlappingMatch`, `HtbPrioOutOfRange`.
  **BEHAVIOURAL:** a prefix length past its family (IPv4 > 32, IPv6 > 128), which `tc`
  clamped silently, is now `error.InvalidPrefix`; two subscribers with overlapping prefixes
  (same family and direction), previously compiled with the lower prio silently winning, are
  now `error.OverlappingMatch`. New iproute2 oracle test (`tools/capture_dualstack.sh` →
  `src/testdata/dualstack_iproute2.txt`). Scope mvp → core.

- **2026-10-05** — Mutation run: 28 of 30 killed, 2 equivalent; 5 tests added (`cpu ==
  queue_count`, ceil-0 child vs parent ceil, `htb_defcls`, prio not spent by a match-less
  leaf, `mq` child ordering).
- **2026-08-06** — Security audit: no findings. Modeled on LibreQoS (design reference;
  no C binary to benchmark against) (design reference, not a test anchor).
- **2026-07-24** — New module: Compile a hierarchical shaping topology
  (site→AP→subscriber, committed/ceil rates) into a deterministic ordered plan of `tc`
  ops.
