# `chartscale` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — ADDITIVE: logarithmic scales: `Log.invert` (a position back to a value) and `logNice` with `LogNice` (the ends of a
  logarithmic scale widened to whole powers of ten), as d3 `scaleLog`. With `clamp` the answer of `Log.invert`
  never leaves the ends.
- **2026-12-25** — Fix (`logTicks`, not released before): ends exactly `want` decades apart could give an axis with no
  tick at all (`10.1` to `10100`, 3 wanted), the decade span coming out a hair short in floating point.
- **2026-12-25** — ADDITIVE: `Linear.invert` (a position back to a value, to the places of the ticks or those asked
  for, clamped or not).
- **2026-12-25** — ADDITIVE: `Band.initRound`, bands on whole pixels (d3 `rangeRound`).
- **2026-12-25** — ADDITIVE: time axes finer than a day: `clockStep`, `clockTicks`, `seconds` (1 s to 12 h).
- **2026-12-25** — ADDITIVE: logarithmic axes, base 10: `logTicks` (exact decimals) and `Log.pos`.
- **2026-12-23** — Fix: the module did not compile for arm64 (nor riscv64): LLVM cannot convert a 256-bit integer to a
  float there. `Linear.pos` takes the distance of two values in 128 bits; same answers.
- **2026-12-23** — Performance: `ticks`, `nice`, `Step.at` and `Linear.pos` work in machine words where the ends are
  small (under 576,460), about 30× faster for `ticks` there; same answers.
- **2026-12-23** — Fix: `nice` with `want` 1 around zero widened the ends ten times over (-1..1 came out thousands
  wide, the ends not ticks); where no step stays it now gives the ends of the first widening (-2, 0, 2).
- **2026-12-23** — Fix: a `Step` or a `Dates` filled in by hand no longer panics (`at` cuts to the ends of a
  `Decimal`, a `power` outside -12..26 is read as the nearer end); what `ticks`, `nice` and `dates` make is unchanged.
- **2026-12-23** — NO CONSUMER-VISIBLE CHANGE: what weeks do with `every`, what `stack` leaves behind on `Overflow` and
  what a hand-made `Step` may hold are documented; the zero ticks of the reference cases are compared too.
- **2026-12-23** — New module: the arithmetic of chart axes on exact decimals (round ticks, nice ends, band places, date
  axis steps, stacks, percent shares), ported from D3 with its test cases.
