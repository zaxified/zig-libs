# `chartscale` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** unsurveyed

**Audit:** review none · mutation none · src ?

**Hardening:** fuzz none · ct n/a — no secrets · panic none

**Performance:** not measured

**Evidence:** model — D3's own test cases and properties over random ends (ticks) and values (shares)

**Known defects:** none recorded

**Downstream consumer:** no

## What this module is, and what it is not

The numbers a chart needs before anything is drawn. **Never:** colours, legends, text and its fitting, drawing commands,
reading data. **Not now:** logarithmic axes; axes of hours and minutes (nothing finer than a day); a band scale that
rounds to whole pixels (the caller rounds).

## Rules and where they differ from D3

- **Ticks** are D3's: the step is 1, 2 or 5 times a power of ten, chosen by the geometric middles √2, √10, √50. Computed
  in integers on the raw value of a `Decimal`, so there is no rounding to undo and the ticks are inside the ends by
  construction. `want` is a whole number (D3 takes fractions) and is capped at `max_want` (1000), which bounds the count.
  `Step.first` is an `i128`: a narrow range far from zero has indexes beyond 64 bits.
- **Nice ends** repeat until the step stands (at most 10 turns); a round end outside a `Decimal` is `error.Overflow`.
- **Date steps** are d3-time's table from a day up (1 and 2 days, week, 1 and 3 months, year, then years by the number
  rule), the step whose ratio to span/want is nearer. Added for month data: 2 and 6 months; for quarter data: 6 months.
  Nothing finer than the data's own period. Weeks start on Monday (D3: Sunday).
- **`dates`** gives every period of the range as its first day, at most `max_periods` (10,000), else `error.TooMany`.
- **Stacks** are `stackOffsetDiverging`, one category at a time; a missing value is zero.
- **Shares** are not D3's `expand` (which divides by a signed sum): negative values are `error.Negative`, rounding is by
  largest remainder so that the parts add up to exactly 100.

## Limits and refusals

`max_want` 1000; `max_periods` 10,000; years 1..9999 (`error.InvalidDate`). No allocation.

## Anchoring

The expected values of the ported cases are D3's own test expectations (`NOTICE` names the files and commits), written as
decimal texts. The NaN and infinity cases have no counterpart.

**Anchor grade:** class D · oracle n/a

## Verification

`scripts/modtest chartscale`: the ported D3 cases (`src/tests.zig`), properties over 20,000 random ranges (inside the
ends, even, 1/2/5, count, text round trip) and 3,000 random share lists, the limits of a `Decimal` and of the calendar.

## Backlog / deferred

- Fuzz driver over the public entry points: not written yet.
- No-panic sweep, review and mutation run: not done yet.
