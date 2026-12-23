# `numseries` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — No behaviour change: the doc comment of `Pattern` states what a hand-filled value does; the fiscal start month question moved to the Roadmap.
- **2026-12-22** — **ADDITIVE:** a fiscal year that does not start in January: `Series.fiscal_start_month` (a new enum `Month`, default `.january` = unchanged output) and `Series.fiscal_label` (`FiscalLabel`: `.start` default, `.end`); `{YYYY}`/`{YY}` and a yearly reset follow the fiscal year, `{MM}`/`{DD}` stay the calendar ones; `Series.numberYear`, `Series.periodKey`, `Series.format`. A fiscal yearly counter is keyed `FY2026-04`, so changing a series' start month gives it counters of its own. Reasons for explained gaps: `Store.explainGap`, `Store.gaps` (with `Gap`), the table `Store.gap_table` (`numseries_gap`, created by `ensure`: an existing installation calls `ensure` again, no ALTER). No `Store.Error` member or public enum arm was added (the new errors are in `Store.GapError`), so a switch over `Error` still compiles. `Store.next`, `setCounter`, `adopt` and `last` take the year from `Series.numberYear`, so a date whose fiscal label passes 9999 or precedes year 0 is `InvalidDate`.
- **2026-12-21** — New (no change to existing functions): `Store.setCounter` (the counter moves forward only, for a start value or imported documents) and `Store.adopt` (raise the counter to an imported number's, `NotThisSeries` / `WrongPeriod`); `mayCollide(a, b)` and `firstCollision(series)` (two series of different codes whose patterns may hand out the same number). `Store.Error` gained `NotThisSeries` and `WrongPeriod` (a switch over it needs the arms).
- **2026-12-21** — `Store.next` inside a failed transaction returns the new `error.TransactionFailed`
  (in both modes); it was `NotInTransaction` for `gapless` and `InTransaction` for `sequence`.
- **2026-12-17** — **NO CONSUMER-VISIBLE CHANGE:** tests only (delta mutation run, `tools/interop.zig`): a buffer of exactly the pattern's length is enough for `next`, and `last` on a table with a NULL or a non-number counter is `NoRow`.
- **2026-12-17** — **NO API CHANGE:** `targets` widened to linux32, windows and wasm32 (as `pg`). Docs: `Store.table` is one identifier (no schema), `}` needs no escape in a pattern.
- **2026-12-17** — **BREAKING (fix, review):** `Pattern.periodKey` returns
  `error{InvalidDate}![]const u8`: a date `Date.valid` refuses (a year above 9999 overflowed its
  10-byte key behind `catch unreachable`, a panic or undefined behaviour). `Store.last` checks
  the date too (it returned 0 for February 30), and reads a non-number in the counter column as
  `NoRow`, not 0. `Store.next` refuses an `out` shorter than the pattern with `NoSpaceLeft`
  before the counter moves (before, the number was taken and lost). `next` documents the
  isolation levels (40001 under REPEATABLE READ/SERIALIZABLE).
- **2026-12-16** — New module: document number series — `Pattern` (`{YYYY}`, `{YY}`, `{MM}`,
  `{DD}`, a fixed-width `{#…#}` counter, the reset period derived and repeating patterns
  refused, `format`, `match`, `periodKey`), `Store.next` gapless (in the document's
  transaction) or as a sequence, `Store.last`, `gaps`, `digitsOnly`. Verified live by
  `tools/interop.zig` against the pinned PostgreSQL 19 (rollback gives the number back, a second
  writer of the series waits, 8 concurrent writers end with 1…N and no gap, a full counter
  refuses and stays). Built for invoice numbering (`{YY}{MM}{DD}{####}`, daily, gapless).
