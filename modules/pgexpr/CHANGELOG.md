# `pgexpr` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-19** — **NO CONSUMER-VISIBLE CHANGE:** tests only: a whole-module mutation run, and the server's
  answers drawn again (4,246, with cases at the limits of every type).
- **2026-12-19** — Review before the first release: an `IN` list stops at the item that decides, as the
  server's does (`i IN (12, i / j)` was `DivisionByZero` for `i = 12, j = 0`); the operand of `BETWEEN`, `IN`
  and `CASE x WHEN` is computed once (nested ones took exponential time); `t.col` is `Unsupported`, not
  `Syntax`; a `Row` shorter than the columns is `Unsupported`, it was out of bounds.
- **2026-12-18** — New module: a subset of PostgreSQL's scalar expressions compiled against a
  list of columns and computed over one record on the client (three-valued logic, `numeric`
  with display scales, integer overflow, dates, `CASE`, `IN`, `LIKE`, the text of
  `pg_get_constraintdef`); anything else is refused; checked against a live server.
