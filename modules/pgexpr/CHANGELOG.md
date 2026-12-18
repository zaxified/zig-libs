# `pgexpr` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-18** — New module: a subset of PostgreSQL's scalar expressions compiled against a
  list of columns and computed over one record on the client (three-valued logic, `numeric`
  with display scales, integer overflow, dates, `CASE`, `IN`, `LIKE`, the text of
  `pg_get_constraintdef`); anything else is refused; checked against a live server.
