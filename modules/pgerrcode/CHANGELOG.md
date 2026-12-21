# `pgerrcode` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-21** — New `byName(name)`: the code entry of a condition name, ASCII case-insensitive (psycopg `errors.lookup`); the five names of two codes give the first row. New `isTransient(sqlstate)`: Npgsql's 22 retry-worthy conditions, each sourced in the doc comment; wider than `pg.ServerError.isRetryable`, which stays at two codes.
- **2026-12-17** — **NO API CHANGE:** `targets` widened to linux32, windows and wasm32 (pure data; `portable-pgerrcode-*` compile), matching `Platform: any`. The generator's kind check is a set test (`f[1] in ("E", "W", "S")`), not a substring test.
- **2026-12-16** — New module: PostgreSQL SQLSTATE codes by name — a constant per code,
  `lookup`/`name`/`classOf`/`kindOf`/`inClass` — generated from `errcodes.txt` (REL_19_0) by
  `tools/gen-codes.py`. Verified live by `tools/interop.zig`: PL/pgSQL raises each of the 252
  error conditions by name on the pinned PostgreSQL 19, and a dozen statements that fail for a
  known reason are named as meant. Extracted from its first consumer's literal codes.
