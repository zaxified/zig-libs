# `pgmigrate` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-20** — New module: PostgreSQL schema versions carried by the program — `list` (files
  checked at compile time), `inspect` (current, pending, newer, unmanaged, differs), `apply` (one
  session-level advisory lock, a transaction per file, `no-transaction` files, retries when a table is
  in use, `Fault` with the line), `baseline`, `writeScript` for `psql`. Verified live by
  `tools/interop.zig` against the pinned PostgreSQL 19.
