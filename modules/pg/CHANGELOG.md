# `pg` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-11-29** — New module: a PostgreSQL client aiming at libpq parity in pure Zig, pinned to
  libpq 19.0 (`libpq_version`, `libpq_tag`, `libpq_commit`). First piece: the frontend/backend
  protocol message framing (`frame.next`, `parseHeader`, `encodeHeader`), which refuses a
  malformed or over-limit length from the header alone. Verified so far against our reading of
  the protocol documentation (anchor SELF); a live libpq oracle is next.
