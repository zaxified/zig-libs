# `pg` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-11-29** — Version binding:
  - `coverage` is the parity ledger: all 211 libpq exports and 51 connection options, each `done`,
    `planned` (phase 1 or 2) or `refused` with a reason. Tests hold it to the reference tables
    exactly.
  - `libpq_sync` is the upstream-commit ledger. Its test is red while a commit is open.
  - `tools/libpq-bump.sh <tag>` moves the pin: fetch, review list, ledger entries, image digest,
    pin constants, table regeneration.
  - The pin test now derives the version a second way, from the tag, instead of a literal.

- **2026-11-29** — Live black-box oracle: `tools/interop.zig` runs the pinned libpq inside the
  digest-pinned `postgres:19.0` container (`tools/pgoracle.zig`, `dlopen` of the container's
  `libpq.so.5`). It generates and checks `libpq_reference.conndefaults` (51 connection options
  with environment variables and compiled-in defaults) and `libpq_reference.exports` (211 exported
  symbols), and refuses an image whose `PQlibVersion()` is not the pin. The tables are observed
  from the running library, not taken from PostgreSQL's source.

- **2026-11-29** — New module: a PostgreSQL client aiming at libpq parity in pure Zig, pinned to
  libpq 19.0 (`libpq_version`, `libpq_tag`, `libpq_commit`). First piece: the frontend/backend
  protocol message framing (`frame.next`, `parseHeader`, `encodeHeader`), which refuses a
  malformed or over-limit length from the header alone. Verified so far against our reading of
  the protocol documentation (anchor SELF); a live libpq oracle is next.
