# `pgcatalog` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** Deterministic fuzz harnesses (`PGCATALOG_FUZZ`): `typmodOf` against PostgreSQL's `atttypmod` encodings, `Name.parse`, `isSerialDefault`, and the constraint-row grouping against a model; the private builder harness lives in `root.zig`, file-private (not `pub`). No production code changed.
- **2026-12-16** — New module: PostgreSQL catalog introspection over `pg` — `describe` (columns
  with type modifiers, defaults, identity/serial/generated, comments, collations, enum labels,
  domain bases; primary key, unique, foreign-key and check constraints), `listTables`,
  `enumLabels`, `textRules`, `collationFor`. SQLAlchemy's `Inspector` as the model. Verified
  live by `tools/interop.zig` against the pinned PostgreSQL 19 on a schema written for it.
  Extracted from zig-bizui's `db.describe`, its first consumer.
