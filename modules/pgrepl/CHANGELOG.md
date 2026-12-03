# pgrepl — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-03** — New module: PostgreSQL streaming replication over `pg` — the replication
  commands (IDENTIFY_SYSTEM, CREATE/DROP/READ/ALTER_REPLICATION_SLOT, START_REPLICATION),
  XLogData, keepalive, standby status and hot standby feedback, and the pgoutput format
  (protocol 1–4: streamed transactions, parallel streaming, two-phase, logical messages,
  origins) with a relation cache. Checked live against PostgreSQL 19.0 (`tools/interop.zig`);
  the recorded stream is replayed in `src/replay_test.zig`.
