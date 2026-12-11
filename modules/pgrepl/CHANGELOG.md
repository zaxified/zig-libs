# pgrepl — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-11** — **ADDITIVE (error set widened):** `RelationCache.max_entries` (default `null` = unbounded, as the protocol assumes), `RelationCache.PutError` (`put` may now return `error.TooManyRelations` for a NEW OID past the limit; a kept OID is always re-described), `remove(oid)`, `count()`. No eviction on purpose: a relation is described once per session. Closes the Backlog item.

- **2026-12-04** — pgoutput reads through `pg.wire.Reader` instead of a private copy; same results.
- **2026-12-03** — **ADDITIVE (parity):** `timelineHistory` (TIMELINE_HISTORY: the file, its lines through `entries()`), `baseBackup` (BASE_BACKUP with every PostgreSQL 15+ option: start position, tablespaces, then the archives, progress and manifest as `Backup.next()` messages, then the end position), `uploadManifest` (UPLOAD_MANIFEST, for an incremental backup), `typed` (a column value decoded with its column's type through `pgtypes`; new dependency), `SlotOptions.timeout`. Waiting for the next stream message without ending the stream is `pg.conn.CopyBoth.poll`. **BEHAVIOURAL:** `Lsn` prints `X/XXXXXXXX`, the lower half padded to 8 digits, as `pg_lsn` prints since PostgreSQL 18 (was unpadded; both are read).
- **2026-12-03** — **BEHAVIOURAL (review, fuzz):** `Truncate.relation(i)` returns `?u32` (null past the list; it indexed out of range); flag bits the formats do not define are ignored instead of refused, and a keepalive's reply byte is a boolean, as the server's own subscriber and walreceiver read them; `Decoder.reset`; `pgoutput.Options.proto_version` is optional, null asking for the lowest version the options need (it was 4, which servers before 16 refuse); slot, plugin and option names over 63 bytes are refused (the server cuts them); option names go out in lower case. New deterministic fuzz driver (`src/fuzz_test.zig`, `PGREPL_FUZZ`) over the decoder, the stream messages and `Lsn`.

- **2026-12-03** — New module: PostgreSQL streaming replication over `pg` — the replication
  commands (IDENTIFY_SYSTEM, CREATE/DROP/READ/ALTER_REPLICATION_SLOT, START_REPLICATION),
  XLogData, keepalive, standby status and hot standby feedback, and the pgoutput format
  (protocol 1–4: streamed transactions, parallel streaming, two-phase, logical messages,
  origins) with a relation cache. Checked live against PostgreSQL 19.0 (`tools/interop.zig`);
  the recorded stream is replayed in `src/replay_test.zig`.
