# `pgmigrate` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING:** `Error` gains `InvalidIndex`: a `CREATE INDEX CONCURRENTLY IF NOT EXISTS` file run again after a failed build was recorded as applied with the index invalid. **BEHAVIOURAL:** `TransactionEnded` also for a file that ends its transaction and begins another, and for a `no-transaction` file that opens one (both were recorded, the latter's record rolled back); `writeScript` refuses (`BadOption`) a component or table name holding `$pgmigrate$`. **Fix:** the rollback and unlock on the way out no longer swallow a cancellation.
- **2026-12-22** — **ADDITIVE:** added repeatable migrations (Flyway `R__`): `Options.repeatable`, `pgmigrate.listRepeatable` (files `R__<name>.sql`, sorted by name),
  `pgmigrate.checkRepeatable`, `Migration.kind` (`.versioned` by default; a repeatable one has `version` 0), `Report.repeatable_pending` and `Fault.migration`. After the versions,
  each repeatable file runs (in a transaction of its own) when its checksum, taken after the placeholders are replaced, is not that of its latest run; not held back
  by `target`. Each run is a row of a new append-only table `<table>_repeatable`, made when the first one runs (never for a program without repeatable files); **the existing history table is
  not altered**. Additive: new fields with defaults, no new error and no new `Event` arm; with no `Options.repeatable` nothing changes (one more column in the module's own
  lookup query). A file named `R__<name>.sql`, which `Migration.parse` refused, is now a repeatable file. `Migration.checksum` is computed by a streaming sum with
  the same values as before.
- **2026-12-22** — **BREAKING** (only for a program that switches exhaustively over `pgmigrate.Error` or `ScriptError`): `Error` gains `error.CodeFailed` and `ScriptError`
  gains `error.CodeMigration`. ADDED migrations as code: `File.code` (`pgmigrate.Code`: `func`, `ctx`, `identity`, `compatible`) and `Migration.code`, a version whose body is a
  function that gets the connection inside the version's transaction (a file `0008_name.code`, `sql` empty), mixed with files in one list; the checksum is the SHA-256 of
  `identity`, the caller's value; an error of the function rolls the version back with its row; `Fault.code_error` names an error that is not the server's. `File.sql` now has a
  default (empty). Everything else is additive: a program that has no code version sees no change.
- **2026-12-22** — **BREAKING** (only for a program that switches exhaustively over `pgmigrate.Error` or `ScriptError`): both gain `error.UnknownPlaceholder`.
  ADDED `Options.placeholders` (`pgmigrate.Placeholders`: `values` of `Placeholder{ name, value }`, `prefix` `${`, `suffix` `}`) and `pgmigrate.replacePlaceholders`: with
  values passed, every `${name}` in a file is replaced (name without regard to ASCII case, a later value of the name wins, no escape, an unknown name is an
  error before the first file runs, `Fault` names it) before it runs, and in `writeScript`'s text. Off when no value is passed: such a caller sees the same
  bytes as before, so nothing else changes for it. The checksum of a versioned file stays that of the file as written (as Flyway's). An empty prefix or suffix
  is `BadOption`.
- **2026-12-22** — **ADDITIVE:** added `Options.target` (`?u32`, default null; Flyway's `target`): `apply` stops after that version and `inspect` counts only what lies up to it.
  A target below the database's version, or 0, applies nothing and is no error; one past the list's end is the end. Additive: a new field with a default,
  no existing caller sees a change. Verified by `src/session_test.zig` (an in-memory server) and live in `tools/interop.zig`.
- **2026-12-22** — **ADDITIVE:** added `Options.holder` (`?*pgmigrate.Holder`) and `pgmigrate.Holder`: while another program holds the advisory lock, `apply` and
  `baseline` fill it with that session's `pid`, `application_name`, `client_addr`, `backend_start`, `state` and `query_start` (from `pg_locks` joined to
  `pg_stat_activity`), before every `waiting` event and before `error.Busy` is returned, so that the waiting program can say who it waits for. Nothing is
  logged; a role that may not see the other session gets the pid and empty texts, `found()` false when nobody was found. Left untouched when the lock is free.
- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation of the session settings (6/6) and a check of the fuzz harness with 17 planted mutants of
  `Migration.parse`; the harness now draws versions at the edge of the history's `integer`.
- **2026-12-21** — Fuzz harness `pgmigrate-parse` (`PGMIGRATE_FUZZ=<runs>[,<seed>]`, testkit's deterministic driver) of
  `Migration.parse`: file names and directive lines drawn from parts, with an oracle built from the parts (name
  errors, unknown directives before the first statement only, the two flags, the checksum without the byte order
  mark and CR of CRLF). `testkit` is a test dependency.
- **2026-12-21** — The caller's `search_path` and the three timeouts are kept in a heap copy (`c.gpa`), so a value
  longer than 256 bytes is no longer `BadOption`; the API is unchanged. Live-checked at 256, 257 and 5000 bytes.
- **2026-12-21** — Review: the history table is made under `historyLockKey`, a lock of the transaction shared by
  every component (two components on a new database failed with 23505 before); `Fault` carries the server's error only
  when the server refused the file; the run's end rolls back an open transaction before it unlocks and restores the
  settings; `writeScript` makes the history table in a transaction of its own.
- **2026-12-20** — New module: PostgreSQL schema versions carried by the program — `list` (files
  checked at compile time), `inspect` (current, pending, newer, unmanaged, differs), `apply` (one
  session-level advisory lock, a transaction per file, `no-transaction` files, retries when a table is
  in use, `Fault` with the line), `baseline`, `writeScript` for `psql`. Verified live by
  `tools/interop.zig` against the pinned PostgreSQL 19.
