# pgmigrate

**The versions of a PostgreSQL schema, carried inside the program and applied by it.** Numbered SQL
files are embedded and checked at compile time; the database keeps a history table with their
checksums; one program at a time applies what is missing, each file in a transaction of its own.
Forward only.

- **Model after:** refinery (Rust: embedded files; a changed or missing version is refused), dbmate
  (one advisory lock over all files, a transaction per file with an opt-out), Flyway (baseline,
  checksums). **Platform:** any. **Role:** client. **Concurrency:** reentrant (state is in the
  database). **Deps:** `pg`.
- **Status: in development** (a new module; its first consumer is a desktop business application
  whose copies are updated at different times).

## Use

```zig
const pgmigrate = @import("pgmigrate");

const schema = pgmigrate.list(&.{
    .{ .file = "0001_init.sql", .sql = @embedFile("schema/0001_init.sql") },
    .{ .file = "0002_tags.sql", .sql = @embedFile("schema/0002_tags.sql") },
});
const o: pgmigrate.Options = .{ .component = "billing", .app_version = "1.4.0" };

const r = try pgmigrate.inspect(conn, &schema, o); // reads only
switch (r.state) {
    .current => {},
    .pending => |n| if (r.may_apply) {
        var fault: pgmigrate.Fault = .{};
        _ = pgmigrate.apply(conn, &schema, o, &fault) catch |e| {
            // fault.version, .line, .sqlstate, .message()
        };
    } else {}, // n versions wait for the owner of the database
    .newer => |x| if (!x.compatible) {}, // the program is older than the database
    .unmanaged => {}, // tables, but no history: pgmigrate.baseline()
    .differs => |d| {}, // version d.version was applied from another text
}
```

| A file's first comment lines | Meaning |
|---|---|
| `-- pgmigrate: no-transaction` | one statement that PostgreSQL does not run in a transaction (`CREATE INDEX CONCURRENTLY IF NOT EXISTS …`, `VACUUM`). A crash right after it runs it again: write it so that this does no harm. An invalid index left by a failed concurrent build is `InvalidIndex`: drop it and run again |
| `-- pgmigrate: compatible` | programs that do not know the version may go on working (a new table, a new column that may be empty) |

- Files are `<version>_<name>.sql`, versions 1, 2, 3 … without a gap; the name is of `a-z`, `0-9`, `_`.
- An applied file is never changed, a mistake is mended by the next one. The checksum does not see a
  byte order mark or CRLF, so a checkout on Windows is the same file.
- The role that applies owns the history table and, usually, everything the files make: write the
  `GRANT`s for the others into the files. `SELECT` on the history goes to PUBLIC, so that every
  program can say how it stands.
- `Options.holder` names the session that holds the lock while `apply` or `baseline` waits for it (`error.Busy` after `Options.wait`): pid, application name, client address, when it connected, its state and the start of its query. The module does not log it.
- `Options.target` (Flyway's `target`): `apply` stops after that version, `inspect` counts up to it; a later `apply` without it goes on. A target below the database's version, or 0, applies nothing (no error); past the list's end it is the end.
- `Options.placeholders` (Flyway's `${name}`): with values passed, `${name}` in a file is replaced before it runs (any case, no escape: choose another `prefix` and `suffix` if a file holds `${` as text); a name without a value is `error.UnknownPlaceholder` before the first file runs and `Fault` names it. The checksum stays that of the file as written, so another value is no difference. Nothing passed: the files go through byte for byte.
- A version may be **code**: `.{ .file = "0008_fix_prices.code", .code = .{ .func = fixPrices, .identity = "fix-prices 1" } }` in the same list as the files. `fixPrices(ctx, conn)` runs inside that version's transaction, with its history row; an error rolls both back (`error.CodeFailed`, `Fault.code_error` names it; a server error is the server's). The checksum is of `identity`, a text you keep as long as the code does what it did: change it and the version is `Differs`. Code has no place in `writeScript` (`error.CodeMigration`).
- **Repeatable files** (Flyway `R__`): `const views = pgmigrate.listRepeatable(&.{ .{ .file = "R__views.sql", .sql = @embedFile("schema/R__views.sql") } })` and `.{ .repeatable = &views }` in the options: after the versions, a repeatable file runs again whenever its checksum (of the text after the placeholders) differs from its latest run; by name; not held back by `target` (pass none until the last step of a rollout). Every run is a row of the append-only table `<table>_repeatable` (made on first use, the history table is not touched; `table` at most 52 bytes). `Report.repeatable_pending` counts the due ones.
- `writeScript` gives what waits as a script for `psql`, for an administrator who runs it alone.

## Verify

```
scripts/modtest pgmigrate          # names, directives, checksums, the script's text
zig build interop-pgmigrate        # the pinned PostgreSQL: 50 programs at once, an ended backend, rights, psql
```

Provenance: original work of the zig-libs authors (MIT). The behaviour follows what refinery (MIT),
dbmate (MIT) and golang-migrate (MIT) do and what Flyway's documentation says; their sources were read
for behaviour, no code was ported, so no `NOTICE` entry is required beyond the studied references of
the root [`NOTICE`](../../NOTICE) § 0.
