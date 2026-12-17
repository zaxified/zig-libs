# pgerrcode

**PostgreSQL's SQLSTATE codes by name:** a constant per code (`code.unique_violation` is
`"23505"`), the condition name of a code the server sent (`name("57014")` is
`"query_canceled"`), its class with the class's description, and whether it is an error, a
warning or a success. Generated from PostgreSQL's own list, `errcodes.txt` at REL_19_0, the
release [`pg`](../pg) follows.

- **Model after:** jackc/pgerrcode (Go: a constant per SQLSTATE, a package beside pgx);
  psycopg's `errors.lookup`; PL/pgSQL's condition names for the names.
  **Platform:** any. **Role:** util. **Concurrency:** reentrant (constant data).
  **Deps:** none — a code is five bytes, from `pg.ServerError.sqlstate.code` or anywhere else.
- **Status: in development** (a new module; its first consumer is a business UI that maps
  constraint violations to Czech messages by code).

`pg` passes the SQLSTATE through as libpq does and keeps no table (its SPEC, *What is
deliberately not done*); this module is the table, as Go's `pgerrcode` sits beside pgx.

## Use

```zig
const pgerrcode = @import("pgerrcode");

const state: []const u8 = &se.sqlstate.code; // a pg.ServerError
if (std.mem.eql(u8, state, pgerrcode.code.unique_violation)) {
    // a duplicate key
} else if (pgerrcode.inClass(state, pgerrcode.code.integrity_constraint_violation)) {
    // any other constraint
}
std.log.warn("{s} ({s})", .{ pgerrcode.name(state) orelse "unknown", pgerrcode.classOf(state).?.description });
```

The constants are named after PostgreSQL's C macros without `ERRCODE_`, because those are
unique; a condition name is not (`string_data_right_truncation` is the warning 01004 and the
error 22001: `code.warning_string_data_right_truncation`, `code.string_data_right_truncation`).

## Verify

```
scripts/modtest pgerrcode          # the table's shape and the lookups
zig build interop-pgerrcode        # every name raised by PL/pgSQL on the pinned server
```

Regenerating `src/codes.zig` for a new release: `tools/gen-codes.py` (its header has the steps).

Provenance: original work of the zig-libs authors (MIT), except `src/codes.zig`, which
reproduces data from PostgreSQL's `errcodes.txt` under the PostgreSQL License — the terms are in
this module's [`NOTICE`](NOTICE).
