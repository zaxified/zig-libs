# pgtypes

PostgreSQL data types for [`pg`](../pg): the binary and text wire forms of the built-in types,
decoded into Zig values and encoded from them.

**Status: in development** (a new module, not an extraction). So far: the type catalog of the
pinned server, and codecs for bool, the integers, the OID family, the floats, numeric, money, the
character types, `"char"`, bytea, uuid, bit strings, json/jsonb/jsonpath/xml, pg_lsn, tid, the
network, geometric and time types, int2vector/oidvector, pg_snapshot, arrays of all of them,
the built-in ranges and multiranges, with a dynamic `Value` chosen by a column's type OID (in
text, every other type passes through as its text; SPEC.md's coverage ledger lists each); tsvector/tsquery; user-defined enums, composites, domains and
their arrays and ranges, and the contrib types hstore, ltree, lquery, ltxtquery, cube and citext,
through a `Registry` loaded from the server's catalog; rows scanned into
structs and Zig values bound as parameters (`scan`, `bind`, `bindFor`, `bindForIn`, `resultFormats`), and a
caller's own type with `pgDecode`/`pgEncode` for any type OID. Planned
(SPEC.md, Backlog): the release gates.

**Model after:** the PostgreSQL 19.0 server's send/receive and output functions, observed as a
black box (`tools/interop.zig`); the API shape after pgx `pgtype` and rust-postgres
`postgres-types`.

## Use

```zig
const pg = @import("pg");
const pgtypes = @import("pgtypes");

var rows = try c.query("SELECT id, price FROM items", .{ .result_formats = &.{.binary} });
defer rows.deinit();
const cols = rows.columns();
while (try rows.next()) |row| {
    const id = try pgtypes.decode(arena, cols[0].type_oid, cols[0].format, row.get(0).?);
    _ = id; // pgtypes.Value{ .int4 = … }
}
```

Each codec is also usable alone, over the bytes of a column or a COPY BINARY field:
`pgtypes.scalar.int8.decodeBinary(bytes)`, `pgtypes.scalar.float8.formatText(w, x)`.

Provenance: original work of the zig-libs authors (MIT). The binary and text forms are those of
the PostgreSQL server, observed as a black box; its source is not translated or copied. pgx and
rust-postgres (MIT) are studied for the API shape only; the record is in this module's
[`NOTICE`](NOTICE) (a provenance note, no condition).
