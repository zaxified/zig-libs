# pgcatalog

**What a PostgreSQL database says about its own tables, read over [`pg`](../pg):** the tables
and views a role may read, a table's columns (type with its modifier, nullability, default,
identity / serial / generated, comment, collation, enum labels, domain base), its primary key,
unique, foreign-key and check constraints (multi-column, with the referential actions,
deferrability and comments), the table comment, what the session's role may do with the table and
each column, the database's encoding and text rules (provider, locale),
and the server's collation for a locale. Every answer is one value in the caller's arena.

- **Model after:** SQLAlchemy's `Inspector` with the PostgreSQL dialect (`get_columns`,
  `get_pk_constraint`, `get_foreign_keys`, `get_unique_constraints`, `get_check_constraints`,
  `get_table_comment`, `get_enums`); the catalog queries follow the PostgreSQL documentation of
  `pg_attribute`, `pg_constraint`, `pg_database` and `pg_collation`, and what `psql \d` shows.
  **Platform:** any. **Role:** client. **Concurrency:** reentrant (each call runs its queries on
  the connection it is given). **Deps:** `pg`.
- **Status: in development** (a new module; its first consumer is a business UI that builds its
  forms from what `describe` returns).

## Use

```zig
const pg = @import("pg");
const pgcatalog = @import("pgcatalog");

var arena_state: std.heap.ArenaAllocator = .init(gpa);
defer arena_state.deinit();
const arena = arena_state.allocator();

const t = try pgcatalog.describe(conn, arena, .parse("sales.invoice"));
for (t.columns) |c| {
    // c.type_text "numeric(12,2)", c.typmod.precision 12, c.not_null, c.default_expr,
    // c.identity, c.serial, c.generated_expr, c.comment, c.collation, c.enum_labels
    // (of an array's elements too: `weekday[]`), c.element_type_name of an array
    _ = c;
}
if (t.primaryKey()) |pk| _ = pk.columns; // in key order
if (t.foreignKeyOn("customer_id")) |fk| _ = fk.references.?.table; // a single-column link
// t.constraints: primary key, unique, foreign key, check, exclusion (`EXCLUDE USING gist …`)

// psql's "Referenced by": the keys of other tables that point here (a detail, a link table)
for (try pgcatalog.referencedBy(conn, arena, .parse("sales.invoice"))) |k| _ = .{ k.schema, k.table, k.key.columns };

// a whole schema in a handful of round trips (SQLAlchemy's get_multi_*), each entry what `describe` gives
const schema = try pgcatalog.describeSchema(conn, arena, "sales");
// the tables in foreign-key order: `order` creates and loads (parents first), reversed it deletes;
// `cyclic`: all the keys of the tables that lie on a cycle, to be added after the tables exist (SQLAlchemy's rule)
const sorted = try pgcatalog.sortByReferences(arena, schema);
for (sorted.order) |i| _ = schema[i].name;
for (sorted.cyclic) |k| _ = schema[k.table].constraints[k.constraint].definition;

const tables = try pgcatalog.listTables(conn, arena, null); // every schema the role may read
const rules = try pgcatalog.textRules(conn, arena); // encoding, provider, locale
const coll = try pgcatalog.collationFor(conn, arena, "cs-CZ"); // pg_catalog."cs-CZ-x-icu"
_ = .{ tables, rules, coll };
```

Names are values: `describe` passes the schema and the name as query parameters and lets the
server quote and resolve them (`quote_ident`, `to_regclass`), so a name is never SQL text, and an
unqualified one follows `search_path` as it would in a query. A table that does not exist, or one
the role may not see, is `error.NoSuchTable`.

## Verify

```
scripts/modtest pgcatalog          # the pure parts: modifiers, constraint grouping, lookups, the key order
zig build interop-pgcatalog        # the queries, against the pinned PostgreSQL in podman
```

Provenance: original work of the zig-libs authors (MIT). The API follows the public
documentation of SQLAlchemy's `Inspector`; the catalog queries follow the PostgreSQL
documentation of its system catalogs. No code from either was used, so no `NOTICE` entry is
required (root [`NOTICE`](../../NOTICE) §0).
