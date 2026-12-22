# `pgcatalog` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **BEHAVIOURAL (fix, found by the oracle on older servers):** `collationFor` finds an ICU collation by its locale on PostgreSQL 13 and 14 too (the locale is in `collcollate` there; it fell back to a libc collation); `Table.privileges.select_xmin` is false for a view on every release (PostgreSQL 13 said true). `tools/interop.zig` takes `PGCATALOG_IMAGE=<tag>` and passes on 13, 14, 15, 16, 17 and the pinned image.
- **2026-12-21** — New (survey gaps; no change to existing functions): `listEnums(schema)` (enum types with their labels, schemas the role may use), `viewDefinition(name)` (a view's or materialized view's query, `pg_get_viewdef(oid, true)`; `NoSuchTable` for anything else) and `indexes(name)` (method, unique, primary, constraint-backed, valid, key parts as column or expression with `DESC` / `NULLS FIRST`, `INCLUDE` columns, the partial predicate, the `CREATE INDEX` text). `indexes` is a function of its own, not part of `describe`: `describe` keeps its four queries.
- **2026-12-21** — **BEHAVIOURAL (consumer requests):** `describe` reports exclusion constraints (`ConstraintKind.exclusion`, last in `Table.constraints`; a switch over `ConstraintKind` needs the new arm); `Column.enum_labels` holds the labels of an array's elements (`weekday[]`, through domains), and the new `Column.element_type_name` names an array's element type. New `referencedBy`: the foreign keys of other tables that point to a table (psql's "Referenced by"), grouped by constraint, a partition's copy left out.
- **2026-12-18** — `describe` also reads `Constraint.comment` (`COMMENT ON CONSTRAINT`) and what the session's role may do: `Column.privileges` (select, insert, update; a grant on the table or on the column) and `Table.privileges` (the same on any column, delete, and `select_xmin`: whether the system columns are readable, which a grant on single columns does not give). Same four queries. The new fields have defaults.
- **2026-12-17** — **NO CONSUMER-VISIBLE CHANGE:** tests only (delta mutation run, `tools/interop.zig`): `enumLabels` for a schema with USAGE but no CREATE, for an empty name and for a schema that does not exist.
- **2026-12-17** — **NO API CHANGE:** `targets` widened to linux32, windows and wasm32 (as `pg`); a fuzz harness indexed with a `u64`, which did not compile on 32-bit targets.
- **2026-12-17** — **BEHAVIOURAL (fix, review):** `describe` and `enumLabels` of a schema-qualified name in a schema the role has no USAGE on answer `NoSuchTable` / no labels, as the SPEC promised; before, `to_regclass`/`to_regtype` raised 42501 (`ServerError`). An empty schema or name is refused before the query (it was a server syntax error). `typmodOf` reads every array type as its element type (`_timestamptz`, `_bit`; before only `_varchar`, `_bpchar`, `_numeric`). Docs: `describe` needs no privilege on the table, its four queries share no snapshot unless the caller's transaction gives one, `generated_expr` also holds PostgreSQL 18 virtual columns.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** Deterministic fuzz harnesses (`PGCATALOG_FUZZ`): `typmodOf` against PostgreSQL's `atttypmod` encodings, `Name.parse`, `isSerialDefault`, and the constraint-row grouping against a model; the private builder harness lives in `root.zig`, file-private (not `pub`). No production code changed.
- **2026-12-16** — New module: PostgreSQL catalog introspection over `pg` — `describe` (columns
  with type modifiers, defaults, identity/serial/generated, comments, collations, enum labels,
  domain bases; primary key, unique, foreign-key and check constraints), `listTables`,
  `enumLabels`, `textRules`, `collationFor`. SQLAlchemy's `Inspector` as the model. Verified
  live by `tools/interop.zig` against the pinned PostgreSQL 19 on a schema written for it.
  Extracted from its first consumer's table description code.
