// SPDX-License-Identifier: MIT

//! pgcatalog — what a PostgreSQL database says about its own tables, read
//! from the system catalog over `pg`: the tables and views a role can see,
//! a table's columns (type with its modifiers, nullability, default,
//! identity / serial / generated, comment, collation, enum labels, domain
//! base, an array's element type), its primary key, unique, foreign-key,
//! check and exclusion constraints (multi-column, with the referential
//! actions), the foreign keys of other tables that point to it, the table
//! comment, the enum types with their labels, a view's definition, a table's
//! indexes, the database's encoding and text rules, and the server's
//! collation for a locale.
//!
//!     const t = try pgcatalog.describe(conn, arena, .parse("customer"));
//!     for (t.columns) |c| std.debug.print("{s} {s}{s}\n", .{ c.name, c.type_text, if (c.not_null) " NOT NULL" else "" });
//!     if (t.primaryKey()) |pk| std.debug.print("pk {s}\n", .{pk.columns[0]});
//!
//! A form generator, a data browser, a schema diff or a migration tool asks
//! these questions; SQLAlchemy's `Inspector` (PostgreSQL dialect) answers
//! them in Python and is the model (SPEC.md "Scope"). Every string and slice
//! a call returns lives in the caller's `arena`. Identifiers are passed as
//! values and quoted by the server (`quote_ident`, `to_regclass`), never
//! spliced into SQL text. PostgreSQL 13 and later; columns that moved
//! between releases (the database's ICU locale) are read by name through
//! `to_jsonb`, so one query serves every release.

const std = @import("std");
const pg = @import("pg");
const Allocator = std.mem.Allocator;
const Conn = pg.conn.Conn;

pub const meta = .{
    .doc = "PostgreSQL catalog introspection over pg: tables and views, columns with type modifiers, defaults, identity/serial/generated, comments, collations, enum labels (of arrays' elements too), sequences with their owning column; primary key, unique, foreign-key (multi-column, actions), check and exclusion constraints, the foreign keys that reference a table; database encoding and text rules, the collation for a locale; SQLAlchemy Inspector as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .client,
    // Each call runs a few queries on the connection it is given; it keeps
    // no state of its own. pg's connections are single-owner.
    .concurrency = .reentrant,
    .model_after = "SQLAlchemy Inspector, PostgreSQL dialect (get_columns, get_pk_constraint, get_foreign_keys, get_unique_constraints, get_check_constraints, get_table_comment, get_enums); psql \\d for the catalog queries' meaning",
    .deps = .{"pg"}, // pg: the connection the catalog is read over
};

const order = @import("order.zig");
pub const sortByReferences = order.sortByReferences;
pub const Sorted = order.Sorted;
pub const KeyAt = order.KeyAt;

// ── names ───────────────────────────────────────────────────────────────────

/// A table, view or type as the user writes it: an optional schema and a
/// name, both unquoted. Without a schema the server's `search_path` decides,
/// as it does for an unqualified name in a query.
pub const Name = struct {
    schema: ?[]const u8 = null,
    name: []const u8,

    /// "schema.table" or "table" (the first dot splits; a name with a dot
    /// in it is given as a `Name` literal instead).
    pub fn parse(text: []const u8) Name {
        if (std.mem.findScalar(u8, text, '.')) |dot| return .{ .schema = text[0..dot], .name = text[dot + 1 ..] };
        return .{ .name = text };
    }
};

// ── what describe returns ─────────────────────────────────────────────────────

pub const RelKind = enum {
    table,
    partitioned_table,
    view,
    materialized_view,
    foreign_table,
    other,

    fn of(c: u8) RelKind {
        return switch (c) {
            'r' => .table,
            'p' => .partitioned_table,
            'v' => .view,
            'm' => .materialized_view,
            'f' => .foreign_table,
            else => .other,
        };
    }
};

/// What kind of type a column has (`pg_type.typtype`).
pub const TypeKind = enum {
    base,
    composite,
    domain,
    @"enum",
    pseudo,
    range,
    multirange,
    other,

    fn of(c: u8) TypeKind {
        return switch (c) {
            'b' => .base,
            'c' => .composite,
            'd' => .domain,
            'e' => .@"enum",
            'p' => .pseudo,
            'r' => .range,
            'm' => .multirange,
            else => .other,
        };
    }
};

pub const Identity = enum { none, always, by_default };

/// The type modifier spelled out: `varchar(40)` has `max_len` 40,
/// `numeric(12,2)` precision 12 and scale 2, `timestamp(3)` precision 3.
/// Null where the column has no modifier (plain `varchar`, `numeric`).
pub const Typmod = struct {
    max_len: ?u32 = null,
    precision: ?u32 = null,
    scale: ?i32 = null,
};

pub const Column = struct {
    /// `pg_attribute.attnum`: 1-based, with gaps where columns were dropped.
    position: u16,
    name: []const u8,
    /// The type's own name (`pg_type.typname`): `varchar`, `int4`, `_text`
    /// for `text[]`, the enum's or domain's name.
    type_name: []const u8,
    /// The type the values are stored as: a domain's base type (`numeric`
    /// for a domain over `numeric(12,2)`), else `type_name`. What a form
    /// picks its editor by.
    base_type_name: []const u8,
    /// The type as SQL writes it, with its modifier: `character varying(40)`,
    /// `numeric(12,2)`, `text[]` (`format_type`).
    type_text: []const u8,
    type_kind: TypeKind,
    /// An array type (`text[]`, `int4[]`).
    is_array: bool,
    typmod: Typmod,
    not_null: bool,
    /// The default as the server prints it (`pg_get_expr`): `0`,
    /// `CURRENT_DATE`, `nextval('customer_id_seq'::regclass)`. Null for an
    /// identity or generated column.
    default_expr: ?[]const u8,
    identity: Identity,
    /// The default takes the next value of a sequence (`serial`).
    serial: bool,
    /// `GENERATED ALWAYS AS (expr)`: the expression, `STORED` or (PostgreSQL
    /// 18) `VIRTUAL`.
    generated_expr: ?[]const u8,
    comment: ?[]const u8,
    /// The column's collation when it is not the type's default (a
    /// `COLLATE` in the column definition), quoted as SQL writes it.
    collation: ?[]const u8,
    /// An enum column's labels, in the type's order. For an array column
    /// (`is_array`) they are its elements' (`weekday[]`), through a domain
    /// over the enum or over the array too.
    enum_labels: []const []const u8 = &.{},
    /// An array column's element type (`pg_type.typname`): `text` for
    /// `text[]`, the enum's name for `weekday[]`, the base array's element
    /// for a domain over an array. Null for a column that is no array.
    element_type_name: ?[]const u8 = null,
    /// A domain column: the type the domain is over, as SQL writes it.
    domain_base: ?[]const u8,
    /// What the session's role may do with this column, through a grant on
    /// the table or on the column (`has_column_privilege`).
    privileges: ColumnPrivileges = .{},

    /// The server fills the value in when the insert gives none.
    pub fn hasServerValue(c: *const Column) bool {
        return c.default_expr != null or c.identity != .none or c.generated_expr != null;
    }
};

/// The session role's privileges on a column; a grant on the whole table
/// counts. Row-level security is not in them: a policy hides or refuses
/// rows, whatever these say.
pub const ColumnPrivileges = struct {
    select: bool = false,
    insert: bool = false,
    update: bool = false,
};

/// The session role's privileges on a table. False when not read: a value
/// made by hand allows nothing.
pub const TablePrivileges = struct {
    /// SELECT, INSERT, UPDATE on at least one column
    /// (`has_any_column_privilege`): `Column.privileges` says which.
    select: bool = false,
    insert: bool = false,
    update: bool = false,
    delete: bool = false,
    /// The system column `xmin` is readable: SELECT on the whole table (then
    /// the others, as `ctid`, are too), or on `xmin` by name. A role with SELECT on single columns is
    /// refused them, which a client that reads `xmin` as a row's version
    /// has to know.
    select_xmin: bool = false,
};

pub const ConstraintKind = enum {
    primary_key,
    unique,
    foreign_key,
    check,
    /// `EXCLUDE USING gist (room WITH =, during WITH &&)`: no two rows whose
    /// values all match by the listed operators. `columns` are the plain
    /// column elements (an expression element has none); the operators are
    /// in `definition`. SQLSTATE 23P01 names it.
    exclusion,
};

/// ON UPDATE / ON DELETE of a foreign key.
pub const Action = enum {
    no_action,
    restrict,
    cascade,
    set_null,
    set_default,

    fn of(c: u8) Action {
        return switch (c) {
            'r' => .restrict,
            'c' => .cascade,
            'n' => .set_null,
            'd' => .set_default,
            else => .no_action,
        };
    }
};

pub const Reference = struct {
    schema: []const u8,
    table: []const u8,
    /// In the order of the constraint's own `columns`.
    columns: []const []const u8,
    on_update: Action,
    on_delete: Action,
};

pub const Constraint = struct {
    name: []const u8,
    kind: ConstraintKind,
    /// In the constraint's order (a key's column order). A check lists
    /// the columns it reads; a table check over none has none.
    columns: []const []const u8,
    /// A foreign key's target.
    references: ?Reference = null,
    /// The definition as the server prints it (`pg_get_constraintdef`):
    /// `CHECK ((price >= (0)::numeric))`, `FOREIGN KEY (customer_id)
    /// REFERENCES customer(id) ON DELETE CASCADE`.
    definition: []const u8,
    deferrable: bool,
    initially_deferred: bool,
    /// `NOT VALID` constraints are not checked against existing rows.
    validated: bool,
    /// `COMMENT ON CONSTRAINT`.
    comment: ?[]const u8 = null,
};

pub const Table = struct {
    schema: []const u8,
    name: []const u8,
    kind: RelKind,
    comment: ?[]const u8,
    /// In `position` order.
    columns: []const Column,
    /// Primary key first, then unique, foreign-key, check and exclusion
    /// constraints, each kind by name.
    constraints: []const Constraint,
    privileges: TablePrivileges = .{},

    pub fn column(t: *const Table, name: []const u8) ?*const Column {
        for (t.columns) |*c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }

    pub fn primaryKey(t: *const Table) ?*const Constraint {
        for (t.constraints) |*c| if (c.kind == .primary_key) return c;
        return null;
    }

    pub fn constraint(t: *const Table, name: []const u8) ?*const Constraint {
        for (t.constraints) |*c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }

    /// The single-column foreign key on `col`, if there is exactly one
    /// (the usual "this column is a link to that table").
    pub fn foreignKeyOn(t: *const Table, col: []const u8) ?*const Constraint {
        var found: ?*const Constraint = null;
        for (t.constraints) |*c| {
            if (c.kind != .foreign_key or c.columns.len != 1 or !std.mem.eql(u8, c.columns[0], col)) continue;
            if (found != null) return null;
            found = c;
        }
        return found;
    }

    /// The column is the whole primary key.
    pub fn isPrimaryKey(t: *const Table, col: []const u8) bool {
        const pk = t.primaryKey() orelse return false;
        return pk.columns.len == 1 and std.mem.eql(u8, pk.columns[0], col);
    }
};

pub const Error = pg.conn.CallError || pg.conn.RowsError || Allocator.Error || error{
    /// `describe`: the name does not resolve (see `describe`).
    NoSuchTable,
    /// The server answered a catalog query with no row where one is certain.
    NoRow,
};

// ── describe ──────────────────────────────────────────────────────────────────

/// The relation `name` names, resolved by the server (`to_regclass`): its
/// oid, schema, name, kind and comment. A schema the role has no USAGE on
/// (or that does not exist) resolves to nothing: `to_regclass` itself raises
/// 42501 for a qualified name in such a schema.
///
/// The privileges come with it; `xmin` is asked for by its number (-2),
/// which gives NULL for a view, where its name would be an error.
const rel_select =
    \\SELECT c.oid::text, n.nspname, c.relname, c.relkind, obj_description(c.oid, 'pg_class'),
    \\       has_any_column_privilege(c.oid, 'SELECT'), has_any_column_privilege(c.oid, 'INSERT'),
    \\       has_any_column_privilege(c.oid, 'UPDATE'), has_table_privilege(c.oid, 'DELETE'),
    \\       has_column_privilege(c.oid, (-2)::int2, 'SELECT')
    \\FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    \\
;
const rel_sql = rel_select ++
    \\WHERE c.oid = to_regclass(CASE WHEN $1::text IS NULL THEN quote_ident($2)
    \\  WHEN has_schema_privilege((SELECT oid FROM pg_namespace WHERE nspname = $1), 'USAGE')
    \\  THEN quote_ident($1) || '.' || quote_ident($2) END)
;

/// The relations `describeSchema` reads, with the same columns as `rel_sql`: the tables, views,
/// materialized views and foreign tables of one schema, partitions left out (their parent stands
/// for them, as in `listTables`), none when the role has no USAGE on the schema.
const schema_rels_sql = rel_select ++
    \\WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition
    \\  AND has_schema_privilege(n.oid, 'USAGE')
    \\ORDER BY c.relname, c.oid
;

const columns_sql =
    \\SELECT a.attnum, a.attname, t.typname, format_type(a.atttypid, a.atttypmod),
    \\       CASE WHEN t.typtype = 'd' THEN t.typtypmod ELSE a.atttypmod END,
    \\       t.typtype, t.typcategory = 'A', a.attnotnull,
    \\       CASE WHEN a.attgenerated = '' THEN pg_get_expr(d.adbin, d.adrelid) END,
    \\       a.attidentity, CASE WHEN a.attgenerated <> '' THEN pg_get_expr(d.adbin, d.adrelid) END,
    \\       col_description(a.attrelid, a.attnum),
    \\       CASE WHEN a.attcollation <> 0 AND a.attcollation <> t.typcollation
    \\            THEN quote_ident(cn.nspname) || '.' || quote_ident(co.collname) END,
    \\       CASE WHEN t.typtype = 'd' THEN format_type(t.typbasetype, t.typtypmod) END,
    \\       bt.typname,
    \\       has_column_privilege(a.attrelid, a.attnum, 'SELECT'),
    \\       has_column_privilege(a.attrelid, a.attnum, 'INSERT'),
    \\       has_column_privilege(a.attrelid, a.attnum, 'UPDATE'),
    \\       et.typname, a.attrelid::text
    \\FROM pg_attribute a
    \\JOIN pg_type t ON t.oid = a.atttypid
    \\LEFT JOIN pg_type bt ON bt.oid = CASE WHEN t.typtype = 'd' THEN t.typbasetype END
    \\LEFT JOIN pg_type et ON et.oid = CASE WHEN t.typcategory = 'A' THEN coalesce(bt.typelem, t.typelem) END
    \\LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    \\LEFT JOIN pg_collation co ON co.oid = a.attcollation
    \\LEFT JOIN pg_namespace cn ON cn.oid = co.collnamespace
    \\WHERE a.attrelid = ANY($1::oid[]) AND a.attnum > 0 AND NOT a.attisdropped
    \\ORDER BY a.attrelid, a.attnum
;

/// Enum labels of the enum columns, and of the elements of arrays of an enum:
/// a domain is looked through (over the enum, over the array, or as the
/// array's element), `typelem` taken only for a true array (`typcategory`
/// 'A': `name` and `point` have a `typelem` too). A domain's category is its
/// base type's.
const enums_sql =
    \\SELECT a.attnum, e.enumlabel, a.attrelid::text
    \\FROM pg_attribute a
    \\JOIN pg_type t ON t.oid = a.atttypid
    \\JOIN pg_type t1 ON t1.oid = CASE WHEN t.typtype = 'd' THEN t.typbasetype ELSE t.oid END
    \\JOIN pg_type t2 ON t2.oid = CASE WHEN t1.typcategory = 'A' THEN t1.typelem ELSE t1.oid END
    \\JOIN pg_enum e ON e.enumtypid = CASE WHEN t2.typtype = 'd' THEN t2.typbasetype ELSE t2.oid END
    \\WHERE a.attrelid = ANY($1::oid[]) AND a.attnum > 0 AND NOT a.attisdropped
    \\ORDER BY a.attrelid, a.attnum, e.enumsortorder
;

/// One row per constraint column (one row with no column for a check over
/// none, or for an exclusion element that is an expression: its `conkey`
/// entry is 0). `contype` 'n' (NOT NULL, PostgreSQL 18) and 't' (constraint
/// triggers) are left out: nullability is the column's.
const constraints_sql =
    \\SELECT c.conname, c.contype, a.attname, fn.nspname, fc.relname, fa.attname,
    \\       c.confupdtype, c.confdeltype, c.condeferrable, c.condeferred, c.convalidated,
    \\       pg_get_constraintdef(c.oid), obj_description(c.oid, 'pg_constraint'), c.conrelid::text
    \\FROM pg_constraint c
    \\LEFT JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum, ord) ON true
    \\LEFT JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
    \\LEFT JOIN pg_attribute fa ON fa.attrelid = c.confrelid AND fa.attnum = c.confkey[k.ord]
    \\LEFT JOIN pg_class fc ON fc.oid = c.confrelid
    \\LEFT JOIN pg_namespace fn ON fn.oid = fc.relnamespace
    \\WHERE c.conrelid = ANY($1::oid[]) AND c.contype IN ('p', 'u', 'f', 'c', 'x')
    \\ORDER BY c.conrelid, CASE c.contype WHEN 'p' THEN 0 WHEN 'u' THEN 1 WHEN 'f' THEN 2 WHEN 'c' THEN 3 ELSE 4 END, c.conname, k.ord
;

/// The table (or view) `name` with its columns and constraints; every
/// string in `arena`. `error.NoSuchTable` when the name does not resolve:
/// no such relation, an empty schema or name, a schema the role has no
/// USAGE on (an unqualified name skips such schemas in `search_path`).
/// No privilege on the table itself is needed (PostgreSQL's catalogs are
/// readable by every role), so a table `listTables` leaves out (no SELECT)
/// is still described; reading its rows is what fails then.
///
/// The four catalog queries run as separate statements: on an idle
/// connection, DDL committed between them can mix two states of the table.
/// Run `describe` inside a `REPEATABLE READ` transaction for one snapshot.
pub fn describe(conn: *Conn, arena: Allocator, name: Name) Error!Table {
    // An empty part names nothing: answered here, before the server sees `""`. (PostgreSQL 19
    // gives NULL for it, and the USAGE arm of `rel_sql` already maps an empty schema to NULL;
    // the guards keep the answer independent of the server's parser.)
    if (name.name.len == 0) return error.NoSuchTable;
    if (name.schema) |sch| if (sch.len == 0) return error.NoSuchTable;
    var found: ?Rel = null;
    {
        var rows = try conn.query(rel_sql, .{ .values = &.{ name.schema, name.name } });
        defer rows.deinit();
        while (try rows.next()) |r| {
            if (found != null) continue;
            found = try relFromRow(arena, r);
        }
    }
    var one: [1]Rel = .{found orelse return error.NoSuchTable};
    try readDetails(conn, arena, &one);
    return one[0].table;
}

/// Every relation `describe` would answer for in `schema`, one entry per table, view, materialized
/// view and foreign table, ordered by name (partitions are left out: their parent stands for
/// them, as in `listTables`; no privilege on a relation is needed, as for `describe`). Each entry
/// is what `describe` returns for it. The schema's relations are read by one query and their
/// columns, enum labels and constraints by one query per kind for all of them, so a schema of 300
/// tables costs the same handful of round trips as one table (SQLAlchemy's `get_multi_*`).
/// A schema that does not exist, is empty, or has no USAGE for the role gives no tables. The
/// per-table and schema-wide reads run the very same statements and the same row reading.
/// Like `describe`, the queries are separate statements: for one snapshot run it inside a
/// `REPEATABLE READ` transaction.
pub fn describeSchema(conn: *Conn, arena: Allocator, schema: []const u8) Error![]const Table {
    if (schema.len == 0) return &.{};
    var rels: std.ArrayList(Rel) = .empty;
    {
        var rows = try conn.query(schema_rels_sql, .{ .values = &.{schema} });
        defer rows.deinit();
        while (try rows.next()) |r| try rels.append(arena, try relFromRow(arena, r));
    }
    try readDetails(conn, arena, rels.items);
    const out = try arena.alloc(Table, rels.items.len);
    for (out, rels.items) |*o, rel| o.* = rel.table;
    return out;
}

/// A relation's oid (as text) and what `rel_sql` / `schema_rels_sql` say about it.
const Rel = struct { oid: []const u8, table: Table };

fn relFromRow(arena: Allocator, r: anytype) !Rel {
    return .{
        .oid = try dupe(arena, r.get(0)),
        .table = .{
            .schema = try dupe(arena, r.get(1)),
            .name = try dupe(arena, r.get(2)),
            .kind = .of(char(r.get(3))),
            .comment = try dupeOpt(arena, r.get(4)),
            .columns = &.{},
            .constraints = &.{},
            // PostgreSQL 13 answers true for `xmin` of a view that has a SELECT grant (the
            // catalog has no system column for it); 14 and later answer NULL. A view has no
            // `xmin`: false on every release (a materialized view keeps its own).
            .privileges = .{
                .select = yes(r.get(5)),
                .insert = yes(r.get(6)),
                .update = yes(r.get(7)),
                .delete = yes(r.get(8)),
                .select_xmin = yes(r.get(9)) and char(r.get(3)) != 'v',
            },
        },
    };
}

/// Fills in the columns, enum labels and constraints of `rels` with one query of each kind (the
/// relations' oids go as one array parameter; `describe` passes one).
fn readDetails(conn: *Conn, arena: Allocator, rels: []Rel) !void {
    if (rels.len == 0) return;
    var list: std.ArrayList(u8) = .empty;
    try list.append(arena, '{');
    for (rels, 0..) |rel, i| {
        if (i > 0) try list.append(arena, ',');
        try list.appendSlice(arena, rel.oid);
    }
    try list.append(arena, '}');
    var by_oid: std.StringHashMapUnmanaged(usize) = .empty;
    for (rels, 0..) |rel, i| try by_oid.put(arena, rel.oid, i);

    const cols = try arena.alloc(std.ArrayList(Column), rels.len);
    @memset(cols, .empty);
    {
        var rows = try conn.query(columns_sql, .{ .values = &.{list.items} });
        defer rows.deinit();
        while (try rows.next()) |r| {
            const owner = by_oid.get(r.get(19) orelse "") orelse continue;
            const type_name = try dupe(arena, r.get(2));
            const kind: TypeKind = .of(char(r.get(5)));
            const typmod_raw = int(i32, r.get(4)) orelse -1;
            // a domain's modifier is the domain's own (`typtypmod`), read
            // by its base type's name
            const base_name: []const u8 = if (r.get(14)) |b| try dupe(arena, b) else type_name;
            try cols[owner].append(arena, .{
                .position = int(u16, r.get(0)) orelse 0,
                .name = try dupe(arena, r.get(1)),
                .type_name = type_name,
                .base_type_name = base_name,
                .type_text = try dupe(arena, r.get(3)),
                .type_kind = kind,
                .is_array = yes(r.get(6)),
                .typmod = typmodOf(base_name, typmod_raw),
                .not_null = yes(r.get(7)),
                .default_expr = try dupeOpt(arena, r.get(8)),
                .identity = switch (char(r.get(9))) {
                    'a' => .always,
                    'd' => .by_default,
                    else => .none,
                },
                .serial = isSerialDefault(r.get(8)),
                .generated_expr = try dupeOpt(arena, r.get(10)),
                .comment = try dupeOpt(arena, r.get(11)),
                .collation = try dupeOpt(arena, r.get(12)),
                .domain_base = try dupeOpt(arena, r.get(13)),
                .privileges = .{ .select = yes(r.get(15)), .insert = yes(r.get(16)), .update = yes(r.get(17)) },
                .element_type_name = try dupeOpt(arena, r.get(18)),
            });
        }
    }
    for (rels, cols) |*rel, c| rel.table.columns = c.items;
    try readEnums(conn, arena, list.items, &by_oid, cols);
    try readConstraints(conn, arena, list.items, &by_oid, rels);
}

fn readEnums(conn: *Conn, arena: Allocator, oids: []const u8, by_oid: *const std.StringHashMapUnmanaged(usize), cols: []std.ArrayList(Column)) !void {
    var rows = try conn.query(enums_sql, .{ .values = &.{oids} });
    defer rows.deinit();
    var cur: ?*Column = null;
    var cur_rel: usize = 0;
    var labels: std.ArrayList([]const u8) = .empty;
    while (try rows.next()) |r| {
        const pos = int(u16, r.get(0)) orelse continue;
        const owner = by_oid.get(r.get(2) orelse "") orelse continue;
        if (cur == null or cur_rel != owner or cur.?.position != pos) {
            if (cur) |c| c.enum_labels = try labels.toOwnedSlice(arena);
            cur = null;
            cur_rel = owner;
            for (cols[owner].items) |*c| if (c.position == pos) {
                cur = c;
            };
        }
        if (cur != null) try labels.append(arena, try dupe(arena, r.get(1)));
    }
    if (cur) |c| c.enum_labels = try labels.toOwnedSlice(arena);
}

/// One row of `constraints_sql`, as text.
const ConstraintRow = struct {
    name: []const u8,
    contype: u8,
    column: ?[]const u8,
    ref_schema: ?[]const u8,
    ref_table: ?[]const u8,
    ref_column: ?[]const u8,
    on_update: u8,
    on_delete: u8,
    deferrable: bool,
    deferred: bool,
    validated: bool,
    definition: []const u8,
    comment: ?[]const u8 = null,
};

fn readConstraints(conn: *Conn, arena: Allocator, oids: []const u8, by_oid: *const std.StringHashMapUnmanaged(usize), rels: []Rel) !void {
    var rows = try conn.query(constraints_sql, .{ .values = &.{oids} });
    defer rows.deinit();
    var b: ConstraintBuilder = .{ .arena = arena };
    var cur: ?usize = null;
    while (try rows.next()) |r| {
        const owner = by_oid.get(r.get(13) orelse "") orelse continue;
        if (cur != owner) {
            if (cur) |c| rels[c].table.constraints = try b.finish();
            b = .{ .arena = arena };
            cur = owner;
        }
        try b.add(.{
            .name = r.get(0) orelse "",
            .contype = char(r.get(1)),
            .column = r.get(2),
            .ref_schema = r.get(3),
            .ref_table = r.get(4),
            .ref_column = r.get(5),
            .on_update = char(r.get(6)),
            .on_delete = char(r.get(7)),
            .deferrable = yes(r.get(8)),
            .deferred = yes(r.get(9)),
            .validated = yes(r.get(10)),
            .definition = r.get(11) orelse "",
            .comment = r.get(12),
        });
    }
    if (cur) |c| rels[c].table.constraints = try b.finish();
}

/// Groups the per-column rows of `constraints_sql` (ordered by kind, name,
/// key position) into constraints.
const ConstraintBuilder = struct {
    arena: Allocator,
    out: std.ArrayList(Constraint) = .empty,
    cols: std.ArrayList([]const u8) = .empty,
    refs: std.ArrayList([]const u8) = .empty,
    open: bool = false,

    fn add(b: *ConstraintBuilder, r: ConstraintRow) !void {
        const kind: ConstraintKind = switch (r.contype) {
            'p' => .primary_key,
            'u' => .unique,
            'f' => .foreign_key,
            'c' => .check,
            'x' => .exclusion,
            else => return,
        };
        const same = b.open and b.out.items[b.out.items.len - 1].kind == kind and
            std.mem.eql(u8, b.out.items[b.out.items.len - 1].name, r.name);
        if (!same) {
            try b.close();
            try b.out.append(b.arena, .{
                .name = try b.arena.dupe(u8, r.name),
                .kind = kind,
                .columns = &.{},
                .references = if (kind == .foreign_key) .{
                    .schema = try dupe(b.arena, r.ref_schema),
                    .table = try dupe(b.arena, r.ref_table),
                    .columns = &.{},
                    .on_update = .of(r.on_update),
                    .on_delete = .of(r.on_delete),
                } else null,
                .definition = try b.arena.dupe(u8, r.definition),
                .deferrable = r.deferrable,
                .initially_deferred = r.deferred,
                .validated = r.validated,
                .comment = try dupeOpt(b.arena, r.comment),
            });
            b.open = true;
        }
        if (r.column) |c| try b.cols.append(b.arena, try b.arena.dupe(u8, c));
        if (kind == .foreign_key) if (r.ref_column) |c| try b.refs.append(b.arena, try b.arena.dupe(u8, c));
    }

    fn close(b: *ConstraintBuilder) !void {
        if (!b.open) return;
        const last = &b.out.items[b.out.items.len - 1];
        last.columns = try b.cols.toOwnedSlice(b.arena);
        if (last.references) |*ref| ref.columns = try b.refs.toOwnedSlice(b.arena) else b.refs.clearRetainingCapacity();
        b.open = false;
    }

    fn finish(b: *ConstraintBuilder) ![]const Constraint {
        try b.close();
        return b.out.toOwnedSlice(b.arena);
    }
};

// ── keys that point here ──────────────────────────────────────────────────────

/// A foreign key of another table that references the described one: psql's
/// "Referenced by". `key.columns` are the referencing table's,
/// `key.references` names the described table and its columns.
pub const IncomingKey = struct {
    schema: []const u8,
    table: []const u8,
    key: Constraint,
};

/// The foreign keys that reference the table, one row per key column, as
/// `constraints_sql` has them, plus the referencing table. A key that a
/// partition inherits from its partitioned parent (`conparentid` set) is the
/// parent's: left out, as psql does.
const incoming_sql =
    \\SELECT c.conname, c.contype, a.attname, fn.nspname, fc.relname, fa.attname,
    \\       c.confupdtype, c.confdeltype, c.condeferrable, c.condeferred, c.convalidated,
    \\       pg_get_constraintdef(c.oid), obj_description(c.oid, 'pg_constraint'),
    \\       c.oid::text, n.nspname, r.relname
    \\FROM pg_constraint c
    \\JOIN pg_class r ON r.oid = c.conrelid
    \\JOIN pg_namespace n ON n.oid = r.relnamespace
    \\JOIN pg_class fc ON fc.oid = c.confrelid
    \\JOIN pg_namespace fn ON fn.oid = fc.relnamespace
    \\LEFT JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum, ord) ON true
    \\LEFT JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
    \\LEFT JOIN pg_attribute fa ON fa.attrelid = c.confrelid AND fa.attnum = c.confkey[k.ord]
    \\WHERE c.confrelid = $1::oid AND c.contype = 'f' AND c.conparentid = 0
    \\ORDER BY n.nspname, r.relname, c.conname, c.oid, k.ord
;

/// The foreign keys of other tables (and the table's own, if it references
/// itself) that point to the table `name` names, ordered by the referencing
/// table's schema and name, then the key's name; every string in `arena`.
/// The name resolves as for `describe` (`error.NoSuchTable` the same way).
/// A referencing table in a schema the role has no USAGE on is listed too:
/// the catalog is readable by every role, as for psql's `\d`.
pub fn referencedBy(conn: *Conn, arena: Allocator, name: Name) Error![]const IncomingKey {
    if (name.name.len == 0) return error.NoSuchTable;
    if (name.schema) |sch| if (sch.len == 0) return error.NoSuchTable;
    var oid: ?[]const u8 = null;
    {
        var rows = try conn.query(rel_sql, .{ .values = &.{ name.schema, name.name } });
        defer rows.deinit();
        while (try rows.next()) |r| {
            if (oid == null) oid = try dupe(arena, r.get(0));
        }
    }
    const rel = oid orelse return error.NoSuchTable;

    var rows = try conn.query(incoming_sql, .{ .values = &.{rel} });
    defer rows.deinit();
    var b: ConstraintBuilder = .{ .arena = arena };
    var owners: std.ArrayList([2][]const u8) = .empty;
    var last_oid: []const u8 = "";
    while (try rows.next()) |r| {
        const con_oid = r.get(13) orelse "";
        // keys of two tables may share a name: a new constraint oid starts a new key
        if (!std.mem.eql(u8, con_oid, last_oid)) {
            try b.close();
            last_oid = try dupe(arena, con_oid);
        }
        const before = b.out.items.len;
        try b.add(.{
            .name = r.get(0) orelse "",
            .contype = 'f', // the query's own filter
            .column = r.get(2),
            .ref_schema = r.get(3),
            .ref_table = r.get(4),
            .ref_column = r.get(5),
            .on_update = char(r.get(6)),
            .on_delete = char(r.get(7)),
            .deferrable = yes(r.get(8)),
            .deferred = yes(r.get(9)),
            .validated = yes(r.get(10)),
            .definition = r.get(11) orelse "",
            .comment = r.get(12),
        });
        // one owner per key the builder began, whatever the oid column says
        if (b.out.items.len != before) try owners.append(arena, .{ try dupe(arena, r.get(14)), try dupe(arena, r.get(15)) });
    }
    const keys = try b.finish();
    const out = try arena.alloc(IncomingKey, keys.len);
    for (out, keys, owners.items) |*o, k, own| o.* = .{ .schema = own[0], .table = own[1], .key = k };
    return out;
}

// ── listing ───────────────────────────────────────────────────────────────────

pub const TableRef = struct {
    schema: []const u8,
    name: []const u8,
    kind: RelKind,
    comment: ?[]const u8,
};

const tables_sql =
    \\SELECT n.nspname, c.relname, c.relkind, obj_description(c.oid, 'pg_class')
    \\FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    \\WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
    \\  AND NOT c.relispartition
    \\  AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%'
    \\  AND ($1::text IS NULL OR n.nspname = $1)
    \\  AND has_table_privilege(c.oid, 'SELECT')
    \\ORDER BY n.nspname, c.relname
;

/// The tables, views, materialized views and foreign tables the session's
/// role may SELECT from, outside the system schemas (partitions left out:
/// their parent stands for them); `schema` null: every schema.
pub fn listTables(conn: *Conn, arena: Allocator, schema: ?[]const u8) Error![]const TableRef {
    var rows = try conn.query(tables_sql, .{ .values = &.{schema} });
    defer rows.deinit();
    var out: std.ArrayList(TableRef) = .empty;
    while (try rows.next()) |r| try out.append(arena, .{
        .schema = try dupe(arena, r.get(0)),
        .name = try dupe(arena, r.get(1)),
        .kind = .of(char(r.get(2))),
        .comment = try dupeOpt(arena, r.get(3)),
    });
    return out.toOwnedSlice(arena);
}

const enum_type_sql =
    \\SELECT e.enumlabel FROM pg_enum e
    \\WHERE e.enumtypid = to_regtype(CASE WHEN $1::text IS NULL THEN quote_ident($2)
    \\  WHEN has_schema_privilege((SELECT oid FROM pg_namespace WHERE nspname = $1), 'USAGE')
    \\  THEN quote_ident($1) || '.' || quote_ident($2) END)
    \\ORDER BY e.enumsortorder
;

/// The labels of enum type `name`, in its order; empty when the name is not
/// an enum type, has an empty part, or is in a schema the role has no USAGE
/// on (as for `describe`).
pub fn enumLabels(conn: *Conn, arena: Allocator, name: Name) Error![]const []const u8 {
    if (name.name.len == 0) return &.{};
    if (name.schema) |sch| if (sch.len == 0) return &.{};
    var rows = try conn.query(enum_type_sql, .{ .values = &.{ name.schema, name.name } });
    defer rows.deinit();
    var out: std.ArrayList([]const u8) = .empty;
    while (try rows.next()) |r| try out.append(arena, try dupe(arena, r.get(0)));
    return out.toOwnedSlice(arena);
}

// ── enum types of a schema ────────────────────────────────────────────────────

/// An enum type with its labels, in the type's order.
pub const EnumType = struct {
    schema: []const u8,
    name: []const u8,
    labels: []const []const u8,
};

/// One row per label (one with no label for an enum that has none), only
/// schemas the role has USAGE on, as `enum_type_sql` does for one name.
const enums_list_sql =
    \\SELECT n.nspname, t.typname, e.enumlabel
    \\FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
    \\LEFT JOIN pg_enum e ON e.enumtypid = t.oid
    \\WHERE t.typtype = 'e'
    \\  AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%'
    \\  AND ($1::text IS NULL OR n.nspname = $1)
    \\  AND has_schema_privilege(n.oid, 'USAGE')
    \\ORDER BY n.nspname, t.typname, e.enumsortorder
;

/// The enum types outside the system schemas, with their labels in the
/// type's order, ordered by schema and name; `schema` null: every schema
/// the role has USAGE on (a schema it has not is left out, as `enumLabels`
/// gives no labels for it). An enum without labels is listed with none.
/// (SQLAlchemy `get_enums`, sea-schema `discover_enums`.)
pub fn listEnums(conn: *Conn, arena: Allocator, schema: ?[]const u8) Error![]const EnumType {
    var rows = try conn.query(enums_list_sql, .{ .values = &.{schema} });
    defer rows.deinit();
    var out: std.ArrayList(EnumType) = .empty;
    var labels: std.ArrayList([]const u8) = .empty;
    while (try rows.next()) |r| {
        const sch = r.get(0) orelse "";
        const nm = r.get(1) orelse "";
        const same = out.items.len > 0 and std.mem.eql(u8, out.items[out.items.len - 1].schema, sch) and
            std.mem.eql(u8, out.items[out.items.len - 1].name, nm);
        if (!same) {
            if (out.items.len > 0) out.items[out.items.len - 1].labels = try labels.toOwnedSlice(arena);
            try out.append(arena, .{ .schema = try arena.dupe(u8, sch), .name = try arena.dupe(u8, nm), .labels = &.{} });
        }
        if (r.get(2)) |l| try labels.append(arena, try arena.dupe(u8, l));
    }
    if (out.items.len > 0) out.items[out.items.len - 1].labels = try labels.toOwnedSlice(arena);
    return out.toOwnedSlice(arena);
}

// ── sequences ─────────────────────────────────────────────────────────────────

/// The column a sequence is OWNED BY (a `serial` column, an identity column,
/// or `ALTER SEQUENCE .. OWNED BY`).
///
/// PostgreSQL requires the sequence to be in the table's schema (`ALTER
/// SEQUENCE .. OWNED BY` refuses otherwise), so the table is in the
/// sequence's `schema`.
pub const SequenceOwner = struct {
    table: []const u8,
    column: []const u8,
};

pub const Sequence = struct {
    schema: []const u8,
    name: []const u8,
    /// `smallint`, `integer` or `bigint`, as `format_type` writes it.
    data_type: []const u8,
    start: i64,
    increment: i64,
    min: i64,
    max: i64,
    cache: i64,
    cycle: bool,
    /// The column that owns the sequence; null for a standalone one.
    owner: ?SequenceOwner,
    /// The sequence is the implicit one of an identity column (`pg_depend`
    /// `deptype` 'i'), not of a `serial` column or a standalone one.
    identity: bool,
};

/// One row per sequence of the visible schemas. The owner is the `pg_depend`
/// row from the sequence to a column of a relation: `a` (serial, OWNED BY)
/// or `i` (identity), as `pg_dump`'s `getOwnedSeqs` reads it.
const sequences_sql =
    \\SELECT n.nspname, c.relname, format_type(s.seqtypid, NULL), s.seqstart, s.seqincrement,
    \\       s.seqmin, s.seqmax, s.seqcache, s.seqcycle, d.deptype, t.relname, a.attname
    \\FROM pg_sequence s
    \\JOIN pg_class c ON c.oid = s.seqrelid
    \\JOIN pg_namespace n ON n.oid = c.relnamespace
    \\LEFT JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = c.oid
    \\     AND d.refclassid = 'pg_class'::regclass AND d.refobjsubid > 0 AND d.deptype IN ('a', 'i')
    \\LEFT JOIN pg_class t ON t.oid = d.refobjid
    \\LEFT JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
    \\WHERE n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%'
    \\  AND ($1::text IS NULL OR n.nspname = $1)
    \\  AND has_schema_privilege(n.oid, 'USAGE')
    \\ORDER BY n.nspname, c.relname
;

/// The sequences outside the system schemas, ordered by schema and name;
/// `schema` null: every schema the role has USAGE on (a schema it has not is
/// left out, as `listEnums`). The implicit sequences of `serial` and identity
/// columns are listed, with their owner; `identity` tells the two apart. Not
/// a view of the sequence's current value (`pg_sequences.last_value` needs
/// USAGE/SELECT on each sequence). (SQLAlchemy `get_sequence_names`, which lists
/// every `relkind` 'S' relation, `pg_dump`'s `getOwnedSeqs` for the owner.)
pub fn listSequences(conn: *Conn, arena: Allocator, schema: ?[]const u8) Error![]const Sequence {
    var rows = try conn.query(sequences_sql, .{ .values = &.{schema} });
    defer rows.deinit();
    var out: std.ArrayList(Sequence) = .empty;
    while (try rows.next()) |r| {
        const sch = r.get(0) orelse "";
        const nm = r.get(1) orelse "";
        // a sequence has one owner; should a second row come, the first stays
        if (out.items.len > 0 and std.mem.eql(u8, out.items[out.items.len - 1].schema, sch) and
            std.mem.eql(u8, out.items[out.items.len - 1].name, nm)) continue;
        const owner: ?SequenceOwner = if (r.get(11) != null) .{
            .table = try dupe(arena, r.get(10)),
            .column = try dupe(arena, r.get(11)),
        } else null;
        try out.append(arena, .{
            .schema = try arena.dupe(u8, sch),
            .name = try arena.dupe(u8, nm),
            .data_type = try dupe(arena, r.get(2)),
            .start = int(i64, r.get(3)) orelse 0,
            .increment = int(i64, r.get(4)) orelse 0,
            .min = int(i64, r.get(5)) orelse 0,
            .max = int(i64, r.get(6)) orelse 0,
            .cache = int(i64, r.get(7)) orelse 0,
            .cycle = yes(r.get(8)),
            .owner = owner,
            .identity = char(r.get(9)) == 'i',
        });
    }
    return out.toOwnedSlice(arena);
}

// ── view definitions ──────────────────────────────────────────────────────────

const view_sql =
    \\SELECT pg_get_viewdef(c.oid, true)
    \\FROM pg_class c
    \\WHERE c.relkind IN ('v', 'm')
    \\  AND c.oid = to_regclass(CASE WHEN $1::text IS NULL THEN quote_ident($2)
    \\  WHEN has_schema_privilege((SELECT oid FROM pg_namespace WHERE nspname = $1), 'USAGE')
    \\  THEN quote_ident($1) || '.' || quote_ident($2) END)
;

/// The query of a view or materialized view as the server reconstructs it
/// (`pg_get_viewdef(oid, true)`, pretty-printed, ending in `;`), in `arena`.
/// `error.NoSuchTable` when the name does not resolve to a view or a
/// materialized view: a table, no such relation, an empty part, a schema
/// the role has no USAGE on. (SQLAlchemy `get_view_definition`.)
pub fn viewDefinition(conn: *Conn, arena: Allocator, name: Name) Error![]const u8 {
    if (name.name.len == 0) return error.NoSuchTable;
    if (name.schema) |sch| if (sch.len == 0) return error.NoSuchTable;
    var rows = try conn.query(view_sql, .{ .values = &.{ name.schema, name.name } });
    defer rows.deinit();
    var out: ?[]const u8 = null;
    while (try rows.next()) |r| {
        if (out == null) out = try dupe(arena, r.get(0));
    }
    return out orelse error.NoSuchTable;
}

// ── indexes ───────────────────────────────────────────────────────────────────

/// One key part of an index: a column, or an expression.
pub const IndexKey = struct {
    /// The column; null where the part is an expression.
    column: ?[]const u8,
    /// The part as the server writes it (`pg_get_indexdef(oid, n, true)`):
    /// the column name, or the expression (`lower(name)`).
    text: []const u8,
    /// `DESC`.
    descending: bool,
    /// `NULLS FIRST` (the default for `DESC`, `NULLS LAST` otherwise).
    nulls_first: bool,
};

pub const Index = struct {
    name: []const u8,
    /// The access method: `btree`, `hash`, `gist`, `gin`, `brin`, `spgist`.
    method: []const u8,
    unique: bool,
    primary: bool,
    /// The index belongs to a primary key, unique or exclusion constraint of
    /// the table (also listed in `Table.constraints`): a schema diff lists
    /// the constraint, not this index.
    constraint_backed: bool,
    /// `indisvalid`: false for the leftover of a failed `CREATE INDEX
    /// CONCURRENTLY`; such an index is not used by queries.
    valid: bool,
    /// The key parts, in index order.
    keys: []const IndexKey,
    /// `INCLUDE` columns (PostgreSQL 11): stored, not searchable.
    include: []const []const u8,
    /// The `WHERE` of a partial index (`pg_get_expr(indpred)`), without the
    /// keyword; null for an index over every row.
    predicate: ?[]const u8,
    /// The whole `CREATE INDEX` statement (`pg_get_indexdef`).
    definition: []const u8,
};

/// One row per index part (key or INCLUDE column), index parts in order.
const indexes_sql =
    \\SELECT i.indexrelid::text, ic.relname, am.amname, i.indisunique, i.indisprimary,
    \\       EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = i.indrelid
    \\               AND k.conindid = i.indexrelid AND k.contype IN ('p', 'u', 'x')),
    \\       i.indisvalid, pg_get_expr(i.indpred, i.indrelid, true),
    \\       p.ord, p.ord >= i.indnkeyatts, a.attname, pg_get_indexdef(i.indexrelid, p.ord + 1, true),
    \\       (i.indoption[p.ord] & 1) <> 0, (i.indoption[p.ord] & 2) <> 0, pg_get_indexdef(i.indexrelid)
    \\FROM pg_index i
    \\JOIN pg_class ic ON ic.oid = i.indexrelid
    \\JOIN pg_am am ON am.oid = ic.relam
    \\CROSS JOIN LATERAL generate_series(0, i.indnatts - 1) p(ord)
    \\LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[p.ord]
    \\WHERE i.indrelid = $1::oid
    \\ORDER BY ic.relname, i.indexrelid, p.ord
;

/// The indexes of the table (or materialized view) `name` names, ordered by
/// index name, every string in `arena`; a name resolves as for `describe`
/// (`error.NoSuchTable` the same way). A view has none. The indexes that
/// back a primary key, unique or exclusion constraint are listed too, marked
/// `constraint_backed`. (SQLAlchemy `get_indexes`, `pg_dump`'s `getIndexes`.)
pub fn indexes(conn: *Conn, arena: Allocator, name: Name) Error![]const Index {
    if (name.name.len == 0) return error.NoSuchTable;
    if (name.schema) |sch| if (sch.len == 0) return error.NoSuchTable;
    var oid: ?[]const u8 = null;
    {
        var rows = try conn.query(rel_sql, .{ .values = &.{ name.schema, name.name } });
        defer rows.deinit();
        while (try rows.next()) |r| {
            if (oid == null) oid = try dupe(arena, r.get(0));
        }
    }
    const rel = oid orelse return error.NoSuchTable;

    var rows = try conn.query(indexes_sql, .{ .values = &.{rel} });
    defer rows.deinit();
    var out: std.ArrayList(Index) = .empty;
    var keys: std.ArrayList(IndexKey) = .empty;
    var inc: std.ArrayList([]const u8) = .empty;
    var last_oid: []const u8 = "";
    while (try rows.next()) |r| {
        const ix_oid = r.get(0) orelse "";
        if (out.items.len == 0 or !std.mem.eql(u8, ix_oid, last_oid)) {
            if (out.items.len > 0) {
                out.items[out.items.len - 1].keys = try keys.toOwnedSlice(arena);
                out.items[out.items.len - 1].include = try inc.toOwnedSlice(arena);
            }
            last_oid = try dupe(arena, ix_oid);
            try out.append(arena, .{
                .name = try dupe(arena, r.get(1)),
                .method = try dupe(arena, r.get(2)),
                .unique = yes(r.get(3)),
                .primary = yes(r.get(4)),
                .constraint_backed = yes(r.get(5)),
                .valid = yes(r.get(6)),
                .predicate = try dupeOpt(arena, r.get(7)),
                .keys = &.{},
                .include = &.{},
                .definition = try dupe(arena, r.get(14)),
            });
        }
        if (yes(r.get(9))) {
            try inc.append(arena, try dupe(arena, r.get(10)));
        } else {
            try keys.append(arena, .{
                .column = try dupeOpt(arena, r.get(10)),
                .text = try dupe(arena, r.get(11)),
                .descending = yes(r.get(12)),
                .nulls_first = yes(r.get(13)),
            });
        }
    }
    if (out.items.len > 0) {
        out.items[out.items.len - 1].keys = try keys.toOwnedSlice(arena);
        out.items[out.items.len - 1].include = try inc.toOwnedSlice(arena);
    }
    return out.toOwnedSlice(arena);
}

// ── text rules ────────────────────────────────────────────────────────────────

pub const Provider = enum {
    libc,
    icu,
    builtin,

    fn of(c: u8) Provider {
        return switch (c) {
            'i' => .icu,
            'b' => .builtin,
            else => .libc,
        };
    }
};

/// How the current database stores and orders text.
pub const TextRules = struct {
    /// `server_encoding`: `UTF8`, `LATIN2`, `SQL_ASCII` (bytes unchecked).
    encoding: []const u8,
    provider: Provider,
    /// The ICU or builtin locale (`cs-CZ`, `C.UTF-8`); null for libc.
    locale: ?[]const u8,
    /// `LC_COLLATE` / `LC_CTYPE` of the database (libc's even when the
    /// provider is ICU: they still decide some functions).
    collate: []const u8,
    ctype: []const u8,
};

// PostgreSQL 15 added `datlocprovider` and `daticulocale`, 17 renamed the
// latter `datlocale`: read by name, absent ones are null.
const text_rules_sql =
    \\SELECT pg_encoding_to_char(d.encoding), coalesce(to_jsonb(d)->>'datlocprovider', 'c'),
    \\       coalesce(to_jsonb(d)->>'datlocale', to_jsonb(d)->>'daticulocale'), d.datcollate, d.datctype
    \\FROM pg_database d WHERE d.datname = current_database()
;

pub fn textRules(conn: *Conn, arena: Allocator) Error!TextRules {
    var rows = try conn.query(text_rules_sql, .{});
    defer rows.deinit();
    var out: ?TextRules = null;
    while (try rows.next()) |r| {
        if (out != null) continue;
        const provider: Provider = .of(char(r.get(1)));
        out = .{
            .encoding = try dupe(arena, r.get(0)),
            .provider = provider,
            .locale = if (provider == .libc) null else try dupeOpt(arena, r.get(2)),
            .collate = try dupe(arena, r.get(3)),
            .ctype = try dupe(arena, r.get(4)),
        };
    }
    return out orelse error.NoRow;
}

// `colllocale` is PostgreSQL 17's name for 15–16's `colliculocale`; 13 and 14 keep an ICU
// collation's locale in `collcollate` (observed: 13 and 14 did not find a collation by locale).
const collation_sql =
    \\SELECT quote_ident(n.nspname) || '.' || quote_ident(c.collname)
    \\FROM pg_collation c JOIN pg_namespace n ON n.oid = c.collnamespace
    \\WHERE c.collencoding IN (-1, (SELECT encoding FROM pg_database WHERE datname = current_database()))
    \\  AND (c.collname = $1::text || '-x-icu'
    \\    OR (c.collprovider = 'i' AND coalesce(to_jsonb(c)->>'colllocale', to_jsonb(c)->>'colliculocale', to_jsonb(c)->>'collcollate') = $1)
    \\    OR lower(c.collname) IN (lower(replace($1, '-', '_')) || '.utf8', lower(replace($1, '-', '_')) || '.utf-8'))
    \\ORDER BY c.collprovider = 'i' DESC, c.collname = $1 || '-x-icu' DESC, n.nspname = 'pg_catalog' DESC, c.collname
    \\LIMIT 1
;

/// The server's collation for a BCP 47 locale (`cs-CZ`), quoted and
/// schema-qualified for a `COLLATE` clause (`pg_catalog."cs-CZ-x-icu"`):
/// an ICU one first, else libc's `cs_CZ.utf8`. Null when the server has
/// none usable in this database's encoding.
pub fn collationFor(conn: *Conn, arena: Allocator, locale: []const u8) Error!?[]const u8 {
    var rows = try conn.query(collation_sql, .{ .values = &.{locale} });
    defer rows.deinit();
    var out: ?[]const u8 = null;
    while (try rows.next()) |r| {
        if (out == null) out = try dupeOpt(arena, r.get(0));
    }
    return out;
}

// ── pure helpers ──────────────────────────────────────────────────────────────

/// `atttypmod` spelled out for the types whose modifier means something to
/// a form: character lengths, numeric precision and scale, fractional
/// seconds, bit lengths; an array type (`_varchar`, `_timestamptz`) as its
/// element type. Anything else (and -1, "no modifier") gives none. A domain
/// over a domain is given by its immediate base, so it has none either.
pub fn typmodOf(type_name: []const u8, typmod: i32) Typmod {
    if (typmod < 0) return .{};
    const eq = std.mem.eql;
    // PostgreSQL names an array type `_` + its element type (a loop: the name is
    // the caller's or the server's, any number of `_`)
    var base = type_name;
    while (base.len > 1 and base[0] == '_') base = base[1..];
    if (eq(u8, base, "varchar") or eq(u8, base, "bpchar")) {
        // VARHDRSZ (4) is added to the declared length
        return if (typmod >= 4) .{ .max_len = @intCast(typmod - 4) } else .{};
    }
    if (eq(u8, base, "numeric")) {
        if (typmod < 4) return .{};
        const v: u32 = @intCast(typmod - 4);
        // the scale is an 11-bit signed field since PostgreSQL 15 (a
        // negative scale rounds to tens, hundreds…)
        const raw_scale: u32 = v & 0x7ff;
        const scale: i32 = if (raw_scale & 0x400 != 0) @as(i32, @intCast(raw_scale)) - 0x800 else @intCast(raw_scale);
        return .{ .precision = (v >> 16) & 0xffff, .scale = scale };
    }
    if (eq(u8, base, "bit") or eq(u8, base, "varbit")) return .{ .max_len = @intCast(typmod) };
    if (eq(u8, base, "timestamp") or eq(u8, base, "timestamptz") or
        eq(u8, base, "time") or eq(u8, base, "timetz"))
        return .{ .precision = @intCast(typmod) };
    if (eq(u8, base, "interval")) {
        // the low 16 bits are the precision, 0xFFFF when only a range
        // (`interval day to hour`) is given
        const p: u32 = @intCast(typmod & 0xffff);
        return if (p == 0xffff) .{} else .{ .precision = p };
    }
    return .{};
}

/// A default that takes the next value of a sequence, as `serial` makes it.
pub fn isSerialDefault(default_expr: ?[]const u8) bool {
    const d = default_expr orelse return false;
    return std.mem.startsWith(u8, d, "nextval(");
}

fn dupe(arena: Allocator, v: ?[]const u8) ![]const u8 {
    return arena.dupe(u8, v orelse "");
}

fn dupeOpt(arena: Allocator, v: ?[]const u8) !?[]const u8 {
    return if (v) |x| try arena.dupe(u8, x) else null;
}

fn char(v: ?[]const u8) u8 {
    const x = v orelse return 0;
    return if (x.len > 0) x[0] else 0;
}

fn yes(v: ?[]const u8) bool {
    return char(v) == 't';
}

fn int(comptime T: type, v: ?[]const u8) ?T {
    return std.fmt.parseInt(T, v orelse return null, 10) catch null;
}

// ── tests ─────────────────────────────────────────────────────────────────────
//
// The queries run against a real server in `tools/interop.zig` (the pinned
// PostgreSQL image, a schema written for it, the expected answer written
// from the schema's meaning). These tests cover what the client side does
// with the rows: modifiers, the grouping of constraint rows, the lookups.

const testing = std.testing;

test {
    _ = @import("order.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("scripted_test.zig");
}

test "type modifiers: lengths, numeric precision and scale, seconds" {
    // varchar(40): 44; char(3): 7
    try testing.expectEqual(@as(?u32, 40), typmodOf("varchar", 44).max_len);
    try testing.expectEqual(@as(?u32, 3), typmodOf("bpchar", 7).max_len);
    try testing.expectEqual(@as(?u32, 40), typmodOf("_varchar", 44).max_len);
    // every array type as its element type
    try testing.expectEqual(@as(?u32, 3), typmodOf("_timestamptz", 3).precision);
    try testing.expectEqual(@as(?u32, 8), typmodOf("_bit", 8).max_len);
    try testing.expectEqual(Typmod{}, typmodOf("_", 8));
    // numeric(12,2): ((12 << 16) | 2) + 4
    const n = typmodOf("numeric", (12 << 16 | 2) + 4);
    try testing.expectEqual(@as(?u32, 12), n.precision);
    try testing.expectEqual(@as(?i32, 2), n.scale);
    // numeric(5,-2) (PostgreSQL 15): the scale field is 11-bit signed
    const neg = typmodOf("numeric", (5 << 16 | (0x800 - 2)) + 4);
    try testing.expectEqual(@as(?u32, 5), neg.precision);
    try testing.expectEqual(@as(?i32, -2), neg.scale);
    // timestamp(3), time(0)
    try testing.expectEqual(@as(?u32, 3), typmodOf("timestamptz", 3).precision);
    try testing.expectEqual(@as(?u32, 0), typmodOf("time", 0).precision);
    // interval(2); interval day to hour without a precision
    try testing.expectEqual(@as(?u32, 2), typmodOf("interval", (0x0c00 << 16) | 2).precision);
    try testing.expectEqual(@as(?u32, null), typmodOf("interval", @bitCast(@as(u32, (0x0c00 << 16) | 0xffff))).precision);
    // no modifier, and a type whose modifier means nothing here
    try testing.expectEqual(Typmod{}, typmodOf("varchar", -1));
    try testing.expectEqual(Typmod{}, typmodOf("numeric", -1));
    try testing.expectEqual(Typmod{}, typmodOf("text", 44));
}

test "no-panic 2026-12-22: an array type name of any number of underscores" {
    const n = 4 << 20;
    const name = try testing.allocator.alloc(u8, n + "varchar".len);
    defer testing.allocator.free(name);
    @memset(name[0..n], '_');
    @memcpy(name[n..], "varchar");
    try testing.expectEqual(@as(?u32, 40), typmodOf(name, 44).max_len);
    // every family is read by the element's name, not by the array's
    try testing.expectEqual(@as(?u32, 12), typmodOf("_numeric", (12 << 16 | 2) + 4).precision);
    try testing.expectEqual(@as(?u32, 2), typmodOf("_interval", 2).precision);
}

test "serial defaults" {
    try testing.expect(isSerialDefault("nextval('customer_id_seq'::regclass)"));
    try testing.expect(!isSerialDefault("0"));
    try testing.expect(!isSerialDefault(null));
}

test "names: schema-qualified or not" {
    try testing.expectEqualDeep(Name{ .schema = "sales", .name = "invoice" }, Name.parse("sales.invoice"));
    try testing.expectEqualDeep(Name{ .name = "invoice" }, Name.parse("invoice"));
}

fn row(name: []const u8, contype: u8, col: ?[]const u8, ref_col: ?[]const u8) ConstraintRow {
    return .{
        .name = name,
        .contype = contype,
        .column = col,
        .ref_schema = if (contype == 'f') "public" else null,
        .ref_table = if (contype == 'f') "target" else null,
        .ref_column = ref_col,
        .on_update = 'a',
        .on_delete = if (contype == 'f') 'c' else ' ',
        .deferrable = false,
        .deferred = false,
        .validated = true,
        .definition = "def",
        .comment = if (contype == 'c') "why" else null,
    };
}

test "constraint rows group by constraint, columns in key order" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var b: ConstraintBuilder = .{ .arena = arena.allocator() };
    // as the query orders them: primary key, unique, foreign keys, checks
    try b.add(row("t_pkey", 'p', "a", null));
    try b.add(row("t_pkey", 'p', "b", null));
    try b.add(row("t_u", 'u', "c", null));
    try b.add(row("fk_ab", 'f', "a", "x"));
    try b.add(row("fk_ab", 'f', "b", "y"));
    try b.add(row("fk_c", 'f', "c", "z"));
    try b.add(row("ck_any", 'c', null, null)); // a check over no column
    try b.add(row("ck_c", 'c', "c", null));
    try b.add(row("ex", 'x', "c", null));
    try b.add(row("ex", 'x', "d", null));
    try b.add(row("t_c_not_null", 'n', "c", null)); // not a kind this module reports
    const cs = try b.finish();
    try testing.expectEqual(@as(usize, 7), cs.len);
    try testing.expectEqual(ConstraintKind.exclusion, cs[6].kind);
    try testing.expectEqual(@as(usize, 2), cs[6].columns.len);
    try testing.expectEqualStrings("d", cs[6].columns[1]);
    try testing.expect(cs[6].references == null);
    try testing.expectEqual(ConstraintKind.primary_key, cs[0].kind);
    try testing.expectEqual(@as(usize, 2), cs[0].columns.len);
    try testing.expectEqualStrings("b", cs[0].columns[1]);
    try testing.expect(cs[0].references == null);
    try testing.expectEqualStrings("c", cs[1].columns[0]);
    // two foreign keys in a row: their columns do not run together
    try testing.expectEqual(@as(usize, 2), cs[2].columns.len);
    try testing.expectEqualStrings("y", cs[2].references.?.columns[1]);
    try testing.expectEqual(Action.cascade, cs[2].references.?.on_delete);
    try testing.expectEqual(Action.no_action, cs[2].references.?.on_update);
    try testing.expectEqual(@as(usize, 1), cs[3].columns.len);
    try testing.expectEqualStrings("z", cs[3].references.?.columns[0]);
    try testing.expectEqual(@as(usize, 0), cs[4].columns.len);
    try testing.expectEqualStrings("c", cs[5].columns[0]);
    try testing.expectEqualStrings("why", cs[5].comment.?);
    try testing.expect(cs[2].comment == null);
}

test "table lookups: primary key, a single-column link, an ambiguous one" {
    const cols = [_]Column{};
    const ab = [_][]const u8{ "a", "b" };
    const a = [_][]const u8{"a"};
    const c = [_][]const u8{"c"};
    const ref: Reference = .{ .schema = "public", .table = "x", .columns = &a, .on_update = .no_action, .on_delete = .no_action };
    const base: Constraint = .{ .name = "", .kind = .check, .columns = &.{}, .definition = "", .deferrable = false, .initially_deferred = false, .validated = true };
    var cons = [_]Constraint{ base, base, base, base };
    cons[0].name = "pk";
    cons[0].kind = .primary_key;
    cons[0].columns = &ab;
    cons[1].name = "fk1";
    cons[1].kind = .foreign_key;
    cons[1].columns = &a;
    cons[1].references = ref;
    cons[2].name = "fk2";
    cons[2].kind = .foreign_key;
    cons[2].columns = &c;
    cons[2].references = ref;
    cons[3].name = "fk3";
    cons[3].kind = .foreign_key;
    cons[3].columns = &c;
    cons[3].references = ref;
    const t: Table = .{ .schema = "public", .name = "t", .kind = .table, .comment = null, .columns = &cols, .constraints = &cons };
    // a composite key: neither column alone is the key
    try testing.expect(!t.isPrimaryKey("a"));
    try testing.expectEqualStrings("pk", t.primaryKey().?.name);
    try testing.expectEqualStrings("fk1", t.foreignKeyOn("a").?.name);
    // two foreign keys on one column: no single answer
    try testing.expect(t.foreignKeyOn("c") == null);
    try testing.expect(t.foreignKeyOn("b") == null);
    try testing.expectEqualStrings("fk2", t.constraint("fk2").?.name);
}

// ── deterministic fuzz driver (PGCATALOG_FUZZ): constraint rows ──────────────
//
// Harness `pgcatalog-constraints`: rows of `constraints_sql` as the query
// orders them (by kind, name, key position; one row per key column, a check
// over no column has one row with a null column) are generated from a model
// of the constraints they describe, plus constraints of a kind the module
// does not report. The builder must return exactly the model's reportable
// constraints in order -- kind, name, columns in key order, a foreign key's
// target and actions, flags, definition -- and the `Table` lookups over the
// result must agree with a scan of the model.

const fz = @import("fuzz_test.zig");
const CMark = fz.Marker(enum { primary_key, unique, foreign_key, check, exclusion, unknown_kind, check_without_column, multi_column, same_name_two_kinds, null_ref_schema, lookups_unique_fk });

const ModelCon = struct {
    name: []const u8,
    kind: ConstraintKind,
    columns: []const []const u8,
    ref_schema: []const u8,
    ref_table: []const u8,
    ref_columns: []const []const u8,
    on_update: Action,
    on_delete: Action,
    definition: []const u8,
    deferrable: bool,
    deferred: bool,
    validated: bool,
};

fn actionOfChar(c: u8) Action {
    return switch (c) {
        'r' => .restrict,
        'c' => .cascade,
        'n' => .set_null,
        'd' => .set_default,
        else => .no_action,
    };
}

fn fuzzConstraints(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // The first draw is raw bytes: they seed the flags and characters.
    var raw: [16]u8 = undefined;
    const raw_len = src.slice(&raw);

    var b: ConstraintBuilder = .{ .arena = arena };
    var model: std.ArrayList(ModelCon) = .empty;
    const kinds = "pufcxn";
    var prev_name: []const u8 = "";
    var prev_type: u8 = 0;
    const n_cons = src.index(7);
    for (0..n_cons) |i| {
        const contype = kinds[@intCast(src.value(u64) % kinds.len)];
        // consecutive constraints with one name only when their kinds differ
        // (the query's order makes equal (kind, name) pairs one constraint)
        var name: []const u8 = try arena.print("n{d}", .{i});
        if (i > 0 and src.index(3) == 0 and contype != prev_type and contype != 'n' and prev_type != 'n') {
            name = prev_name;
            CMark.mark(.same_name_two_kinds);
        }
        prev_name = name;
        prev_type = contype;
        const ncols: usize = switch (contype) {
            'c' => src.index(3),
            'n' => 1,
            else => 1 + src.index(3),
        };
        var cols: std.ArrayList([]const u8) = .empty;
        var refs: std.ArrayList([]const u8) = .empty;
        const on_update = "arcnd?"[src.index(6)];
        const on_delete = "arcnd?"[src.index(6)];
        const null_schema = src.index(5) == 0;
        const flags = if (raw_len > 0) raw[i % raw_len] else 0;
        const row_flags: [3]bool = .{ flags & 1 != 0, flags & 2 != 0, flags & 4 != 0 };
        const definition = try arena.print("def{d}", .{i});
        const rows = @max(ncols, 1);
        for (0..rows) |k| {
            const col: ?[]const u8 = if (ncols == 0) null else try arena.print("c{d}", .{k});
            const ref_col: ?[]const u8 = if (contype == 'f' and src.index(8) != 0) try arena.print("r{d}", .{k}) else null;
            if (col) |c| try cols.append(arena, c);
            if (ref_col) |c| try refs.append(arena, c);
            try b.add(.{
                .name = name,
                .contype = contype,
                .column = col,
                .ref_schema = if (contype == 'f' and !null_schema) "refs" else null,
                .ref_table = if (contype == 'f') "tbl" else null,
                .ref_column = ref_col,
                .on_update = on_update,
                .on_delete = on_delete,
                .deferrable = row_flags[0],
                .deferred = row_flags[1],
                .validated = row_flags[2],
                .definition = definition,
            });
        }
        const kind: ConstraintKind = switch (contype) {
            'p' => .primary_key,
            'u' => .unique,
            'f' => .foreign_key,
            'c' => .check,
            'x' => .exclusion,
            else => {
                CMark.mark(.unknown_kind);
                continue;
            },
        };
        switch (kind) {
            .primary_key => CMark.mark(.primary_key),
            .unique => CMark.mark(.unique),
            .foreign_key => CMark.mark(.foreign_key),
            .check => CMark.mark(.check),
            .exclusion => CMark.mark(.exclusion),
        }
        if (kind == .check and ncols == 0) CMark.mark(.check_without_column);
        if (ncols > 1) CMark.mark(.multi_column);
        if (kind == .foreign_key and null_schema) CMark.mark(.null_ref_schema);
        try model.append(arena, .{
            .name = name,
            .kind = kind,
            .columns = cols.items,
            .ref_schema = if (null_schema) "" else "refs",
            .ref_table = "tbl",
            .ref_columns = refs.items,
            .on_update = actionOfChar(on_update),
            .on_delete = actionOfChar(on_delete),
            .definition = definition,
            .deferrable = row_flags[0],
            .deferred = row_flags[1],
            .validated = row_flags[2],
        });
    }
    const got = try b.finish();
    if (got.len != model.items.len) return error.ConstraintCount;
    for (got, model.items) |g, m| {
        if (g.kind != m.kind or !std.mem.eql(u8, g.name, m.name)) return error.ConstraintIdentity;
        if (g.columns.len != m.columns.len) return error.ColumnCount;
        for (g.columns, m.columns) |x, y| if (!std.mem.eql(u8, x, y)) return error.ColumnOrder;
        if (!std.mem.eql(u8, g.definition, m.definition)) return error.Definition;
        if (g.deferrable != m.deferrable or g.initially_deferred != m.deferred or g.validated != m.validated) return error.Flags;
        if (m.kind == .foreign_key) {
            const r = g.references orelse return error.ForeignKeyWithoutTarget;
            if (!std.mem.eql(u8, r.schema, m.ref_schema) or !std.mem.eql(u8, r.table, m.ref_table)) return error.ReferenceTarget;
            if (r.on_update != m.on_update or r.on_delete != m.on_delete) return error.ReferenceActions;
            if (r.columns.len != m.ref_columns.len) return error.ReferenceColumnCount;
            for (r.columns, m.ref_columns) |x, y| if (!std.mem.eql(u8, x, y)) return error.ReferenceColumnOrder;
        } else if (g.references != null) return error.TargetOnANonForeignKey;
    }

    // the Table lookups against a scan of the model
    var column_list: [3]Column = undefined;
    const col_names = [_][]const u8{ "c0", "c1", "c2" };
    for (&column_list, 0..) |*c, i| c.* = .{ .position = @intCast(i + 1), .name = col_names[i], .type_name = "t", .base_type_name = "t", .type_text = "t", .type_kind = .base, .is_array = false, .typmod = .{}, .not_null = false, .default_expr = null, .identity = .none, .serial = false, .generated_expr = null, .comment = null, .collation = null, .domain_base = null };
    const t: Table = .{ .schema = "s", .name = "t", .kind = .table, .comment = null, .columns = &column_list, .constraints = got };
    for ([_][]const u8{ "c0", "c1", "c2", "zz" }) |probe| {
        var fks: usize = 0;
        var which: ?usize = null;
        for (model.items, 0..) |m, i| if (m.kind == .foreign_key and m.columns.len == 1 and std.mem.eql(u8, m.columns[0], probe)) {
            fks += 1;
            which = i;
        };
        const fk = t.foreignKeyOn(probe);
        if (fks == 1) {
            if (fk == null or !std.mem.eql(u8, fk.?.name, model.items[which.?].name)) return error.ForeignKeyOn;
            CMark.mark(.lookups_unique_fk);
        } else if (fk != null) return error.ForeignKeyOnAmbiguous;
        var pk_first: ?usize = null;
        for (model.items, 0..) |m, i| if (m.kind == .primary_key and pk_first == null) {
            pk_first = i;
        };
        const is_pk = if (pk_first) |i| model.items[i].columns.len == 1 and std.mem.eql(u8, model.items[i].columns[0], probe) else false;
        if (t.isPrimaryKey(probe) != is_pk) return error.IsPrimaryKey;
        const has_col = !std.mem.eql(u8, probe, "zz");
        if ((t.column(probe) != null) != has_col) return error.ColumnLookup;
    }
    const pk = t.primaryKey();
    var first_pk: ?usize = null;
    for (model.items, 0..) |m, i| if (m.kind == .primary_key and first_pk == null) {
        first_pk = i;
    };
    if ((pk == null) != (first_pk == null)) return error.PrimaryKeyPresence;
    if (pk) |p| if (!std.mem.eql(u8, p.name, model.items[first_pk.?].name)) return error.PrimaryKeyIdentity;
    for (model.items) |m| {
        const c = t.constraint(m.name) orelse return error.ConstraintByName;
        if (!std.mem.eql(u8, c.name, m.name)) return error.ConstraintByName;
    }
}

fn fuzzConstraintsSmith(_: void, smith: *testing.Smith) !void {
    try fuzzConstraints(testing.Smith, smith, testing.allocator);
}

test "fuzz: constraint rows group into the constraints they describe" {
    try testing.fuzz({}, fuzzConstraintsSmith, .{});
}

test "fuzz driver: PGCATALOG_FUZZ (constraints)" {
    try fz.fuzz_driver.run(fuzzConstraints, .{ .prefix = "PGCATALOG_FUZZ", .name = "pgcatalog-constraints" });
}

test "fuzz harness: constraints, 500 seeds, reaches every label" {
    try CMark.reach(fuzzConstraints, "pgcatalog-constraints", 500);
}
