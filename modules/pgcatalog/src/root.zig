// SPDX-License-Identifier: MIT

//! pgcatalog — what a PostgreSQL database says about its own tables, read
//! from the system catalog over `pg`: the tables and views a role can see,
//! a table's columns (type with its modifiers, nullability, default,
//! identity / serial / generated, comment, collation, enum labels, domain
//! base), its primary key, unique, foreign-key and check constraints (multi-
//! column, with the referential actions), the table comment, the database's
//! encoding and text rules, and the server's collation for a locale.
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
    .doc = "PostgreSQL catalog introspection over pg: tables and views, columns with type modifiers, defaults, identity/serial/generated, comments, collations, enum labels; primary key, unique, foreign-key (multi-column, actions) and check constraints; database encoding and text rules, the collation for a locale; SQLAlchemy Inspector as the model",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    // Each call runs a few queries on the connection it is given; it keeps
    // no state of its own. pg's connections are single-owner.
    .concurrency = .reentrant,
    .model_after = "SQLAlchemy Inspector, PostgreSQL dialect (get_columns, get_pk_constraint, get_foreign_keys, get_unique_constraints, get_check_constraints, get_table_comment, get_enums); psql \\d for the catalog queries' meaning",
    .deps = .{"pg"}, // pg: the connection the catalog is read over
};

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
    /// `GENERATED ALWAYS AS (expr) STORED`: the expression.
    generated_expr: ?[]const u8,
    comment: ?[]const u8,
    /// The column's collation when it is not the type's default (a
    /// `COLLATE` in the column definition), quoted as SQL writes it.
    collation: ?[]const u8,
    /// An enum column's labels, in the type's order.
    enum_labels: []const []const u8 = &.{},
    /// A domain column: the type the domain is over, as SQL writes it.
    domain_base: ?[]const u8,

    /// The server fills the value in when the insert gives none.
    pub fn hasServerValue(c: *const Column) bool {
        return c.default_expr != null or c.identity != .none or c.generated_expr != null;
    }
};

pub const ConstraintKind = enum { primary_key, unique, foreign_key, check };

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
};

pub const Table = struct {
    schema: []const u8,
    name: []const u8,
    kind: RelKind,
    comment: ?[]const u8,
    /// In `position` order.
    columns: []const Column,
    /// Primary key first, then unique, foreign-key and check constraints,
    /// each kind by name.
    constraints: []const Constraint,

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
    /// `describe`: the name does not resolve, or the role may not see it.
    NoSuchTable,
    /// The server answered a catalog query with no row where one is certain.
    NoRow,
};

// ── describe ──────────────────────────────────────────────────────────────────

/// The relation `name` names, resolved by the server (`to_regclass`): its
/// oid, schema, name, kind and comment.
const rel_sql =
    \\SELECT c.oid::text, n.nspname, c.relname, c.relkind, obj_description(c.oid, 'pg_class')
    \\FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    \\WHERE c.oid = to_regclass(CASE WHEN $1::text IS NULL THEN quote_ident($2)
    \\                          ELSE quote_ident($1) || '.' || quote_ident($2) END)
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
    \\       bt.typname
    \\FROM pg_attribute a
    \\JOIN pg_type t ON t.oid = a.atttypid
    \\LEFT JOIN pg_type bt ON bt.oid = CASE WHEN t.typtype = 'd' THEN t.typbasetype END
    \\LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    \\LEFT JOIN pg_collation co ON co.oid = a.attcollation
    \\LEFT JOIN pg_namespace cn ON cn.oid = co.collnamespace
    \\WHERE a.attrelid = $1::oid AND a.attnum > 0 AND NOT a.attisdropped
    \\ORDER BY a.attnum
;

/// Enum labels of the enum columns (a domain over an enum included).
const enums_sql =
    \\SELECT a.attnum, e.enumlabel
    \\FROM pg_attribute a
    \\JOIN pg_type t ON t.oid = a.atttypid
    \\JOIN pg_enum e ON e.enumtypid = CASE WHEN t.typtype = 'd' THEN t.typbasetype ELSE t.oid END
    \\WHERE a.attrelid = $1::oid AND a.attnum > 0 AND NOT a.attisdropped
    \\ORDER BY a.attnum, e.enumsortorder
;

/// One row per constraint column (one row with no column for a check over
/// none). `contype` 'n' (NOT NULL, PostgreSQL 18) and 'x' (exclusion) are
/// left out: nullability is the column's, exclusion is not a key.
const constraints_sql =
    \\SELECT c.conname, c.contype, a.attname, fn.nspname, fc.relname, fa.attname,
    \\       c.confupdtype, c.confdeltype, c.condeferrable, c.condeferred, c.convalidated,
    \\       pg_get_constraintdef(c.oid)
    \\FROM pg_constraint c
    \\LEFT JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum, ord) ON true
    \\LEFT JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
    \\LEFT JOIN pg_attribute fa ON fa.attrelid = c.confrelid AND fa.attnum = c.confkey[k.ord]
    \\LEFT JOIN pg_class fc ON fc.oid = c.confrelid
    \\LEFT JOIN pg_namespace fn ON fn.oid = fc.relnamespace
    \\WHERE c.conrelid = $1::oid AND c.contype IN ('p', 'u', 'f', 'c')
    \\ORDER BY CASE c.contype WHEN 'p' THEN 0 WHEN 'u' THEN 1 WHEN 'f' THEN 2 ELSE 3 END, c.conname, k.ord
;

/// The table (or view) `name` with its columns and constraints; every
/// string in `arena`. `error.NoSuchTable` when the name does not resolve
/// (or the role may not see it).
pub fn describe(conn: *Conn, arena: Allocator, name: Name) Error!Table {
    var found: ?Table = null;
    var oid: []const u8 = "";
    {
        var rows = try conn.query(rel_sql, .{ .values = &.{ name.schema, name.name } });
        defer rows.deinit();
        while (try rows.next()) |r| {
            if (found != null) continue;
            oid = try dupe(arena, r.get(0));
            found = .{
                .schema = try dupe(arena, r.get(1)),
                .name = try dupe(arena, r.get(2)),
                .kind = .of(char(r.get(3))),
                .comment = try dupeOpt(arena, r.get(4)),
                .columns = &.{},
                .constraints = &.{},
            };
        }
    }
    var t = found orelse return error.NoSuchTable;

    var cols: std.ArrayList(Column) = .empty;
    {
        var rows = try conn.query(columns_sql, .{ .values = &.{oid} });
        defer rows.deinit();
        while (try rows.next()) |r| {
            const type_name = try dupe(arena, r.get(2));
            const kind: TypeKind = .of(char(r.get(5)));
            const typmod_raw = int(i32, r.get(4)) orelse -1;
            // a domain's modifier is the domain's own (`typtypmod`), read
            // by its base type's name
            const base_name: []const u8 = if (r.get(14)) |b| try dupe(arena, b) else type_name;
            try cols.append(arena, .{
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
            });
        }
    }
    t.columns = cols.items;
    try readEnums(conn, arena, oid, cols.items);
    t.constraints = try readConstraints(conn, arena, oid);
    return t;
}

fn readEnums(conn: *Conn, arena: Allocator, oid: []const u8, cols: []Column) !void {
    var rows = try conn.query(enums_sql, .{ .values = &.{oid} });
    defer rows.deinit();
    var cur: ?*Column = null;
    var labels: std.ArrayList([]const u8) = .empty;
    while (try rows.next()) |r| {
        const pos = int(u16, r.get(0)) orelse continue;
        if (cur == null or cur.?.position != pos) {
            if (cur) |c| c.enum_labels = try labels.toOwnedSlice(arena);
            cur = null;
            for (cols) |*c| if (c.position == pos) {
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
};

fn readConstraints(conn: *Conn, arena: Allocator, oid: []const u8) ![]const Constraint {
    var rows = try conn.query(constraints_sql, .{ .values = &.{oid} });
    defer rows.deinit();
    var b: ConstraintBuilder = .{ .arena = arena };
    while (try rows.next()) |r| {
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
        });
    }
    return b.finish();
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
    \\                               ELSE quote_ident($1) || '.' || quote_ident($2) END)
    \\ORDER BY e.enumsortorder
;

/// The labels of enum type `name`, in its order; empty when the name is not
/// an enum type.
pub fn enumLabels(conn: *Conn, arena: Allocator, name: Name) Error![]const []const u8 {
    var rows = try conn.query(enum_type_sql, .{ .values = &.{ name.schema, name.name } });
    defer rows.deinit();
    var out: std.ArrayList([]const u8) = .empty;
    while (try rows.next()) |r| try out.append(arena, try dupe(arena, r.get(0)));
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

// `colllocale` is PostgreSQL 17's name for 15–16's `colliculocale`.
const collation_sql =
    \\SELECT quote_ident(n.nspname) || '.' || quote_ident(c.collname)
    \\FROM pg_collation c JOIN pg_namespace n ON n.oid = c.collnamespace
    \\WHERE c.collencoding IN (-1, (SELECT encoding FROM pg_database WHERE datname = current_database()))
    \\  AND (c.collname = $1::text || '-x-icu'
    \\    OR (c.collprovider = 'i' AND coalesce(to_jsonb(c)->>'colllocale', to_jsonb(c)->>'colliculocale') = $1)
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
/// seconds, bit lengths. Anything else (and -1, "no modifier") gives none.
pub fn typmodOf(type_name: []const u8, typmod: i32) Typmod {
    if (typmod < 0) return .{};
    const eq = std.mem.eql;
    if (eq(u8, type_name, "varchar") or eq(u8, type_name, "bpchar") or eq(u8, type_name, "_varchar") or eq(u8, type_name, "_bpchar")) {
        // VARHDRSZ (4) is added to the declared length
        return if (typmod >= 4) .{ .max_len = @intCast(typmod - 4) } else .{};
    }
    if (eq(u8, type_name, "numeric") or eq(u8, type_name, "_numeric")) {
        if (typmod < 4) return .{};
        const v: u32 = @intCast(typmod - 4);
        // the scale is an 11-bit signed field since PostgreSQL 15 (a
        // negative scale rounds to tens, hundreds…)
        const raw_scale: u32 = v & 0x7ff;
        const scale: i32 = if (raw_scale & 0x400 != 0) @as(i32, @intCast(raw_scale)) - 0x800 else @intCast(raw_scale);
        return .{ .precision = (v >> 16) & 0xffff, .scale = scale };
    }
    if (eq(u8, type_name, "bit") or eq(u8, type_name, "varbit")) return .{ .max_len = @intCast(typmod) };
    if (eq(u8, type_name, "timestamp") or eq(u8, type_name, "timestamptz") or
        eq(u8, type_name, "time") or eq(u8, type_name, "timetz"))
        return .{ .precision = @intCast(typmod) };
    if (eq(u8, type_name, "interval")) {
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

test "type modifiers: lengths, numeric precision and scale, seconds" {
    // varchar(40): 44; char(3): 7
    try testing.expectEqual(@as(?u32, 40), typmodOf("varchar", 44).max_len);
    try testing.expectEqual(@as(?u32, 3), typmodOf("bpchar", 7).max_len);
    try testing.expectEqual(@as(?u32, 40), typmodOf("_varchar", 44).max_len);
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
    try b.add(row("ex", 'x', "c", null)); // not a kind this module reports
    const cs = try b.finish();
    try testing.expectEqual(@as(usize, 6), cs.len);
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
