// SPDX-License-Identifier: MIT

//! The catalog functions over an in-memory `pg` transport (`pg.Config.dial`):
//! the server's side is a fixed byte string (the result of each query, in the
//! order the function sends them) and what the client writes is kept. These
//! tests cover what the client side does with the rows of every query:
//! reading the columns by position, the grouping, the defaults for NULLs, the
//! kinds, the first-row rules, and what goes to the server as a parameter. The
//! query texts themselves are checked against a live server by
//! `tools/interop.zig`. Expected values come from the meaning of the catalog
//! columns (PostgreSQL's system catalogs documentation: `pg_class.relkind`,
//! `pg_type.typtype`, `pg_constraint.confupdtype`, `pg_database.datlocprovider`)
//! and from the SPEC, written next to the rows that provoke them.

const std = @import("std");
const pg = @import("pg");
const root = @import("root.zig");

const testing = std.testing;
const Writer = std.Io.Writer;

inline fn msg(comptime tag: u8, comptime payload: []const u8) []const u8 {
    comptime {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        return &[_]u8{tag} ++ len ++ payload[0..payload.len].*;
    }
}

const trust_ok = msg('R', "\x00\x00\x00\x00") ++ msg('S', "client_encoding\x00UTF8\x00") ++
    msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
const parsed_bound = msg('1', "") ++ msg('2', "");

const Val = ?[]const u8;
const Row = []const Val;

inline fn field(comptime v: Val) []const u8 {
    comptime {
        const x = v orelse return "\xff\xff\xff\xff";
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, x.len, .big);
        return &(len ++ x[0..x.len].*);
    }
}

inline fn dataRow(comptime vals: Row) []const u8 {
    comptime {
        var body: []const u8 = &[_]u8{ @intCast(vals.len >> 8), @intCast(vals.len & 0xff) };
        for (vals) |v| body = body ++ field(v);
        return msg('D', body);
    }
}

inline fn rowDesc(comptime n: usize) []const u8 {
    comptime {
        var body: []const u8 = &[_]u8{ @intCast(n >> 8), @intCast(n & 0xff) };
        for (0..n) |i| {
            body = body ++ std.fmt.comptimePrint("c{d}", .{i}) ++ "\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x00" ++
                "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
        }
        return msg('T', body);
    }
}

/// The reply to one query of `ncols` text columns with these rows.
inline fn result(comptime ncols: usize, comptime rows: []const Row) []const u8 {
    comptime {
        var out: []const u8 = parsed_bound ++ rowDesc(ncols);
        for (rows) |r| out = out ++ dataRow(r);
        return out ++ msg('C', std.fmt.comptimePrint("SELECT {d}\x00", .{rows.len})) ++ msg('Z', "I");
    }
}

const Pipe = struct {
    gpa: std.mem.Allocator,
    server: std.Io.Reader,
    client: Writer = undefined,
    written: std.ArrayList(u8) = .empty,

    const vtable: pg.conn.Transport.VTable = .{ .close = close };

    fn deinit(p: *Pipe) void {
        p.written.deinit(p.gpa);
    }

    fn dial(ctx: ?*anyopaque, _: std.Io, _: pg.conn.DialTarget, _: []u8, write_buffer: []u8) pg.conn.DialError!pg.conn.Transport {
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        p.client = .{ .buffer = write_buffer, .vtable = &.{ .drain = drain } };
        return .{ .reader = &p.server, .writer = &p.client, .ctx = p, .vtable = &vtable };
    }

    fn close(_: ?*anyopaque, _: std.Io) void {}

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const p: *Pipe = @fieldParentPtr("client", w);
        p.written.appendSlice(p.gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            p.written.appendSlice(p.gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| p.written.appendSlice(p.gpa, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    fn count(p: *const Pipe, needle: []const u8) usize {
        return std.mem.count(u8, p.written.items, needle);
    }
};

fn open(p: *Pipe, cfg: *pg.Config) !*pg.conn.Conn {
    cfg.* = .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "u", .tls = .{ .mode = .disable }, .dial = .{ .ctx = p, .dial = Pipe.dial } };
    var diag: pg.conn.Diagnostic = .{};
    return pg.conn.connect(testing.allocator, testing.io, cfg, &diag);
}

fn eq(comptime T: type, want: T, got: T) !void {
    try testing.expectEqual(want, got);
}

// ── describe ──────────────────────────────────────────────────────────────────

// numeric(12,2): ((12 << 16) | 2) + 4 = 786438
const numeric_12_2 = "786438";

const describe_rel =
    // the relation, its privileges (select, insert, update, delete, xmin): a
    // second row would be ignored
    result(10, &.{
        &.{ "16385", "sales", "customer", "r", "The customers", "t", "f", "f", "t", "f" },
        &.{ "999", "other", "ignored", "v", null, "f", "t", "f", "t", null },
    });
const describe_details =
    // attnum, attname, typname, format_type, typmod, typtype, is array, not null, default,
    // identity, generated, comment, collation, domain base, base typname,
    // privileges (select, insert, update), array element typname
    result(20, &.{
        &.{ "1", "id", "int4", "integer", "-1", "b", "f", "t", "nextval('customer_id_seq'::regclass)", "", null, null, null, null, null, "t", "f", "f", null, "16385" },
        &.{ "2", "name", "varchar", "character varying(40)", "44", "b", "f", "t", null, "", null, "Full name", "pg_catalog.\"cs-CZ-x-icu\"", null, null, "t", "t", "t", null, "16385" },
        &.{ "3", "price", "numeric", "numeric(12,2)", numeric_12_2, "b", "f", "f", "0", "", null, null, null, null, null, "f", "t", "f", null, "16385" },
        &.{ "5", "state", "mood", "mood", "-1", "e", "f", "f", null, "", null, null, null, null, null, "f", "f", "t", null, "16385" },
        &.{ "6", "amount", "money_d", "money_d", numeric_12_2, "d", "f", "f", null, "", null, null, null, "numeric(12,2)", "numeric", "t", "t", "t", null, "16385" },
        &.{ "7", "seq", "int8", "bigint", "-1", "b", "f", "t", null, "a", null, null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "8", "seq2", "int8", "bigint", "-1", "b", "f", "t", null, "d", null, null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "9", "double", "int4", "integer", "-1", "b", "f", "f", null, "", "(id * 2)", null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "10", "tags", "_text", "text[]", "-1", "b", "t", "f", null, "", null, null, null, null, null, "t", "t", "t", "text", "16385" },
        &.{ "11", "pt", "point_t", "point_t", "-1", "c", "f", "f", null, "", null, null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "12", "any", "anyelement", "anyelement", "-1", "p", "f", "f", null, "", null, null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "13", "rng", "int4range", "int4range", "-1", "r", "f", "f", null, "", null, null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "14", "mrng", "int4multirange", "int4multirange", "-1", "m", "f", "f", null, "", null, null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "15", "weird", "w", "w", "-1", "x", "f", "f", null, "", null, null, null, null, null, "t", "t", "t", null, "16385" },
        &.{ "16", "level", "lvl", "lvl", "-1", "e", "f", "f", null, "", null, null, null, null, null, "t", "t", "t", null, "16385" },
    }) ++
    // enum labels: attnum, label (ordered by attnum, label order); one for a column
    // that is not listed
    result(3, &.{
        &.{ "5", "new", "16385" },
        &.{ "5", "open", "16385" },
        &.{ "5", "closed", "16385" },
        &.{ "99", "zz", "16385" },
        &.{ "16", "lo", "16385" },
        &.{ "16", "hi", "16385" },
    }) ++
    // constraints: name, contype, column, ref schema, ref table, ref column,
    // confupdtype, confdeltype, deferrable, deferred, validated, definition,
    // comment
    result(14, &.{
        &.{ "customer_pkey", "p", "id", null, null, null, " ", " ", "f", "f", "t", "PRIMARY KEY (id)", null, "16385" },
        &.{ "customer_name_key", "u", "name", null, null, null, " ", " ", "t", "t", "f", "UNIQUE (name)", null, "16385" },
        &.{ "fk_one", "f", "id", "public", "region", "rid", "r", "n", "t", "f", "t", "FOREIGN KEY (id) REFERENCES region(rid)", null, "16385" },
        &.{ "price_ck", "c", "price", null, null, null, " ", " ", "f", "f", "t", "CHECK ((price >= (0)::numeric))", "A price is not negative", "16385" },
        &.{ "excl", "x", "name", null, null, null, " ", " ", "f", "f", "t", "EXCLUDE", null, "16385" },
    });

const describe_script = trust_ok ++ describe_rel ++ describe_details;

test "describe: the relation, then its columns, enum labels and constraints, each from its own query" {
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(describe_script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const t = try root.describe(c, arena.allocator(), .{ .schema = "sales", .name = "customer" });

    try testing.expectEqualStrings("sales", t.schema);
    try testing.expectEqualStrings("customer", t.name);
    try testing.expectEqual(root.RelKind.table, t.kind);
    try testing.expectEqualStrings("The customers", t.comment.?);
    try testing.expectEqual(@as(usize, 15), t.columns.len);

    // the name and the oid went to the server as parameters, the oid to each of the three queries after
    try testing.expectEqual(@as(usize, 1), p.count("sales"));
    try testing.expectEqual(@as(usize, 3), p.count("16385"));
    try testing.expectEqual(@as(usize, 0), p.count("999"));

    // a serial integer key
    const id = t.columns[0];
    try testing.expectEqual(@as(u16, 1), id.position);
    try testing.expectEqualStrings("id", id.name);
    try testing.expectEqualStrings("int4", id.type_name);
    try testing.expectEqualStrings("int4", id.base_type_name);
    try testing.expectEqualStrings("integer", id.type_text);
    try testing.expectEqual(root.TypeKind.base, id.type_kind);
    try testing.expect(!id.is_array);
    try testing.expectEqual(root.Typmod{}, id.typmod);
    try testing.expect(id.not_null);
    try testing.expectEqualStrings("nextval('customer_id_seq'::regclass)", id.default_expr.?);
    try testing.expectEqual(root.Identity.none, id.identity);
    try testing.expect(id.serial);
    try testing.expect(id.generated_expr == null and id.comment == null and id.collation == null and id.domain_base == null);
    try testing.expectEqual(@as(usize, 0), id.enum_labels.len);
    try testing.expect(id.hasServerValue());

    // varchar(40) with a comment and a column collation; no server value
    const name = t.columns[1];
    try testing.expectEqual(@as(u16, 2), name.position);
    try testing.expectEqual(@as(?u32, 40), name.typmod.max_len);
    try testing.expectEqualStrings("character varying(40)", name.type_text);
    try testing.expectEqualStrings("Full name", name.comment.?);
    try testing.expectEqualStrings("pg_catalog.\"cs-CZ-x-icu\"", name.collation.?);
    try testing.expect(name.default_expr == null and !name.serial and !name.hasServerValue());
    try testing.expect(name.not_null);

    // numeric(12,2) with a plain default
    const price = t.columns[2];
    try testing.expectEqual(@as(?u32, 12), price.typmod.precision);
    try testing.expectEqual(@as(?i32, 2), price.typmod.scale);
    try testing.expectEqualStrings("0", price.default_expr.?);
    try testing.expect(!price.serial and !price.not_null and price.hasServerValue());

    // a dropped column leaves a gap in the positions; an enum's labels in the order given
    const state = t.columns[3];
    try testing.expectEqual(@as(u16, 5), state.position);
    try testing.expectEqual(root.TypeKind.@"enum", state.type_kind);
    try testing.expectEqual(@as(usize, 3), state.enum_labels.len);
    try testing.expectEqualStrings("new", state.enum_labels[0]);
    try testing.expectEqualStrings("open", state.enum_labels[1]);
    try testing.expectEqualStrings("closed", state.enum_labels[2]);
    // a label of a column that is not listed is dropped; the next enum column starts clean
    const level = t.columns[14];
    try testing.expectEqual(@as(u16, 16), level.position);
    try testing.expectEqual(@as(usize, 2), level.enum_labels.len);
    try testing.expectEqualStrings("lo", level.enum_labels[0]);
    try testing.expectEqualStrings("hi", level.enum_labels[1]);
    for (t.columns[4..14]) |col| try testing.expectEqual(@as(usize, 0), col.enum_labels.len);

    // a domain: stored as its base type, with the domain's own modifier
    const amount = t.columns[4];
    try testing.expectEqual(root.TypeKind.domain, amount.type_kind);
    try testing.expectEqualStrings("money_d", amount.type_name);
    try testing.expectEqualStrings("numeric", amount.base_type_name);
    try testing.expectEqualStrings("numeric(12,2)", amount.domain_base.?);
    try testing.expectEqual(@as(?u32, 12), amount.typmod.precision);
    try testing.expectEqual(@as(?i32, 2), amount.typmod.scale);

    // identity kinds, generated, arrays and the other type kinds (pg_type.typtype)
    try testing.expectEqual(root.Identity.always, t.columns[5].identity);
    try testing.expect(t.columns[5].hasServerValue() and t.columns[5].default_expr == null);
    try testing.expectEqual(root.Identity.by_default, t.columns[6].identity);
    try testing.expect(t.columns[6].hasServerValue());
    try testing.expectEqualStrings("(id * 2)", t.columns[7].generated_expr.?);
    try testing.expect(t.columns[7].default_expr == null and t.columns[7].hasServerValue());
    try testing.expect(t.columns[8].is_array);
    try testing.expectEqualStrings("_text", t.columns[8].type_name);
    try testing.expectEqualStrings("text", t.columns[8].element_type_name.?);
    try testing.expect(t.columns[7].element_type_name == null);
    try testing.expectEqual(root.TypeKind.composite, t.columns[9].type_kind);
    try testing.expectEqual(root.TypeKind.pseudo, t.columns[10].type_kind);
    try testing.expectEqual(root.TypeKind.range, t.columns[11].type_kind);
    try testing.expectEqual(root.TypeKind.multirange, t.columns[12].type_kind);
    try testing.expectEqual(root.TypeKind.other, t.columns[13].type_kind);
    try testing.expect(t.columns[4].identity == .none and !t.columns[4].hasServerValue());

    // the lookups by name
    try testing.expectEqualStrings("price", t.column("price").?.name);
    try testing.expect(t.column("nope") == null);

    // five constraints, the exclusion constraint last
    try testing.expectEqual(@as(usize, 5), t.constraints.len);
    const pk = t.constraints[0];
    try testing.expectEqual(root.ConstraintKind.primary_key, pk.kind);
    try testing.expectEqualStrings("customer_pkey", pk.name);
    try testing.expectEqual(@as(usize, 1), pk.columns.len);
    try testing.expectEqualStrings("id", pk.columns[0]);
    try testing.expectEqualStrings("PRIMARY KEY (id)", pk.definition);
    try testing.expect(!pk.deferrable and !pk.initially_deferred and pk.validated);
    try testing.expect(pk.references == null);
    const uq = t.constraints[1];
    try testing.expectEqual(root.ConstraintKind.unique, uq.kind);
    try testing.expect(uq.deferrable and uq.initially_deferred and !uq.validated);
    const fk = t.constraints[2];
    try testing.expectEqual(root.ConstraintKind.foreign_key, fk.kind);
    try testing.expect(fk.deferrable and !fk.initially_deferred and fk.validated);
    try testing.expectEqualStrings("public", fk.references.?.schema);
    try testing.expectEqualStrings("region", fk.references.?.table);
    try testing.expectEqualStrings("rid", fk.references.?.columns[0]);
    try testing.expectEqual(root.Action.restrict, fk.references.?.on_update);
    try testing.expectEqual(root.Action.set_null, fk.references.?.on_delete);
    const ck = t.constraints[3];
    try testing.expectEqual(root.ConstraintKind.check, ck.kind);
    try testing.expectEqualStrings("CHECK ((price >= (0)::numeric))", ck.definition);
    try testing.expectEqualStrings("price", ck.columns[0]);
    try testing.expect(t.isPrimaryKey("id") and !t.isPrimaryKey("name"));
    try testing.expectEqualStrings("fk_one", t.foreignKeyOn("id").?.name);
    try testing.expectEqualStrings("price_ck", t.constraint("price_ck").?.name);
    try testing.expectEqualStrings("A price is not negative", ck.comment.?);
    try testing.expect(pk.comment == null and fk.comment == null);
    const ex = t.constraints[4];
    try testing.expectEqual(root.ConstraintKind.exclusion, ex.kind);
    try testing.expectEqualStrings("excl", ex.name);
    try testing.expectEqualStrings("EXCLUDE", ex.definition);
    try testing.expectEqual(@as(usize, 1), ex.columns.len);
    try testing.expectEqualStrings("name", ex.columns[0]);
    try testing.expect(ex.references == null);

    // each privilege from its own column of the answer
    try testing.expectEqual(root.TablePrivileges{ .select = true, .insert = false, .update = false, .delete = true, .select_xmin = false }, t.privileges);
    try testing.expectEqual(root.ColumnPrivileges{ .select = true, .insert = false, .update = false }, id.privileges);
    try testing.expectEqual(root.ColumnPrivileges{ .select = false, .insert = true, .update = false }, price.privileges);
    try testing.expectEqual(root.ColumnPrivileges{ .select = false, .insert = false, .update = true }, state.privileges);
}

test "describe: the table's privileges the other way round" {
    const script = trust_ok ++
        result(10, &.{&.{ "7", "public", "t", "r", null, "f", "t", "t", "f", "t" }}) ++
        result(20, &.{}) ++ result(3, &.{}) ++ result(14, &.{});
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const t = try root.describe(c, arena.allocator(), .{ .name = "t" });
    try testing.expectEqual(root.TablePrivileges{ .select = false, .insert = true, .update = true, .delete = false, .select_xmin = true }, t.privileges);
}

test "describe: xmin of a view is never readable, even where the server says true (PostgreSQL 13); a materialized view keeps it" {
    const script = comptime blk: {
        @setEvalBranchQuota(100_000);
        break :blk trust_ok ++
            result(10, &.{&.{ "7", "public", "v", "v", null, "t", "f", "f", "f", "t" }}) ++
            result(20, &.{}) ++ result(3, &.{}) ++ result(14, &.{}) ++
            result(10, &.{&.{ "8", "public", "mv", "m", null, "t", "f", "f", "f", "t" }}) ++
            result(20, &.{}) ++ result(3, &.{}) ++ result(14, &.{});
    };
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const v = try root.describe(c, arena.allocator(), .{ .name = "v" });
    try testing.expectEqual(root.RelKind.view, v.kind);
    try testing.expect(v.privileges.select and !v.privileges.select_xmin);
    const mv = try root.describe(c, arena.allocator(), .{ .name = "mv" });
    try testing.expectEqual(root.RelKind.materialized_view, mv.kind);
    try testing.expect(mv.privileges.select_xmin);
}

test "describe: a name that resolves to nothing is NoSuchTable, after one query" {
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(trust_ok ++ result(10, &.{})) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.NoSuchTable, root.describe(c, arena.allocator(), root.Name.parse("ghost")));
    // the schema is sent as NULL, the name as a value
    try testing.expectEqual(@as(usize, 1), p.count("ghost"));
}

test "the foreign-key actions: the letters of pg_constraint.confupdtype" {
    // a (no action), r restrict, c cascade, n set null, d set default
    const rows: []const Row = &.{
        &.{ "f1", "f", "a", "s", "t", "x", "a", "a", "f", "f", "t", "d", null, "1" },
        &.{ "f2", "f", "a", "s", "t", "x", "r", "r", "f", "f", "t", "d", null, "1" },
        &.{ "f3", "f", "a", "s", "t", "x", "c", "c", "f", "f", "t", "d", null, "1" },
        &.{ "f4", "f", "a", "s", "t", "x", "n", "n", "f", "f", "t", "d", null, "1" },
        &.{ "f5", "f", "a", "s", "t", "x", "d", "d", "f", "f", "t", "d", null, "1" },
    };
    const script = comptime trust_ok ++ result(10, &.{&.{ "1", "s", "t", "r", null, "t", "t", "t", "t", "t" }}) ++ result(20, &.{}) ++ result(3, &.{}) ++ result(14, rows);
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const t = try root.describe(c, arena.allocator(), .{ .name = "t" });
    try testing.expectEqual(@as(usize, 0), t.columns.len);
    try testing.expect(t.comment == null);
    const want = [_]root.Action{ .no_action, .restrict, .cascade, .set_null, .set_default };
    for (t.constraints, want) |k, a| {
        try testing.expectEqual(a, k.references.?.on_update);
        try testing.expectEqual(a, k.references.?.on_delete);
    }
    try testing.expectEqual(@as(usize, 5), t.constraints.len);
}

test "referencedBy: keys of other tables grouped by constraint, not by name" {
    // two tables each with a key named `fk` (the same name must not merge them), one of them
    // composite; constraint rows: the 13 columns of `constraints_sql`, then the oid and the
    // referencing table's schema and name
    const script = comptime trust_ok ++
        result(10, &.{&.{ "500", "sales", "invoice", "r", null, "t", "t", "t", "t", "t" }}) ++
        result(16, &.{
            &.{ "fk", "f", "inv_no", "sales", "invoice", "no", "c", "c", "t", "t", "t", "FOREIGN KEY (inv_no, inv_year) REFERENCES sales.invoice(no, year)", null, "901", "sales", "item" },
            &.{ "fk", "f", "inv_year", "sales", "invoice", "year", "c", "c", "t", "t", "t", "FOREIGN KEY (inv_no, inv_year) REFERENCES sales.invoice(no, year)", null, "901", "sales", "item" },
            &.{ "fk", "f", "invoice_no", "sales", "invoice", "no", "a", "r", "f", "f", "f", "FOREIGN KEY (invoice_no) REFERENCES sales.invoice(no)", "Payment of", "902", "sales", "payment" },
        });
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const keys = try root.referencedBy(c, arena.allocator(), .{ .schema = "sales", .name = "invoice" });
    try testing.expectEqual(@as(usize, 1), p.count("500"));
    try testing.expectEqual(@as(usize, 2), keys.len);
    try testing.expectEqualStrings("item", keys[0].table);
    try testing.expectEqualStrings("sales", keys[0].schema);
    try testing.expectEqual(root.ConstraintKind.foreign_key, keys[0].key.kind);
    try testing.expectEqual(@as(usize, 2), keys[0].key.columns.len);
    try testing.expectEqualStrings("inv_no", keys[0].key.columns[0]);
    try testing.expectEqualStrings("inv_year", keys[0].key.columns[1]);
    try testing.expectEqualStrings("year", keys[0].key.references.?.columns[1]);
    try testing.expectEqualStrings("invoice", keys[0].key.references.?.table);
    try testing.expect(keys[0].key.deferrable and keys[0].key.initially_deferred);
    try testing.expectEqualStrings("payment", keys[1].table);
    try testing.expectEqual(@as(usize, 1), keys[1].key.columns.len);
    try testing.expectEqualStrings("invoice_no", keys[1].key.columns[0]);
    try testing.expectEqual(root.Action.restrict, keys[1].key.references.?.on_delete);
    try testing.expect(!keys[1].key.validated);
    try testing.expectEqualStrings("Payment of", keys[1].key.comment.?);
}

test "no-panic 2026-12-22: referencedBy: a NULL constraint oid does not part keys from their tables" {
    const script = comptime trust_ok ++
        result(10, &.{&.{ "500", "sales", "invoice", "r", null, "t", "t", "t", "t", "t" }}) ++
        result(16, &.{
            &.{ "fk1", "f", "a", "sales", "invoice", "no", "a", "a", "f", "f", "t", "def", null, null, "sales", "item" },
            &.{ "fk2", "f", "b", "sales", "invoice", "no", "a", "a", "f", "f", "t", "def", null, null, "sales", "payment" },
        });
    try scripted(script, struct {
        fn run(c: *pg.conn.Conn, _: *Pipe, a: std.mem.Allocator) anyerror!void {
            const keys = try root.referencedBy(c, a, .{ .name = "invoice" });
            try testing.expectEqual(@as(usize, 2), keys.len);
            try testing.expectEqualStrings("item", keys[0].table);
            try testing.expectEqualStrings("payment", keys[1].table);
        }
    }.run);
}

test "referencedBy: an unresolved or empty name is NoSuchTable; no key is an empty list" {
    {
        var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(trust_ok ++ result(10, &.{})) };
        defer p.deinit();
        var cfg: pg.Config = undefined;
        const c = try open(&p, &cfg);
        defer c.close();
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        try testing.expectError(error.NoSuchTable, root.referencedBy(c, arena.allocator(), .parse("ghost")));
        try testing.expectError(error.NoSuchTable, root.referencedBy(c, arena.allocator(), .{ .name = "" }));
        try testing.expectError(error.NoSuchTable, root.referencedBy(c, arena.allocator(), .parse(".t")));
    }
    {
        const script = comptime trust_ok ++ result(10, &.{&.{ "7", "public", "t", "r", null, "t", "t", "t", "t", "t" }}) ++ result(16, &.{});
        var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
        defer p.deinit();
        var cfg: pg.Config = undefined;
        const c = try open(&p, &cfg);
        defer c.close();
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        try testing.expectEqual(@as(usize, 0), (try root.referencedBy(c, arena.allocator(), .{ .name = "t" })).len);
    }
}

test "listTables: kinds by pg_class.relkind, comments, an empty answer; the schema is a parameter" {
    const script = comptime trust_ok ++
        result(4, &.{
            &.{ "sales", "orders", "r", "Orders" },
            &.{ "sales", "orders_p", "p", null },
            &.{ "sales", "v1", "v", null },
            &.{ "sales", "mv", "m", "Cached" },
            &.{ "sales", "ft", "f", null },
            &.{ "sales", "idx", "i", null },
        }) ++ result(4, &.{});
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ts = try root.listTables(c, arena.allocator(), "sales");
    try testing.expectEqual(@as(usize, 6), ts.len);
    const kinds = [_]root.RelKind{ .table, .partitioned_table, .view, .materialized_view, .foreign_table, .other };
    for (ts, kinds) |t, k| try testing.expectEqual(k, t.kind);
    try testing.expectEqualStrings("sales", ts[0].schema);
    try testing.expectEqualStrings("orders", ts[0].name);
    try testing.expectEqualStrings("Orders", ts[0].comment.?);
    try testing.expect(ts[1].comment == null);
    try testing.expectEqualStrings("Cached", ts[3].comment.?);
    try testing.expectEqual(@as(usize, 1), p.count("sales"));
    const none = try root.listTables(c, arena.allocator(), null);
    try testing.expectEqual(@as(usize, 0), none.len);
}

test "enumLabels: in the order the server gave; none for a name that is no enum" {
    const script = comptime trust_ok ++ result(1, &.{ &.{"b"}, &.{"a"}, &.{"c"} }) ++ result(1, &.{});
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ls = try root.enumLabels(c, arena.allocator(), .{ .schema = "s", .name = "mood" });
    try testing.expectEqual(@as(usize, 3), ls.len);
    try testing.expectEqualStrings("b", ls[0]);
    try testing.expectEqualStrings("a", ls[1]);
    try testing.expectEqualStrings("c", ls[2]);
    try testing.expectEqual(@as(usize, 1), p.count("mood"));
    const none = try root.enumLabels(c, arena.allocator(), root.Name.parse("text"));
    try testing.expectEqual(@as(usize, 0), none.len);
}

fn scripted(comptime script: []const u8, comptime body: fn (*pg.conn.Conn, *Pipe, std.mem.Allocator) anyerror!void) !void {
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try body(c, &p, arena.allocator());
}

test "listEnums: rows grouped by type in the order given; a type without labels stays; the schema is a parameter" {
    const script = comptime trust_ok ++ result(3, &.{
        &.{ "Odd Schema", "Odd Kind", "a" },
        &.{ "Odd Schema", "Odd Kind", "b" },
        &.{ "public", "hollow", null },
        &.{ "public", "mood", "sad" },
        &.{ "public", "mood", "ok" },
        &.{ "sales", "mood", "x" },
    }) ++ result(3, &.{});
    try scripted(script, struct {
        fn run(c: *pg.conn.Conn, p: *Pipe, a: std.mem.Allocator) anyerror!void {
            const es = try root.listEnums(c, a, "zzschema");
            try testing.expectEqual(@as(usize, 1), p.count("zzschema"));
            try testing.expectEqual(@as(usize, 4), es.len);
            try testing.expectEqualStrings("Odd Schema", es[0].schema);
            try testing.expectEqualStrings("Odd Kind", es[0].name);
            try testing.expectEqual(@as(usize, 2), es[0].labels.len);
            try testing.expectEqualStrings("b", es[0].labels[1]);
            try testing.expectEqualStrings("hollow", es[1].name);
            try testing.expectEqual(@as(usize, 0), es[1].labels.len);
            try testing.expectEqual(@as(usize, 2), es[2].labels.len);
            try testing.expectEqualStrings("sad", es[2].labels[0]);
            // the same type name in another schema is another type
            try testing.expectEqualStrings("sales", es[3].schema);
            try testing.expectEqual(@as(usize, 1), es[3].labels.len);
            try testing.expectEqual(@as(usize, 0), (try root.listEnums(c, a, null)).len);
        }
    }.run);
}

test "listSequences: columns by position, owner, identity flag, a repeated owner row, the schema parameter" {
    // columns: schema, name, type, start, increment, min, max, cache, cycle, deptype, owner table, owner column
    const script = comptime trust_ok ++ result(12, &.{
        &.{ "Odd Schema", "Odd Seq", "bigint", "10", "-5", "-9223372036854775808", "-1", "7", "t", null, null, null },
        &.{ "Odd Schema", "Odd Seq", "bigint", "99", "99", "99", "99", "99", "f", "a", "ignored", "x" },
        &.{ "public", "customer_id_seq", "integer", "1", "1", "1", "2147483647", "1", "f", "a", "customer", "id" },
        &.{ "public", "customer_id_seq", "integer", "9", "9", "9", "9", "9", "t", "a", "other", "zz" },
        &.{ "public", "other_seq", "bigint", "2", "2", "2", "2", "2", "f", null, null, null },
        &.{ "sales", "other_seq", "bigint", "3", "3", "3", "3", "3", "f", null, null, null },
        &.{ "sales", "item_id_seq", "smallint", "1", "1", "1", "32767", "1", "f", "i", "item", "id" },
    }) ++ result(12, &.{});
    try scripted(script, struct {
        fn run(c: *pg.conn.Conn, p: *Pipe, a: std.mem.Allocator) anyerror!void {
            const ss = try root.listSequences(c, a, "zzschema");
            try testing.expectEqual(@as(usize, 1), p.count("zzschema"));
            try testing.expectEqual(@as(usize, 5), ss.len);
            try testing.expectEqualStrings("Odd Schema", ss[0].schema);
            try testing.expectEqualStrings("Odd Seq", ss[0].name);
            try testing.expectEqualStrings("bigint", ss[0].data_type);
            try testing.expectEqual(@as(i64, 10), ss[0].start);
            try testing.expectEqual(@as(i64, -5), ss[0].increment);
            try testing.expectEqual(@as(i64, std.math.minInt(i64)), ss[0].min);
            try testing.expectEqual(@as(i64, -1), ss[0].max);
            try testing.expectEqual(@as(i64, 7), ss[0].cache);
            try testing.expect(ss[0].cycle);
            try testing.expect(ss[0].owner == null);
            try testing.expect(!ss[0].identity);
            // the first row of a sequence wins
            try testing.expect(!ss[1].cycle);
            try testing.expectEqual(@as(i64, 1), ss[1].start);
            try testing.expectEqualStrings("customer", ss[1].owner.?.table);
            try testing.expectEqualStrings("id", ss[1].owner.?.column);
            try testing.expect(!ss[1].identity);
            // the same schema with another name, and the same name in another schema, are other sequences
            try testing.expectEqualStrings("other_seq", ss[2].name);
            try testing.expectEqualStrings("public", ss[2].schema);
            try testing.expectEqual(@as(i64, 2), ss[2].start);
            try testing.expect(ss[2].owner == null);
            try testing.expectEqualStrings("sales", ss[3].schema);
            try testing.expectEqualStrings("other_seq", ss[3].name);
            try testing.expectEqual(@as(i64, 3), ss[3].cache);
            try testing.expectEqualStrings("smallint", ss[4].data_type);
            try testing.expectEqual(@as(i64, 32767), ss[4].max);
            try testing.expect(ss[4].identity);
            try testing.expectEqualStrings("item", ss[4].owner.?.table);
            try testing.expectEqual(@as(usize, 0), (try root.listSequences(c, a, null)).len);
        }
    }.run);
}

test "viewDefinition: the first row; no row, an empty part: NoSuchTable" {
    const script = comptime trust_ok ++ result(1, &.{
        &.{" SELECT 1;"},
        &.{" SELECT 2;"},
    }) ++ result(1, &.{});
    try scripted(script, struct {
        fn run(c: *pg.conn.Conn, p: *Pipe, a: std.mem.Allocator) anyerror!void {
            try testing.expectEqualStrings(" SELECT 1;", try root.viewDefinition(c, a, .{ .schema = "sales", .name = "v" }));
            try testing.expectEqual(@as(usize, 1), p.count("sales"));
            try testing.expectError(error.NoSuchTable, root.viewDefinition(c, a, .parse("ghost")));
            try testing.expectError(error.NoSuchTable, root.viewDefinition(c, a, .{ .name = "" }));
            try testing.expectError(error.NoSuchTable, root.viewDefinition(c, a, .parse(".v")));
        }
    }.run);
}

test "indexes: rows grouped by index oid; keys, expressions, INCLUDE columns, flags, predicate" {
    // columns: oid, name, method, unique, primary, constraint, valid, predicate, ord, include,
    // attname, part text, desc, nulls first, definition
    const script = comptime trust_ok ++
        result(10, &.{&.{ "16385", "sales", "t", "r", null, "t", "t", "t", "t", "t" }}) ++
        result(15, &.{
            &.{ "50", "t_lower", "btree", "f", "f", "f", "t", null, "0", "f", null, "lower(a)", "f", "f", "CREATE INDEX t_lower ON sales.t USING btree (lower(a), b DESC)" },
            &.{ "50", "t_lower", "btree", "f", "f", "f", "t", null, "1", "f", "b", "b", "t", "t", "CREATE INDEX t_lower ON sales.t USING btree (lower(a), b DESC)" },
            &.{ "40", "t_pkey", "btree", "t", "t", "t", "t", null, "0", "f", "id", "id", "f", "f", "CREATE UNIQUE INDEX t_pkey ON sales.t USING btree (id)" },
            &.{ "60", "t_part", "hash", "t", "f", "f", "f", "(c > 0)", "0", "f", "c", "c", "f", "f", "CREATE UNIQUE INDEX t_part ON sales.t USING hash (c) INCLUDE (d) WHERE (c > 0)" },
            &.{ "60", "t_part", "hash", "t", "f", "f", "f", "(c > 0)", "1", "t", "d", "d", "f", "f", "CREATE UNIQUE INDEX t_part ON sales.t USING hash (c) INCLUDE (d) WHERE (c > 0)" },
        }) ++ result(10, &.{}) ++ result(10, &.{&.{ "7", "public", "v", "v", null, "t", "f", "f", "f", null }}) ++ result(15, &.{});
    try scripted(script, struct {
        fn run(c: *pg.conn.Conn, p: *Pipe, a: std.mem.Allocator) anyerror!void {
            const ix = try root.indexes(c, a, .{ .schema = "sales", .name = "t" });
            // the oid went to the second query as a parameter
            try testing.expectEqual(@as(usize, 1), p.count("16385"));
            try testing.expectEqual(@as(usize, 3), ix.len);
            try testing.expectEqualStrings("t_lower", ix[0].name);
            try testing.expectEqual(@as(usize, 2), ix[0].keys.len);
            try testing.expect(ix[0].keys[0].column == null);
            try testing.expectEqualStrings("lower(a)", ix[0].keys[0].text);
            try testing.expectEqualStrings("b", ix[0].keys[1].column.?);
            try testing.expect(ix[0].keys[1].descending and ix[0].keys[1].nulls_first and !ix[0].keys[0].descending);
            try testing.expect(!ix[0].unique and !ix[0].primary and !ix[0].constraint_backed and ix[0].valid);
            try testing.expect(ix[0].predicate == null and ix[0].include.len == 0);
            try testing.expectEqualStrings("btree", ix[0].method);
            try testing.expect(ix[1].unique and ix[1].primary and ix[1].constraint_backed);
            try testing.expectEqualStrings("t_part", ix[2].name);
            try testing.expectEqualStrings("hash", ix[2].method);
            try testing.expect(ix[2].unique and !ix[2].primary and !ix[2].valid);
            try testing.expectEqual(@as(usize, 1), ix[2].keys.len);
            try testing.expectEqual(@as(usize, 1), ix[2].include.len);
            try testing.expectEqualStrings("d", ix[2].include[0]);
            try testing.expectEqualStrings("(c > 0)", ix[2].predicate.?);
            try testing.expect(std.mem.endsWith(u8, ix[2].definition, "WHERE (c > 0)"));
            // not found / empty part
            try testing.expectError(error.NoSuchTable, root.indexes(c, a, .parse("ghost")));
            try testing.expectError(error.NoSuchTable, root.indexes(c, a, .{ .name = "" }));
            try testing.expectError(error.NoSuchTable, root.indexes(c, a, .parse("t.")));
            // a view: no index rows
            try testing.expectEqual(@as(usize, 0), (try root.indexes(c, a, .parse("v"))).len);
        }
    }.run);
}

test "textRules: the provider letter (c libc, i icu, b builtin), the locale only for a provider that has one" {
    const script = comptime trust_ok ++
        result(5, &.{
            &.{ "UTF8", "i", "cs-CZ", "en_US.UTF-8", "cs_CZ.UTF-8" },
            &.{ "ignored", "c", null, "x", "y" },
        }) ++
        // libc: a locale in the row (the jsonb field of a newer release) is not reported
        result(5, &.{&.{ "LATIN2", "c", "stray", "cs_CZ", "cs_CZ" }}) ++
        result(5, &.{&.{ "UTF8", "b", "C.UTF-8", "C", "C" }}) ++
        result(5, &.{});
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const icu = try root.textRules(c, a);
    try testing.expectEqualStrings("UTF8", icu.encoding);
    try testing.expectEqual(root.Provider.icu, icu.provider);
    try testing.expectEqualStrings("cs-CZ", icu.locale.?);
    try testing.expectEqualStrings("en_US.UTF-8", icu.collate);
    try testing.expectEqualStrings("cs_CZ.UTF-8", icu.ctype);
    const libc = try root.textRules(c, a);
    try testing.expectEqualStrings("LATIN2", libc.encoding);
    try testing.expectEqual(root.Provider.libc, libc.provider);
    try testing.expect(libc.locale == null);
    try testing.expectEqualStrings("cs_CZ", libc.collate);
    const builtin = try root.textRules(c, a);
    try testing.expectEqual(root.Provider.builtin, builtin.provider);
    try testing.expectEqualStrings("C.UTF-8", builtin.locale.?);
    try testing.expectError(error.NoRow, root.textRules(c, a));
}

test "collationFor: the first row the server ranks first; null for none; the locale is a parameter" {
    const script = comptime trust_ok ++
        result(1, &.{ &.{"pg_catalog.\"cs-CZ-x-icu\""}, &.{"pg_catalog.\"cs_CZ.utf8\""} }) ++
        result(1, &.{});
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try root.collationFor(c, arena.allocator(), "cs-CZ");
    try testing.expectEqualStrings("pg_catalog.\"cs-CZ-x-icu\"", got.?);
    try testing.expectEqual(@as(usize, 1), p.count("cs-CZ"));
    try testing.expect((try root.collationFor(c, arena.allocator(), "xx-YY")) == null);
}

test "typmodOf: -1 is 'no modifier' for every type that reads one, and the array types read it like their element" {
    // atttypmod -1: bit, bit varying, timestamp without a precision, interval
    for ([_][]const u8{ "bit", "varbit", "timestamp", "timestamptz", "time", "timetz", "interval", "_bpchar", "_numeric", "varchar", "bpchar", "numeric" }) |t| {
        try testing.expectEqual(root.Typmod{}, root.typmodOf(t, -1));
    }
    // char(3)[]: 3 + 4; numeric(7,3)[]: ((7 << 16) | 3) + 4
    try testing.expectEqual(@as(?u32, 3), root.typmodOf("_bpchar", 7).max_len);
    const n = root.typmodOf("_numeric", (7 << 16 | 3) + 4);
    try testing.expectEqual(@as(?u32, 7), n.precision);
    try testing.expectEqual(@as(?i32, 3), n.scale);
    // bit(8), bit varying(16)
    try testing.expectEqual(@as(?u32, 8), root.typmodOf("bit", 8).max_len);
    try testing.expectEqual(@as(?u32, 16), root.typmodOf("varbit", 16).max_len);
    // time(6), timetz(2), timestamp(0)
    try testing.expectEqual(@as(?u32, 6), root.typmodOf("time", 6).precision);
    try testing.expectEqual(@as(?u32, 2), root.typmodOf("timetz", 2).precision);
    try testing.expectEqual(@as(?u32, 0), root.typmodOf("timestamp", 0).precision);
    // numeric(4,0) is ((4 << 16) | 0) + 4: a scale of zero is a scale
    const z = root.typmodOf("numeric", (4 << 16) + 4);
    try testing.expectEqual(@as(?u32, 4), z.precision);
    try testing.expectEqual(@as(?i32, 0), z.scale);
    // the largest 11-bit scale, 1000 (positive), and the most negative, -1000
    try testing.expectEqual(@as(?i32, 1000), root.typmodOf("numeric", (1000 << 16 | 1000) + 4).scale);
    try testing.expectEqual(@as(?i32, -1000), root.typmodOf("numeric", (5 << 16 | (0x800 - 1000)) + 4).scale);
    // interval(6) with a field range (day to second): the precision sits in the low 16 bits
    try testing.expectEqual(@as(?u32, 6), root.typmodOf("interval", (0x1000 << 16) | 6).precision);
}

// ── describeSchema ────────────────────────────────────────────────────────────

test "describeSchema: the relations of the schema, then one query of each kind for all of them; each table is what describe gives" {
    // the same rows a describe of the first table reads: its relation row first, then the details
    const schema_script = trust_ok ++
        result(10, &.{&.{ "16385", "sales", "customer", "r", "The customers", "t", "f", "f", "t", "f" }}) ++ describe_details;
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(schema_script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const all = try root.describeSchema(c, arena.allocator(), "sales");
    try testing.expectEqual(@as(usize, 1), all.len);
    // the schema name went to the server once, the oid array to each of the three detail queries
    try testing.expectEqual(@as(usize, 1), p.count("sales"));
    try testing.expectEqual(@as(usize, 3), p.count("{16385}"));

    var p2: Pipe = .{ .gpa = testing.allocator, .server = .fixed(describe_script) };
    defer p2.deinit();
    var cfg2: pg.Config = undefined;
    const c2 = try open(&p2, &cfg2);
    defer c2.close();
    const one = try root.describe(c2, arena.allocator(), .{ .schema = "sales", .name = "customer" });
    try testing.expectEqualDeep(one, all[0]);
    try testing.expectEqual(@as(usize, 15), all[0].columns.len);
    try testing.expectEqual(@as(usize, 5), all[0].constraints.len);
    try testing.expectEqual(@as(usize, 3), all[0].columns[3].enum_labels.len);
}

test "describeSchema: the rows of several tables go to their own table, by oid; foreign rows are dropped" {
    // relations 100 (a) and 200 (b); b's column comes first in the server's order only if its oid sorts first,
    // so the rows are ordered by oid as the queries order them, and a row of an oid nobody asked for is ignored
    const script = trust_ok ++
        result(10, &.{
            &.{ "100", "s", "a", "r", null, "t", "t", "t", "t", "t" },
            &.{ "200", "s", "b", "v", "view of a", "t", "f", "f", "f", null },
            &.{ "300", "s", "c", "r", null, "t", "t", "t", "t", "t" },
        }) ++
        result(20, &.{
            &.{ "1", "id", "int4", "integer", "-1", "b", "f", "t", null, "", null, null, null, null, null, "t", "t", "t", null, "100" },
            &.{ "2", "kind", "mood", "mood", "-1", "e", "f", "f", null, "", null, null, null, null, null, "t", "t", "t", null, "100" },
            &.{ "1", "a_id", "int4", "integer", "-1", "b", "f", "f", null, "", null, null, null, null, null, "t", "f", "f", null, "200" },
            &.{ "2", "mood", "mood", "mood", "-1", "e", "f", "f", null, "", null, null, null, null, null, "t", "f", "f", null, "200" },
            &.{ "1", "stray", "int4", "integer", "-1", "b", "f", "f", null, "", null, null, null, null, null, "t", "f", "f", null, "999" },
        }) ++
        result(3, &.{
            &.{ "2", "new", "100" },
            &.{ "2", "old", "100" },
            &.{ "2", "p", "200" },
            &.{ "2", "q", "200" },
            &.{ "2", "r", "200" },
            &.{ "1", "x", "999" },
        }) ++
        result(14, &.{
            &.{ "a_pkey", "p", "id", null, null, null, " ", " ", "f", "f", "t", "PRIMARY KEY (id)", null, "100" },
            &.{ "b_fk", "f", "a_id", "s", "a", "id", "c", "r", "f", "f", "t", "FOREIGN KEY (a_id) REFERENCES a(id)", null, "200" },
            &.{ "stray_pk", "p", "id", null, null, null, " ", " ", "f", "f", "t", "PRIMARY KEY (id)", null, "999" },
        });
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(script) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const all = try root.describeSchema(c, arena.allocator(), "s");
    try testing.expectEqual(@as(usize, 3), all.len);
    try testing.expectEqualStrings("a", all[0].name);
    try testing.expectEqual(@as(usize, 2), all[0].columns.len);
    try testing.expectEqual(@as(usize, 0), all[0].columns[0].enum_labels.len); // the stray row of oid 999 lands nowhere
    try testing.expectEqual(@as(usize, 2), all[0].columns[1].enum_labels.len);
    try testing.expectEqualStrings("old", all[0].columns[1].enum_labels[1]);
    try testing.expectEqual(@as(usize, 1), all[0].constraints.len);
    try testing.expectEqualStrings("a_pkey", all[0].constraints[0].name);
    try testing.expectEqualStrings("b", all[1].name);
    try testing.expectEqual(root.RelKind.view, all[1].kind);
    try testing.expectEqualStrings("view of a", all[1].comment.?);
    try testing.expectEqual(@as(usize, 2), all[1].columns.len);
    try testing.expectEqualStrings("a_id", all[1].columns[0].name);
    try testing.expectEqual(@as(usize, 0), all[1].columns[0].enum_labels.len);
    // the same attnum in two tables: each column gets its own table's labels
    try testing.expectEqual(@as(usize, 3), all[1].columns[1].enum_labels.len);
    try testing.expectEqualStrings("p", all[1].columns[1].enum_labels[0]);
    try testing.expectEqual(@as(usize, 2), all[0].columns[1].enum_labels.len);
    try testing.expectEqualStrings("b_fk", all[1].constraints[0].name);
    try testing.expectEqual(root.Action.cascade, all[1].constraints[0].references.?.on_update);
    // the table with no row of any detail kind has none
    try testing.expectEqualStrings("c", all[2].name);
    try testing.expectEqual(@as(usize, 0), all[2].columns.len);
    try testing.expectEqual(@as(usize, 0), all[2].constraints.len);
    try testing.expectEqual(@as(usize, 3), p.count("{100,200,300}"));
}

test "describeSchema: an empty schema name is no query; a schema with no tables is one query and an empty answer" {
    var p: Pipe = .{ .gpa = testing.allocator, .server = .fixed(trust_ok) };
    defer p.deinit();
    var cfg: pg.Config = undefined;
    const c = try open(&p, &cfg);
    defer c.close();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqual(@as(usize, 0), (try root.describeSchema(c, arena.allocator(), "")).len);

    var p2: Pipe = .{ .gpa = testing.allocator, .server = .fixed(trust_ok ++ result(10, &.{})) };
    defer p2.deinit();
    var cfg2: pg.Config = undefined;
    const c2 = try open(&p2, &cfg2);
    defer c2.close();
    try testing.expectEqual(@as(usize, 0), (try root.describeSchema(c2, arena.allocator(), "ghost")).len);
    try testing.expectEqual(@as(usize, 0), p2.count("{"));
}
