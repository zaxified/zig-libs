// SPDX-License-Identifier: MIT

//! What a caller does with `pgcatalog`: connect with `pg`, ask the database
//! for its text rules, list the tables the role can read, and describe each
//! of the first few (columns with their SQL types, the primary key, the
//! foreign keys with their targets), then ask for a table that does not
//! exist and handle `error.NoSuchTable` by name.
//!
//!   zig build example-pgcatalog -- "host=localhost user=postgres dbname=postgres"
//!
//! With no connection string it prints the usage and exits 0 (the
//! collection's example build runs no network).

const std = @import("std");
const pg = @import("pg");
const pgcatalog = @import("pgcatalog");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &stdout.interface;
    defer out.flush() catch {};

    if (args.len < 2) {
        try out.writeAll("usage: example-pgcatalog \"<connection string>\"\n");
        return;
    }

    var cfg = try pg.Config.fromConninfo(gpa, args[1], .none, null);
    defer cfg.deinit();

    var diag: pg.conn.Diagnostic = .{};
    const c = pg.conn.connect(gpa, io, &cfg, &diag) catch |e| {
        try out.print("connect failed: {t} ({s})\n", .{ e, diag.message() });
        return;
    };
    defer c.close();

    // Every string and slice pgcatalog returns lives in the arena it is
    // given; one arena per question keeps the lifetimes obvious.
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    const a = scratch.allocator();

    const rules = try pgcatalog.textRules(c, a);
    try out.print("encoding {s}, provider {t}, locale {s}, collate {s}\n", .{
        rules.encoding, rules.provider, rules.locale orelse "-", rules.collate,
    });

    // The tables the session's role may SELECT from, outside the system
    // schemas; describe the first few.
    const tables = try pgcatalog.listTables(c, a, null);
    try out.print("{d} table(s) and view(s)\n", .{tables.len});
    for (tables[0..@min(tables.len, 3)]) |ref| {
        const t = try pgcatalog.describe(c, a, .{ .schema = ref.schema, .name = ref.name });
        try out.print("{s}.{s} ({t})\n", .{ t.schema, t.name, t.kind });
        for (t.columns) |col| {
            try out.print("  {s} {s}{s}{s}\n", .{
                col.name,
                col.type_text,
                if (col.not_null) " NOT NULL" else "",
                if (t.isPrimaryKey(col.name)) " (pk)" else "",
            });
        }
        for (t.constraints) |k| {
            if (k.references) |r| try out.print("  fk {s} -> {s}.{s}\n", .{ k.name, r.schema, r.table });
        }
    }

    // A name that does not resolve is error.NoSuchTable, not a server error.
    if (pgcatalog.describe(c, a, .parse("no_such_table_in_this_example"))) |_| {
        try out.writeAll("unexpected: the table exists\n");
    } else |e| switch (e) {
        error.NoSuchTable => try out.writeAll("no_such_table_in_this_example: NoSuchTable\n"),
        else => return e,
    }
}
