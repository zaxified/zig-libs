// SPDX-License-Identifier: MIT

//! What a caller does with `pgmigrate`: carry the schema's versions inside
//! the program (checked at compile time), look at the database's state, and
//! apply what is pending when the role may, reporting a failed file through
//! `Fault`. Without a database it writes the SQL script an administrator
//! would run by hand instead (`writeScript`), which needs no connection.
//!
//!   zig build example-pgmigrate -- "host=localhost user=postgres dbname=postgres"
//!
//! The example keeps its history in a table of its own (`example_history`),
//! so it does not touch a real program's versions. With no connection
//! string it prints the usage and the script and exits 0 (the collection's
//! example build runs no network).

const std = @import("std");
const pg = @import("pg");
const pgmigrate = @import("pgmigrate");

// Two versions; a wrong file name or a gap in 1, 2, 3 … is a compile error.
const schema = pgmigrate.list(&.{
    .{ .file = "0001_example_note.sql", .sql = "CREATE TABLE example_note (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, body text NOT NULL);" },
    .{ .file = "0002_example_note_created.sql", .sql = "ALTER TABLE example_note ADD COLUMN created timestamptz NOT NULL DEFAULT now();" },
});

const options: pgmigrate.Options = .{ .component = "example", .table = "example_history" };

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
        try out.writeAll("usage: example-pgmigrate \"<connection string>\"\n\n-- the script for a database with no version yet:\n");
        try pgmigrate.writeScript(out, &schema, 0, options);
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

    const r = try pgmigrate.inspect(c, &schema, options);
    try out.print("database version {d}\n", .{r.applied});
    switch (r.state) {
        .current => try out.writeAll("current: nothing to apply\n"),
        .pending => |n| {
            if (!r.may_apply) {
                try out.print("{d} version(s) pending, but this role may not apply them\n", .{n});
                return;
            }
            var fault: pgmigrate.Fault = .{};
            const applied = pgmigrate.apply(c, &schema, options, &fault) catch |e| switch (e) {
                // Another program is applying versions right now.
                error.Busy => {
                    try out.writeAll("busy: another program holds the lock\n");
                    return;
                },
                // A file failed: its transaction was rolled back, the earlier
                // versions stay, and the fault says where.
                error.ServerError => {
                    try out.print("version {d} failed, SQLSTATE {s}, line {d}: {s}\n", .{
                        fault.version, &fault.sqlstate, fault.line, fault.message(),
                    });
                    return;
                },
                else => return e,
            };
            try out.print("applied {d} version(s)\n", .{applied});
        },
        .newer => |v| try out.print("the database has version {d}, newer than this program (compatible: {})\n", .{ v.version, v.compatible }),
        .unmanaged => try out.writeAll("tables without a history: run baseline first\n"),
        .differs => |d| try out.print("version {d} differs ({t}, {s})\n", .{ d.version, d.what, d.name() }),
    }
}
