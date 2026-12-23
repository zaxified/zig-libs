// SPDX-License-Identifier: MIT

//! The parts that need no server; the rest is `tools/interop.zig`.

const std = @import("std");
const testing = std.testing;
const pg = @import("pg");
const pgmigrate = @import("root.zig");
const Migration = pgmigrate.Migration;

const two = pgmigrate.list(&.{
    .{ .file = "0001_init.sql", .sql = "CREATE TABLE a (id int)" },
    .{ .file = "0002_index.sql", .sql = "-- an index\n\n-- pgmigrate: no-transaction\r\n--pgmigrate:compatible \nCREATE INDEX CONCURRENTLY IF NOT EXISTS i ON a (id); -- pgmigrate: none\n" },
});

test "files: versions, names, directives before the first statement" {
    try testing.expectEqual(2, two[1].version);
    try testing.expectEqualStrings("index", two[1].name);
    try testing.expect(two[0].transaction and !two[0].compatible);
    try testing.expect(!two[1].transaction and two[1].compatible);
    // after a statement it is a comment like any other
    _ = try Migration.parse(.{ .file = "1_a.sql", .sql = "SELECT 1;\n-- pgmigrate: nonsense" });
    try testing.expectError(error.UnknownDirective, Migration.parse(.{ .file = "1_a.sql", .sql = "-- pgmigrate: notransaction\nSELECT 1" }));
    for ([_][]const u8{ "a.sql", "1.sql", "1_.sql", "_a.sql", "0_a.sql", "1_A.sql", "1_a b.sql", "1_a", "-1_a.sql", "+1_a.sql", "1_a'.sql", "2147483648_a.sql", "99999999999999999999_a.sql", "1_" ++ @as([64]u8, @splat('a')) ++ ".sql" }) |f| {
        try testing.expectError(error.BadFileName, Migration.parse(.{ .file = f, .sql = "" }));
    }
    try testing.expectEqual(2147483647, (try Migration.parse(.{ .file = "2147483647_" ++ @as([63]u8, @splat('a')) ++ ".sql", .sql = "" })).version);
}

test "files: 1, 2, 3 without a gap" {
    try pgmigrate.check(&two);
    try pgmigrate.check(&.{});
    try testing.expectError(error.NotConsecutive, pgmigrate.check(two[1..]));
    try testing.expectError(error.NotConsecutive, pgmigrate.check(&.{ two[0], two[0] }));
    try testing.expectError(error.BadFileName, pgmigrate.check(&.{.{ .version = 1, .name = "a'b", .sql = "" }}));
}

test "checksum: of the text, whatever the line ends and the byte order mark" {
    const of = struct {
        fn of(sql: []const u8) Migration.Checksum {
            return (Migration{ .version = 1, .name = "a", .sql = sql }).checksum();
        }
    }.of;
    // FIPS 180-2, appendix B.1
    try testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &of("abc"));
    try testing.expectEqualStrings(&of("a\nb\n\nc\n"), &of("\xEF\xBB\xBFa\r\nb\r\n\r\nc\r\n"));
    // a CR by itself is of the text
    for ([_][]const u8{ "a\rb", "a\r", "a\n", "a", "a\r\r\n" }, 0..) |x, i| {
        for ([_][]const u8{ "a\rb", "a\r", "a\n", "a", "a\r\r\n" }, 0..) |y, j| {
            try testing.expectEqual(i == j, std.mem.eql(u8, &of(x), &of(y)));
        }
    }
}

test "the lock is of the component and the table, and never changes" {
    const key = pgmigrate.lockKey(.{});
    // programs of different ages have to meet at one number
    try testing.expectEqual(pgmigrate.lockKey(.{ .component = "main", .table = "schema_history" }), key);
    try testing.expectEqual(@as(i64, pinned_key), key);
    try testing.expect(key != pgmigrate.lockKey(.{ .component = "other" }));
    try testing.expect(key != pgmigrate.lockKey(.{ .table = "other" }));
    try testing.expect(pgmigrate.lockKey(.{ .table = "ab", .component = "c" }) != pgmigrate.lockKey(.{ .table = "a", .component = "bc" }));
}

test "the lock while a history table is made is one for all, and never changes" {
    // SHA-256("pgmigrate\0history table\0"), the first 8 bytes as a little-endian i64 (hashlib)
    try testing.expectEqual(@as(i64, 159247952021101644), pgmigrate.historyLockKey());
}

/// SHA-256("pgmigrate\0schema_history\0main"), the first 8 bytes as a
/// little-endian i64: python3 -c 'import hashlib,struct;
/// print(struct.unpack("<q", hashlib.sha256(b"pgmigrate\0schema_history\0main").digest()[:8])[0])'
const pinned_key = -1040635357172507928;

test "the script: what waits, each after the version before it" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try pgmigrate.writeScript(&out.writer, &two, 1, .{ .component = "it's", .app_version = "1.2\\3" });
    const text = out.written();
    try testing.expect(std.mem.find(u8, text, "CREATE TABLE a") == null);
    try testing.expect(std.mem.find(u8, text, "BEGIN;\nDO ") == null); // not in a transaction
    // the history table is made in a transaction of its own, under the lock of every component
    try testing.expect(std.mem.startsWith(u8, text, "\\set ON_ERROR_STOP on\nSET lock_timeout = '5s';\nBEGIN;\nSELECT pg_advisory_xact_lock(159247952021101644);\nCREATE TABLE IF NOT EXISTS \"schema_history\" ("));
    try testing.expect(std.mem.find(u8, text, "TO PUBLIC;\nCOMMIT;\n") != null);
    try testing.expect(std.mem.find(u8, text, "WHERE component = 'it''s') <> 1 THEN") != null);
    try testing.expect(std.mem.find(u8, text, "VALUES ('it''s', 2, 'index', '") != null);
    try testing.expect(std.mem.find(u8, text, "', true,  E'1.2\\\\3');") != null);
    out.clearRetainingCapacity();
    try pgmigrate.writeScript(&out.writer, two[0..1], 0, .{});
    try testing.expect(std.mem.find(u8, out.written(), "BEGIN;\nDO ") != null);
    try testing.expect(std.mem.find(u8, out.written(), "CREATE TABLE a (id int)\n;\n") != null);
    try testing.expect(std.mem.endsWith(u8, out.written(), "false, NULL);\nCOMMIT;\n"));
    try testing.expectError(error.NotConsecutive, pgmigrate.writeScript(&out.writer, &two, 3, .{}));
    for ([_]pgmigrate.Options{ .{ .table = "" }, .{ .component = "" }, .{ .component = "a\x00" }, .{ .table = &@as([64]u8, @splat('t')) }, .{ .app_version = "\x00" } }) |o| {
        try testing.expectError(error.BadOption, pgmigrate.writeScript(&out.writer, &two, 0, o));
    }
}

// `list` runs at compile time, where a mutant (or a defect of the build) does not show: at run time too.
test "files: the same directives and digits read at run time" {
    const p = struct {
        fn p(file: []const u8, sql: []const u8) !Migration {
            return Migration.parse(.{ .file = file, .sql = sql });
        }
    }.p;
    const m = try p("0002_index.sql", "-- an index\n\n-- pgmigrate: no-transaction\r\n--pgmigrate:compatible \nCREATE INDEX CONCURRENTLY IF NOT EXISTS i ON a (id); -- pgmigrate: none\n");
    try testing.expect(!m.transaction and m.compatible); // after a blank line, both of them
    // the byte order mark is no part of the first line
    const bom = try p("1_a.sql", "\xEF\xBB\xBF-- pgmigrate: no-transaction\nSELECT 1");
    try testing.expect(!bom.transaction and !bom.compatible);
    try testing.expectError(error.UnknownDirective, p("1_a.sql", "\xEF\xBB\xBF-- pgmigrate: nonsense\nSELECT 1"));
    // every digit is a digit
    try testing.expectEqual(9, (try p("9_a.sql", "")).version);
    try testing.expectEqual(90, (try p("90_a.sql", "")).version);
    try testing.expectEqual(123456789, (try p("0123456789_a.sql", "")).version);
    try testing.expectError(error.BadFileName, p("1:_a.sql", ""));
    try testing.expectError(error.BadFileName, p("/_a.sql", ""));
}

/// A connection that is never touched: every call below has to refuse before the server is asked
/// (a call that does not refuse dereferences it and dies).
fn nowhere() *pg.conn.Conn {
    return @ptrFromInt(@alignOf(pg.conn.Conn));
}

test "refusals come before the server is asked" {
    const c = nowhere();
    const bad = two[1..]; // starts at version 2
    try testing.expectError(error.NotConsecutive, pgmigrate.inspect(c, bad, .{}));
    try testing.expectError(error.BadOption, pgmigrate.inspect(c, &two, .{ .table = "" }));
    try testing.expectError(error.NotConsecutive, pgmigrate.apply(c, bad, .{}, null));
    try testing.expectError(error.BadOption, pgmigrate.apply(c, &two, .{ .component = "" }, null));
    try testing.expectError(error.NotConsecutive, pgmigrate.baseline(c, bad, 1, .{}));
    try testing.expectError(error.BadOption, pgmigrate.baseline(c, &two, 1, .{ .table = "" }));
    try testing.expectError(error.NotConsecutive, pgmigrate.baseline(c, &two, 0, .{}));
    try testing.expectError(error.NotConsecutive, pgmigrate.baseline(c, &two, 3, .{}));
}

test "the script: a bad list is refused, the whole list is the end, every file has its heading" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.NotConsecutive, pgmigrate.writeScript(&out.writer, two[1..], 0, .{}));
    // everything applied: no file, and still no error
    try pgmigrate.writeScript(&out.writer, &two, 2, .{});
    try testing.expect(std.mem.find(u8, out.written(), "-- 000") == null);
    out.clearRetainingCapacity();
    try pgmigrate.writeScript(&out.writer, &two, 0, .{});
    try testing.expect(std.mem.find(u8, out.written(), "\n-- 0001_init\nBEGIN;\n") != null);
    try testing.expect(std.mem.find(u8, out.written(), "\n-- 0002_index\nDO ") != null);
    // a name of 63 bytes is a name
    out.clearRetainingCapacity();
    const long: [63]u8 = @splat('t');
    try pgmigrate.writeScript(&out.writer, &two, 2, .{ .table = &long, .component = &long });
}

test "the holder of the lock: the columns of the question become the texts, cut at the buffer, null is empty" {
    const h = pgmigrate.Holder.fromColumns(&.{ "4242", "billing", "192.0.2.7", "2026-12-22 01:02:03.456789+00", "idle in transaction", "2026-12-22 01:02:04+00" });
    try testing.expect(h.found());
    try testing.expectEqual(@as(u32, 4242), h.pid);
    try testing.expectEqualStrings("billing", h.applicationName());
    try testing.expectEqualStrings("192.0.2.7", h.clientAddr());
    try testing.expectEqualStrings("2026-12-22 01:02:03.456789+00", h.backendStart());
    try testing.expectEqualStrings("idle in transaction", h.state());
    try testing.expectEqualStrings("2026-12-22 01:02:04+00", h.queryStart());
    // a Unix socket has no address; a role that may not look has no state
    const u = pgmigrate.Holder.fromColumns(&.{ "7", "", null, null, null, null });
    try testing.expect(u.found());
    try testing.expectEqual(@as(usize, 0), u.clientAddr().len + u.state().len + u.queryStart().len + u.backendStart().len + u.applicationName().len);
    // a long application name is cut, not refused; each text has its own buffer
    const long: [100]u8 = @splat('x');
    const c = pgmigrate.Holder.fromColumns(&.{ "1", &long, "a", "b", "c", "d" });
    try testing.expectEqual(@as(usize, pgmigrate.Holder.max_text), c.applicationName().len);
    try testing.expectEqualStrings("a", c.clientAddr());
    try testing.expectEqualStrings("b", c.backendStart());
    try testing.expectEqualStrings("c", c.state());
    try testing.expectEqualStrings("d", c.queryStart());
    // no pid, a pid that is no number, too few columns: nobody
    try testing.expect(!pgmigrate.Holder.fromColumns(&.{ null, "x", "", "", "", "" }).found());
    try testing.expect(!pgmigrate.Holder.fromColumns(&.{ "-1", "x", "", "", "", "" }).found());
    try testing.expect(!pgmigrate.Holder.fromColumns(&.{ "5", "x" }).found());
    try testing.expect(!pgmigrate.Holder.fromColumns(&.{ "5", "x", "", "", "" }).found());
    try testing.expect(pgmigrate.Holder.fromColumns(&.{ "5", "x", "", "", "", "" }).found());
    try testing.expect((pgmigrate.Holder{}).pid == 0);
}

// ---- placeholders ----------------------------------------------------------

const Placeholders = pgmigrate.Placeholders;

fn expand(text: []const u8, p: Placeholders) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    try pgmigrate.replacePlaceholders(&out.writer, text, p, null);
    return out.toOwnedSlice();
}

fn expandIs(want: []const u8, text: []const u8, p: Placeholders) !void {
    const got = try expand(text, p);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

fn unknownIs(want: []const u8, text: []const u8, p: Placeholders) !void {
    var name: []const u8 = "";
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.UnknownPlaceholder, pgmigrate.replacePlaceholders(&out.writer, text, p, &name));
    try testing.expectEqualStrings(want, name);
}

const vals: Placeholders = .{ .values = &.{
    .{ .name = "schema", .value = "app" },
    .{ .name = "Empty", .value = "" },
    .{ .name = "self", .value = "${schema}" },
    .{ .name = "wide", .value = "\xC3\xA9\xE2\x82\xAC" },
} };

test "placeholders: off when no value is passed, the text goes through byte for byte" {
    try expandIs("SELECT '${x}', ${", "SELECT '${x}', ${", .{});
    try expandIs("a ${schema} b", "a ${schema} b", .{ .prefix = "<<", .suffix = ">>" });
}

test "placeholders: replaced, any case, next to each other, empty, not scanned again" {
    try expandIs("CREATE TABLE app.t (a int)", "CREATE TABLE ${schema}.t (a int)", vals);
    try expandIs("app app app", "${schema} ${SCHEMA} ${ScHeMa}", vals);
    try expandIs("appapp", "${schema}${schema}", vals);
    try expandIs("ab", "a${empty}b", vals);
    // the value is inserted as it stands
    try expandIs("${schema}", "${self}", vals);
    try expandIs("\xC3\xA9\xE2\x82\xAC\xC3\xA9\xE2\x82\xAC", "${wide}${wide}", vals);
    // a later value of the same name wins (Flyway's map is filled in order)
    try expandIs("two", "${n}", .{ .values = &.{ .{ .name = "n", .value = "one" }, .{ .name = "N", .value = "two" } } });
    // the text around is left alone
    try expandIs("$ { } $$ {schema} $app", "$ { } $$ {schema} $${schema}", vals);
    try expandIs("", "", vals);
}

test "placeholders: an unknown name is an error, comments and strings too, and so is a prefix without a suffix" {
    try unknownIs("nope", "a ${nope} b", vals);
    try unknownIs("nope", "-- ${nope}\nSELECT 1", vals);
    try unknownIs("nope", "SELECT '${schema}', '${nope}'", vals);
    try unknownIs("", "${}", vals);
    try unknownIs("schema ", "${schema }", vals);
    // a name is not trimmed, and a nested one is cut at the first suffix
    try unknownIs("a${schema", "${a${schema}}", vals);
    try unknownIs("schema", "x ${schema", vals);
    try unknownIs("", "x ${", vals);
    // nothing after the unknown one is looked at
    try unknownIs("first", "${first} ${second}", vals);
}

test "placeholders: another prefix and suffix, the literal default is then text" {
    const p: Placeholders = .{ .values = vals.values, .prefix = "{{", .suffix = "}}" };
    try expandIs("${schema} app {x}", "${schema} {{schema}} {x}", p);
    try unknownIs("zz", "{{zz}}", p);
    const same: Placeholders = .{ .values = vals.values, .prefix = "@@", .suffix = "@@" };
    try expandIs("app and app", "@@schema@@ and @@SCHEMA@@", same);
    try unknownIs("x", "@@x@@", same);
    // a suffix of several bytes, the first byte of it alone is not the end
    try expandIs("app}", "{{schema}}}", p);
    try unknownIs("schema}", "{{schema}", .{ .values = vals.values, .prefix = "{{", .suffix = "}}" });
}

test "placeholders: a prefix or suffix of no bytes is refused before the server is asked" {
    const c = nowhere();
    for ([_]Placeholders{
        .{ .values = vals.values, .prefix = "" },
        .{ .values = vals.values, .suffix = "" },
    }) |p| {
        try testing.expectError(error.BadOption, pgmigrate.apply(c, &two, .{ .placeholders = p }, null));
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try testing.expectError(error.BadOption, pgmigrate.writeScript(&out.writer, &two, 0, .{ .placeholders = p }));
    }
}

test "placeholders: the script has the replaced text, an unknown one is refused" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const m = [_]Migration{.{ .version = 1, .name = "a", .sql = "CREATE TABLE ${schema}.t (a int)" }};
    try pgmigrate.writeScript(&out.writer, &m, 0, .{ .placeholders = vals });
    try testing.expect(std.mem.find(u8, out.written(), "CREATE TABLE app.t (a int)\n;\n") != null);
    try testing.expect(std.mem.find(u8, out.written(), "${") == null);
    out.clearRetainingCapacity();
    try testing.expectError(error.UnknownPlaceholder, pgmigrate.writeScript(&out.writer, &m, 0, .{ .placeholders = .{ .values = &.{.{ .name = "x", .value = "y" }} } }));
    // off: the text as written
    out.clearRetainingCapacity();
    try pgmigrate.writeScript(&out.writer, &m, 0, .{});
    try testing.expect(std.mem.find(u8, out.written(), "CREATE TABLE ${schema}.t (a int)\n;\n") != null);
}

test "placeholders: with an empty prefix or suffix the text is left as it is (the options refuse it earlier)" {
    try expandIs("${schema}", "${schema}", .{ .values = vals.values, .prefix = "" });
    try expandIs("${schema}", "${schema}", .{ .values = vals.values, .suffix = "" });
}

test "writeScript refuses a name that would close the block's quoting" {
    const one = pgmigrate.list(&.{.{ .file = "0001_a.sql", .sql = "SELECT 1" }});
    var buf: [4096]u8 = undefined;
    for ([_]pgmigrate.Options{ .{ .component = "a$pgmigrate$" }, .{ .table = "t$pgmigrate$" } }) |o| {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.BadOption, pgmigrate.writeScript(&w, &one, 0, o));
    }
}
