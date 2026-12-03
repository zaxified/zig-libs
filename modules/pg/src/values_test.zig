// SPDX-License-Identifier: MIT

//! What the query API reports, as values: `ServerError` (severity, SQLSTATE,
//! the named fields, the text under each setting) and `Complete` (a
//! command tag's OID).

const std = @import("std");
const se_mod = @import("server_error.zig");
const ServerError = se_mod.ServerError;
const Severity = se_mod.Severity;
const Sqlstate = se_mod.Sqlstate;
const Complete = @import("query.zig").Complete;
const wire = @import("wire.zig");

const testing = std.testing;

/// An ErrorResponse body: code, value, NUL, …, a final NUL.
fn body(buf: []u8, pairs: []const struct { u8, []const u8 }) []const u8 {
    var n: usize = 0;
    for (pairs) |p| {
        buf[n] = p[0];
        @memcpy(buf[n + 1 ..][0..p[1].len], p[1]);
        buf[n + 1 + p[1].len] = 0;
        n += p[1].len + 2;
    }
    buf[n] = 0;
    return buf[0 .. n + 1];
}

test "Severity.of: the documented words, exactly as sent" {
    const words = [_]struct { []const u8, Severity }{
        .{ "ERROR", .@"error" }, .{ "FATAL", .fatal }, .{ "PANIC", .panic }, .{ "WARNING", .warning },
        .{ "NOTICE", .notice },  .{ "DEBUG", .debug }, .{ "INFO", .info },   .{ "LOG", .log },
    };
    for (words) |w| try testing.expectEqual(w[1], Severity.of(w[0]));
    try testing.expectEqual(Severity.unknown, Severity.of("error"));
    try testing.expectEqual(Severity.unknown, Severity.of("ERRORS"));
    try testing.expectEqual(Severity.unknown, Severity.of(""));
}

test "Sqlstate: five characters or unknown; eql is exact" {
    try testing.expectEqualStrings("?????", &Sqlstate.of("4000").code);
    try testing.expectEqualStrings("?????", &Sqlstate.of("400011").code);
    const s = Sqlstate.of("40P01");
    try testing.expect(s.eql("40P01"));
    try testing.expect(!s.eql("40p01"));
    try testing.expect(!s.eql("40"));
}

test "the fields are copied: the message they came from may go" {
    var buf: [128]u8 = undefined;
    const b = body(&buf, &.{ .{ 'V', "ERROR" }, .{ 'C', "23503" }, .{ 'M', "violates" }, .{ 'n', "fk" }, .{ 't', "tab" }, .{ 'c', "col" }, .{ 'd', "dom" }, .{ 's', "sch" }, .{ 'P', "x1" } });
    var se = try ServerError.init(testing.allocator, .{ .bytes = b }, true, null, .utf8);
    defer se.deinit();
    @memset(&buf, '#');
    try testing.expectEqualStrings("violates", se.messageText());
    try testing.expectEqualStrings("fk", se.constraintName().?);
    try testing.expectEqualStrings("tab", se.tableName().?);
    try testing.expectEqualStrings("col", se.columnName().?);
    try testing.expectEqualStrings("dom", se.dataTypeName().?);
    try testing.expectEqualStrings("sch", se.schemaName().?);
    // A position that is not a number is none.
    try testing.expectEqual(@as(?u32, null), se.position());
}

fn render(se: *const ServerError, opts: se_mod.FormatOptions) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try se.write(testing.allocator, &out.writer, opts);
    return out.toOwnedSlice();
}

fn isLatinSmallEAcute(cp: u21) bool {
    return cp == 0xe9;
}

test "write: context visibility, the client encoding and wide characters place what libpq places" {
    var buf: [128]u8 = undefined;
    {
        const b = body(&buf, &.{ .{ 'S', "ERROR" }, .{ 'V', "ERROR" }, .{ 'M', "m" }, .{ 'W', "SQL function f" } });
        var se = try ServerError.init(testing.allocator, .{ .bytes = b }, true, null, .utf8);
        defer se.deinit();
        const t = try render(&se, .{ .show_context = .never });
        defer testing.allocator.free(t);
        try testing.expectEqualStrings("ERROR:  m\n", t);
    }
    {
        // LATIN1: 'é' is one byte, one character; FRM is character 12.
        const b = body(&buf, &.{ .{ 'S', "ERROR" }, .{ 'V', "ERROR" }, .{ 'M', "syntax error" }, .{ 'P', "12" } });
        var se = try ServerError.init(testing.allocator, .{ .bytes = b }, true, "SELECT '\xe9' FRM t", .single_byte);
        defer se.deinit();
        const t = try render(&se, .{});
        defer testing.allocator.free(t);
        try testing.expectEqualStrings("ERROR:  syntax error\nLINE 1: SELECT '\xe9' FRM t\n                   ^\n", t);
    }
    {
        // UTF-8, 'é' two bytes; taken as a wide character it takes two columns.
        const b = body(&buf, &.{ .{ 'S', "ERROR" }, .{ 'V', "ERROR" }, .{ 'M', "syntax error" }, .{ 'P', "12" } });
        var se = try ServerError.init(testing.allocator, .{ .bytes = b }, true, "SELECT 'é' FRM t", .utf8);
        defer se.deinit();
        const narrow = try render(&se, .{});
        defer testing.allocator.free(narrow);
        try testing.expectEqualStrings("ERROR:  syntax error\nLINE 1: SELECT 'é' FRM t\n                   ^\n", narrow);
        const wide = try render(&se, .{ .wide_char = isLatinSmallEAcute });
        defer testing.allocator.free(wide);
        try testing.expectEqualStrings("ERROR:  syntax error\nLINE 1: SELECT 'é' FRM t\n                    ^\n", wide);
    }
}

test "Complete.oid: an INSERT tag with no OID digits is OID 0" {
    try testing.expectEqual(@as(u32, 0), Complete.init("INSERT ").oid());
    try testing.expectEqual(@as(u32, 0), Complete.init("INSERT").oid());
    try testing.expectEqual(@as(u32, 5), Complete.init("INSERT 5 1").oid());
}

test "write: the client encoding decides what a character is under the cursor" {
    var buf: [128]u8 = undefined;
    // In a single-byte encoding the two bytes of UTF-8 'é' are two
    // characters, never decoded: no wide character among them.
    const b = body(&buf, &.{ .{ 'S', "ERROR" }, .{ 'V', "ERROR" }, .{ 'M', "syntax error" }, .{ 'P', "13" } });
    var se = try ServerError.init(testing.allocator, .{ .bytes = b }, true, "SELECT '\xc3\xa9' FRM t", .single_byte);
    defer se.deinit();
    const t = try render(&se, .{ .wide_char = isLatinSmallEAcute });
    defer testing.allocator.free(t);
    try testing.expectEqualStrings("ERROR:  syntax error\nLINE 1: SELECT '\xc3\xa9' FRM t\n                    ^\n", t);
}

test "Collector.finish: memory running out for the tag frees everything, and the collector is consumed" {
    const query = @import("query.zig");
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{});
    const gpa = fa.allocator();
    const name64: []const u8 = &@as([64]u8, @splat('n'));
    const fields = [_]query.Field{.{ .name = name64, .table_oid = 0, .column = 0, .type_oid = 25, .type_size = -1, .type_modifier = -1, .format = .text }};
    // A value fills all but one byte of what the byte list holds: the tag
    // needs it to grow.
    var col = try query.Collector.init(gpa, &fields);
    const room = (col.b.bytes.capacity - col.b.bytes.items.len) -| 1;
    const row = try testing.allocator.alloc(u8, 4 + room);
    defer testing.allocator.free(row);
    std.mem.writeInt(u32, row[0..4], @intCast(room), .big);
    @memset(row[4..], 'v');
    try col.addRow(gpa, .{ .count = 1, .bytes = row });
    fa.fail_index = fa.alloc_index;
    fa.resize_fail_index = fa.resize_index;
    try testing.expectError(error.OutOfMemory, col.finish(gpa, "SELECT 1"));
    col.deinit(gpa);
}
