// SPDX-License-Identifier: MIT

//! A server's ErrorResponse or NoticeResponse as a typed value: the severity,
//! the SQLSTATE and every field the server sent, with the text libpq shows
//! for it written on demand (`write`, libpq's PQresultErrorMessage layout
//! from `message.zig`) instead of being formatted once when it arrives.
//!
//! The module has no table of SQLSTATE names (libpq has none either): a code
//! is its five characters. `isRetryable` knows the two codes the
//! documentation names as "retry the transaction" (serialization failure and
//! deadlock).

const std = @import("std");
const wire = @import("wire.zig");
const message = @import("message.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

/// The non-localized severity (field `V`, servers 9.6+; else `S`).
pub const Severity = enum {
    @"error",
    fatal,
    panic,
    warning,
    notice,
    debug,
    info,
    log,
    /// Neither field holds one of the documented words (a pre-9.6 server
    /// sending a localized `S` only).
    unknown,

    pub fn of(text: []const u8) Severity {
        const words = [_]struct { []const u8, Severity }{
            .{ "ERROR", .@"error" },  .{ "FATAL", .fatal },   .{ "PANIC", .panic },
            .{ "WARNING", .warning }, .{ "NOTICE", .notice }, .{ "DEBUG", .debug },
            .{ "INFO", .info },       .{ "LOG", .log },
        };
        for (words) |w| if (std.mem.eql(u8, text, w[0])) return w[1];
        return .unknown;
    }
};

/// A five-character SQLSTATE. A server field of another length is kept as
/// `unknown_code` ("?????"), never as a short slice.
pub const Sqlstate = struct {
    code: [5]u8,

    pub const unknown_code: Sqlstate = .{ .code = "?????".* };

    pub fn of(text: []const u8) Sqlstate {
        if (text.len != 5) return unknown_code;
        return .{ .code = text[0..5].* };
    }

    /// The class: the first two characters ("23" integrity constraint
    /// violation, "40" transaction rollback, …).
    pub fn class(s: Sqlstate) [2]u8 {
        return s.code[0..2].*;
    }

    pub fn eql(s: Sqlstate, code: []const u8) bool {
        return std.mem.eql(u8, &s.code, code);
    }
};

pub const ErrorField = struct { code: u8, value: []const u8 };

/// How `write` lays the text out (PQsetErrorVerbosity,
/// PQsetErrorContextVisibility; libpq's defaults).
pub const FormatOptions = struct {
    verbosity: message.Verbosity = .default,
    show_context: message.ContextVisibility = .errors,
    /// Which characters take two columns under the error cursor; null
    /// counts each as one (the module ships no Unicode tables).
    wide_char: ?*const fn (cp: u21) bool = null,
};

pub const ServerError = struct {
    gpa: Allocator,
    /// An ErrorResponse (false: a NoticeResponse).
    is_error: bool,
    severity: Severity,
    sqlstate: Sqlstate,
    /// Every field, in the server's order; the values point into `bytes`.
    fields: []ErrorField,
    /// The statement an error position (`P`) refers to, when the request
    /// carried one (libpq's errQuery). Owned.
    query: ?[]u8 = null,
    /// The client_encoding when it arrived (how the cursor counts
    /// characters).
    encoding: message.Encoding = .utf8,
    bytes: []u8,

    /// A copy of `fields` (a decoded ErrorResponse or NoticeResponse) and of
    /// `query` (the request's statement, kept only when the server sent a
    /// statement position, as libpq keeps it).
    pub fn init(gpa: Allocator, fields: wire.Fields, is_error: bool, query: ?[]const u8, encoding: message.Encoding) Allocator.Error!ServerError {
        var total: usize = 0;
        var n: usize = 0;
        var it = fields.iterator();
        while (it.next()) |f| {
            total += f.value.len;
            n += 1;
        }
        const bytes = try gpa.alloc(u8, total);
        errdefer gpa.free(bytes);
        const list = try gpa.alloc(ErrorField, n);
        errdefer gpa.free(list);
        var off: usize = 0;
        it = fields.iterator();
        var i: usize = 0;
        while (it.next()) |f| : (i += 1) {
            @memcpy(bytes[off..][0..f.value.len], f.value);
            list[i] = .{ .code = f.code, .value = bytes[off..][0..f.value.len] };
            off += f.value.len;
        }
        var se: ServerError = .{ .gpa = gpa, .is_error = is_error, .severity = .unknown, .sqlstate = .unknown_code, .fields = list, .encoding = encoding, .bytes = bytes };
        se.severity = Severity.of(se.field('V') orelse se.field('S') orelse "");
        se.sqlstate = .of(se.field('C') orelse "");
        if (query) |q| if (se.field('P') != null) {
            se.query = try gpa.dupe(u8, q);
        };
        return se;
    }

    pub fn deinit(se: *ServerError) void {
        se.gpa.free(se.fields);
        se.gpa.free(se.bytes);
        if (se.query) |q| se.gpa.free(q);
        se.* = undefined;
    }

    /// The first field with this code (PQresultErrorField).
    pub fn field(se: *const ServerError, code: u8) ?[]const u8 {
        for (se.fields) |f| if (f.code == code) return f.value;
        return null;
    }

    /// The primary message (`M`); "" when the server sent none.
    pub fn messageText(se: *const ServerError) []const u8 {
        return se.field('M') orelse "";
    }

    pub fn detail(se: *const ServerError) ?[]const u8 {
        return se.field('D');
    }

    pub fn hint(se: *const ServerError) ?[]const u8 {
        return se.field('H');
    }

    /// The statement position (`P`, 1-based characters), when it is a
    /// number.
    pub fn position(se: *const ServerError) ?u32 {
        return std.fmt.parseInt(u32, se.field('P') orelse return null, 10) catch null;
    }

    /// The constraint, table, column, data type and schema an error names
    /// (`n`, `t`, `c`, `d`, `s`).
    pub fn constraintName(se: *const ServerError) ?[]const u8 {
        return se.field('n');
    }
    pub fn tableName(se: *const ServerError) ?[]const u8 {
        return se.field('t');
    }
    pub fn columnName(se: *const ServerError) ?[]const u8 {
        return se.field('c');
    }
    pub fn dataTypeName(se: *const ServerError) ?[]const u8 {
        return se.field('d');
    }
    pub fn schemaName(se: *const ServerError) ?[]const u8 {
        return se.field('s');
    }

    /// The transaction can be run again as it was: a serialization failure
    /// (40001) or a deadlock (40P01), the two the documentation tells
    /// applications to retry.
    pub fn isRetryable(se: *const ServerError) bool {
        return se.sqlstate.eql("40001") or se.sqlstate.eql("40P01");
    }

    /// libpq's text for it (PQresultErrorMessage's layout), with the given
    /// settings. `scratch` holds the error cursor's characters; without
    /// memory the cursor is left out, as libpq leaves it out.
    pub fn write(se: *const ServerError, scratch: Allocator, w: *Writer, opts: FormatOptions) Writer.Error!void {
        const Get = struct {
            fn get(ctx: *const anyopaque, code: u8) ?[]const u8 {
                const self: *const ServerError = @ptrCast(@alignCast(ctx));
                return self.field(code);
            }
        };
        try message.write(scratch, w, .{ .is_error = se.is_error, .fields = Get.get, .ctx = se, .query = se.query }, opts.verbosity, opts.show_context, .{ .encoding = se.encoding, .wide = opts.wide_char });
    }

    /// `{f}`: the text with libpq's default settings.
    pub fn format(se: *const ServerError, w: *Writer) Writer.Error!void {
        return se.write(se.gpa, w, .{});
    }
};

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A field list as the decoder sees it: code, value, NUL; a final NUL.
fn testFields(comptime pairs: []const struct { u8, []const u8 }) wire.Fields {
    const bytes = comptime blk: {
        var b: []const u8 = "";
        for (pairs) |p| b = b ++ [_]u8{p[0]} ++ p[1] ++ "\x00";
        break :blk b ++ "\x00";
    };
    return (wire.decode(.{ .tag = 'E', .payload = bytes }) catch unreachable).error_response;
}

test "fields are copied in order; severity from V before S, SQLSTATE typed" {
    const f = testFields(&.{ .{ 'S', "FEHLER" }, .{ 'V', "ERROR" }, .{ 'C', "23505" }, .{ 'M', "duplicate key" }, .{ 'D', "Key (id)=(1) exists." }, .{ 'n', "t_pkey" }, .{ 't', "t" } });
    var se = try ServerError.init(testing.allocator, f, true, null, .utf8);
    defer se.deinit();
    try testing.expectEqual(Severity.@"error", se.severity);
    try testing.expectEqualStrings("23505", &se.sqlstate.code);
    try testing.expectEqualStrings("23", &se.sqlstate.class());
    try testing.expectEqualStrings("duplicate key", se.messageText());
    try testing.expectEqualStrings("Key (id)=(1) exists.", se.detail().?);
    try testing.expectEqualStrings("t_pkey", se.constraintName().?);
    try testing.expectEqualStrings("t", se.tableName().?);
    try testing.expectEqual(@as(?[]const u8, null), se.hint());
    try testing.expectEqual(@as(usize, 7), se.fields.len);
    try testing.expectEqual(@as(u8, 'S'), se.fields[0].code);
    try testing.expectEqualStrings("FEHLER", se.fields[0].value);
    try testing.expect(!se.isRetryable());
}

test "a localized S alone, a short SQLSTATE, a notice" {
    var a = try ServerError.init(testing.allocator, testFields(&.{ .{ 'S', "WARNING" }, .{ 'C', "01" }, .{ 'M', "m" } }), false, null, .utf8);
    defer a.deinit();
    try testing.expectEqual(Severity.warning, a.severity);
    try testing.expectEqualStrings("?????", &a.sqlstate.code);
    try testing.expect(!a.is_error);
    var b = try ServerError.init(testing.allocator, testFields(&.{.{ 'S', "FEHLER" }}), true, null, .utf8);
    defer b.deinit();
    try testing.expectEqual(Severity.unknown, b.severity);
    try testing.expectEqualStrings("", b.messageText());
}

test "the two retryable codes" {
    inline for (.{ "40001", "40P01" }) |code| {
        var se = try ServerError.init(testing.allocator, testFields(&.{ .{ 'V', "ERROR" }, .{ 'C', code } }), true, null, .utf8);
        defer se.deinit();
        try testing.expect(se.isRetryable());
    }
    var other = try ServerError.init(testing.allocator, testFields(&.{ .{ 'V', "ERROR" }, .{ 'C', "40002" } }), true, null, .utf8);
    defer other.deinit();
    try testing.expect(!other.isRetryable());
}

test "the query is kept only with a statement position; the text is libpq's layout, on demand" {
    const f = testFields(&.{ .{ 'S', "ERROR" }, .{ 'V', "ERROR" }, .{ 'C', "42601" }, .{ 'M', "syntax error at or near \"FORM\"" }, .{ 'P', "10" } });
    var se = try ServerError.init(testing.allocator, f, true, "SELECT 1 FORM t", .utf8);
    defer se.deinit();
    try testing.expectEqualStrings("SELECT 1 FORM t", se.query.?);
    try testing.expectEqual(@as(?u32, 10), se.position());

    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try se.write(testing.allocator, &out.writer, .{});
    try testing.expectEqualStrings("ERROR:  syntax error at or near \"FORM\"\nLINE 1: SELECT 1 FORM t\n                 ^\n", out.written());

    out.clearRetainingCapacity();
    try se.write(testing.allocator, &out.writer, .{ .verbosity = .verbose });
    try testing.expectEqualStrings("ERROR:  42601: syntax error at or near \"FORM\"\nLINE 1: SELECT 1 FORM t\n                 ^\n", out.written());

    out.clearRetainingCapacity();
    try out.writer.print("{f}", .{&se});
    try testing.expectEqualStrings("ERROR:  syntax error at or near \"FORM\"\nLINE 1: SELECT 1 FORM t\n                 ^\n", out.written());

    var no_pos = try ServerError.init(testing.allocator, testFields(&.{.{ 'M', "x" }}), true, "SELECT 1", .utf8);
    defer no_pos.deinit();
    try testing.expectEqual(@as(?[]u8, null), no_pos.query);
    try testing.expectEqual(@as(?u32, null), no_pos.position());
}

test "context shows for errors and not for notices under the default visibility" {
    const pairs = .{ .{ 'S', "NOTICE" }, .{ 'M', "m" }, .{ 'W', "PL/pgSQL function f()" } };
    var notice = try ServerError.init(testing.allocator, testFields(&pairs), false, null, .utf8);
    defer notice.deinit();
    var err = try ServerError.init(testing.allocator, testFields(&pairs), true, null, .utf8);
    defer err.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try notice.write(testing.allocator, &out.writer, .{});
    try testing.expectEqualStrings("NOTICE:  m\n", out.written());
    out.clearRetainingCapacity();
    try err.write(testing.allocator, &out.writer, .{});
    try testing.expectEqualStrings("NOTICE:  m\nCONTEXT:  PL/pgSQL function f()\n", out.written());
}

test "allocation failures leave nothing behind" {
    const f = testFields(&.{ .{ 'S', "ERROR" }, .{ 'M', "m" }, .{ 'P', "1" } });
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(a: Allocator, fields: wire.Fields) !void {
            var se = try ServerError.init(a, fields, true, "q", .utf8);
            se.deinit();
        }
    }.run, .{f});
}
