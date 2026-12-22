// SPDX-License-Identifier: MIT

//! Expressions with the answers of a live PostgreSQL server
//! (`tools/gen_vectors.py` wrote `testdata/vectors.tsv`).

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const root = @import("root.zig");
const tz = @import("tz");
const datefmt = @import("datefmt");

const text_order = @import("parse.zig").text_order;
const maybe_varchar = @import("parse.zig").maybe_varchar;
const embedded = @embedFile("testdata/vectors.tsv");

/// The committed answers, or the file `PGEXPR_VECTORS` names (another seed or time zone
/// of `tools/gen_vectors.py`, compared and not committed).
fn vectors(gpa: std.mem.Allocator) ![]const u8 {
    // the variable is read on POSIX only: Windows keeps its environment in UTF-16,
    // WASI hands it over through its own calls
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return embedded;
    const path = std.testing.environ.getPosix("PGEXPR_VECTORS") orelse return embedded;
    return std.Io.Dir.cwd().readFileAlloc(testing.io, path, gpa, .limited(64 << 20));
}

/// The errors of evaluation, and of a literal read while compiling, as
/// SQLSTATEs; null for a refusal before anything is computed.
fn sqlstate(e: anyerror) ?[]const []const u8 {
    return switch (e) {
        error.DivisionByZero => &.{"22012"},
        error.OutOfRange => &.{ "22003", "22008", "22015" },
        // 22P05: a \u0000 in the string of a jsonb, or of a json read by its accessors
        error.InvalidText => &.{ "22P02", "22007", "22P05" },
        // a literal read while compiling that is out of range is the same refusal; an
        // E'' escape that makes no UTF-8 (22021) or a \u without its digits (22025)
        error.InvalidLiteral => &.{ "22P02", "22007", "22008", "22015", "22021", "22025", "22P05", "22003" },
        error.InvalidPattern => &.{"22025"},
        error.NegativeLength => &.{"22011"},
        // an offset of 16 hours or more: the server refuses it, the module does not read it
        // a field the server has no value of for the type: 0A000
        // a regular expression the server refuses (2201B), a SIMILAR pattern with more than
        // two escape-double-quotes (2200C): the module refuses them too; a text or a character
        // past what the server builds (54000), an argument WIDTH_BUCKET refuses (2201G)
        // the bounds of an array literal the wrong way round (2202E), a null start of ARRAY_POSITION (22004)
        error.Unsupported => &.{ "22009", "0A000", "2201B", "2200C", "54000", "2201G", "2202E", "22004" },
        else => null,
    };
}

test "a live server's answers" {
    const gpa = testing.allocator;
    var cols: std.ArrayList(root.Column) = .empty;
    defer cols.deinit(gpa);
    var rows: [8][32]?[]const u8 = undefined;
    var row_count: usize = 0;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();

    var zone: ?*const tz.Zone = null;
    // CURRENT_DATE of the server's transaction, in days since 1970: what `age(x)` counts from
    var today: ?i64 = null;
    var checked: usize = 0;
    var wrong: usize = 0;
    const file = try vectors(gpa);
    defer if (file.ptr != embedded.ptr) gpa.free(file);
    var lines = std.mem.splitScalar(u8, file, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var it = std.mem.splitScalar(u8, line, '\t');
        const first = it.next().?;
        if (std.mem.eql(u8, first, "# zone")) {
            zone = tz.full.find(it.next().?) orelse return error.UnknownZone;
            continue;
        }
        if (std.mem.eql(u8, first, "# today")) {
            const text = it.next().?;
            today = datefmt.ymdToEpochDay(try std.fmt.parseInt(i32, text[0..4], 10), try std.fmt.parseInt(u32, text[5..7], 10), try std.fmt.parseInt(u32, text[8..10], 10));
            continue;
        }
        if (std.mem.eql(u8, first, "# columns")) {
            while (it.next()) |c| {
                const sp = std.mem.findScalar(u8, c, ' ').?;
                try cols.append(gpa, .{ .name = c[0..sp], .type = .of(c[sp + 1 ..]) });
            }
            continue;
        }
        if (std.mem.eql(u8, first, "# row")) {
            for (rows[row_count][0..cols.items.len]) |*v| {
                const x = it.next().?;
                v.* = if (std.mem.eql(u8, x, "\\N")) null else x;
            }
            row_count += 1;
            continue;
        }
        if (line[0] == '#') continue;
        _ = arena.reset(.retain_capacity);
        const row: root.Row = .{ .values = rows[try std.fmt.parseInt(usize, first, 10)][0..cols.items.len], .time_zone = zone, .today = today };
        const type_name = it.next().?;
        const want = it.next().?;
        const src = it.rest();
        checked += 1;
        const got = answer(arena.allocator(), src, cols.items, row);
        // two strings of a jsonb ordered: the server's collation decides, the module refuses
        const json_order = got == .failed and got.failed == error.Unsupported and ordersText(src) and namesJson(src);
        // an ARRAY of a text column beside another array: `Column` does not tell a character
        // varying, for which the server has no such operator, so the module refuses both
        const varchar = got == .varchar and (std.mem.find(u8, src, "ARRAY[") != null or std.mem.find(u8, src, "array[") != null);
        if (varchar) continue;
        if (!json_order and (!agree(got, type_name, want) or (got == .text_order and !ordersText(src)))) {
            wrong += 1;
            if (wrong <= 60) std.debug.print("{s}\n   row {s}: server {s} {s}, here {s}\n", .{ src, first, type_name, want, got.text(arena.allocator()) });
        }
    }
    try testing.expect(checked > 3000);
    if (wrong > 0) {
        std.debug.print("{d} of {d} differ\n", .{ wrong, checked });
        return error.DiffersFromTheServer;
    }
}

const Answer = union(enum) {
    refused: root.CompileError,
    /// `t < t`: the server answers by its collation, the module refuses.
    text_order,
    /// `ARRAY[t] = ta`, where `t` may be a `character varying`.
    varchar,
    failed: root.EvalError,
    value: struct { type: root.Type, text: ?[]const u8 },

    fn text(a: Answer, arena: std.mem.Allocator) []const u8 {
        return switch (a) {
            .refused => |e| arena.print("refused {t}", .{e}) catch "?",
            .text_order => "refused: an order of texts",
            .varchar => "refused: a character varying perhaps",
            .failed => |e| arena.print("failed {t}", .{e}) catch "?",
            .value => |v| arena.print("{t} {s}", .{ v.type, v.text orelse "null" }) catch "?",
        };
    }
};

fn answer(arena: std.mem.Allocator, src: []const u8, cols: []const root.Column, row: root.Row) Answer {
    var d: root.Diagnostic = .{};
    var e = root.compile(testing.allocator, src, cols, &d) catch |err|
        return if (std.mem.eql(u8, d.reason, text_order)) .text_order else if (std.mem.eql(u8, d.reason, maybe_varchar)) .varchar else .{ .refused = err };
    defer e.deinit(testing.allocator);
    const t = e.text(arena, row) catch |err| return .{ .failed = err };
    // the text of a constant is the tree's
    return .{ .value = .{ .type = e.type, .text = if (t) |s| arena.dupe(u8, s) catch return .{ .failed = error.OutOfMemory } else null } };
}

/// Whether the expression has anything that asks for an order: not `<>`, nor the
/// JSON operators `->`, `->>`, `#>`, `#>>`, `@>`, `<@`.
fn ordersText(src: []const u8) bool {
    for ([_][]const u8{ "greatest", "least", "GREATEST", "LEAST", "between", "BETWEEN" }) |w| if (std.mem.find(u8, src, w) != null) return true;
    for (src, 0..) |c, i| switch (c) {
        '<' => if (i + 1 == src.len or (src[i + 1] != '>' and src[i + 1] != '@')) return true,
        '>' => if (i == 0 or std.mem.findScalar(u8, "<-#@>", src[i - 1]) == null) return true,
        else => {},
    };
    return false;
}

/// Whether the expression has a `jsonb` in it: the vectors' columns `jb`, `js` and `ja`, or the type.
fn namesJson(src: []const u8) bool {
    for ([_][]const u8{ "json", "JSON", "jb", "js", "ja" }) |w| if (std.mem.find(u8, src, w) != null) return true;
    return false;
}

/// An `ARRAY[…]` of a `character varying` column is a `text[]` here: `Type` has one text.
fn sameType(got: root.Type, want: root.Type) bool {
    return got == want or got == .text_array and want == .varchar_array;
}

fn agree(got: Answer, type_name: []const u8, want: []const u8) bool {
    if (got == .text_order) return true;
    switch (want[0]) {
        '!' => {
            const state = want[1..];
            // a class 42 error, or a size no type has, is a refusal before anything is computed
            // except a number template's syntax error (42601), which the server raises only when the
            // call runs: a NULL argument spares it, so here it is a failure at run time
            if (std.mem.eql(u8, state, "42601")) return got == .refused or (got == .failed and got.failed == error.InvalidText);
            if (std.mem.startsWith(u8, state, "42")) return got == .refused;
            // a time zone the module does not know, or an interval with days as one: the server's 22023
            if (std.mem.eql(u8, state, "22023")) return got == .refused or (got == .failed and got.failed == error.Unsupported);
            const e: anyerror = switch (got) {
                .refused => |e| e,
                .failed => |e| e,
                .value, .text_order, .varchar => return false,
            };
            for (sqlstate(e) orelse return false) |s| if (std.mem.eql(u8, s, state)) return true;
            return false;
        },
        else => {
            if (got != .value or !sameType(got.value.type, .of(type_name))) return false;
            const t = got.value.text orelse return want[0] != '=';
            return want[0] == '=' and std.mem.eql(u8, want[1..], t);
        },
    }
}
