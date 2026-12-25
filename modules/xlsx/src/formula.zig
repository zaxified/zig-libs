// SPDX-License-Identifier: MIT

//! The formula of a cell that shares another's: the text of the first one with
//! its relative references moved as far as the cell is from it, which is what a
//! spreadsheet does when it copies a formula. One pass over the text, no
//! allocation: what a formula costs is its length.

const std = @import("std");
const cell = @import("cell.zig");

/// Write `text` moved `rows` down and `cols` right to `out.put(bytes)`. What a
/// text in quotes, a quoted sheet name or `[…]` holds is not a reference, and
/// neither is a name of a function, sheet or table, or a name too large for a
/// cell. A reference moved off the sheet is `#REF!`, a range with one end off
/// it too.
///
/// In `x:Name!`, `x` is the first sheet of a range of sheets unless it is a
/// cell of the grid or stands behind a `!`: a sheet named like a cell is quoted
/// by Excel, so an unquoted `JAN2024:` is the cell, `Jan:` and `XFE1:` are
/// sheets.
pub fn shift(text: []const u8, rows: i64, cols: i64, out: anytype) !void {
    var i: usize = 0;
    // What is not moved is copied in pieces from here.
    var kept: usize = 0;
    while (i < text.len) {
        const c = text[i];
        if (c == '"' or c == '\'') {
            i = quotedEnd(text, i);
        } else if (c == '[') {
            i = bracketEnd(text, i);
        } else if (isWord(c)) {
            const end = wordEnd(text, i);
            const first = text[i..end];
            const next: u8 = if (end < text.len) text[end] else 0;
            // A function, a sheet or a table.
            if (next == '(' or next == '!' or next == '[') {
                i = end;
                continue;
            }
            if (next == ':') {
                const last = wordEnd(text, end + 1);
                const second = text[end + 1 .. last];
                const after: u8 = if (last < text.len) text[last] else 0;
                const sheets = second.len != 0 and after == '!' and (i == 0 or text[i - 1] != '!') and
                    if (Ref.parse(first)) |a| a.kind() != .cell else true;
                if (sheets) {
                    // `Sheet1:Sheet3!A1`.
                    i = last;
                    continue;
                }
                if (second.len != 0 and after != '(' and after != '[' and after != '!') {
                    if (Ref.parse(first)) |a| if (Ref.parse(second)) |b| if (a.kind() == b.kind()) {
                        const x = a.moved(rows, cols);
                        const y = b.moved(rows, cols);
                        try out.put(text[kept..i]);
                        if (x != null and y != null) {
                            try x.?.write(first, a, out);
                            try out.put(":");
                            try y.?.write(second, b, out);
                        } else try out.put("#REF!");
                        i = last;
                        kept = last;
                        continue;
                    };
                }
            }
            // Alone, only a cell is a reference: `AB` and `12` are not.
            if (Ref.parse(first)) |a| if (a.kind() == .cell) {
                try out.put(text[kept..i]);
                if (a.moved(rows, cols)) |x| try x.write(first, a, out) else try out.put("#REF!");
                kept = end;
            };
            i = end;
        } else i += 1;
    }
    try out.put(text[kept..]);
}

/// Letters, digits and what names are made of; `$` of a fixed reference.
fn isWord(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '\\' or c == '?' or c == '$' or c >= 0x80;
}

fn wordEnd(text: []const u8, from: usize) usize {
    var i = from;
    while (i < text.len and isWord(text[i])) i += 1;
    return i;
}

/// Past the closing quote; two of them stand for one. The text's end without it.
fn quotedEnd(text: []const u8, from: usize) usize {
    const q = text[from];
    var i = from + 1;
    while (i < text.len) : (i += 1) {
        if (text[i] != q) continue;
        if (i + 1 < text.len and text[i + 1] == q) {
            i += 1;
            continue;
        }
        return i + 1;
    }
    return text.len;
}

/// Past the `]` that closes the one at `from`. `'` makes the next byte plain, as
/// in a column's name of a table.
fn bracketEnd(text: []const u8, from: usize) usize {
    var depth: usize = 0;
    var i = from;
    while (i < text.len) : (i += 1) switch (text[i]) {
        '\'' => i += 1,
        '[' => depth += 1,
        ']' => {
            depth -= 1;
            if (depth == 0) return i + 1;
        },
        else => {},
    };
    return text.len;
}

/// A cell (`$B7`), or a whole column or row of a range (`B`, `$7`). Counted
/// from 0.
const Ref = struct {
    col: ?u32 = null,
    row: ?u32 = null,
    col_fixed: bool = false,
    row_fixed: bool = false,

    const Kind = enum { cell, column, row };

    fn kind(r: Ref) Kind {
        return if (r.col == null) .row else if (r.row == null) .column else .cell;
    }

    /// Null when `word` is not one: a name, a number, or past the sheet's edge,
    /// which makes it a name.
    fn parse(word: []const u8) ?Ref {
        var r: Ref = .{};
        var i: usize = 0;
        var fixed = i < word.len and word[i] == '$';
        if (fixed) i += 1;
        var col: u32 = 0;
        const letters = i;
        while (i < word.len and std.ascii.isAlphabetic(word[i])) : (i += 1) {
            if (i - letters == 3) return null;
            col = col * 26 + (std.ascii.toUpper(word[i]) - 'A' + 1);
        }
        if (i != letters) {
            if (col > cell.max_columns) return null;
            r.col = col - 1;
            r.col_fixed = fixed;
            fixed = i < word.len and word[i] == '$';
            if (fixed) i += 1;
        }
        const digits = i;
        var row: u32 = 0;
        while (i < word.len and std.ascii.isDigit(word[i])) : (i += 1) {
            // Seven digits hold every row; a leading 0 is none.
            if (i - digits == 7 or (i == digits and word[i] == '0')) return null;
            row = row * 10 + (word[i] - '0');
        }
        if (i != digits) {
            if (row > cell.max_rows) return null;
            r.row = row - 1;
            r.row_fixed = fixed;
        } else if (fixed) return null;
        if (i != word.len or (r.col == null and r.row == null)) return null;
        return r;
    }

    fn moved(r: Ref, rows: i64, cols: i64) ?Ref {
        var out = r;
        if (r.col) |c| if (!r.col_fixed) {
            const n = @as(i64, c) +| cols;
            if (n < 0 or n >= cell.max_columns) return null;
            out.col = @intCast(n);
        };
        if (r.row) |w| if (!r.row_fixed) {
            const n = @as(i64, w) +| rows;
            if (n < 0 or n >= cell.max_rows) return null;
            out.row = @intCast(n);
        };
        return out;
    }

    /// `word` as it was when nothing moved, else in capitals.
    fn write(r: Ref, word: []const u8, was: Ref, out: anytype) !void {
        if (std.meta.eql(r, was)) return out.put(word);
        if (r.col) |c| {
            var buf: [3]u8 = undefined;
            if (r.col_fixed) try out.put("$");
            try out.put(cell.columnName(&buf, c));
        }
        if (r.row) |w| {
            var buf: [8]u8 = undefined;
            if (r.row_fixed) try out.put("$");
            try out.put(std.mem.print(&buf, "{d}", .{w + 1}) catch unreachable);
        }
    }
};

const testing = std.testing;

fn expectShift(want: []const u8, text: []const u8, rows: i64, cols: i64) !void {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const Sink = struct {
        w: *std.Io.Writer,
        fn put(s: @This(), bytes: []const u8) std.Io.Writer.Error!void {
            try s.w.writeAll(bytes);
        }
    };
    try shift(text, rows, cols, Sink{ .w = &out.writer });
    errdefer std.debug.print("{s} moved {d},{d}\n", .{ text, rows, cols });
    try testing.expectEqualStrings(want, out.written());
}

test "what is a reference, and what only looks like one" {
    try expectShift("B2+$B$2+B$1+$A2", "A1+$B$2+A$1+$A1", 1, 1);
    try expectShift("SUM(2:2)+SUM(B:B)+SUM($A:B)+SUM(2:$2)", "SUM(1:1)+SUM(A:A)+SUM($A:A)+SUM(1:$2)", 1, 1);
    try expectShift("B2:C3*2", "A1:B2*2", 1, 1);
    // texts, sheets, tables, functions, names
    try expectShift("\"A1\"&\"a \"\"B2\"", "\"A1\"&\"a \"\"B2\"", 1, 1);
    try expectShift("'A1'!B2+Sheet1!B2+'It''s A1'!B2", "'A1'!A1+Sheet1!A1+'It''s A1'!A1", 1, 1);
    try expectShift("A1!B2+Sheet1:Sheet3!B2", "A1!A1+Sheet1:Sheet3!A1", 1, 1);
    try expectShift("LOG10(B2)+ATAN2(B2,1)+AB12(B2)", "LOG10(A1)+ATAN2(A1,1)+AB12(A1)", 1, 1);
    try expectShift("Tbl[A1]+Tbl[[#This Row],[A1]]+Tbl['[A1]+[1]Sheet!B2+B2", "Tbl[A1]+Tbl[[#This Row],[A1]]+Tbl['[A1]+[1]Sheet!A1+A1", 1, 1);
    try expectShift("name_A1+A1_x+A1.B+AAAA1+XFE1+A1048577+A0+A01+1E5+1.5+TRUE+#N/A", "name_A1+A1_x+A1.B+AAAA1+XFE1+A1048577+A0+A01+1E5+1.5+TRUE+#N/A", 3, 3);
    try expectShift("{1,2;3,4}+B1#", "{1,2;3,4}+A1#", 0, 1);
    // unchanged spelling where nothing moves, capitals where it does
    try expectShift("$a$1+a1", "$a$1+a1", 0, 0);
    try expectShift("$a$1+B1", "$a$1+a1", 0, 1);
}

test "a cell in front of a sheet's name is not the first of two sheets" {
    try expectShift("SUM(A2:Sheet1!A6)", "SUM(A1:Sheet1!A5)", 1, 0);
    try expectShift("Sheet1!A2:Sheet1!A6", "Sheet1!A1:Sheet1!A5", 1, 0);
    try expectShift("'Sheet1'!A2:'Sheet1'!A6", "'Sheet1'!A1:'Sheet1'!A5", 1, 0);
    try expectShift("SUM(A2:'My sheet'!A6)", "SUM(A1:'My sheet'!A5)", 1, 0);
    // Behind a `!` even a word that could name a sheet is what it looks like.
    try expectShift("Data!AC2:AB3!B2", "Data!AB1:AB3!A1", 1, 1);
    // Sheets: no cell of the grid in front.
    try expectShift("Jan:Mar!B2+XFE1:XFE3!B2+JANU1:MARU1!B2+'JAN2024:MAR2024'!B2", "Jan:Mar!A1+XFE1:XFE3!A1+JANU1:MARU1!A1+'JAN2024:MAR2024'!A1", 1, 1);
    // A cell of the grid, so Excel would have quoted a sheet of this name.
    try expectShift("JAN2025:MAR2024!A2", "JAN2024:MAR2024!A1", 1, 0);
}

test "off the sheet is #REF!" {
    try expectShift("#REF!+B1", "A1+B2", -1, 0);
    try expectShift("#REF!+Sheet1!#REF!", "XFD1+Sheet1!XFD1", 0, 1);
    try expectShift("#REF!", "A1048576", 1, 0);
    try expectShift("SUM(#REF!)", "SUM(A1:B2)", -1, 0);
    try expectShift("SUM(#REF!)+SUM(#REF!)", "SUM(A:B)+SUM(1:2)", -1, -1);
    try expectShift("XFD1048576", "A1", 1048575, 16383);
    try expectShift("A1", "XFD1048576", -1048575, -16383);
    try expectShift("#REF!", "A1", std.math.maxInt(i64), 0);
}

test "an unclosed quote or bracket takes the rest" {
    try expectShift("B1+\"A1", "A1+\"A1", 0, 1);
    try expectShift("B1+'A1", "A1+'A1", 0, 1);
    try expectShift("B1+[A1", "A1+[A1", 0, 1);
    try expectShift("B1+[A1'", "A1+[A1'", 0, 1);
    try expectShift("B1:", "A1:", 0, 1);
    try expectShift("", "", 1, 1);
}
