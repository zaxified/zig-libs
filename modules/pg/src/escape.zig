// SPDX-License-Identifier: MIT

//! Escaping text into SQL: literals and identifiers in the connection's
//! client encoding, as libpq's PQescapeLiteral, PQescapeIdentifier and
//! PQescapeStringConn do; bytea's text form both ways (PQescapeByteaConn,
//! PQunescapeBytea).
//!
//! Parameters (`Conn.query` with arguments) are the way to put values into
//! a statement; these are for what parameters cannot carry: identifiers in
//! DDL, and statements built as text. Every multibyte character is checked
//! against the encoding first, because an invalid one could swallow the
//! quote after it on the server's side (CVE-2025-1094's class).
//!
//! The functions write to a `*std.Io.Writer` and do not stop at a NUL byte:
//! libpq's shape (stop at the first NUL, like strncpy) is `pg.libpq`'s.

const std = @import("std");
pub const Encoding = @import("encoding.zig").Encoding;
const Writer = std.Io.Writer;

pub const Error = error{
    /// A multibyte character runs past the end of the text.
    IncompleteMultibyteCharacter,
    /// Bytes that are not a character of the encoding.
    InvalidMultibyteCharacter,
};

/// The text libpq stores in the connection for an escape error.
pub fn message(e: Error) []const u8 {
    return switch (e) {
        error.IncompleteMultibyteCharacter => "incomplete multibyte character",
        error.InvalidMultibyteCharacter => "invalid multibyte character",
    };
}

/// Checks `s` the way PQescapeLiteral and PQescapeIdentifier do before they
/// write anything: a character cut off by the end is incomplete; from the
/// first multibyte character on, the rest must be valid.
pub fn check(enc: Encoding, s: []const u8) Error!void {
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] < 0x80) continue;
        const n = enc.charLength(s[i..]);
        if (n > s.len - i) return error.IncompleteMultibyteCharacter;
        if (enc.validPrefix(s[i..]) != s.len - i) return error.InvalidMultibyteCharacter;
        return;
    }
}

/// `s` as a string literal, quotes included: `'it''s'`. A literal with a
/// backslash is written as ` E'…'` with the backslashes doubled (and a
/// leading space, so it cannot join an identifier before it), which reads
/// the same whatever standard_conforming_strings is.
pub fn literal(w: *Writer, enc: Encoding, s: []const u8) (Error || Writer.Error)!void {
    try check(enc, s);
    const backslash = hasBackslash(enc, s);
    if (backslash) try w.writeAll(" E");
    try quoted(w, enc, s, '\'', backslash);
}

/// `s` as a quoted identifier: `"My ""Table"""`.
pub fn identifier(w: *Writer, enc: Encoding, s: []const u8) (Error || Writer.Error)!void {
    try check(enc, s);
    try quoted(w, enc, s, '"', false);
}

/// A backslash that is a character of its own: the trail byte of a
/// multibyte character (GBK's 0x5c) does not count.
fn hasBackslash(enc: Encoding, s: []const u8) bool {
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '\\') return true;
        i += if (s[i] < 0x80) 1 else enc.charLength(s[i..]);
    }
    return false;
}

fn quoted(w: *Writer, enc: Encoding, s: []const u8, q: u8, double_backslash: bool) Writer.Error!void {
    try w.writeByte(q);
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == q or (double_backslash and c == '\\')) {
            try w.writeAll(&.{ c, c });
            i += 1;
        } else if (c < 0x80) {
            try w.writeByte(c);
            i += 1;
        } else {
            // Already checked: a whole character.
            const n = enc.charLength(s[i..]);
            try w.writeAll(s[i..][0..n]);
            i += n;
        }
    }
    try w.writeByte(q);
}

/// PQescapeStringConn's body, without the quotes: quotes doubled, and
/// backslashes too when standard_conforming_strings is off. It always
/// writes: an invalid or cut-off character becomes the encoding's invalid
/// two-byte sequence (the server will refuse the statement) and the
/// escaping goes on after its first byte. Returns the first problem.
pub fn string(w: *Writer, enc: Encoding, std_strings: bool, s: []const u8) Writer.Error!?Error {
    var problem: ?Error = null;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c < 0x80) {
            if (c == '\'' or (c == '\\' and !std_strings)) try w.writeByte(c);
            try w.writeByte(c);
            i += 1;
            continue;
        }
        const n = enc.charLength(s[i..]);
        const bad: ?Error = if (n > s.len - i)
            error.IncompleteMultibyteCharacter
        else if (enc.validChar(s[i..]) == null)
            error.InvalidMultibyteCharacter
        else
            null;
        if (bad) |b| {
            if (problem == null) problem = b;
            try w.writeAll(&enc.invalidSequence());
            i += 1;
        } else {
            try w.writeAll(s[i..][0..n]);
            i += n;
        }
    }
    return problem;
}

/// bytea's hex text form, `\x…` (lower-case digits), as PQescapeByteaConn
/// writes it for any server since 9.0, with the backslash doubled when
/// standard_conforming_strings is off. Without the quotes.
pub fn bytea(w: *Writer, std_strings: bool, s: []const u8) Writer.Error!void {
    try w.writeAll(if (std_strings) "\\x" else "\\\\x");
    for (s) |b| try w.writeAll(&std.fmt.hex(b));
}

/// bytea's text form back to bytes, as PQunescapeBytea reads it: `\x`
/// followed by hex pairs (anything else between them skipped, a lone digit
/// at the end dropped), or the escape form (`\\` a backslash, `\ooo` an
/// octal byte, any other byte as it is, a backslash before something else
/// dropped). `s` stops at a NUL. Caller owns the result.
pub fn unescapeBytea(gpa: std.mem.Allocator, input: []const u8) error{OutOfMemory}![]u8 {
    const s = input[0 .. std.mem.indexOfScalar(u8, input, 0) orelse input.len];
    var out: std.ArrayList(u8) = try .initCapacity(gpa, s.len);
    errdefer out.deinit(gpa);
    if (s.len >= 2 and s[0] == '\\' and s[1] == 'x') {
        var i: usize = 2;
        while (i < s.len) {
            const hi = hexValue(s[i]);
            i += 1;
            if (i >= s.len or hi == null) continue;
            const lo = hexValue(s[i]);
            i += 1;
            if (lo) |l| out.appendAssumeCapacity(hi.? << 4 | l);
        }
    } else {
        var i: usize = 0;
        while (i < s.len) {
            if (s[i] != '\\') {
                out.appendAssumeCapacity(s[i]);
                i += 1;
                continue;
            }
            i += 1;
            if (i < s.len and s[i] == '\\') {
                out.appendAssumeCapacity('\\');
                i += 1;
            } else if (i + 2 < s.len and s[i] >= '0' and s[i] <= '3' and isOctal(s[i + 1]) and isOctal(s[i + 2])) {
                out.appendAssumeCapacity((s[i] - '0') << 6 | (s[i + 1] - '0') << 3 | (s[i + 2] - '0'));
                i += 3;
            }
        }
    }
    return out.toOwnedSlice(gpa);
}

fn hexValue(c: u8) ?u8 {
    return std.fmt.charToDigit(c, 16) catch null;
}

fn isOctal(c: u8) bool {
    return c >= '0' and c <= '7';
}

pub const InterpolateError = Error || Writer.Error || error{
    /// `$0`, a `$n` past the arguments, or a `$n` with identifier
    /// characters right after it (the server's "trailing junk after
    /// parameter").
    BadPlaceholder,
    /// An argument no `$n` uses.
    UnusedArgument,
    /// An argument holds a NUL byte.
    ContainsNul,
};

/// `sql` with every placeholder `$n` replaced by argument n as an escaped
/// literal (null as `null`), each with a space before and after it so it
/// can never join a `-` before it into a comment (pgx's fix for
/// CVE-2024-27289) — the simple protocol's way of taking arguments, as
/// pgx's QueryExecModeSimpleProtocol does. Placeholders are found as the
/// server's lexer finds parameters: not inside a string ('…', E'…' and
/// the other prefixes, with backslash escapes in '…' when
/// standard_conforming_strings is off), a quoted identifier, a
/// dollar-quoted string ($$…$$, $tag$…$tag$), a `--` or nested `/* */`
/// comment, nor as part of an identifier (`a$1`). Multibyte characters
/// are stepped over whole, so a trail byte that looks like a quote or a
/// backslash (Shift JIS, GBK…) stays inside its character.
// burn-arms-ok: a lexer switch over SQL characters; the parameter values are written out, nothing secret is computed in any arm.
pub fn interpolate(w: *Writer, enc: Encoding, std_strings: bool, sql: []const u8, values: []const ?[]const u8) InterpolateError!void {
    var used_buf: [64]u64 = @splat(0);
    if (values.len > used_buf.len * 64) return error.BadPlaceholder;
    var i: usize = 0;
    var from: usize = 0; // start of the text not yet written
    while (i < sql.len) {
        const c = sql[i];
        if (c >= 0x80 or isIdentStart(c)) {
            const start = i;
            i = skipIdent(enc, sql, i, true);
            const word = sql[start..i];
            if (i < sql.len and sql[i] == '\'' and word.len == 1) {
                i = skipQuoted(enc, sql, i, '\'', switch (word[0]) {
                    'e', 'E' => true,
                    'b', 'B', 'x', 'X', 'n', 'N' => !std_strings,
                    else => !std_strings,
                });
            } else if (word.len == 1 and (word[0] == 'u' or word[0] == 'U') and i + 1 < sql.len and sql[i] == '&' and (sql[i + 1] == '\'' or sql[i + 1] == '"')) {
                i = skipQuoted(enc, sql, i + 1, sql[i + 1], false);
            }
            continue;
        }
        switch (c) {
            '0'...'9' => i = skipIdent(enc, sql, i, false),
            '\'' => i = skipQuoted(enc, sql, i, '\'', !std_strings),
            '"' => i = skipQuoted(enc, sql, i, '"', false),
            '-' => i = if (i + 1 < sql.len and sql[i + 1] == '-') lineEnd(sql, i) else i + 1,
            '/' => i = if (i + 1 < sql.len and sql[i + 1] == '*') commentEnd(enc, sql, i) else i + 1,
            '$' => {
                if (i + 1 < sql.len and std.ascii.isDigit(sql[i + 1])) {
                    var j = i + 1;
                    var n: usize = 0;
                    while (j < sql.len and std.ascii.isDigit(sql[j])) : (j += 1) {
                        n = std.math.mul(usize, n, 10) catch return error.BadPlaceholder;
                        n = std.math.add(usize, n, sql[j] - '0') catch return error.BadPlaceholder;
                    }
                    if (j < sql.len and (sql[j] >= 0x80 or isIdentStart(sql[j]) or sql[j] == '$')) return error.BadPlaceholder;
                    if (n == 0 or n > values.len) return error.BadPlaceholder;
                    try w.writeAll(sql[from..i]);
                    try w.writeByte(' ');
                    if (values[n - 1]) |v| {
                        if (std.mem.indexOfScalar(u8, v, 0) != null) return error.ContainsNul;
                        try literal(w, enc, v);
                    } else try w.writeAll("null");
                    try w.writeByte(' ');
                    used_buf[(n - 1) / 64] |= @as(u64, 1) << @intCast((n - 1) % 64);
                    i = j;
                    from = j;
                } else if (dollarTag(enc, sql, i)) |tag_end| {
                    const delim = sql[i..tag_end];
                    i = if (std.mem.indexOfPos(u8, sql, tag_end, delim)) |close| close + delim.len else sql.len;
                } else i += 1;
            },
            else => i += 1,
        }
    }
    try w.writeAll(sql[from..]);
    for (0..values.len) |k| {
        if (used_buf[k / 64] & (@as(u64, 1) << @intCast(k % 64)) == 0) return error.UnusedArgument;
    }
}

fn isIdentStart(c: u8) bool {
    return std.ascii.isAlphabetic(c) or c == '_' or c >= 0x80;
}

/// Past an identifier (`ident = true`: letters, digits, `_`, `$`,
/// multibyte characters) or a number (letters, digits, `_`, `.`).
fn skipIdent(enc: Encoding, sql: []const u8, start: usize, ident: bool) usize {
    var i = start;
    while (i < sql.len) {
        const c = sql[i];
        if (c >= 0x80) {
            i += @min(enc.charLength(sql[i..]), sql.len - i);
        } else if (std.ascii.isAlphanumeric(c) or c == '_' or (ident and c == '$') or (!ident and c == '.')) {
            i += 1;
        } else break;
    }
    return i;
}

/// Past a quoted string or identifier starting at the quote `sql[start]`:
/// a doubled quote stays inside; with `backslash`, a backslash takes the
/// next character with it. An unterminated one runs to the end.
fn skipQuoted(enc: Encoding, sql: []const u8, start: usize, q: u8, backslash: bool) usize {
    var i = start + 1;
    while (i < sql.len) {
        const c = sql[i];
        if (c >= 0x80) {
            i += @min(enc.charLength(sql[i..]), sql.len - i);
        } else if (c == q) {
            if (i + 1 < sql.len and sql[i + 1] == q) {
                i += 2;
            } else return i + 1;
        } else if (backslash and c == '\\' and i + 1 < sql.len) {
            i += 1;
            i += if (sql[i] >= 0x80) @min(enc.charLength(sql[i..]), sql.len - i) else 1;
        } else i += 1;
    }
    return i;
}

fn lineEnd(sql: []const u8, start: usize) usize {
    var i = start;
    while (i < sql.len and sql[i] != '\n' and sql[i] != '\r') i += 1;
    return i;
}

/// Past a `/* … */` comment, nested ones included.
fn commentEnd(enc: Encoding, sql: []const u8, start: usize) usize {
    var depth: usize = 0;
    var i = start;
    while (i < sql.len) {
        if (sql[i] >= 0x80) {
            i += @min(enc.charLength(sql[i..]), sql.len - i);
        } else if (i + 1 < sql.len and sql[i] == '/' and sql[i + 1] == '*') {
            depth += 1;
            i += 2;
        } else if (i + 1 < sql.len and sql[i] == '*' and sql[i + 1] == '/') {
            depth -= 1;
            i += 2;
            if (depth == 0) return i;
        } else i += 1;
    }
    return i;
}

/// The end of a dollar-quote delimiter (`$$` or `$tag$`, the tag an
/// identifier without `$`) starting at `sql[start]`, or null.
fn dollarTag(enc: Encoding, sql: []const u8, start: usize) ?usize {
    var i = start + 1;
    if (i < sql.len and sql[i] == '$') return i + 1;
    if (i >= sql.len or !isIdentStart(sql[i])) return null;
    while (i < sql.len) {
        const c = sql[i];
        if (c == '$') return i + 1;
        if (c >= 0x80) {
            i += @min(enc.charLength(sql[i..]), sql.len - i);
        } else if (std.ascii.isAlphanumeric(c) or c == '_') {
            i += 1;
        } else return null;
    }
    return null;
}

const testing = std.testing;

fn lit(enc: Encoding, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try literal(&aw.writer, enc, s);
    return aw.toOwnedSlice();
}

test "literals and identifiers" {
    const a = try lit(.utf8, "it's");
    defer testing.allocator.free(a);
    try testing.expectEqualStrings("'it''s'", a);
    const b = try lit(.utf8, "a\\b'é");
    defer testing.allocator.free(b);
    try testing.expectEqualStrings(" E'a\\\\b''é'", b);
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try identifier(&aw.writer, .utf8, "My \"T\\able\"");
    try testing.expectEqualStrings("\"My \"\"T\\able\"\"\"", aw.written());
    try testing.expectError(error.IncompleteMultibyteCharacter, lit(.utf8, "ab\xc3"));
    try testing.expectError(error.InvalidMultibyteCharacter, lit(.utf8, "\xc3\xa9\xff'"));
    // A GBK trail byte that is a quote or a backslash stays inside the
    // character: not doubled, no E prefix.
    const g = try lit(.gbk, "\x81'\x81\\");
    defer testing.allocator.free(g);
    try testing.expectEqualStrings("'\x81'\x81\\'", g);
}

test "PQescapeStringConn's body: always output, the first problem reported" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try testing.expectEqual(@as(?Error, null), try string(&aw.writer, .utf8, false, "a'\\b"));
    try testing.expectEqualStrings("a''\\\\b", aw.written());
    aw.clearRetainingCapacity();
    try testing.expectEqual(@as(?Error, error.InvalidMultibyteCharacter), try string(&aw.writer, .utf8, true, "\xc3'x\xe2"));
    try testing.expectEqualStrings("\xc0 ''x\xc0 ", aw.written());
}

test "bytea both ways" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try bytea(&aw.writer, true, "\x00\xff'");
    try testing.expectEqualStrings("\\x00ff27", aw.written());
    const back = try unescapeBytea(testing.allocator, "\\x00 ff2");
    defer testing.allocator.free(back);
    try testing.expectEqualSlices(u8, "\x00\xff", back);
    const esc = try unescapeBytea(testing.allocator, "a\\\\b\\001\\q\\");
    defer testing.allocator.free(esc);
    try testing.expectEqualSlices(u8, "a\\b\x01q", esc);
}

fn interp(enc: Encoding, std_strings: bool, sql: []const u8, values: []const ?[]const u8) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try interpolate(&aw.writer, enc, std_strings, sql, values);
    return aw.toOwnedSlice();
}

test "interpolate: placeholders outside strings, identifiers, dollar quotes and comments" {
    const cases = [_]struct { []const u8, []const ?[]const u8, []const u8 }{
        .{ "SELECT $1, $2", &.{ "it's", null }, "SELECT  'it''s' ,  null " },
        .{ "SELECT 1-$1", &.{"-1"}, "SELECT 1- '-1' " },
        .{ "SELECT '$1', \"$1\", E'\\'$1', $1", &.{"x"}, "SELECT '$1', \"$1\", E'\\'$1',  'x' " },
        .{ "SELECT $$ $1 $$, $a$ $1 $a$, a$1, $1", &.{"x"}, "SELECT $$ $1 $$, $a$ $1 $a$, a$1,  'x' " },
        .{ "SELECT /* $1 /* $1 */ $1 */ $1 -- $1\n, $1", &.{"x"}, "SELECT /* $1 /* $1 */ $1 */  'x'  -- $1\n,  'x' " },
        .{ "SELECT U&'$1', u&\"$1\", B'1', $1", &.{"a\\b"}, "SELECT U&'$1', u&\"$1\", B'1',   E'a\\\\b' " },
        .{ "SELECT 1$1", &.{"x"}, "SELECT 1 'x' " },
    };
    for (cases) |t| {
        const got = try interp(.utf8, true, t[0], t[1]);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(t[2], got);
    }
    // standard_conforming_strings off: a backslash escapes the quote in '…'.
    const off = try interp(.utf8, false, "SELECT 'a\\'$1', $1", &.{"x"});
    defer testing.allocator.free(off);
    try testing.expectEqualStrings("SELECT 'a\\'$1',  'x' ", off);
    // A Shift JIS character whose trail byte is a backslash, in a literal
    // with standard strings off: it does not escape the closing quote.
    const sj = try interp(.sjis, false, "SELECT '\x95\\', $1", &.{"x"});
    defer testing.allocator.free(sj);
    try testing.expectEqualStrings("SELECT '\x95\\',  'x' ", sj);
}

test "interpolate refuses what the server would not take as parameters" {
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $0", &.{}));
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $2", &.{"x"}));
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $1x", &.{"x"}));
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $99999999999999999999999", &.{"x"}));
    try testing.expectError(error.UnusedArgument, interp(.utf8, true, "SELECT $1", &.{ "x", "y" }));
    try testing.expectError(error.UnusedArgument, interp(.utf8, true, "SELECT '$1'", &.{"x"}));
    try testing.expectError(error.ContainsNul, interp(.utf8, true, "SELECT $1", &.{"a\x00"}));
    try testing.expectError(error.InvalidMultibyteCharacter, interp(.utf8, true, "SELECT $1", &.{"\xff"}));
}

test "character lengths and validity match libpq's recorded maps (interop-pg --only=encodings --capture)" {
    const rules = @embedFile("testdata/encoding_rules_libpq.txt");
    const map3 = [_]u8{
        0x00, 0x01, 0x20, 0x22, 0x27, 0x30, 0x39, 0x3a, 0x3f, 0x40,
        0x41, 0x5c, 0x7e, 0x7f, 0x80, 0x81, 0x8d, 0x8e, 0x8f, 0x90,
        0x9f, 0xa0, 0xa1, 0xa2, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0,
        0xef, 0xf0, 0xf4, 0xf5, 0xf7, 0xf8, 0xfc, 0xfd, 0xfe, 0xff,
    };
    const map4 = [_]u8{ 0x27, 0x30, 0x39, 0x3a, 0x7f, 0x80, 0x8f, 0x90, 0xa0, 0xa1, 0xa7, 0xa8, 0xbf, 0xc0, 0xfe, 0xff };
    var checked: usize = 0;
    var lines = std.mem.splitScalar(u8, rules, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, ' ');
        const kind = f.next().?;
        const enc = Encoding.fromName(f.next().?).?;
        const byte = try std.fmt.parseInt(u8, f.next().?, 16);
        const data = f.next().?;
        if (std.mem.eql(u8, kind, "m")) {
            for (0..256) |b0| {
                const want = try std.fmt.charToDigit(data[b0], 16);
                try testing.expectEqual(@as(u3, @intCast(want)), enc.charLength(&.{ @intCast(b0), byte, 0xa1, 0xa1 }));
            }
            continue;
        }
        var input: [4]u8 = .{ byte, 0, 0, 0 };
        var k: usize = 0;
        const n: usize = kind[1] - '0';
        const total: usize = switch (n) {
            2 => 256,
            3 => map3.len * map3.len,
            else => map4.len * map4.len * map4.len,
        };
        while (k < total) : (k += 1) {
            switch (n) {
                2 => input[1] = @intCast(k),
                3 => input[1..3].* = .{ map3[k / map3.len], map3[k % map3.len] },
                else => input[1..4].* = .{ map4[k / 256], map4[k / 16 % 16], map4[k % 16] },
            }
            const want = !std.mem.eql(u8, data, "-") and (try std.fmt.charToDigit(data[k / 4], 16)) >> @intCast(k % 4) & 1 == 1;
            var buf: [16]u8 = undefined;
            var w: Writer = .fixed(&buf);
            const problem = try string(&w, enc, true, input[0..n]);
            const got = problem == null and std.mem.eql(u8, w.buffered(), input[0..n]);
            if (got != want) {
                std.debug.print("{t} {x}: libpq {}, ours {}\n", .{ enc, input[0..n], want, got });
                return error.TestUnexpectedResult;
            }
            checked += 1;
        }
    }
    try testing.expect(checked > 100_000);
}

test "unescapeBytea: libpq's reading of the escape and hex forms at their edges" {
    const cases = [_][2][]const u8{
        .{ "ab\x00cd", "ab" }, // stops at a NUL
        .{ "x41", "x41" }, // no backslash: the escape form
        .{ "\\y41", "y41" }, // a backslash before anything else is dropped
        .{ "\\\\", "\\" },
        .{ "\\377\\000\\301", "\xff\x00\xc1" },
        .{ "\\400", "400" }, // 4 is not a first octal digit
        .{ "\\378", "378" }, // 8 is not octal
        .{ "\\37", "37" }, // two digits at the end
        .{ "\\3", "3" },
        .{ "a\\", "a" },
        .{ "\\xzz41", "A" }, // a bad digit is skipped alone
        .{ "\\xfF0aA9", "\xff\x0a\xa9" },
        .{ "\\xgG41", "A" },
        .{ "\\x4", "" }, // a lone digit at the end
        .{ "\\x4g41", "A" }, // a pair with a bad second digit is dropped whole
        .{ "\\X41", "X41" }, // only a lower-case x
    };
    for (cases) |t| {
        const got = try unescapeBytea(testing.allocator, t[0]);
        defer testing.allocator.free(got);
        testing.expectEqualSlices(u8, t[1], got) catch |e| {
            std.debug.print("input {f}\n", .{std.zig.fmtString(t[0])});
            return e;
        };
    }
    // Upper-case F and 7/8 boundaries in the hex and octal tables.
    for ([_]u8{ 'f', 'F', 'a', 'A', '0', '9' }, [_]u8{ 0xf, 0xf, 0xa, 0xa, 0, 9 }) |c, v| try testing.expectEqual(@as(?u8, v), hexValue(c));
    for ([_]u8{ 'g', 'G', '/', ':', '@', '`' }) |c| try testing.expectEqual(@as(?u8, null), hexValue(c));
    try testing.expect(isOctal('7') and !isOctal('8') and isOctal('0') and !isOctal('/'));
}

test "check: 0x80 alone is a byte to check, not ASCII" {
    try testing.expectError(error.InvalidMultibyteCharacter, check(.utf8, "a\x80"));
}

test "interpolate: the lexer's edges" {
    const ok = struct {
        fn run(enc: Encoding, std_strings: bool, sql: []const u8, values: []const ?[]const u8) !void {
            const got = try interp(enc, std_strings, sql, values);
            testing.allocator.free(got);
        }
    }.run;
    // Placeholders that stay inside something: the argument is unused.
    const hidden = [_]struct { Encoding, bool, []const u8 }{
        .{ .utf8, true, "SELECT \x80$1" }, // 0x80 starts an identifier
        .{ .utf8, false, "SELECT N'a\\'$1'" }, // N'…': backslash escapes with std off
        .{ .utf8, false, "SELECT x'\\'$1'" },
        .{ .utf8, true, "SELECT e'\\'$1'" }, // lower-case e
        .{ .utf8, false, "SELECT ux&'\\' $1'" }, // `ux` is an identifier, then a plain '…'
        .{ .utf8, false, "SELECT u!'\\' $1'" },
        .{ .utf8, true, "SELECT x'$1' " }, // the quote after an identifier opens a string
        .{ .utf8, true, "SELECT /* * $1 */ 1" },
        .{ .utf8, true, "SELECT $a$ $1" }, // an unterminated dollar quote runs to the end
        .{ .sjis, true, "SELECT 1\x81$1" }, // a Shift JIS character takes the $ inside a number
    };
    for (hidden) |h| {
        testing.expectError(error.UnusedArgument, interp(h[0], h[1], h[2], &.{"v"})) catch |e| {
            std.debug.print("hidden: {f}\n", .{std.zig.fmtString(h[2])});
            return e;
        };
    }
    // Placeholders that are live.
    const live = [_]struct { Encoding, bool, []const u8 }{
        .{ .utf8, false, "SELECT U&'\\' $1" }, // U&'…' takes no backslash escape
        .{ .utf8, false, "SELECT u&'\\' $1" },
        .{ .utf8, true, "SELECT \"a\\\" $1" }, // nor does a quoted identifier
        .{ .utf8, true, "SELECT 1 -- c\r$1" }, // a line comment ends at \r too
        .{ .utf8, true, "SELECT 4 / $1" },
        .{ .utf8, true, "SELECT 1_$1" }, // a number may hold _
        .{ .utf8, true, "SELECT 1\x80$1" }, // a high byte inside a number
        .{ .utf8, true, "SELECT 1.$1" },
        .{ .utf8, true, "SELECT $$ $2 $$, $1" }, // $$: the tag is empty
        .{ .utf8, true, "SELECT $a_b$ $2 $a_b$, $1" },
    };
    for (live) |l| {
        ok(l[0], l[1], l[2], &.{"v"}) catch |e| {
            std.debug.print("live: {f}\n", .{std.zig.fmtString(l[2])});
            return e;
        };
    }
    // Edges at the end of the text.
    for ([_][]const u8{ "SELECT $", "SELECT 1 -", "SELECT 1 /", "SELECT /* *", "SELECT a\xe2", "SELECT '\xe2", "SELECT $$", "SELECT $a" }) |sql| try ok(.utf8, true, sql, &.{});
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $1\x80", &.{"v"}));
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $1$", &.{"v"}));
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $100000000000000000001", &.{"v"}));
    // Two-digit placeholders, and the most arguments (each used).
    var ten: [10]?[]const u8 = @splat("v");
    ten[9] = "ten";
    const t10 = try interp(.utf8, true, "SELECT $10, $1, $2, $3, $4, $5, $6, $7, $8, $9", &ten);
    defer testing.allocator.free(t10);
    try testing.expect(std.mem.startsWith(u8, t10, "SELECT  'ten' ,"));
    var many: [4096]?[]const u8 = @splat(null);
    var sql: std.ArrayList(u8) = .empty;
    defer sql.deinit(testing.allocator);
    try sql.appendSlice(testing.allocator, "SELECT");
    for (1..many.len + 1) |k| try sql.print(testing.allocator, " ${d}", .{k});
    try ok(.utf8, true, sql.items, &many);
}

test "unescapeBytea and interpolate: what the first rerun left" {
    for ([_][2][]const u8{
        .{ "zx41", "zx41" }, // x second, but no backslash first
        .{ "\\\\\\\\", "\\\\" }, // two escaped backslashes
        .{ "\\3a7", "3a7" }, // a second digit that is not octal
    }) |t| {
        const got = try unescapeBytea(testing.allocator, t[0]);
        defer testing.allocator.free(got);
        try testing.expectEqualSlices(u8, t[1], got);
    }
    for ([_]struct { bool, []const u8 }{
        .{ false, "SELECT q'\\'$1'" }, // any one-letter word: '…' with std off escapes
        .{ true, "SELECT ab'$1' " }, // a quote right after a longer identifier opens a string
        .{ true, "SELECT _$1" }, // _ starts an identifier
    }) |h| try testing.expectError(error.UnusedArgument, interp(.utf8, h[0], h[1], &.{"v"}));
    for ([_][]const u8{
        "SELECT /* a / b */ $1", // a lone / inside a comment does not nest
        "SELECT $\x80$ $2 $\x80$, $1", // a high byte starts a tag
    }) |sql| {
        const got = try interp(.utf8, true, sql, &.{"v"});
        testing.allocator.free(got);
    }
    // A tag is matched whole: $abc does not close $a$.
    try testing.expectError(error.BadPlaceholder, interp(.utf8, true, "SELECT $a$ $abc $a$, $2", &.{"v"}));
    const got = try interp(.utf8, true, "SELECT $a$ $abc $2 $a$, $1", &.{"v"});
    testing.allocator.free(got);
}
