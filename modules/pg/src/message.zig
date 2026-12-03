// SPDX-License-Identifier: MIT

//! The text of an error or notice result, as libpq's PQresultErrorMessage /
//! PQresultVerboseErrorMessage shows it: severity, message, the error cursor
//! under the query line, then the labelled fields the verbosity and context
//! settings select. The output format is libpq's (it is what users and logs
//! see); this code is this module's own.

const std = @import("std");
const Writer = std.Io.Writer;

/// libpq's PGVerbosity.
pub const Verbosity = enum {
    /// Severity, message and position only.
    terse,
    /// Also the detail, hint, query, context and the error cursor.
    default,
    /// Also the SQLSTATE, the object names and the source location.
    verbose,
    /// Severity and SQLSTATE only.
    sqlstate,
};

/// libpq's PGContextVisibility: when the CONTEXT field is shown.
pub const ContextVisibility = enum { never, errors, always };

/// How the query text is split into characters for the error cursor: the
/// connection's client_encoding. A single-byte encoding counts bytes; the
/// multibyte ones count characters by their first bytes and give East Asian
/// characters two columns (`Encoding.charLengthBounded`, `Encoding.columns`).
pub const Encoding = @import("encoding.zig").Encoding;

/// The encoding a client_encoding report names; one libpq does not know
/// reads as SQL_ASCII, as libpq reads it.
pub fn encodingOf(name: []const u8) Encoding {
    return Encoding.fromName(name) orelse .sql_ascii;
}

/// What the error cursor needs to lay out a line: the encoding, and which
/// characters take two screen columns. libpq counts East Asian wide and
/// fullwidth characters as two (from Unicode data); this module ships no
/// Unicode tables, so the caller supplies that test, else every character
/// is one column.
pub const Display = struct {
    encoding: Encoding = .utf8,
    wide: ?*const fn (cp: u21) bool = null,
};

/// The settings a connection formats its results' messages with.
pub const Settings = struct {
    verbosity: Verbosity = .default,
    show_context: ContextVisibility = .errors,
    display: Display = .{},
};

/// What `write` reads from a result.
pub const Source = struct {
    /// `.fatal_error` or not (CONTEXT under `.errors` is for errors only).
    is_error: bool,
    /// The result's error fields, looked up by code.
    fields: *const fn (ctx: *const anyopaque, code: u8) ?[]const u8,
    ctx: *const anyopaque,
    /// The query the error's position refers to (libpq's errQuery).
    query: ?[]const u8,

    fn get(s: Source, code: u8) ?[]const u8 {
        return s.fields(s.ctx, code);
    }
};

/// The labelled lines after the message, in order: the field and its label;
/// `shown` decides by verbosity.
const Line = struct { code: u8, label: []const u8, verbose_only: bool };
const lines = [_]Line{
    .{ .code = 'D', .label = "DETAIL", .verbose_only = false },
    .{ .code = 'H', .label = "HINT", .verbose_only = false },
    .{ .code = 'q', .label = "QUERY", .verbose_only = false },
    .{ .code = 'W', .label = "CONTEXT", .verbose_only = false },
    .{ .code = 's', .label = "SCHEMA NAME", .verbose_only = true },
    .{ .code = 't', .label = "TABLE NAME", .verbose_only = true },
    .{ .code = 'c', .label = "COLUMN NAME", .verbose_only = true },
    .{ .code = 'd', .label = "DATATYPE NAME", .verbose_only = true },
    .{ .code = 'n', .label = "CONSTRAINT NAME", .verbose_only = true },
};

/// The message of an error or notice with fields (pqBuildErrorMessage3's
/// layout).
/// `gpa` is scratch for the error cursor (the characters of the query line);
/// without memory the cursor is left out, as libpq leaves it out.
pub fn write(gpa: std.mem.Allocator, w: *Writer, src: Source, verbosity_in: Verbosity, show_context: ContextVisibility, display: Display) Writer.Error!void {
    var verbosity = verbosity_in;
    if (src.get('S')) |severity| try w.print("{s}:  ", .{severity});
    if (verbosity == .sqlstate) {
        if (src.get('C')) |code| return w.print("{s}\n", .{code});
        // No SQLSTATE: the terse form rather than nothing.
        verbosity = .terse;
    }
    if (verbosity == .verbose) if (src.get('C')) |code| try w.print("{s}: ", .{code});
    if (src.get('M')) |m| try w.writeAll(m);

    // The position: a cursor under the query line, or " at character N"
    // when there is no query to show it in (or the form is terse).
    var cursor_query: ?[]const u8 = null;
    var cursor_pos: i64 = 0;
    const statement_pos = src.get('P');
    const pos_text = statement_pos orelse src.get('p');
    if (pos_text) |pt| {
        const text = if (statement_pos != null) src.query else src.get('q');
        if (verbosity != .terse and text != null) {
            cursor_query = text;
            cursor_pos = leadingInt(pt);
        } else try w.print(" at character {s}", .{pt});
    }
    try w.writeByte('\n');
    if (verbosity == .terse) return;

    if (cursor_query) |q| try writeCursor(gpa, w, q, cursor_pos, display);
    for (lines) |l| {
        if (l.verbose_only and verbosity != .verbose) continue;
        if (l.code == 'W') switch (show_context) {
            .never => continue,
            .errors => if (!src.is_error) continue,
            .always => {},
        };
        if (src.get(l.code)) |v| try w.print("{s}:  {s}\n", .{ l.label, v });
    }
    if (verbosity != .verbose) return;
    const func = src.get('R');
    const file = src.get('F');
    const line = src.get('L');
    if (func == null and file == null and line == null) return;
    try w.writeAll("LOCATION:  ");
    if (func) |f| try w.print("{s}, ", .{f});
    if (file != null and line != null) try w.print("{s}:{s}", .{ file.?, line.? });
    try w.writeByte('\n');
}

/// C's atoi over a server field: leading blanks, a sign, digits; anything
/// else ends it, nothing is 0. Saturates instead of overflowing.
fn leadingInt(s: []const u8) i64 {
    var i: usize = 0;
    while (i < s.len and (s[i] == ' ' or (s[i] >= '\t' and s[i] <= '\r'))) i += 1;
    var negative = false;
    if (i < s.len and (s[i] == '+' or s[i] == '-')) {
        negative = s[i] == '-';
        i += 1;
    }
    // Accumulated on the negative side, which holds minInt(i64) too.
    var n: i64 = 0;
    while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
        n = std.math.mul(i64, n, 10) catch return saturated(negative);
        n = std.math.sub(i64, n, s[i] - '0') catch return saturated(negative);
    }
    if (negative) return n;
    return std.math.negate(n) catch std.math.maxInt(i64);
}

fn saturated(negative: bool) i64 {
    return if (negative) std.math.minInt(i64) else std.math.maxInt(i64);
}

/// The longest line shown, in screen columns, and how far from its end the
/// cursor is kept when the line is cut.
const display_columns = 60;
const right_margin = 10;

/// One character of the query: where it starts and how wide it shows.
const Char = struct { len: usize, width: usize };

fn charAt(q: []const u8, at: usize, display: Display) Char {
    const e = display.encoding;
    if (e != .utf8) {
        if (!e.isMultibyte()) return .{ .len = 1, .width = 1 };
        // libpq: PQmblenBounded and the lead byte's columns, even for a
        // character the end of the query cuts short. `q` holds no NUL here
        // (writeCursor stops at one), so the length is at least 1.
        return .{ .len = e.charLengthBounded(q[at..]), .width = e.columns(q[at]) };
    }
    const lead = q[at];
    const want: usize = if (lead < 0x80) 1 else if (lead & 0xe0 == 0xc0) 2 else if (lead & 0xf0 == 0xe0) 3 else if (lead & 0xf8 == 0xf0) 4 else 1;
    const len = @min(want, q.len - at);
    var width: usize = 1;
    if (display.wide) |wide| if (len == want and len > 1) {
        if (std.unicode.utf8Decode(q[at..][0..len])) |cp| {
            if (wide(cp)) width = 2;
        } else |_| {}
    };
    return .{ .len = len, .width = width };
}

/// "LINE n: …" with the line of `q` holding character `pos` (1-based), cut
/// to 60 columns around it, and a caret under that character on the next
/// line. Nothing when `pos` is past the end.
fn writeCursor(gpa: std.mem.Allocator, w: *Writer, q_in: []const u8, pos: i64, display: Display) Writer.Error!void {
    // libpq reads the query as a C string: it ends at the first NUL (a
    // query sent over the wire holds none; `ServerError.init` takes any).
    const q = q_in[0 .. std.mem.indexOfScalar(u8, q_in, 0) orelse q_in.len];
    // A server's position: anything below 1, or beyond this address space,
    // shows no cursor.
    if (pos < 1) return;
    const target = std.math.cast(usize, pos - 1) orelse return;
    // Byte offset and screen column of each character, up to the end of the
    // target's line (one entry past its last character).
    // u32 marks: a query over 4 GiB shows no cursor.
    if (q.len > std.math.maxInt(u32)) return;
    var marks: std.ArrayList(struct { off: u32, col: usize }) = .empty;
    defer marks.deinit(gpa);
    var line: usize = 1;
    var first: usize = 0;
    var at: usize = 0;
    var col: usize = 0;
    var prev_cr = false;
    while (true) {
        const n = marks.items.len;
        marks.append(gpa, .{ .off = @intCast(at), .col = col }) catch return;
        if (at == q.len) break;
        const ch = q[at];
        if (ch == '\r' or ch == '\n') {
            if (n >= target) break;
            // A \r\n pair is one line break.
            if (ch == '\r' or !prev_cr) line += 1;
            first = n + 1;
        }
        prev_cr = ch == '\r';
        const c = charAt(q, at, display);
        at += c.len;
        col += c.width;
    }
    const m = marks.items;
    var hi = m.len - 1;
    if (target > hi) return;
    var lo = first;
    var cut_left = false;
    var cut_right = false;
    if (m[hi].col - m[lo].col > display_columns) {
        if (m[lo].col + display_columns >= m[target].col + right_margin) {
            while (m[hi].col - m[lo].col > display_columns) hi -= 1;
            cut_right = true;
        } else {
            while (m[target].col + right_margin < m[hi].col) {
                hi -= 1;
                cut_right = true;
            }
            while (m[hi].col - m[lo].col > display_columns) {
                lo += 1;
                cut_left = true;
            }
        }
    }
    var prefix_buf: [32]u8 = undefined;
    const prefix = std.fmt.bufPrint(&prefix_buf, "LINE {d}: {s}", .{ line, if (cut_left) "..." else "" }) catch unreachable;
    try w.writeAll(prefix);
    // The line, tabs shown as spaces.
    for (q[m[lo].off..m[hi].off]) |b| try w.writeByte(if (b == '\t') ' ' else b);
    if (cut_right) try w.writeAll("...");
    try w.writeByte('\n');
    try w.splatByteAll(' ', prefix.len + m[target].col - m[lo].col);
    try w.writeAll("^\n");
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

fn rep(comptime c: u8, comptime n: usize) *const [n]u8 {
    const a: [n]u8 = @splat(c);
    return &a;
}

const Fields = struct {
    pairs: []const struct { u8, []const u8 },
    fn get(ctx: *const anyopaque, code: u8) ?[]const u8 {
        const self: *const Fields = @ptrCast(@alignCast(ctx));
        for (self.pairs) |p| if (p[0] == code) return p[1];
        return null;
    }
};

fn render(f: *const Fields, query: ?[]const u8, v: Verbosity, ctx: ContextVisibility, display: Display) ![]u8 {
    return renderAs(true, f, query, v, ctx, display);
}

fn renderAs(is_error: bool, f: *const Fields, query: ?[]const u8, v: Verbosity, ctx: ContextVisibility, display: Display) ![]u8 {
    var out: Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    try write(testing.allocator, &out.writer, .{ .is_error = is_error, .fields = Fields.get, .ctx = f, .query = query }, v, ctx, display);
    return out.toOwnedSlice();
}

fn expectRender(want: []const u8, f: *const Fields, query: ?[]const u8, v: Verbosity, ctx: ContextVisibility) !void {
    const got = try render(f, query, v, ctx, .{});
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "the four verbosities over one error" {
    const f: Fields = .{ .pairs = &.{
        .{ 'S', "ERROR" },         .{ 'V', "ERROR" },            .{ 'C', "23505" },
        .{ 'M', "duplicate key" }, .{ 'D', "Key (a)=(1)." },     .{ 's', "public" },
        .{ 't', "t" },             .{ 'n', "t_pkey" },           .{ 'F', "nbtinsert.c" },
        .{ 'L', "669" },           .{ 'R', "_bt_check_unique" },
    } };
    try expectRender("ERROR:  duplicate key\n", &f, null, .terse, .errors);
    try expectRender("ERROR:  duplicate key\nDETAIL:  Key (a)=(1).\n", &f, null, .default, .errors);
    try expectRender("ERROR:  23505\n", &f, null, .sqlstate, .errors);
    try expectRender("ERROR:  23505: duplicate key\nDETAIL:  Key (a)=(1).\nSCHEMA NAME:  public\nTABLE NAME:  t\n" ++
        "CONSTRAINT NAME:  t_pkey\nLOCATION:  _bt_check_unique, nbtinsert.c:669\n", &f, null, .verbose, .errors);
}

test "sqlstate without a code falls back to terse; context by visibility" {
    const f: Fields = .{ .pairs = &.{ .{ 'S', "NOTICE" }, .{ 'M', "m" }, .{ 'W', "PL/pgSQL function" } } };
    try expectRender("NOTICE:  m\n", &f, null, .sqlstate, .always);
    try expectRender("NOTICE:  m\nCONTEXT:  PL/pgSQL function\n", &f, null, .default, .always);
    try expectRender("NOTICE:  m\nCONTEXT:  PL/pgSQL function\n", &f, null, .default, .errors);
    try expectRender("NOTICE:  m\n", &f, null, .default, .never);
}

test "a position: the cursor with the query, the character number without" {
    const f: Fields = .{ .pairs = &.{ .{ 'S', "ERROR" }, .{ 'M', "syntax error at or near \"FRM\"" }, .{ 'P', "10" } } };
    try expectRender("ERROR:  syntax error at or near \"FRM\"\nLINE 1: SELECT 1 FRM t\n                 ^\n", &f, "SELECT 1 FRM t", .default, .errors);
    try expectRender("ERROR:  syntax error at or near \"FRM\" at character 10\n", &f, null, .default, .errors);
    try expectRender("ERROR:  syntax error at or near \"FRM\" at character 10\n", &f, "SELECT 1 FRM t", .terse, .errors);
    // Past the end, or not positive: no cursor.
    const far: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "99" } } };
    try expectRender("m\n", &far, "SELECT", .default, .errors);
    const zero: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "0" } } };
    try expectRender("m\n", &zero, "SELECT", .default, .errors);
    // A server's absurd position (a sweep finding: it overflowed).
    const huge: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "-99999999999999999999999" } } };
    try expectRender("m\n", &huge, "SELECT", .default, .errors);
}

test "the cursor: lines, \\r\\n, tabs, a long line cut on either side" {
    // Character 15 is the F of FRM on the third line (\r\n counts once);
    // the tab shows as a space.
    const f3: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "15" } } };
    try expectRender("m\nLINE 3: SELECT 1 FRM\n                 ^\n", &f3, "x\r\ny\nSELECT\t1 FRM\nz", .default, .errors);
    var q: [120]u8 = @splat('x');
    q[100] = 'E';
    const fl: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "101" } } };
    // Cut on both sides: the cursor stays 10 columns from the right end.
    try expectRender("m\nLINE 1: ..." ++ rep('x', 50) ++ "E" ++ rep('x', 9) ++ "...\n" ++ rep(' ', 61) ++ "^\n", &fl, &q, .default, .errors);
    const fr: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "5" } } };
    try expectRender("m\nLINE 1: " ++ rep('x', 60) ++ "...\n" ++ rep(' ', 12) ++ "^\n", &fr, &q, .default, .errors);
}

test "the cursor counts UTF-8 characters, and wide ones as two columns when told" {
    const f: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "6" } } };
    try expectRender("m\nLINE 1: 'é' x\n             ^\n", &f, "'é' x", .default, .errors);
    const Wide = struct {
        fn wide(cp: u21) bool {
            return cp >= 0x4e00 and cp <= 0x9fff;
        }
    };
    const got = try render(&f, "'中' x", .default, .errors, .{ .wide = Wide.wide });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("m\nLINE 1: '中' x\n              ^\n", got);
    // A single-byte encoding counts bytes.
    const lat = try render(&f, "'\xe9' x", .default, .errors, .{ .encoding = .latin1 });
    defer testing.allocator.free(lat);
    try testing.expectEqualStrings("m\nLINE 1: '\xe9' x\n             ^\n", lat);
}

test "an internal position points into the internal query" {
    const f: Fields = .{ .pairs = &.{ .{ 'S', "ERROR" }, .{ 'M', "relation \"nope\" does not exist" }, .{ 'p', "15" }, .{ 'q', "SELECT 1 FROM nope" }, .{ 'W', "PL/pgSQL function inline_code_block line 1 at PERFORM" } } };
    try expectRender("ERROR:  relation \"nope\" does not exist\nLINE 1: SELECT 1 FROM nope\n                      ^\nQUERY:  SELECT 1 FROM nope\n" ++
        "CONTEXT:  PL/pgSQL function inline_code_block line 1 at PERFORM\n", &f, "DO $$…$$", .default, .errors);
    try expectRender("ERROR:  relation \"nope\" does not exist at character 15\n", &f, null, .terse, .errors);
}

test "a notice's context only under always; a location without a line number" {
    const f: Fields = .{ .pairs = &.{ .{ 'S', "NOTICE" }, .{ 'M', "m" }, .{ 'W', "ctx" }, .{ 'R', "fn" }, .{ 'F', "file.c" } } };
    const errors = try renderAs(false, &f, null, .default, .errors, .{});
    defer testing.allocator.free(errors);
    try testing.expectEqualStrings("NOTICE:  m\n", errors);
    const always = try renderAs(false, &f, null, .default, .always, .{});
    defer testing.allocator.free(always);
    try testing.expectEqualStrings("NOTICE:  m\nCONTEXT:  ctx\n", always);
    const verbose = try renderAs(false, &f, null, .verbose, .never, .{});
    defer testing.allocator.free(verbose);
    try testing.expectEqualStrings("NOTICE:  m\nLOCATION:  fn, \n", verbose);
}

test "UTF-8 characters of two and four bytes count once before a line break" {
    const f: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "3" } } };
    try expectRender("m\nLINE 2: x\n        ^\n", &f, "é\nx", .default, .errors);
    try expectRender("m\nLINE 2: x\n        ^\n", &f, "\u{1f600}\nx", .default, .errors);
    // By byte in a single-byte encoding: the same bytes end on line 1.
    const lat = try render(&f, "é\nx", .default, .errors, .{ .encoding = .latin1 });
    defer testing.allocator.free(lat);
    try testing.expectEqualStrings("m\nLINE 1: é\n          ^\n", lat);
}

test "leadingInt reads a field as atoi does" {
    try testing.expectEqual(@as(i64, 12), leadingInt(" 12x"));
    try testing.expectEqual(@as(i64, -3), leadingInt("-3"));
    try testing.expectEqual(@as(i64, 0), leadingInt("x"));
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), leadingInt("99999999999999999999999"));
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), leadingInt("-99999999999999999999999"));
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), leadingInt("-9223372036854775808"));
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), leadingInt("9223372036854775808"));
}

test "client_encoding names: libpq's names and aliases, an unknown one as SQL_ASCII" {
    try testing.expectEqual(Encoding.utf8, encodingOf("UTF8"));
    try testing.expectEqual(Encoding.latin1, encodingOf("LATIN1"));
    try testing.expectEqual(Encoding.sql_ascii, encodingOf("SQL_ASCII"));
    try testing.expectEqual(Encoding.sjis, encodingOf("SJIS"));
    try testing.expectEqual(Encoding.sjis, encodingOf("Shift_JIS"));
    try testing.expectEqual(Encoding.sql_ascii, encodingOf("MULE_INTERNAL"));
    try testing.expectEqual(Encoding.sql_ascii, encodingOf("KLINGON"));
}

fn expectCursor(want: []const u8, query: []const u8, pos: []const u8, e: Encoding) !void {
    const f: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', pos } } };
    const got = try render(&f, query, .default, .errors, .{ .encoding = e });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "the cursor in the other multibyte encodings: characters by their first bytes, East Asian ones two columns" {
    // Shift JIS: a kanji is two bytes and two columns, a half-width katakana
    // (0xa1..0xdf) one byte and one column. `x` is character 6, column 6.
    try expectCursor("m\nLINE 1: '\x93\xfa\xb1' x\n" ++ rep(' ', 14) ++ "^\n", "'\x93\xfa\xb1' x", "6", .sjis);
    try expectCursor("m\nLINE 1: '\x93\xfa\xb1' x\n" ++ rep(' ', 14) ++ "^\n", "'\x93\xfa\xb1' x", "6", .shift_jis_2004);
    // EUC-JP: SS2 kana two bytes one column, SS3 three bytes two columns.
    try expectCursor("m\nLINE 1: \x8e\xb1\x8f\xb0\xa1x\n" ++ rep(' ', 11) ++ "^\n", "\x8e\xb1\x8f\xb0\xa1x", "3", .euc_jp);
    try expectCursor("m\nLINE 1: \x8e\xb1\x8f\xb0\xa1x\n" ++ rep(' ', 11) ++ "^\n", "\x8e\xb1\x8f\xb0\xa1x", "3", .euc_jis_2004);
    // EUC-TW: SS2 four bytes; EUC-CN: SS2 three bytes; GB18030: four bytes
    // when the second is a digit. Each two columns.
    try expectCursor("m\nLINE 1: \x8e\xa2\xa1\xa1x\n" ++ rep(' ', 10) ++ "^\n", "\x8e\xa2\xa1\xa1x", "2", .euc_tw);
    try expectCursor("m\nLINE 1: \x8e\xa1\xa1x\n" ++ rep(' ', 10) ++ "^\n", "\x8e\xa1\xa1x", "2", .euc_cn);
    try expectCursor("m\nLINE 1: \x81\x30\x81\x30x\n" ++ rep(' ', 10) ++ "^\n", "\x81\x30\x81\x30x", "2", .gb18030);
    try expectCursor("m\nLINE 1: \xd6\xd0x\n" ++ rep(' ', 10) ++ "^\n", "\xd6\xd0x", "2", .gb18030);
    // Big5, GBK, UHC, EUC-KR, JOHAB: two bytes, two columns.
    for ([_]Encoding{ .big5, .gbk, .uhc, .euc_kr, .johab }) |e|
        try expectCursor("m\nLINE 1: \xa4\xa4\xa4\xa4x\n" ++ rep(' ', 12) ++ "^\n", "\xa4\xa4\xa4\xa4x", "3", e);
    // The same bytes in UTF-8 and LATIN1 count otherwise.
    try expectCursor("m\nLINE 1: \xa4\xa4\xa4\xa4x\n" ++ rep(' ', 12) ++ "^\n", "\xa4\xa4\xa4\xa4x", "5", .latin1);
}

test "the cursor in a multibyte encoding: a lead byte takes the line break after it, a short last character, a NUL ends the query" {
    // As PQmblenBounded: the lead's length, so 0xb0 swallows the \n and x
    // stays on line 1 (libpq shows the break inside the line).
    try expectCursor("m\nLINE 1: \xb0\nx\n" ++ rep(' ', 10) ++ "^\n", "\xb0\nx", "2", .euc_kr);
    // A lead the end cuts short is still one character of two columns.
    try expectCursor("m\nLINE 1: x\x93\n" ++ rep(' ', 11) ++ "^\n", "x\x93", "3", .sjis);
    // libpq reads the query as a C string: nothing after a NUL exists.
    try expectCursor("m\nLINE 1: ab\n" ++ rep(' ', 10) ++ "^\n", "ab\x00cd", "3", .euc_jp);
    try expectCursor("m\n", "ab\x00cd", "4", .euc_jp);
    try expectCursor("m\n", "ab\x00cd", "4", .utf8);
}

test "leadingInt skips C's white space, takes a plus sign, and saturates in the direction of the sign" {
    // C isspace: space, \t, \n, \v, \f, \r.
    try testing.expectEqual(@as(i64, 5), leadingInt("\t5"));
    try testing.expectEqual(@as(i64, 5), leadingInt("\r5"));
    try testing.expectEqual(@as(i64, 7), leadingInt(" \t\n\x0b\x0c\r 7"));
    try testing.expectEqual(@as(i64, 0), leadingInt("\x08 7")); // backspace is not white space
    try testing.expectEqual(@as(i64, 7), leadingInt("+7"));
    // One past the last digit that fits: 9223372036854775807 + 2 and its negative.
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), leadingInt("9223372036854775809"));
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), leadingInt("-9223372036854775809"));
}

test "the cursor's line is cut only beyond 60 columns, as libpq's DISPLAY_SIZE" {
    const f: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "1" } } };
    try expectRender("m\nLINE 1: " ++ rep('x', 60) ++ "\n        ^\n", &f, rep('x', 60), .default, .errors);
    try expectRender("m\nLINE 1: " ++ rep('x', 60) ++ "...\n        ^\n", &f, rep('x', 61), .default, .errors);
}

fn everythingIsWide(cp: u21) bool {
    _ = cp;
    return true;
}

test "a character's width: ASCII is one column whatever the wide test says, a multibyte one is as told" {
    // libpq: ASCII never consults the width tables. "ab中c": 'c' is the 4th character, in column 4.
    const f: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "4" } } };
    const got = try render(&f, "ab中c", .default, .errors, .{ .wide = everythingIsWide });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("m\nLINE 1: ab中c\n" ++ rep(' ', 12) ++ "^\n", got);
    // A multibyte sequence cut off by the end of the query is one character and is not decoded.
    const g: Fields = .{ .pairs = &.{ .{ 'M', "m" }, .{ 'P', "3" } } };
    const cut = try render(&g, "ab\xe4\xb8", .default, .errors, .{ .wide = everythingIsWide });
    defer testing.allocator.free(cut);
    try testing.expectEqualStrings("m\nLINE 1: ab\xe4\xb8\n" ++ rep(' ', 10) ++ "^\n", cut);
}
