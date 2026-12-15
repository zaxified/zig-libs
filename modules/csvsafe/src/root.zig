// SPDX-License-Identifier: MIT
//! csvsafe — OWASP CSV formula-injection guard, and nothing else.
//!
//! A spreadsheet (Excel, LibreOffice Calc, Google Sheets) treats a cell whose
//! first character is `=`, `+`, `-`, `@`, or a leading tab/CR as a *formula*
//! and will evaluate it — the DDE/`cmd|'/c calc'!A1` class of attack. The guard
//! neutralizes such a cell by prefixing a single apostrophe (`'`), which forces
//! the spreadsheet to render the cell as literal text.
//!
//! Beyond OWASP's set, a leading LF, `|` and `%` are guarded too (decision
//! 2026-09-30): the union of what the ecosystem's guards cover
//! (go-safe-csv-writer guards LF; Python's defusedcsv guards `|` and `%`, the
//! DDE pipe and the `%` of some import paths). Whether a given spreadsheet
//! evaluates such a cell is unsettled, so this is hardening, and it has a
//! price: a value that really begins with `%` (`%20`, `%PATH%`) or `|` comes
//! out with the apostrophe in front.
//!
//! Signed-number exception: `+` and `-` also legitimately lead a number
//! (`-12.34`, `+5`, `+.5`) or a `+`-prefixed international phone number
//! (`+420 555 0101`). Prefixing those would corrupt the value, so a `+`/`-`
//! lead passes unguarded only when the byte right after the sign is a digit or
//! the decimal separator AND every following byte is a digit, `.`, `,`, the
//! decimal separator or a space (`isSignedNumber`); anything else is guarded
//! (`+SUM(...)`, `-- comment`, a lone `+`, `-1+cmd|'/c calc'!A1`).
//!
//! Scope is deliberately ONE concern. The guard itself does NOT quote
//! (RFC 4180) and does NOT remap decimal separators — those belong to the CSV
//! writer. `writeField` / `writeRecord` chain the guard and `csvstream`'s
//! quoting in the right order (guard first) for a caller who writes CSV with
//! `csvstream`. See README `## Not provided`.

const std = @import("std");
const csvstream = @import("csvstream");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "CSV formula-injection guard: OWASP's `=`/`+`/`-`/`@`/tab/CR cell leads, plus LF, `|` and `%`.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "OWASP CSV Injection prevention",
    .deps = .{"csvstream"},
};

/// The byte prepended to a dangerous cell to neutralize it. An apostrophe is
/// the spreadsheet-standard "treat the rest of this cell as literal text" lead.
pub const guard_char: u8 = '\'';

/// Default decimal separator used to recognize a legitimate signed number
/// (`+.5`, `-.5`). Callers whose locale uses `,` as the decimal separator pass
/// their own via `needsGuardSep` / `writeSafeSep`.
pub const default_decimal_sep: u8 = '.';

/// Returns true if `value` would be interpreted as a formula by a spreadsheet
/// and therefore needs the guard prefix. Uses `default_decimal_sep` ('.') to
/// recognize a legitimate signed number.
pub fn needsGuard(value: []const u8) bool {
    return needsGuardSep(value, default_decimal_sep);
}

/// Like `needsGuard`, but recognizes a signed number using the caller's
/// `decimal_sep` (e.g. ',' for locales that write `-12,34`).
pub fn needsGuardSep(value: []const u8, decimal_sep: u8) bool {
    if (value.len == 0) return false;
    return switch (value[0]) {
        '=', '@', '\t', '\r' => true,
        // Hardening beyond OWASP (see the module doc): LF, the DDE pipe, `%`.
        '\n', '|', '%' => true,
        // A '+' / '-' lead is a signed *number* (safe, passes unguarded) ONLY
        // when it is a signed number all the way through; otherwise it is a
        // formula and must be guarded.
        '+', '-' => !isSignedNumber(value, decimal_sep),
        else => false,
    };
}

/// A leading '+'/'-' introduces a signed *number* — safe to pass unguarded —
/// only when EVERY following byte is a digit, the decimal separator, or a space
/// (digit grouping / phone numbers). A value that reaches a formula operator,
/// letter, another sign or any other byte is an Excel/Sheets formula
/// (e.g. "-1+cmd|'/c calc'!A1") and must be guarded — checking only the first
/// byte after the sign let that whole injection class through (audit F1). Since
/// a run of only digits/sep/space cannot contain a formula operator, function
/// name or cell reference, it is provably not executable. A lone sign (len < 2)
/// is not a number and stays guarded.
fn isSignedNumber(value: []const u8, decimal_sep: u8) bool {
    if (value.len < 2) return false;
    // The byte right after the sign must be a digit or the locale decimal
    // separator (preserves the original signed-number/locale semantics, e.g.
    // "-.5" under a ',' locale is not a number).
    if (!std.ascii.isDigit(value[1]) and value[1] != decimal_sep) return false;
    // ...AND the ENTIRE remainder must be numeric punctuation only. A run of
    // digits / separators / spaces cannot contain a formula operator, function
    // name or cell reference, so it is provably not executable; anything else
    // (e.g. the "+cmd|..." tail of "-1+cmd|'/c calc'!A1") forces a guard (F1).
    for (value[1..]) |ch| {
        const numeric = std.ascii.isDigit(ch) or ch == decimal_sep or
            ch == '.' or ch == ',' or ch == ' ';
        if (!numeric) return false;
    }
    return true;
}

/// Writes `value` to `writer`, prefixing the guard char first if `value` would
/// be read as a formula. This is the injection guard ONLY: no quoting, no
/// decimal-separator remapping, no other byte-level transformation — the cell's
/// bytes are written verbatim after the (conditional) prefix.
pub fn writeSafe(writer: *std.Io.Writer, value: []const u8) std.Io.Writer.Error!void {
    return writeSafeSep(writer, value, default_decimal_sep);
}

/// Like `writeSafe`, but recognizes a signed number using `decimal_sep`.
pub fn writeSafeSep(
    writer: *std.Io.Writer,
    value: []const u8,
    decimal_sep: u8,
) std.Io.Writer.Error!void {
    if (needsGuardSep(value, decimal_sep)) try writer.writeByte(guard_char);
    try writer.writeAll(value);
}

/// Options of the guarded CSV writer: the `csvstream` dialect it quotes for,
/// and the decimal separator that tells a signed number from a formula.
pub const WriteOptions = struct {
    csv: csvstream.WriteOptions = .{},
    decimal_sep: u8 = default_decimal_sep,
};

/// Guard, then quote, in that order (go-safe-csv-writer's `Write`): the
/// field `csvstream.writeField` would write for `guard_char ++ value` when
/// `value` needs the guard, else for `value` itself. Nothing is allocated.
pub fn writeField(w: *std.Io.Writer, value: []const u8, opts: WriteOptions) std.Io.Writer.Error!void {
    if (!needsGuardSep(value, opts.decimal_sep)) return csvstream.writeField(w, value, opts.csv);
    return writeGuarded(w, value, opts.csv);
}

/// One record through `writeField`, joined and terminated like
/// `csvstream.writeRecord` (its single-empty-field and comment rules
/// included): byte for byte what `csvstream.writeRecord` writes for the
/// guarded fields.
pub fn writeRecord(w: *std.Io.Writer, fields: []const []const u8, opts: WriteOptions) std.Io.Writer.Error!void {
    const c = opts.csv;
    // An empty field is never guarded: csvstream's own rule applies as is.
    if (fields.len == 1 and fields[0].len == 0) return csvstream.writeRecord(w, fields, c);
    for (fields, 0..) |field, i| {
        if (i != 0) try w.writeByte(c.delimiter);
        const guarded = needsGuardSep(field, opts.decimal_sep);
        const lead: u8 = if (guarded) guard_char else if (field.len != 0) field[0] else 0;
        var o = c;
        // csvstream quotes a first field that starts with the comment byte.
        if (i == 0 and c.comment != 0 and c.quote != 0 and c.quote_style != .never and
            (guarded or field.len != 0) and lead == c.comment) o.quote_style = .always;
        if (guarded) try writeGuarded(w, field, o) else try csvstream.writeField(w, field, o);
    }
    try w.writeAll(switch (c.line_terminator) {
        .crlf => "\r\n",
        .lf => "\n",
    });
}

/// `csvstream.writeField` of `guard_char ++ value`, without building it.
/// Kept in step with csvstream by the differential test below.
fn writeGuarded(w: *std.Io.Writer, value: []const u8, opts: csvstream.WriteOptions) std.Io.Writer.Error!void {
    const quoted = opts.quote != 0 and switch (opts.quote_style) {
        .always => true,
        .never => false,
        .necessary => blk: {
            if (guard_char == opts.delimiter or guard_char == opts.quote) break :blk true;
            for (value) |b| {
                if (b == opts.delimiter or b == opts.quote or b == '\r' or b == '\n') break :blk true;
            }
            break :blk false;
        },
    };
    if (!quoted) {
        try w.writeByte(guard_char);
        return w.writeAll(value);
    }
    try w.writeByte(opts.quote);
    const escape = if (opts.escape == opts.quote) 0 else opts.escape;
    const one = [1]u8{guard_char};
    for ([_][]const u8{ &one, value }) |part| {
        var start: usize = 0;
        for (part, 0..) |b, i| {
            if (b == opts.quote or (escape != 0 and b == escape)) {
                try w.writeAll(part[start..i]);
                try w.writeByte(if (escape != 0) escape else opts.quote);
                try w.writeByte(b);
                start = i + 1;
            }
        }
        try w.writeAll(part[start..]);
    }
    try w.writeByte(opts.quote);
}

/// Allocates and returns a guarded copy of `value`. The result is either an
/// owned copy of `value` (safe) or `guard_char ++ value` (dangerous). The
/// caller owns and frees the returned slice. Uses `default_decimal_sep`.
pub fn guard(alloc: std.mem.Allocator, value: []const u8) std.mem.Allocator.Error![]u8 {
    return guardSep(alloc, value, default_decimal_sep);
}

/// Like `guard`, but recognizes a signed number using `decimal_sep`.
pub fn guardSep(
    alloc: std.mem.Allocator,
    value: []const u8,
    decimal_sep: u8,
) std.mem.Allocator.Error![]u8 {
    if (!needsGuardSep(value, decimal_sep)) return alloc.dupe(u8, value);
    const out = try alloc.alloc(u8, value.len + 1);
    out[0] = guard_char;
    @memcpy(out[1..], value);
    return out;
}

// ── Tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

/// Drives `writeSafe` through a fixed buffer and asserts the emitted bytes.
fn expectSafe(value: []const u8, expected: []const u8) !void {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeSafe(&w, value);
    try testing.expectEqualStrings(expected, w.buffered());
}

/// Drives `writeSafeSep` (custom decimal separator) through a fixed buffer
/// and asserts the emitted bytes.
fn expectSafeSep(value: []const u8, decimal_sep: u8, expected: []const u8) !void {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeSafeSep(&w, value, decimal_sep);
    try testing.expectEqualStrings(expected, w.buffered());
}

// ── Formula-injection guard tests ──────────────

test "writeSafe: formula-injection leads get an apostrophe guard" {
    // OWASP CSV-injection set: '=', '+', '@', tab (and CR) all open a formula
    // in Excel/LibreOffice; prefix with ' so the cell renders as literal text.
    try expectSafe("=cmd|'/c calc'!A1", "'=cmd|'/c calc'!A1");
    try expectSafe("@SUM(A1:A9)", "'@SUM(A1:A9)");
    try expectSafe("+cmd|'/c calc'!A1", "'+cmd|'/c calc'!A1");
    try expectSafe("\t=1+1", "'\t=1+1");
}

test "writeSafe: signed numbers are not mangled by the guard" {
    // '+' and '-' legitimately lead a number; prefixing would make a consumer
    // parse them as strings. Both must pass through when the next char is a
    // digit or the decimal separator.
    try expectSafe("-12.34", "-12.34");
    try expectSafe("+5", "+5");
    try expectSafe("+.5", "+.5");
    try expectSafe("-.5", "-.5");
    try expectSafe("+420 555 0101", "+420 555 0101"); // intl phone number
}

test "writeSafe: non-numeric +/- leads are still guarded" {
    // A '+'/'-' followed by a non-digit is an injection pattern, not a number.
    try expectSafe("+SUM(A1:A9)", "'+SUM(A1:A9)");
    try expectSafe("-- comment", "'-- comment");
    try expectSafe("+", "'+"); // lone sign: safe default
    try expectSafe("-", "'-");
}

test "writeSafe: a signed-number lead followed by a formula tail is guarded (audit F1 HIGH)" {
    // Batch-10 audit HIGH: needsGuard inspected only the byte after the sign, so a
    // number immediately followed by a formula ("-1+cmd|...") slipped through
    // unguarded even though Excel/Sheets evaluate the whole cell as a formula. The
    // signed-number exception now requires the entire tail to be numeric.
    try expectSafe("-1+cmd|'/c calc'!A1", "'-1+cmd|'/c calc'!A1");
    try expectSafe("+1+cmd|'/c calc'!A1", "'+1+cmd|'/c calc'!A1");
    try expectSafe("-1e9", "'-1e9"); // scientific notation over-guarded (safe direction)
    // Genuine signed numbers (incl. grouped/phone) still pass through unchanged:
    try expectSafe("-12.34", "-12.34");
    try expectSafe("+420 555 0101", "+420 555 0101");
}

test "writeSafe: guards the OWASP WSTG's own test payloads (F2 external anchor)" {
    // External anchor, not self-authored: these five payloads are the exact
    // "Formula-Triggering Prefixes" test values published by the OWASP Web
    // Security Testing Guide's own "Testing for CSV Injection" page —
    //   https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/21-Testing_for_CSV_Injection
    //   (section "Place Benign, Detectable Formula-Like Values into Candidate
    //   Fields", fetched live 2026-08-09) — reproduced byte-for-byte, not
    //   reworded or invented. `+1+1` and `-1+1` are also, incidentally, the
    //   OWASP corpus independently landing on the exact `[+-]<digit><formula>`
    //   shape audit F1 (above) fixed a bypass for.
    try expectSafe("=1+1", "'=1+1");
    try expectSafe("+1+1", "'+1+1");
    try expectSafe("-1+1", "'-1+1");
    try expectSafe("@SUM(1,1)", "'@SUM(1,1)");
    try expectSafe(
        "=HYPERLINK(\"http://example.invalid/leak?test=1\", \"Click Me\")",
        "'=HYPERLINK(\"http://example.invalid/leak?test=1\", \"Click Me\")",
    );
}

// ── Added cases ────────────────────────────────────────────────────────────

test "writeSafe: each dangerous lead char individually" {
    try expectSafe("=1", "'=1");
    try expectSafe("@x", "'@x");
    try expectSafe("\tx", "'\tx"); // leading tab
    try expectSafe("\rx", "'\rx"); // leading CR
    // Beyond OWASP (2026-09-30): leading LF, pipe, percent.
    try expectSafe("\nx", "'\nx");
    try expectSafe("|cmd", "'|cmd");
    try expectSafe("%20", "'%20");
    // ...only as the lead.
    try expectSafe("a|b", "a|b");
    try expectSafe("50%", "50%");
    try expectSafe("x\ny", "x\ny");
    // '+' / '-' followed by a non-numeric byte:
    try expectSafe("+a", "'+a");
    try expectSafe("-a", "'-a");
}

test "writeSafe: benign cells pass through unchanged" {
    try expectSafe("", ""); // empty cell
    try expectSafe("hello", "hello"); // normal text
    try expectSafe("Acme Corp", "Acme Corp");
    try expectSafe("100", "100"); // bare number
    try expectSafe("a=b", "a=b"); // '=' not in lead position
    try expectSafe("x\ty", "x\ty"); // tab not in lead position
}

test "needsGuard predicate matches writeSafe behavior" {
    try testing.expect(needsGuard("=x"));
    try testing.expect(needsGuard("@x"));
    try testing.expect(needsGuard("\tx"));
    try testing.expect(needsGuard("\rx"));
    try testing.expect(needsGuard("+SUM(1)"));
    try testing.expect(needsGuard("-- c"));
    try testing.expect(needsGuard("+"));
    try testing.expect(!needsGuard(""));
    try testing.expect(!needsGuard("-12.34"));
    try testing.expect(!needsGuard("+5"));
    try testing.expect(!needsGuard("+.5"));
    try testing.expect(!needsGuard("normal"));
}

test "writeSafeSep: the writer path itself honors a non-default decimal separator" {
    // Regression: writeSafeSep must consult the *passed* decimal_sep, not
    // just the predicate-level needsGuardSep (which was the only thing
    // previously exercised with a non-default separator).
    try expectSafeSep("-,5", ',', "-,5"); // comma-led decimal, comma locale: safe
    try expectSafeSep("-,5", '.', "'-,5"); // same value, '.' locale: not a number, guarded
}

test "needsGuardSep honors a comma decimal separator" {
    // With ',' as the decimal separator, "-12,34" is a signed number.
    try testing.expect(!needsGuardSep("-12,34", ','));
    try testing.expect(!needsGuardSep("+,5", ','));
    // But "-12.34" under a ',' locale: '.' is not the sep, yet the byte after
    // '-' is a digit, so it is still numeric and passes through.
    try testing.expect(!needsGuardSep("-12.34", ','));
    // A '.'-only lead under ',' locale is not numeric → guarded.
    try testing.expect(needsGuardSep("-.5", ','));
}

test "guard allocates a guarded or copied cell" {
    const a = testing.allocator;

    const dangerous = try guard(a, "=cmd");
    defer a.free(dangerous);
    try testing.expectEqualStrings("'=cmd", dangerous);

    const safe = try guard(a, "-12.34");
    defer a.free(safe);
    try testing.expectEqualStrings("-12.34", safe);
    // Result is an owned copy, distinct from the input pointer.
    try testing.expect(safe.ptr != "-12.34".ptr);

    const empty = try guard(a, "");
    defer a.free(empty);
    try testing.expectEqualStrings("", empty);
}

test "guardSep honors a non-default decimal separator" {
    const a = testing.allocator;

    // "-,5" is a safe signed number under a ',' locale...
    const safe = try guardSep(a, "-,5", ',');
    defer a.free(safe);
    try testing.expectEqualStrings("-,5", safe);

    // ...but under the default '.' locale, ',' isn't the separator, so it's
    // guarded.
    const dangerous = try guardSep(a, "-,5", '.');
    defer a.free(dangerous);
    try testing.expectEqualStrings("'-,5", dangerous);
}

// ── Mutation-run additions (2026-10-04) ────────────────────────────────────

test "guard (default separator) decides like needsGuard: '.' is the decimal point" {
    // `guard` must use `default_decimal_sep` ('.'): "-.5" is a number there
    // and passes; "-,5" is not and is guarded. A `guard` that quietly used ','
    // would flip both.
    const a = testing.allocator;
    const num = try guard(a, "-.5");
    defer a.free(num);
    try testing.expectEqualStrings("-.5", num);
    const not_num = try guard(a, "-,5");
    defer a.free(not_num);
    try testing.expectEqualStrings("'-,5", not_num);
}

test "signed number tail: the caller's decimal separator is accepted, whatever byte it is" {
    // The tail rule is "digits, the decimal separator, spaces" (plus the
    // grouping punctuation '.' and ','). A custom separator byte must be
    // honored in the tail as well as right after the sign: "-1_5" is a number
    // for sep '_', and an unknown punctuation byte (so a possible formula
    // character) for sep '.'.
    try testing.expect(!needsGuardSep("-1_5", '_'));
    try testing.expect(!needsGuardSep("+_5", '_'));
    try testing.expect(needsGuardSep("-1_5", '.'));
    try testing.expect(needsGuardSep("-1_5", ','));
}

test "signed number tail: digit-grouping '.' and ',' never make a number suspicious" {
    // A tail of only digits, '.', ',' and spaces cannot contain an operator,
    // a function name or a cell reference, so the cell is not executable
    // under either locale (the invariant the exception relies on).
    try testing.expect(!needsGuardSep("-1,000.50", '.'));
    try testing.expect(!needsGuardSep("-1.000,50", ','));
    try testing.expect(!needsGuardSep("+1 234,5", '.'));
    try testing.expect(!needsGuardSep("+1 234.5", ','));
    // ...while one formula-capable byte anywhere in the tail guards it.
    try testing.expect(needsGuardSep("-1,000+1", '.'));
    try testing.expect(needsGuardSep("-1.000;1", ','));
}

test "writeRecord equals csvstream.writeRecord over the guarded fields (differential)" {
    var prng = std.Random.DefaultPrng.init(0x5afe_c5f);
    const r = prng.random();
    const alphabet = "=+-@\t\r\n|%'\"\\,;#a1. ";
    const dialect_bytes = ",;'\"#\\|";
    var fbuf: [6][8]u8 = undefined;
    var fields: [6][]const u8 = undefined;
    var want: std.Io.Writer.Allocating = .init(testing.allocator);
    defer want.deinit();
    var got: std.Io.Writer.Allocating = .init(testing.allocator);
    defer got.deinit();
    for (0..20_000) |_| {
        const n = r.intRangeAtMost(usize, 1, fields.len);
        for (fields[0..n], fbuf[0..n]) |*f, *b| {
            const len = r.uintAtMost(usize, b.len);
            for (b[0..len]) |*ch| ch.* = alphabet[r.uintLessThan(usize, alphabet.len)];
            f.* = b[0..len];
        }
        const pick = struct {
            fn f(rr: std.Random, bytes: []const u8, zero_ok: bool) u8 {
                if (zero_ok and rr.boolean()) return 0;
                return bytes[rr.uintLessThan(usize, bytes.len)];
            }
        }.f;
        const opts: WriteOptions = .{
            .csv = .{
                .delimiter = pick(r, dialect_bytes, false),
                .quote = pick(r, dialect_bytes, true),
                .escape = pick(r, dialect_bytes, true),
                .comment = pick(r, dialect_bytes, true),
                .quote_style = r.enumValue(csvstream.QuoteStyle),
                .line_terminator = if (r.boolean()) .crlf else .lf,
            },
            .decimal_sep = if (r.boolean()) '.' else ',',
        };
        var guarded: [6][]u8 = undefined;
        for (fields[0..n], guarded[0..n]) |f, *g| g.* = try guardSep(testing.allocator, f, opts.decimal_sep);
        defer for (guarded[0..n]) |g| testing.allocator.free(g);
        var gconst: [6][]const u8 = undefined;
        for (guarded[0..n], gconst[0..n]) |g, *c| c.* = g;
        want.clearRetainingCapacity();
        got.clearRetainingCapacity();
        try csvstream.writeRecord(&want.writer, gconst[0..n], opts.csv);
        try writeRecord(&got.writer, fields[0..n], opts);
        try testing.expectEqualStrings(want.written(), got.written());
    }
}

test "writeRecord: a guarded field that needs quoting is guarded inside the quotes" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeRecord(&out.writer, &.{ "=HYPERLINK(\"x\")", "ok", "@a,b" }, .{});
    try testing.expectEqualStrings("\"'=HYPERLINK(\"\"x\"\")\",ok,\"'@a,b\"\r\n", out.written());
    out.clearRetainingCapacity();
    try writeField(&out.writer, "-1,5", .{ .csv = .{ .delimiter = ';' }, .decimal_sep = ',' });
    try testing.expectEqualStrings("-1,5", out.written());
}

// ── Whole-module mutation run additions (2026-12-15) ───────────────────────

/// `writeField` of `value` under `opts`, as the bytes it wrote.
fn expectField(value: []const u8, opts: WriteOptions, expected: []const u8) !void {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeField(&out.writer, value, opts);
    try testing.expectEqualStrings(expected, out.written());
}

test "writeField: guard first, then RFC 4180 quoting of the guarded text" {
    // No quoting needed: the apostrophe only.
    try expectField("=1+1", .{}, "'=1+1");
    // RFC 4180 s.2.6: a field with the delimiter is quoted; the guard lands inside the quotes.
    try expectField("=a,b", .{}, "\"'=a,b\"");
    // RFC 4180 s.2.7: an embedded quote is doubled.
    try expectField("=x\"y", .{}, "\"'=x\"\"y\"");
    // A CR or LF in a guarded field forces quotes too.
    try expectField("@a\nb", .{}, "\"'@a\nb\"");
    try expectField("@a\rb", .{}, "\"'@a\rb\"");
    // The dialect is the caller's: ';' is the delimiter, ',' is plain text.
    try expectField("@x;y", .{ .csv = .{ .delimiter = ';' } }, "\"'@x;y\"");
    try expectField("@x,y", .{ .csv = .{ .delimiter = ';' } }, "'@x,y");
    // quote_style .always and .never apply to the guarded field as to any other.
    try expectField("+SUM(1)", .{ .csv = .{ .quote_style = .always } }, "\"'+SUM(1)\"");
    try expectField("=a,b\"c", .{ .csv = .{ .quote_style = .never } }, "'=a,b\"c");
    // A field that is not a formula is written as csvstream writes it.
    try expectField("-12.5", .{}, "-12.5");
    try expectField("a,b", .{}, "\"a,b\"");
    // A NUL byte is plain data in RFC 4180: it is neither doubled nor escaped.
    try expectField("=a\x00,b", .{}, "\"'=a\x00,b\"");
    // The decimal separator of the options decides number or formula.
    try expectField("-,5", .{}, "\"'-,5\"");
    try expectField("-,5", .{ .decimal_sep = ',' }, "\"-,5\"");
}

test "signed number tail: every byte must be numeric, the last one included, and '-' or '+' is no digit" {
    // Only digits, '.', ',', the separator and spaces may follow the sign.
    try testing.expect(needsGuard("-1-1"));
    try testing.expect(needsGuard("+5-3"));
    try testing.expect(needsGuard("-12.5a"));
    try testing.expect(needsGuard("+1 2 ="));
    try testing.expect(needsGuard("-1 2+"));
    try testing.expect(!needsGuard("-1 2 "));
}

test "writeRecord: with no comment byte (0) a first field led by a NUL byte is not quoted" {
    // csvstream: `comment == 0` means the reader has no comment byte, so there is nothing to protect.
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeRecord(&out.writer, &.{ "\x00x", "y" }, .{});
    try testing.expectEqualStrings("\x00x,y\r\n", out.written());
}
