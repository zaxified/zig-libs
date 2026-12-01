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
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

fn isOctal(c: u8) bool {
    return c >= '0' and c <= '7';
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
