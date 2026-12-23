// SPDX-License-Identifier: MIT
// The `_xHHHH_` rules follow XlsxWriter (BSD-2-Clause, commit
// 6cb4444f8b38c2fe0a8b7668bb7e94d8f57113b3); see ../NOTICE.

//! Text into XML: the escapes of SpreadsheetML on top of those of XML.

const std = @import("std");
const Writer = std.Io.Writer;

/// Characters in one cell that Excel takes, counted as UTF-16 units.
pub const max_cell_units = 32767;

/// The UTF-16 units of UTF-8 text already known to be valid.
pub fn utf16Units(s: []const u8) usize {
    var n: usize = 0;
    for (s) |c| {
        // Every byte that starts a character is one unit, a four-byte one two.
        if (c & 0xC0 != 0x80) n += 1;
        if (c >= 0xF0) n += 1;
    }
    return n;
}

/// The longest prefix of valid UTF-8 `s` that has at most `max` UTF-16 units
/// and ends between two characters.
pub fn clip(s: []const u8, max: usize) []const u8 {
    var units: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch unreachable;
        units += if (len == 4) 2 else 1;
        if (units > max) break;
        i += len;
    }
    return s[0..i];
}

/// Whether `s` begins with a character that is written as `_xHHHH_`.
/// A CR before a LF is not one: the pair is written as the LF alone.
fn escapedAt(s: []const u8) ?u16 {
    if (s.len == 0) return null;
    const c = s[0];
    if (c == '\r') return if (s.len > 1 and s[1] == '\n') null else '\r';
    if (c < 0x20 and c != '\t' and c != '\n') return c;
    if (c == 0xEF and s.len >= 3 and s[1] == 0xBF and (s[2] == 0xBE or s[2] == 0xBF))
        return if (s[2] == 0xBE) 0xFFFE else 0xFFFF;
    return null;
}

/// Whether a reader would take the `_` that starts `s` for the start of an
/// escape once `s` is written: `_xHHHH` followed by `_`, or by a character
/// whose own escape brings the `_`.
pub fn startsEscape(s: []const u8) bool {
    if (s.len < 7 or s[0] != '_' or s[1] != 'x') return false;
    for (s[2..6]) |c| if (!std.ascii.isHex(c)) return false;
    return s[6] == '_' or escapedAt(s[6..]) != null;
}

/// Whether `s` holds a `_xHHHH_` as it stands. ECMA-376 types sheet names,
/// formulas and format codes as strings with such escapes; whether Excel undoes
/// them there is not known, so the writer refuses what the two readings differ on.
pub fn hasEscape(s: []const u8) bool {
    for (s, 0..) |c, i| if (c == '_' and startsEscape(s[i..])) return true;
    return false;
}

/// The content of a `<t>` element. `s` is valid UTF-8. CR LF becomes LF.
pub fn writeString(w: *Writer, s: []const u8) Writer.Error!void {
    var i: usize = 0;
    var from: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '&' or c == '<' or c == '>') {
            try w.writeAll(s[from..i]);
            try w.writeAll(switch (c) {
                '&' => "&amp;",
                '<' => "&lt;",
                else => "&gt;",
            });
            i += 1;
        } else if (c == '_' and startsEscape(s[i..])) {
            try w.writeAll(s[from..i]);
            try w.writeAll("_x005F_");
            i += 1;
        } else if (c == '\r' and i + 1 < s.len and s[i + 1] == '\n') {
            try w.writeAll(s[from..i]);
            i += 1;
        } else if (escapedAt(s[i..])) |code| {
            try w.writeAll(s[from..i]);
            try w.print("_x{X:0>4}_", .{code});
            i += if (code >= 0xFFFE) 3 else 1;
        } else {
            i += 1;
            continue;
        }
        from = i;
    }
    try w.writeAll(s[from..]);
}

/// The UTF-16 unit of the `_xHHHH_` that starts `s`.
fn escapeUnit(s: []const u8) ?u16 {
    if (s.len < escape_len or s[0] != '_' or s[1] != 'x' or s[6] != '_') return null;
    var n: u16 = 0;
    for (s[2..6]) |c| n = n << 4 | (std.fmt.charToDigit(c, 16) catch return null);
    return n;
}

const escape_len = "_x0000_".len;

/// `s` with every `_xHHHH_` as the character it stands for, in the same memory,
/// left to right. Two halves of a surrogate pair are one character, a lone half
/// is U+FFFD.
pub fn decode(s: []u8) []u8 {
    var from = std.mem.find(u8, s, "_x") orelse return s;
    var to = from;
    while (from < s.len) {
        const unit = escapeUnit(s[from..]) orelse {
            const next = std.mem.findPos(u8, s, from + 1, "_x") orelse s.len;
            @memmove(s[to..][0 .. next - from], s[from..next]);
            to += next - from;
            from = next;
            continue;
        };
        from += escape_len;
        var cp: u21 = unit;
        if (std.unicode.utf16IsHighSurrogate(unit)) {
            cp = std.unicode.replacement_character;
            if (escapeUnit(s[from..])) |low| if (std.unicode.utf16IsLowSurrogate(low)) {
                cp = 0x10000 + (@as(u21, unit & 0x3FF) << 10 | (low & 0x3FF));
                from += escape_len;
            };
        } else if (std.unicode.utf16IsLowSurrogate(unit)) cp = std.unicode.replacement_character;
        // At most 4 bytes for 14, or 3 for 7: `to` stays behind `from`.
        to += std.unicode.utf8Encode(cp, s[to..]) catch unreachable;
    }
    return s[0..to];
}

/// Whether the text needs `xml:space="preserve"` not to lose its ends.
pub fn needsPreserve(s: []const u8) bool {
    if (s.len == 0) return false;
    return std.ascii.isWhitespace(s[0]) or std.ascii.isWhitespace(s[s.len - 1]);
}

/// XML entities only: for attribute values and formula text. The caller has
/// refused control characters (`isPlain`) and, where it matters, `hasEscape`.
pub fn writeXml(w: *Writer, s: []const u8) Writer.Error!void {
    var from: usize = 0;
    for (s, 0..) |c, i| {
        const entity: []const u8 = switch (c) {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            else => continue,
        };
        try w.writeAll(s[from..i]);
        try w.writeAll(entity);
        from = i + 1;
    }
    try w.writeAll(s[from..]);
}

/// Valid UTF-8 without control characters or U+FFFE / U+FFFF: what may stand
/// in XML with no escape but the entities.
pub fn isPlain(s: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(s)) return false;
    for (s, 0..) |c, i| {
        if (c < 0x20 or escapedAt(s[i..]) != null) return false;
    }
    return true;
}

fn expectString(expected: []const u8, s: []const u8) !void {
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try writeString(&w, s);
    try std.testing.expectEqualStrings(expected, w.buffered());
}

// Expected values as XlsxWriter's test/sharedstrings `test_write_sharedstrings`
// and comparison `escapes` files write them.
test "control characters become _xHHHH_, tab and LF stay" {
    try expectString("_x0000__x0001__x0008_\t\n_x000B__x001F_", "\x00\x01\x08\t\n\x0b\x1f");
    try expectString("_xFFFE__xFFFF_", "\u{FFFE}\u{FFFF}");
    try expectString("a_x000D_b", "a\rb");
    try expectString("a\nb\n", "a\r\nb\r\n");
}

test "a literal that looks like an escape is kept literal" {
    try expectString("_x005F_x0041_", "_x0041_");
    // Both underscores start a pattern: a reader that decodes left to right
    // must not find the second one.
    try expectString("_x005F_x0041_x005F_x0042_", "_x0041_x0042_");
    // The escape of the control character would close the pattern.
    try expectString("_x005F_x0041_x0001_", "_x0041\x01");
    // Not patterns.
    try expectString("_x004_ _X0041_ _x00G1_ _x0041", "_x004_ _X0041_ _x00G1_ _x0041");
    // A CR LF is written as LF, which closes nothing.
    try expectString("_x0041\n", "_x0041\r\n");
}

test "entities, and ]]> cannot close a section" {
    try expectString("a&amp;b&lt;c&gt;d\"e ]]&gt;", "a&b<c>d\"e ]]>");
}

test "clip cuts between characters and counts UTF-16 units" {
    try std.testing.expectEqualStrings("ab", clip("abc", 2));
    // A surrogate pair does not fit into the last unit.
    try std.testing.expectEqualStrings("a", clip("a\u{1F600}b", 2));
    try std.testing.expectEqualStrings("a\u{1F600}", clip("a\u{1F600}b", 3));
    try std.testing.expectEqualStrings("žž", clip("žžž", 2));
    try std.testing.expectEqual(@as(usize, 4), utf16Units("až\u{1F600}"));
}

test "hasEscape finds a whole pattern only" {
    try std.testing.expect(hasEscape("a_x0041_"));
    try std.testing.expect(hasEscape("__x00fF_b"));
    for ([_][]const u8{ "", "_", "_x0041", "_X0041_", "_x004_", "_x00G1_" }) |s|
        try std.testing.expect(!hasEscape(s));
}

test "isPlain refuses what XML cannot hold" {
    try std.testing.expect(isPlain("Kč \"x\" & <"));
    try std.testing.expect(!isPlain("a\nb"));
    try std.testing.expect(!isPlain("\u{FFFF}"));
    try std.testing.expect(!isPlain("\xff"));
}

fn expectDecoded(expected: []const u8, s: []const u8) !void {
    var buf: [128]u8 = undefined;
    @memcpy(buf[0..s.len], s);
    try std.testing.expectEqualStrings(expected, decode(buf[0..s.len]));
}

// The pairs are calamine's (tests of `unescape_xml`).
test "escapes are decoded once, left to right" {
    try expectDecoded("", "");
    try expectDecoded("plain _ x_", "plain _ x_");
    try expectDecoded("a\rb\n", "a_x000D_b_x000a_");
    try expectDecoded("_x000D_", "_x005F_x000D_");
    try expectDecoded("_xAx0041_", "_x_x0041_x0041_");
    try expectDecoded("_x004_ _X0041_ _x00G1_ _x0041", "_x004_ _X0041_ _x00G1_ _x0041");
    try expectDecoded("__A_", "___x0041__");
    try expectDecoded("\x00\u{FFFE}é", "_x0000__xFFFE__x00E9_");
    try expectDecoded("\u{1F4F7}!", "_xD83D__xDCF7_!");
    try expectDecoded("\u{FFFD}_yDCF7_", "_xD83D__yDCF7_");
    try expectDecoded("\u{FFFD}x\u{FFFD}\u{FFFD}A", "_xD83D_x_xDCF7__xD83D__x0041_");
}
