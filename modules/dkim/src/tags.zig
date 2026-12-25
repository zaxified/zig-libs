// SPDX-License-Identifier: MIT

//! Tag lists (RFC 6376 §3.2), the encodings their values use (base64 with folding,
//! dkim-quoted-printable §2.11) and the domain names of `d=` and `s=`.

const std = @import("std");

/// The most tags one tag list may hold. RFC 6376 defines 15 for a signature and 7 for a key.
pub const max_tags = 64;

pub const Tag = struct {
    name: []const u8,
    /// Without the folding white space around it.
    value: []const u8,
    /// Byte range in the parsed text from just past `=` to the `;` or the end: what
    /// "the value of the tag, including all surrounding whitespace" is (§3.7).
    raw_start: usize,
    raw_end: usize,
};

pub const Error = error{
    /// Not a tag list.
    Syntax,
    /// A tag name appears twice; the whole list is invalid (§3.2).
    DuplicateTag,
    /// More than `max_tags` tags.
    TooManyTags,
};

pub const List = struct {
    items: [max_tags]Tag = undefined,
    len: usize = 0,

    pub fn get(l: *const List, name: []const u8) ?Tag {
        for (l.items[0..l.len]) |t| if (std.mem.eql(u8, t.name, name)) return t;
        return null;
    }
};

pub fn isWsp(c: u8) bool {
    return c == ' ' or c == '\t';
}

fn isFwsByte(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r' or c == '\n';
}

pub fn trimFws(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

/// The position after the folding white space starting at `i`. A CRLF counts only when a
/// space or tab follows it.
fn skipFws(text: []const u8, i: usize) Error!usize {
    var p = i;
    while (p < text.len) {
        if (isWsp(text[p])) {
            p += 1;
        } else if (text[p] == '\r') {
            if (p + 2 >= text.len or text[p + 1] != '\n' or !isWsp(text[p + 2])) return error.Syntax;
            p += 3;
        } else break;
    }
    return p;
}

/// Parses `text` into `out`. A trailing `;` is allowed, an empty tag between two is not.
pub fn parse(out: *List, text: []const u8) Error!void {
    return parseWith(out, text, false);
}

/// `parse`, and with `utf8` a value may hold non-ASCII UTF-8, as the fields of
/// internationalized mail do (RFC 8616 §5).
pub fn parseWith(out: *List, text: []const u8, utf8: bool) Error!void {
    if (utf8 and !std.unicode.utf8ValidateSlice(text)) return error.Syntax;
    out.len = 0;
    var i = try skipFws(text, 0);
    if (i == text.len) return error.Syntax;
    while (true) {
        const name_start = i;
        if (!std.ascii.isAlphabetic(text[i])) return error.Syntax;
        while (i < text.len and (std.ascii.isAlphanumeric(text[i]) or text[i] == '_')) i += 1;
        const name = text[name_start..i];
        i = try skipFws(text, i);
        if (i == text.len or text[i] != '=') return error.Syntax;
        i += 1;
        const raw_start = i;
        // tag-value: VALCHAR (%x21-3A / %x3C-7E) words separated by folding white space
        while (i < text.len and text[i] != ';') {
            const c = text[i];
            if ((c >= 0x21 and c <= 0x7e) or (utf8 and c >= 0x80)) {
                i += 1;
            } else if (isWsp(c) or c == '\r') {
                i = try skipFws(text, i);
            } else return error.Syntax;
        }
        if (out.get(name) != null) return error.DuplicateTag;
        if (out.len == max_tags) return error.TooManyTags;
        out.items[out.len] = .{
            .name = name,
            .value = trimFws(text[raw_start..i]),
            .raw_start = raw_start,
            .raw_end = i,
        };
        out.len += 1;
        if (i == text.len) return;
        i = try skipFws(text, i + 1); // past ';'
        if (i == text.len) return;
    }
}

/// The items of a colon-separated value (`h=`, `q=`, `s=`, `t=`), each without surrounding
/// folding white space.
pub const ColonList = struct {
    it: std.mem.SplitIterator(u8, .scalar),

    pub fn init(value: []const u8) ColonList {
        return .{ .it = std.mem.splitScalar(u8, value, ':') };
    }

    pub fn next(c: *ColonList) ?[]const u8 {
        const item = c.it.next() orelse return null;
        return trimFws(item);
    }
};

pub const DecodeError = error{ Syntax, BufferTooSmall };

/// Base64 with folding white space anywhere in it (§3.5 `b=`, `bh=`, §3.6.1 `p=`). Padding
/// is required.
pub fn base64Decode(text: []const u8, out: []u8) DecodeError![]u8 {
    const dec = std.base64.standard.Decoder;
    var quad: [4]u8 = undefined;
    var q: usize = 0;
    var n: usize = 0;
    var padded = false;
    for (text) |c| {
        if (isFwsByte(c)) continue;
        if (padded and q == 0) return error.Syntax; // nothing may follow the padding
        quad[q] = c;
        q += 1;
        if (q < 4) continue;
        q = 0;
        const len = dec.calcSizeForSlice(&quad) catch return error.Syntax;
        if (n + len > out.len) return error.BufferTooSmall;
        dec.decode(out[n..][0..len], &quad) catch return error.Syntax;
        n += len;
        padded = quad[3] == '=';
    }
    if (q != 0) return error.Syntax;
    return out[0..n];
}

/// dkim-quoted-printable (§2.11): folding white space is dropped, also inside an `=XX`, which
/// is one byte.
pub fn qpDecode(text: []const u8, out: []u8) DecodeError![]u8 {
    var i: usize = 0;
    var n: usize = 0;
    while (i < text.len) : (i += 1) {
        var c = text[i];
        if (isFwsByte(c)) continue;
        if (c == '=') {
            c = 0;
            for (0..2) |_| {
                i += 1;
                while (i < text.len and isFwsByte(text[i])) i += 1;
                if (i == text.len) return error.Syntax;
                c = c << 4 | (std.fmt.charToDigit(text[i], 16) catch return error.Syntax);
            }
        }
        if (n == out.len) return error.BufferTooSmall;
        out[n] = c;
        n += 1;
    }
    return out[0..n];
}

/// True for a byte dkim-quoted-printable writes as itself.
pub fn isQpSafe(c: u8) bool {
    return c >= 0x21 and c <= 0x7e and c != ';' and c != '=';
}

/// A name `d=` or `s=` may hold: dot-separated labels of letters, digits, `-` and `_`, 1 to 63
/// bytes each, 253 in all. It goes into a DNS query, so nothing else passes. An
/// internationalized name is an A-label.
pub const Instance = struct { n: u8, end: usize };

/// The `position` of an ARC instance with the comments and folds allowed around it,
/// `[CFWS] 1*2DIGIT [CFWS]` (RFC 8617 §4.2.1), at the start of `s`: its number and the bytes
/// taken. Null when there is none. The one reader of `i=` for all three ARC fields.
pub fn instanceAt(s: []const u8) ?Instance {
    var i = skipCfws(s, 0) orelse return null;
    var n: u8 = 0;
    const start = i;
    while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
        if (i - start == 2) return null;
        n = n * 10 + (s[i] - '0');
    }
    if (i == start) return null;
    return .{ .n = n, .end = skipCfws(s, i) orelse return null };
}

/// Past white space, folds and comments from `start`; null when a comment does not end.
fn skipCfws(s: []const u8, start: usize) ?usize {
    var i = start;
    var depth: usize = 0;
    while (i < s.len) : (i += 1) switch (s[i]) {
        ' ', '\t', '\r', '\n' => {},
        '(' => depth += 1,
        ')' => if (depth == 0) return i else {
            depth -= 1;
        },
        '\\' => if (depth == 0) return i else {
            i += 1;
        },
        else => if (depth == 0) return i,
    };
    return if (depth == 0) @min(i, s.len) else null;
}

pub fn isDomainName(s: []const u8) bool {
    if (s.len == 0 or s.len > 253) return false;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    }
    return true;
}

/// `domain` equals `parent` or lies below it, ASCII case-insensitively.
pub fn isSameOrSubdomain(domain: []const u8, parent: []const u8) bool {
    if (domain.len < parent.len) return false;
    const tail = domain[domain.len - parent.len ..];
    if (!std.ascii.eqlIgnoreCase(tail, parent)) return false;
    return domain.len == parent.len or domain[domain.len - parent.len - 1] == '.';
}

const testing = std.testing;

test "tag list: FWS, trailing semicolon, raw value range" {
    const text = " v=1;\r\n\tb = ab c\r\n d ; e=;";
    var l: List = .{};
    try parse(&l, text);
    try testing.expectEqual(@as(usize, 3), l.len);
    try testing.expectEqualStrings("1", l.get("v").?.value);
    const b = l.get("b").?;
    try testing.expectEqualStrings("ab c\r\n d", b.value);
    try testing.expectEqualStrings(" ab c\r\n d ", text[b.raw_start..b.raw_end]);
    try testing.expectEqualStrings("", l.get("e").?.value);
    try testing.expect(l.get("B") == null); // names are case-sensitive
}

test "tag list: refusals" {
    var l: List = .{};
    for ([_][]const u8{ "", "  ", ";", "a", "a=1;;b=2", "1a=1", "a=1;a=2", "a=x\r\ny", "a=x\ny", "a=\x80", "a=1;=2" }) |bad| {
        if (parse(&l, bad)) |_| {
            std.debug.print("accepted: {s}\n", .{bad});
            return error.Accepted;
        } else |_| {}
    }
    try testing.expectError(error.DuplicateTag, parse(&l, "a=1; a=1"));
}

test "base64 and quoted-printable" {
    var out: [16]u8 = undefined;
    try testing.expectEqualStrings("foobar", try base64Decode("Zm9v\r\n YmFy", &out));
    try testing.expectEqualStrings("fooba", try base64Decode("Zm9vYm E =", &out));
    for ([_][]const u8{ "Zm9", "Zm9vYg==Zm9v", "Zm=v", "Zm9v!A==" }) |bad|
        try testing.expectError(error.Syntax, base64Decode(bad, &out));
    try testing.expectEqualStrings("a;b c", try qpDecode("a=3Bb=20 c", &out));
    try testing.expectEqualStrings("a;b", try qpDecode("a=\r\n 3\r\n\tBb", &out));
    for ([_][]const u8{ "a=3", "a=", "a=3 ", "a=3g" }) |bad| try testing.expectError(error.Syntax, qpDecode(bad, &out));
    try testing.expectError(error.Syntax, qpDecode("a=+1", &out));
}

test "domain names" {
    try testing.expect(isDomainName("example.com"));
    try testing.expect(isDomainName("sel_1.x-y"));
    for ([_][]const u8{ "", "a..b", ".a", "a.", "a b", "a/b", "é.cz" }) |bad| try testing.expect(!isDomainName(bad));
    try testing.expect(isSameOrSubdomain("Eng.Example.COM", "example.com"));
    try testing.expect(isSameOrSubdomain("example.com", "example.com"));
    try testing.expect(!isSameOrSubdomain("badexample.com", "example.com"));
    try testing.expect(!isSameOrSubdomain("com", "example.com"));
}

test "the position of an ARC instance" {
    for ([_]struct { []const u8, u8, usize }{
        .{ "1", 1, 1 }, .{ " 50 ", 50, 4 }, .{ "(a)7(b (c) \\) )", 7, 15 }, .{ "3\r\n (x);", 3, 7 }, .{ "4 y", 4, 2 },
    }) |c| {
        const at = instanceAt(c[0]).?;
        try std.testing.expectEqual(c[1], at.n);
        try std.testing.expectEqual(c[2], at.end);
    }
    for ([_][]const u8{ "", "x", "100", "(1", "1 (", "(c)", "\\1" }) |bad|
        try std.testing.expect(instanceAt(bad) == null);
}
