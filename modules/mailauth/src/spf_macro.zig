// SPDX-License-Identifier: MIT

//! SPF macro strings (RFC 7208 §7): the grammar and the expansion.

const std = @import("std");
const names = @import("names.zig");

pub const Letter = enum { s, l, o, d, i, p, h, v, c, r, t };

pub const Macro = struct {
    letter: Letter,
    /// Upper case: the value is URL-escaped.
    escape: bool = false,
    /// Right-hand parts to keep; null for all.
    keep: ?u32 = null,
    reverse: bool = false,
    delimiters: []const u8 = "",
};

pub const Token = union(enum) {
    literal: u8,
    /// `%%`, `%_` and `%-`: the text they stand for.
    fixed: []const u8,
    macro: Macro,
};

/// Where a macro string stands: `c`, `r` and `t` are for explanation texts only (§7.2), and so
/// is the space.
pub const Kind = enum { domain, explanation };

pub const Iterator = struct {
    text: []const u8,
    kind: Kind,
    i: usize = 0,

    pub fn next(it: *Iterator) error{Syntax}!?Token {
        if (it.i == it.text.len) return null;
        const c = it.text[it.i];
        it.i += 1;
        if (c != '%') {
            if ((c >= 0x21 and c <= 0x7e) or (c == ' ' and it.kind == .explanation)) return .{ .literal = c };
            return error.Syntax;
        }
        switch (it.take() orelse return error.Syntax) {
            '%' => return .{ .fixed = "%" },
            '_' => return .{ .fixed = " " },
            '-' => return .{ .fixed = "%20" },
            '{' => {},
            else => return error.Syntax,
        }
        const l = it.take() orelse return error.Syntax;
        var m: Macro = .{
            .letter = std.meta.stringToEnum(Letter, &.{std.ascii.toLower(l)}) orelse return error.Syntax,
            .escape = std.ascii.isUpper(l),
        };
        if (it.kind == .domain and (m.letter == .c or m.letter == .r or m.letter == .t)) return error.Syntax;
        while (it.i < it.text.len and std.ascii.isDigit(it.text[it.i])) : (it.i += 1)
            m.keep = (m.keep orelse 0) *| 10 +| (it.text[it.i] - '0');
        if (m.keep) |k| if (k == 0) return error.Syntax;
        if (it.i < it.text.len and (it.text[it.i] == 'r' or it.text[it.i] == 'R')) {
            m.reverse = true;
            it.i += 1;
        }
        const start = it.i;
        while (it.i < it.text.len and std.mem.findScalar(u8, ".-+,/_=", it.text[it.i]) != null) it.i += 1;
        m.delimiters = it.text[start..it.i];
        if (it.take() != '}') return error.Syntax;
        return .{ .macro = m };
    }

    fn take(it: *Iterator) ?u8 {
        if (it.i == it.text.len) return null;
        it.i += 1;
        return it.text[it.i - 1];
    }
};

/// The macro-string uses the local part: `%{s}` or `%{l}`.
pub fn usesLocalPart(text: []const u8) bool {
    var it: Iterator = .{ .text = text, .kind = .explanation };
    while (it.next() catch return false) |token| {
        if (token == .macro and (token.macro.letter == .s or token.macro.letter == .l)) return true;
    }
    return false;
}

/// `text` is a macro-string of this kind.
pub fn isMacroString(text: []const u8, kind: Kind) bool {
    var it: Iterator = .{ .text = text, .kind = kind };
    while (it.next() catch return false) |_| {}
    return true;
}

/// `text` is a domain-spec: a macro-string that ends in a macro, or in a dot and a top label.
pub fn isDomainSpec(text: []const u8) bool {
    var it: Iterator = .{ .text = text, .kind = .domain };
    var run: usize = 0; // where the literals at the end start
    while (it.next() catch return false) |token| {
        if (token != .literal) run = it.i;
    }
    if (run == text.len) return text.len > 0;
    const tail = names.withoutRoot(text[run..]);
    const dot = std.mem.findScalarLast(u8, tail, '.') orelse return false;
    const top = tail[dot + 1 ..];
    if (top.len == 0 or top[0] == '-' or top[top.len - 1] == '-') return false;
    var digits = true;
    for (top) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
        if (!std.ascii.isDigit(c)) digits = false;
    }
    return !digits;
}

/// The longest value of a macro that `expand` takes; the rest of a longer one is dropped.
pub const max_value = 512;

/// Where the expansion goes. A name keeps its end, because a name that is too long loses labels
/// on the left (§7.3); a text that is too long is given up.
pub const Out = struct {
    /// For a name at least 256 bytes.
    buf: []u8,
    len: usize = 0,
    kind: Kind,
    overflow: bool = false,

    pub fn put(o: *Out, c: u8) void {
        if (o.len == o.buf.len) {
            o.overflow = true;
            if (o.kind == .explanation) return;
            const tail = names.max_len + 2;
            std.mem.copyForwards(u8, o.buf[0..tail], o.buf[o.len - tail .. o.len]);
            o.len = tail;
        }
        o.buf[o.len] = c;
        o.len += 1;
    }

    /// The name, cut to 253 bytes at a label and without a final dot. Empty when no label fits.
    pub fn name(o: *const Out) []const u8 {
        const s = names.withoutRoot(o.buf[0..o.len]);
        if (s.len <= names.max_len) return s;
        const dot = std.mem.findScalarPos(u8, s, s.len - names.max_len - 1, '.') orelse return "";
        return s[dot + 1 ..];
    }
};

/// Writes the value of one macro: split, reversed, cut, joined with dots, escaped.
pub fn expand(out: *Out, m: Macro, value_in: []const u8) void {
    const value = value_in[0..@min(value_in.len, max_value)];
    if (m.keep == null and !m.reverse and m.delimiters.len == 0) {
        for (value) |c| write(out, m.escape, c);
        return;
    }
    const delimiters = if (m.delimiters.len == 0) "." else m.delimiters;
    var ends: [max_value + 1]u16 = undefined;
    var n: usize = 0;
    for (value, 0..) |c, i| if (std.mem.findScalar(u8, delimiters, c) != null) {
        ends[n] = @intCast(i);
        n += 1;
    };
    ends[n] = @intCast(value.len);
    n += 1;
    const first = n - @min(n, m.keep orelse n);
    for (first..n) |k| {
        if (k > first) out.put('.');
        const part = if (m.reverse) n - 1 - k else k;
        const start: usize = if (part == 0) 0 else ends[part - 1] + 1;
        for (value[start..ends[part]]) |c| write(out, m.escape, c);
    }
}

fn write(out: *Out, escape: bool, c: u8) void {
    if (!escape or std.ascii.isAlphanumeric(c) or c == '-' or c == '.' or c == '_' or c == '~') return out.put(c);
    const hex = "0123456789ABCDEF";
    out.put('%');
    out.put(hex[c >> 4]);
    out.put(hex[c & 15]);
}

const testing = std.testing;

test "domain-spec" {
    for ([_][]const u8{ "example.com", "example.com.", "%{d}", "a.%{d2r-}", "x.%%", "foo:bar/baz.example.com", "_a.xn--zckzah", "%{i}.a1", "..a" }) |good|
        try testing.expect(isDomainSpec(good));
    for ([_][]const u8{
        "",    "museum", "museum.", "abc.123", "example.-com", "example.com-", "a.b c",     "a.com:8080", "%{d}com", "%{x}", "%{d0}",
        "%{d", "%",      "%a.com",  "%{c}",    "%{T}",         "%{d2,x}",      "a.com\x00", "%{}",        ".",       "a..",
    }) |bad| {
        if (isDomainSpec(bad)) {
            std.debug.print("accepted: {s}\n", .{bad});
            return error.Accepted;
        }
    }
    try testing.expect(isMacroString("%{c} is %{r}, %{t}", .explanation));
    try testing.expect(!isMacroString("a b", .domain));
    try testing.expect(!isMacroString("\xc3\xa9", .explanation));
}

fn expectExpansion(want: []const u8, spec: []const u8, value: []const u8) !void {
    var it: Iterator = .{ .text = spec, .kind = .explanation };
    const m = (try it.next()).?.macro;
    var buf: [1024]u8 = undefined;
    var out: Out = .{ .buf = &buf, .kind = .explanation };
    expand(&out, m, value);
    try testing.expectEqualStrings(want, buf[0..out.len]);
}

test "RFC 7208 7.4 transformers" {
    const domain = "email.example.com";
    for ([_][2][]const u8{
        .{ "%{d}", domain },            .{ "%{d4}", domain },                    .{ "%{d3}", domain },
        .{ "%{d2}", "example.com" },    .{ "%{d1}", "com" },                     .{ "%{dr}", "com.example.email" },
        .{ "%{d2r}", "example.email" }, .{ "%{d99999999999999999999}", domain },
    }) |c| try expectExpansion(c[1], c[0], domain);
    for ([_][2][]const u8{
        .{ "%{l}", "strong-bad" }, .{ "%{l-}", "strong.bad" }, .{ "%{lr}", "strong-bad" }, .{ "%{lr-}", "bad.strong" }, .{ "%{l1r-}", "strong" },
    }) |c| try expectExpansion(c[1], c[0], "strong-bad");
    try expectExpansion("a%20b%3D%C3.x~", "%{L}", "a b=\xc3.x~");
    try expectExpansion("..", "%{l.}", "..");
    try expectExpansion("b..a", "%{lr,+}", "a,+b");
    try expectExpansion("", "%{l}", "");
}

test "a name that is too long loses labels on the left" {
    var buf: [1024]u8 = undefined;
    for ([_]usize{ 1, 60, 200, 1000, 3000 }) |more| {
        var out: Out = .{ .buf = &buf, .kind = .domain };
        for (0..more) |_| out.put('x');
        out.put('.');
        for (0..126) |_| {
            out.put('a');
            out.put('.');
        }
        out.put('b');
        try testing.expectEqual(@as(usize, 253), out.name().len);
        try testing.expect(std.mem.startsWith(u8, out.name(), "a.a."));
        try testing.expect(std.mem.endsWith(u8, out.name(), ".a.b"));
    }
    var one: Out = .{ .buf = &buf, .kind = .domain };
    for (0..300) |_| one.put('x');
    try testing.expectEqualStrings("", one.name());
}
