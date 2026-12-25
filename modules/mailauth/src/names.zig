// SPDX-License-Identifier: MIT

//! Domain names as text: what may be asked for, comparison, labels.

const std = @import("std");

/// Longest name in presentation form without the root dot.
pub const max_len = 253;

pub fn withoutRoot(s: []const u8) []const u8 {
    return if (s.len > 0 and s[s.len - 1] == '.') s[0 .. s.len - 1] else s;
}

/// A name a DNS question can be made of: labels of 1 to 63 bytes, 253 in all, printable ASCII, the
/// space (which a macro can write) included. `\` is refused: many resolvers read it as an escape.
pub fn canAsk(s: []const u8) bool {
    return check(s, false);
}

/// The names of mail domains: letters, digits, `-` and `_`, as `dkim` takes them in `d=`.
pub fn isDomain(s: []const u8) bool {
    return check(s, true);
}

fn check(s: []const u8, strict: bool) bool {
    if (s.len == 0 or s.len > max_len) return false;
    var label: usize = 0;
    for (s) |c| {
        if (c == '.') {
            if (label == 0) return false;
            label = 0;
            continue;
        }
        const ok = if (strict) std.ascii.isAlphanumeric(c) or c == '-' or c == '_' else c >= 0x20 and c < 0x7f and c != '\\';
        if (!ok) return false;
        label += 1;
        if (label > 63) return false;
    }
    return label > 0;
}

pub fn eql(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

/// `name` equals `parent` or lies below it.
pub fn isWithin(name: []const u8, parent: []const u8) bool {
    if (name.len < parent.len or !eql(name[name.len - parent.len ..], parent)) return false;
    return name.len == parent.len or name[name.len - parent.len - 1] == '.';
}

pub fn labelCount(name: []const u8) usize {
    return std.mem.countScalar(u8, name, '.') + 1;
}

/// The last `n` labels; all of the name when it has no more.
pub fn lastLabels(name: []const u8, n: usize) []const u8 {
    std.debug.assert(n > 0);
    var i = name.len;
    var left = n;
    while (i > 0) : (i -= 1) {
        if (name[i - 1] != '.') continue;
        left -= 1;
        if (left == 0) return name[i..];
    }
    return name;
}

const testing = std.testing;

test "names" {
    try testing.expect(isDomain("Mail-1._x.example"));
    for ([_][]const u8{ "", ".", "a..b", ".a", "a.", "a b", "a/b", "é.cz", "a\\b", "[1.2.3.4]" }) |bad| try testing.expect(!isDomain(bad));
    try testing.expect(canAsk("a /b\"=.example"));
    for ([_][]const u8{ "", "a\tb", "a\\b", "\x7f", "é.cz", "a..b", "a." }) |bad| try testing.expect(!canAsk(bad));
    const l63: [63]u8 = @splat('a');
    try testing.expect(isDomain(&l63));
    try testing.expect(!isDomain(l63 ++ "a"));
    const long = l63 ++ "." ++ l63 ++ "." ++ l63 ++ "." ++ "b" ++ l63[0..60]; // 192 + 61
    try testing.expectEqual(@as(usize, 253), long.len);
    try testing.expect(isDomain(long));
    try testing.expect(!isDomain("c" ++ long));

    try testing.expect(isWithin("A.Example.com", "example.COM"));
    try testing.expect(isWithin("example.com", "example.com"));
    try testing.expect(!isWithin("badexample.com", "example.com"));
    try testing.expect(!isWithin("com", "example.com"));
    try testing.expectEqual(@as(usize, 3), labelCount("a.b.c"));
    try testing.expectEqualStrings("b.c", lastLabels("a.b.c", 2));
    try testing.expectEqualStrings("a.b.c", lastLabels("a.b.c", 3));
    try testing.expectEqualStrings("a.b.c", lastLabels("a.b.c", 9));
    try testing.expectEqualStrings("a", withoutRoot("a."));
}
