// SPDX-License-Identifier: MIT

//! RFC 9218: the priority field value, a dictionary of RFC 8941, of which `u` and `i` count. Members
//! we do not know, and values out of range, are ignored; a value that is no dictionary is none.

const std = @import("std");

/// How urgent a response is, 0 before 7, and whether it is of use in parts. The defaults are what a
/// request without a word about it has (RFC 9218 section 4).
pub const Priority = struct { urgency: u3 = 3, incremental: bool = false };

/// A place in the order of RFC 9218 section 10: by urgency; then those that are not incremental, one
/// after the other as they were asked for; then the incremental ones in turns.
pub const Rank = struct {
    priority: Priority,
    /// Of a not incremental one the id of its stream, of an incremental one a number that grows with
    /// each of its turns.
    turn: u64,

    pub fn before(a: Rank, b: Rank) bool {
        if (a.priority.urgency != b.priority.urgency) return a.priority.urgency < b.priority.urgency;
        if (a.priority.incremental != b.priority.incremental) return b.priority.incremental;
        return a.turn < b.turn;
    }
};

/// Null when `value` is not a dictionary.
pub fn parse(value: []const u8) ?Priority {
    var p: Priority = .{};
    var c: Cursor = .{ .s = value };
    c.spaces();
    if (c.done()) return p;
    while (true) {
        const key = c.key() orelse return null;
        var item: Item = .{ .boolean = true };
        if (c.take('=')) item = c.member() orelse return null;
        if (!c.params()) return null;
        if (std.mem.eql(u8, key, "u")) switch (item) {
            .integer => |n| if (n >= 0 and n <= 7) {
                p.urgency = @intCast(n);
            },
            else => {},
        } else if (std.mem.eql(u8, key, "i")) switch (item) {
            .boolean => |b| p.incremental = b,
            else => {},
        };
        c.spaces();
        if (c.done()) return p;
        if (!c.take(',')) return null;
        c.spaces();
    }
}

/// The longest value `format` writes.
pub const max_formatted_len = "u=7, i".len;

pub fn format(out: *[max_formatted_len]u8, p: Priority) []const u8 {
    return std.mem.print(out, "u={d}{s}", .{ p.urgency, if (p.incremental) ", i" else "" }) catch unreachable;
}

const Item = union(enum) { integer: i64, boolean: bool, other };

const Cursor = struct {
    s: []const u8,
    at: usize = 0,

    fn done(c: *const Cursor) bool {
        return c.at == c.s.len;
    }
    fn peek(c: *const Cursor) u8 {
        return if (c.done()) 0 else c.s[c.at];
    }
    fn take(c: *Cursor, byte: u8) bool {
        if (c.done() or c.s[c.at] != byte) return false;
        c.at += 1;
        return true;
    }
    fn spaces(c: *Cursor) void {
        while (c.peek() == ' ' or c.peek() == '\t') c.at += 1;
    }
    fn key(c: *Cursor) ?[]const u8 {
        const start = c.at;
        switch (c.peek()) {
            'a'...'z', '*' => c.at += 1,
            else => return null,
        }
        while (true) switch (c.peek()) {
            'a'...'z', '0'...'9', '_', '-', '.', '*' => c.at += 1,
            else => return c.s[start..c.at],
        };
    }
    fn params(c: *Cursor) bool {
        while (c.take(';')) {
            c.spaces();
            _ = c.key() orelse return false;
            if (c.take('=')) _ = c.bare() orelse return false;
        }
        return true;
    }
    /// An item or an inner list.
    fn member(c: *Cursor) ?Item {
        if (!c.take('(')) return c.bare();
        while (true) {
            c.spaces();
            if (c.take(')')) return .other;
            _ = c.bare() orelse return null;
            if (!c.params()) return null;
            if (c.peek() != ' ' and c.peek() != ')') return null;
        }
    }
    fn bare(c: *Cursor) ?Item {
        switch (c.peek()) {
            '?' => {
                c.at += 1;
                if (c.take('0')) return .{ .boolean = false };
                if (c.take('1')) return .{ .boolean = true };
                return null;
            },
            '"' => {
                c.at += 1;
                while (!c.done()) {
                    const b = c.s[c.at];
                    c.at += 1;
                    if (b == '"') return .other;
                    if (b == '\\') {
                        if (c.peek() != '"' and c.peek() != '\\') return null;
                        c.at += 1;
                    } else if (b < 0x20 or b > 0x7e) return null;
                }
                return null;
            },
            '-', '0'...'9' => {
                const negative = c.take('-');
                var n: i64 = 0;
                var digits: usize = 0;
                while (c.peek() >= '0' and c.peek() <= '9') : (c.at += 1) {
                    digits += 1;
                    if (digits > 15) return null;
                    n = n * 10 + (c.s[c.at] - '0');
                }
                if (digits == 0) return null;
                if (c.take('.')) {
                    var fraction: usize = 0;
                    while (c.peek() >= '0' and c.peek() <= '9') : (c.at += 1) fraction += 1;
                    if (fraction == 0 or fraction > 3 or digits > 12) return null;
                    return .other;
                }
                return .{ .integer = if (negative) -n else n };
            },
            'a'...'z', 'A'...'Z', '*' => {
                while (true) switch (c.peek()) {
                    'a'...'z', 'A'...'Z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~', ':', '/' => c.at += 1,
                    else => return .other,
                };
            },
            ':' => {
                c.at += 1;
                while (!c.done()) {
                    const b = c.s[c.at];
                    c.at += 1;
                    if (b == ':') return .other;
                    if (!std.ascii.isAlphanumeric(b) and b != '+' and b != '/' and b != '=') return null;
                }
                return null;
            },
            else => return null,
        }
    }
};

test "urgency and incremental, the rest ignored, no dictionary no priority" {
    const t = std.testing;
    try t.expectEqual(Priority{}, parse("").?);
    try t.expectEqual(Priority{ .urgency = 0 }, parse("u=0").?);
    try t.expectEqual(Priority{ .urgency = 5, .incremental = true }, parse("u=5, i").?);
    try t.expectEqual(Priority{ .urgency = 7, .incremental = true }, parse(" i=?1 ,u=7 ").?);
    try t.expectEqual(Priority{ .incremental = false }, parse("i, i=?0").?);
    try t.expectEqual(Priority{}, parse("u=8").?);
    try t.expectEqual(Priority{}, parse("u=-1, i=3").?);
    try t.expectEqual(Priority{}, parse("u=1.5").?);
    try t.expectEqual(Priority{ .urgency = 2 }, parse("x=\"a,\\\"u=9\", y=(1 2;a=1);b, z=:aGk=:, w=tok/en, u=2;p").?);
    for ([_][]const u8{ "u=", "u=1,", ",", "U=1", "u=1 i", "i=?2", "x=\"open", "x=(1", "x=\"\\a\"", "u=1;", "x=1.", "x=-" }) |bad| {
        try t.expectEqual(null, parse(bad));
    }
    var buf: [max_formatted_len]u8 = undefined;
    for (0..8) |u| for ([_]bool{ false, true }) |i| {
        const p: Priority = .{ .urgency = @intCast(u), .incremental = i };
        try t.expectEqual(p, parse(format(&buf, p)).?);
    };
}

test "values at the edges of what a structured field allows" {
    const t = std.testing;
    // Nothing but spaces is no member, which is not a fault.
    try t.expectEqual(Priority{}, parse("  ").?);
    try t.expectEqual(Priority{ .urgency = 1 }, parse("u=1 ").?);
    for ([_][]const u8{
        "a=123456789012345, u=2", // an integer of 15 digits
        "a=1.123, u=2", // three digits behind the point
        "a=123456789012.5, u=2", // twelve before it
        "a=\" ~\", u=2", // the first and last character of a string
    }) |good| try t.expectEqual(Priority{ .urgency = 2 }, parse(good).?);
    for ([_][]const u8{
        "a=1234567890123456",
        "a=99999999999999999999999999",
        "a=1.1234",
        "a=1234567890123.5",
        "a=\"\x1f\"",
        "a=\"\x7f\"",
        "a=(1\"b\")",
        "a=:a!:",
    }) |bad| try t.expectEqual(@as(?Priority, null), parse(bad));
}

test "the order: urgency, then the not incremental ones by id, then the incremental ones by turn" {
    const order = [_]Rank{
        .{ .priority = .{ .urgency = 0, .incremental = true }, .turn = 9 },
        .{ .priority = .{ .urgency = 3 }, .turn = 5 },
        .{ .priority = .{ .urgency = 3 }, .turn = 7 },
        .{ .priority = .{ .urgency = 3, .incremental = true }, .turn = 1 },
        .{ .priority = .{ .urgency = 3, .incremental = true }, .turn = 2 },
        .{ .priority = .{ .urgency = 7 }, .turn = 0 },
    };
    for (order, 0..) |a, i| for (order, 0..) |b, j| try std.testing.expectEqual(i < j, a.before(b));
}

test "a parameter, an escaped backslash and a byte sequence with `/` cost no field its priority" {
    // RFC 8941 §3.1.2 (spaces behind `;`), §3.3.3 (`\\`), §3.3.5 (base64).
    for ([_][]const u8{ "u=1; a=2", "u=1, x=\"a\\\\b\"", "u=1, x=:ab/+:" }) |value| {
        errdefer std.debug.print("value: {s}\n", .{value});
        try std.testing.expectEqual(@as(u3, 1), parse(value).?.urgency);
    }
}
