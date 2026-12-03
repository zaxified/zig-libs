// SPDX-License-Identifier: MIT

//! A WAL location (`pg_lsn`): 64 bits, written as two hexadecimal halves
//! `X/XXXXXXXX` (the server's `pg_lsn` output since PostgreSQL 18: upper
//! case, the lower half padded to 8 digits, `0/00000000` for the invalid
//! location).

const std = @import("std");

pub const Lsn = enum(u64) {
    invalid = 0,
    _,

    pub const ParseError = error{InvalidLsn};

    pub fn fromInt(v: u64) Lsn {
        return @fromBackingInt(@intCast(v));
    }

    pub fn toInt(l: Lsn) u64 {
        return @backingInt(l);
    }

    /// `X/Y`, each half 1 to 8 hexadecimal digits (either case), as the
    /// server's `pg_lsn` input takes it.
    pub fn parse(text: []const u8) ParseError!Lsn {
        const slash = std.mem.indexOfScalar(u8, text, '/') orelse return error.InvalidLsn;
        const hi = try half(text[0..slash]);
        const lo = try half(text[slash + 1 ..]);
        return fromInt(@as(u64, hi) << 32 | lo);
    }

    fn half(s: []const u8) ParseError!u32 {
        if (s.len == 0 or s.len > 8) return error.InvalidLsn;
        var v: u32 = 0;
        for (s) |c| v = v << 4 | (std.fmt.charToDigit(c, 16) catch return error.InvalidLsn);
        return v;
    }

    /// The longest text `format` writes.
    pub const max_text_len = 17;

    /// For `{f}`: `X/XXXXXXXX`, upper case, as the server prints a `pg_lsn`
    /// (`%X/%08X`; servers before 18 left the lower half unpadded, which
    /// every server reads the same).
    pub fn format(l: Lsn, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const v = l.toInt();
        try w.print("{X}/{X:0>8}", .{ @as(u32, @truncate(v >> 32)), @as(u32, @truncate(v)) });
    }

    /// `l` advanced by `n` bytes of WAL (wraps nowhere: saturates at the top).
    pub fn add(l: Lsn, n: u64) Lsn {
        return fromInt(l.toInt() +| n);
    }

    pub fn order(a: Lsn, b: Lsn) std.math.Order {
        return std.math.order(a.toInt(), b.toInt());
    }
};

test "Lsn: parse and format round-trip the server's text" {
    const cases = [_]struct { text: []const u8, v: u64 }{
        .{ .text = "0/00000000", .v = 0 },
        .{ .text = "0/00000001", .v = 1 },
        .{ .text = "0/02000028", .v = 0x2000028 },
        .{ .text = "16/B374D848", .v = 0x16_B374D848 },
        .{ .text = "FFFFFFFF/FFFFFFFF", .v = std.math.maxInt(u64) },
        .{ .text = "1/00000000", .v = 1 << 32 },
    };
    var buf: [Lsn.max_text_len]u8 = undefined;
    for (cases) |c| {
        const l = try Lsn.parse(c.text);
        try std.testing.expectEqual(c.v, l.toInt());
        try std.testing.expectEqualStrings(c.text, try std.fmt.bufPrint(&buf, "{f}", .{l}));
    }
    // Lower case, leading zeros and an unpadded lower half (servers
    // before 18) are read, as the server reads them.
    try std.testing.expectEqual(@as(u64, 0x16_B374D848), (try Lsn.parse("00000016/b374d848")).toInt());
    try std.testing.expectEqual(@as(u64, 0x1_00000010), (try Lsn.parse("1/10")).toInt());
    try std.testing.expectEqual(@as(u64, 0), (try Lsn.parse("0/0")).toInt());
}

test "Lsn: malformed text is refused" {
    for ([_][]const u8{ "", "/", "0/", "/0", "0", "0/0/0", "g/0", "0/123456789", "123456789/0", " 0/0", "0/0 ", "-1/0", "+1/0" }) |t|
        try std.testing.expectError(error.InvalidLsn, Lsn.parse(t));
}

test "Lsn: add saturates, order compares" {
    try std.testing.expectEqual(@as(u64, 0x1_00000010), Lsn.fromInt(0xFFFFFFF0).add(0x20).toInt());
    try std.testing.expectEqual(std.math.maxInt(u64), Lsn.fromInt(std.math.maxInt(u64) - 1).add(5).toInt());
    try std.testing.expectEqual(std.math.Order.lt, Lsn.fromInt(1).order(Lsn.fromInt(2)));
}
