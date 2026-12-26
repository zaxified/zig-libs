// SPDX-License-Identifier: MIT

//! `Prefilter.need`: the literal every match contains, looked for before an
//! engine runs.

const std = @import("std");
const root = @import("root.zig");

const Regex = root.Regex;
const Matcher = root.Matcher;
const testing = std.testing;

fn expectNeed(pattern: []const u8, opts: root.Options, want: []const u8) !void {
    var re = try Regex.compileOptions(testing.allocator, pattern, opts);
    defer re.deinit(testing.allocator);
    errdefer std.debug.print("pattern: {s}\n", .{pattern});
    try testing.expectEqualStrings(want, re.prefilter.need[0..re.prefilter.need_len]);
}

test "the literal every match contains" {
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "[čř].{9}x", "x" },
        .{ "[a-z]+foo[0-9]bars?", "foo" }, // the first of the longest
        .{ "[a-z]+fo[0-9]bars?", "bar" },
        .{ "[a-z]+(fo)(o)$", "foo" }, // through groups and an assertion
        .{ "[a-z](?:xy)+z", "xy" }, // a loop's body, not what may follow it
        .{ "[a-z]řč", "řč" },
        // On some ways through only.
        .{ "[a-z](?:foo)?", "" },
        .{ "[a-z](?:foo)*b", "b" },
        .{ "[a-z](?:foo|bar)", "" },
        .{ "[a-z](?:foo|bar)c", "c" },
        .{ "[ab]x|[cd]x", "" },
        .{ "[a-z](?:x|)y", "y" },
        .{ "[a-z]x{0,3}y{2,3}", "yy" },
        // Not one code point, or one an invalid byte reads as.
        .{ "[a-z](?i)k", "" },
        .{ "[a-z]\\x{fffd}", "" },
        .{ "[a-z][^a]", "" },
        // At most 16 bytes, and never two pieces that are not neighbours.
        .{ "[a-z]0123456789abcdefXYZ", "0123456789abcdef" },
        .{ "[a-z]0123456789abcdeřZ", "0123456789abcde" },
        .{ "(?:foo|bar).*x", "x" },
        .{ "f[a-z]*bar", "bar" },
        // Searched for as the start of a match already, or the search ends at once.
        .{ "foo.*bar", "" },
        .{ "f[a-z]*", "" },
        .{ "\\A[a-z]+x", "" },
        .{ "", "" },
    };
    for (cases) |c| try expectNeed(c[0], .{}, c[1]);
    try expectNeed("[a-z](?-u:\\xff)x", .{ .syntax = .rust, .utf8 = false }, "\xffx");
    try expectNeed("[a-z]řx", .{ .utf8 = false }, "řx");
    const re = comptime root.comptimeCompile("[čř].{9}x");
    try testing.expectEqualStrings("x", re.prefilter.need[0..re.prefilter.need_len]);
}

test "a text without it, with it, and with it only before the search" {
    const gpa = testing.allocator;
    const filler: []const u8 = &@as([100]u8, @splat('q'));
    inline for (.{ true, false }) |utf8| for ([_][]const u8{ "[a-q]{3}x", "[a-q]{3}xy" }) |pattern| {
        var re = try Regex.compileOptions(gpa, pattern, .{ .utf8 = utf8 });
        defer re.deinit(gpa);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        try testing.expect(!re.isMatch(filler));
        try testing.expectEqual(null, re.shortestMatch(filler));
        try testing.expectEqual(null, m.find(filler, 0));
        var groups: [1]?root.Span = undefined;
        try testing.expect(!m.captures(filler, 0, &groups));

        const lit = pattern[8..];
        const text = try std.mem.concat(gpa, u8, &.{ filler, lit, filler });
        defer gpa.free(text);
        try testing.expect(re.isMatch(text));
        try testing.expectEqual(filler.len + lit.len, re.shortestMatch(text).?);
        const want: root.Span = .{ .start = filler.len - 3, .end = filler.len + lit.len };
        try testing.expectEqual(want, m.find(text, 0).?);
        try testing.expect(m.captures(text, 10, &groups));
        try testing.expectEqual(want, groups[0].?);
        try testing.expectEqual(null, m.find(text, filler.len + 1));
        // Anchored: an answer about one place.
        try testing.expectEqual(want, m.findAnchored(text, want.start).?);
        try testing.expectEqual(null, m.findAnchored(text, 0));
    };
}

/// A pattern out of pieces that do and do not have to be passed.
fn randomPattern(r: std.Random, w: *std.Io.Writer, depth: usize) !void {
    for (0..r.intRangeAtMost(usize, 1, 4)) |_| {
        switch (r.uintLessThan(u8, if (depth == 0) 6 else 9)) {
            0, 1 => for (0..r.intRangeAtMost(usize, 1, 3)) |_| try w.writeByte("abc"[r.uintLessThan(usize, 3)]),
            2 => try w.writeAll("[ab]"),
            3 => try w.writeAll("ř"),
            4 => try w.writeAll("."),
            5 => try w.writeAll("\\b"),
            6 => {
                try w.writeAll("(");
                try randomPattern(r, w, depth - 1);
                try w.writeAll(")");
            },
            7 => {
                try w.writeAll("(?:");
                try randomPattern(r, w, depth - 1);
                try w.writeAll("|");
                if (r.boolean()) try randomPattern(r, w, depth - 1);
                try w.writeAll(")");
            },
            else => {
                try w.writeAll("(?:");
                try randomPattern(r, w, depth - 1);
                try w.writeAll(")");
            },
        }
        if (r.uintLessThan(u8, 3) == 0) try w.writeAll(([_][]const u8{ "?", "*", "+", "{0,2}", "{2}", "*?" })[r.uintLessThan(usize, 6)]);
    }
}

test "every match of the Pike VM contains it, and every search agrees with the Pike VM" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x7e9);
    const r = prng.random();
    var with: usize = 0;
    var ruled_out: usize = 0;
    for (0..3000) |_| {
        var buf: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        randomPattern(r, &w, 2) catch continue;
        const pattern = w.buffered();
        var re = Regex.compile(gpa, pattern) catch continue;
        defer re.deinit(gpa);
        const need = re.prefilter.need[0..re.prefilter.need_len];
        if (need.len == 0) continue;
        with += 1;
        errdefer std.debug.print("pattern: {s}\n", .{pattern});
        var pike = try Matcher.init(gpa, &re);
        defer pike.deinit();
        pike.pike_only = true;
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        for (0..4) |round| {
            var text_buf: [160]u8 = undefined;
            var text: std.Io.Writer = .fixed(&text_buf);
            // Sometimes a letter is missing, so that the literal is too.
            const letters = if (round % 2 == 0) @as([]const u8, "abc") else "ab ";
            while (text.end < 150) {
                if (r.uintLessThan(u8, 8) == 0) try text.writeAll("ř") else try text.writeByte(letters[r.uintLessThan(usize, 3)]);
            }
            const input = text.buffered();
            var it = m.iterator(input);
            var want_it = pike.iterator(input);
            while (want_it.next()) |want| {
                try testing.expect(std.mem.find(u8, want.slice(input), need) != null);
                try testing.expectEqual(want, it.next().?);
            }
            try testing.expectEqual(null, it.next());
            const any = pike.find(input, 0) != null;
            try testing.expectEqual(any, re.isMatch(input));
            try testing.expectEqual(any, re.shortestMatch(input) != null);
            if (std.mem.find(u8, input, need) == null) ruled_out += 1;
        }
    }
    errdefer std.debug.print("{d} patterns with one, {d} texts ruled out\n", .{ with, ruled_out });
    try testing.expect(with > 500 and ruled_out > 200);
}
