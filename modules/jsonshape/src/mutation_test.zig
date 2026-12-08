// SPDX-License-Identifier: MIT
//! Tests that close the survivors of the 2026-12-08 whole-module mutation run
//! over `root.zig`: limits at their exact boundary, the RFC 9535 escape
//! boundaries, the permissive dialect's corners, and a few value conversions.
//! Expected values come from RFC 9535 and from the limits' documentation.

const std = @import("std");
const testing = std.testing;
const js = @import("root.zig");

fn arena() std.heap.ArenaAllocator {
    return std.heap.ArenaAllocator.init(testing.allocator);
}

fn countQ(a: std.mem.Allocator, doc: []const u8, path: []const u8) !usize {
    const root = try js.parseDocument(a, doc, .{});
    return (try js.query(a, root, try js.compile(a, path, null), .{})).len;
}

/// `{"a":` k times, `leaf`, then `}` k times.
fn nestObj(a: std.mem.Allocator, k: usize, leaf: []const u8) ![]const u8 {
    var s: std.ArrayList(u8) = .empty;
    for (0..k) |_| try s.appendSlice(a, "{\"a\":");
    try s.appendSlice(a, leaf);
    for (0..k) |_| try s.append(a, '}');
    return s.items;
}

/// `$` and `.a` k times.
fn hops(a: std.mem.Allocator, k: usize, tail: []const u8) ![]const u8 {
    var s: std.ArrayList(u8) = .empty;
    try s.append(a, '$');
    for (0..k) |_| try s.appendSlice(a, ".a");
    try s.appendSlice(a, tail);
    return s.items;
}

test "mutation: a trailing dot of a legacy path is ignored" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try js.shape(a, "{\"d\":{\"p\":[{\"v\":1}]}}", .{
        .path = "d.p.",
        .columns = &.{.{ .name = "v", .key = "v", .type = .float }},
    });
    try testing.expectEqual(@as(usize, 1), d.len);
}

test "mutation: a path of 64 segments is allowed, 65 is DepthLimit" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectEqual(@as(usize, 1), try countQ(a, try nestObj(a, 64, "1"), try hops(a, 64, "")));
    const root = try js.parseDocument(a, try nestObj(a, 65, "1"), .{});
    const p = try js.compile(a, try hops(a, 65, ""), null);
    try testing.expectError(error.DepthLimit, js.query(a, root, p, .{}));
}

test "mutation: a filter query one level past the depth limit is DepthLimit" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    // The filter's node is an object (its values are tested), then an array.
    inline for (.{ "{\"x\":1}", "[1]" }) |leaf| {
        const ok = try js.parseDocument(a, try nestObj(a, 62, leaf), .{});
        const ok_p = try js.compile(a, try hops(a, 62, "[?@.x]"), null);
        try testing.expectEqual(@as(usize, 0), (try js.query(a, ok, ok_p, .{})).len);
        const deep = try js.parseDocument(a, try nestObj(a, 63, leaf), .{});
        const deep_p = try js.compile(a, try hops(a, 63, "[?@.x]"), null);
        try testing.expectError(error.DepthLimit, js.query(a, deep, deep_p, .{}));
    }
}

fn nestArr(a: std.mem.Allocator, n: usize) ![]const u8 {
    var s: std.ArrayList(u8) = .empty;
    for (0..n) |_| try s.append(a, '[');
    try s.append(a, '1');
    for (0..n) |_| try s.append(a, ']');
    return s.items;
}

test "mutation: comparing values nested 64 deep works, 65 deep is DepthLimit" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    for ([_]bool{ false, true }) |objects| {
        for ([_]usize{ 64, 65 }) |n| {
            const v = if (objects) try nestObj(a, n, "1") else try nestArr(a, n);
            const doc = try std.fmt.allocPrint(a, "[{{\"v\":{s},\"w\":{s}}}]", .{ v, v });
            const root = try js.parseDocument(a, doc, .{});
            const p = try js.compile(a, "$[?@.v == @.w]", null);
            if (n == 64) {
                try testing.expectEqual(@as(usize, 1), (try js.query(a, root, p, .{})).len);
            } else {
                try testing.expectError(error.DepthLimit, js.query(a, root, p, .{}));
            }
        }
    }
}

test "mutation: the default match limit is 65536" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    for ([_]usize{ 65536, 65537 }) |n| {
        var s: std.ArrayList(u8) = .empty;
        try s.append(a, '[');
        for (0..n) |i| {
            if (i != 0) try s.append(a, ',');
            try s.append(a, '0');
        }
        try s.append(a, ']');
        const root = try js.parseDocument(a, s.items, .{});
        const p = try js.compile(a, "$[*]", null);
        if (n == 65536) {
            try testing.expectEqual(n, (try js.query(a, root, p, .{})).len);
        } else {
            try testing.expectError(error.TooManyMatches, js.query(a, root, p, .{}));
        }
    }
}

test "mutation: 64 match()/search() calls compile, 65 do not" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    for ([_]usize{ 64, 65 }) |k| {
        var s: std.ArrayList(u8) = .empty;
        try s.appendSlice(a, "$[?");
        for (0..k) |i| {
            if (i != 0) try s.appendSlice(a, "||");
            try s.appendSlice(a, "match(@,'a')");
        }
        try s.append(a, ']');
        if (k == 64) {
            _ = try js.compile(a, s.items, null);
        } else {
            try testing.expectError(error.InvalidPath, js.compile(a, s.items, null));
        }
    }
}

test "mutation: a filter may nest 29 function calls, not 30" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    for ([_]usize{ 29, 30 }) |n| {
        var s: std.ArrayList(u8) = .empty;
        try s.appendSlice(a, "$[?");
        for (0..n) |_| try s.appendSlice(a, "length(");
        try s.appendSlice(a, "@.a");
        for (0..n) |_| try s.append(a, ')');
        try s.appendSlice(a, " == 1]");
        if (n == 29) {
            _ = try js.compile(a, s.items, null);
        } else {
            try testing.expectError(error.InvalidPath, js.compile(a, s.items, null));
        }
    }
}

test "mutation: a path with a question mark is an RFC 9535 path, so a non-array match is one item" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try js.shape(a, "{\"a?b\":{\"v\":7}}", .{
        .path = "a?b",
        .columns = &.{.{ .name = "v", .key = "v", .type = .float }},
    });
    try testing.expectEqual(@as(usize, 1), d.len);
}

test "mutation: max_matches bounds the rows exactly" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const three = try js.shape(a, "{\"a\":[1,2,3]}", .{ .path = "$.a", .max_matches = 3 });
    try testing.expectEqual(@as(usize, 3), three.len);
    // matches: the array (2 items) and an object: 3 items against a limit of 2.
    try testing.expectError(error.TooManyMatches, js.shape(a, "{\"a\":[1,2],\"b\":{\"v\":1}}", .{ .path = "$.*", .max_matches = 2 }));
}

test "mutation: RFC 9535 member-name-shorthand takes digits and underscore after the first character" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectEqual(@as(usize, 1), try countQ(a, "{\"a1\":5,\"b_2\":6}", "$.a1"));
    try testing.expectEqual(@as(usize, 1), try countQ(a, "{\"a1\":5,\"b_2\":6}", "$.b_2"));
    try testing.expectError(error.InvalidPath, js.compile(a, "$.1a", null));
}

test "mutation: the permissive dialect's names in a filter" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const cols: []const js.JsonCol = &.{.{ .name = "v", .key = "v", .type = .float }};
    const one = try js.shape(a, "[{\"a_b\":1,\"v\":3},{\"a_b\":2}]", .{ .path = "$[?@.a_b == 1]", .columns = cols });
    try testing.expectEqual(@as(usize, 1), one.len);
    const two = try js.shape(a, "[{\"a-b\":1,\"v\":3},{\"a-b\":2}]", .{ .path = "$[?@.a-b == 1]", .columns = cols });
    try testing.expectEqual(@as(usize, 1), two.len);
    // RFC 9535: blanks may lead to a segment of a filter query.
    const three = try js.shape(a, "[{\"a\":1,\"v\":3},{\"a\":2}]", .{ .path = "$[?(@ .a == 1)]", .columns = cols });
    try testing.expectEqual(@as(usize, 1), three.len);
}

test "mutation: a stray dot is tolerated by shape, refused by compile" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try js.shape(a, "{\"a\":[{\"v\":1}]}", .{
        .path = "$.a.",
        .columns = &.{.{ .name = "v", .key = "v", .type = .float }},
    });
    try testing.expectEqual(@as(usize, 1), d.len);
    try testing.expectError(error.InvalidPath, js.compile(a, "$.", null));
    try testing.expectError(error.InvalidPath, js.compile(a, "$.a.", null));
}

test "mutation: a bare * at the start of a shape path is the wildcard" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try js.shape(a, "{\"x\":[{\"v\":1}],\"y\":[{\"v\":2}]}", .{
        .path = "*",
        .columns = &.{.{ .name = "v", .key = "v", .type = .float }},
    });
    try testing.expectEqual(@as(usize, 2), d.len);
}

test "mutation: surrogate pairs in a path string, at the edges of the ranges" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    // U+10000 and U+10FFFF: the first and the last pair.
    try testing.expectEqual(@as(usize, 1), try countQ(a, "{\"\\uD800\\uDC00\":1}", "$['\\uD800\\uDC00']"));
    try testing.expectEqual(@as(usize, 1), try countQ(a, "{\"\\uDBFF\\uDFFF\":1}", "$['\\uDBFF\\uDFFF']"));
    // not a low surrogate
    try testing.expectError(error.InvalidPath, js.compile(a, "$['\\uD800\\uE000']", null));
    try testing.expectError(error.InvalidPath, js.compile(a, "$['\\uD800\\uDBFF']", null));
    try testing.expectError(error.InvalidPath, js.compile(a, "$['\\uD800\\u0041']", null));
    try testing.expectError(error.InvalidPath, js.compile(a, "$['\\uD800']", null));
    try testing.expectError(error.InvalidPath, js.compile(a, "$['\\uDC00']", null));
    // just outside the surrogate range: plain characters
    try testing.expectEqual(@as(usize, 1), try countQ(a, "{\"\\uD7FF\":1}", "$['\\uD7FF']"));
    try testing.expectEqual(@as(usize, 1), try countQ(a, "{\"\\uE000\":1}", "$['\\uE000']"));
}

test "mutation: a Normalized Path escapes U+000B as \\u000b" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const root = try js.parseDocument(a, "{\"\\u000b\":1}", .{});
    const r = try js.queryLocated(a, root, try js.compile(a, "$.*", null), .{});
    try testing.expectEqual(@as(usize, 1), r.len);
    try testing.expectEqualStrings("$['\\u000b']", r[0].path);
}

test "mutation: a literal on the left of a comparison" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    try testing.expectEqual(@as(usize, 1), try countQ(a, "[{\"f\":true}]", "$[?true == @.f]"));
    try testing.expectEqual(@as(usize, 0), try countQ(a, "[{\"f\":true}]", "$[?false == @.f]"));
    try testing.expectEqual(@as(usize, 1), try countQ(a, "[{\"f\":false}]", "$[?false == @.f]"));
}

test "mutation: value conversions" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const t = try js.shape(a, "[{\"b\":true}]", .{ .path = "", .columns = &.{.{ .name = "b", .key = "b", .type = .text }} });
    try testing.expectEqualStrings("true", t.cell(0, "b").?.text);
    // an integer literal beyond i64 reads as a float column's number
    const f = try js.shape(a, "[{\"n\":100000000000000000000}]", .{ .path = "", .columns = &.{.{ .name = "n", .key = "n", .type = .float }} });
    try testing.expectEqual(@as(f64, 1e20), f.cell(0, "n").?.float);
}

test "mutation: a filter query may not end in a dot, in the permissive dialect either" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try js.shape(a, "[{\"v\":1}]", .{ .path = "$[?@.]", .columns = &.{.{ .name = "v", .key = "v", .type = .float }} });
    try testing.expectEqual(@as(usize, 0), d.len);
}
