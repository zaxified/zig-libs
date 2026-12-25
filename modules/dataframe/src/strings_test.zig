// SPDX-License-Identifier: MIT
//! What the polars replay (`oracle2l_test.zig`) cannot ask: cells that are not UTF-8, `rfind`
//! (polars has none), offsets composing with `slice`, and the pattern cache of `replace_expr`.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const fm = @import("frame.zig");
const vm = @import("value.zig");
const fnx = @import("exprfn.zig");

const Value = vm.Value;
const Expr = df.Expr;

fn textColumn(a: std.mem.Allocator, names: []const []const u8, cols_in: []const []const []const u8) !df.Frame {
    const cols = try a.alloc(df.Column, names.len);
    const data = try a.alloc(fm.ColumnData, names.len);
    for (cols, data, names, cols_in) |*c, *d, n, xs| {
        c.* = .{ .name = n, .type = .text };
        const cells = try a.alloc(Value, xs.len);
        for (cells, xs) |*v, t| v.* = .{ .text = t };
        d.* = try fm.columnFromCells(a, cells);
    }
    return .{ .columns = cols, .data = data, .len = cols_in[0].len };
}

fn evalOne(a: std.mem.Allocator, f: df.Frame, e: Expr) !df.Series {
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = e }});
    return g.series("o").?;
}

test "find, rfind: character offsets compose with slice; a cell that is no UTF-8 counts bytes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try textColumn(a, &.{"s"}, &.{&.{ "日本語日本", "h\xc3\xa9\xff l", "abcabc" }});
    const s: Expr = .{ .col = "s" };
    const hon: Expr = .{ .lit = .{ .text = "本" } };
    const l: Expr = .{ .lit = .{ .text = "l" } };
    const r = try evalOne(a, f, .{ .binary = .{ .op = .rfind, .l = &s, .r = &hon } });
    try testing.expectEqual(@as(i64, 4), r.get(0).int);
    const r2 = try evalOne(a, f, .{ .binary = .{ .op = .rfind, .l = &s, .r = &l } });
    // "h\xc3\xa9\xff l" is not UTF-8: the byte offset, as `slice` counts it.
    try testing.expectEqual(@as(i64, 5), r2.get(1).int);
    const at = try evalOne(a, f, .{ .binary = .{ .op = .find, .l = &s, .r = &hon } });
    try testing.expectEqual(@as(i64, 1), at.get(0).int);
    // slice from the answer starts with the needle.
    try testing.expectEqualStrings("本語日本", try fnx.slice(a, "日本語日本", at.get(0).int, null));
    try testing.expectEqual(@as(usize, 2), fnx.charOffset("é é é", 3));
    try testing.expectEqual(@as(usize, 0), fnx.charOffset("", 0));
}

test "find_many: overlapping matches ending in a later position keep their own character offsets" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try textColumn(a, &.{"s"}, &.{&.{"ééabcé"}});
    const s: Expr = .{ .col = "s" };
    const r = try evalOne(a, f, .{ .find_many = .{ .x = &s, .patterns = &.{ "éabc", "a", "bcé", "é" }, .overlapping = true } });
    const want = [_]i64{ 0, 1, 2, 1, 3, 5 };
    const got = r.get(0).list;
    try testing.expectEqual(want.len, got.len());
    for (want, 0..) |w, i| try testing.expectEqual(w, got.get(i).int);
}

test "replaceLiteral: limit, empty pattern, the result bound" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("-h-é-", try fnx.replaceLiteral(a, "hé", "", "-", null));
    try testing.expectEqualStrings("-h-é", try fnx.replaceLiteral(a, "hé", "", "-", 2));
    try testing.expectEqualStrings("hé", try fnx.replaceLiteral(a, "hé", "", "-", 0));
    try testing.expectEqualStrings("xxaa", try fnx.replaceLiteral(a, "aaaaaa", "aa", "x", 2));
    const big = try a.alloc(u8, 1 << 20);
    @memset(big, 'a');
    try testing.expectError(error.TooLarge, fnx.replaceLiteral(a, big, "a", big, null));
}

test "replace_expr: more patterns than the cache holds, in a repeating order, answer as each alone" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 40 patterns over 400 rows, so slots are evicted and refilled many times.
    const n = 400;
    const ss = try a.alloc([]const u8, n);
    const ps = try a.alloc([]const u8, n);
    const vs = try a.alloc([]const u8, n);
    for (ss, ps, vs, 0..) |*s, *p, *v, i| {
        const k = (i * 7) % 40;
        s.* = try a.print("x{d}y{d}z", .{ k, k });
        p.* = try a.print("y{d}(z)", .{k});
        v.* = "$1$1";
    }
    const f = try textColumn(a, &.{ "s", "p", "v" }, &.{ ss, ps, vs });
    const x: Expr = .{ .col = "s" };
    const p: Expr = .{ .col = "p" };
    const v: Expr = .{ .col = "v" };
    const r = try evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &p, .value = &v } });
    for (0..n) |i| {
        const k = (i * 7) % 40;
        try testing.expectEqualStrings(try a.print("x{d}zz", .{k}), r.get(i).text);
    }
}

test "replace_expr: a pattern or value that is no text is BadExpr; an invalid regex after eviction still fails" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try textColumn(a, &.{"s"}, &.{&.{"aaa"}});
    const x: Expr = .{ .col = "s" };
    const one: Expr = .{ .lit = .{ .int = 1 } };
    const t: Expr = .{ .lit = .{ .text = "a" } };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &one, .value = &t } }));
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &t, .value = &one } }));
    const bad: Expr = .{ .lit = .{ .text = "[" } };
    try testing.expectError(error.BadPattern, evalOne(a, f, .{ .replace_expr = .{ .x = &x, .pattern = &bad, .value = &t } }));
}

test "bin.find_many: refusals as str.find_many" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = try a.dupe(df.Column, &.{.{ .name = "b", .type = .binary }});
    const data = try a.alloc(fm.ColumnData, 1);
    data[0] = try fm.columnFromCells(a, &.{.{ .text = "\xff\x00\xffa" }});
    const f: df.Frame = .{ .columns = cols, .data = data, .len = 1 };
    const x: Expr = .{ .col = "b" };
    const r = try evalOne(a, f, .{ .bin = .{ .x = &x, .op = .{ .find_many = .{ .patterns = &.{"\xff"} } } } });
    try testing.expectEqual(@as(i64, 0), r.get(0).list.get(0).int);
    try testing.expectEqual(@as(i64, 2), r.get(0).list.get(1).int);
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .bin = .{ .x = &x, .op = .{ .find_many = .{ .patterns = &.{""} } } } }));
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .bin = .{ .x = &x, .op = .{ .find_many = .{ .patterns = &.{"a"}, .overlapping = true, .leftmost = true } } } }));
}
