// SPDX-License-Identifier: MIT
//! Whole-module mutation run 2026-11-28, half H1 (`expr window more dtfn listfn analysis exprfn
//! strfn catfn interpfn corr seriesfn colfn binfn`): the tests the survivors asked for. Each test
//! names the mutant ids it was written for, "(h1 <id> ...)"; the ids are those of the run's mutant list.
//! An id in a name that the run did not kill (138 146 309 663 700 715 951 ...) stays open in the
//! verdict table of the run, which is the record.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const st = @import("structure_test.zig");
const expr = @import("expr.zig");
const sfn = @import("strfn.zig");
const bfn = @import("binfn.zig");
const Frame = df.Frame;
const Value = df.Value;
const Expr = df.Expr;

fn evalOne(a: std.mem.Allocator, f: Frame, e: Expr) !Frame {
    return df.mutate(a, f, &.{.{ .out = "o", .expr = e }});
}

fn txtFrame(a: std.mem.Allocator, vals: []const []const u8) !Frame {
    const rows = try a.alloc([]const Value, vals.len);
    for (rows, vals) |*r, v| r.* = try a.dupe(Value, &.{.{ .text = v }});
    return st.mk(a, &.{.{ .name = "s", .type = .text }}, rows);
}

const one: Expr = .{ .lit = .{ .int = 1 } };
const set_of_one = [_]Value{.{ .int = 1 }};

/// Node `i` of a chain: kind `k` wrapping node `i - 1` through the child the depth guard walks.
fn wrapNode(a: std.mem.Allocator, k: usize, nodes: []Expr, i: usize) !Expr {
    const p: *const Expr = &nodes[i - 1];
    return switch (k) {
        0 => .{ .binary = .{ .op = .add, .l = p, .r = &one } },
        1 => .{ .is_in = .{ .x = p, .values = &set_of_one } },
        2 => .{ .coalesce = nodes[i - 1 .. i] },
        3 => .{ .round = .{ .x = p } },
        4 => .{ .pad = .{ .x = p, .width = 3 } },
        5 => .{ .to_integer = .{ .x = p } },
        6 => .{ .count_regex = .{ .x = p, .pattern = "a" } },
        7 => .{ .replace_regex = .{ .x = p, .pattern = "a", .with = "b" } },
        8 => .{ .replace_time_zone = .{ .x = p, .zone = null } },
        9 => .{ .offset_by = .{ .x = p, .by = "1d" } },
        10 => .{ .list = .{ .x = p, .op = .len } },
        11 => .{ .arr_dot = .{ .l = p, .r = &one } },
        12 => .{ .concat_arr = nodes[i - 1 .. i] },
        13 => .{ .split_regex = .{ .x = p, .pattern = "a" } },
        14 => blk: {
            // the third part: the first two go through the binary step, the rest through `go`
            const parts = try a.alloc(Expr, 3);
            parts[0] = one;
            parts[1] = one;
            parts[2] = nodes[i - 1];
            break :blk .{ .fold = .{ .op = .add, .parts = parts } };
        },
        15 => .{ .make_date = .{ .year = &one, .month = p, .day = &one } },
        16 => .{ .make_date = .{ .year = &one, .month = &one, .day = p } },
        17 => .{ .partition = .{ .x = p, .sep = "," } },
        18 => .{ .encode = .{ .x = p, .how = .hex } },
        19 => .{ .match_regex = .{ .x = p, .pattern = "a" } },
        20 => .{ .dt_replace = .{ .x = p } },
        21 => .{ .normalize = .{ .x = p } },
        22 => .{ .list_gather = .{ .x = &one, .idx = p } },
        23 => .{ .list_sample = .{ .x = p } },
        24 => .{ .extract_groups = .{ .x = p, .pattern = "(a)" } },
        25 => .{ .make_datetime = .{ .year = &one, .month = &one, .day = p } },
        else => unreachable,
    };
}

test "mutation 2026-11-28: expr: every node kind counts its depth, a chain of 300 is too deep (h1 30 41 43 49 56 58 60 62 63 71 78 82 84 93 101 102 103 106 112 116 121 122 123 127 135)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"a"});
    for (0..26) |k| {
        const nodes = try a.alloc(Expr, 300);
        nodes[0] = .{ .col = "s" };
        for (1..nodes.len) |i| nodes[i] = try wrapNode(a, k, nodes, i);
        testing.expectError(error.ExprTooLarge, evalOne(a, f, nodes[299])) catch |e| {
            std.debug.print("kind {d} did not stop at the depth cap\n", .{k});
            return e;
        };
    }
}

test "mutation 2026-11-28: expr: to_datetime in infer mode counts its column as one level deeper (h1 119)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"2024-01-02"});
    const col: Expr = .{ .col = "s" };
    const nodes = try a.alloc(Expr, 300);
    nodes[0] = .{ .to_datetime = .{ .x = &col, .mode = .infer } };
    for (nodes[1..], 0..) |*n, i| n.* = .{ .unary = .{ .op = .neg, .x = &nodes[i] } };
    // 255 negations above it: it sits at depth 255, its column at 256
    try testing.expectError(error.ExprTooLarge, evalOne(a, f, nodes[255]));
}

// ── more: topN, sample, clip ─────────────────────────────────────────────────

test "mutation 2026-11-28: topN keeps the first n rows and folds the rest into a labelled tail (h1 600 601 602)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "l", .type = .text }, .{ .name = "v", .type = .float }, .{ .name = "c", .type = .int } };
    const rows = [_][]const Value{
        &.{ .{ .text = "a" }, .{ .float = 1 }, .{ .int = 10 } },
        &.{ .{ .text = "b" }, .{ .float = 2 }, .{ .int = 20 } },
        &.{ .{ .text = "c" }, .{ .float = 3 }, .{ .int = 30 } },
        &.{ .{ .text = "d" }, .{ .float = 4 }, .{ .int = 40 } },
        &.{ .{ .text = "e" }, .{ .float = 5 }, .{ .int = 50 } },
    };
    const f = try st.mk(a, &cols, &rows);
    const plain = try df.topN(a, f, .{ .n = 2 });
    try testing.expectEqual(@as(usize, 2), plain.len);
    try testing.expectEqualStrings("b", plain.cell(1, "l").?.text);
    const t = try df.topN(a, f, .{ .n = 2, .tail = .{ .label_col = "l", .label = "other", .value_col = "v" } });
    try testing.expectEqual(@as(usize, 3), t.len);
    try testing.expectEqualStrings("b", t.cell(1, "l").?.text);
    try testing.expectEqualStrings("other", t.cell(2, "l").?.text);
    try testing.expectEqual(@as(f64, 12), t.cell(2, "v").?.float);
    try testing.expect(t.cell(2, "c").? == .null);
    try testing.expectEqual(@as(i64, 20), t.cell(1, "c").?.int);
}

test "mutation 2026-11-28: sample takes n rows of fewer, and all rows of a smaller frame (h1 607)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "x", .type = .int }};
    var rows: [5][]const Value = undefined;
    for (&rows, 0..) |*r, i| r.* = try a.dupe(Value, &.{.{ .int = @intCast(i) }});
    const f = try st.mk(a, &cols, &rows);
    try testing.expectEqual(@as(usize, 2), (try df.sample(a, f, .{ .n = 2, .seed = 7 })).len);
    try testing.expectEqual(@as(usize, 5), (try df.sample(a, f, .{ .n = 9, .seed = 7 })).len);
}

test "mutation 2026-11-28: clip: a NaN bound never applies and keeps an int column int; a fractional bound makes it float (h1 673)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "x", .type = .int }};
    var rows: [4][]const Value = undefined;
    for (&rows, 0..) |*r, i| r.* = try a.dupe(Value, &.{.{ .int = @intCast(i + 1) }});
    const f = try st.mk(a, &cols, &rows);
    const nan = std.math.nan(f64);
    const g = try df.clip(a, f, .{ .col = "x", .lower = nan, .upper = nan });
    try testing.expectEqual(df.ColumnType.int, g.columnType("x").?);
    try testing.expectEqual(@as(i64, 3), g.cell(2, "x").?.int);
    const h = try df.clip(a, f, .{ .col = "x", .lower = 2.5 });
    try testing.expectEqual(df.ColumnType.float, h.columnType("x").?);
    try testing.expectEqual(@as(f64, 2.5), h.cell(0, "x").?.float);
    try testing.expectEqual(@as(f64, 4), h.cell(3, "x").?.float);
}

// ── dtfn: the time of day of dt_combine, hasFrac ─────────────────────────────

test "mutation 2026-11-28: dt_combine reads the time of day HH:MM[:SS[.ffffff]] and refuses what is no time (h1 820 821 824 825 826 827 828)" {
    const dtf = @import("dtfn.zig");
    const us: i64 = 1_000_000;
    const d: Value = .{ .int = 0 };
    const ok = [_]struct { t: []const u8, us: i64 }{
        .{ .t = "12:34", .us = (12 * 3600 + 34 * 60) * us },
        .{ .t = "23:00", .us = 23 * 3600 * us },
        .{ .t = "00:00:59", .us = 59 * us },
        .{ .t = "12:34:56.123456", .us = (12 * 3600 + 34 * 60 + 56) * us + 123456 },
        .{ .t = "00:00:00.5", .us = 500_000 },
    };
    for (ok) |c| try testing.expectEqual(c.us, dtf.combine(d, .{ .text = c.t }).int);
    for ([_][]const u8{ "00:00:60", "12:34:", "12:34:5", "12:34:56.1234567", "24:00", "12:60", "12:34:56.", "1:30" }) |t| {
        try testing.expect(dtf.combine(d, .{ .text = t }) == .null);
    }
}

test "mutation 2026-11-28: hasFrac finds %.f and nothing else, also at the end of the format (h1 799 800 802)" {
    const dtf = @import("dtfn.zig");
    try testing.expect(dtf.hasFrac("%H:%M:%S%.f"));
    try testing.expect(dtf.hasFrac("%.f"));
    try testing.expect(!dtf.hasFrac("%Y-%m-%d"));
    try testing.expect(!dtf.hasFrac("%."));
    try testing.expect(!dtf.hasFrac("%x"));
}

// ── exprfn: contains_any with a pattern as long as the text, is_space, round of a uint ──

test "mutation 2026-11-28: containsAny: a pattern as long as the text matches it (h1 1076)" {
    const fnx = @import("exprfn.zig");
    try testing.expect(fnx.containsAny("ab", &.{"ab"}, false));
    try testing.expect(!fnx.containsAny("ab", &.{"abc"}, false));
    try testing.expect(fnx.containsAny("AB", &.{"ab"}, true));
}

test "mutation 2026-11-28: is_space: the four information separators are white space (h1 1070)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{ "\x1c", "\x1d", "\x1e", "\x1f", " \t", "a" });
    const col: Expr = .{ .col = "s" };
    const g = try evalOne(a, f, .{ .unary = .{ .op = .is_space, .x = &col } });
    for (0..5) |i| try testing.expect(g.cell(i, "o").?.bool);
    try testing.expect(!g.cell(5, "o").?.bool);
}

test "mutation 2026-11-28: round of a UInt64 above Int64's top to the hundreds (h1 1031)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"a"});
    const big: Expr = .{ .lit = .{ .uint = 18446744073709551615 } };
    const g = try evalOne(a, f, .{ .round = .{ .x = &big, .decimals = -2 } });
    try testing.expectEqual(@as(u64, 18446744073709551600), g.cell(0, "o").?.uint);
}

// ── colfn: hist ──────────────────────────────────────────────────────────────

test "mutation 2026-11-28: hist: no values give the bins 0 to 1, one bin takes two edges, 2^20 bins are allowed (h1 1301 1303 1307 1308)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "x", .type = .float }};
    const none = try st.mk(a, &cols, &.{&.{.null}});
    const h = try df.hist(a, none, .{ .col = "x", .bin_count = 2 });
    try testing.expectEqual(@as(usize, 2), h.len);
    try testing.expectEqual(@as(f64, 0.5), h.cell(0, "breakpoint").?.float);
    try testing.expectEqual(@as(f64, 1), h.cell(1, "breakpoint").?.float);
    const some = try st.mk(a, &cols, &.{ &.{.{ .float = 0.25 }}, &.{.{ .float = 0.75 }} });
    const one_bin = try df.hist(a, some, .{ .col = "x", .bins = &.{ 0, 1 } });
    try testing.expectEqual(@as(usize, 1), one_bin.len);
    try testing.expectEqual(@as(i64, 2), one_bin.cell(0, "count").?.int);
    const many = try df.hist(a, some, .{ .col = "x", .bin_count = 1 << 20, .include_breakpoint = false, .include_category = false });
    try testing.expectEqual(@as(usize, 1 << 20), many.len);
}

test "mutation 2026-11-28: hist: a single value above 2^53 is widened to the neighbouring floats (h1 1310 1311)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "x", .type = .float }};
    const f = try st.mk(a, &cols, &.{ &.{.{ .float = 1e17 }}, &.{.{ .float = 1e17 }} });
    const h = try df.hist(a, f, .{ .col = "x", .bin_count = 1 });
    try testing.expectEqual(@as(i64, 2), h.cell(0, "count").?.int);
    try testing.expect(h.cell(0, "breakpoint").?.float > 1e17);
    try testing.expect(!std.mem.startsWith(u8, h.cell(0, "category").?.text, "[1000"));
}

// ── expr: regex flags, caps, decimals, zones ─────────────────────────────────

test "mutation 2026-11-28: match_regex: an escaped paren and a (?: group do not switch the verbose flag on; (?ab at the end reads nothing past it (h1 137 138 139)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"x"});
    const col: Expr = .{ .col = "s" };
    for ([_][]const u8{ "\\(?x", "(?:x)" }) |pat| {
        const g = try evalOne(a, f, .{ .match_regex = .{ .x = &col, .pattern = pat } });
        try testing.expect(g.cell(0, "o").?.bool);
    }
    // an invalid pattern ending in letters after (? : an error, never a read past the end
    _ = evalOne(a, f, .{ .match_regex = .{ .x = &col, .pattern = "(?ab" } }) catch {};
}

test "mutation 2026-11-28: is_in with the empty text as the only member finds the empty text (h1 146)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{ "", "a" });
    const col: Expr = .{ .col = "s" };
    const members = [_]Value{.{ .text = "" }};
    const g = try evalOne(a, f, .{ .is_in = .{ .x = &col, .values = &members } });
    try testing.expect(g.cell(0, "o").?.bool);
    try testing.expect(!g.cell(1, "o").?.bool);
}

test "mutation 2026-11-28: a field or name list of exactly max_unnest_fields is not the TooLarge cap (h1 24 124)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"x"});
    const col: Expr = .{ .col = "s" };
    const n: usize = 1 << 16;
    const fields = try a.alloc(expr.NamedExpr, n);
    for (fields) |*x| x.* = .{ .name = "a", .x = one };
    if (evalOne(a, f, .{ .struct_fields = .{ .x = &col, .fields = fields } })) |_| {} else |e| try testing.expect(e != error.TooLarge);
    const names = try a.alloc([]const u8, n);
    for (names) |*x| x.* = "a";
    if (evalOne(a, f, .{ .list_to_struct = .{ .x = &col, .names = names } })) |_| {} else |e| try testing.expect(e != error.TooLarge);
    try testing.expectError(error.TooLarge, evalOne(a, f, .{ .list_to_struct = .{ .x = &col, .names = try a.alloc([]const u8, n + 1) } }));
}

test "mutation 2026-11-28: slice_replace with a replacement of exactly max_text_result is allowed (h1 110)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{""});
    const col: Expr = .{ .col = "s" };
    const big = try a.alloc(u8, df.max_text_result);
    @memset(big, 'x');
    const g = try evalOne(a, f, .{ .slice_replace = .{ .x = &col, .start = 0, .stop = 0, .with = big } });
    try testing.expectEqual(df.max_text_result, g.cell(0, "o").?.text.len);
}

test "mutation 2026-11-28: decimals: negating a positive decimal, an int plus a decimal stays exact decimal (h1 154 172)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"a"});
    const d15: Expr = .{ .lit = .{ .decimal = 1_500_000_000_000 } };
    const g = try evalOne(a, f, .{ .unary = .{ .op = .neg, .x = &d15 } });
    try testing.expectEqual(@as(i128, -1_500_000_000_000), g.cell(0, "o").?.decimal);
    const h = try evalOne(a, f, .{ .binary = .{ .op = .add, .l = &one, .r = &d15 } });
    try testing.expectEqual(@as(i128, 2_500_000_000_000), h.cell(0, "o").?.decimal);
}

test "mutation 2026-11-28: a timestamp plus or minus a duration is a timestamp of the same zone (h1 250 253)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "t", .type = .timestamp, .time_zone = "UTC" }, .{ .name = "d", .type = .duration } };
    const f = try st.mk(a, &cols, &.{&.{ .{ .int = 1_000_000 }, .{ .int = 500_000 } }});
    const t: Expr = .{ .col = "t" };
    const d: Expr = .{ .col = "d" };
    const cases = [_]Expr{
        .{ .binary = .{ .op = .add, .l = &t, .r = &d } },
        .{ .binary = .{ .op = .add, .l = &d, .r = &t } },
        .{ .binary = .{ .op = .sub, .l = &t, .r = &d } },
    };
    for (cases) |e| {
        const g = try evalOne(a, f, e);
        const c = g.columns[g.columnIndex("o").?];
        try testing.expectEqual(df.ColumnType.timestamp, c.type);
        try testing.expectEqualStrings("UTC", c.time_zone.?);
    }
}

// ── window ───────────────────────────────────────────────────────────────────

fn xFrame(a: std.mem.Allocator, ty: df.ColumnType, cells: []const Value) !Frame {
    const rows = try a.alloc([]const Value, cells.len);
    for (rows, cells) |*r, c| r.* = try a.dupe(Value, &.{c});
    const cols = try a.dupe(df.Column, &.{.{ .name = "x", .type = ty }});
    return st.mk(a, cols, rows);
}

test "mutation 2026-11-28: shift: a whole float fill into an int column is an int; a text fill beside float32 and a bool fill into bool (h1 387 388 416)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fi = try xFrame(a, .int, &.{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 } });
    const g = try df.window(a, fi, .{ .value_col = "x", .out = "o", .op = .{ .shift = .{ .n = 1, .fill = .{ .float = 5.0 } } } });
    try testing.expectEqual(df.ColumnType.int, g.columnType("o").?);
    try testing.expectEqual(@as(i64, 5), g.cell(0, "o").?.int);
    try testing.expectEqual(@as(i64, 1), g.cell(1, "o").?.int);
    const ff32 = try xFrame(a, .float32, &.{ .{ .float = 1 }, .{ .float = 2 } });
    try testing.expectError(error.BadFill, df.window(a, ff32, .{ .value_col = "x", .out = "o", .op = .{ .shift = .{ .n = 1, .fill = .{ .text = "a" } } } }));
    const fb = try xFrame(a, .bool, &.{ .{ .bool = false }, .{ .bool = false } });
    const h = try df.window(a, fb, .{ .value_col = "x", .out = "o", .op = .{ .shift = .{ .n = 1, .fill = .{ .bool = true } } } });
    try testing.expect(h.cell(0, "o").?.bool);
}

test "mutation 2026-11-28: order_by keeps ties in their row order (h1 404)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "k", .type = .int }, .{ .name = "x", .type = .int } };
    const f = try st.mk(a, &cols, &.{ &.{ .{ .int = 1 }, .{ .int = 10 } }, &.{ .{ .int = 1 }, .{ .int = 20 } }, &.{ .{ .int = 1 }, .{ .int = 30 } } });
    const g = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .shift = .{ .n = 1 } }, .order_by = &.{"k"} });
    try testing.expect(g.cell(0, "o").? == .null);
    try testing.expectEqual(@as(i64, 10), g.cell(1, "o").?.int);
    try testing.expectEqual(@as(i64, 20), g.cell(2, "o").?.int);
}

test "mutation 2026-11-28: rolling_time passes a missing time at the window start (h1 469)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "t", .type = .int }, .{ .name = "x", .type = .float } };
    const f = try st.mk(a, &cols, &.{ &.{ .{ .int = 0 }, .{ .float = 1 } }, &.{ .null, .{ .float = 2 } }, &.{ .{ .int = 100 }, .{ .float = 3 } } });
    const g = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rolling_time = .{ .time_col = "t", .period = 10, .func = .sum } } });
    try testing.expectEqual(@as(f64, 1), g.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, 3), g.cell(2, "o").?.float);
}

test "mutation 2026-11-28: ewm refuses a NaN or infinite alpha; win_type refuses an infinite std or sig and takes kaiser beta 700 (h1 492 568 569 570)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .float, &.{ .{ .float = 1 }, .{ .float = 2 }, .{ .float = 3 }, .{ .float = 4 } });
    const nan = std.math.nan(f64);
    const inf = std.math.inf(f64);
    try testing.expectError(error.InvalidDecay, df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .ewm = .{ .alpha = nan } } }));
    try testing.expectError(error.InvalidDecay, df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .ewm = .{ .alpha = inf } } }));
    try testing.expectError(error.BadOption, df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rolling = .{ .window = 3, .win_type = .{ .gaussian = .{ .std = inf } } } } }));
    try testing.expectError(error.BadOption, df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rolling = .{ .window = 3, .win_type = .{ .general_gaussian = .{ .p = 1, .sig = inf } } } } }));
    _ = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rolling = .{ .window = 3, .win_type = .{ .kaiser = .{ .beta = 700 } } } } });
}

test "mutation 2026-11-28: describe of a column without values answers the nine rows, no read of an empty slice (h1 663)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .float, &.{ .null, .null });
    const g = try df.describe(a, f, &.{"x"});
    // polars `DataFrame.describe()` (O2, SPEC § Reference roles): nine rows, count 0 and null_count 2, the rest null.
    // (`Series.describe()` answers two rows; the module's describe is the frame verb.)
    try testing.expectEqual(@as(usize, 9), g.len);
    const lab = g.columns[0].name;
    try testing.expectEqualStrings("count", g.cell(0, lab).?.text);
    try testing.expectEqualStrings("null_count", g.cell(1, lab).?.text);
    try testing.expectEqual(@as(f64, 0), g.cell(0, "x").?.float);
    try testing.expectEqual(@as(f64, 2), g.cell(1, "x").?.float);
    for (2..9) |r| try testing.expect(g.cell(r, "x").? == .null);
    // pandas' shape (`describeWith`): eight rows, every statistic past `count` null.
    const p = try df.describeWith(a, f, .{ .cols = &.{"x"} });
    var seen: usize = 0;
    for (0..p.len) |r| {
        const l = p.cell(r, p.columns[0].name).?;
        if (l == .text and (std.mem.eql(u8, l.text, "50%") or std.mem.eql(u8, l.text, "max") or std.mem.eql(u8, l.text, "min"))) {
            try testing.expect(p.cell(r, "x").? == .null);
            seen += 1;
        }
    }
    try testing.expect(seen >= 3);
}

test "mutation 2026-11-28: cast to a timestamp in an unknown zone is refused (h1 44)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"2024-01-02T03:04:05"});
    const col: Expr = .{ .col = "s" };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .cast = .{ .x = &col, .to = .timestamp, .zone = "No/Such_Zone" } }));
}

// ── more: cut and binIntervals ───────────────────────────────────────────────

test "mutation 2026-11-28: cut: interval labels get more decimals when two edges would print alike; break_out; [a, b) leaves the last edge out (h1 690 691 692 700 705)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .float, &.{ .{ .float = 0.5 }, .{ .float = 1.00015 }, .{ .float = 1.5 } });
    const g = try df.cut(a, f, .{ .col = "x", .out = "b", .edges = &.{ 0, 1.0001, 1.0002, 2 }, .style = .pandas, .interval_labels = true }); // pandas, explicit
    try testing.expectEqualStrings("(0.0, 1.0001]", g.cell(0, "b").?.text);
    try testing.expectEqualStrings("(1.0001, 1.0002]", g.cell(1, "b").?.text);
    try testing.expectEqualStrings("(1.0002, 2.0]", g.cell(2, "b").?.text);
    // polars: the edges as they are, no rounding to a precision
    const pg = try df.cut(a, f, .{ .col = "x", .out = "b", .edges = &.{ 0, 1.0001, 1.0002, 2 }, .interval_labels = true });
    try testing.expectEqualStrings("(0, 1.0001]", pg.cell(0, "b").?.text);
    try testing.expectEqualStrings("(1.0001, 1.0002]", pg.cell(1, "b").?.text);
    try testing.expectEqualStrings("(1.0002, 2]", pg.cell(2, "b").?.text);
    const h = try xFrame(a, .float, &.{ .{ .float = 0.5 }, .{ .float = 1.5 } });
    const k = try df.cut(a, h, .{ .col = "x", .out = "b", .edges = &.{ 0, 1, 2 }, .break_out = "br" });
    try testing.expectEqual(@as(f64, 1), k.cell(0, "br").?.float);
    try testing.expectEqual(@as(f64, 2), k.cell(1, "br").?.float);
    const e = try xFrame(a, .float, &.{ .{ .float = 0.5 }, .{ .float = 2.0 } });
    const r = try df.cut(a, e, .{ .col = "x", .out = "b", .edges = &.{ 0, 1, 2 }, .right = false });
    try testing.expectEqual(@as(i64, 0), r.cell(0, "b").?.int);
    try testing.expect(r.cell(1, "b").? == .null);
}

test "mutation 2026-11-28: binIntervals takes exactly max_bins equal-width bins (h1 726)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .int, &.{ .{ .int = 0 }, .{ .int = 1_048_576 } });
    const g = try df.binIntervals(a, f, .{ .col = "x", .out = "b", .breaks = .{ .count = 1 << 20 } });
    try testing.expectEqual(@as(usize, 2), g.len);
    try testing.expectError(error.TooLarge, df.binIntervals(a, f, .{ .col = "x", .out = "b", .breaks = .{ .count = (1 << 20) + 1 } }));
}

// ── dtfn: makeDatetime ───────────────────────────────────────────────────────

test "mutation 2026-11-28: makeDatetime refuses day 0, a negative hour, minute 60 and second 60 (h1 807 811 814 818)" {
    const dtf = @import("dtfn.zig");
    try testing.expect(dtf.makeDatetime(2024, 1, 1, 0, 0, 0, 0) == .int);
    try testing.expect(dtf.makeDatetime(2024, 1, 0, 0, 0, 0, 0) == .null);
    try testing.expect(dtf.makeDatetime(2024, 1, 1, -1, 0, 0, 0) == .null);
    try testing.expect(dtf.makeDatetime(2024, 1, 1, 0, 60, 0, 0) == .null);
    try testing.expect(dtf.makeDatetime(2024, 1, 1, 0, 0, 60, 0) == .null);
    try testing.expect(dtf.makeDatetime(2024, 1, 1, 23, 59, 59, 999_999) == .int);
}

// ── expr: binary casts, narrow ints, float32 ─────────────────────────────────

test "mutation 2026-11-28: a binary column casts to binary unchanged and to categorical (h1 46 47 363)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{.{ .name = "b", .type = .binary }}, &.{ &.{.{ .text = "\xff\xfe" }}, &.{.{ .text = "ab" }} });
    const col: Expr = .{ .col = "b" };
    const g = try evalOne(a, f, .{ .cast = .{ .x = &col, .to = .binary } });
    try testing.expectEqualStrings("\xff\xfe", g.cell(0, "o").?.text);
    const h = try evalOne(a, f, .{ .cast = .{ .x = &col, .to = .categorical } });
    try testing.expectEqualStrings("ab", h.cell(1, "o").?.text);
    const c = try df.cast(a, f, .{ .col = "b", .to = .categorical });
    try testing.expectEqualStrings("ab", c.cell(1, "b").?.text);
}

test "mutation 2026-11-28: int8: x ** 0 is 1, min and max pick the right operand; float32 sums round to float32 (h1 301 307 308 309)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "x", .type = .int8 }, .{ .name = "y", .type = .int8 } }, &.{&.{ .{ .int = 3 }, .{ .int = 5 } }});
    const x: Expr = .{ .col = "x" };
    const y: Expr = .{ .col = "y" };
    const zero: Expr = .{ .lit = .{ .int = 0 } };
    try testing.expectEqual(@as(i64, 1), (try evalOne(a, f, .{ .binary = .{ .op = .pow, .l = &x, .r = &zero } })).cell(0, "o").?.int);
    try testing.expectEqual(@as(i64, 3), (try evalOne(a, f, .{ .binary = .{ .op = .min, .l = &x, .r = &y } })).cell(0, "o").?.int);
    try testing.expectEqual(@as(i64, 5), (try evalOne(a, f, .{ .binary = .{ .op = .max, .l = &x, .r = &y } })).cell(0, "o").?.int);
    const g = try st.mk(a, &.{ .{ .name = "x", .type = .float32 }, .{ .name = "y", .type = .float32 } }, &.{&.{ .{ .float = 16777216 }, .{ .float = 1 } }});
    const s = try evalOne(a, g, .{ .binary = .{ .op = .add, .l = &x, .r = &y } });
    try testing.expectEqual(@as(f64, 16777216), s.cell(0, "o").?.float);
}

// ── expr: struct_of at the node cap; strfn: wrap at the end of the text ─────────

test "mutation 2026-11-28: struct_of with exactly max_nodes fields reaches the duplicate-name check (h1 90)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"x"});
    const fields = try a.alloc(expr.NamedExpr, expr.max_nodes);
    for (fields) |*x| x.* = .{ .name = "a", .x = one };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .struct_of = fields }));
    try testing.expectError(error.ExprTooLarge, evalOne(a, f, .{ .struct_of = try a.alloc(expr.NamedExpr, expr.max_nodes + 1) }));
}

test "mutation 2026-11-28: wrap reads nothing past a text that ends in hyphens or is empty (h1 1139 1153 1154 1162 1163)" {
    const sf = @import("strfn.zig");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "", " ", "ab--", "a-b--", "word--", "x -- y--", "ab-", "--" }) |t| {
        for ([_]usize{ 1, 2, 3, 5, 80 }) |w| {
            for ([_]bool{ true, false }) |long| {
                _ = sf.wrap(a, t, w, long, true) catch {};
                _ = sf.wrap(a, t, w, long, false) catch {};
            }
        }
    }
}

// ── more: resample; analysis: horizontal; exprfn: eqMissing; expr: coalesce of text ─────

test "mutation 2026-11-28: resample buckets a dated series by month and aggregates each bucket (h1 758 759 760 761 762 764)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mo = @import("more.zig");
    const cols = [_]df.Column{ .{ .name = "d", .type = .text }, .{ .name = "v", .type = .float } };
    const f = try st.mk(a, &cols, &.{
        &.{ .{ .text = "2024-01-05" }, .{ .float = 3 } },
        &.{ .{ .text = "2024-01-20" }, .{ .float = 1 } },
        &.{ .{ .text = "2024-02-01" }, .{ .float = 5 } },
    });
    const want = [_]struct { agg: mo.ResampleAgg, jan: f64, feb: f64 }{
        .{ .agg = .sum, .jan = 4, .feb = 5 },
        .{ .agg = .first, .jan = 3, .feb = 5 },
        .{ .agg = .last, .jan = 1, .feb = 5 },
        .{ .agg = .min, .jan = 1, .feb = 5 },
        .{ .agg = .max, .jan = 3, .feb = 5 },
        .{ .agg = .count, .jan = 2, .feb = 1 },
        .{ .agg = .mean, .jan = 2, .feb = 5 },
        .{ .agg = .compound, .jan = 7, .feb = 5 },
    };
    for (want) |w| {
        const g = try mo.resample(a, f, .{ .date_col = "d", .value_col = "v", .freq = .month, .agg = w.agg });
        try testing.expectEqual(@as(usize, 2), g.len);
        try testing.expectEqualStrings("2024-01", g.cell(0, "period").?.text);
        try testing.expectEqualStrings("2024-02", g.cell(1, "period").?.text);
        try testing.expectEqual(w.jan, g.cell(0, "value").?.float);
        try testing.expectEqual(w.feb, g.cell(1, "value").?.float);
    }
    const q = try mo.resample(a, f, .{ .date_col = "d", .value_col = "v", .freq = .quarter });
    try testing.expectEqualStrings("2024-Q1", q.cell(0, "period").?.text);
    // a timestamp column: a missing cell is a row without a date
    const tcols = [_]df.Column{ .{ .name = "d", .type = .timestamp }, .{ .name = "v", .type = .float } };
    const t = try st.mk(a, &tcols, &.{ &.{ .{ .int = 0 }, .{ .float = 2 } }, &.{ .null, .{ .float = 9 } } });
    const y = try mo.resample(a, t, .{ .date_col = "d", .value_col = "v", .freq = .year });
    try testing.expectEqual(@as(usize, 1), y.len);
    try testing.expectEqualStrings("1970", y.cell(0, "period").?.text);
    try testing.expectEqual(@as(f64, 2), y.cell(0, "value").?.float);
}

test "mutation 2026-11-28: horizontal: a null is missing, a NaN a value; float32 columns give float32 and round to it (h1 931 949 950 951)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nan = std.math.nan(f64);
    const fc = [_]df.Column{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float } };
    const f = try st.mk(a, &fc, &.{&.{ .{ .float = nan }, .{ .float = 1 } }});
    // (NaN, 1): the NaN propagates through the sum and counts as present (polars, vectors A-hz_sum-ab, A-hz_count_notnull-ab).
    const s = try df.horizontal(a, f, .{ .func = .sum, .out = "o" });
    try testing.expect(std.math.isNan(s.cell(0, "o").?.float));
    const c = try df.horizontal(a, f, .{ .func = .count, .out = "o" });
    try testing.expectEqual(@as(i64, 2), c.cell(0, "o").?.int);
    // (null, 1): the null is skipped.
    const fn_ = try st.mk(a, &fc, &.{&.{ .null, .{ .float = 1 } }});
    try testing.expectEqual(@as(f64, 1), (try df.horizontal(a, fn_, .{ .func = .sum, .out = "o" })).cell(0, "o").?.float);
    try testing.expectEqual(@as(i64, 1), (try df.horizontal(a, fn_, .{ .func = .count, .out = "o" })).cell(0, "o").?.int);
    const gc = [_]df.Column{ .{ .name = "a", .type = .float32 }, .{ .name = "b", .type = .float32 } };
    const g = try st.mk(a, &gc, &.{&.{ .{ .float = 16777216 }, .{ .float = 1 } }});
    const gs = try df.horizontal(a, g, .{ .func = .sum, .out = "o" });
    try testing.expectEqual(df.ColumnType.float32, gs.columnType("o").?);
    try testing.expectEqual(@as(f64, 16777216), gs.cell(0, "o").?.float);
    const gn = try df.horizontal(a, g, .{ .func = .count, .out = "o" });
    try testing.expectEqual(df.ColumnType.int, gn.columnType("o").?);
    try testing.expectEqual(@as(i64, 2), gn.cell(0, "o").?.int);
}

test "mutation 2026-11-28: eqMissing compares a float with an int by value (h1 1051)" {
    const fnx = @import("exprfn.zig");
    try testing.expect(fnx.eqMissing(.{ .float = 2.0 }, .{ .int = 2 }));
    try testing.expect(fnx.eqMissing(.{ .int = 2 }, .{ .float = 2.0 }));
    try testing.expect(!fnx.eqMissing(.{ .float = 2.5 }, .{ .int = 2 }));
    try testing.expect(!fnx.eqMissing(.{ .text = "2" }, .{ .int = 2 }));
}

test "mutation 2026-11-28: coalesce of text columns stays text (h1 267)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "s", .type = .text }, .{ .name = "t", .type = .text } }, &.{&.{ .null, .{ .text = "x" } }});
    const xs = [_]Expr{ .{ .col = "s" }, .{ .col = "t" } };
    const g = try evalOne(a, f, .{ .coalesce = &xs });
    try testing.expectEqual(df.ColumnType.text, g.columnType("o").?);
    try testing.expectEqualStrings("x", g.cell(0, "o").?.text);
}

test "mutation 2026-11-28: describeWith lists a repeated percentile once, quantiles takes decimal columns, binIntervals labels the bins (h1 639 669 715)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .float, &.{ .{ .float = 1 }, .{ .float = 2 }, .{ .float = 3 }, .{ .float = 4 } });
    const d = try df.describeWith(a, f, .{ .percentiles = &.{ 0.5, 0.5, 0.9 } });
    var n50: usize = 0;
    var n90: usize = 0;
    for (0..d.len) |r| {
        const l = d.cell(r, "statistic").?;
        if (std.mem.eql(u8, l.text, "50%")) n50 += 1;
        if (std.mem.eql(u8, l.text, "90%")) n90 += 1;
    }
    try testing.expectEqual(@as(usize, 1), n50);
    try testing.expectEqual(@as(usize, 1), n90);
    const dec = try xFrame(a, .decimal, &.{ .{ .decimal = 1_000_000_000_000 }, .{ .decimal = 3_000_000_000_000 } });
    const q = try df.quantiles(a, dec, .{ .qs = &.{0.5} });
    try testing.expect(q.columnIndex("x") != null);
    const g = try xFrame(a, .int, &.{ .{ .int = 0 }, .{ .int = 1 }, .{ .int = 2 } });
    const b = try df.binIntervals(a, g, .{ .col = "x", .out = "b", .breaks = .{ .at = &.{ .{ .int = 1 }, .{ .int = 2 } } }, .labels = &.{ "lo", "mid", "hi" } });
    try testing.expectEqualStrings("lo", b.cell(0, "b").?.text);
    try testing.expectEqualStrings("mid", b.cell(1, "b").?.text);
    try testing.expectEqualStrings("hi", b.cell(2, "b").?.text);
}

// ── H1b: the survivors of the first run ──────────────────────────────────────

fn joinedWords(a: std.mem.Allocator, n: usize, sep: u8) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    for (0..n) |i| {
        if (i > 0) try buf.append(a, sep);
        try buf.print(a, "w{d}", .{i});
    }
    return buf.items;
}

test "mutation 2026-11-28: splitColumns makes exactly max_str_columns columns, one more is TooLarge (h1 1095 1177)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cap = sfn.max_str_columns;
    // whitespace split cut by `limit`: the last piece is the rest of the text
    const ws = try txtFrame(a, &.{try joinedWords(a, cap + 50, ' ')});
    const g = try df.splitColumns(a, ws, .{ .col = "s", .limit = cap });
    try testing.expectEqual(cap, g.columns.len);
    try testing.expectEqualStrings("w0", g.cell(0, "0").?.text);
    // regex split: the last piece of the iterator is the cap-th one
    const rx = try txtFrame(a, &.{try joinedWords(a, cap, ',')});
    const h = try df.splitColumns(a, rx, .{ .col = "s", .by = ",", .regex = true });
    try testing.expectEqual(cap, h.columns.len);
    const rx1 = try txtFrame(a, &.{try joinedWords(a, cap + 1, ',')});
    try testing.expectError(error.TooLarge, df.splitColumns(a, rx1, .{ .col = "s", .by = ",", .regex = true }));
    // literal split
    const lit = try txtFrame(a, &.{try joinedWords(a, cap, ',')});
    const k = try df.splitColumns(a, lit, .{ .col = "s", .by = "," });
    try testing.expectEqual(cap, k.columns.len);
    const lit1 = try txtFrame(a, &.{try joinedWords(a, cap + 1, ',')});
    try testing.expectError(error.TooLarge, df.splitColumns(a, lit1, .{ .col = "s", .by = "," }));
}

test "mutation 2026-11-28: getDummies takes exactly max_str_columns tokens, one more is TooLarge (h1 1182)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cap = sfn.max_str_columns;
    const ok = try txtFrame(a, &.{try joinedWords(a, cap, '|')});
    const g = try df.strGetDummies(a, ok, .{ .col = "s" });
    try testing.expectEqual(cap, g.columns.len);
    const over = try txtFrame(a, &.{try joinedWords(a, cap + 1, '|')});
    try testing.expectError(error.TooLarge, df.strGetDummies(a, over, .{ .col = "s" }));
}

test "mutation 2026-11-28: renameCategories with a repeated old name keeps the first pair (h1 1201)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{ "a", "b" });
    const g = try df.cast(a, f, .{ .col = "s", .to = .categorical });
    const h = try df.catRenameCategories(a, g, "s", .{ .map = &.{ .{ "a", "x" }, .{ "a", "y" } } });
    try testing.expectEqualStrings("x", h.cell(0, "s").?.text);
    try testing.expectEqualStrings("b", h.cell(1, "s").?.text);
}

test "mutation 2026-11-28: lastValid of a series with no present cell is null (h1 1291)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .int, &.{ .null, .null });
    try testing.expectEqual(@as(?usize, null), df.lastValid(f.series("x").?));
    try testing.expectEqual(@as(?usize, null), df.firstValid(f.series("x").?));
}

test "mutation 2026-11-28: ffill across columns leaves a leading null a null and carries a NaN on (h1 973)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nan = std.math.nan(f64);
    const cols = [_]df.Column{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float } };
    const f = try st.mk(a, &cols, &.{ &.{ .null, .{ .float = 2 } }, &.{ .{ .float = 1 }, .null }, &.{ .{ .float = nan }, .null } });
    const g = try df.fillNull(a, f, .{ .strategy = .forward, .across_columns = true });
    try testing.expect(g.cell(0, "a").? == .null);
    try testing.expectEqual(@as(f64, 1), g.cell(1, "b").?.float);
    // A NaN is a value and is carried to the right like any other (polars forward fill, SPEC § Reference roles).
    try testing.expect(std.math.isNan(g.cell(2, "b").?.float));
}

test "mutation 2026-11-28: bin.slice at offset 0 starts at the first byte (h1 1321)" {
    const v = try bfn.cell(testing.allocator, "abcd", .{ .slice = .{ .offset = 0, .length = 2 } });
    try testing.expectEqualStrings("ab", v.text);
    const w = try bfn.cell(testing.allocator, "abcd", .{ .slice = .{ .offset = 0 } });
    try testing.expectEqualStrings("abcd", w.text);
}

// ── H1b: list ────────────────────────────────────────────────────────────────

const lfn = @import("listfn.zig");

test "mutation 2026-11-28: list.sum adds an UInt64 element to the float total (h1 868)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try lfn.makeList(a, &.{ .{ .uint = 1 << 63 }, .{ .float = 1.5 } });
    const s = try lfn.listCell(a, l, .sum);
    try testing.expectEqual(@as(f64, 9223372036854775808.0), s.float);
}

test "mutation 2026-11-28: list.diff keeps int ints, decimal with int decimal, a float operand makes float (h1 898 899)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sc = df.decimal_scale;
    const di = try lfn.listCell(a, try lfn.makeList(a, &.{ .{ .int = 1 }, .{ .int = 4 }, .{ .int = 9 } }), .{ .diff = .{} });
    try testing.expectEqual(@as(i64, 5), di.list.get(2).int);
    try testing.expect(di.list.get(0) == .null);
    // x int, y decimal: 5 - 2.0 = 3.0 as a decimal
    const xd = try lfn.listCell(a, try lfn.makeList(a, &.{ .{ .decimal = 2 * sc }, .{ .int = 5 } }), .{ .diff = .{} });
    try testing.expectEqual(@as(i128, 3 * sc), xd.list.get(1).decimal);
    // x decimal, y decimal
    const dd = try lfn.listCell(a, try lfn.makeList(a, &.{ .{ .decimal = sc }, .{ .decimal = 4 * sc } }), .{ .diff = .{} });
    try testing.expectEqual(@as(i128, 3 * sc), dd.list.get(1).decimal);
    // x decimal, y float: 3.0 - 1.0 = 2.0 as a float
    const df_ = try lfn.listCell(a, try lfn.makeList(a, &.{ .{ .float = 1.0 }, .{ .decimal = 3 * sc } }), .{ .diff = .{} });
    try testing.expectEqual(@as(f64, 2.0), df_.list.get(1).float);
}

test "mutation 2026-11-28: gather with a null position gives a null element (h1 907)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try lfn.makeList(a, &.{ .{ .int = 10 }, .{ .int = 20 } });
    const idx = try lfn.makeList(a, &.{ .{ .int = 1 }, .null, .{ .int = 0 } });
    const g = try lfn.gatherCell(a, l, idx, false);
    try testing.expectEqual(@as(usize, 3), g.list.len());
    try testing.expectEqual(@as(i64, 20), g.list.get(0).int);
    try testing.expect(g.list.get(1) == .null);
    try testing.expectEqual(@as(i64, 10), g.list.get(2).int);
}

// ── H1b: exprfn ──────────────────────────────────────────────────────────────

test "mutation 2026-11-28: overlapping many-match lists equal patterns that end together by pattern index (h1 1087)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.ArrayList(@import("exprfn.zig").ManyHit) = .empty;
    try @import("exprfn.zig").findMany(a, "xab", &.{ "ab", "AB", "b" }, true, .overlapping, &out);
    try testing.expectEqual(@as(usize, 3), out.items.len);
    try testing.expectEqual(@as(usize, 0), out.items[0].pat);
    try testing.expectEqual(@as(usize, 1), out.items[1].pat);
    try testing.expectEqual(@as(usize, 2), out.items[2].pat);
}

// ── H1b: dtfn ────────────────────────────────────────────────────────────────

test "mutation 2026-11-28: strftime: a letter followed by z is no %:z (h1 771)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "s", .type = .timestamp }};
    const f = try st.mk(a, &cols, &.{&.{.{ .int = 1721044800 * 1_000_000 }}});
    const x: Expr = .{ .col = "s" };
    const g = try evalOne(a, f, .{ .strftime = .{ .x = &x, .format = "%dz" } });
    try testing.expectEqualStrings("15z", g.cell(0, "o").?.text);
}

test "mutation 2026-11-28: addBizDaysGeneral reaches a day exactly 2^30 from the epoch (h1 844)" {
    const dtf = @import("dtfn.zig");
    const all = [7]bool{ true, true, true, true, true, true, true };
    try testing.expectEqual(@as(?i64, 1 << 30), dtf.addBizDaysGeneral(0, 1 << 30, all, &.{}, .forward));
    try testing.expectEqual(@as(?i64, -(1 << 30)), dtf.addBizDaysGeneral(0, -(1 << 30), all, &.{}, .forward));
    try testing.expectEqual(@as(?i64, null), dtf.addBizDaysGeneral(0, (1 << 30) + 1, all, &.{}, .forward));
}

// ── H1b: corr ────────────────────────────────────────────────────────────────

test "mutation 2026-11-28: corrWith over one complete row is NaN (no spread), not null (h1 1255)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "x", .type = .float }};
    const l = try st.mk(a, &cols, &.{ &.{.{ .float = 1 }}, &.{.{ .float = 2 }} });
    const r = try st.mk(a, &cols, &.{ &.{.{ .float = 3 }}, &.{.null} });
    const g = try df.corrWith(a, l, r, .{});
    const c = g.cell(0, "corr").?;
    try testing.expect(c == .float and std.math.isNan(c.float));
}

// ── H1b: expr evaluator stack ────────────────────────────────────────────────

test "mutation 2026-11-28: business_day_count and concat_str leave one value on the stack for the node above (h1 209 221)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "s", .type = .timestamp }, .{ .name = "e", .type = .timestamp } };
    // Monday 2024-07-15 to Monday 2024-07-22: five business days
    const f = try st.mk(a, &cols, &.{&.{ .{ .int = 1721001600 * 1_000_000 }, .{ .int = 1721606400 * 1_000_000 } }});
    const s: Expr = .{ .col = "s" };
    const e: Expr = .{ .col = "e" };
    const bdc: Expr = .{ .business_day_count = .{ .start = &s, .end = &e } };
    const hundred: Expr = .{ .lit = .{ .int = 100 } };
    const g = try evalOne(a, f, .{ .binary = .{ .op = .add, .l = &bdc, .r = &hundred } });
    try testing.expectEqual(@as(i64, 105), g.cell(0, "o").?.int);

    const tcols = [_]df.Column{ .{ .name = "a", .type = .text }, .{ .name = "b", .type = .text }, .{ .name = "c", .type = .text } };
    const t = try st.mk(a, &tcols, &.{&.{ .{ .text = "x" }, .{ .text = "y" }, .{ .text = "z" } }});
    const inner_parts = [_]Expr{ .{ .col = "a" }, .{ .col = "b" } };
    const outer_parts = [_]Expr{ .{ .concat_str = .{ .parts = &inner_parts } }, .{ .col = "c" } };
    const h = try evalOne(a, t, .{ .concat_str = .{ .parts = &outer_parts } });
    try testing.expectEqualStrings("xyz", h.cell(0, "o").?.text);
}

test "mutation 2026-11-28: expr: a chain of element ops inside a list_eval body counts its depth (h1 132)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"a"});
    const lit_list: Expr = .{ .lit = try @import("listfn.zig").makeList(a, &.{ .{ .int = 1 }, .{ .int = 2 } }) };
    const nodes = try a.alloc(Expr, 300);
    nodes[0] = .element;
    for (nodes[1..], 0..) |*n, i| n.* = .{ .element_op = .{ .x = &nodes[i], .op = .sum } };
    try testing.expectError(error.ExprTooLarge, evalOne(a, f, .{ .list_eval = .{ .x = &lit_list, .body = &nodes[299] } }));
}

// ── H1b: expr typing of binary and mixed branches ───────────────────────────

fn binTextFrame(a: std.mem.Allocator) !Frame {
    const cols = [_]df.Column{ .{ .name = "b", .type = .binary }, .{ .name = "t", .type = .text }, .{ .name = "c", .type = .bool } };
    return st.mk(a, &cols, &.{&.{ .{ .text = "\x01\x02" }, .{ .text = "ab" }, .{ .bool = true } }});
}

test "mutation 2026-11-28: a text beside a binary in if_else and min/max is Binary: the operand check passes, a text op above refuses (h1 270 275 278)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try binTextFrame(a);
    const b: Expr = .{ .col = "b" };
    const t: Expr = .{ .col = "t" };
    const c: Expr = .{ .col = "c" };
    // polars: when(c).then(String).otherwise(Binary) and min_horizontal of the two are Binary: allowed
    _ = try evalOne(a, f, .{ .if_else = .{ .cond = &c, .then = &t, .otherwise = &b } });
    _ = try evalOne(a, f, .{ .if_else = .{ .cond = &c, .then = &b, .otherwise = &t } });
    _ = try evalOne(a, f, .{ .binary = .{ .op = .min, .l = &b, .r = &t } });
    _ = try evalOne(a, f, .{ .binary = .{ .op = .max, .l = &t, .r = &b } });
    // ... and being Binary, a text function above them is refused, whichever side the text is on
    const ie_tb: Expr = .{ .if_else = .{ .cond = &c, .then = &t, .otherwise = &b } };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace = .{ .x = &ie_tb, .from = "a", .to = "b" } }));
    const mm: Expr = .{ .binary = .{ .op = .min, .l = &t, .r = &b } };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace = .{ .x = &mm, .from = "a", .to = "b" } }));
}

test "mutation 2026-11-28: a coalesce of more than 64 parts is not statically typed Binary (h1 266)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try binTextFrame(a);
    const parts = try a.alloc(Expr, 65);
    parts[0] = .{ .col = "b" };
    for (parts[1..]) |*p| p.* = .{ .lit = .{ .text = "x" } };
    const co64: Expr = .{ .coalesce = parts[0..64] };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .replace = .{ .x = &co64, .from = "a", .to = "b" } }));
    const co65: Expr = .{ .coalesce = parts };
    if (evalOne(a, f, .{ .replace = .{ .x = &co65, .from = "a", .to = "b" } })) |_| {} else |e| try testing.expect(e != error.BadExpr);
}

/// An allocator over `backing` that counts the `free` calls that reach it.
const FreeCount = struct {
    backing: std.mem.Allocator,
    frees: usize = 0,

    fn allocator(p: *FreeCount) std.mem.Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *FreeCount = @ptrCast(@alignCast(ctx));
        return p.backing.rawAlloc(len, alignment, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) bool {
        const p: *FreeCount = @ptrCast(@alignCast(ctx));
        return p.backing.rawResize(m, alignment, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const p: *FreeCount = @ptrCast(@alignCast(ctx));
        return p.backing.rawRemap(m, alignment, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const p: *FreeCount = @ptrCast(@alignCast(ctx));
        p.frees += 1;
        p.backing.rawFree(m, alignment, ra);
    }
};

test "mutation 2026-11-28: cut releases its break-point scratch exactly when break_out asks for it (h1 700)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .float, &.{ .{ .float = 0.5 }, .{ .float = 1.5 } });
    var fc: FreeCount = .{ .backing = a };
    _ = try df.cut(fc.allocator(), f, .{ .col = "x", .out = "b", .edges = &.{ 0, 1, 2 } });
    const without = fc.frees;
    fc.frees = 0;
    _ = try df.cut(fc.allocator(), f, .{ .col = "x", .out = "b", .edges = &.{ 0, 1, 2 }, .break_out = "br" });
    // the scratch column of break values is the one extra buffer the second call frees
    try testing.expectEqual(without + 1, fc.frees);
}

test "mutation 2026-11-28: binIntervals declares a text column for labels and an Int64 one without (h1 715)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const g = try xFrame(a, .int, &.{ .{ .int = 0 }, .{ .int = 1 }, .{ .int = 2 } });
    const at = [_]Value{ .{ .int = 1 }, .{ .int = 2 } };
    const lab = try df.binIntervals(a, g, .{ .col = "x", .out = "b", .breaks = .{ .at = &at }, .labels = &.{ "lo", "mid", "hi" } });
    try testing.expectEqual(df.ColumnType.text, lab.columnType("b").?);
    const num = try df.binIntervals(a, g, .{ .col = "x", .out = "b", .breaks = .{ .at = &at } });
    try testing.expectEqual(df.ColumnType.int, num.columnType("b").?);
    try testing.expectEqual(@as(i64, 1), num.cell(1, "b").?.int);
}

test "mutation 2026-11-28: describeWith: a first percentile other than 25% takes the general path; an all-missing column has null percentiles (h1 647 663)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .float, &.{ .{ .float = 1 }, .{ .float = 2 }, .{ .float = 3 }, .{ .float = 4 } });
    const d = try df.describeWith(a, f, .{ .percentiles = &.{ 0.1, 0.5, 0.75 } });
    var has10 = false;
    for (0..d.len) |r| {
        const l = d.cell(r, "statistic").?;
        if (std.mem.eql(u8, l.text, "10%")) has10 = true;
        try testing.expect(!std.mem.eql(u8, l.text, "25%"));
    }
    try testing.expect(has10);
    const empty = try xFrame(a, .float, &.{ .null, .null });
    const e = try df.describeWith(a, empty, .{ .percentiles = &.{0.1} });
    for (0..e.len) |r| {
        if (std.mem.eql(u8, e.cell(r, "statistic").?.text, "10%")) try testing.expect(e.cell(r, "x").? == .null);
    }
}

// ── H1b: analysis ────────────────────────────────────────────────────────────

test "mutation 2026-11-28: max_horizontal of UInt64 columns above Int64's top is UInt64 unless a negative cell is in the result (h1 946 947)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big: u64 = (1 << 63) + 5;
    const cols = [_]df.Column{ .{ .name = "u", .type = .uint64 }, .{ .name = "i", .type = .int } };
    // row 0 is won by the big UInt64, row 1 by a plain non-negative Int64 cell
    const f = try st.mk(a, &cols, &.{ &.{ .{ .uint = big }, .{ .int = 3 } }, &.{ .{ .uint = 1 }, .{ .int = 5 } } });
    const g = try df.horizontal(a, f, .{ .func = .max, .out = "o" });
    try testing.expectEqual(df.ColumnType.uint64, g.columnType("o").?);
    try testing.expectEqual(big, g.cell(0, "o").?.uint);
    // a negative winner makes the result Float64 (Int64 meets UInt64 there)
    const h = try st.mk(a, &cols, &.{ &.{ .{ .uint = big }, .{ .int = 3 } }, &.{ .null, .{ .int = -5 } } });
    const k = try df.horizontal(a, h, .{ .func = .max, .out = "o" });
    try testing.expectEqual(df.ColumnType.float, k.columnType("o").?);
}

test "mutation 2026-11-28: fill_null mean of a column with nothing to average leaves its NaNs as they are (h1 955)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nan = std.math.nan(f64);
    const f = try xFrame(a, .float, &.{ .{ .float = nan }, .{ .float = nan } });
    const g = try df.fillNull(a, f, .{ .strategy = .mean });
    const c = g.cell(0, "x").?;
    try testing.expect(c == .float and std.math.isNan(c.float));
}

test "mutation 2026-11-28: qcut with an infinite value: a probability on a data point takes that point (h1 1006)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inf = std.math.inf(f64);
    const f = try xFrame(a, .float, &.{ .{ .float = 1 }, .{ .float = 2 }, .{ .float = inf } });
    const g = try df.qcut(a, f, .{ .col = "x", .out = "q", .probs = &.{ 0, 0.5, 1 }, .style = .pandas, .break_out = "b" }); // pandas, explicit
    try testing.expectEqual(@as(f64, 2), g.cell(0, "b").?.float);
    try testing.expectEqual(@as(f64, 2), g.cell(1, "b").?.float);
    try testing.expectEqual(inf, g.cell(2, "b").?.float);
}

// ── H1b: strfn ───────────────────────────────────────────────────────────────

test "mutation 2026-11-28: wrap at width 1 adds nothing to a full line (Python's _handle_long_word with space_left 0) (h1 1131)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // chunks "ab-" "cd": 'a', 'b', then "-" fills the line and "cd" gets a line of its own
    const w = try sfn.wrap(a, "ab-cd", 1, true, true);
    try testing.expectEqualStrings("a\nb\n-\nc\nd", w);
}

test "mutation 2026-11-28: wrap counts the bytes of an invalid UTF-8 text, never more than it has (h1 1145 1148)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // one byte at width 5 fits the line
    try testing.expectEqualStrings("\xff", try sfn.wrap(a, "\xff", 5, true, true));
    // a short word and a space and another fit one line of width 5
    try testing.expectEqualStrings("\xff \xfe", try sfn.wrap(a, "\xff \xfe", 5, true, true));
    // three bytes at width 2: two, then one
    try testing.expectEqualStrings("\xff\xfe\n\xfd", try sfn.wrap(a, "\xff\xfe\xfd", 2, true, true));
}

test "mutation 2026-11-28: wrap breaks a word before `--` after a non-ASCII letter whose last byte is 0x80 (h1 1150)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // U+0100 is C4 80: its last byte is 0x80, and the letter is a word character (Python \w)
    try testing.expectEqualStrings("\u{100}\n--\nx", try sfn.wrap(a, "\u{100}--x", 2, true, true));
}

test "mutation 2026-11-28: splitColumns of a column with no text makes no columns and divides by nothing (h1 1170)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .int, &.{ .{ .int = 1 }, .{ .int = 2 } });
    const g = try df.splitColumns(a, f, .{ .col = "x", .by = "," });
    try testing.expectEqual(@as(usize, 0), g.columns.len);
    try testing.expectEqual(@as(usize, 2), g.len);
}

// ── H1b: interpfn ────────────────────────────────────────────────────────────

test "mutation 2026-11-28: akima extrapolates both end slopes from the slopes beside them (h1 1223)" {
    const ip = @import("interpfn.zig");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // x = 0..4, y = 0 1 0 1 0: slopes +1 -1 +1 -1; Akima's end slopes m[-1] = 3, m[-2] = 5 (2 m1 - m2 twice)
    // and m[n] = -3, m[n+1] = -5 give the knot derivatives 2 0 0 0 -2 (hand-computed from the definition)
    var fit = try ip.fit(a, .akima, &.{ 0, 1, 2, 3, 4 }, &.{ 0, 1, 0, 1, 0 });
    defer fit.deinit(a);
    // cubic Hermite midpoints: (y0 + y1) / 2 + h (d0 - d1) / 8
    try testing.expectApproxEqAbs(@as(f64, 0.75), fit.eval(0.5).?, 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 0.5), fit.eval(1.5).?, 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 0.5), fit.eval(2.5).?, 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 0.75), fit.eval(3.5).?, 1e-12);
}

// ── H1b: window ──────────────────────────────────────────────────────────────

test "mutation 2026-11-28: the mean of a time-of-day column is a time, whole microseconds (h1 377)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .time, &.{ .{ .int = 1 }, .{ .int = 2 } });
    const g = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .transform = .{ .func = .mean } } });
    try testing.expectEqual(df.ColumnType.time, g.columnType("o").?);
    // (1 + 2) / 2 = 1.5 microseconds, truncated
    try testing.expectEqual(@as(i64, 1), g.cell(0, "o").?.int);
}

test "mutation 2026-11-28: rolling_corr over a time window does not read `window` (h1 529 533)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "t", .type = .int }, .{ .name = "x", .type = .int }, .{ .name = "y", .type = .int } };
    const f = try st.mk(a, &cols, &.{
        &.{ .{ .int = 0 }, .{ .int = 1 }, .{ .int = 2 } },
        &.{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 4 } },
        &.{ .{ .int = 2 }, .{ .int = 3 }, .{ .int = 5 } },
        &.{ .{ .int = 3 }, .{ .int = 5 }, .{ .int = 9 } },
    });
    // the window (0, 3] holds rows 1..3: x = 2 3 5, y = 4 5 9: r = sxy / sqrt(sxx syy) = 8 / sqrt(14/3 * 14) = 4 sqrt(3) / 7
    const want = 4.0 * @sqrt(3.0) / 7.0;
    for ([_]usize{ 0, 1 }) |w| {
        const g = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rolling_corr = .{ .other = "y", .window = w, .time_col = "t", .period = 3 } } });
        try testing.expectApproxEqAbs(want, g.cell(3, "o").?.float, 1e-12);
    }
}

test "mutation 2026-11-28: rolling_rank dense and descending: equal values are not ahead (h1 526)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xFrame(a, .float, &.{ .{ .float = 3 }, .{ .float = 1 }, .{ .float = 3 } });
    const g = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rolling_rank = .{ .window = 3, .method = .dense, .descending = true } } });
    // window 3 1 3 ranked from the top: 3 is rank 1, 1 is rank 2
    try testing.expectEqual(@as(f64, 1), g.cell(2, "o").?.float);
}

test "mutation 2026-11-28: ewm with times: no span beside the halflife, rows at the same time update the average (h1 537 538)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "t", .type = .int }, .{ .name = "x", .type = .float } };
    const f = try st.mk(a, &cols, &.{ &.{ .{ .int = 0 }, .{ .float = 1 } }, &.{ .{ .int = 0 }, .{ .float = 3 } } });
    try testing.expectError(error.BadOption, df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .ewm = .{ .halflife = 1, .span = 3, .times_col = "t" } } }));
    const g = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .ewm = .{ .halflife = 1, .times_col = "t" } } });
    // dt = 0: both rows weigh the same, (1 + 3) / 2
    try testing.expectEqual(@as(f64, 1), g.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, 2), g.cell(1, "o").?.float);
}

test "mutation 2026-11-28: ewm_by at the same time as the row before keeps the average (sum adds the value) (h1 544)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "t", .type = .int }, .{ .name = "x", .type = .float } };
    const f = try st.mk(a, &cols, &.{ &.{ .{ .int = 5 }, .{ .float = 1 } }, &.{ .{ .int = 5 }, .{ .float = 3 } } });
    const m = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .ewm_by = .{ .time_col = "t", .half_life = 10 } } });
    // dt = 0: decay 1, y = 1 * y + 0 * x
    try testing.expectEqual(@as(f64, 1), m.cell(1, "o").?.float);
    const s = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .ewm_by = .{ .time_col = "t", .half_life = 10, .func = .sum } } });
    try testing.expectEqual(@as(f64, 4), s.cell(1, "o").?.float);
}

test "mutation 2026-11-28: ewm_corr starts at the first row where both columns are present (h1 548 556)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "x", .type = .float }, .{ .name = "y", .type = .float } };
    // y = 2x + 1 on every row where both exist: the correlation is 1
    const lead_x = try st.mk(a, &cols, &.{
        &.{ .null, .{ .float = 7 } },
        &.{ .{ .float = 1 }, .{ .float = 3 } },
        &.{ .{ .float = 2 }, .{ .float = 5 } },
        &.{ .{ .float = 4 }, .{ .float = 9 } },
    });
    const g = try df.window(a, lead_x, .{ .value_col = "x", .out = "o", .op = .{ .ewm_corr = .{ .other = "y", .ewm = .{ .alpha = 0.5 } } } });
    try testing.expectApproxEqAbs(@as(f64, 1), g.cell(3, "o").?.float, 1e-9);
    const lead_y = try st.mk(a, &cols, &.{
        &.{ .{ .float = 1 }, .null },
        &.{ .{ .float = 2 }, .{ .float = 5 } },
        &.{ .{ .float = 4 }, .{ .float = 9 } },
        &.{ .{ .float = 8 }, .{ .float = 17 } },
    });
    const h = try df.window(a, lead_y, .{ .value_col = "x", .out = "o", .op = .{ .ewm_corr = .{ .other = "y", .ewm = .{ .alpha = 0.5 } } } });
    try testing.expectApproxEqAbs(@as(f64, 1), h.cell(3, "o").?.float, 1e-9);
}

// ── H1b: expr evaluation and output typing ───────────────────────────────────

test "mutation 2026-11-28: a NaN right operand propagates: the result is NaN, min/max of a number and a text is null (h1 162 166)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "i", .type = .int }, .{ .name = "n", .type = .float }, .{ .name = "t", .type = .text } };
    const f = try st.mk(a, &cols, &.{&.{ .{ .int = 5 }, .{ .float = std.math.nan(f64) }, .{ .text = "x" } }});
    const i: Expr = .{ .col = "i" };
    const n: Expr = .{ .col = "n" };
    const t: Expr = .{ .col = "t" };
    const g = try evalOne(a, f, .{ .binary = .{ .op = .add, .l = &i, .r = &n } });
    try testing.expect(std.math.isNan(g.cell(0, "o").?.float)); // polars: 5 + NaN is NaN (SPEC § Reference roles)
    const lo = try evalOne(a, f, .{ .binary = .{ .op = .min, .l = &i, .r = &t } });
    try testing.expect(lo.cell(0, "o").? == .null);
    const hi = try evalOne(a, f, .{ .binary = .{ .op = .max, .l = &i, .r = &t } });
    try testing.expect(hi.cell(0, "o").? == .null);
}

test "mutation 2026-11-28: float32 arithmetic: a NaN operand gives NaN, and an f32 sum cast to Float64 is the f32 sum (h1 305 309)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "x", .type = .float32 }, .{ .name = "y", .type = .float32 } };
    const f = try st.mk(a, &cols, &.{
        &.{ .{ .float = std.math.nan(f64) }, .{ .float = 1 } },
        &.{ .{ .float = 16777216 }, .{ .float = 1 } },
    });
    const x: Expr = .{ .col = "x" };
    const y: Expr = .{ .col = "y" };
    const sum: Expr = .{ .binary = .{ .op = .add, .l = &x, .r = &y } };
    const g = try evalOne(a, f, sum);
    try testing.expect(std.math.isNan(g.cell(0, "o").?.float)); // polars (SPEC § Reference roles)
    // 2^24 + 1 is not a float32: the f32 sum is 2^24, and a cast keeps it
    const c = try evalOne(a, f, .{ .cast = .{ .x = &sum, .to = .float } });
    try testing.expectEqual(@as(f64, 16777216), c.cell(1, "o").?.float);
}

test "mutation 2026-11-28: a declared output type wins over the schema's width and a binary value (h1 341 345)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{ .{ .name = "k", .type = .int8 }, .{ .name = "b", .type = .binary } };
    const f = try st.mk(a, &cols, &.{&.{ .{ .int = 7 }, .{ .text = "ab" } }});
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = .{ .col = "k" }, .type = .float }});
    try testing.expectEqual(df.ColumnType.float, g.columnType("o").?);
    try testing.expectEqual(@as(f64, 7), g.cell(0, "o").?.float);
    const h = try df.mutate(a, f, &.{.{ .out = "o", .expr = .{ .col = "b" }, .type = .text }});
    try testing.expectEqual(df.ColumnType.text, h.columnType("o").?);
}

test "mutation 2026-11-28: a list beside a number in one column is refused; a declared struct type of null cells is a struct column (h1 330 336)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "c", .type = .bool }};
    const f = try st.mk(a, &cols, &.{ &.{.{ .bool = true }}, &.{.{ .bool = false }} });
    const lit_list: Expr = .{ .lit = try @import("listfn.zig").makeList(a, &.{.{ .int = 1 }}) };
    const c: Expr = .{ .col = "c" };
    const lit_int: Expr = .{ .lit = .{ .int = 1 } };
    try testing.expectError(error.BadExpr, evalOne(a, f, .{ .if_else = .{ .cond = &c, .then = &lit_list, .otherwise = &lit_int } }));
    const nul: Expr = .{ .lit = .null };
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = nul, .type = .@"struct" }});
    try testing.expectEqual(df.ColumnType.@"struct", g.columnType("o").?);
}

test "mutation 2026-11-28: an Int64 below zero beside a UInt64 above Int64's top is Float64 in every cell (h1 351)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big: u64 = (1 << 63) + 1024;
    const cols = [_]df.Column{ .{ .name = "c", .type = .bool }, .{ .name = "u", .type = .uint64 }, .{ .name = "i", .type = .int } };
    const f = try st.mk(a, &cols, &.{
        &.{ .{ .bool = true }, .{ .uint = big }, .{ .int = -5 } },
        &.{ .{ .bool = false }, .{ .uint = big }, .{ .int = -5 } },
    });
    const c: Expr = .{ .col = "c" };
    const u: Expr = .{ .col = "u" };
    const i: Expr = .{ .col = "i" };
    const g = try evalOne(a, f, .{ .if_else = .{ .cond = &c, .then = &u, .otherwise = &i } });
    try testing.expectEqual(df.ColumnType.float, g.columnType("o").?);
    try testing.expectEqual(@as(f64, @floatFromInt(big)), g.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, -5), g.cell(1, "o").?.float);
}

test "mutation 2026-11-28: a list cast to categorical is its JSON text (h1 365)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try txtFrame(a, &.{"a"});
    const lit_list: Expr = .{ .lit = try @import("listfn.zig").makeList(a, &.{ .{ .int = 1 }, .{ .int = 2 } }) };
    const t = try evalOne(a, f, .{ .cast = .{ .x = &lit_list, .to = .text } });
    try testing.expectEqualStrings("[1,2]", t.cell(0, "o").?.text);
    const g = try evalOne(a, f, .{ .cast = .{ .x = &lit_list, .to = .categorical } });
    try testing.expectEqualStrings("[1,2]", g.cell(0, "o").?.text);
}

test "mutation 2026-11-29: an element taken out of a list of zoned instants keeps the zone its schema declares (h1 249, the `.list` arm of zoneOf)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const lfx = @import("listfn.zig");
    const inner = try a.dupe(df.Column, &.{.{ .name = "", .type = .timestamp, .time_zone = "Europe/Prague" }});
    const lst = try lfx.makeList(a, &.{.{ .int = 1721044800 * 1_000_000 }});
    const cols = [_]df.Column{.{ .name = "l", .type = .list, .inner = inner }};
    const f = try st.mk(a, &cols, &.{&.{lst}});
    const l: Expr = .{ .col = "l" };
    // `coalesce` types its column from its parts' zone (`zoneOf`), so the zone of `list.first` decides it.
    for ([_]df.ListOp{ .first, .last, .min, .max }) |op| {
        const elem: Expr = .{ .list = .{ .x = &l, .op = op } };
        const parts = [_]Expr{ elem, elem };
        const g = try evalOne(a, f, .{ .coalesce = &parts });
        try testing.expectEqual(df.ColumnType.timestamp, g.columnType("o").?);
        try testing.expectEqualStrings("Europe/Prague", g.columns[g.columnIndex("o").?].time_zone.?);
    }
}

test "mutation 2026-11-28: a field of a struct keeps the zone of a timestamp it declares (the `.field` arm of zoneOf)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const lfx = @import("listfn.zig");
    const inner = try a.dupe(df.Column, &.{.{ .name = "t", .type = .timestamp, .time_zone = "Europe/Prague" }});
    const rec = try lfx.makeRecord(a, &.{"t"}, &.{.{ .int = 1721044800 * 1_000_000 }});
    const cols = [_]df.Column{.{ .name = "r", .type = .@"struct", .inner = inner }};
    const f = try st.mk(a, &cols, &.{&.{rec}});
    const r: Expr = .{ .col = "r" };
    const fld: Expr = .{ .field = .{ .x = &r, .name = "t" } };
    const parts = [_]Expr{ fld, fld };
    const g = try evalOne(a, f, .{ .coalesce = &parts });
    try testing.expectEqual(df.ColumnType.timestamp, g.columnType("o").?);
    const zi = g.columnIndex("o").?;
    try testing.expectEqualStrings("Europe/Prague", g.columns[zi].time_zone.?);
}

test "mutation 2026-11-28: schema widths: ~ of an Int8 is Int8; if_else of Int8 and Float32 is Float32; floor of a Float64 beside an Int8 is Float64 (h1 293 294 342)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{
        .{ .name = "c", .type = .bool },
        .{ .name = "k", .type = .int8 },
        .{ .name = "s", .type = .float32 },
        .{ .name = "d", .type = .float },
    };
    const f = try st.mk(a, &cols, &.{
        &.{ .{ .bool = true }, .{ .int = 7 }, .{ .float = 0.5 }, .{ .float = 1.5 } },
        &.{ .{ .bool = false }, .{ .int = 7 }, .{ .float = 0.5 }, .{ .float = 1.5 } },
    });
    const c: Expr = .{ .col = "c" };
    const k: Expr = .{ .col = "k" };
    const s: Expr = .{ .col = "s" };
    const d: Expr = .{ .col = "d" };
    const bn = try evalOne(a, f, .{ .unary = .{ .op = .bit_not, .x = &k } });
    try testing.expectEqual(df.ColumnType.int8, bn.columnType("o").?);
    try testing.expectEqual(@as(i64, -8), bn.cell(0, "o").?.int);
    // polars: when(c).then(Int8).otherwise(Float32) is Float32; one row per branch
    const ie = try evalOne(a, f, .{ .if_else = .{ .cond = &c, .then = &k, .otherwise = &s } });
    try testing.expectEqual(df.ColumnType.float32, ie.columnType("o").?);
    try testing.expectEqual(@as(f64, 7), ie.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, 0.5), ie.cell(1, "o").?.float);
    // the branches meet in Float64: every cell is a float, also where the Int8 branch is taken
    const fl: Expr = .{ .unary = .{ .op = .floor, .x = &d } };
    const all_true = try st.mk(a, &cols, &.{&.{ .{ .bool = true }, .{ .int = 7 }, .{ .float = 0.5 }, .{ .float = 1.5 } }});
    const fe = try evalOne(a, all_true, .{ .if_else = .{ .cond = &c, .then = &k, .otherwise = &fl } });
    try testing.expectEqual(df.ColumnType.float, fe.columnType("o").?);
}

/// An allocator that fills every fresh allocation with 0x01: memory the code forgot to initialise
/// is then wrong on every run, not zero by luck of a fresh page.
const Fill01 = struct {
    backing: std.mem.Allocator,

    fn allocator(p: *Fill01) std.mem.Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *Fill01 = @ptrCast(@alignCast(ctx));
        const r = p.backing.rawAlloc(len, alignment, ra) orelse return null;
        @memset(r[0..len], 0x01);
        return r;
    }
    fn resize(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) bool {
        const p: *Fill01 = @ptrCast(@alignCast(ctx));
        return p.backing.rawResize(m, alignment, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const p: *Fill01 = @ptrCast(@alignCast(ctx));
        return p.backing.rawRemap(m, alignment, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const p: *Fill01 = @ptrCast(@alignCast(ctx));
        p.backing.rawFree(m, alignment, ra);
    }
};

test "mutation 2026-11-28: list_eval over a list that is no column compiles with an initialised scope (h1 128)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fill: Fill01 = .{ .backing = arena.allocator() };
    const a = fill.allocator();
    const f = try txtFrame(arena.allocator(), &.{"a"});
    const lit_list: Expr = .{ .lit = try @import("listfn.zig").makeList(arena.allocator(), &.{ .{ .int = 1 }, .{ .int = 2 } }) };
    const el: Expr = .element;
    const body: Expr = .{ .element_op = .{ .x = &el, .op = .sum } };
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = .{ .list_eval = .{ .x = &lit_list, .body = &body } } }});
    const c0 = g.cell(0, "o").?;
    const v = if (c0 == .list) c0.list.get(0) else c0;
    try testing.expectEqual(@as(i64, 3), v.int);
}

test "mutation 2026-11-28: nested dt_replace leaves one value on the stack; ewm_cov starts at a row with both values; topN keeps width columns (h1 221 548 603)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]df.Column{.{ .name = "s", .type = .timestamp }};
    const f = try st.mk(a, &cols, &.{&.{.{ .int = 1721044800 * 1_000_000 }}});
    const s: Expr = .{ .col = "s" };
    const three: Expr = .{ .lit = .{ .int = 3 } };
    const rep: Expr = .{ .dt_replace = .{ .x = &s, .month = &three } };
    // 15 March 12:00 minus 15 July 12:00: 122 days
    const g = try evalOne(a, f, .{ .binary = .{ .op = .sub, .l = &rep, .r = &s } });
    try testing.expectEqual(@as(i64, -122 * 86400 * 1_000_000), g.cell(0, "o").?.int);

    const fc = [_]df.Column{ .{ .name = "x", .type = .float }, .{ .name = "y", .type = .float } };
    const h = try st.mk(a, &fc, &.{
        &.{ .{ .float = 1 }, .null },
        &.{ .{ .float = 2 }, .{ .float = 5 } },
        &.{ .{ .float = 4 }, .{ .float = 9 } },
        &.{ .{ .float = 8 }, .{ .float = 17 } },
    });
    const k = try df.window(a, h, .{ .value_col = "x", .out = "o", .op = .{ .ewm_cov = .{ .other = "y", .ewm = .{ .alpha = 0.5 } } } });
    // x and y rise together: a positive covariance
    try testing.expect(k.cell(3, "o").?.float > 0);

    const tc = [_]df.Column{ .{ .name = "l", .type = .text }, .{ .name = "v", .type = .float }, .{ .name = "c", .type = .int8 } };
    const rows = [_][]const Value{
        &.{ .{ .text = "a" }, .{ .float = 1 }, .{ .int = 10 } },
        &.{ .{ .text = "b" }, .{ .float = 2 }, .{ .int = 20 } },
        &.{ .{ .text = "c" }, .{ .float = 3 }, .{ .int = 30 } },
    };
    const t = try st.mk(a, &tc, &rows);
    const top = try df.topN(a, t, .{ .n = 1, .tail = .{ .label_col = "l", .label = "other", .value_col = "v" } });
    try testing.expectEqual(@as(usize, 2), top.len);
    try testing.expectEqualStrings("other", top.cell(1, "l").?.text);
    try testing.expect(top.cell(1, "c").? == .null);
    try testing.expectEqual(@as(i64, 10), top.cell(0, "c").?.int);
}

test "mutation 2026-11-28: a struct column declared by `type` keeps the inner columns of the source column (h1 336)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inner = try a.dupe(df.Column, &.{.{ .name = "k", .type = .int }});
    const cols = [_]df.Column{.{ .name = "r", .type = .@"struct", .inner = inner }};
    const f = try st.mk(a, &cols, &.{&.{.null}});
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = .{ .col = "r" }, .type = .@"struct" }});
    try testing.expectEqual(@as(usize, 1), g.columns[g.columnIndex("o").?].inner.len);
}
