// SPDX-License-Identifier: MIT
//! Replay of `oracle2l_vectors.json` (`tools/oracle2l.py`, polars 2.2.0): character offsets of
//! `str.find` / `str.find_many`, byte offsets of `bin.find` / `bin.find_many`, and
//! `replace` / `replace_all` with the pattern and the value from expressions.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const fm = @import("frame.zig");
const vm = @import("value.zig");

const Value = vm.Value;
const Frame = df.Frame;
const Column = df.Column;
const Expr = df.Expr;
const J = std.json.Value;

fn cellOf(j: J) Value {
    return switch (j) {
        .string => |s| .{ .text = s },
        else => .null,
    };
}

/// A frame of text columns `s`, `p`, `v` (those the case has), `len` rows.
fn frameOf(a: std.mem.Allocator, c: J, types: df.ColumnType) !Frame {
    var cols: std.ArrayList(Column) = .empty;
    var data: std.ArrayList(fm.ColumnData) = .empty;
    var len: usize = 0;
    for ([_][]const u8{ "s", "p", "v" }) |name| {
        const xs = (c.object.get(name) orelse continue).array.items;
        const cells = try a.alloc(Value, xs.len);
        for (cells, xs) |*v, x| v.* = cellOf(x);
        try cols.append(a, .{ .name = name, .type = if (std.mem.eql(u8, name, "s")) types else .text });
        try data.append(a, try fm.columnFromCells(a, cells));
        len = xs.len;
    }
    return .{ .columns = cols.items, .data = data.items, .len = len };
}

fn flag(c: J, k: []const u8) bool {
    const v = c.object.get(k) orelse return false;
    return v == .bool and v.bool;
}

fn strs(a: std.mem.Allocator, c: J, k: []const u8) ![]const []const u8 {
    const xs = c.object.get(k).?.array.items;
    const out = try a.alloc([]const u8, xs.len);
    for (out, xs) |*o, x| o.* = x.string;
    return out;
}

fn matches(want: J, got: Value) bool {
    return switch (want) {
        .null => got == .null,
        .integer => |i| got == .int and got.int == i,
        .string => |s| got == .text and std.mem.eql(u8, got.text, s),
        .array => |xs| blk: {
            if (got != .list or got.list.len() != xs.items.len) break :blk false;
            for (xs.items, 0..) |w, i| if (!matches(w, got.list.get(i))) break :blk false;
            break :blk true;
        },
        else => false,
    };
}

var fails: usize = 0;

fn replay(a: std.mem.Allocator, c: J) !void {
    const id = c.object.get("id").?.string;
    const op = c.object.get("op").?.string;
    const is = struct {
        fn f(x: []const u8, y: []const u8) bool {
            return std.mem.eql(u8, x, y);
        }
    }.f;
    const binary = std.mem.startsWith(u8, op, "bin_");
    const f = try frameOf(a, c, if (binary) .binary else .text);
    const s = try a.create(Expr);
    s.* = .{ .col = "s" };
    var exprs: [2]Expr = undefined;
    var n: usize = 1;
    if (is(op, "find")) {
        const pat = c.object.get("pattern").?.string;
        exprs[0] = .{ .find_regex = .{ .x = s, .pattern = pat, .literal = flag(c, "literal") } };
        if (flag(c, "literal")) {
            // The literal `find` operator gives the same offsets.
            const lit = try a.create(Expr);
            lit.* = .{ .lit = .{ .text = pat } };
            exprs[1] = .{ .binary = .{ .op = .find, .l = s, .r = lit } };
            n = 2;
        }
    } else if (is(op, "bin_find")) {
        exprs[0] = .{ .bin = .{ .x = s, .op = .{ .find = c.object.get("pattern").?.string } } };
    } else if (is(op, "find_many")) {
        exprs[0] = .{ .find_many = .{ .x = s, .patterns = try strs(a, c, "patterns"), .ascii_case_insensitive = flag(c, "ascii_case_insensitive"), .overlapping = flag(c, "overlapping"), .leftmost = flag(c, "leftmost") } };
    } else if (is(op, "bin_find_many")) {
        exprs[0] = .{ .bin = .{ .x = s, .op = .{ .find_many = .{ .patterns = try strs(a, c, "patterns"), .ascii_case_insensitive = flag(c, "ascii_case_insensitive"), .overlapping = flag(c, "overlapping"), .leftmost = flag(c, "leftmost") } } } };
    } else {
        const p = try a.create(Expr);
        p.* = if (is(op, "replace_const_p")) .{ .lit = .{ .text = c.object.get("pattern").?.string } } else .{ .col = "p" };
        const v = try a.create(Expr);
        v.* = if (is(op, "replace_const_v")) .{ .lit = .{ .text = c.object.get("value").?.string } } else .{ .col = "v" };
        const nv = c.object.get("n").?;
        exprs[0] = .{ .replace_expr = .{ .x = s, .pattern = p, .value = v, .all = flag(c, "all"), .literal = flag(c, "literal"), .n = if (nv == .null) null else @intCast(nv.integer) } };
    }
    for (exprs[0..n]) |e| {
        const res = df.mutate(a, f, &.{.{ .out = "o", .expr = e }});
        const err = c.object.get("error").?;
        if (err != .null) {
            const want: anyerror = if (is(err.string, "null_value")) error.BadExpr else error.BadPattern;
            if (res) |_| {
                fails += 1;
                std.debug.print("MISMATCH {s}: answered, want {s}\n", .{ id, err.string });
            } else |got| try testing.expectEqual(want, got);
            continue;
        }
        const out = try res;
        const col = out.series("o") orelse return error.TestExpectedEqual;
        for (c.object.get("expect").?.array.items, 0..) |w, i| {
            if (!matches(w, col.get(i))) {
                fails += 1;
                std.debug.print("MISMATCH {s} row {d}: got {any}, want {any}\n", .{ id, i, col.get(i), w });
            }
        }
    }
}

test "polars 2.2.0: find offsets and replace from expressions" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const doc = try std.json.parseFromSliceLeaky(J, a, @embedFile("oracle2l_vectors.json"), .{});
    const cases = doc.object.get("cases").?.array.items;
    try testing.expectEqual(@as(usize, 494), cases.len);
    fails = 0;
    var skipped: usize = 0;
    for (cases) |c| {
        const op = c.object.get("op").?.string;
        // Without `-Ddataframe-regex` a regex is `BadPattern`; `knobs_test.zig` covers that.
        if (!@import("knobs.zig").regex_enabled and (std.mem.eql(u8, op, "find") or !flag(c, "literal") and std.mem.startsWith(u8, op, "replace"))) {
            skipped += 1;
            continue;
        }
        try replay(a, c);
    }
    try testing.expectEqual(@as(usize, 0), fails);
    if (@import("knobs.zig").regex_enabled) try testing.expectEqual(@as(usize, 0), skipped);
}
