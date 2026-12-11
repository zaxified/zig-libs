// SPDX-License-Identifier: MIT
//! Killing tests from the 2026-12-11 delta mutation of the map column (one per surviving
//! mutant class); expected values are polars 2.1's where polars answers.
const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const vm = @import("value.zig");
const fm = @import("frame.zig");
const ex = @import("expr.zig");
const lf = @import("listfn.zig");
const Frame = fm.Frame;
const Column = vm.Column;
const ColumnType = vm.ColumnType;
const Value = vm.Value;
const Expr = ex.Expr;

fn arena() std.heap.ArenaAllocator {
    return .init(testing.allocator);
}

const text_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .int } };
const text_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &text_fields }};
const float_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .float } };
const float_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &float_fields }};
const intkey_fields = [_]Column{ .{ .name = "key", .type = .int }, .{ .name = "value", .type = .int } };
const intkey_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &intkey_fields }};
/// A malformed declaration: one field, and three (the second a Float64).
const one_fields = [_]Column{.{ .name = "key", .type = .text }};
const one_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &one_fields }};
const three_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .float }, .{ .name = "z", .type = .int } };
const three_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &three_fields }};
const zero_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &.{} }};
const odd_fields = [_]Column{ .{ .name = "key", .type = .int }, .{ .name = "value", .type = .text }, .{ .name = "z", .type = .text } };
const odd_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &odd_fields }};

const doc =
    \\[{"k":1,"m":{"a":1,"b":2}},{"k":2,"m":null},{"k":3,"m":{}},{"k":4,"m":{"x":7}}]
;

fn fixture(a: std.mem.Allocator) !Frame {
    return df.readJson(a, doc, .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
}

/// k, a map `m`, a list `l` and an Array(2) `r`.
const both_doc =
    \\[{"k":1,"m":{"a":1,"b":2},"l":[1,2],"r":[3,4]},{"k":2,"m":null,"l":[5,6],"r":[7,8]},{"k":3,"m":{},"l":[],"r":[1,1]},{"k":4,"m":{"x":7},"l":null,"r":null}]
;

fn both(a: std.mem.Allocator) !Frame {
    return df.readJson(a, both_doc, .{ .types = &.{
        .{ .name = "m", .type = .map, .value_type = .int },
        .{ .name = "r", .type = .array, .array_width = 2 },
    } });
}

fn ptr(a: std.mem.Allocator, e: Expr) !*const Expr {
    const p = try a.create(Expr);
    p.* = e;
    return p;
}

fn col(a: std.mem.Allocator, name: []const u8) !*const Expr {
    return ptr(a, .{ .col = name });
}

fn mutate(a: std.mem.Allocator, f: Frame, e: Expr) !Frame {
    return ex.mutate(a, f, &.{.{ .out = "o", .expr = e }});
}

fn expectBad(a: std.mem.Allocator, f: Frame, e: Expr) !void {
    try testing.expectError(error.BadExpr, mutate(a, f, e));
}

/// `k > 2`.
fn gt2(a: std.mem.Allocator) !*const Expr {
    return ptr(a, .{ .binary = .{ .op = .gt, .l = try col(a, "k"), .r = try ptr(a, .{ .lit = .{ .int = 2 } }) } });
}

fn expectInts(f: Frame, name: []const u8, want: []const ?i64) !void {
    try testing.expectEqual(want.len, f.len);
    for (want, 0..) |w, r| {
        const g = f.cell(r, name).?;
        errdefer std.debug.print("row {d}: want {any}, got {any}\n", .{ r, w, g });
        if (w) |x| {
            try testing.expect(g == .int);
            try testing.expectEqual(x, g.int);
        } else try testing.expect(g == .null);
    }
}

fn expectBools(f: Frame, name: []const u8, want: []const ?bool) !void {
    for (want, 0..) |w, r| {
        const g = f.cell(r, name).?;
        errdefer std.debug.print("row {d}: want {any}, got {any}\n", .{ r, w, g });
        if (w) |x| {
            try testing.expect(g == .bool);
            try testing.expectEqual(x, g.bool);
        } else try testing.expect(g == .null);
    }
}

/// One entry `key -> value` per row, the declaration `entries` whatever the storage is.
fn declared(a: std.mem.Allocator, entries: []const Column, keys_in: []const Value, vals_in: []const Value) !Frame {
    const cols = try a.alloc(Column, 1);
    cols[0] = .{ .name = "m", .type = .map, .inner = entries };
    const data = try a.alloc(fm.ColumnData, 1);
    const ends = try a.alloc(u32, keys_in.len);
    for (ends, 0..) |*e, i| e.* = @intCast(i + 1);
    data[0] = try fm.mapStorage(a, ends, null, keys_in, vals_in);
    return .{ .columns = cols, .data = data, .len = keys_in.len };
}

fn withInner(a: std.mem.Allocator, f: Frame, name: []const u8, inner: []const Column) !Frame {
    const cols = try a.dupe(Column, f.columns);
    cols[f.columnIndex(name).?].inner = inner;
    var g = f;
    g.columns = cols;
    return g;
}

// ── a list function over a map, operand by operand ──────────────────────────

// kills mutants 190, 191, 192, 193, 194, 196, 197
test "map: a list function refuses a map in ANY of its operands (polars: list operation, got Map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try both(a);
    const m = try col(a, "m");
    const l = try col(a, "l");
    try expectBad(a, f, .{ .list_dot = .{ .l = m, .r = l } });
    try expectBad(a, f, .{ .list_dot = .{ .l = l, .r = m } });
    try expectBad(a, f, .{ .list_set = .{ .x = m, .y = l, .op = .@"union" } });
    try expectBad(a, f, .{ .list_set = .{ .x = l, .y = m, .op = .@"union" } });
    try expectBad(a, f, .{ .list_gather = .{ .x = m, .idx = l } });
    try expectBad(a, f, .{ .list_sample = .{ .x = m, .n = 1 } });
    try expectBad(a, f, .{ .list_eval = .{ .x = m, .body = try ptr(a, .element) } });
    try expectBad(a, f, .{ .list_filter = .{ .x = m, .pred = try ptr(a, .{ .lit = .{ .bool = true } }) } });
    // the same functions over a list stay fine
    _ = try mutate(a, f, .{ .list_dot = .{ .l = l, .r = l } });
    _ = try mutate(a, f, .{ .list_set = .{ .x = l, .y = l, .op = .@"union" } });
}

// ── a map through a branch of if_else ───────────────────────────────────────

// kills mutants 172, 173, 275, 276, 277, 278
test "map: a map in one branch of if_else is a map (list functions refuse it, map functions take it, concat_arr refuses it)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try both(a);
    const m = try col(a, "m");
    const nul = try ptr(a, .{ .lit = .null });
    const cond = try gt2(a);
    const then_map = try ptr(a, .{ .if_else = .{ .cond = cond, .then = m, .otherwise = nul } });
    const else_map = try ptr(a, .{ .if_else = .{ .cond = cond, .then = nul, .otherwise = m } });
    try expectBad(a, f, .{ .list = .{ .x = then_map, .op = .len } });
    try expectBad(a, f, .{ .list = .{ .x = else_map, .op = .len } });
    // `if k > 2 then m else null` and its mirror are maps: map.len reads them
    const n1 = try mutate(a, f, .{ .map_len = .{ .x = then_map } });
    try expectInts(n1, "o", &.{ null, null, 0, 1 });
    const n2 = try mutate(a, f, .{ .map_len = .{ .x = else_map } });
    try expectInts(n2, "o", &.{ 2, null, null, null });
    // a map is no scalar part of an array
    const p1 = [_]Expr{then_map.*};
    try expectBad(a, f, .{ .concat_arr = &p1 });
    const p2 = [_]Expr{else_map.*};
    try expectBad(a, f, .{ .concat_arr = &p2 });
}

// ── what the schema says a map expression is: not a scalar part of an array ─

fn listOfMaps(a: std.mem.Allocator) !Frame {
    const base = try fixture(a);
    const outer = try lf.makeList(a, &.{ base.cell(0, "m").?, base.cell(3, "m").? });
    const cols = try a.alloc(Column, 1);
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .map, .inner = &text_entries }});
    cols[0] = .{ .name = "lm", .type = .list, .inner = el };
    const data = try a.alloc(fm.ColumnData, 1);
    data[0] = try fm.columnFromCells(a, &.{outer});
    return .{ .columns = cols, .data = data, .len = 1 };
}

/// `mm`: a map whose value type is a map.
fn mapOfMaps(a: std.mem.Allocator) !Frame {
    const base = try fixture(a);
    const fields = try a.dupe(Column, &.{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .map, .inner = &text_entries } });
    const entries = try a.dupe(Column, &.{.{ .name = "", .type = .@"struct", .inner = fields }});
    return declared(a, entries, &.{.{ .text = "k" }}, &.{base.cell(0, "m").?});
}

// kills mutants 269, 273, 283, 286, 288
test "map: concat_arr refuses a map column, a cast to a map and the lists map.keys/values/entries give" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const m = try col(a, "m");
    const cast_map: Expr = .{ .cast = .{ .x = m, .to = .map } };
    const keys: Expr = .{ .map_keys = .{ .x = m } };
    const values: Expr = .{ .map_values = .{ .x = m } };
    const entries: Expr = .{ .map_entries = .{ .x = m } };
    for ([_]Expr{ m.*, cast_map, keys, values, entries }) |part| {
        const parts = [_]Expr{part};
        try expectBad(a, f, .{ .concat_arr = &parts });
    }
}

// kills mutants 295, 296
test "map: the element of a list of maps is a map (map functions take it, concat_arr refuses it)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try listOfMaps(a);
    const first = try ptr(a, .{ .list = .{ .x = try col(a, "lm"), .op = .first } });
    const n = try mutate(a, f, .{ .map_len = .{ .x = first } });
    try expectInts(n, "o", &.{2});
    const parts = [_]Expr{first.*};
    try expectBad(a, f, .{ .concat_arr = &parts });
    // and a list function over it is refused as over any map
    try expectBad(a, f, .{ .list = .{ .x = first, .op = .len } });
}

// kills mutants 289, 290, 291
test "map: map.get over a map of maps is a map (a list function and concat_arr refuse it)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try mapOfMaps(a);
    const g = try ptr(a, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "k" } } });
    const n = try mutate(a, f, .{ .map_len = .{ .x = g } });
    try expectInts(n, "o", &.{2});
    try expectBad(a, f, .{ .list = .{ .x = g, .op = .len } });
    const parts = [_]Expr{g.*};
    try expectBad(a, f, .{ .concat_arr = &parts });
}

// kills mutant 292
test "map: a map struct field is a map for concat_arr too" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const fields = try a.dupe(ex.NamedExpr, &.{.{ .name = "m", .x = .{ .col = "m" } }});
    var s = try ex.mutate(a, f, &.{.{ .out = "s", .expr = .{ .struct_of = fields } }});
    const scols = try a.dupe(Column, s.columns);
    scols[s.columnIndex("s").?].inner = try a.dupe(Column, &.{.{ .name = "m", .type = .map, .inner = &text_entries }});
    s.columns = scols;
    const fld: Expr = .{ .field = .{ .x = try col(a, "s"), .name = "m" } };
    const parts = [_]Expr{fld};
    try expectBad(a, s, .{ .concat_arr = &parts });
}

// ── cast to a map ───────────────────────────────────────────────────────────

// kills mutants 181 (and 200 for map.len below)
test "map: an array is no map and no map operand, however the expression reaches it" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try both(a);
    const r = try col(a, "r");
    const arr_branch = try ptr(a, .{ .if_else = .{ .cond = try gt2(a), .then = r, .otherwise = r } });
    try expectBad(a, f, .{ .cast = .{ .x = arr_branch, .to = .map } });
    try expectBad(a, f, .{ .map_len = .{ .x = arr_branch } });
    try expectBad(a, f, .{ .map_keys = .{ .x = arr_branch } });
    // an Array that is the result of an array function
    const sorted = try ptr(a, .{ .arr = .{ .x = r, .op = .{ .sort = .{} } } });
    try expectBad(a, f, .{ .cast = .{ .x = sorted, .to = .map } });
}

// kills mutant 202
test "map: map.len reads a cell the schema does not type (a literal map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const n = try mutate(a, f, .{ .map_len = .{ .x = try ptr(a, .{ .lit = f.cell(0, "m").? }) } });
    try expectInts(n, "o", &.{ 2, 2, 2, 2 });
}

const dup_doc =
    \\[{"l":[{"key":"a","value":1},{"key":"b","value":2},{"key":"a","value":3}]}]
;

// kills mutants 185, 220, 254
test "map cast expr: a list with a repeated key keeps the last value at the first position; a map keeps its repeats" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, dup_doc, .{});
    const g = try mutate(a, f, .{ .cast = .{ .x = try col(a, "l"), .to = .map } });
    const c = g.cell(0, "o").?;
    try testing.expectEqual(@as(usize, 2), c.list.len());
    try testing.expectEqualStrings("a", c.list.get(0).record.get(0).text);
    try testing.expectEqual(@as(i64, 3), c.list.get(0).record.get(1).int);
    try testing.expectEqualStrings("b", c.list.get(1).record.get(0).text);
    try testing.expectEqual(@as(i64, 2), c.list.get(1).record.get(1).int);
    // a map that stores the repeat (an Arrow map) is cast to the same map type untouched
    const ks = [_]Value{ .{ .text = "a" }, .{ .text = "b" }, .{ .text = "a" } };
    const vs = [_]Value{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 } };
    const cols = try a.dupe(Column, &.{.{ .name = "m", .type = .map, .inner = &text_entries }});
    const stored: Frame = .{ .columns = cols, .data = try a.dupe(fm.ColumnData, &.{try fm.mapStorage(a, &.{3}, null, &ks, &vs)}), .len = 1 };
    const h = try mutate(a, stored, .{ .cast = .{ .x = try col(a, "m"), .to = .map } });
    const e = h.cell(0, "o").?;
    try testing.expectEqual(@as(usize, 3), e.list.len());
    try testing.expectEqual(@as(i64, 1), e.list.get(0).record.get(1).int);
    try testing.expectEqual(@as(i64, 3), e.list.get(2).record.get(1).int);
}

// kills mutants 263, 268 (the key set grows past several rehashes, its keys must stay what they were)
test "map cast expr: 64 distinct keys and two repeats of earlier ones are 64 entries, the repeats' values last" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    var txt: std.ArrayList(u8) = .empty;
    try txt.appendSlice(a, "[{\"l\":[");
    for (0..64) |i| try txt.print(a, "{s}{{\"key\":\"k{d:0>2}\",\"value\":{d}}}", .{ if (i == 0) "" else ",", i, i });
    try txt.appendSlice(a, ",{\"key\":\"k00\",\"value\":100},{\"key\":\"k10\",\"value\":101}]}]");
    const f = try df.readJson(a, txt.items, .{});
    const g = try mutate(a, f, .{ .cast = .{ .x = try col(a, "l"), .to = .map } });
    const c = g.cell(0, "o").?;
    try testing.expectEqual(@as(usize, 64), c.list.len());
    for (0..64) |i| {
        const r = c.list.get(i).record;
        var want: [3]u8 = undefined;
        _ = try std.fmt.bufPrint(&want, "k{d:0>2}", .{i});
        try testing.expectEqualStrings(&want, r.get(0).text);
        const v: i64 = if (i == 0) 100 else if (i == 10) 101 else @intCast(i);
        try testing.expectEqual(v, r.get(1).int);
    }
}

// kills mutants 224, 225
test "map cast expr: a declared entries column that is no key/value pair is ignored, the values keep their type" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const decls = [_][]const Column{ &one_entries, &three_entries, &zero_entries };
    for (decls) |decl| {
        const g = try mutate(a, f, .{ .cast = .{ .x = try col(a, "m"), .to = .map, .inner = decl } });
        const c = g.cell(0, "o").?;
        try testing.expectEqual(@as(usize, 2), c.list.len());
        try testing.expect(c.list.get(1).record.get(1) == .int);
        try testing.expectEqual(@as(i64, 2), c.list.get(1).record.get(1).int);
    }
}

// kills mutant 231
test "map cast expr: a list whose schema is not declared takes the declared value type" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f0 = try df.readJson(a, "[{\"l\":[{\"key\":\"a\",\"value\":1},{\"key\":\"b\",\"value\":2}]}]", .{});
    const f = try withInner(a, f0, "l", &.{});
    const g = try mutate(a, f, .{ .cast = .{ .x = try col(a, "l"), .to = .map, .inner = &float_entries } });
    const c = g.cell(0, "o").?;
    try testing.expectEqual(@as(usize, 2), c.list.len());
    try testing.expect(c.list.get(0).record.get(1) == .float);
    try testing.expectEqual(@as(f64, 2.0), c.list.get(1).record.get(1).float);
}

// kills mutant 272
test "map: map.get over a cast to a map keeps the source's key type (an int key is refused on text keys)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const cm = try ptr(a, .{ .cast = .{ .x = try col(a, "m"), .to = .map } });
    try expectBad(a, f, .{ .map_get = .{ .x = cm, .key = .{ .int = 1 } } });
    const ok = try mutate(a, f, .{ .map_get = .{ .x = cm, .key = .{ .text = "a" } } });
    try expectInts(ok, "o", &.{ 1, null, null, null });
}

// ── concat_list of maps ─────────────────────────────────────────────────────

// kills mutant 222, 294 (cast of its result to text is what the cells say)
test "map: a function after concat_list of maps finds the stack as it was" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const parts = try a.dupe(Expr, &.{ .{ .col = "m" }, .{ .col = "m" } });
    const cl = try ptr(a, .{ .concat_list = parts });
    const n = try mutate(a, f, .{ .list = .{ .x = cl, .op = .len } });
    try expectInts(n, "o", &.{ 2, 2, 2, 2 });
    const first = try mutate(a, f, .{ .map_len = .{ .x = try ptr(a, .{ .list = .{ .x = cl, .op = .first } }) } });
    try expectInts(first, "o", &.{ 2, null, 0, 1 });
    const t = try mutate(a, f, .{ .cast = .{ .x = cl, .to = .text } });
    try testing.expect(t.cell(0, "o").? == .text);
    try testing.expect(std.mem.find(u8, t.cell(0, "o").?.text, "\"a\"") != null);
}

// ── map.get / map.contains_key key against the declared key type ────────────

// kills mutants 236, 237, 238, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249
test "map: a key of the kind the declared key column holds is accepted (text for categorical/date/binary, int for time types, ...)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const lk = (try fixture(a)).cell(0, "m").?;
    const Case = struct { kt: ColumnType, key: Value };
    const cases = [_]Case{
        .{ .kt = .categorical, .key = .{ .text = "a" } },
        .{ .kt = .date, .key = .{ .text = "a" } },
        .{ .kt = .binary, .key = .{ .text = "a" } },
        .{ .kt = .timestamp, .key = .{ .int = 1 } },
        .{ .kt = .duration, .key = .{ .int = 1 } },
        .{ .kt = .time, .key = .{ .int = 1 } },
        .{ .kt = .float, .key = .{ .float = 1.5 } },
        .{ .kt = .decimal, .key = .{ .decimal = 5 } },
        .{ .kt = .bool, .key = .{ .bool = true } },
        .{ .kt = .list, .key = lk },
        .{ .kt = .@"struct", .key = lk },
        .{ .kt = .array, .key = lk },
        .{ .kt = .map, .key = lk },
    };
    for (cases) |c| {
        errdefer std.debug.print("key type {s}\n", .{@tagName(c.kt)});
        const fields = try a.dupe(Column, &.{ .{ .name = "key", .type = c.kt }, .{ .name = "value", .type = .int } });
        const entries = try a.dupe(Column, &.{.{ .name = "", .type = .@"struct", .inner = fields }});
        const f = try declared(a, entries, &.{.{ .text = "x" }}, &.{.{ .int = 1 }});
        const g = try mutate(a, f, .{ .map_contains_key = .{ .x = try col(a, "m"), .key = c.key } });
        try testing.expect(g.cell(0, "o").? == .bool);
    }
}

// kills mutants 233, 234
test "map: a map with no declared entries, or entries that are no key/value pair, looks any key up by its cells" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const decls = [_][]const Column{ &.{}, &zero_entries, &odd_entries, &one_entries };
    for (decls) |decl| {
        const g = try withInner(a, f, "m", decl);
        const c = try mutate(a, g, .{ .map_contains_key = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
        try expectBools(c, "o", &.{ true, null, false, false });
        const v = try mutate(a, g, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
        try expectInts(v, "o", &.{ 1, null, null, null });
    }
}

// ── the type map.get gives ──────────────────────────────────────────────────

// kills mutants 210, 302
test "map: map.get of a value declared Int8 is Int8; a stored cell outside Int8 is null before it is computed with" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const fields = try a.dupe(Column, &.{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .int8 } });
    const entries = try a.dupe(Column, &.{.{ .name = "", .type = .@"struct", .inner = fields }});
    const f = try declared(a, entries, &.{ .{ .text = "a" }, .{ .text = "a" } }, &.{ .{ .int = 300 }, .{ .int = 5 } });
    const g = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
    try testing.expectEqual(ColumnType.int8, g.columns[g.columnIndex("o").?].type);
    try expectInts(g, "o", &.{ null, 5 });
    // 300 is no Int8: the product is null, not 300 * 0
    const get = try ptr(a, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
    const h = try mutate(a, f, .{ .binary = .{ .op = .mul, .l = get, .r = try ptr(a, .{ .lit = .{ .int = 0 } }) } });
    try expectInts(h, "o", &.{ null, 0 });
}

// kills mutants 297, 298
test "map: map.get of a zoned timestamp value is that timestamp column, zone kept" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const fields = try a.dupe(Column, &.{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .timestamp, .time_zone = "UTC" } });
    const entries = try a.dupe(Column, &.{.{ .name = "", .type = .@"struct", .inner = fields }});
    const f = try declared(a, entries, &.{.{ .text = "a" }}, &.{.{ .int = 86_400_000_000 }});
    const g = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
    const c = g.columns[g.columnIndex("o").?];
    try testing.expectEqual(ColumnType.timestamp, c.type);
    try testing.expectEqualStrings("UTC", c.time_zone.?);
}

// ── mutate: a column the schema says is a map ───────────────────────────────

fn allNullMap(a: std.mem.Allocator) !Frame {
    const cols = try a.alloc(Column, 1);
    cols[0] = .{ .name = "m", .type = .map, .inner = &text_entries };
    const data = try a.alloc(fm.ColumnData, 1);
    data[0] = .nulls;
    return .{ .columns = cols, .data = data, .len = 2 };
}

// kills mutants 305, 306, 308
test "map mutate: a map column with no cell stays a map column with its declaration, by schema or by type" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try allNullMap(a);
    const by_schema = try mutate(a, f, .{ .col = "m" });
    try testing.expectEqual(ColumnType.map, by_schema.columns[by_schema.columnIndex("o").?].type);
    try testing.expect(by_schema.columns[by_schema.columnIndex("o").?].mapKey() != null);
    const by_type = try ex.mutate(a, f, &.{.{ .out = "o", .expr = .{ .col = "m" }, .type = .map }});
    try testing.expectEqual(ColumnType.map, by_type.columns[by_type.columnIndex("o").?].type);
    try testing.expect(by_type.columns[by_type.columnIndex("o").?].mapKey() != null);
    try testing.expect(fm.mapsConform(by_type));
}

// kills mutant 307
test "map mutate: a branch of a map and a branch of an array is no column of either" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, "[{\"k\":1,\"m\":{\"a\":1,\"b\":2},\"r\":[1,2]},{\"k\":2,\"m\":{\"c\":3,\"d\":4},\"r\":[5,6]}]", .{ .types = &.{
        .{ .name = "m", .type = .map, .value_type = .int },
        .{ .name = "r", .type = .array, .array_width = 2 },
    } });
    const cond1: Expr = .{ .if_else = .{ .cond = try ptr(a, .{ .binary = .{ .op = .gt, .l = try col(a, "k"), .r = try ptr(a, .{ .lit = .{ .int = 1 } }) } }), .then = try col(a, "m"), .otherwise = try col(a, "r") } };
    try expectBad(a, f, cond1);
}

// kills mutant 263 (268 is equivalent: `ListColumn.at` clamps the end to the storage) (the deduplicated cell holds exactly its distinct keys, at the
// position of their first appearance, with the last value)
test "castMapCell with dedup: a repeated key leaves one entry, the cell's length is the distinct keys" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const ks = [_]Value{ .{ .text = "a" }, .{ .text = "b" }, .{ .text = "a" }, .{ .text = "c" }, .{ .text = "b" } };
    const vs = [_]Value{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .{ .int = 4 }, .{ .int = 5 } };
    const st = try fm.mapStorage(a, &.{5}, null, &ks, &vs);
    const got = try ex.castMapCell(a, .{ .list = st.list.at(0).? }, null, true);
    try testing.expectEqual(@as(usize, 3), got.list.len());
    const want_k = [_][]const u8{ "a", "b", "c" };
    const want_v = [_]i64{ 3, 5, 4 };
    for (0..3) |i| {
        try testing.expectEqualStrings(want_k[i], got.list.get(i).record.get(0).text);
        try testing.expectEqual(want_v[i], got.list.get(i).record.get(1).int);
    }
}

// kills mutant 294 (a map part must not make the entries struct the element of the result: the
// element is the map itself, declared as one since 2026-12-11)
test "map: concat_list of map columns declares the map as the element (not the entries struct)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const parts = try a.dupe(Expr, &.{ .{ .col = "m" }, .{ .col = "m" } });
    const g = try mutate(a, f, .{ .concat_list = parts });
    const c = g.columns[g.columnIndex("o").?];
    try testing.expectEqual(ColumnType.list, c.type);
    try testing.expectEqual(@as(usize, 1), c.inner.len);
    try testing.expectEqual(ColumnType.map, c.inner[0].type);
}
