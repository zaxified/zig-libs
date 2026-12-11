// SPDX-License-Identifier: MIT
//! The map column (`ColumnType.map`, polars `Map(K, V)`, Arrow `map`): a list of `{key, value}`
//! records per row, entries kept in order, a repeated key stored, no null key. Casts with the
//! list of its entries, the `map` namespace, JSON read and write, display, the verbs that keep
//! the type, and what polars refuses. Expected values are polars 2.1's (`probe_step1.py` in
//! the campaign notes, answers in `probe_step1.out`); a line that differs says so and why.
const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const vm = @import("value.zig");
const fm = @import("frame.zig");
const ex = @import("expr.zig");
const verbs = @import("verbs.zig");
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
const int_fields = [_]Column{ .{ .name = "key", .type = .int }, .{ .name = "value", .type = .text } };
const int_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &int_fields }};
const float_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .float } };
const float_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &float_fields }};
const intkey_fields = [_]Column{ .{ .name = "key", .type = .int }, .{ .name = "value", .type = .int } };
const intkey_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &intkey_fields }};

/// polars: `pl.DataFrame({"k": [1,2,3,4], "m": [{"a":1,"b":2}, None, {}, {"x":7}]}, schema Map(String, Int64))`.
const doc =
    \\[{"k":1,"m":{"a":1,"b":2}},{"k":2,"m":null},{"k":3,"m":{}},{"k":4,"m":{"x":7}}]
;

fn fixture(a: std.mem.Allocator) !Frame {
    return df.readJson(a, doc, .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
}

/// polars `pl.from_arrow` of `[[("a",1),("b",2),("a",3)], [("z",None)], None]`: a repeated key and a
/// null value, in storage of its own.
fn dupFrame(a: std.mem.Allocator) !Frame {
    const ks = [_]Value{ .{ .text = "a" }, .{ .text = "b" }, .{ .text = "a" }, .{ .text = "z" } };
    const vs = [_]Value{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .null };
    const valid = try a.alloc(u64, 1);
    valid[0] = 0b011;
    const cols = try a.alloc(Column, 1);
    cols[0] = .{ .name = "m", .type = .map, .inner = &text_entries };
    const data = try a.alloc(fm.ColumnData, 1);
    data[0] = try fm.mapStorage(a, &.{ 3, 4, 4 }, valid, &ks, &vs);
    return .{ .columns = cols, .data = data, .len = 3 };
}

/// `{1: "x", 2: "y"}`, null, `{}`: a map with int keys and text values.
fn intKeyFrame(a: std.mem.Allocator) !Frame {
    const ks = [_]Value{ .{ .int = 1 }, .{ .int = 2 } };
    const vs = [_]Value{ .{ .text = "x" }, .{ .text = "y" } };
    const valid = try a.alloc(u64, 1);
    valid[0] = 0b101;
    const cols = try a.alloc(Column, 1);
    cols[0] = .{ .name = "m", .type = .map, .inner = &int_entries };
    const data = try a.alloc(fm.ColumnData, 1);
    data[0] = try fm.mapStorage(a, &.{ 2, 2, 2 }, valid, &ks, &vs);
    return .{ .columns = cols, .data = data, .len = 3 };
}

fn col(a: std.mem.Allocator, name: []const u8) !*const Expr {
    const p = try a.create(Expr);
    p.* = .{ .col = name };
    return p;
}

fn mutate(a: std.mem.Allocator, f: Frame, e: Expr) !Frame {
    return ex.mutate(a, f, &.{.{ .out = "o", .expr = e }});
}

fn typeOf(f: Frame, name: []const u8) ColumnType {
    return f.columnType(name).?;
}

const Entry = struct { k: []const u8, v: ?i64 };

/// A map cell against `want`; `null` as a whole for a null cell.
fn expectMap(v: Value, want: ?[]const Entry) !void {
    const w = want orelse return try testing.expect(v == .null);
    try testing.expect(v == .list);
    errdefer std.debug.print("got a map of {d} entries\n", .{v.list.len()});
    try testing.expectEqual(w.len, v.list.len());
    for (w, 0..) |e, i| {
        const r = v.list.get(i);
        try testing.expect(r == .record);
        const k = r.record.get(0);
        try testing.expect(k == .text);
        try testing.expectEqualStrings(e.k, k.text);
        const x = r.record.get(1);
        if (e.v) |n| {
            try testing.expect(x == .int);
            try testing.expectEqual(n, x.int);
        } else try testing.expect(x == .null);
    }
}

/// A list of texts against `want`; `null` as a whole for a null cell.
fn expectTexts(v: Value, want: ?[]const []const u8) !void {
    const w = want orelse return try testing.expect(v == .null);
    try testing.expect(v == .list);
    try testing.expectEqual(w.len, v.list.len());
    for (w, 0..) |s, i| {
        const e = v.list.get(i);
        try testing.expect(e == .text);
        try testing.expectEqualStrings(s, e.text);
    }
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

fn json(a: std.mem.Allocator, f: Frame) ![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeJson(&aw.writer, f, .records);
    return aw.written();
}

// ── the type: JSON read and write, display ──────────────────────────────────

test "map: readJson with a map type reads each object as its entries in document order (polars read_json schema Map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    try testing.expectEqual(ColumnType.map, typeOf(f, "m"));
    try testing.expect(fm.mapsConform(f));
    try testing.expectEqual(ColumnType.text, f.columns[1].mapKey().?.type);
    try testing.expectEqual(ColumnType.int, f.columns[1].mapValue().?.type);
    try expectMap(f.cell(0, "m").?, &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 } });
    try expectMap(f.cell(1, "m").?, null);
    try expectMap(f.cell(2, "m").?, &.{});
    try expectMap(f.cell(3, "m").?, &.{.{ .k = "x", .v = 7 }});
    // a value type left out reads each value by its own kind
    const free = try df.readJson(a, "[{\"m\":{\"a\":1,\"b\":2.5,\"c\":null}}]", .{ .types = &.{.{ .name = "m", .type = .map }} });
    try testing.expect(fm.mapsConform(free));
    const c = free.cell(0, "m").?;
    try testing.expectEqual(@as(usize, 3), c.list.len());
    try testing.expect(c.list.get(1).record.get(1) == .float);
}

test "map: a repeated key in a JSON object is read once, the last value (polars {'x': 2}); the default policy refuses it" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const text = "[{\"m\":{\"x\":1,\"y\":5,\"x\":2}}]";
    const types = [_]df.TypeOverride{.{ .name = "m", .type = .map, .value_type = .int }};
    // the module's one duplicate-key policy applies to the document: `.reject` unless asked
    try testing.expectError(error.BadJson, df.readJson(a, text, .{ .types = &types }));
    const f = try df.readJson(a, text, .{ .types = &types, .duplicate_keys = .last });
    try expectMap(f.cell(0, "m").?, &.{ .{ .k = "x", .v = 2 }, .{ .k = "y", .v = 5 } });
    // a cell that is no object, and a value that is no int
    try testing.expectError(error.BadValue, df.readJson(a, "[{\"m\":[1]}]", .{ .types = &types }));
    try testing.expectError(error.BadValue, df.readJson(a, "[{\"m\":5}]", .{ .types = &types }));
    try testing.expectError(error.BadValue, df.readJson(a, "[{\"m\":{\"a\":\"s\"}}]", .{ .types = &types }));
}

test "map: writeJson writes an object, null as null (polars write_json), and it reads back" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const text = try json(a, f);
    try testing.expectEqualStrings("[{\"k\":1,\"m\":{\"a\":1,\"b\":2}},{\"k\":2,\"m\":null},{\"k\":3,\"m\":{}},{\"k\":4,\"m\":{\"x\":7}}]", text);
    const back = try df.readJson(a, text, .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
    try testing.expect(df.equals(f, back));
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeNdjson(&aw.writer, f);
    try testing.expectEqualStrings("{\"k\":1,\"m\":{\"a\":1,\"b\":2}}\n{\"k\":2,\"m\":null}\n{\"k\":3,\"m\":{}}\n{\"k\":4,\"m\":{\"x\":7}}\n", aw.written());
    const nd = try df.readNdjson(a, aw.written(), .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
    try testing.expect(df.equals(f, nd));
}

test "map: a stored repeated key is written as many times as it is stored (polars write_json of an Arrow map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try dupFrame(a);
    try testing.expect(fm.mapsConform(f));
    try testing.expectEqualStrings("[{\"m\":{\"a\":1,\"b\":2,\"a\":3}},{\"m\":{\"z\":null}},{\"m\":null}]", try json(a, f));
}

test "map: a key that is no text is BadOptions in writeJson and writeNdjson, as polars refuses (ComputeError: JSON Map keys must be String)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try intKeyFrame(a);
    var aw: std.Io.Writer.Allocating = .init(a);
    try testing.expectError(error.BadOptions, df.writeJson(&aw.writer, f, .records));
    try testing.expectError(error.BadOptions, df.writeNdjson(&aw.writer, f));
    try testing.expectEqual(@as(usize, 0), aw.written().len);
    // No declared key type: the key cells decide.
    var bare = f;
    const cols = try a.dupe(df.Column, f.columns);
    for (cols) |*c| if (c.type == .map) {
        c.inner = &.{};
    };
    bare.columns = cols;
    try testing.expectError(error.BadOptions, df.writeJson(&aw.writer, bare, .records));
    // A map nested in a struct whose declared key is an int: refused by the schema.
    const nested = [_]df.Column{.{ .name = "s", .type = .@"struct", .inner = f.columns }};
    const sf: Frame = .{ .columns = &nested, .data = &.{.nulls}, .len = 0 };
    try testing.expectError(error.BadOptions, df.writeNdjson(&aw.writer, sf));
}

test "map: display is polars' map[str, i64] and {\"a\": 1, \"b\": 2}; glimpse says <map[str, i64]>" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const shown = try df.format(a, f, .{ .show_dtypes = true });
    errdefer std.debug.print("{s}\n", .{shown});
    try testing.expect(std.mem.find(u8, shown, "map[str, i64]") != null);
    try testing.expect(std.mem.find(u8, shown, "{\"a\": 1, \"b\": 2}") != null);
    try testing.expect(std.mem.find(u8, shown, "{\"x\": 7}") != null);
    try testing.expect(std.mem.find(u8, shown, "{}") != null);
    try testing.expect(std.mem.find(u8, shown, "null") != null);
    const ik = try df.format(a, try intKeyFrame(a), .{ .show_dtypes = true });
    try testing.expect(std.mem.find(u8, ik, "map[i64, str]") != null);
    try testing.expect(std.mem.find(u8, ik, "{1: \"x\", 2: \"y\"}") != null); // polars: {1: "x", 2: "y"}
    const g = try df.glimpse(a, f, .{});
    try testing.expect(std.mem.find(u8, g, "<map[str, i64]>") != null);
}

test "map: CSV writes the cell as JSON text (polars refuses to write a map); readCsv reads no map" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &aw.writer, f, .{});
    try testing.expect(std.mem.find(u8, aw.written(), "{\"\"a\"\":1,\"\"b\"\":2}") != null);
    try testing.expectError(error.BadValue, df.readCsv(a, "m\n\"{}\"\n", .{ .types = &.{.{ .name = "m", .type = .map }} }));
}

// ── the `map` namespace ─────────────────────────────────────────────────────

test "map namespace: len is a UInt32, keys/values/entries are lists, a null row is null (polars probe)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const n = try mutate(a, f, .{ .map_len = .{ .x = try col(a, "m") } });
    try testing.expectEqual(ColumnType.uint32, typeOf(n, "o"));
    try expectInts(n, "o", &.{ 2, null, 0, 1 });
    const ks = try mutate(a, f, .{ .map_keys = .{ .x = try col(a, "m") } });
    try testing.expectEqual(ColumnType.list, typeOf(ks, "o"));
    try testing.expectEqual(ColumnType.text, ks.columns[ks.columnIndex("o").?].inner[0].type);
    try expectTexts(ks.cell(0, "o").?, &.{ "a", "b" });
    try expectTexts(ks.cell(1, "o").?, null);
    try expectTexts(ks.cell(2, "o").?, &.{});
    try expectTexts(ks.cell(3, "o").?, &.{"x"});
    const vs = try mutate(a, f, .{ .map_values = .{ .x = try col(a, "m") } });
    try testing.expectEqual(ColumnType.int, vs.columns[vs.columnIndex("o").?].inner[0].type);
    try testing.expectEqual(@as(i64, 2), vs.cell(0, "o").?.list.get(1).int);
    try testing.expect(vs.cell(1, "o").? == .null);
    const es = try mutate(a, f, .{ .map_entries = .{ .x = try col(a, "m") } });
    try testing.expectEqual(ColumnType.list, typeOf(es, "o"));
    try testing.expectEqual(ColumnType.@"struct", es.columns[es.columnIndex("o").?].inner[0].type);
    try expectMap(es.cell(0, "o").?, &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 } });
}

test "map namespace: get is the value type, a missing key or a null key is null; contains_key is a bool, a null row null" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const ga = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
    try testing.expectEqual(ColumnType.int, typeOf(ga, "o"));
    try expectInts(ga, "o", &.{ 1, null, null, null });
    const gz = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "z" } } });
    try expectInts(gz, "o", &.{ null, null, null, null });
    const gn = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .null } });
    try expectInts(gn, "o", &.{ null, null, null, null });
    const ca = try mutate(a, f, .{ .map_contains_key = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
    try testing.expectEqual(ColumnType.bool, typeOf(ca, "o"));
    try expectBools(ca, "o", &.{ true, null, false, false });
    const cn = try mutate(a, f, .{ .map_contains_key = .{ .x = try col(a, "m"), .key = .null } });
    try expectBools(cn, "o", &.{ false, null, false, false });
    // int keys: a lookup by an int
    const ik = try intKeyFrame(a);
    const g2 = try mutate(a, ik, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .int = 2 } } });
    try testing.expectEqualStrings("y", g2.cell(0, "o").?.text);
    try testing.expect(g2.cell(1, "o").? == .null);
}

test "map namespace over a stored repeated key: len and keys count it, get finds the FIRST entry (polars probe on an Arrow map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try dupFrame(a);
    const n = try mutate(a, f, .{ .map_len = .{ .x = try col(a, "m") } });
    try expectInts(n, "o", &.{ 3, 1, null });
    const ks = try mutate(a, f, .{ .map_keys = .{ .x = try col(a, "m") } });
    try expectTexts(ks.cell(0, "o").?, &.{ "a", "b", "a" });
    const ga = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "a" } } });
    try expectInts(ga, "o", &.{ 1, null, null });
    const gb = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "b" } } });
    try expectInts(gb, "o", &.{ 2, null, null });
    // a key present with a null value: the value is null, the key is there
    const gz = try mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "z" } } });
    try expectInts(gz, "o", &.{ null, null, null });
    const cz = try mutate(a, f, .{ .map_contains_key = .{ .x = try col(a, "m"), .key = .{ .text = "z" } } });
    try expectBools(cz, "o", &.{ false, true, null });
    const es = try mutate(a, f, .{ .map_entries = .{ .x = try col(a, "m") } });
    try expectMap(es.cell(0, "o").?, &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 }, .{ .k = "a", .v = 3 } });
}

test "map namespace refusals: a key of another type, an operand that is no map (polars InvalidOperationError)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    // 'map.get' cannot look up a Int32 key in a Map with String keys (and a bool, a float)
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .int = 1 } } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .map_contains_key = .{ .x = try col(a, "m"), .key = .{ .int = 1 } } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .bool = true } } }));
    const ik = try intKeyFrame(a);
    try testing.expectError(error.BadExpr, mutate(a, ik, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .text = "x" } } }));
    try testing.expectError(error.BadExpr, mutate(a, ik, .{ .map_get = .{ .x = try col(a, "m"), .key = .{ .float = 1.0 } } }));
    // `map.len` requires a Map dtype, got i64
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .map_len = .{ .x = try col(a, "k") } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .map_keys = .{ .x = try col(a, "k") } }));
    const l = try df.readJson(a, "[{\"l\":[1,2]}]", .{});
    try testing.expectError(error.BadExpr, mutate(a, l, .{ .map_get = .{ .x = try col(a, "l"), .key = .{ .text = "a" } } }));
}

test "map: every list-namespace function refuses a map (polars: expected List data type for list operation, got Map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const m = try col(a, "m");
    const ops = [_]df.ListOp{ .len, .first, .last, .{ .get = 0 }, .reverse, .sum, .unique, .{ .contains = .{ .int = 1 } } };
    for (ops) |op| try testing.expectError(error.BadExpr, mutate(a, f, .{ .list = .{ .x = m, .op = op } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .arr = .{ .x = m, .op = .len } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .arr_to_struct = .{ .x = m } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .list_to_struct = .{ .x = m, .names = &.{"p"} } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .list_set = .{ .x = m, .y = m, .op = .@"union" } }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .list_dot = .{ .l = m, .r = m } }));
    // through a cast to a map and a branch of `if_else` too
    const cm: Expr = .{ .cast = .{ .x = m, .to = .map } };
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .list = .{ .x = &cm, .op = .len } }));
    // the same function over the list of its entries (a cast to a list) is polars' answer
    const as_list: Expr = .{ .cast = .{ .x = m, .to = .list } };
    const n = try mutate(a, f, .{ .list = .{ .x = &as_list, .op = .len } });
    try expectInts(n, "o", &.{ 2, null, 0, 1 });
}

// ── cast: list of records <-> map ───────────────────────────────────────────

const lists_doc =
    \\[{"l":[{"key":"a","value":1},{"key":"b","value":2}]},{"l":null},{"l":[]},{"l":[{"key":"x","value":7}]}]
;

test "map cast: a list of {key, value} records becomes a map and back, the schema following (polars list->Map, Map->list)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, lists_doc, .{});
    try testing.expectEqual(ColumnType.list, typeOf(f, "l"));
    const g = try df.cast(a, f, .{ .col = "l", .to = .map, .on_error = .fail });
    try testing.expectEqual(ColumnType.map, typeOf(g, "l"));
    try testing.expect(fm.mapsConform(g));
    try expectMap(g.cell(0, "l").?, &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 } });
    try expectMap(g.cell(1, "l").?, null);
    try expectMap(g.cell(2, "l").?, &.{});
    // the element schema is the entries column, the key and the value declared inside it
    try testing.expectEqual(ColumnType.text, g.columns[0].mapKey().?.type);
    try testing.expectEqual(ColumnType.int, g.columns[0].mapValue().?.type);
    const back = try df.cast(a, g, .{ .col = "l", .to = .list });
    try testing.expectEqual(ColumnType.list, typeOf(back, "l"));
    try testing.expect(df.equals(f, back));
    // the same through an expression, and the same map under another name
    const e = try mutate(a, f, .{ .cast = .{ .x = try col(a, "l"), .to = .map } });
    try testing.expectEqual(ColumnType.map, typeOf(e, "o"));
    try testing.expect(fm.mapsConform(e));
    try expectMap(e.cell(3, "o").?, &.{.{ .k = "x", .v = 7 }});
}

test "map cast: a repeated key keeps the last value at the first position (polars cast: keys ['a','b'], a = 3)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, "[{\"l\":[{\"key\":\"a\",\"value\":1},{\"key\":\"b\",\"value\":2},{\"key\":\"a\",\"value\":3}]}]", .{});
    const g = try df.cast(a, f, .{ .col = "l", .to = .map });
    try expectMap(g.cell(0, "l").?, &.{ .{ .k = "a", .v = 3 }, .{ .k = "b", .v = 2 } });
    // a map that already stores the repeat is not touched by a cast to the same map type
    const d = try dupFrame(a);
    const same = try df.cast(a, d, .{ .col = "m", .to = .map });
    try testing.expect(df.equals(d, same));
    try expectMap(same.cell(0, "m").?, &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 }, .{ .k = "a", .v = 3 } });
}

test "map cast: a record of one or three fields is no map entry (all rows)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const docs = [_][]const u8{
        "[{\"l\":[{\"key\":\"a\"}]},{\"l\":[{\"key\":\"b\"}]}]", // one field
        "[{\"l\":[{\"key\":\"a\",\"value\":1,\"z\":2}]},{\"l\":[{\"key\":\"b\",\"value\":2,\"z\":3}]}]", // three fields
    };
    for (docs) |d| {
        const f = try df.readJson(a, d, .{});
        try testing.expectError(error.CastFailed, df.cast(a, f, .{ .col = "l", .to = .map, .on_error = .fail }));
        const g = try df.cast(a, f, .{ .col = "l", .to = .map });
        try testing.expect(fm.mapsConform(g));
        try testing.expect(g.cell(0, "l").? == .null);
        try testing.expect(g.cell(1, "l").? == .null);
    }
}

test "map cast: a row that is no map is null, CastFailed under .fail (polars raises: no 2-field record, a null key)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const docs = [_][]const u8{
        "[{\"l\":[1,2]},{\"l\":[3]}]", // not records
        "[{\"l\":[{\"key\":null,\"value\":1}]},{\"l\":[{\"key\":\"b\",\"value\":2}]}]", // a null key
    };
    for (docs) |d| {
        const f = try df.readJson(a, d, .{});
        try testing.expectError(error.CastFailed, df.cast(a, f, .{ .col = "l", .to = .map, .on_error = .fail }));
        const g = try df.cast(a, f, .{ .col = "l", .to = .map });
        try testing.expect(fm.mapsConform(g));
        try testing.expect(g.cell(0, "l").? == .null);
        if (std.mem.find(u8, d, "[3]") != null) {
            try testing.expect(g.cell(1, "l").? == .null);
        } else try expectMap(g.cell(1, "l").?, &.{.{ .k = "b", .v = 2 }});
    }
}

test "map cast: another value type casts the values; another key type is refused (polars Map(String, Float64) / cannot cast Map key)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const g = try df.cast(a, f, .{ .col = "m", .to = .map, .inner = &float_entries });
    try testing.expectEqual(ColumnType.map, typeOf(g, "m"));
    try testing.expectEqual(ColumnType.float, g.columns[1].mapValue().?.type);
    const c0 = g.cell(0, "m").?;
    try testing.expect(c0.list.get(0).record.get(1) == .float);
    try testing.expectEqual(@as(f64, 2.0), c0.list.get(1).record.get(1).float);
    try testing.expect(g.cell(1, "m").? == .null);
    // the same by an expression
    const e = try mutate(a, f, .{ .cast = .{ .x = try col(a, "m"), .to = .map, .inner = &float_entries } });
    try testing.expectEqual(ColumnType.float, e.columns[e.columnIndex("o").?].mapValue().?.type);
    try testing.expectEqual(@as(f64, 7.0), e.cell(3, "o").?.list.get(0).record.get(1).float);
    // a text value: polars Map(String, String) gives '1', '2'
    const text_values = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .text } };
    const text_vals = [_]Column{.{ .name = "", .type = .@"struct", .inner = &text_values }};
    const t = try df.cast(a, f, .{ .col = "m", .to = .map, .inner = &text_vals });
    try testing.expectEqualStrings("1", t.cell(0, "m").?.list.get(0).record.get(1).text);
    // a key cast is refused, however it is asked
    try testing.expectError(error.BadExpr, df.cast(a, f, .{ .col = "m", .to = .map, .inner = &intkey_entries }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .cast = .{ .x = try col(a, "m"), .to = .map, .inner = &intkey_entries } }));
}

test "map cast refusals: a map to text, a number, an array or a struct, and any of those to a map (polars InvalidOperationError)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    inline for (.{ .text, .int, .float, .bool, .array, .@"struct", .categorical, .binary }) |to| {
        try testing.expectError(error.BadExpr, df.cast(a, f, .{ .col = "m", .to = to, .array_width = 2 }));
        try testing.expectError(error.BadExpr, mutate(a, f, .{ .cast = .{ .x = try col(a, "m"), .to = to, .array_width = 2 } }));
    }
    // to a map: an int column, a struct column, a text column, an array column
    try testing.expectError(error.BadExpr, df.cast(a, f, .{ .col = "k", .to = .map }));
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .cast = .{ .x = try col(a, "k"), .to = .map } }));
    const s = try df.readJson(a, "[{\"s\":{\"a\":1}}]", .{});
    try testing.expectEqual(ColumnType.@"struct", typeOf(s, "s"));
    try testing.expectError(error.BadExpr, df.cast(a, s, .{ .col = "s", .to = .map }));
    try testing.expectError(error.BadExpr, mutate(a, s, .{ .cast = .{ .x = try col(a, "s"), .to = .map } }));
    const arr = try df.readJson(a, "[{\"a\":[1,2]}]", .{ .types = &.{.{ .name = "a", .type = .array, .array_width = 2 }} });
    try testing.expectError(error.BadExpr, df.cast(a, arr, .{ .col = "a", .to = .map }));
    try testing.expectError(error.BadExpr, mutate(a, arr, .{ .cast = .{ .x = try col(a, "a"), .to = .map } }));
}

// ── verbs ───────────────────────────────────────────────────────────────────

fn kept(f: Frame) !void {
    try testing.expect(fm.mapsConform(f));
    const i = f.columnIndex("m") orelse return;
    try testing.expectEqual(ColumnType.map, f.columns[i].type);
    try testing.expectEqual(ColumnType.text, f.columns[i].mapKey().?.type);
}

fn conformsOrErr(r: anytype) !void {
    if (r) |f| try testing.expect(fm.mapsConform(f)) else |_| {}
}

test "map verbs: sort is the entry-by-entry list order, nulls first (polars sort: None, {}, {a:1,b:2}, {x:7})" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const s = try df.sort(a, f, .{ .key = "m" });
    try kept(s);
    try expectInts(s, "k", &.{ 2, 3, 1, 4 });
    try kept(try df.sort(a, f, .{ .key = "m", .dir = .desc }));
}

test "map verbs: equality, distinct and group keys are order-sensitive and keep repeats ({a:1,b:2} != {b:2,a:1}, polars n_unique 2)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, "[{\"m\":{\"a\":1,\"b\":2}},{\"m\":{\"b\":2,\"a\":1}},{\"m\":{\"a\":1,\"b\":2}},{\"m\":null},{\"m\":null}]", .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
    const d = try df.distinct(a, f, .{ .keys = &.{"m"} });
    try kept(d);
    try testing.expectEqual(@as(usize, 3), d.len); // two orders and the null
    const g = try df.aggregate(a, f, .{ .group_by = &.{"m"}, .aggs = &.{.{ .src = "m", .out = "n", .func = .count }} });
    try kept(g);
    try testing.expectEqual(@as(usize, 3), g.len);
    const one = try fixture(a);
    try testing.expect(df.equals(one, try df.clone(a, one)));
    try testing.expect(!df.equals(one, try df.reverse(a, one)));
    const d2 = try df.distinct(a, one, .{ .keys = &.{"m"} });
    try expectInts(d2, "k", &.{ 1, 2, 3, 4 }); // polars unique(maintain_order=True)
}

test "map verbs: first, implode and fill_null keep the type (polars first -> Map, implode -> List(Map))" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const fg = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "m", .out = "mf", .func = .first }} });
    try testing.expectEqual(ColumnType.map, typeOf(fg, "mf"));
    try testing.expect(fm.mapsConform(fg));
    try testing.expectEqual(ColumnType.text, fg.columns[fg.columnIndex("mf").?].mapKey().?.type);
    const ig = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "m", .out = "ml", .func = .implode }} });
    try testing.expectEqual(ColumnType.list, typeOf(ig, "ml"));
    try testing.expectEqual(ColumnType.map, ig.columns[ig.columnIndex("ml").?].inner[0].type);
    // forward fill: the null row takes the one before it
    const ff = try df.fillNull(a, f, .{ .subset = &.{"m"}, .strategy = .forward });
    try kept(ff);
    try expectMap(ff.cell(1, "m").?, &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 } });
}

test "map verbs: explode, flatten, unnest, interpolate and the list selectors refuse a map (polars: not supported for dtype map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    try testing.expectError(error.NotNested, df.explode(a, f, &.{"m"}));
    try testing.expectError(error.NotNested, df.flattenList(a, f, "m"));
    try testing.expectError(error.NotNested, df.unnest(a, f, .{ .cols = &.{"m"} }));
    try testing.expectError(error.BadArgument, df.interpolate(a, f, .{ .col = "m" }));
    // explode of every list column leaves a map alone
    const all = try df.explodeAll(a, f);
    try testing.expectEqual(f.len, all.len);
    try kept(all);
}

test "map verbs sweep: the public verbs keep the map type and every row conforms" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    try kept(f);
    try kept(try verbs.takeRows(a, f, &.{ 3, 0, 0, 1 }));
    try kept(try df.filter(a, f, .{ .where = &.{.{ .col = "k", .op = .ge, .value = .{ .int = 2 } }} }));
    try kept(try df.filter(a, f, .{ .where = &.{.{ .col = "m", .op = .is_null }} }));
    try kept(try df.distinct(a, f, .{ .keys = &.{} }));
    try kept(try df.sort(a, f, .{ .key = "k", .dir = .desc }));
    try kept(try df.dropna(a, f, .{ .subset = &.{"m"} }));
    try kept(try df.select(a, f, &.{ "m", "k" }));
    try kept(try df.drop(a, f, &.{"k"}));
    try kept(try df.page(a, f, .{ .offset = 1, .limit = 2 }));
    try kept(try df.tail(a, f, 2));
    try kept(try df.clone(a, f));
    try kept(try df.clear(a, f, 3));
    try kept(try df.take(a, f, &.{ 0, -1, 2, 2 }));
    try kept(try df.gatherEvery(a, f, 2, 1));
    try kept(try df.reverse(a, f));
    try kept(try df.concat(a, &.{ f, f }, .vertical));
    try kept(try df.concat(a, &.{ f, f }, .diagonal));
    try kept(try df.concatByName(a, &.{ f, f }));
    try kept(try df.repeatRows(a, f, .{ .times = 2 }));
    inline for (.{ .forward, .backward }) |st| {
        try kept(try df.fillNull(a, f, .{ .subset = &.{"m"}, .strategy = st }));
    }
    inline for (.{ .inner, .left, .right, .full, .semi, .anti }) |how| {
        const j = try df.join(a, f, try df.select(a, f, &.{ "k", "m" }), .{ .on = "k", .how = how, .coalesce_keys = true });
        try testing.expect(fm.mapsConform(j));
    }
    {
        const w = try df.window(a, f, .{ .value_col = "m", .out = "o", .op = .{ .shift = .{ .n = 1 } }, .partition_by = &.{} });
        try testing.expect(fm.mapsConform(w));
        try testing.expectEqual(ColumnType.map, typeOf(w, "o"));
        try conformsOrErr(df.window(a, f, .{ .value_col = "m", .out = "o", .op = .{ .transform = .{ .func = .first } }, .partition_by = &.{"k"} }));
    }
    {
        const u = try df.unpivot(a, f, .{ .id_cols = &.{"m"}, .value_cols = &.{"k"} });
        try testing.expect(fm.mapsConform(u));
        try testing.expectEqual(ColumnType.map, typeOf(u, "m"));
        try conformsOrErr(df.unpivot(a, f, .{ .id_cols = &.{"k"}, .value_cols = &.{"m"} }));
        try conformsOrErr(df.transpose(a, try df.select(a, f, &.{"m"}), .{}));
        try conformsOrErr(df.describeWith(a, f, .{ .cols = &.{ "m", "k" } }));
        _ = try df.info(a, f);
        try testing.expect(df.hasNulls(f));
    }
    // expressions that keep the column: a column, coalesce, if_else, a round trip through the entries
    {
        const c = try mutate(a, f, .{ .col = "m" });
        try testing.expectEqual(ColumnType.map, typeOf(c, "o"));
        try testing.expect(fm.mapsConform(c));
        try testing.expectEqual(ColumnType.int, c.columns[c.columnIndex("o").?].mapValue().?.type);
        const co = try mutate(a, f, .{ .coalesce = &.{ .{ .col = "m" }, .{ .col = "m" } } });
        try testing.expectEqual(ColumnType.map, typeOf(co, "o"));
        try testing.expect(fm.mapsConform(co));
        const cond: Expr = .{ .binary = .{ .op = .gt, .l = try col(a, "k"), .r = &.{ .lit = .{ .int = 2 } } } };
        const ie = try mutate(a, f, .{ .if_else = .{ .cond = &cond, .then = try col(a, "m"), .otherwise = try col(a, "m") } });
        try testing.expectEqual(ColumnType.map, typeOf(ie, "o"));
        try testing.expect(fm.mapsConform(ie));
        const via = try mutate(a, try df.cast(a, f, .{ .col = "m", .to = .list }), .{ .cast = .{ .x = try col(a, "m"), .to = .map } });
        try testing.expectEqual(ColumnType.map, typeOf(via, "o"));
        try testing.expect(fm.mapsConform(via));
    }
}

test "map verbs: a value of the caller that is no map is null in a map column (the invariant holds)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    // `fillna` with an int into a map column leaves the cell null; a list of ints is no map either
    const g = try df.fillna(a, f, .{ .value = .{ .int = 5 } });
    try testing.expect(fm.mapsConform(g));
    try expectMap(g.cell(1, "m").?, null);
    const lit: Expr = .{ .lit = try litList(a) };
    const e = try ex.mutate(a, f, &.{.{ .out = "m", .expr = lit, .type = .map }});
    try testing.expect(fm.mapsConform(e));
    try testing.expectEqual(ColumnType.map, typeOf(e, "m"));
    try expectMap(e.cell(0, "m").?, null);
}

fn litList(a: std.mem.Allocator) !Value {
    const f = try df.readJson(a, "[{\"l\":[1,2]}]", .{});
    return f.cell(0, "l").?;
}

// ── review findings 2026-12-11 (O5 independent review) ─────────────────────

test "map review F1: conform to .map nulls a cell that is no map (a callback or verb result declared .map)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const ints = [_]Value{ .{ .int = 1 }, .{ .int = 2 } };
    const items = try a.create(fm.ColumnData);
    items.* = try fm.columnFromCells(a, &ints);
    const not_maps: fm.ColumnData = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 2, 2 }), .items = items } };
    const d = try fm.conform(a, not_maps, .map, 2);
    try testing.expect(d.get(0) == .null);
    // Storage that is a map already comes back as it is.
    const f = try fixture(a);
    const m = f.columnAt(f.columnIndex("m").?);
    const same = try fm.conform(a, m, .map, f.len);
    try testing.expectEqual(m.list.offsets.ptr, same.list.offsets.ptr);
}

test "map review F2: unpivot of maps keeps the map declaration; a map with a list melts into a list" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const base = try fixture(a);
    const two = try mutate(a, base, .{ .col = "m" });
    const u = try df.unpivot(a, two, .{ .id_cols = &.{"k"}, .value_cols = &.{ "m", "o" } });
    try testing.expectEqual(ColumnType.map, typeOf(u, "value"));
    const vc = u.columns[u.columnIndex("value").?];
    try testing.expect(vc.mapKey() != null);
    try testing.expect(fm.mapsConform(u));
    const with_list = try mutate(a, base, .{ .map_keys = .{ .x = try col(a, "m") } });
    const l = try df.unpivot(a, with_list, .{ .id_cols = &.{"k"}, .value_cols = &.{ "m", "o" } });
    try testing.expectEqual(ColumnType.list, typeOf(l, "value"));
    try testing.expect(fm.mapsConform(l));
}

test "map review F3: concat_list of maps is a list of maps, a null map one null element (polars List(Map))" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const parts = try a.dupe(Expr, &.{ .{ .col = "m" }, .{ .col = "m" } });
    const g = try mutate(a, f, .{ .concat_list = parts });
    const o = g.columnAt(g.columnIndex("o").?);
    // Row 0: [{a: 1, b: 2}, {a: 1, b: 2}]; row 1 (null map): [null, null]; row 2: [{}, {}].
    const r0 = o.get(0).list;
    try testing.expectEqual(@as(usize, 2), r0.len());
    try expectMap(r0.get(1), &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 } });
    const r1 = o.get(1).list;
    try testing.expectEqual(@as(usize, 2), r1.len());
    try testing.expect(r1.get(0) == .null and r1.get(1) == .null);
    try testing.expectEqual(@as(usize, 0), o.get(2).list.get(0).list.len());
}

test "map review F4: a map reached through a struct field is a map (list functions refuse it, map ones take it)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const fields = try a.dupe(ex.NamedExpr, &.{.{ .name = "m", .x = .{ .col = "m" } }});
    var s = try ex.mutate(a, f, &.{.{ .out = "s", .expr = .{ .struct_of = fields } }});
    // Declared as a reader gives it (Arrow `struct<m: map<string, int64>>`): the field is a map.
    const scols = try a.dupe(Column, s.columns);
    const si = s.columnIndex("s").?;
    scols[si].inner = try a.dupe(Column, &.{.{ .name = "m", .type = .map, .inner = &text_entries }});
    s.columns = scols;
    const sx = try a.create(Expr);
    sx.* = .{ .col = "s" };
    const fld = try a.create(Expr);
    fld.* = .{ .field = .{ .x = sx, .name = "m" } };
    try testing.expectError(error.BadExpr, mutate(a, s, .{ .list = .{ .x = fld, .op = .reverse } }));
    const n = try mutate(a, s, .{ .map_len = .{ .x = fld } });
    try expectInts(n, "o", &.{ 2, null, 0, 1 });
    // A struct field that is a list is no map.
    const lf2 = try a.dupe(ex.NamedExpr, &.{.{ .name = "l", .x = .{ .map_keys = .{ .x = try col(a, "m") } } }});
    var sl = try ex.mutate(a, f, &.{.{ .out = "s", .expr = .{ .struct_of = lf2 } }});
    const lcols = try a.dupe(Column, sl.columns);
    const text_item = [_]Column{.{ .name = "", .type = .text }};
    lcols[sl.columnIndex("s").?].inner = try a.dupe(Column, &.{.{ .name = "l", .type = .list, .inner = &text_item }});
    sl.columns = lcols;
    const fl = try a.create(Expr);
    fl.* = .{ .field = .{ .x = sx, .name = "l" } };
    try testing.expectError(error.BadExpr, mutate(a, sl, .{ .map_len = .{ .x = fl } }));
}

test "map decl: concat_list of maps declares a list of maps, a list function on its element is refused like on a map" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const parts = try a.dupe(Expr, &.{ .{ .col = "m" }, .{ .col = "m" } });
    const g = try mutate(a, f, .{ .concat_list = parts });
    const oc = g.columns[g.columnIndex("o").?];
    try testing.expectEqual(ColumnType.list, oc.type);
    try testing.expectEqual(@as(usize, 1), oc.inner.len);
    try testing.expectEqual(ColumnType.map, oc.inner[0].type);
    // The entries are the source map's own declaration.
    const src = f.columns[f.columnIndex("m").?];
    try testing.expectEqual(src.inner.len, oc.inner[0].inner.len);
    // The element of the declared list is a map: `list.reverse` is refused on it, `map_len` is not.
    const ox = try col(a, "o");
    const first = try a.create(Expr);
    first.* = .{ .list = .{ .x = ox, .op = .first } };
    try testing.expectError(error.BadExpr, mutate(a, g, .{ .list = .{ .x = first, .op = .reverse } }));
    _ = try mutate(a, g, .{ .map_len = .{ .x = first } });
    // A list function on the list itself is still fine (it is a list of maps), and keeps the declaration.
    const rev = try mutate(a, g, .{ .list = .{ .x = ox, .op = .reverse } });
    try testing.expectEqual(ColumnType.map, rev.columns[rev.columnIndex("o").?].inner[0].type);
    // Plain parts declare no map.
    const k2 = try a.dupe(Expr, &.{ .{ .col = "k" }, .{ .col = "k" } });
    const plain = try mutate(a, f, .{ .concat_list = k2 });
    try testing.expect(plain.columns[plain.columnIndex("o").?].inner[0].type != .map);
    // In one expression the same: the first element is a map, `list.reverse` of it is refused.
    const cl = try a.create(Expr);
    cl.* = .{ .concat_list = parts };
    const first2 = try a.create(Expr);
    first2.* = .{ .list = .{ .x = cl, .op = .first } };
    try testing.expectError(error.BadExpr, mutate(a, f, .{ .list = .{ .x = first2, .op = .reverse } }));
}

test "map decl: struct_of with a map field declares the field as a map, the others as they are" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const fields = try a.dupe(ex.NamedExpr, &.{ .{ .name = "k", .x = .{ .col = "k" } }, .{ .name = "m", .x = .{ .col = "m" } } });
    const s = try ex.mutate(a, f, &.{.{ .out = "s", .expr = .{ .struct_of = fields } }});
    const sc = s.columns[s.columnIndex("s").?];
    try testing.expectEqual(ColumnType.@"struct", sc.type);
    try testing.expectEqual(@as(usize, 2), sc.inner.len);
    try testing.expectEqualStrings("k", sc.inner[0].name);
    try testing.expectEqual(ColumnType.int, sc.inner[0].type);
    try testing.expectEqualStrings("m", sc.inner[1].name);
    try testing.expectEqual(ColumnType.map, sc.inner[1].type);
    // A `list` function on the field is refused, a `map` one takes it (as with a plain map column).
    const sx = try col(a, "s");
    const fld = try a.create(Expr);
    fld.* = .{ .field = .{ .x = sx, .name = "m" } };
    try testing.expectError(error.BadExpr, mutate(a, s, .{ .list = .{ .x = fld, .op = .reverse } }));
    const n = try mutate(a, s, .{ .map_len = .{ .x = fld } });
    try expectInts(n, "o", &.{ 2, null, 0, 1 });
    // The other field is still reachable by name.
    const kf = try a.create(Expr);
    kf.* = .{ .field = .{ .x = sx, .name = "k" } };
    const k = try mutate(a, s, kf.*);
    try expectInts(k, "o", &.{ 1, 2, 3, 4 });
    // No map field: nothing is declared (read by storage, as before).
    const plain = try a.dupe(ex.NamedExpr, &.{.{ .name = "k", .x = .{ .col = "k" } }});
    const p = try ex.mutate(a, f, &.{.{ .out = "s", .expr = .{ .struct_of = plain } }});
    try testing.expectEqual(@as(usize, 0), p.columns[p.columnIndex("s").?].inner.len);
}

test "map decl: struct_of declares every field by its kind (map first, renamed column, date, list, array), only without an explicit type" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const types = [_]df.TypeOverride{ .{ .name = "m", .type = .map, .value_type = .int }, .{ .name = "d", .type = .date } };
    const f = try df.readJson(a, "[{\"k\":1,\"d\":\"2024-01-02\",\"m\":{\"a\":1}},{\"k\":2,\"d\":\"2024-02-03\",\"m\":null}]", .{ .types = &types });
    const mcol = try col(a, "m");
    const kk = try a.dupe(Expr, &.{ .{ .col = "k" }, .{ .col = "k" } });
    const fields = try a.dupe(ex.NamedExpr, &.{
        // a map that is not a plain column: the cast's own entries, first so that a later non-map field must not hide it
        .{ .name = "mm", .x = .{ .cast = .{ .x = mcol, .to = .map, .inner = &float_entries } } },
        .{ .name = "kk", .x = .{ .col = "k" } },
        .{ .name = "dd", .x = .{ .col = "d" } },
        .{ .name = "ll", .x = .{ .cast = .{ .x = mcol, .to = .list } } },
        .{ .name = "aa", .x = .{ .concat_arr = kk } },
    });
    const s = try ex.mutate(a, f, &.{.{ .out = "s", .expr = .{ .struct_of = fields } }});
    const sc = s.columns[s.columnIndex("s").?];
    try testing.expectEqual(ColumnType.@"struct", sc.type);
    try testing.expectEqual(@as(usize, 5), sc.inner.len);
    try testing.expectEqualStrings("mm", sc.inner[0].name);
    try testing.expectEqual(ColumnType.map, sc.inner[0].type);
    // the entries are the cast's: float values
    try testing.expectEqual(@as(usize, 1), sc.inner[0].inner.len);
    try testing.expectEqual(ColumnType.float, sc.inner[0].inner[0].inner[1].type);
    // a column keeps its own declaration under the field's name
    try testing.expectEqualStrings("kk", sc.inner[1].name);
    try testing.expectEqual(ColumnType.int, sc.inner[1].type);
    try testing.expectEqualStrings("dd", sc.inner[2].name);
    try testing.expectEqual(ColumnType.date, sc.inner[2].type);
    // a list cast: a list with its entries declared; an array expression: an array of its width
    try testing.expectEqualStrings("ll", sc.inner[3].name);
    try testing.expectEqual(ColumnType.list, sc.inner[3].type);
    try testing.expect(sc.inner[3].inner.len > 0);
    try testing.expectEqualStrings("aa", sc.inner[4].name);
    try testing.expectEqual(ColumnType.array, sc.inner[4].type);
    try testing.expectEqual(@as(u32, 2), sc.inner[4].array_width);
    // An explicit type keeps the column as the caller declared it: nothing is inferred inside.
    const t = try ex.mutate(a, f, &.{.{ .out = "s", .expr = .{ .struct_of = fields }, .type = .@"struct" }});
    try testing.expectEqual(@as(usize, 0), t.columns[t.columnIndex("s").?].inner.len);
    // No rows: nothing to declare from, and nothing breaks.
    var z = f;
    z.len = 0;
    const zs = try ex.mutate(a, z, &.{.{ .out = "s", .expr = .{ .struct_of = fields } }});
    try testing.expectEqual(@as(usize, 0), zs.len);
}

test "map review: readJson with a width value_type stores the values as that width" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, doc, .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int8 }} });
    const m = f.columnAt(f.columnIndex("m").?);
    try testing.expect(m.list.items.@"struct".children[1] == .int8);
    try expectMap(m.get(0), &.{ .{ .k = "a", .v = 1 }, .{ .k = "b", .v = 2 } });
}
