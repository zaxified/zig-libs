// SPDX-License-Identifier: MIT
//! Killing tests from the 2026-12-11 delta mutation of the map column (one per surviving
//! mutant class); expected values are polars 2.1's where polars answers.
const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const vm = @import("value.zig");
const fm = @import("frame.zig");
const jio = @import("jsonio.zig");
const lf = @import("listfn.zig");
const Frame = fm.Frame;
const Column = vm.Column;
const Value = vm.Value;

const text_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .int } };
const text_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &text_fields }};
const float_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .float } };
const float_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &float_fields }};
const int_fields = [_]Column{ .{ .name = "key", .type = .int }, .{ .name = "value", .type = .int } };
const int_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &int_fields }};
const dur_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .duration } };
const dur_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &dur_fields }};
const cat_fields = [_]Column{ .{ .name = "key", .type = .categorical }, .{ .name = "value", .type = .int } };
const cat_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &cat_fields }};
const one_fields = [_]Column{.{ .name = "key", .type = .text }};
const one_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &one_fields }};
const three_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .int }, .{ .name = "extra", .type = .int } };
const three_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &three_fields }};

fn arena() std.heap.ArenaAllocator {
    return .init(testing.allocator);
}

/// A one-column frame `m` of the declared type `ty` over `data`.
fn oneCol(a: std.mem.Allocator, ty: vm.ColumnType, decl: []const Column, data: fm.ColumnData, len: usize) !Frame {
    const cols = try a.alloc(Column, 1);
    cols[0] = .{ .name = "m", .type = ty, .inner = decl };
    const d = try a.alloc(fm.ColumnData, 1);
    d[0] = data;
    return .{ .columns = cols, .data = d, .len = len };
}

/// Rows `{a: 1}` and `{null: 2}` (the second is no map cell: a null key).
fn badLastStorage(a: std.mem.Allocator) !fm.ColumnData {
    const ks = [_]Value{ .{ .text = "a" }, .null };
    const vs = [_]Value{ .{ .int = 1 }, .{ .int = 2 } };
    return fm.mapStorage(a, &.{ 1, 2 }, null, &ks, &vs);
}

fn expectOneEntry(v: Value, key: []const u8, n: i64) !void {
    try testing.expect(v == .list);
    try testing.expectEqual(@as(usize, 1), v.list.len());
    const r = v.list.get(0).record;
    try testing.expectEqualStrings(key, r.get(0).text);
    try testing.expectEqual(n, r.get(1).int);
}

fn jsonOf(a: std.mem.Allocator, f: Frame) ![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeJson(&aw.writer, f, .records);
    return aw.written();
}

// ── value.zig: the declaration accessors ────────────────────────────────────

// kills mutants 22, 24, 25, 26, 27, 30, 31
test "map: mapKey and mapValue read only an entries struct of exactly two fields, of a map column; withShape copies a map's declaration only from a map" {
    const bare: Column = .{ .name = "m", .type = .map };
    try testing.expect(bare.mapKey() == null);
    try testing.expect(bare.mapValue() == null);
    const one: Column = .{ .name = "m", .type = .map, .inner = &one_entries };
    try testing.expect(one.mapKey() == null);
    try testing.expect(one.mapValue() == null);
    const three: Column = .{ .name = "m", .type = .map, .inner = &three_entries };
    try testing.expect(three.mapKey() == null);
    try testing.expect(three.mapValue() == null);
    // a list column declares its element, not a key and a value
    const as_list: Column = .{ .name = "m", .type = .list, .inner = &text_entries };
    try testing.expect(as_list.mapKey() == null);
    try testing.expect(as_list.mapValue() == null);
    const good: Column = .{ .name = "m", .type = .map, .inner = &text_entries };
    try testing.expectEqual(vm.ColumnType.text, good.mapKey().?.type);
    try testing.expectEqual(vm.ColumnType.int, good.mapValue().?.type);

    const from_int = bare.withShape(.{ .name = "x", .type = .int, .inner = &text_entries });
    try testing.expectEqual(@as(usize, 0), from_int.inner.len);
    const from_map = bare.withShape(good);
    try testing.expectEqual(@as(usize, 1), from_map.inner.len);
}

// ── frame.zig: conform, mapsConform, mapStorage, encodeDeclared ─────────────

// kills mutant 54
test "map: mapStorage names the record fields key and value" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try badLastStorage(a);
    const names = d.list.items.@"struct".names;
    try testing.expectEqual(@as(usize, 2), names.len);
    try testing.expectEqualStrings("key", names[0]);
    try testing.expectEqualStrings("value", names[1]);
}

// kills mutants 47 (and pins 42 / 43's observable result)
test "map: conform nulls only the cells that are no map cell and keeps the others" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const decl: Column = .{ .name = "m", .type = .map, .inner = &text_entries };
    const out = try fm.conformArray(a, try badLastStorage(a), decl, 2);
    try expectOneEntry(out.get(0), "a", 1);
    try testing.expect(out.get(1) == .null);
    // no storage stays no storage
    const none = try fm.conformArray(a, .nulls, decl, 3);
    try testing.expect(none == .nulls);
    // a column that already conforms is returned as it is
    const good = try fm.mapStorage(a, &.{1}, null, &.{Value{ .text = "k" }}, &.{Value{ .int = 9 }});
    const same = try fm.conformArray(a, good, decl, 1);
    try expectOneEntry(same.get(0), "k", 9);
}

// kills mutants 57, 58, 59, 60, 61
test "map: mapsConform finds a bad cell in the last row, after a null row, and refuses non-list storage" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    // 57, 60: a bad cell is found; 58: it is in the last row
    const last_bad = try oneCol(a, .map, &text_entries, try badLastStorage(a), 2);
    try testing.expect(!fm.mapsConform(last_bad));
    // 59: a null row before the bad one does not end the scan
    const valid = try a.alloc(u64, 1);
    valid[0] = 0b10;
    const null_then_bad = try fm.mapStorage(a, &.{ 0, 1 }, valid, &.{Value.null}, &.{Value{ .int = 2 }});
    try testing.expect(!fm.mapsConform(try oneCol(a, .map, &text_entries, null_then_bad, 2)));
    // 61: storage that is no list under a map column
    const ints = try fm.columnFromCells(a, &.{ Value{ .int = 1 }, Value{ .int = 2 } });
    try testing.expect(!fm.mapsConform(try oneCol(a, .map, &text_entries, ints, 2)));
    // and the conforming one is accepted, null row first
    const ok = try fm.mapStorage(a, &.{ 0, 1 }, valid, &.{Value{ .text = "a" }}, &.{Value{ .int = 2 }});
    try testing.expect(fm.mapsConform(try oneCol(a, .map, &text_entries, ok, 2)));
    try testing.expect(fm.mapsConform(try oneCol(a, .map, &text_entries, .nulls, 2)));
}

// kills mutant 67
test "map: encodeDeclared conforms a declared map column (a null-key cell becomes null)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try oneCol(a, .map, &text_entries, try badLastStorage(a), 2);
    const r = try fm.encodeDeclared(a, f);
    try expectOneEntry(r.columnAt(0).get(0), "a", 1);
    try testing.expect(r.columnAt(0).get(1) == .null);
    try testing.expect(fm.mapsConform(r));
}

// ── callback.zig ────────────────────────────────────────────────────────────

fn pick(name: []const u8, _: std.mem.Allocator, r: df.Row) error{}!Value {
    return r.get(name).?;
}

// kills mutants 1, 2
test "map: a mapRows result declared map accepts a map cell and refuses any other list" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, "[{\"m\":{\"a\":1},\"l\":[1,2]}]", .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
    const r = try df.mapRows(a, f, .{ .out = "o", .type = .map }, @as([]const u8, "m"), pick);
    try expectOneEntry(r.cell(0, "o").?, "a", 1);
    try testing.expectError(error.WrongOutputType, df.mapRows(a, f, .{ .out = "o", .type = .map }, @as([]const u8, "l"), pick));
}

// ── render.zig ──────────────────────────────────────────────────────────────

// kills mutants 9, 13, 16, 17
test "map: display writes null for an entry that is no two-field record, and labels a map with no key and value declared as plain map" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    // a list of ints and a list of three-field records, declared as maps by hand
    const ints = try df.readJson(a, "[{\"m\":[1,2]}]", .{});
    const f1 = try oneCol(a, .map, &.{}, ints.data[0], 1);
    const s1 = try df.format(a, f1, .{ .show_dtypes = true });
    errdefer std.debug.print("{s}\n", .{s1});
    try testing.expect(std.mem.find(u8, s1, "{null, null}") != null);
    const recs = try df.readJson(a, "[{\"m\":[{\"a\":1,\"b\":2,\"c\":3}]}]", .{});
    const f3 = try oneCol(a, .map, &three_entries, recs.data[0], 1);
    const s3 = try df.format(a, f3, .{ .show_dtypes = true });
    errdefer std.debug.print("{s}\n", .{s3});
    try testing.expect(std.mem.find(u8, s3, "{null}") != null);
    // the dtype line: an entries struct of three fields (or none) is just "map"
    try testing.expect(std.mem.find(u8, s3, "map") != null);
    try testing.expect(std.mem.find(u8, s3, "map[") == null);
    try testing.expect(std.mem.find(u8, s1, "map") != null);
    try testing.expect(std.mem.find(u8, s1, "map[") == null);
    const f_one = try oneCol(a, .map, &one_entries, ints.data[0], 1);
    const s_one = try df.format(a, f_one, .{ .show_dtypes = true });
    try testing.expect(std.mem.find(u8, s_one, "map[") == null);
}

// ── reshape.zig, structure.zig ──────────────────────────────────────────────

const doc =
    \\[{"k":1,"m":{"a":1,"b":2}},{"k":2,"m":null},{"k":3,"m":{}},{"k":4,"m":{"x":7}}]
;

fn fixture(a: std.mem.Allocator) !Frame {
    return df.readJson(a, doc, .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
}

// kills mutant 18
test "map: matchToSchema casts a list of records to the declared map, values included" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const cols = try a.dupe(Column, f.columns);
    for (cols) |*c| if (c.type == .map) {
        c.type = .list;
        c.inner = &.{};
    };
    var as_list = f;
    as_list.columns = cols;
    const schema = [_]Column{ .{ .name = "k", .type = .int }, .{ .name = "m", .type = .map, .inner = &float_entries } };
    const r = try df.matchToSchema(a, as_list, &schema, .{ .cast = true });
    const c = r.cell(0, "m").?;
    try testing.expectEqual(@as(usize, 2), c.list.len());
    const v = c.list.get(0).record.get(1);
    try testing.expect(v == .float);
    try testing.expectEqual(@as(f64, 1.0), v.float);
}

// kills mutant 19
test "map: the nested selector takes a map column" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const names = try df.selectColumns(a, f, .nested);
    try testing.expectEqual(@as(usize, 1), names.len);
    try testing.expectEqualStrings("m", names[0]);
}

// kills mutant 20
test "map: transpose of map columns keeps the first column's key and value declaration" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try fixture(a);
    const t = try df.transpose(a, try df.select(a, f, &.{"m"}), .{});
    try testing.expectEqual(@as(usize, 4), t.columns.len);
    for (t.columns) |c| {
        try testing.expectEqual(vm.ColumnType.map, c.type);
        try testing.expectEqual(vm.ColumnType.text, c.mapKey().?.type);
        try testing.expectEqual(vm.ColumnType.int, c.mapValue().?.type);
    }
}

// ── jsonio.zig ──────────────────────────────────────────────────────────────

// kills mutants 72
test "map: a declared text key type is trusted by writeJson; the cells are not read" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try fm.mapStorage(a, &.{1}, null, &.{Value{ .int = 1 }}, &.{Value{ .int = 10 }});
    const f = try oneCol(a, .map, &text_entries, d, 1);
    try testing.expectEqualStrings("[{\"m\":{\"1\":10}}]", try jsonOf(a, f));
}

// kills mutants 74, 75, 78
test "map: with no declared key type the key cells decide: text keys and null rows pass, a lone int key is refused" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const ks = [_]Value{ .{ .text = "a" }, .{ .text = "b" }, .{ .text = "a" }, .{ .text = "z" } };
    const vs = [_]Value{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .null };
    const valid = try a.alloc(u64, 1);
    valid[0] = 0b011;
    const ok = try oneCol(a, .map, &.{}, try fm.mapStorage(a, &.{ 3, 4, 4 }, valid, &ks, &vs), 3);
    try testing.expectEqualStrings("[{\"m\":{\"a\":1,\"b\":2,\"a\":3}},{\"m\":{\"z\":null}},{\"m\":null}]", try jsonOf(a, ok));
    // one entry, the last (here the only) entry's key is an int
    const lone = try oneCol(a, .map, &.{}, try fm.mapStorage(a, &.{1}, null, &.{Value{ .int = 1 }}, &.{Value{ .int = 1 }}), 1);
    var aw: std.Io.Writer.Allocating = .init(a);
    try testing.expectError(error.BadOptions, df.writeJson(&aw.writer, lone, .records));
}

// kills mutants 76, 89
test "map: an entry that is no two-field record is written as an empty key and null" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const ints = try df.readJson(a, "[{\"m\":[1,2]}]", .{});
    const f1 = try oneCol(a, .map, &.{}, ints.data[0], 1);
    try testing.expectEqualStrings("[{\"m\":{\"\":null,\"\":null}}]", try jsonOf(a, f1));
    // a three-field record, its first field an int: not a key, and no refusal either
    const recs = try df.readJson(a, "[{\"m\":[{\"a\":1,\"b\":2,\"c\":3}]}]", .{});
    const f3 = try oneCol(a, .map, &.{}, recs.data[0], 1);
    try testing.expectEqualStrings("[{\"m\":{\"\":null}}]", try jsonOf(a, f3));
}

fn chain(a: std.mem.Allocator, leaf: Column, n: usize) !Column {
    var c = leaf;
    for (0..n) |_| {
        const inner = try a.alloc(Column, 1);
        inner[0] = c;
        c = .{ .name = "c", .type = .list, .inner = inner };
    }
    return c;
}

// kills mutants 79, 80, 85
test "map: the declared key type is checked down to max_nesting_depth - 1, not below it" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const leaf: Column = .{ .name = "m", .type = .map, .inner = &int_entries };
    const data = [_]fm.ColumnData{.nulls};
    const at_cap = try chain(a, leaf, vm.max_nesting_depth);
    const f_cap: Frame = .{ .columns = &.{at_cap}, .data = &data, .len = 1 };
    try testing.expectEqualStrings("[{\"c\":null}]", try jsonOf(a, f_cap));
    const above = try chain(a, leaf, vm.max_nesting_depth - 1);
    const f_above: Frame = .{ .columns = &.{above}, .data = &data, .len = 1 };
    var aw: std.Io.Writer.Allocating = .init(a);
    try testing.expectError(error.BadOptions, df.writeJson(&aw.writer, f_above, .records));
}

// kills mutant 83
test "map: a categorical key type is writable" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try fm.mapStorage(a, &.{1}, null, &.{Value{ .text = "a" }}, &.{Value{ .int = 1 }});
    const f = try oneCol(a, .map, &cat_entries, d, 1);
    try testing.expectEqualStrings("[{\"m\":{\"a\":1}}]", try jsonOf(a, f));
}

// kills mutants 87, 94
test "map: the values are written by the declared value column (a duration as ISO text)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try fm.mapStorage(a, &.{1}, null, &.{Value{ .text = "a" }}, &.{Value{ .int = 93_784_500_000 }});
    const f = try oneCol(a, .map, &dur_entries, d, 1);
    try testing.expectEqualStrings("[{\"m\":{\"a\":\"PT93784.5S\"}}]", try jsonOf(a, f));
}

// kills mutant 95
test "map: a map that holds itself is written down to max_nesting_depth and then null" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    var fields = [_]Column{ .{ .name = "key", .type = .text }, undefined };
    var entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &fields }};
    fields[1] = .{ .name = "value", .type = .map, .inner = &entries };
    const data = try fm.mapStorage(a, &.{1}, null, &.{Value{ .text = "a" }}, &.{Value.null});
    const kids = @constCast(data.list.items.@"struct".children);
    kids[1] = data;
    const f = try oneCol(a, .map, &entries, data, 1);
    var want: std.ArrayList(u8) = .empty;
    try want.appendSlice(a, "[{\"m\":");
    for (0..vm.max_nesting_depth) |_| try want.appendSlice(a, "{\"a\":");
    try want.appendSlice(a, "null");
    for (0..vm.max_nesting_depth) |_| try want.append(a, '}');
    try want.appendSlice(a, "}]");
    const got = try jsonOf(a, f);
    errdefer std.debug.print("{s}\n", .{got});
    try testing.expectEqualStrings(want.items, got);
}

// kills mutants 90, 91
test "map: writeValue writes a bool or finite float key as its text" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const col: Column = .{ .name = "m", .type = .map };
    const bk = try fm.mapStorage(a, &.{2}, null, &.{ Value{ .bool = true }, Value{ .bool = false } }, &.{ Value{ .int = 1 }, Value{ .int = 2 } });
    var aw: std.Io.Writer.Allocating = .init(a);
    try jio.writeValue(&aw.writer, bk.get(0), col, 0);
    try testing.expectEqualStrings("{\"true\":1,\"false\":2}", aw.written());
    const fk = try fm.mapStorage(a, &.{2}, null, &.{ Value{ .float = 1.5 }, Value{ .float = 2.25 } }, &.{ Value{ .int = 1 }, Value{ .int = 2 } });
    var aw2: std.Io.Writer.Allocating = .init(a);
    try jio.writeValue(&aw2.writer, fk.get(0), col, 0);
    try testing.expectEqualStrings("{\"1.5\":1,\"2.25\":2}", aw2.written());
}

// kills mutant 92
test "map: force_ascii escapes the keys too" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try fm.mapStorage(a, &.{1}, null, &.{Value{ .text = "\u{e9}" }}, &.{Value{ .int = 1 }});
    const f = try oneCol(a, .map, &text_entries, d, 1);
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeJsonOpts(a, &aw.writer, f, .records, .{ .force_ascii = true });
    try testing.expectEqualStrings("[{\"m\":{\"\\u00e9\":1}}]", aw.written());
}

// ── jsonread.zig ────────────────────────────────────────────────────────────

// kills mutants 98, 99
test "map: with no value type each value is read by its own kind (bool, int)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const bf = try df.readJson(a, "[{\"m\":{\"a\":true,\"b\":false}}]", .{ .types = &.{.{ .name = "m", .type = .map }} });
    const bc = bf.cell(0, "m").?;
    try testing.expect(bc.list.get(0).record.get(1).bool);
    try testing.expect(!bc.list.get(1).record.get(1).bool);
    const nf = try df.readJson(a, "[{\"m\":{\"a\":5,\"b\":7}}]", .{ .types = &.{.{ .name = "m", .type = .map }} });
    const nc = nf.cell(0, "m").?;
    try testing.expectEqual(@as(i64, 5), nc.list.get(0).record.get(1).int);
    try testing.expectEqual(@as(i64, 7), nc.list.get(1).record.get(1).int);
}

// kills mutants 113, 116
test "map: a repeated key in a later row replaces that row's value, not another row's" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, "[{\"m\":{\"a\":1}},{\"m\":{\"x\":1,\"x\":2}}]", .{ .types = &.{.{ .name = "m", .type = .map, .value_type = .int }}, .duplicate_keys = .last });
    try expectOneEntry(f.cell(0, "m").?, "a", 1);
    try expectOneEntry(f.cell(1, "m").?, "x", 2);
}

// kills mutants 117, 118
test "map: max_cells bounds the entries of a map column (3 entries pass, 4 are TooManyCells)" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const types = [_]df.TypeOverride{.{ .name = "m", .type = .map, .value_type = .int }};
    const ok = try df.readJson(a, "[{\"m\":{\"a\":1,\"b\":2,\"c\":3}}]", .{ .types = &types, .max_cells = 3 });
    try testing.expectEqual(@as(usize, 3), ok.cell(0, "m").?.list.len());
    try testing.expectError(error.TooManyCells, df.readJson(a, "[{\"m\":{\"a\":1,\"b\":2,\"c\":3,\"d\":4}}]", .{ .types = &types, .max_cells = 3 }));
}

// kills mutant 130
test "map: a map column of no rows has no storage" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const f = try df.readJson(a, "{\"m\":[]}", .{ .orient = .columns, .types = &.{.{ .name = "m", .type = .map, .value_type = .int }} });
    try testing.expectEqual(@as(usize, 0), f.len);
    try testing.expectEqual(vm.ColumnType.map, f.columns[0].type);
    try testing.expect(f.data[0] == .nulls);
}

// ── listfn.zig ──────────────────────────────────────────────────────────────

// kills mutants 143, 144, 146, 147
test "map: concatListMaps flattens a list part, appends a scalar and nulls the row for a null part" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const l = try lf.makeList(a, &.{ Value{ .int = 1 }, Value{ .int = 2 } });
    const r = try lf.concatListMaps(a, &.{ l, Value{ .int = 3 } }, &.{ false, false });
    try testing.expect(r == .list);
    try testing.expectEqual(@as(usize, 3), r.list.len());
    for ([_]i64{ 1, 2, 3 }, 0..) |want, i| {
        const e = r.list.get(i);
        try testing.expect(e == .int);
        try testing.expectEqual(want, e.int);
    }
    // 143: a null non-map part nulls the whole row
    const n = try lf.concatListMaps(a, &.{ Value.null, Value{ .int = 3 } }, &.{ false, false });
    try testing.expect(n == .null);
    // a null map part is one null element
    const m = try lf.concatListMaps(a, &.{ Value.null, Value{ .int = 3 } }, &.{ true, false });
    try testing.expect(m == .list);
    try testing.expectEqual(@as(usize, 2), m.list.len());
}

// kills mutants 155, 159
test "map: get and contains_key with a null key are null and false even beside an entry with a null key" {
    var ar = arena();
    defer ar.deinit();
    const a = ar.allocator();
    const d = try fm.mapStorage(a, &.{1}, null, &.{Value.null}, &.{Value{ .int = 5 }});
    const cell = d.get(0);
    try testing.expect(cell == .list);
    const g = try lf.mapCell(a, cell, .{ .get = .null });
    try testing.expect(g == .null);
    const c = try lf.mapCell(a, cell, .{ .contains_key = .null });
    try testing.expect(c == .bool);
    try testing.expect(!c.bool);
}
