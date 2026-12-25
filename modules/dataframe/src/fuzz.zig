// SPDX-License-Identifier: MIT

//! Fuzz harness for `dataframe`: the CSV reader on generated and damaged bytes,
//! random frames through random verb sequences, and the writers (JSON, NDJSON,
//! `format`, Markdown, CSV) over random frames.
//!
//! One driver, the choice source picks the target (`<DATAFRAME_FUZZ>=runs[,seed]`,
//! `_MS`, `_SEEDFILE`, `_INPUT`; see `testkit.fuzz.driver`). Oracles:
//!  - csv: any input and any options is a frame or an error, never a panic; the
//!    one-pass reader (`readCsv`) and the two-pass reference (`readCsvCells`) give the
//!    same frame or the same error; the frame is well formed; a frame read with the
//!    default null markers (no NaN cell, which `writeCsv` writes as the null text, as the
//!    SPEC says) written by `writeCsv` and read back with every column's type given reads
//!    back `equals` (the SPEC's "writeCsv then readCsv round-trips every column kind").
//!  - frames: a random frame through 1..4 random verbs with random specs: no panic,
//!    every result well formed (column and data counts, array lengths, validity bits
//!    past `len` clear, a null slot holds 0), and the typed path equals its `*Cells`
//!    reference path (frame or error) wherever `test_hooks` has one.
//!  - writers: no panic; `writeJson` (both orients) and `writeNdjson` parse with
//!    `std.json`, with `len` records / one array per column.
//!
//! Memory: the verbs want an arena (a frame's arrays may sit behind slice capacity), so
//! the allocator the driver hands in backs one arena per run; what the arena cannot
//! show, a leak of the harness's own, `DebugAllocator` still does.

const std = @import("std");
const knob_skip = @import("knobs_skip.zig");
const testing = std.testing;
const df = @import("root.zig");
const csvio = @import("csvio.zig");
const d4b = @import("d4b_test.zig");
const s2w9 = @import("s2w9_test.zig");
const dtype = @import("dtype.zig");
const vm = @import("value.zig");
const fm = @import("frame.zig");
const tkfuzz = @import("testkit").fuzz;
const driver = tkfuzz.driver;

const Allocator = std.mem.Allocator;
const Frame = df.Frame;
const Value = df.Value;
const Column = df.Column;
const ColumnData = df.ColumnData;
const ColumnType = df.ColumnType;

// ── draw helpers (only the Smith/Rng methods) ───────────────────────────────

fn below(src: anytype, n: usize) usize {
    return src.index(n);
}

fn chance(src: anytype, pct: usize) bool {
    return src.index(100) < pct;
}

fn range(src: anytype, comptime T: type, lo: T, hi: T) T {
    // Smith has no `usize` (no fixed bit size): draw it as u32.
    if (T == usize) return src.valueRangeAtMost(u32, @intCast(lo), @intCast(hi));
    return src.valueRangeAtMost(T, lo, hi);
}

fn pickEnum(src: anytype, comptime E: type) E {
    const all = comptime std.enums.values(E);
    return all[src.index(all.len)];
}

fn pickOf(src: anytype, comptime T: type, items: []const T) T {
    return items[src.index(items.len)];
}

// ── reach ───────────────────────────────────────────────────────────────────

const Verb = enum {
    filter,
    where,
    sort,
    distinct,
    join,
    join_asof,
    aggregate,
    pivot,
    unpivot,
    window,
    fill_null,
    top_k,
    concat,
    describe,
    value_counts,
    mutate,
    transpose,
    dummies,
    select,
    drop,
    rename,
    cumsum,
    rolling,
    fillna,
    dropna,
    map,
    cast,
    take,
    explode,
    unnest,
    map_elements,
    map_rows,
    rolling_map,
    map_groups,
    filter_groups,
    // ── W10 and the parity verbs ──
    unstack,
    wide_to_long,
    bin_intervals,
    bin_quantiles,
    bin_ranks,
    corr_with,
    json_decode,
    date_ranges,
    datetime_ranges,
    linear_spaces,
    time_ranges,
    arg_where,
    to_latex,
};
const n_verbs = std.enums.values(Verb).len;
var verb_ok: [n_verbs]u64 = @splat(0);
var verb_err: [n_verbs]u64 = @splat(0);
var verb_typed_checked: [n_verbs]u64 = @splat(0);

pub fn resetReach() void {
    verb_ok = @splat(0);
    verb_err = @splat(0);
    verb_typed_checked = @splat(0);
    valid_past_len = 0;
    width_checks = 0;
    expr_emitted = @splat(0);
    unary_emitted = @splat(0);
    win_emitted = @splat(0);
    expr_root_ok = @splat(0);
    expr_root_err = @splat(0);
}

fn printVerbTable() void {
    for (std.enums.values(Verb), 0..) |v, i|
        std.debug.print("REACH dataframe verb_{t}_ok={d} err={d} vs_cells={d}\n", .{ v, verb_ok[i], verb_err[i], verb_typed_checked[i] });
    std.debug.print("REACH dataframe validity_bits_past_len={d}\n", .{valid_past_len});
}

// ── well-formedness ─────────────────────────────────────────────────────────

/// Results with a validity bit set past `len`. The module's own sweep treats those bits as
/// garbage that readers mask (S2-3 fixed one producer), and `map`/`allValid` still
/// writes them, so this is a statistic printed with the verdict, not a failure.
var valid_past_len: u64 = 0;

fn validOk(valid: ?[]const u64, len: usize) bool {
    const v = valid orelse return true;
    if (v.len * 64 < len) return false;
    var i = len;
    while (i < v.len * 64) : (i += 1) {
        if ((v[i / 64] >> @intCast(i % 64)) & 1 != 0) {
            valid_past_len += 1;
            break;
        }
    }
    return true;
}

fn why(comptime msg: []const u8, args: anytype) bool {
    std.debug.print("  well-formedness: " ++ msg ++ "\n", args);
    return false;
}

fn typedOk(comptime T: type, c: df.TypedColumn(T), len: usize) bool {
    if (c.values.len != len) return why("{s} array has {d} values for {d} rows", .{ @typeName(T), c.values.len, len });
    if (!validOk(c.valid, len)) return why("validity bits set past len {d}", .{len});
    for (0..len) |i| if (!c.isValid(i)) {
        // A null slot holds 0 (the documented layout; `floatColumn` relies on it).
        const zero = if (T == f64) @as(u64, @bitCast(c.values[i])) == 0 else c.values[i] == if (T == bool) false else 0;
        if (!zero) return why("{s} null slot {d} holds {any}", .{ @typeName(T), i, c.values[i] });
    };
    return true;
}

/// Offsets that start at 0, never run backwards, and give a null row no elements.
fn listOk(c: df.ListColumn, len: usize) bool {
    if (c.offsets.len != len + 1 or !validOk(c.valid, len)) return why("list offsets {d} for {d} rows", .{ c.offsets.len, len });
    if (c.offsets[0] != 0) return why("list offsets start at {d}", .{c.offsets[0]});
    for (0..len) |i| {
        if (c.offsets[i] > c.offsets[i + 1]) return why("list offsets run backwards at {d}", .{i});
        if (!c.isValid(i) and c.offsets[i] != c.offsets[i + 1]) return why("null list row {d} has elements", .{i});
    }
    return true;
}

pub fn wellFormed(f: Frame) bool {
    if (f.columns.len != f.data.len) return false;
    for (f.data) |d| if (!columnOk(d, f.len, 0)) return false;
    return true;
}

/// One column's storage of `len` rows; a list's elements and a struct's fields too.
fn columnOk(d: ColumnData, len: usize, depth: u8) bool {
    if (depth > df.max_nesting_depth) return why("storage nested past the bound", .{});
    return switch (d) {
        .nulls => true,
        .int => |c| typedOk(i64, c, len),
        .float => |c| typedOk(f64, c, len),
        .bool => |c| typedOk(bool, c, len),
        .decimal => |c| typedOk(i128, c, len),
        inline .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float32 => |c| typedOk(std.meta.Elem(@TypeOf(c.values)), c, len),
        .boxed => |c| c.len == len,
        .list => |c| listOk(c, len) and columnOk(c.items.*, c.offsets[len], depth + 1),
        .@"struct" => |c| st: {
            if (c.len != len or c.children.len != c.names.len or !validOk(c.valid, len)) break :st why("struct of {d} rows, {d} fields, {d} names for {d} rows", .{ c.len, c.children.len, c.names.len, len });
            for (c.children) |child| if (!columnOk(child, len, depth + 1)) break :st false;
            break :st true;
        },
        .categorical => |c| cat: {
            if (!typedOk(u32, c.codes, len)) break :cat false;
            const n = c.dict.offsets.len -| 1;
            for (0..len) |i| if (c.codes.isValid(i) and c.codes.values[i] >= n) break :cat false;
            break :cat true;
        },
        .text => |c| text: {
            if (c.offsets.len != len + 1 or !validOk(c.valid, len)) break :text false;
            if (c.offsets[0] != 0) break :text false;
            for (0..len) |i| {
                if (c.offsets[i] > c.offsets[i + 1] or c.offsets[i + 1] > c.bytes.len) break :text false;
                if (!c.isValid(i) and c.offsets[i] != c.offsets[i + 1]) break :text false;
            }
            break :text true;
        },
    };
}

/// The same cell to the bit (any NaN is NaN), lists and records element by element.
fn sameCell(x: Value, y: Value) bool {
    if (std.meta.activeTag(x) != std.meta.activeTag(y)) return false;
    return switch (x) {
        .null => true,
        .int => |v| v == y.int,
        .uint => |v| v == y.uint,
        .float => |v| @as(u64, @bitCast(v)) == @as(u64, @bitCast(y.float)) or (std.math.isNan(v) and std.math.isNan(y.float)),
        .bool => |v| v == y.bool,
        .decimal => |v| v == y.decimal,
        .text => |v| std.mem.eql(u8, v, y.text),
        .list => |l| l.len() == y.list.len() and for (0..l.len()) |i| {
            if (!sameCell(l.get(i), y.list.get(i))) break false;
        } else true,
        .record => |r| r.len() == y.record.len() and for (0..r.len()) |i| {
            if (!std.mem.eql(u8, r.name(i), y.record.name(i)) or !sameCell(r.get(i), y.record.get(i))) break false;
        } else true,
    };
}

/// `take`'s oracle: output row `i` is input row `idx[i]`, every cell (and every level of it).
fn expectTaken(f: Frame, g: Frame, idx: []const i64) !void {
    if (g.len != idx.len or g.columns.len != f.columns.len) return error.TakeMismatch;
    const n: i64 = @intCast(f.len);
    for (idx, 0..) |i, ri| {
        const r: usize = @intCast(if (i < 0) n + i else i);
        for (0..f.columns.len) |ci| {
            const want = f.columnAt(ci).get(r);
            const got = g.columnAt(ci).get(ri);
            if (!sameCell(want, got)) {
                std.debug.print("take: row {d} (input {d}) column {d}: got {any}, want {any}\n", .{ ri, r, ci, got, want });
                return error.TakeMismatch;
            }
        }
    }
}

/// Every column declared with a width holds that width's array (`frame.widthsConform`).
fn expectWidths(what: []const u8, f: Frame) !void {
    if (oom_mode or fm.widthsConform(f)) return;
    std.debug.print("{s}: a width column does not hold its array (len={d})\n", .{ what, f.len });
    for (f.columns, 0..) |c, i| std.debug.print("  column {d} {s} {t} storage {t}\n", .{ i, c.name, c.type, f.columnAt(i) });
    return error.WidthsDoNotConform;
}

/// Every `.array` column of `f` holds, in each valid row, exactly its width of elements
/// (`frame.arraysConform`): what a verb that passes an array column on must keep.
fn expectArrays(what: []const u8, f: Frame) !void {
    if (oom_mode or fm.arraysConform(f)) return;
    std.debug.print("{s}: an array column holds a row of another width (len={d})\n", .{ what, f.len });
    for (f.columns, 0..) |c, i| std.debug.print("  column {d} {s} {t} width {d} storage {t}\n", .{ i, c.name, c.type, c.array_width, f.columnAt(i) });
    return error.ArraysDoNotConform;
}

/// Every `.map` column of `f` holds, in each valid row, a list of `{key, value}` records with a
/// non-null key (`frame.mapsConform`): what a verb that passes a map column on must keep.
fn expectMaps(what: []const u8, f: Frame) !void {
    if (oom_mode or fm.mapsConform(f)) return;
    std.debug.print("{s}: a map column holds a row that is no map (len={d})\n", .{ what, f.len });
    for (f.columns, 0..) |c, i| std.debug.print("  column {d} {s} {t} storage {t}\n", .{ i, c.name, c.type, f.columnAt(i) });
    return error.MapsDoNotConform;
}

/// Every `.time` column of `f` holds only a time of day (an int in `[0, us_per_day)`) or null:
/// whatever a verb does with one, the cell never leaves the day.
fn expectTimes(what: []const u8, f: Frame) !void {
    for (f.columns, 0..) |c, ci| {
        if (c.type != .time) continue;
        const col = f.columnAt(ci);
        for (0..f.len) |ri| {
            const v = col.get(ri);
            if (v == .null) continue;
            if (v == .int and vm.isTimeOfDay(v.int)) continue;
            std.debug.print("{s}: time column {d} row {d} holds {any}\n", .{ what, ci, ri, v });
            return error.TimeOutOfDay;
        }
    }
}

/// Every `.binary` column of `f` holds only text storage (or no storage, all null): cells are
/// bytes in the text arrays, whatever a verb did with them (B6 invariant).
fn expectBinary(what: []const u8, f: Frame) !void {
    for (f.columns, 0..) |c, ci| {
        if (c.type != .binary) continue;
        switch (f.columnAt(ci)) {
            .text, .nulls => {},
            else => {
                std.debug.print("{s}: binary column {d} has storage {t}\n", .{ what, ci, f.columnAt(ci) });
                return error.BinaryNotText;
            },
        }
    }
}

/// The verbs whose result's widths the harness checks: every one (W11: a verb that passes a
/// width column on keeps its array, one that computes a width result conforms it).
fn widthChecked(v: Verb) bool {
    _ = v;
    return true;
}

/// Whether the frame a verb was handed held its widths (a verb that passes a column on cannot
/// give back more than it got).
var input_conforms = true;

/// Whether the frame a verb was handed held its arrays' widths.
var input_arrays_conform = true;
/// Whether the frame a verb was handed held maps (`frame.mapsConform`).
var input_maps_conform = true;

/// Results checked by `expectWidths` that held at least one width column (reach of the check).
var width_checks: u64 = 0;

fn expectWellFormed(what: []const u8, f: Frame) !void {
    if (!wellFormed(f)) {
        std.debug.print("{s}: result is not well formed (len={d}, columns={d}, data={d})\n", .{ what, f.len, f.columns.len, f.data.len });
        for (f.columns, 0..) |c, i| std.debug.print("  column {d} {s} {t} storage {t}\n", .{ i, c.name, c.type, f.columnAt(i) });
        return error.NotWellFormed;
    }
}

// ── values and frames ───────────────────────────────────────────────────────

const name_pool = [_][]const u8{ "c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9" };

const text_pool = [_][]const u8{
    "",           "a",    "b",         "abc",  "Hello",  " pad ",  "\xc3\xa9\xe2\x82\xac", "\xff\xfe",     "NA",           "1",
    "2.5",        "true", "a,b",       "q\"x", "l1\nl2", "x|y",    "\xf0\x9f\x98\x80",     "\x00",         "-7",           "1e3",
    "2020-01-01", "\r\n", "aaaa bbbb", "Zz",   "\x80",   "ab\xc3", "e\xcc\x81",            "\xef\xac\x81", "\xe1\xba\x9e", "\xc7\x86",
    "A\xcc\x8a",
};

const date_pool = [_][]const u8{ "2020-01-01", "2020-02-29", "1999-12-31", "0000-01-01", "9999-12-31", "2020-13-45", "", "x", "2021-02-29", "2020-1-1" };

const int_edges = [_]i64{ 0, 1, -1, 2, 10, 100, std.math.minInt(i64), std.math.maxInt(i64), 1 << 53, (1 << 53) + 1, -(1 << 53) };

fn genInt(src: anytype) i64 {
    if (chance(src, 60)) return range(src, i64, -5, 5);
    if (chance(src, 70)) return pickOf(src, i64, &int_edges);
    return src.value(i64);
}

fn genFloat(src: anytype) f64 {
    return switch (below(src, 11)) {
        0 => std.math.nan(f64),
        1 => std.math.inf(f64),
        2 => -std.math.inf(f64),
        3 => -0.0,
        4 => 0.0,
        5 => 1e308,
        6 => 5e-324,
        7 => @as(f64, @floatFromInt(range(src, i32, -40, 40))) / 4.0,
        8 => @bitCast(src.value(u64)),
        9 => -1.7976931348623157e308,
        else => @as(f64, @floatFromInt(range(src, i32, -9, 9))),
    };
}

fn genDecimal(src: anytype) i128 {
    return switch (below(src, 6)) {
        0 => 0,
        1 => @as(i128, range(src, i32, -1000, 1000)) * df.decimal_scale,
        2 => @divTrunc(df.decimal_scale, 3) * range(src, i8, -3, 3),
        3 => std.math.maxInt(i128),
        4 => std.math.minInt(i128),
        else => src.value(i128),
    };
}

fn genText(src: anytype, a: Allocator) []const u8 {
    if (chance(src, 75)) return pickOf(src, []const u8, &text_pool);
    const n = below(src, 9);
    const b = a.alloc(u8, n) catch return "";
    src.bytes(b);
    return b;
}

const bytes_pool = [_][]const u8{ "", "\x00", "\x00ab", "hello", "\xff\xfe", "\xc3\xa9", "\xc3", "\xed\xa0\x80", "a|b", "\"\\'" };

/// Raw bytes for a `.binary` cell: the edge cases (empty, NUL, 0xff, a valid and a truncated
/// UTF-8 sequence, a surrogate) or up to 12 random bytes.
fn genBytes(src: anytype, a: Allocator) []const u8 {
    if (chance(src, 40)) return pickOf(src, []const u8, &bytes_pool);
    const n = below(src, 13);
    const b = a.alloc(u8, n) catch return "";
    src.bytes(b);
    return b;
}

fn genValue(src: anytype, a: Allocator) Value {
    return switch (below(src, 7)) {
        0 => .null,
        1 => .{ .int = genInt(src) },
        2 => .{ .float = genFloat(src) },
        3 => .{ .text = genText(src, a) },
        4 => .{ .bool = chance(src, 50) },
        5 => .{ .decimal = genDecimal(src) },
        else => .{ .int = range(src, i64, -3, 3) },
    };
}

/// `int8`..`float32` are the fixed-width numbers (wave W11): a column of one of them holds its
/// own array (`frame.conform`), its cells drawn from the width's edges.
const Kind = enum { int, float, bool, decimal, text, date, timestamp, time, binary, boxed, nulls, list, record, int8, int16, int32, uint8, uint16, uint32, uint64, float32, array, map };

const base_kinds = [_]Kind{ .int, .float, .bool, .decimal, .text, .date, .timestamp, .time, .binary, .boxed, .nulls, .list, .record, .array, .map };
const width_kinds = [_]Kind{ .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float32 };

/// One column in four or so is a width.
fn pickKind(src: anytype) Kind {
    if (chance(src, 28)) return pickOf(src, Kind, &width_kinds);
    return pickOf(src, Kind, &base_kinds);
}

/// The type of a width kind, null for any other.
fn widthOf(k: Kind) ?ColumnType {
    return switch (k) {
        .int8 => .int8,
        .int16 => .int16,
        .int32 => .int32,
        .uint8 => .uint8,
        .uint16 => .uint16,
        .uint32 => .uint32,
        .uint64 => .uint64,
        .float32 => .float32,
        else => null,
    };
}

/// A Float32 the generators draw: subnormals, infinities and NaN (unless `finite`), the extremes,
/// both zeros, short decimals, any bit pattern.
fn genF32(src: anytype, finite: bool) f32 {
    return switch (below(src, 10)) {
        0 => if (finite) 1.5 else std.math.nan(f32),
        1 => if (finite) -2.5 else std.math.inf(f32),
        2 => if (finite) 0.1 else -std.math.inf(f32),
        3 => std.math.floatTrueMin(f32),
        4 => std.math.floatMin(f32) / 2, // a subnormal
        5 => std.math.floatMax(f32),
        6 => -0.0,
        7 => 0.0,
        8 => blk: {
            const x: f32 = @bitCast(src.value(u32));
            break :blk if (finite and !std.math.isFinite(x)) 0.25 else x;
        },
        else => @as(f32, @floatFromInt(range(src, i32, -40, 40))) / 4.0,
    };
}

/// A cell of the width type `ty`: its minimum, maximum, 0, 1, their neighbours, any value of
/// the range, and for UInt64 one above 2^63 (a `Value.uint`).
fn genWidthValue(src: anytype, ty: ColumnType, finite: bool) Value {
    if (ty == .float32) return .{ .float = genF32(src, finite) };
    const lo = dtype.intMin(ty);
    const hi = dtype.intMax(ty);
    const span: u128 = @intCast(hi - lo + 1);
    const x: i128 = switch (below(src, 9)) {
        0 => lo,
        1 => hi,
        2 => 0,
        3 => 1,
        4 => lo + 1,
        5 => hi - 1,
        6 => if (ty == .uint64) (@as(i128, 1) << 63) + @as(i128, src.value(u64) % (1 << 63)) else hi,
        else => lo + @as(i128, @intCast(@as(u128, src.value(u64)) % span)),
    };
    return dtype.intValue(x).?; // every width's range is inside Int64 or UInt64
}

/// A list cell of 0-4 small ints, texts or nulls (a nested list one time in eight), in
/// storage of its own: what a reader or a `FrameBuilder` hands the verbs.
fn genList(src: anytype, a: Allocator, depth: u8) Value {
    const n = below(src, 5);
    const cells = a.alloc(Value, n) catch return .null;
    const text = chance(src, 30);
    for (cells) |*c| c.* = if (chance(src, 15))
        .null
    else if (depth < 2 and chance(src, 12))
        genList(src, a, depth + 1)
    else if (text)
        .{ .text = pickOf(src, []const u8, &text_pool) }
    else
        .{ .int = range(src, i64, -3, 3) };
    const items = a.create(ColumnData) catch return .null;
    items.* = df.columnFromCells(a, cells) catch return .null;
    return .{ .list = .{ .items = items, .start = 0, .end = @intCast(n) } };
}

/// An array cell of `w` ints or nulls, in storage of its own.
fn genArray(src: anytype, a: Allocator, w: u32) Value {
    const cells = a.alloc(Value, w) catch return .null;
    for (cells) |*c| c.* = if (chance(src, 15)) .null else .{ .int = range(src, i64, -3, 3) };
    const items = a.create(ColumnData) catch return .null;
    items.* = df.columnFromCells(a, cells) catch return .null;
    return .{ .list = .{ .items = items, .start = 0, .end = w } };
}

/// A map cell (`ColumnType.map`): up to three `{key, value}` entries, keys text from the pool or
/// small ints, never null; a key repeats one time in four (polars stores the repeat); values
/// small ints or null.
fn genMap(src: anytype, a: Allocator, int_keys: bool) Value {
    const n = below(src, 4);
    const ks = a.alloc(Value, n) catch return .null;
    const vs = a.alloc(Value, n) catch return .null;
    for (ks, vs, 0..) |*k, *v, i| {
        k.* = if (i > 0 and chance(src, 25)) ks[below(src, i)] else if (int_keys) .{ .int = range(src, i64, -2, 2) } else .{ .text = pickOf(src, []const u8, &text_pool) };
        v.* = if (chance(src, 15)) .null else .{ .int = range(src, i64, -3, 3) };
    }
    const ends = [1]u32{@intCast(n)};
    const col = fm.mapStorage(a, &ends, null, ks, vs) catch return .null;
    return .{ .list = col.list.at(0) orelse return .null };
}

/// The declared entries column of a generated map column: `{key, value: int}`.
const map_text_fields = [_]Column{ .{ .name = "key", .type = .text }, .{ .name = "value", .type = .int } };
const map_int_fields = [_]Column{ .{ .name = "key", .type = .int }, .{ .name = "value", .type = .int } };
const map_text_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &map_text_fields }};
const map_int_entries = [_]Column{.{ .name = "", .type = .@"struct", .inner = &map_int_fields }};

fn mapHasIntKeys(c: Column) bool {
    return c.inner.len == 1 and c.inner[0].inner.len == 2 and c.inner[0].inner[0].type == .int;
}

const int_items = [_]Column{.{ .name = "", .type = .int }};

const record_names = [_][]const u8{ "x", "y" };

/// A record `{x: small int, y: text}` (either may be null; `y` a list one time in ten).
fn genRecord(src: anytype, a: Allocator) Value {
    const children = a.alloc(ColumnData, 2) catch return .null;
    const x: Value = if (chance(src, 15)) .null else .{ .int = range(src, i64, -3, 3) };
    const y: Value = if (chance(src, 15)) .null else if (chance(src, 10)) genList(src, a, 1) else .{ .text = pickOf(src, []const u8, &text_pool) };
    children[0] = df.columnFromCells(a, &.{x}) catch return .null;
    children[1] = df.columnFromCells(a, &.{y}) catch return .null;
    const st = a.create(df.StructColumn) catch return .null;
    st.* = .{ .names = &record_names, .children = children, .len = 1 };
    return .{ .record = .{ .fields = st, .row = 0 } };
}

fn kindType(k: Kind, src: anytype) ColumnType {
    return switch (k) {
        .int => .int,
        .float => .float,
        .bool => .bool,
        .decimal => .decimal,
        .text => .text,
        .date => .date,
        .timestamp => .timestamp,
        .time => .time,
        .binary => .binary,
        .boxed => if (chance(src, 50)) .text else .float,
        .nulls => pickEnum(src, ColumnType),
        .list => .list,
        .array => .array,
        .map => .map,
        .record => .@"struct",
        .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float32 => widthOf(k).?,
    };
}

fn genCell(src: anytype, a: Allocator, k: Kind) Value {
    return switch (k) {
        .int => .{ .int = genInt(src) },
        .float => .{ .float = genFloat(src) },
        .bool => .{ .bool = chance(src, 50) },
        .decimal => .{ .decimal = genDecimal(src) },
        .text => .{ .text = genText(src, a) },
        .date => .{ .text = pickOf(src, []const u8, &date_pool) },
        .timestamp => .{ .int = if (chance(src, 70)) range(src, i64, -2_000_000_000_000_000, 200_000_000_000_000_000) else genInt(src) },
        // A time of day: the day's first and last microsecond, or anywhere in it.
        .time => .{ .int = switch (below(src, 4)) {
            0 => 0,
            1 => 86_399_999_999,
            else => range(src, i64, 0, 86_399_999_999),
        } },
        .binary => .{ .text = genBytes(src, a) },
        .boxed => genValue(src, a),
        .nulls => .null,
        .list => genList(src, a, 0),
        .array => genArray(src, a, 0),
        .map => genMap(src, a, false),
        .record => genRecord(src, a),
        .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float32 => genWidthValue(src, widthOf(k).?, false),
    };
}

fn genColumn(src: anytype, a: Allocator, k: Kind, n: usize, array_width: u32, int_keys: bool) !ColumnData {
    const null_pct: usize = pickOf(src, usize, &.{ 0, 0, 10, 50, 100 });
    const cells = try a.alloc(Value, n);
    for (cells) |*c| c.* = if (chance(src, null_pct)) .null else if (k == .array) genArray(src, a, array_width) else if (k == .map) genMap(src, a, int_keys) else genCell(src, a, k);
    const col = try df.columnFromCells(a, cells);
    // A width column holds its own array, whatever the cells made.
    if (widthOf(k)) |ty| return fm.conform(a, col, ty, n);
    return col;
}

fn genRows(src: anytype) usize {
    return switch (below(src, 5)) {
        0 => 0,
        1 => range(src, usize, 1, 3),
        2 => range(src, usize, 60, 66),
        else => range(src, usize, 1, 16),
    };
}

/// A frame of columns named from the pool starting at `first`, kinds at random.
fn genFrame(src: anytype, a: Allocator, first: usize, n_rows: usize) !Frame {
    const nc = range(src, usize, 1, 8);
    const cols = try a.alloc(Column, nc);
    const data = try a.alloc(ColumnData, nc);
    for (cols, data, 0..) |*c, *d, i| {
        const k = pickKind(src);
        const ty = kindType(k, src);
        // A timestamp column carries a zone one time in three (dataframe S2 wave W7).
        const zone: ?[]const u8 = if (ty == .timestamp and chance(src, 33)) pickOf(src, []const u8, &.{ "Europe/Prague", "America/New_York", "Asia/Kolkata", "UTC" }) else null;
        c.* = .{ .name = name_pool[(first + i) % name_pool.len], .type = ty, .time_zone = zone };
        // An array column: a width of 0 to 4 and ints, as its declared element.
        if (k == .array) {
            c.array_width = @intCast(below(src, 5));
            c.inner = &int_items;
        }
        // A map column: text or int keys, int values, as its declared entries.
        var int_keys = false;
        if (k == .map) {
            int_keys = chance(src, 30);
            c.inner = if (int_keys) &map_int_entries else &map_text_entries;
        }
        d.* = try genColumn(src, a, k, n_rows, c.array_width, int_keys);
    }
    return .{ .columns = cols, .data = data, .len = n_rows };
}

fn kindOfType(t: ColumnType) Kind {
    return switch (t) {
        .int => .int,
        .int8 => .int8,
        .int16 => .int16,
        .int32 => .int32,
        .uint8 => .uint8,
        .uint16 => .uint16,
        .uint32 => .uint32,
        .uint64 => .uint64,
        .float => .float,
        .float32 => .float32,
        .bool => .bool,
        .decimal => .decimal,
        .text => .text,
        .date => .date,
        .timestamp, .duration => .timestamp,
        .time => .time,
        .binary => .binary,
        .categorical => .text,
        .list => .list,
        .array => .array,
        .map => .map,
        .@"struct" => .record,
    };
}

/// Same columns and types as `like`, other rows.
fn genFrameLike(src: anytype, a: Allocator, like: Frame, n_rows: usize) !Frame {
    const data = try a.alloc(ColumnData, like.columns.len);
    for (like.columns, data) |c, *d| {
        // An array column keeps its width: no mixed draw.
        const k: Kind = if (c.type != .array and c.type != .map and chance(src, 8)) .boxed else kindOfType(c.type);
        // A declared width keeps its array even when the draw was a mixed column.
        d.* = try fm.conformColumn(a, try genColumn(src, a, k, n_rows, c.array_width, mapHasIntKeys(c)), c, n_rows);
    }
    return .{ .columns = like.columns, .data = data, .len = n_rows };
}

// ── names and specs ─────────────────────────────────────────────────────────

fn pickCol(src: anytype, f: Frame) []const u8 {
    if (f.columns.len != 0 and chance(src, 92)) return f.columns[below(src, f.columns.len)].name;
    return pickOf(src, []const u8, &name_pool);
}

fn pickCols(src: anytype, a: Allocator, f: Frame, max: usize) ![]const []const u8 {
    const n = range(src, usize, 0, max);
    const out = try a.alloc([]const u8, n);
    for (out) |*o| o.* = pickCol(src, f);
    return out;
}

fn pickCols1(src: anytype, a: Allocator, f: Frame, max: usize) ![]const []const u8 {
    const out = try pickCols(src, a, f, max);
    if (out.len != 0) return out;
    const one = try a.alloc([]const u8, 1);
    one[0] = pickCol(src, f);
    return one;
}

fn genQ(src: anytype) f64 {
    return switch (below(src, 6)) {
        0 => std.math.nan(f64),
        1 => 1.5,
        2 => -0.5,
        3 => 0,
        4 => 1,
        else => @as(f64, @floatFromInt(below(src, 101))) / 100.0,
    };
}

fn genOperand(src: anytype, f: Frame) df.Operand {
    return if (chance(src, 60)) .{ .col = pickCol(src, f) } else .{ .num = genFloat(src) };
}

/// Counts the tag of every generated node (reach of the `Expr` arms), then hands it back.
fn genExpr(src: anytype, a: Allocator, f: Frame, depth: usize) Allocator.Error!*const df.Expr {
    const e = try genExprRaw(src, a, f, depth);
    expr_emitted[@backingInt(std.meta.activeTag(e.*))] += 1;
    return e;
}

fn genExprRaw(src: anytype, a: Allocator, f: Frame, depth: usize) Allocator.Error!*const df.Expr {
    const e = try a.create(df.Expr);
    const leaf = depth >= 3 or chance(src, 25);
    if (leaf) {
        e.* = if (chance(src, 60)) .{ .col = pickCol(src, f) } else .{ .lit = genValue(src, a) };
        return e;
    }
    const x = try genExpr(src, a, f, depth + 1);
    // Waves W2-W5 and W8 (strings, regex, dates and times, zones, folds, normalize) and the
    // shapes that stress the walk: shared sub-expressions and a very deep chain.
    if (chance(src, 50)) {
        e.* = try genExprS2(src, a, f, depth, x);
        return e;
    }
    e.* = switch (below(src, 38)) {
        0, 1, 2 => .{ .unary = .{ .op = pickUnary(src), .x = x } },
        3, 4, 5, 6 => .{ .binary = .{ .op = pickEnum(src, df.Binary), .l = x, .r = try genExpr(src, a, f, depth + 1) } },
        7 => blk: {
            const vals = try a.alloc(Value, below(src, 4));
            for (vals) |*v| v.* = genValue(src, a);
            break :blk .{ .is_in = .{ .x = x, .values = vals } };
        },
        8 => .{ .if_else = .{ .cond = x, .then = try genExpr(src, a, f, depth + 1), .otherwise = try genExpr(src, a, f, depth + 1) } },
        9 => blk: {
            const xs = try a.alloc(df.Expr, range(src, usize, 0, 3));
            for (xs) |*c| c.* = (try genExpr(src, a, f, depth + 1)).*;
            break :blk .{ .coalesce = xs };
        },
        10 => .{ .cast = .{ .x = x, .to = pickEnum(src, ColumnType) } },
        11 => .{ .replace = .{ .x = x, .from = pickOf(src, []const u8, &.{ "", "a", "b", "ab" }), .to = pickOf(src, []const u8, &.{ "", "zz", "\xff" }) } },
        12 => .{ .round = .{ .x = x, .decimals = pickOf(src, i32, &.{ 0, 1, 2, -1, -300, 400, std.math.minInt(i32), std.math.maxInt(i32) }), .mode = pickEnum(src, df.RoundMode) } },
        13 => .{ .pad = .{ .x = x, .width = pickOf(src, usize, &.{ 0, 1, 5, 40, 4096 }), .side = pickEnum(src, df.PadSide), .fill = pickOf(src, u21, &.{ ' ', '0', 0x20ac, 0x10ffff }) } },
        14 => .{ .slice = .{ .x = x, .offset = genInt(src), .length = if (chance(src, 50)) null else range(src, usize, 0, 5) } },
        15 => .{ .strip_chars = .{ .x = x, .chars = if (chance(src, 50)) null else pickOf(src, []const u8, &.{ "", "a ", "\xff" }), .side = pickEnum(src, df.StripSide) } },
        16 => .{ .to_integer = .{ .x = x, .base = pickOf(src, u8, &.{ 10, 2, 16, 36, 1, 0, 37, 255 }) } },
        17 => .{ .dt = .{ .x = x, .part = pickEnum(src, df.DtPart) } },
        18 => .{ .strptime = .{ .x = x, .format = pickOf(src, []const u8, &.{ "%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%d/%m/%y", "%", "%Q", "" }), .to = pickEnum(src, df.ParseTo) } },
        19 => .{ .strftime = .{ .x = x, .format = pickOf(src, []const u8, &.{ "%Y-%m-%d", "%H:%M:%S.%f", "%A %B", "%", "", "%H:%M %z %Z", "%:z" }) } },
        20 => .{ .offset_by = .{ .x = x, .by = pickOf(src, []const u8, &.{ "1d", "1mo2d", "-3h", "", "9999999999999d", "1x" }) } },
        21 => if (chance(src, 50))
            .{ .truncate = .{ .x = x, .every = pickOf(src, []const u8, &.{ "1h", "1d", "1mo", "0d", "", "2w" }) } }
        else
            .{ .add_business_days = .{ .x = x, .n = genInt(src) } },
        // ── list and struct (S3 step 3) ──
        22, 23, 24 => .{ .list = .{ .x = x, .op = genListOp(src, a) } },
        25 => .{ .field = .{ .x = x, .name = pickOf(src, []const u8, &.{ "x", "y", "z", "1", "" }) } },
        26 => blk: {
            const xs = try a.alloc(df.Expr, range(src, usize, 0, 3));
            for (xs) |*c| c.* = (try genExpr(src, a, f, depth + 1)).*;
            break :blk .{ .concat_list = xs };
        },
        27 => blk: {
            const fs = try a.alloc(df.NamedExpr, range(src, usize, 0, 3));
            for (fs) |*nf| nf.* = .{ .name = pickOf(src, []const u8, &record_names_ext), .x = (try genExpr(src, a, f, depth + 1)).* };
            break :blk .{ .struct_of = fs };
        },
        28 => if (chance(src, 50))
            .{ .split = .{ .x = x, .by = pickOf(src, []const u8, &.{ ",", "", "ab", "\xff", "a" }), .inclusive = chance(src, 50), .limit = if (chance(src, 50)) null else range(src, usize, 0, 3) } }
        else
            .{ .split_regex = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool), .limit = if (chance(src, 50)) null else range(src, usize, 0, 3) } },
        // ── dataframe S2 wave W6: list rest, list.eval, struct field ops ──
        29 => .{ .list_set = .{ .x = x, .y = try genExpr(src, a, f, depth + 1), .op = pickEnum(src, df.SetOp) } },
        30 => .{ .list_gather = .{ .x = x, .idx = try genExpr(src, a, f, depth + 1), .null_on_oob = chance(src, 50) } },
        31 => .{ .repeat_by = .{ .x = x, .by = try genExpr(src, a, f, depth + 1) } },
        32 => .{ .list_to_struct = .{ .x = x, .names = pickOf(src, []const []const u8, &.{ &.{ "p", "q" }, &.{"p"}, &.{ "p", "p" }, &.{}, &.{ "a", "b", "c", "d" } }) } },
        33 => .{ .list_sample = .{ .x = x, .n = if (chance(src, 50)) range(src, usize, 0, 4) else null, .fraction = null, .with_replacement = chance(src, 50), .shuffle = chance(src, 50), .seed = below(src, 8) } },
        34 => blk: {
            const elem = try a.create(df.Expr);
            elem.* = .element;
            expr_emitted[@backingInt(std.meta.activeTag(elem.*))] += 1;
            const body = try a.create(df.Expr);
            body.* = switch (below(src, 5)) {
                0 => .{ .unary = .{ .op = pickUnary(src), .x = elem } },
                1 => .{ .binary = .{ .op = pickEnum(src, df.Binary), .l = elem, .r = try genExpr(src, a, f, depth + 1) } },
                2 => .{ .list = .{ .x = elem, .op = genListOp(src, a) } },
                // The list's own elements (polars `pl.element().sum()`, `.rank()`, ...), alone or
                // combined row-wise with the element (`element - element.mean()`).
                else => blk2: {
                    const eo = try a.create(df.Expr);
                    eo.* = .{ .element_op = .{ .x = elem, .op = genElemOp(src) } };
                    expr_emitted[@backingInt(std.meta.activeTag(eo.*))] += 1;
                    if (chance(src, 50)) break :blk2 eo.*;
                    // An element_op of an element_op, or one mixed with the element.
                    if (chance(src, 50)) break :blk2 .{ .element_op = .{ .x = eo, .op = genElemOp(src) } };
                    break :blk2 .{ .binary = .{ .op = pickEnum(src, df.Binary), .l = elem, .r = eo } };
                },
            };
            break :blk if (chance(src, 50)) .{ .list_eval = .{ .x = x, .body = body } } else .{ .list_filter = .{ .x = x, .pred = body } };
        },
        35 => switch (below(src, 4)) {
            0 => .{ .struct_op = .{ .x = x, .op = .{ .rename_fields = pickOf(src, []const []const u8, &.{ &.{ "p", "q" }, &.{"p"}, &.{ "p", "p" }, &.{} }) } } },
            1 => .{ .struct_op = .{ .x = x, .op = .{ .map_fields = pickOf(src, df.NameMap, &.{ .lower, .upper, .{ .prefix = "f_" }, .{ .suffix = "_z" }, .{ .replace = .{ .from = "x", .to = "y" } }, .{ .replace = .{ .from = "", .to = "y" } } }) } } },
            2 => .{ .struct_op = .{ .x = x, .op = .{ .drop = pickOf(src, []const []const u8, &.{ &.{"x"}, &.{ "x", "y" }, &.{} }) } } },
            else => blk: {
                const fs = try a.alloc(df.NamedExpr, range(src, usize, 0, 2));
                for (fs) |*nf| nf.* = .{ .name = pickOf(src, []const u8, &record_names_ext), .x = (try genExpr(src, a, f, depth + 1)).* };
                break :blk .{ .struct_fields = .{ .x = x, .fields = fs, .keep = chance(src, 50) } };
            },
        },
        // ── dataframe S2 wave W7: a zone carried by the column ──
        37 => switch (below(src, 3)) {
            0 => .{ .convert_time_zone = .{ .x = x, .zone = pickOf(src, ?[]const u8, &.{ "Europe/Prague", "America/New_York", "UTC", null, "Nowhere/Land" }) } },
            1 => .{ .replace_time_zone = .{ .x = x, .zone = pickOf(src, ?[]const u8, &.{ "Europe/Prague", "Asia/Kolkata", null, "Nowhere/Land" }), .policy = pickEnum(src, df.TzPolicy) } },
            else => .{ .cast = .{ .x = x, .to = pickEnum(src, ColumnType), .zone = pickOf(src, ?[]const u8, &.{ null, "Asia/Kolkata", "Nowhere/Land" }) } },
        },
        else => if (chance(src, 50))
            .{ .extract_all = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool), .group = range(src, usize, 0, 2) } }
        else
            .{ .extract_groups = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool) } },
    };
    return e;
}

// ── dataframe S2 waves W2-W5, W8: the Expr arms the first generator lacks ──

const n_expr_tags = std.enums.values(std.meta.Tag(df.Expr)).len;
const n_unary = std.enums.values(df.Unary).len;
const n_win_tags = std.enums.values(std.meta.Tag(df.WindowOp)).len;
var expr_emitted: [n_expr_tags]u64 = @splat(0);
var unary_emitted: [n_unary]u64 = @splat(0);
var win_emitted: [n_win_tags]u64 = @splat(0);
/// Root tag of a `mutate` expression that evaluated / was refused: a tag that is only ever
/// refused (`BadExpr` on every draw) is generated but never run.
var expr_root_ok: [n_expr_tags]u64 = @splat(0);
var expr_root_err: [n_expr_tags]u64 = @splat(0);

fn pickUnary(src: anytype) df.Unary {
    const u = pickEnum(src, df.Unary);
    unary_emitted[@backingInt(u)] += 1;
    return u;
}

fn printExprTable() void {
    for (std.enums.values(std.meta.Tag(df.Expr)), 0..) |t, i|
        std.debug.print("REACH dataframe expr_{t}_emitted={d} root_ok={d} root_err={d}\n", .{ t, expr_emitted[i], expr_root_ok[i], expr_root_err[i] });
    for (std.enums.values(df.Unary), 0..) |u, i| std.debug.print("REACH dataframe unary_{t}_emitted={d}\n", .{ u, unary_emitted[i] });
    for (std.enums.values(std.meta.Tag(df.WindowOp)), 0..) |t, i| std.debug.print("REACH dataframe winop_{t}_emitted={d}\n", .{ t, win_emitted[i] });
}

/// Every `Expr` tag, `Unary` op and `WindowOp` tag was generated at least once (`element`
/// and the leaves included).
fn expectExprReach() !void {
    var missing = false;
    for (std.enums.values(std.meta.Tag(df.Expr)), 0..) |t, i| if (expr_emitted[i] == 0) {
        std.debug.print("reach: Expr arm {t} never generated\n", .{t});
        missing = true;
    };
    for (std.enums.values(df.Unary), 0..) |u, i| if (unary_emitted[i] == 0) {
        std.debug.print("reach: Unary {t} never generated\n", .{u});
        missing = true;
    };
    for (std.enums.values(std.meta.Tag(df.WindowOp)), 0..) |t, i| if (win_emitted[i] == 0) {
        std.debug.print("reach: WindowOp {t} never generated\n", .{t});
        missing = true;
    };
    if (missing) return error.HarnessDoesNotReach;
}

fn countRoot(e: df.Expr, ok: bool) void {
    const i = @backingInt(std.meta.activeTag(e));
    if (ok) expr_root_ok[i] += 1 else expr_root_err[i] += 1;
}

const str_pool = [_][]const u8{ "", "a", "ab", "abc", "\xc3\xa9", "\xff", "e\xcc\x81", " ", "-" };
const pat_lists = [_][]const []const u8{ &.{}, &.{"a"}, &.{ "a", "b" }, &.{ "", "a" }, &.{"\xff"}, &.{ "ab", "a", "\xc3\xa9" }, &.{ "A", "B" } };
const with_lists = [_][]const []const u8{ &.{}, &.{"x"}, &.{ "x", "y" }, &.{ "", "" }, &.{ "\xff", "z" }, &.{ "1", "2", "3" } };
const with_pool = [_][]const u8{ "", "$1", "${n}", "$$", "\xff", "x", "$0$0" };
const zone_pool = [_][]const u8{ "Europe/Prague", "America/New_York", "UTC", "Nowhere/Land", "", "Asia/Kolkata", "Pacific/Chatham" };
const edge_counts = [_]usize{ 0, 1, 2, 3, 5, 40, 4096, std.math.maxInt(usize) };
const edge_starts = [_]i64{ 0, 1, -1, 2, -3, 100, std.math.minInt(i64), std.math.maxInt(i64) };

fn subExpr(src: anytype, a: Allocator, f: Frame, depth: usize, x: *const df.Expr) Allocator.Error!*const df.Expr {
    // One time in six the very node `x` again: a shared sub-expression, a DAG.
    if (chance(src, 17)) return x;
    return genExpr(src, a, f, depth + 1);
}

fn optSub(src: anytype, a: Allocator, f: Frame, depth: usize, x: *const df.Expr) Allocator.Error!?*const df.Expr {
    if (chance(src, 50)) return null;
    return try subExpr(src, a, f, depth, x);
}

fn subList(src: anytype, a: Allocator, f: Frame, depth: usize, x: *const df.Expr, max: usize) Allocator.Error![]const df.Expr {
    const xs = try a.alloc(df.Expr, range(src, usize, 0, max));
    for (xs) |*c| c.* = (try subExpr(src, a, f, depth, x)).*;
    return xs;
}

fn genDates(src: anytype, a: Allocator) Allocator.Error![]const df.Date {
    const ds = try a.alloc(df.Date, range(src, usize, 0, 3));
    for (ds) |*d| d.* = switch (below(src, 5)) {
        0 => .{ .y = 2020, .m = 13, .d = 40 },
        1 => .{ .y = std.math.minInt(i32), .m = 0, .d = 0 },
        2 => .{ .y = std.math.maxInt(i32), .m = 12, .d = 31 },
        3 => .{ .y = 1970, .m = 1, .d = 1 },
        else => .{ .y = range(src, i32, 1999, 2021), .m = range(src, u8, 1, 12), .d = range(src, u8, 1, 28) },
    };
    return ds;
}

fn genWeekMask(src: anytype) [7]bool {
    if (chance(src, 40)) return .{ true, true, true, true, true, false, false };
    var m: [7]bool = undefined;
    for (&m) |*b| b.* = chance(src, 50);
    return m;
}

/// A chain of `n` unary nodes over `x`, or a tower where each level uses the level below
/// twice (a DAG of 2^n paths): both are refused or walked in time linear in the nodes.
fn genChain(src: anytype, a: Allocator, x: *const df.Expr) Allocator.Error!df.Expr {
    var cur = x;
    const tower = chance(src, 50);
    const n: usize = if (tower) pickOf(src, usize, &.{ 4, 16, 24, 40, 70 }) else pickOf(src, usize, &.{ 2, 50, 120, 254, 255, 256, 300 });
    for (0..n) |_| {
        const e = try a.create(df.Expr);
        e.* = if (tower)
            .{ .binary = .{ .op = pickEnum(src, df.Binary), .l = cur, .r = cur } }
        else
            .{ .unary = .{ .op = pickUnary(src), .x = cur } };
        expr_emitted[@backingInt(std.meta.activeTag(e.*))] += 1;
        cur = e;
    }
    return cur.*;
}

fn pickStructCol(src: anytype, f: Frame) []const u8 {
    var n: usize = 0;
    for (f.columns) |c| n += @intFromBool(c.type == .@"struct");
    if (n == 0) return pickCol(src, f);
    var k = below(src, n);
    for (f.columns) |c| if (c.type == .@"struct") {
        if (k == 0) return c.name;
        k -= 1;
    };
    return pickCol(src, f);
}

fn genExprS2(src: anytype, a: Allocator, f: Frame, depth: usize, x: *const df.Expr) Allocator.Error!df.Expr {
    return switch (below(src, 56)) {
        0 => .{ .round_sig_figs = .{ .x = x, .digits = pickOf(src, u32, &.{ 0, 1, 3, 15, 17, 400, std.math.maxInt(u32) }) } },
        1 => .{ .is_close = .{
            .l = x,
            .r = try subExpr(src, a, f, depth, x),
            .rel_tol = pickOf(src, f64, &.{ 1e-9, 0, -1, std.math.nan(f64), std.math.inf(f64), 1e308 }),
            .abs_tol = pickOf(src, f64, &.{ 0, 1, -1, std.math.nan(f64), std.math.inf(f64) }),
            .nans_equal = chance(src, 50),
        } },
        2 => .{ .translate = .{ .x = x, .from = pickOf(src, []const u8, &str_pool), .to = pickOf(src, []const u8, &str_pool), .delete = pickOf(src, []const u8, &str_pool) } },
        3 => .{ .contains_any = .{ .x = x, .patterns = pickOf(src, []const []const u8, &pat_lists), .ascii_case_insensitive = chance(src, 50) } },
        // Parity wave B: `extract_many` / `find_many`; `pat_lists` holds an empty pattern (the
        // refusal path), the flag draw sometimes asks for `overlapping` with `leftmost` (refused too).
        44 => .{ .extract_many = .{ .x = x, .patterns = pickOf(src, []const []const u8, &pat_lists), .ascii_case_insensitive = chance(src, 50), .overlapping = chance(src, 35), .leftmost = chance(src, 25) } },
        45 => .{ .find_many = .{ .x = x, .patterns = pickOf(src, []const []const u8, &pat_lists), .ascii_case_insensitive = chance(src, 50), .overlapping = chance(src, 35), .leftmost = chance(src, 25) } },
        4 => .{ .replace_many = .{
            .x = x,
            .patterns = pickOf(src, []const []const u8, &pat_lists),
            .with = pickOf(src, []const []const u8, &with_lists),
            .ascii_case_insensitive = chance(src, 50),
        } },
        5 => .{ .contains_regex = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool) } },
        6 => .{ .extract = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool), .group = range(src, usize, 0, 3) } },
        7 => .{ .count_regex = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool) } },
        8 => .{ .replace_regex = .{
            .x = x,
            .pattern = pickOf(src, []const u8, &regex_pool),
            .with = pickOf(src, []const u8, &with_pool),
            .all = chance(src, 50),
            .literal = chance(src, 25),
            .n = if (chance(src, 50)) null else pickOf(src, usize, &edge_counts),
        } },
        9 => if (chance(src, 50))
            .{ .to_local = .{ .x = x, .zone = pickOf(src, []const u8, &zone_pool) } }
        else
            .{ .from_local = .{ .x = x, .zone = pickOf(src, []const u8, &zone_pool), .policy = pickEnum(src, df.TzPolicy) } },
        10 => .{ .is_between = .{ .x = x, .lower = try subExpr(src, a, f, depth, x), .upper = try subExpr(src, a, f, depth, x), .closed = pickEnum(src, df.Closed) } },
        11 => .{ .concat_str = .{
            .parts = try subList(src, a, f, depth, x, 3),
            .separator = pickOf(src, []const u8, &str_pool),
            .ignore_nulls = chance(src, 50),
            .na_rep = if (chance(src, 50)) null else pickOf(src, []const u8, &str_pool),
        } },
        12 => .{ .fold = .{ .op = pickEnum(src, df.Binary), .parts = try subList(src, a, f, depth, x, 3), .acc = try optSub(src, a, f, depth, x) } },
        13 => .{ .business_day_count = .{ .start = x, .end = try subExpr(src, a, f, depth, x), .week_mask = genWeekMask(src), .holidays = try genDates(src, a) } },
        14 => .{ .make_date = .{ .year = x, .month = try subExpr(src, a, f, depth, x), .day = try subExpr(src, a, f, depth, x) } },
        15 => .{ .make_datetime = .{
            .year = x,
            .month = try subExpr(src, a, f, depth, x),
            .day = try subExpr(src, a, f, depth, x),
            .hour = try optSub(src, a, f, depth, x),
            .minute = try optSub(src, a, f, depth, x),
            .second = try optSub(src, a, f, depth, x),
            .microsecond = try optSub(src, a, f, depth, x),
        } },
        16 => .{ .make_duration = .{
            .weeks = try optSub(src, a, f, depth, x),
            .days = x,
            .hours = try optSub(src, a, f, depth, x),
            .minutes = try optSub(src, a, f, depth, x),
            .seconds = try optSub(src, a, f, depth, x),
            .milliseconds = try optSub(src, a, f, depth, x),
            .microseconds = try optSub(src, a, f, depth, x),
        } },
        17 => .{ .from_epoch = .{ .x = x, .unit = pickEnum(src, df.EpochUnit) } },
        18 => .{ .split_ws = .{ .x = x, .limit = if (chance(src, 50)) null else pickOf(src, usize, &edge_counts) } },
        19 => .{ .rsplit = .{ .x = x, .by = pickOf(src, []const u8, &str_pool), .limit = if (chance(src, 50)) null else pickOf(src, usize, &edge_counts) } },
        20 => .{ .partition = .{ .x = x, .sep = pickOf(src, []const u8, &str_pool), .last = chance(src, 50) } },
        21 => .{ .split_fields = .{ .x = x, .by = pickOf(src, []const u8, &str_pool), .n = pickOf(src, usize, &edge_counts), .rest = chance(src, 50) } },
        22 => .{ .wrap = .{ .x = x, .width = pickOf(src, usize, &edge_counts), .break_long_words = chance(src, 50), .break_on_hyphens = chance(src, 50) } },
        23 => .{ .slice_replace = .{
            .x = x,
            .start = if (chance(src, 40)) null else pickOf(src, i64, &edge_starts),
            .stop = if (chance(src, 40)) null else pickOf(src, i64, &edge_starts),
            .with = pickOf(src, []const u8, &str_pool),
        } },
        24 => if (chance(src, 50))
            .{ .encode = .{ .x = x, .how = pickEnum(src, df.Encoding) } }
        else
            .{ .decode = .{ .x = x, .how = pickEnum(src, df.Encoding) } },
        25 => .{ .affix_any = .{ .x = x, .patterns = pickOf(src, []const []const u8, &pat_lists), .end = chance(src, 50) } },
        26 => .{ .replace_n = .{ .x = x, .from = pickOf(src, []const u8, &str_pool), .to = pickOf(src, []const u8, &str_pool), .n = pickOf(src, usize, &edge_counts) } },
        27 => .{ .match_regex = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool), .full = chance(src, 50) } },
        28 => .{ .to_datetime = .{ .x = x, .mode = pickEnum(src, df.DateMode), .dayfirst = chance(src, 50), .to = pickEnum(src, df.ParseTo) } },
        29 => .{ .td_components = .{ .x = x } },
        30 => .{ .dt_combine = .{ .date = x, .time = try subExpr(src, a, f, depth, x) } },
        31 => .{ .dt_replace = .{
            .x = x,
            .year = try optSub(src, a, f, depth, x),
            .month = try optSub(src, a, f, depth, x),
            .day = try optSub(src, a, f, depth, x),
            .hour = try optSub(src, a, f, depth, x),
            .minute = try optSub(src, a, f, depth, x),
            .second = try optSub(src, a, f, depth, x),
            .microsecond = try optSub(src, a, f, depth, x),
        } },
        32 => .{ .tz_offset = .{ .x = x, .zone = pickOf(src, []const u8, &zone_pool), .kind = pickEnum(src, df.OffsetKind) } },
        33 => .{ .is_business_day = .{ .x = x, .week_mask = genWeekMask(src), .holidays = try genDates(src, a) } },
        34 => .{ .normalize = .{ .x = x, .form = pickEnum(src, df.NormalForm) } },
        35 => try genChain(src, a, x),
        // The old arms again with a shared operand: `l` and `r` the same node.
        36 => .{ .binary = .{ .op = pickEnum(src, df.Binary), .l = x, .r = x } },
        37 => .{ .if_else = .{ .cond = x, .then = x, .otherwise = try subExpr(src, a, f, depth, x) } },
        38 => .{ .concat_list = try subList(src, a, f, depth, x, 3) },
        39 => .{ .is_in = .{ .x = x, .values = &.{} } },
        // `struct_fields` reads the field names from a struct column's storage: only a column serves.
        41 => blk: {
            const xc = try a.create(df.Expr);
            xc.* = .{ .col = pickStructCol(src, f) };
            expr_emitted[@backingInt(std.meta.activeTag(xc.*))] += 1;
            const fs = try a.alloc(df.NamedExpr, range(src, usize, 0, 2));
            for (fs) |*nf| nf.* = .{ .name = pickOf(src, []const u8, &record_names_ext), .x = (try subExpr(src, a, f, depth, x)).* };
            break :blk .{ .struct_fields = .{ .x = xc, .fields = fs, .keep = chance(src, 50) } };
        },
        // Wave W10: regex `find` (literal or not) and a record's JSON text (`x` any kind: a
        // non-struct cell takes the error path, a struct column the schema path).
        42 => .{ .find_regex = .{ .x = x, .pattern = pickOf(src, []const u8, &regex_pool), .literal = chance(src, 25) } },
        43 => .{ .json_encode = .{ .x = if (chance(src, 50)) blk: {
            const xc = try a.create(df.Expr);
            xc.* = .{ .col = pickStructCol(src, f) };
            expr_emitted[@backingInt(std.meta.activeTag(xc.*))] += 1;
            break :blk xc;
        } else x } },
        // The `.binary` operations over any operand (a text or numeric one is `BadExpr`, a binary
        // column or a cast the real path).
        46 => .{ .bin = .{ .x = if (chance(src, 50)) try binOperand(src, a, f, x) else x, .op = genBinOp(src) } },
        // Fixed-size arrays: an operand that is one (a column, a cast, a `concat_arr`) or not.
        47 => .{ .arr = .{ .x = try genArrOperand(src, a, f, depth, x), .op = genListOp(src, a) } },
        48 => .{ .arr_to_struct = .{ .x = try genArrOperand(src, a, f, depth, x), .names = if (chance(src, 60)) null else pickOf(src, []const []const u8, &.{ &.{ "p", "q" }, &.{"p"}, &.{ "p", "p" }, &.{}, &.{ "a", "b", "c", "d" } }) } },
        49 => .{ .arr_dot = .{ .l = try genArrOperand(src, a, f, depth, x), .r = try genArrOperand(src, a, f, depth, x) } },
        50 => .{ .list_dot = .{ .l = x, .r = try subExpr(src, a, f, depth, x) } },
        51 => .{ .concat_arr = try subList(src, a, f, depth, x, 3) },
        52 => .{ .cast = .{ .x = x, .to = .array, .array_width = @intCast(below(src, 5)) } },
        // Maps: an operand that is one (a column, a cast of a list, a cast of a map) or not.
        53 => try genMapExpr(src, a, f, x),
        54 => .{ .cast = .{ .x = try genMapOperand(src, a, f, x), .to = pickOf(src, ColumnType, &.{ .map, .map, .list, .text, .array }), .array_width = @intCast(below(src, 3)) } },
        // `replace_expr`: the pattern and value are literals from the pools (cached once) or any
        // subexpression (a pattern per row, non-text cells and nulls among them).
        55 => .{ .replace_expr = .{
            .x = x,
            .pattern = if (chance(src, 50)) try subExpr(src, a, f, depth, x) else try litText(src, a, &regex_pool),
            .value = if (chance(src, 30)) try subExpr(src, a, f, depth, x) else try litText(src, a, &with_pool),
            .all = chance(src, 50),
            .literal = chance(src, 35),
            .n = if (chance(src, 60)) null else pickOf(src, usize, &edge_counts),
        } },
        else => .{ .strftime = .{ .x = x, .format = pickOf(src, []const u8, &.{ "%Y-%m-%dT%H:%M:%S%.f", "%j %U %w", "%e %p %I", "%s %%", "%G-%V" }) } },
    };
}

/// A map-valued operand for the `map` arms: a column of one (when the frame has any), a cast of
/// `x` to a map, or `x` itself (the error path).
fn genMapOperand(src: anytype, a: Allocator, f: Frame, x: *const df.Expr) Allocator.Error!*const df.Expr {
    const e = try a.create(df.Expr);
    var map_col: ?[]const u8 = null;
    for (f.columns) |c| if (c.type == .map and map_col == null) {
        map_col = c.name;
    };
    e.* = switch (below(src, 6)) {
        0, 1, 2 => if (map_col) |n| .{ .col = n } else .{ .cast = .{ .x = x, .to = .map } },
        3 => .{ .cast = .{ .x = x, .to = .map } },
        else => return x,
    };
    expr_emitted[@backingInt(std.meta.activeTag(e.*))] += 1;
    return e;
}

/// One of the six `map` namespace arms over a map-valued operand.
fn genMapExpr(src: anytype, a: Allocator, f: Frame, x: *const df.Expr) Allocator.Error!df.Expr {
    const m = try genMapOperand(src, a, f, x);
    const key: df.Value = switch (below(src, 5)) {
        0, 1 => .{ .text = pickOf(src, []const u8, &text_pool) },
        2 => .{ .int = range(src, i64, -2, 2) },
        3 => .null,
        else => .{ .bool = true },
    };
    return switch (below(src, 6)) {
        0 => .{ .map_len = .{ .x = m } },
        1 => .{ .map_keys = .{ .x = m } },
        2 => .{ .map_values = .{ .x = m } },
        3 => .{ .map_entries = .{ .x = m } },
        4 => .{ .map_get = .{ .x = m, .key = key } },
        else => .{ .map_contains_key = .{ .x = m, .key = key } },
    };
}

/// An array-valued operand for the `arr` arms: a column of one (when the frame has any), a
/// cast of `x` to an array, a `concat_arr`, or `x` itself (the error path).
fn genArrOperand(src: anytype, a: Allocator, f: Frame, depth: usize, x: *const df.Expr) Allocator.Error!*const df.Expr {
    const e = try a.create(df.Expr);
    var arr_col: ?[]const u8 = null;
    for (f.columns) |c| if (c.type == .array and arr_col == null) {
        arr_col = c.name;
    };
    e.* = switch (below(src, 6)) {
        0, 1, 2 => if (arr_col) |n| .{ .col = n } else .{ .cast = .{ .x = x, .to = .array, .array_width = @intCast(below(src, 5)) } },
        3 => .{ .cast = .{ .x = x, .to = .array, .array_width = @intCast(below(src, 5)) } },
        4 => .{ .concat_arr = try subList(src, a, f, depth, x, 3) },
        else => return x,
    };
    expr_emitted[@backingInt(std.meta.activeTag(e.*))] += 1;
    return e;
}

/// The window module's `Closed` (`df.Closed` is the `is_between` one).
const WinClosed = @import("window.zig").Closed;

const record_names_ext = [_][]const u8{ "x", "y", "x", "" };
/// Empty matches, groups that take no part, a named group, a bad pattern, none.
const regex_pool = [_][]const u8{ "a", "", "a*", "(a)(b)?", "(?P<n>[0-9]+)", "[", "\\d+|x", "(x)|(y)" };

/// A `.binary` operand: a binary column when the frame has one, else a cast of `x` to binary.
fn binOperand(src: anytype, a: Allocator, f: Frame, x: *const df.Expr) Allocator.Error!*const df.Expr {
    for (f.columns) |c| if (c.type == .binary and chance(src, 70)) {
        const p = try a.create(df.Expr);
        p.* = .{ .col = c.name };
        expr_emitted[@backingInt(std.meta.activeTag(p.*))] += 1;
        return p;
    };
    const p = try a.create(df.Expr);
    p.* = .{ .cast = .{ .x = x, .to = .binary } };
    expr_emitted[@backingInt(std.meta.activeTag(p.*))] += 1;
    return p;
}

/// A text literal node drawn from `pool`, or a null literal now and then.
fn litText(src: anytype, a: Allocator, pool: []const []const u8) Allocator.Error!*const df.Expr {
    const p = try a.create(df.Expr);
    p.* = .{ .lit = if (chance(src, 10)) .null else .{ .text = pickOf(src, []const u8, pool) } };
    expr_emitted[@backingInt(std.meta.activeTag(p.*))] += 1;
    return p;
}

fn genBinOp(src: anytype) df.BinaryOp {
    const idx = [_]i64{ 0, 1, -1, 2, -3, 100, std.math.minInt(i64), std.math.maxInt(i64) };
    const lens = [_]u64{ 0, 1, 2, 5, std.math.maxInt(u64) };
    return switch (below(src, 12)) {
        10 => .{ .find = pickOf(src, []const u8, &bytes_pool) },
        11 => .{ .find_many = .{ .patterns = pickOf(src, []const []const u8, &pat_lists), .ascii_case_insensitive = chance(src, 50), .overlapping = chance(src, 35), .leftmost = chance(src, 25) } },
        0 => .{ .contains = pickOf(src, []const u8, &bytes_pool) },
        1 => .{ .starts_with = pickOf(src, []const u8, &bytes_pool) },
        2 => .{ .ends_with = pickOf(src, []const u8, &bytes_pool) },
        3 => .{ .size = pickEnum(src, df.SizeUnit) },
        4 => .{ .get = pickOf(src, i64, &idx) },
        5 => .{ .head = pickOf(src, i64, &idx) },
        6 => .{ .tail = pickOf(src, i64, &idx) },
        7 => .{ .slice = .{ .offset = pickOf(src, i64, &idx), .length = if (chance(src, 40)) null else pickOf(src, u64, &lens) } },
        8 => .{ .encode = pickEnum(src, df.Encoding) },
        else => .{ .reinterpret = .{ .to = pickOf(src, df.ColumnType, &.{ .int, .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float, .float32, .text }), .big_endian = chance(src, 50) } },
    };
}

fn genElemOp(src: anytype) df.ElemOp {
    return switch (below(src, 20)) {
        0 => .sum,
        1 => .mean,
        2 => .median,
        3 => .min,
        4 => .max,
        5 => .count,
        6 => .len,
        7 => .n_unique,
        8 => .first,
        9 => .last,
        10 => .{ .std = pickOf(src, u32, &.{ 0, 1, 2, std.math.maxInt(u32) }) },
        11 => .{ .@"var" = pickOf(src, u32, &.{ 0, 1, 2, std.math.maxInt(u32) }) },
        12 => .{ .quantile = .{ .q = pickOf(src, f64, &.{ 0, 0.3, 0.5, 1, -0.1, 1.5, std.math.nan(f64) }), .interpolation = pickEnum(src, df.Interpolation) } },
        13 => if (chance(src, 50)) .arg_min else .arg_max,
        14 => .{ .rank = .{ .method = pickEnum(src, df.RankMethod), .descending = chance(src, 50) } },
        15 => .{ .cum = .{ .kind = pickEnum(src, df.CumKind), .reverse = chance(src, 50) } },
        16 => if (chance(src, 50)) .{ .diff = pickOf(src, i64, &.{ 0, 1, -1, 2, 100, std.math.minInt(i64), std.math.maxInt(i64) }) } else .{ .shift = pickOf(src, i64, &.{ 0, 1, -1, 2, 100, std.math.minInt(i64), std.math.maxInt(i64) }) },
        17 => if (chance(src, 50)) .reverse else .{ .sort = .{ .descending = chance(src, 50), .nulls_last = chance(src, 50) } },
        else => .unique,
    };
}

/// A column of the frame that the `bin_*` verbs take (int or float), mostly.
fn pickNumCol(src: anytype, f: Frame) []const u8 {
    if (chance(src, 90)) for (f.columns) |c| if (c.type == .int or c.type == .float) return c.name;
    return pickCol(src, f);
}

/// A fraction list or a bin count for `binQuantiles` / `binRanks`.
fn genFractions(src: anytype) df.BinFractions {
    if (chance(src, 40)) return .{ .count = if (chance(src, 90)) range(src, usize, 1, 5) else pickOf(src, usize, &.{ 0, 1 << 40 }) };
    if (chance(src, 85)) return .{ .at = pickOf(src, []const f64, &.{ &.{}, &.{0.5}, &.{ 0.25, 0.75 }, &.{ 0, 1 } }) };
    return .{ .at = pickOf(src, []const f64, &.{ &.{ 0.75, 0.25 }, &.{ -0.1, 2 }, &.{std.math.nan(f64)} }) };
}

fn genDate(src: anytype) ?df.Date {
    if (chance(src, 15)) return null;
    return df.Date.fromOrdinal(pickOf(src, i64, &.{ 0, 1, 365, 19_000, 19_031, -1, 100_000, std.math.maxInt(i64) }));
}

fn genInstant(src: anytype) ?i64 {
    if (chance(src, 15)) return null;
    const day: i64 = 86_400_000_000;
    return pickOf(src, i64, &.{ 0, day, 3 * day, 40 * day, -day, 1 << 50, std.math.minInt(i64), std.math.maxInt(i64) });
}

fn genCalendar(src: anytype) df.CalendarSpec {
    return .{
        .interval = pickOf(src, []const u8, &.{ "1d", "2d", "1h", "1mo", "1w", "0d", "", "-1d", "1x", "1us", "36h" }),
        .closed = pickEnum(src, df.Closed),
        .business = chance(src, 25),
    };
}

const json_pool = [_][]const u8{
    "1",         "-2.5",                        "true",              "null",        "\"x\"",             "[1,2,3]",   "[]",   "{}",
    "{\"a\":1}", "{\"a\":1,\"b\":[true,null]}", "{\"a\":{\"b\":2}}", "[[1],[2,3]]", "{\"a\":1,\"a\":2}", "[1,\"x\"]", "",     "{",
    "tru",       "[1,",                         "\"\\ud800\"",       "1e999",       "{\"a\":1}  ",       "nan",       "\xff", "0123",
};

fn genListOp(src: anytype, a: Allocator) df.ListOp {
    const idx = [_]i64{ 0, 1, -1, 2, -3, 100, std.math.minInt(i64), std.math.maxInt(i64) };
    const ns = [_]usize{ 0, 1, 2, 5, std.math.maxInt(usize) };
    return switch (below(src, 18)) {
        0 => .len,
        1 => .{ .get = pickOf(src, i64, &idx) },
        2 => .{ .contains = genValue(src, a) },
        3 => .{ .count_matches = genValue(src, a) },
        4 => .{ .join = .{ .sep = pickOf(src, []const u8, &.{ "", ",", "\xff" }), .ignore_nulls = chance(src, 50) } },
        5 => .{ .std = range(src, u32, 0, 2) },
        6 => .{ .@"var" = range(src, u32, 0, 2) },
        7 => .{ .sort = .{ .descending = chance(src, 50), .nulls_last = chance(src, 50) } },
        8 => .{ .slice = .{ .offset = pickOf(src, i64, &idx), .length = if (chance(src, 50)) null else pickOf(src, usize, &ns) } },
        9 => .{ .head = pickOf(src, usize, &ns) },
        10 => .{ .tail = pickOf(src, usize, &ns) },
        14 => .{ .gather_every = .{ .n = pickOf(src, usize, &ns), .offset = pickOf(src, usize, &ns) } },
        15 => .{ .shift = pickOf(src, i64, &idx) },
        16 => .{ .diff = .{ .n = pickOf(src, usize, &ns), .drop = chance(src, 50) } },
        17 => .item,
        else => pickOf(src, df.ListOp, &.{ .first, .last, .sum, .mean, .min, .max, .median, .n_unique, .arg_min, .arg_max, .any, .all, .reverse, .unique, .drop_nulls }),
    };
}

fn genEwm(src: anytype, f: Frame) df.Ewm {
    return .{
        .alpha = if (chance(src, 40)) genQ(src) else null,
        .span = if (chance(src, 30)) genFloat(src) else null,
        .com = if (chance(src, 20)) genFloat(src) else null,
        .halflife = if (chance(src, 20)) genFloat(src) else null,
        .adjust = chance(src, 50),
        .ignore_na = chance(src, 50),
        .min_periods = range(src, usize, 0, 3),
        .func = pickEnum(src, @FieldType(df.Ewm, "func")),
        .times_col = if (chance(src, 25)) pickCol(src, f) else null,
    };
}

fn genWinType(src: anytype) df.WinType {
    return switch (below(src, 5)) {
        0 => .{ .exponential = .{ .tau = genFloat(src) } },
        1 => .{ .gaussian = .{ .std = genFloat(src) } },
        2 => .{ .general_gaussian = .{ .p = genFloat(src), .sig = genFloat(src) } },
        3 => .{ .kaiser = .{ .beta = genFloat(src) } },
        else => pickOf(src, df.WinType, &.{ .boxcar, .triang, .hamming, .hann, .bartlett, .barthann, .blackman, .blackmanharris, .nuttall, .flattop, .parzen, .bohman, .cosine }),
    };
}

fn genRollingPair(src: anytype, f: Frame, wins: []const usize) df.RollingPair {
    const timed = chance(src, 25);
    return .{
        .other = pickCol(src, f),
        .window = if (chance(src, 30)) null else pickOf(src, usize, wins),
        .min_periods = if (chance(src, 50)) null else range(src, usize, 0, 3),
        .center = chance(src, 50),
        .ddof = range(src, u32, 0, 3),
        .time_col = if (timed) pickCol(src, f) else null,
        .period = pickOf(src, i64, &.{ 1, 0, -1, 5, std.math.maxInt(i64), std.math.minInt(i64) }),
        .closed = pickEnum(src, WinClosed),
    };
}

fn genWinOp(src: anytype, a: Allocator, f: Frame) Allocator.Error!df.WindowOp {
    const wins = [_]usize{ 0, 1, 2, 3, 5, 20, 100, 1 << 40, std.math.maxInt(usize) };
    const fns = comptime std.enums.values(df.WinFn);
    const op: df.WindowOp = switch (below(src, 26)) {
        16 => .{ .rolling_rank = .{
            .window = if (chance(src, 30)) null else pickOf(src, usize, &wins),
            .min_periods = if (chance(src, 50)) null else range(src, usize, 0, 3),
            .center = chance(src, 50),
            .method = pickEnum(src, df.RankMethod),
            .descending = chance(src, 50),
            .pct = chance(src, 50),
            .time_col = if (chance(src, 25)) pickCol(src, f) else null,
            .period = pickOf(src, i64, &.{ 1, 0, -1, 5, std.math.maxInt(i64), std.math.minInt(i64) }),
            .closed = pickEnum(src, WinClosed),
        } },
        17 => .{ .rolling_corr = genRollingPair(src, f, &wins) },
        18 => .{ .rolling_cov = genRollingPair(src, f, &wins) },
        19 => .{ .ewm_cov = .{ .other = pickCol(src, f), .ewm = genEwm(src, f), .bias = chance(src, 50) } },
        20 => .{ .ewm_corr = .{ .other = pickCol(src, f), .ewm = genEwm(src, f), .bias = chance(src, 50) } },
        15 => .{ .ewm_by = .{
            .time_col = pickCol(src, f),
            .half_life = pickOf(src, i64, &.{ 1, 0, -1, 5, 1000, std.math.maxInt(i64), std.math.minInt(i64) }),
            .func = pickEnum(src, @FieldType(df.EwmBy, "func")),
        } },
        0 => .{ .shift = .{ .n = pickOf(src, i64, &.{ 1, -1, 0, 2, 3, -7, 1000, std.math.minInt(i64), std.math.maxInt(i64) }), .fill = if (chance(src, 50)) .null else .{ .float = 0.5 } } },
        1 => .{ .diff = range(src, i64, -3, 3) },
        2 => .{ .pct_change = pickOf(src, i64, &.{ 1, 0, -1, 2, std.math.minInt(i64) }) },
        3 => .cum_sum,
        4 => pickOf(src, df.WindowOp, &.{ .cum_prod, .cum_min, .cum_max, .cum_count, .row_number }),
        5, 6, 21 => blk: {
            const w = pickOf(src, usize, &wins);
            // A weight per window row (the length must match), only for a window that is small.
            var weights: ?[]const f64 = null;
            if (w >= 1 and w <= 5 and chance(src, 30)) {
                const ws = try a.alloc(f64, if (chance(src, 85)) w else w + 1);
                for (ws) |*x| x.* = genFloat(src);
                weights = ws;
            }
            break :blk .{ .rolling = .{
                .window = w,
                .func = fns[below(src, fns.len)],
                .min_periods = if (chance(src, 50)) null else range(src, usize, 0, 3),
                .center = chance(src, 50),
                .q = genQ(src),
                .ddof = range(src, u32, 0, 3),
                .closed = pickEnum(src, WinClosed),
                .step = pickOf(src, usize, &.{ 1, 0, 2, 3, std.math.maxInt(usize) }),
                .forward = chance(src, 15),
                .weights = weights,
                .win_type = if (weights == null and chance(src, 20)) genWinType(src) else null,
            } };
        },
        7 => .{ .rolling_time = .{
            .time_col = pickCol(src, f),
            .period = pickOf(src, i64, &.{ 1, 0, -1, 5, std.math.maxInt(i64), std.math.minInt(i64) }),
            .func = fns[below(src, fns.len)],
            .min_periods = range(src, usize, 0, 3),
            .q = genQ(src),
            .ddof = range(src, u32, 0, 3),
            .closed = pickEnum(src, WinClosed),
        } },
        8 => .{ .expanding = .{ .func = fns[below(src, fns.len)], .min_periods = range(src, usize, 0, 3), .q = genQ(src), .ddof = range(src, u32, 0, 3) } },
        9 => .{ .ewm = genEwm(src, f) },
        10 => .{ .rank = .{ .method = pickEnum(src, df.RankMethod), .descending = chance(src, 50), .pct = chance(src, 50), .na_option = pickEnum(src, df.RankNa) } },
        11 => .{ .ffill = if (chance(src, 50)) null else range(src, usize, 0, 3) },
        12 => .{ .bfill = if (chance(src, 50)) null else range(src, usize, 0, 3) },
        13 => .{ .interpolate = .{ .extend_last = chance(src, 50) } },
        else => .{ .transform = .{ .func = pickEnum(src, df.AggFn), .q = genQ(src) } },
    };
    win_emitted[@backingInt(std.meta.activeTag(op))] += 1;
    return op;
}

// ── running a verb ──────────────────────────────────────────────────────────

fn record(v: Verb, ok: bool) void {
    const i = @backingInt(v);
    if (ok) verb_ok[i] += 1 else verb_err[i] += 1;
}

/// `d4b.agree`, plus where two different frames first differ.
fn agree(comptime what: []const u8, new: anytype, old: anytype) !void {
    if (oom_mode) return;
    // No rows: which empty array backs a column (`.float` or `.nulls`) is not a result.
    if (new) |nf| {
        if (old) |of| {
            if (nf.len == 0 and of.len == 0 and nf.columns.len == of.columns.len) {
                for (nf.columns, of.columns) |x, y| if (x.type != y.type or !std.mem.eql(u8, x.name, y.name)) break else return;
            }
        } else |_| {}
    } else |_| {}
    // A column that is null in every row: `concat` of frames whose categorical pieces share a
    // dictionary keeps it (SPEC, "unused categories included"), the cell path has no cell to
    // encode and answers `.nulls`. Same type, same (null) cells.
    if (new) |nf| {
        if (old) |of| {
            if (sameUpToNullDictionary(nf, of)) return;
        } else |_| {}
    } else |_| {}
    d4b.agree(what, new, old) catch |e| {
        if (new) |nf| {
            if (old) |of| describeDiff(nf, of) else |_| {}
        } else |_| {}
        return e;
    };
}

fn allNull(c: ColumnData, len: usize) bool {
    for (0..len) |i| if (c.get(i) != .null) return false;
    return true;
}

/// `d4b.sameFrame`, except that a categorical column and a `.nulls` one may stand for the
/// same all-null column.
fn sameUpToNullDictionary(x: Frame, y: Frame) bool {
    if (x.len != y.len or x.columns.len != y.columns.len) return false;
    for (x.columns, y.columns) |c, d| if (c.type != d.type or !std.mem.eql(u8, c.name, d.name)) return false;
    for (0..x.columns.len) |ci| {
        const p = x.columnAt(ci);
        const q = y.columnAt(ci);
        if (d4b.sameColumn(p, q, x.len)) continue;
        const tp = std.meta.activeTag(p);
        const tq = std.meta.activeTag(q);
        if (!((tp == .categorical and tq == .nulls) or (tp == .nulls and tq == .categorical))) return false;
        if (!allNull(p, x.len)) return false;
    }
    return true;
}

fn describeDiff(x: Frame, y: Frame) void {
    std.debug.print("  typed: len={d} columns={d}; cells: len={d} columns={d}\n", .{ x.len, x.columns.len, y.len, y.columns.len });
    const n = @min(x.columns.len, y.columns.len);
    for (0..n) |ci| {
        const cx = x.columns[ci];
        const cy = y.columns[ci];
        const dx = x.columnAt(ci);
        const dy = y.columnAt(ci);
        std.debug.print("  col {d}: {s} {t} {t} | {s} {t} {t}\n", .{ ci, cx.name, cx.type, dx, cy.name, cy.type, dy });
        for (0..@min(x.len, y.len)) |ri| {
            const vx = dx.get(ri);
            const vy = dy.get(ri);
            // The comparator's own notion of "different" (bit patterns: -0.0 is not 0.0).
            if (!sameCell(vx, vy)) {
                std.debug.print("    row {d}: {any} | {any}\n", .{ ri, vx, vy });
                break;
            }
        }
    }
}

/// One result: counted, checked, and (where `cells` is given) compared with the
/// reference path's. Returns the frame, or null on an error.
fn settle(comptime v: Verb, typed: anytype, cells: anytype) !?Frame {
    if (@TypeOf(cells) != void) {
        verb_typed_checked[@backingInt(v)] += 1;
        try agree(@tagName(v), typed, cells);
    }
    if (typed) |f| {
        record(v, true);
        try expectWellFormed(@tagName(v), f);
        if (!oom_mode) try expectTimes(@tagName(v), f);
        if (!oom_mode) try expectBinary(@tagName(v), f);
        if (input_arrays_conform) try expectArrays(@tagName(v), f);
        if (input_maps_conform) try expectMaps(@tagName(v), f);
        if (input_conforms and widthChecked(v)) {
            try expectWidths(@tagName(v), f);
            for (f.columns) |c| if (dtype.isWidth(c.type)) {
                width_checks += 1;
                break;
            };
        }
        return f;
    } else |_| {
        record(v, false);
        return null;
    }
}

fn runVerb(src: anytype, a: Allocator, cur: Frame, v: Verb) !Frame {
    const hooks = struct {
        const v1 = @import("verbs.zig").test_hooks;
        const mo = @import("more.zig").test_hooks;
        const an = @import("analysis.zig").test_hooks;
        const wi = @import("window.zig").test_hooks;
        const ex = @import("expr.zig").test_hooks;
    };
    const f = cur;
    input_conforms = fm.widthsConform(cur);
    input_arrays_conform = fm.arraysConform(cur);
    input_maps_conform = fm.mapsConform(cur);
    const next: ?Frame = switch (v) {
        .filter => blk: {
            const preds = try a.alloc(df.Predicate, range(src, usize, 0, 3));
            for (preds) |*p| p.* = .{ .col = pickCol(src, f), .op = pickEnum(src, df.CmpOp), .value = genValue(src, a) };
            break :blk try settle(.filter, df.filter(a, f, .{ .where = preds, .mode = pickEnum(src, @FieldType(df.FilterSpec, "mode")) }), {});
        },
        .where => blk: {
            const e = try genExpr(src, a, f, 0);
            break :blk try settle(.where, df.where(a, f, e), {});
        },
        .sort => blk: {
            const then = try a.alloc(df.SortKey, range(src, usize, 0, 2));
            for (then) |*t| t.* = .{ .key = pickCol(src, f), .dir = pickEnum(src, df.SortDir) };
            const spec: df.SortSpec = .{ .key = pickCol(src, f), .dir = pickEnum(src, df.SortDir), .then_by = then, .missing = pickEnum(src, @FieldType(df.SortSpec, "missing")) };
            break :blk try settle(.sort, df.sort(a, f, spec), hooks.v1.sortCells(a, f, spec));
        },
        .distinct => blk: {
            break :blk try settle(.distinct, df.distinct(a, f, .{ .keys = try pickCols(src, a, f, 2), .keep = pickEnum(src, @FieldType(df.DistinctSpec, "keep")) }), {});
        },
        .join => blk: {
            const right = try genFrame(src, a, below(src, 3), genRows(src));
            var spec: df.JoinSpec = .{ .how = pickEnum(src, df.JoinHow), .nulls_equal = chance(src, 50), .coalesce_keys = chance(src, 50) };
            if (chance(src, 50)) spec.on = pickCol(src, f) else spec.keys = try pickCols1(src, a, f, 2);
            if (chance(src, 25)) spec.right_on = try pickCols(src, a, right, 2);
            if (chance(src, 50)) spec.suffix = pickOf(src, []const u8, &.{ "_r", "", "c0" });
            break :blk try settle(.join, df.join(a, f, right, spec), hooks.v1.joinCells(a, f, right, spec));
        },
        .join_asof => blk: {
            const right = try genFrame(src, a, below(src, 3), genRows(src));
            const spec: df.AsofSpec = .{
                .on = pickCol(src, f),
                .by = try pickCols(src, a, f, 1),
                .direction = pickEnum(src, @FieldType(df.AsofSpec, "direction")),
                .tolerance = if (chance(src, 50)) null else pickOf(src, f64, &.{ 0, 3.5, std.math.nan(f64), std.math.inf(f64), -1 }),
                .allow_exact = chance(src, 50),
                .suffix = if (chance(src, 50)) "_r" else null,
            };
            break :blk try settle(.join_asof, df.joinAsof(a, f, right, spec), hooks.mo.joinAsofCells(a, f, right, spec));
        },
        .aggregate => blk: {
            const aggs = try a.alloc(df.AggCol, range(src, usize, 0, 3));
            for (aggs, 0..) |*g, i| g.* = .{
                .src = pickCol(src, f),
                .out = name_pool[(i + 5) % name_pool.len],
                .func = pickEnum(src, df.AggFn),
                .q = genQ(src),
                .interpolation = pickEnum(src, df.Interpolation),
                .ddof = range(src, u32, 0, 3),
                .min_count = range(src, usize, 0, 3),
            };
            const spec: df.AggregateSpec = .{
                .group_by = try pickCols(src, a, f, 2),
                .aggs = aggs,
                .fx = if (chance(src, 15)) .{ .rate_col = pickCol(src, f) } else null,
                .skip_na = chance(src, 50),
                .sort_groups = chance(src, 50),
                .drop_missing_keys = chance(src, 50),
            };
            break :blk try settle(.aggregate, df.aggregate(a, f, spec), hooks.v1.aggregateCells(a, f, spec));
        },
        .pivot => blk: {
            const spec: df.PivotSpec = .{
                .row_key = pickCol(src, f),
                .col_key = pickCol(src, f),
                .value_col = pickCol(src, f),
                .agg = pickEnum(src, df.AggFn),
                .q = genQ(src),
                .skip_na = chance(src, 50),
                .fill_value = if (chance(src, 50)) null else genFloat(src),
            };
            break :blk try settle(.pivot, df.pivot(a, f, spec), hooks.v1.pivotCells(a, f, spec));
        },
        .unpivot => blk: {
            const spec: df.UnpivotSpec = .{
                .id_cols = try pickCols(src, a, f, 2),
                .value_cols = try pickCols(src, a, f, 3),
                .out_key = pickOf(src, []const u8, &.{ "variable", "c0", "" }),
                .out_value = pickOf(src, []const u8, &.{ "value", "c1", "" }),
            };
            break :blk try settle(.unpivot, df.unpivot(a, f, spec), hooks.v1.unpivotCells(a, f, spec));
        },
        .window => blk: {
            const spec: df.WindowSpec = .{
                .value_col = pickCol(src, f),
                .out = pickOf(src, []const u8, &.{ "w", "c0", "c1" }),
                .op = try genWinOp(src, a, f),
                .partition_by = try pickCols(src, a, f, 2),
            };
            break :blk try settle(.window, df.window(a, f, spec), hooks.wi.windowCells(a, f, spec));
        },
        .fill_null => blk: {
            const spec: df.FillNullSpec = .{ .subset = try pickCols(src, a, f, 2), .strategy = pickEnum(src, df.FillStrategy), .limit = if (chance(src, 50)) null else range(src, usize, 0, 3) };
            break :blk try settle(.fill_null, df.fillNull(a, f, spec), hooks.an.fillNullCells(a, f, spec));
        },
        .top_k => blk: {
            const spec: df.TopKSpec = .{ .by = try pickCols(src, a, f, 2), .n = pickOf(src, usize, &.{ 0, 1, 3, 10, 100, std.math.maxInt(usize) }), .largest = chance(src, 50), .keep = pickEnum(src, @FieldType(df.TopKSpec, "keep")) };
            break :blk try settle(.top_k, df.topK(a, f, spec), hooks.an.topKCells(a, f, spec));
        },
        .concat => blk: {
            const how = pickEnum(src, df.ConcatHow);
            const n = range(src, usize, 0, 2);
            const frames = try a.alloc(Frame, n + 1);
            frames[0] = f;
            for (frames[1..]) |*g| g.* = if (chance(src, 60) and how != .horizontal) try genFrameLike(src, a, f, genRows(src)) else try genFrame(src, a, below(src, 3), genRows(src));
            break :blk if (how == .diagonal)
                try settle(.concat, df.concat(a, frames, how), hooks.mo.concatByNameCells(a, frames))
            else
                try settle(.concat, df.concat(a, frames, how), {});
        },
        .describe => blk: {
            const cols = try pickCols(src, a, f, 3);
            break :blk try settle(.describe, df.describe(a, f, cols), hooks.mo.describeCells(a, f, cols));
        },
        .value_counts => blk: {
            const spec: df.ValueCountsSpec = .{ .cols = try pickCols1(src, a, f, 2), .out = pickOf(src, []const u8, &.{ "count", "c0" }), .keep_missing = chance(src, 50) };
            break :blk try settle(.value_counts, df.valueCounts(a, f, spec), hooks.mo.valueCountsCells(a, f, spec));
        },
        .mutate => blk: {
            const assigns = try a.alloc(df.Assign, range(src, usize, 0, 2));
            for (assigns) |*s| s.* = .{
                .out = pickOf(src, []const u8, &name_pool),
                .expr = (try genExpr(src, a, f, 0)).*,
                .type = if (chance(src, 50)) null else pickEnum(src, ColumnType),
            };
            const got = try settle(.mutate, df.mutate(a, f, assigns), hooks.ex.mutateCells(a, f, assigns));
            for (assigns) |s| countRoot(s.expr, got != null);
            break :blk got;
        },
        .transpose => blk: {
            const names = try a.alloc([]const u8, if (chance(src, 60)) f.len else range(src, usize, 0, 3));
            for (names) |*n| n.* = pickOf(src, []const u8, &name_pool);
            const spec: df.TransposeSpec = .{
                .header_name = if (chance(src, 50)) null else "name",
                .names = if (chance(src, 50)) names else &.{},
                .names_from = if (chance(src, 30)) pickCol(src, f) else null,
            };
            break :blk try settle(.transpose, df.transpose(a, f, spec), {});
        },
        .dummies => blk: {
            const spec: df.DummiesSpec = .{ .cols = try pickCols(src, a, f, 2), .separator = pickOf(src, []const u8, &.{ "_", "", "\xff" }), .drop_first = chance(src, 50), .dummy_na = chance(src, 50) };
            break :blk try settle(.dummies, df.dummies(a, f, spec), {});
        },
        .take => blk: {
            const idx = try a.alloc(i64, range(src, usize, 0, 2 * f.len + 2));
            const n: i64 = @intCast(f.len);
            for (idx) |*i| i.* = if (f.len == 0 or chance(src, 3)) range(src, i64, -n - 1, n) else range(src, i64, -n, n - 1);
            const got = df.take(a, f, idx);
            if (got) |g| try expectTaken(f, g, idx) else |_| {}
            break :blk try settle(.take, got, {});
        },
        .select => try settle(.select, df.select(a, f, try pickCols(src, a, f, 4)), {}),
        .drop => try settle(.drop, df.drop(a, f, try pickCols(src, a, f, 3)), {}),
        .rename => blk: {
            const rs = try a.alloc(df.Rename, range(src, usize, 0, 3));
            for (rs) |*r| r.* = .{ .from = pickCol(src, f), .to = pickOf(src, []const u8, &name_pool) };
            break :blk try settle(.rename, df.rename(a, f, rs), {});
        },
        .cumsum => try settle(.cumsum, df.cumsum(a, f, .{ .value_col = pickCol(src, f), .out = pickOf(src, []const u8, &.{ "cs", "c0" }) }), {}),
        .rolling => blk: {
            const spec: df.RollSpec = .{
                .value_col = pickCol(src, f),
                .out = pickOf(src, []const u8, &.{ "r", "c0" }),
                .window = pickOf(src, usize, &.{ 0, 1, 2, 3, 70, 1 << 40, std.math.maxInt(usize) }),
                .func = pickEnum(src, @import("spec.zig").RollFn),
            };
            break :blk try settle(.rolling, df.rolling(a, f, spec), {});
        },
        .fillna => blk: {
            break :blk try settle(.fillna, df.fillna(a, f, .{ .subset = try pickCols(src, a, f, 2), .value = genValue(src, a) }), {});
        },
        .dropna => blk: {
            const spec: df.DropNaSpec = .{ .subset = try pickCols(src, a, f, 2), .how = pickEnum(src, @FieldType(df.DropNaSpec, "how")), .thresh = if (chance(src, 50)) null else range(src, usize, 0, 4) };
            break :blk try settle(.dropna, df.dropna(a, f, spec), {});
        },
        .map => blk: {
            const spec: df.MapSpec = .{
                .out = pickOf(src, []const u8, &name_pool),
                .out_type = pickEnum(src, ColumnType),
                .lhs = genOperand(src, f),
                .op = pickEnum(src, df.BinOp),
                .rhs = genOperand(src, f),
                .on_missing = pickEnum(src, df.OnMissing),
            };
            break :blk try settle(.map, df.map(a, f, spec), {});
        },
        .cast => blk: {
            const spec: df.CastSpec = .{ .col = pickCol(src, f), .to = pickEnum(src, ColumnType), .on_error = pickEnum(src, @FieldType(df.CastSpec, "on_error")) };
            break :blk try settle(.cast, df.cast(a, f, spec), {});
        },
        .explode => blk: {
            const cols = try pickCols(src, a, f, 2);
            const got = df.explode(a, f, cols);
            if (got) |g| try expectExploded(f, g, cols) else |_| {}
            break :blk try settle(.explode, got, {});
        },
        .unnest => blk: {
            const spec: df.UnnestSpec = .{ .cols = try pickCols(src, a, f, 2), .separator = if (chance(src, 50)) null else pickOf(src, []const u8, &.{ "_", "", "." }) };
            const got = df.unnest(a, f, spec);
            if (got) |g| try expectUnnested(f, g, spec) else |_| {}
            break :blk try settle(.unnest, got, {});
        },
        .map_elements => blk: {
            var cb: Cb = .{ .seed = range(src, u64, 0, std.math.maxInt(u64)) };
            const spec: df.MapElementsSpec = .{
                .col = pickCol(src, f),
                .out = .{ .name = pickOf(src, []const u8, &.{ "", "m", "c0" }), .type = if (chance(src, 50)) null else pickEnum(src, ColumnType) },
                .skip_missing = chance(src, 50),
            };
            break :blk try settle(.map_elements, df.mapElements(a, f, spec, &cb, Cb.element), {});
        },
        .map_rows => blk: {
            var cb: Cb = .{ .seed = range(src, u64, 0, std.math.maxInt(u64)) };
            const spec: df.MapRowsSpec = .{ .out = pickOf(src, []const u8, &.{ "m", "c0" }), .type = if (chance(src, 50)) null else pickEnum(src, ColumnType) };
            break :blk try settle(.map_rows, df.mapRows(a, f, spec, &cb, Cb.row), {});
        },
        .rolling_map => blk: {
            var cb: Cb = .{ .seed = range(src, u64, 0, std.math.maxInt(u64)) };
            const spec: df.RollingMapSpec = .{
                .col = pickCol(src, f),
                .out = .{ .name = pickOf(src, []const u8, &.{ "", "m" }), .type = if (chance(src, 50)) null else pickEnum(src, ColumnType) },
                .window = pickOf(src, usize, &.{ 0, 1, 2, 3, 70, 1 << 40, std.math.maxInt(usize) }),
                .min_periods = if (chance(src, 50)) null else range(src, usize, 0, 3),
                .center = chance(src, 50),
                .partition_by = try pickCols(src, a, f, 2),
            };
            break :blk try settle(.rolling_map, df.rollingMap(a, f, spec, &cb, Cb.window), {});
        },
        .map_groups => blk: {
            var cb: Cb = .{ .seed = range(src, u64, 0, std.math.maxInt(u64)) };
            break :blk try settle(.map_groups, df.mapGroups(a, f, .{ .by = try pickCols(src, a, f, 2) }, &cb, Cb.group), {});
        },
        .filter_groups => blk: {
            var cb: Cb = .{ .seed = range(src, u64, 0, std.math.maxInt(u64)) };
            break :blk try settle(.filter_groups, df.filterGroups(a, f, .{ .by = try pickCols(src, a, f, 2) }, &cb, Cb.keep), {});
        },
        .unstack => blk: {
            const spec: df.UnstackSpec = .{
                .step = if (chance(src, 80)) range(src, usize, 1, f.len + 1) else pickOf(src, usize, &.{ 0, 1 << 40 }),
                .how = pickEnum(src, df.UnstackHow),
                .columns = try pickCols(src, a, f, 3),
                .fill_value = genValue(src, a),
            };
            const got = df.unstack(a, f, spec);
            // Vertical: `step` rows; horizontal: one row per block of `step` source rows.
            if (got) |g| {
                const blocks = if (spec.step == 0) 0 else (f.len - 1) / spec.step + 1;
                const want = if (spec.how == .vertical) spec.step else blocks;
                if (g.len != want) return failAt("unstack: row count", want, g.len);
            } else |_| {}
            break :blk try settle(.unstack, got, {});
        },
        .wide_to_long => blk: {
            // The frame's columns renamed to `id`, `A1`, `B2`, `A3`, ... so the stubs match.
            const cols = try a.alloc(Column, f.columns.len);
            for (cols, f.columns, 0..) |*c, src_col, k| {
                c.* = src_col;
                c.name = if (k == 0) "id" else try std.fmt.allocPrint(a, "{c}{d}", .{ @as(u8, if (k % 2 == 1) 'A' else 'B'), k });
            }
            // `id` identifies the rows (row numbers), as `i` must.
            const data = try a.dupe(ColumnData, f.data);
            if (cols.len > 0) {
                const ids = try a.alloc(i64, f.len);
                for (ids, 0..) |*x, r| x.* = @intCast(r);
                cols[0].type = .int;
                cols[0].inner = &.{};
                data[0] = .{ .int = .{ .values = ids } };
            }
            // The value columns of one type (stub columns of types with no supertype are refused), mostly.
            if (cols.len > 2 and chance(src, 85)) for (2..cols.len) |k| {
                const name = cols[k].name;
                cols[k] = cols[1];
                cols[k].name = name;
                data[k] = data[1];
            };
            const wide: Frame = .{ .columns = cols, .data = data, .len = f.len };
            // Mostly valid: a stub that matches, `id` as the identifier, a free name for `j`.
            const spec: df.WideToLongSpec = .{
                .stubnames = if (chance(src, 88)) pickOf(src, []const []const u8, &.{ &.{ "A", "B" }, &.{"A"}, &.{"B"} }) else pickOf(src, []const []const u8, &.{ &.{}, &.{ "A", "A" }, &.{"zz"} }),
                .i = if (chance(src, 88)) &.{"id"} else pickOf(src, []const []const u8, &.{ &.{ "id", "A1" }, &.{}, &.{"nope"} }),
                .j = if (chance(src, 88)) "t" else pickOf(src, []const u8, &.{ "id", "A1", "" }),
                .sep = pickOf(src, []const u8, &.{ "", "", "_" }),
                .suffix = if (chance(src, 88)) "\\d+" else pickOf(src, []const u8, &.{ "[0-9]", "(", "", ".*" }),
            };
            const w2l = df.wideToLong(a, wide, spec);
            break :blk try settle(.wide_to_long, w2l, {});
        },
        .bin_intervals => blk: {
            // Mostly valid: an orderable column, ascending breaks, no labels.
            const pts = try a.alloc(Value, range(src, usize, 0, 3));
            var at: i64 = genInt(src) >> 2;
            for (pts) |*p| {
                p.* = if (chance(src, 95)) Value{ .int = at } else genValue(src, a);
                at +|= range(src, i64, 0, 40);
            }
            const spec: df.BinIntervalsSpec = .{
                .col = pickNumCol(src, f),
                .out = pickOf(src, []const u8, &.{ "b", "c0" }),
                .breaks = if (chance(src, 75)) .{ .at = pts } else .{ .count = if (chance(src, 90)) range(src, usize, 1, 5) else 0 },
                .labels = if (chance(src, 85)) &.{} else pickOf(src, []const []const u8, &.{ &.{ "x", "y" }, &.{ "x", "x" }, &.{ "a", "b", "c", "d" } }),
                .include_intervals = chance(src, 30),
                .right_closed = chance(src, 50),
            };
            const got = df.binIntervals(a, f, spec);
            if (got) |g| {
                if (g.len != f.len) return failAt("bin_intervals: row count", f.len, g.len);
            } else |_| {}
            break :blk try settle(.bin_intervals, got, {});
        },
        .bin_quantiles => blk: {
            const spec: df.BinQuantilesSpec = .{
                .col = pickNumCol(src, f),
                .out = pickOf(src, []const u8, &.{ "b", "c0" }),
                .quantiles = genFractions(src),
                .labels = if (chance(src, 85)) &.{} else pickOf(src, []const []const u8, &.{ &.{ "x", "y" }, &.{ "a", "b", "c" } }),
                .include_intervals = chance(src, 30),
                .right_closed = chance(src, 50),
            };
            const got = df.binQuantiles(a, f, spec);
            if (got) |g| {
                if (g.len != f.len) return failAt("bin_quantiles: row count", f.len, g.len);
            } else |_| {}
            break :blk try settle(.bin_quantiles, got, {});
        },
        .bin_ranks => blk: {
            const spec: df.BinRanksSpec = .{
                .col = pickNumCol(src, f),
                .out = pickOf(src, []const u8, &.{ "b", "c0" }),
                .ranks = genFractions(src),
                .labels = if (chance(src, 85)) &.{} else pickOf(src, []const []const u8, &.{ &.{ "x", "y" }, &.{ "a", "b", "c" } }),
                .include_intervals = chance(src, 30),
            };
            const got = df.binRanks(a, f, spec);
            if (got) |g| {
                if (g.len != f.len) return failAt("bin_ranks: row count", f.len, g.len);
            } else |_| {}
            break :blk try settle(.bin_ranks, got, {});
        },
        .corr_with => blk: {
            // Mostly the numeric columns of the frame against a shuffled copy of them (every pair
            // has a namesake and a length); sometimes another frame (names, types, lengths may not fit).
            var ncols: usize = 0;
            for (f.columns) |c| ncols += @intFromBool(c.type == .int or c.type == .float);
            const cols = try a.alloc(Column, ncols);
            const data = try a.alloc(ColumnData, ncols);
            var k: usize = 0;
            for (f.columns, f.data) |c, d| if (c.type == .int or c.type == .float) {
                cols[k] = c;
                data[k] = d;
                k += 1;
            };
            const left: Frame = .{ .columns = cols, .data = data, .len = f.len };
            const idx = try a.alloc(i64, f.len);
            for (idx, 0..) |*x, r| x.* = @intCast((r * 7 + 3) % @max(f.len, 1));
            const right = if (ncols > 0 and chance(src, 88)) (df.take(a, left, idx) catch left) else try genFrame(src, a, below(src, 3), if (chance(src, 90)) f.len else genRows(src));
            const spec: df.CorrWithSpec = .{ .method = pickEnum(src, df.CorrMethod), .drop = chance(src, 50) };
            break :blk try settle(.corr_with, df.corrWith(a, if (ncols > 0) left else f, right, spec), {});
        },
        .json_decode => blk: {
            // A text column of JSON snippets, valid, nested, truncated and not JSON at all.
            const cells = try a.alloc(Value, genRows(src));
            for (cells) |*c| c.* = if (chance(src, 10)) .null else .{ .text = pickOf(src, []const u8, &json_pool) };
            const cols = try a.dupe(Column, &.{ .{ .name = "j", .type = .text }, .{ .name = "k", .type = .int } });
            const ks = try a.alloc(Value, cells.len);
            for (ks, 0..) |*k, i| k.* = .{ .int = @intCast(i) };
            const data = try a.dupe(ColumnData, &.{ try df.columnFromCells(a, cells), try df.columnFromCells(a, ks) });
            const jf: Frame = .{ .columns = cols, .data = data, .len = cells.len };
            const spec: df.JsonDecodeSpec = .{
                .column = pickOf(src, []const u8, &.{ "j", "j", "j", "k", "zz" }),
                .out = pickOf(src, ?[]const u8, &.{ null, "d", "k" }),
                .type = pickOf(src, ?ColumnType, &.{ null, null, .int, .text, .list, .@"struct" }),
                .duplicate_keys = pickEnum(src, @FieldType(df.JsonDecodeSpec, "duplicate_keys")),
            };
            const got = df.jsonDecode(a, jf, spec);
            if (got) |g| {
                if (g.len != jf.len) return failAt("json_decode: row count", jf.len, g.len);
            } else |_| {}
            _ = try settle(.json_decode, got, {});
            break :blk null;
        },
        .date_ranges => blk: {
            const n_s = range(src, usize, 0, 3);
            const n_e = pickOf(src, usize, &.{ 1, n_s, 2 });
            const starts = try a.alloc(?df.Date, n_s);
            for (starts) |*d| d.* = genDate(src);
            const ends = try a.alloc(?df.Date, n_e);
            for (ends) |*d| d.* = genDate(src);
            const got = df.dateRanges(a, "r", starts, ends, genCalendar(src));
            _ = try settle(.date_ranges, got, {});
            break :blk null;
        },
        .datetime_ranges => blk: {
            const starts = try a.alloc(?i64, range(src, usize, 0, 3));
            for (starts) |*d| d.* = genInstant(src);
            const ends = try a.alloc(?i64, pickOf(src, usize, &.{ 1, starts.len, 2 }));
            for (ends) |*d| d.* = genInstant(src);
            _ = try settle(.datetime_ranges, df.datetimeRanges(a, "r", starts, ends, genCalendar(src)), {});
            break :blk null;
        },
        .linear_spaces => blk: {
            const starts = try a.alloc(?f64, range(src, usize, 0, 3));
            for (starts) |*d| d.* = if (chance(src, 15)) null else genFloat(src);
            const ends = try a.alloc(?f64, pickOf(src, usize, &.{ 1, starts.len, 2 }));
            for (ends) |*d| d.* = if (chance(src, 15)) null else genFloat(src);
            const ns = try a.alloc(?usize, pickOf(src, usize, &.{ 1, starts.len, 2 }));
            for (ns) |*d| d.* = if (chance(src, 15)) null else pickOf(src, usize, &.{ 0, 1, 2, 5, 1000, 1 << 40 });
            _ = try settle(.linear_spaces, df.linearSpaces(a, "r", starts, ends, ns, pickEnum(src, df.Closed)), {});
            break :blk null;
        },
        .time_ranges => blk: {
            const times = [_]i64{ 0, 3_600_000_000, 43_200_000_000, 86_399_999_999, 86_400_000_000, -1 };
            const starts = try a.alloc(?i64, range(src, usize, 0, 3));
            for (starts) |*d| d.* = if (chance(src, 15)) null else pickOf(src, i64, &times);
            const ends = try a.alloc(?i64, pickOf(src, usize, &.{ 1, starts.len, 2 }));
            for (ends) |*d| d.* = if (chance(src, 15)) null else pickOf(src, i64, &times);
            const interval = df.parseDuration(pickOf(src, []const u8, &.{ "1h", "30m", "1us", "0s", "1mo", "-1h", "2d", "" })) orelse df.Duration{ .months = 0, .us = 0 };
            _ = try settle(.time_ranges, df.timeRanges(a, "r", starts, ends, interval, pickEnum(src, df.Closed)), {});
            break :blk null;
        },
        .arg_where => blk: {
            const e = try genExpr(src, a, f, 0);
            const got = df.argWhere(a, f, e);
            if (got) |idx| {
                // Strictly increasing row numbers inside the frame.
                for (idx, 0..) |r, k| if (r >= f.len or (k > 0 and idx[k - 1] >= r)) return failAt("arg_where: indices", r, f.len);
            } else |_| {}
            record(.arg_where, if (got) |_| true else |_| false);
            break :blk null;
        },
        .to_latex => blk: {
            const opts: df.LatexOptions = .{
                .null_text = pickOf(src, []const u8, &.{ "NaN", "", "\\x", "\xff" }),
                .escape = chance(src, 50),
                .caption = pickOf(src, ?[]const u8, &.{ null, "c", "a_b%" }),
                .label = pickOf(src, ?[]const u8, &.{ null, "l" }),
                .header = chance(src, 70),
            };
            const got = df.toLatex(a, f, opts);
            if (got) |text| {
                if (!std.mem.startsWith(u8, text, "\\begin{")) return failAt("to_latex: starts with \\begin", text.len, 0);
            } else |_| {}
            record(.to_latex, if (got) |_| true else |_| false);
            break :blk null;
        },
    };
    return next orelse cur;
}

/// Callbacks that misbehave on purpose, from a seed: the identity, null, a value of another
/// kind, a list or record built here (in memory the callback reuses), a backwards view no
/// storage would make, an error of their own, a frame of another schema or a huge `len`.
const Cb = struct {
    seed: u64,
    calls: u64 = 0,
    buf: [3]Value = undefined,
    items: ColumnData = .nulls,
    cols: [1]Column = .{.{ .name = "q", .type = .int }},
    data: [1]ColumnData = .{.nulls},

    fn next(c: *Cb) u64 {
        c.calls += 1;
        var x = c.seed +% c.calls *% 0x9e3779b97f4a7c15;
        x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
        x = (x ^ (x >> 27)) *% 0x94d049bb133111eb;
        return x ^ (x >> 31);
    }

    fn value(c: *Cb, v: Value) error{Boom}!Value {
        return switch (c.next() % 16) {
            0 => error.Boom,
            1 => .null,
            2 => .{ .int = @bitCast(c.seed) },
            3 => .{ .float = std.math.nan(f64) },
            4 => .{ .text = "cb" },
            5 => .{ .bool = true },
            6 => blk: {
                // A list over a buffer this callback overwrites on its next call.
                c.buf = .{ v, .{ .int = 1 }, .null };
                c.items = .{ .boxed = &c.buf };
                break :blk .{ .list = .{ .items = &c.items, .start = 0, .end = 3 } };
            },
            7 => blk: {
                c.items = .{ .boxed = &c.buf };
                break :blk .{ .list = .{ .items = &c.items, .start = 2, .end = 1 } }; // backwards
            },
            8 => blk: {
                c.items = .{ .boxed = &c.buf };
                break :blk .{ .list = .{ .items = &c.items, .start = 0, .end = std.math.maxInt(u32) } }; // past the storage
            },
            else => v,
        };
    }

    fn element(c: *Cb, a: Allocator, v: Value) error{Boom}!Value {
        _ = a;
        return c.value(v);
    }

    fn row(c: *Cb, a: Allocator, r: df.Row) error{Boom}!Value {
        _ = a;
        return c.value(r.at(@intCast(c.next() % 3)));
    }

    fn window(c: *Cb, a: Allocator, cells: []const Value) error{Boom}!Value {
        _ = a;
        return c.value(if (cells.len > 0) cells[cells.len - 1] else .null);
    }

    fn group(c: *Cb, a: Allocator, sub: Frame) (error{Boom} || Allocator.Error)!Frame {
        return switch (c.next() % 10) {
            0 => error.Boom,
            1 => .{ .columns = &c.cols, .data = &c.data, .len = 1 }, // another schema (from the second group on)
            2 => .{ .columns = sub.columns, .data = sub.data, .len = 1 << 40 }, // a `len` its storage does not hold
            3 => .{ .columns = sub.columns, .data = sub.data, .len = @min(sub.len, 1) },
            4 => blk: {
                // The group twice: growth.
                const frames = try a.dupe(Frame, &.{ sub, sub });
                break :blk df.concat(a, frames, .vertical) catch sub;
            },
            else => sub,
        };
    }

    fn keep(c: *Cb, a: Allocator, sub: Frame) error{Boom}!bool {
        _ = a;
        _ = sub;
        const x = c.next() % 8;
        if (x == 0) return error.Boom;
        return x % 2 == 0;
    }
};

/// `explode`'s result, cell by cell, against its input read through `get`: its own
/// reference, not the gather the verb uses.
fn expectExploded(f: Frame, g: Frame, cols: []const []const u8) !void {
    if (cols.len == 0) return if (g.len != f.len) failAt("explode: no columns changed rows", f.len, g.len);
    var out_row: usize = 0;
    for (0..f.len) |ri| {
        const n0 = elems(f.cell(ri, cols[0]).?);
        for (0..@max(n0, 1)) |k| {
            if (out_row >= g.len) return failAt("explode: too few rows", ri, k);
            for (0..f.columns.len) |ci| {
                // The verb finds a column by `columnIndex` (the first of a name).
                const want: Value = for (cols) |nm| {
                    if (f.columnIndex(nm) == ci) break elemAt(f.columnAt(ci).get(ri), k);
                } else f.columnAt(ci).get(ri);
                if (!sameCell(want, g.columnAt(ci).get(out_row))) return failAt("explode: cell differs", ri, k);
            }
            out_row += 1;
        }
    }
    if (out_row != g.len) return failAt("explode: too many rows", g.len, out_row);
}

fn elems(v: Value) usize {
    return switch (v) {
        .null => 0,
        .list => |l| l.len(),
        else => 1,
    };
}

fn elemAt(v: Value, k: usize) Value {
    return switch (v) {
        .list => |l| if (k < l.len()) l.get(k) else .null,
        .null => .null,
        else => v,
    };
}

fn failAt(comptime what: []const u8, x: usize, y: usize) error{TestUnexpectedResult} {
    std.debug.print(what ++ " ({d}, {d})\n", .{ x, y });
    return error.TestUnexpectedResult;
}

/// `unnest`'s result: every kept column is the input's; each column between two kept ones
/// is a field of one of the struct columns there, its cells the records' field (null where
/// a row is no record or lacks it). Output names are unique (else `DuplicateColumn`), so a
/// run of fields ends at the next kept column's name.
fn expectUnnested(f: Frame, g: Frame, spec: df.UnnestSpec) !void {
    if (g.len != f.len) return failAt("unnest: rows", f.len, g.len);
    var gi: usize = 0;
    var ci: usize = 0;
    while (ci < f.columns.len) {
        if (!isTarget(f, spec, ci)) {
            if (gi >= g.columns.len or !std.mem.eql(u8, g.columns[gi].name, f.columns[ci].name)) return failAt("unnest: kept column name", ci, gi);
            for (0..f.len) |ri| if (!sameCell(f.columnAt(ci).get(ri), g.columnAt(gi).get(ri))) return failAt("unnest: kept column", ci, ri);
            gi += 1;
            ci += 1;
            continue;
        }
        var cj = ci;
        while (cj < f.columns.len and isTarget(f, spec, cj)) cj += 1;
        const stop: ?[]const u8 = if (cj < f.columns.len) f.columns[cj].name else null;
        while (gi < g.columns.len) : (gi += 1) {
            if (stop) |st| if (std.mem.eql(u8, g.columns[gi].name, st)) break;
            for (ci..cj) |t| {
                if (fieldMatches(f, t, g, gi, spec.separator)) break;
            } else {
                std.debug.print("  unnest output column '{s}' ({t}, declared {t}); targets:", .{ g.columns[gi].name, g.columnAt(gi), g.columns[gi].type });
                for (ci..cj) |t| std.debug.print(" '{s}' ({t})", .{ f.columns[t].name, f.columnAt(t) });
                std.debug.print("\n", .{});
                for (0..f.len) |ri| {
                    const v = f.columnAt(ci).get(ri);
                    std.debug.print("    row {d}: in {any} | out {any}\n", .{ ri, if (v == .record) v.record.field(g.columns[gi].name) else null, g.columnAt(gi).get(ri) });
                }
                return failAt("unnest: field column", gi, ci);
            }
        }
        ci = cj;
    }
    if (gi != g.columns.len) return failAt("unnest: extra columns", gi, g.columns.len);
}

/// Column `ci` is unnested: the verb finds a name by `columnIndex` (the first of it).
fn isTarget(f: Frame, spec: df.UnnestSpec, ci: usize) bool {
    for (spec.cols) |nm| if (f.columnIndex(nm) == ci) return true;
    return false;
}

fn fieldMatches(f: Frame, t: usize, g: Frame, gi: usize, sep: ?[]const u8) bool {
    const out_name = g.columns[gi].name;
    const col = f.columns[t].name;
    const field = if (sep) |sp| blk: {
        if (!std.mem.startsWith(u8, out_name, col) or !std.mem.startsWith(u8, out_name[col.len..], sp)) return false;
        break :blk out_name[col.len + sp.len ..];
    } else out_name;
    for (0..f.len) |ri| {
        const v = f.columnAt(t).get(ri);
        const want: Value = if (v == .record) v.record.field(field) orelse .null else .null;
        if (!sameCell(want, g.columnAt(gi).get(ri))) return false;
    }
    return true;
}

fn framesTarget(src: anytype, a: Allocator) !void {
    driver.hit("frames");
    var cur = try genFrame(src, a, 0, genRows(src));
    const steps = range(src, usize, 1, 4);
    for (0..steps) |_| cur = try runVerb(src, a, cur, pickEnum(src, Verb));
}

// ── csv ─────────────────────────────────────────────────────────────────────

const CsvPlan = struct { delim: u8, quote: u8, ncols: usize, has_header: bool, comment: u8, skip: usize };

const CsvKind = enum { int, float, bool, date, ts, decimal, text, mixed };

const int_tokens = [_][]const u8{ "0", "1", "-1", "+5", "007", "42", "9223372036854775807", "9223372036854775808", "-9223372036854775809", " 7", "1_0", "-0" };
const float_tokens = [_][]const u8{ "1.5", "-0", "-0.0", "nan", "NaN", "inf", "-Infinity", "1e5", "1E400", ".5", "5.", "1e-400", "0x10", "1.7976931348623157e308", "2.5e-3", "1e", "e5", "--1" };
const bool_tokens = [_][]const u8{ "True", "false", "TRUE", "t", "1", "0", "yes", "False" };
const null_tokens = [_][]const u8{ "", "NA", "null", "N/A", "None", "NaN", "n/a", "<NA>" };
const date_tokens = [_][]const u8{ "2020-01-01", "2020-13-01", "2020-02-30", "2020-1-1", "0000-00-00", "1999-12-31", "9999-12-31" };
const ts_tokens = [_][]const u8{ "2020-01-01T00:00:00Z", "2020-01-01 12:34:56.123456", "2020-01-01T12:34:56+02:00", "2020-01-01 12:34:56.123456789", "1970-01-01 00:00:00", "2020-01-01T25:00:00", "2020-01-01 12:34:56.5" };
const dec_tokens = [_][]const u8{ "1.123456789012", "1.1234567890123", "-.5", "12", "0.0", "99999999999999999999999.5", "-0.000000000001", "+1." };
const struct_chars = "\",;\t\r\n'#\x00\xef \\|";

fn csvToken(src: anytype, a: Allocator, kind: CsvKind) []const u8 {
    if (chance(src, 8)) return pickOf(src, []const u8, &null_tokens);
    const k: CsvKind = if (kind == .mixed or chance(src, 12)) pickEnum(src, CsvKind) else kind;
    var buf: [48]u8 = undefined;
    switch (k) {
        .int => {
            if (chance(src, 50)) return pickOf(src, []const u8, &int_tokens);
            return a.dupe(u8, std.fmt.bufPrint(&buf, "{d}", .{genInt(src)}) catch "0") catch "0";
        },
        .float => {
            if (chance(src, 60)) return pickOf(src, []const u8, &float_tokens);
            const x = genFloat(src);
            return a.dupe(u8, std.fmt.bufPrint(&buf, "{d}", .{x}) catch "0.5") catch "0.5";
        },
        .bool => return pickOf(src, []const u8, &bool_tokens),
        .date => return pickOf(src, []const u8, &date_tokens),
        .ts => return pickOf(src, []const u8, &ts_tokens),
        .decimal => return pickOf(src, []const u8, &dec_tokens),
        .text, .mixed => return genText(src, a),
    }
}

fn appendEol(src: anytype, a: Allocator, out: *std.ArrayList(u8), mode: usize) !void {
    const m = if (mode == 3) below(src, 3) else mode;
    try out.appendSlice(a, switch (m) {
        0 => "\n",
        1 => "\r\n",
        else => "\r",
    });
}

fn appendField(src: anytype, a: Allocator, out: *std.ArrayList(u8), tok: []const u8, p: CsvPlan) !void {
    const q: u8 = if (p.quote == 0) '"' else p.quote;
    var needs = false;
    for (tok) |c| if (c == p.delim or c == q or c == '\r' or c == '\n') {
        needs = true;
    };
    const quoted = if (needs) !chance(src, 7) else chance(src, 15);
    if (!quoted) return out.appendSlice(a, tok);
    if (chance(src, 3)) {
        // An opening quote that never closes.
        try out.append(a, q);
        return out.appendSlice(a, tok);
    }
    try out.append(a, q);
    for (tok) |c| {
        if (c == q) try out.append(a, q);
        try out.append(a, c);
    }
    try out.append(a, q);
}

fn genCsvBytes(src: anytype, a: Allocator, p: CsvPlan) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const eol = below(src, 4);
    if (chance(src, 8)) try out.appendSlice(a, "\xef\xbb\xbf");
    for (0..p.skip) |_| {
        try out.appendSlice(a, "junk line");
        try appendEol(src, a, &out, eol);
    }
    const kinds = try a.alloc(CsvKind, p.ncols);
    for (kinds) |*k| k.* = pickEnum(src, CsvKind);
    if (p.has_header or chance(src, 30)) {
        for (0..p.ncols) |i| {
            if (i != 0) try out.append(a, p.delim);
            const name: []const u8 = if (chance(src, 80)) name_pool[i % name_pool.len] else pickOf(src, []const u8, &.{ "", "a", "a", "Unnamed: 1", "a.1", "x y", "\xff" });
            try appendField(src, a, &out, name, p);
        }
        try appendEol(src, a, &out, eol);
    }
    const rows: usize = if (chance(src, 3)) range(src, usize, 60, 90) else below(src, 14);
    for (0..rows) |_| {
        if (p.comment != 0 and chance(src, 6)) {
            try out.append(a, p.comment);
            try out.appendSlice(a, "a comment");
            try appendEol(src, a, &out, eol);
        }
        if (chance(src, 5)) try appendEol(src, a, &out, eol);
        var n = p.ncols;
        if (chance(src, 10)) n = switch (below(src, 3)) {
            0 => n + 1,
            1 => n -| 1,
            else => 0,
        };
        for (0..n) |i| {
            if (i != 0) try out.append(a, p.delim);
            try appendField(src, a, &out, csvToken(src, a, kinds[i % kinds.len]), p);
        }
        try appendEol(src, a, &out, eol);
    }
    if (chance(src, 15) and out.items.len != 0) {
        // No final newline (and so possibly a final empty field).
        while (out.items.len != 0 and (out.items[out.items.len - 1] == '\n' or out.items[out.items.len - 1] == '\r')) _ = out.pop();
    }
    return out.items;
}

fn damage(src: anytype, a: Allocator, in: []const u8) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    try b.appendSlice(a, in);
    const n = range(src, usize, 1, 4);
    for (0..n) |_| {
        if (b.items.len == 0) break;
        const at = below(src, b.items.len);
        switch (below(src, 6)) {
            0 => b.items[at] = struct_chars[below(src, struct_chars.len)],
            1 => try b.insert(a, at, struct_chars[below(src, struct_chars.len)]),
            2 => {
                const k = @min(range(src, usize, 1, 8), b.items.len - at);
                b.replaceRangeAssumeCapacity(at, k, &.{});
            },
            3 => b.shrinkRetainingCapacity(at),
            4 => {
                const k = @min(range(src, usize, 1, 24), b.items.len - at);
                const chunk = try a.dupe(u8, b.items[at .. at + k]);
                try b.insertSlice(a, at, chunk);
            },
            else => b.items[at] = src.value(u8),
        }
    }
    return b.items;
}

fn rawBytes(src: anytype, a: Allocator) ![]u8 {
    const alphabet = "ab1,.\n\r\"'; \t-eE+0x#\xff";
    const b = try a.alloc(u8, below(src, 160));
    for (b) |*c| c.* = if (chance(src, 80)) alphabet[below(src, alphabet.len)] else src.value(u8);
    return b;
}

fn genCsvOptions(src: anytype, a: Allocator, p: CsvPlan, in_len: usize, header_names: []const []const u8) !csvio.CsvReadOptions {
    var o: csvio.CsvReadOptions = .{ .delimiter = p.delim, .quote = p.quote, .has_header = p.has_header, .comment = p.comment, .skip_rows = p.skip };
    if (chance(src, 10)) o.skip_blank_lines = true; // pandas' reading; the default (polars) keeps empty lines as null rows
    if (chance(src, 15)) {
        const n = if (chance(src, 70)) p.ncols else range(src, usize, 0, 9);
        const names = try a.alloc([]const u8, n);
        for (names, 0..) |*x, i| x.* = if (chance(src, 90)) name_pool[i % name_pool.len] else name_pool[0];
        o.names = names;
    }
    if (chance(src, 15)) {
        const cols = try a.alloc([]const u8, range(src, usize, 0, 3));
        for (cols) |*x| x.* = if (header_names.len != 0 and chance(src, 85)) header_names[below(src, header_names.len)] else "nope";
        o.columns = cols;
    }
    if (chance(src, 25)) {
        const ts = try a.alloc(csvio.TypeOverride, range(src, usize, 0, 3));
        for (ts) |*t| t.* = .{ .name = if (header_names.len != 0 and chance(src, 85)) header_names[below(src, header_names.len)] else "nope", .type = pickEnum(src, ColumnType) };
        o.types = ts;
    }
    switch (below(src, 6)) {
        0 => o.null_values = &df.polars_na_values,
        1 => o.null_values = &.{ "x", "-", "NA" },
        2 => o.null_values = &.{},
        else => {},
    }
    if (chance(src, 10)) o.infer_types = false;
    if (chance(src, 25)) o.parse_dates = true;
    if (chance(src, 20)) o.n_rows = range(src, usize, 0, 5);
    if (chance(src, 20)) o.truncate_ragged = true;
    if (chance(src, 25)) o.strict_quotes = false;
    if (chance(src, 10)) o.max_quoted_lines = range(src, usize, 0, 3);
    if (chance(src, 8)) o.max_bytes = range(src, usize, 0, in_len + 8);
    if (chance(src, 6)) o.max_columns = range(src, usize, 0, 8);
    if (chance(src, 6)) o.max_cell_bytes = range(src, usize, 0, 24);
    if (chance(src, 6)) o.max_record_bytes = range(src, usize, 0, 60);
    if (chance(src, 6)) o.max_rows = range(src, usize, 0, 6);
    if (chance(src, 6)) o.max_cells = range(src, usize, 0, 30);
    return o;
}

var csv_err_n: [@typeInfo(csvio.CsvReadError).error_set.error_names.?.len]u64 = @splat(0);

fn countCsvErr(err: csvio.CsvReadError) void {
    inline for (@typeInfo(csvio.CsvReadError).error_set.error_names.?, 0..) |name, i| {
        if (err == @field(csvio.CsvReadError, name)) csv_err_n[i] += 1;
    }
}

fn printCsvTable() void {
    inline for (@typeInfo(csvio.CsvReadError).error_set.error_names.?, 0..) |name, i|
        std.debug.print("REACH dataframe csverr_{s}={d}\n", .{ name, csv_err_n[i] });
}

/// `readFwf` over random lines, with a drawn spec (inferred, widths, colspecs, hostile ones) and
/// reader options: an error or a well-formed frame, never a crash.
fn fwfTarget(src: anytype, a: Allocator) !void {
    driver.hit("fwf");
    const alphabet = "ab1 .\n\t-\"#,\r\xc3\xa9\xff";
    const b = try a.alloc(u8, below(src, 160));
    for (b) |*c| c.* = alphabet[below(src, alphabet.len)];
    var o: df.FwfReadOptions = .{ .infer_nrows = pickOf(src, usize, &.{ 0, 1, 3, 100 }) };
    switch (below(src, 4)) {
        0 => {},
        1 => {
            const w = try a.alloc(usize, range(src, usize, 0, 5));
            for (w) |*x| x.* = pickOf(src, usize, &.{ 0, 1, 2, 3, 7, std.math.maxInt(usize) });
            o.spec = .{ .widths = w };
        },
        else => {
            const cs = try a.alloc(df.Colspec, range(src, usize, 0, 5));
            for (cs) |*c| c.* = .{ .start = pickOf(src, usize, &.{ 0, 1, 2, 5, 9, std.math.maxInt(usize) }), .end = pickOf(src, usize, &.{ 0, 1, 3, 6, 12, std.math.maxInt(usize) }) };
            o.spec = .{ .colspecs = cs };
        },
    }
    o.csv.has_header = chance(src, 70);
    if (chance(src, 20)) o.csv.comment = '#';
    if (chance(src, 20)) o.csv.skip_rows = range(src, usize, 1, 3);
    if (chance(src, 20)) o.csv.parse_dates = true;
    if (chance(src, 15)) o.csv.thousands = ',';
    if (chance(src, 10)) o.csv.max_bytes = range(src, usize, 0, b.len + 8);
    if (chance(src, 8)) o.csv.max_columns = range(src, usize, 0, 4);
    if (chance(src, 8)) o.csv.max_rows = range(src, usize, 0, 4);
    if (chance(src, 8)) o.csv.max_cells = range(src, usize, 0, 20);
    if (chance(src, 8)) o.csv.max_record_bytes = range(src, usize, 0, 40);
    const f = df.readFwf(a, b, o) catch {
        driver.hit("fwf_err");
        return;
    };
    driver.hit("fwf_ok");
    try expectWellFormed("fwf", f);
    try expectWidths("fwf", f);
}

fn csvTarget(src: anytype, a: Allocator) !void {
    if (chance(src, 20)) return fwfTarget(src, a);
    driver.hit("csv");
    const delim: u8 = if (chance(src, 93)) pickOf(src, u8, ",;\t|") else pickOf(src, u8, &.{ '"', '\n', '\r', 0, 'a', ' ' });
    const quote: u8 = if (chance(src, 90)) '"' else pickOf(src, u8, &.{ 0, '\'', ',', '\n' });
    const p: CsvPlan = .{
        .delim = delim,
        .quote = quote,
        .ncols = range(src, usize, 1, 6),
        .has_header = chance(src, 85),
        .comment = if (chance(src, 12)) '#' else 0,
        .skip = if (chance(src, 12)) range(src, usize, 1, 3) else 0,
    };
    var bytes: []const u8 = undefined;
    if (chance(src, 4)) {
        bytes = try rawBytes(src, a);
        driver.hit("csv_raw");
    } else {
        bytes = try genCsvBytes(src, a, p);
        if (chance(src, 25)) {
            bytes = try damage(src, a, bytes);
            driver.hit("csv_damaged");
        }
    }
    var header_names: []const []const u8 = &name_pool;
    header_names = header_names[0..@min(p.ncols, header_names.len)];
    const o = try genCsvOptions(src, a, p, bytes.len, header_names);
    if (o.types.len != 0) driver.hit("csv_types");
    if (o.names != null) driver.hit("csv_names");
    if (o.columns != null) driver.hit("csv_columns");
    if (o.max_bytes < bytes.len or o.max_columns < 8 or o.max_cell_bytes < 24 or o.max_cells < 30 or o.max_rows < 7 or o.max_record_bytes < 61) driver.hit("csv_limits");
    const r1 = csvio.readCsv(a, bytes, o);
    const r2 = csvio.test_hooks.readCsvCells(a, bytes, o);
    try agree("csv one-pass vs two-pass", r1, r2);
    const f = r1 catch |err| {
        driver.hit("csv_err");
        countCsvErr(err);
        return;
    };
    driver.hit("csv_ok");
    try expectWellFormed("csv", f);
    try expectWidths("csv", f);
    try csvRoundTrip(a, f, o);
    try csvChunked(src, a, bytes, o, f);
}

/// The chunked reader against the whole read it must equal: with every column's type fixed from
/// `f` (so no inference can differ), the chunks of a stream handing out 0..7 bytes per call, put
/// end to end, are `f` cell by cell. A read the whole input managed is never an error here
/// (every limit is per chunk, so a chunk is at most as large as the whole).
fn csvChunked(src: anytype, a: Allocator, bytes: []const u8, o: csvio.CsvReadOptions, f: Frame) !void {
    if (oom_mode) return;
    // Degenerate dialects (a line break as delimiter or quote) are refused by the chunk reader.
    if (o.delimiter == '\n' or o.quote == '\n' or o.delimiter == '\r' or o.quote == '\r' or (o.quote != 0 and o.delimiter == o.quote)) return;
    driver.hit("csv_chunked");
    const ts = try a.alloc(csvio.TypeOverride, f.columns.len);
    for (ts, f.columns) |*t, c| t.* = .{ .name = c.name, .type = c.type };
    var o2 = o;
    o2.types = ts;
    const n = range(src, usize, 1, 6);
    var slow: s2w9.Slow = undefined;
    const step = range(src, usize, 0, 7);
    slow.init(bytes, step);
    var rd = df.CsvChunkReader.init(a, &slow.interface, o2, .{}) catch |e| {
        std.debug.print("csv chunked: init failed {t}\n", .{e});
        return error.ChunkedDisagrees;
    };
    var row: usize = 0;
    while (true) {
        const maybe = rd.next(a, n) catch |e| {
            if (e == error.OutOfMemory) return;
            std.debug.print("csv chunked: chunk at row {d} failed {t}, the whole read gave {d} rows\n", .{ row, e, f.len });
            std.debug.print("  bytes={any}\n  delim={d} quote={d} header={} skip={d} after={d} comment={d} n={d} step={d}\n  strict_quotes={} max_quoted_lines={?d} max_record_bytes={d} max_bytes={d} max_cell_bytes={d} truncate_ragged={} on_bad_lines={t}\n  names={any}\n  columns={any}\n  f.names=", .{ bytes, o.delimiter, o.quote, o.has_header, o.skip_rows, o.skip_rows_after_header, o.comment, n, step, o.strict_quotes, o.max_quoted_lines, o.max_record_bytes, o.max_bytes, o.max_cell_bytes, o.truncate_ragged, o.on_bad_lines, o.names, o.columns });
            for (f.columns) |c| std.debug.print("[{s}]", .{c.name});
            std.debug.print("\n  options={any}\n", .{o});
            return error.ChunkedDisagrees;
        };
        const ch = maybe orelse break;
        try expectWidths("csv chunk", ch);
        if (ch.columns.len != f.columns.len or ch.len > n or row + ch.len > f.len) {
            std.debug.print("csv chunked: chunk of {d} rows and {d} columns at row {d} of {d} rows and {d} columns\n", .{ ch.len, ch.columns.len, row, f.len, f.columns.len });
            return error.ChunkedDisagrees;
        }
        for (0..ch.len) |ri| {
            for (0..f.columns.len) |ci| {
                if (f.columns[ci].type == .list or f.columns[ci].type == .array or f.columns[ci].type == .map or f.columns[ci].type == .@"struct") continue;
                if (!chunkCellSame(f.columnAt(ci).get(row), ch.columnAt(ci).get(ri))) {
                    std.debug.print("csv chunked: row {d} column {d}: whole {any}, chunked {any}\n", .{ row, ci, f.columnAt(ci).get(row), ch.columnAt(ci).get(ri) });
                    return error.ChunkedDisagrees;
                }
            }
            row += 1;
        }
    }
    if (row != f.len) {
        std.debug.print("csv chunked: {d} rows, the whole read has {d}\n", .{ row, f.len });
        return error.ChunkedDisagrees;
    }
}

fn chunkCellSame(x: Value, y: Value) bool {
    if (std.meta.activeTag(x) != std.meta.activeTag(y)) return false;
    return switch (x) {
        .null => true,
        .bool => |b| b == y.bool,
        .int => |i| i == y.int,
        .float => |v| (std.math.isNan(v) and std.math.isNan(y.float)) or v == y.float,
        .text => |s| std.mem.eql(u8, s, y.text),
        .decimal => |d| d == y.decimal,
        else => true,
    };
}

fn csvRoundTrip(a: Allocator, f: Frame, o: csvio.CsvReadOptions) !void {
    const default_na: [*]const []const u8 = &df.polars_na_values;
    const skip = o.null_values.ptr != default_na or o.quote != '"' or std.mem.findScalar(u8, ",;\t|", o.delimiter) == null or f.columns.len == 0;
    var has_nan = false;
    // `readCsv` strips a leading BOM from the first header name, so a name that starts with
    // one (a BOM after skipped rows) is not written back to the same name.
    for (f.columns) |c| if (std.mem.startsWith(u8, c.name, "\xef\xbb\xbf")) {
        has_nan = true;
    };
    for (f.columns, 0..) |c, ci| {
        if (!dtype.isFloat(c.type)) continue;
        for (0..f.len) |ri| {
            const v = f.columnAt(ci).get(ri);
            if (v == .float and std.math.isNan(v.float)) has_nan = true;
        }
    }
    if (skip or has_nan) {
        driver.hit("csv_rt_skipped");
        return;
    }
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &aw.writer, f, .{ .delimiter = o.delimiter });
    const out = try aw.toOwnedSlice();
    const types = try a.alloc(csvio.TypeOverride, f.columns.len);
    for (types, f.columns) |*t, c| t.* = .{ .name = c.name, .type = c.type };
    const g = csvio.readCsv(a, out, .{ .delimiter = o.delimiter, .types = types, .infer_types = o.infer_types, .parse_dates = o.parse_dates }) catch |err| {
        if (err == error.OutOfMemory) return err;
        std.debug.print("csv round trip: reading back failed with {t}\n--- written ---\n{f}\n---\n", .{ err, std.zig.fmtString(out) });
        return error.RoundTripRead;
    };
    if (!df.equals(f, g)) {
        std.debug.print("csv round trip: frames differ (len {d} vs {d}, columns {d} vs {d})\n--- written ---\n{f}\n---\n", .{ f.len, g.len, f.columns.len, g.columns.len, std.zig.fmtString(out) });
        return error.RoundTripMismatch;
    }
    driver.hit("csv_rt");
}

// ── writers ─────────────────────────────────────────────────────────────────

/// The harness's own reading of "every map key is text": each declared key type and, at the
/// top level, each stored key cell (generated maps nest nowhere).
fn mapKeysText(f: Frame) bool {
    for (f.columns, 0..) |c, ci| {
        if (c.type != .map) continue;
        if (c.mapKey()) |k| if (k.type != .text and k.type != .categorical) return false;
        for (0..f.len) |ri| {
            const v = f.columnAt(ci).get(ri);
            if (v != .list) continue;
            for (0..v.list.len()) |i| {
                const e = v.list.get(i);
                if (e == .record and e.record.get(0) != .text) return false;
            }
        }
    }
    return true;
}

fn writersTarget(src: anytype, a: Allocator) !void {
    driver.hit("writers");
    const f = try genFrame(src, a, below(src, 3), genRows(src));
    // A map whose keys are not text has no JSON object: both writers refuse it (polars too),
    // and nothing else here is refused.
    if (!mapKeysText(f)) {
        var aw: std.Io.Writer.Allocating = .init(a);
        for ([_]df.JsonOrient{ .records, .columns, .split, .index, .values, .table }) |orient| {
            if (df.writeJson(&aw.writer, f, orient)) |_| return error.MapKeyNotRefused else |e| if (e != error.BadOptions) return e;
        }
        if (df.writeNdjson(&aw.writer, f)) |_| return error.MapKeyNotRefused else |e| if (e != error.BadOptions) return e;
        if (aw.written().len != 0) return error.MapKeyNotRefused;
        driver.hit("json_map_key_refused");
        return;
    }
    for ([_]df.JsonOrient{ .records, .columns, .split, .index, .values, .table }) |orient| {
        var aw: std.Io.Writer.Allocating = .init(a);
        try df.writeJson(&aw.writer, f, orient);
        const bytes = try aw.toOwnedSlice();
        const v = std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{ .duplicate_field_behavior = .use_last }) catch |err| {
            // `use_last`: a map column stores a repeated key and writes it as often as it is stored.
            if (err == error.OutOfMemory) return err;
            std.debug.print("writeJson {t}: output does not parse ({t}): {f}\n", .{ orient, err, std.zig.fmtString(bytes) });
            return error.BadJson;
        };
        switch (orient) {
            .records => if (v != .array or v.array.items.len != f.len) return error.BadJsonShape,
            .columns => {
                if (v != .object or v.object.count() != f.columns.len) return error.BadJsonShape;
                var it = v.object.iterator();
                while (it.next()) |e| if (e.value_ptr.* != .array or e.value_ptr.array.items.len != f.len) return error.BadJsonShape;
            },
            .values => if (v != .array or v.array.items.len != f.len) return error.BadJsonShape,
            .index => if (v != .object or v.object.count() != f.len) return error.BadJsonShape,
            .split => if (v != .object or v.object.count() != 3) return error.BadJsonShape,
            .table => if (v != .object or v.object.count() != 2) return error.BadJsonShape,
        }
        driver.hit("json_ok");
    }
    {
        var aw: std.Io.Writer.Allocating = .init(a);
        try df.writeNdjson(&aw.writer, f);
        const bytes = try aw.toOwnedSlice();
        var lines: usize = 0;
        var it = std.mem.splitScalar(u8, bytes, '\n');
        while (it.next()) |line| {
            if (line.len == 0) continue;
            _ = std.json.parseFromSliceLeaky(std.json.Value, a, line, .{ .duplicate_field_behavior = .use_last }) catch |err| {
                if (err == error.OutOfMemory) return err;
                std.debug.print("writeNdjson: a line does not parse ({t}): {f}\n", .{ err, std.zig.fmtString(line) });
                return error.BadJson;
            };
            lines += 1;
        }
        if (lines != f.len) return error.BadJsonShape;
        driver.hit("ndjson_ok");
    }
    const fo: df.FormatOptions = .{
        .max_rows = range(src, usize, 0, 12),
        .max_cols = range(src, usize, 0, 14),
        .max_cell_chars = range(src, usize, 0, 40),
        .null_text = pickOf(src, []const u8, &.{ "null", "", "\xff", "<NA>" }),
        .show_dtypes = chance(src, 50),
        .show_shape = chance(src, 50),
    };
    _ = try df.format(a, f, fo);
    _ = try df.toMarkdown(a, f, .{ .null_text = fo.null_text });
    driver.hit("render_ok");
    {
        var aw: std.Io.Writer.Allocating = .init(a);
        const delim = pickOf(src, u8, ",;\t|");
        try df.writeCsv(a, &aw.writer, f, .{
            .delimiter = delim,
            .quote = pickOf(src, u8, &.{ '"', '\'' }),
            .header = chance(src, 80),
            .null_text = pickOf(src, []const u8, &.{ "", "NA", "a,b" }),
            .quote_style = pickEnum(src, df.CsvQuote),
            .line_terminator = if (chance(src, 50)) .lf else .crlf,
            .float_precision = if (chance(src, 50)) null else range(src, u8, 0, 30),
        });
        driver.hit("csv_write_ok");
    }
}

// ── readJson ────────────────────────────────────────────────────────────────

const JsonKind = enum { int, text, bool, list_int, list_text, record, list_record };

/// `text_pool` without the bytes that are not UTF-8 (the writer replaces those, so they
/// cannot read back the same).
const json_text_pool = [_][]const u8{ "", "a", "abc", " pad ", "\xc3\xa9\xe2\x82\xac", "NA", "1", "true", "a,b", "q\"x", "l1\nl2", "\xf0\x9f\x98\x80", "\x00", "-7", "2020-01-01", "\r\n", "[1]", "{}" };

/// A cell of one kind whose JSON `readJson` types back exactly as `kind`.
fn jsonCell(src: anytype, a: Allocator, kind: JsonKind) !Value {
    switch (kind) {
        .int => return .{ .int = genInt(src) },
        .text => return .{ .text = pickOf(src, []const u8, &json_text_pool) },
        .bool => return .{ .bool = chance(src, 50) },
        .list_int, .list_text, .list_record => {
            const cells = try a.alloc(Value, below(src, 5));
            for (cells) |*c| c.* = if (chance(src, 15)) .null else switch (kind) {
                .list_int => .{ .int = range(src, i64, -3, 3) },
                .list_text => .{ .text = pickOf(src, []const u8, &json_text_pool) },
                else => try jsonCell(src, a, .record),
            };
            const items = try a.create(ColumnData);
            items.* = try df.columnFromCells(a, cells);
            return .{ .list = .{ .items = items, .start = 0, .end = @intCast(cells.len) } };
        },
        .record => {
            const children = try a.alloc(ColumnData, 2);
            children[0] = try df.columnFromCells(a, &.{if (chance(src, 15)) .null else Value{ .int = range(src, i64, -3, 3) }});
            children[1] = try df.columnFromCells(a, &.{if (chance(src, 15)) .null else Value{ .text = pickOf(src, []const u8, &json_text_pool) }});
            const st = try a.create(df.StructColumn);
            st.* = .{ .names = &record_names, .children = children, .len = 1 };
            return .{ .record = .{ .fields = st, .row = 0 } };
        },
    }
}

/// `readJson`: a frame of columns whose JSON reads back typed as they are, written in a
/// drawn orient and read back `equals` it (nested levels, offsets, fields, nulls); then
/// the same bytes damaged where the structure is (brackets, commas, quotes, a key
/// repeated), which must read as an error or a well-formed frame, never a panic.
fn jsonReadTarget(src: anytype, a: Allocator) !void {
    driver.hit("json_read");
    const n_rows = genRows(src);
    const nc = range(src, usize, 1, 5);
    const cols = try a.alloc(df.Column, nc);
    const data = try a.alloc(ColumnData, nc);
    // The columns drawn as a width: JSON does not say it, the read is told (`types`).
    var width_types: std.ArrayList(df.TypeOverride) = .empty;
    for (cols, data, 0..) |*c, *d, ci| {
        const kind = pickEnum(src, JsonKind);
        const null_pct: usize = pickOf(src, usize, &.{ 0, 10, 50 });
        const cells = try a.alloc(Value, n_rows);
        if (kind == .int and chance(src, 40)) {
            // Floats are finite here: JSON has no NaN or infinity to read back.
            const w = pickOf(src, ColumnType, &.{ .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float32 });
            for (cells) |*v| v.* = if (chance(src, null_pct)) .null else genWidthValue(src, w, true);
            d.* = try fm.conform(a, try df.columnFromCells(a, cells), w, n_rows);
            c.* = .{ .name = name_pool[ci], .type = w };
            try width_types.append(a, .{ .name = name_pool[ci], .type = w });
            driver.hit("json_width");
            continue;
        }
        for (cells) |*v| v.* = if (chance(src, null_pct)) .null else try jsonCell(src, a, kind);
        d.* = try df.columnFromCells(a, cells);
        const ty: ColumnType = if (d.* == .nulls) .text else switch (kind) {
            .int => .int,
            .text => .text,
            .bool => .bool,
            .list_int, .list_text, .list_record => .list,
            .record => .@"struct",
        };
        c.* = .{ .name = name_pool[ci], .type = ty };
    }
    const f: Frame = .{ .columns = cols, .data = data, .len = n_rows };
    const how = below(src, 3);
    var aw: std.Io.Writer.Allocating = .init(a);
    if (how == 2) try df.writeNdjson(&aw.writer, f) else try df.writeJson(&aw.writer, f, if (how == 0) .records else .columns);
    const bytes = aw.written();
    const opts: df.JsonReadOptions = .{ .orient = if (how == 1) .columns else .records, .types = if (n_rows > 0 or how == 1) width_types.items else &.{} };
    const read = if (how == 2) df.readNdjson(a, bytes, opts) else df.readJson(a, bytes, opts);
    const g = read catch |e| {
        if (e == error.OutOfMemory) return e;
        // `records` of no rows has no keys: nothing to read back but an empty frame.
        std.debug.print("json read back: {t}\n--- written ---\n{f}\n---\n", .{ e, std.zig.fmtString(bytes) });
        return error.RoundTripRead;
    };
    // No rows: `records` and ndjson carry no keys, so no columns come back.
    if (n_rows > 0 or how == 1) {
        try expectWellFormed("readJson", g);
        try expectWidths("readJson", g);
        if (!df.equals(f, g)) {
            std.debug.print("json round trip: frames differ (len {d} vs {d}, columns {d} vs {d})\n--- written ---\n{f}\n---\n", .{ f.len, g.len, f.columns.len, g.columns.len, std.zig.fmtString(bytes) });
            describeDiff(g, f);
            return error.RoundTripMismatch;
        }
        driver.hit("json_rt");
    }

    // Damage: a few structural bytes replaced, inserted or a key doubled.
    if (bytes.len == 0) return;
    var bad: std.ArrayList(u8) = .empty;
    try bad.appendSlice(a, bytes);
    for (0..range(src, usize, 1, 3)) |_| {
        const at = below(src, bad.items.len);
        const b = pickOf(src, u8, "[]{},:\"0n");
        switch (below(src, 4)) {
            0 => bad.items[at] = b,
            1 => try bad.insert(a, at, b),
            2 => _ = bad.orderedRemove(at),
            else => if (std.mem.indexOfPos(u8, bad.items, at, "\"c")) |k| {
                // `"cN":` doubled: the same key twice in one object.
                if (k + 5 <= bad.items.len) {
                    const key: [5]u8 = bad.items[k..][0..5].*;
                    try bad.insertSlice(a, k, &key);
                }
            },
        }
        if (bad.items.len == 0) return;
    }
    const o2: df.JsonReadOptions = .{
        .orient = if (how == 1) .columns else .records,
        .duplicate_keys = pickEnum(src, df.JsonDuplicateKeys),
        .max_cells = pickOf(src, usize, &.{ 1 << 26, 4, 64 }),
    };
    const r2 = if (how == 2) df.readNdjson(a, bad.items, o2) else df.readJson(a, bad.items, o2);
    if (r2) |h| {
        try expectWellFormed("readJson damaged", h);
        driver.hit("json_damaged_ok");
    } else |e| {
        if (e == error.OutOfMemory) return e;
        driver.hit("json_damaged_err");
    }
}

// ── the harness ─────────────────────────────────────────────────────────────

/// Generic over the choice source (`testing.Smith` under `--fuzz`, the driver's `Rng`).
pub fn harness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const mode = below(src, 20);
    if (mode >= 18) return oomTarget(src, gpa);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    switch (mode) {
        0...6 => try csvTarget(src, a),
        7...13 => try framesTarget(src, a),
        14, 15 => try jsonReadTarget(src, a),
        else => try writersTarget(src, a),
    }
}

/// While set, the allocator may fail, so a verb may answer differently from its reference
/// path (which allocates again): the comparison is off, and `OutOfMemory` is not a finding.
var oom_mode = false;

/// The same targets over an allocator that fails from a drawn allocation on (half the
/// runs never): every verb, reader and writer must answer an error, not panic, and
/// the arena must take back what the failed call had allocated.
fn oomTarget(src: anytype, gpa: Allocator) !void {
    driver.hit("oom");
    // The arena owns the memory (a frame's arrays leak under a plain allocator); the
    // failing allocator sits on top of it, so each allocation a verb makes counts.
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var fa = tkfuzz.failingAllocator(src, arena.allocator(), 150);
    const a = fa.allocator();
    oom_mode = true;
    defer oom_mode = false;
    const r = switch (below(src, 4)) {
        0 => csvTarget(src, a),
        1 => framesTarget(src, a),
        2 => jsonReadTarget(src, a),
        else => writersTarget(src, a),
    };
    if (fa.has_induced_failure) driver.hit("oom_induced");
    r catch |e| switch (e) {
        error.OutOfMemory, error.WriteFailed => driver.hit("oom_error"),
        else => return e,
    };
}

test "fuzz driver: DATAFRAME_FUZZ" {
    resetReach();
    driver.run(harness, .{ .prefix = "DATAFRAME_FUZZ", .name = "dataframe" }) catch |e| {
        if (e != error.SkipZigTest) {
            printVerbTable();
            printExprTable();
            printCsvTable();
        }
        return e;
    };
    printVerbTable();
    printExprTable();
    printCsvTable();
}

test "fuzz harness: 300 seeds in every test run, and every verb gets called" {
    try knob_skip.needBoth();
    resetReach();
    driver.resetReach();
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        harness(driver.Rng, &rng, testing.allocator) catch |e| {
            std.debug.print("seed {d}: {t}\n", .{ seed, e });
            return e;
        };
    }
    driver.resetReach();
    for (std.enums.values(Verb), 0..) |v, i| if (verb_ok[i] + verb_err[i] == 0) {
        std.debug.print("reach: verb {t} never called in 300 seeds\n", .{v});
        return error.HarnessDoesNotReach;
    };
    // The W10 and parity verbs also have to answer, not only be refused (specs that are all
    // invalid would test nothing past the argument checks). A verb is drawn from ~100 per step,
    // so a rare one may come up twice in 300 seeds and be refused both times by a legitimate
    // spec (2026-12-11: `bin_ranks` after the map kind shifted the stream): such a verb gets up
    // to 200 seeds of its own on a fresh frame before the check fails.
    for (std.enums.values(Verb), 0..) |v, i| if (@backingInt(v) >= @backingInt(Verb.unstack) and verb_ok[i] == 0) {
        for (0..200) |k| {
            var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena_state.deinit();
            const a = arena_state.allocator();
            var prng = std.Random.DefaultPrng.init(1_000_000 + k);
            var rng: driver.Rng = .{ .r = prng.random() };
            const f = try genFrame(&rng, a, 0, genRows(&rng));
            _ = runVerb(&rng, a, f, v) catch |e| {
                std.debug.print("directed seed {d} for {t}: {t}\n", .{ 1_000_000 + k, v, e });
                return e;
            };
            if (verb_ok[i] > 0) break;
        }
    };
    for (std.enums.values(Verb), 0..) |v, i| if (@backingInt(v) >= @backingInt(Verb.unstack) and verb_ok[i] == 0) {
        std.debug.print("reach: verb {t} never answered in 300 seeds and 200 of its own (refused {d})\n", .{ v, verb_err[i] });
        return error.HarnessDoesNotReach;
    };
    // The width check ran on real results: a verb handed a frame with a width column and
    // answering one.
    if (width_checks < 50) {
        std.debug.print("reach: only {d} width-column results checked in 300 seeds\n", .{width_checks});
        return error.HarnessDoesNotReach;
    }
}

const width_types_all = [_]ColumnType{ .int8, .int16, .int32, .uint8, .uint16, .uint32, .uint64, .float32 };

test "fuzz harness: the generators emit all eight widths with their edges" {
    const Seen = struct { min: bool = false, max: bool = false, zero: bool = false, big: bool = false, subnormal: bool = false, inf: bool = false, nan: bool = false, cols: usize = 0 };
    var seen: [width_kinds.len]Seen = @splat(.{});
    for (0..4000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const f = try genFrame(&rng, a, 0, 8);
        try testing.expect(fm.widthsConform(f));
        try testing.expect(wellFormed(f));
        for (f.columns, 0..) |c, ci| {
            if (!dtype.isWidth(c.type)) continue;
            const k = std.mem.findScalar(ColumnType, &width_types_all, c.type).?;
            const sn = &seen[k];
            sn.cols += 1;
            for (0..f.len) |ri| {
                const v = f.columnAt(ci).get(ri);
                switch (v) {
                    .int => |x| {
                        sn.min = sn.min or x == dtype.intMin(c.type);
                        sn.max = sn.max or x == dtype.intMax(c.type);
                        sn.zero = sn.zero or x == 0;
                    },
                    .uint => |x| {
                        sn.big = true;
                        sn.max = sn.max or x == std.math.maxInt(u64);
                    },
                    .float => |x| {
                        sn.nan = sn.nan or std.math.isNan(x);
                        sn.inf = sn.inf or std.math.isInf(x);
                        sn.subnormal = sn.subnormal or (x != 0 and @abs(x) < std.math.floatMin(f32));
                        sn.zero = sn.zero or x == 0;
                    },
                    else => {},
                }
            }
        }
    }
    for (seen, 0..) |sn, k| {
        const ty = width_types_all[k];
        try testing.expect(sn.cols > 0);
        try testing.expect(sn.zero);
        if (ty == .float32) {
            try testing.expect(sn.subnormal and sn.inf and sn.nan);
        } else {
            try testing.expect(sn.max);
            if (ty != .uint64 and ty != .uint8 and ty != .uint16 and ty != .uint32) try testing.expect(sn.min);
            if (ty == .uint64) try testing.expect(sn.big);
        }
    }
}

test "fuzz harness: the generators reach every Expr arm, Unary op and WindowOp" {
    resetReach();
    for (0..20000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const f = try genFrame(&rng, a, 0, 3);
        _ = try genExpr(&rng, a, f, 0);
        _ = try genWinOp(&rng, a, f);
    }
    try expectExprReach();
}
