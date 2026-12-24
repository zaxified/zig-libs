// SPDX-License-Identifier: MIT
//! The fourth wave of D2's survey rows (5, 8, 20, 25, 38, 53, 55, 66, 69, 80, 89):
//! group filters and numbers, inequality and ordered joins, multi-value pivots,
//! dummies, `combine_first`/`update`, row repeats and scatters, `drop_nans`,
//! `match_to_schema`, `hash_rows`, `between_time`, and a float matrix. Semantics are
//! pandas' and polars' documented ones, the choice stated where they differ. Original
//! work of the zig-libs authors (MIT).

const std = @import("std");
const keyedhash = @import("keyedhash");
const vm = @import("value.zig");
const fm = @import("frame.zig");
const keys = @import("keys.zig");
const sp = @import("spec.zig");
const core = @import("core.zig");
const verbs = @import("verbs.zig");
const ex = @import("expr.zig");
const an = @import("analysis.zig");
const st = @import("structure.zig");
const dtype = @import("dtype.zig");
const dtf = @import("dtfn.zig");
const regex = @import("knobs.zig").regex;
const Column = vm.Column;
const ColumnType = vm.ColumnType;
const Value = vm.Value;
const ColumnData = fm.ColumnData;
const Frame = fm.Frame;

pub const ReshapeError = sp.ColumnsError || error{
    /// A frame whose schema `matchToSchema` cannot make the asked one.
    SchemaMismatch,
    /// A position outside the frame (`scatter`).
    IndexOutOfBounds,
    /// A count or argument the verb cannot use (a negative repeat, a bad time text,
    /// `scatter` values of the wrong count).
    BadArgument,
    /// A cast `matchToSchema` was allowed to do failed.
    CastFailed,
};

const Error = ReshapeError;

fn mustIndex(f: Frame, name: []const u8) Error!usize {
    return f.columnIndex(name) orelse error.NoSuchColumn;
}

fn checkRows(f: Frame) Error!void {
    return core.checkRowsU32(f.len);
}

fn nameIdxs(a: std.mem.Allocator, f: Frame, names: []const []const u8) Error![]const usize {
    const out = try a.alloc(usize, names.len);
    for (out, names) |*o, n| o.* = try mustIndex(f, n);
    return out;
}

fn shared(a: std.mem.Allocator, f: Frame) Error![]ColumnData {
    const data = try a.alloc(ColumnData, f.columns.len);
    for (data, 0..) |*d, ci| d.* = f.columnAt(ci);
    return data;
}

fn liftAnalysis(e: an.AnalysisError) Error {
    return switch (e) {
        error.BadEdges, error.Unmatched, error.BadArgument => error.BadArgument,
        inline else => |x| x,
    };
}

fn liftStructure(e: st.StructureError) Error {
    return switch (e) {
        error.LengthMismatch => error.SchemaMismatch,
        error.BadPattern => error.BadArgument, // a `Selector.matches` pattern
        inline else => |x| x,
    };
}

// ── group filter / ngroup ───────────────────────────────────────────────────

pub const GroupFilterSpec = struct {
    by: []const []const u8,
    /// The per-group value the predicate reads (`AggCol.out` is only a scratch name).
    agg: sp.AggCol,
    op: sp.CmpOp,
    value: Value = .null,
    /// pandas' view, as `AggregateSpec.nan_is_missing`: for the group keys, the aggregate and the comparison.
    nan_is_missing: bool = false,
};

/// The rows of the groups whose aggregate satisfies `agg op value` (pandas
/// `groupby(...).filter(lambda g: ...)` for one statistic, polars
/// `group_by(...).having(...)`), in input order. The aggregate skips missing values; a
/// missing key is a group.
pub fn groupFilter(a: std.mem.Allocator, f: Frame, spec: GroupFilterSpec) Error!Frame {
    try checkRows(f);
    const idxs = try nameIdxs(a, f, spec.by);
    const g = try verbs.aggregate(a, f, .{ .group_by = spec.by, .aggs = &.{spec.agg}, .skip_na = true, .nan_is_missing = spec.nan_is_missing });
    const fac = try verbs.factorKeysIn(a, f, idxs, spec.nan_is_missing);
    const vals = g.columnAt(spec.by.len);
    const p: sp.Predicate = .{ .col = "", .op = spec.op, .value = spec.value };
    const kept = try a.alloc(u32, f.len);
    var n: usize = 0;
    for (fac.ids, 0..) |gid, ri| {
        kept[n] = @intCast(ri);
        n += @intFromBool(core.holds(p, vals.get(gid), spec.nan_is_missing));
    }
    return verbs.takeRows(a, f, kept[0..n]);
}

pub const NgroupSpec = struct {
    by: []const []const u8,
    out: []const u8 = "ngroup",
    /// Numbered in key order (pandas' `groupby(sort=True)` default); false: first seen.
    sort: bool = true,
    /// pandas' view (SPEC § Reference roles, "pandas compatibility options"): a NaN key is missing like a null (no group
    /// number); polars: a NaN is a key of its own.
    nan_is_missing: bool = false,
};

/// pandas `groupby(...).ngroup()`: the group's number on every row of it; a row with a
/// missing key gets null (pandas' `dropna=True`).
pub fn ngroup(a: std.mem.Allocator, f: Frame, spec: NgroupSpec) Error!Frame {
    const r = an.factorize(a, f, .{ .cols = spec.by, .out = spec.out, .sort = spec.sort, .missing = .null, .nan_is_missing = spec.nan_is_missing }) catch |e| return liftAnalysis(e);
    return r.frame;
}

// ── joins ───────────────────────────────────────────────────────────────────

pub const JoinPredicate = struct { left: []const u8, op: sp.CmpOp, right: []const u8 };

/// Most (left row, right row) pairs `joinWhere` looks at.
pub const max_join_where_pairs: usize = 1 << 26;

fn compareHolds(op: sp.CmpOp, l: Value, r: Value) bool {
    if (l == .null or r == .null) return false; // a NaN is a value, the greatest (polars)
    const ln = l.asFloat() != null; // .int, .uint, .float, .decimal
    const rn = r.asFloat() != null;
    if (ln != rn) return false;
    if (!ln and std.meta.activeTag(l) != std.meta.activeTag(r)) return false;
    const o = l.order(r);
    return switch (op) {
        .eq => o == .eq,
        .ne => o != .eq,
        .lt => o == .lt,
        .le => o != .gt,
        .gt => o == .gt,
        .ge => o != .lt,
        .is_null, .not_null => false,
    };
}

/// polars `join_where`: every (left, right) pair for which all `preds` hold, left
/// columns then right ones, a right name the left has gets `suffix` (polars
/// `"_right"`). A missing cell satisfies no comparison; `is_null`/`not_null` are not
/// comparisons and are `error.BadArgument`. Pairs looked at are capped at
/// `max_join_where_pairs`, output cells at `max_join_cells`.
pub fn joinWhere(a: std.mem.Allocator, left: Frame, right: Frame, preds: []const JoinPredicate, suffix: []const u8) Error!Frame {
    return joinWhereIn(a, left, right, preds, suffix, false);
}

/// `joinWhere` with pandas' view when `nan_is_missing` (pandas has no `join_where`; its
/// cross merge and `query` compare by IEEE): a NaN in a predicate column satisfies no
/// comparison, as a null; those columns come back with a null where the input held a NaN.
/// polars: a NaN is a value, the greatest, equal to itself.
pub fn joinWhereIn(a: std.mem.Allocator, left_in: Frame, right_in: Frame, preds: []const JoinPredicate, suffix: []const u8, nan_is_missing: bool) Error!Frame {
    try checkRows(left_in);
    try checkRows(right_in);
    const li = try a.alloc(usize, preds.len);
    const ri = try a.alloc(usize, preds.len);
    for (preds, li, ri) |p, *l, *r| {
        if (p.op == .is_null or p.op == .not_null) return error.BadArgument;
        l.* = try mustIndex(left_in, p.left);
        r.* = try mustIndex(right_in, p.right);
    }
    const left = if (nan_is_missing) try verbs.nanAsNull(a, left_in, li) else left_in;
    const right = if (nan_is_missing) try verbs.nanAsNull(a, right_in, ri) else right_in;
    const pairs = std.math.mul(usize, left.len, right.len) catch return error.TooLarge;
    if (pairs > max_join_where_pairs) return error.TooLarge;
    var lrows: std.ArrayList(u32) = .empty;
    var rrows: std.ArrayList(u32) = .empty;
    const width = left.columns.len + right.columns.len;
    for (0..left.len) |x| {
        for (0..right.len) |y| {
            var ok = true;
            for (preds, li, ri) |p, lc, rc| {
                if (!compareHolds(p.op, left.columnAt(lc).get(x), right.columnAt(rc).get(y))) {
                    ok = false;
                    break;
                }
            }
            if (!ok) continue;
            const cells = std.math.mul(usize, lrows.items.len + 1, @max(width, 1)) catch return error.TooLarge;
            if (cells > sp.max_join_cells) return error.TooLarge;
            try lrows.append(a, @intCast(x));
            try rrows.append(a, @intCast(y));
        }
    }
    const cols = try a.alloc(Column, width);
    const data = try a.alloc(ColumnData, width);
    for (left.columns, 0..) |c, i| {
        cols[i] = c;
        data[i] = try verbs.take(a, left.columnAt(i), lrows.items, false);
    }
    var left_names = try fm.NameIndex.init(a, left.columns);
    defer left_names.deinit(a);
    for (right.columns, 0..) |c, i| {
        const k = left.columns.len + i;
        cols[k] = c;
        if (left_names.get(c.name) != null) cols[k].name = try std.mem.concat(a, u8, &.{ c.name, suffix });
        data[k] = try verbs.take(a, right.columnAt(i), rrows.items, false);
    }
    try keys.uniqueNames(a, cols);
    return .{ .columns = cols, .data = data, .len = lrows.items.len };
}

pub const MergeOrderedSpec = struct {
    on: []const []const u8,
    /// pandas' `fill_method="ffill"`: carry the last present cell forward after the
    /// ordered outer join.
    fill_forward: bool = false,
    /// Appended to a right column whose name the left has (pandas' `"_y"`; the left
    /// keeps its name, where pandas would write `"_x"`).
    suffix: []const u8 = "_y",
    /// pandas' view (SPEC § Reference roles, "pandas compatibility options"): a NaN key and a null key are one
    /// missing key, which matches itself (`JoinSpec.nan_is_missing`) and sorts last with the missing keys; the key
    /// columns come back with a null where the input held a NaN. polars-style default: a NaN is a key of its own,
    /// sorted as the greatest number.
    nan_is_missing: bool = false,
};

/// pandas `merge_ordered(left, right, on, how="outer")`: a full outer join on `on`,
/// the keys coalesced, sorted by the keys (missing last), optionally forward-filled.
pub fn mergeOrdered(a: std.mem.Allocator, left: Frame, right: Frame, spec: MergeOrderedSpec) Error!Frame {
    if (spec.on.len == 0) return error.NoSuchColumn;
    // With `fill_forward` each side gets a marker column, to tell the cells the join left
    // empty from the cells the side had empty itself.
    const l = if (spec.fill_forward) try withMarker(a, left, left_mark) else left;
    const r = if (spec.fill_forward) try withMarker(a, right, right_mark) else right;
    const j = try verbs.joinChecked(a, l, r, .{ .keys = spec.on, .how = .full, .suffix = spec.suffix, .coalesce_keys = true, .nan_is_missing = spec.nan_is_missing });
    const then = try a.alloc(sp.SortKey, spec.on.len - 1);
    for (then, spec.on[1..]) |*t, k| t.* = .{ .key = k };
    var out = try verbs.sort(a, j, .{ .key = spec.on[0], .then_by = then, .missing = .last, .nan_is_missing = spec.nan_is_missing });
    if (spec.fill_forward) out = try fillGaps(a, out, left, spec.on);
    return out;
}

const left_mark = "\x00merge-left";
const right_mark = "\x00merge-right";

fn withMarker(a: std.mem.Allocator, f: Frame, name: []const u8) Error!Frame {
    const ones = try a.alloc(Value, f.len);
    @memset(ones, .{ .int = 1 });
    const cols = try a.alloc(Column, f.columns.len + 1);
    @memcpy(cols[0..f.columns.len], f.columns);
    cols[f.columns.len] = .{ .name = name, .type = .int };
    const data = try a.alloc(ColumnData, f.columns.len + 1);
    for (data[0..f.columns.len], 0..) |*d, i| d.* = f.columnAt(i);
    data[f.columns.len] = try fm.columnFromCells(a, ones);
    return .{ .columns = cols, .data = data, .len = f.len };
}

/// pandas' `fill_method="ffill"`: in a row one side has no match for, that side's
/// columns take the values of its last row that had one (those may be null themselves);
/// a cell the side had empty is not filled. The markers are dropped.
fn fillGaps(a: std.mem.Allocator, f: Frame, left: Frame, on: []const []const u8) Error!Frame {
    const li = f.columnIndex(left_mark) orelse return error.NoSuchColumn;
    const ri = f.columnIndex(right_mark) orelse return error.NoSuchColumn;
    const data = try a.alloc(ColumnData, f.columns.len);
    const cells = try a.alloc(Value, f.len);
    const keep = try a.alloc([]const u8, f.columns.len - 2);
    var left_names = try fm.NameIndex.init(a, left.columns);
    defer left_names.deinit(a);
    var k: usize = 0;
    for (f.columns, 0..) |c, ci| {
        data[ci] = f.columnAt(ci);
        if (ci == li or ci == ri) continue;
        keep[k] = c.name;
        k += 1;
        var is_key = false;
        for (on) |n| is_key = is_key or std.mem.eql(u8, n, c.name);
        if (is_key) continue;
        const mark = f.columnAt(if (left_names.get(c.name) != null) li else ri);
        var last: Value = .null;
        for (cells, 0..) |*x, row| {
            if (mark.get(row) != .null) last = f.columnAt(ci).get(row);
            x.* = last;
        }
        data[ci] = try fm.conformColumn(a, try fm.columnFromCells(a, cells), c, f.len);
    }
    return verbs.select(a, .{ .columns = f.columns, .data = data, .len = f.len }, keep);
}

/// polars `merge_sorted`: two frames of the same schema, each sorted by `key`, as one
/// sorted frame (stable: on a tie the left's rows first).
pub fn mergeSorted(a: std.mem.Allocator, left: Frame, right: Frame, key: []const u8) Error!Frame {
    const c = st.concat(a, &.{ left, right }, .vertical) catch |e| return liftStructure(e);
    return verbs.sort(a, c, .{ .key = key });
}

// ── multi-value pivot ───────────────────────────────────────────────────────

pub const PivotManySpec = struct {
    row_key: []const u8,
    col_key: []const u8,
    /// Value columns; each gives one block of output columns named
    /// `{value}{separator}{column key}` (polars' names with several `values`).
    values: []const []const u8,
    agg: sp.AggFn = .sum,
    q: f64 = 0.5,
    skip_na: bool = false,
    /// A number for an empty cell; `fill` of a number is the same and `fill_value` wins when both are set.
    fill_value: ?f64 = null,
    separator: []const u8 = "_",
    /// The function of each value column (pandas `aggfunc={"v": "sum", "w": "max"}`):
    /// `aggs[i]` for `values[i]`; a value past the list takes `agg`; more `aggs` than `values`
    /// is `error.BadArgument`.
    aggs: []const sp.AggFn = &.{},
    /// As `PivotSpec.fill` / `margins` / `margins_name` / `sort_columns`. A margin column
    /// is named `{value}{separator}{margins_name}`; the margin row is the last row.
    fill: Value = .null,
    margins: bool = false,
    margins_name: []const u8 = "All",
    sort_columns: bool = true,
    /// As `PivotSpec.nan_is_missing`, for every value column.
    nan_is_missing: bool = false,
};

/// `pivot` with several value columns (pandas `pivot_table(values=[...])`, polars
/// `pivot(values=[...])`): one `pivot` per value, side by side, joined on the row key.
/// All the blocks together hold at most `max_pivot_cells` cells (row keys x column keys x
/// values), else `error.TooLarge`.
pub fn pivotMany(a: std.mem.Allocator, f: Frame, spec: PivotManySpec) Error!Frame {
    if (spec.values.len == 0) return error.NoSuchColumn;
    // An aggregate for a value that is not there (pandas: a dict key that is no column raises).
    if (spec.aggs.len > spec.values.len) return error.BadArgument;
    var out: ?Frame = null;
    // `pivot` caps one block; the blocks together are capped at the same `max_pivot_cells`.
    var cells: usize = 0;
    for (spec.values, 0..) |v, vi| {
        const agg = if (vi < spec.aggs.len) spec.aggs[vi] else spec.agg;
        var p = try verbs.pivot(a, f, .{
            .row_key = spec.row_key,
            .col_key = spec.col_key,
            .value_col = v,
            .agg = agg,
            .q = spec.q,
            .skip_na = spec.skip_na,
            .fill_value = spec.fill_value,
            .fill = spec.fill,
            .margins = spec.margins,
            .margins_name = spec.margins_name,
            .sort_columns = spec.sort_columns,
            .nan_is_missing = spec.nan_is_missing,
        });
        const block = std.math.mul(usize, p.len, p.columns.len - 1) catch return error.TooLarge;
        cells = std.math.add(usize, cells, block) catch return error.TooLarge;
        if (cells > sp.max_pivot_cells) return error.TooLarge;
        const cols = try a.dupe(Column, p.columns);
        for (cols[1..]) |*c| c.name = try std.mem.concat(a, u8, &.{ v, spec.separator, c.name });
        p.columns = cols;
        if (out) |o| {
            // The row keys come out in one order for one frame, but a join on the key
            // does not lean on that. Each block holds every row key once, the null one
            // included, so the null key matches its own row (`nulls_equal`).
            const rk = try a.alloc(Column, cols.len);
            @memcpy(rk, cols);
            rk[0].name = try std.mem.concat(a, u8, &.{ spec.row_key, "\x00right" });
            p.columns = rk;
            const j = try verbs.joinChecked(a, o, p, .{ .on = spec.row_key, .right_on = &.{rk[0].name}, .how = .left, .nulls_equal = true });
            out = j;
        } else out = p;
    }
    return out.?;
}

pub const PivotKeysSpec = struct {
    /// Row key columns (pandas `pivot_table(index=[...])`, polars `index=[...]`).
    row_keys: []const []const u8,
    /// Column key columns; a column is named by their texts joined with `separator`.
    col_keys: []const []const u8,
    values: []const []const u8,
    agg: sp.AggFn = .sum,
    q: f64 = 0.5,
    skip_na: bool = false,
    /// A number for an empty cell; `fill` of a number is the same and `fill_value` wins when both are set.
    fill_value: ?f64 = null,
    separator: []const u8 = "_",
    /// As `PivotSpec.nan_is_missing`: a NaN row or column key is a missing key as a null is (the key columns come
    /// back with a null where the input held a NaN, a NaN column key is named as a null one), the cells skip a NaN value.
    nan_is_missing: bool = false,
};

/// `pivotMany` with several row and column key columns: the row keys come out as
/// their own columns (pandas' MultiIndex rows, flattened), then
/// `{value}{sep}{key1}{sep}{key2}…` per value and column-key combination.
pub fn pivotKeys(a: std.mem.Allocator, f_in: Frame, spec: PivotKeysSpec) Error!Frame {
    try checkRows(f_in);
    if (spec.row_keys.len == 0 or spec.col_keys.len == 0) return error.NoSuchColumn;
    const f = if (spec.nan_is_missing) try verbs.nanAsNull(a, f_in, try nameIdxs(a, f_in, try std.mem.concat(a, []const u8, &.{ spec.row_keys, spec.col_keys }))) else f_in;
    const rk_name = "\x00rk";
    const ck_name = "\x00ck";
    const fac = an.factorize(a, f, .{ .cols = spec.row_keys, .out = rk_name }) catch |e| return liftAnalysis(e);
    const cidx = try nameIdxs(a, f, spec.col_keys);
    const texts = try a.alloc(Value, f.len);
    var buf: std.ArrayList(u8) = .empty;
    for (texts, 0..) |*o, ri| {
        buf = .empty;
        for (cidx, 0..) |ci, k| {
            if (k > 0) try buf.appendSlice(a, spec.separator);
            const v = f.columnAt(ci).get(ri);
            const tv = ex.castValue(a, v, .text) catch return error.OutOfMemory;
            try buf.appendSlice(a, if (tv == .text) tv.text else "null");
        }
        o.* = .{ .text = buf.items };
    }
    const w = fac.frame.columns.len;
    const cols = try a.alloc(Column, w + 1);
    @memcpy(cols[0..w], fac.frame.columns);
    cols[w] = .{ .name = ck_name, .type = .text };
    const data = try a.alloc(ColumnData, w + 1);
    for (data[0..w], 0..) |*d, i| d.* = fac.frame.columnAt(i);
    data[w] = try fm.columnFromCells(a, texts);
    const work: Frame = .{ .columns = cols, .data = data, .len = f.len };
    const p = try pivotMany(a, work, .{ .row_key = rk_name, .col_key = ck_name, .values = spec.values, .agg = spec.agg, .q = spec.q, .skip_na = spec.skip_na, .fill_value = spec.fill_value, .separator = spec.separator, .nan_is_missing = spec.nan_is_missing });
    // Code `i` is row `i` of the uniques; -1 (a missing key cell) reads as nulls.
    const idx = try a.alloc(u32, p.len);
    const codes = p.columnAt(0);
    for (idx, 0..) |*o, r| {
        const c = codes.get(r);
        o.* = if (c == .int and c.int >= 0) @intCast(c.int) else keys.none;
    }
    const nk = spec.row_keys.len;
    const out_cols = try a.alloc(Column, nk + p.columns.len - 1);
    const out_data = try a.alloc(ColumnData, out_cols.len);
    for (0..nk) |k| {
        out_cols[k] = fac.uniques.columns[k];
        out_data[k] = try verbs.take(a, fac.uniques.columnAt(k), idx, true);
    }
    for (p.columns[1..], 1..) |c, k| {
        out_cols[nk + k - 1] = c;
        out_data[nk + k - 1] = p.columnAt(k);
    }
    try keys.uniqueNames(a, out_cols);
    return .{ .columns = out_cols, .data = out_data, .len = p.len };
}

// ── dummies ─────────────────────────────────────────────────────────────────

pub const DummiesSpec = struct {
    /// Columns to encode; empty = every text and bool column (pandas' default:
    /// object and categorical columns).
    cols: []const []const u8 = &.{},
    separator: []const u8 = "_",
    /// Leave out the first value's column (pandas `drop_first`).
    drop_first: bool = false,
    /// A column for missing cells too (pandas `dummy_na`).
    dummy_na: bool = false,
    /// pandas' view (SPEC § Reference roles, "pandas compatibility options"): a NaN is a missing value like a null
    /// (no dummy of its own, one `dummy_na` column for both); polars: a NaN is a value with a dummy column.
    nan_is_missing: bool = false,
};

/// pandas `get_dummies`, polars `to_dummies`: each encoded column replaced by one int
/// 0/1 column per distinct present value, `{column}{separator}{value}`, the values in
/// sorted order (pandas; polars' values come out as `u8`, here `.int`). The other
/// columns keep their order, the dummies follow (pandas).
pub fn dummies(a: std.mem.Allocator, f: Frame, spec: DummiesSpec) Error!Frame {
    try checkRows(f);
    var enc: std.ArrayList(usize) = .empty;
    if (spec.cols.len == 0) {
        for (f.columns, 0..) |c, i| {
            if (c.type == .text or c.type == .bool or c.type == .date) try enc.append(a, i);
        }
    } else for (spec.cols) |n| try enc.append(a, try mustIndex(f, n));
    const is_enc = try a.alloc(bool, f.columns.len);
    @memset(is_enc, false);
    for (enc.items) |i| is_enc[i] = true;
    var cols: std.ArrayList(Column) = .empty;
    var data: std.ArrayList(ColumnData) = .empty;
    // The dummies of all encoded columns together, `cols` naming one twice included.
    var dummy_cells: usize = 0;
    for (f.columns, 0..) |c, i| {
        if (is_enc[i]) continue;
        try cols.append(a, c);
        try data.append(a, f.columnAt(i));
    }
    for (enc.items) |ci| {
        const fac = try verbs.factorKeysIn(a, f, &.{ci}, spec.nan_is_missing);
        const col = f.columnAt(ci);
        // Present values, sorted.
        var firsts: std.ArrayList(u32) = .empty;
        var has_missing = false;
        for (fac.firsts) |r| {
            if (keys.isMissingIn(col.get(r), spec.nan_is_missing)) has_missing = true else try firsts.append(a, r);
        }
        const Ctx = struct {
            col: ColumnData,
            fn less(c: @This(), x: u32, y: u32) bool {
                return c.col.get(x).order(c.col.get(y)) == .lt;
            }
        };
        std.mem.sort(u32, firsts.items, Ctx{ .col = col }, Ctx.less);
        const start: usize = @intFromBool(spec.drop_first and firsts.items.len > 0);
        const n_out = firsts.items.len - start + @intFromBool(spec.dummy_na and has_missing);
        const cells_total = std.math.mul(usize, n_out, f.len) catch return error.TooLarge;
        dummy_cells = std.math.add(usize, dummy_cells, cells_total) catch return error.TooLarge;
        if (dummy_cells > sp.max_aggregate_cells) return error.TooLarge;
        for (firsts.items[start..]) |r| {
            const v = col.get(r);
            const label: []const u8 = if (v == .text) v.text else blk: {
                const t = ex.castValue(a, v, .text) catch return error.OutOfMemory;
                break :blk if (t == .text) t.text else "null";
            };
            const bits = try a.alloc(i64, f.len);
            for (bits, 0..) |*b, ri| {
                const c = col.get(ri);
                b.* = @intFromBool(c != .null and (c.eql(v) or (keys.isNa(c) and keys.isNa(v))));
            }
            try cols.append(a, .{ .name = try std.mem.concat(a, u8, &.{ f.columns[ci].name, spec.separator, label }), .type = .int });
            try data.append(a, .{ .int = .{ .values = bits } });
        }
        if (spec.dummy_na and has_missing) {
            const bits = try a.alloc(i64, f.len);
            for (bits, 0..) |*b, ri| b.* = @intFromBool(keys.isMissingIn(col.get(ri), spec.nan_is_missing));
            try cols.append(a, .{ .name = try std.mem.concat(a, u8, &.{ f.columns[ci].name, spec.separator, "null" }), .type = .int });
            try data.append(a, .{ .int = .{ .values = bits } });
        }
    }
    var seen: keyedhash.StringMap(void) = .empty;
    defer seen.deinit(a);
    for (cols.items) |c| {
        const gop = try seen.getOrPut(a, c.name);
        if (gop.found_existing) return error.DuplicateColumn;
    }
    return .{ .columns = cols.items, .data = data.items, .len = f.len };
}

// ── combine_first / update ──────────────────────────────────────────────────

/// pandas `combine_first` by row position (this module has no index): `f`'s cell where
/// it is present, else `g`'s of the same column; `f`'s columns then `g`'s new ones, as
/// many rows as the longer frame. `f`'s declared types.
pub fn combineFirst(a: std.mem.Allocator, f: Frame, g: Frame) Error!Frame {
    return combineFirstIn(a, f, g, false);
}

/// `combineFirst` with pandas' view when `nan_is_missing`: `f`'s NaN is absent too, `g`'s cell takes its place
/// (polars `coalesce` keeps a NaN).
pub fn combineFirstIn(a: std.mem.Allocator, f: Frame, g: Frame, nan_is_missing: bool) Error!Frame {
    try checkRows(f);
    try checkRows(g);
    const rows = @max(f.len, g.len);
    // Both frames' columns, each as tall as the taller one: padding is capped.
    try verbs.growthWithin(
        std.math.mul(usize, std.math.add(usize, f.columns.len, g.columns.len) catch return error.TooLarge, rows) catch return error.TooLarge,
        (f.columns.len *| f.len) +| (g.columns.len *| g.len),
    );
    var cols: std.ArrayList(Column) = .empty;
    var data: std.ArrayList(ColumnData) = .empty;
    const cells = try a.alloc(Value, rows);
    defer a.free(cells);
    var g_names = try fm.NameIndex.init(a, g.columns);
    defer g_names.deinit(a);
    var f_names = try fm.NameIndex.init(a, f.columns);
    defer f_names.deinit(a);
    for (f.columns, 0..) |c, ci| {
        const other: ?usize = g_names.get(c.name);
        const fc = f.columnAt(ci);
        for (cells, 0..) |*o, ri| {
            const v: Value = if (ri < f.len) fc.get(ri) else .null;
            o.* = if (!keys.isMissingIn(v, nan_is_missing)) v else if (other) |gi| (if (ri < g.len) g.columnAt(gi).get(ri) else .null) else v;
        }
        try cols.append(a, c);
        try data.append(a, try fm.conformColumn(a, try fm.columnFromCells(a, cells), c, rows));
    }
    for (g.columns, 0..) |c, gi| {
        if (f_names.get(c.name) != null) continue;
        const gc = g.columnAt(gi);
        for (cells, 0..) |*o, ri| o.* = if (ri < g.len) gc.get(ri) else .null;
        try cols.append(a, c);
        try data.append(a, try fm.conformColumn(a, try fm.columnFromCells(a, cells), c, rows));
    }
    return .{ .columns = cols.items, .data = data.items, .len = rows };
}

/// pandas `update(other)` by row position: every present cell of `g` overwrites `f`'s
/// cell of the same column and row; `g`'s other columns and rows past `f` are ignored.
/// A new frame (pandas updates in place).
pub fn update(a: std.mem.Allocator, f: Frame, g: Frame) Error!Frame {
    return updateIn(a, f, g, false);
}

/// `update` with pandas' view when `nan_is_missing`: a NaN cell of `g` is absent and does not overwrite (polars'
/// `update` lets a NaN overwrite).
pub fn updateIn(a: std.mem.Allocator, f: Frame, g: Frame, nan_is_missing: bool) Error!Frame {
    try checkRows(f);
    const data = try shared(a, f);
    const cells = try a.alloc(Value, f.len);
    defer a.free(cells);
    var g_names = try fm.NameIndex.init(a, g.columns);
    defer g_names.deinit(a);
    for (f.columns, 0..) |c, ci| {
        const gi = g_names.get(c.name) orelse continue;
        const fc = f.columnAt(ci);
        const gc = g.columnAt(gi);
        for (cells, 0..) |*o, ri| {
            const v: Value = if (ri < g.len) gc.get(ri) else .null;
            o.* = if (!keys.isMissingIn(v, nan_is_missing)) v else fc.get(ri);
        }
        data[ci] = try fm.conformColumn(a, try fm.columnFromCells(a, cells), c, f.len);
    }
    return .{ .columns = f.columns, .data = data, .len = f.len };
}

// ── repeat / scatter / drop_nans ────────────────────────────────────────────

pub const Repeat = union(enum) {
    /// Every row this many times (pandas `df.loc[df.index.repeat(n)]`).
    times: usize,
    /// Each row as many times as its int cell in this column (pandas' `repeat` with a
    /// per-row count, polars `repeat_by` flattened); a missing count is 0, a negative
    /// one `error.BadArgument`.
    by: []const u8,
};

/// Rows repeated in place, in order (pandas `Series.repeat`/`index.repeat`). Output
/// cells capped at `max_join_cells`.
pub fn repeatRows(a: std.mem.Allocator, f: Frame, how: Repeat) Error!Frame {
    try checkRows(f);
    var total: usize = 0;
    const counts = try a.alloc(usize, f.len);
    defer a.free(counts);
    const bc: ?ColumnData = switch (how) {
        .times => null,
        .by => |n| f.columnAt(try mustIndex(f, n)),
    };
    for (counts, 0..) |*c, ri| {
        c.* = switch (how) {
            .times => |t| t,
            .by => blk: {
                const v = bc.?.get(ri);
                if (v == .null) break :blk 0;
                const k = v.asInt() orelse return error.BadArgument;
                if (k < 0) return error.BadArgument;
                break :blk std.math.cast(usize, k) orelse return error.TooLarge;
            },
        };
        total = std.math.add(usize, total, c.*) catch return error.TooLarge;
    }
    const cells = std.math.mul(usize, total, @max(f.columns.len, 1)) catch return error.TooLarge;
    if (cells > sp.max_join_cells or total >= keys.none) return error.TooLarge;
    const idx = try a.alloc(u32, total);
    var at: usize = 0;
    for (counts, 0..) |c, ri| {
        @memset(idx[at..][0..c], @intCast(ri));
        at += c;
    }
    return verbs.takeRows(a, f, idx);
}

pub const ScatterSpec = struct {
    col: []const u8,
    /// Row positions, a negative one from the end (polars `scatter`).
    idx: []const i64,
    /// One per position, or one for all.
    values: []const Value,
};

/// polars `Series.scatter`, pandas `df.iloc[idx, col] = values`: the column with the
/// cells at `idx` set; a later position overwrites an earlier one. A value of another kind than
/// the column's (text into an int column, say) is `error.BadArgument`.
pub fn scatter(a: std.mem.Allocator, f: Frame, spec: ScatterSpec) Error!Frame {
    const ci = try mustIndex(f, spec.col);
    if (!(spec.values.len == 1 or spec.values.len == spec.idx.len)) return error.BadArgument;
    const cells = try a.alloc(Value, f.len);
    defer a.free(cells);
    const col = f.columnAt(ci);
    for (cells, 0..) |*c, ri| c.* = col.get(ri);
    const n: i64 = @intCast(f.len);
    for (spec.idx, 0..) |i, k| {
        const r = if (i < 0) n + i else i;
        if (r < 0 or r >= n) return error.IndexOutOfBounds;
        const v = if (spec.values.len == 1) spec.values[0] else spec.values[k];
        // A column of a width holds only values of it: a value that is not one is refused
        // (`conform` would make it null).
        if (dtype.isWidth(f.columns[ci].type) and v != .null) {
            const held = v.cast(f.columns[ci].type) orelse return error.BadArgument;
            // A fraction, say; Float32 rounds the value as `cast` does (0.1 is an everyday literal).
            if (f.columns[ci].type != .float32 and !held.eql(v)) return error.BadArgument;
        }
        // The other scalar kinds: a cell of another kind than the column's would leave it holding one it
        // does not declare (polars' `scatter` casts strictly and raises).
        if (v != .null) {
            const ok = switch (f.columns[ci].type) {
                .text, .categorical => v == .text,
                .bool => v == .bool,
                .int => v == .int or v == .uint,
                .float => v == .int or v == .uint or v == .float,
                else => true,
            };
            if (!ok) return error.BadArgument;
        }
        cells[@intCast(r)] = v;
    }
    const data = try shared(a, f);
    data[ci] = try fm.conformColumn(a, try fm.columnFromCells(a, cells), f.columns[ci], f.len);
    return .{ .columns = f.columns, .data = data, .len = f.len };
}

/// polars `drop_nans`: drop the rows with a NaN float in `subset` (empty = every
/// column); a null is kept (`dropna` with `nan_is_missing` drops both).
pub fn dropNans(a: std.mem.Allocator, f: Frame, subset: []const []const u8) Error!Frame {
    try checkRows(f);
    const idxs: []const usize = if (subset.len == 0) blk: {
        const all = try a.alloc(usize, f.columns.len);
        for (all, 0..) |*x, i| x.* = i;
        break :blk all;
    } else try nameIdxs(a, f, subset);
    const kept = try a.alloc(u32, f.len);
    var n: usize = 0;
    for (0..f.len) |ri| {
        var nan = false;
        for (idxs) |ci| {
            const v = f.columnAt(ci).get(ri);
            nan = nan or (v == .float and std.math.isNan(v.float));
        }
        kept[n] = @intCast(ri);
        n += @intFromBool(!nan);
    }
    return verbs.takeRows(a, f, kept[0..n]);
}

// ── schema ──────────────────────────────────────────────────────────────────

pub const MatchSchemaSpec = struct {
    /// A schema column the frame lacks: `error.SchemaMismatch` (polars' default
    /// `"raise"`) or a column of nulls (`"insert"`).
    missing_columns: enum { raise, insert } = .raise,
    /// A frame column the schema lacks: `error.SchemaMismatch` (`"raise"`) or dropped
    /// (`"ignore"`).
    extra_columns: enum { raise, ignore } = .raise,
    /// A column of another type: `error.SchemaMismatch` (polars forbids by default), or
    /// cast with `cast`'s rule, an unconvertible cell `error.CastFailed`.
    cast: bool = false,
};

/// polars `match_to_schema`: the frame's columns in `schema`'s order and types.
pub fn matchToSchema(a: std.mem.Allocator, f: Frame, schema: []const Column, spec: MatchSchemaSpec) Error!Frame {
    var f_names = try fm.NameIndex.init(a, f.columns);
    defer f_names.deinit(a);
    // Each cast converts its one column (a cast of the whole frame per column copies the
    // schema and the arrays of every column, O(schema x width) arena memory).
    const casted = try a.alloc(?ColumnData, schema.len);
    @memset(casted, null);
    for (schema, casted) |c, *cd| {
        c.checkZone() catch return error.SchemaMismatch;
        const ci = f_names.get(c.name) orelse continue;
        // A timestamp column of another zone is another type (polars `SchemaError`): `cast` retags it.
        const same_zone = c.type != .timestamp or (((f.columns[ci].time_zone == null) == (c.time_zone == null)) and
            (c.time_zone == null or std.mem.eql(u8, c.time_zone.?, f.columns[ci].time_zone.?)));
        // An array of another width is another type (polars: `cast` refuses it, so does this).
        const same_width = c.type != .array or f.columns[ci].array_width == c.array_width;
        if (f.columns[ci].type == c.type and same_zone and same_width) continue;
        if (!spec.cast) return error.SchemaMismatch;
        const one_data = [1]ColumnData{f.columnAt(ci)};
        const one: Frame = .{ .columns = f.columns[ci..][0..1], .data = &one_data, .len = f.len };
        const r = ex.cast(a, one, .{ .col = c.name, .to = c.type, .zone = c.time_zone, .array_width = c.array_width, .inner = c.inner, .on_error = .fail }) catch |e| return switch (e) {
            error.CastFailed => error.CastFailed,
            error.OutOfMemory => error.OutOfMemory,
            else => error.SchemaMismatch,
        };
        cd.* = r.data[0];
    }
    if (spec.extra_columns == .raise) {
        var in_schema: keyedhash.StringMap(void) = .empty;
        defer in_schema.deinit(a);
        for (schema) |s| try in_schema.put(a, s.name, {});
        for (f.columns) |c| {
            if (!in_schema.contains(c.name)) return error.SchemaMismatch;
        }
    }
    const cols = try a.dupe(Column, schema);
    const data = try a.alloc(ColumnData, schema.len);
    for (schema, data, casted) |c, *d, cd| {
        if (f_names.get(c.name)) |ci| {
            d.* = cd orelse f.columnAt(ci);
        } else {
            if (spec.missing_columns == .raise) return error.SchemaMismatch;
            d.* = .nulls;
        }
    }
    var seen: keyedhash.StringMap(void) = .empty;
    defer seen.deinit(a);
    for (cols) |c| {
        const gop = try seen.getOrPut(a, c.name);
        if (gop.found_existing) return error.DuplicateColumn;
    }
    return .{ .columns = cols, .data = data, .len = f.len };
}

/// A row-major `rows x cols` matrix of floats (pandas `to_numpy(dtype=float)`, polars
/// `to_numpy`): a number as `f64`, anything missing or not a number NaN.
pub const Matrix = struct { rows: usize, cols: usize, data: []f64 };

pub fn toFloatMatrix(a: std.mem.Allocator, f: Frame, names: []const []const u8) Error!Matrix {
    const idxs: []const usize = if (names.len == 0) blk: {
        const all = try a.alloc(usize, f.columns.len);
        for (all, 0..) |*x, i| x.* = i;
        break :blk all;
    } else try nameIdxs(a, f, names);
    const n = std.math.mul(usize, f.len, idxs.len) catch return error.TooLarge;
    const out = try a.alloc(f64, n);
    for (0..f.len) |ri| {
        for (idxs, 0..) |ci, k| {
            const v = f.columnAt(ci).get(ri);
            out[ri * idxs.len + k] = if (v == .null) std.math.nan(f64) else v.asFloat() orelse std.math.nan(f64);
        }
    }
    return .{ .rows = f.len, .cols = idxs.len, .data = out };
}

// ── hash_rows ───────────────────────────────────────────────────────────────

/// polars `hash_rows(seed)`: a 64-bit hash of each row's cells, as an `.int` column
/// (the bits of a `u64`). Equal rows (by key equality: `1` and `1.0` equal, null and NaN
/// equal) hash equal. The values are this module's (Wyhash over the canonical key
/// encoding), not polars'.
pub fn hashRows(a: std.mem.Allocator, f: Frame, seed: u64, out: []const u8) Error!Frame {
    const hs = try a.alloc(i64, f.len);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    for (hs, 0..) |*h, ri| {
        buf.clearRetainingCapacity();
        for (0..f.columns.len) |ci| try keys.encode(a, &buf, f.columnAt(ci).get(ri), .own);
        h.* = @bitCast(std.hash.Wyhash.hash(seed, buf.items));
    }
    if (f.columnIndex(out) != null) return error.DuplicateColumn;
    const w = f.columns.len;
    const cols = try a.alloc(Column, w + 1);
    @memcpy(cols[0..w], f.columns);
    cols[w] = .{ .name = out, .type = .int };
    const data = try a.alloc(ColumnData, w + 1);
    for (data[0..w], 0..) |*d, i| d.* = f.columnAt(i);
    data[w] = .{ .int = .{ .values = hs } };
    return .{ .columns = cols, .data = data, .len = f.len };
}

// ── between_time ────────────────────────────────────────────────────────────

pub const BetweenTimeSpec = struct {
    /// A temporal column (see `dtfn`): microsecond ints or ISO text.
    col: []const u8,
    /// `HH:MM[:SS[.ffffff]]`; `start > end` wraps past midnight (pandas).
    start: []const u8,
    end: []const u8,
    inclusive: enum { both, left, right, neither } = .both,
};

/// pandas `between_time` (and `at_time` with `start == end`) on a column: the rows
/// whose time of day is in the window; a missing or unreadable time is dropped.
pub fn betweenTime(a: std.mem.Allocator, f: Frame, spec: BetweenTimeSpec) Error!Frame {
    try checkRows(f);
    const ci = try mustIndex(f, spec.col);
    const lo = timeOfDay(spec.start) orelse return error.BadArgument;
    const hi = timeOfDay(spec.end) orelse return error.BadArgument;
    const day: i64 = 86_400 * vm.timestamp_units_per_second;
    const kept = try a.alloc(u32, f.len);
    var n: usize = 0;
    const incl_lo = spec.inclusive == .both or spec.inclusive == .left;
    const incl_hi = spec.inclusive == .both or spec.inclusive == .right;
    for (0..f.len) |ri| {
        const us = dtf.instantOf(f.columnAt(ci).get(ri)) orelse continue;
        const t = @mod(us, day);
        const after_lo = if (incl_lo) t >= lo else t > lo;
        const before_hi = if (incl_hi) t <= hi else t < hi;
        const in = if (lo <= hi) after_lo and before_hi else after_lo or before_hi;
        kept[n] = @intCast(ri);
        n += @intFromBool(in);
    }
    return verbs.takeRows(a, f, kept[0..n]);
}

/// `HH:MM`, `HH:MM:SS` or `HH:MM:SS.ffffff` as microseconds into the day.
fn timeOfDay(t: []const u8) ?i64 {
    var buf: [64]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "1970-01-01T{s}Z", .{t}) catch return null;
    return vm.parseIsoTimestamp(s);
}

// ── unstack and wide_to_long (dataframe S2 wave W10) ────────────────────────

pub const UnstackHow = enum { vertical, horizontal };

pub const UnstackSpec = struct {
    /// The rows of the result for `.vertical`, the columns made of each source column for
    /// `.horizontal` (polars `step`). Zero is `error.BadArgument`.
    step: usize,
    how: UnstackHow = .vertical,
    /// The columns to unstack, in result order; empty = all (polars `columns`).
    columns: []const []const u8 = &.{},
    /// What fills the cells past the end of the data (polars `fill_values` given a scalar), in
    /// every column; null = null. Cast to each column's type as polars does (`9` in a bool
    /// column is true); a value that cannot be is `error.BadArgument`.
    fill_value: Value = .null,
    /// polars `fill_values` given a list: one value per selected column (any other length is
    /// `error.BadArgument`, polars' `ValueError`); wins over `fill_value` when not empty.
    fill_values: []const Value = &.{},
};

/// `n` as decimal digits, zero-padded to `width`.
fn paddedIndex(a: std.mem.Allocator, name: []const u8, n: usize, width: usize) Error![]const u8 {
    var buf: [24]u8 = undefined;
    const digits = std.fmt.bufPrint(&buf, "{d}", .{n}) catch unreachable; // 20 digits hold any usize
    const pad = if (width > digits.len) width - digits.len else 0;
    const out = try a.alloc(u8, name.len + 1 + pad + digits.len);
    @memcpy(out[0..name.len], name);
    out[name.len] = '_';
    @memset(out[name.len + 1 ..][0..pad], '0');
    @memcpy(out[name.len + 1 + pad ..], digits);
    return out;
}

/// polars `DataFrame.unstack(step, how, columns, fill_values)`: a long column laid out as
/// `step` rows of blocks. `.vertical`: result row `r` of block `j` is source row `j * step + r`;
/// `.horizontal`: result row `r`, part `j` is source row `r * step + j`. Every source column
/// becomes `ceil(len / step)` (vertical) or `step` (horizontal) columns named `<name>_<k>`, `k`
/// zero-padded to the width of the largest one (`a_00`..`a_11`; polars does the same). The
/// types stay. Differences: an empty frame is `error.BadArgument` (polars raises a Python
/// `ValueError`); the result is capped at `max_unpivot_cells` cells (`error.TooLarge`; polars
/// `step` past the data makes as many rows of nulls as asked); a column listed twice is
/// `error.DuplicateColumn`.
pub fn unstack(a: std.mem.Allocator, f: Frame, spec: UnstackSpec) Error!Frame {
    try checkRows(f);
    if (spec.step == 0 or f.len == 0) return error.BadArgument;
    const idxs: []const usize = if (spec.columns.len == 0) blk: {
        const all = try a.alloc(usize, f.columns.len);
        for (all, 0..) |*x, i| x.* = i;
        break :blk all;
    } else try nameIdxs(a, f, spec.columns);
    if (spec.fill_values.len != 0 and spec.fill_values.len != idxs.len) return error.BadArgument;

    const blocks = (f.len - 1) / spec.step + 1;
    const vertical = spec.how == .vertical;
    const rows = if (vertical) spec.step else blocks;
    const parts = if (vertical) blocks else spec.step;
    const per_col = std.math.mul(usize, rows, parts) catch return error.TooLarge;
    const total = std.math.mul(usize, per_col, idxs.len) catch return error.TooLarge;
    if (total > sp.max_unpivot_cells) return error.TooLarge;

    var width: usize = 1;
    var rest = parts;
    while (rest >= 10) : (rest /= 10) width += 1;

    const cols = try a.alloc(Column, idxs.len * parts);
    const data = try a.alloc(ColumnData, idxs.len * parts);
    var at: usize = 0;
    for (idxs, 0..) |ci, k| {
        const src = f.columnAt(ci);
        var fill: Value = .null;
        {
            const raw = if (spec.fill_values.len > 0) spec.fill_values[k] else spec.fill_value;
            fill = ex.castValue(a, raw, f.columns[ci].type) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.BadArgument,
            };
            if (fill == .null and raw != .null) return error.BadArgument;
        }
        for (0..parts) |j| {
            cols[at] = f.columns[ci];
            cols[at].name = try paddedIndex(a, f.columns[ci].name, j, width);
            const cells = try a.alloc(Value, rows);
            for (cells, 0..) |*c, r| {
                const from = if (vertical) j * spec.step + r else r * spec.step + j;
                c.* = if (from < f.len) src.get(from) else fill;
            }
            data[at] = try fm.conformColumn(a, try fm.columnFromCells(a, cells), f.columns[ci], rows);
            at += 1;
        }
    }
    try rejectDuplicateNames(a, cols);
    return .{ .columns = cols, .data = data, .len = rows };
}

pub const WideToLongSpec = struct {
    /// The prefixes of the wide columns (`A` for `A1970`, `A1980`); at least one.
    stubnames: []const []const u8,
    /// The columns that identify a row; they must not repeat (`error.NotUnique`).
    i: []const []const u8,
    /// The name of the column that takes the suffixes.
    j: []const u8,
    sep: []const u8 = "",
    /// A pattern (the `regex` module's Rust grammar, not Python's `re`) a column's rest after
    /// `stub + sep` must match in full.
    suffix: []const u8 = "\\d+",
};

pub const WideToLongError = ReshapeError || error{
    /// A pattern that does not compile, or a stub with a column in `i`.
    BadPattern,
    /// The `i` columns do not identify the rows (pandas `ValueError`).
    NotUnique,
};

/// pandas `wide_to_long(df, stubnames, i, j, sep, suffix)`: the columns named
/// `<stub><sep><suffix>` become rows, one per suffix, and one value column per stub; the other
/// columns are repeated. pandas' result index (`i`, `j`) is ordinary columns here, in this
/// order: `i...`, `j`, the columns that are neither `i` nor a stub column (frame order; pandas
/// takes them in a hash-set order that varies from run to run), then one column per stub.
/// Row order is pandas': with one `i` column all rows of the first suffix, then of the
/// next (suffixes in order of first appearance, scanning the stubs and their columns in
/// order); with several `i` columns each source row's suffixes together. `j` is an int when
/// every suffix is one, else a float when every suffix is a number, else text (pandas
/// `to_numeric(errors="ignore")`). A suffix a stub lacks is null (pandas NaN, which turns an
/// int column into a float one; here it stays int with a null). The stub's columns must
/// share one type (`error.BadArgument`, pandas makes an object column); a stub that matches
/// no column is `error.NoSuchColumn` (pandas returns a broken empty frame). `j` naming an
/// existing column is `error.DuplicateColumn`. The result is capped at `max_unpivot_cells`
/// cells (`error.TooLarge`).
pub fn wideToLong(a: std.mem.Allocator, f: Frame, spec: WideToLongSpec) WideToLongError!Frame {
    try checkRows(f);
    if (spec.stubnames.len == 0 or spec.i.len == 0) return error.BadArgument;
    const iidx = try nameIdxs(a, f, spec.i);
    if (f.columnIndex(spec.j) != null) return error.DuplicateColumn;

    // The columns each stub takes, with their suffix, and the suffixes in order of appearance.
    const Hit = struct { ci: usize, suffix: []const u8 };
    const hits = try a.alloc(std.ArrayList(Hit), spec.stubnames.len);
    for (hits) |*h| h.* = .empty;
    var suffixes: std.ArrayList([]const u8) = .empty;
    // Suffix -> its index in `suffixes` (a hash, not a scan: many suffix columns made this
    // quadratic, review W10R-2).
    var suffix_at: keyedhash.StringMap(usize) = .empty;
    defer suffix_at.deinit(a);
    var is_value = try a.alloc(bool, f.columns.len);
    @memset(is_value, false);
    for (spec.stubnames, 0..) |stub, si| {
        var prefix: std.ArrayList(u8) = .empty;
        try prefix.appendSlice(a, stub);
        try prefix.appendSlice(a, spec.sep);
        const quoted = try regex.quoteMetaAlloc(a, prefix.items);
        const pat = try a.print("\\A{s}(?:{s})\\z", .{ quoted, spec.suffix });
        const re = try a.create(regex.Regex);
        re.* = regex.Regex.compileOptions(a, pat, .{ .syntax = .rust }) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.BadPattern,
        };
        var m = try regex.Matcher.init(a, re);
        defer m.deinit();
        for (f.columns, 0..) |c, ci| {
            // The caller's `suffix` goes into the pattern as it is (pandas pastes it the same
            // way), so an alternation in it can match a name that does not start with the
            // prefix: such a name is no stub column (review W10R-1: it was sliced past its end).
            if (!std.mem.startsWith(u8, c.name, prefix.items)) continue;
            if (m.find(c.name, 0) == null) continue;
            for (iidx) |ii| if (ii == ci) return error.BadPattern;
            const rest = c.name[prefix.items.len..];
            try hits[si].append(a, .{ .ci = ci, .suffix = rest });
            is_value[ci] = true;
            const g = try suffix_at.getOrPut(a, rest);
            if (!g.found_existing) {
                g.value_ptr.* = suffixes.items.len;
                try suffixes.append(a, rest);
            }
        }
        if (hits[si].items.len == 0) return error.NoSuchColumn;
    }

    // The `i` columns identify a row.
    {
        const keyrows = try a.alloc([]const Value, f.len);
        const idx_all = try a.alloc(usize, iidx.len);
        for (idx_all, 0..) |*x, k| x.* = k;
        for (keyrows, 0..) |*kr, ri| {
            const cells = try a.alloc(Value, iidx.len);
            for (cells, iidx) |*c, ii| c.* = f.columnAt(ii).get(ri);
            kr.* = cells;
        }
        const fac = try keys.factorize(a, keyrows, idx_all, .own);
        if (fac.groups() != f.len) return error.NotUnique;
    }

    var others: std.ArrayList(usize) = .empty;
    for (f.columns, 0..) |_, ci| {
        var is_i = false;
        for (iidx) |ii| is_i = is_i or ii == ci;
        if (!is_i and !is_value[ci]) try others.append(a, ci);
    }
    const nj = suffixes.items.len;
    const out_cols = iidx.len + 1 + others.items.len + spec.stubnames.len;
    const total_rows = std.math.mul(usize, f.len, nj) catch return error.TooLarge;
    const cells_total = std.math.mul(usize, total_rows, out_cols) catch return error.TooLarge;
    if (cells_total > sp.max_unpivot_cells) return error.TooLarge;

    // Output row `o` is source row `src[o]` and suffix `suf[o]`.
    const src = try a.alloc(usize, total_rows);
    const suf = try a.alloc(usize, total_rows);
    var o: usize = 0;
    if (iidx.len == 1) {
        for (0..nj) |j| for (0..f.len) |ri| {
            src[o] = ri;
            suf[o] = j;
            o += 1;
        };
    } else {
        for (0..f.len) |ri| for (0..nj) |j| {
            src[o] = ri;
            suf[o] = j;
            o += 1;
        };
    }

    const cols = try a.alloc(Column, out_cols);
    const data = try a.alloc(ColumnData, out_cols);
    var at: usize = 0;
    for (iidx) |ii| {
        cols[at] = f.columns[ii];
        data[at] = try takeCol(a, f.columnAt(ii), f.columns[ii].type, src);
        at += 1;
    }
    // j: int, else float, else text.
    var all_int = true;
    var all_num = true;
    for (suffixes.items) |x| {
        if (std.fmt.parseInt(i64, x, 10)) |_| {} else |_| all_int = false;
        if (ex.parseNumber(x) == null) all_num = false;
    }
    const jcells = try a.alloc(Value, total_rows);
    for (jcells, suf) |*c, j| {
        const t = suffixes.items[j];
        c.* = if (all_int) .{ .int = std.fmt.parseInt(i64, t, 10) catch 0 } else if (all_num) .{ .float = ex.parseNumber(t) orelse std.math.nan(f64) } else .{ .text = t };
    }
    cols[at] = .{ .name = spec.j, .type = if (all_int) .int else if (all_num) .float else .text };
    data[at] = try fm.columnFromCells(a, jcells);
    at += 1;
    for (others.items) |ci| {
        cols[at] = f.columns[ci];
        data[at] = try takeCol(a, f.columnAt(ci), f.columns[ci].type, src);
        at += 1;
    }
    for (spec.stubnames, 0..) |stub, si| {
        const first = hits[si].items[0].ci;
        // One type; numeric columns of different types meet in their supertype (an int and a
        // float column make a float one, as pandas' concat does).
        var stub_ty = f.columns[first].type;
        for (hits[si].items) |h| {
            const t = f.columns[h.ci].type;
            if (t == stub_ty) continue;
            stub_ty = dtype.supertype(stub_ty, t) orelse return error.BadArgument;
        }
        cols[at] = f.columns[first];
        cols[at].type = stub_ty;
        cols[at].name = stub;
        // The stub's column for each suffix (the first of a repeated name), once per stub
        // rather than a scan of its columns per cell (review W10R-2).
        const col_of = try a.alloc(?usize, nj);
        @memset(col_of, null);
        for (hits[si].items) |h| {
            const j = suffix_at.get(h.suffix).?; // every hit's suffix was put in above
            if (col_of[j] == null) col_of[j] = h.ci;
        }
        const cells = try a.alloc(Value, total_rows);
        for (cells, src, suf) |*c, ri, j| {
            c.* = .null;
            if (col_of[j]) |ci| {
                c.* = f.columnAt(ci).get(ri);
                // A UInt64 above Int64's top is a `.uint` cell: a Float64 stub holds it as a float too.
                if (dtype.isFloat(stub_ty) and (c.* == .int or c.* == .uint)) {
                    const x = c.asFloat().?; // read before the write: the result location writes the tag first
                    c.* = .{ .float = x };
                }
            }
        }
        data[at] = try fm.conform(a, try fm.columnFromCells(a, cells), stub_ty, total_rows);
        at += 1;
    }
    try rejectDuplicateNames(a, cols);
    return .{ .columns = cols, .data = data, .len = total_rows };
}

/// `error.DuplicateColumn` when two result columns share a name (a result must be addressable).
fn rejectDuplicateNames(a: std.mem.Allocator, cols: []const Column) Error!void {
    var seen: keyedhash.StringMap(void) = .empty;
    defer seen.deinit(a);
    for (cols) |c| if ((try seen.getOrPut(a, c.name)).found_existing) return error.DuplicateColumn;
}

fn takeCol(a: std.mem.Allocator, col: ColumnData, ty: ColumnType, idx: []const usize) Error!ColumnData {
    const cells = try a.alloc(Value, idx.len);
    for (cells, idx) |*c, ri| c.* = col.get(ri);
    return fm.conform(a, try fm.columnFromCells(a, cells), ty, idx.len);
}
