// SPDX-License-Identifier: MIT
//! Replays the POLARS half of `oracle_nan_vectors.json` (what polars 2.1.0 answered for every behaviour where
//! "is NaN missing?" matters; `tools/oracle_nan.py` asked the engine, no line of this module is consulted there)
//! through the module's CURRENT public API, at its default options except where a case states one (a sort's
//! `nulls_last`, a join's `nulls_equal`, `fill_null` strategies, a schema override, `keep_default_na=False`).
//!
//! Why: SPEC § "Reference roles" makes polars the reference (missing = null only, NaN a float value). Today many
//! answers differ; each difference is a `known` entry, grouped by inventory group, and every later fix of the
//! NaN/null migration removes entries. A `known` entry that starts to pass FAILS the test (stale), so the list
//! stays honest. Nothing here changes production code.
//!
//! Comparison (one place, below): null and NaN are distinguished; dtype is checked where the vector records one
//! (polars name mapped to `ColumnType`, see `dtypeOk`); floats are bit-exact (NaN equals NaN) except for the
//! computed ones (`isComputed`: sums, means, spreads, ewm, windows, corr, math functions), which take a relative
//! `rel_tol`. An `error` vector means the module must refuse (any error); a value is a mismatch. `na` vectors (the
//! engine has no equivalent) are counted as skipped. Row order is not compared for the verbs where polars' order
//! is not part of the answer (`isUnordered`).
const std = @import("std");
const testing = std.testing;
const vm = @import("value.zig");
const fm = @import("frame.zig");
const verbs = @import("verbs.zig");
const sp = @import("spec.zig");
const ex = @import("expr.zig");
const an = @import("analysis.zig");
const st = @import("structure.zig");
const rs = @import("reshape.zig");
const sf = @import("seriesfn.zig");
const fo = @import("frameops.zig");
const more = @import("more.zig");
const win = @import("window.zig");
const cf = @import("colfn.zig");
const cr = @import("corr.zig");
const csvio = @import("csvio.zig");
const jsonio = @import("jsonio.zig");
const jsonread = @import("jsonread.zig");
const render = @import("render.zig");
const lf = @import("listfn.zig");
const dtype = @import("dtype.zig");
const testkit = @import("testkit");
const Frame = fm.Frame;
const Column = vm.Column;
const ColumnType = vm.ColumnType;
const Value = vm.Value;
const Expr = ex.Expr;
const J = std.json.Value;
const Allocator = std.mem.Allocator;

const vectors = @embedFile("oracle_nan_vectors.json");

/// The one tolerance for computed floats (relative, with an absolute floor of the same size at 1).
const rel_tol: f64 = 1e-12;

/// Polars vectors with no module equivalent at all, by op name (the part of the id after the group), and why.
/// (The vectors flagged `na` by the generator, 79 of them, are skipped without an entry here.)
const skipped = [_]struct { name: []const u8, why: []const u8 }{};

/// Differences from polars as the module answers today: vector id and what it does instead.
/// Generated from a run, grouped by inventory group (A reductions, B missing queries, C fills, D dropna, E keys,
/// F order, G element-wise, IO text); an entry that starts to match must be deleted.
const Known = struct { id: []const u8, why: []const u8 };
// BEGIN KNOWN
const known: []const Known = &[_]Known{
    // ── group A: A reductions (101) ──
    .{ .id = "A-sum-mixed-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 4" },
    .{ .id = "A-sum-allnan-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 0" },
    .{ .id = "A-sum-nannull-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 0" },
    .{ .id = "A-sum-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 6" },
    .{ .id = "A-mean-mixed-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 2" },
    .{ .id = "A-mean-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-mean-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-mean-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 2" },
    .{ .id = "A-min-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-min-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-max-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-max-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-std-mixed-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 1.4142135623730951" },
    .{ .id = "A-std-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-std-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-std-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 1" },
    .{ .id = "A-var-mixed-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 2" },
    .{ .id = "A-var-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-var-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-var-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 1" },
    .{ .id = "A-median-mixed-pl", .why = "differs: polars 3, module 2" },
    .{ .id = "A-median-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-median-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-median-nanonly-pl", .why = "differs: polars 2.5, module 2" },
    .{ .id = "A-quantile05-mixed-pl", .why = "differs: polars 3, module 2" },
    .{ .id = "A-quantile05-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-quantile05-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-quantile05-plain-pl", .why = "differs: polars 3, module 2.5" },
    .{ .id = "A-quantile05-nanonly-pl", .why = "differs: polars 3, module 2" },
    .{ .id = "A-count-mixed-pl", .why = "differs: polars 3, module 2" },
    .{ .id = "A-count-allnan-pl", .why = "differs: polars 3, module 0" },
    .{ .id = "A-count-nannull-pl", .why = "differs: polars 2, module 0" },
    .{ .id = "A-count-nanonly-pl", .why = "differs: polars 4, module 3" },
    .{ .id = "A-n_unique-mixed-pl", .why = "differs: polars 4, module 3" },
    .{ .id = "A-n_unique-nannull-pl", .why = "differs: polars 2, module 1" },
    .{ .id = "A-first-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-first-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-last-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-arg_min-allnan-pl", .why = "null where polars has a value (NaN missing): polars 0, module null" },
    .{ .id = "A-arg_min-nannull-pl", .why = "null where polars has a value (NaN missing): polars 0, module null" },
    .{ .id = "A-arg_max-allnan-pl", .why = "null where polars has a value (NaN missing): polars 0, module null" },
    .{ .id = "A-arg_max-nannull-pl", .why = "null where polars has a value (NaN missing): polars 0, module null" },
    .{ .id = "A-product-mixed-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 3" },
    .{ .id = "A-product-allnan-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 1" },
    .{ .id = "A-product-nannull-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 1" },
    .{ .id = "A-product-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 6" },
    .{ .id = "A-cum_sum-mixed-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-cum_sum-allnan-pl", .why = "NaN comes back null (read as missing): 3 of 3 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-cum_sum-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-cum_sum-nanonly-pl", .why = "NaN comes back null (read as missing): 3 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-cum_max-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 1, module null" },
    .{ .id = "A-cum_max-allnan-pl", .why = "NaN comes back null (read as missing): 3 of 3 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-cum_max-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-cum_max-nanonly-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 1, module null" },
    .{ .id = "A-rolling_mean2-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-rolling_mean2-allnan-pl", .why = "NaN comes back null (read as missing): 2 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-rolling_mean2-nanonly-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-rolling_sum2-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-rolling_sum2-allnan-pl", .why = "NaN comes back null (read as missing): 2 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-rolling_sum2-nanonly-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-ewm_mean-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "A-ewm_mean-allnan-pl", .why = "NaN comes back null (read as missing): 3 of 3 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-ewm_mean-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-ewm_mean-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "A-ewm_mean-nullonly-pl", .why = "value where polars has null: 1 of 4 cells differ; row 1: polars null, module 1" },
    .{ .id = "A-value_counts-mixed-pl", .why = "row count: 3 rows, polars 4" },
    .{ .id = "A-value_counts-nannull-pl", .why = "row count: 1 rows, polars 2" },
    .{ .id = "A-describe-mixed-pl", .why = "row count: 8 rows, polars 9" },
    .{ .id = "A-describe-allnan-pl", .why = "row count: 8 rows, polars 9" },
    .{ .id = "A-describe-allnull-pl", .why = "row count: 8 rows, polars 2" },
    .{ .id = "A-describe-nannull-pl", .why = "row count: 8 rows, polars 9" },
    .{ .id = "A-describe-plain-pl", .why = "row count: 8 rows, polars 9" },
    .{ .id = "A-describe-nanonly-pl", .why = "row count: 8 rows, polars 9" },
    .{ .id = "A-describe-nullonly-pl", .why = "row count: 8 rows, polars 9" },
    .{ .id = "A-corr-ab-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 1" },
    .{ .id = "A-cov-ab-pl", .why = "NaN skipped/filled, polars propagates it: polars \"NaN\", module 16" },
    .{ .id = "A-hz_sum-ab-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 5 cells differ; row 1: polars \"NaN\", module 4" },
    .{ .id = "A-hz_mean-ab-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 5 cells differ; row 1: polars \"NaN\", module 4" },
    .{ .id = "A-hz_count_notnull-ab-pl", .why = "differs: 2 of 5 cells differ; row 1: polars 2, module 1" },
    .{ .id = "A-corr_matrix-ab-pl", .why = "NaN skipped/filled, polars propagates it: column a: 2 of 2 cells differ; row 0: polars \"NaN\", module 1" },
    .{ .id = "A-corr-ce-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-cov-ce-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "A-hz_sum-ce-pl", .why = "NaN skipped/filled, polars propagates it: 4 of 5 cells differ; row 0: polars \"NaN\", module 0" },
    .{ .id = "A-hz_min-ce-pl", .why = "NaN comes back null (read as missing): 2 of 5 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-hz_max-ce-pl", .why = "NaN comes back null (read as missing): 2 of 5 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-hz_mean-ce-pl", .why = "NaN comes back null (read as missing): 4 of 5 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "A-hz_count_notnull-ce-pl", .why = "differs: 4 of 5 cells differ; row 0: polars 1, module 0" },
    .{ .id = "A-corr_matrix-ce-pl", .why = "NaN comes back null (read as missing): column c: 1 of 2 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-list_sum-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 6 cells differ; row 0: polars \"NaN\", module 4" },
    .{ .id = "A-list_max-pl", .why = "NaN comes back null (read as missing): 2 of 6 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-list_min-pl", .why = "NaN comes back null (read as missing): 2 of 6 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "A-list_mean-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 6 cells differ; row 0: polars \"NaN\", module 2" },
    .{ .id = "A-list_std-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 6 cells differ; row 0: polars \"NaN\", module 1.4142135623730951" },
    .{ .id = "A-list_median-pl", .why = "differs: 3 of 6 cells differ; row 0: polars 3, module 2" },
    .{ .id = "A-list_n_unique-pl", .why = "differs: 2 of 6 cells differ; row 0: polars 4, module 3" },
    .{ .id = "A-list_arg_max-pl", .why = "null where polars has a value (NaN missing): 2 of 6 cells differ; row 1: polars 0, module null" },
    .{ .id = "A-list_arg_min-pl", .why = "null where polars has a value (NaN missing): 2 of 6 cells differ; row 1: polars 0, module null" },
    .{ .id = "A-list_count_matches_nan-pl", .why = "differs: 3 of 6 cells differ; row 0: polars 1, module 0" },
    .{ .id = "A-cum_count-pl", .why = "differs: 2 of 4 cells differ; row 0: polars 1, module 0" },
    .{ .id = "A-mode-pl", .why = "row count: 1 rows, polars 2" },
    .{ .id = "A-agg_sum_group_all_nan-pl", .why = "row set differs: [1, \"NaN\"]" },
    // ── group B: B missing queries (43) ──
    .{ .id = "B-is_null-mixed-pl", .why = "differs: 1 of 4 cells differ; row 1: polars false, module true" },
    .{ .id = "B-is_not_null-mixed-pl", .why = "differs: 1 of 4 cells differ; row 1: polars true, module false" },
    .{ .id = "B-null_count-mixed-pl", .why = "differs: polars 1, module 2" },
    .{ .id = "B-filter_gt1-mixed-pl", .why = "row count: 1 rows, polars 2" },
    .{ .id = "B-filter_eq_nan-mixed-pl", .why = "row count: 0 rows, polars 1" },
    .{ .id = "B-filter_is_null-mixed-pl", .why = "row count: 2 rows, polars 1" },
    .{ .id = "B-filter_not_null-mixed-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "B-filter_ne1-mixed-pl", .why = "row count: 1 rows, polars 2" },
    .{ .id = "B-is_null-nannull-pl", .why = "differs: 2 of 4 cells differ; row 0: polars false, module true" },
    .{ .id = "B-is_not_null-nannull-pl", .why = "differs: 2 of 4 cells differ; row 0: polars true, module false" },
    .{ .id = "B-null_count-nannull-pl", .why = "differs: polars 2, module 4" },
    .{ .id = "B-filter_gt1-nannull-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "B-filter_eq_nan-nannull-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "B-filter_is_null-nannull-pl", .why = "row count: 4 rows, polars 2" },
    .{ .id = "B-filter_not_null-nannull-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "B-filter_ne1-nannull-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "B-first_valid-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "B-last_valid-nannull-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "B-is_null-nanonly-pl", .why = "differs: 1 of 4 cells differ; row 1: polars false, module true" },
    .{ .id = "B-is_not_null-nanonly-pl", .why = "differs: 1 of 4 cells differ; row 1: polars true, module false" },
    .{ .id = "B-null_count-nanonly-pl", .why = "differs: polars 0, module 1" },
    .{ .id = "B-filter_gt1-nanonly-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "B-filter_eq_nan-nanonly-pl", .why = "row count: 0 rows, polars 1" },
    .{ .id = "B-filter_is_null-nanonly-pl", .why = "row count: 1 rows, polars 0" },
    .{ .id = "B-filter_not_null-nanonly-pl", .why = "row count: 3 rows, polars 4" },
    .{ .id = "B-filter_ne1-nanonly-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "B-has_nulls-nanonly-pl", .why = "differs: polars false, module true" },
    .{ .id = "B-is_null-allnan-pl", .why = "differs: 3 of 3 cells differ; row 0: polars false, module true" },
    .{ .id = "B-is_not_null-allnan-pl", .why = "differs: 3 of 3 cells differ; row 0: polars true, module false" },
    .{ .id = "B-null_count-allnan-pl", .why = "differs: polars 0, module 3" },
    .{ .id = "B-filter_gt1-allnan-pl", .why = "row count: 0 rows, polars 3" },
    .{ .id = "B-filter_eq_nan-allnan-pl", .why = "row count: 0 rows, polars 3" },
    .{ .id = "B-filter_is_null-allnan-pl", .why = "row count: 3 rows, polars 0" },
    .{ .id = "B-filter_not_null-allnan-pl", .why = "row count: 0 rows, polars 3" },
    .{ .id = "B-filter_ne1-allnan-pl", .why = "row count: 0 rows, polars 3" },
    .{ .id = "B-first_valid-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "B-last_valid-allnan-pl", .why = "NaN comes back null (read as missing): polars \"NaN\", module null" },
    .{ .id = "B-has_nulls-allnan-pl", .why = "differs: polars false, module true" },
    .{ .id = "B-eq_missing-g1-pl", .why = "differs: 2 of 4 cells differ; row 1: polars false, module true" },
    .{ .id = "B-ne_missing-g1-pl", .why = "differs: 2 of 4 cells differ; row 1: polars true, module false" },
    .{ .id = "B-eq-g2-pl", .why = "null where polars has a value (NaN missing): 2 of 4 cells differ; row 0: polars false, module null" },
    .{ .id = "B-null_count_frame-pl", .why = "differs: column a: 1 of 1 cells differ; row 0: polars 1, module 2" },
    .{ .id = "B-describe_null_count-pl", .why = "row count: 8 rows, polars 9" },
    // ── group C: C fills (45) ──
    .{ .id = "C-fill_null0-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 0" },
    .{ .id = "C-ffill-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "C-bfill-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 3" },
    .{ .id = "C-ffill_limit1-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "C-fill_null_mean-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 4 cells differ; row 1: polars \"NaN\", module 2" },
    .{ .id = "C-fill_null_max-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 3" },
    .{ .id = "C-fill_null_min-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "C-fill_null_zero-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 0" },
    .{ .id = "C-interpolate-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 4 cells differ; row 1: polars \"NaN\", module 1.6666666666666665" },
    .{ .id = "C-diff-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-pct_change-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-fill_null0-nannull-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 4 cells differ; row 0: polars \"NaN\", module 0" },
    .{ .id = "C-ffill-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-bfill-nannull-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-ffill_limit1-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-fill_null_mean-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-fill_null_max-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-fill_null_min-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-fill_null_zero-nannull-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 4 cells differ; row 0: polars \"NaN\", module 0" },
    .{ .id = "C-interpolate-nannull-pl", .why = "NaN comes back null (read as missing): 3 of 4 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "C-fill_null0-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 0" },
    .{ .id = "C-ffill-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "C-bfill-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 2" },
    .{ .id = "C-ffill_limit1-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "C-fill_null_mean-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 2" },
    .{ .id = "C-fill_null_max-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 3" },
    .{ .id = "C-fill_null_min-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "C-fill_null_zero-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 0" },
    .{ .id = "C-interpolate-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 4 cells differ; row 1: polars \"NaN\", module 1.5" },
    .{ .id = "C-diff-nanonly-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-pct_change-nanonly-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-fill_null0-allnan-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 3 cells differ; row 0: polars \"NaN\", module 0" },
    .{ .id = "C-fill_null_zero-allnan-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 3 cells differ; row 0: polars \"NaN\", module 0" },
    .{ .id = "C-interpolate-allnan-pl", .why = "NaN comes back null (read as missing): 3 of 3 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "C-diff-allnan-pl", .why = "NaN comes back null (read as missing): 2 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-pct_change-allnan-pl", .why = "NaN comes back null (read as missing): 2 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "C-coalesce_fg-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 6 cells differ; row 1: polars \"NaN\", module 20" },
    .{ .id = "C-coalesce_fg_lit-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 6 cells differ; row 1: polars \"NaN\", module 20" },
    .{ .id = "C-update-pl", .why = "NaN skipped/filled, polars propagates it: column f: 1 of 6 cells differ; row 3: polars \"NaN\", module 3" },
    .{ .id = "C-fill_null_column-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 6 cells differ; row 1: polars \"NaN\", module 20" },
    .{ .id = "C-when_is_null_then-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 6 cells differ; row 1: polars \"NaN\", module 0" },
    .{ .id = "C-fillna_frame-pl", .why = "NaN skipped/filled, polars propagates it: column f: 2 of 6 cells differ; row 1: polars \"NaN\", module 0" },
    .{ .id = "C-fillna_value_inf-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 6 cells differ; row 1: polars \"NaN\", module inf" },
    .{ .id = "C-interp_nan_inside-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 8 cells differ; row 1: polars \"NaN\", module 2" },
    .{ .id = "C-fill_between_null_nan-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 5 cells differ; row 1: polars \"NaN\", module 1" },
    // ── group D: D dropna (7) ──
    .{ .id = "D-drop_nulls-mixed-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "D-drop_nulls-nannull-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "D-drop_nulls-nanonly-pl", .why = "row count: 3 rows, polars 4" },
    .{ .id = "D-drop_nulls-allnan-pl", .why = "row count: 0 rows, polars 3" },
    .{ .id = "D-frame_drop_nulls-pl", .why = "row count: 1 rows, polars 3" },
    .{ .id = "D-frame_drop_nulls_subset-pl", .why = "row count: 2 rows, polars 4" },
    .{ .id = "D-frame_drop_nulls_all-pl", .why = "row count: 4 rows, polars 5" },
    // ── group E: E keys (30) ──
    .{ .id = "E-group_by_sum-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "E-group_by_count_nan_vals-pl", .why = "row set differs: [1, 2, 0, \"NaN\", \"NaN\"]" },
    .{ .id = "E-unique-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "E-n_unique_key-pl", .why = "differs: polars 3, module 2" },
    .{ .id = "E-distinct_frame-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "E-factorize-pl", .why = "null where polars has a value (NaN missing): 2 of 6 cells differ; row 1: polars 2, module null" },
    .{ .id = "E-value_counts_key-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "E-join_inner-pl", .why = "row count: 1 rows, polars 2" },
    .{ .id = "E-join_inner_nulls_equal-pl", .why = "row count: 5 rows, polars 3" },
    .{ .id = "E-join_left-pl", .why = "row set differs: [\"NaN\", 2, 10]" },
    .{ .id = "E-join_left_nulls_equal-pl", .why = "row count: 6 rows, polars 4" },
    .{ .id = "E-join_full-pl", .why = "row count: 7 rows, polars 6" },
    .{ .id = "E-join_full_nulls_equal-pl", .why = "row count: 7 rows, polars 5" },
    .{ .id = "E-join_validate_unique-pl", .why = "module answers where polars refuses" },
    .{ .id = "E-is_in_nan-pl", .why = "null where polars has a value (NaN missing): 2 of 6 cells differ; row 1: polars true, module null" },
    .{ .id = "E-is_in_one_nan-pl", .why = "null where polars has a value (NaN missing): 2 of 6 cells differ; row 1: polars true, module null" },
    .{ .id = "E-is_in_none-pl", .why = "null where polars has a value (NaN missing): 2 of 6 cells differ; row 1: polars false, module null" },
    .{ .id = "E-is_in_one-pl", .why = "null where polars has a value (NaN missing): 2 of 6 cells differ; row 1: polars false, module null" },
    .{ .id = "E-replace_nan0-pl", .why = "value where polars has null: 2 of 6 cells differ; row 2: polars null, module 0" },
    .{ .id = "E-replace_none0-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 6 cells differ; row 1: polars \"NaN\", module 0" },
    .{ .id = "E-replace_strict_nan_null-pl", .why = "differs: 2 of 6 cells differ; row 2: polars -1, module 9" },
    .{ .id = "E-index_of_null-pl", .why = "differs: polars 2, module 1" },
    .{ .id = "E-pivot_nan_key-pl", .why = "no such result column (NaN): other naming/shape" },
    .{ .id = "E-pivot_nan_null_keys_nodup-pl", .why = "no such result column (NaN): other naming/shape" },
    .{ .id = "E-pivot_nan_key_sum-pl", .why = "no such result column (NaN): other naming/shape" },
    .{ .id = "E-dummies-pl", .why = "no such result column (c_1.0): other naming/shape" },
    .{ .id = "E-partition_by-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "E-over_sum-pl", .why = "differs: 4 of 6 cells differ; row 1: polars 6, module 15" },
    .{ .id = "E-list_unique-pl", .why = "differs: 2 of 6 cells differ; row 0: polars 4, module 3" },
    .{ .id = "E-mode-pl", .why = "row count: 1 rows, polars 3" },
    // ── group F: F order (42) ──
    .{ .id = "F-sort_asc_nl0-mixed-pl", .why = "NaN where polars has a value (sort/NaN order): 3 of 4 cells differ; row 1: polars 1, module NaN" },
    .{ .id = "F-sort_asc_nl1-mixed-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 2: polars \"NaN\", module null" },
    .{ .id = "F-sort_desc_nl0-mixed-pl", .why = "value where polars has null: 2 of 4 cells differ; row 0: polars null, module NaN" },
    .{ .id = "F-sort_desc_nl1-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 3 of 4 cells differ; row 0: polars \"NaN\", module 3" },
    .{ .id = "F-rank_average-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 3, module null" },
    .{ .id = "F-rank_min-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 3, module null" },
    .{ .id = "F-rank_dense-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 3, module null" },
    .{ .id = "F-rank_ordinal-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 3, module null" },
    .{ .id = "F-arg_sort-mixed-pl", .why = "differs: 3 of 4 cells differ; row 1: polars 0, module 1" },
    .{ .id = "F-arg_sort_desc_nl-mixed-pl", .why = "differs: 3 of 4 cells differ; row 0: polars 1, module 3" },
    .{ .id = "F-top_k2-mixed-pl", .why = "NaN skipped/filled, polars propagates it: 1 of 2 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "F-search_sorted_nan-mixed-pl", .why = "differs: polars 3, module 4" },
    .{ .id = "F-cum_max_order-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 1, module null" },
    .{ .id = "F-cut-mixed-pl", .why = "2 of 4 cells differ; row 0: polars \"(-inf, 1]\", module \"(-inf, 1.0]\"" },
    .{ .id = "F-qcut-mixed-pl", .why = "2 of 4 cells differ; row 0: polars \"(-inf, 2]\", module \"(0.999, 2.0]\"" },
    .{ .id = "F-sort_asc_nl1-nannull-pl", .why = "NaN comes back null (read as missing): 4 of 4 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "F-sort_desc_nl0-nannull-pl", .why = "value where polars has null: 4 of 4 cells differ; row 0: polars null, module NaN" },
    .{ .id = "F-rank_average-nannull-pl", .why = "null where polars has a value (NaN missing): 2 of 4 cells differ; row 0: polars 1.5, module null" },
    .{ .id = "F-rank_min-nannull-pl", .why = "null where polars has a value (NaN missing): 2 of 4 cells differ; row 0: polars 1, module null" },
    .{ .id = "F-rank_dense-nannull-pl", .why = "null where polars has a value (NaN missing): 2 of 4 cells differ; row 0: polars 1, module null" },
    .{ .id = "F-rank_ordinal-nannull-pl", .why = "null where polars has a value (NaN missing): 2 of 4 cells differ; row 0: polars 1, module null" },
    .{ .id = "F-top_k2-nannull-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "F-bottom_k2-nannull-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "F-cum_max_order-nannull-pl", .why = "NaN comes back null (read as missing): 2 of 4 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "F-qcut-nannull-pl", .why = "module refuses: BadEdges" },
    .{ .id = "F-hist-nannull-pl", .why = "row set differs: [\"NaN\", \"[NaN, NaN]\", 0]" },
    .{ .id = "F-sort_asc_nl0-nanonly-pl", .why = "NaN where polars has a value (sort/NaN order): 4 of 4 cells differ; row 0: polars 1, module NaN" },
    .{ .id = "F-sort_desc_nl1-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 4 of 4 cells differ; row 0: polars \"NaN\", module 3" },
    .{ .id = "F-rank_average-nanonly-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 4, module null" },
    .{ .id = "F-rank_min-nanonly-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 4, module null" },
    .{ .id = "F-rank_dense-nanonly-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 4, module null" },
    .{ .id = "F-rank_ordinal-nanonly-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 4, module null" },
    .{ .id = "F-arg_sort-nanonly-pl", .why = "differs: 4 of 4 cells differ; row 0: polars 0, module 1" },
    .{ .id = "F-arg_sort_desc_nl-nanonly-pl", .why = "differs: 4 of 4 cells differ; row 0: polars 1, module 3" },
    .{ .id = "F-top_k2-nanonly-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 2 cells differ; row 0: polars \"NaN\", module 3" },
    .{ .id = "F-search_sorted_nan-nanonly-pl", .why = "differs: polars 3, module 4" },
    .{ .id = "F-cum_max_order-nanonly-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 1, module null" },
    .{ .id = "F-cut-nanonly-pl", .why = "3 of 4 cells differ; row 0: polars \"(-inf, 1]\", module \"(-inf, 1.0]\"" },
    .{ .id = "F-qcut-nanonly-pl", .why = "3 of 4 cells differ; row 0: polars \"(-inf, 2]\", module \"(0.999, 2.0]\"" },
    .{ .id = "F-sort_by_frame-pl", .why = "NaN comes back null (read as missing): column a: 2 of 5 cells differ; row 2: polars \"NaN\", module null" },
    .{ .id = "F-join_asof-pl", .why = "row count: 2 rows, polars 3" },
    .{ .id = "F-window_rank_over-pl", .why = "null where polars has a value (NaN missing): 3 of 5 cells differ; row 0: polars 2, module null" },
    // ── group G: G element-wise (63) ──
    .{ .id = "G-add1-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-mul0-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-sub1-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-div0-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-floordiv1-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-mod2-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-neg-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-lt1-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars false, module null" },
    .{ .id = "G-gt1-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars true, module null" },
    .{ .id = "G-le1-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars false, module null" },
    .{ .id = "G-ge1-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars true, module null" },
    .{ .id = "G-eq_self-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars true, module null" },
    .{ .id = "G-ne_self-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars false, module null" },
    .{ .id = "G-eq_nan_lit-mixed-pl", .why = "null where polars has a value (NaN missing): 3 of 4 cells differ; row 0: polars false, module null" },
    .{ .id = "G-ne_nan_lit-mixed-pl", .why = "null where polars has a value (NaN missing): 3 of 4 cells differ; row 0: polars true, module null" },
    .{ .id = "G-ne1-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars true, module null" },
    .{ .id = "G-gt_nan_lit-mixed-pl", .why = "null where polars has a value (NaN missing): 3 of 4 cells differ; row 0: polars false, module null" },
    .{ .id = "G-lt_inf-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars false, module null" },
    .{ .id = "G-round0-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-round1-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-round_sig2-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-pow0-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 1, module null" },
    .{ .id = "G-one_pow-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars 1, module null" },
    .{ .id = "G-pow2-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-abs-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-sqrt-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-log-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-exp-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-sin-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-floor-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-ceil-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-sign-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-cast_i64_strict-mixed-pl", .why = "module answers where polars refuses" },
    .{ .id = "G-cast_i64_strict-nanonly-pl", .why = "module answers where polars refuses" },
    .{ .id = "G-cast_i64_strict-allnan-pl", .why = "module answers where polars refuses" },
    .{ .id = "G-cast_i32_strict-mixed-pl", .why = "module answers where polars refuses" },
    .{ .id = "G-cast_i32_strict-nanonly-pl", .why = "module answers where polars refuses" },
    .{ .id = "G-cast_i32_strict-allnan-pl", .why = "module answers where polars refuses" },
    .{ .id = "G-cast_str-mixed-pl", .why = "differs: 3 of 4 cells differ; row 0: polars \"1.0\", module \"1\"" },
    .{ .id = "G-cast_str-nanonly-pl", .why = "differs: 4 of 4 cells differ; row 0: polars \"1.0\", module \"1\"" },
    .{ .id = "G-cast_str-allnan-pl", .why = "NaN comes back null (read as missing): 3 of 3 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "G-cast_bool-mixed-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars true, module null" },
    .{ .id = "G-cast_bool-nanonly-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars true, module null" },
    .{ .id = "G-cast_bool-allnan-pl", .why = "null where polars has a value (NaN missing): 3 of 3 cells differ; row 0: polars true, module null" },
    .{ .id = "G-cast_f32-mixed-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-cast_f32-nanonly-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "G-cast_f32-allnan-pl", .why = "NaN comes back null (read as missing): 3 of 3 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "G-to_str_replace-mixed-pl", .why = "differs: 3 of 4 cells differ; row 0: polars \"1.0!\", module \"1!\"" },
    .{ .id = "G-str_concat_ignore_nulls-mixed-pl", .why = "differs: 3 of 4 cells differ; row 0: polars \"1.0!\", module \"1!\"" },
    .{ .id = "G-min_horizontal-pl", .why = "NaN comes back null (read as missing): 2 of 5 cells differ; row 2: polars \"NaN\", module null" },
    .{ .id = "G-max_horizontal-pl", .why = "NaN comes back null (read as missing): 2 of 5 cells differ; row 2: polars \"NaN\", module null" },
    .{ .id = "G-add_cols-pl", .why = "NaN comes back null (read as missing): 2 of 5 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "G-lt_cols-pl", .why = "null where polars has a value (NaN missing): 2 of 5 cells differ; row 0: polars false, module null" },
    .{ .id = "G-pl_min_nan1-pl", .why = "null where polars has a value (NaN missing): 3 of 5 cells differ; row 0: polars 1, module null" },
    .{ .id = "G-pl_max_nan1-pl", .why = "null where polars has a value (NaN missing): 3 of 5 cells differ; row 0: polars 1, module null" },
    .{ .id = "G-when_then_nan-pl", .why = "NaN skipped/filled, polars propagates it: 2 of 5 cells differ; row 1: polars \"NaN\", module 1" },
    .{ .id = "G-when_then_null-pl", .why = "value where polars has null: 1 of 5 cells differ; row 1: polars null, module 1" },
    .{ .id = "G-when_cmp_nan_cond-pl", .why = "differs: 2 of 5 cells differ; row 0: polars 1, module 0" },
    .{ .id = "G-where_nan_in_cond_chain-pl", .why = "differs: 2 of 5 cells differ; row 0: polars \"hi\", module \"other\"" },
    .{ .id = "G-list_sub-pl", .why = "differs: 1 of 6 cells differ; row 0: polars [null,\"NaN\",null,null], module [null,null,null,null]" },
    .{ .id = "G-join_where_nan-pl", .why = "row count: 1 rows, polars 2" },
    .{ .id = "G-between-pl", .why = "null where polars has a value (NaN missing): 1 of 4 cells differ; row 1: polars false, module null" },
    .{ .id = "G-round_sig-pl", .why = "NaN comes back null (read as missing): 1 of 4 cells differ; row 1: polars \"NaN\", module null" },
    // ── group IO: IO text and readers (100) ──
    .{ .id = "IO-write_csv-pl", .why = "text differs from polars:  polars \"f,b,g,s\\n1.5,true,1.5,a\\nNaN,false,NaN,\\n,,,nan\\ninf,true,0.1,\\\"\\\"\\n-inf,false,3.0,NA\\n\"; module \"f,b,g,s\\n1.5,True,1.5,a\\n,Fals" },
    .{ .id = "IO-write_csv_null_value-pl", .why = "text differs from polars:  polars \"f,b,g,s\\n1.5,true,1.5,a\\nNaN,false,NaN,NULL\\nNULL,NULL,NULL,nan\\ninf,true,0.1,\\\"\\\"\\n-inf,false,3.0,NA\\n\"; module \"f,b,g,s\\n1.5,T" },
    .{ .id = "IO-write_csv_float_only-pl", .why = "text differs from polars:  polars \"f\\n1.5\\nNaN\\n\\ninf\\n-inf\\n\"; module \"f\\n1.5\\n\\\"\\\"\\n\\\"\\\"\\ninf\\n-inf\\n\"" },
    .{ .id = "IO-write_csv_f32_only-pl", .why = "text differs from polars:  polars \"g\\n1.5\\nNaN\\n\\n0.1\\n3.0\\n\"; module \"g\\n1.5\\n\\\"\\\"\\n\\\"\\\"\\n0.1\\n3.0\\n\"" },
    .{ .id = "IO-write_csv_bool_only-pl", .why = "text differs from polars:  polars \"b\\ntrue\\nfalse\\n\\ntrue\\nfalse\\n\"; module \"b\\nTrue\\nFalse\\n\\\"\\\"\\nTrue\\nFalse\\n\"" },
    .{ .id = "IO-repr_str-pl", .why = "text differs from polars:  polars \"shape: (5, 1)\\n┌──────┐\\n│ f    │\\n│ ---  │\\n│ f64  │\\n╞══════╡\\n│ 1.5  │\\n│ NaN  │\\n│ null │\\n│ inf  │\\n│ -inf │\\n└──────┘\"; mo" },
    .{ .id = "IO-pivot_bool_key-pl", .why = "no such result column (true): other naming/shape" },
    .{ .id = "IO-pivot_bool_key_null-pl", .why = "no such result column (true): other naming/shape" },
    .{ .id = "IO-pivot_float_key_names-pl", .why = "no such result column (1.0): other naming/shape" },
    .{ .id = "IO-read_csv_float_0-pl", .why = "NaN comes back null (read as missing): column b: 1 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_float_1-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_2-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_3-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_5-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_6-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_7-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_8-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_9-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_10-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_11-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_12-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_13-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_16-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_float_17-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_int_0-pl", .why = "NaN comes back null (read as missing): column b: 1 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_int_1-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_2-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_3-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_5-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_6-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_7-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_8-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_9-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_10-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_11-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_12-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_13-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_16-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_int_17-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1\", module 1" },
    .{ .id = "IO-read_csv_str_0-pl", .why = "NaN comes back null (read as missing): column b: 1 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_str_1-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"nan\", module null" },
    .{ .id = "IO-read_csv_str_3-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"-nan\", module null" },
    .{ .id = "IO-read_csv_str_5-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"NA\", module null" },
    .{ .id = "IO-read_csv_str_6-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"null\", module null" },
    .{ .id = "IO-read_csv_str_7-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"NULL\", module null" },
    .{ .id = "IO-read_csv_str_8-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"N/A\", module null" },
    .{ .id = "IO-read_csv_str_9-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"n/a\", module null" },
    .{ .id = "IO-read_csv_str_10-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"None\", module null" },
    .{ .id = "IO-read_csv_str_11-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"#N/A\", module null" },
    .{ .id = "IO-read_csv_str_12-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"<NA>\", module null" },
    .{ .id = "IO-read_csv_str_13-pl", .why = "null where polars has a value (NaN missing): column b: 1 of 3 cells differ; row 1: polars \"1.#IND\", module null" },
    .{ .id = "IO-read_csv_only_0-pl", .why = "NaN comes back null (read as missing): column b: 2 of 2 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_only_1-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"nan\", module null" },
    .{ .id = "IO-read_csv_only_2-pl", .why = "NaN where polars has a value (sort/NaN order): column b: 2 of 2 cells differ; row 0: polars \"NAN\", module NaN" },
    .{ .id = "IO-read_csv_only_3-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"-nan\", module null" },
    .{ .id = "IO-read_csv_only_4-pl", .why = "row count: 0 rows, polars 2" },
    .{ .id = "IO-read_csv_only_5-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"NA\", module null" },
    .{ .id = "IO-read_csv_only_6-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"null\", module null" },
    .{ .id = "IO-read_csv_only_7-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"NULL\", module null" },
    .{ .id = "IO-read_csv_only_8-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"N/A\", module null" },
    .{ .id = "IO-read_csv_only_9-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"n/a\", module null" },
    .{ .id = "IO-read_csv_only_10-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"None\", module null" },
    .{ .id = "IO-read_csv_only_11-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"#N/A\", module null" },
    .{ .id = "IO-read_csv_only_12-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"<NA>\", module null" },
    .{ .id = "IO-read_csv_only_13-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"1.#IND\", module null" },
    .{ .id = "IO-read_csv_only_16-pl", .why = "differs: column b: 2 of 2 cells differ; row 0: polars \"Infinity\", module inf" },
    .{ .id = "IO-read_csv_only_17-pl", .why = "differs: column b: 2 of 2 cells differ; row 0: polars \"-Infinity\", module -inf" },
    .{ .id = "IO-read_csv_first_0-pl", .why = "NaN comes back null (read as missing): column b: 1 of 2 cells differ; row 0: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_first_1-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"nan\", module null" },
    .{ .id = "IO-read_csv_first_2-pl", .why = "NaN where polars has a value (sort/NaN order): column b: 2 of 2 cells differ; row 0: polars \"NAN\", module NaN" },
    .{ .id = "IO-read_csv_first_3-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"-nan\", module null" },
    .{ .id = "IO-read_csv_first_5-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"NA\", module null" },
    .{ .id = "IO-read_csv_first_6-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"null\", module null" },
    .{ .id = "IO-read_csv_first_7-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"NULL\", module null" },
    .{ .id = "IO-read_csv_first_8-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"N/A\", module null" },
    .{ .id = "IO-read_csv_first_9-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"n/a\", module null" },
    .{ .id = "IO-read_csv_first_10-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"None\", module null" },
    .{ .id = "IO-read_csv_first_11-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"#N/A\", module null" },
    .{ .id = "IO-read_csv_first_12-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"<NA>\", module null" },
    .{ .id = "IO-read_csv_first_13-pl", .why = "null where polars has a value (NaN missing): column b: 2 of 2 cells differ; row 0: polars \"1.#IND\", module null" },
    .{ .id = "IO-read_csv_first_16-pl", .why = "differs: column b: 2 of 2 cells differ; row 0: polars \"Infinity\", module inf" },
    .{ .id = "IO-read_csv_first_17-pl", .why = "differs: column b: 2 of 2 cells differ; row 0: polars \"-Infinity\", module -inf" },
    .{ .id = "IO-read_csv_floatschema_0-pl", .why = "NaN comes back null (read as missing): column b: 1 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_floatschema_1-pl", .why = "NaN comes back null (read as missing): column b: 1 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_floatschema_3-pl", .why = "NaN comes back null (read as missing): column b: 1 of 3 cells differ; row 1: polars \"NaN\", module null" },
    .{ .id = "IO-read_csv_floatschema_5-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_6-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_7-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_8-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_9-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_10-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_11-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_12-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_floatschema_13-pl", .why = "module answers where polars refuses" },
    .{ .id = "IO-read_csv_keepdefault_1-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_keepdefault_2-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_keepdefault_3-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_keepdefault_4-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars 1.5, module \"1.5\"" },
    .{ .id = "IO-read_csv_keepdefault_16-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
    .{ .id = "IO-read_csv_keepdefault_17-pl", .why = "differs: column b: 3 of 3 cells differ; row 0: polars \"1.5\", module 1.5" },
};
// END KNOWN

// ── json helpers ────────────────────────────────────────────────────────────

fn jstr(o: J, k: []const u8) []const u8 {
    return o.object.get(k).?.string;
}

fn jbool(o: J, k: []const u8, d: bool) bool {
    const v = o.object.get(k) orelse return d;
    return switch (v) {
        .bool => |b| b,
        else => d,
    };
}

fn special(s: []const u8) f64 {
    if (std.mem.eql(u8, s, "NaN")) return std.math.nan(f64);
    if (std.mem.eql(u8, s, "inf")) return std.math.inf(f64);
    if (std.mem.eql(u8, s, "-inf")) return -std.math.inf(f64);
    unreachable; // only these three strings stand for a float in the vectors
}

fn isSpecial(s: []const u8) bool {
    return std.mem.eql(u8, s, "NaN") or std.mem.eql(u8, s, "inf") or std.mem.eql(u8, s, "-inf");
}

fn jsonText(a: Allocator, v: J) ![]const u8 {
    return std.json.Stringify.valueAlloc(a, v, .{});
}

// ── the module's answer, in one shape ───────────────────────────────────────

const Cells = struct { ty: ColumnType, cells: []const Value };
const Out = union(enum) {
    scalar: struct { v: Value, ty: ColumnType },
    series: Cells,
    frame: struct { names: []const []const u8, cols: []const Cells },
    text: []const u8,
};

fn cellsOf(a: Allocator, f: Frame, ci: usize) !Cells {
    const cells = try a.alloc(Value, f.len);
    for (cells, 0..) |*c, i| c.* = f.columnAt(ci).get(i);
    return .{ .ty = f.columns[ci].type, .cells = cells };
}

fn seriesOut(a: Allocator, f: Frame, name: []const u8) !Out {
    const ci = f.columnIndex(name) orelse return error.NoSuchColumn;
    return .{ .series = try cellsOf(a, f, ci) };
}

fn scalarOut(f: Frame, name: []const u8) !Out {
    const ci = f.columnIndex(name) orelse return error.NoSuchColumn;
    if (f.len == 0) return .{ .scalar = .{ .v = .null, .ty = f.columns[ci].type } };
    return .{ .scalar = .{ .v = f.columnAt(ci).get(0), .ty = f.columns[ci].type } };
}

fn frameOut(a: Allocator, f: Frame) !Out {
    const names = try a.alloc([]const u8, f.columns.len);
    const cols = try a.alloc(Cells, f.columns.len);
    for (names, cols, 0..) |*n, *c, ci| {
        n.* = f.columns[ci].name;
        c.* = try cellsOf(a, f, ci);
    }
    return .{ .frame = .{ .names = names, .cols = cols } };
}

fn intSeries(a: Allocator, xs: []const usize) !Out {
    const cells = try a.alloc(Value, xs.len);
    for (cells, xs) |*c, x| c.* = .{ .int = @intCast(x) };
    return .{ .series = .{ .ty = .int, .cells = cells } };
}

fn scalarInt(n: usize) Out {
    return .{ .scalar = .{ .v = .{ .int = @intCast(n) }, .ty = .int } };
}

fn scalarBool(b: bool) Out {
    return .{ .scalar = .{ .v = .{ .bool = b }, .ty = .bool } };
}

// ── building the inputs ─────────────────────────────────────────────────────

fn colType(kind: []const u8) ColumnType {
    if (std.mem.eql(u8, kind, "f")) return .float;
    if (std.mem.eql(u8, kind, "f32")) return .float32;
    if (std.mem.eql(u8, kind, "i")) return .int;
    if (std.mem.eql(u8, kind, "b")) return .bool;
    if (std.mem.eql(u8, kind, "list")) return .list;
    return .text;
}

fn cellOf(j: J, ty: ColumnType) Value {
    const fl = ty == .float or ty == .float32;
    return switch (j) {
        .null => .null,
        .bool => |b| .{ .bool = b },
        .integer => |i| if (fl) .{ .float = @floatFromInt(i) } else .{ .int = i },
        .float => |f| .{ .float = f },
        .string => |s| if (fl) .{ .float = special(s) } else .{ .text = s },
        else => unreachable, // no other cell in the vectors
    };
}

fn listFrame(a: Allocator, cols: []const Column, rows: []const J) !Frame {
    var items: std.ArrayList(Value) = .empty;
    const offs = try a.alloc(u32, rows.len + 1);
    offs[0] = 0;
    for (rows, 0..) |r, i| {
        for (r.array.items) |e| try items.append(a, cellOf(e, .float));
        offs[i + 1] = @intCast(items.items.len);
    }
    const it = try a.create(fm.ColumnData);
    it.* = .{ .boxed = items.items };
    const data = try a.dupe(fm.ColumnData, &.{.{ .list = .{ .offsets = offs, .items = it } }});
    return .{ .columns = cols, .data = data, .len = rows.len };
}

fn buildFrame(a: Allocator, fj: J, tj: J) !Frame {
    const names = fj.object.keys();
    const vals = fj.object.values();
    const cols = try a.alloc(Column, names.len);
    for (cols, names) |*c, n| c.* = .{ .name = n, .type = colType(tj.object.get(n).?.string) };
    if (cols.len == 1 and cols[0].type == .list) return listFrame(a, cols, vals[0].array.items);
    const rows = vals[0].array.items.len;
    var b = try fm.FrameBuilder.init(a, cols, rows);
    const row = try a.alloc(Value, cols.len);
    for (0..rows) |ri| {
        for (row, vals, cols) |*cell, cj, c| cell.* = cellOf(cj.array.items[ri], c.type);
        try b.appendRow(row);
    }
    return b.toOwned();
}

/// `f`'s column `from` as a one-column frame named `to`.
fn renamedCol(a: Allocator, f: Frame, from: []const u8, to: []const u8) !Frame {
    const ci = f.columnIndex(from) orelse return error.NoSuchColumn;
    const cols = try a.dupe(Column, &.{.{ .name = to, .type = f.columns[ci].type }});
    const data = try a.dupe(fm.ColumnData, &.{f.columnAt(ci)});
    return .{ .columns = cols, .data = data, .len = f.len };
}

// ── expression helpers ──────────────────────────────────────────────────────

fn col(n: []const u8) Expr {
    return .{ .col = n };
}

fn flit(x: f64) Expr {
    return .{ .lit = .{ .float = x } };
}

fn bx(a: Allocator, e: Expr) !*const Expr {
    const p = try a.create(Expr);
    p.* = e;
    return p;
}

fn un(a: Allocator, op: ex.Unary, x: Expr) !Expr {
    return .{ .unary = .{ .op = op, .x = try bx(a, x) } };
}

fn bn(a: Allocator, op: ex.Binary, l: Expr, r: Expr) !Expr {
    return .{ .binary = .{ .op = op, .l = try bx(a, l), .r = try bx(a, r) } };
}

fn evalCol(a: Allocator, f: Frame, e: Expr, ty: ?ColumnType) !Out {
    const g = try ex.mutate(a, f, &.{.{ .out = "o_", .expr = e, .type = ty }});
    return seriesOut(a, g, "o_");
}

fn aggOut(a: Allocator, f: Frame, src: []const u8, func: sp.AggFn) !Out {
    const r = try verbs.aggregate(a, f, .{
        .group_by = &.{},
        .aggs = &.{.{ .src = src, .out = "o", .func = func }},
        .skip_na = true,
    });
    return scalarOut(r, "o");
}

fn winOut(a: Allocator, f: Frame, op: win.WindowOp) !Out {
    const r = try win.window(a, f, .{ .value_col = "x", .out = "o", .op = op });
    return seriesOut(a, r, "o");
}

fn listOut(a: Allocator, f: Frame, op: lf.ListOp) !Out {
    return evalCol(a, f, .{ .list = .{ .x = try bx(a, col("l")), .op = op } }, null);
}

// ── the replay of one case ──────────────────────────────────────────────────

const Ctx = struct {
    a: Allocator,
    c: J,
    name: []const u8,
    input: []const u8,
    frames: []const Frame,
    ignore: ?[]const u8 = null,
};

const eq = std.mem.eql;

fn runOp(x: *Ctx) !Out {
    const g = jstr(x.c, "group");
    if (eq(u8, g, "A")) return groupA(x);
    if (eq(u8, g, "B")) return groupB(x);
    if (eq(u8, g, "C")) return groupC(x);
    if (eq(u8, g, "D")) return groupD(x);
    if (eq(u8, g, "E")) return groupE(x);
    if (eq(u8, g, "F")) return groupF(x);
    if (eq(u8, g, "G")) return groupG(x);
    return groupIO(x);
}

fn groupA(x: *Ctx) !Out {
    const a = x.a;
    const f = x.frames[0];
    const n = x.name;
    const aggs = [_]struct { n: []const u8, f: sp.AggFn }{
        .{ .n = "sum", .f = .sum },       .{ .n = "mean", .f = .mean },           .{ .n = "min", .f = .min },
        .{ .n = "max", .f = .max },       .{ .n = "std", .f = .std },             .{ .n = "var", .f = .@"var" },
        .{ .n = "median", .f = .median }, .{ .n = "count", .f = .count },         .{ .n = "first", .f = .first },
        .{ .n = "last", .f = .last },     .{ .n = "arg_min", .f = .arg_min },     .{ .n = "arg_max", .f = .arg_max },
        .{ .n = "product", .f = .prod },  .{ .n = "count_with_len", .f = .size },
    };
    for (aggs) |g| if (eq(u8, n, g.n)) return aggOut(a, f, "x", g.f);
    if (eq(u8, n, "quantile05")) {
        const r = try verbs.aggregate(a, f, .{ .group_by = &.{}, .aggs = &.{.{ .src = "x", .out = "o", .func = .quantile, .q = 0.5 }}, .skip_na = true });
        return scalarOut(r, "o");
    }
    if (eq(u8, n, "n_unique")) return scalarInt(try sf.nUnique(a, f, "x", true));
    if (eq(u8, n, "cum_sum")) return winOut(a, f, .cum_sum);
    if (eq(u8, n, "cum_max")) return winOut(a, f, .cum_max);
    if (eq(u8, n, "cum_count")) return winOut(a, f, .cum_count);
    if (eq(u8, n, "rolling_mean2")) return winOut(a, f, .{ .rolling = .{ .window = 2, .func = .mean } });
    if (eq(u8, n, "rolling_sum2")) return winOut(a, f, .{ .rolling = .{ .window = 2, .func = .sum } });
    if (eq(u8, n, "ewm_mean")) return winOut(a, f, .{ .ewm = .{ .alpha = 0.5 } });
    if (eq(u8, n, "value_counts")) return frameOut(a, try more.valueCounts(a, f, .{ .cols = &.{"x"}, .keep_missing = true }));
    if (eq(u8, n, "describe")) {
        // polars' `Series.describe` names the value column `value`; the module names it after the column.
        var o = try frameOut(a, try more.describe(a, f, &.{"x"}));
        const names = try a.dupe([]const u8, o.frame.names);
        for (names) |*nm| if (eq(u8, nm.*, "x")) {
            nm.* = "value";
        };
        o.frame.names = names;
        return o;
    }
    if (eq(u8, n, "nan_max_null_skip")) {
        const g = try ex.mutate(a, f, &.{.{ .out = "o_", .expr = try bn(a, .fill_nan, col("x"), .{ .lit = .null }), .type = .float }});
        return aggOut(a, g, "o_", .max);
    }
    if (eq(u8, n, "mode")) return aggOut(a, f, "x", .mode);
    if (eq(u8, n, "hist")) return frameOut(a, try cf.hist(a, f, .{ .col = "x", .bin_count = 2 }));
    if (eq(u8, n, "corr") or eq(u8, n, "cov") or eq(u8, n, "corr_matrix")) {
        const cols: []const []const u8 = if (eq(u8, x.input, "ab")) &.{ "a", "b" } else &.{ "c", "e" };
        const m = if (eq(u8, n, "cov")) try cr.cov(a, f, .{ .cols = cols }) else try cr.corr(a, f, .{ .cols = cols });
        if (eq(u8, n, "corr_matrix")) return frameOut(a, m);
        const ci = m.columnIndex(cols[1]) orelse return error.NoSuchColumn;
        return .{ .scalar = .{ .v = m.columnAt(ci).get(0), .ty = m.columns[ci].type } };
    }
    if (std.mem.startsWith(u8, n, "hz_")) {
        const cols: []const []const u8 = if (eq(u8, x.input, "ab")) &.{ "a", "b" } else &.{ "c", "e" };
        const fn_name = n[3..];
        const func: an.HorizontalFn = if (eq(u8, fn_name, "sum")) .sum else if (eq(u8, fn_name, "min")) .min else if (eq(u8, fn_name, "max")) .max else if (eq(u8, fn_name, "mean")) .mean else if (eq(u8, fn_name, "count_notnull")) .count else return error.Unmapped;
        const r = try an.horizontal(a, f, .{ .cols = cols, .func = func, .out = "o", .skip_na = true });
        return seriesOut(a, r, "o");
    }
    if (std.mem.startsWith(u8, n, "list_")) {
        const w = n[5..];
        if (eq(u8, w, "sum")) return listOut(a, f, .sum);
        if (eq(u8, w, "max")) return listOut(a, f, .max);
        if (eq(u8, w, "min")) return listOut(a, f, .min);
        if (eq(u8, w, "mean")) return listOut(a, f, .mean);
        if (eq(u8, w, "std")) return listOut(a, f, .{ .std = 1 });
        if (eq(u8, w, "median")) return listOut(a, f, .median);
        if (eq(u8, w, "n_unique")) return listOut(a, f, .n_unique);
        if (eq(u8, w, "arg_max")) return listOut(a, f, .arg_max);
        if (eq(u8, w, "arg_min")) return listOut(a, f, .arg_min);
        if (eq(u8, w, "first")) return listOut(a, f, .first);
        if (eq(u8, w, "last")) return listOut(a, f, .last);
        if (eq(u8, w, "len")) return listOut(a, f, .len);
        if (eq(u8, w, "count_matches_nan")) return listOut(a, f, .{ .count_matches = .{ .float = std.math.nan(f64) } });
    }
    if (eq(u8, n, "agg_sum_group_all_nan")) {
        const r = try verbs.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "v", .out = "v", .func = .sum }}, .skip_na = true });
        return frameOut(a, r);
    }
    return error.Unmapped;
}

fn groupB(x: *Ctx) !Out {
    const a = x.a;
    const f = x.frames[0];
    const n = x.name;
    const un_ops = [_]struct { n: []const u8, op: ex.Unary }{
        .{ .n = "is_null", .op = .is_null },       .{ .n = "is_not_null", .op = .not_null }, .{ .n = "is_nan", .op = .is_nan },
        .{ .n = "is_not_nan", .op = .is_not_nan }, .{ .n = "is_finite", .op = .is_finite },
    };
    for (un_ops) |u| if (eq(u8, n, u.n)) return evalCol(a, f, try un(a, u.op, col("x")), .bool);
    if (eq(u8, n, "null_count")) return scalarOut(try st.nullCount(a, f), "x");
    if (std.mem.startsWith(u8, n, "filter_")) {
        const w = n[7..];
        const e: Expr = if (eq(u8, w, "gt1")) try bn(a, .gt, col("x"), flit(1)) else if (eq(u8, w, "lt3")) try bn(a, .lt, col("x"), flit(3)) else if (eq(u8, w, "eq_nan")) try bn(a, .eq, col("x"), flit(std.math.nan(f64))) else if (eq(u8, w, "is_null")) try un(a, .is_null, col("x")) else if (eq(u8, w, "not_null")) try un(a, .not_null, col("x")) else if (eq(u8, w, "ne1")) try bn(a, .ne, col("x"), flit(1)) else return error.Unmapped;
        const r = try ex.where(a, f, try bx(a, e));
        return seriesOut(a, r, "x");
    }
    if (eq(u8, n, "first_valid") or eq(u8, n, "last_valid")) {
        const s = f.series("x").?;
        const idx = if (eq(u8, n, "first_valid")) sf.firstValid(s) else sf.lastValid(s);
        return .{ .scalar = .{ .v = if (idx) |i| s.get(i) else .null, .ty = .float } };
    }
    if (eq(u8, n, "has_nulls")) return scalarBool(st.hasNulls(f));
    if (eq(u8, n, "eq_missing")) return evalCol(a, f, try bn(a, .eq_missing, col("f"), col("g")), .bool);
    if (eq(u8, n, "ne_missing")) return evalCol(a, f, try bn(a, .ne_missing, col("f"), col("g")), .bool);
    if (eq(u8, n, "eq")) return evalCol(a, f, try bn(a, .eq, col("f"), col("g")), .bool);
    if (eq(u8, n, "equals")) return scalarBool(st.equals(try renamedCol(a, f, "f", "f"), try renamedCol(a, f, "g", "f")));
    if (eq(u8, n, "frame_equals")) {
        const one = try renamedCol(a, f, "f", "f");
        return scalarBool(st.equals(one, one));
    }
    if (eq(u8, n, "null_count_frame")) return frameOut(a, try st.nullCount(a, f));
    if (eq(u8, n, "describe_null_count")) return frameOut(a, try more.describe(a, f, &.{"a"}));
    return error.Unmapped;
}

fn groupC(x: *Ctx) !Out {
    const a = x.a;
    const f = x.frames[0];
    const n = x.name;
    if (eq(u8, n, "fill_null0")) return seriesOut(a, try verbs.fillna(a, f, .{ .value = .{ .float = 0 } }), "x");
    if (eq(u8, n, "fill_nan0")) return evalCol(a, f, try bn(a, .fill_nan, col("x"), flit(0)), null);
    if (eq(u8, n, "fill_nan_none")) return evalCol(a, f, try bn(a, .fill_nan, col("x"), .{ .lit = .null }), .float);
    const strat = [_]struct { n: []const u8, s: an.FillStrategy, limit: ?usize = null }{
        .{ .n = "ffill", .s = .forward },                    .{ .n = "bfill", .s = .backward },
        .{ .n = "ffill_limit1", .s = .forward, .limit = 1 }, .{ .n = "fill_null_mean", .s = .mean },
        .{ .n = "fill_null_max", .s = .max },                .{ .n = "fill_null_min", .s = .min },
        .{ .n = "fill_null_zero", .s = .zero },              .{ .n = "fill_between_null_nan", .s = .forward },
    };
    for (strat) |s| if (eq(u8, n, s.n)) return seriesOut(a, try an.fillNull(a, f, .{ .strategy = s.s, .limit = s.limit }), "x");
    if (eq(u8, n, "interpolate") or eq(u8, n, "interp_nan_inside")) return seriesOut(a, try fo.interpolate(a, f, .{ .col = "x", .out = "o" }), "o");
    if (eq(u8, n, "shift1_fill0")) return winOut(a, f, .{ .shift = .{ .n = 1, .fill = .{ .float = 0 } } });
    if (eq(u8, n, "shift1")) return winOut(a, f, .{ .shift = .{ .n = 1 } });
    if (eq(u8, n, "diff")) return winOut(a, f, .{ .diff = 1 });
    if (eq(u8, n, "pct_change")) return winOut(a, f, .{ .pct_change = 1 });
    if (eq(u8, n, "coalesce_fg") or eq(u8, n, "fill_null_column")) return evalCol(a, f, .{ .coalesce = try a.dupe(Expr, &.{ col("f"), col("g") }) }, .float);
    if (eq(u8, n, "coalesce_fg_lit")) return evalCol(a, f, .{ .coalesce = try a.dupe(Expr, &.{ col("f"), col("g"), flit(0) }) }, .float);
    if (eq(u8, n, "update")) return frameOut(a, try rs.update(a, try renamedCol(a, f, "f", "f"), try renamedCol(a, f, "g", "f")));
    if (eq(u8, n, "when_is_null_then")) {
        const e: Expr = .{ .if_else = .{ .cond = try bx(a, try un(a, .is_null, col("f"))), .then = try bx(a, flit(0)), .otherwise = try bx(a, col("f")) } };
        return evalCol(a, f, e, .float);
    }
    if (eq(u8, n, "fillna_frame")) return frameOut(a, try verbs.fillna(a, f, .{ .value = .{ .float = 0 } }));
    if (eq(u8, n, "fillna_frame_nan")) {
        const g = try ex.mutate(a, f, &.{
            .{ .out = "f_", .expr = try bn(a, .fill_nan, col("f"), flit(0)), .type = .float },
            .{ .out = "g_", .expr = try bn(a, .fill_nan, col("g"), flit(0)), .type = .float },
        });
        var o = try frameOut(a, g);
        const keep_names = try a.dupe([]const u8, &.{ "f", "g" });
        const keep_cols = try a.dupe(Cells, &.{ o.frame.cols[g.columnIndex("f_").?], o.frame.cols[g.columnIndex("g_").?] });
        o = .{ .frame = .{ .names = keep_names, .cols = keep_cols } };
        return o;
    }
    if (eq(u8, n, "fillna_value_inf")) return seriesOut(a, try verbs.fillna(a, f, .{ .subset = &.{"f"}, .value = .{ .float = std.math.inf(f64) } }), "f");
    return error.Unmapped;
}

fn groupD(x: *Ctx) !Out {
    const a = x.a;
    const f = x.frames[0];
    const n = x.name;
    if (eq(u8, n, "drop_nulls")) return seriesOut(a, try verbs.dropna(a, f, .{}), "x");
    if (eq(u8, n, "drop_nans")) return seriesOut(a, try rs.dropNans(a, f, &.{}), "x");
    if (eq(u8, n, "frame_drop_nulls")) return frameOut(a, try verbs.dropna(a, f, .{}));
    if (eq(u8, n, "frame_drop_nulls_subset")) return frameOut(a, try verbs.dropna(a, f, .{ .subset = &.{"a"} }));
    if (eq(u8, n, "frame_drop_nulls_all")) return frameOut(a, try verbs.dropna(a, f, .{ .how = .all }));
    if (eq(u8, n, "frame_drop_nans") or eq(u8, n, "frame_drop_nans_native")) return frameOut(a, try rs.dropNans(a, f, &.{}));
    return error.Unmapped;
}

fn groupE(x: *Ctx) !Out {
    const a = x.a;
    const f = x.frames[0];
    const n = x.name;
    if (eq(u8, n, "group_by_sum")) {
        const r = try verbs.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{
            .{ .src = "v", .out = "v", .func = .sum },
            .{ .src = "v", .out = "n", .func = .size },
        }, .skip_na = true });
        return frameOut(a, r);
    }
    if (eq(u8, n, "group_by_count_nan_vals")) {
        x.ignore = "nc"; // AggFn has no null_count; `structure.nullCount` is the frame verb
        const r = try verbs.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{
            .{ .src = "v", .out = "c", .func = .count },
            .{ .src = "v", .out = "s", .func = .sum },
            .{ .src = "v", .out = "m", .func = .mean },
        }, .skip_na = true });
        return frameOut(a, r);
    }
    if (eq(u8, n, "unique")) return seriesOut(a, try verbs.distinct(a, f, .{ .keys = &.{"k"} }), "k");
    if (eq(u8, n, "n_unique_key")) return scalarInt(try sf.nUnique(a, f, "k", true));
    if (eq(u8, n, "distinct_frame")) return frameOut(a, try verbs.distinct(a, f, .{ .keys = &.{"k"} }));
    if (eq(u8, n, "is_duplicated")) return seriesOut(a, try an.duplicateMask(a, f, .{ .keys = &.{"k"}, .mask = .is_duplicated, .out = "o" }), "o");
    if (eq(u8, n, "factorize")) {
        const r = try win.window(a, f, .{ .value_col = "k", .out = "o", .op = .{ .rank = .{ .method = .dense } } });
        return seriesOut(a, r, "o");
    }
    if (eq(u8, n, "value_counts_key")) return frameOut(a, try more.valueCounts(a, f, .{ .cols = &.{"k"}, .keep_missing = true }));
    if (std.mem.startsWith(u8, n, "join_") and !eq(u8, n, "join_validate_unique")) {
        const how: sp.JoinHow = if (std.mem.startsWith(u8, n[5..], "inner")) .inner else if (std.mem.startsWith(u8, n[5..], "left")) .left else .full;
        const ne = std.mem.endsWith(u8, n, "nulls_equal");
        const r = try verbs.join(a, f, x.frames[1], .{ .on = "k", .how = how, .null_keys = if (ne) .match else .no_match, .coalesce_keys = how == .full });
        return frameOut(a, r);
    }
    if (eq(u8, n, "join_validate_unique")) return frameOut(a, try verbs.join(a, f, x.frames[1], .{ .on = "k", .how = .inner, .validate = .one_to_one, .null_keys = .no_match }));
    if (std.mem.startsWith(u8, n, "is_in_")) {
        const nan = std.math.nan(f64);
        const vals: []const Value = if (eq(u8, n, "is_in_nan")) &.{.{ .float = nan }} else if (eq(u8, n, "is_in_one_nan")) &.{ .{ .float = 1 }, .{ .float = nan } } else if (eq(u8, n, "is_in_none")) &.{.null} else &.{.{ .float = 1 }};
        return evalCol(a, f, .{ .is_in = .{ .x = try bx(a, col("k")), .values = vals } }, null);
    }
    if (eq(u8, n, "replace_nan0") or eq(u8, n, "replace_none0")) {
        const from: Value = if (eq(u8, n, "replace_nan0")) .{ .float = std.math.nan(f64) } else .null;
        return seriesOut(a, try more.replace(a, f, .{ .col = "k", .pairs = &.{.{ .from = from, .to = .{ .float = 0 } }} }), "k");
    }
    if (eq(u8, n, "replace_strict_nan") or eq(u8, n, "replace_strict_nan_null")) {
        const r = try an.replaceStrict(a, f, .{
            .col = "k",
            .pairs = &.{ .{ .from = .{ .float = std.math.nan(f64) }, .to = .{ .float = 9 } }, .{ .from = .{ .float = 1 }, .to = .{ .float = 8 } } },
            .default = if (eq(u8, n, "replace_strict_nan_null")) .{ .float = -1 } else null,
        });
        return seriesOut(a, r, "k");
    }
    if (eq(u8, n, "index_of_nan") or eq(u8, n, "index_of_null")) {
        const v: Value = if (eq(u8, n, "index_of_nan")) .{ .float = std.math.nan(f64) } else .null;
        const idx = an.indexOf(f.series("k").?, v);
        return .{ .scalar = .{ .v = if (idx) |i| .{ .int = @intCast(i) } else .null, .ty = .int } };
    }
    if (std.mem.startsWith(u8, n, "pivot_")) {
        const sum = std.mem.endsWith(u8, n, "_sum");
        return frameOut(a, try verbs.pivot(a, f, .{ .row_key = "i", .col_key = "c", .value_col = "v", .agg = if (sum) .sum else .first }));
    }
    if (eq(u8, n, "dummies")) return frameOut(a, try rs.dummies(a, f, .{ .cols = &.{"c"}, .dummy_na = true }));
    if (eq(u8, n, "partition_by")) {
        const parts = try more.partitionBy(a, f, &.{"k"});
        const sizes = try a.alloc(usize, parts.len);
        for (sizes, parts) |*s, p| s.* = p.frame.len;
        const o = try intSeries(a, sizes);
        return .{ .frame = .{ .names = try a.dupe([]const u8, &.{"n"}), .cols = try a.dupe(Cells, &.{o.series}) } };
    }
    if (eq(u8, n, "over_sum")) {
        const r = try win.window(a, f, .{ .value_col = "v", .out = "o", .op = .{ .transform = .{ .func = .sum } }, .partition_by = &.{"k"} });
        return seriesOut(a, r, "o");
    }
    if (eq(u8, n, "list_unique")) return listOut(a, f, .n_unique);
    if (eq(u8, n, "cat_nan")) return scalarInt((try verbs.distinct(a, f, .{ .keys = &.{ "a", "k" } })).len);
    if (eq(u8, n, "mode")) return aggOut(a, f, "k", .mode);
    return error.Unmapped;
}

fn groupF(x: *Ctx) !Out {
    const a = x.a;
    const f = x.frames[0];
    const n = x.name;
    if (std.mem.startsWith(u8, n, "sort_asc_") or std.mem.startsWith(u8, n, "sort_desc_")) {
        const desc = std.mem.startsWith(u8, n, "sort_desc_");
        const last = std.mem.endsWith(u8, n, "nl1");
        const r = try verbs.sort(a, f, .{ .key = "x", .dir = if (desc) .desc else .asc, .missing = if (last) .last else .first });
        return seriesOut(a, r, "x");
    }
    const ranks = [_]struct { n: []const u8, m: win.RankMethod }{
        .{ .n = "rank_average", .m = .average }, .{ .n = "rank_min", .m = .min },
        .{ .n = "rank_dense", .m = .dense },     .{ .n = "rank_ordinal", .m = .first },
    };
    for (ranks) |r| if (eq(u8, n, r.n)) return winOut(a, f, .{ .rank = .{ .method = r.m } });
    if (eq(u8, n, "arg_sort")) return intSeries(a, try u32s(a, try an.argSort(a, f, .{ .key = "x", .missing = .first })));
    if (eq(u8, n, "arg_sort_desc_nl")) return intSeries(a, try u32s(a, try an.argSort(a, f, .{ .key = "x", .dir = .desc, .missing = .last })));
    if (eq(u8, n, "top_k2")) return seriesOut(a, try an.topK(a, f, .{ .by = &.{"x"}, .n = 2 }), "x");
    if (eq(u8, n, "bottom_k2")) return seriesOut(a, try an.topK(a, f, .{ .by = &.{"x"}, .n = 2, .largest = false }), "x");
    if (eq(u8, n, "is_sorted")) return scalarBool(try an.isSorted(a, f, .{ .key = "x" }));
    if (eq(u8, n, "search_sorted_nan")) {
        const s = try verbs.sort(a, f, .{ .key = "x", .missing = .first });
        return scalarInt(an.searchSorted(s.series("x").?, .{ .float = std.math.nan(f64) }, .left));
    }
    if (eq(u8, n, "cum_max_order")) return winOut(a, f, .cum_max);
    if (eq(u8, n, "cut")) return seriesOut(a, try more.cut(a, f, .{ .col = "x", .out = "o", .edges = &.{ -std.math.inf(f64), 1, 2, std.math.inf(f64) }, .interval_labels = true }), "o");
    if (eq(u8, n, "qcut")) return seriesOut(a, try an.qcut(a, f, .{ .col = "x", .out = "o", .probs = &.{ 0, 0.5, 1 }, .interval_labels = true }), "o");
    if (eq(u8, n, "hist")) return frameOut(a, try cf.hist(a, f, .{ .col = "x", .bin_count = 2 }));
    if (eq(u8, n, "sort_by_frame")) return frameOut(a, try verbs.sort(a, f, .{ .key = "a", .then_by = &.{.{ .key = "b" }}, .missing = .last }));
    if (eq(u8, n, "join_asof")) {
        const l = try verbs.sort(a, try verbs.dropna(a, f, .{ .subset = &.{"t"} }), .{ .key = "t" });
        const r = try verbs.sort(a, x.frames[1], .{ .key = "t" });
        return frameOut(a, try more.joinAsof(a, l, r, .{ .on = "t" }));
    }
    if (eq(u8, n, "extreme_by")) {
        const hi = try sf.extremeBy(f, "x", "y", .max);
        const lo = try sf.extremeBy(f, "x", "y", .min);
        return .{ .frame = .{
            .names = try a.dupe([]const u8, &.{ "max_by", "min_by" }),
            .cols = try a.dupe(Cells, &.{ .{ .ty = .int, .cells = try a.dupe(Value, &.{hi}) }, .{ .ty = .int, .cells = try a.dupe(Value, &.{lo}) } }),
        } };
    }
    if (eq(u8, n, "window_rank_over")) {
        const r = try win.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rank = .{} }, .partition_by = &.{"g"} });
        return seriesOut(a, r, "o");
    }
    if (eq(u8, n, "nan_max_min")) {
        const r = try verbs.aggregate(a, f, .{ .group_by = &.{}, .aggs = &.{
            .{ .src = "x", .out = "mx", .func = .max },
            .{ .src = "x", .out = "mn", .func = .min },
        }, .skip_na = true });
        return frameOut(a, r);
    }
    return error.Unmapped;
}

fn isCmp(op: ex.Binary) bool {
    return switch (op) {
        .lt, .le, .gt, .ge, .eq, .ne => true,
        else => false,
    };
}

fn u32s(a: Allocator, xs: []const u32) ![]const usize {
    const out = try a.alloc(usize, xs.len);
    for (out, xs) |*o, v| o.* = v;
    return out;
}

const G_BIN = [_]struct { n: []const u8, op: ex.Binary, rhs: f64 }{
    .{ .n = "add1", .op = .add, .rhs = 1 },                      .{ .n = "mul0", .op = .mul, .rhs = 0 },
    .{ .n = "sub1", .op = .sub, .rhs = 1 },                      .{ .n = "div0", .op = .div, .rhs = 0 },
    .{ .n = "floordiv1", .op = .floordiv, .rhs = 1 },            .{ .n = "mod2", .op = .mod, .rhs = 2 },
    .{ .n = "lt1", .op = .lt, .rhs = 1 },                        .{ .n = "gt1", .op = .gt, .rhs = 1 },
    .{ .n = "le1", .op = .le, .rhs = 1 },                        .{ .n = "ge1", .op = .ge, .rhs = 1 },
    .{ .n = "ne1", .op = .ne, .rhs = 1 },                        .{ .n = "eq_nan_lit", .op = .eq, .rhs = std.math.nan(f64) },
    .{ .n = "ne_nan_lit", .op = .ne, .rhs = std.math.nan(f64) }, .{ .n = "gt_nan_lit", .op = .gt, .rhs = std.math.nan(f64) },
    .{ .n = "lt_inf", .op = .lt, .rhs = std.math.inf(f64) },     .{ .n = "pow0", .op = .pow, .rhs = 0 },
    .{ .n = "pow2", .op = .pow, .rhs = 2 },
};
const G_UN = [_]struct { n: []const u8, op: ex.Unary }{
    .{ .n = "neg", .op = .neg },     .{ .n = "abs", .op = .abs },   .{ .n = "sqrt", .op = .sqrt },
    .{ .n = "log", .op = .log },     .{ .n = "exp", .op = .exp },   .{ .n = "sin", .op = .sin },
    .{ .n = "floor", .op = .floor }, .{ .n = "ceil", .op = .ceil }, .{ .n = "sign", .op = .sign },
};

fn groupG(x: *Ctx) !Out {
    const a = x.a;
    const f = x.frames[0];
    const n = x.name;
    for (G_BIN) |b| if (eq(u8, n, b.n)) return evalCol(a, f, try bn(a, b.op, col("x"), flit(b.rhs)), if (isCmp(b.op)) .bool else null);
    for (G_UN) |u| if (eq(u8, n, u.n)) return evalCol(a, f, try un(a, u.op, col("x")), null);
    if (eq(u8, n, "eq_self")) return evalCol(a, f, try bn(a, .eq, col("x"), col("x")), .bool);
    if (eq(u8, n, "ne_self")) return evalCol(a, f, try bn(a, .ne, col("x"), col("x")), .bool);
    if (eq(u8, n, "one_pow")) return evalCol(a, f, try bn(a, .pow, flit(1), col("x")), null);
    if (eq(u8, n, "round0")) return evalCol(a, f, .{ .round = .{ .x = try bx(a, col("x")), .decimals = 0, .mode = .half_away } }, null);
    if (eq(u8, n, "round1")) return evalCol(a, f, .{ .round = .{ .x = try bx(a, col("x")), .decimals = 1, .mode = .half_away } }, null);
    if (eq(u8, n, "round_sig2") or eq(u8, n, "round_sig")) return evalCol(a, f, .{ .round_sig_figs = .{ .x = try bx(a, col("x")), .digits = 2 } }, null);
    if (eq(u8, n, "clip01")) return seriesOut(a, try more.clip(a, f, .{ .col = "x", .lower = 0, .upper = 1 }), "x");
    if (eq(u8, n, "clip_lower0")) return seriesOut(a, try more.clip(a, f, .{ .col = "x", .lower = 2 }), "x");
    const casts = [_]struct { n: []const u8, to: ColumnType, strict: bool }{
        .{ .n = "cast_i64_strict", .to = .int, .strict = true },   .{ .n = "cast_i64_nonstrict", .to = .int, .strict = false },
        .{ .n = "cast_i32_strict", .to = .int32, .strict = true }, .{ .n = "cast_u8_nonstrict", .to = .uint8, .strict = false },
        .{ .n = "cast_str", .to = .text, .strict = false },        .{ .n = "cast_bool", .to = .bool, .strict = false },
        .{ .n = "cast_f32", .to = .float32, .strict = false },
    };
    for (casts) |c| if (eq(u8, n, c.n)) return seriesOut(a, try ex.cast(a, f, .{ .col = "x", .to = c.to, .on_error = if (c.strict) .fail else .null }), "x");
    if (eq(u8, n, "cast_str_to_float")) return seriesOut(a, try ex.cast(a, f, .{ .col = "x", .to = .float, .on_error = .null }), "x");
    if (eq(u8, n, "cast_str_to_float_strict")) return seriesOut(a, try ex.cast(a, f, .{ .col = "x", .to = .float, .on_error = .fail }), "x");
    if (eq(u8, n, "to_str_replace") or eq(u8, n, "str_concat_ignore_nulls")) {
        const e: Expr = .{ .concat_str = .{ .parts = try a.dupe(Expr, &.{ col("x"), .{ .lit = .{ .text = "!" } } }), .ignore_nulls = eq(u8, n, "str_concat_ignore_nulls") } };
        return evalCol(a, f, e, null);
    }
    if (eq(u8, n, "min_horizontal") or eq(u8, n, "max_horizontal")) {
        const r = try an.horizontal(a, f, .{ .cols = &.{ "p", "q" }, .func = if (eq(u8, n, "min_horizontal")) .min else .max, .out = "o", .skip_na = true });
        return seriesOut(a, r, "o");
    }
    if (eq(u8, n, "add_cols")) return evalCol(a, f, try bn(a, .add, col("p"), col("q")), null);
    if (eq(u8, n, "lt_cols")) return evalCol(a, f, try bn(a, .lt, col("p"), col("q")), .bool);
    if (eq(u8, n, "pl_min_nan1")) return evalCol(a, f, try bn(a, .min, col("p"), flit(1)), null);
    if (eq(u8, n, "pl_max_nan1")) return evalCol(a, f, try bn(a, .max, col("p"), flit(1)), null);
    if (eq(u8, n, "when_then_nan") or eq(u8, n, "when_then_null")) {
        const then: Expr = if (eq(u8, n, "when_then_nan")) flit(std.math.nan(f64)) else .{ .lit = .null };
        const e: Expr = .{ .if_else = .{ .cond = try bx(a, try bn(a, .gt, col("q"), flit(1))), .then = try bx(a, then), .otherwise = try bx(a, col("p")) } };
        return evalCol(a, f, e, .float);
    }
    if (eq(u8, n, "when_nan_cond")) {
        const e: Expr = .{ .if_else = .{ .cond = try bx(a, try un(a, .is_nan, col("p"))), .then = try bx(a, flit(0)), .otherwise = try bx(a, col("p")) } };
        return evalCol(a, f, e, .float);
    }
    if (eq(u8, n, "when_cmp_nan_cond")) {
        const e: Expr = .{ .if_else = .{ .cond = try bx(a, try bn(a, .gt, col("p"), flit(1))), .then = try bx(a, flit(1)), .otherwise = try bx(a, flit(0)) } };
        return evalCol(a, f, e, .float);
    }
    if (eq(u8, n, "where_nan_in_cond_chain")) {
        const other: Expr = .{ .lit = .{ .text = "other" } };
        const lo: Expr = .{ .if_else = .{ .cond = try bx(a, try bn(a, .le, col("p"), flit(1))), .then = try bx(a, .{ .lit = .{ .text = "lo" } }), .otherwise = try bx(a, other) } };
        const e: Expr = .{ .if_else = .{ .cond = try bx(a, try bn(a, .gt, col("p"), flit(1))), .then = try bx(a, .{ .lit = .{ .text = "hi" } }), .otherwise = try bx(a, lo) } };
        return evalCol(a, f, e, .text);
    }
    if (eq(u8, n, "list_sub")) return listOut(a, f, .{ .diff = .{} });
    if (eq(u8, n, "join_where_nan")) {
        const r = try rs.joinWhere(a, f, x.frames[1], &.{.{ .left = "a", .op = .lt, .right = "b" }}, "_right");
        return frameOut(a, r);
    }
    if (eq(u8, n, "is_close") or eq(u8, n, "is_close_nan_equal")) {
        return evalCol(a, f, .{ .is_close = .{ .l = try bx(a, col("p")), .r = try bx(a, col("q")), .nans_equal = eq(u8, n, "is_close_nan_equal") } }, .bool);
    }
    if (eq(u8, n, "between")) return evalCol(a, f, .{ .is_between = .{ .x = try bx(a, col("x")), .lower = try bx(a, flit(0)), .upper = try bx(a, flit(2)) } }, .bool);
    if (eq(u8, n, "struct_nan")) {
        const s: Expr = .{ .struct_of = try a.dupe(ex.NamedExpr, &.{.{ .name = "x", .x = col("x") }}) };
        return evalCol(a, f, .{ .json_encode = .{ .x = try bx(a, s) } }, null);
    }
    return error.Unmapped;
}

fn textOf(x: *Ctx) []const u8 {
    return x.c.object.get("in").?.array.items[0].object.get("text").?.array.items[0].string;
}

fn groupIO(x: *Ctx) !Out {
    const a = x.a;
    const n = x.name;
    if (std.mem.startsWith(u8, n, "write_csv")) {
        var aw: std.Io.Writer.Allocating = .init(a);
        const opts: csvio.CsvWriteOptions = if (eq(u8, n, "write_csv_null_value")) .{ .null_text = "NULL" } else .{};
        try csvio.writeCsv(a, &aw.writer, x.frames[0], opts);
        return .{ .text = try aw.toOwnedSlice() };
    }
    if (eq(u8, n, "write_json") or eq(u8, n, "write_ndjson")) {
        var aw: std.Io.Writer.Allocating = .init(a);
        if (eq(u8, n, "write_json")) try jsonio.writeJson(&aw.writer, x.frames[0], .records) else try jsonio.writeNdjson(&aw.writer, x.frames[0]);
        return .{ .text = try aw.toOwnedSlice() };
    }
    if (eq(u8, n, "repr_str")) return .{ .text = try render.format(a, x.frames[0], .{ .show_dtypes = true, .show_shape = true }) };
    const f = x.frames[0];
    if (eq(u8, n, "bool_cast_str")) return seriesOut(a, try ex.cast(a, f, .{ .col = "b", .to = .text, .on_error = .null }), "b");
    if (eq(u8, n, "bool_to_int")) return seriesOut(a, try ex.cast(a, f, .{ .col = "b", .to = .int, .on_error = .null }), "b");
    if (std.mem.startsWith(u8, n, "pivot_")) {
        return frameOut(a, try verbs.pivot(a, f, .{ .row_key = "i", .col_key = "c", .value_col = "v", .agg = .first }));
    }
    if (eq(u8, n, "value_counts_bool")) return frameOut(a, try more.valueCounts(a, f, .{ .cols = &.{"b"}, .keep_missing = true }));
    if (std.mem.startsWith(u8, n, "read_csv_")) {
        var opts: csvio.CsvReadOptions = .{};
        if (std.mem.startsWith(u8, n, "read_csv_floatschema_")) opts.types = &.{.{ .name = "b", .type = .float }};
        if (std.mem.startsWith(u8, n, "read_csv_keepdefault_")) opts.null_values = &.{};
        return frameOut(a, try csvio.readCsv(a, textOf(x), opts));
    }
    if (std.mem.startsWith(u8, n, "read_ndjson_")) return frameOut(a, try jsonread.readNdjson(a, textOf(x), .{}));
    return error.Unmapped;
}

// ── the comparison ──────────────────────────────────────────────────────────

fn isComputed(name: []const u8) bool {
    const pre = [_][]const u8{
        "sum",      "mean",           "std",       "var",      "median",      "quantile", "product", "ewm_",      "rolling_",
        "corr",     "cov",            "hz_",       "interp",   "pct_change",  "sqrt",     "log",     "exp",       "sin",
        "describe", "fill_null_mean", "list_mean", "list_std", "list_median", "list_sum", "hist",    "round_sig",
    };
    for (pre) |p| if (std.mem.startsWith(u8, name, p)) return true;
    return false;
}

/// Row order is not part of polars' answer for these.
fn isUnordered(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "value_counts") or std.mem.startsWith(u8, name, "join_") or
        std.mem.startsWith(u8, name, "group_by") or std.mem.startsWith(u8, name, "agg_sum_group") or
        std.mem.startsWith(u8, name, "pivot_") or std.mem.startsWith(u8, name, "partition_by") or
        std.mem.startsWith(u8, name, "dummies") or std.mem.startsWith(u8, name, "hist") or
        std.mem.startsWith(u8, name, "mode");
}

fn startsAny(s: []const u8, p: []const u8) bool {
    return std.mem.startsWith(u8, s, p);
}

fn isFloatDt(dt: []const u8) bool {
    return startsAny(dt, "Float");
}

fn isStrDt(dt: []const u8) bool {
    return eq(u8, dt, "String") or eq(u8, dt, "Utf8");
}

/// polars dtype name against the column type. The integer widths other than Int64 accept any integer column
/// (counts and indexes are UInt32 in polars and Int64 here, `window.aggWidthType` documents it as deliberate).
fn dtypeOk(dt: []const u8, ty: ColumnType) bool {
    if (eq(u8, dt, "Float64")) return ty == .float;
    if (eq(u8, dt, "Float32")) return ty == .float32;
    if (eq(u8, dt, "Int64")) return ty == .int;
    if (startsAny(dt, "Int") or startsAny(dt, "UInt")) return dtype.isInteger(ty);
    if (isStrDt(dt)) return ty == .text;
    if (eq(u8, dt, "Boolean")) return ty == .bool;
    if (startsAny(dt, "List")) return ty == .list or ty == .array;
    return true;
}

fn sameFloat(w: f64, g: f64, tol: bool) bool {
    if (std.math.isNan(w) or std.math.isNan(g)) return std.math.isNan(w) and std.math.isNan(g);
    if (std.math.isInf(w) or std.math.isInf(g)) return w == g;
    if (w == g) return true;
    return tol and @abs(w - g) <= rel_tol * @max(1.0, @max(@abs(w), @abs(g)));
}

fn matchCell(want: J, dt: []const u8, got: Value, tol: bool) bool {
    switch (want) {
        .null => return got == .null,
        .bool => |b| return got == .bool and got.bool == b,
        .string => |s| {
            if (isFloatDt(dt) or (!isStrDt(dt) and isSpecial(s))) {
                const g = got.asFloat() orelse return false;
                return sameFloat(special(s), g, tol);
            }
            return got == .text and eq(u8, got.text, s);
        },
        .integer => |i| {
            const g = got.asFloat() orelse return false;
            return sameFloat(@floatFromInt(i), g, tol);
        },
        .float => |f| {
            const g = got.asFloat() orelse return false;
            return sameFloat(f, g, tol);
        },
        .array => |xs| {
            if (got != .list or got.list.len() != xs.items.len) return false;
            for (xs.items, 0..) |e, i| if (!matchCell(e, "Float64", got.list.get(i), tol)) return false;
            return true;
        },
        else => return false,
    }
}

fn fmtVal(a: Allocator, v: Value) error{OutOfMemory}![]const u8 {
    return switch (v) {
        .null => "null",
        .float => |f| if (std.math.isNan(f)) "NaN" else try a.print("{d}", .{f}),
        .int => |i| try a.print("{d}", .{i}),
        .uint => |i| try a.print("{d}", .{i}),
        .bool => |b| if (b) "true" else "false",
        .text => |t| try a.print("\"{s}\"", .{t}),
        .list => |l| blk: {
            var buf: std.ArrayList(u8) = .empty;
            try buf.append(a, '[');
            for (0..l.len()) |i| {
                if (i > 0) try buf.append(a, ',');
                try buf.appendSlice(a, try fmtVal(a, l.get(i)));
            }
            try buf.append(a, ']');
            break :blk buf.items;
        },
        else => "other",
    };
}

fn cmpSeries(a: Allocator, want: []const J, dt: []const u8, got: Cells, tol: bool) !?[]const u8 {
    if (want.len != got.cells.len) return try a.print("{d} rows, polars {d}", .{ got.cells.len, want.len });
    var diffs: usize = 0;
    var first: ?[]const u8 = null;
    for (want, got.cells, 0..) |w, g, i| {
        if (!matchCell(w, dt, g, tol)) {
            diffs += 1;
            if (first == null) first = try a.print("row {d}: polars {s}, module {s}", .{ i, try jsonText(a, w), try fmtVal(a, g) });
        }
    }
    if (first) |fr| return try a.print("{d} of {d} cells differ; {s}", .{ diffs, want.len, fr });
    if (!dtypeOk(dt, got.ty)) return try a.print("dtype is {s}, polars {s}", .{ @tagName(got.ty), dt });
    return null;
}

fn rowText(a: Allocator, row: []const J) ![]const u8 {
    var parts: std.ArrayList(u8) = .empty;
    for (row, 0..) |c, i| {
        if (i > 0) try parts.appendSlice(a, ", ");
        try parts.appendSlice(a, try jsonText(a, c));
    }
    return parts.items;
}

fn compareOut(x: *Ctx, out_in: Out) !?[]const u8 {
    const a = x.a;
    const exp = x.c.object.get("expect").?;
    const tol = isComputed(x.name);
    var out = out_in;
    if (exp.object.get("text")) |t| {
        if (out != .text) return "polars writes text, module gives another shape";
        if (eq(u8, out.text, t.string)) return null;
        return try a.print("text differs: polars {s}; module {s}", .{ try jsonText(a, t), try jsonText(a, .{ .string = out.text }) });
    }
    if (exp.object.get("columns")) |cj| {
        if (out != .frame) return "polars gives a frame, module another shape";
        const dts = exp.object.get("dtypes").?.array.items;
        const data = exp.object.get("data").?.array.items;
        const nrows = if (data.len > 0) data[0].array.items.len else 0;
        const o = out.frame;
        const idx = try a.alloc(?usize, cj.array.items.len);
        for (idx, cj.array.items) |*ix, nm| {
            ix.* = null;
            if (x.ignore) |ig| if (eq(u8, ig, nm.string)) continue;
            for (o.names, 0..) |gn, gi| if (eq(u8, gn, nm.string)) {
                ix.* = gi;
                break;
            };
            if (ix.* == null) return try a.print("no column {s}", .{nm.string});
        }
        for (o.cols, 0..) |gc, gi| {
            _ = gi;
            if (gc.cells.len != nrows) return try a.print("{d} rows, polars {d}", .{ gc.cells.len, nrows });
        }
        if (isUnordered(x.name)) {
            const used = try a.alloc(bool, nrows);
            @memset(used, false);
            for (0..nrows) |ri| {
                var found = false;
                for (0..nrows) |gi| {
                    if (used[gi]) continue;
                    var all = true;
                    for (idx, data, dts) |ix, colj, dt| {
                        const ci = ix orelse continue;
                        if (!matchCell(colj.array.items[ri], dt.string, o.cols[ci].cells[gi], tol)) {
                            all = false;
                            break;
                        }
                    }
                    if (all) {
                        used[gi] = true;
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    const row = try a.alloc(J, data.len);
                    for (row, data) |*r, colj| r.* = colj.array.items[ri];
                    return try a.print("no row like [{s}]", .{try rowText(a, row)});
                }
            }
            for (idx, dts, cj.array.items) |ix, dt, nm| {
                const ci = ix orelse continue;
                if (!dtypeOk(dt.string, o.cols[ci].ty)) return try a.print("column {s}: dtype is {s}, polars {s}", .{ nm.string, @tagName(o.cols[ci].ty), dt.string });
            }
            return null;
        }
        for (idx, data, dts, cj.array.items) |ix, colj, dt, nm| {
            const ci = ix orelse continue;
            if (try cmpSeries(a, colj.array.items, dt.string, o.cols[ci], tol)) |why| return try a.print("column {s}: {s}", .{ nm.string, why });
        }
        return null;
    }
    if (exp.object.get("value")) |wv| {
        const pt = if (exp.object.get("pytype")) |p| p.string else "";
        const dt: []const u8 = if (eq(u8, pt, "float")) "Float64" else if (eq(u8, pt, "int")) "Int64" else if (eq(u8, pt, "bool")) "Boolean" else if (eq(u8, pt, "str")) "String" else "";
        if (out == .series) return "polars gives one value, module a column";
        if (out != .scalar) return "polars gives a scalar, module another shape";
        if (!matchCell(wv, dt, out.scalar.v, tol)) return try a.print("polars {s}, module {s}", .{ try jsonText(a, wv), try fmtVal(a, out.scalar.v) });
        if (wv != .null and !dtypeOk(dt, out.scalar.ty)) return try a.print("type is {s}, polars {s}", .{ @tagName(out.scalar.ty), pt });
        return null;
    }
    if (exp.object.get("values")) |vj| {
        const dt = if (exp.object.get("dtype")) |d| d.string else "";
        if (out == .scalar) {
            const sc = out.scalar;
            out = .{ .series = .{ .ty = sc.ty, .cells = try a.dupe(Value, &.{sc.v}) } };
        }
        if (out != .series) return "polars gives a column, module another shape";
        return cmpSeries(a, vj.array.items, dt, out.series, tol);
    }
    return error.BadVector;
}

// ── the replay ──────────────────────────────────────────────────────────────

fn skipReason(c: J, name: []const u8) ?[]const u8 {
    if (jbool(c, "na", false)) return "engine has no equivalent (na)";
    for (skipped) |s| if (eq(u8, s.name, name)) return s.why;
    return null;
}

fn knownIndex(id: []const u8) ?usize {
    for (known, 0..) |k, i| if (eq(u8, k.id, id)) return i;
    return null;
}

/// null = the module answers as polars does; else what differs.
fn replay(a: Allocator, c: J, name: []const u8, input: []const u8) !?[]const u8 {
    const inj = c.object.get("in").?.array.items;
    const tyj = c.object.get("in_types").?.array.items;
    const frames = try a.alloc(Frame, inj.len);
    for (frames, inj, tyj) |*f, fj, tj| f.* = try buildFrame(a, fj, tj);
    var ctx: Ctx = .{ .a = a, .c = c, .name = name, .input = input, .frames = frames };
    const want_error = jbool(c, "error", false);
    const out = runOp(&ctx) catch |e| {
        if (e == error.Unmapped or e == error.BadVector) return e;
        if (want_error) return null;
        return try a.print("module error {s}", .{@errorName(e)});
    };
    if (want_error) return try a.print("polars refuses ({s}), module answers", .{if (c.object.get("msg")) |m| m.string else "error"});
    return compareOut(&ctx, out);
}

test "oracle_nan: the comparison tells null from NaN, a wrong cell, a wrong dtype and a wrong width" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nan = std.math.nan(f64);
    try testing.expect(matchCell(.{ .string = "NaN" }, "Float64", .{ .float = nan }, false));
    try testing.expect(!matchCell(.{ .string = "NaN" }, "Float64", .null, false));
    try testing.expect(!matchCell(.null, "Float64", .{ .float = nan }, false));
    try testing.expect(matchCell(.{ .string = "NaN" }, "", .{ .float = nan }, false));
    try testing.expect(!matchCell(.{ .string = "NaN" }, "String", .{ .float = nan }, false));
    try testing.expect(matchCell(.{ .string = "NaN" }, "String", .{ .text = "NaN" }, false));
    try testing.expect(!matchCell(.{ .float = 1.0 }, "Float64", .{ .float = 1.0 + 1e-9 }, true));
    try testing.expect(matchCell(.{ .float = 1.0 }, "Float64", .{ .float = 1.0 + 1e-14 }, true));
    try testing.expect(!matchCell(.{ .float = 1.0 }, "Float64", .{ .float = 1.0 + 1e-14 }, false));
    try testing.expect(dtypeOk("UInt32", .int) and !dtypeOk("Int64", .float) and !dtypeOk("Float64", .int) and !dtypeOk("String", .bool));
    const w = [_]J{ .{ .float = 1.0 }, .null };
    const bad_value = [_]Value{ .{ .float = 1.0 }, .{ .float = nan } };
    const good = [_]Value{ .{ .float = 1.0 }, .null };
    try testing.expect((try cmpSeries(a, &w, "Float64", .{ .ty = .float, .cells = &bad_value }, false)) != null);
    try testing.expect((try cmpSeries(a, &w, "Float64", .{ .ty = .float, .cells = &good }, false)) == null);
    try testing.expect((try cmpSeries(a, &w, "Float64", .{ .ty = .int, .cells = &good }, false)) != null);
    try testing.expect((try cmpSeries(a, &w, "Float64", .{ .ty = .float, .cells = good[0..1] }, false)) != null);
}

test "oracle_nan: polars vectors through the current API" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const root = try std.json.parseFromSliceLeaky(J, arena.allocator(), vectors, .{});
    const cases = root.object.get("cases").?.array.items;
    const hit = try arena.allocator().alloc(bool, known.len);
    @memset(hit, false);
    var total: usize = 0;
    var passed: usize = 0;
    var known_n: usize = 0;
    var skipped_n: usize = 0;
    var bad: usize = 0;
    var group_tally: [8][4]usize = undefined; // per group: _, passed, known, skipped
    for (&group_tally) |*row| row.* = .{ 0, 0, 0, 0 };
    const group_names = [_][]const u8{ "A", "B", "C", "D", "E", "F", "G", "IO" };
    for (cases) |c| {
        if (!eq(u8, jstr(c, "engine"), "polars")) continue;
        total += 1;
        const id = jstr(c, "id");
        // "<group>-<name>[-<input>]-pl"
        var it = std.mem.splitScalar(u8, id, '-');
        const grp = it.next().?;
        const name = it.next().?;
        const input = if (it.next()) |p| (if (eq(u8, p, "pl")) "" else p) else "";
        var gi: usize = 0;
        while (!eq(u8, group_names[gi], grp)) gi += 1;
        if (skipReason(c, name) != null) {
            skipped_n += 1;
            group_tally[gi][3] += 1;
            continue;
        }
        var case_arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer case_arena.deinit();
        const ca = case_arena.allocator();
        const why = replay(ca, c, name, input) catch |e| {
            bad += 1;
            std.debug.print("NANORACLE {s}: not wired in the replay ({s})\n", .{ id, @errorName(e) });
            continue;
        };
        const k = knownIndex(id);
        if (why) |w| {
            if (k) |i| {
                hit[i] = true;
                known_n += 1;
                group_tally[gi][2] += 1;
            } else {
                bad += 1;
                std.debug.print("NANORACLE {s} :: {s}\n", .{ id, w });
            }
        } else {
            passed += 1;
            group_tally[gi][1] += 1;
            if (k) |i| {
                hit[i] = true;
                bad += 1;
                std.debug.print("NANORACLE stale known entry (now matches polars): {s}\n", .{known[i].id});
            }
        }
    }
    for (known, hit) |k, h| {
        if (!h) {
            bad += 1;
            std.debug.print("NANORACLE known entry without a polars case or skipped: {s}\n", .{k.id});
        }
    }
    // A passing test writes nothing to stderr (modtest and CI fail on it); the counts are printed on a failure
    // or when DF_ORACLE_NAN_SUMMARY is set.
    if (bad != 0 or testkit.getEnv("DF_ORACLE_NAN_SUMMARY") != null) {
        for (group_names, group_tally) |g, t| {
            std.debug.print("NANORACLE group {s}: compared {d} (passed {d}, known {d}), skipped {d}\n", .{ g, t[1] + t[2], t[1], t[2], t[3] });
        }
        std.debug.print("NANORACLE cases={d} compared={d} passed={d} known={d} skipped={d}\n", .{ total, passed + known_n, passed, known_n, skipped_n });
    }
    try testing.expectEqual(total, passed + known_n + skipped_n + bad);
    try testing.expectEqual(@as(usize, 0), bad);
}
