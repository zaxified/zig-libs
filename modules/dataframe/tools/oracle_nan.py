#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Black-box oracle for the NaN / null semantics switch of dataframe (2026-11-29): what polars 2.1.0
and pandas 3.1.0 answer for every behaviour where "is NaN missing?" matters, frozen into
src/oracle_nan_vectors.json. polars is the reference (missing = null only, NaN is a float value);
pandas has only NaN as a missing float, so its side is what `nan_is_missing = true` must reproduce.
No line of dataframe is consulted: the expected values are what the engines answer.

    python tools/oracle_nan.py src/oracle_nan_vectors.json      (see tools/README.md)

File: {"meta": {...}, "cases": [case]}. One case = {id, group, module, engine, op, in, expect, error [, msg, na, note]}.
  id       "<group>-<name>[-<input>]-pl|-pd"
  group    "A".."G" (inventory.md table 5) or "IO"
  module   the dataframe verb / Expr arm the case will test (root.zig names)
  engine   "polars" | "pandas"
  in       the input frame(s): [ {column: values} ] (a list, one dict per frame) with the dtype tags in "in_types"
  expect   the answer, one of
             {"value": v}                               a scalar
             {"dtype": d, "values": [v...] [, "index": [...]]}   a Series
             {"columns": [...], "dtypes": [...], "data": [[v...] per column] [, "index": [...]]}   a frame
             {"text": "..."}                            written text
  "error": true  the engine raised; that IS the answer ("msg": exception class and start of its text)
  "na": true     the engine has no equivalent (expect is null)
A value is a JSON number, null (polars None / pandas NA), "NaN", "inf" or "-inf" (the strings), a string, a bool, a list.
pandas cannot hold a null next to a NaN in a float64 column: the same input list is built with None -> NaN there.
"""
import io
import json
import math
import sys
import warnings
from collections import Counter

import numpy as np
import pandas as pd
import polars as pl

warnings.simplefilter("ignore")
nan = float("nan")
inf = float("inf")
cases = []
problems = []
EXC = (Exception, pl.exceptions.PanicException)
HARNESS = (NameError, SyntaxError, UnboundLocalError)


def enc(v):
    if v is None or v is pd.NA or v is pd.NaT:
        return None
    if isinstance(v, (bool, np.bool_)):
        return bool(v)
    if isinstance(v, (int, np.integer)):
        return int(v)
    if isinstance(v, (float, np.floating)):
        v = float(v)
        if math.isnan(v):
            return "NaN"
        if math.isinf(v):
            return "inf" if v > 0 else "-inf"
        return v
    if isinstance(v, dict):
        return {str(k): enc(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [enc(x) for x in v]
    if isinstance(v, np.ndarray):
        return [enc(x) for x in v.tolist()]
    if isinstance(v, (pl.Series, pd.Series)):
        return [enc(x) for x in v.to_list()]
    return str(v)


def kind_of(vals):
    if any(isinstance(v, float) for v in vals):
        return "f"
    if any(isinstance(v, str) for v in vals):
        return "s"
    if any(isinstance(v, bool) for v in vals):
        return "b"
    if any(isinstance(v, int) for v in vals):
        return "i"
    return "f"


PL_T = {"f": pl.Float64, "f32": pl.Float32, "i": pl.Int64, "s": pl.String, "b": pl.Boolean}


def mk_pl(cols):
    s = []
    for n, spec in cols.items():
        vals, k = spec if isinstance(spec, tuple) else (spec, kind_of(spec))
        if k == "list":
            s.append(pl.Series(n, vals, dtype=pl.List(pl.Float64)))
        else:
            s.append(pl.Series(n, vals, dtype=PL_T[k]))
    return pl.DataFrame(s)


def mk_pd(cols):
    d = {}
    for n, spec in cols.items():
        vals, k = spec if isinstance(spec, tuple) else (spec, kind_of(spec))
        has_none = any(v is None for v in vals)
        if k == "f":
            d[n] = pd.Series([nan if v is None else v for v in vals], dtype="float64")
        elif k == "f32":
            d[n] = pd.Series([nan if v is None else v for v in vals], dtype="float32")
        elif k == "i":
            d[n] = pd.Series(vals, dtype="Int64" if has_none else "int64")
        elif k == "b":
            d[n] = pd.Series(vals, dtype="boolean" if has_none else "bool")
        elif k == "s":
            d[n] = pd.Series(vals, dtype="str")
        else:
            raise NameError("pandas has no list column")
    return pd.DataFrame(d)


def cols_in(cols):
    out = {}
    types = {}
    for n, spec in cols.items():
        vals, k = spec if isinstance(spec, tuple) else (spec, kind_of(spec))
        out[n] = enc(vals)
        types[n] = k
    return out, types


def res(x):
    if isinstance(x, pl.Series):
        return {"dtype": str(x.dtype), "values": enc(x.to_list())}
    if isinstance(x, pl.DataFrame):
        return {"columns": list(x.columns), "dtypes": [str(t) for t in x.dtypes],
                "data": [enc(x[c].to_list()) for c in x.columns]}
    if isinstance(x, pd.Series):
        r = {"dtype": str(x.dtype), "values": enc(x.to_list())}
        if not isinstance(x.index, pd.RangeIndex):
            r["index"] = enc(x.index.to_list())
        return r
    if isinstance(x, pd.DataFrame):
        r = {"columns": [str(c) for c in x.columns], "dtypes": [str(t) for t in x.dtypes],
             "data": [enc(x.iloc[:, i].to_list()) for i in range(x.shape[1])]}
        if not isinstance(x.index, pd.RangeIndex):
            r["index"] = enc(x.index.to_list())
        return r
    if isinstance(x, str) and False:
        return {"text": x}
    if isinstance(x, (list, tuple, np.ndarray)):
        return {"values": enc(list(x))}
    return {"value": enc(x), "pytype": type(x).__name__}


def unorder(r):
    """Sort the rows of a frame result (an engine's group/count order is not part of the answer)."""
    if "data" in r and r["data"]:
        rows = sorted(zip(*r["data"]), key=lambda t: json.dumps(t))
        r["data"] = [list(c) for c in zip(*rows)]
    return r


def case(id, group, module, op, data, plf, pdf="same", unordered=False, note=None, text=False):
    frames = data if isinstance(data, list) else [data]
    inp = [cols_in(f)[0] for f in frames]
    types = [cols_in(f)[1] for f in frames]
    for eng, fn, mk in (("polars", plf, mk_pl), ("pandas", plf if pdf == "same" else pdf, mk_pd)):
        sfx = "pl" if eng == "polars" else "pd"
        c = {"id": f"{id}-{sfx}", "group": group, "module": module, "engine": eng, "op": op,
             "in": inp, "in_types": types}
        if note:
            c["note"] = note
        if fn is None:
            c.update({"expect": None, "error": False, "na": True})
            cases.append(c)
            continue
        try:
            out = fn(*[mk(f) for f in frames])
            r = {"text": out} if text else res(out)
            if unordered:
                r = unorder(r)
            c.update({"expect": r, "error": False})
        except HARNESS as e:
            problems.append(f"{c['id']}: HARNESS {type(e).__name__}: {e}")
            c.update({"expect": None, "error": True, "msg": "harness"})
        except EXC as e:  # noqa: BLE001 - the engine's refusal is the answer
            c.update({"expect": None, "error": True, "msg": f"{type(e).__name__}: {str(e)[:80]}".replace("\n", " ")})
        cases.append(c)


COLS = {"mixed": [1.0, nan, None, 3.0], "allnan": [nan, nan, nan], "allnull": [None, None, None],
        "nannull": [nan, None, nan, None], "plain": [1.0, 2.0, 3.0, 4.0], "nanonly": [1.0, nan, 2.0, 3.0],
        "nullonly": [1.0, None, 2.0, 3.0]}
S = "same"

# A) reductions --------------------------------------------------------------------------------
A_OPS = [
    ("sum", "aggregate.sum", lambda d: d["x"].sum(), S),
    ("mean", "aggregate.mean", lambda d: d["x"].mean(), S),
    ("min", "aggregate.min", lambda d: d["x"].min(), S),
    ("max", "aggregate.max", lambda d: d["x"].max(), S),
    ("std", "aggregate.std", lambda d: d["x"].std(), S),
    ("var", "aggregate.var", lambda d: d["x"].var(), S),
    ("median", "aggregate.median", lambda d: d["x"].median(), S),
    ("quantile05", "aggregate.quantile", lambda d: d["x"].quantile(0.5), S),
    ("count", "aggregate.count", lambda d: d["x"].count(), S),
    ("n_unique", "nUnique", lambda d: d["x"].n_unique(), lambda d: d["x"].nunique()),
    ("first", "aggregate.first", lambda d: d["x"].first(), lambda d: d["x"].iloc[0]),
    ("last", "aggregate.last", lambda d: d["x"].last(), lambda d: d["x"].iloc[-1]),
    ("arg_min", "aggregate.arg_min", lambda d: d["x"].arg_min(), lambda d: d["x"].idxmin()),
    ("arg_max", "aggregate.arg_max", lambda d: d["x"].arg_max(), lambda d: d["x"].idxmax()),
    ("product", "aggregate.product", lambda d: d["x"].product(), lambda d: d["x"].prod()),
    ("cum_sum", "cumsum", lambda d: d["x"].cum_sum(), lambda d: d["x"].cumsum()),
    ("cum_max", "cumsum", lambda d: d["x"].cum_max(), lambda d: d["x"].cummax()),
    ("rolling_mean2", "rolling", lambda d: d["x"].rolling_mean(2), lambda d: d["x"].rolling(2).mean()),
    ("rolling_sum2", "rolling", lambda d: d["x"].rolling_sum(2), lambda d: d["x"].rolling(2).sum()),
    ("ewm_mean", "window.ewm", lambda d: d["x"].ewm_mean(alpha=0.5), lambda d: d["x"].ewm(alpha=0.5).mean()),
    ("value_counts", "valueCounts", lambda d: d["x"].value_counts(), lambda d: d["x"].value_counts()),
    ("describe", "describe", lambda d: d["x"].describe(), lambda d: d["x"].describe()),
    ("nunique_dropna_false", "nUnique", None, lambda d: d["x"].nunique(dropna=False)),
    ("sum_skipna_false", "aggregate.sum", None, lambda d: d["x"].sum(skipna=False)),
    ("mean_skipna_false", "aggregate.mean", None, lambda d: d["x"].mean(skipna=False)),
    ("min_skipna_false", "aggregate.min", None, lambda d: d["x"].min(skipna=False)),
    ("max_skipna_false", "aggregate.max", None, lambda d: d["x"].max(skipna=False)),
    ("std_skipna_false", "aggregate.std", None, lambda d: d["x"].std(skipna=False)),
    ("median_skipna_false", "aggregate.median", None, lambda d: d["x"].median(skipna=False)),
    ("value_counts_dropna_false", "valueCounts", None, lambda d: d["x"].value_counts(dropna=False)),
    ("count_with_len", "aggregate.count", lambda d: d["x"].len(), lambda d: len(d["x"])),
    ("nan_max_null_skip", "nanExtreme", lambda d: d["x"].fill_nan(None).max(), None),
]
for name, mod, plf, pdf in A_OPS:
    for cn, vals in COLS.items():
        if name in ("describe", "value_counts", "value_counts_dropna_false") and cn in ("plain", "allnull"):
            pass
        case(f"A-{name}-{cn}", "A", mod, name, {"x": vals}, plf, pdf, unordered=name.startswith("value_counts"))

AB = {"a": [1.0, nan, None, 3.0, 5.0], "b": [2.0, 4.0, 6.0, nan, 10.0]}
AB2 = {"c": [nan, None, 1.0, nan, None], "e": [None, nan, nan, 2.0, None]}
for tag, cols, x, y in (("ab", AB, "a", "b"), ("ce", AB2, "c", "e")):
    case(f"A-corr-{tag}", "A", "corr", "corr", cols,
         lambda d, x=x, y=y: d.select(pl.corr(x, y)).item(), lambda d, x=x, y=y: d[x].corr(d[y]))
    case(f"A-cov-{tag}", "A", "cov", "cov", cols,
         lambda d, x=x, y=y: d.select(pl.cov(x, y)).item(), lambda d, x=x, y=y: d[x].cov(d[y]))
    for h, plh, pdh in (("sum", lambda d, x=x, y=y: d.select(pl.sum_horizontal(x, y)).to_series(), lambda d, x=x, y=y: d[[x, y]].sum(axis=1)),
                        ("min", lambda d, x=x, y=y: d.select(pl.min_horizontal(x, y)).to_series(), lambda d, x=x, y=y: d[[x, y]].min(axis=1)),
                        ("max", lambda d, x=x, y=y: d.select(pl.max_horizontal(x, y)).to_series(), lambda d, x=x, y=y: d[[x, y]].max(axis=1)),
                        ("mean", lambda d, x=x, y=y: d.select(pl.mean_horizontal(x, y)).to_series(), lambda d, x=x, y=y: d[[x, y]].mean(axis=1)),
                        ("sum_skipna_false", None, lambda d, x=x, y=y: d[[x, y]].sum(axis=1, skipna=False)),
                        ("count_notnull", lambda d, x=x, y=y: d.select(pl.sum_horizontal(pl.col(x).is_not_null(), pl.col(y).is_not_null())).to_series(),
                         lambda d, x=x, y=y: d[[x, y]].count(axis=1))):
        case(f"A-hz_{h}-{tag}", "A", "horizontal", f"horizontal_{h}", cols, plh, pdh)
    case(f"A-corr_matrix-{tag}", "A", "corr", "corr_frame", cols, lambda d: d.corr(), lambda d: d.corr())

LST = {"l": ([[1.0, nan, None, 3.0], [nan], [None, None], [], [nan, None], [2.0, 5.0]], "list")}
for nm in ("sum", "max", "min", "mean", "std", "median", "n_unique", "arg_max", "arg_min", "first", "last", "len"):
    case(f"A-list_{nm}", "A", f"Expr.list_{nm}", f"list.{nm}", LST,
         lambda d, nm=nm: d.select(getattr(pl.col("l").list, nm)()).to_series(), None)
case("A-list_count_matches_nan", "A", "Expr.list_count", "list.count_matches", LST,
     lambda d: d.select(pl.col("l").list.count_matches(nan)).to_series(), None)
case("A-hist", "A", "hist", "hist", {"x": COLS["mixed"]}, lambda d: d["x"].hist(bin_count=2), None)
case("A-cum_count", "A", "Expr.cum_count", "cum_count", {"x": COLS["mixed"]},
     lambda d: d["x"].cum_count(), lambda d: d["x"].expanding().count())
case("A-mode", "A", "aggregate.mode", "mode", {"x": [1.0, nan, nan, None, None, 2.0]}, lambda d: d["x"].mode().sort(), lambda d: d["x"].mode())
case("A-agg_sum_group_all_nan", "A", "aggregate", "group_by.sum",
     {"k": [1, 1, 2, 2, 3, 3], "v": [nan, nan, None, None, nan, None]},
     lambda d: d.group_by("k", maintain_order=True).agg(pl.col("v").sum()),
     lambda d: d.groupby("k", sort=False).agg(v=("v", "sum")).reset_index() if hasattr(d, "groupby") else d.groupby("k", sort=False)["v"].sum().reset_index())
case("A-agg_min_count", "A", "aggregate.min_count", "group_by.sum_min_count",
     {"k": [1, 1, 2, 2], "v": [nan, 1.0, None, None]}, None,
     lambda d: d.groupby("k", sort=False)["v"].sum(min_count=1).reset_index())

# B) is it missing? ----------------------------------------------------------------------------
for cn in ("mixed", "nannull", "nanonly", "nullonly", "allnan", "allnull"):
    v = COLS[cn]
    for name, mod, plf, pdf in (
        ("is_null", "Expr.is_null", lambda d: d["x"].is_null(), lambda d: d["x"].isna()),
        ("is_not_null", "Expr.not_null", lambda d: d["x"].is_not_null(), lambda d: d["x"].notna()),
        ("null_count", "nullCount", lambda d: d["x"].null_count(), lambda d: int(d["x"].isna().sum())),
        ("is_nan", "Expr.is_nan", lambda d: d["x"].is_nan(), lambda d: pd.Series(np.isnan(d["x"].to_numpy()))),
        ("is_not_nan", "Expr.is_not_nan", lambda d: d["x"].is_not_nan(), lambda d: pd.Series(~np.isnan(d["x"].to_numpy()))),
        ("is_finite", "Expr.is_finite", lambda d: d["x"].is_finite(), lambda d: pd.Series(np.isfinite(d["x"].to_numpy()))),
        ("filter_gt1", "filter", lambda d: d.filter(pl.col("x") > 1)["x"], lambda d: d[d["x"] > 1]["x"]),
        ("filter_lt3", "filter", lambda d: d.filter(pl.col("x") < 3)["x"], lambda d: d[d["x"] < 3]["x"]),
        ("filter_eq_nan", "filter", lambda d: d.filter(pl.col("x") == nan)["x"], lambda d: d[d["x"] == nan]["x"]),
        ("filter_is_null", "filter", lambda d: d.filter(pl.col("x").is_null())["x"], lambda d: d[d["x"].isna()]["x"]),
        ("filter_not_null", "filter", lambda d: d.filter(pl.col("x").is_not_null())["x"], lambda d: d[d["x"].notna()]["x"]),
        ("filter_ne1", "filter", lambda d: d.filter(pl.col("x") != 1)["x"], lambda d: d[d["x"] != 1]["x"]),
        ("first_valid", "firstValid", lambda d: d["x"].drop_nulls().first() if d["x"].drop_nulls().len() else None,
         lambda d: d["x"].first_valid_index()),
        ("last_valid", "lastValid", lambda d: d["x"].drop_nulls().last() if d["x"].drop_nulls().len() else None,
         lambda d: d["x"].last_valid_index()),
        ("has_nulls", "hasNulls", lambda d: d["x"].null_count() > 0, lambda d: bool(d["x"].isna().any())),
    ):
        case(f"B-{name}-{cn}", "B", mod, name, {"x": v}, plf, pdf)
EQ1 = {"f": [1.0, nan, None, 3.0], "g": [1.0, None, nan, 3.0]}
EQ2 = {"f": [1.0, nan, None, 3.0], "g": [nan, nan, None, None]}
for tag, cols in (("g1", EQ1), ("g2", EQ2)):
    case(f"B-eq_missing-{tag}", "B", "Expr.eq_missing", "eq_missing", cols,
         lambda d: d.select(pl.col("f").eq_missing(pl.col("g"))).to_series(), None)
    case(f"B-ne_missing-{tag}", "B", "Expr.ne_missing", "ne_missing", cols,
         lambda d: d.select(pl.col("f").ne_missing(pl.col("g"))).to_series(), None)
    case(f"B-eq-{tag}", "B", "Expr.eq", "eq", cols, lambda d: d["f"] == d["g"], lambda d: d["f"] == d["g"])
    case(f"B-equals-{tag}", "B", "equals", "equals", cols,
         lambda d: d["f"].equals(d["g"]), lambda d: d["f"].equals(d["g"]))
    case(f"B-frame_equals-{tag}", "B", "equals", "frame equals (null_equal)", cols,
         lambda d: d.select("f").equals(d.select(pl.col("f").alias("f"))), lambda d: d[["f"]].equals(d[["f"]].copy()))
case("B-null_count_frame", "B", "nullCount", "frame null_count", {"a": [1.0, nan, None], "b": [nan, nan, 1.0]},
     lambda d: d.null_count(), lambda d: d.isna().sum())
case("B-describe_null_count", "B", "describe", "describe null_count row", {"a": [1.0, nan, None, 3.0]},
     lambda d: d.describe(), lambda d: d.describe(include="all"))

# C) fills -------------------------------------------------------------------------------------
for cn in ("mixed", "nannull", "nanonly", "nullonly", "allnan", "allnull"):
    v = COLS[cn]
    for name, mod, plf, pdf in (
        ("fill_null0", "fillna", lambda d: d["x"].fill_null(0), lambda d: d["x"].fillna(0)),
        ("fill_nan0", "Expr.fill_nan", lambda d: d["x"].fill_nan(0), lambda d: d["x"].fillna(0)),
        ("fill_nan_none", "Expr.fill_nan", lambda d: d["x"].fill_nan(None), None),
        ("ffill", "fillNull.forward", lambda d: d["x"].fill_null(strategy="forward"), lambda d: d["x"].ffill()),
        ("bfill", "fillNull.backward", lambda d: d["x"].fill_null(strategy="backward"), lambda d: d["x"].bfill()),
        ("ffill_limit1", "fillNull.forward", lambda d: d["x"].fill_null(strategy="forward", limit=1), lambda d: d["x"].ffill(limit=1)),
        ("fill_null_mean", "fillNull.mean", lambda d: d["x"].fill_null(strategy="mean"), lambda d: d["x"].fillna(d["x"].mean())),
        ("fill_null_max", "fillNull.max", lambda d: d["x"].fill_null(strategy="max"), lambda d: d["x"].fillna(d["x"].max())),
        ("fill_null_min", "fillNull.min", lambda d: d["x"].fill_null(strategy="min"), lambda d: d["x"].fillna(d["x"].min())),
        ("fill_null_zero", "fillNull.zero", lambda d: d["x"].fill_null(strategy="zero"), lambda d: d["x"].fillna(0)),
        ("interpolate", "interpolate", lambda d: d["x"].interpolate(), lambda d: d["x"].interpolate()),
        ("shift1_fill0", "window.shift", lambda d: d["x"].shift(1, fill_value=0), lambda d: d["x"].shift(1, fill_value=0)),
        ("shift1", "window.shift", lambda d: d["x"].shift(1), lambda d: d["x"].shift(1)),
        ("diff", "diff", lambda d: d["x"].diff(), lambda d: d["x"].diff()),
        ("pct_change", "pctChange", lambda d: d["x"].pct_change(), lambda d: d["x"].pct_change()),
    ):
        case(f"C-{name}-{cn}", "C", mod, name, {"x": v}, plf, pdf)
CE = {"f": [1.0, nan, None, 3.0, nan, None], "g": [10.0, 20.0, 30.0, nan, None, None]}
case("C-coalesce_fg", "C", "Expr.coalesce", "coalesce(f, g)", CE,
     lambda d: d.select(pl.coalesce("f", "g")).to_series(), lambda d: d["f"].fillna(d["g"]))
case("C-coalesce_fg_lit", "C", "Expr.coalesce", "coalesce(f, g, 0)", CE,
     lambda d: d.select(pl.coalesce("f", "g", pl.lit(0.0))).to_series(), lambda d: d["f"].fillna(d["g"]).fillna(0.0))
case("C-combine_first", "C", "combineFirst", "combine_first", CE, None, lambda d: d["f"].combine_first(d["g"]))
case("C-update", "C", "update", "update", CE, lambda d: d.select(pl.col("f").alias("f")).update(d.select(pl.col("g").alias("f"))),
     lambda d: d[["f"]].copy().assign().pipe(lambda z: (z.update(d[["g"]].rename(columns={"g": "f"})), z)[1]))
case("C-fill_null_column", "C", "fillna", "fill_null(column)", CE, lambda d: d["f"].fill_null(d["g"]), lambda d: d["f"].fillna(d["g"]))
case("C-arith_fill_value", "C", "arith", "add(fill_value=0)", CE, None, lambda d: d["f"].add(d["g"], fill_value=0))
case("C-when_is_null_then", "C", "Expr.when", "when(is_null).then(0)", CE,
     lambda d: d.select(pl.when(pl.col("f").is_null()).then(0.0).otherwise(pl.col("f"))).to_series(),
     lambda d: d["f"].where(d["f"].notna(), 0.0))
case("C-fillna_frame", "C", "fillna", "frame fill_null(0)", CE, lambda d: d.fill_null(0), lambda d: d.fillna(0))
case("C-fillna_frame_nan", "C", "fillna", "frame fill_nan(0)", CE, lambda d: d.fill_nan(0), lambda d: d.fillna(0))
case("C-fillna_value_inf", "C", "fillna", "fill_null(inf)", CE, lambda d: d["f"].fill_null(inf), lambda d: d["f"].fillna(inf))
case("C-interp_nan_inside", "C", "interpolate", "interpolate(1,NaN,3 / 1,null,3)", {"x": [1.0, nan, 3.0, None, 5.0, nan, nan, 8.0]},
     lambda d: d["x"].interpolate(), lambda d: d["x"].interpolate())
case("C-fill_between_null_nan", "C", "fillNull", "ffill across NaN then null", {"x": [1.0, nan, None, None, 4.0]},
     lambda d: d["x"].fill_null(strategy="forward"), lambda d: d["x"].ffill())

# D) dropna ------------------------------------------------------------------------------------
for cn in ("mixed", "nannull", "nanonly", "nullonly", "allnan", "allnull"):
    v = COLS[cn]
    case(f"D-drop_nulls-{cn}", "D", "dropna", "drop_nulls", {"x": v}, lambda d: d["x"].drop_nulls(), lambda d: d["x"].dropna())
    case(f"D-drop_nans-{cn}", "D", "dropNans", "drop_nans", {"x": v}, lambda d: d["x"].drop_nans(), None)
DD = {"a": [1.0, nan, None, 3.0, nan], "b": [1.0, 2.0, 3.0, nan, None]}
case("D-frame_drop_nulls", "D", "dropna", "frame drop_nulls", DD, lambda d: d.drop_nulls(), lambda d: d.dropna())
case("D-frame_drop_nulls_subset", "D", "dropna", "frame drop_nulls(subset=a)", DD, lambda d: d.drop_nulls(subset="a"), lambda d: d.dropna(subset=["a"]))
case("D-frame_drop_nulls_all", "D", "dropna", "frame dropna(how=all)", DD,
     lambda d: d.filter(~pl.all_horizontal(pl.all().is_null())), lambda d: d.dropna(how="all"))
case("D-frame_drop_nans", "D", "dropNans", "frame drop_nans", DD, lambda d: d.filter(~pl.any_horizontal(pl.all().is_nan().fill_null(False))), None)
case("D-frame_drop_nans_native", "D", "dropNans", "DataFrame.drop_nans", DD, lambda d: d.drop_nans(), None)

# E) keys --------------------------------------------------------------------------------------
K = {"k": [1.0, nan, None, nan, 1.0, None], "v": [1, 2, 3, 4, 5, 6]}
case("E-group_by_sum", "E", "aggregate", "group_by(k).agg(sum v)", K,
     lambda d: d.group_by("k", maintain_order=True).agg(pl.col("v").sum(), pl.len().alias("n")),
     lambda d: d.groupby("k", sort=False).agg(v=("v", "sum"), n=("v", "size")).reset_index())
case("E-group_by_sum_dropna_false", "E", "aggregate", "group_by(k, dropna=False)", K, None,
     lambda d: d.groupby("k", sort=False, dropna=False).agg(v=("v", "sum"), n=("v", "size")).reset_index())
case("E-group_by_count_nan_vals", "E", "aggregate", "group_by(k).agg(count of nan values)",
     {"k": [1, 1, 2, 2], "v": [nan, 1.0, None, nan]},
     lambda d: d.group_by("k", maintain_order=True).agg(pl.col("v").count().alias("c"), pl.col("v").null_count().alias("nc"), pl.col("v").sum().alias("s"), pl.col("v").mean().alias("m")),
     lambda d: d.groupby("k", sort=False).agg(c=("v", "count"), s=("v", "sum"), m=("v", "mean")).reset_index())
case("E-unique", "E", "distinct", "unique", K, lambda d: d["k"].unique(maintain_order=True), lambda d: d["k"].drop_duplicates())
case("E-n_unique_key", "E", "nUnique", "n_unique", K, lambda d: d["k"].n_unique(), lambda d: d["k"].nunique())
case("E-n_unique_key_dropna_false", "E", "nUnique", "nunique(dropna=False)", K, None, lambda d: d["k"].nunique(dropna=False))
case("E-distinct_frame", "E", "distinct", "frame unique(subset=k)", K,
     lambda d: d.unique(subset="k", keep="first", maintain_order=True), lambda d: d.drop_duplicates(subset=["k"]))
case("E-is_duplicated", "E", "duplicateMask", "is_duplicated", K, lambda d: d["k"].is_duplicated(), lambda d: d["k"].duplicated(keep=False))
case("E-factorize", "E", "factorize", "factorize / rank dense", K, lambda d: d["k"].rank("dense"), lambda d: pd.Series(pd.factorize(d["k"])[0]))
case("E-value_counts_key", "E", "valueCounts", "value_counts", K, lambda d: d["k"].value_counts(), lambda d: d["k"].value_counts(dropna=False), unordered=True)
LJ = {"k": [1.0, nan, None, 2.0], "l": [1, 2, 3, 4]}
RJ = {"k": [nan, None, 1.0, 3.0], "r": [10, 20, 30, 40]}
for how in ("inner", "left", "full"):
    case(f"E-join_{how}", "E", "join", f"join(on=k, {how})", [LJ, RJ],
         lambda l, r, how=how: l.join(r, on="k", how=how, maintain_order="left").sort("l", "r", nulls_last=True) if how != "full" else l.join(r, on="k", how="full", coalesce=True),
         lambda l, r, how=how: l.merge(r, on="k", how="outer" if how == "full" else how).sort_values(["l", "r"], na_position="last").reset_index(drop=True))
    case(f"E-join_{how}_nulls_equal", "E", "join", f"join(on=k, {how}, nulls_equal=True)", [LJ, RJ],
         lambda l, r, how=how: l.join(r, on="k", how=how, nulls_equal=True, coalesce=True) if how == "full" else l.join(r, on="k", how=how, nulls_equal=True, maintain_order="left"), None)
case("E-join_validate_unique", "E", "join", "join(validate=1:1) with NaN dupes", [{"k": [nan, nan, 1.0]}, {"k": [1.0, 2.0]}],
     lambda l, r: l.join(r, on="k", how="inner", validate="1:1"),
     lambda l, r: l.merge(r, on="k", how="inner", validate="1:1"))
for tag, vals in (("nan", [nan]), ("one_nan", [1.0, nan]), ("none", [None]), ("one", [1.0])):
    case(f"E-is_in_{tag}", "E", "Expr.is_in", f"is_in({tag})", K,
         lambda d, vals=vals: d["k"].is_in(pl.Series(vals, dtype=pl.Float64)), lambda d, vals=vals: d["k"].isin(vals))
case("E-replace_nan0", "E", "replace", "replace(NaN -> 0)", K, lambda d: d["k"].replace(nan, 0.0), lambda d: d["k"].replace(nan, 0.0))
case("E-replace_none0", "E", "replace", "replace(null -> 0)", K, lambda d: d["k"].replace(None, 0.0), lambda d: d["k"].replace(np.nan, 0.0))
case("E-replace_strict_nan", "E", "replaceStrict", "replace_strict({NaN: 9, 1: 8})", {"k": [1.0, nan, 1.0, nan]},
     lambda d: d["k"].replace_strict({nan: 9.0, 1.0: 8.0}), lambda d: d["k"].map({nan: 9.0, 1.0: 8.0}))
case("E-replace_strict_nan_null", "E", "replaceStrict", "replace_strict on null+NaN, default=-1", K,
     lambda d: d["k"].replace_strict({nan: 9.0, 1.0: 8.0}, default=-1.0), lambda d: d["k"].map({nan: 9.0, 1.0: 8.0}))
case("E-index_of_nan", "E", "indexOf", "index_of(NaN)", K, lambda d: d["k"].index_of(nan), lambda d: d["k"].tolist().index(nan) if False else (int(np.argmax(np.isnan(d["k"].to_numpy()))) if np.isnan(d["k"].to_numpy()).any() else None))
case("E-index_of_null", "E", "indexOf", "index_of(null)", K, lambda d: d["k"].index_of(None), None)
PV = {"i": [1, 1, 2, 2], "c": [nan, 1.0, None, nan], "v": [10, 20, 30, 40]}
case("E-pivot_nan_key", "E", "pivot", "pivot(on=c with NaN and null)", PV,
     lambda d: d.pivot(on="c", index="i", values="v", aggregate_function="first"),
     lambda d: d.pivot(index="i", columns="c", values="v").reset_index())
PV2 = {"i": [1, 1, 2, 2], "c": [nan, 1.0, None, 2.0], "v": [10, 20, 30, 40]}
case("E-pivot_nan_null_keys_nodup", "E", "pivot", "pivot(on=c with NaN (row 1) and null (row 3))", PV2,
     lambda d: d.pivot(on="c", index="i", values="v", aggregate_function="first"),
     lambda d: d.pivot(index="i", columns="c", values="v").reset_index())
case("E-pivot_nan_key_sum", "E", "pivot", "pivot(on=c, sum, dupes)", PV,
     lambda d: d.pivot(on="c", index="i", values="v", aggregate_function="sum"),
     lambda d: d.pivot_table(index="i", columns="c", values="v", aggfunc="sum", dropna=False).reset_index())
case("E-dummies", "E", "dummies", "to_dummies / get_dummies", {"c": [1.0, nan, None, 1.0]},
     lambda d: d.to_dummies(), lambda d: pd.get_dummies(d, columns=["c"], dummy_na=True).astype(int))
case("E-dummies_nona", "E", "dummies", "get_dummies(dummy_na=False)", {"c": [1.0, nan, None, 1.0]},
     None, lambda d: pd.get_dummies(d, columns=["c"]).astype(int))
case("E-partition_by", "E", "partitionBy", "partition_by(k) group sizes", K,
     lambda d: pl.DataFrame({"n": [p.height for p in d.partition_by("k", maintain_order=True)]}), None)
case("E-ngroup", "E", "ngroup", "group_by.ngroup", K, None, lambda d: d.groupby("k", sort=False, dropna=False).ngroup())
case("E-over_sum", "E", "window", "sum().over(k)", K,
     lambda d: d.select(pl.col("v").sum().over("k")).to_series(), lambda d: d.groupby("k", dropna=False)["v"].transform("sum"))
case("E-list_unique", "E", "Expr.list_unique", "list.unique / n_unique", LST,
     lambda d: d.select(pl.col("l").list.n_unique()).to_series(), None)
case("E-cat_nan", "E", "dummies", "n_unique over (a, k) pair rows", {"a": [1, 1, 2, 2], "k": [nan, nan, None, None]},
     lambda d: d.select(pl.struct("a", "k").n_unique()).item(), lambda d: len(d.drop_duplicates()))
case("E-mode", "E", "aggregate.mode", "mode key", K, lambda d: d["k"].mode().sort(), lambda d: d["k"].mode())

# F) order -------------------------------------------------------------------------------------
for cn in ("mixed", "nannull", "nanonly"):
    v = COLS[cn]
    for desc in (False, True):
        for nl in (False, True):
            case(f"F-sort_{'desc' if desc else 'asc'}_nl{int(nl)}-{cn}", "F", "sort", f"sort(descending={desc}, nulls_last={nl})", {"x": v},
                 lambda d, desc=desc, nl=nl: d["x"].sort(descending=desc, nulls_last=nl),
                 lambda d, desc=desc, nl=nl: d["x"].sort_values(ascending=not desc, na_position="last" if nl else "first").reset_index(drop=True))
    for name, mod, plf, pdf in (
        ("rank_average", "window.rank", lambda d: d["x"].rank(), lambda d: d["x"].rank()),
        ("rank_min", "window.rank", lambda d: d["x"].rank("min"), lambda d: d["x"].rank(method="min")),
        ("rank_dense", "window.rank", lambda d: d["x"].rank("dense"), lambda d: d["x"].rank(method="dense")),
        ("rank_ordinal", "window.rank", lambda d: d["x"].rank("ordinal"), lambda d: d["x"].rank(method="first")),
        ("rank_na_top", "window.rank", None, lambda d: d["x"].rank(na_option="top")),
        ("rank_na_bottom", "window.rank", None, lambda d: d["x"].rank(na_option="bottom")),
        ("arg_sort", "argSort", lambda d: d["x"].arg_sort(), lambda d: d["x"].argsort()),
        ("arg_sort_desc_nl", "argSort", lambda d: d["x"].arg_sort(descending=True, nulls_last=True), lambda d: (-d["x"]).argsort()),
        ("top_k2", "topK", lambda d: d["x"].top_k(2), lambda d: d["x"].nlargest(2)),
        ("bottom_k2", "topK", lambda d: d["x"].bottom_k(2), lambda d: d["x"].nsmallest(2)),
        ("is_sorted", "isSorted", lambda d: d["x"].is_sorted(), lambda d: d["x"].is_monotonic_increasing),
        ("search_sorted_nan", "searchSorted", lambda d: d["x"].sort().search_sorted(nan), lambda d: int(d["x"].sort_values().searchsorted(nan))),
        ("cum_max_order", "cumsum", lambda d: d["x"].cum_max(), lambda d: d["x"].cummax()),
    ):
        case(f"F-{name}-{cn}", "F", mod, name, {"x": v}, plf, pdf)
    case(f"F-cut-{cn}", "F", "cut", "cut(breaks 1,2)", {"x": v},
         lambda d: d["x"].cut([1.0, 2.0]).cast(pl.String), lambda d: pd.cut(d["x"], [-inf, 1.0, 2.0, inf]).astype(str))
    case(f"F-qcut-{cn}", "F", "qcut", "qcut(2)", {"x": v},
         lambda d: d["x"].qcut([0.5]).cast(pl.String), lambda d: pd.qcut(d["x"], [0, 0.5, 1.0]).astype(str))
    case(f"F-hist-{cn}", "F", "hist", "hist(2 bins)", {"x": v}, lambda d: d["x"].hist(bin_count=2), None)
case("F-sort_by_frame", "F", "sort", "frame sort(by a, then b)", {"a": [nan, 1.0, None, nan, 1.0], "b": [1, 2, 3, 0, 1]},
     lambda d: d.sort("a", "b", nulls_last=True), lambda d: d.sort_values(["a", "b"], na_position="last").reset_index(drop=True))
case("F-join_asof", "F", "joinAsof", "join_asof NaN keys", [{"t": [1.0, nan, None, 3.0], "l": [1, 2, 3, 4]}, {"t": [0.5, 2.0, nan], "r": [10, 20, 30]}],
     lambda l, r: l.drop_nulls("t").sort("t").join_asof(r.sort("t"), on="t"),
     lambda l, r: pd.merge_asof(l.dropna(subset=["t"]).sort_values("t"), r.sort_values("t"), on="t"))
case("F-peaks", "F", "peaks", "peaks (pl arg_max neighbours)", {"x": [1.0, 3.0, nan, 2.0, 5.0, None, 1.0]}, None,
     lambda d: pd.Series(d["x"].to_numpy()).pipe(lambda s: ((s > s.shift(1)) & (s > s.shift(-1)))))
case("F-extreme_by", "F", "extremeBy", "max_by / min_by with NaN in by", {"x": [1, 2, 3, 4], "y": [1.0, nan, None, 0.5]},
     lambda d: d.select(pl.col("x").get(pl.col("y").arg_max()).alias("max_by"), pl.col("x").get(pl.col("y").arg_min()).alias("min_by")),
     lambda d: pd.DataFrame({"max_by": [d["x"][d["y"].idxmax()]], "min_by": [d["x"][d["y"].idxmin()]]}))
case("F-window_rank_over", "F", "window.rank", "rank().over(g)", {"g": [1, 1, 1, 2, 2], "x": [nan, 1.0, None, nan, nan]},
     lambda d: d.select(pl.col("x").rank().over("g")).to_series(), lambda d: d.groupby("g")["x"].rank())
case("F-nan_max_min", "F", "nanExtreme", "max/min with NaN", {"x": [1.0, nan, 3.0]},
     lambda d: d.select(pl.col("x").max().alias("mx"), pl.col("x").min().alias("mn")),
     lambda d: pd.DataFrame({"mx": [d["x"].max()], "mn": [d["x"].min()]}))

# G) element-wise ------------------------------------------------------------------------------
G_OPS = [
    ("add1", "Expr.add", lambda d: d["x"] + 1, S), ("mul0", "Expr.mul", lambda d: d["x"] * 0, S),
    ("sub1", "Expr.sub", lambda d: d["x"] - 1, S), ("div0", "Expr.div", lambda d: d["x"] / 0, S),
    ("floordiv1", "Expr.floordiv", lambda d: d["x"] // 1, S), ("mod2", "Expr.mod", lambda d: d["x"] % 2, S),
    ("neg", "Expr.neg", lambda d: -d["x"], S),
    ("lt1", "Expr.lt", lambda d: d["x"] < 1, S), ("gt1", "Expr.gt", lambda d: d["x"] > 1, S),
    ("le1", "Expr.le", lambda d: d["x"] <= 1, S), ("ge1", "Expr.ge", lambda d: d["x"] >= 1, S),
    ("eq_self", "Expr.eq", lambda d: d["x"] == d["x"], S), ("ne_self", "Expr.ne", lambda d: d["x"] != d["x"], S),
    ("eq_nan_lit", "Expr.eq", lambda d: d["x"] == nan, S), ("ne_nan_lit", "Expr.ne", lambda d: d["x"] != nan, S),
    ("ne1", "Expr.ne", lambda d: d["x"] != 1, S), ("gt_nan_lit", "Expr.gt", lambda d: d["x"] > nan, S),
    ("lt_inf", "Expr.lt", lambda d: d["x"] < inf, S),
    ("round0", "Expr.round", lambda d: d["x"].round(0), S), ("round1", "Expr.round", lambda d: d["x"].round(1), S),
    ("round_sig2", "Expr.round_sig_figs", lambda d: d["x"].round_sig_figs(2), None),
    ("pow0", "Expr.pow", lambda d: d["x"] ** 0, S), ("one_pow", "Expr.pow", lambda d: 1.0 ** d["x"], S),
    ("pow2", "Expr.pow", lambda d: d["x"] ** 2, S),
    ("abs", "Expr.abs", lambda d: d["x"].abs(), lambda d: d["x"].abs()),
    ("sqrt", "Expr.sqrt", lambda d: d["x"].sqrt(), lambda d: np.sqrt(d["x"])),
    ("log", "Expr.log", lambda d: d["x"].log(), lambda d: np.log(d["x"])),
    ("exp", "Expr.exp", lambda d: d["x"].exp(), lambda d: np.exp(d["x"])),
    ("sin", "Expr.sin", lambda d: d["x"].sin(), lambda d: np.sin(d["x"])),
    ("floor", "Expr.floor", lambda d: d["x"].floor(), lambda d: np.floor(d["x"])),
    ("ceil", "Expr.ceil", lambda d: d["x"].ceil(), lambda d: np.ceil(d["x"])),
    ("sign", "Expr.sign", lambda d: d["x"].sign(), lambda d: np.sign(d["x"])),
    ("clip01", "clip", lambda d: d["x"].clip(0, 1), lambda d: d["x"].clip(0, 1)),
    ("clip_lower0", "clip", lambda d: d["x"].clip(lower_bound=2), lambda d: d["x"].clip(lower=2)),
    ("cast_i64_strict", "cast", lambda d: d["x"].cast(pl.Int64), lambda d: d["x"].astype("int64")),
    ("cast_i64_nonstrict", "cast", lambda d: d["x"].cast(pl.Int64, strict=False), lambda d: d["x"].astype("Int64")),
    ("cast_i32_strict", "cast", lambda d: d["x"].cast(pl.Int32), lambda d: d["x"].astype("int32")),
    ("cast_u8_nonstrict", "cast", lambda d: d["x"].cast(pl.UInt8, strict=False), lambda d: d["x"].astype("UInt8")),
    ("cast_str", "cast", lambda d: d["x"].cast(pl.String), lambda d: d["x"].astype(str)),
    ("cast_str_nullable", "cast", None, lambda d: d["x"].astype("string")),
    ("cast_bool", "cast", lambda d: d["x"].cast(pl.Boolean), lambda d: d["x"].astype(bool)),
    ("cast_f32", "cast", lambda d: d["x"].cast(pl.Float32), lambda d: d["x"].astype("float32")),
    ("to_str_replace", "Expr.concat_str", lambda d: d.select(pl.concat_str(pl.col("x"), pl.lit("!"))).to_series(), lambda d: d["x"].astype(str) + "!"),
    ("str_concat_ignore_nulls", "Expr.concat_str", lambda d: d.select(pl.concat_str(pl.col("x"), pl.lit("!"), ignore_nulls=True)).to_series(), None),
]
for name, mod, plf, pdf in G_OPS:
    cl = ("mixed", "nanonly", "allnan") if name.startswith("cast") else ("mixed",)
    for cn in cl:
        case(f"G-{name}-{cn}", "G", mod, name, {"x": COLS[cn]}, plf, pdf)
GH = {"p": [nan, 1.0, nan, None, 2.0], "q": [1.0, nan, None, nan, 3.0]}
for name, plf, pdf in (
    ("min_horizontal", lambda d: d.select(pl.min_horizontal("p", "q")).to_series(), lambda d: d[["p", "q"]].min(axis=1)),
    ("max_horizontal", lambda d: d.select(pl.max_horizontal("p", "q")).to_series(), lambda d: d[["p", "q"]].max(axis=1)),
    ("np_minimum", None, lambda d: pd.Series(np.minimum(d["p"], d["q"]))),
    ("np_fmin", None, lambda d: pd.Series(np.fmin(d["p"], d["q"]))),
    ("add_cols", lambda d: d["p"] + d["q"], lambda d: d["p"] + d["q"]),
    ("lt_cols", lambda d: d["p"] < d["q"], lambda d: d["p"] < d["q"]),
    ("pl_min_nan1", lambda d: d.select(pl.min_horizontal(pl.col("p"), pl.lit(1.0))).to_series(), lambda d: d[["p"]].assign(o=1.0).min(axis=1)),
    ("pl_max_nan1", lambda d: d.select(pl.max_horizontal(pl.col("p"), pl.lit(1.0))).to_series(), lambda d: d[["p"]].assign(o=1.0).max(axis=1)),
    ("when_then_nan", lambda d: d.select(pl.when(pl.col("q") > 1).then(nan).otherwise(pl.col("p"))).to_series(), lambda d: d["p"].where(~(d["q"] > 1), nan)),
    ("when_then_null", lambda d: d.select(pl.when(pl.col("q") > 1).then(None).otherwise(pl.col("p"))).to_series(), lambda d: d["p"].where(~(d["q"] > 1), None)),
    ("when_nan_cond", lambda d: d.select(pl.when(pl.col("p").is_nan()).then(0.0).otherwise(pl.col("p"))).to_series(), lambda d: d["p"].where(~np.isnan(d["p"]), 0.0)),
    ("when_cmp_nan_cond", lambda d: d.select(pl.when(pl.col("p") > 1).then(1.0).otherwise(0.0)).to_series(), lambda d: d["p"].gt(1).astype(float)),
    ("where_nan_in_cond_chain", lambda d: d.select(pl.when(pl.col("p") > 1).then(pl.lit("hi")).when(pl.col("p") <= 1).then(pl.lit("lo")).otherwise(pl.lit("other"))).to_series(), None),
):
    case(f"G-{name}", "G", "Expr.when" if "when" in name else "horizontal", name, GH, plf, pdf)
case("G-list_sub", "G", "listfn.subtract", "list.diff", LST, lambda d: d.select(pl.col("l").list.diff()).to_series(), None)
case("G-join_where_nan", "G", "joinWhere", "join_where(a < b)", [{"a": [1.0, nan, None]}, {"b": [2.0, nan, 0.0]}],
     lambda l, r: l.join_where(r, pl.col("a") < pl.col("b")).sort("a", "b", nulls_last=True), None)
case("G-is_close", "G", "Expr.is_close", "is_close", {"p": [nan, 1.0, nan, None], "q": [nan, 1.0, 1.0, None]},
     lambda d: d.select(pl.col("p").is_close(pl.col("q"))).to_series(), lambda d: pd.Series(np.isclose(d["p"], d["q"])))
case("G-is_close_nan_equal", "G", "Expr.is_close", "is_close(nans_equal=True)", {"p": [nan, 1.0, nan, None], "q": [nan, 1.0, 1.0, None]},
     lambda d: d.select(pl.col("p").is_close(pl.col("q"), nans_equal=True)).to_series(), lambda d: pd.Series(np.isclose(d["p"], d["q"], equal_nan=True)))
case("G-between", "G", "Expr.is_between", "is_between(0, 2)", {"x": COLS["mixed"]}, lambda d: d["x"].is_between(0, 2), lambda d: d["x"].between(0, 2))
case("G-cast_str_to_float", "G", "cast", "String 'nan','NaN','inf' cast to Float64", {"x": ["nan", "NaN", "NAN", "inf", "-inf", "1.5", "", None]},
     lambda d: d["x"].cast(pl.Float64, strict=False), lambda d: pd.to_numeric(d["x"], errors="coerce"))
case("G-cast_str_to_float_strict", "G", "cast", "String 'nan' strict cast", {"x": ["nan", "1.5"]},
     lambda d: d["x"].cast(pl.Float64), lambda d: d["x"].astype("float64"))
case("G-round_sig", "G", "Expr.round_sig_figs", "round_sig_figs(2) of NaN", {"x": COLS["mixed"]},
     lambda d: d["x"].round_sig_figs(2), None)
case("G-struct_nan", "G", "Expr.struct", "struct with NaN field -> json", {"x": COLS["mixed"]},
     lambda d: d.select(pl.struct("x").struct.json_encode()).to_series(), None)

# IO / text ------------------------------------------------------------------------------------
WF = {"f": [1.5, nan, None, inf, -inf], "b": ([True, False, None, True, False], "b"),
      "g": ([1.5, nan, None, 0.1, 3.0], "f32"), "s": ["a", None, "nan", "", "NA"]}
case("IO-write_csv", "IO", "writeCsv", "write_csv defaults", WF, lambda d: d.write_csv(), lambda d: d.to_csv(index=False), text=True)
case("IO-write_csv_null_value", "IO", "writeCsv", "write_csv(null_value=NULL) / na_rep", WF,
     lambda d: d.write_csv(null_value="NULL"), lambda d: d.to_csv(index=False, na_rep="NULL"), text=True)
case("IO-write_csv_float_only", "IO", "writeCsv", "write_csv floats", {"f": WF["f"]}, lambda d: d.write_csv(), lambda d: d.to_csv(index=False), text=True)
case("IO-write_csv_f32_only", "IO", "writeCsv", "write_csv Float32", {"g": WF["g"]}, lambda d: d.write_csv(), lambda d: d.to_csv(index=False), text=True)
case("IO-write_csv_bool_only", "IO", "writeCsv", "write_csv bool with null", {"b": WF["b"]}, lambda d: d.write_csv(), lambda d: d.to_csv(index=False), text=True)
case("IO-write_json", "IO", "writeJson", "write_json rows / records", WF,
     lambda d: d.write_json(), lambda d: d.to_json(orient="records"), text=True)
case("IO-write_ndjson", "IO", "writeNdjson", "write_ndjson", WF, lambda d: d.write_ndjson(), lambda d: d.to_json(orient="records", lines=True), text=True)
case("IO-repr_str", "IO", "format", "str(frame) with NaN/null", {"f": WF["f"]}, lambda d: str(d), lambda d: str(d), text=True)
case("IO-latex_or_html_nan", "IO", "toHtml", "to_html with NaN/null", {"f": WF["f"]}, None, lambda d: d.to_html(index=False), text=True)
case("IO-bool_cast_str", "IO", "cast", "cast bool to String", {"b": ([True, False, None], "b")},
     lambda d: d["b"].cast(pl.String), lambda d: d["b"].astype(str))
case("IO-bool_cast_str_nullable", "IO", "cast", "astype('string') bool", {"b": ([True, False, None], "b")}, None, lambda d: d["b"].astype("string"))
case("IO-bool_to_int", "IO", "cast", "cast bool to Int64", {"b": ([True, False, None], "b")},
     lambda d: d["b"].cast(pl.Int64), lambda d: d["b"].astype("Int64"))
case("IO-pivot_bool_key", "IO", "pivot", "pivot over a boolean key column (column names)", {"i": [1, 1, 2], "c": ([True, False, True], "b"), "v": [1, 2, 3]},
     lambda d: d.pivot(on="c", index="i", values="v", aggregate_function="first"),
     lambda d: d.pivot(index="i", columns="c", values="v").reset_index())
case("IO-pivot_bool_key_null", "IO", "pivot", "pivot over a boolean key with null", {"i": [1, 1, 2], "c": ([True, None, True], "b"), "v": [1, 2, 3]},
     lambda d: d.pivot(on="c", index="i", values="v", aggregate_function="first"),
     lambda d: d.pivot(index="i", columns="c", values="v").reset_index())
case("IO-pivot_float_key_names", "IO", "pivot", "pivot over Float64 key (column names)", {"i": [1, 1, 2, 2], "c": [1.0, 2.5, nan, 1.0], "v": [1, 2, 3, 4]},
     lambda d: d.pivot(on="c", index="i", values="v", aggregate_function="first"),
     lambda d: d.pivot(index="i", columns="c", values="v").reset_index())
case("IO-value_counts_bool", "IO", "valueCounts", "value_counts of bool (names)", {"b": ([True, False, True, None], "b")},
     lambda d: d["b"].value_counts(), lambda d: d["b"].value_counts(dropna=False), unordered=True)
CELLS = ["NaN", "nan", "NAN", "-nan", "", "NA", "null", "NULL", "N/A", "n/a", "None", "#N/A", "<NA>", "1.#IND", "inf", "-inf", "Infinity", "-Infinity"]
SHAPES = {"float": "a,b\n1,1.5\n2,{c}\n3,2.5\n", "int": "a,b\n1,1\n2,{c}\n3,3\n", "str": "a,b\n1,x\n2,{c}\n3,y\n", "only": "b\n{c}\n{c}\n", "first": "a,b\n1,{c}\n2,1.5\n"}
for sh, tpl in SHAPES.items():
    for ci, cell in enumerate(CELLS):
        txt = tpl.format(c=cell)
        case(f"IO-read_csv_{sh}_{ci}", "IO", "readCsv", f"read_csv {sh} cell {cell!r}", {"text": [txt]},
             lambda d, txt=txt: pl.read_csv(io.BytesIO(txt.encode())), lambda d, txt=txt: pd.read_csv(io.StringIO(txt)),
             note=json.dumps(txt))
for ci, cell in enumerate(CELLS):
    txt = f"a,b\n1,1.5\n2,{cell}\n3,2.5\n"
    case(f"IO-read_csv_floatschema_{ci}", "IO", "readCsv", f"read_csv Float64 schema, cell {cell!r}", {"text": [txt]},
         lambda d, txt=txt: pl.read_csv(io.BytesIO(txt.encode()), schema_overrides={"b": pl.Float64}),
         lambda d, txt=txt: pd.read_csv(io.StringIO(txt), dtype={"b": "float64"}), note=json.dumps(txt))
for ci, cell in enumerate(CELLS):
    txt = f"a,b\n1,1.5\n2,{cell}\n3,2.5\n"
    case(f"IO-read_csv_keepdefault_{ci}", "IO", "readCsv", f"read_csv without NA handling, cell {cell!r}", {"text": [txt]},
         lambda d, txt=txt: pl.read_csv(io.BytesIO(txt.encode()), null_values=[]),
         lambda d, txt=txt: pd.read_csv(io.StringIO(txt), keep_default_na=False), note=json.dumps(txt))
for tag, js in (("nan_token", '{"a": NaN, "b": 1}\n{"a": 2.5, "b": null}\n'), ("null_only", '{"a": null, "b": 1}\n{"a": 2.5, "b": null}\n'),
                ("str_nan", '{"a": "NaN", "b": 1}\n{"a": 2.5, "b": 2}\n')):
    case(f"IO-read_ndjson_{tag}", "IO", "readNdjson", f"read_ndjson {tag}", {"text": [js]},
         lambda d, js=js: pl.read_ndjson(io.BytesIO(js.encode())), lambda d, js=js: pd.read_json(io.StringIO(js), lines=True), note=json.dumps(js))

# ----------------------------------------------------------------------------------------------
out = {"meta": {"pandas": pd.__version__, "polars": pl.__version__, "numpy": np.__version__,
                "nan_encoding": "NaN -> \"NaN\", +-inf -> \"inf\"/\"-inf\", null -> null",
                "pandas_input": "the same lists; None is built as NaN (pandas float64 has no separate null)",
                "pandas_options": "defaults (skipna=True, dropna=True, sort/groupby defaults) unless the op name says otherwise"},
       "cases": cases}
seen = Counter(c["id"] for c in cases)
dups = [i for i, n in seen.items() if n > 1]
if dups:
    problems.append(f"duplicate ids: {dups[:5]}")
if len(sys.argv) > 1:
    with open(sys.argv[1], "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=None, separators=(",", ":"))
        f.write("\n")
g = Counter(c["group"] for c in cases)
print("cases:", dict(g), "total", len(cases), file=sys.stderr)
print("errors/na:", sum(c["error"] for c in cases), sum(1 for c in cases if c.get("na")), file=sys.stderr)
for c in cases:
    if c["error"]:
        print("RAISE", c["id"], c.get("msg"), file=sys.stderr)
for p in problems:
    print("PROBLEM", p, file=sys.stderr)
sys.exit(1 if problems else 0)
