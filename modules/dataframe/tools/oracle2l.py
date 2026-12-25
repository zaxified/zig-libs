#!/usr/bin/env python3
"""Recipe for `src/oracle2l_vectors.json`: what polars 2.2.0 answers for the string offsets it
counts in CHARACTERS since py-2.2.0 (`str.find`, `str.find_many`), the BYTE offsets of the
`Binary` namespace (`bin.find`, `bin.find_many`) and `str.replace` / `str.replace_all` with the
pattern and the value taken from expressions.

Run with a venv holding polars==2.2.0 (`polars-runtime-32` 2.2.0):
    python3 -I modules/dataframe/tools/oracle2l.py > modules/dataframe/src/oracle2l_vectors.json
The replay is `src/oracle2l_test.zig`.
"""
import json
import sys

import polars as pl

assert pl.__version__ == "2.2.0", pl.__version__

CASES = []


def answer(expr, data, schema):
    try:
        r = pl.DataFrame(data, schema=schema).select(expr.alias("o"))["o"].to_list()
        return {"expect": r, "error": None}
    except pl.exceptions.ComputeError as e:
        msg = str(e)
        if "regex error" in msg:
            return {"expect": None, "error": "regex"}
        if "pattern cannot be 'null'" in msg:
            return {"expect": None, "error": "null_pattern"}
        if "value cannot be 'null'" in msg:
            return {"expect": None, "error": "null_value"}
        raise


def add(id, op, expr, data, schema, **params):
    c = {"id": id, "op": op}
    c.update({k: data[k] for k in data})
    c.update(params)
    c.update(answer(expr, data, schema))
    CASES.append(c)


TEXTS = {
    "ascii": ["hello world", "abc", "", None, "aaaa"],
    "utf8": ["héllo wörld", "日本語テキスト日本", "éàê", "a\u00e9\u65e5b", None, ""],
    "astral": ["\U0001F600a\U0001F600b", "ab\U0001F4A9c"],
    "combining": ["e\u0301x e\u0301", "n\u0303a"],
}

PATTERNS = ["l", "w.r", "本", "é|x", "a+", "\\d", "b", "", "ö"]


def finds():
    for tag, texts in TEXTS.items():
        d = {"s": texts}
        sch = {"s": pl.String}
        b = pl.col("s").cast(pl.Binary)
        for i, p in enumerate(PATTERNS):
            add(f"find-{tag}-{i}", "find", pl.col("s").str.find(p), d, sch, pattern=p, literal=False)
            add(f"find-{tag}-{i}-lit", "find", pl.col("s").str.find(p, literal=True), d, sch, pattern=p, literal=True)
            add(f"binfind-{tag}-{i}", "bin_find", b.bin.find(p.encode()), d, sch, pattern=p)


def manys():
    sets = [["l", "ö"], ["本", "日本", "本語"], ["é", "a"], ["ab", "abcd", "bc"], ["aa", "a"], ["\U0001F600", "b"], ["e\u0301"], []]
    for tag, texts in TEXTS.items():
        d = {"s": texts}
        sch = {"s": pl.String}
        for i, pats in enumerate(sets):
            for fold, ov, lm in ((False, False, False), (True, False, False), (False, True, False), (False, False, True)):
                if not pats:
                    continue  # an empty pattern list: empty lists, this module's own test
                key = f"{tag}-{i}-{int(fold)}{int(ov)}{int(lm)}"
                opts = dict(ascii_case_insensitive=fold, overlapping=ov, leftmost=lm)
                add(f"findmany-{key}", "find_many", pl.col("s").str.find_many(pats, **opts), d, sch, patterns=pats, **opts)
                add(f"binfindmany-{key}", "bin_find_many", pl.col("s").cast(pl.Binary).bin.find_many([p.encode() for p in pats], **opts), d, sch, patterns=pats, **opts)


# (s, p, v) rows
ROWS = [
    ("aaa.b", "a", "Z"), ("abab", "(a)(b)", "$2$1"), ("", "", "-"), (None, "a", "Z"), ("xy", "[", "Z"),
    ("a1b2", "\\d", "<$0>"), ("q", "q", None), ("aaa", "a", None), ("aaa", "z", None), (None, "a", None),
    ("aaa", None, "x"), (None, None, "x"), (None, "[", "x"), ("", "[", "x"), ("aaa", "a", "$0$0"),
    ("aaa", "a+", "<$0>"), ("a.a.", "a.", "x"), ("ab", "", "-"), ("héllo", "l*", "-"), ("héllo wörld", "ö", "oe"),
    ("日本語日本", "本", "ほん"), ("é\U0001F600é", "", "+"), ("a1a2", "a", "<$0>"), ("aaaa", "a", "$0b"),
    ("aaaa", "a", "$$"), ("abc", "(?i)B", "x"), ("xxx", "x*", "-"),
]

COLS = {"s": pl.String, "p": pl.String, "v": pl.String}


def replaces():
    for i, (s, p, v) in enumerate(ROWS):
        d = {"s": [s], "p": [p], "v": [v]}
        for lit in (False, True):
            add(f"replace-{i}-{int(lit)}", "replace", pl.col("s").str.replace(pl.col("p"), pl.col("v"), literal=lit), d, COLS, literal=lit, all=False, n=None)
            add(f"replaceall-{i}-{int(lit)}", "replace", pl.col("s").str.replace_all(pl.col("p"), pl.col("v"), literal=lit), d, COLS, literal=lit, all=True, n=None)
    # `n`
    for i, (s, p, v) in enumerate([("aaaa", "a", "x"), ("abababab", "ab", "$0$0"), ("日日日", "日", "x"), ("aaaa", "a", None), ("aaa", "a.", "x")]):
        for n in (0, 1, 2, 3, -1):
            for lit in (False, True):
                if not lit and p == "a." and n > 1:
                    continue  # polars: "regex replacement with 'n > 1' not yet supported"
                d = {"s": [s], "p": [p], "v": [v]}
                add(f"replacen-{i}-{n}-{int(lit)}", "replace", pl.col("s").str.replace(pl.col("p"), pl.col("v"), literal=lit, n=n), d, COLS, literal=lit, all=n < 0, n=None if n < 0 else n)
    # a pattern per row over several rows, and a column beside a constant
    d = {"s": ["aaa", "bbb", "abab", "héh", "x1y2"], "p": ["a", "b", "b", "é", "\\d"], "v": ["1", "2", "3", "e", "_"]}
    for lit in (False, True):
        add(f"rows-{int(lit)}", "replace", pl.col("s").str.replace_all(pl.col("p"), pl.col("v"), literal=lit), d, COLS, literal=lit, all=True, n=None)
        add(f"rows-one-{int(lit)}", "replace", pl.col("s").str.replace(pl.col("p"), pl.col("v"), literal=lit), d, COLS, literal=lit, all=False, n=None)
    add("rows-constpat", "replace_const_p", pl.col("s").str.replace_all("a", pl.col("v")), {"s": ["aaa", "bab"], "v": ["1", "$0$0"]}, {"s": pl.String, "v": pl.String}, pattern="a", literal=False, all=True, n=None)
    add("rows-constval", "replace_const_v", pl.col("s").str.replace(pl.col("p"), "#"), {"s": ["aaa", "bbb"], "p": ["a", "b"]}, {"s": pl.String, "p": pl.String}, value="#", literal=False, all=False, n=None)


finds()
manys()
replaces()
json.dump({"polars": pl.__version__, "cases": CASES}, sys.stdout, ensure_ascii=True, separators=(",", ":"))
sys.stdout.write("\n")
