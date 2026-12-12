#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regenerate src/testdata/extra_pages_oracle.tsv, the answer table of the opt-in
pages (`encoding.pages`) as given by THREE foreign implementations that must
agree on every byte: golang.org/x/text charmap (tools/extra_pages_oracle, run
with `go run`, module cache only, GOPROXY=off), glibc `iconv`, and CPython's
codecs (cp1047 has no CPython codec: two sources there).

Run from the module directory through `hw run`:  python3 -I tools/gen_extra_oracle.py
Row: <page> TAB <byte> TAB <code point in decimal, -1 = the byte has no character>.
"""
import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "testdata", "extra_pages_oracle.tsv")
PAGES = {  # name: (iconv charset, python codec or None)
    "cp855": ("IBM855", "cp855"), "cp858": ("CP858", "cp858"), "cp860": ("IBM860", "cp860"),
    "cp862": ("IBM862", "cp862"), "cp863": ("IBM863", "cp863"), "cp865": ("IBM865", "cp865"),
    "ibm037": ("IBM037", "cp037"), "ibm1047": ("IBM1047", None), "ibm1140": ("CP1140", "cp1140"),
}


def go_table():
    env = dict(os.environ, GOFLAGS="-mod=mod", GOPROXY="off")
    r = subprocess.run(["go", "run", "."], cwd=os.path.join(HERE, "extra_pages_oracle"), env=env, capture_output=True, check=True)
    t = {}
    for line in r.stdout.decode().splitlines():
        n, b, c = line.split()
        t.setdefault(n, {})[int(b)] = int(c)
    return t


def iconv_cp(cs, b):
    r = subprocess.run(["iconv", "-f", cs, "-t", "UTF-32BE"], input=bytes([b]), capture_output=True)
    return int.from_bytes(r.stdout, "big") if r.returncode == 0 and len(r.stdout) == 4 else -1


def py_cp(codec, b):
    try:
        s = bytes([b]).decode(codec)
    except UnicodeDecodeError:
        return -1
    return ord(s) if len(s) == 1 else -1


g = go_table()
rows = []
for name, (cs, codec) in PAGES.items():
    for b in range(256):
        vals = {"x/text": g[name][b], "iconv": iconv_cp(cs, b)}
        if codec:
            vals["python"] = py_cp(codec, b)
        if len(set(vals.values())) != 1:
            sys.exit("oracles disagree: %s byte %02x: %r" % (name, b, vals))
        rows.append("%s\t%d\t%d\n" % (name, b, vals["x/text"]))
open(OUT, "w").write("".join(rows))
print("wrote", OUT, len(rows), "rows")
