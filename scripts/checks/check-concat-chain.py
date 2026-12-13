#!/usr/bin/env python3
"""check-concat-chain — no generated table as a long `"..." ++ "..."` chain.

Zig's sema of a chain of N literals joined by `++` is quadratic: the 94 KB
`unitext/src/ucd_ranges.zig` table, written as 3922 pieces, cost 28 s of every
build that touched it (regex, unitext); as ONE literal the same bytes cost
nothing (2026-12-13, measured). Generators emit one literal (or `@embedFile`).

Refuses a run of MAX_PIECES or more consecutive lines that end in `++` in any
`.zig` file under modules/. The longest chain in the tree is a test-vector
file (412 pieces); the threshold sits well above that. Pure Python, < 1 s.
Usage: check-concat-chain.py [root]   (root defaults to the repository)
"""
import os
import re
import sys

MAX_PIECES = 1000
root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..")
bad = 0
files = 0
for d, ds, fs in os.walk(os.path.join(root, "modules")):
    ds[:] = [x for x in ds if x not in (".zig-cache", "data", "node_modules")]
    for f in fs:
        if not f.endswith(".zig"):
            continue
        files += 1
        run = 0
        with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if re.search(r"\+\+\s*(//.*)?$", line):
                    run += 1
                    if run == MAX_PIECES:
                        print(f"{os.path.join(d, f)}:{n}: a chain of {MAX_PIECES}+ pieces joined by `++` (quadratic in sema); emit one literal or @embedFile")
                        bad += 1
                else:
                    run = 0
if bad:
    sys.exit(1)
print(f"check-concat-chain: {files} files, no `++` chain of {MAX_PIECES} pieces or more")
