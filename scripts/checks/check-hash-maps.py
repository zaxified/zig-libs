#!/usr/bin/env python3
"""Count string maps with std's fixed hash outside tests (CONVENTIONS.md, hash maps).

Fails when a source file has more of them than hash-maps-allow.tsv allows.
Text match on `std.StringHashMap` / `std.StringArrayHashMap` (managed or not),
so an alias of `std` or an `AutoHashMap` over integers is not seen.
`--write-baseline` rewrites the counts, keeping the reasons.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
ALLOW = ROOT / "scripts/checks/hash-maps-allow.tsv"
PATTERN = re.compile(r"std\.String(Array)?HashMap")


def found():
    out = {}
    for path in sorted(ROOT.glob("modules/*/src/**/*.zig")):
        if "test" in path.name:
            continue
        n = 0
        text = path.read_text(encoding="utf-8")
        if "HashMap" not in text:
            continue
        for line in text.splitlines():
            if line.startswith("test "):
                break  # tests follow the code they test
            if not line.lstrip().startswith("//"):
                n += len(PATTERN.findall(line))
        if n:
            out[path.relative_to(ROOT).as_posix()] = n
    return out


def allowed():
    out = {}
    if ALLOW.exists():
        for line in ALLOW.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                path, count, reason = line.split("\t", 2)
                out[path] = (int(count), reason)
    return out


def main():
    now, allow = found(), allowed()
    if "--write-baseline" in sys.argv:
        rows = [f"{p}\t{n}\t{allow.get(p, (0, 'no reason yet'))[1]}" for p, n in now.items()]
        ALLOW.write_text("# file\tmaps allowed\treason\n" + "\n".join(rows) + "\n", encoding="utf-8")
        return 0
    bad = 0
    for path, n in now.items():
        limit = allow.get(path, (0, ""))[0]
        if n > limit:
            bad += 1
            print(f"{path}: {n} string map(s) with std's fixed hash, {limit} allowed")
    for path, (limit, _) in allow.items():
        if now.get(path, 0) < limit:
            print(f"note: {path}: fewer than allowed, lower {ALLOW.name}")
    if bad:
        print("Keys from a peer or a file need keyedhash, sorting or a cap (CONVENTIONS.md §2.3).")
        print("Keys only the program chooses: raise the count, with the reason.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
