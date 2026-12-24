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


def count(text):
    """Maps in the code of one file, its top-level test blocks left out."""
    n, in_test = 0, False
    for line in text.splitlines():
        if in_test:
            in_test = line != "}"  # zig fmt closes a top-level block in column 0
        elif line.startswith("test ") or line.startswith("test{"):
            in_test = not line.rstrip().endswith("}")  # `test {}` on one line
        elif not line.lstrip().startswith("//"):
            n += len(PATTERN.findall(line))
    return n


def self_test():
    use = "var m: std.StringHashMapUnmanaged(u8) = .empty;"
    cases = [
        ("plain", use, 1),
        ("comment", "// " + use, 0),
        ("inside a test", 'test "a" {\n    ' + use + "\n}\n", 0),
        ("code after a test", 'test "a" {\n    _ = 1;\n}\n\nfn f() void {\n    ' + use + "\n}\n", 1),
        ("after a one-line test", "test {}\n" + use, 1),
        ("nested braces in a test", 'test "b" {\n    {\n    }\n    ' + use + "\n}\n" + use, 1),
    ]
    bad = [(name, count(text), want) for name, text, want in cases if count(text) != want]
    for name, got, want in bad:
        print(f"self-test {name}: counted {got}, want {want}")
    print(f"check-hash-maps self-test: {len(cases) - len(bad)}/{len(cases)}")
    return 1 if bad else 0


def found():
    out = {}
    for path in sorted(ROOT.glob("modules/*/src/**/*.zig")):
        if "test" in path.name:
            continue
        n = 0
        text = path.read_text(encoding="utf-8")
        if "HashMap" not in text:
            continue
        n = count(text)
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
    if "--self-test" in sys.argv:
        return self_test()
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
