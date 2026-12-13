#!/usr/bin/env python3
"""check-base64-size — a std base64 decode comes after `calcSizeForSlice`.

`std.base64...Decoder.decode(dest, src)` requires `dest.len` to be exactly what
`calcSizeForSlice(src)` returns and does not check it. Code that only compares
the LENGTH of the text ("44 characters, so 32 bytes") is wrong for hostile text:
44 characters without `=` decode to 33 bytes, written past a [32]u8 (a panic in
the safe modes, stack bytes of the sender's choice in ReleaseFast), and one `=`
too many leaves the last byte undefined. Four modules had it: cookies,
websocket, webhooksig, matrix-json.

Every `Decoder.decode(` of std's codecs in module code (and in example-apps) must
have a `calcSizeForSlice` before it in the same function. Where the caller did
the check, say so: `// base64-size-ok: <why>` on the line or the one above.
Test code is not looked at: files named *test*/*vector*/*kat*/fuzz/interop/...
and what follows a file's first `test` block or `const testing = std.testing;`. Pure Python, < 2 s.
EXEMPT holds the places whose source text other gates pin (audit hash, ctgrind
digests), so that no comment has to go there; a stale entry is an error.
Usage: check-base64-size.py [root] | --self-test
"""
import os
import re
import sys

TEST_FILE = re.compile(r"test|vector|kat_|stackprobe|ctgrind|fuzz|interop|replay|golden")
TEST_START = re.compile(r'^(\s*test\s+(["{]|[A-Za-z_]+\s*\{)|const \w+ = std\.testing;)')
FN_START = re.compile(r"^\s*(pub\s+|inline\s+|export\s+|noinline\s+)*fn\s")
# `x.Decoder.decode(`, or through a name the file binds to a std decoder/codec.
DIRECT = re.compile(r"\bDecoder\.decode\(")
BIND = re.compile(r"\b(?:const|var)\s+(\w+)\s*(?::[^=]+)?=\s*&?(?:if .*)?(?:std\.base64\.|\w+\.Decoder\b)")

# file -> (text on the line, why the size is right)
EXEMPT = {
    "modules/cookies/src/secure.zig": ("b64.Decoder.decode(raw, sealed)", "`open` sizes `raw` with calcSizeForSlice and passes it down"),
    "modules/matrix-json/src/signing.zig": (
        "standard_no_pad.Decoder.decode(&out, text)",
        "unpadded text of the one right length decodes to n bytes: the codec refuses `=`",
    ),
}


def scan(text):
    """Yields (line number, line) of every decode without a size check."""
    if "std.base64" not in text:
        return
    lines = text.split("\n")
    end = next((i for i, l in enumerate(lines) if TEST_START.match(l)), len(lines))
    names = {m.group(1) for l in lines[:end] for m in [BIND.search(l)] if m}
    alias = re.compile(r"\b(?:%s)\.decode\(" % "|".join(map(re.escape, sorted(names)))) if names else None
    start = 0
    for i, line in enumerate(lines[:end]):
        if FN_START.match(line):
            start = i
        code = line.split("//")[0]
        if not (DIRECT.search(code) or (alias and alias.search(code))):
            continue
        if "base64-size-ok:" in line or (i and "base64-size-ok:" in lines[i - 1]):
            continue
        if any("calcSizeForSlice" in l.split("//")[0] for l in lines[start : i + 1]):
            continue
        yield i + 1, line.strip()


def self_test():
    bad = "const std = @import(\"std\");\nfn f(t: []const u8) void {\n    std.base64.standard.Decoder.decode(&out, t) catch return;\n}\n"
    alias = "const b = std.base64.standard;\nfn g() void {\n    const dec = b.Decoder;\n    dec.decode(&out, t) catch return;\n}\n"
    other_fn = "fn a() void {\n    _ = std.base64.standard.Decoder.calcSizeForSlice(t);\n}\n" + bad
    good = bad.replace("    std.", "    if ((std.base64.standard.Decoder.calcSizeForSlice(t) catch 0) != 32) return;\n    std.")
    excused = bad.replace("    std.", "    // base64-size-ok: the caller did\n    std.")
    comment = bad.replace("    std.", "    // calcSizeForSlice would say\n    std.")
    in_test = "const std = 1; // std.base64\ntest \"x\" {\n    std.base64.standard.Decoder.decode(&o, t);\n}\n"
    foreign = "// std.base64 is not used here\nfn h() void {\n    d.decode(x);\n}\n"
    for name, src, want in (("bad", bad, 1), ("alias", alias, 1), ("check in another function", other_fn, 1), ("good", good, 0),
                            ("excused", excused, 0), ("only a comment", comment, 1), ("in a test", in_test, 0), ("another decode", foreign, 0)):
        got = len(list(scan(src)))
        if got != want:
            sys.exit(f"check-base64-size: self-test '{name}': {got} findings, want {want}")


def main():
    self_test()
    if sys.argv[1:] == ["--self-test"]:
        return
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..")
    bad = files = 0
    used = set()
    for top in ("modules", "example-apps"):
        for d, ds, fs in os.walk(os.path.join(root, top)):
            ds[:] = [x for x in ds if x not in (".zig-cache", "zig-pkg", "tools", "data", "node_modules")]
            for f in sorted(fs):
                if not f.endswith(".zig") or TEST_FILE.search(f):
                    continue
                files += 1
                p = os.path.join(d, f)
                rel = os.path.relpath(p, root)
                with open(p, encoding="utf-8", errors="replace") as fh:
                    for n, line in scan(fh.read()):
                        if rel in EXEMPT and EXEMPT[rel][0] in line and rel not in used:
                            used.add(rel)
                            continue
                        print(f"{rel}:{n}: base64 decode without calcSizeForSlice in this function: {line}")
                        bad += 1
    for rel in sorted(EXEMPT):
        if rel not in used and os.path.exists(os.path.join(root, rel)):
            print(f"check-base64-size: stale EXEMPT entry {rel}")
            bad += 1
    if bad:
        sys.exit(1)
    print(f"check-base64-size: {files} files, every std base64 decode has its size check")


main()
