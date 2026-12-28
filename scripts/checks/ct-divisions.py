#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""ct-divisions.py — the source lines of a constant-time module that compile to a division.

    scripts/checks/ct-divisions.py falcon otp      (through `hw run`; about a minute per module)

`div` takes a time that depends on its operands, and ctgrind does not report
one. ReleaseSmall is the mode to look at: there `x / 58` is a `div`, which the
other modes turn into a multiplication. This builds the ctgrind harnesses of
the named modules in that mode and lists every line of `modules/` and
`std/crypto` that holds one. Most are lengths and indexes; READ each and ask
whether an operand is secret. It proves nothing by itself: a fix gets a target
in binsec_harness.zig, which does. In no lane.
"""
import collections, os, re, subprocess, sys

mods = sys.argv[1:]
if not mods or mods[0].startswith("-"):
    sys.exit(__doc__)
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
prefix = ".zig-cache/ct-divisions"
env = dict(os.environ, ZIG_LLVM_REASON="scan of optimized machine code for divisions")
subprocess.run(["scripts/lib/capped", "zig", "build", "ctgrind", "-Doptimize=ReleaseSmall", "-Dcpu=baseline", "--prefix", prefix]
               + [f"-Dctgrind-module={m}" for m in mods], check=True, env=env)
lines = collections.defaultdict(set)
for m in mods:
    dump = subprocess.run(["objdump", "-dl", "--no-show-raw-insn", f"{prefix}/ctgrind/ctgrind-{m}"],
                          check=True, capture_output=True, text=True, errors="replace").stdout
    loc = fn = ""
    for l in dump.splitlines():
        if re.match(r"^/.*:\d+( |$)", l):
            loc = re.sub(r".*/(modules/|std/)", r"\1", l.split(" (")[0])
        elif l.startswith("0") and l.endswith(">:"):
            fn = l.split("<", 1)[1][:-2]
        elif re.search(r"\ti?div[bwlq]?\s", l) and loc.startswith(("modules/", "std/crypto")):
            lines[loc].add((m, fn))
for loc in sorted(lines, key=lambda x: (x.rsplit(":", 1)[0], int(x.rsplit(":", 1)[1]))):
    print(loc, ",".join(sorted({m for m, _ in lines[loc]})), sorted(lines[loc])[0][1][:80], sep="\t")
print(f"{len(lines)} line(s) with a division in {len(mods)} module(s)")
