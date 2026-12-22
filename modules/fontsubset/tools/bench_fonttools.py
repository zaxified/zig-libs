#!/usr/bin/env python3
"""The fontTools side of `tools/bench.zig` (`zig build bench-fontsubset`).

    bench_fonttools.py <work dir> <workload>

Reads `<work dir>/<workload>.job` (written by the Zig side) and prints
`<workload> TAB ns/op TAB count` to stdout, the version banner to stderr. One
operation is, from the font's bytes in memory: open (`TTFont`), subset
(`Subsetter`, its default layout features, hinting kept, all names kept), pin
the variation axes if the job has any (`instantiateVariableFont`, on the
subset: the cheaper order) and
write the font back into memory. A `load` job only opens the font and reads
its character map. Interpreter start and imports are outside the timing and
printed in the banner. Timing: the batch doubles until it takes over 100 ms,
then the best of three batches, the last doubling one among them (two where
one operation takes over a second).
"""
import sys
import time

_t0 = time.perf_counter()
import io
import json

import fontTools
from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

IMPORT_MS = (time.perf_counter() - _t0) * 1000


def main():
    work, name = sys.argv[1], sys.argv[2]
    with open(f"{work}/{name}.job", encoding="utf-8") as f:
        job = json.load(f)
    with open(job["font"], "rb") as f:
        data = f.read()
    with open(f"{work}/{job['text']}", encoding="utf-8") as f:
        text = f.read()
    face = job["face"] if data[:4] == b"ttcf" else -1

    def load():
        font = TTFont(io.BytesIO(data), fontNumber=face)
        font.getBestCmap()
        return font["maxp"].numGlyphs

    def run():
        font = TTFont(io.BytesIO(data), fontNumber=face)
        options = subset.Options()
        options.name_IDs = ["*"]
        options.name_languages = ["*"]
        options.notdef_outline = True
        options.hinting = True
        # this module drops these; left in, MATH adds its variant glyphs to the set
        options.drop_tables += ["MATH", "FFTM"]
        if job["mode"] == "pdf":
            options.drop_tables += ["GSUB", "GPOS", "GDEF"]
        s = subset.Subsetter(options)
        s.populate(text=text)
        s.subset(font)
        # pinned after subsetting: the instancer then walks the kept glyphs
        # only, many times faster than pinning the whole font first
        if job["axes"]:
            font = instancer.instantiateVariableFont(font, job["axes"])
        out = io.BytesIO()
        font.save(out)
        return font["maxp"].numGlyphs

    once = load if job["mode"] == "load" else run

    def batch(n):
        t = time.perf_counter_ns()
        for _ in range(n):
            count = once()
        return time.perf_counter_ns() - t, count

    n = 1
    while (probe := batch(n))[0] <= 100_000_000:
        n *= 2
    # the last probe is a measured batch too; a slow operation gets fewer,
    # to keep the whole run short
    best, count = min([probe] + [batch(n) for _ in range(1 if probe[0] > 1_000_000_000 else 2)])
    print(f"fontTools {fontTools.version}, Python {sys.version.split()[0]}, imports {IMPORT_MS:.0f} ms", file=sys.stderr)
    print(f"{name}\t{best / n:.1f}\t{count}")


if __name__ == "__main__":
    main()
