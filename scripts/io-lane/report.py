"""report.py held <run log> | report.py stacks <gdb output>: condensed, one line per distinct case."""
import collections
import re
import sys

mode, path = sys.argv[1:]
seen = collections.Counter()


def held(lines):
    """The operation called under a lock and the first three frames from a module."""
    op, frames = None, []
    for line in lines:
        start = re.match(r"HELD (\w+)", line)
        if start or re.match(r"\d+/\d+ ", line):
            if op:
                seen[f"{op}: " + " < ".join(frames)] += 1
            op, frames = (start[1] if start else None), []
            continue
        m = re.search(r"modules/(\S+?):(\d+):\d+: 0x\w+ in (\S+)", line)
        if op and m and len(frames) < 3:
            frames.append(f"{m[1].replace('/src', '')}:{m[2]} {m[3].split('__func')[0]}")
    if op:
        seen[f"{op}: " + " < ".join(frames)] += 1


def stacks(lines):
    """Each thread's first six frames from a module, zio or std.Io."""
    frames = None
    for line in lines:
        if re.match(r"Thread \d+\.\d+ \(", line):
            if frames:
                seen[" < ".join(frames[:6])] += 1
            frames = []
        m = re.match(r"#\d+\s+(?:0x\w+ in )?(.+?) \(.*?(?:at|from) (\S+)", line)
        if m and frames is not None and re.search(r"/modules/|/zio/|lib/std/Io|atomic", m[2]):
            frames.append(m[1].split(".")[-1][:40] + "@" + re.sub(".*/", "", m[2]))
    if frames:
        seen[" < ".join(frames[:6])] += 1


{"held": held, "stacks": stacks}[mode](open(path, errors="replace"))
for text, n in seen.most_common(20):
    print(f"   {mode.upper()} {n}x {text}")
