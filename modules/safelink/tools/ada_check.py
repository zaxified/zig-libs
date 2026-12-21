#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ask ada (the WHATWG URL parser, PyPI `ada-url`) about each URL safelink wrote.

    ada_check.py <urls.txt> <verdicts.tsv>

`urls.txt`: one URL per line (safelink writes plain printable ASCII, no blanks).
`verdicts.tsv`: first line `# ada <C library version> ada-url <binding version>`,
then `url TAB ok TAB protocol TAB hostname TAB port` for each URL (ok is 1 when ada
parses it as an absolute URL, else 0 and the rest empty).
Run it from the venv of `tools/README.md`; `interop.zig` starts it.
"""
import importlib.metadata
import sys

import ada_url


def main() -> int:
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="ascii") as f:
        urls = [line.rstrip("\n") for line in f]
    with open(dst, "w", encoding="ascii") as out:
        out.write(f"# ada {ada_url.get_version()} ada-url {importlib.metadata.version('ada-url')}\n")
        for u in urls:
            try:
                r = ada_url.parse_url(u)
                out.write(f"{u}\t1\t{r['protocol']}\t{r['hostname']}\t{r['port']}\n")
            except ValueError:
                out.write(f"{u}\t0\t\t\t\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
