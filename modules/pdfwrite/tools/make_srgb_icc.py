#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes `src/testdata/srgb.icc`: a small sRGB profile (ICC v2.1, matrix/TRC),
made from the sRGB standard's numbers (IEC 61966-2-1), so the repository holds
no profile of anybody's. The primaries are the standard's, adapted to D50.

    python3 modules/pdfwrite/tools/make_srgb_icc.py modules/pdfwrite/src/testdata/srgb.icc
"""
import struct
import sys


def s15(v):
    return struct.pack(">i", round(v * 65536))


def xyz(x, y, z):
    return b"XYZ \0\0\0\0" + s15(x) + s15(y) + s15(z)


def srgb_to_linear(v):
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def text(s):
    return b"text\0\0\0\0" + s.encode("ascii") + b"\0"


def desc(s):
    b = s.encode("ascii") + b"\0"
    # textDescription: ASCII, then empty Unicode and ScriptCode records
    return b"desc\0\0\0\0" + struct.pack(">I", len(b)) + b + struct.pack(">II", 0, 0) + struct.pack(">HB", 0, 0) + bytes(67)


curve = b"curv\0\0\0\0" + struct.pack(">I", 1024) + b"".join(
    struct.pack(">H", round(srgb_to_linear(i / 1023) * 65535)) for i in range(1024)
)
tags = [
    (b"desc", desc("sRGB (pdfwrite test profile)")),
    (b"cprt", text("No copyright: generated from IEC 61966-2-1 numbers")),
    (b"wtpt", xyz(0.9642, 1.0, 0.8249)),
    (b"rXYZ", xyz(0.43607, 0.22249, 0.01392)),
    (b"gXYZ", xyz(0.38515, 0.71687, 0.09708)),
    (b"bXYZ", xyz(0.14307, 0.06061, 0.71410)),
    (b"rTRC", curve),
    (b"gTRC", None),
    (b"bTRC", None),
]
table = b""
body = b""
base = 128 + 4 + 12 * len(tags)
shared = None
for sig, data in tags:
    if data is None:  # the three curves are one
        table += sig + struct.pack(">II", shared[0], shared[1])
        continue
    pad = (-len(body)) % 4
    body += bytes(pad)
    off = base + len(body)
    body += data
    table += sig + struct.pack(">II", off, len(data))
    if sig == b"rTRC":
        shared = (off, len(data))
body += bytes((-len(body)) % 4)
size = base + len(body)
header = (
    struct.pack(">I", size) + b"\0\0\0\0" + bytes([2, 0x10, 0, 0]) + b"mntr" + b"RGB " + b"XYZ "
    + struct.pack(">6H", 2026, 12, 21, 0, 0, 0) + b"acsp" + b"\0\0\0\0" + bytes(4) + bytes(4) + bytes(4) + bytes(8)
    + bytes(4) + s15(0.9642) + s15(1.0) + s15(0.8249) + bytes(4) + bytes(16) + bytes(28)
)
assert len(header) == 128, len(header)
open(sys.argv[1], "wb").write(header + struct.pack(">I", len(tags)) + table + body)
