#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""fontTools reads the subsets `tools/interop.zig` wrote and compares them
with the fonts they came from.

    python3 modules/fontsubset/tools/oracle.py <job.json>...

Each job names the source font, its face, the glyph ids asked for (in the
order of the subset: new id = position) and whether a web font was asked
for. The subset sits beside the job as `<job>.font`. Checked:

- the file opens with its check sums verified, and every table decompiles;
- each glyph asked for draws the same outline as the source's (composites
  decomposed), and has the same advance and left side bearing;
- CFF: the subset is CID-keyed, ROS Adobe-Identity-0, CID = glyph id, and the
  glyph's font dict has the source's FontMatrix and Private values;
- web font: the cmap holds exactly the source's characters whose glyph was
  asked for, `name`, `OS/2` and `post` (version 3) are there, and with
  OTS_SANITIZE set, ots-sanitize accepts the file;
- its WOFF 2.0 (`<job>.woff2`): fontTools opens it and draws every glyph as
  the font file's; `woff2.decompress` gives a font whose every table is the
  font file's (`head` but for its check sum adjustment, flag bit 11 and the
  index format; `glyf` and `loca` as each glyph's outline, box and
  instructions); for TrueType the transformed `glyf` is compared with the one
  fontTools' own encoder makes of the same font file; ots-sanitize accepts it;
- its WOFF 1.0 (`<job>.woff`): fontTools opens it, every table the font
  file's byte for byte; ots-sanitize accepts it.

The CFF table's size is printed beside the one fontTools' own subsetter
writes for the same glyphs (default options: subroutines kept, unused ones
dropped). Exit status 1 at the first job that fails.
"""
import io
import json
import os
import struct
import subprocess
import sys

import brotli
from fontTools import subset
from fontTools.pens.recordingPen import DecomposingRecordingPen
from fontTools.ttLib import TTFont, woff2

DEFAULT_MATRIX = [0.001, 0, 0, 0.001, 0, 0]


def fail(job, msg):
    print("FAIL %s: %s" % (job, msg))
    sys.exit(1)


def outline(font, name):
    gs = font.getGlyphSet()
    pen = DecomposingRecordingPen(gs)
    gs[name].draw(pen)
    return pen.value


def cff_top(font):
    cff = font["CFF "].cff
    return cff[cff.fontNames[0]]


def fd_of(top, gid):
    """The glyph's FontMatrix (the font dict's, else the Top DICT's) and its
    Private values other than the subroutines."""
    if hasattr(top, "FDArray"):
        fd = top.FDArray[top.FDSelect[gid]]
        matrix = fd.rawDict.get("FontMatrix") or top.rawDict.get("FontMatrix") or DEFAULT_MATRIX
        private = fd.Private
    else:
        matrix = top.rawDict.get("FontMatrix") or DEFAULT_MATRIX
        private = top.Private
    values = {k: v for k, v in private.rawDict.items() if k != "Subrs"}
    return [round(x, 9) for x in matrix], values


def woff2_tables(data):
    """The tables of a WOFF 2.0 file as stored in its Brotli stream (glyf
    transformed, loca empty), by tag."""
    n = struct.unpack(">H", data[12:14])[0]
    comp_len = struct.unpack(">L", data[20:24])[0]
    pos, recs = 48, []
    for _ in range(n):
        flags = data[pos]
        pos += 1
        if flags & 63 == 63:
            tag = data[pos:pos + 4].decode("latin-1")
            pos += 4
        else:
            tag = woff2.woff2KnownTags[flags & 63]
        orig, rest = woff2.unpackBase128(data[pos:])
        pos = len(data) - len(rest)
        length = orig
        if (tag in ("glyf", "loca")) == (flags >> 6 == 0):
            length, rest = woff2.unpackBase128(data[pos:])
            pos = len(data) - len(rest)
        recs.append((tag, length))
    stream = brotli.decompress(data[pos:pos + comp_len])
    out, at = {}, 0
    for tag, length in recs:
        out[tag] = stream[at:at + length]
        at += length
    if at != len(stream):
        raise ValueError("the stream holds %d bytes, the directory %d" % (len(stream), at))
    return out


def glyph_parts(font, name):
    g = font["glyf"][name]
    if g.numberOfContours == 0:
        return None
    program = g.program.getBytecode() if hasattr(g, "program") else b""
    return (g.xMin, g.yMin, g.xMax, g.yMax, program)


def ots_accepts(name, path):
    ots = os.environ.get("OTS_SANITIZE")
    if not ots:
        return False
    r = subprocess.run([ots, path], capture_output=True, text=True)
    if r.returncode != 0:
        fail(name, "ots-sanitize %s: %s%s" % (os.path.basename(path), r.stdout, r.stderr))
    return True


def check_woff(name, font_path, ours):
    """The WOFF 2.0 and WOFF 1.0 beside the font file."""
    base = font_path[: -len(".font")]
    raw = open(font_path, "rb").read()
    order = ours.getGlyphOrder()
    truetype = "glyf" in ours
    notes = []

    # WOFF 2.0: opened, drawn, decompressed
    w2_path = base + ".woff2"
    w2_bytes = open(w2_path, "rb").read()
    w2 = TTFont(w2_path)
    if w2.flavor != "woff2" or w2.getGlyphOrder() != order:
        fail(name, "woff2: flavor %r, %d glyphs" % (w2.flavor, len(w2.getGlyphOrder())))
    for n in order:
        if outline(w2, n) != outline(ours, n):
            fail(name, "woff2: glyph %s drawn differently" % n)
    buf = io.BytesIO()
    woff2.decompress(w2_path, buf)
    back = TTFont(io.BytesIO(buf.getvalue()))
    if sorted(back.reader.keys()) != sorted(ours.reader.keys()):
        fail(name, "woff2: tables %r, font file %r" % (sorted(back.reader.keys()), sorted(ours.reader.keys())))
    for tag in ours.reader.keys():
        a, b = ours.reader[tag], w2.reader[tag]
        if tag in ("glyf", "loca"):
            continue
        if tag == "head":
            free = {8: 0xFF, 9: 0xFF, 10: 0xFF, 11: 0xFF, 16: 0x08, 51: 0x01}
            if len(a) != len(b) or any((x ^ y) & ~free.get(i, 0) for i, (x, y) in enumerate(zip(a, b))):
                fail(name, "woff2: head differs")
            if not b[16] & 0x08:
                fail(name, "woff2: head flag bit 11 not set")
        elif a != b:
            fail(name, "woff2: table %s differs after decompression" % tag)
    if truetype:
        for n in order:
            if glyph_parts(back, n) != glyph_parts(ours, n) or outline(back, n) != outline(ours, n):
                fail(name, "woff2: glyph %s: box or instructions %r, font file %r" % (n, glyph_parts(back, n), glyph_parts(ours, n)))
    theirs = io.BytesIO()
    woff2.compress(io.BytesIO(raw), theirs)
    theirs = theirs.getvalue()
    if truetype:
        same = woff2_tables(w2_bytes)["glyf"] == woff2_tables(theirs)["glyf"]
        notes.append("transformed glyf %s fontTools'" % ("identical to" if same else "DIFFERS from"))
    ots2 = ots_accepts(name, w2_path)

    # WOFF 1.0: every table the same bytes
    w1_path = base + ".woff"
    w1 = TTFont(w1_path)
    if w1.flavor != "woff":
        fail(name, "woff: flavor %r" % w1.flavor)
    if sorted(w1.reader.keys()) != sorted(ours.reader.keys()):
        fail(name, "woff: tables differ")
    for tag in ours.reader.keys():
        if w1.reader[tag] != ours.reader[tag]:
            fail(name, "woff: table %s differs" % tag)
    for n in order:
        if outline(w1, n) != outline(ours, n):
            fail(name, "woff: glyph %s drawn differently" % n)
    t1 = TTFont(io.BytesIO(raw))
    t1.flavor = "woff"
    b1 = io.BytesIO()
    t1.save(b1, reorderTables=False)
    ots1 = ots_accepts(name, w1_path)
    notes.append("WOFF2 %d B (fontTools %d), WOFF %d B (fontTools %d), font file %d B%s" % (
        len(w2_bytes), len(theirs), os.path.getsize(w1_path), len(b1.getvalue()), len(raw),
        ", ots-sanitize accepts both" if ots1 and ots2 else ""))
    return "; ".join(notes)


def fonttools_cff_size(src_path, face, gids):
    f = TTFont(src_path, fontNumber=face)
    opts = subset.Options()
    opts.notdef_outline = True
    opts.layout_features = []
    opts.drop_tables += ["GSUB", "GPOS", "GDEF", "BASE", "VORG"]
    s = subset.Subsetter(opts)
    s.populate(gids=gids)
    s.subset(f)
    buf = io.BytesIO()
    f.save(buf)
    return len(TTFont(io.BytesIO(buf.getvalue())).reader["CFF "])


def check(job_path):
    with open(job_path) as fh:
        job = json.load(fh)
    font_path = job_path[: -len(".json")] + ".font"
    name = os.path.basename(job_path)[: -len(".json")]
    src = TTFont(job["source"], fontNumber=job["face"], lazy=True)
    ours = TTFont(font_path, checkChecksums=2)
    for tag in ours.keys():
        if tag != "GlyphOrder":
            ours[tag]
    requested = job["requested"]
    order = ours.getGlyphOrder()
    if len(order) != job["glyphs"]:
        fail(name, "%d glyphs, the program counted %d" % (len(order), job["glyphs"]))
    src_order = src.getGlyphOrder()
    cff = job["outlines"] == "cff"
    if cff:
        top = cff_top(ours)
        if getattr(top, "ROS", None) != ("Adobe", "Identity", 0):
            fail(name, "ROS %r" % (getattr(top, "ROS", None),))
        if len(order) != len(requested):
            fail(name, "a CFF subset has no components to add")
        for i, n in enumerate(order[1:], 1):
            if n != "cid%05d" % i:
                fail(name, "glyph %d is %s" % (i, n))
        src_top = cff_top(src)
    for new, old in enumerate(requested):
        a, b = outline(ours, order[new]), outline(src, src_order[old])
        if a != b:
            fail(name, "glyph %d (source %d): outline differs\n  ours   %r\n  source %r" % (new, old, a[:6], b[:6]))
        if ours["hmtx"][order[new]] != src["hmtx"][src_order[old]]:
            fail(name, "glyph %d: metrics %r, source %r" % (new, ours["hmtx"][order[new]], src["hmtx"][src_order[old]]))
        if cff and fd_of(top, new) != fd_of(src_top, old):
            fail(name, "glyph %d: font dict %r, source %r" % (new, fd_of(top, new), fd_of(src_top, old)))
    web = ("cmap", "name", "OS/2", "post")
    if job["cmap"]:
        for tag in web:
            if tag not in ours:
                fail(name, "no %s" % tag)
        if ours["post"].formatType != 3.0:
            fail(name, "post format %r" % ours["post"].formatType)
        index = {g: i for i, g in enumerate(requested)}
        want = {}
        for cp, gname in src.getBestCmap().items():
            g = src.getGlyphID(gname)
            if g in index:
                want[cp] = index[g]
        got = {cp: ours.getGlyphID(n) for cp, n in ours.getBestCmap().items()}
        if got != want:
            fail(name, "cmap differs: missing %r, extra %r" % (
                sorted(set(want.items()) - set(got.items()))[:8], sorted(set(got.items()) - set(want.items()))[:8]))
        ots = ots_accepts(name, font_path)
        extra = "cmap of %d characters%s; %s" % (len(got), ", ots-sanitize accepts it" if ots else "", check_woff(name, font_path, ours))
    else:
        for tag in web:
            if tag in ours:
                fail(name, "%s without the option" % tag)
        extra = "no cmap"
    size = ""
    if cff:
        try:
            theirs = "%d" % fonttools_cff_size(job["source"], job["face"], requested)
        except Exception as e:  # it renumbers only numbers written before the call
            theirs = "fails, %s" % type(e).__name__
        size = ", CFF %d bytes (fontTools' subsetter: %s)" % (len(ours.reader["CFF "]), theirs)
    print("ok %s: %d glyphs drawn equal, %s%s" % (name, len(requested), extra, size))


for path in sys.argv[1:]:
    check(path)
