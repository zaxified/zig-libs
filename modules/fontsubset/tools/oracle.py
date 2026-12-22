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
  OTS_SANITIZE set, ots-sanitize accepts the file.

The CFF table's size is printed beside the one fontTools' own subsetter
writes for the same glyphs (default options: subroutines kept, unused ones
dropped). Exit status 1 at the first job that fails.
"""
import io
import json
import os
import subprocess
import sys

from fontTools import subset
from fontTools.pens.recordingPen import DecomposingRecordingPen
from fontTools.ttLib import TTFont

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
        ots = os.environ.get("OTS_SANITIZE")
        if ots:
            r = subprocess.run([ots, font_path], capture_output=True, text=True)
            if r.returncode != 0:
                fail(name, "ots-sanitize: %s%s" % (r.stdout, r.stderr))
        extra = "cmap of %d characters%s" % (len(got), ", ots-sanitize accepts it" if ots else "")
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
