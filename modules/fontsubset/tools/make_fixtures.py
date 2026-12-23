#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes src/testdata: a small TrueType font drawn here, and what fontTools
reads from it and makes of it.

    python3 modules/fontsubset/tools/make_fixtures.py

Made with fontTools 4.61.1. The outlines are boxes and triangles of our own,
so the fixture has no third party's rights in it. The goldens are fontTools'
output: `glyphs.tsv` (code point, glyph, advance, left side bearing), and the
subsets whose glyf/loca/hmtx tables the tests compare byte by byte.
"""
import array
import os

from fontTools import subset
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.tables import ttProgram

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "testdata")


def program(code):
    p = ttProgram.Program()
    p.fromBytecode(bytes(code))
    return p


def shape(*polys, hint=b""):
    pen = TTGlyphPen(None)
    for poly in polys:
        pen.moveTo(poly[0])
        for p in poly[1:]:
            pen.lineTo(p)
        pen.closePath()
    g = pen.glyph()
    g.program = program(hint)
    return g


def composite(glyphs, parts, hint=b""):
    pen = TTGlyphPen(glyphs)
    for name, matrix in parts:
        pen.addComponent(name, matrix)
    g = pen.glyph()
    if hint:
        g.program = program(hint)
    return g


order = [".notdef", "space", "A", "B", "x", "acute", "ring", "Aacute", "Aring", "Aringacute", "onehalf",
         "flipped", "slanted", "smile", "wink"] + ["cp%04x" % c for c in range(0x410, 0x41A)]
glyphs = {
    ".notdef": shape([(50, 0), (50, 700), (450, 700), (450, 0)], [(100, 50), (400, 50), (400, 650), (100, 650)]),
    "space": shape(),
    "A": shape([(20, 0), (300, 700), (580, 0)], [(200, 150), (400, 150), (300, 400)], hint=[0xB0, 1, 0x21]),
    "B": shape([(60, 0), (60, 700), (500, 350)]),
    "x": shape([(10, 0), (240, 500), (470, 0), (240, 120)], hint=[0xB0, 7, 0x21]),
    "acute": shape([(-200, 750), (-100, 900), (-50, 750)]),
    "ring": shape([(-150, 750), (-150, 900), (0, 900), (0, 750)], [(-120, 780), (-30, 780), (-30, 870), (-120, 870)]),
}
# offsets that fit a byte and that need a word; a composite of a composite; a scale, two scales, a matrix
glyphs["Aacute"] = composite(glyphs, [("A", (1, 0, 0, 1, 0, 0)), ("acute", (1, 0, 0, 1, 425, 10))], hint=[0xB0, 3, 0x21])
glyphs["Aring"] = composite(glyphs, [("A", (1, 0, 0, 1, 0, 0)), ("ring", (1, 0, 0, 1, 120, 0))])
glyphs["Aringacute"] = composite(glyphs, [("Aring", (1, 0, 0, 1, 0, 0)), ("acute", (1, 0, 0, 1, 425, 200))])
glyphs["onehalf"] = composite(glyphs, [("B", (0.5, 0, 0, 0.5, 0, 350)), ("x", (0.5, 0, 0, 0.5, 300, 0))])
glyphs["flipped"] = composite(glyphs, [("B", (1, 0, 0, -0.75, 0, 700))])
glyphs["slanted"] = composite(glyphs, [("x", (1, 0.25, 0.5, 1, 0, 0))])
glyphs["smile"] = shape([(0, 0), (0, 800), (800, 800), (800, 0)], [(100, 300), (400, 100), (700, 300)])
glyphs["wink"] = shape([(0, 0), (0, 800), (800, 800), (800, 0)])
for i in range(0x410, 0x41A):
    glyphs["cp%04x" % i] = shape([(0, 0), (0, 100 + i - 0x410), (100, 0)])

widths = {n: 600 for n in order}
widths.update({".notdef": 500, "space": 250, "x": 480, "acute": 0, "ring": 0, "onehalf": 650, "smile": 800, "wink": 800})

# not consecutive, so format 4 needs its glyph array; Cyrillic backwards
cmap = {0x20: "space", 0xA0: "space", 0x41: "A", 0x42: "B", 0x78: "x", 0xC1: "Aacute", 0xC5: "Aring", 0xBD: "onehalf",
        0x1FA: "Aringacute", 0x301: "acute", 0x30A: "ring", 0x2200: "flipped", 0x2201: "slanted",
        0x1F600: "smile", 0x1F601: "wink"}
cmap.update({c: "cp%04x" % (0x410 + 0x419 - c) for c in range(0x410, 0x41A)})

fb = FontBuilder(1000, isTTF=True)
fb.setupGlyphOrder(order)
fb.setupCharacterMap(cmap)
fb.setupGlyf(glyphs)
glyf = fb.font["glyf"]
fb.setupHorizontalMetrics({n: (widths[n], getattr(glyf[n], "xMin", 0)) for n in order})
fb.setupHorizontalHeader(ascent=950, descent=-250, lineGap=40)
fb.setupNameTable({"familyName": "Fixture", "styleName": "SemiBold", "psName": "Fixture-SemiBold"})
fb.setupOS2(version=4, usWeightClass=600, fsType=0, sCapHeight=700, sxHeight=500)
fb.setupPost(italicAngle=-9.5)
for name, code in (("fpgm", [0xB0, 0, 0x2C, 0x2D]), ("prep", [0xB0, 1, 0xB0, 1, 0x1D])):
    fb.font[name] = newTable(name)
    fb.font[name].program = program(code)
fb.font["cvt "] = newTable("cvt ")
fb.font["cvt "].values = array.array("h", [0, 700, 500])
fb.font["head"].created = fb.font["head"].modified = 3849120000
fb.font.recalcTimestamp = False
path = os.path.join(HERE, "fixture.ttf")
fb.save(path)

font = TTFont(path)
best = font.getBestCmap()
probes = sorted(set(list(best) + [0x1F, 0x21, 0x40, 0x43, 0x9F, 0xA1, 0x40F, 0x41A, 0x21FF, 0x2202, 0xFFFF, 0x1F5FF, 0x1F602]))
with open(os.path.join(HERE, "glyphs.tsv"), "w") as out:
    for cp in probes:
        name = best.get(cp, ".notdef")
        adv, lsb = font["hmtx"][name]
        out.write("%04x\t%d\t%d\t%d\n" % (cp, font.getGlyphID(name), adv, lsb))

wanted = ["A", "Aacute", "Aringacute", "onehalf", "flipped", "slanted", "smile"]
for hinting in (True, False):
    opts = subset.Options()
    opts.hinting = hinting
    opts.notdef_outline = True
    opts.layout_features = []
    opts.recalc_timestamp = False
    f = TTFont(path, recalcTimestamp=False)
    s = subset.Subsetter(opts)
    s.populate(glyphs=wanted)
    s.subset(f)
    f.save(os.path.join(HERE, "subset_%s.ttf" % ("hinted" if hinting else "unhinted")))
    ids = sorted(font.getGlyphID(n) for n in f.getGlyphOrder())
with open(os.path.join(HERE, "subset_glyphs.txt"), "w") as out:
    out.write("".join("%d\n" % i for i in ids))

# fontTools' WOFF 2.0 transform of `glyf` (W3C WOFF 2.0, §5.1) for both
# subsets: the tests compare the module's transform with it byte for byte.
import io
from fontTools.ttLib import woff2

for kind in ("hinted", "unhinted"):
    buf = io.BytesIO()
    woff2.compress(os.path.join(HERE, "subset_%s.ttf" % kind), buf)
    buf.seek(0)
    reader = woff2.WOFF2Reader(buf)
    with open(os.path.join(HERE, "woff2_glyf_%s.bin" % kind), "wb") as out:
        out.write(reader.tables["glyf"].loadData(reader.transformBuffer))
    # and of `hmtx` (§5.4), which fontTools applies only when asked
    buf = io.BytesIO()
    woff2.compress(os.path.join(HERE, "subset_%s.ttf" % kind), buf, transform_tables={"glyf", "loca", "hmtx"})
    buf.seek(0)
    reader = woff2.WOFF2Reader(buf)
    assert reader.tables["hmtx"].transformed
    with open(os.path.join(HERE, "woff2_hmtx_%s.bin" % kind), "wb") as out:
        out.write(reader.tables["hmtx"].loadData(reader.transformBuffer))


# ── CFF (PostScript) outlines ────────────────────────────────────────────────
# Two fonts with charstrings written here by hand, so the subroutines are
# known: a name-keyed one (`fixture_cff.otf`, 2048 units to the em, 1300 local
# subroutines so the bias changes when unused ones go) and a CID-keyed one with
# three font dicts (`fixture_cid.otf`). What the tests and the oracle need to
# know of them is in `cff_glyphs.txt`.

from fontTools.cffLib import FDArrayIndex, FDSelect, FontDict, PrivateDict, SubrsIndex
from fontTools.misc.psCharStrings import T2CharString

LB, GB = 1131, 107  # biases of 1300 local and 5 global subroutines


def cff_font(path, upem, order, programs, cmap, gsubrs, lsubrs, cid_fds=None):
    fb = FontBuilder(upem, isTTF=False)
    fb.setupGlyphOrder(order)
    fb.setupCharacterMap(cmap)
    css = {n: T2CharString(program=list(programs[n])) for n in order}
    fb.setupCFF("FixtureCFF-Regular" if cid_fds is None else "FixtureCID-Regular", {"FullName": "Fixture CFF"}, css,
                {"defaultWidthX": 500, "nominalWidthX": 400, "BlueValues": [-10, 0, 700, 710]})
    cff = fb.font["CFF "].cff
    top = cff.topDictIndex[0]
    for prog in gsubrs:
        cff.GlobalSubrs.append(T2CharString(program=list(prog)))
    if cid_fds is None:
        subrs = SubrsIndex()
        for prog in lsubrs:
            subrs.append(T2CharString(program=list(prog)))
        top.Private.Subrs = subrs
    else:
        fds, select = cid_fds
        top.ROS = ("Adobe", "Identity", 0)
        top.CIDCount = len(order)
        array = FDArrayIndex()
        for i, progs in enumerate(fds):
            fd = FontDict()
            fd.setCFF2(False)
            fd.FontName = "FixtureCID-FD%d" % i
            p = PrivateDict()
            p.defaultWidthX = 300 + i
            p.nominalWidthX = 200 + i
            p.BlueValues = [-10 - i, 0, 700, 710 + i]
            if progs:
                p.Subrs = SubrsIndex()
                for prog in progs:
                    p.Subrs.append(T2CharString(program=list(prog)))
            fd.Private = p
            array.append(fd)
        if len(fds) > 2:
            array[2].FontMatrix = [0.001, 0, 0, 0.001, 0, 0]
        top.FDArray = array
        sel = FDSelect()
        sel.format = 3
        sel.gidArray = list(select)
        top.FDSelect = sel
        del top.Private
        top.CharStrings.fdArray = array
        top.CharStrings.fdSelect = sel
        for gid, name in enumerate(order):
            cs = top.CharStrings[name]
            cs.private = array[select[gid]].Private
    widths = {n: 400 + 20 * i for i, n in enumerate(order)}
    fb.setupHorizontalMetrics({n: (widths[n], 10 * (i % 4)) for i, n in enumerate(order)})
    fb.setupHorizontalHeader(ascent=int(upem * 0.95), descent=-int(upem / 4), lineGap=0)
    fb.setupNameTable({"familyName": "Fixture CFF", "styleName": "Regular", "psName": "FixtureCFF-Regular"})
    fb.setupOS2(version=4, usWeightClass=400, fsType=0, sCapHeight=700, sxHeight=500)
    fb.setupPost()
    fb.font["head"].created = fb.font["head"].modified = 3849120000
    fb.font.recalcTimestamp = False
    fb.save(path)


tri = [0, 300, "rlineto", 300, -300, "rlineto", "return"]
local = [["return"]] * 1300
local[3] = tri
local[700] = [3 - LB, "callsubr", 50, 50, "rlineto", "return"]  # a subroutine that calls one
local[1299] = [3 - LB, "return"]  # leaves the number of another on the stack
glob = [[0, 100, "rlineto", 100, 0, "rlineto", "return"], [0 - GB, "callgsubr", "return"], ["return"], ["return"], ["return"]]
order_cff = [".notdef", "space", "A", "B", "C", "D", "acute", "Aacute", "F", "smile"]
prog_cff = {
    ".notdef": [100, 0, "rmoveto", 0, 700, "rlineto", 400, 0, "rlineto", 0, -700, "rlineto", "endchar"],
    "space": [250, "endchar"],
    "A": [0, 50, "hstem", 100, 0, "rmoveto", 700 - LB, "callsubr", "endchar"],
    # stems by hstemhm, two more implied by the hintmask, a counter mask
    "B": [0, 40, 600, 40, "hstemhm", 10, 20, "hintmask", b"\xe0", 50, 0, "rmoveto", 1 - GB, "callgsubr",
          "cntrmask", b"\xa0", 20, 20, "rlineto", "endchar"],
    "C": [520, 10, 10, "rmoveto", 100, 50, 100, 0, 100, -50, 100, -50, 100, 0, 100, 50, 50, "flex",
          0, 300, "rlineto", 30, 40, 50, 60, 70, 80, 90, "hflex", "endchar"],
    "D": [20, 20, "rmoveto", 3 - LB, "callsubr", 0 - GB, "callgsubr", "endchar"],
    "acute": [200, 700, "rmoveto", 100, 100, "rlineto", 50, -100, "rlineto", "endchar"],
    # seac: A (StandardEncoding 65) with acute (194) on it
    "Aacute": [150, 0, 65, 194, "endchar"],
    # the number of the subroutine to call comes from another subroutine
    "F": [100, 0, "rmoveto", 1299 - LB, "callsubr", "callsubr", "endchar"],
    "smile": [0, 0, "rmoveto", 0, 800, "rlineto", 800, 0, "rlineto", "endchar"],
}
cmap_cff = {0x20: "space", 0x41: "A", 0x391: "A", 0x42: "B", 0x43: "C", 0x44: "D", 0xB4: "acute", 0xC1: "Aacute",
            0x46: "F", 0x1F600: "smile"}
cff_font(os.path.join(HERE, "fixture_cff.otf"), 2048, order_cff, prog_cff, cmap_cff, glob, local)

# CID-keyed: three font dicts, the first two with subroutines of their own
order_cid = [".notdef"] + ["cid%05d" % i for i in range(1, 12)]
select = [0, 0, 1, 1, 2, 0, 2, 1, 0, 2, 2, 1]
fd_subrs = [
    [tri, [0 - GB, "callgsubr", "return"], ["return"]],  # FD0: bias 107
    [["return"], [0, 200, "rlineto", 200, 0, "rlineto", "return"]],  # FD1
    None,  # FD2: none
]
# the third global subroutine calls local subroutine 0 of whichever font dict calls it
gl_cid = [[0, 100, "rlineto", 100, 0, "rlineto", "return"], [30, 30, "rlineto", "return"], [0 - GB, "callsubr", "return"]]
prog_cid = {}
for gid, name in enumerate(order_cid):
    fd = select[gid]
    body = [10 * gid, 0, "rmoveto"]
    if fd == 0:
        body += [(gid % 2) - GB, "callsubr"]
    elif fd == 1:
        body += [1 - GB, "callsubr"]
    else:
        body += [0 - GB, "callgsubr", 0, 50, "rlineto"]
    if gid in (8, 11):  # FD0 and FD1
        body += [2 - GB, "callgsubr"]
    prog_cid[name] = ([600] if gid % 3 == 0 else []) + body + ["endchar"]
cmap_cid = {0x4E00 + gid: name for gid, name in enumerate(order_cid) if gid}
cff_font(os.path.join(HERE, "fixture_cid.otf"), 1000, order_cid, prog_cid, cmap_cid, gl_cid, None,
         cid_fds=(fd_subrs, select))
