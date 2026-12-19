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
