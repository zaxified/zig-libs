#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes src/testdata/fixture_var.ttf, a small variable TrueType font drawn
here, and src/testdata/var_goldens.txt, what fontTools' instancer makes of it
at a dozen locations.

    python3 modules/fontsubset/tools/make_var_fixture.py

Made with fontTools 4.61.1. The outlines are triangles and boxes of our own.
The font has two axes (wght 100-400-900, wdth 75-100-125), four named
instances, an `avar` that bends wght, a `gvar` with tuples of one and two
axes, intermediate regions (positive and negative), points listed and points
left to be inferred, shared and private point numbers, phantom point deltas
(advances that vary), composites moved by offset, scaled, and placed by
anchor points, a `cvt ` varied by `cvar`, an `MVAR` (x and cap height, the
typographic ascender hhea follows, underline, caret, strikeout, a tag nobody
knows), an `HVAR` whose deltas are wrong on purpose (a full instance takes its
advances from gvar's phantom points; fontTools ignores HVAR there) and a
`STAT`.

`var_goldens.txt`, per location (the axis values given, user units):

    location wght=650 wdth=110
    glyph <gid> <advance> <lsb> <xMin> <yMin> <xMax> <yMax> [x,y ...]
        a composite: c<gid>:<x>,<y> per component placed by offset,
        a<gid>:<first>,<second> per component placed by points
    cvt <values>
    hhea <ascent> <descent> <lineGap> <advanceWidthMax> <minLeftSideBearing>
         <minRightSideBearing> <xMaxExtent> <caretSlopeRise> <caretSlopeRun> <caretOffset>
    os2 <weightClass> <widthClass> <typoAscender> <typoDescender> <typoLineGap>
        <winAscent> <winDescent> <xHeight> <capHeight> <strikeoutSize> <strikeoutPosition>
    post <italicAngle as 16.16> <underlinePosition> <underlineThickness>
    head <xMin> <yMin> <xMax> <yMax>

each read back from the instance fontTools wrote (so after its rounding).
"""
import array
import io
import os

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.tables import otTables as ot
from fontTools.ttLib.tables import ttProgram
from fontTools.ttLib.tables._g_l_y_f import Glyph, GlyphComponent
from fontTools.ttLib.tables.TupleVariation import TupleVariation
from fontTools.varLib import builder, instancer

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "testdata")
FONT = os.path.join(HERE, "fixture_var.ttf")
GOLDENS = os.path.join(HERE, "var_goldens.txt")

AXES = [("wght", 100, 400, 900, "Weight"), ("wdth", 75, 100, 125, "Width")]
TAGS = [a[0] for a in AXES]


def program(code):
    p = ttProgram.Program()
    p.fromBytecode(bytes(code))
    return p


def shape(*contours, hint=b""):
    """Contours of (x, y, on-curve) points."""
    pen = TTGlyphPen(None)
    for c in contours:
        pen.moveTo(c[0][:2])
        k = 1
        while k < len(c):
            if c[k][2]:
                pen.lineTo(c[k][:2])
                k += 1
            else:
                pen.qCurveTo(c[k][:2], c[k + 1][:2] if k + 1 < len(c) else c[0][:2])
                k += 2
        pen.closePath()
    g = pen.glyph()
    g.program = program(hint)
    return g


def component(name, x=None, y=None, first=None, second=None, scale=None):
    c = GlyphComponent()
    c.glyphName = name
    c.flags = 0
    if first is not None:
        c.firstPt, c.secondPt = first, second
    else:
        c.x, c.y = x, y
    if scale is not None:
        c.transform = [[scale, 0], [0, scale]]
    return c


def composite(*components, hint=b""):
    g = Glyph()
    g.numberOfContours = -1
    g.components = list(components)
    if hint:
        g.program = program(hint)
    return g


order = [".notdef", "space", "A", "acute", "ring", "Aacute", "Aring", "Asmall", "B"]
glyphs = {
    ".notdef": shape([(50, 0, 1), (50, 700, 1), (450, 700, 1), (450, 0, 1)],
                     [(100, 50, 1), (400, 50, 1), (400, 650, 1), (100, 650, 1)]),
    "space": shape(),
    # an outer triangle with a curve, an inner one: 7 points
    "A": shape([(20, 0, 1), (300, 700, 1), (450, 350, 0), (580, 0, 1)],
               [(200, 150, 1), (400, 150, 1), (300, 400, 1)], hint=[0xB0, 1, 0x21]),
    "acute": shape([(100, 600, 1), (220, 760, 1), (260, 730, 1)]),
    "ring": shape([(0, 0, 1), (60, 60, 0), (120, 0, 1), (60, -60, 0)]),
    "Aacute": composite(component("A", 0, 0), component("acute", 150, 10)),
    # the ring's first point on A's apex (point 1)
    "Aring": composite(component("A", 0, 0), component("ring", first=1, second=0)),
    "Asmall": composite(component("A", 100, 0, scale=0.5), hint=b""),
    "B": shape([(60, 0, 1), (60, 700, 1), (300, 700, 0), (500, 525, 1), (300, 350, 0), (500, 175, 1), (300, 0, 0)]),
}
advances = {".notdef": 500, "space": 250, "A": 600, "acute": 300, "ring": 120, "Aacute": 600,
            "Aring": 600, "Asmall": 400, "B": 550}

fb = FontBuilder(1000, isTTF=True)
fb.setupGlyphOrder(order)
fb.setupCharacterMap({0x20: "space", 0x41: "A", 0xB4: "acute", 0x2DA: "ring", 0xC1: "Aacute", 0xC5: "Aring",
                      0x1D00: "Asmall", 0x42: "B"})
fb.setupGlyf(glyphs)
glyf = fb.font["glyf"]
metrics = {}
for name in order:
    g = glyf[name]
    g.recalcBounds(glyf)
    metrics[name] = (advances[name], getattr(g, "xMin", 0))
fb.setupHorizontalMetrics(metrics)
fb.setupHorizontalHeader(ascent=800, descent=-200, lineGap=0, caretSlopeRise=1, caretSlopeRun=0, caretOffset=0)
fb.setupNameTable({"familyName": "FixtureVar", "styleName": "Regular"})
fb.setupOS2(version=4, sTypoAscender=800, sTypoDescender=-200, sTypoLineGap=0, usWinAscent=900,
            usWinDescent=250, sxHeight=500, sCapHeight=700, usWeightClass=400, usWidthClass=5,
            yStrikeoutSize=50, yStrikeoutPosition=300)
fb.setupPost(underlinePosition=-100, underlineThickness=50)
fb.setupFvar(AXES, [
    dict(location=dict(wght=100, wdth=100), stylename="Thin"),
    dict(location=dict(wght=400, wdth=100), stylename="Regular"),
    dict(location=dict(wght=700, wdth=100), stylename="Bold"),
    dict(location=dict(wght=700, wdth=75), stylename="Condensed Bold", postscriptfontname="FixtureVar-CondensedBold"),
])
avar = fb.font["avar"] = newTable("avar")
avar.segments = {"wght": {-1.0: -1.0, -0.5: -0.75, 0.0: 0.0, 0.5: 0.3, 1.0: 1.0}, "wdth": {}}

N = None  # a point left to be inferred


def tv(region, deltas):
    return TupleVariation(region, list(deltas))


gvar = {
    # 7 points + 4 phantom
    "A": [
        tv({"wght": (0, 1, 1)}, [(-10, 0), (0, 20), N, (30, 0), (-5, -5), N, (0, -30), (0, 0), (40, 0), N, N]),
        tv({"wght": (-1, -1, 0)}, [(5, 0), (0, -8), (3, 3), (-12, 0), (2, 2), (-2, 2), (0, 9), (0, 0), (-20, 0), (0, 0), (0, 0)]),
        tv({"wght": (0, 0.5, 1)}, [(7, 1), N, N, (-7, 1), N, N, N, (0, 0), (11, 0), N, N]),
        tv({"wdth": (0, 1, 1)}, [(-30, 0), N, (15, 0), (60, 0), N, N, N, N, (80, 0), N, N]),
        tv({"wdth": (-1, -1, 0)}, [(20, 0), N, N, (-40, 0), (10, 0), (-10, 0), N, (0, 0), (-50, 0), N, N]),
        tv({"wdth": (-1, -0.5, 0)}, [(3, 0), (1, 1), N, N, N, N, N, N, (-3, 0), N, N]),
        tv({"wght": (0, 1, 1), "wdth": (0, 1, 1)}, [(-3, 2), N, N, (9, 2), N, N, N, (0, 0), (5, 0), N, N]),
    ],
    "acute": [
        tv({"wght": (0, 1, 1)}, [(0, 0), (10, 5), (25, -5), (0, 0), (15, 0), N, N]),
        tv({"wdth": (0, 1, 1)}, [(5, 0), (5, 0), (5, 0), (0, 0), (10, 0), N, N]),
    ],
    "ring": [tv({"wght": (0, 1, 1)}, [N, (5, 5), (10, 0), N, (0, 0), (10, 0), N, N])],
    # composites: one "point" per component, then the phantom points
    "Aacute": [
        tv({"wght": (0, 1, 1)}, [(0, 0), (35, 7), (0, 0), (40, 0), N, N]),
        tv({"wdth": (0, 1, 1)}, [(0, 0), (20, 0), (0, 0), (80, 0), N, N]),
        tv({"wght": (0, 0.5, 1)}, [(0, 0), (3, 1), N, N, N, N]),
    ],
    "Aring": [tv({"wght": (0, 1, 1)}, [(0, 0), (99, 99), (0, 0), (40, 0), N, N])],
    "Asmall": [
        tv({"wght": (0, 1, 1)}, [(13, 0), (0, 0), (27, 0), N, N]),
        tv({"wdth": (-1, -1, 0)}, [(-7, 3), (0, 0), (-25, 0), N, N]),
    ],
    "space": [tv({"wght": (0, 1, 1)}, [(0, 0), (50, 0), N, N]), tv({"wdth": (0, 1, 1)}, [(0, 0), (30, 0), N, N])],
    "B": [
        tv({"wght": (0, 1, 1)}, [(-10, 0), (-10, 0), N, (40, 0), N, (40, 0), N, (0, 0), (30, 0), N, N]),
        tv({"wght": (-1, -1, 0)}, [(6, 0), (6, 0), N, (-20, 0), N, (-20, 0), N, (0, 0), (-12, 0), N, N]),
    ],
}
fb.setupGvar(gvar)

fb.font["cvt "] = cvt = newTable("cvt ")
cvt.values = array.array("h", [100, 200, -300, 400])
fb.font["fpgm"] = fpgm = newTable("fpgm")
fpgm.program = program([0xB0, 0])
fb.font["prep"] = prep = newTable("prep")
prep.program = program([0xB0, 1, 0x21])
cvar = fb.font["cvar"] = newTable("cvar")
cvar.majorVersion, cvar.minorVersion = 1, 0
cvar.variations = [
    TupleVariation({"wght": (0, 1, 1)}, [10, None, -21, 3]),
    TupleVariation({"wdth": (-1, -1, 0)}, [None, 7, 5, None]),
]

# MVAR: three regions, one item per record
supports = [{"wght": (0, 1, 1)}, {"wght": (-1, -1, 0)}, {"wdth": (0, 1, 1)}]
regions = builder.buildVarRegionList(supports, TAGS)
items = {
    "xhgt": [30, -20, 5],
    "cpht": [41, -33, 0],
    "hasc": [25, -10, 3],
    "hdsc": [-7, 4, 0],
    "undo": [-11, 5, 0],
    "hcof": [3, 0, -1],
    "stro": [12, -6, 0],
    "zzzz": [99, 99, 99],
}
store = builder.buildVarStore(regions, [builder.buildVarData([0, 1, 2], list(items.values()), optimize=False)])
mvar = fb.font["MVAR"] = newTable("MVAR")
mvar.table = ot.MVAR()
mvar.table.Version = 0x00010000
mvar.table.Reserved = 0
mvar.table.ValueRecordSize = 8
mvar.table.VarStore = store
mvar.table.ValueRecord = []
for i, tag in enumerate(items):
    rec = ot.MetricsValueRecord()
    rec.ValueTag = tag
    rec.VarIdx = i
    mvar.table.ValueRecord.append(rec)
mvar.table.ValueRecordCount = len(items)

# HVAR with advances that would be wrong: +500 per glyph at wght max
hregions = builder.buildVarRegionList([{"wght": (0, 1, 1)}], TAGS)
hstore = builder.buildVarStore(hregions, [builder.buildVarData([0], [[500] for _ in order], optimize=False)])
hvar = fb.font["HVAR"] = newTable("HVAR")
hvar.table = ot.HVAR()
hvar.table.Version = 0x00010000
hvar.table.VarStore = hstore
hvar.table.AdvWidthMap = None
hvar.table.LsbMap = None
hvar.table.RsbMap = None

fb.setupStat([dict(tag="wght", name="Weight", values=[dict(value=400, name="Regular", flags=2)]),
              dict(tag="wdth", name="Width", values=[dict(value=100, name="Normal", flags=2)])])

fb.save(FONT)

LOCATIONS = [
    {},
    {"wght": 100}, {"wght": 900}, {"wdth": 75}, {"wdth": 125},
    {"wght": 650, "wdth": 110},
    {"wght": 250, "wdth": 90},       # between Thin and Regular
    {"wght": 550},                   # avar: 0.3 of the way to 0.5 of the bent range
    {"wght": 721.4286},              # avar lands near the intermediate peak
    {"wght": 333.3, "wdth": 117.7},
    {"wght": 700, "wdth": 75},       # the named instance Condensed Bold
    {"wght": 1200, "wdth": 10},      # clamped to 900 and 75
    {"wght": 400, "wdth": 100},      # every axis named, at its default
]


def golden_lines(loc):
    f = TTFont(FONT)
    inst = instancer.instantiateVariableFont(f, dict(loc), static=True)
    buf = io.BytesIO()
    inst.save(buf)
    f = TTFont(io.BytesIO(buf.getvalue()))
    glyf = f["glyf"]
    out = ["location " + " ".join("%s=%s" % (k, v) for k, v in loc.items())]
    for gid, name in enumerate(f.getGlyphOrder()):
        g = glyf[name]
        adv, lsb = f["hmtx"][name]
        box = [getattr(g, a, 0) for a in ("xMin", "yMin", "xMax", "yMax")]
        parts = []
        if g.isComposite():
            for c in g.components:
                cg = f.getGlyphID(c.glyphName)
                if hasattr(c, "firstPt"):
                    parts.append("a%d:%d,%d" % (cg, c.firstPt, c.secondPt))
                else:
                    parts.append("c%d:%d,%d" % (cg, c.x, c.y))
        elif g.numberOfContours > 0:
            parts = ["%d,%d" % (x, y) for x, y in g.coordinates]
        out.append("glyph %d %d %d %s %s" % (gid, adv, lsb, " ".join(map(str, box)), " ".join(parts)))
    out.append("cvt " + " ".join(map(str, f["cvt "].values)))
    h = f["hhea"]
    out.append("hhea %d %d %d %d %d %d %d %d %d %d" % (h.ascent, h.descent, h.lineGap, h.advanceWidthMax,
                                                     h.minLeftSideBearing, h.minRightSideBearing, h.xMaxExtent,
                                                     h.caretSlopeRise, h.caretSlopeRun, h.caretOffset))
    o = f["OS/2"]
    out.append("os2 %d %d %d %d %d %d %d %d %d %d %d" % (o.usWeightClass, o.usWidthClass, o.sTypoAscender,
                                                        o.sTypoDescender, o.sTypoLineGap, o.usWinAscent,
                                                        o.usWinDescent, o.sxHeight, o.sCapHeight,
                                                        o.yStrikeoutSize, o.yStrikeoutPosition))
    p = f["post"]
    out.append("post %d %d %d" % (round(p.italicAngle * 65536), p.underlinePosition, p.underlineThickness))
    hd = f["head"]
    out.append("head %d %d %d %d" % (hd.xMin, hd.yMin, hd.xMax, hd.yMax))
    # (fontTools keeps a pruned STAT; a subset never carries STAT)
    for tag in ("fvar", "gvar", "avar", "cvar", "HVAR", "MVAR"):
        assert tag not in f, tag
    return out


lines = []
for loc in LOCATIONS:
    lines += golden_lines(loc)
with open(GOLDENS, "w") as fh:
    fh.write("\n".join(lines) + "\n")
src = TTFont(FONT)
print("fixture_var.ttf: %d bytes, gvar flags: shared tuples %d" % (os.path.getsize(FONT), src["gvar"].sharedTupleCount if hasattr(src["gvar"], "sharedTupleCount") else -1))
print("var_goldens.txt: %d locations, %d lines" % (len(LOCATIONS), len(lines)))
