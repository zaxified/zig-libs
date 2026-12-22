#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes src/testdata/fixture_layout_var.ttf, a small variable TrueType font
with layout tables whose data varies, and src/testdata/layout_var_goldens.txt,
fontTools' subset of its layout at a few locations.

    python3 modules/fontsubset/tools/make_layout_var_fixture.py

Made with fontTools 4.61.1. Axes wght 100-400-900 and wdth 75-100-125. The
layout comes from feaLib with variable scalars (so a GDEF item variation
store and VariationIndex devices): kerning pairs whose values vary, a mark to
base and a mark to mark attachment whose anchors move, a cursive attachment,
a single positioning, a ligature `f_i`. `FeatureVariations`
(`varLib.featureVars.addFeatureVariations`) swap `a` for `a.alt` from the
middle of wght up, for `a.alt2` where wght is high and wdth narrow (the more
specific record first), and turn `liga` off at the widest widths.

`layout_var_goldens.txt` holds, per case, the location (user units), the glyph
request, the glyphs fontTools' closure adds, and GSUB, GPOS and GDEF as
`layout_dump.py` writes them, of fontTools' subset of the font's layout set to
that location by `layout_dump.layout_at` (the instancer's FeatureVariations
and VariationIndex steps).
"""
import io
import os
import sys

from fontTools import subset
from fontTools.feaLib.builder import addOpenTypeFeaturesFromString
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.varLib.featureVars import addFeatureVariations

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layout_dump  # noqa: E402

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "testdata")
FONT = os.path.join(HERE, "fixture_layout_var.ttf")
GOLDENS = os.path.join(HERE, "layout_var_goldens.txt")

AXES = [("wght", 100, 400, 900, "Weight"), ("wdth", 75, 100, 125, "Width")]


def box(x0, y0, x1, y1):
    pen = TTGlyphPen(None)
    pen.moveTo((x0, y0))
    pen.lineTo((x0, y1))
    pen.lineTo((x1, y1))
    pen.lineTo((x1, y0))
    pen.closePath()
    return pen.glyph()


order = [".notdef", "space", "A", "V", "a", "a.alt", "a.alt2", "f", "i", "f_i", "acutecomb", "gravecomb",
         "dotbelowcomb", "alef", "beh"]
glyphs = {n: box(50 + 3 * k, 0, 400 + 7 * k, 500 + 11 * k) for k, n in enumerate(order)}
glyphs["space"] = TTGlyphPen(None).glyph()

fb = FontBuilder(1000, isTTF=True)
fb.setupGlyphOrder(order)
fb.setupCharacterMap({0x20: "space", 0x41: "A", 0x56: "V", 0x61: "a", 0x66: "f", 0x69: "i", 0x301: "acutecomb",
                      0x300: "gravecomb", 0x323: "dotbelowcomb", 0x627: "alef", 0x628: "beh"})
fb.setupGlyf(glyphs)
glyf = fb.font["glyf"]
metrics = {}
for name in order:
    g = glyf[name]
    g.recalcBounds(glyf)
    metrics[name] = (0 if name.endswith("comb") else 500, getattr(g, "xMin", 0))
fb.setupHorizontalMetrics(metrics)
fb.setupHorizontalHeader(ascent=800, descent=-200)
fb.setupNameTable({"familyName": "FixtureLayoutVar", "styleName": "Regular"})
fb.setupOS2(version=4, sTypoAscender=800, sTypoDescender=-200, usWinAscent=900, usWinDescent=250)
fb.setupPost()
fb.setupFvar(AXES, [])
fb.setupGvar({})

FEA = """
languagesystem DFLT dflt;
languagesystem latn dflt;
languagesystem arab dflt;

markClass acutecomb <anchor (wght=100:140 wght=400:150 wght=900:170) 500> @TOP;
markClass gravecomb <anchor 150 (wdth=75:480 wdth=100:500 wdth=125:530)> @TOP;
markClass dotbelowcomb <anchor 150 -20> @BOTTOM;

feature kern {
    pos A V (wght=100:-40 wght=400:-80 wght=900:-150);
    pos V A -60;
    pos [a a.alt] V (wdth=75:-10 wdth=100:-20 wdth=125:-35);
    pos f (wght=100:5 wght=400:10 wght=900:31);
} kern;

feature mark {
    pos base [A V a] <anchor (wght=100:300 wght=400:310 wght=900:345) 700> mark @TOP
                     <anchor 300 (wdth=75:-5 wdth=100:0 wdth=125:9)> mark @BOTTOM;
    pos base f_i <anchor 250 750> mark @TOP;
} mark;

feature mkmk {
    pos mark acutecomb <anchor 150 (wght=100:690 wght=400:700 wght=900:733)> mark @TOP;
} mkmk;

feature curs {
    pos cursive beh <anchor (wght=100:0 wght=400:0 wght=900:12) 100> <anchor 500 100>;
    pos cursive alef <anchor 0 100> <anchor NULL>;
} curs;

feature liga {
    sub f i by f_i;
} liga;
"""
addOpenTypeFeaturesFromString(fb.font, FEA)
# rvrn: a -> a.alt from the middle of wght up, a -> a.alt2 where wght is high
# and wdth narrow; no liga at the widest widths
addFeatureVariations(fb.font, [
    ([{"wght": (0.6, 1.0), "wdth": (-1.0, -0.5)}], {"a": "a.alt2"}),
    ([{"wght": (0.5, 1.0)}], {"a": "a.alt"}),
])
gsub = fb.font["GSUB"].table
liga = next(i for i, r in enumerate(gsub.FeatureList.FeatureRecord) if r.FeatureTag == "liga")
# a record of its own, last: liga swapped for a feature of no lookups at wdth 0.75..1
from fontTools.ttLib.tables import otTables as ot  # noqa: E402

rec = ot.FeatureVariationRecord()
rec.ConditionSet = ot.ConditionSet()
cond = ot.ConditionTable()
cond.Format = 1
cond.AxisIndex = 1
cond.FilterRangeMinValue = 0.75
cond.FilterRangeMaxValue = 1.0
rec.ConditionSet.ConditionTable = [cond]
rec.ConditionSet.ConditionCount = 1
rec.FeatureTableSubstitution = ot.FeatureTableSubstitution()
rec.FeatureTableSubstitution.Version = 0x00010000
sub = ot.FeatureTableSubstitutionRecord()
sub.FeatureIndex = liga
sub.Feature = ot.Feature()
sub.Feature.FeatureParams = None
sub.Feature.LookupListIndex = []
sub.Feature.LookupCount = 0
rec.FeatureTableSubstitution.SubstitutionRecord = [sub]
rec.FeatureTableSubstitution.SubstitutionCount = 1
gsub.FeatureVariations.FeatureVariationRecord.append(rec)
gsub.FeatureVariations.FeatureVariationCount += 1
fb.save(FONT)

CASES = [
    ("default", {}),
    ("wght-min", {"wght": 100}),
    ("wght-max", {"wght": 900}),
    ("wdth-min", {"wdth": 75}),
    ("wdth-max", {"wdth": 125}),
    ("bold-narrow", {"wght": 800, "wdth": 80}),
    ("wght-650", {"wght": 650}),
    ("wght-mid", {"wght": 650.5, "wdth": 118.75}),
    ("between", {"wght": 300, "wdth": 90}),
]
REQUEST = ["A", "V", "a", "f", "i", "acutecomb", "gravecomb", "dotbelowcomb", "alef", "beh"]


def fonttools_subset(loc, gids):
    f = TTFont(FONT)
    layout_dump.layout_at(f, loc)
    opts = subset.Options()
    opts.notdef_outline = True
    opts.glyph_names = True
    s = subset.Subsetter(opts)
    s.populate(gids=gids)
    s.subset(f)
    buf = io.BytesIO()
    f.save(buf)
    src = TTFont(FONT)
    return TTFont(io.BytesIO(buf.getvalue())), sorted(src.getGlyphID(n) for n in s.glyphs_gsubed), src


with open(GOLDENS, "w") as out:
    for name, loc in CASES:
        gids = [0] + [order.index(n) for n in REQUEST]
        font, gsubed, src = fonttools_subset(loc, gids)
        src_id = {n: src.getGlyphID(n) for n in font.getGlyphOrder()}
        out.write("case %s\n" % name)
        out.write("location %s\n" % " ".join("%s=%s" % kv for kv in loc.items()))
        out.write("request %s\n" % ",".join(map(str, gids)))
        out.write("closure %s\n" % ",".join(map(str, gsubed)))
        for line in layout_dump.dump(font, src_id):
            out.write(line + "\n")
        out.write("end\n")
print("fixture_layout_var.ttf: %d bytes; %d cases" % (os.path.getsize(FONT), len(CASES)))
