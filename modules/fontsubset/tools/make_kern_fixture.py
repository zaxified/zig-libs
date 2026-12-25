#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes src/testdata/fixture_kern.ttf (GPOS `kern` of both pair formats,
behind an extension lookup, with lookup flags), fixture_kern_old.ttf (a
`kern` table and no GPOS) and kern_goldens.txt: what HarfBuzz adds to the
advances of runs of those fonts and of fixture_layout_var.ttf.

    python3 modules/fontsubset/tools/make_kern_fixture.py

Made with fontTools 4.61.1 and uharfbuzz 0.51.5 (HarfBuzz 11.5.0). The
outlines are boxes of our own. A golden is HarfBuzz's advances with `kern`
on less those with it off, every other feature off both times; for the old
table, where HarfBuzz splits a value between the two glyphs, the sum is
checked against the values and these are recorded as they stand in it.

A line: font|script|language|axes|glyph ids|adjustments (font units).

`--font PATH` instead prints goldens of random runs of a real font, for a
comparison that is not committed (see SPEC "Kerning").
"""
import io
import os
import random
import sys

import uharfbuzz as hb
from fontTools.feaLib.builder import addOpenTypeFeaturesFromString
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.tables._k_e_r_n import KernTable_format_0

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "testdata")

ORDER = [".notdef", "space", "A", "V", "T", "a", "o", "e", "x", "y", "f", "f_i", "period", "comma",
         "acutecomb", "dotbelow"]
CMAP = {0x20: "space", 0x41: "A", 0x56: "V", 0x54: "T", 0x61: "a", 0x6F: "o", 0x65: "e", 0x78: "x",
        0x79: "y", 0x66: "f", 0x2E: "period", 0x2C: "comma", 0x301: "acutecomb", 0x323: "dotbelow",
        0xFB01: "f_i"}

FEATURES = """
languagesystem DFLT dflt;
languagesystem latn dflt;
languagesystem latn TRK;
@LEFT = [A T V];
@LOW = [a o e];
@ABOVE = [acutecomb];

lookup marksIgnored {
    lookupflag IgnoreMarks;
    pos A V -80;
    pos V A -70;
    pos T o -120;
    # both glyphs positioned: the second is used up, "A A A" kerns once
    pos A <0 0 -10 0> A <0 0 -20 0>;
} marksIgnored;

lookup classes useExtension {
    lookupflag IgnoreMarks;
    pos @LEFT @LOW -40;
    subtable;
    # a glyph pair goes to its own format 1 subtable, ahead of the class
    # pairs: for "T o" this -999 wins over their -40, which is not added
    pos T o -999;
    pos V period -90;
    pos @LEFT [comma] -25;
} classes;

lookup filtered {
    lookupflag UseMarkFilteringSet @ABOVE;
    pos x y -33;
    pos f x -17;
} filtered;

lookup unflagged {
    pos o x -11;
    pos y period -44;
} unflagged;

lookup turkish {
    pos a x -250;
} turkish;

lookup plain {
    pos space A -55;
    pos x x -5;
} plain;

feature kern {
    script DFLT;
    lookup plain;
    script latn;
    language dflt;
    lookup marksIgnored;
    lookup classes;
    lookup filtered;
    lookup unflagged;
    lookup plain;
    language TRK exclude_dflt;
    lookup turkish;
} kern;

table GDEF {
    GlyphClassDef [space A V T a o e x y f period comma], [f_i], [acutecomb dotbelow], ;
} GDEF;
"""


def build(features, old_pairs=None):
    fb = FontBuilder(1000, isTTF=True)
    fb.setupGlyphOrder(ORDER)
    fb.setupCharacterMap(CMAP)
    glyphs = {}
    for i, name in enumerate(ORDER):
        pen = TTGlyphPen(None)
        pen.moveTo((10, 0))
        pen.lineTo((10, 300 + i))
        pen.lineTo((200 + i, 300 + i))
        pen.lineTo((200 + i, 0))
        pen.closePath()
        glyphs[name] = pen.glyph()
    fb.setupGlyf(glyphs)
    fb.setupHorizontalMetrics({n: (500 + 7 * i, 10) for i, n in enumerate(ORDER)})
    fb.setupHorizontalHeader(ascent=800, descent=-200)
    fb.setupNameTable({"familyName": "Kern Fixture", "styleName": "Regular"})
    fb.setupOS2()
    fb.setupPost()
    fb.font["head"].created = fb.font["head"].modified = 0
    fb.font.recalcTimestamp = False
    if features:
        addOpenTypeFeaturesFromString(fb.font, features)
    if old_pairs:
        table = newTable("kern")
        table.version = 0
        sub = KernTable_format_0()
        sub.coverage = 1
        sub.version = sub.format = 0
        sub.apple = False
        sub.kernTable = old_pairs
        table.kernTables = [sub]
        fb.font["kern"] = table
    out = io.BytesIO()
    fb.font.save(out)
    return out.getvalue()


def shape(data, text, script, language, axes, kern):
    face = hb.Face(data)
    font = hb.Font(face)
    if axes:
        font.set_variations(axes)
    buf = hb.Buffer()
    buf.add_codepoints([ord(c) for c in text])
    buf.direction = "ltr"
    buf.script = {"latn": "Latn", "DFLT": "Zzzz"}.get(script, script)
    if language:
        buf.language = language
    buf.cluster_level = hb.BufferClusterLevel.CHARACTERS
    off = ["liga", "clig", "calt", "ccmp", "locl", "mark", "mkmk", "rlig", "curs", "dist", "rclt"]
    features = {f: False for f in off}
    features["kern"] = kern
    hb.shape(font, buf, features)
    return ([g.codepoint for g in buf.glyph_infos], [p.x_advance for p in buf.glyph_positions])


def golden(data, name, text, script, tag="", language="", axes=None):
    glyphs, on = shape(data, text, script, language, axes, True)
    glyphs_off, off = shape(data, text, script, language, axes, False)
    assert glyphs == glyphs_off and len(glyphs) == len(text), (text, glyphs)
    deltas = [a - b for a, b in zip(on, off)]
    vary = ",".join(f"{k}={v}" for k, v in (axes or {}).items())
    return f"{name}|{script}|{tag}|{vary}|{' '.join(map(str, glyphs))}|{' '.join(map(str, deltas))}"


def runs(alphabet, count, seed):
    r = random.Random(seed)
    for _ in range(count):
        yield "".join(r.choice(alphabet) for _ in range(r.randint(2, 14)))


def real(path, count):
    data = open(path, "rb").read()
    alphabet = "AVTWYLPFaoevwyrcxft.,:;- \"'()1747ÁŠ\u0301\u0323"
    cmap = TTFont(path).getBestCmap()
    alphabet = "".join(c for c in alphabet if ord(c) in cmap)
    fixed = ["AVATAR WAVE To Ta Te. Yo, P. F, L'A 11 74", "r.r,y.v,w.", "A\u0301V T\u0323o ff fi"]
    fixed = [t for t in fixed if all(ord(c) in cmap for c in t)]
    for text in fixed + list(runs(alphabet, count, 1)):
        # HarfBuzz composes a letter and its accent; such a run is no run of ours.
        try:
            print(golden(data, os.path.basename(path), text, "latn"))
        except AssertionError:
            pass


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--font":
        return real(sys.argv[2], 4000)

    main_font = build(FEATURES)
    old_pairs = {("A", "V"): -90, ("V", "A"): -60, ("T", "o"): -100, ("o", "x"): 15, ("y", "period"): -70}
    old_font = build(None, old_pairs)
    open(os.path.join(HERE, "fixture_kern.ttf"), "wb").write(main_font)
    open(os.path.join(HERE, "fixture_kern_old.ttf"), "wb").write(old_font)

    lines = ["# Made by tools/make_kern_fixture.py from HarfBuzz; do not edit."]
    alphabet = "".join(chr(c) for c in CMAP if c != 0xFB01) + "AVToax\u0301\uFB01"
    fixed = ["AV", "AVAVA", "ToTaTe", "AAA", "AAAA", "A\u0301V", "A\u0323\u0301V", "T\u0301o", "x\u0323y",
             "x\u0301y", "f\u0323x", "f\u0301x", "o\u0301x", "V.", "T,", "y.", "ax", "xxx", " A", "V\uFB01A"]
    for text in fixed + list(runs(alphabet, 60, 2)):
        lines.append(golden(main_font, "fixture_kern.ttf", text, "latn"))
    for text in fixed[:8] + ["ax ax", " A xx"]:
        # TRK: HarfBuzz takes the language by its BCP 47 name.
        lines.append(golden(main_font, "fixture_kern.ttf", text, "latn", "TRK ", "tr"))
        lines.append(golden(main_font, "fixture_kern.ttf", text, "DFLT"))
        lines.append(golden(main_font, "fixture_kern.ttf", text, "grek"))

    for text in ["AVATo", "oxy.y.", "A.V"]:
        glyphs, on = shape(old_font, text, "latn", "", None, True)
        _, off = shape(old_font, text, "latn", "", None, False)
        names = [ORDER[g] for g in glyphs]
        values = [old_pairs.get(p, 0) for p in zip(names, names[1:])] + [0]
        assert sum(values) == sum(on) - sum(off), (text, values, on, off)
        lines.append(f"fixture_kern_old.ttf|latn|||{' '.join(map(str, glyphs))}|{' '.join(map(str, values))}")

    var_path = os.path.join(HERE, "fixture_layout_var.ttf")
    var_data = open(var_path, "rb").read()
    var_font = TTFont(var_path)
    var_cmap = var_font.getBestCmap()
    chars = "".join(chr(c) for c in sorted(var_cmap) if c < 0x300)
    axes_list = [None]
    for a in var_font["fvar"].axes:
        axes_list += [{a.axisTag: a.minValue}, {a.axisTag: a.maxValue}, {a.axisTag: (a.defaultValue + a.maxValue) / 2}]
    axes_list.append({a.axisTag: a.maxValue for a in var_font["fvar"].axes})
    seen = 0
    for axes in axes_list:
        for text in runs(chars, 400, 3):
            line = golden(var_data, "fixture_layout_var.ttf", text, "latn", axes=axes)
            if any(d != "0" for d in line.rsplit("|", 1)[1].split()):
                lines.append(line)
                seen += 1
                if seen % 6 == 0:
                    break
    open(os.path.join(HERE, "kern_goldens.txt"), "w").write("\n".join(lines) + "\n")
    print(len(lines) - 1, "goldens,", seen, "variable")


if __name__ == "__main__":
    main()
