#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes src/testdata/fixture_layout.ttf, a small TrueType font with GSUB,
GPOS and GDEF of every lookup type, and layout_goldens.txt: what fontTools'
subsetter keeps of them for some glyph requests.

    python3 modules/fontsubset/tools/make_layout_fixture.py

Made with fontTools 4.61.1 (its feature file compiler). The outlines are
boxes of our own. Each golden case names the glyphs asked for (in the order
of the subset), the glyphs fontTools' GSUB closure keeps, and its GSUB, GPOS
and GDEF written out by `layout_dump.py` in the source's glyph ids; the
tests subset the same glyphs and compare their own tables written out the
same way (`src/layout_test.zig`).
"""
import io
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fontTools import subset
from fontTools.feaLib.builder import addOpenTypeFeaturesFromString
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables import otTables as ot

import layout_dump

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "testdata")

order = [".notdef", "space", "A", "V", "T", "a", "b", "c", "d", "e", "f", "i", "l", "o", "h", "x",
         "f_i", "f_l", "f_f_i", "T_h", "i.loclTRK", "a.alt1", "a.alt2", "a.sc", "b.sc", "c.alt", "e.salt",
         "x.ss01", "acutecomb", "gravecomb", "dotbelow", "Aacute", "beh", "beh.init", "beh.medi",
         "beh.fina", "one", "two", "fraction", "one.numr", "two.dnom", "zero", "zero.zero", "o.ctx",
         "e.ctx", "d.ctx", "l.ctx", "h.ctx"]


def box(i):
    pen = TTGlyphPen(None)
    w = 100 + 7 * i
    pen.moveTo((10, 0))
    pen.lineTo((10, 300 + i))
    pen.lineTo((w, 300 + i))
    pen.lineTo((w, 0))
    pen.closePath()
    return pen.glyph()


def composite(glyphs, parts):
    pen = TTGlyphPen(glyphs)
    for name, dx in parts:
        pen.addComponent(name, (1, 0, 0, 1, dx, 0))
    return pen.glyph()


glyphs = {n: box(i) for i, n in enumerate(order)}
glyphs["space"] = TTGlyphPen(None).glyph()
glyphs["Aacute"] = composite(glyphs, [("A", 0), ("acutecomb", 250)])
glyphs["f_f_i"] = composite(glyphs, [("f", 0), ("f_i", 200)])
widths = {n: 300 + 10 * i for i, n in enumerate(order)}
widths.update({"acutecomb": 0, "gravecomb": 0, "dotbelow": 0})

cmap = {0x20: "space", 0x41: "A", 0x56: "V", 0x54: "T", 0x61: "a", 0x62: "b", 0x63: "c", 0x64: "d",
        0x65: "e", 0x66: "f", 0x69: "i", 0x6C: "l", 0x6F: "o", 0x68: "h", 0x78: "x", 0x301: "acutecomb",
        0x300: "gravecomb", 0x323: "dotbelow", 0xC1: "Aacute", 0x628: "beh", 0x31: "one", 0x32: "two",
        0x2044: "fraction", 0x30: "zero", 0xFB01: "f_i"}

FEATURES = r"""
languagesystem DFLT dflt;
languagesystem latn dflt;
languagesystem latn TRK;
languagesystem latn ROM;
languagesystem arab dflt;
languagesystem grek dflt;

@TOP_MARKS = [acutecomb gravecomb];
@LEFT = [A T];
@RIGHT = [o e];
@CTX1 = [a b c d];
@CTX2 = [e o l h];

lookup DECOMPOSE { sub Aacute by A acutecomb; } DECOMPOSE;
lookup LIG_FI { sub f i by f_i; } LIG_FI;
lookup X_SS { sub x by x.ss01; } X_SS;
lookup O_CTX { sub o by o.ctx; } O_CTX;
lookup E_CTX { sub e by e.ctx; } E_CTX;
lookup D_CTX { sub d by d.ctx; } D_CTX;
lookup L_CTX { sub l by l.ctx; } L_CTX;
lookup H_CTX { sub h by h.ctx; } H_CTX;
lookup ONLY_IN_SMCP { sub b by b.sc; } ONLY_IN_SMCP;
lookup ALT_CTX { sub h from [h.ctx l.ctx]; sub x from [x.ss01 e.ctx]; } ALT_CTX;
lookup MULTI_CTX { sub l by l.ctx h.ctx; } MULTI_CTX;

feature ccmp { lookup DECOMPOSE; } ccmp;

feature locl {
  script latn; language TRK;
  sub i by i.loclTRK;
} locl;

feature liga {
  sub f f i by f_f_i;
  sub f i by f_i;
  sub f l by f_l;
  sub T h by T_h;
} liga;

feature rand { sub a from [a.alt1 a.alt2]; } rand;

feature smcp {
  sub a by a.sc;
  sub c' lookup ONLY_IN_SMCP d;
} smcp;

feature ss01 { sub x by x.ss01; } ss01;

feature rlig {
  # a plain context (no backtrack or lookahead): GSUB 5, glyphs (format 1);
  # the ligature moves the places, so X_SS then applies to every glyph
  sub f' lookup LIG_FI i' lookup X_SS;
  sub o' lookup O_CTX e' lookup E_CTX;
} rlig;

feature calt {
  # chained, classes (format 2)
  sub [a b] [e o]' lookup E_CTX [a b];
  sub [a b] [e o]' lookup O_CTX [c d];
  sub [a b] [l h]' lookup L_CTX [a b];
  sub [a b] [l h]' lookup H_CTX [c d];
  sub [c d] [e o]' lookup O_CTX [a b];
  sub [c d] [e o]' lookup E_CTX [c d];
  sub [c d] [l h]' lookup H_CTX [a b];
  sub [c d] [l h]' lookup L_CTX [c d];
  sub [e o] [a b c d]' lookup D_CTX [e o];
} calt;

feature cswh {
  # chained, glyphs (format 1)
  script arab;
  sub a d' lookup D_CTX e;
  sub b d' lookup D_CTX o;
  sub a d' lookup D_CTX o;
} cswh;

feature clig {
  # chained, one rule of classes (format 3)
  sub [A V] [d c]' lookup D_CTX [o e];
} clig;

feature rclt { rsub [a b] d' e by d.ctx; } rclt;

feature dist {
  # single substitution of glyphs that move apart (format 2), and nested
  # alternate and multiple substitutions only a context reaches
  sub one by zero;
  sub two by fraction;
  sub T h' lookup ALT_CTX;
  sub V l' lookup MULTI_CTX;
} dist;

feature init { script arab; sub beh by beh.init; } init;
feature medi { script arab; sub beh by beh.medi; } medi;
feature fina { script arab; sub beh by beh.fina; } fina;

feature frac {
  sub one by one.numr;
  sub fraction two' by two.dnom;
} frac;

feature pref { script latn; sub zero by zero.zero; } pref;

markClass [acutecomb gravecomb] <anchor 0 700> @TOP;
markClass dotbelow <anchor 0 -50> @BOTTOM;

lookup SP1 { pos one 10; pos two 12; } SP1;
lookup SP2 { pos zero 30; } SP2;

lookup KERN_EXT useExtension {
  pos V A -40;
} KERN_EXT;

feature halt { pos [A V T a b c] 1; } halt;

feature kern {
  pos A V -80;
  pos T o <-60 0 -60 0 <device 11 -1, 12 -2> <device NULL> <device 12 1> <device NULL>>;
  pos T e -50;
  enum pos @LEFT @RIGHT -30;
  pos [A T] [a b c] -20;
  lookup KERN_EXT;
} kern;

feature halt {
  pos one <-20 0 -40 0>;
  pos two <-10 5 -30 0>;
  pos zero <0 0 -15 0>;
} halt;

feature curs {
  pos cursive beh.init <anchor NULL> <anchor 400 0>;
  pos cursive beh.medi <anchor 0 0> <anchor 400 0 contourpoint 1>;
  pos cursive beh.fina <anchor 0 0> <anchor NULL>;
} curs;

feature mark {
  pos base [A V T a o] <anchor 300 700> mark @TOP <anchor 300 0> mark @BOTTOM;
  pos base [e c] <anchor 250 650 <device 12 1> <device NULL>> mark @TOP;
  pos ligature [f_i f_l] <anchor 150 700> mark @TOP <anchor 150 0> mark @BOTTOM
      ligComponent <anchor 450 700> mark @TOP <anchor NULL> mark @BOTTOM;
} mark;

feature mkmk {
  lookupflag UseMarkFilteringSet @TOP_MARKS;
  pos mark [acutecomb gravecomb] <anchor 0 900> mark @TOP;
} mkmk;

feature dist {
  # contextual positioning (GPOS 8, and 7 without context)
  pos T' 50 o;
  pos [A V]' 25 [a e];
  lookup DIST7 { pos [one two]' lookup SP1 zero' lookup SP2; } DIST7;
} dist;

feature vkrn {
  lookupflag MarkAttachmentType @TOP_MARKS;
  pos A 10;
} vkrn;

feature ss02 { pos x 99; } ss02;

table GDEF {
  GlyphClassDef [A V T a b c d e f i l o h x one two zero beh beh.init beh.medi beh.fina a.alt1 a.alt2],
                [f_i f_l f_f_i T_h], [acutecomb gravecomb dotbelow], ;
  Attach A 1;
  Attach V 0 2;
  LigatureCaretByPos f_i 300;
  LigatureCaretByIndex f_l 2;
  LigatureCaretByPos T_h 250 400;
} GDEF;
"""


def class_def(sets):
    cd = ot.ClassDef()
    cd.classDefs = {g: i + 1 for i, gs in enumerate(sets) for g in gs}
    return cd


def format2(rules, chain, glyph_order):
    """A contextual substitution in format 2 of `rules`: (backtrack, input,
    lookahead: lists of glyph sets; lookup records). feaLib picks format 3
    for the fixture's rules; this writes the class form of the same rules."""
    kinds = [[], [], []]
    for r in rules:
        for k in range(3):
            for gs in r[k]:
                if frozenset(gs) not in kinds[k]:
                    kinds[k].append(frozenset(gs))
    st = (ot.ChainContextSubst if chain else ot.ContextSubst)()
    st.Format = 2
    st.Coverage = ot.Coverage()
    st.Coverage.glyphs = sorted({g for r in rules for g in r[1][0]}, key=glyph_order.index)
    defs = [class_def(k) for k in kinds]
    if chain:
        st.BacktrackClassDef, st.InputClassDef, st.LookAheadClassDef = defs
    else:
        st.ClassDef = defs[1]
    sets = [None] * (len(kinds[1]) + 1)
    for b, i, a, recs in rules:
        cls = [[kinds[k].index(frozenset(gs)) + 1 for gs in seq] for k, seq in enumerate((b, i, a))]
        rule = (ot.ChainSubClassRule if chain else ot.SubClassRule)()
        if chain:
            rule.Backtrack, rule.Input, rule.LookAhead = cls[0], cls[1][1:], cls[2]
            rule.BacktrackGlyphCount, rule.InputGlyphCount, rule.LookAheadGlyphCount = len(cls[0]), len(cls[1]), len(cls[2])
        else:
            rule.Class = cls[1][1:]
            rule.GlyphCount = len(cls[1])
        rule.SubstLookupRecord = recs
        rule.SubstCount = len(recs)
        first = cls[1][0]
        if sets[first] is None:
            sets[first] = (ot.ChainSubClassSet if chain else ot.SubClassSet)()
            setattr(sets[first], "ChainSubClassRule" if chain else "SubClassRule", [])
        getattr(sets[first], "ChainSubClassRule" if chain else "SubClassRule").append(rule)
    for rs in sets:
        if rs is not None:
            n = len(getattr(rs, "ChainSubClassRule" if chain else "SubClassRule"))
            setattr(rs, "ChainSubClassRuleCount" if chain else "SubClassRuleCount", n)
    if chain:
        st.ChainSubClassSet, st.ChainSubClassSetCount = sets, len(sets)
    else:
        st.SubClassSet, st.SubClassSetCount = sets, len(sets)
    return st


def rules_of(st):
    """The rules of a format 3 or format 1 subtable, as glyph sets."""
    if st.Format == 3:
        chain = hasattr(st, "InputCoverage")
        b = [c.glyphs for c in st.BacktrackCoverage] if chain else []
        i = [c.glyphs for c in (st.InputCoverage if chain else st.Coverage)]
        a = [c.glyphs for c in st.LookAheadCoverage] if chain else []
        return [(b, i, a, st.SubstLookupRecord)]
    out = []
    for first, rs in zip(st.Coverage.glyphs, st.SubRuleSet):
        for r in rs.SubRule:
            out.append(([], [[first]] + [[g] for g in r.Input], [], r.SubstLookupRecord))
    return out


def build():
    fb = FontBuilder(1000, isTTF=True)
    fb.setupGlyphOrder(order)
    fb.setupCharacterMap(cmap)
    fb.setupGlyf(glyphs)
    glyf = fb.font["glyf"]
    fb.setupHorizontalMetrics({n: (widths[n], getattr(glyf[n], "xMin", 0)) for n in order})
    fb.setupHorizontalHeader(ascent=950, descent=-250)
    fb.setupNameTable({"familyName": "Fixture Layout", "styleName": "Regular", "psName": "FixtureLayout-Regular"})
    fb.setupOS2(version=4, fsType=0)
    fb.setupPost()
    fb.font["head"].created = fb.font["head"].modified = 3849120000
    fb.font.recalcTimestamp = False
    fb.font.cfg["fontTools.otlLib.builder:WRITE_GPOS7"] = True
    addOpenTypeFeaturesFromString(fb.font, FEATURES)
    lookups = fb.font["GSUB"].table.LookupList.Lookup
    calt = next(l for l in lookups if l.LookupType == 6 and len(l.SubTable) > 3)
    calt.SubTable = [format2([r for st in calt.SubTable for r in rules_of(st)], True, order)]
    calt.SubTableCount = 1
    rlig = next(l for l in lookups if l.LookupType == 5)
    rlig.SubTable.append(format2(rules_of(rlig.SubTable[0]), False, order))
    rlig.SubTableCount = 2
    return fb.font


# The goldens: (name, glyphs asked for in this order, hinting)
CASES = [
    ("fi", ["f", "i", "x"], True),
    ("kern", ["A", "V", "T", "o", "e", "a"], True),
    ("marks", ["A", "acutecomb", "dotbelow", "f", "i", "gravecomb"], True),
    ("context", ["a", "c", "d", "e", "o", "l", "h", "b"], True),
    ("context-unhinted", ["T", "o", "c", "A", "d", "e"], False),
    ("arabic", ["beh", "one", "two", "fraction", "zero"], True),
    ("none", ["space"], True),
    ("all", None, True),
    # a kept rule whose nested lookup is dropped (x not kept), a pair whose
    # first glyph alone is kept, marks without bases
    ("fi-without-x", ["f", "i"], True),
    ("pair-half", ["V", "e"], True),
    ("marks-only", ["acutecomb", "gravecomb", "dotbelow"], False),
    # alternates a nested lookup keeps for a glyph the context never reaches
    ("alt-partial", ["T", "h", "x", "x.ss01"], True),
    ("marks-unhinted", ["e", "c", "acutecomb"], False),
    ("lig-marks", ["f", "i", "l", "acutecomb", "dotbelow"], True),
]
# requests drawn at random from every glyph but .notdef, a few glyphs each
_rng = random.Random(7)
CASES += [("random%d" % k, _rng.sample(order[1:], _rng.randint(2, 7)), k % 3 != 2) for k in range(24)]


def fonttools_subset(path, src, gids, hinting):
    f = TTFont(path)
    opts = subset.Options()
    opts.hinting = hinting
    opts.notdef_outline = True
    opts.glyph_names = True
    s = subset.Subsetter(opts)
    s.populate(gids=gids)
    s.subset(f)
    buf = io.BytesIO()
    f.save(buf)
    out = TTFont(io.BytesIO(buf.getvalue()))
    gsubed = sorted(src.getGlyphID(n) for n in s.glyphs_gsubed)
    return out, gsubed


# ── synthetic GSUBs: one subtable per lookup, as src/layout_test.zig builds them ──
# (name, glyph count, start glyphs, glyphs the subset keeps (None: all), direct
# lookups, [(lookup type, subtable as 16-bit words)])
SINGLE2 = [2, 10, 2, 3, 6, 1, 2, 2, 4]  # 2 -> 3, 4 -> 6
SYNTH = [
    # coverages longer than their arrays: the glyphs past the count are not substituted
    ("single-count", 6, [1, 2], None, 1, [(1, [2, 10, 1, 3, 4, 1, 2, 1, 2])]),
    ("multiple-count", 6, [1, 2], None, 1, [(2, [1, 18, 1, 10, 14, 1, 3, 1, 4, 1, 2, 1, 2])]),
    ("alternate-count", 6, [1, 2], None, 1, [(3, [1, 18, 1, 10, 14, 1, 3, 1, 4, 1, 2, 1, 2])]),
    ("ligature-count", 6, [1, 2], None, 1, [(4, [1, 26, 1, 10, 18, 1, 4, 3, 1, 1, 4, 4, 1, 1, 2, 1, 2])]),
    ("reverse-count", 6, [1, 2], None, 1, [(8, [1, 14, 0, 0, 1, 3, 4, 1, 2, 1, 2])]),
    ("context1-count", 6, [1, 2], None, 1, [(5, [1, 34, 1, 10, 22, 1, 4, 1, 1, 0, 1, 1, 4, 1, 1, 0, 1, 1, 2, 1, 2]),
                                            (1, [2, 10, 2, 3, 4, 1, 2, 1, 2])]),
    # class 0: a glyph of the set no class lists; all classed; an explicit class-0 range
    ("class0-unlisted", 4, [1, 3], None, 1, [(5, [2, 12, 18, 2, 0, 32, 1, 1, 1, 1, 1, 4, 1, 0, 0, 2, 1, 4, 2, 1, 0, 1, 1]),
                                             (1, [2, 8, 1, 2, 1, 1, 3])]),
    ("class0-all-classed", 4, [1], None, 1, [(5, [2, 12, 18, 2, 0, 34, 1, 1, 1, 1, 0, 5, 3, 1, 0, 0, 2, 1, 4, 2, 1, 0, 0, 1]),
                                             (1, [2, 8, 1, 2, 1, 1, 1])]),
    ("class0-explicit", 4, [1, 3], None, 1, [(5, [2, 12, 18, 2, 0, 34, 1, 1, 1, 2, 2, 1, 1, 1, 3, 3, 0, 1, 4, 2, 1, 0, 1, 1]),
                                             (1, [2, 8, 1, 2, 1, 1, 3])]),
    ("class0-excludes-classed", 5, [1, 3], None, 1, [(5, [2, 22, 30, 1, 10, 1, 4, 1, 1, 0, 1, 1, 2, 1, 3, 1, 3, 1, 1]),
                                                  (1, [1, 6, 1, 1, 2, 1, 3])]),
    ("class-before-range", 4, [1], [0, 1, 3], 1, [(5, [2, 12, 18, 2, 0, 28, 1, 1, 1, 2, 1, 2, 2, 1, 1, 4, 1, 1, 0, 1]),
                                                  (1, [2, 8, 1, 3, 1, 1, 2])]),
    # a lookup that calls itself: the memo ends it
    ("self-coverages", 3, [1], None, 1, [(5, [3, 1, 1, 12, 0, 0, 1, 1, 1])]),
    ("self-glyphs", 3, [1], None, 1, [(5, [1, 20, 1, 8, 1, 4, 1, 1, 0, 0, 1, 1, 1])]),
    # a nested context met only after another lookup grew the set
    ("memo-reset", 5, [1, 4], None, 2, [(5, [3, 1, 1, 12, 0, 2, 1, 1, 1]), (1, [1, 6, 0xFFFF, 1, 1, 4]),
                                        (6, [3, 1, 18, 1, 24, 0, 1, 0, 3, 1, 1, 3, 1, 1, 1]), (1, [1, 6, 1, 1, 1, 1])]),
    # nested lookups at a place, and everywhere after one that changes the length
    ("chaos-coverages", 7, [1, 2, 4], None, 1, [(5, [3, 2, 2, 18, 24, 0, 1, 1, 2, 1, 1, 1, 1, 1, 2]),
                                                (4, [1, 18, 1, 8, 1, 4, 5, 2, 2, 1, 1, 1]), (1, SINGLE2)]),
    ("place-coverages", 7, [1, 2, 4], None, 1, [(5, [3, 2, 2, 18, 24, 0, 1, 1, 2, 1, 1, 1, 1, 1, 2]),
                                                (1, [1, 6, 4, 1, 1, 1]), (1, SINGLE2)]),
    ("past-coverages", 7, [1, 2, 4], None, 1, [(5, [3, 2, 1, 14, 20, 2, 1, 1, 1, 1, 1, 1, 2]), (1, SINGLE2)]),
    ("place-glyphs", 7, [1, 2, 4], None, 1, [(5, [1, 22, 1, 8, 1, 4, 2, 1, 2, 1, 1, 1, 1, 1]), (1, SINGLE2)]),
    ("past-glyphs", 7, [1, 2, 4], None, 1, [(5, [1, 22, 1, 8, 1, 4, 2, 1, 2, 2, 1, 1, 1, 1]), (1, SINGLE2)]),
    ("past-classes", 7, [1, 2, 4], None, 1, [(5, [2, 12, 18, 2, 0, 34, 1, 1, 1, 2, 2, 1, 1, 1, 2, 2, 2, 1, 4, 2, 1, 2, 2, 1]),
                                             (1, SINGLE2)]),
    ("nested-context", 5, [1, 2], None, 1, [(5, [3, 1, 1, 12, 0, 1, 1, 1, 1]), (5, [3, 1, 1, 12, 0, 2, 1, 2, 1, 2]),
                                            (1, [2, 10, 2, 3, 4, 1, 2, 1, 2])]),
]


def words(ws):
    return b"".join(struct.pack(">H", w) for w in ws)


def build_gsub(lookups, direct):
    """The table layout_test.zig's `buildGsub` writes: DFLT's default language
    with one `ccmp` feature of the first `direct` lookups, every lookup an
    Extension (type 7) of one subtable, the subtables behind."""
    n = len(lookups)
    fl = 30
    ll = fl + 12 + 2 * direct
    out = words([1, 0, 10, fl, ll, 1]) + b"DFLT" + words([8, 4, 0, 0, 0xFFFF, 1, 0, 1]) + b"ccmp"
    out += words([8, 0, direct] + list(range(direct)) + [n] + [2 + 2 * n + 16 * i for i in range(n)])
    behind = ll + 2 + 18 * n
    for i, (kind, ws) in enumerate(lookups):
        ext = ll + 2 + 2 * n + 16 * i + 8
        out += words([7, 0, 1, 8, 1, kind]) + struct.pack(">L", behind - ext)
        behind += 2 * len(ws)
    for _, ws in lookups:
        out += words(ws)
    return out


def fonttools_closure(path, data, start):
    from fontTools.ttLib import newTable
    f = TTFont(path)
    t = newTable("GSUB")
    t.decompile(data, f)
    f["GSUB"] = t
    del f["GPOS"]
    del f["GDEF"]
    opts = subset.Options()
    opts.notdef_outline = True
    opts.glyph_names = True
    s = subset.Subsetter(opts)
    s.populate(gids=start)
    s.subset(f)
    order = TTFont(path).getGlyphOrder()
    return sorted(g for g in (order.index(n) for n in s.glyphs_gsubed) if g != 0 or 0 in start)


if __name__ == "__main__":
    path = os.path.join(HERE, "fixture_layout.ttf")
    build().save(path)
    SRC = TTFont(path)
    for tag in ("GSUB", "GPOS"):
        t = SRC[tag].table
        print(tag, [(i, l.LookupType, [getattr(getattr(s, "ExtSubTable", s), "Format", None) for s in l.SubTable])
                    for i, l in enumerate(t.LookupList.Lookup)])
    defaults = set(subset.Options().layout_features)
    with open(os.path.join(HERE, "layout_goldens.txt"), "w") as out:
        # the lookups a default feature reaches, nested ones included
        for tag in ("GSUB", "GPOS"):
            t = SRC[tag].table
            direct = {i for fr in t.FeatureList.FeatureRecord if fr.FeatureTag in defaults
                      for i in fr.Feature.LookupListIndex}
            out.write("reachable %s %s\n" % (tag, ",".join(map(str, sorted(t.LookupList.closure_lookups(direct))))))
        for name, wanted, hinting in CASES:
            gids = list(range(len(order))) if wanted is None else [0] + [SRC.getGlyphID(n) for n in wanted]
            font, gsubed = fonttools_subset(path, SRC, gids, hinting)
            src_id = {n: SRC.getGlyphID(n) for n in font.getGlyphOrder()}
            out.write("case %s\n" % name)
            out.write("hinting %d\n" % hinting)
            out.write("request %s\n" % ",".join(map(str, gids)))
            out.write("closure %s\n" % ",".join(map(str, gsubed)))
            for line in layout_dump.dump(font, src_id):
                out.write(line + "\n")
            out.write("end\n")
    with open(os.path.join(HERE, "layout_synthetic.txt"), "w") as out:
        for name, glyphs, start, keep, direct, lookups in SYNTH:
            start = [0] + start  # .notdef is always in a subset (and unclassed, mostly)
            try:
                want = ",".join(map(str, fonttools_closure(path, build_gsub(lookups, direct), start)))
            except Exception as e:  # fontTools refuses the table: so must the module
                want = "malformed (fontTools: %s)" % type(e).__name__
            out.write("synth %s\nglyphs %d\nstart %s\nkeep %s\ndirect %d\n" % (
                name, glyphs, ",".join(map(str, start)), "all" if keep is None else ",".join(map(str, keep)), direct))
            for kind, ws in lookups:
                out.write("lookup %d %s\n" % (kind, ",".join(map(str, ws))))
            out.write("want %s\nend\n" % want)
