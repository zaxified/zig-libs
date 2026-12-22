# SPDX-License-Identifier: MIT
"""GSUB, GPOS and GDEF written out line by line, as fontTools decompiles
them, in glyph ids of the source font: what `src/layout_test.zig` writes out
of the module's own subsets in the same form. Formats that only choose an
encoding (coverage, class definition, single substitution and positioning,
an anchor's or value record's unused fields, extension lookups) do not show;
what a shaper reads does.

    lines = dump(font, ids)   # ids: glyph name -> glyph id of the source
    layout_at(font, {"wght": 700})   # a variable font's layout at a location
"""
from fontTools.ttLib.tables import otBase, otTables
from fontTools.varLib import instancer
from fontTools.varLib.merger import MutatorMerger

VALUE = ("XPlacement", "YPlacement", "XAdvance", "YAdvance")
DEVICES = ("XPlaDevice", "YPlaDevice", "XAdvDevice", "YAdvDevice")


def device(d):
    if d is None or d.DeltaFormat == 0x8000:
        return None
    return "%d:%d-%d:%s" % (d.DeltaFormat, d.StartSize, d.EndSize, ",".join(map(str, d.DeltaValue)))


def value(v):
    if v is None:
        return "0,0,0,0"
    s = ",".join(str(getattr(v, f, 0) or 0) for f in VALUE)
    devs = [device(getattr(v, f, None)) for f in DEVICES]
    if any(devs):
        s += "{" + ";".join(d or "-" for d in devs) + "}"
    return s


def anchor(a):
    if a is None:
        return "-"
    if a.Format == 2:
        return "(%d,%d,p%d)" % (a.XCoordinate, a.YCoordinate, a.AnchorPoint)
    if a.Format == 3:
        x, y = device(a.XDeviceTable), device(a.YDeviceTable)
        if x or y:
            return "(%d,%d,%s,%s)" % (a.XCoordinate, a.YCoordinate, x or "-", y or "-")
    return "(%d,%d)" % (a.XCoordinate, a.YCoordinate)


class Dumper:
    def __init__(self, ids):
        self.ids = ids

    def g(self, name):
        return self.ids[name]

    def glyphs(self, names):
        return ",".join(str(self.g(n)) for n in names)

    def cov(self, c):
        return ",".join(str(x) for x in sorted(self.g(n) for n in c.glyphs)) if c else ""

    def classes(self, cd):
        if cd is None:
            return ""
        return ",".join("%d=%d" % x for x in sorted((self.g(n), v) for n, v in cd.classDefs.items() if v))

    def records(self, recs):
        return ",".join("%d:%d" % (r.SequenceIndex, r.LookupListIndex) for r in recs)

    def subtable(self, kind, gsub, st):
        out = []
        if gsub and kind == 1:
            out += ["%d>%d" % x for x in sorted((self.g(a), self.g(b)) for a, b in st.mapping.items())]
        elif gsub and kind in (2, 3):
            m = st.mapping if kind == 2 else st.alternates
            out += ["%d>%s" % (self.g(a), self.glyphs(b)) for a, b in sorted(m.items(), key=lambda x: self.g(x[0]))]
        elif gsub and kind == 4:
            for first, ligs in sorted(st.ligatures.items(), key=lambda x: self.g(x[0])):
                for lig in ligs:
                    out.append("%d:%s>%d" % (self.g(first), self.glyphs(lig.Component), self.g(lig.LigGlyph)))
        elif (gsub and kind in (5, 6)) or (not gsub and kind in (7, 8)):
            out += self.context(st, kind in (6, 8), gsub)
        elif gsub and kind == 8:
            out.append("C b=%s a=%s" % ("|".join(self.cov(c) for c in st.BacktrackCoverage),
                                         "|".join(self.cov(c) for c in st.LookAheadCoverage)))
            out += ["%d>%d" % x for x in sorted((self.g(a), self.g(b)) for a, b in zip(st.Coverage.glyphs, st.Substitute))]
        elif kind == 1:
            vals = [st.Value] * len(st.Coverage.glyphs) if st.Format == 1 else st.Value
            out += ["%d=%s" % (g, v) for g, v in sorted((self.g(n), value(x)) for n, x in zip(st.Coverage.glyphs, vals))]
        elif kind == 2 and st.Format == 1:
            out.append("T 1")
            pairs = []
            for first, ps in zip(st.Coverage.glyphs, st.PairSet):
                for r in ps.PairValueRecord:
                    pairs.append((self.g(first), self.g(r.SecondGlyph), value(getattr(r, "Value1", None)), value(getattr(r, "Value2", None))))
            out += ["%d,%d=%s/%s" % p for p in sorted(pairs)]
        elif kind == 2:
            out.append("T 2")
            out.append("C %s" % self.cov(st.Coverage))
            out.append("1 %s" % self.classes(st.ClassDef1))
            out.append("2 %s" % self.classes(st.ClassDef2))
            out.append("M %dx%d" % (st.Class1Count, st.Class2Count))
            for i, row in enumerate(st.Class1Record):
                out.append("r%d %s" % (i, " ".join("%s/%s" % (value(getattr(c, "Value1", None)), value(getattr(c, "Value2", None)))
                                                   for c in row.Class2Record)))
        elif kind == 3:
            out += ["%d=%s/%s" % x for x in sorted((self.g(n), anchor(r.EntryAnchor), anchor(r.ExitAnchor))
                                                    for n, r in zip(st.Coverage.glyphs, st.EntryExitRecord))]
        elif kind in (4, 5, 6):
            marks, mcov = (st.Mark1Array, st.Mark1Coverage) if kind == 6 else (st.MarkArray, st.MarkCoverage)
            out.append("N %d" % st.ClassCount)
            out += ["m %d=%d%s" % x for x in sorted((self.g(n), r.Class, anchor(r.MarkAnchor)) for n, r in zip(mcov.glyphs, marks.MarkRecord))]
            if kind == 4:
                rows = [(self.g(n), ",".join(anchor(a) for a in r.BaseAnchor)) for n, r in zip(st.BaseCoverage.glyphs, st.BaseArray.BaseRecord)]
            elif kind == 6:
                rows = [(self.g(n), ",".join(anchor(a) for a in r.Mark2Anchor)) for n, r in zip(st.Mark2Coverage.glyphs, st.Mark2Array.Mark2Record)]
            else:
                rows = [(self.g(n), "|".join(",".join(anchor(a) for a in c.LigatureAnchor) for c in r.ComponentRecord))
                        for n, r in zip(st.LigatureCoverage.glyphs, st.LigatureArray.LigatureAttach)]
            out += ["b %d=%s" % x for x in sorted(rows)]
        else:
            raise ValueError("lookup type %d" % kind)
        return out

    def context(self, st, chain, gsub):
        recs = "SubstLookupRecord" if gsub else "PosLookupRecord"
        out = ["T %d" % st.Format]
        if st.Format == 1:
            sets = getattr(st, ("Chain" if chain else "") + ("SubRuleSet" if gsub else "PosRuleSet"))
            rule_name = ("Chain" if chain else "") + ("SubRule" if gsub else "PosRule")
            for first, rs in sorted(zip(st.Coverage.glyphs, sets), key=lambda x: self.g(x[0])):
                for r in getattr(rs, rule_name) if rs else []:
                    out.append("R %d b=%s i=%s a=%s l=%s" % (
                        self.g(first), self.glyphs(getattr(r, "Backtrack", [])), self.glyphs(r.Input),
                        self.glyphs(getattr(r, "LookAhead", [])), self.records(getattr(r, recs))))
        elif st.Format == 2:
            out.append("C %s" % self.cov(st.Coverage))
            if chain:
                out.append("B %s" % self.classes(st.BacktrackClassDef))
                out.append("I %s" % self.classes(st.InputClassDef))
                out.append("A %s" % self.classes(st.LookAheadClassDef))
            else:
                out.append("I %s" % self.classes(st.ClassDef))
            sets = getattr(st, ("Chain" if chain else "") + ("SubClassSet" if gsub else "PosClassSet"))
            rule_name = ("Chain" if chain else "") + ("SubClassRule" if gsub else "PosClassRule")
            for i, rs in enumerate(sets):
                for r in getattr(rs, rule_name) if rs else []:
                    inp = r.Input if chain else r.Class
                    out.append("R %d b=%s i=%s a=%s l=%s" % (
                        i, ",".join(map(str, getattr(r, "Backtrack", []))), ",".join(map(str, inp)),
                        ",".join(map(str, getattr(r, "LookAhead", []))), self.records(getattr(r, recs))))
        else:
            if chain:
                b, i, a = st.BacktrackCoverage, st.InputCoverage, st.LookAheadCoverage
            else:
                b, i, a = [], st.Coverage, []
            out.append("Q b=%s i=%s a=%s l=%s" % ("|".join(self.cov(c) for c in b), "|".join(self.cov(c) for c in i),
                                                 "|".join(self.cov(c) for c in a), self.records(getattr(st, recs))))
        return out

    def table(self, tag, t):
        gsub = tag == "GSUB"
        out = [tag]
        if t.ScriptList:
            for sr in t.ScriptList.ScriptRecord:
                s = sr.Script
                out.append("S %s" % sr.ScriptTag)
                if s.DefaultLangSys:
                    out.append("D %s" % self.langsys(s.DefaultLangSys))
                for lr in s.LangSysRecord:
                    out.append("L %s %s" % (lr.LangSysTag, self.langsys(lr.LangSys)))
        if t.FeatureList:
            for fr in t.FeatureList.FeatureRecord:
                out.append("F %s %s" % (fr.FeatureTag, ",".join(map(str, fr.Feature.LookupListIndex))))
        if t.LookupList:
            for l in t.LookupList.Lookup:
                kind = l.LookupType
                if kind == (7 if gsub else 9):
                    kind = l.SubTable[0].ExtensionLookupType
                mfs = getattr(l, "MarkFilteringSet", None)
                out.append("K %d %d %s" % (kind, l.LookupFlag, "-" if mfs is None else mfs))
                for st in l.SubTable:
                    st = getattr(st, "ExtSubTable", st)
                    out.append("U")
                    out += self.subtable(kind, gsub, st)
        return out

    def langsys(self, ls):
        req = ls.ReqFeatureIndex
        return "%s %s" % ("-" if req == 0xFFFF else req, ",".join(map(str, ls.FeatureIndex)))

    def gdef(self, t):
        out = ["GDEF"]
        out.append("G %s" % self.classes(t.GlyphClassDef))
        out.append("M %s" % self.classes(t.MarkAttachClassDef))
        if t.AttachList:
            for n, p in sorted(zip(t.AttachList.Coverage.glyphs, t.AttachList.AttachPoint), key=lambda x: self.g(x[0])):
                out.append("P %d=%s" % (self.g(n), ",".join(map(str, p.PointIndex))))
        if t.LigCaretList:
            for n, lg in sorted(zip(t.LigCaretList.Coverage.glyphs, t.LigCaretList.LigGlyph), key=lambda x: self.g(x[0])):
                out.append("C %d=%s" % (self.g(n), ",".join(self.caret(c) for c in lg.CaretValue)))
        sets = getattr(t, "MarkGlyphSetsDef", None)
        if sets:
            for c in sets.Coverage:
                out.append("S %s" % self.cov(c))
        return out

    def caret(self, c):
        if c.Format == 1:
            return "1:%d" % c.Coordinate
        if c.Format == 2:
            return "2:%d" % c.CaretValuePoint
        dev = device(c.DeviceTable)
        # without a device (or with a variation index, not shown) a format 3
        # caret is a plain coordinate: fontTools' instancer writes format 1
        return "3:%d:%s" % (c.Coordinate, dev) if dev else "1:%d" % c.Coordinate


def dump(font, ids):
    d = Dumper(ids)
    out = []
    for tag in ("GDEF", "GSUB", "GPOS"):
        if tag not in font:
            out.append("no %s" % tag)
        elif tag == "GDEF":
            out += d.gdef(font[tag].table)
        else:
            out += d.table(tag, font[tag].table)
    return out


def layout_at(f, axes):
    """The variable font `f`'s layout tables at `axes`, in memory, as
    fontTools' instancer makes them (`instantiateVariableFont`, every axis
    pinned): `instantiateFeatureVariations` (the first record whose conditions
    hold swaps its features in), and the GDEF item variation store's deltas
    (`instantiateItemVariationStore`) added to every anchor, value record and
    ligature caret with a VariationIndex device by the instancer's own
    `MutatorMerger` methods, the devices and the store dropped. Only the
    lookup-level step of `instantiateOTL` is left out: its merger
    re-canonicalizes PairPos subtables (merges format 1 runs, compacts), which
    changes the structure but not what a shaper reads."""
    # every axis pinned, those not given at their default (`static=True`)
    pinned = {a.axisTag: dict(axes).get(a.axisTag, a.defaultValue) for a in f["fvar"].axes}
    limits = instancer.AxisLimits(pinned).limitAxesAndPopulateDefaults(f).normalize(f)
    gdef = f["GDEF"].table if "GDEF" in f else None
    if gdef is not None and gdef.Version >= 0x00010003 and getattr(gdef, "VarStore", None):
        deltas = instancer.instantiateItemVariationStore(gdef.VarStore, f["fvar"].axes, limits)
        merger = MutatorMerger(f, deltas, deleteVariations=True)
        seen = set()

        def walk(obj):
            if id(obj) in seen:
                return
            seen.add(id(obj))
            if isinstance(obj, (otTables.Anchor, otBase.ValueRecord, otTables.CaretValue)):
                merger.mergeThings(obj, [obj])
            elif isinstance(obj, list):
                for x in obj:
                    walk(x)
            elif isinstance(obj, otBase.BaseTable):
                obj.ensureDecompiled()
                for v in list(vars(obj).values()):
                    walk(v)

        walk(gdef.LigCaretList)
        if "GPOS" in f:
            walk(f["GPOS"].table.LookupList)
        del gdef.VarStore
        gdef.Version = 0x00010002 if gdef.MarkGlyphSetsDef else 0x00010000
    instancer.instantiateFeatureVariations(f, limits)
    return f
