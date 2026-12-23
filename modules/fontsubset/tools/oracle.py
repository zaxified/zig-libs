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
  file's byte for byte; ots-sanitize accepts it;
- web font, layout tables: fontTools' subsetter is run on the source with the
  same glyphs (its default layout features, or the job's `layout_features`
  and `layout_scripts`; hinting kept). The subset holds,
  after the glyphs asked for, exactly the glyphs fontTools' GSUB closure added
  (ascending), each drawn as the source's; GSUB, GPOS and GDEF written out by
  `layout_dump.py` in the source's glyph ids are fontTools' line for line. A
  difference is printed and the job counted as failed, the other jobs still
  run. A subset for PDF has no layout table.

A job with `axes` is an instance of a variable font: its source is then
fontTools' instance at the same location (`instancer.instantiateVariableFont`,
every axis pinned, saved and read back, so after fontTools' rounding), and
everything above is checked against it; the layout tables against fontTools'
subset of the variable font with its layout set to the location by the
instancer's own steps (`layout_dump.layout_at`: FeatureVariations applied, VariationIndex
deltas added to anchors, values and carets; the saved instance would not do:
its merger rebuilds the PairPos subtables). Also: the glyphs fontTools'
subsetter keeps of the instance for the same request are as many as ours
and draw the same outlines with the same metrics (the closure, with the
instance's FeatureVariations applied); `hhea`'s ascender, descender, line gap and caret, and for
web fonts `OS/2`'s classes and metrics and `post`'s angle and underline are
the instance's; and where the source has `HVAR`, the advances it gives are
compared with gvar's (printed only: a full instance takes gvar's).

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
from fontTools.misc.roundTools import otRound
from fontTools.varLib import instancer
from fontTools.varLib.varStore import VarStoreInstancer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layout_dump  # noqa: E402

DEFAULT_MATRIX = [0.001, 0, 0, 0.001, 0, 0]


def fail(job, msg):
    print("FAIL %s: %s" % (job, msg))
    sys.exit(1)


def outline(font, name):
    gs = font.getGlyphSet()
    if "glyf" in font:
        g = font["glyf"][name]
        if g.isComposite() and any(not hasattr(c, "x") for c in g.components):
            # a component placed by its anchor points: fontTools' pens cannot
            # draw it, its coordinates can
            coords, ends, flags = g.getCoordinates(font["glyf"])
            return ("points", [tuple(p) for p in coords], list(ends), [f & 1 for f in flags])
    pen = DecomposingRecordingPen(gs)
    gs[name].draw(pen)
    return pen.value


def cff_top(font):
    cff = font["CFF "].cff
    return cff[cff.fontNames[0]]


HINT_KEYS = {"BlueValues", "OtherBlues", "FamilyBlues", "FamilyOtherBlues", "StdHW", "StdVW", "BlueScale", "BlueShift",
             "BlueFuzz", "StemSnapH", "StemSnapV", "ForceBold", "LanguageGroup", "ExpansionFactor"}


def fd_of(top, gid, drop=()):
    """The glyph's FontMatrix (the font dict's, else the Top DICT's) and its
    Private values other than the subroutines."""
    if hasattr(top, "FDArray"):
        fd = top.FDArray[top.FDSelect[gid]]
        matrix = fd.rawDict.get("FontMatrix") or top.rawDict.get("FontMatrix") or DEFAULT_MATRIX
        private = fd.Private
    else:
        matrix = top.rawDict.get("FontMatrix") or DEFAULT_MATRIX
        private = top.Private
    values = {k: v for k, v in private.rawDict.items() if k != "Subrs" and k not in drop}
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

    # WOFF 2.0 with the hmtx transform: the same metrics back, fontTools' bytes
    hx_path = base + ".hmtx.woff2"
    if truetype and os.path.exists(hx_path):
        hx_bytes = open(hx_path, "rb").read()
        buf = io.BytesIO()
        woff2.decompress(hx_path, buf)
        hx = TTFont(io.BytesIO(buf.getvalue()))
        if {n: hx["hmtx"][n] for n in order} != {n: ours["hmtx"][n] for n in order}:
            fail(name, "woff2 hmtx: metrics differ after decompression")
        th = io.BytesIO()
        woff2.compress(io.BytesIO(raw), th, transform_tables={"glyf", "loca", "hmtx"})
        same = woff2_tables(hx_bytes)["hmtx"] == woff2_tables(th.getvalue())["hmtx"]
        if not same:
            fail(name, "woff2 hmtx: table differs from fontTools'")
        notes.append("hmtx as fontTools' (%d of %d bytes)" % (len(woff2_tables(hx_bytes)["hmtx"]), len(ours.reader["hmtx"])))
        ots_accepts(name, hx_path)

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


def fonttools_cff_font(src_path, face, gids, hinting, desubroutinize):
    """The source's CFF glyphs `gids` through fontTools' subsetter with its
    `hinting` and `desubroutinize` options, read back."""
    f = TTFont(src_path, fontNumber=face)
    opts = subset.Options()
    opts.notdef_outline = True
    opts.layout_features = []
    opts.hinting = hinting
    opts.desubroutinize = desubroutinize
    opts.drop_tables += ["GSUB", "GPOS", "GDEF", "BASE", "VORG"]
    s = subset.Subsetter(opts)
    s.populate(gids=gids)
    s.subset(f)
    buf = io.BytesIO()
    f.save(buf)
    return TTFont(io.BytesIO(buf.getvalue()))


def programs(font, flatten):
    """Every glyph's charstring program in glyph order; `flatten` has
    fontTools inline the subroutines first (the programs of two subsets that
    number their subroutines differently then still compare)."""
    cff = font["CFF "].cff
    if flatten:
        cff.desubroutinize()
    top = cff[cff.fontNames[0]]
    out = []
    for n in font.getGlyphOrder():
        cs = top.CharStrings[n]
        cs.decompile()
        out.append(list(cs.program))
    return out


def check_hints(name, job, ours, font_path):
    """Our charstrings and Private values against fontTools' subsetter with
    `hinting` and `desubroutinize` as the job says, glyph by glyph."""
    gids = sorted(set(job["requested"]))
    order = job["requested"]
    theirs = fonttools_cff_font(job["source"], job["face"], gids, job.get("hinting", True), job.get("desubroutinize", False))
    flatten = not job.get("desubroutinize", False)
    # a hinted subset keeps the source's charstrings, compared as the outlines
    ours_programs = programs(TTFont(font_path), flatten)
    their_programs = programs(theirs, flatten)
    where = {g: i for i, g in enumerate(gids)}
    if len(their_programs) != len(gids):
        fail(name, "fontTools kept %d glyphs, %d asked for" % (len(their_programs), len(gids)))
    for new, old in enumerate(order):
        a, b = ours_programs[new], their_programs[where[old]]
        if a != b:
            fail(name, "glyph %d (source %d): charstring differs from fontTools'\n  ours   %r\n  theirs %r" % (new, old, a[:24], b[:24]))
    top, their_top = cff_top(ours), cff_top(theirs)
    for new, old in enumerate(order):
        a, b = fd_of(top, new), fd_of(their_top, where[old])
        if a != b:
            fail(name, "glyph %d: font dict %r, fontTools' %r" % (new, a, b))
    return "%d charstrings and their Private values equal fontTools' (hinting %s%s)" % (
        len(order), "kept" if job.get("hinting", True) else "off", ", desubroutinized" if not flatten else "")


LAYOUT = ("GSUB", "GPOS", "GDEF")
failed = []


def fonttools_layout(src_path, face, gids, axes=None, features=None, scripts=None):
    """fontTools' subset of `gids` with default options (layout features,
    hinting), its glyph names kept, and the glyphs its GSUB closure reached,
    as the source's ids. With `axes` the variable font's layout is first set
    to that location (`layout_dump.layout_at`, in memory: a font saved anew would have
    its large subtables split anew). `features` and `scripts` are fontTools'
    `layout_features` and `layout_scripts` when given."""
    f = TTFont(src_path, fontNumber=face)
    if axes is not None:
        layout_dump.layout_at(f, axes)
    src_id = {n: i for i, n in enumerate(f.getGlyphOrder())}
    opts = subset.Options()
    opts.notdef_outline = True
    opts.glyph_names = True
    if features is not None:
        opts.layout_features = features
    if scripts is not None:
        opts.layout_scripts = scripts
    # its subroutine pruning fails on the CFF fixtures (see fonttools_cff_size);
    # outlines do not matter here
    opts.desubroutinize = True
    s = subset.Subsetter(opts)
    s.populate(gids=gids)
    s.subset(f)
    buf = io.BytesIO()
    f.save(buf)
    out = TTFont(io.BytesIO(buf.getvalue()))
    return out, src_id, sorted(src_id[n] for n in s.glyphs_gsubed)


def layout_order(job):
    """The source ids of the subset's glyphs the layout tables may name: the
    glyphs asked for, then those fontTools' closure added, ascending."""
    requested = job["requested"]
    source, face, axes = job.get("layout_source", (job["source"], job["face"], None))
    if not job["cmap"]:
        return requested, None
    if not any(t in TTFont(source, fontNumber=face, lazy=True) for t in LAYOUT):
        return requested, None
    theirs, src_id, gsubed = fonttools_layout(source, face, requested, axes, job.get("layout_features"),
                                              job.get("layout_scripts"))
    asked = set(requested)
    return requested + [g for g in gsubed if g not in asked], (theirs, src_id)


def check_layout(name, ours, order, fonttools):
    if fonttools is None:
        if any(t in ours for t in LAYOUT):
            fail(name, "layout tables the source does not have")
        return "no layout table in the source"
    theirs, src_id = fonttools
    names = ours.getGlyphOrder()
    a = layout_dump.dump(ours, {names[i]: g for i, g in enumerate(order)})
    b = layout_dump.dump(theirs, {n: src_id[n] for n in theirs.getGlyphOrder()})
    kept = [t for t in LAYOUT if t in ours]
    if a == b:
        # fontTools' subset numbers its glyphs in the source's order (longer
        # runs for coverages and class ranges); our tables packed by fontTools
        # compares the encoding and packing alone
        sizes = ", ".join("%s %d B (fontTools %d, ours packed by fontTools %d)" % (
            t, len(ours.reader[t]), len(theirs.reader[t]), len(ours[t].compile(ours))) for t in kept)
        return "%s %s fontTools' (%d lines)%s" % ("/".join(kept) or "no layout table", "equal to" if kept else "as",
                                                 len(a), ": " + sizes if sizes else "")
    diff = [("-", x) for x in b if x not in set(a)][:6] + [("+", x) for x in a if x not in set(b)][:6]
    print("DIFF %s: layout tables differ from fontTools' (%d lines ours, %d theirs)" % (name, len(a), len(b)))
    for sign, line in diff:
        print("  %s %s" % (sign, line[:200]))
    failed.append(name)
    return "layout DIFFERS"


INSTANCES = {}


def instance_path(source, face, axes, scratch):
    """fontTools' full instance of `source` at `axes`, saved (once)."""
    key = (source, face, tuple(sorted(axes.items())))
    if key not in INSTANCES:
        f = TTFont(source, fontNumber=face)
        inst = instancer.instantiateVariableFont(f, dict(axes), static=True)
        path = os.path.join(scratch, "instance-%d.ttf" % len(INSTANCES))
        inst.save(path)
        INSTANCES[key] = path
    return INSTANCES[key]


def closure(path, gids, web):
    """What fontTools' subsetter keeps of `gids`: each glyph's outline and
    metrics, sorted."""
    f = TTFont(path)
    opts = subset.Options()
    opts.notdef_outline = True
    opts.glyph_names = True
    if not web:
        opts.layout_features = []
        opts.drop_tables += ["GSUB", "GPOS", "GDEF"]
    s = subset.Subsetter(opts)
    s.populate(gids=gids)
    s.subset(f)
    buf = io.BytesIO()
    f.save(buf)
    out = TTFont(io.BytesIO(buf.getvalue()))
    return sorted(repr((outline(out, n), out["hmtx"][n])) for n in out.getGlyphOrder())


def check_instance(name, job, ours, inst, variable_source):
    notes = []
    mine = sorted(repr((outline(ours, n), ours["hmtx"][n])) for n in ours.getGlyphOrder())
    theirs = closure(job["source"], job["requested"], job["cmap"])
    if mine != theirs:
        fail(name, "the glyphs kept differ from fontTools' subset of the instance: %d ours, %d theirs" % (len(mine), len(theirs)))
    notes.append("closure equal to fontTools' (%d glyphs)" % len(mine))
    gsub = variable_source.get("GSUB")
    if job["cmap"] and gsub is not None and getattr(gsub.table, "FeatureVariations", None):
        notes.append("FeatureVariations applied as fontTools' instancer")
    fields = [("hhea", a) for a in ("ascent", "descent", "lineGap", "caretSlopeRise", "caretSlopeRun", "caretOffset")]
    if job["cmap"]:
        fields += [("OS/2", a) for a in ("usWeightClass", "usWidthClass", "sTypoAscender", "sTypoDescender", "sTypoLineGap",
                                         "usWinAscent", "usWinDescent", "sxHeight", "sCapHeight", "ySubscriptXSize",
                                         "ySubscriptYSize", "ySubscriptXOffset", "ySubscriptYOffset", "ySuperscriptXSize",
                                         "ySuperscriptYSize", "ySuperscriptXOffset", "ySuperscriptYOffset",
                                         "yStrikeoutSize", "yStrikeoutPosition")]
        fields += [("post", a) for a in ("italicAngle", "underlinePosition", "underlineThickness")]
    for table, attr in fields:
        if table in inst and getattr(ours[table], attr, None) != getattr(inst[table], attr, None):
            fail(name, "%s.%s %r, fontTools' instance %r" % (table, attr, getattr(ours[table], attr, None), getattr(inst[table], attr)))
    for tag in ("fvar", "gvar", "avar", "cvar", "HVAR", "MVAR", "STAT"):
        if tag in ours:
            fail(name, "%s written" % tag)
    if "HVAR" in variable_source:
        hvar = variable_source["HVAR"].table
        limits = instancer.AxisLimits(dict(job["axes"])).limitAxesAndPopulateDefaults(variable_source)
        loc = limits.normalize(variable_source).defaultLocation()
        vsi = VarStoreInstancer(hvar.VarStore, variable_source["fvar"].axes, loc)
        order = variable_source.getGlyphOrder()
        differ = 0
        for g in job["requested"]:
            gname = order[g]
            idx = hvar.AdvWidthMap.mapping[gname] if hvar.AdvWidthMap else g
            adv = variable_source["hmtx"][gname][0] + otRound(vsi[idx])
            differ += adv != inst["hmtx"][gname][0]
        notes.append("HVAR's advance %s gvar's for %s of %d glyphs" % ("equals" if not differ else "differs from", differ or "all",
                                                                     len(job["requested"])))
    return "; ".join(notes)


def check(job_path):
    with open(job_path) as fh:
        job = json.load(fh)
    font_path = job_path[: -len(".json")] + ".font"
    name = os.path.basename(job_path)[: -len(".json")]
    variable_source = None
    if "axes" in job:
        scratch = os.path.dirname(os.path.abspath(job_path))
        variable_source = TTFont(job["source"], fontNumber=job["face"])
        job["layout_source"] = (job["source"], job["face"], job["axes"])
        job["source"] = instance_path(job["source"], job["face"], job["axes"], scratch)
        job["face"] = 0
    src = TTFont(job["source"], fontNumber=job["face"], lazy=True)
    ours = TTFont(font_path, checkChecksums=2)
    for tag in ours.keys():
        if tag != "GlyphOrder":
            ours[tag]
    requested = job["requested"]
    laid, fonttools = layout_order(job)
    order = ours.getGlyphOrder()
    if len(order) != job["glyphs"]:
        fail(name, "%d glyphs, the program counted %d" % (len(order), job["glyphs"]))
    src_order = src.getGlyphOrder()
    cff = job["outlines"] == "cff"
    if cff:
        top = cff_top(ours)
        if getattr(top, "ROS", None) != ("Adobe", "Identity", 0):
            fail(name, "ROS %r" % (getattr(top, "ROS", None),))
        if len(order) != len(laid):
            fail(name, "%d glyphs, %d asked for and added by the layout closure: a CFF subset has no components to add" % (len(order), len(laid)))
        for i, n in enumerate(order[1:], 1):
            if n != "cid%05d" % i:
                fail(name, "glyph %d is %s" % (i, n))
        src_top = cff_top(src)
        drop = () if job.get("hinting", True) else HINT_KEYS
    if len(order) < len(laid):
        fail(name, "%d glyphs, fewer than the %d asked for and reached by fontTools' closure" % (len(order), len(laid)))
    for new, old in enumerate(laid):
        a, b = outline(ours, order[new]), outline(src, src_order[old])
        if a != b:
            fail(name, "glyph %d (source %d): outline differs\n  ours   %r\n  source %r" % (new, old, a[:6], b[:6]))
        if ours["hmtx"][order[new]] != src["hmtx"][src_order[old]]:
            fail(name, "glyph %d: metrics %r, source %r" % (new, ours["hmtx"][order[new]], src["hmtx"][src_order[old]]))
        if cff and fd_of(top, new) != fd_of(src_top, old, drop):
            fail(name, "glyph %d: font dict %r, source %r" % (new, fd_of(top, new), fd_of(src_top, old, drop)))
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
        extra = "cmap of %d characters%s; %s; %d glyphs added by the closure, %s" % (
            len(got), ", ots-sanitize accepts it" if ots else "", check_woff(name, font_path, ours),
            len(laid) - len(requested), check_layout(name, ours, laid, fonttools))
    else:
        for tag in web + LAYOUT:
            if tag in ours:
                fail(name, "%s without the option" % tag)
        extra = "no cmap"
    if variable_source is not None:
        extra += "; instance at %s: %s" % (job["axes"] or "the default",
                                           check_instance(name, job, ours, TTFont(job["source"]), variable_source))
    size = ""
    if cff:
        try:
            theirs = "%d" % fonttools_cff_size(job["source"], job["face"], requested)
        except Exception as e:  # it renumbers only numbers written before the call
            theirs = "fails, %s" % type(e).__name__
        size = ", CFF %d bytes (fontTools' subsetter: %s)" % (len(ours.reader["CFF "]), theirs)
    if cff and job.get("same_charstrings", True) and (not job.get("hinting", True) or job.get("desubroutinize", False)):
        extra += "; " + check_hints(name, job, ours, font_path)
    print("ok %s: %d glyphs drawn equal, %s%s" % (name, len(requested), extra, size))


for path in sys.argv[1:]:
    check(path)
if failed:
    print("FAIL layout differs in %d jobs: %s" % (len(failed), ", ".join(failed)))
    sys.exit(1)
