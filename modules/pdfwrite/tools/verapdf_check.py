#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Asks veraPDF (the reference PDF/A and PDF/UA validator, run as a foreign
program) and poppler whether the example's documents are what they claim, and
that they are not asked questions they cannot refuse.

    python3 modules/pdfwrite/tools/verapdf_check.py <example binary> <font.ttf> <srgb.icc> <verapdf>

The binary is the module's example; `<verapdf>` its command line program
(https://verapdf.org, GPLv3/MPLv2: not part of this repository). Three
documents are made: level B (PDF/A-3b, as before), level U, and level A, which
is tagged and claims PDF/UA-1. The expected values below are the standards' and
the example's own numbers, not read from the files. Exit status 0: every claim
holds.
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import png_cases

example, font, icc, verapdf = sys.argv[1:5]
failed = []

# What the example puts on each page, in the order it draws it (its reading
# order): the structure types of ISO 32000-1 14.8.4, one Document at the root.
PAGE_TYPES = ["Sect", "H1", "Figure", "Table", "TR", "TH", "TH", "TR", "TD", "TD", "TR", "TD", "TD", "TR", "TD", "TD",
              "Figure", "Figure", "Figure", "P", "P", "Link"]
EXPECTED_TYPES = ["Document"] + PAGE_TYPES * 2
# Text as pdftotext -raw gives it (content stream order), page 1, in reading order.
READING_ORDER = ["Příloha č. 1", "Popis", "Částka", "Příliš žluťoučký kůň úpěl ďábelské ódy", r"1[ \u00a0]234,50",
                 "ŠČŘŽÝÁÍÉ – „uvozovky“ € № ½", "99,00", "A description far too long", "0,10", "Revenue", "Revenue by quarter",
                 "https://example.org/", "Strana 1"]


def claim(what, ok, got=""):
    print("ok  " if ok else "FAIL", what)
    if not ok:
        failed.append(what)
        print("     " + str(got)[:1500])


def validate(path, flavour):
    r = subprocess.run([verapdf, "--flavour", flavour, "--format", "xml", path], capture_output=True)
    out = r.stdout.decode("utf-8", "replace")
    m = re.search(r'<validationReport [^>]*profileName="([^"]*)"[^>]*isCompliant="(true|false)"', out)
    failures = re.findall(r'<rule specification="([^"]*)" clause="([^"]*)" testNumber="(\d+)"', out)
    return (m.group(1), m.group(2) == "true", failures) if m else (None, None, out + r.stderr.decode())


def run(*cmd):
    r = subprocess.run(cmd, capture_output=True)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def compliant(path, flavour, profile_word):
    profile, ok, fails = validate(path, flavour)
    claim("veraPDF %s: profile %s, compliant" % (flavour, profile_word),
          profile is not None and profile_word in profile.lower() and ok, (profile, fails))


def rejected(what, path, flavour, clause=None):
    _, ok, fails = validate(path, flavour)
    claim("veraPDF %s refuses %s%s" % (flavour, what, "" if clause is None else " (clause " + clause + ")"),
          ok is False and len(fails) > 0 and (clause is None or any(c[1] == clause for c in fails)), (clause, fails))
    if ok is False:
        print("     rules failed:", ", ".join(sorted({"%s %s" % (c[0], c[1]) for c in fails}))[:300])


def patched(tmp, data, what, old, new, count=1):
    assert len(old) == len(new), what  # same length: the table of objects holds
    assert data.count(old) == count, (what, data.count(old))
    path = os.path.join(tmp, "bad.pdf")
    open(path, "wb").write(data.replace(old, new))
    return path


with tempfile.TemporaryDirectory() as tmp:
    pdfa = os.path.join(tmp, "a.pdf")
    plain = os.path.join(tmp, "p.pdf")
    subprocess.run([example, font, pdfa, icc], check=True)
    subprocess.run([example, font, plain], check=True)
    data = open(pdfa, "rb").read()
    print(len(data), "bytes")

    # ── level B: PDF/A-3b, as before ─────────────────────────────────────────
    compliant(pdfa, "3b", "3b")
    claim("the gradients are in the file (shading types 2 and 3, DeviceRGB)", b"/ShadingType 2" in data and b"/ShadingType 3" in data and b"/ColorSpace /DeviceRGB" in data)
    claim("the attachment is in the file", b"/AFRelationship /Data" in data and b"/Subtype /text#2Fxml" in data)
    claim("level B is not tagged: no structure tree, no marked content", b"/StructTreeRoot" not in data and b"/MarkInfo" not in data)

    _, ok, fails = validate(plain, "3b")
    claim("the same document without PDF/A is not compliant", ok is False and len(fails) > 0, fails)

    for what, old, new in [
        ("an attached file without AFRelationship", b"/AFRelationship /Data", b"/AFRelationxhip /Data"),
        ("a conformance level that is none", b"<pdfaid:conformance>B<", b"<pdfaid:conformance>X<"),
        ("a part of PDF/A that the file is not", b"<pdfaid:part>3<", b"<pdfaid:part>2<"),
    ]:
        rejected(what, patched(tmp, data, what, old, new), "3b")

    # ── level U ──────────────────────────────────────────────────────────────
    level_u = os.path.join(tmp, "u.pdf")
    subprocess.run([example, font, level_u, icc, "u"], check=True)
    ud = open(level_u, "rb").read()
    compliant(level_u, "3u", "3u")
    claim("level U says so in the XMP", b"<pdfaid:conformance>U<" in ud and b"/StructTreeRoot" not in ud)

    # ── level A: tagged, PDF/UA-1 ────────────────────────────────────────────
    tagged = os.path.join(tmp, "t.pdf")
    raw = os.path.join(tmp, "raw.pdf")
    subprocess.run([example, font, tagged, icc, "a"], check=True)
    subprocess.run([example, font, raw, icc, "a", "raw"], check=True)
    td = open(tagged, "rb").read()
    rd = open(raw, "rb").read()
    print(len(td), "bytes, tagged")
    compliant(tagged, "3a", "3a")
    compliant(tagged, "3u", "3u")
    compliant(tagged, "ua1", "ua")
    compliant(raw, "3a", "3a")
    compliant(raw, "ua1", "ua")
    claim("level A: catalog marked, structure tree root, language",
          b"/MarkInfo << /Marked true >> /StructTreeRoot" in td and b"/Lang (cs-CZ)" in td)
    types = re.findall(rb"/Type /StructElem /S /(\w+)", td)
    claim("the structure types in the order of drawing", [t.decode() for t in types] == EXPECTED_TYPES, [t.decode() for t in types])
    claim("a link annotation under its Link element (OBJR), a table header with its scope",
          td.count(b"/Type /OBJR") == 2 and td.count(b"/StructParent ") == 2 and td.count(b"/A << /O /Table /Scope /Column >>") == 4)
    claim("each page has its marked content and Tabs", td.count(b"/StructParents ") == 2 and td.count(b"/Tabs /S") == 2)
    claim("artifacts in the contents: backgrounds, layout, pagination (uncompressed copy)",
          rd.count(b"/Artifact << /Type /Background >> BDC") == 4 and rd.count(b"/Artifact << /Type /Layout >> BDC") == 4
          and rd.count(b"/Artifact << /Type /Pagination >> BDC") == 2)

    code, info, err = run("pdfinfo", tagged)
    claim("poppler pdfinfo: Tagged: yes", re.search(r"^Tagged:\s+yes$", info, re.M) is not None, info + err)
    code, info, err = run("pdfinfo", pdfa)
    claim("poppler pdfinfo: the level B file is Tagged: no", re.search(r"^Tagged:\s+no$", info, re.M) is not None, info + err)
    code, text, err = run("pdftotext", "-raw", "-f", "1", "-l", "1", tagged, "-")
    at, ordered = 0, True
    for want in READING_ORDER:
        m = re.compile(want).search(text, at)
        if not m:
            ordered = False
            print("     not found after offset %d: %s" % (at, want))
            break
        at = m.end()
    claim("pdftotext -raw gives the page's text in the order it was drawn", code == 0 and ordered, text)
    code, out, err = run("qpdf", "--check", "--warning-exit-0", tagged)
    claim("qpdf finds no error in the tagged file", code == 0 and "WARNING" not in out + err, out + err)

    # ── negative controls: the oracles must be able to say no ────────────────
    # text outside any marked content in a level A file: the first marked
    # sequence (heading) becomes a plain q ... Q, so its text is untagged
    old = b"/H1 << /MCID 0 >> BDC"
    first = rd.index(old)
    emc = rd.index(b"EMC", first)
    broken = rd[:first] + b"q" + b" " * (len(old) - 1) + rd[first + len(old):emc] + b"Q  " + rd[emc + 3:]
    path = os.path.join(tmp, "untagged_text.pdf")
    open(path, "wb").write(broken)
    # PDF/UA-1 (Matterhorn) has the rules for these; veraPDF's PDF/A-3a profile has none (measured
    # 2026-12-22: it calls both files compliant), so only ua1 is asked to say no
    no_alt = patched(tmp, td, "figure alt", b"/Alt (A bar fading", b"/Alx (A bar fading", 2)
    rejected("text that is neither tagged nor an artifact (ua1)", path, "ua1", "7.1")
    rejected("a figure without an alternative text (ua1)", no_alt, "ua1", "7.3")
    for what, bad in (("untagged text", path), ("a figure without Alt", no_alt)):
        _, ok, _ = validate(bad, "3a")
        print("info veraPDF 3a on a file with %s: %s (PDF/A-3a has no such rule)" % (what, "compliant" if ok else "refused"))
    rejected("a structure type that is not standard (ua1)", patched(tmp, td, "type", b"/S /Figure", b"/S /Figurx", 8), "ua1")
    rejected("a document that claims level A but is not tagged",
             patched(tmp, data, "claim", b"<pdfaid:conformance>B<", b"<pdfaid:conformance>A<"), "3a")
    rejected("a tagged document that says it is not marked", patched(tmp, td, "marked", b"/Marked true", b"/Marked  fal"), "3a", "6.7.2.2")
    rejected("a PDF/UA claim removed (ua1 needs pdfuaid)", patched(tmp, td, "ua", b"<pdfuaid:part>1<", b"<pdfuaid:part>2<"), "ua1", "5")

    # ── page labels, opacity and blend modes, caps and joins, internal links ──
    # (the example's `features` page). The expected values are worked out from ISO 32000-1
    # (11.3.5 multiply, 11.6.4.4 ca, 8.4.3.3 caps) and the example's numbers.
    feat = {}
    for lv, name in (("b", "3b"), ("u", "3u"), ("a", "3a")):
        feat[lv] = os.path.join(tmp, "f%s.pdf" % lv)
        subprocess.run([example, font, feat[lv], icc, lv, "no", "features"], check=True)
        compliant(feat[lv], name, name)
    compliant(feat["a"], "ua1", "ua")
    fraw = os.path.join(tmp, "fraw.pdf")
    subprocess.run([example, font, fraw, icc, "a", "raw", "features"], check=True)
    compliant(fraw, "ua1", "ua")
    fd = open(feat["b"], "rb").read()
    claim("the features are in the file (ExtGState with ca, CA, BM; PageLabels; named destinations)",
          b"/ExtGState << /GS0 << /Type /ExtGState /CA 0.25 /ca 0.5 /BM /Multiply >>" in fd and b"/PageLabels << /Nums [0 << /S /r >> 2 << /S /D /P (A-) /St 3 >>] >>" in fd
          and b"/Dests << /Names [(end) [" in fd and b"/Dest (end)" in fd and b"/Dest (start)" in fd and b"/Dest [" in fd)
    rejected("a blend mode that is none", patched(tmp, fd, "blend", b"/BM /Multiply", b"/BM /Multiplx"), "3b")
    code, out, err = run("qpdf", "--check", "--warning-exit-0", feat["a"])
    claim("qpdf finds no error in the features file", code == 0 and "WARNING" not in out + err, out + err)
    code, out, err = run("qpdf", "--json=latest", "--json-key=pagelabels", feat["b"])
    labels = [(e["index"], e["label"]) for e in __import__("json").loads(out)["pagelabels"]] if code == 0 else []
    # qpdf writes a text string as "u:..." and fills in the default start
    claim("qpdf reads the page labels: roman from page 1, A-3 from page 3", labels == [
        (0, {"/S": "/r", "/St": 1}), (2, {"/S": "/D", "/P": "u:A-", "/St": 3})], labels)
    code, out, err = run("pdfinfo", "-dests", feat["b"])
    print("info pdfinfo -dests:", out.strip().replace("\n", " | ")[:300])
    claim("poppler lists the named destinations: start at page 1, 792 up (842 - 50), end at page 3, 802 up",
          re.search(r'^\s*1 \[ XYZ null\s+792 null\s*\] "start"$', out, re.M) is not None
          and re.search(r'^\s*3 \[ XYZ null\s+802 null\s*\] "end"$', out, re.M) is not None, out + err)

    def pixel(path, x, y):
        r = subprocess.run(["pdftoppm", "-f", "3", "-l", "3", "-r", "72", "-x", str(x), "-y", str(y), "-W", "1", "-H", "1", path],
                           capture_output=True)
        body = r.stdout
        return tuple(body[-3:]) if r.returncode == 0 and len(body) >= 3 else None

    def near(got, want, tol=6):
        return got is not None and all(abs(a - b) <= tol for a, b in zip(got, want))

    # the page is 595 x 842 pt at 72 dpi: one point a pixel, y from the top
    red = pixel(feat["b"], 60, 90)
    both = pixel(feat["b"], 125, 120)
    blue = pixel(feat["b"], 175, 150)
    claim("the red box is red (220 30 30), without opacity", near(red, (220, 30, 30)), red)
    claim("blue at 0.5 over white, multiply: (127 127 237), over the red box: (110 15 28)",
          near(blue, (127, 127, 237)) and near(both, (110, 15, 28)), (blue, both))
    round_in, round_out = pixel(feat["b"], 47, 200), pixel(feat["b"], 43, 200)
    square_in, square_out = pixel(feat["b"], 47, 230), pixel(feat["b"], 42, 230)
    claim("a round cap reaches 5 points beyond the end of a line of width 10 (inked at 3, not at 7)",
          near(round_in, (0, 0, 0)) and near(round_out, (255, 255, 255)), (round_in, round_out))
    claim("a projecting square cap does too (inked at 3 beyond, white at 8)", near(square_in, (0, 0, 0)) and near(square_out, (255, 255, 255)), (square_in, square_out))

    # ── PNG input (`Document.addPng`) ────────────────────────────────────────
    # Every colour type and depth, written by png_cases.py from the PNG specification (and five files
    # by Pillow, when it is installed, with Pillow's own reading as the expectation). The example draws
    # them on page 3, each in a 100 point square of a grid; poppler's pixels at the middle of each
    # source pixel must be the source's, over the white of the page (16 bits are reduced to 8).
    cases = png_cases.cases() + png_cases.pillow_cases()
    paths = []
    for k, (name, data_png, _) in enumerate(cases):
        paths.append(os.path.join(tmp, "case%02d.png" % k))
        open(paths[-1], "wb").write(data_png)
    print("PNG cases:", len(cases), "(%d by Pillow)" % len(png_cases.pillow_cases()))
    pillow = [png_cases.pillow_reads(d, e) for _, d, e in cases]
    claim("the generated PNGs are read by Pillow as the expectation says (8 bits and less: Pillow cuts 16 bits to the high byte, and ignores the key of a 2 bit grey)",
          all(r in (True, None) for (n, _, _), r in zip(cases, pillow) if n != "grey2 key" and not n.endswith("16")),
          [n for (n, _, _), r in zip(cases, pillow) if r is False and n != "grey2 key" and not n.endswith("16")])
    pngdocs = {}
    for lv, flavour in (("b", "3b"), ("u", "3u"), ("a", "3a")):
        pngdocs[lv] = os.path.join(tmp, "png_%s.pdf" % lv)
        subprocess.run([example, font, pngdocs[lv], icc, lv, "no", "png"] + paths, check=True)
        compliant(pngdocs[lv], flavour, flavour)
    compliant(pngdocs["a"], "ua1", "ua")
    pd = open(pngdocs["b"], "rb").read()
    claim("the PNGs are image objects: 8 bits a channel, DeviceGray or DeviceRGB, soft masks where there is alpha",
          pd.count(b"/Subtype /Image") >= len(cases) and b"/BitsPerComponent 16" not in pd and b"/SMask " in pd and b"/DeviceGray" in pd)
    code, out, err = run("qpdf", "--check", "--warning-exit-0", pngdocs["a"])
    claim("qpdf finds no error in the PNG file", code == 0 and "WARNING" not in out + err, out + err)

    def page_pixels(path, page):
        r = subprocess.run(["pdftoppm", "-f", str(page), "-l", str(page), "-r", "72", path], capture_output=True)
        body = r.stdout
        m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", body)
        if r.returncode != 0 or not m:
            return None
        w, h = int(m.group(1)), int(m.group(2))
        pix = body[m.end():]
        return lambda x, y: tuple(pix[(y * w + x) * 3:(y * w + x) * 3 + 3])

    shown = page_pixels(pngdocs["b"], 3)
    claim("pdftoppm renders the PNG page", shown is not None)

    def cell_ok(k, exp, shown=shown, tol=4):
        side = 100 / len(exp)
        for j, row in enumerate(exp):
            for i, px in enumerate(row):
                got = shown(int(10 + (k % 5) * 110 + (i + 0.5) * side), int(50 + (k // 5) * 110 + (j + 0.5) * side))
                if not near(got, png_cases.over_white(px), tol):
                    return (i, j, got, png_cases.over_white(px))
        return None

    if shown:
        for k, (name, _, exp) in enumerate(cases):
            bad = cell_ok(k, exp)
            claim("pixels of %s are the source's (cell %d, over white)" % (name, k), bad is None, bad)
        # the oracle must be able to say no: one cell against another's expectation
        claim("negative control: cell 8 (palette) does not match cell 5's pixels", cell_ok(8, cases[5][2]) is not None)
        claim("negative control: the grey2 cell does not match grey4's pixels", cell_ok(1, cases[2][2]) is not None)
    # a bit depth veraPDF knows to be none
    rejected("an image of 3 bits a component", patched(tmp, pd, "bpc", b"/BitsPerComponent 8", b"/BitsPerComponent 3", pd.count(b"/BitsPerComponent 8")), "3b")

sys.exit(1 if failed else 0)
