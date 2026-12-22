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

    # ── tiling patterns (the example's `patterns` page, page 3) ──────────────────
    # Cells and positions are the example's; the expected colours are worked out from ISO 32000-1 8.7.3
    # (the pattern matrix maps the cell to the page's default space; the lattice is anchored to the page).
    pat = {}
    for lv, name in (("b", "3b"), ("u", "3u"), ("a", "3a")):
        pat[lv] = os.path.join(tmp, "pat%s.pdf" % lv)
        subprocess.run([example, font, pat[lv], icc, lv, "no", "patterns"], check=True)
        compliant(pat[lv], name, name)
    compliant(pat["a"], "ua1", "ua")
    praw = os.path.join(tmp, "patraw.pdf")
    subprocess.run([example, font, praw, icc, "a", "raw", "patterns"], check=True)
    compliant(praw, "ua1", "ua")
    pdat = open(pat["b"], "rb").read()
    claim("the patterns are in the file: six pattern streams in the resources, coloured, no uncoloured",
          pdat.count(b"/PatternType 1 /PaintType 1 /TilingType 1") == 6 and b"/Pattern << /P0 " in pdat and b" /P5 " in pdat
          and b"/PaintType 2" not in pdat)
    code, out, err = run("qpdf", "--check", "--warning-exit-0", pat["a"])
    claim("qpdf finds no error in the patterns file", code == 0 and "WARNING" not in out + err, out + err)
    # veraPDF looks inside a pattern's own resources: a blend mode that is no name, in the first
    # occurrence of `/ca 0.5` (the pattern's own ExtGState; the document's list comes later in the file)
    # is refused (6.2.10), so the oracle can say no there
    first_ca = pdat.index(b"/ca 0.5")
    assert pdat.count(b"/ca 0.5") == 2 and b"/PatternType" in pdat[pdat.rindex(b" 0 obj", 0, first_ca):first_ca]
    bad_pat = os.path.join(tmp, "bad_pattern.pdf")
    open(bad_pat, "wb").write(pdat.replace(b"/ca 0.5", b"/BM /Xx", 1))
    rejected("a blend mode that is none inside a pattern's own resources", bad_pat, "3b", "6.2.10")

    def at3(path, x, y):
        r = subprocess.run(["pdftoppm", "-f", "3", "-l", "3", "-r", "72", "-x", str(x), "-y", str(y), "-W", "1", "-H", "1", path],
                           capture_output=True)
        return tuple(r.stdout[-3:]) if r.returncode == 0 and len(r.stdout) >= 3 else None

    RED, BLUE, WHITE = (255, 0, 0), (0, 0, 255), (255, 255, 255)
    checks = [
        # the checker, cells of 20 anchored at the page's upper left: (45,105) is 5,5 into a cell (red square),
        # (55,115) is 15,15 (blue square), (55,105) and (45,115) are the empty corners
        ("checker: red square of a cell", (45, 105), RED),
        ("checker: blue square of a cell", (55, 115), BLUE),
        ("checker: empty corner above the blue one", (55, 105), WHITE),
        ("checker: empty corner below the red one", (45, 115), WHITE),
        ("checker: the next cell starts 20 further (red at 65,105; 85,125)", (65, 105), RED),
        ("checker: and one below (red at 45,125)", (45, 125), RED),
        # cells of 10 at 5 + 30 k, 5 + 30 m: (250,130) is inside the cell k=8, m=4; (235,130) and (250,145) are gaps
        ("gaps: a cell of the lattice shifted by (5, 5) with steps of 30", (250, 130), (0, 150, 0)),
        ("gaps: between two cells in x", (235, 130), WHITE),
        ("gaps: between two cells in y", (250, 145), WHITE),
        # turned a quarter, (x, y) -> (-y, x): the cell's coordinates of a page point (X, Y) are (Y mod 20, -X mod 20)
        ("turned: red square (395,505): 5, 5 into the turned cell", (395, 505), RED),
        ("turned: blue square (385,515): 15, 15", (385, 515), BLUE),
        ("turned: the corner that is red unturned is empty", (385, 505), WHITE),
        # a 2 x 2 picture of 20 points: each pixel 10 points
        ("image in a cell: red pixel", (45, 305), RED),
        ("image in a cell: green pixel", (55, 305), (0, 255, 0)),
        ("image in a cell: blue pixel", (45, 315), BLUE),
        ("image in a cell: grey pixel", (55, 315), (128, 128, 128)),
        ("image in a cell: the next cell repeats it", (65, 305), RED),
        # 50 % red over white: 255, 127.5, 127.5
        ("opacity in a cell: half red over white", (380, 310), (255, 128, 128)),
    ]
    for what, (x, y), want in checks:
        got = at3(pat["b"], x, y)
        claim("pixel: %s %s is %s" % (what, (x, y), want), near(got, want, 4), got)
    # the gradient runs from red at the cell's left edge to blue at its right edge, along x 0..20
    for x in (202, 210, 218):
        t = (x + 0.5 - 200) % 20 / 20
        want = (round(255 * (1 - t)), 0, round(255 * t))
        got = at3(pat["b"], x, 305)
        claim("pixel: gradient in a cell at x %d is the stop's blend %s" % (x, want), near(got, want, 14), got)
    got = at3(pat["b"], 222, 305)
    claim("pixel: the gradient starts again in the next cell (222: nearly red)", near(got, (round(255 * (1 - 2.5 / 20)), 0, round(255 * 2.5 / 20)), 14), got)
    # the oracle must be able to say no: the turned cell is not what an unturned one would give
    claim("negative control: (395,505) is not white as in an unturned lattice", not near(at3(pat["b"], 395, 505), WHITE, 40))
    claim("negative control: (385,515) is not what the checker says at (55,115)'s opposite", not near(at3(pat["b"], 385, 515), RED, 40))
    claim("negative control: the checker is not read as the gap pattern", not near(at3(pat["b"], 45, 105), (0, 150, 0), 40))

    # ── annotations beyond links, and PDF/A-2 ────────────────────────────────────
    # The example's `annots` page: a highlight over two lines, an underline, a strike-out and a text note, each
    # with an appearance stream, the print flag and (level A) an Annot structure element. They must hold under
    # every level of parts 3 and 2 and under PDF/UA-1.
    ann = {}
    for lv, flavours in (("b", ("3b",)), ("u", ("3u",)), ("a", ("3a", "ua1"))):
        ann[lv] = os.path.join(tmp, "ann_%s.pdf" % lv)
        subprocess.run([example, font, ann[lv], icc, lv, "no", "annots"], check=True)
        for fl in flavours:
            compliant(ann[lv], fl, "ua" if fl == "ua1" else fl)
    for lv in ("b", "u", "a"):
        two = os.path.join(tmp, "ann2_%s.pdf" % lv)
        subprocess.run([example, font, two, icc, lv + "2", "no", "annots"], check=True)
        compliant(two, "2" + lv, "2" + lv)
        if lv == "a":
            compliant(two, "ua1", "ua")
            twod = open(two, "rb").read()
            claim("part 2 says so in the XMP and carries no attachment", b"<pdfaid:part>2<" in twod and b"/AF" not in twod
                  and b"/EmbeddedFiles" not in twod and b"/Filespec" not in twod)
    plain2 = os.path.join(tmp, "p2.pdf")
    subprocess.run([example, font, plain2, icc, "b2"], check=True)
    compliant(plain2, "2b", "2b")
    ad = open(ann["a"], "rb").read()
    claim("the annotations are in the file: 8, each with /AP, QuadPoints on the three markups, one Annot element each",
          ad.count(b"/Type /Annot /Subtype /Highlight") == 1 and ad.count(b"/Type /Annot /Subtype /Text") == 1
          and ad.count(b"/QuadPoints [") == 3 and ad.count(b"/AP << /N ") == 8 and ad.count(b"/S /Annot /P ") == 8, ad.count(b"/AP << /N "))
    claim("the free text, line, square and circle are in the file, the AcroForm has no fields and holds the fonts the /DA names",
          all(ad.count(b"/Type /Annot /Subtype /" + k) == 1 for k in (b"FreeText", b"Line", b"Square", b"Circle"))
          and ad.count(b"/AcroForm << /Fields [] /DR << /Font << /F0 ") == 1 and ad.count(b"/DA (/F0 12 Tf ") == 1, ad.count(b"/AcroForm"))
    for lv in ("b", "a"):
        code, out, err = run("qpdf", "--check", "--warning-exit-0", ann[lv])
        claim("qpdf finds no error in the annotated level %s file" % lv.upper(), code == 0 and "WARNING" not in out + err, out + err)
    # negative controls: the validator must be able to say no to each thing the annotations must have
    bd = open(ann["b"], "rb").read()
    rejected("an annotation without /AP (3b)", patched(tmp, bd, "no AP", b"/AP << /N ", b"/Ax << /N ", bd.count(b"/AP << /N ")), "3b")
    # a markup's appearance dictionary is kept, but the print flag of its annotations is taken away
    rejected("an annotation without the print flag (3b)", patched(tmp, bd, "no print", b"/Subtype /Underline /F 4 ", b"/Subtype /Underline /F 0 "), "3b")
    rejected("an annotation that is hidden (3b)", patched(tmp, bd, "hidden", b"/Subtype /StrikeOut /F 4 ", b"/Subtype /StrikeOut /F 6 "), "3b")
    rejected("a part-3 file that claims part 2 (it holds an attachment)", patched(tmp, data, "part", b"<pdfaid:part>3<", b"<pdfaid:part>2<"), "2b")
    # (a part-2 file without attachments is a valid part-3 file too, veraPDF says so: only 2b can refuse the claim)
    rejected("a part-2 file that claims part 3 (2b)", patched(tmp, open(plain2, "rb").read(), "part", b"<pdfaid:part>2<", b"<pdfaid:part>3<"), "2b")
    # ── sweep gradients (the example's `sweep` page): a type 1 shading with a type 4 function ────────────────
    for lv, flavours in (("b", ("3b",)), ("u", ("3u",)), ("a", ("3a", "ua1"))):
        swp = os.path.join(tmp, "sweep_%s.pdf" % lv)
        subprocess.run([example, font, swp, icc, lv, "no", "sweep"], check=True)
        for fl in flavours:
            compliant(swp, fl, "ua" if fl == "ua1" else fl)
        two = os.path.join(tmp, "sweep2_%s.pdf" % lv)
        subprocess.run([example, font, two, icc, lv + "2", "no", "sweep"], check=True)
        compliant(two, "2" + lv, "2" + lv)
    swd = open(os.path.join(tmp, "sweep_b.pdf"), "rb").read()
    claim("the sweeps are in the file: three type 1 shadings, three type 4 functions",
          swd.count(b"/ShadingType 1 ") == 3 and swd.count(b"/FunctionType 4 ") == 3, (swd.count(b"/ShadingType 1 "), swd.count(b"/FunctionType 4 ")))
    code, out, err = run("qpdf", "--check", "--warning-exit-0", os.path.join(tmp, "sweep_a.pdf"))
    claim("qpdf finds no error in the sweep file", code == 0 and "WARNING" not in out + err, out + err)

    rejected("an annotation of a tagged file whose Annot element is no standard type (ua1)",
             patched(tmp, ad, "annot type", b"/S /Annot ", b"/S /Annox ", 8), "ua1")
    # the free text must be printed and visible like every annotation
    rejected("a free text without the print flag (3b)", patched(tmp, bd, "no ft print", b"/Subtype /FreeText /F 4 ", b"/Subtype /FreeText /F 0 "), "3b")
    rejected("a free text that is hidden (3u)", patched(tmp, open(ann["u"], "rb").read(), "ft hidden", b"/Subtype /FreeText /F 4 ", b"/Subtype /FreeText /F 6 "), "3u")

sys.exit(1 if failed else 0)
