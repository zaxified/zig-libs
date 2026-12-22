#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""What other programs read from a document of ours: qpdf (structure), poppler
(text, fonts, links, pixels) and ghostscript (a second interpreter).

    python3 modules/pdfwrite/tools/check.py <example binary> <font.ttf|font.otf>

The binary is the module's example, the font any TrueType or CFF (OpenType
with `CFF `) one with Czech letters; the claim about `pdffonts` follows its kind. Exit status 0: every claim holds.
"""
import json
import math
import os
import re
import subprocess
import sys
import tempfile

example, font = sys.argv[1:3]
failed = []


def run(*cmd):
    r = subprocess.run(cmd, capture_output=True)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def claim(what, ok, got=""):
    print("ok  " if ok else "FAIL", what)
    if not ok:
        failed.append(what)
        print("     " + str(got)[:1000])


with tempfile.TemporaryDirectory() as tmp:
    pdf = os.path.join(tmp, "x.pdf")
    subprocess.run([example, font, pdf], check=True)
    print(os.path.getsize(pdf), "bytes")

    code, out, err = run("qpdf", "--check", "--warning-exit-0", pdf)
    claim("qpdf finds no error and gives no warning", code == 0 and "WARNING" not in out + err, out + err)

    code, text, err = run("pdftotext", "-layout", pdf, "-")
    claim("pdftotext reads both pages", code == 0 and text.count("\f") == 2, err)
    for s in ("Příloha č. 1", "Příloha č. 2", "Příliš žluťoučký kůň úpěl ďábelské ódy", "ŠČŘŽÝÁÍÉ – „uvozovky“ € № ½", "99,00"):
        claim("text: " + s, s in text, text)
    claim("text: a number with a space between thousands", re.search("1[ \u00a0]234,50", text), text)

    code, fonts, err = run("pdffonts", pdf)
    rows = fonts.splitlines()[2:]
    with open(font, "rb") as fh:
        head = fh.read(4)
    kind = "CID Type 0C" if head == b"OTTO" else "CID TrueType"  # a TTC of CFF faces: set by hand
    claim("one font, %s by glyph ids, embedded, a subset, with characters" % kind,
          len(rows) == 1 and re.match(r"[A-Z]{6}\+\S+\s+" + kind + r"\s+Identity-H\s+yes yes yes", rows[0]), fonts + err)

    code, info, err = run("pdfinfo", pdf)
    for s in ("Faktura 2026/0001 – Žluťoučký kůň", "Example (s. r. o.)", "Pages:           2", "(A4)", "PDF version:     1.7"):
        claim("pdfinfo: " + s, s in info, info + err)
    code, urls, err = run("pdfinfo", "-url", pdf)
    claim("a link on each page", urls.count("https://example.org/") == 2, urls + err)

    # annotations (the example's `annots` page, the third page): qpdf lists each with its kind, its
    # appearance stream and the print flag; poppler's pdfinfo counts them as the document's pages
    ann = os.path.join(tmp, "annots.pdf")
    subprocess.run([example, font, ann, "-", "b", "no", "annots"], check=True)
    code, out, err = run("qpdf", "--check", "--warning-exit-0", ann)
    claim("qpdf finds no error in the file with annotations", code == 0 and "WARNING" not in out + err, out + err)
    code, out, err = run("qpdf", "--json=latest", "--json-key=qpdf", ann)
    objs = json.loads(out)["qpdf"][1] if code == 0 else {}
    annots = [v["value"] for v in objs.values() if isinstance(v.get("value"), dict) and v["value"].get("/Type") == "/Annot" and v["value"]["/Subtype"] != "/Link"]
    kinds = sorted(a["/Subtype"] for a in annots)
    claim("qpdf: the file has a highlight, a note, a strike-out, an underline, a free text, a line, a square and a circle",
          kinds == ["/Circle", "/FreeText", "/Highlight", "/Line", "/Square", "/StrikeOut", "/Text", "/Underline"], kinds)
    claim("each has an appearance stream (/AP /N), the print flag and a rectangle",
          all("/N" in a.get("/AP", {}) and a.get("/F", 0) & 4 for a in annots) and len(annots) == 8, annots)
    ft = [a for a in annots if a["/Subtype"] == "/FreeText"]
    acro = [v["value"]["/AcroForm"] for v in objs.values() if isinstance(v.get("value"), dict) and "/AcroForm" in v["value"]]
    dr_fonts = acro[0].get("/DR", {}).get("/Font", {}) if acro else {}
    claim("the free text has its text in UTF-16 as /Contents and a /DA that names a font of the AcroForm's /DR",
          len(ft) == 1 and ft[0]["/Contents"].startswith("u:Free text: Příliš žluťoučký kůň") and re.match(r"/F\d+ 12 Tf ", ft[0]["/DA"])
          and "/" + ft[0]["/DA"].split()[0][1:] in dr_fonts and acro[0].get("/Fields") == [], (ft, acro))
    ln = [a for a in annots if a["/Subtype"] == "/Line"]
    claim("the line has its end points", len(ln) == 1 and len(ln[0]["/L"]) == 4, ln)
    hl = [a for a in annots if a["/Subtype"] == "/Highlight"]
    claim("the highlight has one quadrilateral per line (8 numbers each), its comment in UTF-16 is read as text",
          len(hl) == 1 and len(hl[0]["/QuadPoints"]) == 16 and hl[0]["/Contents"] == "u:Příliš žluťoučký kůň" and hl[0]["/T"] == "u:Ann", hl)
    code, urls, err = run("pdftotext", "-f", "3", "-l", "3", ann, "-")
    claim("pdftotext still reads the annotated page's text", "An underlined phrase" in urls, urls + err)
    run("pdftoppm", "-r", "72", "-f", "3", "-l", "3", "-singlefile", ann, os.path.join(tmp, "ann"))
    data = open(os.path.join(tmp, "ann.ppm"), "rb").read()
    m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
    px = data[m.end():]
    at = lambda x, y: tuple(px[(y * int(m[1]) + x) * 3:][:3])
    # the highlight of the first line is yellow (multiply with 255 235 0) behind the text: a pixel between letters; the
    # underline is green (0 160 0) one point above the line's bottom; the page elsewhere is white
    claim("poppler draws the highlight's appearance (yellow under the first line)",
          any(at(x, 96)[2] < 60 and at(x, 96)[0] > 200 for x in range(50, 200)), at(60, 96))
    claim("poppler draws the underline's appearance (green)", any(at(x, y)[1] - at(x, y)[0] > 60 for x in range(50, 200) for y in (162, 163)), at(60, 162))
    claim("poppler leaves the paper white elsewhere", at(450, 600) == (255, 255, 255), at(450, 600))
    near = lambda a, b, d=30: all(abs(i - j) <= d for i, j in zip(a, b))
    # the free text: the cornsilk fill in a corner no text reaches, a blue frame, dark blue text pixels inside; the square's
    # green fill, the circle's blue dashed outline on its left edge, the red line through its middle
    claim("poppler draws the free text's background", near(at(520, 195), (255, 250, 205), 8), at(520, 195))
    claim("poppler draws the free text's frame", any(near(at(x, 165), (0, 0, 200), 70) for x in (300, 301, 302)), [at(x, 165) for x in (300, 301, 302)])
    claim("poppler draws the free text's text", any(at(x, y)[0] < 120 and at(x, y)[2] > 100 for x in range(305, 420) for y in range(136, 150)), at(310, 142))
    claim("poppler draws the square's fill", near(at(350, 255), (210, 240, 210), 8), at(350, 255))
    claim("poppler draws the circle: outline on its left edge, nothing in the corner of its box",
          any(near(at(x, 255), (0, 0, 200), 90) for x in (420, 421, 422)) and at(423, 233) == (255, 255, 255), (at(421, 255), at(423, 233)))
    claim("poppler draws the line (red at its middle)", any(near(at(415, y), (220, 0, 0), 90) for y in range(307, 314)), [at(415, y) for y in range(305, 316)])

    # sweep gradients (the example's `sweep` page, the third page): poppler's pixels at known angles about
    # a centre, against the stops' blends (ISO 32000-1 8.7.4.5.2 and the function of the module's SPEC)
    swp = os.path.join(tmp, "sweep.pdf")
    subprocess.run([example, font, swp, "-", "b", "no", "sweep"], check=True)
    code, out, err = run("qpdf", "--check", "--warning-exit-0", swp)
    claim("qpdf finds no error in the file with sweep gradients", code == 0 and "WARNING" not in out + err, out + err)
    code, out, err = run("pdftoppm", "-r", "72", "-f", "3", "-l", "3", "-singlefile", swp, os.path.join(tmp, "sweep"))
    claim("poppler draws the sweep page", code == 0, err)
    data = open(os.path.join(tmp, "sweep.ppm"), "rb").read()
    m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
    px = data[m.end():]
    at = lambda x, y: tuple(px[(y * int(m[1]) + x) * 3:][:3])
    # tolerance 24 of 255: poppler paints a function shading as a mesh of bilinear cells, not pixel by pixel
    tol = 24
    near = lambda a, b: all(abs(i - j) <= tol for i, j in zip(a, b))
    lerp = lambda a, b, f: tuple(round(i + (j - i) * f) for i, j in zip(a, b))
    R, G, B, W = (255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255)

    def on_circle(cx, cy, deg, r=60):
        return round(cx + r * math.cos(math.radians(deg))), round(cy - r * math.sin(math.radians(deg)))

    # a full turn of red, green, blue about (120, 200), counterclockwise from the +x direction (y is up in the angle)
    for deg, want in ((45, lerp(R, G, 0.25)), (135, lerp(R, G, 0.75)), (225, lerp(G, B, 0.25)), (315, lerp(G, B, 0.75)), (180, G), (270, lerp(G, B, 0.5))):
        x, y = on_circle(120, 200, deg)
        claim("sweep: %d degrees about (120, 200) at %s is %s" % (deg, (x, y), want), near(at(x, y), want), at(x, y))
    # half a turn from 90 to 270 degrees about (350, 200): red at the start, blue at the end, and blue beyond it
    for deg, want in ((135, lerp(R, B, 0.25)), (180, lerp(R, B, 0.5)), (225, lerp(R, B, 0.75)), (0, B), (315, B)):
        x, y = on_circle(350, 200, deg, 50)
        claim("sweep: from 90 to 270 degrees, %d degrees about (350, 200) at %s is %s" % (deg, (x, y), want), near(at(x, y), want), at(x, y))
    # white to black from 90 degrees about (150, 560), inside a triangle only
    for deg, want in ((180, lerp(W, (0, 0, 0), 0.25)), (270, lerp(W, (0, 0, 0), 0.5)), (45, lerp(W, (0, 0, 0), 0.875)), (0, lerp(W, (0, 0, 0), 0.75))):
        x, y = on_circle(150, 560, deg, 50)
        claim("sweep: inside the clip, %d degrees about (150, 560) at %s is %s" % (deg, (x, y), want), near(at(x, y), want), at(x, y))
    claim("sweep: outside the triangle clip the page stays white", at(60, 500) == W and at(240, 500) == W and at(150, 705) == W, (at(60, 500), at(240, 500), at(150, 705)))
    claim("sweep: outside the area nothing is painted", at(10, 200) == W and at(230, 200) == W and at(120, 310) == W, (at(10, 200), at(230, 200), at(120, 310)))
    # the oracle can say no: the colour at 45 degrees is not the one at 225 degrees
    claim("negative control: 45 degrees is not the blend of 225 degrees", not near(at(*on_circle(120, 200, 45)), lerp(G, B, 0.25)))

    # the same page drawn by two programs, compared where it matters
    run("pdftoppm", "-r", "72", "-f", "1", "-l", "1", "-singlefile", pdf, os.path.join(tmp, "poppler"))
    run("gs", "-q", "-dSAFER", "-dBATCH", "-dNOPAUSE", "-sDEVICE=ppmraw", "-r72", "-dFirstPage=1", "-dLastPage=1",
        "-dTextAlphaBits=4", "-dGraphicsAlphaBits=4", "-sOutputFile=" + os.path.join(tmp, "gs.ppm"), pdf)

    def ppm(name):
        data = open(os.path.join(tmp, name), "rb").read()
        m = re.match(rb"P6\s+(?:#[^\n]*\n)?(\d+)\s+(\d+)\s+255\s", data)
        w, h = int(m[1]), int(m[2])
        px = data[m.end():]
        return lambda x, y: tuple(px[(y * w + x) * 3:][:3])

    for name in ("poppler.ppm", "gs.ppm"):
        at = ppm(name)
        near = lambda a, b: all(abs(i - j) <= 12 for i, j in zip(a, b))
        claim(name + ": a grey row, the white one under it, paper",
              near(at(400, 106), (240, 240, 240)) and near(at(400, 124), (255, 255, 255)) and at(5, 5) == (255, 255, 255),
              (at(400, 106), at(400, 124), at(5, 5)))
        claim(name + ": the picture clear on the left, red on the right",
              near(at(388, 60), (255, 252, 252)) and near(at(542, 60), (200, 32, 32)), (at(388, 60), at(542, 60)))
        dark = lambda x0, x1, y0, y1: sum(sum(at(x, y)) < 450 for x in range(x0, x1) for y in range(y0, y1))
        claim(name + ": ink of the long text inside its column, none beyond", dark(300, 349, 136, 150) > 20 and dark(351, 440, 136, 150) == 0,
              (dark(300, 349, 136, 150), dark(351, 440, 136, 150)))

sys.exit(1 if failed else 0)
