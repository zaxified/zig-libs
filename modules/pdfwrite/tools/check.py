#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""What other programs read from a document of ours: qpdf (structure), poppler
(text, fonts, links, pixels) and ghostscript (a second interpreter).

    python3 modules/pdfwrite/tools/check.py <example binary> <font.ttf|font.otf>

The binary is the module's example, the font any TrueType or CFF (OpenType
with `CFF `) one with Czech letters; the claim about `pdffonts` follows its kind. Exit status 0: every claim holds.
"""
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
