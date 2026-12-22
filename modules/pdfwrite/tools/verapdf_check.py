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

sys.exit(1 if failed else 0)
