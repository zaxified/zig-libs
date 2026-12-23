#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""What another program reads from a workbook of ours.

    python3 modules/xlsx/tools/check.py [--keep OUT.xlsx]

The workbook is the module's example (`zig build run-example-xlsx`). Claimed:
every XML part is well-formed (xmllint); LibreOffice, headless, reads every
value back; and what it computes itself from the formulas is what the file
states as their values (that it does compute is shown with a copy of the file
whose stored value is wrong). Run it from anywhere in the repository; it needs
`zig`, `xmllint` and `soffice`. Exit status 0: every claim holds.

LibreOffice is lenient: this does not show that Excel opens the file without
repair.
"""
import csv
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
failed = []


def claim(what, ok, got=""):
    print("ok  " if ok else "FAIL", what)
    if not ok:
        failed.append(what)
        print("     " + str(got)[:2000])


def convert(book, tmp, name, recalculate):
    """Every sheet of `book` as rows of CSV, in the order of the sheets."""
    profile = os.path.join(tmp, "profile-" + name)
    os.makedirs(os.path.join(profile, "user"))
    if recalculate:
        # 0: always recalculate when an OOXML file is loaded.
        with open(os.path.join(profile, "user", "registrymodifications.xcu"), "w") as f:
            f.write(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<oor:items xmlns:oor="http://openoffice.org/2001/registry">'
                '<item oor:path="/org.openoffice.Office.Calc/Formula/Load">'
                '<prop oor:name="OOXMLRecalcMode" oor:op="fuse"><value>0</value></prop>'
                "</item></oor:items>\n")
    out = os.path.join(tmp, name)
    env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS="disabled:", LANG="C.UTF-8", LC_ALL="C.UTF-8")
    env.pop("SSH_ASKPASS", None)
    # Comma, quote, UTF-8, from line 1, US English, as shown, all sheets.
    filt = "csv:Text - txt - csv (StarCalc):44,34,76,1,,1033,false,true,true,false,false,-1"
    r = subprocess.run(
        ["soffice", "-env:UserInstallation=file://" + profile, "--headless", "--norestore",
         "--convert-to", filt, "--outdir", out, book],
        env=env, capture_output=True, timeout=120)
    sheets = {}
    stem = os.path.splitext(os.path.basename(book))[0]
    for f in sorted(os.listdir(out)) if os.path.isdir(out) else []:
        with open(os.path.join(out, f), newline="", encoding="utf-8") as h:
            sheets[f[len(stem) + 1:-4]] = list(csv.reader(h))
    if r.returncode or not sheets:
        sys.exit("soffice failed: %r %r" % (r.stdout, r.stderr))
    return sheets


# Under the repository's cache: droppable, and not on a RAM file system.
os.makedirs(os.path.join(ROOT, ".zig-cache"), exist_ok=True)
tmp = tempfile.mkdtemp(prefix="xlsx-check-", dir=os.path.join(ROOT, ".zig-cache"))
try:
    book = os.path.join(tmp, "book.xlsx")
    subprocess.run(["zig", "build", "run-example-xlsx", "--", book], cwd=ROOT, check=True)

    with zipfile.ZipFile(book) as z:
        claim("the archive's checksums hold", z.testzip() is None)
        for part in z.namelist():
            r = subprocess.run(["xmllint", "--noout", "-"], input=z.read(part), capture_output=True)
            claim("well-formed: " + part, r.returncode == 0, r.stderr.decode(errors="replace"))

    as_stored = convert(book, tmp, "stored", False)
    computed = convert(book, tmp, "computed", True)

    want = {
        "Faktury 2026": [
            ["Zákazník / číslo", "Vystaveno", "Částka"],
            ["Řezníček & syn, s. r. o.", "", "36,760.50 Kč"],
            ["2026-0001", "1/12/2026", "12,400.00 Kč"],
            ["2026-0007", "2/28/2026", "24,360.50 Kč"],
            ["Žlutý kůň a.s.", "", "1,999.90 Kč"],
            ["2026-0003", "2/3/2026", "1,999.90 Kč"],
            ["Celkem", "", "38,760.40 Kč"],
        ],
        "Druhy buněk": [
            ["Co", "Hodnota"],
            ["text", "Příliš žluťoučký kůň"],
            ["jako vzorec", "=1+1"],
            ["podtržítka", "_x0041_ a _x0041_x0042_"],
            ["dva řádky", "první\ndruhý"],
            ["okraje", "  mezery  "],
            ["XML", '<a & "b">'],
            ["číslo", "-1234567.891"],
            ["dlouhé číslo", "12345678901234567890"],
            ["desetinné", "2.5"],
            ["procenta", "21.50%"],
            ["ano", "TRUE"],
            ["prázdné", ""],
            ["datum", "3/1/1900"],
            ["čas", "13:45:30"],
            ["datum a čas", "12/23/2026 8:05"],
            ["vzorec bez hodnoty", "42"],
            ["vzorec s textem", "ab"],
            ["odkaz", "stránka"],
            ["před rokem 1900", "15.03.1848"],
        ],
    }
    claim("both sheets, by name", sorted(as_stored) == sorted(want), sorted(as_stored))
    for name, rows in want.items():
        for label, got in (("as stored", as_stored), ("recalculated", computed)):
            have = got.get(name, [])
            diff = [(i + 1, a, b) for i, (a, b) in enumerate(zip(rows, have)) if a != b]
            claim("%s, %s: %d rows" % (name, label, len(rows)), len(have) == len(rows) and not diff,
                  "%d rows; (row, want, got) %r" % (len(have), diff))

    # The control: one stored value made wrong. Unless it is shown as stored and
    # put right by the recalculation, "recalculated" above proves nothing.
    wrong = os.path.join(tmp, "wrong.xlsx")
    changed = 0
    with zipfile.ZipFile(book) as src, zipfile.ZipFile(wrong, "w", zipfile.ZIP_DEFLATED) as dst:
        for part in src.namelist():
            data = src.read(part)
            if part == "xl/worksheets/sheet1.xml":
                data, changed = re.subn(rb"(<f>[^<]*</f><v>)[^<]*(</v>)", rb"\g<1>1\g<2>", data, count=1)
            dst.writestr(part, data)
    first = "Faktury 2026"
    claim("the control file differs in one value", changed == 1)
    claim("a wrong stored value is shown when nothing is recalculated",
          convert(wrong, tmp, "wrong-stored", False).get(first) != want[first])
    claim("and put right by the recalculation",
          convert(wrong, tmp, "wrong-computed", True).get(first) == want[first])

    if len(sys.argv) == 3 and sys.argv[1] == "--keep":
        shutil.copyfile(book, sys.argv[2])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("%d claims failed" % len(failed) if failed else "all claims hold")
sys.exit(1 if failed else 0)
