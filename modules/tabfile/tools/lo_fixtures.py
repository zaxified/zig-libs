#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Recipe of `src/testdata/lo*`: a flat ODF sheet converted by headless LibreOffice.

    python3 modules/tabfile/tools/lo_fixtures.py

Written with LibreOffice 26.2.7.3; `docProps` of the workbook names no author. Nothing
but the scratch directory and the three fixtures is written.
"""
import os, pathlib, shutil, subprocess, tempfile
module = pathlib.Path(__file__).resolve().parent.parent
scratch = module.parent.parent / ".zig-cache"
scratch.mkdir(exist_ok=True)
here = pathlib.Path(tempfile.mkdtemp(prefix="tabfile-lo-", dir=scratch))
(here / "out").mkdir()
def s(t): return f'<table:table-cell office:value-type="string"><text:p>{t}</text:p></table:table-cell>'
def n(v): return f'<table:table-cell office:value-type="float" office:value="{v}"><text:p>{v}</text:p></table:table-cell>'
def d(v): return f'<table:table-cell table:style-name="day" office:value-type="date" office:date-value="{v}"><text:p>{v}</text:p></table:table-cell>'
def f(expr, v): return f'<table:table-cell table:formula="of:={expr}" office:value-type="float" office:value="{v}"><text:p>{v}</text:p></table:table-cell>'
def row(*cells, hidden=False):
    h = ' table:visibility="collapse"' if hidden else ''
    return f'<table:table-row{h}>{"".join(cells)}</table:table-row>'
empty = '<table:table-cell/>'
title = ('<table:table-cell table:number-columns-spanned="5" office:value-type="string"><text:p>Ceník skladu</text:p></table:table-cell>'
         '<table:covered-table-cell table:number-columns-repeated="4"/>')
rows = [
    row(title),
    row(empty),
    row(s("Kód"), s("Název"), s("Dodáno"), s("Ks"), s("Cena")),
    row(s("00123"), s("Šroub; pozink"), d("2026-01-02"), n(10), n(1.5)),
    row(s("A-7"), s('Matice "M8"'), d("2026-03-31"), n(3), n(0.25)),
    row(s("A-8"), s("Skrytá položka"), d("2025-12-24"), n(1), n(100), hidden=True),
    row(s("A-9"), s("Žluťoučký kůň"), d("2026-02-28"), f("[.D4]*2", 20), f("[.E4]+[.E5]", 1.75)),
    row(s("Celkem"), empty, empty, f("SUBTOTAL(9;[.D4:.D7])", 34), f("SUM([.E4:.E7])", 103.5)),
]
ns = ('xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
      'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
      'xmlns:number="urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0" xmlns:of="urn:oasis:names:tc:opendocument:xmlns:of:1.2"')
styles = ('<office:automatic-styles><number:date-style style:name="iso"><number:year number:style="long"/><number:text>-</number:text>'
          '<number:month number:style="long"/><number:text>-</number:text><number:day number:style="long"/></number:date-style>'
          '<style:style style:name="day" style:family="table-cell" style:data-style-name="iso"/></office:automatic-styles>')
doc = (f'<?xml version="1.0" encoding="UTF-8"?><office:document {ns} office:version="1.3" office:mimetype="application/vnd.oasis.opendocument.spreadsheet">'
       f'{styles}<office:body><office:spreadsheet><table:table table:name="Ceník">{"".join(rows)}</table:table></office:spreadsheet></office:body></office:document>')
(here / "in.fods").write_text(doc, encoding="utf-8")
env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_ASKPASS")}
env["DBUS_SESSION_BUS_ADDRESS"] = "disabled:"
env["LC_ALL"] = "en_US.UTF-8"
profile = f"-env:UserInstallation=file://{here}/profile"
def convert(name, to):
    out = here / "out" / name
    out.mkdir(exist_ok=True)
    subprocess.run(["timeout", "90", "soffice", profile, "--headless", "--convert-to", to, "--outdir", str(out), str(here / "in.fods")], env=env, check=True, capture_output=True)
convert("xlsx", "xlsx:Calc MS Excel 2007 XML")
# separator, quote, character set (65535 UCS-2, 33 windows-1250)
convert("cp1250", "csv:Text - txt - csv (StarCalc):59,34,33")
convert("utf16", "csv:Text - txt - csv (StarCalc):9,34,65535")
data = module / "src" / "testdata"
for name, to in {"xlsx/in.xlsx": "lo.xlsx", "cp1250/in.csv": "lo-cp1250.csv", "utf16/in.csv": "lo-utf16.csv"}.items():
    shutil.copyfile(here / "out" / name, data / to)
