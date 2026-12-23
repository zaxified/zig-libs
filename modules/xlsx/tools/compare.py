#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""What the reader finds in foreign workbooks, against calamine and openpyxl.

    VENV/bin/python -I modules/xlsx/tools/compare.py [--fixtures] [BOOK.xlsx ...]

VENV has openpyxl 3.1.5 and XlsxWriter 3.3.7 (`python3 -m venv`, `pip install`);
`zig`, `cargo` and `soffice` are needed besides. The workbooks: those calamine is
tested with (from the source `tools/calamine` pins), one made here with openpyxl,
one with XlsxWriter, both saved again by LibreOffice, and those named.

Every sheet, cell, formula, merged range and link that `xlsx-dump --compare` and
calamine print must agree, numbers to the last bit; the differences that are
meant are in `KNOWN` and in `formulas`. openpyxl's values are compared too.

`--fixtures` copies the books of `FIXTURES` to `src/testdata`, each with what
calamine reads from it (`.tsv`), which `src/foreign_test.zig` replays.
Exit status 0: nothing differs but what is known.
"""
import datetime
import glob
import json
import os
import shutil
import struct
import subprocess
import sys
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TMP = os.path.join(ROOT, ".zig-cache", "xlsx-compare")
CALAMINE = os.path.join(HERE, "calamine")

# Where the two are meant to differ (SPEC.md, "What differs from calamine"), and in how many places.
KNOWN = {
    "bool_cell_values.xlsx": (2, "a boolean that is none: calamine refuses the sheet, here the cell is marked"),
    "invalid_relationship_errors.xlsx": (1, "both refuse it, with another message"),
    "password_protected.xlsx": (1, "both refuse it, with another message"),
    "oversized_sparse_range.xlsx": (2, "calamine's range is a dense table and too large; the rows are read here"),
    "zip_local_header_mismatch.xlsx": (2, "the central directory alone says what is where"),
    "new_error_values.xlsx": (1, "#GETTING_DATA is called #DATA! by calamine"),
}
# The cells that are not what they say they are: sheet and place. No others may be marked.
MISFITS = {
    # Booleans that are neither.
    "bool_cell_values.xlsx": {(0, c) for c in "G1 H1 I1 J1 M1 N1".split()},
    # Half a day, but no day, under formats of a day alone.
    "date_east_asian.xlsx": {(0, "B%d" % r) for r in (1, 2, 3, 4, 5, 10, 11, 12, 15, 18, 19, 21, 25)},
    "date_east_asian_explicit.xlsx": {(0, "B3")},
}
# How many values openpyxl gives otherwise (SPEC.md, after the list for calamine).
OPENPYXL = {
    "date_east_asian.xlsx": 4,  # a time for no day; a duration without its fraction of a millisecond
    "date_east_asian_explicit.xlsx": 1,
    "encoded_entities.xlsx": 1,  # white space at the ends of texts, here and in the last two
    "whitespace_trim.xlsx": 6,
    "worksheet_range_does_not_overflow.xlsx": 1,
    "has_x000D_.xlsx": 1,  # _xHHHH_ left as it is
    "has_x000D_inline.xlsx": 1,
    "has_x000D_str.xlsx": 1,
    "string_bom.xlsx": 1,
    "openpyxl.xlsx": 2,
    "macro_sheets.xlsm": 3,  # False for formulas without a value
    "strict_iso_paths.xlsx": 1,  # no sheets
}
FIXTURES = """
    strict_iso_paths issues date_1904 date_iso date_east_asian_explicit hyperlinks_escaped merged_range rph
    rich_text_shared_strings has_x000D_ whitespace_trim case_insensitive_part_name relative_references
    nonstandard-xml-ns-prefix renamed_workbook_part encoded_entities column_row_ranges inlineStr_with_value
    macro_sheets missing_r_attributes openpyxl xlsxwriter openpyxl-libreoffice xlsxwriter-libreoffice
""".split()

D = datetime.datetime
VALUES = [
    0, 1, -1, 0.1, 1 / 3, 1e300, 1e-300, 123456789012345, 0.1 + 0.2, 2.5e-7, True, False,
    "text", "", " spaces ", "two\nlines", "tab\there", "<&>\"'", "=1+1 as text", "P\u0159\u00edli\u0161 \u017elu\u0165ou\u010dk\u00fd", "\U0001f600",
    "_x0041_", "_x000D_ and _x", "#N/A as text",
    D(2026, 12, 23, 8, 5, 9), D(2026, 12, 23), D(1900, 3, 1), D(9999, 12, 31, 23, 59, 59), D(1999, 12, 31, 23, 59, 59, 999000),
    datetime.date(2024, 2, 29), datetime.time(13, 45, 30), datetime.time(0, 0, 1), datetime.timedelta(hours=30, minutes=5),
]


def run(args, **kw):
    r = subprocess.run(args, capture_output=True, **kw)
    if r.returncode:
        sys.exit("%s failed: %s" % (args[0], (r.stdout + r.stderr).decode(errors="replace")[-3000:]))
    return r.stdout


def make_openpyxl(path):
    import openpyxl
    from openpyxl.chart import BarChart, Reference
    from openpyxl.worksheet.formula import ArrayFormula
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "V\u0161e & <nic>"
    for i, v in enumerate(VALUES, 1):
        ws.cell(i, 1, i)
        c = ws.cell(i, 3, v)
        if isinstance(v, str) and v.startswith(("=", "#")):
            c.data_type = "s"
    ws["E1"] = "=SUM(A1:A9)"
    ws["E2"] = ArrayFormula("E2:E4", "=A1:A3*2")
    ws["E6"] = "#DIV/0!"
    ws["F1"], ws["F2"], ws["F3"] = 46023.75, 46023.75, 46023.75
    ws["F1"].number_format = "d. mmmm yyyy"
    ws["F2"].number_format = '#,##0.00\\ "days"'
    ws["F3"].number_format = "[$-409]h:mm\\ AM/PM;@"
    ws.merge_cells("H1:J2")
    ws["H1"] = "merged"
    ws["H4"] = "link"
    ws["H4"].hyperlink = "https://example.com/?a=1&b=2"
    ws.auto_filter.ref = "A1:C9"
    hidden = wb.create_sheet("hidden")
    hidden.sheet_state = "hidden"
    hidden["XFD1048576"] = "the last cell"
    wb.create_sheet("very hidden").sheet_state = "veryHidden"
    chart = BarChart()
    chart.add_data(Reference(ws, min_col=1, min_row=1, max_row=9))
    wb.create_chartsheet("chart").add_chart(chart)
    wb.save(path)


def make_xlsxwriter(path):
    import xlsxwriter
    wb = xlsxwriter.Workbook(path, {"default_date_format": "yyyy-mm-dd hh:mm:ss.000", "strings_to_urls": False})
    ws = wb.add_worksheet("Data")
    bold = wb.add_format({"bold": True})
    for i, v in enumerate(VALUES):
        ws.write_number(i, 0, i)
        if isinstance(v, str):
            ws.write_string(i, 2, v)
        else:
            ws.write(i, 2, v)
    ws.write_rich_string("E1", "plain ", bold, "bold", " plain")
    ws.write_formula("E2", "=A2&\"<\"", None, "1<")
    ws.write_formula("E3", "=1/0", None, "#DIV/0!")
    ws.write_formula("E4", "=A2=1", None, True)
    ws.write_array_formula("F1:F3", "{=A1:A3*2}", None, 0)
    ws.write_blank("E5", None, bold)
    ws.merge_range("H1:J2", "merged")
    ws.write_url("H4", "https://example.com/a b?x=1#frag", string="link")
    ws.write_url("H5", "internal:'Second sheet'!B5")
    ws.set_row(3, None, None, {"level": 2, "hidden": True})
    other = wb.add_worksheet("Second sheet")
    other.write("B5", "target")
    other.very_hidden()
    chart = wb.add_chart({"type": "bar"})
    chart.add_series({"values": "=Data!$A$1:$A$9"})
    wb.add_chartsheet("Chart").set_chart(chart)
    wb.close()


def libreoffice(book):
    out = os.path.join(TMP, "books", os.path.splitext(os.path.basename(book))[0] + "-libreoffice.xlsx")
    work = os.path.join(TMP, "work")
    env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS="disabled:", LANG="C.UTF-8", LC_ALL="C.UTF-8")
    env.pop("SSH_ASKPASS", None)
    run(["soffice", "-env:UserInstallation=file://" + os.path.join(TMP, "profile"), "--headless", "--norestore",
         "--convert-to", "xlsx:Calc MS Excel 2007 XML", "--outdir", work, book], env=env, timeout=120)
    os.replace(os.path.join(work, os.path.basename(book)), out)
    return out


def lines(data):
    return [l.split("\t") for l in data.decode("utf-8").split("\n") if l]


def column(name):
    n = 0
    for c in name:
        n = n * 26 + ord(c) - 64
    return n


def place(ref):
    letters = ref.rstrip("0123456789")
    return int(ref[len(letters):]), column(letters)


def formulas(ours, theirs):
    """calamine shifts a shared formula and repeats that of an array; here the cells say which one they share."""
    wrong, seen = [], set()
    arrays = {}
    for _, i, ref, text, *how in ours:
        key = (i, ref)
        seen.add(key)
        if how and how[0].startswith("array "):
            a, b = how[0][6:].split(":")
            arrays[(i, place(a), place(b))] = text
        if text == "" and how:
            if key not in theirs:
                wrong.append("shared, not in calamine: %s" % ref)
        elif theirs.get(key) != text:
            wrong.append("formula %s: %r, calamine %r" % (ref, text, theirs.get(key)))
    for (i, ref), text in theirs.items():
        if (i, ref) in seen:
            continue
        r, c = place(ref)
        if not any(s == i and a[0] <= r <= b[0] and a[1] <= c <= b[1] and t == text for (s, a, b), t in arrays.items()):
            wrong.append("formula only in calamine: %s %r" % (ref, text))
    return wrong


def number(bits):
    return struct.unpack(">d", bytes.fromhex(bits))[0]


def same_day(ours, full):
    """A day, a time or both here, both there."""
    if "T" in ours:
        return ours == full
    if ":" in ours:
        return full.endswith("T" + ours) or (ours == "24:00:00.000" and full.endswith("T00:00:00.000"))
    return full.startswith(ours + "T")


def same_cell(a, b):
    misfit = a[-1] == "misfit"
    if misfit:
        a = a[:-1]
    if a[:5] != b[:5]:
        return False
    if misfit:  # MISFITS has it: the number or the text is what it is
        return len(a) == 5
    if a[3] == "d":
        return len(a) == 6 and same_day(a[5], b[5])
    if a[3] == "i":  # calamine gives the text
        iso = a[4][:-1] if a[4].endswith("Z") else a[4]
        if ":" not in iso:
            return len(a) == 6 and a[5] == iso
        if "-" not in iso:
            return len(a) == 6 and a[5] == datetime.time.fromisoformat(iso).isoformat("milliseconds")
        return len(a) == 6 and same_day(a[5], D.fromisoformat(iso).isoformat(timespec="milliseconds"))
    if a[3] == "D" and 0 <= number(a[4]) < 1:
        ms = round(number(a[4]) * 86_400_000)
        return len(a) == 6 and a[5] == "%02d:%02d:%02d.%03d" % (ms // 3_600_000, ms // 60_000 % 60, ms // 1000 % 60, ms % 1000)
    return len(a) == 5


def against_calamine(ours, theirs, misfits):
    wrong = []
    marked = {(int(l[1]), l[2]) for l in ours if l[0] == "cell" and l[-1] == "misfit"}
    if marked != misfits:
        wrong.append("marked as misfits, but not listed: %r; listed, but not marked: %r" % (sorted(marked - misfits), sorted(misfits - marked)))
    for kind in ("fail", "sheet", "merged", "link"):
        a = [l for l in ours if l[0] == kind]
        b = [l for l in theirs if l[0] == kind]
        if a != b:
            wrong.append("%s: %r, calamine %r" % (kind, a[:3], b[:3]))
    a = [l for l in ours if l[0] == "cell"]
    b = [l for l in theirs if l[0] == "cell"]
    if len(a) != len(b):
        wrong.append("%d cells, calamine %d" % (len(a), len(b)))
    wrong += ["%r, calamine %r" % (x, y) for x, y in zip(a, b) if not same_cell(x, y)]
    wrong += formulas([l for l in ours if l[0] == "formula"], {(l[1], l[2]): l[3] for l in theirs if l[0] == "formula"})
    return wrong, len(a)


def escape(s):
    return s.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def against_openpyxl(path, ours):
    import openpyxl
    warnings.simplefilter("ignore")
    try:
        wb = openpyxl.load_workbook(path, data_only=True)
    except Exception as e:  # it refuses many books that Excel and calamine open
        return None, "openpyxl: %s" % str(e).split("\n")[0][:80]
    have = {(l[1], l[2]): l[3:] for l in ours if l[0] == "cell"}
    count, wrong = 0, []
    names = [l[2] for l in ours if l[0] == "sheet"]
    if names != [escape(n) for n in wb.sheetnames]:
        wrong.append("sheets %r, openpyxl %r" % (names, wb.sheetnames))
        return count, wrong
    for i, name in enumerate(wb.sheetnames):
        ws = wb[name]
        if not hasattr(ws, "iter_rows"):
            continue
        for row in ws._cells.values():
            v, got = row.value, have.get((str(i), row.coordinate))
            if v is None:
                continue
            count += 1
            if got is None:
                wrong.append("%s only in openpyxl: %r" % (row.coordinate, v))
                continue
            kind, value = got[0], got[1]
            if isinstance(v, bool):
                ok = kind == "b" and value == str(v).lower()
            elif isinstance(v, (int, float)):
                ok = kind in "nd" and number(value) == v
            elif isinstance(v, datetime.timedelta):
                # To the microsecond: it keeps no number.
                ok = kind == "D" and abs(number(value) - v.total_seconds() / 86400) < 1e-10
            elif isinstance(v, (D, datetime.time, datetime.date)):
                text = v.isoformat(timespec="milliseconds") if not isinstance(v, datetime.date) or isinstance(v, D) else v.isoformat()
                ok = kind in "id" and len(got) == 3 and (text == got[2] or (isinstance(v, D) and same_day(got[2], text)))
            else:
                ok = kind in "se" and value == escape(v)
            if not ok:
                wrong.append("%s!%s: %r, openpyxl %r" % (name, row.coordinate, got, v))
    return count, wrong


def main():
    args = [a for a in sys.argv[1:] if a != "--fixtures"]
    fixtures = "--fixtures" in sys.argv
    for d in ("books", "work"):
        os.makedirs(os.path.join(TMP, d), exist_ok=True)
    run(["zig", "build", "-j2", "install-dump-xlsx", "-Doptimize=ReleaseSafe"], cwd=ROOT)
    run(["cargo", "build", "--release", "--locked"], cwd=CALAMINE)
    meta = json.loads(run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=CALAMINE))
    source = next(os.path.dirname(p["manifest_path"]) for p in meta["packages"] if p["name"] == "calamine")
    side = os.path.join(CALAMINE, "target", "release", "calamine-side")
    dump = os.path.join(ROOT, "zig-out", "dump", "xlsx-dump")

    made = [os.path.join(TMP, "books", n) for n in ("openpyxl.xlsx", "xlsxwriter.xlsx")]
    make_openpyxl(made[0])
    make_xlsxwriter(made[1])
    made += [libreoffice(b) for b in list(made)]
    books = sorted(glob.glob(os.path.join(source, "tests", "*.xls[xm]"))) + made + args
    total = cells = seen = failed = 0
    for book in books:
        name = os.path.basename(book)
        r = subprocess.run([dump, "--compare", book], capture_output=True, timeout=60)
        if r.returncode not in (0, 1):
            sys.exit("%s: xlsx-dump gave %d: %s" % (name, r.returncode, r.stderr.decode(errors="replace")))
        ours, theirs = lines(r.stdout), run([side, "dump", book], timeout=60)
        wrong, n = against_calamine(ours, lines(theirs), MISFITS.get(name, set()))
        total += 1
        cells += n
        expected, why = KNOWN.get(name, (0, ""))
        if len(wrong) != expected:
            failed += 1
            print("DIFFER %s in %d places, not in %d" % (name, len(wrong), expected))
        elif wrong:
            print("known  %s: %s" % (name, why))
        for w in wrong[:8]:
            print("       " + w[:300])
        count, wrong = against_openpyxl(book, ours)
        if count is None:
            print("       %s: %s" % (name, wrong))
        else:
            seen += count
            if len(wrong) != OPENPYXL.get(name, 0):
                failed += 1
                print("DIFFER %s from openpyxl in %d places, not in %d" % (name, len(wrong), OPENPYXL.get(name, 0)))
            for w in wrong[:4]:
                print("openpyxl %s: %s" % (name, w[:300]))
        stem = os.path.splitext(name)[0]
        if fixtures and stem in FIXTURES:
            to = os.path.join(ROOT, "modules", "xlsx", "src", "testdata", "books")
            os.makedirs(to, exist_ok=True)
            shutil.copyfile(book, os.path.join(to, name))
            with open(os.path.join(to, stem + ".tsv"), "wb") as f:
                f.write(theirs)
    print("%d books, %d cells, %d of them seen by openpyxl; %d differ in a way that is not known" % (total, cells, seen, failed))
    sys.exit(1 if failed else 0)


main()
