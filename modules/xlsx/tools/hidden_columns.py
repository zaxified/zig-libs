#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Recipe of the workbooks with hidden columns: `hidden_columns*.xlsx`, here and in `tabfile`.

    VENV/bin/python -I modules/xlsx/tools/hidden_columns.py

VENV has openpyxl 3.1.5; LibreOffice saves the openpyxl book a second time. Written with
openpyxl 3.1.5 and LibreOffice 26.2.7.3. Column C is hidden alone, E to F as one range,
and everything from H to the last column.
"""
import os, pathlib, shutil, subprocess, tempfile

from openpyxl import Workbook

module = pathlib.Path(__file__).resolve().parent.parent
scratch = module.parent.parent / ".zig-cache"
scratch.mkdir(exist_ok=True)
here = pathlib.Path(tempfile.mkdtemp(prefix="xlsx-hidden-", dir=scratch))

book = Workbook()
sheet = book.active
sheet.title = "Items"
sheet.append(["Code", "Name", "Cost", "Qty", "Margin", "Note", "Price"])
sheet.append(["a1", "bolt", 1.5, 10, 0.2, "x", 1.8])
sheet.append(["a2", "nut", 0.5, 20, 0.3, "y", 0.65])
sheet.column_dimensions["C"].hidden = True
sheet.column_dimensions.group("E", "F", hidden=True)
sheet.column_dimensions.group("H", "XFD", hidden=True)
book.properties.creator = "test"
made = here / "openpyxl.xlsx"
book.save(made)

env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_ASKPASS")}
env["DBUS_SESSION_BUS_ADDRESS"] = "disabled:"
env["LC_ALL"] = "en_US.UTF-8"
subprocess.run(["timeout", "90", "soffice", f"-env:UserInstallation=file://{here}/profile", "--headless",
                "--convert-to", "xlsx:Calc MS Excel 2007 XML", "--outdir", str(here / "out"), str(made)],
               env=env, check=True, capture_output=True)

for folder in (module / "src" / "testdata", module.parent / "tabfile" / "src" / "testdata"):
    shutil.copyfile(made, folder / "hidden_columns.xlsx")
    shutil.copyfile(here / "out" / "openpyxl.xlsx", folder / "hidden_columns-libreoffice.xlsx")
