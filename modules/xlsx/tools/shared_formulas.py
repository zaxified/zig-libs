#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Recipe of `src/testdata/shared_formulas.tsv`: formulas made at random and
what openpyxl's `Translator` makes of them when moved.

    VENV/bin/python -I modules/xlsx/tools/shared_formulas.py

VENV has openpyxl 3.1.5. Each line is: rows moved, columns moved, the formula,
openpyxl's answer. Every reference stays on the sheet (openpyxl raises where a
spreadsheet writes `#REF!`), the seed is fixed.
"""
import pathlib
import random

from openpyxl.formula.translate import Translator
from openpyxl.utils import get_column_letter

module = pathlib.Path(__file__).resolve().parent.parent
rnd = random.Random(20261225)


def col():
    return rnd.choice([rnd.randrange(30, 60), rnd.randrange(30, 16000)])


def row():
    return rnd.choice([rnd.randrange(30, 60), rnd.randrange(30, 1000000)])


def dollar():
    return rnd.choice(["", "$"])


def ref():
    return f"{dollar()}{get_column_letter(col())}{dollar()}{row()}"


def piece():
    return rnd.choice([
        ref,
        ref,
        lambda: f"{ref()}:{ref()}",
        lambda: f"{dollar()}{get_column_letter(col())}:{dollar()}{get_column_letter(col())}",
        lambda: f"{dollar()}{row()}:{dollar()}{row()}",
        lambda: f"{rnd.choice(['Sheet1', 'Data', 'A1', 'AB12'])}!{ref()}",
        lambda: f"'{rnd.choice(['My sheet', 'It''s A1', 'A1:B2', 'Sheet1'])}'!{ref()}:{ref()}",
        lambda: f'"{rnd.choice(["A1", "a ""B2"" c", "$C$3:D4", ""])}"',
        lambda: f"LOG10({ref()})",
        lambda: f"SUM({ref()},{ref()}:{ref()})",
        lambda: f"IF({ref()}>0,{ref()},0)",
        lambda: rnd.choice(["rate", "tax_A1", "Total.A1", "TRUE", "1.5", "1E5", "#N/A", "{1,2;3,4}", "12"]),
    ])()


lines = []
while len(lines) < 600:
    formula = piece()
    for _ in range(rnd.randrange(0, 4)):
        formula += rnd.choice(["+", "-", "*", "/", "&", "=", "<>"]) + piece()
    rows = rnd.randrange(-20, 2000)
    cols = rnd.randrange(-20, 200)
    moved = Translator("=" + formula, origin="A1").translate_formula(f"{get_column_letter(1 + max(cols, 0))}{1 + max(rows, 0)}") if rows >= 0 and cols >= 0 else \
        Translator("=" + formula, origin=f"{get_column_letter(1 + max(-cols, 0))}{1 + max(-rows, 0)}").translate_formula(f"{get_column_letter(1 + max(cols, 0))}{1 + max(rows, 0)}")
    lines.append(f"{rows}\t{cols}\t{formula}\t{moved[1:]}")

(module / "src" / "testdata" / "shared_formulas.tsv").write_text("\n".join(lines) + "\n")
