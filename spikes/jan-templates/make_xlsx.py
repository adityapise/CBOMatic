"""Builds docs/guide/templates/certin-cbom-templates.xlsx from the committed CSV templates (JAN02, throwaway).

Run from any folder:  python spikes/jan-templates/make_xlsx.py
Needs Python 3.13 and openpyxl 3.1.5 (MIT). Not part of the Gradle build.

The CSV files are the source; cli/src/test/kotlin/dev/cbomatic/cli/GuideTemplatesTest.kt checks them. Two runs with the
same Python and openpyxl give the same bytes: all times in the file are fixed.
"""

import csv
import io
import re
import zipfile
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font
from openpyxl.utils import get_column_letter

FOLDER = Path(__file__).resolve().parents[2] / "docs" / "guide" / "templates"
OUTPUT = FOLDER / "certin-cbom-templates.xlsx"
SHEETS = [
    ("Table 8 Product", "certin-table8-product.csv"),
    ("Table 9 Algorithms", "certin-table9-algorithms.csv"),
    ("Table 9 Keys", "certin-table9-keys.csv"),
    ("Table 9 Protocols", "certin-table9-protocols.csv"),
    ("Table 9 Certificates", "certin-table9-certificates.csv"),
    ("SBI Appendix-T", "sbi-appendix-t.csv"),
]
CREATED = datetime(2026, 12, 24)
CREATED_XML = b"2026-12-24T00:00:00Z"
ZIP_TIME = (2026, 12, 24, 0, 0, 0)
TEXT = "@"
MIN_WIDTH, MAX_WIDTH = 16, 60
WIDE_COLUMNS = {"Value", "Details"}


def read_rows(name):
    # utf-8-sig removes the BOM; newline="" leaves CR LF to the csv module.
    with open(FOLDER / name, encoding="utf-8-sig", newline="") as file:
        return list(csv.reader(file))


def add_sheet(book, title, rows):
    sheet = book.create_sheet(title)
    header = next(i for i, row in enumerate(rows) if not row[0].startswith("#"))
    for c, name in enumerate(rows[header], start=1):
        longest = max(len(row[c - 1]) for row in rows[header:])
        column = sheet.column_dimensions[get_column_letter(c)]
        column.width = MAX_WIDTH if name in WIDE_COLUMNS else min(max(longest + 4, MIN_WIDTH), MAX_WIDTH)
        # Cells that the user fills in later are text too, so 4.10 stays 4.10.
        column.number_format = TEXT
        column.alignment = Alignment(vertical="top", wrap_text=name in WIDE_COLUMNS)
    for r, row in enumerate(rows, start=1):
        for c, value in enumerate(row, start=1):
            # Empty cells of a table row are written too: a cell without its own format would not be text.
            cell = sheet.cell(row=r, column=c)
            cell.number_format = TEXT
            cell.alignment = Alignment(vertical="top", wrap_text=r > header and rows[header][c - 1] in WIDE_COLUMNS)
            if value:
                cell.value = value
            if r == header + 1:
                cell.font = Font(bold=True)
    # The header and the two rows above it stay visible.
    sheet.freeze_panes = sheet.cell(row=header + 2, column=1)


def with_fixed_times(data):
    """openpyxl writes the current time into docProps/core.xml and into the ZIP entries. Replace both."""
    result = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as source, zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED) as target:
        for name in source.namelist():
            content = source.read(name)
            if name == "docProps/core.xml":
                content, count = re.subn(rb"(<dcterms:modified[^>]*>)[^<]*", rb"\g<1>" + CREATED_XML, content)
                if count != 1:
                    raise SystemExit("docProps/core.xml: expected one modified time, found %d" % count)
            entry = zipfile.ZipInfo(name, ZIP_TIME)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 0  # the same on Windows and Linux
            target.writestr(entry, content)
    return result.getvalue()


def main():
    book = Workbook()
    book.remove(book.active)
    book.properties.title = "CERT-In CBOM: blank templates"
    book.properties.created = CREATED
    for title, name in SHEETS:
        add_sheet(book, title, read_rows(name))
    buffer = io.BytesIO()
    book.save(buffer)
    OUTPUT.write_bytes(with_fixed_times(buffer.getvalue()))
    print("written: docs/guide/templates/" + OUTPUT.name)


if __name__ == "__main__":
    main()
