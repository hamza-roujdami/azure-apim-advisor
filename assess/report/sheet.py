"""Small helpers to write readable Excel sheets."""

from __future__ import annotations

from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

NAVY = "1F3864"
FILL = {
    "high": "F8CBAD",
    "medium": "FFE699",
    "low": "DDEBF7",
    "info": "EDEDED",
    "blocker": "F8CBAD",
    "workaround": "FFE699",
    "ok": "C6EFCE",
    "check": "EDEDED",
    "skipped": "FFE699",
    "failed": "F8CBAD",
    "yes": "C6EFCE",
    "no": "F8CBAD",
    "fit": "C6EFCE",
    "fit with changes": "FFE699",
    "not offered in region": "F8CBAD",
    "not yet": "EDEDED",
    "wave 1": "C6EFCE",
    "wave 2": "FFE699",
    "stay on current tier": "F8CBAD",
    "already on v2": "C6EFCE",
    "confirm or retire": "EDEDED",
}
DISCLAIMER = (
    "Community accelerator, not an official Microsoft tool. Provided as-is, without support. "
    "Validate findings against Microsoft Learn before acting."
)


def header(ws, row: int, headers: list[str]):
    for c, h in enumerate(headers, 1):
        cell = ws.cell(row=row, column=c, value=h)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor=NAVY)
        cell.alignment = Alignment(wrap_text=True, vertical="top")


def _fmt(v):
    if v is True:
        return "yes"
    if v is False:
        return "no"
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v)
    return v


def table(
    ws,
    headers: list[str],
    rows: list[list],
    start_row: int = 1,
    title: str = "",
    color_cols: tuple = (),
    link_cols: tuple = (),
    filter_=True,
) -> int:
    """Write a table; return the next free row."""
    r = start_row
    if title:
        ws.cell(row=r, column=1, value=title).font = Font(bold=True, size=12, color=NAVY)
        r += 1
    header(ws, r, headers)
    first = r
    for row in rows:
        r += 1
        for c, v in enumerate(row, 1):
            val = _fmt(v)
            cell = ws.cell(row=r, column=c, value=val)
            cell.alignment = Alignment(wrap_text=True, vertical="top")
            key = str(val).lower()
            if c in color_cols and key in FILL:
                cell.fill = PatternFill("solid", fgColor=FILL[key])
            if c in link_cols and isinstance(val, str) and val.startswith("http"):
                cell.hyperlink = val
                cell.font = Font(color="0563C1", underline="single")
    if not rows:
        r += 1
        ws.cell(row=r, column=1, value="(none)")
    if filter_ and rows and start_row == 1 and not title:
        ws.auto_filter.ref = f"A{first}:{get_column_letter(len(headers))}{r}"
        ws.freeze_panes = ws.cell(row=first + 1, column=1)
    return r + 2


def widths(ws, w: dict[str, int]):
    for col, width in w.items():
        ws.column_dimensions[col].width = width


def W(ws, sizes: list[int]):
    widths(ws, {get_column_letter(i + 1): w for i, w in enumerate(sizes)})


def yn(v):
    return "unknown" if v is None else ("yes" if v else "no")


def intro(ws, title: str, lines: list[str]) -> int:
    ws["A1"] = title
    ws["A1"].font = Font(bold=True, size=14, color=NAVY)
    for k, line in enumerate(lines, 2):
        ws.cell(row=k, column=1, value=line).alignment = Alignment(wrap_text=False)
    return len(lines) + 3
