"""Make a shareable sample workbook from a real run: replace identifiers, then rebuild the report.

Usage: python samples/make_sample.py <out-dir> <sample-dir> <find>=<replace> [...]
Every GUID left after replacement is zeroed. Fails if any replaced value remains.
"""

from __future__ import annotations

import re
import shutil
import sys
import zipfile
from pathlib import Path

GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
ZERO = "00000000-0000-0000-0000-000000000000"


def main() -> int:
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    pairs = [a.split("=", 1) for a in sys.argv[3:]]
    tmp = dst / "_data"
    if tmp.exists():
        shutil.rmtree(tmp)
    shutil.copytree(src, tmp, ignore=shutil.ignore_patterns("*.xlsx", "*.md", "findings.json", "migrate-apim-inventory.json"))
    for f in tmp.rglob("*.json"):
        text = f.read_text()
        for old, new in pairs:
            text = text.replace(old, new)
        f.write_text(GUID.sub(ZERO, text))
    for d in sorted(tmp.iterdir()):
        name = d.name
        for old, new in pairs:
            name = name.replace(old, new)
        if name != d.name:
            d.rename(d.with_name(name))

    from assess.cli import cmd_report

    cmd_report(type("Args", (), {"out": str(tmp)})())
    shutil.copy(tmp / "apim-assessment.xlsx", dst / "apim-assessment-sample.xlsx")
    shutil.copy(tmp / "report.md", dst / "report-sample.md")
    shutil.rmtree(tmp)

    with zipfile.ZipFile(dst / "apim-assessment-sample.xlsx") as z:
        blob = "".join(z.read(n).decode("utf-8", "ignore") for n in z.namelist())
    blob += (dst / "report-sample.md").read_text()
    leaks = [old for old, _ in pairs if old in blob] + [g for g in GUID.findall(blob) if g != ZERO]
    if leaks:
        print(f"Identifiers remain in the sample: {sorted(set(leaks))}")
        return 1
    print(f"Sample written to {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
