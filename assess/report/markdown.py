"""Short readable summary: out/report.md."""

from __future__ import annotations

from assess.report.sheet import DISCLAIMER
from assess.report.workbook import summary_rows


def _cell(v) -> str:
    return "" if v is None else str(v).replace("|", "/")


def build(model: dict) -> str:
    rows, issues = summary_rows(model), model["issues"]
    lines = [
        "# API Management assessment",
        "",
        f"> {DISCLAIMER}",
        "",
        f"Run: {model['run'].get('finishedAt', '')}. Full detail is in **apim-assessment.xlsx**.",
        "",
        "## Your instances",
        "",
    ]
    if rows:
        lines += ["| " + " | ".join(rows[0]) + " |", "|---" * len(rows[0]) + "|"]
        lines += ["| " + " | ".join(_cell(v) for v in r.values()) + " |" for r in rows]
    lines += ["", "## What to fix first", ""]
    for x in [x for x in issues if x["severity"] in ("high", "medium")][:10]:
        lines.append(f"- **{x['title']}** ({x['severity']}, {x['count']} affected): {x['recommendation']} [Learn]({x['learnUrl']})")

    lines += [
        "",
        "## Who calls the gateway",
        "",
        "| Consumer | Identified by | Instance | APIs | Requests | Status |",
        "|---|---|---|---|---|---|",
    ]
    for c in model["consumerRows"]:
        values = [c["consumer"], c["identifiedBy"], c["instance"], ", ".join(c["apis"]), c["requests"], c["status"]]
        lines.append("| " + " | ".join(_cell(v) for v in values) + " |")

    lines += ["", "## What this run could not see", ""]
    lines += [f"- {where}: {gap} {todo}" for where, gap, todo in model["blindSpots"]]
    for i in model["instances"]:
        lines += [f"- {i['name']}: {k} {m['status']}: {m.get('reason', '')}" for k, m in i["modules"].items() if m.get("status") != "ok"]
    return "\n".join(lines) + "\n"
