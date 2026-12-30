"""Short readable summary: out/report.md."""

from __future__ import annotations

from assess.report.model import PILLARS, mod


def build(model: dict) -> str:
    insts, findings = model["instances"], model["findings"]
    lines = [
        "# API Management assessment",
        "",
        "> Community accelerator, not an official Microsoft tool. Validate findings against Microsoft Learn.",
        "",
        f"Run: {model['run'].get('finishedAt', '')} · Instances: {len(insts)} · Findings: {len(findings)}",
        "",
        "Full detail is in **apim-assessment.xlsx**.",
        "",
        "## Health per instance",
        "",
        "| Instance | Env | SKU | Overall | " + " | ".join(PILLARS) + " | High | v2 option | v2 readiness | AI Gateway in region |",
        "|---" * (8 + len(PILLARS)) + "|",
    ]
    for i in insts:
        s = model["scores"][i["name"]]
        inv, rdy = mod(i, "01-inventory"), mod(i, "07-target-readiness")
        highs = sum(f["severity"] == "high" and f["instance"] == i["name"] for f in findings)
        aigw = (rdy.get("aiGateway") or {}).get("regionAvailable")
        lines.append(
            f"| {i['name']} | {i['environment']} | {inv.get('sku', '')} | {s['Overall']} | "
            + " | ".join(str(s[p]) for p in PILLARS)
            + f" | {highs} | {(rdy.get('v2') or {}).get('target', '')} | {(rdy.get('v2') or {}).get('verdict', 'unknown')} | {'yes' if aigw else ('no' if aigw is False else 'unknown')} |"
        )

    lines += ["", "## Top quick wins", ""]
    for f in [f for f in findings if f["quickWin"] and f["severity"] in ("high", "medium")][:10]:
        where = f"{f['instance']}" + (f" / {f['asset']}" if f["asset"] else "")
        lines.append(f"- **{f['title']}** ({f['severity']}, {where}): {f['recommendation']} [Learn]({f['learnUrl']})")

    apis = model["apis"]
    lines += ["", "## v2 upgrade (all APIs)", "", "| Plan | APIs |", "|---|---|"]
    for w in ("wave 1", "wave 2", "stay on current tier", "already on v2", "confirm or retire"):
        n = sum(a["wave"] == w for a in apis)
        if n:
            lines.append(f"| {w} | {n} |")
    ai = [a for a in apis if a["aigw"]]
    if ai:
        lines += ["", "## Azure AI Gateway (AI workloads)", "", "| Verdict | AI workloads |", "|---|---|"]
        for v in sorted({a["aigw"]["verdict"] for a in ai}):
            lines.append(f"| {v} | {sum(a['aigw']['verdict'] == v for a in ai)} |")
    cons = ((model.get("consumers") or {}).get("data") or {}).get("consumers", [])
    if cons:
        lines += ["", "## Consumers", ""]
        lines += [f"- **{c['consumer']}** ({c['type']}) -> {c['instance'] or 'bypasses the gateway'}: {c['via']}" for c in cons]

    if model["visibility"]:
        lines += [
            "",
            "## End to end",
            "",
            "| Instance | APIs | With a caller | With a backend | Named app | Key only | Unknown |",
            "|---|---|---|---|---|---|---|",
        ]
        for v in model["visibility"]:
            shares = [f"{v[k]}%" if v[k] is not None else "no logs" for k in ("appPercent", "keyPercent", "unknownPercent")]
            lines.append(f"| {v['instance']} | {v['apis']} | {v['apisWithCaller']} | {v['apisWithBackend']} | " + " | ".join(shares) + " |")
        lines += ["", "What this run could not see:", ""]
        lines += [f"- {where}: {gap} {todo}" for where, gap, todo in model["blindSpots"]]

    skipped = [(i["name"], k, m.get("reason", "")) for i in insts for k, m in i["modules"].items() if m.get("status") != "ok"]
    if skipped:
        lines += ["", "## Not checked", ""]
        lines += [f"- {n} · {k}: {r}" for n, k, r in skipped]
    return "\n".join(lines) + "\n"
