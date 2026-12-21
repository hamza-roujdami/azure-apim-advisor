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
        "| Instance | Env | SKU | Overall | " + " | ".join(PILLARS) + " | High | Premium v2 | AI Gateway in region |",
        "|---" * (7 + len(PILLARS)) + "|",
    ]
    for i in insts:
        s = model["scores"][i["name"]]
        inv, rdy = mod(i, "01-inventory"), mod(i, "07-target-readiness")
        highs = sum(f["severity"] == "high" and f["instance"] == i["name"] for f in findings)
        aigw = (rdy.get("aiGateway") or {}).get("regionAvailable")
        lines.append(
            f"| {i['name']} | {i['environment']} | {inv.get('sku', '')} | {s['Overall']} | "
            + " | ".join(str(s[p]) for p in PILLARS)
            + f" | {highs} | {(rdy.get('premiumV2') or {}).get('verdict', 'unknown')} | {'yes' if aigw else ('no' if aigw is False else 'unknown')} |"
        )

    lines += ["", "## Top quick wins", ""]
    for f in [f for f in findings if f["quickWin"] and f["severity"] in ("high", "medium")][:10]:
        where = f"{f['instance']}" + (f" / {f['asset']}" if f["asset"] else "")
        lines.append(f"- **{f['title']}** ({f['severity']}, {where}): {f['recommendation']} [Learn]({f['learnUrl']})")

    lines += ["", "## Suggested targets", "", "| Target | Workloads |", "|---|---|"]
    counts: dict[str, int] = {}
    for a in model["apis"]:
        counts[a["target"]] = counts.get(a["target"], 0) + 1
    for t, n in sorted(counts.items()):
        lines.append(f"| {t} | {n} |")

    skipped = [(i["name"], k, m.get("reason", "")) for i in insts for k, m in i["modules"].items() if m.get("status") != "ok"]
    if skipped:
        lines += ["", "## Not checked", ""]
        lines += [f"- {n} · {k}: {r}" for n, k, r in skipped]
    return "\n".join(lines) + "\n"
