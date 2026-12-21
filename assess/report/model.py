"""Turn module JSON files into one assessment model: findings, scores, targets and waves.

Reads only out/**.json. Makes no calls to Azure.
"""

from __future__ import annotations

import json
from pathlib import Path

from assess.rules import SEVERITY_ORDER

AI_FAMILIES = {"proxiedModelApi", "unifiedModelApi", "mcp", "a2a"}
PILLARS = {
    "Security": {"Security", "Identity", "Consumers"},
    "AI governance": {"AI governance"},
    "Reliability": {"Reliability", "Usage"},
    "Observability": {"Observability"},
    "Consistency": {"Consistency"},
}
WEIGHT = {"high": 15, "medium": 7, "low": 3, "info": 0}
VERDICT_RANK = {"ok": 0, "check": 1, "workaround": 2, "blocker": 3}
FAMILY_LABEL = {
    "rest": "REST API",
    "proxiedModelApi": "Model API (proxied)",
    "unifiedModelApi": "Model API (unified)",
    "mcp": "MCP server",
    "a2a": "A2A agent",
}

SCORING_NOTE = (
    "Score per pillar = 100 minus a penalty per distinct rule broken (high 15, medium 7, low 3, info 0), "
    "increased by 25% for each extra occurrence up to double. Overall = average of pillars. "
    "Readiness findings are not scored: they describe the move, not the health."
)

CONTEXT_QUESTIONS = [
    ("Business", "Which business services depend on this gateway, and how critical are they?"),
    ("Business", "What availability (SLA) and recovery targets (RTO, RPO) apply?"),
    ("Consumers", "Who are the main API and AI consumers (teams, apps, agents, partners)?"),
    ("Consumers", "Do any clients rely on specific TLS versions, ciphers or client certificates?"),
    ("Growth", "What growth in traffic or token usage do you expect in the next 12 months?"),
    ("Constraints", "Which regions are allowed, and are there data-residency requirements?"),
    ("Constraints", "Which compliance or security standards apply (for example ISO 27001, PCI DSS, local regulations)?"),
    ("Operations", "How is configuration deployed today (portal, scripts, APIOps, Terraform, Bicep)?"),
    ("Operations", "Do you use backup and restore, built-in analytics, or developer portal reports?"),
    ("Operations", "What change windows and approval steps apply to gateway changes?"),
    ("AI", "Which model providers are approved, and are there per-team token budgets?"),
    ("AI", "Do agents call the gateway with their own Microsoft Entra identity, or with shared keys?"),
]


def _load(path: Path) -> dict | None:
    return json.loads(path.read_text()) if path.exists() else None


def load(out_dir: str | Path) -> dict:
    out = Path(out_dir)
    run = _load(out / "run.json") or {}
    instances = []
    for inst in run.get("instances", []):
        d = out / inst["name"]
        mods = {}
        for f in sorted(d.glob("*.json")):
            if f.stem[:2].isdigit():
                mods[f.stem] = json.loads(f.read_text())
        instances.append({**inst, "modules": mods})
    drift = _load(out / "_all" / "04-drift.json")
    consumers = _load(out / "_all" / "08-consumers.json")

    findings = [x for i in instances for m in i["modules"].values() for x in m.get("findings", [])]
    for glob in (drift, consumers):
        if glob:
            findings += glob.get("findings", [])
    findings.sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 9), x["instance"], x["ruleId"], x["asset"]))

    model = {"run": run, "instances": instances, "drift": drift, "consumers": consumers, "findings": findings}
    model["scores"] = {i["name"]: scores([f for f in findings if f["instance"] == i["name"]]) for i in instances}
    model["apis"] = api_rows(instances, findings, out, (consumers or {}).get("data") or {})
    return model


def mod(instance: dict, key: str) -> dict:
    """Module data, or {} when the module was skipped or failed."""
    m = instance["modules"].get(key) or {}
    return m.get("data") or {} if m.get("status") == "ok" else {}


def scores(findings: list[dict]) -> dict:
    result = {}
    for pillar, areas in PILLARS.items():
        by_rule: dict[str, list[dict]] = {}
        for f in findings:
            if f["area"] in areas:
                by_rule.setdefault(f["ruleId"], []).append(f)
        penalty = 0.0
        for items in by_rule.values():
            w = WEIGHT.get(items[0]["severity"], 0)
            penalty += min(2 * w, w * (1 + 0.25 * (len(items) - 1)))
        result[pillar] = max(0, round(100 - penalty))
    result["Overall"] = round(sum(result[p] for p in PILLARS) / len(PILLARS))
    return result


def migrate_apim_view(out_dir: Path, instance: str) -> dict[str, str]:
    """API id -> family as seen by Microsoft's migrate-apim inventory, when it was run."""
    p = out_dir / instance / "migrate-apim-inventory.json"
    if not p.exists():
        return {}
    inv = json.loads(p.read_text())
    view = {}
    labels = {"models": "Model API", "mcpServers": "MCP server", "agents": "A2A agent"}
    for fam, items in (inv.get("assets") or {}).items():
        for it in items or []:
            if fam in labels and ":" in str(it.get("id", "")):
                view[it["id"].split(":", 1)[1]] = labels[fam]
    for x in inv.get("excludedApis") or []:
        view.setdefault(x.get("name") or x.get("id", ""), "Not AI")
    return view


def api_rows(instances: list[dict], findings: list[dict], out_dir: Path | None = None, cons: dict | None = None) -> list[dict]:
    """One row per API with consumers, traffic and the outlook for each target."""
    cons = cons or {}
    rows = []
    for inst in instances:
        msft = migrate_apim_view(out_dir, inst["name"]) if out_dir else {}
        cfg = mod(inst, "02-config-export")
        rdy = mod(inst, "07-target-readiness")
        usage = mod(inst, "05-usage")
        ai = {r["api"]: r for r in mod(inst, "03-ai-policy-scan").get("rows", [])}
        fits = {c["api"]: c for c in (rdy.get("aiGateway") or {}).get("candidates", [])}
        features = (rdy.get("v2") or {}).get("features", [])
        # The self-hosted gateway only blocks the APIs deployed to it; other features apply instance-wide.
        on_shgw = {api for apis in (cfg.get("selfHostedGatewayApis") or {}).values() for api in apis}
        shared = [r for r in features if r["ruleId"] != "RDY-SHGW"]
        workarounds = [r["feature"] for r in shared if r["verdict"] in ("workaround", "blocker")]
        base_verdict = max((r["verdict"] for r in shared if r["verdict"] != "check"), key=VERDICT_RANK.get, default="ok")
        if (rdy.get("v2") or {}).get("regionAvailable") is False:
            base_verdict = "blocker"
        requests = {r.get("ApiId"): r.get("requests", 0) for r in (usage.get("queries") or {}).get("topApis", [])}
        logged = bool((usage.get("queries") or {}).get("topApis"))
        for a in cfg.get("apis", []):
            api_findings = [f for f in findings if f["instance"] == inst["name"] and f["asset"] == a["id"]]
            highs = [f for f in api_findings if f["severity"] == "high"]
            pv2 = "blocker" if a["id"] in on_shgw else base_verdict
            unused = logged and a["id"] not in requests
            if unused:
                wave = "confirm or retire"
            elif pv2 == "blocker":
                wave = "stay on classic"
            elif highs or pv2 == "workaround":
                wave = "wave 2"
            else:
                wave = "wave 1"
            prereq = [f"Fix: {f['title']}" for f in highs]
            if a["id"] in on_shgw:
                prereq.append("Blocker: deployed to a self-hosted gateway")
            prereq += [f"Plan: {w}" for w in workarounds]
            who = sorted(
                {c["consumer"] for c in cons.get("consumers", []) if c["instance"] == inst["name"] and a["id"] in c.get("apis", [])}
                | {t["caller"] for t in cons.get("traffic", []) if t["instance"] == inst["name"] and t["api"] == a["id"]}
            )
            r = ai.get(a["id"], {})
            fit = fits.get(a["id"])
            rows.append(
                {
                    "instance": inst["name"],
                    "environment": inst["environment"],
                    "api": a["id"],
                    "name": a["name"],
                    "path": a["path"],
                    "family": a["family"],
                    "familyLabel": FAMILY_LABEL.get(a["family"], a["family"]),
                    "confidence": a.get("confidence", ""),
                    "providers": ", ".join(a.get("providers") or []),
                    "operations": len(a.get("operations", [])),
                    "products": ", ".join(a.get("products") or []),
                    "subscriptionRequired": a["subscriptionRequired"],
                    "callerAuth": r.get("callerAuth") or ("subscriptionKey" if a["subscriptionRequired"] else "anonymous"),
                    "backendAuth": r.get("backendAuth", ""),
                    "requests": requests.get(a["id"], 0 if logged else None),
                    "consumers": ", ".join(who),
                    "findings": len(api_findings),
                    "highFindings": len(highs),
                    "v2Verdict": pv2,
                    "wave": wave,
                    "prerequisites": "; ".join(dict.fromkeys(prereq)),
                    "aigw": fit or {},
                    "migrateApimView": msft.get(a["id"], "") if msft else "",
                }
            )
    return rows
