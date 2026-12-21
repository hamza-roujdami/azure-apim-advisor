"""Build out/apim-assessment.xlsx from the assessment model."""

from __future__ import annotations

from datetime import datetime

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from assess.report.model import CONTEXT_QUESTIONS, FAMILY_LABEL, PILLARS, SCORING_NOTE, mod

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
}
DISCLAIMER = (
    "Community accelerator, not an official Microsoft tool. Provided as-is, without support. "
    "Validate findings against Microsoft Learn before acting."
)


def _header(ws, row: int, headers: list[str]):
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
    _header(ws, r, headers)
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


def build(model: dict, path: str):
    wb = Workbook()
    insts = model["instances"]
    findings = model["findings"]
    run = model["run"]

    # 1. Summary
    ws = wb.active
    ws.title = "Summary"
    ws["A1"] = "API Management assessment"
    ws["A1"].font = Font(bold=True, size=16, color=NAVY)
    ws["A2"] = DISCLAIMER
    ws["A2"].font = Font(italic=True, color="C00000")
    ws["A3"] = f"Run: {run.get('finishedAt', '')}   Tool version: {run.get('toolVersion', '')}   Instances: {len(insts)}"
    rows = []
    for i in insts:
        s = model["scores"][i["name"]]
        fs = [f for f in findings if f["instance"] == i["name"]]
        inv = mod(i, "01-inventory")
        rdy = mod(i, "07-target-readiness")
        apis = [a for a in model["apis"] if a["instance"] == i["name"]]
        targets = sorted({a["target"] for a in apis})
        rows.append(
            [
                i["name"],
                i["environment"],
                inv.get("sku", ""),
                s["Overall"],
                *[s[p] for p in PILLARS],
                sum(f["severity"] == "high" for f in fs),
                sum(f["severity"] == "medium" for f in fs),
                sum(f["severity"] == "low" for f in fs),
                (rdy.get("premiumV2") or {}).get("verdict", "unknown"),
                _fmt((rdy.get("aiGateway") or {}).get("regionAvailable")),
                ", ".join(targets),
            ]
        )
    headers = [
        "Instance",
        "Environment",
        "SKU",
        "Overall score",
        *PILLARS.keys(),
        "High",
        "Medium",
        "Low",
        "Premium v2 readiness",
        "AI Gateway in region",
        "Suggested targets",
    ]
    nxt = table(ws, headers, rows, start_row=5, title="Health per instance", color_cols=(13,))

    quick = [f for f in findings if f["quickWin"] and f["severity"] in ("high", "medium")][:10]
    nxt = table(
        ws,
        ["Severity", "Instance", "Asset", "Quick win", "Recommendation"],
        [[f["severity"], f["instance"], f["asset"], f["title"], f["recommendation"]] for f in quick],
        start_row=nxt,
        title="Top quick wins (this week)",
        color_cols=(1,),
    )
    ws.cell(row=nxt, column=1, value="How scores work").font = Font(bold=True, color=NAVY)
    ws.cell(row=nxt + 1, column=1, value=SCORING_NOTE)
    chart_row = nxt + 3
    if insts:
        chart = BarChart()
        chart.type = "col"
        chart.grouping = "stacked"
        chart.overlap = 100
        chart.title = "Findings by severity"
        data = Reference(ws, min_col=10, max_col=12, min_row=6, max_row=6 + len(insts))
        cats = Reference(ws, min_col=1, min_row=7, max_row=6 + len(insts))
        chart.add_data(data, titles_from_data=True)
        chart.set_categories(cats)
        chart.height, chart.width = 7, 16
        ws.add_chart(chart, f"A{chart_row}")
    widths(
        ws,
        {
            "A": 30,
            "B": 14,
            "C": 12,
            "D": 12,
            "E": 12,
            "F": 14,
            "G": 12,
            "H": 14,
            "I": 13,
            "J": 8,
            "K": 9,
            "L": 8,
            "M": 18,
            "N": 14,
            "O": 40,
        },
    )

    # 2. Instances
    ws = wb.create_sheet("Instances")
    rows = []
    for i in insts:
        d = mod(i, "01-inventory")
        cfg = mod(i, "02-config-export")
        rows.append(
            [
                i["name"],
                i["environment"],
                d.get("sku"),
                d.get("capacity"),
                d.get("location"),
                d.get("additionalLocations"),
                d.get("zones"),
                d.get("platformVersion"),
                d.get("vnetType"),
                (d.get("subnet") or {}).get("addressPrefix", ""),
                d.get("publicNetworkAccess"),
                d.get("privateEndpoints"),
                d.get("identity"),
                d.get("customDomains"),
                d.get("developerPortalStatus"),
                d.get("legacyProtocols"),
                d.get("weakCiphers"),
                bool(d.get("diagnosticSettings")),
                d.get("llmLogsCategoryEnabled"),
                d.get("defenderForApis"),
                (cfg.get("counts") or {}).get("apis"),
                (cfg.get("counts") or {}).get("backends"),
                len(cfg.get("selfHostedGateways") or []),
                len(cfg.get("workspaces") or []),
            ]
        )
    table(
        ws,
        [
            "Instance",
            "Env",
            "SKU",
            "Units",
            "Region",
            "Extra regions",
            "Zones",
            "Platform",
            "VNet mode",
            "Subnet",
            "Public access",
            "Private endpoints",
            "Identity",
            "Custom domains",
            "Dev portal",
            "Legacy TLS",
            "Weak ciphers",
            "Diagnostics",
            "AI gateway logs",
            "Defender for APIs",
            "APIs",
            "Backends",
            "Self-hosted gateways",
            "Workspaces",
        ],
        rows,
    )
    widths(ws, {get_column_letter(c): 14 for c in range(1, 25)} | {"A": 30, "P": 28})

    # 3. APIs
    ws = wb.create_sheet("APIs")
    table(
        ws,
        [
            "Instance",
            "Env",
            "API",
            "Name",
            "Path",
            "Workload type",
            "Confidence",
            "Providers",
            "Operations",
            "Products",
            "Subscription key",
            "Caller auth",
            "Backend auth",
            "Findings",
            "High",
            "AI Gateway tool view",
        ],
        [
            [
                a["instance"],
                a["environment"],
                a["api"],
                a["name"],
                a["path"],
                a["familyLabel"],
                a["confidence"],
                a["providers"],
                a["operations"],
                a["products"],
                a["subscriptionRequired"],
                a["callerAuth"],
                a["backendAuth"],
                a["findings"],
                a["highFindings"],
                a.get("migrateApimView") or "not run",
            ]
            for a in model["apis"]
        ],
    )
    widths(
        ws,
        {
            "A": 28,
            "B": 8,
            "C": 24,
            "D": 26,
            "E": 18,
            "F": 20,
            "G": 11,
            "H": 22,
            "I": 10,
            "J": 22,
            "K": 12,
            "L": 16,
            "M": 16,
            "N": 9,
            "O": 7,
            "P": 20,
        },
    )

    # 4. Usage
    ws = wb.create_sheet("Usage")
    r = 1
    totals = []
    for i in insts:
        u = mod(i, "05-usage")
        t = ((u.get("queries") or {}).get("totals") or [{}])[0] if (u.get("queries") or {}).get("totals") else {}
        peak = ((u.get("queries") or {}).get("peakHour") or [{}])[0] if (u.get("queries") or {}).get("peakHour") else {}
        cap = (u.get("metrics") or {}).get("Capacity") or {}
        status = (i["modules"].get("05-usage") or {}).get("status", "not run")
        totals.append(
            [
                i["name"],
                status,
                u.get("windowDays"),
                t.get("requests"),
                t.get("p50Ms"),
                t.get("p95Ms"),
                t.get("e4xx"),
                t.get("e5xx"),
                t.get("r429"),
                peak.get("hour"),
                peak.get("requests"),
                cap.get("avg"),
                cap.get("max"),
            ]
        )
    r = table(
        ws,
        [
            "Instance",
            "Status",
            "Window (days)",
            "Requests",
            "Latency p50 (ms)",
            "Latency p95 (ms)",
            "4xx",
            "5xx",
            "429",
            "Peak hour",
            "Peak requests",
            "Capacity avg %",
            "Capacity max %",
        ],
        totals,
        title="Traffic and capacity",
        color_cols=(2,),
    )
    model_rows, caller_rows, api_rows = [], [], []
    for i in insts:
        q = mod(i, "05-usage").get("queries") or {}
        model_rows += [
            [
                i["name"],
                x.get("ModelName"),
                x.get("DeploymentName"),
                x.get("calls"),
                x.get("promptTokens"),
                x.get("completionTokens"),
                x.get("totalTokens"),
            ]
            for x in q.get("tokensByModel", [])
        ]
        caller_rows += [
            [i["name"], x.get("Caller"), x.get("ApiId"), x.get("calls"), x.get("totalTokens")] for x in q.get("tokensByCaller", [])
        ]
        api_rows += [
            [i["name"], x.get("ApiId"), x.get("requests"), x.get("r429"), x.get("e5xx"), x.get("p95Ms")] for x in q.get("topApis", [])
        ]
    r = table(
        ws,
        ["Instance", "Model", "Deployment", "Calls", "Prompt tokens", "Completion tokens", "Total tokens"],
        model_rows,
        start_row=r,
        title="Tokens per model",
    )
    r = table(
        ws, ["Instance", "Caller (subscription)", "API", "Calls", "Total tokens"], caller_rows, start_row=r, title="Tokens per caller"
    )
    table(ws, ["Instance", "API", "Requests", "429", "5xx", "Latency p95 (ms)"], api_rows, start_row=r, title="Top APIs")
    widths(ws, {"A": 28, "B": 22, "C": 22, "D": 12, "E": 14, "F": 16, "G": 14, "H": 8, "I": 8, "J": 22, "K": 12, "L": 14, "M": 14})

    # 5. AI governance
    ws = wb.create_sheet("AI governance")
    rows = []
    for i in insts:
        for x in mod(i, "03-ai-policy-scan").get("rows", []):
            rows.append(
                [
                    i["name"],
                    x["api"],
                    FAMILY_LABEL.get(x["family"], x["family"]),
                    x["providers"],
                    x["callerAuth"],
                    x["backendAuth"],
                    x["tokenLimit"],
                    x["meteringKey"],
                    x["tokenMetrics"],
                    x["contentSafety"],
                    x["semanticCache"],
                    x["rateLimit"],
                    x["backendPool"],
                    x["circuitBreaker"],
                    x["llmLogs"],
                    x["logsPromptsCompletions"],
                ]
            )
    table(
        ws,
        [
            "Instance",
            "API",
            "Type",
            "Providers",
            "Caller auth",
            "Backend auth",
            "Token limit",
            "Metering key",
            "Token metrics",
            "Content safety",
            "Semantic cache",
            "Rate limit",
            "Backend pool",
            "Circuit breaker",
            "LLM logs (API)",
            "Logs prompts",
        ],
        rows,
        color_cols=tuple(range(7, 17)),
    )
    widths(ws, {get_column_letter(c): 13 for c in range(1, 17)} | {"A": 28, "B": 24, "C": 18, "D": 20})

    # 6. Security
    ws = wb.create_sheet("Security")
    rows = []
    for i in insts:
        c = mod(i, "02-config-export")
        for nv in c.get("namedValues", []):
            if nv["keyVault"]:
                storage = "Key Vault"
            elif nv["secret"]:
                storage = "APIM secret"
            elif nv["plainValueLooksLikeSecret"]:
                storage = "PLAIN - looks like a credential"
            else:
                storage = "plain"
            if nv.get("systemManaged"):
                storage += " (created by API Management for a logger)"
            rows.append([i["name"], "Named value", nv["name"], storage, "", ""])
        for s in c.get("subscriptions", []):
            rows.append(
                [
                    i["name"],
                    "Subscription",
                    s["name"],
                    f"scope: {s['scopeLevel']} {s['scopeTarget']}".strip(),
                    s["state"],
                    "owner" if s["hasOwner"] else "no owner",
                ]
            )
        for p in c.get("products", []):
            rows.append(
                [
                    i["name"],
                    "Product",
                    p["name"],
                    p["state"],
                    "subscription required" if p["subscriptionRequired"] else "open",
                    "approval" if p["approvalRequired"] else "no approval",
                ]
            )
        for b in c.get("backends", []):
            cred = b["credentials"]
            vals = [v.get("literal") for k in ("header", "query") for v in (cred.get(k) or {}).values()]
            if cred.get("managedIdentity"):
                auth = "managed identity"
            elif any(v is True for v in vals):
                auth = "key (literal)"
            elif any(v is None for v in vals):
                auth = "key (value hidden)"
            elif vals:
                auth = "key (named value)"
            else:
                auth = "none"
            rows.append(
                [
                    i["name"],
                    "Backend",
                    b["name"],
                    f"{b['type']} {b['host']}".strip(),
                    auth,
                    "circuit breaker" if b["circuitBreaker"] else "",
                ]
            )
    table(ws, ["Instance", "Object", "Name", "Storage / scope", "State / auth", "Notes"], rows)
    widths(ws, {"A": 28, "B": 14, "C": 30, "D": 40, "E": 22, "F": 18})

    # 7. Drift
    ws = wb.create_sheet("Drift")
    drift = (model.get("drift") or {}).get("data") or {}
    order = drift.get("order", [])
    table(
        ws,
        ["Object type", "Object", "Status", *order],
        [[d["objectType"], d["object"], d["status"], *[d["presence"].get(n, "") for n in order]] for d in drift.get("rows", [])],
    )
    widths(ws, {"A": 14, "B": 50, "C": 16} | {get_column_letter(4 + k): 28 for k in range(len(order))})

    # 8. Findings
    ws = wb.create_sheet("Findings")
    headers = [
        "ID",
        "Severity",
        "Area",
        "Instance",
        "Env",
        "Asset",
        "Title",
        "Evidence",
        "Recommendation",
        "Fix example",
        "Quick win",
        "Learn more",
        "Owner",
        "Status",
        "Decision",
        "Target date",
        "Notes",
    ]
    table(
        ws,
        headers,
        [
            [
                f["id"],
                f["severity"],
                f["area"],
                f["instance"],
                f["environment"],
                f["asset"],
                f["title"],
                f["evidence"],
                f["recommendation"],
                f["fix"],
                f["quickWin"],
                f["learnUrl"],
                "",
                "Open",
                "",
                "",
                "",
            ]
            for f in findings
        ],
        color_cols=(2,),
        link_cols=(12,),
    )
    dv = DataValidation(type="list", formula1='"Open,In progress,Fixed,Accepted risk,Not applicable"', allow_blank=True)
    ws.add_data_validation(dv)
    if findings:
        dv.add(f"N2:N{len(findings) + 1}")
    widths(
        ws,
        {
            "A": 30,
            "B": 9,
            "C": 14,
            "D": 26,
            "E": 6,
            "F": 22,
            "G": 34,
            "H": 44,
            "I": 48,
            "J": 40,
            "K": 9,
            "L": 30,
            "M": 14,
            "N": 13,
            "O": 20,
            "P": 12,
            "Q": 24,
        },
    )

    # 9. Readiness
    ws = wb.create_sheet("Readiness")
    r = 1
    feat_names = []
    by_inst = {}
    for i in insts:
        feats = (mod(i, "07-target-readiness").get("premiumV2") or {}).get("features", [])
        by_inst[i["name"]] = {x["feature"]: x for x in feats}
        for x in feats:
            if x["feature"] not in feat_names:
                feat_names.append(x["feature"])
    rows = [[fn, *[(by_inst[i["name"]].get(fn) or {}).get("verdict", "") for i in insts]] for fn in feat_names]
    r = table(
        ws,
        ["Feature (Premium v2)", *[i["name"] for i in insts]],
        rows,
        title="Premium v2 readiness matrix",
        color_cols=tuple(range(2, 2 + len(insts))),
    )
    detail = [
        [i["name"], x["feature"], _fmt(x["inUse"]) if x["inUse"] is not None else "unknown", x["evidence"], x["verdict"], x["learnUrl"]]
        for i in insts
        for x in by_inst[i["name"]].values()
    ]
    r = table(
        ws,
        ["Instance", "Feature", "In use", "Evidence", "Verdict", "Learn more"],
        detail,
        start_row=r,
        title="Evidence",
        color_cols=(5,),
        link_cols=(6,),
    )
    ai_rows = []
    for i in insts:
        g = mod(i, "07-target-readiness").get("aiGateway") or {}
        for c in g.get("candidates", []):
            ai_rows.append([i["name"], c["api"], FAMILY_LABEL.get(c["family"], c["family"]), _fmt(g.get("regionAvailable"))])
    table(
        ws,
        ["Instance", "AI workload", "Type", "AI Gateway offered in region"],
        ai_rows,
        start_row=r,
        title="Azure AI Gateway fit",
        color_cols=(4,),
    )
    widths(ws, {"A": 40, "B": 26, "C": 18, "D": 50, "E": 14, "F": 40})

    # 10. Migration
    ws = wb.create_sheet("Migration")
    table(
        ws,
        ["Wave", "Instance", "Env", "API", "Workload type", "Suggested target", "Prerequisites"],
        [
            [a["wave"], a["instance"], a["environment"], a["api"], a["familyLabel"], a["target"], a["prerequisites"]]
            for a in sorted(model["apis"], key=lambda a: (a["wave"], a["environment"], a["api"]))
        ],
    )
    widths(ws, {"A": 6, "B": 28, "C": 8, "D": 26, "E": 20, "F": 24, "G": 90})

    # 11. Context
    ws = wb.create_sheet("Context")
    ws["A1"] = "Facts only your team knows. Fill in the Answer column; they confirm or change the suggested targets."
    ws["A1"].font = Font(italic=True)
    table(ws, ["Topic", "Question", "Answer"], [[t, q, ""] for t, q in CONTEXT_QUESTIONS], start_row=3)
    widths(ws, {"A": 14, "B": 80, "C": 60})

    # 12. Coverage
    ws = wb.create_sheet("Coverage")
    rows = []
    for i in insts:
        for k, m in sorted(i["modules"].items()):
            rows.append([i["name"], k, m.get("status"), m.get("reason", ""), len(m.get("findings", []))])
    if model.get("drift"):
        rows.append(
            ["(all)", "04-drift", model["drift"].get("status"), model["drift"].get("reason", ""), len(model["drift"].get("findings", []))]
        )
    table(ws, ["Instance", "Module", "Status", "Reason", "Findings"], rows, color_cols=(3,))
    widths(ws, {"A": 28, "B": 22, "C": 10, "D": 80, "E": 9})

    wb.properties.title = "API Management assessment"
    wb.properties.created = datetime.now()
    wb.save(path)
