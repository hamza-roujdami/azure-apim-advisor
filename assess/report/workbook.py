"""Build out/apim-assessment.xlsx from the assessment model."""

from __future__ import annotations

import re
from datetime import datetime

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from assess import policy as pol
from assess import tiers
from assess.modules.m02_config import provider_for
from assess.modules.m09_backends import entity_auth
from assess.report.model import CONTEXT_QUESTIONS, FAMILY_LABEL, PILLARS, SCORING_NOTE, mod

NAVY = "1F3864"
_POLICY_TAG = re.compile(r"<([a-z][a-z0-9-]*)[\s/>]")
_STRUCTURAL = {
    "policies",
    "inbound",
    "backend",
    "outbound",
    "on-error",
    "base",
    "fragment",
    "value",
    "dimension",
    "audiences",
    "audience",
    "categories",
    "category",
    "set-status",
    "client-application-ids",
    "application-id",
    "required-claims",
    "claim",
}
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


def W(ws, sizes: list[int]):
    widths(ws, {get_column_letter(i + 1): w for i, w in enumerate(sizes)})


def _yn(v):
    return "unknown" if v is None else ("yes" if v else "no")


def build(model: dict, path: str):
    wb = Workbook()
    insts = model["instances"]
    findings = model["findings"]
    run = model["run"]
    apis = model["apis"]
    cons = (model.get("consumers") or {}).get("data") or {}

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
        mine = [a for a in apis if a["instance"] == i["name"]]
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
                len(mine),
                sum(a["family"] != "rest" for a in mine),
                len({c["consumer"] for c in cons.get("consumers", []) if c["instance"] == i["name"]}),
                (rdy.get("v2") or {}).get("target", ""),
                (rdy.get("v2") or {}).get("verdict", "unknown"),
                _yn((rdy.get("aiGateway") or {}).get("regionAvailable")),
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
        "APIs",
        "AI APIs",
        "Known consumers",
        "v2 option",
        "v2 readiness",
        "AI Gateway in region",
    ]
    n = len(headers)
    nxt = table(ws, headers, rows, start_row=5, title="Health per instance", color_cols=(n - 1, n))
    quick = [f for f in findings if f["quickWin"] and f["severity"] in ("high", "medium")][:10]
    nxt = table(
        ws,
        ["Severity", "Instance", "Asset", "Quick win", "Recommendation"],
        [[f["severity"], f["instance"], f["asset"], f["title"], f["recommendation"]] for f in quick],
        start_row=nxt,
        title="Top quick wins (this week)",
        color_cols=(1,),
    )
    ws.cell(row=nxt, column=1, value="How to read this workbook").font = Font(bold=True, color=NAVY)
    guide = [
        "Start with End to end: who calls each API, what is behind it, and what this run could not see.",
        "Part 1, assess and harden (sheets Instances to Coverage): inventory, consumers, APIs, backends, AI governance, security, drift, usage, and the Findings backlog.",
        "Part 2, v2 upgrade (optional, for instances not on v2 yet): the matching v2 tier, what changes for your setup, the migration approach, and a plan per API and consumer.",
        "Part 3, Azure AI Gateway: your AI consumers and AI backends, and how they would fit the new managed AI gateway.",
        SCORING_NOTE,
    ]
    for k, line in enumerate(guide, 1):
        ws.cell(row=nxt + k, column=1, value=line)
    chart_row = nxt + len(guide) + 2
    if insts:
        chart = BarChart()
        chart.type = "col"
        chart.grouping = "stacked"
        chart.overlap = 100
        chart.title = "Findings by severity"
        hi = 5 + len(PILLARS) + 1
        chart.add_data(Reference(ws, min_col=hi, max_col=hi + 2, min_row=6, max_row=6 + len(insts)), titles_from_data=True)
        chart.set_categories(Reference(ws, min_col=1, min_row=7, max_row=6 + len(insts)))
        chart.height, chart.width = 7, 16
        ws.add_chart(chart, f"A{chart_row}")
    W(ws, [30, 13, 12, 10, 10, 12, 11, 13, 12, 7, 8, 6, 6, 8, 10, 14, 14])

    _end_to_end_sheet(wb, model)

    # 2. Instances
    ws = wb.create_sheet("Instances")
    rows = []
    for i in insts:
        d = mod(i, "01-inventory")
        cfg = mod(i, "02-config-export")
        c = cfg.get("counts") or {}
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
                d.get("legacyProtocols"),
                d.get("weakCiphers"),
                bool(d.get("diagnosticSettings")),
                d.get("llmLogsCategoryEnabled"),
                d.get("defenderForApis"),
                c.get("apis"),
                c.get("operations"),
                c.get("products"),
                c.get("subscriptions"),
                c.get("backends"),
                c.get("namedValues"),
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
            "Legacy TLS",
            "Weak ciphers",
            "Diagnostics",
            "AI gateway logs",
            "Defender for APIs",
            "APIs",
            "Operations",
            "Products",
            "Subscriptions",
            "Backends",
            "Named values",
            "Self-hosted gateways",
            "Workspaces",
        ],
        rows,
    )
    W(ws, [30, 7, 11, 6, 14, 12, 8, 9, 10, 13, 10, 9, 14, 9, 26, 14, 10, 10, 10, 6, 10, 9, 12, 9, 10, 10, 10])

    # 3. Consumers
    ws = wb.create_sheet("Consumers")
    ws["A1"] = (
        "Who calls the gateway: discovered from Foundry, Container Apps, gateway logs and the Azure resource behind each client IP. Unmatched callers need a name from your team."
    )
    ws["A1"].font = Font(italic=True)
    r = table(
        ws,
        [
            "Consumer",
            "Type",
            "Where",
            "Gateway instance",
            "APIs used",
            "Auth to gateway",
            "How it connects",
            "Requests",
            "Confidence",
            "Evidence",
        ],
        [
            [
                c["consumer"],
                c["type"],
                c["location"],
                c["instance"] or "(none: bypasses the gateway)",
                c["apis"],
                c["auth"],
                c["via"],
                c.get("requests"),
                c.get("confidence", "confirmed"),
                c["evidence"],
            ]
            for c in cons.get("consumers", [])
        ],
        start_row=3,
        title="Known consumers",
    )
    r = table(
        ws,
        ["Instance", "API", "Caller", "Subscription", "Client IP", "Requests", "4xx", "Last seen", "Attributed to", "Behind the IP"],
        [
            [
                t["instance"],
                t["api"],
                t["caller"],
                t["subscription"],
                t["callerIp"],
                t["requests"],
                t["errors4xx"],
                t["lastSeen"],
                t["attributedTo"],
                t.get("network", ""),
            ]
            for t in cons.get("traffic", [])
        ],
        start_row=r,
        title="Callers seen in gateway logs",
    )
    if cons.get("notes"):
        table(ws, ["Not checked"], [[n] for n in cons["notes"]], start_row=r)
    W(ws, [30, 20, 34, 30, 24, 18, 40, 20, 24, 50])

    # 4. APIs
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
            "Requests",
            "Consumers",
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
                a["requests"],
                a["consumers"],
                a["findings"],
                a["highFindings"],
                a.get("migrateApimView") or "not run",
            ]
            for a in apis
        ],
    )
    W(ws, [28, 7, 20, 22, 16, 18, 10, 20, 10, 18, 11, 14, 14, 9, 34, 8, 6, 16])

    # 5. Backends
    ws = wb.create_sheet("Backends")
    ws["A1"] = "What is behind each API: from the configuration, the policies and the gateway logs. Host names only, never full URLs."
    ws["A1"].font = Font(italic=True)
    backs = (model.get("backends") or {}).get("data") or {}
    r = table(
        ws,
        [
            "Instance",
            "API",
            "Workload type",
            "Role",
            "Host",
            "Kind",
            "Azure resource",
            "Found in",
            "Backend object or API",
            "Sign-in to backend",
            "Models used (logs)",
            "Models available",
            "MCP tools",
            "Requests",
            "No answer",
            "5xx",
            "429",
            "p95 ms",
            "Last seen",
            "Note",
        ],
        [
            [
                b["instance"],
                b["api"],
                FAMILY_LABEL.get(b["family"], b["family"]),
                b["role"],
                b["host"],
                b["kind"],
                b["azureResource"],
                b["source"],
                b["target"],
                b["auth"],
                b["modelsUsed"],
                b["modelsAvailable"],
                b["tools"],
                b["requests"],
                b.get("noAnswer"),
                b.get("errors5xx"),
                b.get("r429"),
                b.get("p95Ms"),
                b.get("lastSeen"),
                b["note"],
            ]
            for b in backs.get("backends", [])
        ],
        start_row=3,
        title="Backends per API",
    )
    rows = []
    for i in insts:
        cfg = mod(i, "02-config-export")
        used: dict[str, list[str]] = {}
        for a in cfg.get("apis", []):
            for b in a.get("backends", []):
                used.setdefault(b, []).append(a["id"])
        for b in cfg.get("backends", []):
            rows.append(
                [
                    i["name"],
                    b["name"],
                    b["type"],
                    b["circuitBreaker"],
                    b["host"],
                    provider_for(b["url"]) or ("MCP / REST" if b["host"] else ""),
                    entity_auth(b) or "none in backend (policy may add it)",
                    b["poolMembers"],
                    used.get(b["name"], []),
                ]
            )
    table(
        ws,
        ["Instance", "Backend object", "Type", "Circuit breaker", "Host", "Provider", "Auth", "Pool members", "Used by APIs"],
        rows,
        start_row=r,
        title="Backend objects in API Management",
    )
    W(ws, [28, 24, 18, 16, 40, 24, 36, 24, 26, 24, 24, 28, 28, 10, 9, 7, 7, 8, 20, 44])

    # Policies
    ws = wb.create_sheet("Policies")
    rows = []
    for i in insts:
        cfg = mod(i, "02-config-export")
        fam = {a["api"]: a["familyLabel"] for a in apis if a["instance"] == i["name"]}
        for key, xml in sorted((cfg.get("policies") or {}).items()):
            scope, _, target = key.partition(":")
            elements = sorted(set(_POLICY_TAG.findall(xml)) - _STRUCTURAL)
            api = target.split("/")[0] if scope in ("api", "op") else ""
            rows.append(
                [
                    i["name"],
                    {"op": "operation", "global": "all APIs"}.get(scope, scope),
                    target,
                    fam.get(api, ""),
                    ", ".join(elements),
                    len(elements),
                    xml.count("@(") + xml.count("@{"),
                    ", ".join(a.get("fragment-id", "") for a in pol.element_attrs(xml, "include-fragment")),
                    "context.Response.Body" in xml,
                    "<redacted>" in xml,
                ]
            )
    table(
        ws,
        [
            "Instance",
            "Scope",
            "Target",
            "Workload type",
            "Policies used",
            "Count",
            "Expressions",
            "Fragments",
            "Reads response body",
            "Had a literal credential (redacted)",
        ],
        rows,
        color_cols=(),
    )
    W(ws, [28, 12, 34, 18, 80, 7, 11, 18, 12, 14])

    # 6. AI governance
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
    W(ws, [28, 20, 18, 20] + [13] * 12)

    # 7. Security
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
    table(ws, ["Instance", "Object", "Name", "Storage / scope", "State", "Notes"], rows)
    W(ws, [28, 14, 34, 44, 22, 18])

    # 8. Drift
    ws = wb.create_sheet("Drift")
    drift = (model.get("drift") or {}).get("data") or {}
    order = drift.get("order", [])
    table(
        ws,
        ["Object type", "Object", "Status", *order],
        [[d["objectType"], d["object"], d["status"], *[d["presence"].get(n, "") for n in order]] for d in drift.get("rows", [])],
    )
    W(ws, [14, 50, 16] + [28] * len(order))

    # 9. Usage
    ws = wb.create_sheet("Usage")
    totals = []
    for i in insts:
        u = mod(i, "05-usage")
        q = u.get("queries") or {}
        t = (q.get("totals") or [{}])[0] if q.get("totals") else {}
        peak = (q.get("peakHour") or [{}])[0] if q.get("peakHour") else {}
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
                cap.get("peak"),
                cap.get("metric"),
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
            "Busiest hour %",
            "Capacity metric",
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
    table(ws, ["Instance", "API", "Requests", "429", "5xx", "Latency p95 (ms)"], api_rows, start_row=r, title="Requests per API")
    W(ws, [28, 22, 22, 12, 14, 16, 14, 8, 8, 22, 12, 14, 14])

    # 10. Findings
    ws = wb.create_sheet("Findings")
    table(
        ws,
        [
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
        ],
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
    W(ws, [30, 9, 14, 26, 6, 22, 34, 44, 48, 40, 9, 30, 14, 13, 20, 12, 24])

    # 11. Context
    ws = wb.create_sheet("Context")
    ws["A1"] = "Facts only your team knows. Fill in the Answer column; they confirm or change the target proposals."
    ws["A1"].font = Font(italic=True)
    table(ws, ["Topic", "Question", "Answer"], [[t, q, ""] for t, q in CONTEXT_QUESTIONS], start_row=3)
    W(ws, [14, 80, 60])

    # 12. Coverage
    ws = wb.create_sheet("Coverage")
    rows = [
        [i["name"], k, m.get("status"), m.get("reason", ""), len(m.get("findings", []))]
        for i in insts
        for k, m in sorted(i["modules"].items())
    ]
    for g in ("drift", "consumers", "backends"):
        if model.get(g):
            rows.append(
                ["(all)", model[g].get("module"), model[g].get("status"), model[g].get("reason", ""), len(model[g].get("findings", []))]
            )
    table(ws, ["Instance", "Module", "Status", "Reason", "Findings"], rows, color_cols=(3,))
    W(ws, [28, 22, 10, 80, 9])

    _premium_v2_sheet(wb, model)
    _ai_gateway_sheet(wb, model)

    wb.properties.title = "API Management assessment"
    wb.properties.created = datetime.now()
    wb.save(path)


V2_URL = "https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview"
AIGW_URL = "https://aka.ms/aigateway/docs"
STEP_FILL = {"done": "C6EFCE", "to do": "FFE699", "blocked": "F8CBAD", "check": "EDEDED"}


def _end_to_end_sheet(wb, model):
    ws = wb.create_sheet("End to end")
    r = _intro(
        ws,
        "End to end: consumers, APIs and backends",
        [
            "Read each row from left to right: who calls, which API, and what is behind it.",
            "Start with the two tables on top: they show how complete this view is, and what to ask your teams.",
        ],
    )
    r = table(
        ws,
        [
            "Instance",
            "APIs",
            "APIs with a caller",
            "APIs with a backend",
            "Log window (days)",
            "Calls",
            "% from a named app",
            "% from a key only",
            "% unknown caller",
        ],
        [
            [
                v["instance"],
                v["apis"],
                v["apisWithCaller"],
                v["apisWithBackend"],
                v["windowDays"],
                v["calls"] if v["calls"] is not None else "no logs",
                v["appPercent"],
                v["keyPercent"],
                v["unknownPercent"],
            ]
            for v in model["visibility"]
        ],
        start_row=r,
        title="How complete is this view?",
    )
    r = table(
        ws, ["Instance", "What we could not see", "What to do"], [list(x) for x in model["blindSpots"]], start_row=r, title="Blind spots"
    )
    table(
        ws,
        [
            "Instance",
            "Consumer",
            "Identified by",
            "Behind the client IP",
            "API",
            "Workload type",
            "MCP tools or AI models",
            "Backend",
            "Backend kind",
            "Azure resource",
            "Requests",
            "4xx",
            "Last seen",
            "Status",
        ],
        [
            [
                x["instance"],
                x["consumer"],
                x["identifiedBy"],
                x["network"],
                x["api"],
                x["familyLabel"],
                x["uses"],
                x["backend"],
                x["backendKind"],
                x["azureResource"],
                x.get("requests"),
                x.get("errors4xx"),
                x.get("lastSeen"),
                x["status"],
            ]
            for x in model["flow"]
        ],
        start_row=r,
        title="Who calls what, and what is behind it",
    )
    if model["flow"]:
        last = r + 1 + len(model["flow"])
        ws.auto_filter.ref = f"A{r + 1}:N{last}"
    W(ws, [30, 44, 44, 34, 24, 20, 30, 42, 24, 36, 10, 8, 20, 30])


def _intro(ws, title: str, lines: list[str]) -> int:
    ws["A1"] = title
    ws["A1"].font = Font(bold=True, size=14, color=NAVY)
    for k, line in enumerate(lines, 2):
        ws.cell(row=k, column=1, value=line).alignment = Alignment(wrap_text=False)
    return len(lines) + 3


def _premium_v2_sheet(wb, model):
    ws = wb.create_sheet("v2 upgrade")
    # Instances already on v2 have nothing to move.
    insts = [i for i in model["instances"] if tiers.family(mod(i, "01-inventory").get("sku")) != "v2"]
    names = {i["name"] for i in insts}
    apis = [a for a in model["apis"] if a["instance"] in names]
    findings = [f for f in model["findings"] if f["instance"] in names]
    cons = [c for c in ((model.get("consumers") or {}).get("data") or {}).get("consumers", []) if c["instance"] in names]
    if not insts:
        _intro(ws, "Moving to a v2 tier", ["Every assessed instance already runs on a v2 tier. There is nothing to plan here."])
        W(ws, [100])
        return
    r = _intro(
        ws,
        "If you consider moving to a v2 tier",
        [
            "Optional: most findings can be fixed on the tier you have today. This sheet covers instances that are not on a v2 tier yet.",
            "Classic and Consumption instances cannot be upgraded in place: you create a v2 instance side by side, deploy the configuration, repoint consumers, then retire the old one.",
            "Everything below is derived from what this assessment found in your instances. Source: " + V2_URL,
        ],
    )

    # 1. Recommended v2 tier
    tier_rows = []
    for i in insts:
        inv, v = mod(i, "01-inventory"), (mod(i, "07-target-readiness").get("v2") or {})
        tier_rows.append(
            [
                i["name"],
                i["environment"],
                inv.get("sku"),
                inv.get("capacity"),
                inv.get("location"),
                v.get("target", ""),
                _yn(v.get("regionAvailable")),
                "; ".join(v.get("reasons", [])),
                v.get("verdict", ""),
            ]
        )
    r = table(
        ws,
        ["Instance", "Env", "Tier today", "Units", "Region", "Matching v2 tier", "Offered in region", "Why", "Readiness"],
        tier_rows,
        start_row=r,
        title="1. Matching v2 tier",
        color_cols=(7, 9),
    )

    # 2. v1 vs v2, for you
    rows = []
    for i in insts:
        inv = mod(i, "01-inventory")
        p = mod(i, "07-target-readiness").get("v2") or {}
        rows += [
            [
                i["name"],
                "Upgrade path",
                tiers.label(inv.get("sku")),
                "No in-place upgrade; new instance side by side",
                "Plan a side-by-side migration",
                "check",
                V2_URL,
            ],
            [
                i["name"],
                "Region",
                inv.get("location"),
                f"{p.get('target', 'v2')} offered in region: " + _yn(p.get("regionAvailable")),
                "Can be created here" if p.get("regionAvailable") else "Check v2 region availability",
                "ok" if p.get("regionAvailable") else "check",
                V2_URL,
            ],
            [
                i["name"],
                "Scale",
                f"{inv.get('sku')} x {inv.get('capacity')} unit(s)",
                "Up to 30 units (Premium v2) or 10 (Basic v2, Standard v2), faster scaling",
                p.get("sizing", ""),
                "ok",
                V2_URL,
            ],
            [
                i["name"],
                "Networking",
                f"{inv.get('vnetType')} VNet" + (f" ({(inv.get('subnet') or {}).get('addressPrefix')})" if inv.get("subnet") else ""),
                "VNet integration (outbound) or VNet injection (private), inbound private endpoints",
                p.get("networkPlan", ""),
                "check" if inv.get("vnetType") != "None" else "ok",
                "https://learn.microsoft.com/azure/api-management/inject-vnet-v2",
            ],
            [
                i["name"],
                "Availability zones",
                ", ".join(inv.get("zones") or []) or "none",
                "Zone redundancy on Premium v2",
                "Enable zones on the new instance for production",
                "ok",
                V2_URL,
            ],
            [
                i["name"],
                "AI gateway and MCP",
                f"{sum(a['family'] != 'rest' for a in apis if a['instance'] == i['name'])} AI API(s)",
                "Same AI gateway policies and MCP server features",
                "AI policies carry over as configuration",
                "ok",
                "https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities",
            ],
        ]
        for x in p.get("features", []):
            rows.append(
                [
                    i["name"],
                    x["feature"],
                    x["evidence"],
                    _V2_FACT.get(x["ruleId"], ""),
                    {
                        "ok": "Not in use: no impact",
                        "check": "Confirm with the team",
                        "workaround": "Plan the replacement",
                        "blocker": "Keep on the current tier or redesign",
                    }[x["verdict"]],
                    x["verdict"],
                    x["learnUrl"],
                ]
            )
    r = table(
        ws,
        ["Instance", "Capability", "Today (found)", "v2", "What it means for you", "Verdict", "Learn more"],
        rows,
        start_row=r,
        title="2. Today vs v2, for your instances",
        color_cols=(6,),
        link_cols=(7,),
    )

    # 2. Migration approach
    highs = [f for f in findings if f["severity"] == "high" and f["area"] in ("Security", "Identity", "Consumers")]
    drift_rows = len(((model.get("drift") or {}).get("data") or {}).get("rows", []))
    git = any(mod(i, "01-inventory").get("gitConfigurationInUse") for i in insts)
    pv2 = [mod(i, "07-target-readiness").get("v2") or {} for i in insts]
    blockers = sorted({x["feature"] for p in pv2 for x in p.get("features", []) if x["verdict"] == "blocker"})
    domains = sum(mod(i, "01-inventory").get("customDomains") or 0 for i in insts)
    grants = sum(len(p.get("identityGrants") or []) for p in pv2)
    steps = [
        [
            "1",
            "Harden what will move",
            f"{len(highs)} high security or identity finding(s): fix them first so secrets and key-only access are not copied to v2",
            "to do" if highs else "done",
        ],
        [
            "2",
            "Put configuration in source control",
            ("Git configuration in use; " if git else "") + f"{drift_rows} drift row(s) between environments. "
            "Run `apiops extract` (APIOps CLI, https://github.com/Azure/apiops-cli) on the current instance, review the artifacts in Git, "
            "then publish them to the v2 instance from a pipeline",
            "to do",
        ],
        ["3", "Resolve blockers", "Blockers: " + (", ".join(blockers) if blockers else "none"), "blocked" if blockers else "done"],
        [
            "4",
            "Re-grant the gateway identity",
            f"The v2 instance gets a new managed identity. The current identity holds {grants} role assignment(s) "
            "(Key Vault, Foundry, storage...) that must be granted again before configuration is published",
            "to do" if grants else "done",
        ],
        ["5", "Prepare the network", "; ".join(sorted({p.get("networkPlan", "") for p in pv2})), "to do"],
        ["6", "Create the v2 instance side by side", "; ".join(sorted({p.get("sizing", "") for p in pv2})), "to do"],
        [
            "7",
            "Deploy configuration and test",
            f"{sum(a['wave'] == 'wave 1' for a in apis)} API(s) in wave 1, {sum(a['wave'] == 'wave 2' for a in apis)} in wave 2, "
            f"{sum(a['wave'] == 'confirm or retire' for a in apis)} to confirm or retire",
            "to do",
        ],
        [
            "8",
            "Repoint consumers",
            f"{len([c for c in cons if c['instance']])} known consumer(s) call the gateway (see section 4)",
            "to do",
        ],
        [
            "9",
            "Cut over and retire the old instance",
            f"{domains} custom domain(s): keep the same host name to avoid client changes; retire the old instance after validation",
            "to do",
        ],
    ]
    r = table(ws, ["Step", "Phase", "From your findings", "Status"], steps, start_row=r, title="3. Migration approach")
    for row in ws.iter_rows(min_row=r - len(steps) - 2, max_row=r - 2, min_col=4, max_col=4):
        for c in row:
            if c.value in STEP_FILL:
                c.fill = PatternFill("solid", fgColor=STEP_FILL[c.value])

    # 3. Per API plan
    r = table(
        ws,
        ["Plan", "Instance", "Env", "API", "Workload type", "Requests", "Consumers", "v2 readiness", "Prerequisites"],
        [
            [
                a["wave"],
                a["instance"],
                a["environment"],
                a["api"],
                a["familyLabel"],
                a["requests"],
                a["consumers"],
                a["v2Verdict"],
                a["prerequisites"],
            ]
            for a in sorted(apis, key=lambda a: (a["wave"], a["environment"], a["api"]))
        ],
        start_row=r,
        title="4. Per API plan",
        color_cols=(1, 8),
    )
    r = table(
        ws,
        ["Instance", "Role held by the current identity", "Scope type", "Scope", "Action"],
        [
            [i["name"], g["role"], g["scopeType"], g["scopeName"], "Grant the same role to the v2 instance identity"]
            for i in insts
            for g in ((mod(i, "07-target-readiness").get("v2") or {}).get("identityGrants") or [])
        ],
        start_row=r,
        title="5. Identity: role assignments to re-create",
    )
    r = table(
        ws,
        ["Instance", "Category", "Impact", "Azure Advisor says", "Solution", "Learn more"],
        [
            [i["name"], a["category"], a["impact"], a["problem"], a["solution"], a["learnUrl"]]
            for i in insts
            for a in ((mod(i, "07-target-readiness").get("v2") or {}).get("advisor") or [])
        ],
        start_row=r,
        title="6. Azure Advisor recommendations (includes API Management breaking changes)",
        link_cols=(6,),
    )
    # 7. Consumers
    table(
        ws,
        ["Consumer", "Type", "Instance", "How it connects", "Change at cut-over"],
        [
            [
                c["consumer"],
                c["type"],
                c["instance"],
                c["via"],
                "Update the gateway URL (or keep a custom domain) and re-issue keys or identities",
            ]
            for c in cons
            if c["instance"]
        ],
        start_row=r,
        title="7. Consumers to repoint",
    )
    W(ws, [30, 34, 40, 46, 60, 12, 40, 30, 50])


_V2_FACT = {
    "RDY-MULTIREGION": "Not available: one instance per region behind Front Door",
    "RDY-SHGW": "Not available",
    "RDY-GIT": "Not available: use APIOps or IaC",
    "RDY-EVENTGRID": "Not available: use Azure Monitor",
    "RDY-CIPHERS": "Not available: v2 default TLS settings",
    "RDY-RENEGOTIATE": "Not available",
    "RDY-MANAGEDCERT": "Not available: use a Key Vault certificate",
    "RDY-CACERTS": "CA certificates referenced in the backend entity",
    "RDY-VNET": "VNet injection needs a new dedicated, delegated subnet",
    "RDY-BACKUP": "Not available: use APIOps or IaC",
    "RDY-ANALYTICS": "Azure Monitor-based dashboard",
    "RDY-PORTAL": "Reports and custom widgets not available",
    "RDY-WORKSPACES": "Supported",
}

AIGW_CAPS = [
    ("Identity & access", "callerAuth", "entra", "Gateway keys or Microsoft Entra RBAC per app or agent"),
    ("Budgets & quotas", "tokenLimit", True, "Token budgets and quotas per consumer"),
    ("Usage & cost tracking", "tokenMetrics", True, "Built-in usage and cost tracking"),
    ("Content guardrails", "contentSafety", True, "Content guardrails with Azure AI Content Safety"),
    ("Routing & failover", "backendPool", True, "Aliases with priority and weight across models"),
]


def _ai_gateway_sheet(wb, model):
    ws = wb.create_sheet("Azure AI Gateway")
    insts, apis = model["instances"], model["apis"]
    cons = (model.get("consumers") or {}).get("data") or {}
    ai = [a for a in apis if a["aigw"]]
    r = _intro(
        ws,
        "Open the door to Azure AI Gateway",
        [
            "Azure AI Gateway is a managed gateway for AI workloads: consumers (AI apps, agents, coding agents) on one side,",
            "AI backends (model providers, MCP servers and APIs, agents) on the other. REST APIs stay on API Management.",
            ("This sheet assesses the AI part of your gateway as a candidate for that move. Source: " + AIGW_URL)
            if ai
            else "No AI workloads were found on the assessed instances: Azure AI Gateway is not relevant today.",
        ],
    )
    rows = []
    for i in insts:
        g = mod(i, "07-target-readiness").get("aiGateway") or {}
        rows.append(
            [
                i["name"],
                mod(i, "01-inventory").get("location"),
                _yn(g.get("regionAvailable")),
                len(g.get("candidates", [])),
                ", ".join(g.get("regions", [])),
            ]
        )
    r = table(
        ws,
        ["Instance", "Region", "Offered in region", "AI workloads", "Regions offered to this subscription"],
        rows,
        start_row=r,
        title="1. Availability",
        color_cols=(3,),
    )
    if not ai:
        W(ws, [30, 16, 16, 12, 80])
        return

    ai_ids = {(a["instance"], a["api"]) for a in ai}
    # 2. AI consumers
    rows = []
    for c in cons.get("consumers", []):
        used = [x for x in c["apis"] if (c["instance"], x) in ai_ids]
        if used or "bypass" in c.get("flags", []) or c["type"].startswith("Foundry"):
            rows.append(
                [
                    c["consumer"],
                    c["type"],
                    c["location"],
                    c["instance"] or "(bypasses the gateway)",
                    used,
                    c["auth"] or "",
                    c["via"],
                    "Bring it under the gateway first"
                    if not c["instance"]
                    else "Point to the AI Gateway endpoint; identify it with Entra or its own key",
                ]
            )
    seen = {(row[3], row[0]) for row in rows}
    for t in cons.get("traffic", []):
        if (t["instance"], t["api"]) in ai_ids and (t["instance"], t["caller"]) not in seen and t["attributedTo"] != "Container App":
            seen.add((t["instance"], t["caller"]))
            rows.append(
                [
                    t["caller"],
                    "Seen in logs",
                    "",
                    t["instance"],
                    [t["api"]],
                    "subscription key" if t["subscription"] else "",
                    f"{t['requests']} request(s)",
                    "Identify the owner, then give it an Entra identity or a gateway key",
                ]
            )
    r = table(
        ws,
        ["Consumer", "Type", "Where", "Gateway today", "AI APIs used", "Auth today", "How it connects", "On Azure AI Gateway"],
        rows,
        start_row=r,
        title="2. AI consumers (apps and agents)",
    )

    # 3. AI backends
    rows = []
    for i in insts:
        cfg = mod(i, "02-config-export")
        users: dict[str, list[str]] = {}
        for a in cfg.get("apis", []):
            if a["family"] != "rest":
                for b in a.get("backends", []):
                    users.setdefault(b, []).append(a["id"])
        for b in cfg.get("backends", []):
            prov = provider_for(b["url"])
            if prov or b["name"] in users:
                kind = "Model provider" if prov else "MCP server or API"
                becomes = (
                    ("Model provider (Foundry)" if prov in ("Microsoft Foundry", "Azure OpenAI") else "Model provider (Custom)")
                    if prov
                    else "MCP source"
                )
                rows.append([i["name"], b["name"], kind, prov or b["host"], b["type"], users.get(b["name"], []), becomes])
        for a in cfg.get("apis", []):
            if a["family"] == "mcp" and not a.get("backends"):
                rows.append(
                    [i["name"], a["id"], "MCP server (built from REST API)", "API Management", "", [a["id"]], "MCP server (federation)"]
                )
            if a["family"] == "a2a":
                rows.append([i["name"], a["id"], "Agent (A2A)", "", "", [a["id"]], "Agents: coming soon on the target"])
    r = table(
        ws,
        ["Instance", "Backend", "Kind", "Provider or host", "Type", "Used by AI APIs", "Becomes"],
        rows,
        start_row=r,
        title="3. AI backends (models, MCP servers and APIs, agents)",
    )

    # 4. Capability map
    gov = {(i["name"], x["api"]): x for i in insts for x in mod(i, "03-ai-policy-scan").get("rows", [])}
    rows = []
    for name, key, good, target in AIGW_CAPS:
        relevant = [k for k, x in gov.items() if x.get(key) is not None]
        have = [k for k in relevant if gov[k].get(key) == good]
        rows.append(
            [
                name,
                f"{len(have)} of {len(relevant)} AI API(s)",
                target,
                "Carries over" if len(have) == len(relevant) else "Add on the target",
            ]
        )
    rows += [
        [
            "MCP federation",
            f"{sum(a['family'] == 'mcp' for a in ai)} MCP server(s)",
            "MCP servers federated behind one endpoint",
            "Carries over",
        ],
        [
            "Policies & expressions",
            f"{sum(1 for a in ai if a['aigw']['review'])} AI API(s) with custom policies",
            "Supported policies and expressions",
            "Review",
        ],
        [
            "Private networking",
            ", ".join(sorted({mod(i, "01-inventory").get("vnetType", "") + " VNet" for i in insts})),
            "Private networking",
            "Plan",
        ],
    ]
    r = table(ws, ["Capability", "You have today", "On Azure AI Gateway", "Outlook"], rows, start_row=r, title="4. Capability map")

    # 5. Per AI workload
    r = table(
        ws,
        ["Instance", "API", "Type", "Providers", "Consumers", "Becomes", "Carries over", "To add on the target", "Review", "Verdict"],
        [
            [
                a["instance"],
                a["api"],
                a["familyLabel"],
                a["providers"],
                a["consumers"],
                a["aigw"]["target"],
                a["aigw"]["carriesOver"],
                a["aigw"]["toAdd"],
                a["aigw"]["review"],
                a["aigw"]["verdict"],
            ]
            for a in ai
        ],
        start_row=r,
        title="5. Per AI workload",
        color_cols=(10,),
    )
    ws.cell(row=r, column=1, value="Next step").font = Font(bold=True, color=NAVY)
    ws.cell(
        row=r + 1,
        column=1,
        value="Run Microsoft's migrate-apim tool (Azure AI Gateway plugin, https://github.com/Azure/aigateway) for a detailed, executable move plan.",
    )
    W(ws, [28, 26, 22, 26, 26, 30, 36, 44, 36, 20])
