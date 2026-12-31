"""Build out/apim-assessment.xlsx from the assessment model.

Keep it short: a sheet or a column has to help the reader decide something. Raw data stays in out/**/*.json.
"""

from __future__ import annotations

import re

from openpyxl import Workbook
from openpyxl.styles import Font
from openpyxl.worksheet.datavalidation import DataValidation

from assess import tiers
from assess.modules.m01_inventory import admin_text
from assess.modules.m06_security import certificates
from assess.report.model import FAMILY_LABEL, UNKNOWN_CALLERS, mod, readable, sign_in
from assess.report.sheet import DISCLAIMER, NAVY, W, intro, table

_POLICY_TAG = re.compile(r"<([a-z][a-z0-9-]*)[\s/>]")
_STRUCTURAL = set(
    "policies inbound backend outbound on-error base fragment value dimension audiences audience categories category "
    "set-status client-application-ids application-id required-claims claim redacted".split()
)


def build(model: dict, path: str):
    wb = Workbook()
    wb.remove(wb.active)
    for sheet in (
        _summary,
        _findings,
        _end_to_end,
        _consumers,
        _apis,
        _backends,
        _ai_workloads,
        _instances,
        _drift,
        _coverage,
        _finding_details,
    ):
        sheet(wb, model)
    wb.properties.title = "API Management assessment"
    wb.save(path)


def assessed(instance: dict) -> str:
    if not readable(instance):
        return "not read"
    return "yes" if all(m.get("status") == "ok" for m in instance["modules"].values()) else "partly"


def _percent(part, total):
    return round(100 * part / total, 1) if part is not None and total else None


def _policies(cfg: dict, scope: str) -> list[str]:
    """Policies used at a scope; for an API, also on its operations."""
    operations = scope.replace("api:", "op:", 1) + "/"
    found = set()
    for key, xml in (cfg.get("policies") or {}).items():
        if key == scope or key.startswith(operations):
            found.update(_POLICY_TAG.findall(xml))
    return sorted(found - _STRUCTURAL)


def summary_rows(model: dict) -> list[dict]:
    rows = []
    for i in model["instances"]:
        inv, usage = mod(i, "01-inventory"), mod(i, "05-usage")
        totals = ((usage.get("queries") or {}).get("totals") or [{}])[0]
        mine = [a for a in model["apis"] if a["instance"] == i["name"]]
        rules = {f["ruleId"]: f["severity"] for f in model["findings"] if f["instance"] == i["name"] and f["area"] != "Readiness"}
        requests = totals.get("requests")
        known = readable(i)
        rows.append(
            {
                "Instance": i["name"],
                "Environment": i["environment"],
                "Tier": tiers.label(inv.get("sku")) if inv.get("sku") else "",
                "Assessed": assessed(i),
                "High issues": sum(s == "high" for s in rules.values()) if known else "unknown",
                "Medium issues": sum(s == "medium" for s in rules.values()) if known else "unknown",
                "APIs": len(mine) if known else "unknown",
                "Of which AI (models, MCP, agents)": sum(a["family"] != "rest" for a in mine) if known else "unknown",
                "Known consumers": sum(c["instance"] == i["name"] and c["consumer"] != UNKNOWN_CALLERS for c in model["consumerRows"])
                if known
                else "unknown",
                "Requests": requests if requests is not None else "no logs",
                "Log window (days)": usage.get("windowDays"),
                "5xx %": _percent(totals.get("e5xx"), requests),
                "429 %": _percent(totals.get("r429"), requests),
                "Latency p95 (ms)": totals.get("p95Ms"),
                "Capacity, busiest hour %": ((usage.get("metrics") or {}).get("Capacity") or {}).get("peak"),
            }
        )
    return rows


def _summary(wb, model):
    ws = wb.create_sheet("Summary")
    run, issues = model["run"], model["issues"]
    ws["A1"] = "API Management assessment"
    ws["A1"].font = Font(bold=True, size=16, color=NAVY)
    ws["A2"] = DISCLAIMER
    ws["A2"].font = Font(italic=True, color="C00000")
    ws["A3"] = f"Run: {run.get('finishedAt', '')}   Tool version: {run.get('toolVersion', '')}"
    rows = summary_rows(model)
    r = table(
        ws,
        list(rows[0]) if rows else ["Instance"],
        [list(x.values()) for x in rows],
        start_row=5,
        title="Your instances",
        color_cols=(4,),
    )
    first = [x for x in issues if x["severity"] in ("high", "medium")][:10]
    r = table(
        ws,
        ["Issue", "Severity", "Quick win", "Affected items", "What to do"],
        [[x["title"], x["severity"], x["quickWin"], x["count"], x["recommendation"]] for x in first],
        start_row=r,
        title=f"What to fix first ({len(first)} of {len(issues)} issues, the rest are in Findings)",
        color_cols=(2,),
    )
    if first:
        for n in range(r - 2 - len(first), r - 1):  # header and rows: the advice spans the metric columns above
            ws.merge_cells(start_row=n, end_row=n, start_column=5, end_column=15)
            if len(str(ws.cell(row=n, column=5).value)) > 105:
                ws.row_dimensions[n].height = 32
    ws.cell(row=r, column=1, value="How to read this workbook").font = Font(bold=True, color=NAVY)
    guide = [
        "Findings: what to improve, one row per issue. Set an owner and a status. Finding details lists every affected item with its evidence.",
        "End to end: who calls each API and what is behind it. Consumers, APIs and Backends show each side on its own.",
        "Coverage: what this run could not see. Something that was not checked is unknown, not fine.",
    ]
    for k, line in enumerate(guide, 1):
        ws.cell(row=r + k, column=1, value=line)
    W(ws, [44, 13, 12, 11, 9, 9, 9, 14, 11, 10, 10, 8, 8, 11, 12])


def _findings(wb, model):
    ws = wb.create_sheet("Findings")
    issues = model["issues"]
    table(
        ws,
        [
            "Severity",
            "Area",
            "Issue",
            "Affected items",
            "Where",
            "Recommendation",
            "How to fix",
            "Quick win",
            "Learn more",
            "Owner",
            "Status",
            "Notes",
        ],
        [
            [
                x["severity"],
                x["area"],
                x["title"],
                x["count"],
                "\n".join(x["where"]),
                x["recommendation"],
                x["fix"],
                x["quickWin"],
                x["learnUrl"],
                "",
                "Open",
                "",
            ]
            for x in issues
        ],
        color_cols=(1,),
        link_cols=(9,),
    )
    if issues:
        dv = DataValidation(type="list", formula1='"Open,In progress,Fixed,Accepted risk,Not applicable"', allow_blank=True)
        ws.add_data_validation(dv)
        dv.add(f"K2:K{len(issues) + 1}")
    W(ws, [10, 14, 34, 10, 50, 50, 44, 8, 34, 16, 13, 28])


def _end_to_end(wb, model):
    ws = wb.create_sheet("End to end")
    table(
        ws,
        [
            "Consumer",
            "Identified by",
            "Behind the client IP",
            "Instance",
            "API",
            "Type",
            "Models or MCP tools",
            "Backend",
            "Azure resource",
            "Requests",
            "4xx",
            "Status",
        ],
        [
            [
                x["consumer"],
                x["identifiedBy"],
                x["network"],
                x["instance"],
                x["api"],
                x["familyLabel"],
                x["uses"],
                x["backend"],
                x["azureResource"] or x["backendKind"],
                x.get("requests"),
                x.get("errors4xx"),
                x["status"],
            ]
            for x in model["flow"]
        ],
    )
    W(ws, [34, 22, 34, 28, 24, 20, 30, 42, 36, 10, 8, 30])


def _consumers(wb, model):
    ws = wb.create_sheet("Consumers")
    table(
        ws,
        [
            "Consumer",
            "Identified by",
            "Where it runs",
            "Behind the client IP",
            "Instance",
            "APIs used",
            "Signs in with",
            "Requests",
            "4xx",
            "Last seen",
            "Status",
        ],
        [
            [
                c["consumer"],
                c["identifiedBy"],
                c["location"],
                c["network"],
                c["instance"],
                c["apis"],
                c["auth"],
                c["requests"],
                c["errors4xx"],
                c["lastSeen"][:10],
                c["status"],
            ]
            for c in model["consumerRows"]
        ],
    )
    W(ws, [34, 22, 32, 34, 28, 40, 20, 10, 8, 12, 30])


def _apis(wb, model):
    ws = wb.create_sheet("APIs")
    cfg = {i["name"]: mod(i, "02-config-export") for i in model["instances"]}
    counts: dict[tuple, dict] = {}
    for f in (f for f in model["findings"] if f["area"] != "Readiness"):
        counts.setdefault((f["instance"], f["asset"].removeprefix("api:")), {})[f["ruleId"]] = f["severity"]
    rows = []
    for a in model["apis"]:
        mine = counts.get((a["instance"], a["api"]), {})
        rows.append(
            [
                a["instance"],
                a["api"],
                a["familyLabel"],
                a["operations"],
                a["products"],
                a["callerAuth"],
                _policies(cfg[a["instance"]], f"api:{a['api']}"),
                a["requests"],
                a["errors5xx"],
                a["r429"],
                a["p95Ms"],
                sum(s == "high" for s in mine.values()),
                len(mine),
            ]
        )
    table(
        ws,
        [
            "Instance",
            "API",
            "Type",
            "Operations",
            "Products",
            "Callers sign in with",
            "Policies on this API",
            "Requests",
            "5xx",
            "429",
            "Latency p95 (ms)",
            "High issues",
            "All issues",
        ],
        rows,
    )
    W(ws, [28, 26, 20, 11, 24, 18, 60, 10, 8, 8, 11, 8, 8])


def _backends(wb, model):
    ws = wb.create_sheet("Backends")
    table(
        ws,
        [
            "Instance",
            "Backend",
            "Kind",
            "Azure resource",
            "Role",
            "Used by APIs",
            "Gateway signs in with",
            "Models",
            "Requests",
            "No answer",
            "5xx",
            "429",
            "Latency p95 (ms), slowest API",
        ],
        [
            [
                b["instance"],
                b["host"],
                b["kind"],
                b["azureResource"],
                b["role"],
                b["apis"],
                b["auth"],
                b["models"],
                b["requests"],
                b["noAnswer"],
                b["errors5xx"],
                b["r429"],
                b["p95Ms"],
            ]
            for b in model["backendRows"]
        ],
    )
    W(ws, [28, 44, 24, 38, 16, 36, 24, 28, 10, 9, 8, 8, 14])


def _ai_workloads(wb, model):
    rows, by_model, by_caller = [], [], []
    uses = {(x["instance"], x["api"]): x["uses"] for x in model["flow"]}
    for i in model["instances"]:
        for x in mod(i, "03-ai-policy-scan").get("rows", []):
            rows.append(
                [
                    i["name"],
                    x["api"],
                    FAMILY_LABEL.get(x["family"], x["family"]),
                    uses.get((i["name"], x["api"]), []),
                    sign_in(x["callerAuth"]),
                    sign_in(x["backendAuth"]),
                    x["tokenLimit"],
                    x["tokenMetrics"],
                    x["contentSafety"],
                    x["rateLimit"],
                    x["backendPool"],
                    x["llmLogs"],
                ]
            )
        q = mod(i, "05-usage").get("queries") or {}
        by_model += [
            [i["name"], x.get("DeploymentName") or x.get("ModelName"), x.get("calls"), x.get("promptTokens"), x.get("completionTokens")]
            for x in q.get("tokensByModel", [])
        ]
        by_caller += [
            [i["name"], x.get("Caller"), x.get("ApiId"), x.get("calls"), x.get("totalTokens")] for x in q.get("tokensByCaller", [])
        ]
    if not rows:
        return
    ws = wb.create_sheet("AI workloads")
    r = table(
        ws,
        [
            "Instance",
            "API",
            "Type",
            "Models or MCP tools",
            "Callers sign in with",
            "Gateway signs in with",
            "Token limit",
            "Token metrics",
            "Content safety",
            "Rate limit",
            "Failover",
            "AI logs",
        ],
        rows,
        title="How AI models and MCP servers are protected",
        color_cols=tuple(range(7, 13)),
    )
    if by_model:
        r = table(ws, ["Instance", "Model", "Calls", "Prompt tokens", "Completion tokens"], by_model, start_row=r, title="Tokens per model")
    if by_caller:
        table(
            ws,
            ["Instance", "Subscription", "API", "Calls", "Total tokens"],
            by_caller,
            start_row=r,
            title="Tokens per subscription (top 25)",
        )
    W(ws, [30, 28, 20, 32, 18, 18, 10, 10, 10, 10, 10, 10])


def _known(value):
    return "unknown" if value is None else value


def _next_expiry(inventory: dict, config: dict) -> str:
    dated = [c for c in certificates(inventory, config) if c["daysLeft"] is not None]
    first = min(dated, key=lambda c: c["daysLeft"], default=None)
    return f"{first['expires'][:10]} ({first['name']})" if first else "none found"


def _instances(wb, model):
    """One column per instance, so differences are easy to see."""
    ws = wb.create_sheet("Instances")
    columns = []
    for i in model["instances"]:
        d, cfg = mod(i, "01-inventory"), mod(i, "02-config-export")
        c, named = cfg.get("counts") or {}, cfg.get("namedValues") or []
        subnet = (d.get("subnet") or {}).get("addressPrefix", "")
        vault, secret = sum(n["keyVault"] for n in named), sum(n["secret"] and not n["keyVault"] for n in named)
        columns.append(
            {
                "Environment": i["environment"],
                "Tier and units": f"{tiers.label(d.get('sku'))}, {d.get('capacity')} unit(s)" if d else "not read",
                "Region": ", ".join([d.get("location", ""), *(d.get("additionalLocations") or [])]) if d else "",
                "Availability zones": d.get("zones") or "none listed",
                "Autoscale": _known(d.get("autoscale")),
                "Alert rules": _known(d.get("alertRules")),
                "Virtual network": " ".join(x for x in (d.get("vnetType") or "", subnet) if x),
                "Public access": d.get("publicNetworkAccess"),
                "Private endpoints": d.get("privateEndpoints"),
                "Managed identity": d.get("identity"),
                "Custom domains": d.get("customDomains"),
                "Legacy TLS enabled": d.get("legacyProtocols") or "none",
                "Next certificate to expire": _next_expiry(d, cfg),
                "Admin role assignments": admin_text(d["adminRoles"]) or "none" if d.get("adminRoles") is not None else "unknown",
                "Direct management API": "not in this tier"
                if tiers.family(d.get("sku")) in ("v2", "consumption")
                else {True: "on", False: "off"}.get(d.get("directManagementApi"), "unknown"),
                "Logs sent (diagnostic settings)": bool(d.get("diagnosticSettings")),
                "Defender for APIs": d.get("defenderForApis"),
                "APIs": c.get("apis"),
                "Products": c.get("products"),
                "Subscriptions": c.get("subscriptions"),
                "Named values": f"{vault} in Key Vault, {secret} secret in APIM, {len(named) - vault - secret} plain" if cfg else "",
                "Self-hosted gateways": len(cfg.get("selfHostedGateways") or []) if cfg else "",
                "Workspaces": len(cfg.get("workspaces") or []) if cfg else "",
                "Policies for all APIs": _policies(cfg, "global") or "none",
            }
        )
    names = [i["name"] for i in model["instances"]]
    settings = list(columns[0]) if columns else []
    table(
        ws,
        ["Setting", *names],
        [[s, *[c[s] if c["Tier and units"] != "not read" or s == "Tier and units" else "" for c in columns]] for s in settings],
        filter_=False,
    )
    ws.freeze_panes = "B2"
    W(ws, [32] + [40] * len(names))


def _drift(wb, model):
    drift = (model.get("drift") or {}).get("data") or {}
    if not drift.get("rows"):
        return
    ws = wb.create_sheet("Drift")
    order = drift.get("order", [])
    table(
        ws,
        ["Object type", "Object", "Status", *order],
        [[d["objectType"], d["object"], d["status"], *[d["presence"].get(n, "") for n in order]] for d in drift["rows"]],
    )
    W(ws, [14, 50, 16] + [28] * len(order))


def _coverage(wb, model):
    ws = wb.create_sheet("Coverage")
    r = intro(ws, "What this run could not see", ["Something that was not checked is unknown, not fine."])
    gaps = [(i["name"], k, m) for i in model["instances"] for k, m in sorted(i["modules"].items())]
    gaps += [("(all)", model[g].get("module"), model[g]) for g in ("drift", "consumers", "backends") if model.get(g)]
    skipped = [[n, k, m.get("status"), m.get("reason", "")] for n, k, m in gaps if m.get("status") != "ok"]
    if skipped:
        r = table(ws, ["Instance", "Check", "Status", "Reason"], skipped, start_row=r, title="Checks that did not run", color_cols=(3,))
    else:
        ws.cell(row=r, column=1, value=f"All {len(gaps)} checks ran.").font = Font(bold=True)
        r += 2
    r = table(
        ws, ["Instance", "What we could not see", "What to do"], [list(x) for x in model["blindSpots"]], start_row=r, title="Blind spots"
    )
    table(
        ws,
        [
            "Instance",
            "APIs with a caller",
            "APIs with a backend",
            "Calls from a named app",
            "Calls from a key only",
            "Calls from an unknown caller",
        ],
        [
            [v["instance"], f"{v['apisWithCaller']} of {v['apis']}", f"{v['apisWithBackend']} of {v['apis']}"]
            + [f"{v[k]}%" if v[k] is not None else "no data" for k in ("appPercent", "keyPercent", "unknownPercent")]
            for v in model["visibility"]
        ],
        start_row=r,
        title="How complete is the end-to-end view?",
    )
    W(ws, [34, 70, 70, 26, 22, 26])


def _finding_details(wb, model):
    ws = wb.create_sheet("Finding details")
    table(
        ws,
        ["Severity", "Issue", "Instance", "Item", "Evidence"],
        [[f["severity"], f["title"], f["instance"], f["asset"], f["evidence"]] for f in model["findings"] if f["area"] != "Readiness"],
        color_cols=(1,),
    )
    W(ws, [10, 44, 32, 34, 90])
