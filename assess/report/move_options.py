"""Optional: out/apim-move-options.xlsx, for teams that consider a v2 tier or Azure AI Gateway."""

from __future__ import annotations

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

from assess import tiers
from assess.modules.m02_config import provider_for
from assess.report.model import mod
from assess.report.sheet import NAVY, W, intro, table, yn


def build(model: dict, path: str):
    wb = Workbook()
    wb.remove(wb.active)
    _v2_sheet(wb, model)
    _ai_gateway_sheet(wb, model)
    wb.properties.title = "API Management move options"
    wb.save(path)


V2_URL = "https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview"
AIGW_URL = "https://aka.ms/aigateway/docs"
STEP_FILL = {"done": "C6EFCE", "to do": "FFE699", "blocked": "F8CBAD", "check": "EDEDED"}


def _v2_sheet(wb, model):
    ws = wb.create_sheet("v2 upgrade")
    # Instances already on v2 have nothing to move.
    insts = [i for i in model["instances"] if tiers.family(mod(i, "01-inventory").get("sku")) != "v2"]
    names = {i["name"] for i in insts}
    apis = [a for a in model["apis"] if a["instance"] in names]
    findings = [f for f in model["findings"] if f["instance"] in names]
    cons = [c for c in ((model.get("consumers") or {}).get("data") or {}).get("consumers", []) if c["instance"] in names]
    if not insts:
        intro(ws, "Moving to a v2 tier", ["Every assessed instance already runs on a v2 tier. There is nothing to plan here."])
        W(ws, [100])
        return
    r = intro(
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
                yn(v.get("regionAvailable")),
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
                f"{p.get('target', 'v2')} offered in region: " + yn(p.get("regionAvailable")),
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
    r = intro(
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
                yn(g.get("regionAvailable")),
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
        [
            "Instance",
            "API",
            "Type",
            "Providers",
            "Consumers",
            "Becomes",
            "Carries over",
            "To add on the target",
            "Review",
            "Verdict",
            "migrate-apim view",
        ],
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
                a["migrateApimView"] or "not run",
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
    W(ws, [28, 26, 22, 26, 26, 30, 36, 44, 36, 20, 18])
