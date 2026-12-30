"""03 AI governance and identity, per AI workload (model APIs, MCP servers, A2A agents)."""

from __future__ import annotations

from assess import policy as pol
from assess import tiers
from assess.modules.m02_config import api_policy_xml
from assess.rules import finding

AI_FAMILIES = {"proxiedModelApi", "unifiedModelApi", "mcp", "a2a"}
MODEL_FAMILIES = {"proxiedModelApi", "unifiedModelApi"}


def caller_auth(api: dict, xml: str) -> str:
    if pol.controls(xml)["entraValidation"]:
        return "entra"
    return "subscriptionKey" if api["subscriptionRequired"] else "anonymous"


def backend_auth(api: dict, xml: str, backends: dict) -> str:
    if pol.controls(xml)["managedIdentity"]:
        return "managedIdentity"
    creds = [backends[b]["credentials"] for b in api.get("backends", []) if b in backends]
    if any(c.get("managedIdentity") for c in creds):
        return "managedIdentity"
    literal = any(v.get("literal") is True for c in creds for kind in ("header", "query") for v in (c.get(kind) or {}).values())
    if literal:
        return "literalKey"
    if any(c.get("header") or c.get("query") or c.get("hasAuthorization") for c in creds):
        return "key"
    if any(a.get("name", "").lower() in ("api-key", "authorization", "x-api-key") for a in pol.element_attrs(xml, "set-header")):
        return "policyHeader"
    return "none"


def run(inst, inventory: dict, config: dict) -> dict:
    consumption = tiers.family(inventory.get("sku")) == "consumption"
    not_here = " The Consumption tier does not support this policy: it needs another tier." if consumption else ""
    policies = config["policies"]
    backends = {b["name"]: b for b in config["backends"]}
    rows, f = [], []
    has_mcp = False
    for api in config["apis"]:
        if api["family"] not in AI_FAMILIES:
            continue
        xml = api_policy_xml(api, policies)
        ctl = pol.controls(xml)
        is_model = api["family"] in MODEL_FAMILIES
        auth = caller_auth(api, xml)
        b_auth = backend_auth(api, xml, backends) if is_model else ""
        pool = any(backends.get(b, {}).get("type") == "Pool" for b in api.get("backends", []))
        breaker = any(backends.get(b, {}).get("circuitBreaker") for b in api.get("backends", []))
        metering = pol.metering_basis(xml)
        llm_api_logs = any(d["llmLogs"] for d in api.get("diagnostics", []))
        llm_messages = any(d["llmMessages"] for d in api.get("diagnostics", []))
        row = {
            "api": api["id"],
            "name": api["name"],
            "family": api["family"],
            "providers": api.get("providers", []),
            "callerAuth": auth,
            "backendAuth": b_auth,
            "tokenLimit": ctl["tokenLimit"] if is_model else None,
            "tokenMetrics": ctl["tokenMetrics"] if is_model else None,
            "contentSafety": ctl["contentSafety"] if is_model else None,
            "semanticCache": ctl["semanticCache"] if is_model else None,
            "rateLimit": ctl["rateLimit"],
            "backendPool": pool if is_model else None,
            "circuitBreaker": breaker if is_model else None,
            "meteringKey": metering if is_model else "",
            "llmLogs": llm_api_logs if is_model else None,
            "logsPromptsCompletions": llm_messages if is_model else None,
        }
        rows.append(row)
        asset = api["id"]
        if is_model:
            if not ctl["tokenLimit"]:
                f.append(finding("AI-001", inst, "No llm-token-limit or azure-openai-token-limit at any scope." + not_here, asset))
            elif metering == "subscription":
                f.append(finding("AI-007", inst, "Token limit counter-key is the subscription ID, not the caller identity.", asset))
            if not ctl["tokenMetrics"]:
                f.append(
                    finding("AI-002", inst, "No llm-emit-token-metric or azure-openai-emit-token-metric at any scope." + not_here, asset)
                )
            if not ctl["contentSafety"]:
                f.append(finding("AI-003", inst, "No llm-content-safety at any scope.", asset))
            if b_auth in ("literalKey", "key", "policyHeader"):
                f.append(finding("AI-005", inst, f"Backend authentication uses a key ({b_auth}).", asset))
            if not pool:
                f.append(finding("AI-006", inst, "No backend pool: a single model endpoint with no failover.", asset))
            if not ctl["semanticCache"]:
                f.append(finding("AI-009", inst, "No semantic cache lookup.", asset))
        if auth == "subscriptionKey":
            f.append(
                finding(
                    "AI-004", inst, "Callers are identified by subscription key only (no validate-azure-ad-token or validate-jwt).", asset
                )
            )
        if api["family"] == "mcp":
            has_mcp = True
            mcp_xml = "\n".join(
                [policies.get(f"api:{api['id']}", "")] + [policies.get(f"op:{api['id']}/{o['name']}", "") for o in api["operations"]]
            )
            if pol.reads_response_body(
                pol.resolve_fragments(mcp_xml, {k.split(":", 1)[1]: v for k, v in policies.items() if k.startswith("fragment:")})
            ):
                f.append(finding("AI-008", inst, "MCP server policy reads context.Response.Body.", asset))
            if not ctl["rateLimit"]:
                f.append(finding("AI-010", inst, "No rate-limit-by-key or quota on the MCP server.", asset))

    ai_present = any(r["family"] in MODEL_FAMILIES for r in rows)
    if ai_present and inventory.get("diagnosticSettings") and not inventory.get("llmLogsCategoryEnabled"):
        f.append(finding("OBS-002", inst, "Diagnostic settings exist but do not include generative AI gateway logs."))
    if ai_present and not inventory.get("diagnosticSettings") and not consumption:
        f.append(finding("OBS-002", inst, "No diagnostic settings, so no token or prompt logs for model APIs."))
    if has_mcp:
        for d in config.get("serviceDiagnostics", []):
            if d["frontendResponseBodyBytes"] > 0:
                f.append(
                    finding(
                        "OBS-003", inst, f"All-APIs diagnostic '{d['name']}' logs {d['frontendResponseBodyBytes']} frontend response bytes."
                    )
                )

    summary = {
        "aiApis": len(rows),
        "modelApis": sum(r["family"] in MODEL_FAMILIES for r in rows),
        "mcpServers": sum(r["family"] == "mcp" for r in rows),
        "a2aAgents": sum(r["family"] == "a2a" for r in rows),
        "keyOnly": sum(r["callerAuth"] == "subscriptionKey" for r in rows),
        "providers": sorted({p for r in rows for p in r["providers"]}),
    }
    return {"data": {"rows": rows, "summary": summary}, "findings": f}
