"""09 Backends: where every API sends its calls.

Combines what is configured (backend objects, API service URLs, URLs and calls inside policies, MCP
tools) with what the gateway logs show, then names the Azure resource behind each host when it can be
read. Only host names are kept: full URLs can carry keys or personal data.
"""

from __future__ import annotations

import html
import re

from assess import policy as pol
from assess.estate import Estate, is_private
from assess.modules.m02_config import api_policy_xml, caller_access, host_of, provider_for
from assess.rules import finding

HOST_KINDS = [
    (".azurewebsites.net", "App Service or Functions"),
    (".azurecontainerapps.io", "Container App"),
    (".azure-api.net", "API Management gateway"),
    (".logic.azure.com", "Logic App"),
    (".core.windows.net", "Azure Storage"),
    (".search.windows.net", "Azure AI Search"),
    (".servicebus.windows.net", "Service Bus or Event Hubs"),
    (".vault.azure.net", "Key Vault"),
    (".documents.azure.com", "Cosmos DB"),
    (".azurehealthcareapis.com", "Azure Health Data Services"),
    (".cloudapp.azure.com", "Azure VM or load balancer"),
]
NAMED = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
POLICY_CALL = re.compile(r"<(send-request|send-one-way-request)\b.*?</\1>", re.DOTALL)
SET_URL = re.compile(r"<set-url>(.*?)</set-url>", re.DOTALL)
SET_HEADER = re.compile(r'<set-header\b[^>]*name="([^"]+)"[^>]*>(.*?)</set-header>', re.DOTALL | re.IGNORECASE)
KEY_HEADERS = {"api-key", "x-api-key", "ocp-apim-subscription-key", "x-functions-key"}


def entity_auth(backend: dict) -> str:
    """How a backend object signs in, from its credential summary ('' when it holds no credential)."""
    cred = backend.get("credentials") or {}
    literals = [v.get("literal") for k in ("header", "query") for v in (cred.get(k) or {}).values()]
    if cred.get("managedIdentity"):
        return "managed identity"
    if cred.get("clientCertificate"):
        return "client certificate"
    if any(v is True for v in literals):
        return "key (literal)"
    if any(v is None for v in literals):
        return "key (value hidden)"
    if literals:
        return "key (named value)"
    return "authorization header" if cred.get("hasAuthorization") else ""


def policy_auth(xml: str) -> str:
    """How the policies sign in to the backend."""
    # Headers inside send-request belong to that side call, not to the backend.
    xml = POLICY_CALL.sub("", xml)
    if pol.has_element(xml, "authentication-managed-identity"):
        return "managed identity"
    if pol.has_element(xml, "authentication-certificate"):
        return "client certificate"
    if pol.has_element(xml, "get-authorization-context"):
        return "OAuth token (credential manager)"
    if pol.has_element(xml, "authentication-basic"):
        return "user name and password"
    for name, value in SET_HEADER.findall(xml):
        if name.lower() in KEY_HEADERS:
            return "key in a policy header"
        if name.lower() == "authorization":
            return "caller's token passed on" if "context.Request.Headers" in value else "authorization header in policy"
    return ""


def resolve(text: str, named_hosts: dict[str, str]) -> tuple[str, str]:
    """URL text from a policy or setting -> (host, note). The text itself is never returned."""
    text = html.unescape(text or "").strip()
    names = NAMED.findall(text)
    for n in names:
        if named_hosts.get(n):
            # The named value holds either a whole URL or, after "https://", just the host.
            text = re.sub(r"(https?://)?\{\{\s*" + re.escape(n) + r"\s*\}\}", "https://" + named_hosts[n], text)
    found = {host_of(u) for u in re.findall(r"https?://[^\s\"'<>,;)]+", text, re.IGNORECASE) if "{" not in host_of(u)} - {""}
    if len(found) == 1:
        return found.pop(), f"from named value {names[0]}" if names else ""
    if found:
        return "", "one of: " + ", ".join(sorted(found))
    if names:
        return "", f"named value {', '.join(names)} (host not readable)"
    return "", "set by a policy expression" if text.startswith("@") else ""


def describe_host(host: str, estate: Estate, gateways: dict[str, str], extra_hosts: dict | None) -> tuple[str, str, dict]:
    """Host -> (kind, Azure resource label, resource)."""
    if not host:
        return "Unknown", "", {}
    res = estate.hosts.get(host) or {}
    label = f"{res['type']} {res['name']} ({res['resourceGroup']})" if res else ""
    provider = provider_for(f"https://{host}", extra_hosts)
    if provider:
        return f"AI: {provider}", label, res
    if host in gateways:
        return "API Management gateway", f"Assessed gateway {gateways[host]}", {}
    if res:
        return res["type"], label, res
    for suffix, kind in HOST_KINDS:
        if host.endswith(suffix):
            return kind, "", {}
    seen = estate.attribute(host)
    if seen:
        return ("Private IP" if is_private(host) else "Public IP"), seen["label"] + ("" if seen["exact"] else " (likely)"), {}
    if is_private(host):
        return "Private IP", "", {}
    if "." not in host or host.endswith((".local", ".internal", ".lan", ".corp")):
        return "Internal host", "", {}
    return "Custom or external host", "", {}


def _api_targets(api: dict, cfg: dict, backends: dict, named_hosts: dict) -> list[dict]:
    policies = cfg.get("policies") or {}
    xml = api_policy_xml(api, policies)
    rows: list[dict] = []
    via_policy = policy_auth(xml)

    def add(role: str, source: str, host: str, target: str = "", note: str = "", auth: str = ""):
        if any(r["role"] == role and r["host"] == host and r["target"] == target and r["note"] == note for r in rows):
            return
        rows.append({"role": role, "source": source, "target": target, "host": host, "note": note, "auth": auth})

    def add_backend(name: str, role: str):
        b = backends.get(name)
        if not b:
            return
        members = [m for m in b["poolMembers"] if m in backends]
        for member in members or [name]:
            host, note = resolve(backends[member]["url"], named_hosts)
            pool = f"pool {name}" if members else ""
            auth = entity_auth(backends[member]) or (via_policy if role == "Backend" else "")
            add(role, "Backend object", host, member, "; ".join(x for x in (pool, note) if x), auth)

    direct = list(dict.fromkeys(pol.backend_ids(xml) + ([api["mcpBackendId"]] if api.get("mcpBackendId") else [])))
    for name in direct:
        add_backend(name, "Backend")
    for a in pol.element_attrs(xml, "llm-content-safety"):
        add_backend(a.get("backend-id", ""), "Content safety")
    for element in pol.AI_POLICIES["semanticCache"]:
        for a in pol.element_attrs(xml, element):
            add_backend(a.get("embeddings-backend-id", ""), "Embeddings for cache")

    for a in pol.element_attrs(xml, "set-backend-service"):
        if a.get("base-url"):
            host, note = resolve(a["base-url"], named_hosts)
            add("Backend", "URL in policy", host, note=note, auth=via_policy)
    if api.get("serviceUrl"):
        host, note = resolve(api["serviceUrl"], named_hosts)
        if not any(r["role"] == "Backend" and r["host"] == host for r in rows):
            default = "default URL; a policy can send calls elsewhere" if rows else ""
            add("Backend", "API service URL", host, note="; ".join(x for x in (note, default) if x), auth=via_policy)
    for call in POLICY_CALL.finditer(xml):
        for url in SET_URL.findall(call.group(0)):
            host, note = resolve(url, named_hosts)
            add("Called by policy", "send-request in policy", host, note=note)
    for source_api in sorted({t["api"] for t in api.get("tools") or [] if t.get("api")}):
        add("Backend", "MCP tools from a REST API", "", source_api, "same gateway; see the backends of this API")
    return rows


def _merge_logs(rows: list[dict], logs: list[dict]) -> list[dict]:
    """Attach traffic to the configured targets; add a row for each host only the logs know."""
    for x in logs:
        host, backend = (x.get("Host") or "").lower(), (x.get("BackendId") or "").lower()
        if not host:
            continue
        same = [r for r in rows if r["host"] == host and r["role"] == "Backend"] or [r for r in rows if r["host"] == host]
        row = next((r for r in same if r["target"].lower() == backend), same[0] if same else None)
        if row is None:
            # A single target with an unreadable host (named value, expression): the logs tell us the host.
            unread = [r for r in rows if r["role"] == "Backend" and not r["host"] and r["source"] != "MCP tools from a REST API"]
            if len(unread) == 1:
                row = unread[0]
                row["host"], row["note"] = host, "; ".join(x for x in (row["note"], "host taken from the logs") if x)
        if row is None:
            row = {
                "role": "Backend",
                "source": "Seen in logs only",
                "target": x.get("BackendId") or "",
                "host": host,
                "note": "",
                "auth": "",
            }
            rows.append(row)
        row["requests"] = row.get("requests", 0) + (x.get("requests") or 0)
        row["noAnswer"] = row.get("noAnswer", 0) + (x.get("noAnswer") or 0)
        row["errors5xx"] = row.get("errors5xx", 0) + (x.get("b5xx") or 0)
        row["r429"] = row.get("r429", 0) + (x.get("r429") or 0)
        row["p95Ms"] = max(row.get("p95Ms", 0), x.get("p95Ms") or 0)
        row["lastSeen"] = max(row.get("lastSeen", ""), x.get("lastSeen") or "")
    return rows


def run(instances: list, inventories: dict, configs: dict, usages: dict, estate: Estate, extra_hosts: dict | None = None) -> dict:
    gateways = {h: name for name, inv in inventories.items() for h in inv.get("gatewayHosts", [])}
    deployments: dict[str, list[str] | None] = {}
    out: list[dict] = []
    findings: list[dict] = []
    for inst in instances:
        cfg = configs.get(inst.name)
        if not cfg:
            continue
        backends = {b["name"]: b for b in cfg.get("backends", [])}
        named_hosts = {n["name"]: n.get("urlHost", "") for n in cfg.get("namedValues", [])}
        queries = (usages.get(inst.name) or {}).get("queries") or {}
        has_logs = "backends" in queries
        logs: dict[str, list[dict]] = {}
        for x in queries.get("backends") or []:
            logs.setdefault((x.get("ApiId") or "").lower(), []).append(x)
        api_calls = {(x.get("ApiId") or "").lower(): x.get("requests") or 0 for x in queries.get("topApis") or []}
        used_models: dict[str, list[str]] = {}
        for x in queries.get("modelsByApi") or []:
            name = x.get("DeploymentName") or x.get("ModelName")
            if name:
                used_models.setdefault((x.get("ApiId") or "").lower(), []).append(name)

        for api in cfg.get("apis", []):
            key = api["id"].lower()
            rows = _merge_logs(_api_targets(api, cfg, backends, named_hosts), logs.get(key, []))
            if not rows:
                note = "no backend found in configuration or logs; a policy may answer the call itself"
                rows = [{"role": "Backend", "source": "Not found", "target": "", "host": "", "note": note, "auth": ""}]
            calls = api_calls.get(key, 0)
            if calls and has_logs and not any(r.get("requests") for r in rows) and api["family"] != "mcp":
                own = f"{calls} calls reached this API but none reached a backend: API Management answered them (policy, cache or error)"
                first = next(r for r in rows if r["role"] == "Backend")
                first["note"] = own if first["source"] == "Not found" else "; ".join(x for x in (first["note"], own) if x)
            open_hosts = sorted({r["host"] for r in rows if r["role"] == "Backend" and r["host"] and not r["auth"]})
            # API Management passes the caller's token on by default, so only APIs without one are reported.
            if api["family"] == "rest" and open_hosts and caller_access(api, cfg)["auth"] not in ("entra", "basic", "custom"):
                findings.append(finding("SEC-033", inst, f"No sign-in found for calls to {', '.join(open_hosts[:3])}.", api["id"]))
            for r in rows:
                if r["source"] == "MCP tools from a REST API":
                    kind, label, res = "REST API on this gateway", "", {}
                else:
                    kind, label, res = describe_host(r["host"], estate, gateways, extra_hosts)
                models = None
                if res.get("id") and r["role"] == "Backend":
                    if res["id"] not in deployments:
                        deployments[res["id"]] = estate.deployments(res["id"])
                    models = deployments[res["id"]]
                is_main = r["role"] == "Backend"
                out.append(
                    {
                        "instance": inst.name,
                        "api": api["id"],
                        "family": api["family"],
                        **r,
                        "kind": kind,
                        "azureResource": label,
                        "modelsAvailable": models,
                        "modelsUsed": sorted(set(used_models.get(key, []))) if is_main else [],
                        "tools": [t["name"] for t in api.get("tools") or [] if not r["target"] or t.get("api") in ("", r["target"])]
                        if is_main and api["family"] == "mcp"
                        else [],
                        # The logs record the main backend only, not side calls made by policies or tools.
                        "requests": r.get("requests", 0 if has_logs and is_main and r["host"] else None),
                        "auth": r["auth"] or ("none found" if is_main and r["host"] else ""),
                    }
                )
    return {"data": {"backends": out, "notes": estate.notes}, "findings": findings}
