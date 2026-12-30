"""08 Consumers: who calls the gateway, and how.

Sources, all read-only:
- Foundry: project connections that target a gateway host (ARM GET; credentials are never read),
  and agent definitions (data-plane GET) whose model, MCP tools or environment reference the gateway.
- Container Apps whose environment variables reference a gateway host. Values are inspected in
  memory to find the host and are never written; only variable names are kept.
- Gateway logs: callers per API by subscription key and client IP, matched to known apps, then to
  the Azure resource or subnet that owns the IP (VMs, AKS, App Service, Application Gateway...).
"""

from __future__ import annotations

import re
from types import SimpleNamespace

from assess.azure import AccessError, ReadOnlyAzure
from assess.estate import Estate
from assess.rules import finding

COG_API = "2025-06-01"
ACA_API = "2024-03-01"
FOUNDRY_DATA = "https://ai.azure.com"
KEY_NAME = re.compile(r"(KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)", re.IGNORECASE)


def _soft_list(az, path, version):
    try:
        return az.list(path, version)
    except AccessError:
        return None


def _host(url: str) -> str:
    m = re.match(r"^[a-z]+://([^/:]+)", (url or "").strip(), re.IGNORECASE)
    return (m.group(1) if m else "").lower()


def _path(url: str) -> str:
    m = re.match(r"^[a-z]+://[^/]+(/[^?#]*)?", (url or "").strip(), re.IGNORECASE)
    return ((m.group(1) if m else "") or "").strip("/")


def match_api(url_path: str, apis: list[dict]) -> str:
    """Longest API path that prefixes the URL path."""
    best = ""
    best_id = ""
    for a in apis:
        p = (a.get("path") or "").strip("/")
        if p and (url_path == p or url_path.startswith(p + "/")) and len(p) > len(best):
            best, best_id = p, a["id"]
    return best_id


class Gateways:
    """Host -> instance lookup across all assessed instances."""

    def __init__(self, inventories: dict[str, dict], configs: dict[str, dict]):
        self.by_host: dict[str, str] = {}
        for name, inv in inventories.items():
            for h in inv.get("gatewayHosts", []):
                self.by_host[h] = name
        self.configs = configs

    def resolve(self, url: str) -> tuple[str, str]:
        """URL -> (instance, api id). Empty strings when the URL is not a gateway URL."""
        inst = self.by_host.get(_host(url), "")
        if not inst:
            return "", ""
        return inst, match_api(_path(url), (self.configs.get(inst) or {}).get("apis", []))

    def resolve_in(self, text: str) -> tuple[str, str]:
        """First gateway URL inside free text -> (instance, api id)."""
        for url in re.findall(r"https?://[^\s,;\"']+", text or ""):
            inst, api = self.resolve(url)
            if inst:
                return inst, api
        return "", ""

    def mentioned(self, text: str) -> str:
        t = (text or "").lower()
        for h, inst in self.by_host.items():
            if h in t:
                return inst
        return ""


def _foundry(az: ReadOnlyAzure, sub: str, gw: Gateways, notes: list[str]) -> list[dict]:
    rows: list[dict] = []
    accounts = _soft_list(az, f"/subscriptions/{sub}/providers/Microsoft.CognitiveServices/accounts", COG_API)
    if accounts is None:
        notes.append(f"Foundry accounts not readable in subscription {sub[:8]}…")
        return rows
    for acct in accounts:
        if acct.get("kind") not in ("AIServices", "OpenAI"):
            continue
        aid = acct["id"]
        own_hosts = {_host(v) for v in ((acct.get("properties") or {}).get("endpoints") or {}).values() if isinstance(v, str)}
        projects = _soft_list(az, f"{aid}/projects", COG_API) or []
        for proj in projects:
            pname = proj["name"].split("/")[-1]
            where = f"{acct['name']}/{pname}"
            conns = {}
            for c in _soft_list(az, f"{aid}/projects/{pname}/connections", COG_API) or []:
                cp = c.get("properties") or {}
                cname = c["name"].split("/")[-1]
                inst, api = gw.resolve(cp.get("target", ""))
                conns[cname] = {"instance": inst, "api": api, "authType": cp.get("authType", "")}
                if inst:
                    rows.append(
                        {
                            "consumer": cname,
                            "type": "Foundry connection",
                            "location": where,
                            "instance": inst,
                            "apis": [api] if api else [],
                            "auth": cp.get("authType", ""),
                            "via": f"{cp.get('category', '')} connection",
                            "evidence": f"Connection target is the gateway ({_host(cp.get('target', ''))}/{_path(cp.get('target', ''))}).",
                            "flags": ["keyAuth"] if cp.get("authType") == "ApiKey" else [],
                        }
                    )
            endpoint = (((proj.get("properties") or {}).get("endpoints")) or {}).get("AI Foundry API", "")
            if not endpoint:
                continue
            try:
                listing = az.get_data(f"{endpoint.rstrip('/')}/agents?api-version=v1", FOUNDRY_DATA)
            except AccessError as e:
                notes.append(f"Agents in {where} not readable ({e.status}); grant Foundry User to list them.")
                continue
            for ag in listing.get("data", []):
                rows += _agent_rows(ag, where, conns, own_hosts, gw)
    return rows


def _agent_rows(ag: dict, where: str, conns: dict, own_hosts: set[str], gw: Gateways) -> list[dict]:
    d = ((ag.get("versions") or {}).get("latest") or {}).get("definition") or ag.get("definition") or {}
    kind = d.get("kind", "prompt")
    name = ag.get("name") or ag.get("id", "")
    label = {"prompt": "Foundry prompt agent", "hosted": "Foundry hosted agent"}.get(kind, f"Foundry {kind} agent")
    uses: list[tuple[str, str, str]] = []  # (instance, api, via)
    bypass: list[str] = []
    model = d.get("model") or ""
    if "/" in model and model.split("/", 1)[0] in conns:
        c = conns[model.split("/", 1)[0]]
        if c["instance"]:
            uses.append((c["instance"], c["api"], f"model via connection {model.split('/', 1)[0]} ({c['authType']})"))
        else:
            bypass.append(f"model {model} through a non-gateway connection")
    elif model:
        bypass.append(f"model '{model}' called directly from the project, not through the gateway")
    for t in d.get("tools") or []:
        if t.get("type") != "mcp":
            continue
        url = t.get("server_url", "")
        conn = (t.get("project_connection_id") or "").split("/")[-1]
        inst, api = gw.resolve(url)
        if not inst and conn in conns and conns[conn]["instance"]:
            inst, api = conns[conn]["instance"], conns[conn]["api"]
        if inst:
            uses.append((inst, api, f"MCP tool {t.get('server_label', '')}"))
        elif url:
            bypass.append(f"MCP tool {t.get('server_label', '')} at {_host(url)}, not through the gateway")
    for k, v in (d.get("environment_variables") or {}).items():
        v = str(v)
        conn = v.split("/", 1)[0] if "/" in v and "://" not in v else ""
        if conn in conns and conns[conn]["instance"]:
            c = conns[conn]
            uses.append((c["instance"], c["api"], f"model via connection {conn} ({c['authType']}) in {k}"))
            continue
        inst = gw.mentioned(v)
        if inst:
            uses.append((inst, gw.resolve_in(v)[1], f"environment variable {k}"))
    rows = []
    for inst in sorted({u[0] for u in uses}):
        mine = [u for u in uses if u[0] == inst]
        rows.append(
            {
                "consumer": name,
                "type": label,
                "location": where,
                "instance": inst,
                "apis": sorted({u[1] for u in mine if u[1]}),
                "auth": "connection" if any("connection" in u[2] for u in mine) else ("agent identity" if kind == "hosted" else ""),
                "via": "; ".join(u[2] for u in mine),
                "evidence": f"{label} definition references the gateway.",
                "flags": [],
            }
        )
    if bypass:
        rows.append(
            {
                "consumer": name,
                "type": label,
                "location": where,
                "instance": "",
                "apis": [],
                "auth": "",
                "via": "; ".join(bypass),
                "evidence": "Agent reaches AI resources without going through any assessed gateway.",
                "flags": ["bypass"],
            }
        )
    return rows


def _container_apps(az: ReadOnlyAzure, sub: str, gw: Gateways, notes: list[str]) -> tuple[list[dict], dict[str, str]]:
    rows: list[dict] = []
    ip_map: dict[str, str] = {}
    apps = _soft_list(az, f"/subscriptions/{sub}/providers/Microsoft.App/containerApps", ACA_API)
    if apps is None:
        notes.append(f"Container Apps not readable in subscription {sub[:8]}…")
        return rows, ip_map
    for app in apps:
        props = app.get("properties") or {}
        name = app["name"]
        for ip in props.get("outboundIpAddresses") or []:
            ip_map[ip] = name
        refs: dict[str, list[str]] = {}
        app_apis: dict[str, set[str]] = {}
        plain_keys: list[str] = []
        for c in ((props.get("template") or {}).get("containers")) or []:
            for e in c.get("env") or []:
                val = e.get("value")
                if val is None:
                    continue  # secretRef: value not visible, good practice
                inst = gw.mentioned(val)
                if inst:
                    refs.setdefault(inst, []).append(e.get("name", ""))
                    for url in re.findall(r"https?://[^\s,;\"']+", val):
                        i2, api = gw.resolve(url)
                        if i2 and api:
                            app_apis.setdefault(i2, set()).add(api)
                if KEY_NAME.search(e.get("name", "")) and val:
                    plain_keys.append(e.get("name", ""))
        for inst, names in refs.items():
            rows.append(
                {
                    "consumer": name,
                    "type": "Container App",
                    "location": app["id"].split("/")[4],
                    "instance": inst,
                    "apis": sorted(app_apis.get(inst, set())),
                    "auth": "subscription key"
                    if plain_keys
                    else ("managed identity" if (app.get("identity") or {}).get("type", "None") != "None" else ""),
                    "via": "environment variable " + ", ".join(names),
                    "evidence": "Container environment references the gateway host (value not stored).",
                    "flags": ["plainKey:" + ",".join(plain_keys)] if plain_keys else [],
                    "outboundIps": props.get("outboundIpAddresses") or [],
                }
            )
    return rows, ip_map


def run(az: ReadOnlyAzure, instances: list, inventories: dict, configs: dict, usages: dict, estate: Estate, extra_subscriptions=()) -> dict:
    gw = Gateways(inventories, configs)
    notes: list[str] = []
    subs = sorted({i.subscription_id for i in instances} | set(extra_subscriptions or []))
    consumers: list[dict] = []
    ip_map: dict[str, str] = {}
    for sub in subs:
        consumers += _foundry(az, sub, gw, notes)
        aca, ips = _container_apps(az, sub, gw, notes)
        consumers += aca
        ip_map.update(ips)

    # Logs: attribute callers per instance and API.
    by_inst = {i.name: i for i in instances}
    traffic: list[dict] = []
    for name, u in usages.items():
        subs_meta = {s.get("logId") or s["id"]: s for s in reversed((configs.get(name) or {}).get("subscriptions", []))}
        for r in (u.get("queries") or {}).get("callers", []):
            sid = r.get("ApimSubscriptionId") or ""
            ip = r.get("CallerIpAddress") or ""
            sub_name = (subs_meta.get(sid) or {}).get("name", sid)
            who = f"subscription {sub_name}" if sid else f"unattributed ({ip})"
            traffic.append(
                {
                    "instance": name,
                    "api": r.get("ApiId", ""),
                    "caller": who,
                    "subscription": sub_name,
                    "callerIp": ip,
                    "requests": r.get("requests", 0),
                    "errors4xx": r.get("r4xx", 0),
                    "lastSeen": r.get("lastSeen", ""),
                    "attributedTo": "Subscription key" if sid else "Unknown",
                    "network": "",
                    "viaHop": False,
                    "appKnown": False,
                }
            )
    for c in consumers:
        if c["type"] == "Container App":
            keyed = c["auth"] == "subscription key"
            hits = [
                t
                for t in traffic
                if t["instance"] == c["instance"]
                and t["callerIp"] in c.get("outboundIps", [])
                and (not c["apis"] or t["api"] in c["apis"])
                and bool(t["subscription"]) == keyed
            ]
            c["requests"] = sum(t["requests"] for t in hits)
            for t in hits:
                t["caller"], t["attributedTo"] = c["consumer"], "Container App"
    consumers += _from_network(traffic, estate)

    findings = _findings(instances, by_inst, consumers, traffic, configs, usages)
    return {"data": {"consumers": consumers, "traffic": traffic, "notes": notes}, "findings": findings}


def _from_network(traffic: list[dict], estate: Estate) -> list[dict]:
    """Name the Azure resource behind each client IP. Workloads become consumers; gateways and proxies do not."""
    found: dict[tuple, dict] = {}
    for t in traffic:
        if t["callerIp"] in ("127.0.0.1", "::1"):
            t["network"] = "This gateway (an MCP server calling its REST API)"
            continue
        if t["attributedTo"] == "Container App":
            continue  # already named from its settings; the IP is shared
        seen = estate.attribute(t["callerIp"])
        if not seen:
            continue
        t["network"] = seen["label"] + ("" if seen["exact"] else " (likely)")
        t["viaHop"] = seen["hop"]
        if seen["hop"]:
            continue
        workloads = [o for o in seen["owners"] if o["type"] != "Subnet"]
        kinds = sorted({o["type"] for o in workloads})
        name = ", ".join(o["name"] for o in workloads[:3]) + (f" and {len(workloads) - 3} more" if len(workloads) > 3 else "")
        # A shared outbound IP or subnet only suggests the app, so the caller itself keeps its log name.
        t["appKnown"] = seen["exact"]
        if seen["exact"] and t["attributedTo"] == "Unknown":
            t["caller"], t["attributedTo"] = name, kinds[0]
        keyed = bool(t["subscription"])
        row = found.setdefault(
            (t["instance"], name, keyed),
            {
                "consumer": name,
                "type": " or ".join(kinds),
                "location": ", ".join(sorted({o["resourceGroup"] for o in workloads})),
                "instance": t["instance"],
                "apis": [],
                "auth": "subscription key" if keyed else "",
                "via": "client IP in gateway logs",
                "evidence": "This resource owns the client IP."
                if seen["exact"]
                else "Likely match: the client IP is a shared outbound IP or in this resource's subnet. Confirm with the owner.",
                "confidence": "confirmed" if seen["exact"] else "likely",
                "flags": [],
                "requests": 0,
            },
        )
        row["requests"] += t["requests"]
        if t["api"] not in row["apis"]:
            row["apis"].append(t["api"])
    return list(found.values())


def _findings(instances, by_inst, consumers, traffic, configs, usages) -> list[dict]:
    f = []
    fallback = instances[0]
    for c in consumers:
        inst = by_inst.get(c["instance"], fallback)
        asset = f"{c['type']}: {c['consumer']}"
        if "keyAuth" in c["flags"]:
            f.append(
                finding(
                    "CON-001", inst, f"Connection {c['consumer']} in {c['location']} authenticates to the gateway with an API key.", asset
                )
            )
        if "bypass" in c["flags"]:
            # The agent uses no gateway, so no instance should carry this finding.
            nowhere = SimpleNamespace(name="(no gateway)", environment="")
            f.append(finding("CON-002", nowhere, f"{c['consumer']} in {c['location']}: {c['via']}.", asset))
        for fl in c["flags"]:
            if fl.startswith("plainKey:"):
                f.append(
                    finding(
                        "CON-003", inst, f"Plain environment variable(s) {fl.split(':', 1)[1]} hold a credential (value not kept).", asset
                    )
                )
    for name, u in usages.items():
        inst = by_inst[name]
        if "callers" not in (u.get("queries") or {}):
            continue
        cfg = configs.get(name) or {}
        seen_subs = {t["subscription"] for t in traffic if t["instance"] == name}
        for s in cfg.get("subscriptions", []):
            if s["state"] == "active" and not s["builtIn"] and s["name"] not in seen_subs and s["id"] not in seen_subs:
                scope = "all APIs" if s["scopeLevel"] == "allApis" else f"{s['scopeLevel']} {s['scopeTarget']}"
                f.append(
                    finding("CON-004", inst, f"Key '{s['name']}' for {scope}: no calls in the last {u.get('windowDays')} days.", s["id"])
                )
        logged = {t["api"] for t in traffic if t["instance"] == name}
        if logged:
            for a in cfg.get("apis", []):
                if a["id"] not in logged:
                    f.append(finding("CON-005", inst, f"No logged calls in the last {u.get('windowDays')} days.", a["id"]))
        unknown = [t for t in traffic if t["instance"] == name and t["attributedTo"] == "Unknown"]
        if unknown:
            total = sum(t["requests"] for t in unknown)
            ips = sorted({t["callerIp"] for t in unknown})
            f.append(
                finding("CON-006", inst, f"{total} calls without a subscription key from {len(ips)} unmatched IP(s): {', '.join(ips[:5])}.")
            )
    return f
