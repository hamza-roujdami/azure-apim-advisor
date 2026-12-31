"""Turn module JSON files into one assessment model: issues, consumers, APIs, backends and blind spots.

Reads only out/**.json. Makes no calls to Azure.
"""

from __future__ import annotations

import json
from pathlib import Path

from assess import tiers
from assess.modules.m02_config import caller_access
from assess.modules.m05_usage import MAX_ROWS
from assess.rules import SEVERITY_ORDER

AI_FAMILIES = {"proxiedModelApi", "unifiedModelApi", "mcp", "a2a"}
VERDICT_RANK = {"ok": 0, "check": 1, "workaround": 2, "blocker": 3}
FAMILY_LABEL = {
    "rest": "REST API",
    "proxiedModelApi": "Model API (proxied)",
    "unifiedModelApi": "Model API (unified)",
    "mcp": "MCP server",
    "a2a": "A2A agent",
}


UNKNOWN_CALLERS = "(unknown callers)"
SIGN_IN = {
    "entra": "token (Entra ID or JWT)",
    "subscriptionKey": "subscription key",
    "anonymous": "none found",
    "clientCertificate": "client certificate",
    "basic": "user name and password",
    "custom": "custom check in a policy",
    "networkOnly": "IP address or header only",
    "managedIdentity": "managed identity",
    "literalKey": "key written in the backend",
    "policyHeader": "key set in a policy",
    "none": "none found",
}


def sign_in(value: str) -> str:
    """Plain words for the sign-in codes used in the module files."""
    return SIGN_IN.get(value, value)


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
    backends = _load(out / "_all" / "09-backends.json")

    findings = [x for i in instances for m in i["modules"].values() for x in m.get("findings", [])]
    for glob in (drift, consumers, backends):
        if glob:
            findings += glob.get("findings", [])
    findings.sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 9), x["instance"], x["ruleId"], x["asset"]))

    model = {"run": run, "instances": instances, "drift": drift, "consumers": consumers, "backends": backends, "findings": findings}
    model["apis"] = api_rows(instances, findings, out, (consumers or {}).get("data") or {})
    model["flow"] = flow_rows(model)
    model["visibility"] = visibility_rows(model)
    model["blindSpots"] = blind_spots(model)
    model["issues"] = issue_rows(findings)
    model["consumerRows"] = consumer_rows(model)
    model["backendRows"] = backend_rows(model)
    return model


def mod(instance: dict, key: str) -> dict:
    """Module data, or {} when the module was skipped or failed."""
    m = instance["modules"].get(key) or {}
    return m.get("data") or {} if m.get("status") == "ok" else {}


def readable(instance: dict) -> bool:
    """False when the inventory or configuration is missing: no findings then means unknown, not healthy."""
    return all((instance["modules"].get(m) or {}).get("status") == "ok" for m in ("01-inventory", "02-config-export"))


def _global(model: dict, key: str) -> dict:
    return (model.get(key) or {}).get("data") or {}


def flow_rows(model: dict) -> list[dict]:
    """End to end: one row per consumer and API, with the backends behind that API."""
    cons, all_backends = _global(model, "consumers"), _global(model, "backends").get("backends", [])
    logged = {i["name"] for i in model["instances"] if "callers" in (mod(i, "05-usage").get("queries") or {})}
    rows = []
    for a in model["apis"]:
        key = (a["instance"], a["api"])
        mine = [b for b in all_backends if (b["instance"], b["api"]) == key and b["role"] == "Backend"]
        # An MCP server built from a REST API ends at the backend of that REST API.
        sources = {b["target"] for b in mine if b["source"] == "MCP tools from a REST API"}
        ends = [b for b in mine if b["source"] != "MCP tools from a REST API"] + [
            {**b, "through": b["api"]}
            for b in all_backends
            if b["instance"] == a["instance"] and b["api"] in sources and b["role"] == "Backend"
        ]
        end = {
            "instance": a["instance"],
            "environment": a["environment"],
            "api": a["api"],
            "familyLabel": a["familyLabel"],
            "backend": list(
                dict.fromkeys(
                    (b["host"] or b["target"] or b["note"]) + (f" (through {b['through']})" if b.get("through") else "") for b in ends
                )
            ),
            "backendKind": list(dict.fromkeys(b["kind"] for b in ends)),
            "azureResource": list(dict.fromkeys(b["azureResource"] for b in ends if b["azureResource"])),
            "uses": list(dict.fromkeys(x for b in mine for x in [*b["tools"], *(b["modelsUsed"] or b["modelsAvailable"] or [])])),
        }
        callers: dict[str, dict] = {}
        for t in cons.get("traffic", []):
            if (t["instance"], t["api"]) != key:
                continue
            c = callers.setdefault(
                t["caller"],
                {"identifiedBy": t["attributedTo"], "network": [], "requests": 0, "errors4xx": 0, "lastSeen": "", "status": "calls seen"},
            )
            c["requests"] += t["requests"]
            c["errors4xx"] += t["errors4xx"]
            c["lastSeen"] = max(c["lastSeen"], t["lastSeen"] or "")
            if t.get("network") and t["network"] not in c["network"]:
                c["network"].append(t["network"])
        configured = [c for c in cons.get("consumers", []) if c["instance"] == a["instance"] and a["api"] in c["apis"]]
        named = [c for c in configured if c["type"] != "Foundry connection"]
        for c in named or configured:
            if c["consumer"] in callers or c.get("via") == "client IP in gateway logs":
                continue
            status = "set up to call; calls not matched to it" if a["instance"] in logged else "set up to call; no logs to confirm"
            callers[c["consumer"]] = {"identifiedBy": c["type"], "network": [], "status": status}
        if not callers:
            status = "no calls seen" if a["instance"] in logged else "unknown: no gateway logs"
            callers["(none found)"] = {"identifiedBy": "", "network": [], "status": status}
        for name, c in sorted(callers.items(), key=lambda x: -(x[1].get("requests") or 0)):
            rows.append({"consumer": name, **c, **end})
    for c in cons.get("consumers", []):
        if "bypass" in c["flags"]:
            rows.append(
                {
                    "instance": "(none)",
                    "environment": "",
                    "consumer": c["consumer"],
                    "identifiedBy": c["type"],
                    "network": [],
                    "api": "",
                    "familyLabel": "",
                    "backend": [c["via"]],
                    "backendKind": [],
                    "azureResource": [],
                    "uses": [],
                    "status": "bypasses the gateway",
                }
            )
        elif c["instance"] and not c["apis"]:
            rows.append(
                {
                    "instance": c["instance"],
                    "environment": "",
                    "consumer": c["consumer"],
                    "identifiedBy": c["type"],
                    "network": [],
                    "api": "(not identified)",
                    "familyLabel": "",
                    "backend": [],
                    "backendKind": [],
                    "azureResource": [],
                    "uses": [],
                    "status": "set up to call; API not identified",
                }
            )
    # Real calls first, then what is only configured, then the APIs nobody calls.
    return sorted(rows, key=lambda r: (r["consumer"] == "(none found)", -(r.get("requests") or 0)))


def issue_rows(findings: list[dict]) -> list[dict]:
    """One row per issue: the same rule on many APIs or instances is one thing to decide and fix."""
    groups: dict[tuple, list[dict]] = {}
    for f in findings:
        if f["area"] != "Readiness":  # about a move, not about the health of the gateway
            groups.setdefault((f["ruleId"], f["recommendation"], f["fix"]), []).append(f)
    rows = []
    for items in groups.values():
        worst = min(items, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
        by_instance: dict[str, list[str]] = {}
        for f in items:
            by_instance.setdefault(f["instance"], []).append(f["asset"])
        where = [n + (f" ({len(a)}): {_some(sorted(a))}" if any(a) else "") for n, a in sorted(by_instance.items())]
        rows.append({**worst, "count": len(items), "where": where, "quickWin": any(f["quickWin"] for f in items)})
    return sorted(rows, key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), not r["quickWin"], -r["count"], r["ruleId"]))


def consumer_rows(model: dict) -> list[dict]:
    """One row per consumer and instance. Callers nobody can name share one row: an IP address is not a consumer."""
    known = {(c["instance"], c["consumer"]): c for c in _global(model, "consumers").get("consumers", [])}
    rows: dict[tuple, dict] = {}
    unknown: dict[str, set] = {}
    for x in model["flow"]:
        if x["consumer"] == "(none found)":
            continue
        if x["identifiedBy"] == "Unknown":
            unknown.setdefault(x["instance"], set()).add(x["consumer"])
            x = {**x, "consumer": UNKNOWN_CALLERS}
        k = known.get(("" if x["instance"] == "(none)" else x["instance"], x["consumer"]), {})
        r = rows.setdefault(
            (x["instance"], x["consumer"]),
            {
                "instance": x["instance"],
                "consumer": x["consumer"],
                "identifiedBy": x["identifiedBy"],
                "location": k.get("location", ""),
                "auth": k.get("auth") or ("subscription key" if x["identifiedBy"] == "Subscription key" else ""),
                "network": [],
                "apis": [],
                "requests": None,
                "errors4xx": None,
                "lastSeen": "",
                "status": x["status"],
            },
        )
        r["apis"] += [x["api"]] if x["api"] and x["api"] not in r["apis"] else []
        r["network"] += [n for n in x["network"] if n not in r["network"]]
        if x.get("requests") is not None:
            r["requests"] = (r["requests"] or 0) + x["requests"]
            r["errors4xx"] = (r["errors4xx"] or 0) + x["errors4xx"]
            r["lastSeen"] = max(r["lastSeen"], x["lastSeen"])
            r["status"] = "calls seen"
    for r in rows.values():
        if r["consumer"] == UNKNOWN_CALLERS:
            r["location"] = f"{len(unknown[r['instance']])} caller(s), listed in End to end"
    return sorted(rows.values(), key=lambda r: (r["instance"], -(r["requests"] or 0), r["consumer"]))


def backend_rows(model: dict) -> list[dict]:
    """One row per backend host and instance, with the APIs that use it."""
    rows: dict[tuple, dict] = {}
    for b in _global(model, "backends").get("backends", []):
        if b["source"] == "MCP tools from a REST API":  # the REST API has its own backend row
            continue
        r = rows.setdefault(
            (b["instance"], b["host"], b["role"]),
            {
                "instance": b["instance"],
                "host": b["host"] or "(address not known)",
                "kind": b["kind"],
                "azureResource": b["azureResource"],
                "role": b["role"],
                "apis": [],
                "auth": [],
                "models": [],
                "requests": None,
                "noAnswer": None,
                "errors5xx": None,
                "r429": None,
                "p95Ms": None,
            },
        )
        for key, values in (("apis", [b["api"]]), ("auth", [b["auth"]]), ("models", b["modelsUsed"] or b["modelsAvailable"] or [])):
            r[key] += [v for v in values if v and v not in r[key]]
        for key in ("requests", "noAnswer", "errors5xx", "r429"):
            if b.get(key) is not None:
                r[key] = (r[key] or 0) + b[key]
        if b.get("p95Ms") is not None:
            r["p95Ms"] = max(r["p95Ms"] or 0, b["p95Ms"])
    return sorted(rows.values(), key=lambda r: (r["instance"], -(r["requests"] or 0), r["host"]))


def visibility_rows(model: dict) -> list[dict]:
    """How complete the end-to-end view is, per instance."""
    traffic = _global(model, "consumers").get("traffic", [])
    backends = _global(model, "backends").get("backends", [])
    rows = []
    for i in model["instances"]:
        name = i["name"]
        apis = [a for a in model["apis"] if a["instance"] == name]
        with_caller = {r["api"] for r in model["flow"] if r["instance"] == name and r["consumer"] != "(none found)"}
        with_backend = {b["api"] for b in backends if b["instance"] == name and b["role"] == "Backend" and (b["host"] or b["target"])}
        calls = [t for t in traffic if t["instance"] == name]
        total = sum(t["requests"] for t in calls)

        def share(test, calls=calls, total=total):
            return round(100 * sum(t["requests"] for t in calls if test(t)) / total) if total else None

        rows.append(
            {
                "instance": name,
                "apis": len(apis),
                "apisWithCaller": len(with_caller),
                "apisWithBackend": len(with_backend),
                "windowDays": mod(i, "05-usage").get("windowDays"),
                "calls": total if calls else None,
                "appPercent": share(lambda t: t["attributedTo"] not in ("Unknown", "Subscription key") or t.get("appKnown")),
                "keyPercent": share(lambda t: t["attributedTo"] == "Subscription key" and not t.get("appKnown")),
                "unknownPercent": share(lambda t: t["attributedTo"] == "Unknown"),
            }
        )
    return rows


def blind_spots(model: dict) -> list[tuple[str, str, str]]:
    """What this run could not see, and how to close each gap: (instance, gap, what to do)."""
    traffic = _global(model, "consumers").get("traffic", [])
    backends = _global(model, "backends").get("backends", [])
    out = []
    for i in model["instances"]:
        name = i["name"]
        queries = mod(i, "05-usage").get("queries") or {}
        cfg = mod(i, "02-config-export")
        if tiers.family(mod(i, "01-inventory").get("sku")) == "consumption":
            out.append(
                (
                    name,
                    "The Consumption tier cannot send request logs to Log Analytics, so real callers and backend traffic are unknown.",
                    "Look at the requests in Application Insights. This tool does not read them yet.",
                )
            )
        elif "callers" not in queries:
            out.append(
                (
                    name,
                    "No gateway logs, so real callers and backend traffic are unknown.",
                    "Send GatewayLogs to Log Analytics in resource-specific tables, wait for normal traffic, then run again.",
                )
            )
        elif len(queries["callers"]) >= MAX_ROWS:
            out.append(
                (
                    name,
                    f"More than {MAX_ROWS} caller combinations: only the busiest are listed.",
                    "Shorten usageWindowDays, or review the rest in Log Analytics.",
                )
            )
        tls = queries.get("tlsVersions") or []
        if tls and not any(x.get("ClientTlsVersion") for x in tls):
            out.append(
                (
                    name,
                    "The gateway logs don't say which TLS version callers use.",
                    "Before you turn off old TLS versions, ask the API owners or test with the main callers.",
                )
            )
        calls = [t for t in traffic if t["instance"] == name]
        unknown = [t for t in calls if t["attributedTo"] == "Unknown"]
        if unknown:
            apis = sorted({t["api"] for t in unknown})
            out.append(
                (
                    name,
                    f"{sum(t['requests'] for t in unknown)} calls have no known caller, on: {_some(apis)}.",
                    "Ask the API owners who calls these, then require a subscription key or a Microsoft Entra token.",
                )
            )
        by_key = sorted({t["subscription"] for t in calls if t["attributedTo"] == "Subscription key" and not t.get("appKnown")})
        if by_key:
            out.append(
                (
                    name,
                    f"{len(by_key)} subscription key(s) name a key, not an app: {_some(by_key)}.",
                    "Ask the owner of each key which apps use it. One key can be shared by several apps.",
                )
            )
        hops = sorted({t["network"] for t in calls if t.get("viaHop")})
        if hops:
            out.append(
                (
                    name,
                    f"Calls arrive through {_some(hops)}, which hides the original client IP.",
                    "Check the access logs of that resource for the original callers.",
                )
            )
        no_api = (queries.get("noApi") or [{}])[0]
        if no_api.get("requests"):
            out.append(
                (
                    name,
                    f"{no_api['requests']} calls from {no_api.get('callers')} address(es) matched no API. They are not in the End to end sheet.",
                    "Usually wrong URLs or internet scanning. If you don't expect them, consider a web application firewall in front.",
                )
            )
        if cfg.get("workspacesNotRead"):
            out.append(
                (
                    name,
                    f"Workspace(s) not readable: {_some(cfg['workspacesNotRead'])}.",
                    "Grant Reader on the instance, then run again.",
                )
            )
        if len(cfg.get("workspaces") or []) > len(cfg.get("workspacesNotRead") or []):
            out.append(
                (
                    name,
                    "Workspaces are included, but calls through a separate workspace gateway may be missing from these logs.",
                    "Ask the workspace owners where that gateway sends its logs.",
                )
            )
        not_read = mod(i, "01-inventory").get("notRead") or []
        if not_read:
            out.append((name, f"Not readable: {_some(not_read)}.", "Grant Reader on the subscription (docs/access.md), then run again."))
        if cfg.get("selfHostedGateways"):
            out.append(
                (
                    name,
                    f"{len(cfg['selfHostedGateways'])} self-hosted gateway(s): their calls may be missing from the cloud logs.",
                    "Check that these gateways send logs to the same workspace.",
                )
            )
        mine = [b for b in backends if b["instance"] == name and b["role"] == "Backend"]
        no_host = sorted({b["api"] for b in mine if not b["host"] and b["source"] != "MCP tools from a REST API"})
        if no_host:
            out.append(
                (
                    name,
                    f"Backend address not known for: {_some(no_host)}.",
                    "A policy sets it or answers the call itself. Ask the API owner.",
                )
            )
        no_tools = sorted({b["api"] for b in mine if b["family"] == "mcp" and not b["tools"]})
        if no_tools:
            out.append(
                (
                    name,
                    f"Tool names not known for MCP server(s): {_some(no_tools)}.",
                    "API Management does not hold the tools of an external MCP server. Ask its owner, or list the tools with an MCP client.",
                )
            )
        outside = sorted(
            {
                b["host"]
                for b in mine
                if b["host"] and b["kind"] in ("Custom or external host", "Internal host", "Private IP") and not b["azureResource"]
            }
        )
        if outside:
            out.append(
                (
                    name,
                    f"Owner not known for backend(s): {_some(outside)}.",
                    "Ask who runs them. If they are in another Azure subscription, add it to consumerSubscriptions and run again.",
                )
            )
    if (model.get("backends") or {}).get("status") != "ok":
        out.append(("(all)", "Backends were not collected in this run.", "Run again with all modules."))
    notes = dict.fromkeys(_global(model, "consumers").get("notes", []) + _global(model, "backends").get("notes", []))
    out += [("(all)", n, "Grant the role listed in docs/access.md, then run again.") for n in notes]
    out.append(
        (
            "(all)",
            "Apps on App Service, Functions, VMs and AKS are matched by IP address only, because their settings are not read.",
            "Confirm every match marked likely with the app owner.",
        )
    )
    return out


def _some(items: list[str], limit: int = 8) -> str:
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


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
        traffic = {r.get("ApiId"): r for r in (usage.get("queries") or {}).get("topApis", [])}
        logged = bool((usage.get("queries") or {}).get("topApis"))
        on_v2 = tiers.family(mod(inst, "01-inventory").get("sku")) == "v2"
        for a in cfg.get("apis", []):
            api_findings = [f for f in findings if f["instance"] == inst["name"] and f["asset"] == a["id"]]
            highs = [f for f in api_findings if f["severity"] == "high"]
            pv2 = "blocker" if a["id"] in on_shgw else base_verdict
            unused = logged and a["id"] not in traffic
            if unused:
                wave = "confirm or retire"
            elif on_v2:
                wave = "already on v2"
            elif pv2 == "blocker":
                wave = "stay on current tier"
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
            seen = traffic.get(a["id"], {})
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
                    "callerAuth": sign_in(r.get("callerAuth") or caller_access(a, cfg)["auth"]),
                    "backendAuth": sign_in(r.get("backendAuth", "")),
                    "requests": seen.get("requests", 0 if logged else None),
                    "errors5xx": seen.get("e5xx"),
                    "r429": seen.get("r429"),
                    "p95Ms": seen.get("p95Ms"),
                    "consumers": ", ".join(who),
                    "findings": len(api_findings),
                    "highFindings": len(highs),
                    "v2Verdict": "already on v2" if on_v2 else pv2,
                    "wave": wave,
                    "prerequisites": "; ".join(dict.fromkeys(prereq)),
                    "aigw": fit or {},
                    "migrateApimView": msft.get(a["id"], "") if msft else "",
                }
            )
    return rows
