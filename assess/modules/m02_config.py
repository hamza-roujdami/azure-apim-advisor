"""02 Configuration export and workload classification.

Reads APIs, operations, policies, products, subscriptions (metadata only), backends,
named values (metadata only), fragments, loggers, diagnostics, gateways and workspaces.
Secret values are never requested; literal credentials found in policies are redacted.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from assess import policy as pol
from assess.azure import AccessError, ReadOnlyAzure
from assess.redact import looks_like_secret, redact_url, redact_xml, summarize_credentials

APIM_API = "2024-05-01"
APIM_PREVIEW = "2025-09-01-preview"  # needed to see MCP / A2A API types; falls back if unsupported

PROVIDER_HOSTS = [
    (".openai.azure.com", "Azure OpenAI"),
    (".services.ai.azure.com", "Microsoft Foundry"),
    (".cognitiveservices.azure.com", "Microsoft Foundry"),
    (".models.ai.azure.com", "Microsoft Foundry"),
    ("inference.ai.azure.com", "Microsoft Foundry"),
    ("api.openai.com", "OpenAI"),
    ("api.anthropic.com", "Anthropic"),
    ("bedrock-runtime", "AWS Bedrock"),
    ("generativelanguage.googleapis.com", "Google Gemini"),
    ("aiplatform.googleapis.com", "Google Vertex AI"),
    ("api.mistral.ai", "Mistral"),
    ("api.cohere", "Cohere"),
    ("api.groq.com", "Groq"),
    ("api.deepseek.com", "DeepSeek"),
    ("api.x.ai", "xAI"),
    ("core42.ai", "Core42"),
]
INFERENCE_ROUTES = re.compile(
    r"(chat/completions|/completions|/embeddings|/responses|/v1/messages|:generatecontent|/deployments/|/models/|/images/generations|/audio/)",
    re.IGNORECASE,
)
AI_NAMES = re.compile(r"(openai|llm|gpt|model|inference|foundry|chat|embedding|anthropic|claude|gemini|mistral)", re.IGNORECASE)


def host_of(url: str) -> str:
    # Skips "user:password@" so a credential can never be taken for the host.
    m = re.match(r"^[a-z]+://(?:[^/@]*@)?([^/:?#]+)", url or "", re.IGNORECASE)
    return (m.group(1) if m else "").lower()


def provider_for(url: str, extra_hosts: dict[str, str] | None = None) -> str:
    host = host_of(url)
    for needle, name in (extra_hosts or {}).items():
        if needle.lower() in host:
            return name
    for needle, name in PROVIDER_HOSTS:
        if needle in host:
            return name
    return ""


def _policy(az: ReadOnlyAzure, path: str) -> str:
    try:
        res = az.get(f"{path}/policies/policy", APIM_API, {"format": "rawxml"})
        return (res.get("properties") or {}).get("value", "") or ""
    except AccessError as e:
        if e.status == 404:
            return ""
        raise


def _soft_list(az, path, version=APIM_API):
    try:
        return az.list(path, version)
    except AccessError:
        return None


def _tool(t: dict) -> dict:
    m = re.search(r"/apis/([^/]+)/operations/([^/]+)", t.get("operationId") or "", re.IGNORECASE)
    api, operation = m.groups() if m else ("", "")
    return {"name": t.get("name") or operation, "api": api.split(";")[0], "operation": operation}


def _collect(az: ReadOnlyAzure, rid: str, inst, workspace: str = "") -> dict:
    """APIs, policies, backends and keys at service level, or inside one workspace.

    Names inside a workspace become "[workspace] name", because they can repeat names used elsewhere.
    """
    policies: dict[str, str] = {}
    redactions: list[dict] = []

    def named(name: str) -> str:
        return f"[{workspace}] {name}" if workspace else name

    def qualify(text: str) -> str:
        """Make references inside a workspace point to the renamed objects."""
        if not workspace or not text:
            return text
        text = re.sub(r'\b((?:embeddings-)?backend-id|fragment-id)="([^"@{]+)"', lambda m: f'{m.group(1)}="{named(m.group(2))}"', text)
        return re.sub(r"\{\{\s*([^{}]+?)\s*\}\}", lambda m: "{{" + named(m.group(1)) + "}}", text)

    def keep_policy(key: str, xml: str):
        if not xml:
            return
        clean, n = redact_xml(xml)
        policies[key] = qualify(pol.strip_comments(clean))
        if n:
            redactions.append({"scope": key, "literals": n})

    keep_policy(f"workspace:{workspace}" if workspace else "global", _policy(az, rid))

    # Fragments
    fragments = {}
    for fr in _soft_list(az, f"{rid}/policyFragments") or []:
        try:
            full = az.get(f"{rid}/policyFragments/{fr['name']}", APIM_API, {"format": "rawxml"})
            xml = (full.get("properties") or {}).get("value", "")
        except AccessError:
            xml = ""
        fragments[named(fr["name"])] = qualify(pol.strip_comments(xml))
        keep_policy(f"fragment:{named(fr['name'])}", xml)

    # Backends
    backends = {}
    for b in _soft_list(az, f"{rid}/backends", APIM_PREVIEW) or _soft_list(az, f"{rid}/backends") or []:
        bp = b.get("properties", {})
        pool = (bp.get("pool") or {}).get("services") or []
        backends[named(b["name"])] = {
            "name": named(b["name"]),
            "type": bp.get("type") or ("Pool" if pool else "Single"),
            "url": qualify(redact_url(bp.get("url") or "")[0]),
            "urlCredential": bool(redact_url(bp.get("url") or "")[1]),
            "host": host_of(bp.get("url") or ""),
            "resourceId": bool(bp.get("resourceId")),
            "poolMembers": [named(s.get("id", "").split("/")[-1]) for s in pool],
            "circuitBreaker": bool((bp.get("circuitBreaker") or {}).get("rules")),
            "credentials": summarize_credentials(bp.get("credentials")),
            "tlsValidation": (bp.get("tls") or {}).get("validateCertificateChain", True)
            and (bp.get("tls") or {}).get("validateCertificateName", True),
        }

    # Named values: metadata only. Values of non-secret entries are inspected in memory and dropped.
    named_values = []
    bare_values: dict[str, str] = {}  # in memory only; see the host lookup below
    for nv in _soft_list(az, f"{rid}/namedValues") or []:
        p = nv.get("properties", {})
        if not p.get("secret"):
            bare_values[named(p.get("displayName") or nv["name"])] = p.get("value") or ""
        named_values.append(
            {
                "name": named(p.get("displayName") or nv["name"]),
                "systemManaged": (p.get("displayName") or nv["name"]).startswith("Logger-Credentials"),
                "secret": bool(p.get("secret")),
                "keyVault": bool((p.get("keyVault") or {}).get("secretIdentifier")),
                "keyVaultStatus": ((p.get("keyVault") or {}).get("lastStatus") or {}).get("code", ""),
                "urlHost": "" if p.get("secret") else host_of(p.get("value") or ""),
                "plainValueLooksLikeSecret": (not p.get("secret")) and looks_like_secret(p.get("value")),
            }
        )

    # APIs (current revisions only)
    api_version_used = APIM_PREVIEW
    raw_apis = _soft_list(az, f"{rid}/apis", APIM_PREVIEW)
    if raw_apis is None:
        api_version_used = APIM_API
        raw_apis = az.list(f"{rid}/apis", APIM_API)

    def collect_api(a: dict) -> tuple[dict, list[tuple[str, str]]] | None:
        p = a.get("properties", {})
        if p.get("isCurrent") is False:
            return None
        api_id, name = a["name"], named(a["name"])
        found = [(f"api:{name}", _policy(az, f"{rid}/apis/{api_id}"))]
        ops = []
        for o in _soft_list(az, f"{rid}/apis/{api_id}/operations") or []:
            op = o.get("properties", {})
            ops.append({"name": o["name"], "method": op.get("method"), "urlTemplate": op.get("urlTemplate")})
            found.append((f"op:{name}/{o['name']}", _policy(az, f"{rid}/apis/{api_id}/operations/{o['name']}")))
        diags = []
        for d in _soft_list(az, f"{rid}/apis/{api_id}/diagnostics") or []:
            dp = d.get("properties", {})
            llm = dp.get("largeLanguageModel") or {}
            diags.append(
                {
                    "name": d["name"],
                    "frontendResponseBodyBytes": (((dp.get("frontend") or {}).get("response") or {}).get("body") or {}).get("bytes", 0)
                    or 0,
                    "llmLogs": (llm.get("logs") or "").lower() == "enabled",
                    "llmMessages": bool((llm.get("requests") or {}).get("messages")) or bool((llm.get("responses") or {}).get("messages")),
                }
            )
        api = {
            "id": name,
            "name": p.get("displayName") or api_id,
            "workspace": workspace,
            "path": p.get("path", ""),
            "type": (p.get("type") or p.get("apiType") or "http").lower(),
            "serviceUrl": qualify(redact_url(p.get("serviceUrl") or "")[0]),
            "serviceUrlCredential": bool(redact_url(p.get("serviceUrl") or "")[1]),
            "subscriptionRequired": p.get("subscriptionRequired", True),
            "protocols": p.get("protocols") or [],
            "version": p.get("apiVersion") or "",
            "versioned": bool(p.get("apiVersionSetId")),
            "mcpBackendId": named(p["backendId"].split("/")[-1]) if p.get("backendId") else "",
            "mcpTools": len(p.get("mcpTools") or []),
            "tools": [{**t, "api": named(t["api"]) if t["api"] else ""} for t in map(_tool, p.get("mcpTools") or [])],
            "operations": ops,
            "diagnostics": diags,
        }
        return api, found

    # APIs are independent: read them in parallel (each read is still a GET).
    apis = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for result in pool.map(collect_api, raw_apis):
            if result:
                api, found = result
                apis.append(api)
                for key, xml in found:
                    keep_policy(key, xml)

    # "https://{{name}}/..." means the named value holds a host name. Keep the host in that case only.
    url_text = "\n".join([*policies.values(), *(a["serviceUrl"] for a in apis), *(b["url"] for b in backends.values())])
    for nv in named_values:
        value = bare_values.get(nv["name"], "")
        in_url = re.search(r"https?://\{\{\s*" + re.escape(nv["name"]) + r"\s*\}\}", url_text, re.IGNORECASE)
        if in_url and not nv["urlHost"] and not looks_like_secret(value):
            nv["urlHost"] = host_of(f"https://{value}")
    bare_values.clear()

    # Products
    products = []
    for pr in _soft_list(az, f"{rid}/products") or []:
        pp = pr.get("properties", {})
        keep_policy(f"product:{named(pr['name'])}", _policy(az, f"{rid}/products/{pr['name']}"))
        if workspace:  # products in a workspace link to their APIs
            links = _soft_list(az, f"{rid}/products/{pr['name']}/apiLinks") or []
            product_apis = [named((x.get("properties") or {}).get("apiId", "").split("/")[-1]) for x in links]
        else:
            product_apis = [x["name"] for x in (_soft_list(az, f"{rid}/products/{pr['name']}/apis") or [])]
        products.append(
            {
                "id": named(pr["name"]),
                "name": pp.get("displayName") or pr["name"],
                "state": pp.get("state"),
                "subscriptionRequired": pp.get("subscriptionRequired", True),
                "approvalRequired": bool(pp.get("approvalRequired")),
                "apis": product_apis,
            }
        )
    api_products: dict[str, list[str]] = {}
    for pr in products:
        for a in pr["apis"]:
            api_products.setdefault(a, []).append(pr["id"])

    # Subscriptions: metadata only, keys are never requested.
    subscriptions = []
    for s in _soft_list(az, f"{rid}/subscriptions") or []:
        sp = s.get("properties", {})
        scope = sp.get("scope", "")
        trimmed = scope.rstrip("/").lower()
        if workspace and trimmed.endswith((f"/workspaces/{workspace.lower()}", "/apis")):
            level = "workspace"
        elif trimmed.endswith("/apis") or trimmed.endswith(f"/service/{inst.name.lower()}"):
            level = "allApis"
        elif "/products/" in trimmed:
            level = "product"
        elif "/apis/" in trimmed:
            level = "api"
        else:
            level = "unknown"
        subscriptions.append(
            {
                "id": named(s["name"]),
                "logId": s["name"],
                "name": named(sp.get("displayName") or s["name"]),
                "scopeLevel": level,
                "scopeTarget": named(scope.rstrip("/").split("/")[-1]) if level in ("product", "api") else "",
                "state": sp.get("state"),
                "hasOwner": bool(sp.get("ownerId")),
                "allowTracing": bool(sp.get("allowTracing")),
                "builtIn": s["name"] == "master" and not workspace,
            }
        )

    # Client certificates: name and dates only.
    certificates = []
    for cert in _soft_list(az, f"{rid}/certificates") or []:
        cp = cert.get("properties", {})
        certificates.append(
            {
                "name": named(cert["name"]),
                "expires": cp.get("expirationDate") or "",
                "keyVault": bool((cp.get("keyVault") or {}).get("secretIdentifier")),
            }
        )

    for a in apis:
        a["products"] = api_products.get(a["id"], [])
    return {
        "apiVersionUsed": api_version_used,
        "apis": apis,
        "products": products,
        "subscriptions": subscriptions,
        "backends": backends,
        "namedValues": named_values,
        "certificates": certificates,
        "fragments": fragments,
        "policies": policies,
        "policyRedactions": redactions,
    }


def run(az: ReadOnlyAzure, inst, extra_hosts: dict[str, str] | None = None) -> dict:
    rid = inst.resource_id
    found = _collect(az, rid, inst)
    workspaces, unread = [], []
    for w in _soft_list(az, f"{rid}/workspaces") or []:
        workspaces.append(w["name"])
        try:
            part = _collect(az, f"{rid}/workspaces/{w['name']}", inst, w["name"])
        except AccessError:
            unread.append(w["name"])
            continue
        for key, value in part.items():
            if isinstance(value, list):
                found[key] += value
            elif isinstance(value, dict):
                found[key].update(value)
    apis, backends, fragments, policies = found["apis"], found["backends"], found["fragments"], found["policies"]

    # Loggers and service-level diagnostics
    loggers = [{"name": l["name"], "type": (l.get("properties") or {}).get("loggerType")} for l in _soft_list(az, f"{rid}/loggers") or []]
    service_diags = []
    for d in _soft_list(az, f"{rid}/diagnostics") or []:
        dp = d.get("properties", {})
        service_diags.append(
            {
                "name": d["name"],
                "frontendResponseBodyBytes": (((dp.get("frontend") or {}).get("response") or {}).get("body") or {}).get("bytes", 0) or 0,
                "samplingPercent": ((dp.get("sampling") or {}).get("percentage")),
            }
        )

    gateways = [g["name"] for g in (_soft_list(az, f"{rid}/gateways") or []) if g["name"] != "managed"]
    gateway_apis = {gw: [x["name"] for x in (_soft_list(az, f"{rid}/gateways/{gw}/apis") or [])] for gw in gateways}
    try:
        signup = bool((az.get(f"{rid}/portalsettings/signup", APIM_API).get("properties") or {}).get("enabled"))
    except AccessError:
        signup = None

    # Classify each API
    content_safety_backends = set()
    for xml in policies.values():
        for a in pol.element_attrs(xml, "llm-content-safety"):
            if a.get("backend-id"):
                content_safety_backends.add(a["backend-id"])
    for a in apis:
        a.update(classify(a, policies, fragments, backends, content_safety_backends, extra_hosts))

    data = {
        **found,
        "backends": list(backends.values()),
        "fragments": list(fragments.keys()),
        "loggers": loggers,
        "serviceDiagnostics": service_diags,
        "selfHostedGateways": gateways,
        "selfHostedGatewayApis": gateway_apis,
        "workspaces": workspaces,
        "workspacesNotRead": unread,
        "developerPortalSignup": signup,
        "counts": {
            "apis": len(apis),
            "operations": sum(len(a["operations"]) for a in apis),
            "products": len(found["products"]),
            "subscriptions": len(found["subscriptions"]),
            "backends": len(backends),
            "namedValues": len(found["namedValues"]),
            "fragments": len(fragments),
            "policies": len(policies),
        },
    }
    return {"data": data, "findings": []}


def api_policy_xml(api: dict, policies: dict[str, str], fragments: dict[str, str] | None = None, include_global=True) -> str:
    """Effective policy text for an API: global + workspace + products + API + operations, fragments inlined."""
    frags = fragments if fragments is not None else {k.split(":", 1)[1]: v for k, v in policies.items() if k.startswith("fragment:")}
    parts = [policies.get("global", "")] if include_global else []
    if include_global and api.get("workspace"):
        parts.append(policies.get(f"workspace:{api['workspace']}", ""))
    parts += [policies.get(f"product:{p}", "") for p in api.get("products", [])]
    parts.append(policies.get(f"api:{api['id']}", ""))
    parts += [policies.get(f"op:{api['id']}/{o['name']}", "") for o in api.get("operations", [])]
    return pol.resolve_fragments("\n".join(x for x in parts if x), frags)


def inbound_policies(api: dict, policies: dict[str, str], products: list[str], operation: str = "") -> str:
    """Inbound policies that run for one operation, for calls made through one of `products`."""
    frags = {k.split(":", 1)[1]: v for k, v in policies.items() if k.startswith("fragment:")}
    chains = [
        pol.inbound_chain(
            [
                policies.get(f"op:{api['id']}/{operation}", "") if operation else "",
                policies.get(f"api:{api['id']}", ""),
                policies.get(f"product:{product}", ""),
                policies.get(f"workspace:{api['workspace']}", "") if api.get("workspace") else "",
                policies.get("global", ""),
            ]
        )
        for product in products or [""]
    ]
    return pol.resolve_fragments("\n".join(chains), frags)


def caller_access(api: dict, config: dict) -> dict:
    """How callers must identify themselves, judged by the least protected operation.

    A product that needs no subscription ("open product") makes its APIs callable without a key,
    even when the API itself asks for one.
    """
    policies = config.get("policies") or {}
    open_products = {p["id"] for p in config.get("products") or [] if not p["subscriptionRequired"] and p.get("state") != "notPublished"}
    through = [p for p in api.get("products") or [] if p in open_products]
    key_needed = api["subscriptionRequired"] and not through
    products = (api.get("products") or []) if key_needed else through
    # OPTIONS is the browser's CORS question: it never carries credentials.
    operations = [o["name"] for o in api.get("operations") or [] if (o.get("method") or "").upper() != "OPTIONS"] or [""]
    checks = {o: pol.caller_check(inbound_policies(api, policies, products, o)) for o in operations}
    weakest = min(checks.values(), key=lambda c: ("", "networkOnly").index(c) if c in ("", "networkOnly") else 2)
    if key_needed and weakest in ("", "networkOnly"):
        weakest = "subscriptionKey"
    return {
        "auth": weakest or "anonymous",
        "openProduct": through[0] if through and api["subscriptionRequired"] else "",
        "openOperations": [] if key_needed else [o for o, c in checks.items() if not c and o],
        "operations": len([o for o in operations if o]),
    }


def classify(api: dict, policies, fragments, backends: dict, content_safety_backends: set, extra_hosts=None) -> dict:
    """Return family, confidence, provider and backend ids for one API.

    Families follow Microsoft's migrate-apim inventory: mcp, a2a, unifiedModelApi,
    proxiedModelApi, plus rest for everything else.
    """
    api_xml = api_policy_xml(api, policies, fragments, include_global=False)
    used = [b for b in pol.backend_ids(api_xml) if b in backends]
    if api.get("mcpBackendId") and api["mcpBackendId"] in backends:
        used.append(api["mcpBackendId"])
    expanded = []
    for b in used:
        expanded.append(b)
        expanded += backends[b]["poolMembers"]
    model_backends = [b for b in dict.fromkeys(expanded) if b in backends and b not in content_safety_backends]
    urls = [api.get("serviceUrl", "")] + [backends[b]["url"] for b in model_backends]
    providers = sorted({p for p in (provider_for(u, extra_hosts) for u in urls) if p})

    t = api.get("type", "http")
    if t == "mcp":
        return {"family": "mcp", "confidence": "declared", "providers": providers, "backends": model_backends, "signals": ["type=mcp"]}
    if t == "a2a":
        return {"family": "a2a", "confidence": "declared", "providers": providers, "backends": model_backends, "signals": ["type=a2a"]}
    if t in ("unifiedmodelapi", "languagemodel"):
        return {
            "family": "unifiedModelApi",
            "confidence": "declared",
            "providers": providers,
            "backends": model_backends,
            "signals": [f"type={t}"],
        }

    score, signals = 0, []
    if any(backends[b]["resourceId"] for b in model_backends if b in backends):
        score += 60
        signals.append("backend resourceId")
    if providers:
        score += 50
        signals.append("provider host: " + ", ".join(providers))
    ctl = pol.controls(api_xml)
    if ctl["tokenLimit"] or ctl["tokenMetrics"] or ctl["contentSafety"] or ctl["semanticCache"]:
        score += 40
        signals.append("LLM policy")
    if any(re.search(r"-(openai|ai)-endpoint$", b) for b in model_backends):
        score += 30
        signals.append("AI import backend name")
    if any(INFERENCE_ROUTES.search(o.get("urlTemplate") or "") for o in api.get("operations", [])):
        score += 25
        signals.append("inference routes")
    if AI_NAMES.search(f"{api.get('name', '')} {api.get('path', '')} {api['id']}"):
        score += 10
        signals.append("AI-like name")
    if score >= 25:
        conf = "high" if score >= 50 else "medium"
        return {
            "family": "proxiedModelApi",
            "confidence": conf,
            "providers": providers or ["unknown"],
            "backends": model_backends,
            "signals": signals,
        }
    return {
        "family": "rest",
        "confidence": "low" if score >= 10 else "n/a",
        "providers": providers,
        "backends": model_backends,
        "signals": signals,
    }
