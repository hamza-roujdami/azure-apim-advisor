"""06 Security and API posture over the 01 and 02 outputs."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from assess import policy as pol
from assess import tiers
from assess.modules.m02_config import api_policy_xml, caller_access, inbound_policies
from assess.rules import finding


def run(inst, inventory: dict, config: dict) -> dict:
    f = []
    for nv in config["namedValues"]:
        if nv["plainValueLooksLikeSecret"]:
            f.append(finding("SEC-001", inst, "Named value is not marked secret but its value looks like a credential.", nv["name"]))
        elif nv["secret"] and not nv["keyVault"] and not nv.get("systemManaged"):
            f.append(finding("SEC-002", inst, "Secret named value is stored in API Management, not in Key Vault.", nv["name"]))
        if nv["keyVault"] and nv["keyVaultStatus"] not in ("", "Success"):
            f.append(finding("SEC-016", inst, f"Key Vault reference status: {nv['keyVaultStatus']}.", nv["name"]))

    for r in config["policyRedactions"]:
        f.append(finding("SEC-003", inst, f"{r['literals']} literal credential(s) in policy XML.", r["scope"]))

    for b in config["backends"]:
        literal = [n for kind in ("header", "query") for n, v in (b["credentials"].get(kind) or {}).items() if v.get("literal")]
        if literal:
            f.append(finding("SEC-004", inst, "Literal credential in backend " + ", ".join(literal) + ".", b["name"]))
        if b.get("urlCredential"):
            f.append(finding("SEC-004", inst, "Literal credential in the backend URL (value not kept).", b["name"]))
        if b.get("tlsValidation") is False:
            f.append(finding("SEC-017", inst, "Backend does not validate the certificate chain or name.", b["name"]))

    for a in config["apis"]:
        if a.get("serviceUrlCredential"):
            f.append(finding("SEC-004", inst, "Literal credential in the API service URL (value not kept).", a["id"]))

    for s in config["subscriptions"]:
        if s["builtIn"]:
            continue
        if s["scopeLevel"] == "allApis" and s["state"] == "active":
            f.append(finding("SEC-005", inst, "Active subscription scoped to all APIs.", s["id"]))
        if not s["hasOwner"] and s["state"] == "active":
            f.append(finding("SEC-007", inst, "Active subscription with no owner.", s["id"]))
        if s["allowTracing"]:
            f.append(finding("SEC-018", inst, "Subscription allows request tracing.", s["id"]))

    for p in config["products"]:
        if p["state"] == "published" and p["subscriptionRequired"] and not p["approvalRequired"]:
            f.append(finding("SEC-006", inst, "Published product grants subscriptions without approval.", p["id"]))

    if config.get("developerPortalSignup") and inventory.get("developerPortalStatus") != "Disabled":
        f.append(finding("SEC-010", inst, "Developer portal allows self sign-up."))

    f += _apis(inst, config)
    f += _policies(inst, config)
    f += _certificates(inst, inventory, config)

    if inventory.get("diagnosticSettings") and not any(d["name"] == "azuremonitor" for d in config.get("serviceDiagnostics", [])):
        api_level = [a["id"] for a in config["apis"] if any(d["name"] == "azuremonitor" for d in a.get("diagnostics", []))]
        scope = f"only {len(api_level)} API(s) log: {', '.join(api_level)}" if api_level else "no API logs"
        f.append(finding("OBS-004", inst, f"No Azure Monitor logging at All APIs scope; {scope}."))

    if tiers.family(inventory.get("sku")) == "consumption" and not any(
        d["name"] == "applicationinsights" for d in config.get("serviceDiagnostics", [])
    ):
        f.append(finding("OBS-005", inst, "No Application Insights logging at All APIs scope."))

    return {"data": {"checked": True}, "findings": f}


VALIDATION = ("validate-content", "validate-parameters", "validate-headers", "validate-graphql-request")
# Controls that matter when a narrower policy skips its parent, and how to name them.
INHERITED = {
    "validate-azure-ad-token": "token check",
    "validate-jwt": "token check",
    "validate-client-certificate": "client certificate check",
    "ip-filter": "IP filter",
    "check-header": "header check",
    "rate-limit": "rate limit",
    "rate-limit-by-key": "rate limit",
    "quota": "quota",
    "quota-by-key": "quota",
    "llm-token-limit": "token limit",
    "azure-openai-token-limit": "token limit",
    "llm-content-safety": "content safety",
}


def _apis(inst, config: dict) -> list[dict]:
    f = []
    policies = config["policies"]
    backends = {b["name"]: b for b in config["backends"]}
    for api in config["apis"]:
        access, rest = caller_access(api, config), api["family"] == "rest"
        no_key = f"it is in the open product '{access['openProduct']}'" if access["openProduct"] else "it requires no subscription key"
        if access["auth"] == "anonymous":
            some = access["openOperations"]
            where = f"{len(some)} of {access['operations']} operations are" if len(some) < access["operations"] else "The API is"
            f.append(finding("SEC-015", inst, f"{where} open: {no_key}, and no policy identifies the caller.", api["id"]))
        elif access["auth"] == "networkOnly":
            f.append(finding("SEC-020", inst, f"Only an IP address or header check protects the API: {no_key}.", api["id"]))
        elif rest and access["auth"] == "subscriptionKey":
            f.append(finding("SEC-019", inst, "REST API identifies callers by subscription key only.", api["id"]))

        plain = [p for p in api.get("protocols") or [] if p in ("http", "ws")]
        if plain:
            f.append(finding("SEC-021", inst, f"The API accepts {' and '.join(plain)}.", api["id"]))
        if not rest:
            continue  # models and MCP servers have their own checks in module 03
        xml = api_policy_xml(api, policies)
        operations = [o["name"] for o in api.get("operations") or []] or [""]
        if not any(pol.controls(inbound_policies(api, policies, api.get("products") or [], o))["rateLimit"] for o in operations):
            f.append(finding("REL-007", inst, "No rate limit or quota runs for this API at any scope.", api["id"]))
        timeout = any("timeout" in a or "timeout-ms" in a for a in pol.element_attrs(xml, "forward-request"))
        breaker = any(backends.get(b, {}).get("circuitBreaker") for b in api.get("backends") or [])
        if not timeout and not breaker and not pol.has_element(xml, "retry"):
            f.append(finding("REL-008", inst, "No backend timeout, retry or circuit breaker.", api["id"]))
        if not any(pol.has_element(xml, v) for v in VALIDATION):
            f.append(finding("SEC-034", inst, "No policy validates request content, parameters or headers.", api["id"]))
        if not api.get("versioned") and not api.get("version"):
            f.append(finding("REL-009", inst, "The API is not in a version set.", api["id"]))
        urls = [api["serviceUrl"], *(backends[b]["url"] for b in api.get("backends") or [] if b in backends)]
        urls += [a.get("base-url", "") for a in pol.element_attrs(xml, "set-backend-service")]
        if any(u.lower().startswith("http://") for u in urls):
            f.append(finding("SEC-032", inst, "The gateway calls the backend over plain HTTP.", api["id"]))
    return f


def _policies(inst, config: dict) -> list[dict]:
    f = []
    policies = config["policies"]
    apis = {a["id"]: a for a in config["apis"]}
    for scope, xml in policies.items():
        cors = pol.cors_any_origin(xml)
        if cors:
            extra = " and allows credentials" if any(cors) else ""
            f.append(finding("SEC-028", inst, f"CORS allows every website{extra}.", scope, severity="high" if any(cors) else None))
        off, any_app = pol.weak_token_checks(xml)
        if off:
            f.append(finding("SEC-029", inst, f"Switched off: {', '.join(off)}.", scope))
        if any_app:
            f.append(finding("SEC-030", inst, "A token check has no audience, client application or required claim.", scope))

        kind, _, name = scope.partition(":")
        own = pol.section(xml)
        if own is None or pol.has_element(own, "base") or kind in ("global", "fragment"):
            continue
        api = apis.get(name.rpartition("/")[0] if kind == "op" else name) or {}
        workspace = api.get("workspace") or (name[1 : name.index("]")] if name.startswith("[") else "")
        parents = [policies.get("global", ""), policies.get(f"workspace:{workspace}", "") if workspace and kind != "workspace" else ""]
        if kind in ("api", "op"):
            parents += [policies.get(f"product:{p}", "") for p in api.get("products") or []]
        if kind == "op":
            parents.append(policies.get(f"api:{api.get('id')}", ""))
        frags = {k.split(":", 1)[1]: v for k, v in policies.items() if k.startswith("fragment:")}
        parent = pol.resolve_fragments("\n".join(pol.section(p) or "" for p in parents), frags)
        lost = sorted({label for element, label in INHERITED.items() if pol.has_element(parent, element)})
        if lost:
            f.append(finding("SEC-031", inst, f"No <base /> in inbound, so it skips from broader scopes: {', '.join(lost)}.", scope))
    return f


def days_left(expires: str) -> int | None:
    try:
        when = datetime.fromisoformat(re.sub(r"\.\d+", "", expires).replace("Z", "+00:00"))
    except ValueError:
        return None
    return ((when if when.tzinfo else when.replace(tzinfo=UTC)) - datetime.now(UTC)).days


def certificates(inventory: dict, config: dict) -> list[dict]:
    """Every certificate your team can replace: custom domains, CA certificates and client certificates."""
    items = [
        {"name": h["hostName"], "source": h.get("certificateSource") or "", "expires": h.get("expires") or ""}
        for h in inventory.get("hostnames") or []
        if h.get("hostName") and h.get("certificateSource") != "BuiltIn" and not h["hostName"].endswith(".azure-api.net")
    ]
    items += [
        {"name": f"CA certificate {n}", "source": "CA", "expires": e} for n, e in enumerate(inventory.get("caCertificateExpiry") or [], 1)
    ]
    items += [
        {"name": f"client certificate {c['name']}", "source": "KeyVault" if c["keyVault"] else "Custom", "expires": c["expires"]}
        for c in config.get("certificates") or []
    ]
    return [{**i, "daysLeft": days_left(i["expires"])} for i in items]


def _certificates(inst, inventory: dict, config: dict) -> list[dict]:
    f = []
    for c in certificates(inventory, config):
        left, renews = c["daysLeft"], c["source"] in ("KeyVault", "Managed")
        if left is not None and left < 0:
            f.append(finding("SEC-026", inst, f"Expired on {c['expires'][:10]}.", c["name"]))
        elif left is not None and left <= (30 if renews else 90):
            note = {
                "KeyVault": " It comes from Key Vault: check that it was renewed there.",
                "Managed": " Azure should renew it by itself.",
            }
            severity = "high" if left <= 30 and not renews else "medium"
            evidence = f"Expires on {c['expires'][:10]}, in {left} days.{note.get(c['source'], '')}"
            f.append(finding("SEC-026", inst, evidence, c["name"], severity=severity))
        if c["source"] == "Custom":
            f.append(finding("SEC-027", inst, "The certificate was uploaded, so nothing renews it automatically.", c["name"]))
    return f
