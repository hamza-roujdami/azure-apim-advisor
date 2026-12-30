"""06 Security posture over the 01 and 02 outputs."""

from __future__ import annotations

from assess import policy as pol
from assess import tiers
from assess.modules.m02_config import api_policy_xml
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
            f.append(finding("SEC-017", inst, "Backend does not validate the TLS certificate chain.", b["name"]))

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

    for api in config["apis"]:
        xml = api_policy_xml(api, config["policies"])
        if not api["subscriptionRequired"] and not pol.controls(xml)["entraValidation"]:
            f.append(finding("SEC-015", inst, "API requires no subscription key and validates no token.", api["id"]))
        elif api["family"] == "rest" and api["subscriptionRequired"] and not pol.controls(xml)["entraValidation"]:
            f.append(finding("SEC-019", inst, "REST API identifies callers by subscription key only.", api["id"]))

    if inventory.get("diagnosticSettings") and not any(d["name"] == "azuremonitor" for d in config.get("serviceDiagnostics", [])):
        api_level = [a["id"] for a in config["apis"] if any(d["name"] == "azuremonitor" for d in a.get("diagnostics", []))]
        scope = f"only {len(api_level)} API(s) log: {', '.join(api_level)}" if api_level else "no API logs"
        f.append(finding("OBS-004", inst, f"No Azure Monitor logging at All APIs scope; {scope}."))

    if tiers.family(inventory.get("sku")) == "consumption" and not any(
        d["name"] == "applicationinsights" for d in config.get("serviceDiagnostics", [])
    ):
        f.append(finding("OBS-005", inst, "No Application Insights logging at All APIs scope."))

    return {"data": {"checked": True}, "findings": f}
