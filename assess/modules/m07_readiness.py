"""07 Target readiness: Premium v2 per feature, plus Azure AI Gateway fit for AI workloads."""

from __future__ import annotations

from assess.azure import AccessError, ReadOnlyAzure
from assess.rules import finding, load_rules

AI_FAMILIES = {"proxiedModelApi", "unifiedModelApi", "mcp", "a2a"}
VERDICT_RANK = {"ok": 0, "check": 1, "workaround": 2, "blocker": 3}


def detect(inventory: dict, config: dict) -> dict[str, tuple[bool | None, str]]:
    """Feature key -> (in use?, evidence). None means it cannot be detected read-only."""
    inv, cfg = inventory, config
    renegotiate = [h["hostName"] for h in inv.get("hostnames", []) if h.get("negotiateClientCertificate")]
    managed_certs = [h["hostName"] for h in inv.get("hostnames", []) if h.get("certificateSource") == "Managed"]
    subnet = inv.get("subnet") or {}
    return {
        "RDY-MULTIREGION": (bool(inv.get("additionalLocations")), ", ".join(inv.get("additionalLocations") or []) or "single region"),
        "RDY-SHGW": (
            bool(cfg.get("selfHostedGateways")),
            "; ".join(f"{gw}: {', '.join(apis) or 'no APIs'}" for gw, apis in (cfg.get("selfHostedGatewayApis") or {}).items())
            or ", ".join(cfg.get("selfHostedGateways") or [])
            or "none",
        ),
        "RDY-GIT": (
            inv.get("gitConfigurationInUse"),
            "Git configuration has a saved commit" if inv.get("gitConfigurationInUse") else "no saved Git commit",
        ),
        "RDY-EVENTGRID": (
            None if inv.get("eventGridSubscriptions") is None else inv["eventGridSubscriptions"] > 0,
            f"{inv.get('eventGridSubscriptions')} Event Grid subscription(s)",
        ),
        "RDY-CIPHERS": (
            bool(inv.get("weakCiphers") or inv.get("legacyProtocols")),
            ", ".join((inv.get("legacyProtocols") or []) + (inv.get("weakCiphers") or [])) or "defaults",
        ),
        "RDY-RENEGOTIATE": (bool(renegotiate), ", ".join(renegotiate) or "none"),
        "RDY-MANAGEDCERT": (bool(managed_certs), ", ".join(managed_certs) or "none"),
        "RDY-CACERTS": (
            bool(inv.get("caCertificates") or inv.get("intermediateCertificates")),
            f"{inv.get('caCertificates', 0)} root, {inv.get('intermediateCertificates', 0)} intermediate",
        ),
        "RDY-VNET": (
            inv.get("vnetType") in ("External", "Internal"),
            f"{inv.get('vnetType')} mode" + (f", subnet {subnet.get('addressPrefix')}" if subnet.get("addressPrefix") else ""),
        ),
        "RDY-BACKUP": (None, "Backup and restore use cannot be read from configuration; ask the team"),
        "RDY-ANALYTICS": (None, "Built-in analytics may be in use; confirm with the team"),
        "RDY-PORTAL": (
            None if inv.get("developerPortalStatus") != "Disabled" else False,
            f"Developer portal {inv.get('developerPortalStatus', 'Enabled')}; check use of reports and custom widgets",
        ),
        "RDY-WORKSPACES": (bool(cfg.get("workspaces")), f"{len(cfg.get('workspaces') or [])} workspace(s)"),
    }


def ai_gateway_regions(az: ReadOnlyAzure, subscription_id: str) -> list[str] | None:
    try:
        prov = az.get(f"/subscriptions/{subscription_id}/providers/Microsoft.ApiManagement", "2021-04-01")
    except AccessError:
        return None
    for rt in prov.get("resourceTypes", []):
        if rt.get("resourceType", "").lower() == "aigateways":
            return [l.lower().replace(" ", "") for l in rt.get("locations", [])]
    return []


def run(az: ReadOnlyAzure, inst, inventory: dict, config: dict) -> dict:
    rules = load_rules()
    rows, f = [], []
    worst = "ok"
    for key, (in_use, evidence) in detect(inventory, config).items():
        r = rules[key]
        if in_use is None:
            verdict = "check"
        elif in_use:
            verdict = r["verdictIfUsed"]
        else:
            verdict = "ok"
        rows.append(
            {"feature": r["feature"], "ruleId": key, "inUse": in_use, "evidence": evidence, "verdict": verdict, "learnUrl": r["learnUrl"]}
        )
        if VERDICT_RANK[verdict] > VERDICT_RANK[worst] and verdict != "check":
            worst = verdict
        if verdict in ("blocker", "workaround"):
            f.append(finding(key, inst, evidence, severity="high" if verdict == "blocker" else "medium", verdict=verdict))

    regions = ai_gateway_regions(az, inst.subscription_id)
    loc = (inventory.get("location") or "").lower().replace(" ", "")
    ai_available = None if regions is None else (loc in regions)
    ai_apis = [a for a in config["apis"] if a["family"] in AI_FAMILIES]
    data = {
        "premiumV2": {"verdict": worst, "features": rows},
        "aiGateway": {
            "regionAvailable": ai_available,
            "regions": regions or [],
            "candidates": [{"api": a["id"], "family": a["family"]} for a in ai_apis],
        },
    }
    if ai_apis:
        if ai_available is False:
            f.append(
                finding("RDY-AIGW-REGION", inst, f"Azure AI Gateway is not offered in {inventory.get('location')} for this subscription.")
            )
        elif ai_available:
            f.append(
                finding(
                    "RDY-AIGW-FIT",
                    inst,
                    f"{len(ai_apis)} AI workload(s) are candidates for Azure AI Gateway in {inventory.get('location')}.",
                )
            )
    return {"data": data, "findings": f}
