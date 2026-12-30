"""01 Inventory: platform facts for one instance."""

from __future__ import annotations

from assess import tiers
from assess.azure import AccessError, ReadOnlyAzure
from assess.rules import finding

APIM_API = "2024-05-01"

LEGACY_PROTOCOLS = {
    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10": "Client TLS 1.0",
    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11": "Client TLS 1.1",
    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Ssl30": "Client SSL 3.0",
    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10": "Backend TLS 1.0",
    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11": "Backend TLS 1.1",
    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Ssl30": "Backend SSL 3.0",
}
WEAK_CIPHER_PREFIX = "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers."


def _soft(fn, default):
    try:
        return fn()
    except AccessError as e:
        return {"_unavailable": str(e)} if isinstance(default, dict) else default


def run(az: ReadOnlyAzure, inst) -> dict:
    svc = az.get(inst.resource_id, APIM_API)
    p = svc.get("properties", {})
    sku = svc.get("sku", {})
    custom = {k: str(v).lower() == "true" for k, v in (p.get("customProperties") or {}).items()}

    vnet_cfg = p.get("virtualNetworkConfiguration") or {}
    subnet = {}
    if vnet_cfg.get("subnetResourceId"):
        sn = _soft(lambda: az.get(vnet_cfg["subnetResourceId"], "2023-09-01"), {})
        props = sn.get("properties", {}) or {}
        prefix = props.get("addressPrefix", "")
        subnet = {
            "addressPrefix": prefix,
            "prefixLength": int(prefix.split("/")[1]) if "/" in prefix else None,
            "nsg": bool(props.get("networkSecurityGroup")),
        }

    diag = _soft(lambda: az.list(f"{inst.resource_id}/providers/Microsoft.Insights/diagnosticSettings", "2021-05-01-preview"), [])
    diag_settings = []
    for d in diag:
        dp = d.get("properties", {})
        cats = [l.get("category") or f"group:{l.get('categoryGroup')}" for l in dp.get("logs", []) if l.get("enabled")]
        diag_settings.append(
            {
                "name": d.get("name"),
                "categories": cats,
                "workspaceId": dp.get("workspaceId") or "",
                "dedicatedTables": dp.get("logAnalyticsDestinationType") == "Dedicated",
                "storage": bool(dp.get("storageAccountId")),
                "eventHub": bool(dp.get("eventHubAuthorizationRuleId")),
            }
        )
    llm_logs = any(any("llm" in (c or "").lower() or c == "group:allLogs" for c in d["categories"]) for d in diag_settings)

    sub_id = inst.subscription_id
    defender = _soft(lambda: az.get(f"/subscriptions/{sub_id}/providers/Microsoft.Security/pricings/Api", "2024-01-01"), {})
    event_grid = _soft(lambda: az.list(f"{inst.resource_id}/providers/Microsoft.EventGrid/eventSubscriptions", "2022-06-15"), None)
    git = _soft(lambda: az.get(f"{inst.resource_id}/tenant/configuration/syncState", APIM_API), {})

    hostnames = [
        {
            "type": h.get("type"),
            "hostName": h.get("hostName"),
            "certificateSource": h.get("certificateSource"),
            "negotiateClientCertificate": bool(h.get("negotiateClientCertificate")),
        }
        for h in p.get("hostnameConfigurations") or []
    ]
    certs = p.get("certificates") or []

    data = {
        "name": svc.get("name"),
        "location": svc.get("location"),
        "sku": sku.get("name"),
        "tierFamily": tiers.family(sku.get("name")),
        "capacity": sku.get("capacity"),
        "zones": svc.get("zones") or [],
        "additionalLocations": [a.get("location") for a in p.get("additionalLocations") or []],
        "platformVersion": p.get("platformVersion"),
        "provisioningState": p.get("provisioningState"),
        "vnetType": p.get("virtualNetworkType") or "None",
        "subnet": subnet,
        "publicNetworkAccess": p.get("publicNetworkAccess") or "Enabled",
        "privateEndpoints": len(p.get("privateEndpointConnections") or []),
        "identity": (svc.get("identity") or {}).get("type") or "None",
        "identityPrincipalId": (svc.get("identity") or {}).get("principalId") or "",
        "userAssignedIdentities": len((svc.get("identity") or {}).get("userAssignedIdentities") or {}),
        "customDomains": len([h for h in hostnames if h["hostName"] and not h["hostName"].endswith(".azure-api.net")]),
        "hostnames": hostnames,
        "gatewayHosts": sorted(
            {h["hostName"].lower() for h in hostnames if h.get("type") == "Proxy" and h.get("hostName")}
            | {u.split("://")[-1].split("/")[0].lower() for u in (p.get("gatewayUrl"), p.get("gatewayRegionalUrl")) if u}
        ),
        "publicIps": p.get("publicIPAddresses") or [],
        "privateIps": p.get("privateIPAddresses") or [],
        # developerPortalStatus only applies to v2 tiers. The classic portal is always deployed; Consumption has none.
        "developerPortalStatus": {"v2": p.get("developerPortalStatus") or "Enabled", "consumption": "Disabled"}.get(
            tiers.family(sku.get("name")), "Enabled"
        ),
        "legacyProtocols": [label for k, label in LEGACY_PROTOCOLS.items() if custom.get(k)],
        "weakCiphers": [k.replace(WEAK_CIPHER_PREFIX, "") for k, v in custom.items() if k.startswith(WEAK_CIPHER_PREFIX) and v],
        "minApiVersion": (p.get("apiVersionConstraint") or {}).get("minApiVersion") or "",
        "caCertificates": len([c for c in certs if c.get("storeName") == "Root"]),
        "intermediateCertificates": len([c for c in certs if c.get("storeName") == "CertificateAuthority"]),
        "diagnosticSettings": diag_settings,
        "llmLogsCategoryEnabled": llm_logs,
        "defenderForApis": (defender.get("properties") or {}).get("pricingTier", "unknown")
        if "_unavailable" not in defender
        else "unknown",
        "eventGridSubscriptions": len(event_grid) if isinstance(event_grid, list) else None,
        "gitConfigurationInUse": bool((git.get("properties") or {}).get("commitId")) if "_unavailable" not in git else None,
    }
    return {"data": data, "findings": _findings(inst, data)}


def _findings(inst, d: dict) -> list[dict]:
    f = []
    prod = inst.environment == "prod"
    label, consumption = tiers.label(d["sku"]), tiers.family(d["sku"]) == "consumption"
    if d["sku"] == "Developer" and prod:
        f.append(finding("REL-001", inst, "Production environment runs on the Developer tier, which has no SLA."))
    if prod and d["sku"] in tiers.ZONE_TIERS and not d["zones"]:
        f.append(finding("REL-002", inst, f"{label} instance in {d['location']} has no availability zones."))
    if prod and d["sku"] in tiers.LABELS and d["sku"] not in tiers.ZONE_TIERS | {"Developer"}:
        f.append(finding("REL-003", inst, f"{label} tier cannot use availability zones or multiple regions."))
    if d["platformVersion"] == "stv1":
        f.append(finding("REL-004", inst, "Instance still runs on the retired stv1 compute platform."))
    if not d["diagnosticSettings"] and not consumption:  # Consumption has no request logs in Azure Monitor
        f.append(finding("OBS-001", inst, "No diagnostic settings on the instance.", severity="high" if prod else "medium"))
    if d["legacyProtocols"]:
        f.append(finding("SEC-008", inst, "Enabled: " + ", ".join(d["legacyProtocols"])))
    if d["weakCiphers"]:
        f.append(finding("SEC-009", inst, "Enabled: " + ", ".join(d["weakCiphers"])))
    if d["identity"] == "None":
        f.append(finding("SEC-013", inst, "No managed identity on the instance."))
    if d["defenderForApis"] not in ("Standard", "unknown") and not consumption:
        f.append(finding("SEC-012", inst, f"Defender for APIs plan on the subscription: {d['defenderForApis']}."))
    exposed = d["publicNetworkAccess"] == "Enabled" and d["vnetType"] != "Internal" and d["privateEndpoints"] == 0
    if exposed and prod:
        f.append(finding("SEC-014", inst, f"Gateway is reachable from the internet (VNet mode: {d['vnetType']}, private endpoints: 0)."))
    return f
