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


# Built-in roles that can change the gateway or give others access to it.
ADMIN_ROLES = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
    "312a565d-c81f-4fd8-895a-4e21e48d571c": "API Management Service Contributor",
    "e022efe7-f5ba-4159-bbe4-b44f577e9b61": "API Management Service Operator",
}
MIN_API_VERSION = "2021-08-01"


def _admins(assignments: list[dict]) -> dict:
    """Admin roles on the instance, inherited ones included. Counts only: never who holds them."""
    out: dict[str, dict[str, int]] = {}
    for a in assignments:
        p = a.get("properties") or {}
        role = ADMIN_ROLES.get((p.get("roleDefinitionId") or "").split("/")[-1].lower())
        if role:
            kinds = out.setdefault(role, {})
            kind = p.get("principalType") or "Unknown"
            kinds[kind] = kinds.get(kind, 0) + 1
    return out


def _alerts(metric: list[dict] | None, log: list[dict] | None, rid: str, workspaces: set[str]) -> int | None:
    """Enabled alert rules that watch this instance; None when the rules could not be read."""
    rid = rid.lower()

    def covers(p: dict) -> bool:
        kind = (p.get("targetResourceType") or "microsoft.apimanagement/service").lower()
        scopes = [s.lower().rstrip("/") for s in p.get("scopes") or []]
        return rid in scopes or (kind == "microsoft.apimanagement/service" and any(rid.startswith(f"{s}/") for s in scopes if s))

    def watches(p: dict) -> bool:
        scopes = {s.lower().rstrip("/") for s in p.get("scopes") or []}
        text = " ".join(c.get("query") or "" for c in (p.get("criteria") or {}).get("allOf") or []).lower()
        return rid in scopes or (bool(scopes & workspaces) and "apimanagement" in text)

    found = [r for r in metric or [] if (p := r.get("properties") or {}).get("enabled") is not False and covers(p)]
    found += [r for r in log or [] if (p := r.get("properties") or {}).get("enabled") is not False and watches(p)]
    return None if not found and (metric is None or log is None) else len(found)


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

    family = tiers.family(sku.get("name"))
    insights = f"/subscriptions/{sub_id}/providers/Microsoft.Insights"
    metric_alerts = _soft(lambda: az.list(f"{insights}/metricAlerts", "2018-03-01"), None)
    log_alerts = _soft(lambda: az.list(f"{insights}/scheduledQueryRules", "2021-08-01"), None)
    autoscale = _soft(lambda: az.list(f"{insights}/autoscaleSettings", "2022-10-01"), None)
    roles = _soft(
        lambda: az.list(f"{inst.resource_id}/providers/Microsoft.Authorization/roleAssignments", "2022-04-01", {"$filter": "atScope()"}),
        None,
    )
    # "Get" on tenant/access tells whether the old management API is on. It never returns its keys.
    direct = _soft(lambda: az.get(f"{inst.resource_id}/tenant/access", APIM_API), {}) if family == "classic" else {}
    not_read = [
        name
        for name, value in (("metric alert rules", metric_alerts), ("log alert rules", log_alerts), ("role assignments", roles))
        if value is None
    ]
    if autoscale is None and sku.get("name") in tiers.AUTOSCALE_TIERS:
        not_read.append("autoscale settings")
    if "_unavailable" in direct:
        not_read.append("direct management API setting")

    hostnames = [
        {
            "type": h.get("type"),
            "hostName": h.get("hostName"),
            "certificateSource": h.get("certificateSource"),
            "negotiateClientCertificate": bool(h.get("negotiateClientCertificate")),
            "expires": (h.get("certificate") or {}).get("expiry") or "",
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
        "createdAt": p.get("createdAtUtc") or "",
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
        "caCertificateExpiry": [(c.get("certificate") or {}).get("expiry") or "" for c in certs],
        "alertRules": _alerts(metric_alerts, log_alerts, inst.resource_id, {d["workspaceId"].lower() for d in diag_settings}),
        "autoscale": any(
            (a.get("properties") or {}).get("enabled")
            and (a["properties"].get("targetResourceUri") or "").lower() == inst.resource_id.lower()
            for a in autoscale
        )
        if autoscale is not None
        else None,
        "adminRoles": _admins(roles) if roles is not None else None,
        "directManagementApi": bool((direct.get("properties") or {}).get("enabled")) if "_unavailable" not in direct else None,
        "notRead": not_read,
        "diagnosticSettings": diag_settings,
        "llmLogsCategoryEnabled": llm_logs,
        "defenderForApis": (defender.get("properties") or {}).get("pricingTier", "unknown")
        if "_unavailable" not in defender
        else "unknown",
        "eventGridSubscriptions": len(event_grid) if isinstance(event_grid, list) else None,
        "gitConfigurationInUse": bool((git.get("properties") or {}).get("commitId")) if "_unavailable" not in git else None,
    }
    return {"data": data, "findings": _findings(inst, data)}


def admin_text(admins: dict, kind: str = "") -> str:
    """'2 Owner, 1 Contributor', for all identities or one kind."""
    counts = {role: kinds.get(kind, 0) if kind else sum(kinds.values()) for role, kinds in admins.items()}
    return ", ".join(f"{n} {role}" for role, n in counts.items() if n)


def kinds_text(kinds: dict[str, int]) -> str:
    names = {"User": "user", "Group": "group", "ServicePrincipal": "app or service"}
    return ", ".join(f"{n} {names.get(k, k)}" for k, n in sorted(kinds.items()))


def _findings(inst, d: dict) -> list[dict]:
    f = []
    prod = inst.environment == "prod"
    label, consumption = tiers.label(d["sku"]), tiers.family(d["sku"]) == "consumption"
    if d["sku"] == "Developer" and prod:
        f.append(finding("REL-001", inst, "Production environment runs on the Developer tier, which has no SLA."))
    if prod and d["sku"] in tiers.ZONE_TIERS and not d["zones"]:
        f.append(
            finding(
                "REL-002",
                inst,
                f"{label} instance in {d['location']} lists no zones. Azure may still spread its units by itself: this can't be read.",
            )
        )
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
    if prod and d["publicNetworkAccess"] == "Enabled" and d["vnetType"] != "Internal":
        # A private endpoint alone doesn't close the public one.
        reach = f"VNet mode: {d['vnetType']}, private endpoints: {d['privateEndpoints']}, public access still on"
        f.append(finding("SEC-014", inst, f"Gateway is reachable from the internet ({reach})."))
    if prod and d["sku"] in tiers.AUTOSCALE_TIERS:
        if d["capacity"] == 1:
            f.append(finding("REL-006", inst, f"{label} instance runs on 1 unit."))
        if d["autoscale"] is False:
            f.append(finding("REL-005", inst, f"No autoscale setting for this instance ({d['capacity']} unit(s))."))
    if prod and d["alertRules"] == 0:
        f.append(finding("OBS-006", inst, "No enabled metric or log alert rule watches this instance."))
    if d["directManagementApi"]:
        f.append(finding("SEC-022", inst, "The direct management API is enabled."))
    # v2 tiers do not have this setting: Azure accepts the update and ignores it.
    if d["tierFamily"] != "v2" and d["minApiVersion"] < MIN_API_VERSION:
        f.append(finding("SEC-025", inst, f"Minimum API version: {d['minApiVersion'] or 'not set'}."))
    admins = d["adminRoles"] or {}
    owners, users = sum(admins.get("Owner", {}).values()), sum(kinds.get("User", 0) for kinds in admins.values())
    if owners > 3:
        f.append(
            finding(
                "SEC-023", inst, f"{owners} Owner assignments reach this instance, inherited ones included ({kinds_text(admins['Owner'])})."
            )
        )
    if users:
        f.append(finding("SEC-024", inst, f"{users} admin role assignment(s) go to individual users: {admin_text(admins, 'User')}."))
    return f
