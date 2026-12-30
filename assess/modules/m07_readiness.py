"""07 Target readiness: the right v2 tier for instances that are not on v2 yet, v2 feature readiness, and Azure AI Gateway fit."""

from __future__ import annotations

from assess import policy as pol
from assess import tiers
from assess.azure import AccessError, ReadOnlyAzure
from assess.rules import finding, load_rules

AI_FAMILIES = {"proxiedModelApi", "unifiedModelApi", "mcp", "a2a"}
VERDICT_RANK = {"ok": 0, "check": 1, "workaround": 2, "blocker": 3}


def detect(inventory: dict, config: dict) -> dict[str, tuple[bool | None, str]]:
    """Feature key -> (in use?, evidence). None means it cannot be detected read-only."""
    inv, cfg = inventory, config
    consumption = tiers.family(inv.get("sku")) == "consumption"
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
        "RDY-BACKUP": (
            (False, "not available in the Consumption tier")
            if consumption
            else (None, "Backup and restore use cannot be read from configuration; ask the team")
        ),
        "RDY-ANALYTICS": (
            (False, "not available in the Consumption tier")
            if consumption
            else (None, "Built-in analytics may be in use; confirm with the team")
        ),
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


def sku_regions(az: ReadOnlyAzure, subscription_id: str) -> dict[str, list[str]] | None:
    """API Management SKU name -> regions where the subscription can create it."""
    try:
        items = az.list(f"/subscriptions/{subscription_id}/providers/Microsoft.ApiManagement/skus", "2024-05-01")
    except AccessError:
        return None
    out: dict[str, set[str]] = {}
    for s in items:
        if s.get("restrictions"):
            continue
        out.setdefault(s.get("name", ""), set()).update(l.lower().replace(" ", "") for l in s.get("locations", []))
    return {k: sorted(v) for k, v in out.items()}


V2_LABEL = {"BasicV2": "Basic v2", "StandardV2": "Standard v2", "PremiumV2": "Premium v2"}
V2_RANK = {"BasicV2": 0, "StandardV2": 1, "PremiumV2": 2}
CLASSIC_TO_V2 = {"Developer": "BasicV2", "Basic": "BasicV2", "Standard": "StandardV2", "Premium": "PremiumV2"}


def recommend_tier(inv: dict, environment: str = "") -> tuple[str, list[str]]:
    """Pick the v2 tier that matches what the instance uses today. Not for instances already on v2."""
    sku = inv.get("sku") or ""
    if tiers.family(sku) == "consumption":
        tier = "StandardV2" if environment == "prod" else "BasicV2"
        return tier, [
            f"optional: Consumption cannot be upgraded in place, so {V2_LABEL[tier]} means a new instance",
            "worth considering if you need request logs in Log Analytics, MCP servers, limits by key or by token, or private backends",
        ]
    tier = CLASSIC_TO_V2.get(sku, "StandardV2")
    reasons = [f"Classic {sku} maps to {V2_LABEL[tier]}"]

    def need(t: str, why: str):
        nonlocal tier
        if V2_RANK[t] > V2_RANK[tier]:
            tier = t
        reasons.append(why)

    mode = inv.get("vnetType", "None")
    if mode == "Internal":
        need("PremiumV2", "internal VNet: private gateway needs VNet injection (Premium v2 only)")
    elif mode == "External":
        need("StandardV2", "external VNet: VNet integration for private backends (Standard v2 or Premium v2)")
    if inv.get("privateEndpoints"):
        need("StandardV2", "inbound private endpoints (Standard v2 or Premium v2)")
    if (inv.get("capacity") or 1) > 10:
        need("PremiumV2", f"{inv.get('capacity')} units: more than the 10-unit limit of Basic v2 and Standard v2")
    if inv.get("zones"):
        need("PremiumV2", "availability zones in use: zone redundancy is a Premium v2 capability")
    if sku == "Premium" and tier == "PremiumV2" and len(reasons) == 1:
        reasons.append(
            "no Premium-only capability found (internal VNet, zones, >10 units): Standard v2 may be enough, confirm SLA and scale needs"
        )
    if sku == "Developer":
        reasons.append("Developer has no SLA; Basic v2 is the v2 tier for development and test, with an SLA")
    return tier, reasons


def network_plan(inv: dict, tier: str) -> str:
    mode = inv.get("vnetType", "None")
    subnet = (inv.get("subnet") or {}).get("addressPrefix", "")
    label = V2_LABEL[tier]
    new_subnet = "Create a new dedicated subnet (the current subnet stays in use during a side-by-side migration)."
    delegation = "Microsoft.ApiManagement/service" if tier == "PremiumV2" else "Microsoft.Web/serverFarms"
    if mode == "Internal":
        return (
            f"Internal VNet ({subnet}) -> {label} VNet injection: subnet delegated to {delegation}, "
            f"minimum /27, /24 recommended, set at creation; add a private DNS A record. {new_subnet}"
        )
    if mode == "External":
        return (
            f"External VNet ({subnet}) -> {label} VNet integration (subnet delegated to {delegation}) keeps the gateway public "
            f"and reaches private backends{' (or VNet injection for a private gateway)' if tier == 'PremiumV2' else ''}. {new_subnet}"
        )
    if inv.get("privateEndpoints"):
        return f"Inbound private endpoints -> supported on {label}. Recreate the private endpoint and DNS for the new instance."
    return f"No VNet -> {label} with public access" + (
        "." if tier == "BasicV2" else ", or add VNet integration if backends become private."
    )


def sizing(inv: dict, usage: dict | None, tier: str) -> str:
    if tiers.family(inv.get("sku")) == "consumption":
        return f"Today: Consumption scales by itself. Start {V2_LABEL[tier]} with 1 unit and load test before cut-over."
    units = inv.get("capacity") or 1
    limit = 30 if tier == "PremiumV2" else 10
    cap = ((usage or {}).get("metrics") or {}).get("Capacity") or {}
    peak = cap.get("peak")
    base = f"Today: {inv.get('sku')} x {units} unit(s)" + (
        f", {peak}% capacity in the busiest hour" if peak is not None else ", capacity not measured"
    )
    return f"{base}. Start {V2_LABEL[tier]} with {min(units, limit)} unit(s) and load test before cut-over; {V2_LABEL[tier]} scales to {limit} units."


REVIEW_POLICIES = [
    "set-body",
    "return-response",
    "rewrite-uri",
    "send-request",
    "cache-lookup",
    "cache-store",
    "find-and-replace",
    "xml-to-json",
    "json-to-xml",
    "set-variable",
    "choose",
]


def ai_gateway_fit(api: dict, xml: str, gov: dict, available) -> dict:
    fam = api["family"]
    target = {
        "proxiedModelApi": "Model provider + models + alias",
        "unifiedModelApi": "Model provider + models + alias",
        "mcp": "MCP server (federation)",
        "a2a": "Agent (not yet available on the target)",
    }[fam]
    carries, adds = [], []
    if fam in ("proxiedModelApi", "unifiedModelApi"):
        for key, label in (
            ("tokenLimit", "Budgets & quotas"),
            ("tokenMetrics", "Usage & cost tracking"),
            ("contentSafety", "Content guardrails"),
            ("backendPool", "Routing & failover"),
        ):
            (carries if gov.get(key) else adds).append(label)
    if gov.get("callerAuth") == "entra":
        carries.append("Identity & access (Entra)")
    else:
        adds.append("Identity & access: replace subscription keys with gateway keys or Entra RBAC")
    expressions = xml.count("@(") + xml.count("@{")
    custom = [p for p in REVIEW_POLICIES if pol.has_element(xml, p)]
    review = []
    if expressions:
        review.append(f"{expressions} policy expression(s)")
    if custom:
        review.append("policies to re-create: " + ", ".join(custom))
    if available is False:
        verdict = "not offered in region"
    elif fam == "a2a":
        verdict = "not yet"
    elif review:
        verdict = "fit with changes"
    else:
        verdict = "fit"
    return {"api": api["id"], "family": fam, "target": target, "carriesOver": carries, "toAdd": adds, "review": review, "verdict": verdict}


def advisor(az: ReadOnlyAzure, rid: str) -> list[dict] | None:
    """Azure Advisor recommendations for the instance, including API Management breaking-change notices."""
    try:
        items = az.list(f"{rid}/providers/Microsoft.Advisor/recommendations", "2023-01-01")
    except AccessError:
        return None
    out = []
    for r in items:
        p = r.get("properties") or {}
        sd = p.get("shortDescription") or {}
        out.append(
            {
                "category": p.get("category", ""),
                "impact": p.get("impact", ""),
                "problem": sd.get("problem", ""),
                "solution": sd.get("solution", ""),
                "learnUrl": p.get("learnMoreLink", ""),
            }
        )
    return out


def identity_grants(az: ReadOnlyAzure, sub: str, principal_id: str) -> list[dict] | None:
    """Role assignments held by the instance's system identity: each must be granted again to the v2 identity."""
    if not principal_id:
        return []
    try:
        items = az.list(
            f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments",
            "2022-04-01",
            {"$filter": f"assignedTo('{principal_id}')"},
        )
    except AccessError:
        return None
    roles: dict[str, str] = {}
    out = []
    for a in items:
        p = a.get("properties") or {}
        rid = p.get("roleDefinitionId", "")
        if rid not in roles:
            try:
                roles[rid] = (az.get(rid, "2022-04-01").get("properties") or {}).get("roleName", rid.split("/")[-1])
            except AccessError:
                roles[rid] = rid.split("/")[-1]
        scope = p.get("scope", "")
        out.append(
            {
                "role": roles[rid],
                "scopeType": scope.split("/")[-2] if scope.count("/") > 2 else "subscription",
                "scopeName": scope.split("/")[-1],
            }
        )
    return out


def run(az: ReadOnlyAzure, inst, inventory: dict, config: dict, ai_rows: list[dict] | None = None, usage: dict | None = None) -> dict:
    rules = load_rules()
    rows, f = [], []
    worst = "ok"
    on_v2 = tiers.family(inventory.get("sku")) == "v2"
    for key, (in_use, evidence) in ({} if on_v2 else detect(inventory, config)).items():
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

    loc = (inventory.get("location") or "").lower().replace(" ", "")
    if on_v2:
        tier, reasons, tier_available, worst = inventory["sku"], ["already on a v2 tier: nothing to move"], None, "already on v2"
    else:
        tier, reasons = recommend_tier(inventory, inst.environment)
        skus = sku_regions(az, inst.subscription_id)
        tier_available = None if skus is None else loc in skus.get(tier, [])
    if tier_available is False:
        f.append(finding("RDY-V2-REGION", inst, f"{V2_LABEL[tier]} is not offered in {inventory.get('location')} for this subscription."))

    regions = ai_gateway_regions(az, inst.subscription_id)
    ai_available = None if regions is None else (loc in regions)
    gov = {r["api"]: r for r in (ai_rows or [])}
    from assess.modules.m02_config import api_policy_xml

    fits = [
        ai_gateway_fit(a, api_policy_xml(a, config["policies"]), gov.get(a["id"], {}), ai_available)
        for a in config["apis"]
        if a["family"] in AI_FAMILIES
    ]
    data = {
        "v2": {
            "targetTier": tier,
            "target": f"already on {V2_LABEL[tier]}" if on_v2 else V2_LABEL[tier],
            "reasons": reasons,
            "verdict": worst,
            "regionAvailable": tier_available,
            "networkPlan": "" if on_v2 else network_plan(inventory, tier),
            "sizing": "" if on_v2 else sizing(inventory, usage, tier),
            "identityGrants": [] if on_v2 else identity_grants(az, inst.subscription_id, inventory.get("identityPrincipalId", "")),
            "advisor": advisor(az, inst.resource_id),
            "features": rows,
        },
        "aiGateway": {"regionAvailable": ai_available, "regions": regions or [], "candidates": fits},
    }
    for rec in data["v2"]["advisor"] or []:
        sev = {"High": "medium", "Medium": "low"}.get(rec["impact"], "info")
        f.append(
            finding(
                "ADV-001",
                inst,
                f"[{rec['category']}, {rec['impact']} impact] {rec['problem']} {rec['learnUrl']}".strip(),
                asset=rec["problem"][:60],
                severity=sev,
            )
        )
    if fits:
        if ai_available is False:
            f.append(
                finding("RDY-AIGW-REGION", inst, f"Azure AI Gateway is not offered in {inventory.get('location')} for this subscription.")
            )
        elif ai_available:
            f.append(
                finding(
                    "RDY-AIGW-FIT", inst, f"{len(fits)} AI workload(s) are candidates for Azure AI Gateway in {inventory.get('location')}."
                )
            )
    return {"data": data, "findings": f}
