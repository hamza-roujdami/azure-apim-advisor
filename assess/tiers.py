"""What each API Management tier is, and what it can and cannot do.

Sources: https://learn.microsoft.com/azure/api-management/api-management-features
and https://learn.microsoft.com/azure/api-management/api-management-gateways-overview
"""

from __future__ import annotations

LABELS = {
    "Consumption": "Consumption",
    "Developer": "Developer",
    "Basic": "Basic",
    "Standard": "Standard",
    "Premium": "Premium",
    "BasicV2": "Basic v2",
    "StandardV2": "Standard v2",
    "PremiumV2": "Premium v2",
}
# These can use availability zones. For Standard v2, Microsoft's pages disagree: the reliability guide lists it,
# the feature table does not. So the tool never says that Standard v2 cannot.
ZONE_TIERS = {"Premium", "PremiumV2", "StandardV2"}
AUTOSCALE_TIERS = {"Basic", "BasicV2", "Standard", "StandardV2", "Premium", "PremiumV2"}

# Azure Monitor metrics that show the load of the gateway. Consumption scales by itself and has none.
CAPACITY_METRICS = {"classic": ["Capacity"], "v2": ["CpuPercent_Gateway", "MemoryPercent_Gateway"], "consumption": []}


def family(sku: str | None) -> str:
    """'classic', 'v2', 'consumption', or 'unknown' for a tier this version does not know."""
    if sku in ("Developer", "Basic", "Standard", "Premium"):
        return "classic"
    if sku in ("BasicV2", "StandardV2", "PremiumV2"):
        return "v2"
    return "consumption" if sku == "Consumption" else "unknown"


def label(sku: str | None) -> str:
    return LABELS.get(sku or "", sku or "unknown tier")
