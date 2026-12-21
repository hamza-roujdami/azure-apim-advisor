"""Small helpers to read API Management policy XML.

Policy XML can contain C# expressions that are not valid XML, so we use tolerant regex
matching rather than a strict parser.
"""

from __future__ import annotations

import re

AI_POLICIES = {
    "tokenLimit": ["llm-token-limit", "azure-openai-token-limit"],
    "tokenMetrics": ["llm-emit-token-metric", "azure-openai-emit-token-metric"],
    "contentSafety": ["llm-content-safety"],
    "semanticCache": ["llm-semantic-cache-lookup", "azure-openai-semantic-cache-lookup"],
    "entraValidation": ["validate-azure-ad-token", "validate-jwt"],
    "managedIdentity": ["authentication-managed-identity"],
    "rateLimit": ["rate-limit-by-key", "rate-limit", "quota-by-key", "quota", "llm-token-limit", "azure-openai-token-limit"],
}


def has_element(xml: str, name: str) -> bool:
    return re.search(rf"<{re.escape(name)}[\s/>]", xml or "") is not None


def element_attrs(xml: str, name: str) -> list[dict]:
    out = []
    for m in re.finditer(rf"<{re.escape(name)}\b([^>]*)>", xml or ""):
        out.append(dict(re.findall(r'([\w-]+)\s*=\s*"([^"]*)"', m.group(1))))
    return out


def fragment_ids(xml: str) -> list[str]:
    return [a.get("fragment-id", "") for a in element_attrs(xml, "include-fragment") if a.get("fragment-id")]


def resolve_fragments(xml: str, fragments: dict[str, str], depth: int = 0) -> str:
    """Inline include-fragment references so checks see the whole effective policy."""
    if depth > 5 or not xml:
        return xml or ""
    parts = [xml]
    for fid in fragment_ids(xml):
        parts.append(resolve_fragments(fragments.get(fid, ""), fragments, depth + 1))
    return "\n".join(parts)


def controls(xml: str) -> dict[str, bool]:
    return {k: any(has_element(xml, n) for n in names) for k, names in AI_POLICIES.items()}


def backend_ids(xml: str) -> list[str]:
    return [a["backend-id"] for a in element_attrs(xml, "set-backend-service") if a.get("backend-id")]


def counter_keys(xml: str) -> list[str]:
    """counter-key values used by token-limit policies (to see who is metered)."""
    keys = []
    for name in AI_POLICIES["tokenLimit"]:
        keys += [a.get("counter-key", "") for a in element_attrs(xml, name)]
    return keys


def metering_basis(xml: str) -> str:
    keys = " ".join(counter_keys(xml)).lower()
    if not keys:
        return "none"
    if any(k in keys for k in ("appid", "azp", "oid", "jwt", "authorization")):
        return "callerIdentity"
    if "subscription" in keys:
        return "subscription"
    if "ipaddress" in keys:
        return "ipAddress"
    return "other"


def reads_response_body(xml: str) -> bool:
    return "context.Response.Body" in (xml or "")
