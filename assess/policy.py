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


def strip_comments(xml: str) -> str:
    """Commented-out policies do nothing, and the default template mentions <inbound> in a comment."""
    return re.sub(r"<!--.*?-->", "", xml or "", flags=re.DOTALL)


def section(xml: str, name: str = "inbound") -> str | None:
    """Content of one policy section, or None when the policy does not have it."""
    m = re.search(rf"<{name}\s*(?:/>|>(.*?)</{name}>)", xml or "", re.DOTALL)
    return (m.group(1) or "") if m else None


def inbound_chain(scopes: list[str]) -> str:
    """Inbound policies that really run. `scopes` go from narrow to broad; without <base /> the broader ones are skipped."""
    out = []
    for xml in scopes:
        part = section(xml)
        if part is None:
            continue
        out.append(part)
        if not has_element(part, "base"):
            break
    return "\n".join(out)


def caller_check(xml: str) -> str:
    """How inbound policies identify the caller ('' when they do not)."""
    if has_element(xml, "validate-azure-ad-token") or has_element(xml, "validate-jwt"):
        return "entra"
    if has_element(xml, "validate-client-certificate") or "context.Request.Certificate" in xml:
        return "clientCertificate"
    if "AsBasic(" in xml or "BasicAuthCredentials" in xml:
        return "basic"
    if any(a.get("code") in ("401", "403") for a in element_attrs(xml, "set-status")) and has_element(xml, "return-response"):
        return "custom"
    if any(a.get("action") == "allow" for a in element_attrs(xml, "ip-filter")) or has_element(xml, "check-header"):
        return "networkOnly"
    return ""


def cors_any_origin(xml: str) -> list[bool]:
    """One entry per CORS policy that allows every website; True when it also allows credentials."""
    return [
        bool(re.search(r'allow-credentials\s*=\s*"true"', m.group(1)))
        for m in re.finditer(r"<cors\b([^>]*)>(.*?)</cors>", xml or "", re.DOTALL)
        if re.search(r"<origin>\s*\*\s*</origin>", m.group(2))
    ]


def weak_token_checks(xml: str) -> tuple[list[str], bool]:
    """(settings that switch off a token check, whether some check accepts a token issued for any app)."""
    off, any_app = [], False
    for m in re.finditer(r"<(validate-jwt|validate-azure-ad-token)\b([^>]*?)(?:/>|>(.*?)</\1>)", xml or "", re.DOTALL):
        for name in ("require-expiration-time", "require-signed-tokens"):
            if re.search(rf'{name}\s*=\s*"false"', m.group(2)):
                off.append(name)
        any_app |= not any(has_element(m.group(3) or "", x) for x in ("audiences", "client-application-ids", "required-claims"))
    return sorted(set(off)), any_app
