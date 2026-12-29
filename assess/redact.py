"""Keep secret values out of every output file.

Policy XML and backend settings can contain literal keys. We record that a literal exists,
never its value.
"""

from __future__ import annotations

import re

_KEY_SHAPES = [
    re.compile(r"sk-(?:ant-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
    re.compile(r"\b[A-Fa-f0-9]{32,}\b"),
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}"),
]

# <set-header name="api-key" ...><value>literal</value>
_CRED_HEADER = re.compile(
    r"(<set-header[^>]*name=\"(?:api-key|ocp-apim-subscription-key|x-api-key|authorization)\"[^>]*>\s*<value>)([^<]*)(</value>)",
    re.IGNORECASE,
)
_CRED_QUERY = re.compile(
    r"(<set-query-parameter[^>]*name=\"(?:api-key|key|code|subscription-key|token)\"[^>]*>\s*<value>)([^<]*)(</value>)",
    re.IGNORECASE,
)

# https://host/path?code=literal and https://user:literal@host
_URL_QUERY = re.compile(
    r"((?:[?&]|&amp;)(?:code|sig|key|api-key|apikey|api_key|subscription-key|token|access_token|password|secret|client_secret)=)([^&\"'<>\s]+)",
    re.IGNORECASE,
)
_URL_USER = re.compile(r"(://[^/\s:@\"'<>]+:)([^/\s@\"'<>]+)(?=@)")

CRED_NAMES = {"api-key", "x-api-key", "authorization", "ocp-apim-subscription-key", "key", "code", "token", "subscription-key"}


def is_reference(value: str) -> bool:
    """True when the value is a named-value reference or a policy expression, not a literal."""
    v = value.strip()
    return v.startswith("{{") or v.startswith("@") or v == ""


def looks_like_secret(value: str | None) -> bool:
    if not value or is_reference(value):
        return False
    v = value.strip()
    if v.lower().startswith("bearer "):
        v = v[7:]
    return any(p.search(v) for p in _KEY_SHAPES)


def redact_url(text: str) -> tuple[str, int]:
    """Redact credentials inside URLs. Placeholders such as {{name}}, {param} and <redacted> are kept."""
    count = 0

    def _sub(m: re.Match) -> str:
        nonlocal count
        if m.group(2).startswith(("{", "@")):
            return m.group(0)
        count += 1
        return f"{m.group(1)}<redacted>"

    return _URL_USER.sub(_sub, _URL_QUERY.sub(_sub, text or "")), count


def redact_xml(xml: str) -> tuple[str, int]:
    """Redact literal credentials in policy XML. Returns (xml, number_redacted)."""
    count = 0

    def _sub(m: re.Match) -> str:
        nonlocal count
        val = m.group(2)
        if is_reference(val):
            return m.group(0)
        count += 1
        return f"{m.group(1)}<redacted>{m.group(3)}"

    xml = _CRED_HEADER.sub(_sub, xml)
    xml = _CRED_QUERY.sub(_sub, xml)

    def _shape(m: re.Match) -> str:
        nonlocal count
        count += 1
        return "<redacted>"

    for p in _KEY_SHAPES[:3]:
        xml = p.sub(_shape, xml)
    xml, in_urls = redact_url(xml)
    return xml, count + in_urls


def summarize_credentials(creds: dict | None) -> dict:
    """Backend credentials: keep header/query names and whether values are literal. Drop values."""
    if not creds:
        return {}
    out: dict = {}
    for kind in ("header", "query"):
        block = creds.get(kind) or {}
        # API Management hides credential values on GET; None means "value hidden, cannot tell".
        out[kind] = {name: {"literal": (any(not is_reference(v) for v in vals) if vals else None)} for name, vals in block.items()}
    out["hasAuthorization"] = bool(creds.get("authorization"))
    out["clientCertificate"] = bool(creds.get("certificate") or creds.get("certificateIds"))
    mi = creds.get("managedIdentity")
    out["managedIdentity"] = bool(mi)
    return out
