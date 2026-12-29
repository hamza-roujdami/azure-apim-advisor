"""04 Drift: normalised comparison of configuration across environments."""

from __future__ import annotations

import hashlib
import re

from assess.rules import finding

ENV_ORDER = {"dev": 0, "test": 1, "qa": 1, "uat": 2, "staging": 3, "preprod": 3, "prod": 4}


def _norm_xml(xml: str) -> str:
    x = re.sub(r"https?://[^\s\"<]+", "<url>", xml or "")
    x = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<id>", x)
    x = re.sub(r"<!--.*?-->", "", x, flags=re.DOTALL)
    return re.sub(r"\s+", "", x)


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:10]


def signatures(config: dict) -> dict[tuple[str, str], str]:
    """(objectType, objectName) -> normalised signature. Hostnames, IDs and values are ignored."""
    sig: dict[tuple[str, str], str] = {}
    for a in config["apis"]:
        sig[("API", a["id"])] = f"{a['path']}|{a['type']}|{a['subscriptionRequired']}"
        for o in a["operations"]:
            sig[("Operation", f"{a['id']}/{o['name']}")] = f"{o['method']}|{o['urlTemplate']}"
    for k, v in config["policies"].items():
        sig[("Policy", k)] = _h(_norm_xml(v))
    for b in config["backends"]:
        sig[("Backend", b["name"])] = (
            f"{b['type']}|{sorted(b['poolMembers'])}|{b['circuitBreaker']}|{b['credentials'].get('managedIdentity')}"
        )
    for nv in config["namedValues"]:
        if nv.get("systemManaged"):
            continue  # created by API Management with a random name
        sig[("Named value", nv["name"])] = f"{nv['secret']}|{nv['keyVault']}"
    for p in config["products"]:
        sig[("Product", p["id"])] = f"{p['state']}|{p['approvalRequired']}|{sorted(p['apis'])}"
    return sig


def run(instances: list, configs: dict[str, dict]) -> dict:
    """instances: config.Instance list; configs: instance name -> 02 data."""
    ordered = sorted([i for i in instances if i.name in configs], key=lambda i: ENV_ORDER.get(i.environment, 9))
    sigs = {i.name: signatures(configs[i.name]) for i in ordered}
    keys = sorted({k for s in sigs.values() for k in s})
    rows = []
    for k in keys:
        vals = {i.name: sigs[i.name].get(k) for i in ordered}
        present = [v for v in vals.values() if v is not None]
        if len(present) == len(ordered) and len(set(present)) == 1:
            continue
        status = "missing in some" if len(present) < len(ordered) else "differs"
        rows.append(
            {
                "objectType": k[0],
                "object": k[1],
                "status": status,
                "presence": {n: ("missing" if v is None else "present") for n, v in vals.items()},
                "variant": {n: v for n, v in vals.items() if v is not None},
            }
        )

    findings = []
    pairs = list(zip(ordered, ordered[1:], strict=False))
    pair_stats = []
    for a, b in pairs:
        sa, sb = sigs[a.name], sigs[b.name]
        only_a = [k for k in sa if k not in sb]
        only_b = [k for k in sb if k not in sa]
        changed = [k for k in sa if k in sb and sa[k] != sb[k]]
        pair_stats.append({"from": a.name, "to": b.name, "onlyInFrom": len(only_a), "onlyInTo": len(only_b), "changed": len(changed)})
        total = len(only_a) + len(only_b) + len(changed)
        if total:
            sev = "medium" if b.environment == "prod" else "low"
            sample = ", ".join(f"{t}:{n}" for t, n in (only_b + only_a + changed)[:5])
            findings.append(
                finding(
                    "DRIFT-001",
                    b,
                    f"{a.environment} vs {b.environment}: {len(only_a)} only in {a.environment}, "
                    f"{len(only_b)} only in {b.environment}, {len(changed)} changed. e.g. {sample}",
                    asset=f"{a.environment}->{b.environment}",
                    severity=sev,
                )
            )
    return {"data": {"order": [i.name for i in ordered], "rows": rows, "pairs": pair_stats}, "findings": findings}
