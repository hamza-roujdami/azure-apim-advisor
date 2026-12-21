"""Rules (metadata in rules/*.yaml) and findings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@lru_cache(maxsize=1)
def load_rules() -> dict[str, dict]:
    rules: dict[str, dict] = {}
    for f in sorted(RULES_DIR.glob("*.yaml")):
        for r in yaml.safe_load(f.read_text()) or []:
            if r["id"] in rules:
                raise ValueError(f"Duplicate rule id {r['id']}")
            for k in ("title", "severity", "area", "learnUrl", "recommendation"):
                if not r.get(k):
                    raise ValueError(f"Rule {r['id']} is missing '{k}'")
            rules[r["id"]] = r
    return rules


def finding(rule_id: str, instance, evidence: str, asset: str = "", severity: str | None = None, **extra) -> dict:
    """Build a finding from a rule. `instance` is a config.Instance."""
    r = load_rules()[rule_id]
    return {
        "id": f"{rule_id}:{instance.name}:{asset}" if asset else f"{rule_id}:{instance.name}",
        "ruleId": rule_id,
        "instance": instance.name,
        "environment": instance.environment,
        "area": r["area"],
        "asset": asset,
        "severity": severity or r["severity"],
        "title": r["title"],
        "evidence": evidence,
        "recommendation": r["recommendation"],
        "fix": r.get("fix", ""),
        "quickWin": bool(r.get("quickWin", False)),
        "learnUrl": r["learnUrl"],
        **extra,
    }
