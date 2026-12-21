"""Acceptance check: compare a lab run's findings with lab/expected-findings.yaml.

Usage: python lab/check.py [out-dir]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "out")
    expected = yaml.safe_load((Path(__file__).parent / "expected-findings.yaml").read_text())
    findings = json.loads((out / "findings.json").read_text())["findings"]
    failures = 0
    for env, exp in expected.items():
        got = {f["ruleId"] for f in findings if f["environment"] == env}
        missing = sorted(set(exp.get("must", [])) - got)
        unexpected = sorted(set(exp.get("mustNot", [])) & got)
        for asset, rules in (exp.get("mustNotOnAsset") or {}).items():
            on_asset = {f["ruleId"] for f in findings if f["environment"] == env and f["asset"] == asset}
            unexpected += [f"{r}@{asset}" for r in sorted(set(rules) & on_asset)]
        status = "PASS" if not missing and not unexpected else "FAIL"
        failures += status == "FAIL"
        print(
            f"{status} {env}: {len(got)} rules found"
            + (f"; missing {missing}" if missing else "")
            + (f"; unexpected {unexpected}" if unexpected else "")
        )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
