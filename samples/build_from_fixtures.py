"""Build samples/apim-assessment-sample.xlsx from the fictional test fixtures (no Azure calls).

Usage: python samples/build_from_fixtures.py
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from assess import cli  # noqa: E402
from tests.fixtures.fake_arm import FakeAzure, all_fixtures  # noqa: E402

CONFIG = """
instances:
  - {name: apim-contoso-dev, environment: dev, subscriptionId: 00000000-0000-0000-0000-000000000000, resourceGroup: rg-dev}
  - {name: apim-contoso-prod, environment: prod, subscriptionId: 00000000-0000-0000-0000-000000000000, resourceGroup: rg-prod}
usageWindowDays: 7
modelProviderHosts:
  partner-ai: "Partner LLM"
"""

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "instances.yaml"
        cfg.write_text(CONFIG)
        FakeAzure.data = all_fixtures()
        cli.ReadOnlyAzure = FakeAzure
        cli.main(["run", "--config", str(cfg), "--out", f"{tmp}/out"])
        shutil.copy(f"{tmp}/out/apim-assessment.xlsx", ROOT / "samples" / "apim-assessment-sample.xlsx")
        shutil.copy(f"{tmp}/out/report.md", ROOT / "samples" / "report-sample.md")
    print("Sample written to samples/ (fictional data)")
