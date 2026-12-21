import json
from pathlib import Path

import pytest
from openpyxl import load_workbook

from assess import cli
from assess.azure import ReadOnlyAzure
from assess.modules.m02_config import provider_for
from assess.policy import metering_basis
from assess.redact import looks_like_secret, redact_xml, summarize_credentials
from tests.fixtures.fake_arm import FakeAzure, all_fixtures

CONFIG = """
instances:
  - {name: apim-contoso-dev, environment: dev, subscriptionId: 00000000-0000-0000-0000-000000000000, resourceGroup: rg-dev}
  - {name: apim-contoso-prod, environment: prod, subscriptionId: 00000000-0000-0000-0000-000000000000, resourceGroup: rg-prod}
usageWindowDays: 7
modelProviderHosts:
  compass: "Core42 Compass"
"""


@pytest.fixture(scope="module")
def out(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("run")
    (tmp / "instances.yaml").write_text(CONFIG)
    FakeAzure.data = all_fixtures()
    orig = cli.ReadOnlyAzure
    cli.ReadOnlyAzure = FakeAzure
    try:
        rc = cli.main(["run", "--config", str(tmp / "instances.yaml"), "--out", str(tmp / "out")])
    finally:
        cli.ReadOnlyAzure = orig
    assert rc == 0
    return tmp / "out"


def findings(out):
    return json.loads((out / "findings.json").read_text())["findings"]


def rule_ids(out, instance):
    return {f["ruleId"] for f in findings(out) if f["instance"] == instance}


def test_all_modules_ok(out):
    for inst in ("apim-contoso-dev", "apim-contoso-prod"):
        for f in Path(out, inst).glob("0*.json"):
            assert json.loads(f.read_text())["status"] == "ok", f.name
    assert json.loads((out / "_all" / "04-drift.json").read_text())["status"] == "ok"


def test_classification(out):
    apis = {a["id"]: a for a in json.loads((out / "apim-contoso-dev" / "02-config-export.json").read_text())["data"]["apis"]}
    assert apis["chat"]["family"] == "proxiedModelApi"
    assert apis["chat"]["providers"] == ["Azure OpenAI"]
    assert apis["orders-mcp"]["family"] == "mcp"
    assert apis["orders"]["family"] == "rest"


def test_builtin_subscription_scope(out):
    subs = json.loads((out / "apim-contoso-dev" / "02-config-export.json").read_text())["data"]["subscriptions"]
    assert next(s for s in subs if s["id"] == "master")["scopeLevel"] == "allApis"


def test_messy_dev_findings(out):
    ids = rule_ids(out, "apim-contoso-dev")
    expected = {
        "SEC-001",
        "SEC-002",
        "SEC-003",
        "SEC-004",
        "SEC-005",
        "SEC-006",
        "SEC-008",
        "SEC-009",
        "SEC-010",
        "SEC-013",
        "SEC-015",
        "OBS-001",
        "AI-001",
        "AI-002",
        "AI-004",
        "AI-005",
        "AI-008",
        "OBS-003",
        "RDY-SHGW",
        "RDY-CACERTS",
        "RDY-CIPHERS",
    }
    assert expected <= ids, expected - ids


def test_hardened_prod_findings(out):
    ids = rule_ids(out, "apim-contoso-prod")
    assert {"AI-001", "AI-002", "SEC-001", "SEC-003", "OBS-001"}.isdisjoint(ids)
    chat = {f["ruleId"] for f in findings(out) if f["instance"] == "apim-contoso-prod" and f["asset"] == "chat"}
    assert "AI-004" not in chat
    assert {"AI-007", "OBS-002", "RDY-MULTIREGION", "RDY-VNET", "USE-001", "USE-002", "DRIFT-001", "OBS-004"} <= ids


def test_fragment_counts_for_token_metrics(out):
    rows = json.loads((out / "apim-contoso-prod" / "03-ai-policy-scan.json").read_text())["data"]["rows"]
    chat = next(r for r in rows if r["api"] == "chat")
    assert chat["tokenMetrics"] is True
    assert chat["meteringKey"] == "subscription"


def test_no_secret_in_outputs(out):
    blob = "".join(p.read_text() for p in out.rglob("*.json")) + (out / "report.md").read_text()
    for secret in ("sk-contosofakekey", "sk-literalfake", "Zm9vYmFyZm9vYmFy"):
        assert secret not in blob


def test_workbook_sheets(out):
    wb = load_workbook(out / "apim-assessment.xlsx")
    assert wb.sheetnames == [
        "Summary",
        "Instances",
        "APIs",
        "Usage",
        "AI governance",
        "Security",
        "Drift",
        "Findings",
        "Readiness",
        "Migration",
        "Context",
        "Coverage",
    ]
    fsheet = wb["Findings"]
    assert fsheet.max_row == len(findings(out)) + 1
    assert all(str(c.value).startswith("https://") for c in fsheet["L"][1:])


def test_targets(out):
    wb = load_workbook(out / "apim-assessment.xlsx")
    rows = list(wb["Migration"].iter_rows(min_row=2, values_only=True))
    dev_targets = {r[3]: r[5] for r in rows if r[1] == "apim-contoso-dev"}
    assert dev_targets["orders"] == "Stay on classic (harden)"  # deployed to the self-hosted gateway
    assert dev_targets["public-status"] == "Premium v2"  # same instance, not on the self-hosted gateway


def test_readonly_client_refuses_writes():
    with pytest.raises(ValueError):
        ReadOnlyAzure()._send("PUT", "https://management.azure.com/x", "https://management.azure.com")


def test_redaction_and_detection():
    xml, n = redact_xml(
        '<set-header name="api-key"><value>abc123literal</value></set-header><set-header name="api-key"><value>{{nv}}</value></set-header>'
    )
    assert n == 1 and "abc123literal" not in xml and "{{nv}}" in xml
    assert looks_like_secret("sk-" + "a" * 30)
    assert not looks_like_secret("{{named-value}}")
    assert not looks_like_secret("hello")


def test_provider_and_metering():
    assert provider_for("https://x.services.ai.azure.com/models") == "Microsoft Foundry"
    assert provider_for("https://10.1.2.3/v1", {"10.1.2.3": "Partner LLM"}) == "Partner LLM"
    assert (
        metering_basis('<llm-token-limit counter-key="@(((Jwt)context.Variables[&quot;jwt&quot;]).Claims[&quot;appid&quot;])" />')
        == "callerIdentity"
    )


def test_hidden_backend_credential_is_not_called_literal():
    creds = summarize_credentials({"header": {"api-key": None}})
    assert creds["header"]["api-key"]["literal"] is None
