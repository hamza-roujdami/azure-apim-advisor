import json
from pathlib import Path

import pytest
from openpyxl import load_workbook

from assess import cli
from assess.azure import ReadOnlyAzure
from assess.modules.m02_config import provider_for
from assess.policy import metering_basis
from assess.redact import looks_like_secret, redact_url, redact_xml, summarize_credentials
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
    assert wb.sheetnames[-2:] == ["v2 upgrade", "Azure AI Gateway"]
    assert {"End to end", "Consumers", "Backends", "Findings", "Coverage"} <= set(wb.sheetnames)
    fsheet = wb["Findings"]
    assert fsheet.max_row == len(findings(out)) + 1
    assert all(str(c.value).startswith("https://") for c in fsheet["L"][1:])


def test_targets(out):
    from assess.report.model import load

    apis = {(a["instance"], a["api"]): a for a in load(out)["apis"]}
    assert apis[("apim-contoso-dev", "orders")]["wave"] == "stay on classic"  # deployed to the self-hosted gateway
    assert apis[("apim-contoso-dev", "public-status")]["v2Verdict"] != "blocker"
    chat = apis[("apim-contoso-prod", "chat")]["aigw"]
    assert chat["verdict"] == "not offered in region"  # fixture region is not in the AI Gateway list
    assert "Budgets & quotas" in chat["carriesOver"] and "Content guardrails" in chat["toAdd"]
    assert "orders" not in {k[1] for k, v in apis.items() if v["aigw"]}  # REST APIs stay on API Management


def test_consumers(out):
    data = json.loads((out / "_all" / "08-consumers.json").read_text())
    assert data["status"] == "ok", data.get("reason")
    by = {(c["type"], c["consumer"]): c for c in data["data"]["consumers"]}
    assert by[("Foundry connection", "apim-prod-conn")]["apis"] == ["chat"]
    assert by[("Foundry prompt agent", "support-agent")]["instance"] == "apim-contoso-prod"
    assert "bypass" in by[("Foundry prompt agent", "direct-agent")]["flags"]
    assert by[("Foundry hosted agent", "orders-hosted")]["apis"] == ["chat"]  # model via a connection reference in an env var
    assert by[("Container App", "orders-bot")]["requests"] == 40
    assert by[("Container App", "orders-bot")]["apis"] == ["orders"]
    ids = {f["ruleId"] for f in data["findings"]}
    assert {"CON-001", "CON-002", "CON-003", "CON-004", "CON-005", "CON-006"} <= ids
    blob = (out / "_all" / "08-consumers.json").read_text()
    assert "plain-secret-value" not in blob


def _backends(out, instance="apim-contoso-prod"):
    data = json.loads((out / "_all" / "09-backends.json").read_text())
    assert data["status"] == "ok", data.get("reason")
    return [b for b in data["data"]["backends"] if b["instance"] == instance]


def test_backends_from_config_policies_and_logs(out):
    rows = _backends(out)
    by = {(b["api"], b["role"], b["host"]): b for b in rows}
    orders = by[("orders", "Backend", "orders.contoso.example")]
    assert (orders["source"], orders["kind"], orders["requests"]) == ("API service URL", "App Service", 45)
    assert by[("orders", "Backend", "orders-old.contoso.example")]["source"] == "Seen in logs only"
    chat = by[("chat", "Backend", "contoso-ai.openai.azure.com")]
    assert chat["modelsUsed"] == ["chat-prod"] and chat["modelsAvailable"] == ["chat-prod (gpt-4.1-mini)"]
    billing = by[("billing", "Backend", "billing.contoso.example")]
    assert billing["source"] == "URL in policy" and billing["auth"] == "client certificate"  # not the send-request key
    assert by[("billing", "Backend", "claims.contoso.example")]["source"] == "API service URL"
    assert by[("billing", "Called by policy", "audit.contoso.example")]["auth"] == ""
    mcp = next(b for b in rows if b["api"] == "orders-mcp")
    assert (mcp["target"], mcp["tools"]) == ("orders", ["list_orders"])
    status = next(b for b in rows if b["api"] == "public-status")
    assert status["source"] == "Not found" and "14 calls reached this API but none reached a backend" in status["note"]
    assert by[("orders", "Backend", "orders-old.contoso.example")]["noAnswer"] == 1
    assert mcp["requests"] is None and by[("billing", "Called by policy", "audit.contoso.example")]["requests"] is None


def test_url_secrets_never_reach_the_outputs(out):
    blob = "".join(p.read_text() for p in out.rglob("*.json")) + (out / "report.md").read_text()
    values = [c for ws in load_workbook(out / "apim-assessment.xlsx") for row in ws.iter_rows(values_only=True) for c in row]
    blob += " ".join(str(v) for v in values)
    named = json.loads((out / "apim-contoso-prod" / "02-config-export.json").read_text())["data"]["namedValues"]
    blob += json.dumps(named)
    for secret in ("urlpassword", "urlsecret"):
        assert secret not in blob
    found = {(f["ruleId"], f["asset"]) for f in findings(out)}
    assert {("SEC-003", "api:billing"), ("SEC-004", "orders")} <= found  # hidden, but still reported
    hosts = {n["name"]: n["urlHost"] for n in named}
    assert hosts["billing-url"] == "billing.contoso.example" and hosts["claims-host"] == "claims.contoso.example"
    assert hosts["partner-key"] == ""  # a plain value that is not part of a URL is never kept


def test_callers_named_from_the_network(out):
    data = json.loads((out / "_all" / "08-consumers.json").read_text())["data"]
    prod = {(t["api"], t["callerIp"]): t for t in data["traffic"] if t["instance"] == "apim-contoso-prod"}
    vm = prod[("public-status", "10.0.2.4")]
    assert (vm["caller"], vm["attributedTo"]) == ("vm-batch", "Virtual machine")
    gateway = prod[("public-status", "20.5.5.5")]
    assert gateway["network"] == "Application Gateway agw-contoso" and gateway["attributedTo"] == "Unknown"  # a hop is not the consumer
    assert prod[("orders", "127.0.0.1")]["network"].startswith("This gateway")  # MCP server calling its REST API
    assert prod[("orders", "20.1.1.1")]["network"] == ""  # Container App already named; its IP is shared
    bypass = [f for f in findings(out) if f["ruleId"] == "CON-002"]
    assert {f["instance"] for f in bypass} == {"(no gateway)"}
    names = {(c["type"], c["consumer"]): c.get("confidence") for c in data["consumers"] if c["instance"] == "apim-contoso-prod"}
    assert names[("Virtual machine", "vm-batch")] == "confirmed"
    assert names[("AKS cluster", "aks-contoso")] == "likely"
    assert names[("App Service", "orders-api")] == "likely"
    assert not any("Application Gateway" in t for t, _ in names)


def test_end_to_end_view(out):
    from assess.report.model import load

    m = load(out)
    flow = {(r["consumer"], r["api"]): r for r in m["flow"] if r["instance"] == "apim-contoso-prod"}
    assert flow[("orders-bot", "orders")]["backend"] == ["orders.contoso.example", "orders-old.contoso.example"]
    agent = flow[("support-agent", "orders-mcp")]
    assert agent["backend"][0] == "orders.contoso.example (through orders)" and agent["uses"] == ["list_orders"]
    assert flow[("(none found)", "prod-only")]["status"] == "no calls seen"
    assert any(r["consumer"] == "direct-agent" and r["status"] == "bypasses the gateway" for r in m["flow"])
    v = next(x for x in m["visibility"] if x["instance"] == "apim-contoso-prod")
    assert v["calls"] == 80 and v["appPercent"] == 60 and v["unknownPercent"] == 14
    gaps = " ".join(g for _, g, _ in m["blindSpots"])
    assert "30 calls from 4 address(es) matched no API" in gaps
    drift = (out / "_all" / "04-drift.json").read_text()
    assert "Logger-Credentials" not in drift
    assert "Application Gateway agw-contoso" in gaps and "orders-old.contoso.example" in gaps


def test_summary_columns_line_up(out):
    ws = load_workbook(out / "apim-assessment.xlsx")["Summary"]
    head = [c.value for c in ws[6]]
    prod = next(row for row in ws.iter_rows(min_row=7, values_only=True) if row[0] == "apim-contoso-prod")
    row = dict(zip(head, prod, strict=True))
    assert row["Recommended v2 tier"] == "Premium v2" and row["AI Gateway in region"] in ("yes", "no")


def test_estate_lookup_failure_does_not_stop_the_run(tmp_path, monkeypatch):
    class Offline(FakeAzure):
        def list(self, path, api_version, params=None):
            if "Microsoft.Network" in path:
                raise RuntimeError("network down")
            return super().list(path, api_version, params)

    FakeAzure.data = all_fixtures()
    monkeypatch.setattr(cli, "ReadOnlyAzure", Offline)
    (tmp_path / "i.yaml").write_text(CONFIG)
    assert cli.main(["run", "--config", str(tmp_path / "i.yaml"), "--out", str(tmp_path / "out")]) == 0
    data = json.loads((tmp_path / "out" / "_all" / "09-backends.json").read_text())
    assert data["status"] == "ok" and "could not be listed" in " ".join(data["data"]["notes"])


def test_readonly_client_refuses_writes():
    with pytest.raises(ValueError):
        ReadOnlyAzure()._send("PUT", "https://management.azure.com/x", "https://management.azure.com")


def test_redaction_and_detection():
    xml, n = redact_xml(
        '<set-header name="api-key"><value>abc123literal</value></set-header><set-header name="api-key"><value>{{nv}}</value></set-header>'
    )
    assert n == 1 and "abc123literal" not in xml and "{{nv}}" in xml
    url, n = redact_url("https://user:literalpw@h.example/x?a=1&amp;code=literalcode&key={key}&sig={{nv}}")
    assert n == 2 and "literal" not in url and "{key}" in url and "{{nv}}" in url and "a=1" in url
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


def test_v2_tier_recommendation():
    from assess.modules.m07_readiness import recommend_tier

    assert recommend_tier({"sku": "Standard", "capacity": 2})[0] == "StandardV2"
    assert recommend_tier({"sku": "Developer"})[0] == "BasicV2"
    assert recommend_tier({"sku": "Basic", "privateEndpoints": 1})[0] == "StandardV2"
    assert recommend_tier({"sku": "Standard", "vnetType": "Internal"})[0] == "PremiumV2"
    tier, why = recommend_tier({"sku": "Premium", "capacity": 1, "vnetType": "None"})
    assert tier == "PremiumV2" and any("Standard v2 may be enough" in w for w in why)


def test_migrate_apim_output_is_scrubbed(tmp_path):
    f = tmp_path / "inv.json"
    f.write_text(json.dumps({"shared": {"namedValues": [{"id": "namedValue:k", "secret": False, "value": "plain-credential-value"}]}}))
    assert cli.scrub_migrate_apim(f) >= 1
    assert "plain-credential-value" not in f.read_text()


def test_reads_are_retried_after_network_problems(monkeypatch):
    import http.client
    import io
    import urllib.request

    outcomes = [TimeoutError("read timed out"), http.client.RemoteDisconnected("gone"), io.BytesIO(b'{"ok": true}')]

    def urlopen(req, timeout):
        x = outcomes.pop(0)
        if isinstance(x, Exception):
            raise x
        return x

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr("assess.azure.time.sleep", lambda s: None)
    monkeypatch.setattr(ReadOnlyAzure, "_token", lambda self, resource: "t")
    assert ReadOnlyAzure().get("/subscriptions/x", "2024-01-01") == {"ok": True}

    outcomes[:] = [TimeoutError()] * 5
    with pytest.raises(ConnectionError, match="after 5 attempts"):
        ReadOnlyAzure().get("/subscriptions/x", "2024-01-01")
