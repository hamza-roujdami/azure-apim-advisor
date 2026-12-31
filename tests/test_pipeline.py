import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from openpyxl import load_workbook

from assess import cli
from assess import policy as pol
from assess.azure import ReadOnlyAzure
from assess.modules import m06_security
from assess.modules.m02_config import caller_access, provider_for
from assess.policy import metering_basis
from assess.redact import looks_like_secret, redact_url, redact_xml, summarize_credentials
from tests.fixtures.fake_arm import SUB, FakeAzure, all_fixtures, instance, rid

CONFIG = """
instances:
  - {name: apim-contoso-dev, environment: dev, subscriptionId: 00000000-0000-0000-0000-000000000000, resourceGroup: rg-dev}
  - {name: apim-contoso-prod, environment: prod, subscriptionId: 00000000-0000-0000-0000-000000000000, resourceGroup: rg-prod}
usageWindowDays: 7
modelProviderHosts:
  partner-ai: "Partner LLM"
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
        "Findings",
        "End to end",
        "Consumers",
        "APIs",
        "Backends",
        "AI workloads",
        "Instances",
        "Drift",
        "Coverage",
        "Finding details",
    ]
    assert not (out / "apim-move-options.xlsx").exists()
    health = [f for f in findings(out) if f["area"] != "Readiness"]
    issues = list(wb["Findings"].iter_rows(min_row=2, values_only=True))
    assert len(issues) == len({f["ruleId"] for f in health})  # one row per issue, however many APIs it affects
    assert sum(r[3] for r in issues) == len(health) == wb["Finding details"].max_row - 1
    assert all(r[8].startswith("https://") for r in issues)


def test_move_options_are_a_separate_file(out, tmp_path):
    shutil.copytree(out, tmp_path / "out")
    assert cli.main(["report", "--out", str(tmp_path / "out"), "--move-options"]) == 0
    wb = load_workbook(tmp_path / "out" / "apim-move-options.xlsx")
    assert wb.sheetnames == ["v2 upgrade", "Azure AI Gateway"]


def test_consumers_and_backends_are_listed_once(out):
    from assess.report.model import load
    from assess.report.workbook import _policies

    m = load(out)
    consumers = [(c["instance"], c["consumer"]) for c in m["consumerRows"]]
    assert len(consumers) == len(set(consumers)) and "(none found)" not in {c for _, c in consumers}
    known = {c["consumer"] for c in m["consumers"]["data"]["consumers"] if c["type"] != "Foundry connection"}
    shown = " ".join(c for _, c in consumers) + " ".join(n for c in m["consumerRows"] for n in c["network"])
    assert [k for k in known if k not in shown] == []
    assert ("apim-contoso-prod", "(unknown callers)") in consumers and "unattributed" not in shown
    assert m["flow"][0]["requests"] and m["flow"][-1]["consumer"] == "(none found)"
    backends = [(b["instance"], b["host"], b["role"]) for b in m["backendRows"]]
    assert len(backends) == len(set(backends))
    cfg = {
        "policies": {
            "api:chat": "<rate-limit />",
            "op:chat/get": "<cors />",
            "api:chat-v2": "<quota />",
            "op:chat-v2/get": "<mock-response />",
        }
    }
    assert _policies(cfg, "api:chat") == ["cors", "rate-limit"]


def test_targets(out):
    from assess.report.model import load

    apis = {(a["instance"], a["api"]): a for a in load(out)["apis"]}
    assert apis[("apim-contoso-dev", "orders")]["wave"] == "stay on current tier"  # deployed to the self-hosted gateway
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
    assert v["calls"] == 84 and v["appPercent"] == 57 and v["unknownPercent"] == 13
    gaps = " ".join(g for _, g, _ in m["blindSpots"])
    assert "30 calls from 4 address(es) matched no API" in gaps
    drift = (out / "_all" / "04-drift.json").read_text()
    assert "Logger-Credentials" not in drift
    assert "Application Gateway agw-contoso" in gaps and "orders-old.contoso.example" in gaps


def test_summary_columns_line_up(out):
    ws = load_workbook(out / "apim-assessment.xlsx")["Summary"]
    head = [c.value for c in ws[6]]
    assert ws["A5"].value == "Your instances"
    prod = next(row for row in ws.iter_rows(min_row=7, values_only=True) if row[0] == "apim-contoso-prod")
    row = dict(zip(head, prod, strict=True))
    assert row["Tier"] == "Premium" and row["Assessed"] == "yes" and row["Requests"] > 0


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
    assert provider_for("https://compass.contoso.example/v1") == ""  # an ordinary word in a host is not a provider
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


def _run_tier(tmp_path, monkeypatch, sku, capacity=1, load=None):
    """Full run on one production instance of the given tier. Returns (findings, model, metric names asked for)."""
    from assess.report.model import load as load_model

    name, r = "apim-contoso-other", rid("apim-contoso-other", "rg-other")
    data = {**instance(name, "rg-other", "prod"), **all_fixtures()}
    data[r] = {**data[r], "sku": {"name": sku, "capacity": capacity}, "zones": []}
    data[r]["properties"] = {
        **data[r]["properties"],
        "virtualNetworkType": "None",
        "additionalLocations": [],
        "developerPortalStatus": "Enabled",
    }
    if sku == "Consumption":
        for key in [k for k in data if k.startswith((f"{r}/gateways", f"{r}/portalsettings", f"{r}/tenant"))]:
            del data[key]  # not offered in this tier
        data[f"{r}/providers/Microsoft.Insights/diagnosticSettings"] = {"value": []}
        data[f"{r}/diagnostics"] = {"value": []}
    asked = []

    class Tier(FakeAzure):
        def get(self, path, api_version, params=None):
            if path.endswith("/Microsoft.Insights/metrics"):
                asked.append(params["metricnames"])
                value = (load or {}).get(params["metricnames"], 0)
                return {"value": [{"timeseries": [{"data": [{"average": 5}, {"average": value, "maximum": 99}]}]}]}
            return super().get(path, api_version, params)

    FakeAzure.data = data
    monkeypatch.setattr(cli, "ReadOnlyAzure", Tier)
    config = tmp_path / "i.yaml"
    config.write_text(f"instances:\n  - {{name: {name}, environment: prod, subscriptionId: {SUB}, resourceGroup: rg-other}}\n")
    assert cli.main(["run", "--config", str(config), "--out", str(tmp_path / "out")]) == 0
    model = load_model(tmp_path / "out")
    assert {m["status"] for m in model["instances"][0]["modules"].values()} == {"ok"}
    return {f["ruleId"]: f for f in model["findings"]}, model, asked


def test_v2_instance_is_not_told_to_move_to_v2(tmp_path, monkeypatch):
    found, model, asked = _run_tier(
        tmp_path, monkeypatch, "StandardV2", capacity=2, load={"CpuPercent_Gateway": 20, "MemoryPercent_Gateway": 81}
    )
    assert "Capacity" not in asked  # always 0 on v2
    assert "SEC-025" not in found  # v2 has no minimum API version setting
    assert "MemoryPercent_Gateway: 81" in found["USE-002"]["evidence"]
    assert "REL-003" not in found and "lists no zones" in found["REL-002"]["evidence"]  # zones may be automatic
    assert not {r for r in found if r.startswith("RDY-") and not r.startswith("RDY-AIGW")}
    assert {a["wave"] for a in model["apis"]} <= {"already on v2", "confirm or retire"}
    assert cli.main(["report", "--out", str(tmp_path / "out"), "--move-options"]) == 0
    wb = load_workbook(tmp_path / "out" / "apim-move-options.xlsx")
    assert "already runs on a v2 tier" in wb["v2 upgrade"]["A2"].value


def test_consumption_instance(tmp_path, monkeypatch):
    found, model, asked = _run_tier(tmp_path, monkeypatch, "Consumption", capacity=0)
    assert asked == ["Requests"]
    assert {"OBS-001", "SEC-010", "SEC-012", "USE-002"}.isdisjoint(found)  # features this tier does not have
    assert "OBS-005" in found and "Consumption tier cannot" in found["REL-003"]["evidence"]
    v2 = model["instances"][0]["modules"]["07-target-readiness"]["data"]["v2"]
    assert v2["target"] == "Standard v2" and "optional" in v2["reasons"][0]
    assert "cannot send request logs" in " ".join(g for _, g, _ in model["blindSpots"])


def test_capacity_uses_the_busiest_hour_not_short_spikes(tmp_path, monkeypatch):
    found, _, _ = _run_tier(tmp_path, monkeypatch, "Standard", capacity=2, load={"Capacity": 55})
    assert "USE-002" not in found  # the 99% spike is ignored
    found, _, _ = _run_tier(tmp_path, monkeypatch, "Standard", capacity=1, load={"Capacity": 55})
    assert "with 1 unit(s)" in found["USE-002"]["evidence"]


def test_token_limit_advice_on_consumption():
    from types import SimpleNamespace

    from assess.modules import m03_ai_policy

    api = {"id": "chat", "name": "Chat", "family": "proxiedModelApi", "subscriptionRequired": True, "operations": []}
    config = {"policies": {}, "backends": [], "apis": [api]}
    res = m03_ai_policy.run(SimpleNamespace(name="x", environment="prod"), {"sku": "Consumption"}, config)
    evidence = next(f["evidence"] for f in res["findings"] if f["ruleId"] == "AI-001")
    assert "Consumption tier does not support this policy" in evidence
    assert "OBS-002" not in {f["ruleId"] for f in res["findings"]}


def test_unreadable_instance_is_not_reported_as_healthy(tmp_path, monkeypatch, capsys):
    from assess.report.model import load
    from assess.report.workbook import summary_rows

    FakeAzure.data = all_fixtures()
    monkeypatch.setattr(cli, "ReadOnlyAzure", FakeAzure)
    typo = f"  - {{name: apim-typo, environment: prod, subscriptionId: {SUB}, resourceGroup: rg-x}}\n"
    good = f"  - {{name: apim-contoso-dev, environment: dev, subscriptionId: {SUB}, resourceGroup: rg-dev}}\n"

    def run(entries, name):
        (tmp_path / "i.yaml").write_text("instances:\n" + entries)
        return cli.main(["run", "--config", str(tmp_path / "i.yaml"), "--out", str(tmp_path / name)])

    assert run(good + typo, "some") == 0
    assert "not assessed: apim-typo" in capsys.readouterr().err
    rows = {r["Instance"]: r for r in summary_rows(load(tmp_path / "some"))}
    assert (rows["apim-typo"]["Assessed"], rows["apim-typo"]["High issues"]) == ("not read", "unknown")
    assert rows["apim-contoso-dev"]["High issues"] > 0
    assert run(typo, "none") == 1


def test_token_validation_on_a_rest_api_is_shown():
    from assess.report.model import api_rows

    api = {"id": "orders", "name": "Orders", "path": "o", "family": "rest", "subscriptionRequired": True}
    policies = {"api:orders": '<inbound><validate-jwt header-name="Authorization" /></inbound>'}
    config = {"status": "ok", "data": {"apis": [api, {**api, "id": "open", "subscriptionRequired": False}], "policies": policies}}
    rows = api_rows([{"name": "a", "environment": "dev", "modules": {"02-config-export": config}}], [])
    assert [r["callerAuth"] for r in rows] == ["token (Entra ID or JWT)", "none found"]


def test_workspace_objects_are_read_and_kept_apart(out):
    from assess.report.model import load

    model = load(out)
    apis = {a["api"]: a for a in model["apis"] if a["instance"] == "apim-contoso-prod"}
    sales = apis["[sales] orders"]
    assert sales["callerAuth"] == "token (Entra ID or JWT)"  # from the fragment of the workspace, not the service one
    assert apis["orders"]["callerAuth"] == "subscription key"
    assert [b["host"] for b in _backends(out) if b["api"] == "[sales] orders"] == ["sales.contoso.example"]
    assert "REL-007" not in {f["ruleId"] for f in findings(out) if f["asset"] == "[sales] orders"}  # limited by the workspace policy
    caller = next(r for r in model["flow"] if r["api"] == "[sales] orders")
    assert caller["consumer"] == "subscription [sales] Sales app"
    assert "SEC-005" not in {f["ruleId"] for f in findings(out) if f["asset"] == "[sales] s1"}  # one workspace, not all APIs
    gaps = " ".join(g for _, g, _ in model["blindSpots"])
    assert "Workspace(s) not readable: locked" in gaps


def _access(api=None, products=(), **policies):
    api = {"id": "a", "subscriptionRequired": False, "operations": [], "products": [p["id"] for p in products], **(api or {})}
    named = {k.replace("__", ":").replace("_op_", "/"): f"<policies><inbound>{v}</inbound></policies>" for k, v in policies.items()}
    return caller_access(api, {"policies": named, "products": list(products)})


def test_other_ways_to_identify_callers_are_not_anonymous():
    assert _access(api__a="<base />")["auth"] == "anonymous"
    assert _access(api__a="<validate-client-certificate />")["auth"] == "clientCertificate"
    assert _access(api__a='<choose><when condition="@(context.Request.Certificate == null)" /></choose>')["auth"] == "clientCertificate"
    assert _access(api__a='<return-response><set-status code="401" /></return-response>')["auth"] == "custom"
    assert _access(api__a='<ip-filter action="allow"><address>10.0.0.1</address></ip-filter>')["auth"] == "networkOnly"
    assert _access(api__a='<ip-filter action="forbid"><address>10.0.0.1</address></ip-filter>')["auth"] == "anonymous"


def test_an_api_is_as_protected_as_its_weakest_operation():
    ops = {"operations": [{"name": "get", "method": "GET"}, {"name": "post", "method": "POST"}, {"name": "cors", "method": "OPTIONS"}]}
    one = _access(ops, **{"op:a/get": "<base /><validate-jwt />"})
    assert (one["auth"], one["openOperations"], one["operations"]) == ("anonymous", ["post"], 2)
    assert _access(ops, **{"op:a/get": "<validate-jwt />", "op:a/post": "<validate-jwt />"})["auth"] == "entra"
    # Without <base />, the token check of the broader scope does not run.
    assert _access({}, **{"global": "<validate-jwt />", "api:a": "<set-header />"})["auth"] == "anonymous"
    assert _access({}, **{"global": "<validate-jwt />", "api:a": "<base /><set-header />"})["auth"] == "entra"


def test_open_product_makes_a_protected_api_anonymous():
    needs_key = {"subscriptionRequired": True}
    closed, opened = {"id": "p", "subscriptionRequired": True}, {"id": "p", "subscriptionRequired": False}
    assert _access(needs_key, [closed])["auth"] == "subscriptionKey"
    assert _access(needs_key, [opened]) == {"auth": "anonymous", "openProduct": "p", "openOperations": [], "operations": 0}
    assert _access(needs_key, [opened], **{"product:p": "<base /><validate-jwt />"})["auth"] == "entra"


def test_risky_policy_settings():
    assert pol.cors_any_origin('<cors allow-credentials="true"><allowed-origins><origin>*</origin></allowed-origins></cors>') == [True]
    assert pol.cors_any_origin("<cors><allowed-origins><origin>https://a.example</origin></allowed-origins></cors>") == []
    weak = '<validate-jwt require-signed-tokens="false"><openid-config url="x" /></validate-jwt>'
    assert pol.weak_token_checks(weak) == (["require-signed-tokens"], True)
    assert pol.weak_token_checks("<validate-jwt><audiences><audience>a</audience></audiences></validate-jwt>") == ([], False)
    assert not pol.has_element(pol.strip_comments("<inbound><!-- <rate-limit /> --><base /></inbound>"), "rate-limit")


def _posture(policies, inventory=None, **config):
    api = {"id": "a", "family": "rest", "subscriptionRequired": True, "operations": [], "products": [], "serviceUrl": "http://b.example"}
    empty = dict.fromkeys(("namedValues", "policyRedactions", "backends", "subscriptions", "products"), [])
    return m06_security.run(
        SimpleNamespace(name="i", environment="prod"), inventory or {}, {**empty, "apis": [api], "policies": policies, **config}
    )


def test_policy_that_skips_its_parent_is_reported_only_when_it_loses_a_control():
    def skipped(global_inbound):
        policies = {"global": f"<inbound>{global_inbound}</inbound>", "api:a": "<inbound><set-header /></inbound>"}
        return {f["ruleId"]: f["evidence"] for f in _posture(policies)["findings"]}

    lost = skipped('<rate-limit calls="5" renewal-period="1" />')
    assert "rate limit" in lost["SEC-031"] and "REL-007" in lost and "SEC-032" in lost
    assert "SEC-031" not in skipped("<set-variable />")


def test_certificates_close_to_expiry():
    def on(days):
        return (datetime.now(UTC) + timedelta(days=days, hours=1)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")

    hosts = [
        {"hostName": "api.contoso.example", "certificateSource": "Custom", "expires": on(10)},
        {"hostName": "vault.contoso.example", "certificateSource": "KeyVault", "expires": on(60)},  # renews: too early to report
        {"hostName": "x.azure-api.net", "certificateSource": "BuiltIn", "expires": on(1)},
    ]
    client = [{"name": "partner", "expires": on(80), "keyVault": False}, {"name": "old", "expires": on(-3), "keyVault": True}]
    result = _posture({}, {"hostnames": hosts}, certificates=client)["findings"]
    due = {f["asset"]: f["severity"] for f in result if f["ruleId"] == "SEC-026"}
    assert due == {"api.contoso.example": "high", "client certificate partner": "medium", "client certificate old": "high"}


def test_administration_and_operations_checks(out):
    dev, prod = rule_ids(out, "apim-contoso-dev"), rule_ids(out, "apim-contoso-prod")
    assert {"SEC-021", "SEC-022", "SEC-023", "SEC-024", "SEC-025"} <= dev
    assert {"SEC-021", "SEC-022", "SEC-023", "SEC-024"}.isdisjoint(prod)
    assert {"OBS-006", "REL-005", "REL-006", "USE-004"} <= prod
    inventory = (out / "apim-contoso-dev" / "01-inventory.json").read_text()
    assert "22222222-2222-2222-2222-222222222222" not in inventory  # who holds a role is never kept


def test_alert_rules_that_cover_the_instance():
    from assess.modules.m01_inventory import _alerts

    r, ws = rid("a", "rg"), "/subscriptions/s/workspaces/law"

    def rule(scope, **more):
        return {"properties": {"enabled": True, "scopes": [scope], **more}}

    query = {"criteria": {"allOf": [{"query": "ApiManagementGatewayLogs | count"}]}}
    assert _alerts([rule(r.upper())], [], r, set()) == 1
    assert _alerts([rule(r.split("/providers")[0], targetResourceType="Microsoft.Compute/virtualMachines")], [], r, set()) == 0
    assert _alerts([], [rule(ws, **query), rule(ws, criteria={"allOf": [{"query": "Perf"}]})], r, {ws}) == 1
    assert _alerts(None, [], r, set()) is None  # not readable is not the same as none


def test_unreadable_settings_are_blind_spots_not_findings(tmp_path, monkeypatch):
    data = all_fixtures()
    for key in [k for k in data if "Microsoft.Insights/metricAlerts" in k or "roleAssignments" in k or "autoscaleSettings" in k]:
        del data[key]
    FakeAzure.data = data
    monkeypatch.setattr(cli, "ReadOnlyAzure", FakeAzure)
    (tmp_path / "i.yaml").write_text(CONFIG)
    assert cli.main(["run", "--config", str(tmp_path / "i.yaml"), "--out", str(tmp_path / "out")]) == 0
    assert {"OBS-006", "REL-005", "SEC-023", "SEC-024"}.isdisjoint(rule_ids(tmp_path / "out", "apim-contoso-prod"))
    assert "autoscale settings" in (tmp_path / "out" / "report.md").read_text()


def test_memory_reported_before_the_gateway_ran_is_ignored():
    from assess.modules.m05_usage import _busiest

    hours = [f"2026-12-31T{h:02}:00:00Z" for h in range(6, 11)]
    memory = dict(zip(hours, (100, 100, 70, 20, 25), strict=True))  # created at 08:26: the 08:00 value is a mix
    cpu = dict(zip(hours[2:], (3, 5, 2), strict=True))
    load = {"MemoryPercent_Gateway": memory, "CpuPercent_Gateway": cpu}
    assert _busiest(load, "2026-12-31T08:26:00Z") == {"metric": "MemoryPercent_Gateway", "avg": 22.5, "peak": 25}
    assert _busiest(load, "2026-12-31T10:05:00Z") is None  # too new to judge


def test_logs_without_tls_versions_are_a_blind_spot(tmp_path, monkeypatch):
    class NoTls(FakeAzure):
        def kql(self, customer_id, query, timespan):
            if "by ClientTlsVersion" in query:
                return [{"ClientTlsVersion": "", "requests": 9, "callers": 1}]
            return super().kql(customer_id, query, timespan)

    FakeAzure.data = all_fixtures()
    monkeypatch.setattr(cli, "ReadOnlyAzure", NoTls)
    (tmp_path / "i.yaml").write_text(CONFIG)
    assert cli.main(["run", "--config", str(tmp_path / "i.yaml"), "--out", str(tmp_path / "out")]) == 0
    assert "USE-004" not in rule_ids(tmp_path / "out", "apim-contoso-prod")
    assert "don't say which TLS version" in (tmp_path / "out" / "report.md").read_text()
