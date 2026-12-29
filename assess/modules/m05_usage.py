"""05 Usage and sizing: KQL on Log Analytics plus Azure Monitor metrics."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from assess.azure import AccessError, ReadOnlyAzure
from assess.rules import finding

MAX_ROWS = 2000


class Skip(Exception):
    pass


def _queries(rid: str) -> dict[str, str]:
    r = rid.lower()
    gw = f"ApiManagementGatewayLogs | where tolower(_ResourceId) == '{r}'"
    llm = f"ApiManagementGatewayLlmLog | where tolower(_ResourceId) == '{r}'"
    return {
        "totals": gw
        + """
| summarize requests=count(), p50Ms=percentile(TotalTime, 50), p95Ms=percentile(TotalTime, 95),
    e4xx=countif(ResponseCode between (400 .. 499)), e5xx=countif(ResponseCode >= 500), r429=countif(ResponseCode == 429)""",
        "topApis": gw
        + """
| summarize requests=count(), r429=countif(ResponseCode == 429), e5xx=countif(ResponseCode >= 500), p95Ms=percentile(TotalTime, 95) by ApiId
| top 500 by requests""",
        "callers": gw
        + """
| where isnotempty(ApiId)
| summarize requests=count(), r4xx=countif(ResponseCode between (400 .. 499)), lastSeen=max(TimeGenerated)
    by ApiId, ApimSubscriptionId, CallerIpAddress
| top """
        + f"{MAX_ROWS} by requests",
        # Host only: full backend URLs can carry keys or personal data.
        "backends": gw
        + """
| where isnotempty(BackendUrl) and isnotempty(ApiId)
| extend Host=tolower(tostring(parse_url(BackendUrl).Host))
| summarize requests=count(), noAnswer=countif(isnull(BackendResponseCode)), b5xx=countif(BackendResponseCode >= 500), r429=countif(BackendResponseCode == 429),
    p95Ms=percentile(BackendTime, 95), lastSeen=max(TimeGenerated) by ApiId, BackendId, Host
| top """
        + f"{MAX_ROWS} by requests",
        "modelsByApi": llm
        + """
| summarize ModelName=take_anyif(ModelName, isnotempty(ModelName)), DeploymentName=take_anyif(DeploymentName, isnotempty(DeploymentName))
    by CorrelationId
| join kind=inner ("""
        + gw
        + """ | project CorrelationId, ApiId) on CorrelationId
| summarize calls=count() by ApiId, ModelName, DeploymentName | order by calls desc | take 500""",
        "noApi": gw + " | where isempty(ApiId) | summarize requests=count(), callers=dcount(CallerIpAddress)",
        "peakHour": gw + " | summarize requests=count() by hour=bin(TimeGenerated, 1h) | top 1 by requests",
        "tokensByModel": llm
        + """
| where isnotempty(ModelName)
| summarize promptTokens=sum(PromptTokens), completionTokens=sum(CompletionTokens), totalTokens=sum(TotalTokens), calls=dcount(CorrelationId)
    by ModelName, DeploymentName | order by totalTokens desc""",
        "tokensByCaller": llm
        + """
| where TotalTokens > 0
| summarize totalTokens=sum(TotalTokens) by CorrelationId
| join kind=inner ("""
        + gw
        + """ | project CorrelationId, ApiId, ApimSubscriptionId) on CorrelationId
| extend Caller=iff(isempty(ApimSubscriptionId), "(no subscription key)", ApimSubscriptionId)
| summarize totalTokens=sum(totalTokens), calls=count() by Caller, ApiId | order by totalTokens desc | take 25""",
    }


def workspace_for(inst, inventory: dict) -> str:
    if inst.log_analytics_workspace_id:
        return inst.log_analytics_workspace_id
    for d in inventory.get("diagnosticSettings", []):
        if d.get("workspaceId") and d.get("dedicatedTables"):
            return d["workspaceId"]
    return ""


def run(az: ReadOnlyAzure, inst, inventory: dict, window_days: int) -> dict:
    ws = workspace_for(inst, inventory)
    data: dict = {"windowDays": window_days, "workspaceConfigured": bool(ws), "queries": {}, "errors": {}}
    end = datetime.now(UTC)
    start = end - timedelta(days=window_days)
    timespan = f"{start:%Y-%m-%dT%H:%M:%SZ}/{end:%Y-%m-%dT%H:%M:%SZ}"

    # Metrics (Monitoring Reader). Capacity applies to classic tiers.
    metrics = {}
    for name, agg in (("Capacity", "Average,Maximum"), ("Requests", "Total")):
        try:
            m = az.get(
                f"{inst.resource_id}/providers/Microsoft.Insights/metrics",
                "2023-10-01",
                {"metricnames": name, "timespan": timespan, "interval": "PT1H", "aggregation": agg},
            )
        except AccessError as e:
            data["errors"][f"metric:{name}"] = str(e)
            continue
        pts = [p for series in m.get("value", []) for ts in series.get("timeseries", []) for p in ts.get("data", [])]
        if name == "Capacity":
            avgs = [p["average"] for p in pts if p.get("average") is not None]
            maxs = [p["maximum"] for p in pts if p.get("maximum") is not None]
            metrics[name] = {"avg": round(sum(avgs) / len(avgs), 1) if avgs else None, "max": max(maxs) if maxs else None}
        else:
            metrics[name] = {"total": sum(p.get("total") or 0 for p in pts)}
    if metrics:
        data["metrics"] = metrics

    if not ws:
        data["errors"]["logs"] = "No Log Analytics workspace configured or found in diagnostic settings"
    else:
        try:
            wsr = az.get(ws, "2023-09-01")
            customer_id = wsr["properties"]["customerId"]
        except (AccessError, KeyError) as e:
            customer_id = ""
            data["errors"]["logs"] = f"Workspace not readable: {e}"
        if customer_id:
            for key, q in _queries(inst.resource_id).items():
                try:
                    data["queries"][key] = az.kql(customer_id, q, timespan)
                except AccessError as e:
                    data["errors"][key] = str(e)

    if not data["queries"] and "metrics" not in data:
        raise Skip("; ".join(f"{k}: {v}" for k, v in data["errors"].items()))
    return {"data": data, "findings": _findings(inst, data)}


def _findings(inst, d: dict) -> list[dict]:
    f = []
    totals = (d["queries"].get("totals") or [{}])[0] if d["queries"].get("totals") else {}
    req = totals.get("requests") or 0
    for api in d["queries"].get("topApis") or []:
        n, r429 = api.get("requests") or 0, api.get("r429") or 0
        if r429 >= 5 and r429 / max(n, 1) > 0.02:
            f.append(finding("USE-001", inst, f"{r429} of {n} requests ({100 * r429 / n:.1f}%) returned 429.", asset=api.get("ApiId", "")))
    if req:
        if (totals.get("e5xx") or 0) / req > 0.01:
            f.append(finding("USE-003", inst, f"{totals['e5xx']} of {req} requests ({100 * totals['e5xx'] / req:.1f}%) returned 5xx."))
    cap = (d.get("metrics") or {}).get("Capacity")
    if cap and (cap.get("max") or 0) >= 70:
        f.append(finding("USE-002", inst, f"Capacity peaked at {cap['max']}% (average {cap['avg']}%)."))
    return f
