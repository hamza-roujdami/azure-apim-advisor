---
name: azure-apim-advisor
description: Run a read-only assessment of Azure API Management instances on any tier (classic, v2, Consumption) and explain the Excel workbook it produces (who calls the gateway, APIs, backends, AI models, MCP tools, findings, and optional v2 or Azure AI Gateway fit). Use when asked to assess APIM, review an APIM gateway, plan a move to a v2 tier or Azure AI Gateway, or explain assessment findings.
---

# Azure APIM Advisor

You help the user assess Azure API Management instances, on any tier, with this repository and act on the result.
The assessment is **read-only**: never create, change or delete Azure resources, and never read secret values
(no `listSecrets`, `listValue` or `listKeys`). The only exception is the `lab/` folder, and only when the user
explicitly asks to deploy the test lab.

## 1. Prepare

1. Check the tools: `python3 --version` (3.11+), `az version`, and `az account show`. If the user is not signed in,
   ask them to run `az login`; never run it for them.
2. Install dependencies in a virtual environment:
   `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`.
3. Build `config/instances.yaml` from `config/instances.sample.yaml`. Ask the user which instances to assess, or
   list candidates read-only with `az apim list --query "[].{name:name,rg:resourceGroup,sku:sku.name}" -o table`.
   Each instance needs `name`, `environment` (dev, test, uat, prod...), `subscriptionId` and `resourceGroup`.
   This file is git-ignored; never commit it.

## 2. Run

```bash
.venv/bin/python -m assess run --config config/instances.yaml --out out
```

Optional: add `--migrate-apim <path>/tools/migrate-apim` when Microsoft's Azure AI Gateway plugin is installed.
A run takes a few minutes per instance. Modules that cannot run are marked `skipped` with a reason; the run continues.

## 3. Check coverage before concluding

Read `out/run.json` and the **Coverage** sheet (or each `out/<instance>/*.json` `status`). A skipped module means
"unknown", not "no issue". *Not read* in the Summary means the instance could not be read. Explain missing roles using `docs/access.md`.

## 4. Explain the result

The deliverable is `out/apim-assessment.xlsx`. Use `out/findings.json` and `out/report.md` as sources.

Start with the **End to end** sheet: who calls each API, what is behind it, and the blind spots in Coverage. Say which matches
are *likely* rather than confirmed. Then cover:

1. **Assess and harden**: the Summary, the high issues in Findings, quick wins, consumers that bypass the gateway or use keys.

Only when the user considers a move, run `.venv/bin/python -m assess report --out out --move-options` (no Azure calls)
and explain `out/apim-move-options.xlsx`:

2. **v2 upgrade** (skip it for instances already on v2): matching v2 tier per instance and why, readiness, blockers and workarounds, network plan, waves per API, consumers to repoint.
3. **Azure AI Gateway**: only if AI workloads exist; region availability, AI consumers, AI backends, fit per workload.

Quote evidence and the Learn link from each finding. Do not invent findings that are not in the output.

## 5. Help act on it (without touching Azure)

- Draft policy or configuration changes from a finding's `fix` field, for the user to review and apply.
- Turn findings into backlog items (the Findings sheet has one row per issue, with Owner and Status columns).
- To rebuild the workbook without calling Azure: `.venv/bin/python -m assess report --out out`.

## Rules for changing this repository

Follow `AGENTS.md`: read-only Azure access through `assess/azure.py`, rules with a Microsoft Learn URL in
`rules/*.yaml`, fictional data in tests, `pytest` and `ruff` must pass.
