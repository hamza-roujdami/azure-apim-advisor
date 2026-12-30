# azure-apim-advisor: instructions for coding agents

Read-only assessment toolkit for Azure API Management instances on **any tier** (classic, v2, Consumption)
that carry REST APIs and AI workloads (model APIs, MCP servers, agents). **Assessment comes first; it is not a
migration tool.** The goal is to understand the gateway end to end (consumers, APIs, policies, backends, AI models,
MCP tools), then recommend improvements from Microsoft guidance. A move to v2 or Azure AI Gateway is one possible
outcome. The result is one Excel workbook.

To **run an assessment** for the user, use the `azure-apim-advisor` skill (`.agents/skills/azure-apim-advisor/SKILL.md`).

## Non-negotiable rules

1. READ-ONLY. `assess/` reaches Azure only through `ReadOnlyAzure` in `assess/azure.py` (ARM GET, data-plane GET,
   KQL). Never add write methods, and never call `listSecrets`, `listValue` or `listKeys`. Only `lab/` writes, and
   only to a lab subscription when the user explicitly asks.
2. No secret values in any output. Record that a secret exists and where it is stored (`assess/redact.py`).
3. Generic: no customer names, tenant IDs, subscription IDs or host names in code, docs, samples or tests.
   Real targets live only in `config/instances.yaml` (git-ignored).
4. Every rule in `rules/*.yaml` has a Microsoft Learn URL. Verify tier and feature behaviour on Microsoft Learn first.
5. Fail soft: a missing permission or data source marks a module `skipped` with the reason.
6. Each module writes `out/<instance>/<module>.json` (or `out/_all/` for cross-instance modules); the report step
   reads only those files.

## Layout

- `assess/modules/m01..m09_*.py`: inventory, configuration and workload types, AI governance, drift, usage,
  security, target readiness, consumers, backends.
- `assess/tiers.py`: tier families and what each tier supports. Never assume classic; check here before adding a rule.
- `assess/estate.py`: names the Azure resources behind client IPs and backend hosts (ARM GET only).
- `rules/*.yaml`: titles, severities, recommendations, fixes and Learn links.
- `assess/report/`: assessment model, Excel workbook, summary markdown, optional move options workbook. Keep the main
  workbook short: a sheet or column must help the reader decide something.
- `lab/`: Bicep, scripts and agents for the test lab (writes to Azure).

## Checks before finishing a change

```bash
.venv/bin/ruff check assess tests && .venv/bin/ruff format --check assess tests && .venv/bin/python -m pytest -q
```
