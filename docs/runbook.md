# Runbook: assess your API Management instances

## Before you start

- [ ] Agree who runs it: your platform team (recommended), or an adviser with guest access.
- [ ] The account has the roles in [access.md](access.md) (Reader is enough for most of the workbook).
- [ ] You have the list of instances: name, environment (dev, test, uat, prod...), subscription ID, resource group.
- [ ] Agree where the output goes: `out/` describes your systems. Treat it as confidential, and review it before sharing.

## Run (Cloud Shell or any machine with Python 3.11+ and Azure CLI)

```bash
git clone https://github.com/hamza-roujdami/azure-apim-advisor.git
cd azure-apim-advisor
python3 -m venv .venv && source .venv/bin/activate      # Cloud Shell: or use pip install --user
pip install -r requirements.txt

cp config/instances.sample.yaml config/instances.yaml  # edit: one entry per instance
az login                                                # Cloud Shell is already signed in
az account show                                         # confirm the tenant

python -m assess run --config config/instances.yaml --out out
```

Then download `out/apim-assessment.xlsx` (Cloud Shell: **Manage files > Download**).

A run usually takes a few minutes per instance. Keep the computer awake while it runs. Everything it does is a
read: ARM GET, Log Analytics queries, and (with the Foundry User role) reading Foundry agent definitions.

## Go through the workbook with your team

1. **Summary**: the state of each instance, and the ten issues to look at first.
2. **Coverage**: what this run could not see. Fix missing roles and run again if needed.
3. **End to end**: who calls each API and what is behind it. Confirm it with the API owners. Unknown callers need a name.
4. **Findings**: one row per issue. Agree an owner and a status: it becomes your backlog. **Finding details** has the
   evidence for each affected item.
5. **AI workloads**: only if AI models or MCP servers run behind the gateway.

The other sheets (Consumers, APIs, Backends, Instances, Drift) are there to look things up.

Some facts are not in Azure. Ask your team:

- Which business services depend on this gateway, and what availability do they need?
- Who owns each consumer, and what growth do you expect?
- Which compliance, data residency or network rules apply?
- How is configuration deployed today: portal, scripts, APIOps, Terraform or Bicep?
- Which AI model providers are approved, and are there token budgets per team?

## Options

| Need | Command |
| --- | --- |
| Only some modules | `python -m assess run --modules 01,02,03,06,07` |
| Plan a move to v2 or Azure AI Gateway ([details](moving.md)) | `python -m assess report --out out --move-options` |
| Rebuild the workbook without calling Azure | `python -m assess report --out out` |
| Add Microsoft's AI view (`migrate-apim collect`, read-only) | `python -m assess run --migrate-apim <path-to>/tools/migrate-apim` |
| Extra subscriptions where agents, apps and backends live | `consumerSubscriptions:` in `instances.yaml` |
| Model providers the tool cannot name (private IPs, custom hosts) | `modelProviderHosts:` in `instances.yaml` |
| PowerShell | `pwsh ./Invoke-Assessment.ps1` |

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `Azure CLI token request failed` | Run `az login` (or `az login --tenant <tenant-id>`). |
| `WARNING: not assessed`, or *not read* in the Summary | The instance could not be read. Check its name, subscription ID, resource group and your roles. |
| A module shows `skipped` with HTTP 403 | Missing role, see [access.md](access.md). The rest of the workbook is still valid. |
| `05-usage` skipped: no workspace | No diagnostic setting with resource-specific tables. Add `logAnalyticsWorkspaceId` to the instance. |
| Usage tables empty | Diagnostic settings need **resource-specific** tables, and Azure Monitor logging enabled for APIs (finding OBS-004). |
| Coverage says that agents or apps could not be read | No Reader on the subscription, or no Foundry User role on the Foundry account. |
| `pip install` fails behind a proxy | Use the organisation's package index: `pip install -r requirements.txt --index-url <url>`. |
