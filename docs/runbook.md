# Runbook: run the assessment in Azure Cloud Shell

1. Open [Azure Cloud Shell](https://shell.azure.com) (PowerShell or Bash) and sign in with an account
   that has the roles in [access.md](access.md).
2. Get the code:
   ```bash
   git clone https://github.com/hamza-roujdami/apim-ai-gateway-assess.git
   cd apim-ai-gateway-assess
   pip install --user -r requirements.txt
   ```
3. Describe your instances:
   ```bash
   cp config/instances.sample.yaml config/instances.yaml
   code config/instances.yaml   # set name, environment, subscriptionId, resourceGroup
   ```
4. Run:
   ```bash
   pwsh ./Invoke-Assessment.ps1        # or: python3 -m assess run
   ```
5. Download `out/apim-assessment.xlsx` (Cloud Shell: **Manage files > Download**).

## Options

| Need | Command |
| --- | --- |
| Only some modules | `python3 -m assess run --modules 01,02,03,06,07` |
| Rebuild the workbook without calling Azure | `python3 -m assess report --out out` |
| Add Microsoft's AI view (`migrate-apim collect`, read-only) | `python3 -m assess run --migrate-apim <path-to>/tools/migrate-apim` |

## Timing

About 1 to 2 minutes per instance for 10 APIs. Operation policies cost one call per operation,
so large instances take longer.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `Azure CLI token request failed` | Run `az login` (or `az login --tenant <tenant>`). |
| A module shows `skipped` with HTTP 403 | Missing role; see [access.md](access.md). The rest of the report is still valid. |
| `05-usage` skipped: no workspace | No diagnostic setting with resource-specific tables. Add `logAnalyticsWorkspaceId` to the instance in `instances.yaml`. |
| Usage tables are empty | Logs need diagnostic settings with **resource-specific** destination tables, and Azure Monitor logging enabled for APIs (see finding OBS-004). New settings can take several minutes to apply. |

## Handling the output

`out/` contains the customer's configuration (no secret values). Treat it as confidential;
it is git-ignored.
