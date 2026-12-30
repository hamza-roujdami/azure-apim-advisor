# Copilot instructions (azure-apim-advisor)

Read `AGENTS.md` first; it is shared with other coding agents. To run an assessment for the user,
use the `azure-apim-advisor` skill in `.agents/skills/`.

## Project purpose

This repository assesses Azure API Management instances on any tier and produces an Excel workbook
(summary, findings, end-to-end view), a Markdown summary and JSON findings. A second workbook, for v2 and
Azure AI Gateway, is written only with `--move-options`.
The assessment is read-only: it must not create, update or delete Azure resources, or expose secret values.

## Technology and layout

- Use Python 3.11+ for the assessment runner.
- Keep Azure Resource Manager access behind `assess/azure.py`.
- Keep secrets and customer configuration out of source control.
- Use Bicep for the lab infrastructure under `lab/infra/`.
- Follow the existing package layout; do not add unnecessary scaffolding.

## Safety invariants

- ARM calls must use GET and Log Analytics calls must use read-only KQL.
- Azure checks must fail soft when permissions or resources are unavailable.
- Findings must include evidence, severity, recommendation, and a Microsoft Learn source.
- Never log, return, or write secret values. Secret presence or storage location is sufficient.
- Do not deploy or change lab/customer infrastructure unless the user explicitly requests it.

## Microsoft and Azure guidance

- Prefer official Microsoft Learn guidance and Azure SDK/CLI patterns.
- For APIM and AI gateway configuration, use the Azure AI Gateway plugin and supported APIM policies.
- Support every tier (classic, v2, Consumption). Keep the assessment separate from readiness for a move to v2 or Azure AI Gateway.
- Distinguish workload types: REST, model API, MCP server, and agent.

## Verification

- Add focused tests for behavior changes.
- For code that imports `azure.py`, mock Azure/HTTP boundaries.
- Validate Bicep with the VS Code Bicep compiler or `az bicep build`.
- Do not run live Azure assessments or deployments without explicit approval.
