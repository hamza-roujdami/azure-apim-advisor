# API Management assessment

> Community accelerator, not an official Microsoft tool. Validate findings against Microsoft Learn.

Run: 2026-12-21T15:47:20Z · Instances: 3 · Findings: 73

Full detail is in **apim-assessment.xlsx**.

## Health per instance

| Instance | Env | SKU | Overall | Security | AI governance | Reliability | Observability | Consistency | High | Premium v2 | AI Gateway in region |
|---|---|---|---|---|---|---|---|---|---|---|---|
| apim-contoso-dev-lab | dev | Developer | 65 | 0 | 44 | 100 | 79 | 100 | 11 | blocker | yes |
| apim-contoso-uat-lab | uat | Developer | 85 | 54 | 83 | 93 | 100 | 97 | 3 | ok | yes |
| apim-contoso-prod-lab | prod | Developer | 87 | 80 | 83 | 78 | 100 | 93 | 1 | ok | yes |

## Top quick wins

- **Model API has no token limit** (high, apim-contoso-dev-lab / azure-openai): Add llm-token-limit keyed on the caller identity to cap token consumption. [Learn](https://learn.microsoft.com/azure/api-management/llm-token-limit-policy)
- **Model API has no token limit** (high, apim-contoso-dev-lab / partner-llm): Add llm-token-limit keyed on the caller identity to cap token consumption. [Learn](https://learn.microsoft.com/azure/api-management/llm-token-limit-policy)
- **Credential stored as a plain named value** (high, apim-contoso-dev-lab / partner-llm-key): Mark the named value as secret, or better, move it to Key Vault and reference it. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **Literal credential in policy XML** (high, apim-contoso-dev-lab / api:partner-llm): Replace the literal with a named value reference ({{name}}) backed by Key Vault, then rotate the exposed credential. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **API open to anonymous callers** (high, apim-contoso-dev-lab / learn-mcp): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **API open to anonymous callers** (high, apim-contoso-dev-lab / public-status): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **API open to anonymous callers** (high, apim-contoso-uat-lab / learn-mcp): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **Model API emits no token metrics** (medium, apim-contoso-dev-lab / azure-openai): Add llm-emit-token-metric with caller and API dimensions for chargeback and monitoring. [Learn](https://learn.microsoft.com/azure/api-management/llm-emit-token-metric-policy)
- **Model API emits no token metrics** (medium, apim-contoso-dev-lab / partner-llm): Add llm-emit-token-metric with caller and API dimensions for chargeback and monitoring. [Learn](https://learn.microsoft.com/azure/api-management/llm-emit-token-metric-policy)
- **Model backend authenticated with a key** (medium, apim-contoso-dev-lab / azure-openai): Use the gateway's managed identity to call Azure OpenAI or Foundry, and disable key auth on the model resource when possible. [Learn](https://learn.microsoft.com/azure/api-management/authentication-managed-identity-policy)

## Suggested targets

| Target | Workloads |
|---|---|
| Azure AI Gateway | 10 |
| Premium v2 | 7 |
| Stay on classic (harden) | 1 |
