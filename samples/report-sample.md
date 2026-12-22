# API Management assessment

> Community accelerator, not an official Microsoft tool. Validate findings against Microsoft Learn.

Run: 2026-12-22T06:24:30Z · Instances: 2 · Findings: 61

Full detail is in **apim-assessment.xlsx**.

## Health per instance

| Instance | Env | SKU | Overall | Security | AI governance | Reliability | Observability | Consistency | High | v2 target | v2 readiness | AI Gateway in region |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| apim-contoso-dev | dev | Developer | 65 | 0 | 54 | 93 | 79 | 100 | 9 | Basic v2 | blocker | no |
| apim-contoso-prod | prod | Premium | 73 | 18 | 83 | 86 | 86 | 93 | 3 | Premium v2 | workaround | no |

## Top quick wins

- **Model API has no token limit** (high, apim-contoso-dev / chat): Add llm-token-limit keyed on the caller identity to cap token consumption. [Learn](https://learn.microsoft.com/azure/api-management/llm-token-limit-policy)
- **Credential stored as a plain named value** (high, apim-contoso-dev / partner-key): Mark the named value as secret, or better, move it to Key Vault and reference it. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **Literal credential in policy XML** (high, apim-contoso-dev / api:chat): Replace the literal with a named value reference ({{name}}) backed by Key Vault, then rotate the exposed credential. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **Literal credential in backend settings** (high, apim-contoso-dev / chat-openai-endpoint): Reference a Key Vault-backed named value in the backend credentials, or use managed identity, then rotate the credential. [Learn](https://learn.microsoft.com/azure/api-management/backends)
- **API open to anonymous callers** (high, apim-contoso-dev / public-status): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **App keeps a credential in a plain environment variable** (high, apim-contoso-prod / Container App: orders-bot): Move the value to a Container Apps secret or Key Vault reference, or better, call the gateway with the app's managed identity and drop the key. [Learn](https://learn.microsoft.com/azure/container-apps/manage-secrets)
- **API open to anonymous callers** (high, apim-contoso-prod / public-status): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **Model API emits no token metrics** (medium, apim-contoso-dev / chat): Add llm-emit-token-metric with caller and API dimensions for chargeback and monitoring. [Learn](https://learn.microsoft.com/azure/api-management/llm-emit-token-metric-policy)
- **Model backend authenticated with a key** (medium, apim-contoso-dev / chat): Use the gateway's managed identity to call Azure OpenAI or Foundry, and disable key auth on the model resource when possible. [Learn](https://learn.microsoft.com/azure/api-management/authentication-managed-identity-policy)
- **MCP server policy reads the response body** (medium, apim-contoso-dev / orders-mcp): Remove context.Response.Body access from MCP server policies; it buffers the response and breaks streaming. [Learn](https://learn.microsoft.com/azure/api-management/export-rest-mcp-server)

## v2 upgrade (all APIs)

| Plan | APIs |
|---|---|
| wave 2 | 5 |
| stay on classic | 1 |
| confirm or retire | 3 |

## Azure AI Gateway (AI workloads)

| Verdict | AI workloads |
|---|---|
| not offered in region | 4 |

## Consumers

- **apim-prod-conn** (Foundry connection) -> apim-contoso-prod: ApiManagement connection
- **support-agent** (Foundry prompt agent) -> apim-contoso-prod: model via connection apim-prod-conn (ApiKey); MCP tool orders
- **direct-agent** (Foundry prompt agent) -> bypasses the gateway: model 'gpt-4.1-mini' called directly from the project, not through the gateway
- **orders-hosted** (Foundry hosted agent) -> apim-contoso-prod: model via connection apim-prod-conn (ApiKey) in AZURE_AI_MODEL_DEPLOYMENT_NAME
- **orders-bot** (Container App) -> apim-contoso-prod: environment variable APIM_URL
