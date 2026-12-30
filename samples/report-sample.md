# API Management assessment

> Community accelerator, not an official Microsoft tool. Validate findings against Microsoft Learn.

Run: 2026-12-30T08:33:49Z · Instances: 2 · Findings: 64

Full detail is in **apim-assessment.xlsx**.

## Health per instance

| Instance | Env | SKU | Overall | Security | AI governance | Reliability | Observability | Consistency | High | v2 option | v2 readiness | AI Gateway in region |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| apim-contoso-dev | dev | Developer | 65 | 0 | 54 | 93 | 79 | 100 | 11 | Basic v2 | blocker | no |
| apim-contoso-prod | prod | Premium | 73 | 18 | 83 | 86 | 86 | 93 | 3 | Premium v2 | workaround | no |

## Top quick wins

- **Model API has no token limit** (high, apim-contoso-dev / chat): Add llm-token-limit keyed on the caller identity to cap token consumption. [Learn](https://learn.microsoft.com/azure/api-management/llm-token-limit-policy)
- **Credential stored as a plain named value** (high, apim-contoso-dev / partner-key): Mark the named value as secret, or better, move it to Key Vault and reference it. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **Literal credential in policy XML** (high, apim-contoso-dev / api:billing): Replace the literal with a named value reference ({{name}}) backed by Key Vault, then rotate the exposed credential. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **Literal credential in policy XML** (high, apim-contoso-dev / api:chat): Replace the literal with a named value reference ({{name}}) backed by Key Vault, then rotate the exposed credential. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **Literal credential in backend settings** (high, apim-contoso-dev / chat-openai-endpoint): Reference a Key Vault-backed named value in the backend credentials, or use managed identity, then rotate the credential. [Learn](https://learn.microsoft.com/azure/api-management/backends)
- **Literal credential in backend settings** (high, apim-contoso-dev / orders): Reference a Key Vault-backed named value in the backend credentials, or use managed identity, then rotate the credential. [Learn](https://learn.microsoft.com/azure/api-management/backends)
- **API open to anonymous callers** (high, apim-contoso-dev / public-status): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **App keeps a credential in a plain environment variable** (high, apim-contoso-prod / Container App: orders-bot): Move the value to a Container Apps secret or Key Vault reference, or better, call the gateway with the app's managed identity and drop the key. [Learn](https://learn.microsoft.com/azure/container-apps/manage-secrets)
- **API open to anonymous callers** (high, apim-contoso-prod / public-status): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **Model API emits no token metrics** (medium, apim-contoso-dev / chat): Add llm-emit-token-metric with caller and API dimensions for chargeback and monitoring. [Learn](https://learn.microsoft.com/azure/api-management/llm-emit-token-metric-policy)

## v2 upgrade (all APIs)

| Plan | APIs |
|---|---|
| wave 2 | 7 |
| stay on current tier | 1 |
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
- **vm-batch** (Virtual machine) -> apim-contoso-prod: client IP in gateway logs
- **aks-contoso** (AKS cluster) -> apim-contoso-prod: client IP in gateway logs
- **orders-api** (App Service) -> apim-contoso-prod: client IP in gateway logs

## End to end

| Instance | APIs | With a caller | With a backend | Named app | Key only | Unknown |
|---|---|---|---|---|---|---|
| apim-contoso-dev | 5 | 0 | 4 | no logs | no logs | no logs |
| apim-contoso-prod | 6 | 5 | 4 | 60% | 26% | 14% |

What this run could not see:

- apim-contoso-dev: No gateway logs, so real callers and backend traffic are unknown. Send GatewayLogs to Log Analytics in resource-specific tables, wait for normal traffic, then run again.
- apim-contoso-dev: 1 self-hosted gateway(s): their calls may be missing from the cloud logs. Check that these gateways send logs to the same workspace.
- apim-contoso-dev: Backend address not known for: public-status. A policy sets it or answers the call itself. Ask the API owner.
- apim-contoso-dev: Owner not known for backend(s): billing.contoso.example, claims.contoso.example. Ask who runs them. If they are in another Azure subscription, add it to consumerSubscriptions and run again.
- apim-contoso-prod: 11 calls have no known caller, on: orders, public-status. Ask the API owners who calls these, then require a subscription key or a Microsoft Entra token.
- apim-contoso-prod: 1 subscription key(s) name a key, not an app: Team A. Ask the owner of each key which apps use it. One key can be shared by several apps.
- apim-contoso-prod: Calls arrive through Application Gateway agw-contoso, which hides the original client IP. Check the access logs of that resource for the original callers.
- apim-contoso-prod: 30 calls from 4 address(es) matched no API. They are not in the tables below. Usually wrong URLs or internet scanning. If you don't expect them, consider a web application firewall in front.
- apim-contoso-prod: Backend address not known for: prod-only, public-status. A policy sets it or answers the call itself. Ask the API owner.
- apim-contoso-prod: Owner not known for backend(s): billing.contoso.example, claims.contoso.example, orders-old.contoso.example. Ask who runs them. If they are in another Azure subscription, add it to consumerSubscriptions and run again.
- (all): Apps on App Service, Functions, VMs and AKS are matched by IP address only, because their settings are not read. Confirm every match marked likely with the app owner.
