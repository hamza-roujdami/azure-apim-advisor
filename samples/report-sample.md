# API Management assessment

> Community accelerator, not an official Microsoft tool. Provided as-is, without support. Validate findings against Microsoft Learn before acting.

Run: 2026-12-31T08:51:18Z. Full detail is in **apim-assessment.xlsx**.

## Your instances

| Instance | Environment | Tier | Assessed | High issues | Medium issues | APIs | Of which AI (models, MCP, agents) | Known consumers | Requests | Log window (days) | 5xx % | 429 % | Latency p95 (ms) | Capacity, busiest hour % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| apim-contoso-dev | dev | Developer | yes | 8 | 17 | 5 | 2 | 0 | no logs | 7 |  |  |  | 40 |
| apim-contoso-prod | prod | Premium | yes | 3 | 15 | 7 | 2 | 6 | 1000 | 7 | 0.2 | 5.0 | 300 | 40 |

## What to fix first

- **Literal credential in policy XML** (high, 2 affected): Replace the literal with a named value reference ({{name}}) backed by Key Vault, then rotate the exposed credential. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **Literal credential in backend settings** (high, 2 affected): Reference a Key Vault-backed named value in the backend credentials, or use managed identity, then rotate the credential. [Learn](https://learn.microsoft.com/azure/api-management/backends)
- **API open to anonymous callers** (high, 2 affected): Require a subscription key or validate a Microsoft Entra token on the API. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **Model API has no token limit** (high, 1 affected): Add llm-token-limit keyed on the caller identity to cap token consumption. [Learn](https://learn.microsoft.com/azure/api-management/llm-token-limit-policy)
- **App keeps a credential in a plain environment variable** (high, 1 affected): Move the value to a Container Apps secret or Key Vault reference, or better, call the gateway with the app's managed identity and drop the key. [Learn](https://learn.microsoft.com/azure/container-apps/manage-secrets)
- **Credential stored as a plain named value** (high, 1 affected): Mark the named value as secret, or better, move it to Key Vault and reference it. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-properties)
- **API accepts unencrypted HTTP** (high, 1 affected): Turn off HTTP and WS on the API and keep HTTPS or WSS only, after checking that no caller still uses them. [Learn](https://learn.microsoft.com/azure/api-management/policy-reference)
- **AI workload identifies callers by subscription key only** (high, 3 affected): Validate a Microsoft Entra token so each app or agent has its own identity, then key limits and metrics on that identity. [Learn](https://learn.microsoft.com/azure/api-management/authentication-authorization-overview)
- **Legacy TLS or SSL protocols enabled** (high, 1 affected): Disable TLS 1.0, TLS 1.1 and SSL 3.0 after confirming clients and backends support TLS 1.2. [Learn](https://learn.microsoft.com/azure/api-management/api-management-howto-manage-protocols-ciphers)
- **REST API has no rate limit** (medium, 7 affected): Add a rate limit per caller, so that one caller cannot overload the backend. Start with a limit well above normal use. [Learn](https://learn.microsoft.com/azure/api-management/rate-limit-by-key-policy)

## Who calls the gateway

| Consumer | Identified by | Instance | APIs | Requests | Status |
|---|---|---|---|---|---|
| direct-agent | Foundry prompt agent | (none) |  |  | bypasses the gateway |
| orders-bot | Container App | apim-contoso-prod | orders | 40 | calls seen |
| subscription Team A | Subscription key | apim-contoso-prod | chat, billing, orders | 21 | calls seen |
| (unknown callers) | Unknown | apim-contoso-prod | public-status, orders | 11 | calls seen |
| vm-batch | Virtual machine | apim-contoso-prod | public-status | 8 | calls seen |
| subscription [sales] Sales app | Subscription key | apim-contoso-prod | [sales] orders | 4 | calls seen |
| orders-hosted | Foundry hosted agent | apim-contoso-prod | chat |  | set up to call; calls not matched to it |
| support-agent | Foundry prompt agent | apim-contoso-prod | chat, orders-mcp |  | set up to call; calls not matched to it |

## What this run could not see

- apim-contoso-dev: No gateway logs, so real callers and backend traffic are unknown. Send GatewayLogs to Log Analytics in resource-specific tables, wait for normal traffic, then run again.
- apim-contoso-dev: 1 self-hosted gateway(s): their calls may be missing from the cloud logs. Check that these gateways send logs to the same workspace.
- apim-contoso-dev: Backend address not known for: public-status. A policy sets it or answers the call itself. Ask the API owner.
- apim-contoso-dev: Owner not known for backend(s): billing.contoso.example, claims.contoso.example. Ask who runs them. If they are in another Azure subscription, add it to consumerSubscriptions and run again.
- apim-contoso-prod: 11 calls have no known caller, on: orders, public-status. Ask the API owners who calls these, then require a subscription key or a Microsoft Entra token.
- apim-contoso-prod: 2 subscription key(s) name a key, not an app: Team A, [sales] Sales app. Ask the owner of each key which apps use it. One key can be shared by several apps.
- apim-contoso-prod: Calls arrive through Application Gateway agw-contoso, which hides the original client IP. Check the access logs of that resource for the original callers.
- apim-contoso-prod: 30 calls from 4 address(es) matched no API. They are not in the End to end sheet. Usually wrong URLs or internet scanning. If you don't expect them, consider a web application firewall in front.
- apim-contoso-prod: Workspace(s) not readable: locked. Grant Reader on the instance, then run again.
- apim-contoso-prod: Workspaces are included, but calls through a separate workspace gateway may be missing from these logs. Ask the workspace owners where that gateway sends its logs.
- apim-contoso-prod: Backend address not known for: prod-only, public-status. A policy sets it or answers the call itself. Ask the API owner.
- apim-contoso-prod: Owner not known for backend(s): billing.contoso.example, claims.contoso.example, orders-old.contoso.example, sales.contoso.example. Ask who runs them. If they are in another Azure subscription, add it to consumerSubscriptions and run again.
- (all): Apps on App Service, Functions, VMs and AKS are matched by IP address only, because their settings are not read. Confirm every match marked likely with the app owner.
