# How it works

## What each module checks

| # | Module | What it looks at |
| --- | --- | --- |
| 01 | Inventory | Tier, units, autoscale, regions, zones, network, identity, domains, TLS and ciphers, diagnostics, alert rules, admin roles (counts only), management API settings |
| 02 | Configuration | APIs, operations, products, subscriptions, backends, named values, certificates, policies, at service level and in **workspaces**; workload type per API |
| 03 | AI governance | Token limits, token metrics, content safety, caller and backend identity, failover, MCP checks |
| 04 | Drift | Differences between environments (needs two or more instances) |
| 05 | Usage | Requests, latency, errors, 429s, tokens per model and caller, capacity, callers on old TLS versions |
| 06 | Security and API posture | Secrets, keys and subscriptions, portal sign-up, certificate expiry. Per API: how callers sign in, plain HTTP, CORS, token checks, rate limits, timeouts, request validation, versions, and policies that skip broader scopes |
| 07 | Target readiness | For instances not on v2 yet: matching v2 tier, v2 readiness per feature (ok, workaround, blocker), region availability, network plan, identity role assignments to re-create, Azure Advisor; Azure AI Gateway fit |
| 08 | Consumers | Foundry connections and agents, Container Apps, callers in the logs and the Azure resource behind each client IP: who calls what, and how |
| 09 | Backends | What is behind each API, configured or seen in the logs: Azure resource, sign-in, MCP tools and models |

Rules live in `rules/*.yaml`, each with its Microsoft Learn source.

A missing permission or data source skips that check and says why.

An API is judged by its **least protected operation**. An API that asks for a key but sits in a product without
subscriptions ("open product") counts as open, because callers don't need the key.

## What it can't check

These need tests, other tools or your team:

- the security of the backend code, and whether each user sees only their own data
- how much load the gateway and the backends can take, and whether your recovery plan works
- alert rules based on service health or the activity log, and roles granted through custom role definitions
- the settings of the developer portal beyond sign-up, and the content of external MCP servers

## How callers and backends are found

| Side | Found from | Limits |
| --- | --- | --- |
| **Consumers** | Foundry connections and agents, Container Apps settings, subscription keys, and the Azure resource behind each client IP (VM, AKS, App Service, Functions, Application Gateway, NAT gateway) | App Service, Functions and AKS matches are *likely*, not certain: their IPs are shared and their settings are not read. On-premises and partner apps show as an IP or a key |
| **Backends** | Backend objects and pools, API service URLs, URLs and calls inside policies, MCP tools, model deployments, and the hosts seen in the logs | API Management does not know the tools of an external MCP server. Backends outside the scanned subscriptions show as a host name |

Real callers and backend traffic need gateway logs in Log Analytics. Without them, you see the configuration only.
The Consumption tier can't send these logs.

## How it was tested

Two live runs, in our own lab:

| Run | Instances | What it covered |
| --- | --- | --- |
| 29 December 2026, version 0.3.0 | Developer, Basic and Standard | AI models, MCP servers, agents, and callers of many kinds |
| 31 December 2026, version 0.6.1 | Basic v2, Consumption and Developer | The checks added in 0.6, a workspace, alerts, autoscale and admin roles |

| What | Result |
| --- | --- |
| Findings | Compared with the known state of the lab. The problems found were fixed and the run was repeated |
| End to end view | Callers and backends compared with the raw gateway logs |
| **Reader roles only**, on a clean Linux machine with a fresh clone | Same findings as an owner account, in both runs. Agent details also need the Foundry User role |
| Secrets | Real lab keys and planted secrets (76, then 17): none found in the output |

What the larger lab of 29 December contained:

- **Consumers:** Foundry prompt agents, Container Apps with managed identity or a key, an App Service, a VM with its own
  public IP, a VM behind a NAT gateway, and an agent that bypasses the gateway.
- **Backends:** Foundry models, an App Service, a Container App, a third-party model and REST hosts that don't answer, and MCP
  servers (built from REST APIs, and external).
- **Setup:** well-protected, partly protected and unprotected APIs, with weak settings added on purpose.

**Not tested live:** Standard v2, Premium and Premium v2 (multi-region, VNet), AI models and MCP servers on v2, separate
workspace gateways, custom domain certificates, AKS, Application Gateway, Functions, private endpoints, and large
instances with hundreds of APIs. Most of these are covered by tests with fictional data, but separate workspace gateways
and very large instances are not. Foundry hosted agents were tested on 22 December.

**Good to know:** on Basic v2, the gateway logs did not record the TLS version of callers. The report says so when that happens.

You can deploy the larger lab in your own subscription: see [`lab/`](../lab/README.md). It creates Azure resources and costs money.

## Planned

- AI design review: a prioritized plan from the assessment, with evidence and Learn links
- Live test on Standard v2, Premium, AKS and Application Gateway
- Read Application Insights, to see callers on Consumption
- Carry owner and status forward between runs
- Cost comparison per target from public Azure retail prices

Fixing findings, changing gateways and running migrations are out of scope.

## Microsoft guidance used

- [Azure Well-Architected guidance for API Management](https://learn.microsoft.com/azure/well-architected/service-guides/azure-api-management)
- [Feature comparison of API Management tiers](https://learn.microsoft.com/azure/api-management/api-management-features)
- [OWASP API security top 10 in API Management](https://learn.microsoft.com/azure/api-management/mitigate-owasp-api-threats)
- [Reliability in API Management](https://learn.microsoft.com/azure/reliability/reliability-api-management)
- [AI gateway capabilities in API Management](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities)
