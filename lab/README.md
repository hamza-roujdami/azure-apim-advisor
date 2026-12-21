# Azure test lab

**This lab is not read-only.** It creates Azure resources, generates traffic and can incur
substantial charges. It intentionally includes insecure configurations to exercise
assessment findings. Use only a dedicated, authorized non-production subscription and
resource group; never point these scripts at a shared or production resource group.

- `deploy.sh <subscription-id> [resource-group] [region]` creates a resource group and
  deploys APIM instances and supporting services. The defaults are `rg-apimassess-lab`
  and `swedencentral`; review the scripts and templates, quota, regional availability and
  estimated costs first.
- `traffic.sh <subscription-id> [resource-group] [rounds]` retrieves lab access tokens
  and subscription keys and sends requests, including model calls. This can incur further
  charges and generates telemetry.
- `teardown.sh <subscription-id> [resource-group]` deletes the **entire resource group**
  and everything in it after a name confirmation. Deletion is irreversible; Key Vault
  soft-delete can leave retained resources.

The shell scripts require Bash, Azure CLI, `jq`, `openssl` and standard Unix utilities.
Authenticate with an appropriately scoped account before running them. Review generated
assessment outputs before sharing: `.gitignore` covers the default `out/` directory, not
every possible output location.

## Scenarios

| Instance | Plays | Highlights |
| --- | --- | --- |
| dev | Messy | Subscription keys only, plain-text and APIM-stored secrets, fake key hard-coded in a policy, all-APIs subscription, legacy TLS and 3DES, CA certificate in the global list, self-hosted gateway, portal sign-up, MCP policy reading the response body, response-body logging, no diagnostic settings |
| uat | Partial | Managed identity to Foundry, token limit keyed on subscription, token metrics, Key Vault named value, rate limits, diagnostics with AI gateway logs, drift from dev and prod |
| prod | Hardened | Entra token validation, token limit keyed on the caller's app ID, content safety, backend pool with circuit breakers, Key Vault secrets, LLM prompt and completion logging, extra prod-only API |

All three are **Developer** tier to keep cost low. Shared services: Log Analytics, Application
Insights, Key Vault and a Foundry (AI Services) account with `gpt-4.1-mini` and
`text-embedding-3-small`. Each instance has a model API over Foundry, a third-party model API
(fictional host), mocked REST APIs, an MCP server built from a REST API and a pass-through MCP
server to Microsoft Learn.

Notes:
- Tenants that enforce `disableLocalAuth` on AI Services block key auth. The dev "key in a
  named value" scenario then uses a fake key, so dev model calls return 401; the assessment
  still reports the scenario.
- Not covered yet: Premium-only features (zones, multi-region), VNet injection, A2A agent APIs,
  unified model APIs and Foundry agent connections.
