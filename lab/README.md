# Test lab

**This lab is not read-only.** It creates Azure resources, generates traffic, costs money (a classic Premium
instance is billed per hour) and deliberately includes insecure configurations so the assessment has
something to find. Use a dedicated, non-production subscription. Delete it when you are done.

## What it deploys

| Layer | Resources |
| --- | --- |
| Gateway | One classic **Standard** API Management instance (about 30 minutes to provision), legacy TLS and a CA certificate in the global list. Set `sku: 'Premium'` and `vnet: true` in `base.bicep`, and `selfHostedGateway=true` for the scenarios, to also test VNet and self-hosted gateway (60-90 minutes) |
| AI backends | Foundry account and project with `gpt-4.1-mini` and `gpt-4.1-nano`; a fictional third-party model host |
| AI consumers | Foundry prompt agents `support-agent` (APIM connection with managed identity, MCP tool on the gateway), `legacy-agent` (APIM connection with an API key), `faq-agent` (model called directly); Foundry hosted agent `orders-hosted-agent` (APIM connection); Container Apps agents `ca-orders-assistant` (managed identity) and `ca-legacy-bot` (key in a plain environment variable) |
| Shared | Log Analytics, Application Insights, Key Vault, Container Apps environment |

The instance holds three patterns side by side, so one run shows the full range:

| Pattern | APIs |
| --- | --- |
| Hardened | `azure-openai`: Entra token validation, backend pool with circuit breakers, managed identity, token limit per calling app, token metrics, content safety, LLM logging |
| Partial | `azure-openai-team`: subscription keys, managed identity, token limit per subscription |
| Legacy | `azure-openai-legacy` (no limits), `partner-llm` (literal key in policy and backend), `orders-mcp` (reads the response body), `learn-mcp` and `public-status` (anonymous), `invoices-api` (on a self-hosted gateway, Premium only) |

Plus: plain and APIM-stored secrets, a Key Vault named value, a subscription scoped to all APIs, a key with
tracing on and no owner, an unused key, a product without approval, portal sign-up, and response-body logging.

## Use

```bash
lab/deploy.sh   <subscription-id> [resource-group] [region]   # default region uaenorth; about 40 minutes
lab/traffic.sh  <subscription-id> [resource-group] [rounds]   # model, REST, MCP and agent calls, 429 burst
python -m assess run --config config/instances.yaml --out out
python lab/check.py out                                       # compare with expected-findings.yaml
lab/teardown.sh <subscription-id> [resource-group]            # deletes the resource group
```

Requirements: Bash, Azure CLI, `jq`, `openssl`, Python 3.11+, and `azd` with the Foundry extensions for the hosted
agent. Creating agents needs the **Foundry User** role on the Foundry account.

## Notes

- `lab/agents/hosted/orders-hosted-agent` is an azd project based on the Foundry sample *Connected model*. Its
  model reference is `apim-prod-models/gpt-4.1-mini`, so every call goes through the gateway.
- Some tenants enforce Entra-only auth on Foundry; the lab uses managed identity from the gateway to Foundry.
- Not covered yet: A2A agent APIs, unified model APIs, private endpoints and internal VNet mode.
- A classic Premium update (for example changing TLS settings) can lock the instance for an hour or more.
