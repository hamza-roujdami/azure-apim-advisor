# azure-apim-advisor

Microsoft Azure API Management comes in two tier families today: **classic** (v1: Developer, Basic,
Standard, Premium) and **v2** (Basic v2, Standard v2, Premium v2). For AI workloads, **Azure AI Gateway**
adds a managed gateway for models, MCP servers and agents.

With this toolkit, assess your Azure API Management **classic** instances in one run, and get
**one Excel file** that shows what to fix today and where to go next.

> [!IMPORTANT]
> Community accelerator, **not an official Microsoft tool**. Provided as-is, without support.
> Check findings against [Microsoft Learn](https://learn.microsoft.com/azure/api-management/) before acting.

## What you get

`out/apim-assessment.xlsx`, in three parts:

| Part | Question it answers | Sheets |
| --- | --- | --- |
| **1. Assess and harden** | What do we run, who uses it, and what should we fix on classic today? | Summary, Instances, Consumers, APIs, Backends, Policies, AI governance, Security, Drift, Usage, Findings, Context, Coverage |
| **2. v2 upgrade** | Which v2 tier fits each instance, and how does the move happen? | v2 upgrade: recommended v2 tier (Basic v2, Standard v2 or Premium v2) and why, classic vs v2 for your setup, migration approach, plan per API, consumers to repoint |
| **3. Azure AI Gateway** | If we run AI workloads, does Azure AI Gateway fit them? | Azure AI Gateway: AI consumers, AI backends (models, MCP servers, agents), capability map, fit per workload |

Every finding has a severity, evidence, a recommendation, a fix example where useful, and a Microsoft Learn link.

### How the v2 tier is chosen

Each classic instance gets the v2 tier that matches what it uses today, not always Premium v2:

| Classic today | Starts at | Moves up when |
| --- | --- | --- |
| Developer, Basic | Basic v2 | Private endpoints or a VNet: Standard v2 |
| Standard | Standard v2 | Internal VNet, availability zones or more than 10 units: Premium v2 |
| Premium | Premium v2 | If no Premium-only capability is used, the sheet notes that Standard v2 may be enough |

Classic features that v2 does not offer (multi-region, self-hosted gateway, cipher settings and others) are
flagged as workarounds or blockers, with the evidence and the Learn page.

### What Microsoft provides for the move, and how this toolkit uses it

| From Microsoft | What it says or does | In the workbook |
| --- | --- | --- |
| [v2 tiers FAQ](https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview#frequently-asked-questions) | No in-place upgrade and no automated tool from classic to v2: create a v2 instance side by side | Migration approach is side by side, step by step |
| [APIOps CLI](https://github.com/Azure/apiops-cli) (`apiops extract`, then publish) | Extracts configuration from one instance and publishes it to another through Git | Step 2 of the migration approach; drift tells you what to reconcile first |
| [Azure Advisor](https://learn.microsoft.com/azure/api-management/breaking-changes/overview) | Flags affected instances for API Management breaking changes and retirements | Advisor recommendations per instance (finding ADV-001) |
| [Network guidance for v2](https://learn.microsoft.com/azure/api-management/integrate-vnet-outbound) | Standard v2 integration delegates to `Microsoft.Web/serverFarms`, Premium v2 to `Microsoft.ApiManagement/service` | Network plan per instance |
| Managed identity | The v2 instance has a new identity | Role assignments held by the classic identity, to grant again |
| [`migrate-apim`](https://github.com/Azure/aigateway) | Plans and executes the move of AI workloads to Azure AI Gateway | Referenced from the Azure AI Gateway sheet |
The Findings sheet has Owner, Status and Decision columns so it doubles as your backlog.
Also produced: `out/report.md` (short summary) and `out/findings.json` (raw data).
See [`samples/`](samples/) for an example built from fictional data.

## How it sees your gateway

```text
 Consumers                      API Management (classic)               Backends
 AI apps, agents, REST clients  ─►  APIs, MCP servers, policies,  ─►  Models (Foundry, other providers),
 (Foundry, Container Apps,          products, subscriptions,         MCP servers and REST APIs,
  subscription keys, logs)          identity, network, logs          agents
```

It covers all workloads on the gateway, REST and AI, and tells them apart (REST API, model API,
MCP server, A2A agent), using the same families as Microsoft's `migrate-apim` tool.

## Quick start

You need Python 3.11+, Azure CLI, and read access ([docs/access.md](docs/access.md)). Azure Cloud Shell has everything.

```bash
git clone https://github.com/hamza-roujdami/azure-apim-advisor.git
cd azure-apim-advisor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp config/instances.sample.yaml config/instances.yaml   # list your instances (git-ignored)
az login
python -m assess run --config config/instances.yaml --out out
```

Open `out/apim-assessment.xlsx`. Check the **Coverage** sheet first: a skipped check means "unknown", not "fine".

Other options: `pwsh ./Invoke-Assessment.ps1` (PowerShell 7), `python -m assess report --out out`
(rebuild the workbook without calling Azure), `--modules 01,02,03` (run a subset).
More in [docs/runbook.md](docs/runbook.md).

## Use it with your coding assistant

The repo ships the context a coding agent needs to run the assessment and explain the result. Open the
repo in your assistant and ask, for example: *"Assess my API Management instances"*,
*"Which findings should we fix this week?"* or *"Which v2 tier should prod move to, and how?"*

| Assistant | Reads |
| --- | --- |
| GitHub Copilot (VS Code, CLI) | `.github/copilot-instructions.md`, `AGENTS.md`, skill in `.agents/skills/` |
| Claude Code | `CLAUDE.md` (imports `AGENTS.md`), skill in `.claude/skills/` |
| OpenAI Codex | `AGENTS.md`, skill in `.agents/skills/` |

The `azure-apim-advisor` skill ([`.agents/skills/azure-apim-advisor/SKILL.md`](.agents/skills/azure-apim-advisor/SKILL.md))
walks the agent through prerequisites, building `config/instances.yaml`, running, checking coverage and
explaining the three parts. It keeps the agent read-only: no Azure writes, no secret reads.

## Safe by design

- **Read-only.** Only ARM GET, data-plane GET and Log Analytics queries. It never creates, changes or deletes anything.
- **No secrets.** It records that a secret exists and where it is stored, never its value. Literal keys found in
  policies are redacted.
- **Reader roles.** See [docs/access.md](docs/access.md).
- **Local output.** Nothing is sent anywhere. Treat `out/` as confidential: it describes your configuration.
- **Fails soft.** A missing permission or data source skips that check and says why.

## What it checks

| # | Module | What it looks at |
| --- | --- | --- |
| 01 | Inventory | SKU, units, regions, zones, network, identity, domains, TLS and ciphers, diagnostics |
| 02 | Configuration | APIs, operations, products, subscriptions, backends, named values, policies; workload type per API |
| 03 | AI governance | Token limits, token metrics, content safety, caller and backend identity, failover, MCP checks |
| 04 | Drift | Differences between environments (needs two or more instances) |
| 05 | Usage | Requests, latency, errors, 429s, tokens per model and caller, capacity |
| 06 | Security | Secrets storage, keys and subscriptions, exposure, portal sign-up, TLS |
| 07 | Target readiness | Recommended v2 tier per instance, v2 readiness per feature (ok, workaround, blocker), region availability, network plan, identity role assignments to re-create, Azure Advisor; Azure AI Gateway fit |
| 08 | Consumers | Foundry connections and agents, Container Apps, and callers in the logs: who calls what, and how |

Rules live in `rules/*.yaml`, each with its Microsoft Learn source.

## Works with Microsoft's `migrate-apim`

The [Azure AI Gateway plugin](https://github.com/Azure/aigateway) includes `migrate-apim`, which inventories AI
workloads and plans their move to Azure AI Gateway. Add `--migrate-apim <path>/tools/migrate-apim` to also run
its read-only `collect`; the APIs sheet then shows Microsoft's classification next to ours. It is optional.
Its output keeps non-secret named values verbatim, so this toolkit redacts every named-value value in it before saving.

## Tested in the lab

[`lab/`](lab/README.md) deploys a realistic setup in one region (UAE North, where Azure AI Gateway is not
offered, like many customers today):

- **One classic Standard instance** holding hardened, partial and legacy patterns side by side: model APIs over
  Foundry (Entra plus pool plus content safety; subscription key plus limits; key only), a third-party model with a
  literal key, REST APIs, MCP servers built from a REST API and passed through to an external server.
  A Premium variant adds VNet and a self-hosted gateway.
- **AI backends:** a Foundry project with `gpt-4.1-mini` and `gpt-4.1-nano`.
- **AI consumers:** Foundry prompt agents (through an APIM connection with managed identity, through a key-based
  connection, and one calling the model directly), a Foundry hosted agent, and two self-hosted agents on
  Container Apps (managed identity, and a key in a plain environment variable).

`python lab/check.py out` compares a run with the [expected findings](lab/expected-findings.yaml). Last run: 36 rules triggered, all expected, no secret value in the output.

## Roadmap

- [x] Assess and harden: inventory, workload types, AI governance, security, usage, drift, consumers
- [x] v2 upgrade sheet (right v2 tier per instance) and Azure AI Gateway sheet
- [x] Lab with Foundry agents and self-hosted agents; acceptance check
- [ ] Validate a Reader-only run and document the exact minimum roles
- [ ] A2A agent APIs and unified model APIs in the lab
- [ ] Re-run tracking: carry owner and status forward between runs
- [ ] Cost comparison per target from public Azure retail prices
- [ ] Optional AI-assisted narrative and remediation drafts (see below)

### Where AI could help (planned, opt-in)

The assessment itself stays deterministic. AI could add value on top of its JSON output, with the customer's own
model endpoint and only when they opt in: an executive narrative per instance, policy diffs drafted from findings,
classification of ambiguous APIs and policy expressions, and a chat over the results.

## Out of scope

Fixing findings, deploying gateways, or running migrations.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). No license has been chosen yet; contact the owner before reuse.

## References

- [API Management v2 tiers](https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview)
- [Feature comparison of API Management tiers](https://learn.microsoft.com/azure/api-management/api-management-features)
- [AI gateway capabilities in API Management](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities)
- [Inject Premium v2 in a virtual network](https://learn.microsoft.com/azure/api-management/inject-vnet-v2)
- [Azure AI Gateway](https://aka.ms/aigateway/docs)
