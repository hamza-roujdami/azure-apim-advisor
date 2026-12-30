# azure-apim-advisor

Understand and assess an existing Azure API Management (APIM) gateway, end to end, before you decide what to change.

Over time, a gateway collects APIs, AI models, MCP servers, policies and callers, and few people still see the whole
picture. This toolkit reads your API Management instances, **on any tier**, shows how they are designed and
used, and recommends what to improve, based on Microsoft guidance.

> [!IMPORTANT]
> Community accelerator, **not an official Microsoft tool**. Provided as-is, without support.
> Check findings against [Microsoft Learn](https://learn.microsoft.com/azure/api-management/) before acting.

**It is an assessment, not a migration tool.** It only reads from Azure and never changes anything. A move to another
tier is one possible outcome, not the goal.

## Which tiers it covers

| Tier | What you get | Tested on a live instance |
| --- | --- | --- |
| **Classic:** Developer, Basic, Standard | Everything | Yes |
| **Classic:** Premium | Everything | Not yet |
| **v2:** Basic v2, Standard v2, Premium v2 | Everything, using the v2 capacity metrics. The v2 upgrade sheet doesn't apply | Not yet |
| **Consumption** | Configuration, security, backends and AI checks. No real callers or traffic, because this tier can't send request logs to Log Analytics | Not yet |

You can assess instances on different tiers in the same run. Tiers marked *Not yet* are tested with fictional data and
built from the Microsoft documentation. If something looks wrong, please open an issue, without any real configuration in it.

## How it works

```text
 1. ASSESS                         2. RECOMMEND                     3. DECIDE
 What do we have?           ──►    What should improve?      ──►    What do we do next?
 consumers, APIs, policies,        findings with evidence,          fix what you have, and only if
 backends, AI models, MCP          severity, fix and a              it makes sense: another tier or
 tools, security, usage            Microsoft Learn link             Azure AI Gateway
```

### 1. Assess: understand the gateway ecosystem

```text
 CONSUMERS                 API MANAGEMENT                       BACKENDS
 Who calls it?      ──►    How is it designed?           ──►    What is behind it?
 apps, AI agents,          APIs, MCP servers, products,         REST APIs, AI models,
 VMs, AKS, partners,       subscriptions, policies,             MCP servers and tools,
 subscription keys         identity, network, logs              agents
```

| Question | Where to look in the workbook |
| --- | --- |
| Who calls what, and what is behind it? | **End to end**, Consumers |
| Which APIs, AI models and MCP servers are registered? | APIs, Backends |
| How are the backends set up, and how does APIM sign in to them? | Backends |
| How is the gateway designed and configured? | Instances, Policies, Drift |
| Is it secure, and are the AI workloads under control? | Security, AI governance |
| How is it used, and what fails? | Usage |
| What could the tool not see? | **End to end** (blind spots), Coverage |

| Side | Found from | Limits |
| --- | --- | --- |
| **Consumers** | Foundry connections and agents, Container Apps settings, subscription keys, and the Azure resource behind each client IP (VM, AKS, App Service, Functions, Application Gateway, NAT gateway) | App Service, Functions and AKS matches are *likely*, not certain: their IPs are shared and their settings are not read. On-premises and partner apps show as an IP or a key |
| **Backends** | Backend objects and pools, API service URLs, URLs and calls inside policies, MCP tools, model deployments, and the hosts seen in the logs | API Management does not know the tools of an external MCP server. Backends outside the scanned subscriptions show as a host name |

Real callers and backend traffic need gateway logs in Log Analytics. Without them, you see the configuration only.

### 2. Recommend: compare with Microsoft guidance

Fixed rules in [`rules/`](rules/) compare what was found with Microsoft guidance. Every finding has a severity, the
evidence, a recommendation, a fix example where useful, and a Microsoft Learn link. The same setup always gives the
same findings.

The **Findings** sheet has Owner, Status and Decision columns, so it doubles as your backlog. The **Context** sheet
lists what only your team knows, such as business criticality and recovery targets. Your answers can change the priorities.

A coding assistant can then explain the results and help you plan: see
[Use it with your coding assistant](#use-it-with-your-coding-assistant).

### 3. Decide: what comes next

Most findings can be fixed on the tier you have today. If you are also considering a move, two more
sheets help: **v2 upgrade** and **Azure AI Gateway**. See [docs/moving.md](docs/moving.md).

## What you get

- `out/apim-assessment.xlsx`: the full assessment. Start with **Coverage**, then **Summary** and **End to end**.
- `out/report.md`: a short summary.
- `out/findings.json`: the raw findings.

See [`samples/`](samples/) for an example built from fictional data.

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
*"Who calls our AI models, and how are they protected?"* or *"Which findings should we fix first, and why?"*

| Assistant | Reads |
| --- | --- |
| GitHub Copilot (VS Code, CLI) | `.github/copilot-instructions.md`, `AGENTS.md`, skill in `.agents/skills/` |
| Claude Code | `CLAUDE.md` (imports `AGENTS.md`), skill in `.claude/skills/` |
| OpenAI Codex | `AGENTS.md`, skill in `.agents/skills/` |

The `azure-apim-advisor` skill ([`.agents/skills/azure-apim-advisor/SKILL.md`](.agents/skills/azure-apim-advisor/SKILL.md))
walks the agent through prerequisites, building `config/instances.yaml`, running, checking coverage and
explaining the results. It keeps the agent read-only: no Azure writes, no secret reads.

## Safe by design

- **Read-only.** Only ARM GET, data-plane GET and Log Analytics queries. It never creates, changes or deletes anything.
- **No secrets.** It records that a secret exists and where it is stored, not its value. Keys it recognises in
  policies and URLs are redacted. Detection can't be perfect, so review the output before you share it.
- **Reader roles.** See [docs/access.md](docs/access.md).
- **Local output.** The tool sends nothing anywhere. A coding assistant does send what it reads to its AI service.
  Treat `out/` as confidential: it describes your configuration.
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
| 07 | Target readiness | For instances not on v2 yet: matching v2 tier, v2 readiness per feature (ok, workaround, blocker), region availability, network plan, identity role assignments to re-create, Azure Advisor; Azure AI Gateway fit |
| 08 | Consumers | Foundry connections and agents, Container Apps, callers in the logs and the Azure resource behind each client IP: who calls what, and how |
| 09 | Backends | What is behind each API, configured or seen in the logs: Azure resource, sign-in, MCP tools and models |

Rules live in `rules/*.yaml`, each with its Microsoft Learn source.

## How it was tested

On 29 December 2026 with version 0.3.0, against three live **classic** instances in our lab: Dev (Developer), UAT (Basic)
and Prod (Standard). Version 0.4.0 added the other tiers and is tested with fictional data.

| What | Result |
| --- | --- |
| Full run on the three instances | All expected findings, in about 4 minutes |
| End to end view | Callers and backends compared with the raw gateway logs |
| **Reader roles only**, on a clean Linux machine with a fresh clone | Same results. Agent details also need the Foundry User role |
| Secrets | 72 real lab keys and 4 planted secrets: none found in the output |

What the lab contained:

- **Consumers:** Foundry prompt agents, Container Apps with managed identity or a key, an App Service, a VM with its own
  public IP, a VM behind a NAT gateway, and an agent that bypasses the gateway.
- **Backends:** Foundry models, an App Service, a Container App, a third-party model and REST hosts that don't answer, and MCP
  servers (built from REST APIs, and external).
- **Setup:** well-protected, partly protected and unprotected APIs, with weak settings added on purpose.

**Not tested live:** the v2 tiers, Consumption, Premium (multi-region, VNet), AKS, Application Gateway, Functions, private endpoints, and large
instances with hundreds of APIs. Foundry hosted agents were tested on 22 December, not in this run.

You can deploy the same lab in your own subscription: see [`lab/`](lab/README.md). It creates Azure resources and costs money.

## Roadmap

- [x] Assess and harden: inventory, workload types, AI governance, security, usage, drift, consumers
- [x] All tiers: classic, v2 and Consumption
- [x] v2 upgrade sheet (matching v2 tier per instance) and Azure AI Gateway sheet
- [x] Lab with Foundry agents and self-hosted agents; acceptance check
- [x] End-to-end view: consumers, APIs and backends (REST, MCP tools, models), with blind spots
- [x] End-to-end view tested on three live classic instances
- [ ] AI design review: a prioritized plan from the assessment, with evidence and Learn links
- [x] Reader-only run validated
- [ ] Live test on the v2 tiers, Consumption, Premium, AKS and Application Gateway
- [ ] Read Application Insights, to see callers on Consumption
- [ ] A2A agent APIs and unified model APIs in the lab
- [ ] Re-run tracking: carry owner and status forward between runs
- [ ] Cost comparison per target from public Azure retail prices

## Where AI helps, and where it doesn't

| Step | Done by | Why |
| --- | --- | --- |
| Collect the facts | Code | Facts must be complete and repeatable, never guessed |
| Check against known rules | Code | The same setup must give the same findings, each with evidence |
| Understand the design, set priorities, explain | **AI, reviewed by a person** | Needs context: how findings combine, what matters most here, which options exist |

**Today:** a coding assistant with the included skill explains the workbook, answers questions and drafts fixes for you to review.

**Planned:** a design review that reads the assessment and your answers in the Context sheet, compares them with the
[Azure Well-Architected guidance for API Management](https://learn.microsoft.com/azure/well-architected/service-guides/azure-api-management),
and proposes a prioritized plan. Every recommendation must point to evidence in the assessment and to a Microsoft
Learn page. Anything it cannot back up becomes a question for your team.

> [!WARNING]
> The output holds no secret values that the tool recognises, but it does describe your systems: API names, hosts, IP addresses
> and callers. Use only an AI service that your organization has approved for this data.

## Out of scope

Fixing findings, changing or deploying gateways, and running migrations.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). The lab's hosted agent is based on a Microsoft Foundry sample, also under the
[MIT license](lab/agents/hosted/orders-hosted-agent/LICENSE).

## References

- [Azure Well-Architected guidance for API Management](https://learn.microsoft.com/azure/well-architected/service-guides/azure-api-management)
- [API Management v2 tiers](https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview)
- [Feature comparison of API Management tiers](https://learn.microsoft.com/azure/api-management/api-management-features)
- [AI gateway capabilities in API Management](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities)
- [Azure AI Gateway](https://aka.ms/aigateway/docs)
