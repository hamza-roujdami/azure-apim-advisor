# Azure APIM Advisor Toolkit

> [!IMPORTANT]
> Community accelerator, **not an official Microsoft tool**. Provided as-is, without support.
> Check findings against [Microsoft Learn](https://learn.microsoft.com/azure/api-management/) before acting.

Azure API Management (APIM) started as the front door for APIs. Today, many teams also use it as the gateway for their
AI applications and agents: the same instance now serves REST APIs, AI models and MCP servers.

That demand often grows faster than the design. New APIs, models, tools, keys and policies are added project by project,
and soon it's hard to answer simple questions:

- Who is calling our gateway?
- Which APIs, AI models and MCP tools are behind it?
- Is it secure, and are AI usage and cost under control?
- What should we fix first?

**This toolkit helps you answer them.** It reads your existing APIM instances, on any tier, shows how they are designed
and used, and recommends improvements based on Microsoft guidance.

**It is an assessment, not a migration tool.** It only reads from Azure and never changes anything. A move to another
tier is one possible outcome, not the goal.

## What you get

One Excel file, `out/apim-assessment.xlsx`, that answers these questions:

| Question | Sheet |
| --- | --- |
| How are our gateways doing, and what should we fix first? | **Summary** |
| What should we improve, where and how? | **Findings**: one row per issue, with a Microsoft Learn link |
| Who calls what, and what is behind it? | **End to end**, plus one list each for Consumers, APIs and Backends |
| Are our AI models and MCP servers under control? | AI workloads |
| How is each gateway configured? | Instances, and Drift when environments differ |
| What could the tool not see? | **Coverage** |

The last sheet, Finding details, lists every affected item with its evidence. See [`samples/`](samples/) for an
example built from fictional data.

## Quick start

You need Python 3.11+, Git, Azure CLI and read access: **Reader** on the subscription and **Log Analytics Reader** on the
workspace that receives the APIM logs ([details](docs/access.md)). Azure Cloud Shell already has the tools.

**1. Install**

```bash
git clone https://github.com/hamza-roujdami/azure-apim-advisor.git
cd azure-apim-advisor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

**2. List your APIM instances**

```bash
cp config/instances.sample.yaml config/instances.yaml   # then edit it with your own instances
```

**3. Run**

```bash
az login
python -m assess run --config config/instances.yaml --out out
```

**4. Read the result.** Open `out/apim-assessment.xlsx` and start with **Summary**, then **Findings** and **End to end**.
Check **Coverage** before you conclude: something that was not checked is unknown, not fine.

More options and troubleshooting: [docs/runbook.md](docs/runbook.md).

## How it works

```text
 CONSUMERS                 API MANAGEMENT                       BACKENDS
 Who calls it?      ──►    How is it designed?           ──►    What is behind it?
 apps, AI agents,          APIs, MCP servers, products,         REST APIs, AI models,
 VMs, AKS, partners,       subscriptions, policies,             MCP servers and tools,
 subscription keys         identity, network, logs              agents
```

1. **Assess:** it reads the configuration, the Azure resources around the gateway and the gateway logs.
2. **Recommend:** fixed [rules](rules/) compare the result with Microsoft guidance. The same setup always gives the same findings.
3. **Decide:** most findings can be fixed on the tier you have. If you are considering v2 or Azure AI Gateway, an
   optional second file helps you: see [docs/moving.md](docs/moving.md).

## Safe by design

- **Read-only.** It never creates, changes or deletes anything in Azure.
- **Secrets stay out.** Secrets it recognises are never written to the output. Detection can't be perfect, so review the output before you share it.
- **Local.** The tool sends your data nowhere. The output describes your systems, so treat it as confidential.

## Limits

- **You need gateway logs in Log Analytics** to see real callers and traffic. Without them, you see the configuration only.
  The Consumption tier can't send these logs.
- **Some callers are marked *likely*.** Apps on App Service, Functions and AKS can share IP addresses. Confirm them with their owners.
- **Tested live** on Developer, Basic, Standard, Basic v2 and Consumption. Standard v2, Premium and Premium v2 are tested with
  fictional data only.
- **It reads settings and logs, not code.** It doesn't test your backends, your load limits or your recovery plan.

More in [docs/how-it-works.md](docs/how-it-works.md).

## Use it with a coding assistant

GitHub Copilot, Claude Code and OpenAI Codex can run the assessment and explain the result, using the instructions in this
repo. Open the repo in your assistant and ask, for example:

- *"Assess my API Management instances."*
- *"Who calls our AI models, and how are they protected?"*
- *"Which findings should we fix first, and why?"*

Your assistant sends what it reads to its AI service. Use one that your organization has approved for this data.

## Documentation

| Page | What it covers |
| --- | --- |
| [Access](docs/access.md) | The roles you need, and what each one adds |
| [Runbook](docs/runbook.md) | Running it, going through the results, options and troubleshooting |
| [How it works](docs/how-it-works.md) | What each module checks and can't check, how callers and backends are found, and how it was tested |
| [If you consider a move](docs/moving.md) | v2 tiers and Azure AI Gateway |
| [Test lab](lab/README.md) | Deploy a sample environment. It creates Azure resources and costs money |

## Contributing and license

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Never post real configuration or reports in an issue.
To report a security problem, see [SECURITY.md](SECURITY.md).

[MIT license](LICENSE). The lab's hosted agent is based on a Microsoft Foundry sample, also under the
[MIT license](lab/agents/hosted/orders-hosted-agent/LICENSE).
