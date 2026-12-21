# apim-ai-gateway-assess

Assess your Azure API Management **classic** instances in one run, and get **one Excel file**
that shows what to fix today and where to go next.

> [!IMPORTANT]
> Community accelerator, **not an official Microsoft tool**. Provided as-is, without support.
> Check findings against [Microsoft Learn](https://learn.microsoft.com/azure/api-management/)
> before acting.

**Status:** working prototype, tested end to end against a three-instance lab (dev, uat, prod).
See [Tested in the lab](#tested-in-the-lab) and a [sample workbook](samples/apim-assessment-sample.xlsx).

## What it does

It inventories APIM instances on the classic tiers (Developer, Basic, Standard, Premium)
and looks for REST APIs and AI workloads (model APIs, MCP servers, agents). Classification
and checks are heuristic; review the output and coverage rather than assuming it is complete.

It answers two questions:

1. **Harden today:** what should we fix on our classic instances?
2. **Plan tomorrow:** which target fits each workload?
   - **Stay on classic**, hardened
   - **[API Management Premium v2](https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview)**, for the whole gateway
   - **[Azure AI Gateway](https://aka.ms/aigateway/docs)**, for AI workloads where available in your region

## What you get

**`out/apim-assessment.xlsx`**: one workbook with the full assessment.

| Sheet | What it shows |
| --- | --- |
| Summary | Health per instance, findings by severity, recommended target, top actions |
| Instances | SKU, scale, regions, zones, network, identities, TLS, diagnostics |
| APIs | Every API, its type (REST, model, MCP, agent), provider and authentication |
| AI governance | Per AI API: token limit, metrics, content safety, Entra auth, failover |
| Security | Secrets storage (never values), subscriptions, products, exposure |
| Drift | Differences between dev, test and prod |
| Usage | Traffic, latency, errors, 429s, tokens, peak vs capacity |
| Readiness | `ok`, `workaround` or `blocker` per feature and target |
| Findings | Every finding, with columns for you to add owner, status and decision |
| Migration | Suggested target, order and prerequisites per workload |
| Context | Questions only you can answer: criticality, SLAs, constraints |
| Coverage | What was checked, what was skipped and why |

Findings are intended to include severity, evidence, a recommendation and a source link.
Scores and target suggestions are heuristics, not guarantees or migration decisions.

Also produced: `out/report.md` (short readable summary) and `out/findings.json` (raw data).

See [`samples/`](samples/) for a workbook and summary generated from the lab, with identifiers replaced.

## Getting started

To run in Azure Cloud Shell, follow [docs/runbook.md](docs/runbook.md). Locally:

You need Python 3.11 or later, Azure CLI, network access to Azure, and the read permissions
in [docs/access.md](docs/access.md). The PowerShell wrapper additionally requires PowerShell 7.
These commands run from the repository root.

1. Create a virtual environment and install the dependencies:

   ```sh
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install -r requirements.txt
   ```

   On Windows PowerShell, use `py -3 -m venv .venv`, then
   `.venv\Scripts\Activate.ps1` and `python -m pip install -r requirements.txt`.

2. Copy `config/instances.sample.yaml` to `config/instances.yaml` and replace the
   fictional instance names, subscription IDs and resource groups. Keep this file private.
3. Sign in with `az login` and verify the account and subscriptions are appropriate.
4. Run the assessment and inspect the results:

   ```sh
   python -m assess run --config config/instances.yaml --out out
   ```

   Alternatively, from PowerShell 7 run `./Invoke-Assessment.ps1`. The wrapper checks
   for Azure CLI and Python dependencies and may attempt a user-level pip install if
   dependencies are missing.
5. Open `out/apim-assessment.xlsx` and review the **Coverage** sheet and module statuses
   alongside the findings. Missing permissions or failed checks can leave gaps.

Run `python -m assess run --help` for options. To run selected modules, for example:

```sh
python -m assess run --modules 01,02,03 --out out/selected
```

Modules 03, 06 and 07 depend on successful collection by modules 01 and 02; drift (04)
requires configuration from at least two instances. Use a fresh output directory for
each run: an existing directory can contain results from earlier runs.

To rebuild a report from an existing output directory without calling Azure:

```sh
python -m assess report --out out
```

## Safe by design

- **Assessment is intended to be read-only.** It sends ARM GET requests and Log Analytics
  queries, and writes reports locally. Azure may record access and query activity.
- **Redaction is best effort.** Policies and non-secret named values may contain credentials.
  Do not assume every possible secret is detected; inspect outputs before sharing them.
- **Outputs are sensitive.** Reports and intermediate JSON can contain resource identifiers,
  configuration, endpoints and operational details. Protect them as customer data.
- **Access and coverage vary.** Some failures are reported as skipped or failed; not every
  missing nested resource is necessarily surfaced. Validate permissions and coverage.
- `config/instances.yaml`, `out/` and `docs/*.pdf` are Git-ignored. Custom config/output
  paths are not necessarily ignored. Never force-add sensitive files.

The separate [`lab/`](lab/README.md) scripts **create, modify and delete Azure resources**,
can incur charges, and deliberately configure insecure scenarios. They are not part of
the read-only assessment.

## What it checks

| # | Area |
| --- | --- |
| 01 | Inventory: SKU, scale, regions, zones, network, identities, domains, TLS, diagnostics |
| 02 | Configuration: APIs, products, backends, named values, policies, plus workload type of each API |
| 03 | AI governance and identity: AI policies, caller and backend authentication, MCP checks |
| 04 | Drift between environments |
| 05 | Usage and sizing |
| 06 | Security posture |
| 07 | Target readiness: Premium v2 and Azure AI Gateway |

Rules live in `rules/*.yaml`, each with its Microsoft Learn source.

## Works with Microsoft's `migrate-apim`

The [Azure AI Gateway plugin](https://github.com/Azure/aigateway) includes `migrate-apim`.
The optional `--migrate-apim <path-to>/tools/migrate-apim` argument invokes its read-only
`collect` command and stores the result alongside the assessment data. The **APIs** sheet then
shows Microsoft's classification next to ours (column *AI Gateway tool view*); in the lab both
agreed on every API. The assessment works without it. Review that tool's current behavior and
permissions before enabling it.

## Access

| Role | Scope |
| --- | --- |
| Reader | APIM resource groups, and the VNet resource group if VNet-injected |
| Log Analytics Reader | Workspace with APIM logs |
| Reader (optional) | Subscription, for Defender for APIs and Azure AI Gateway region checks |

Reader roles cannot call `listValue` or `listSecrets`, so secrets stay unreadable. Details and
alternatives are in [docs/access.md](docs/access.md). These roles are a starting point, not a
validated minimum: a Reader-only run has not been tested yet.

## Tested in the lab

[`lab/`](lab/README.md) deploys three classic instances (Developer tier) with a Foundry model,
MCP servers, REST APIs and deliberately different setups: **dev** messy, **uat** partial,
**prod** hardened. A traffic script then produces normal calls, 429 bursts and errors.

Last end-to-end run:

| | dev | uat | prod |
| --- | --- | --- | --- |
| APIs found (REST / model / MCP) | 7 (3 / 2 / 2) | 5 (2 / 1 / 2) | 6 (3 / 2 / 1) |
| Distinct rules triggered | 29 | 13 | 13 |
| Overall score | 65 | 85 | 87 |
| Premium v2 readiness | blocker (self-hosted gateway) | ok | ok |
| [Acceptance check](lab/expected-findings.yaml) | pass | pass | pass |

- 73 findings from 179 read-only calls in about 5 to 6 minutes (including the optional `migrate-apim` view).
- Microsoft's `migrate-apim` classified all 18 APIs the same way as this tool.
- The lab exposed behaviour the docs don't make obvious, now handled by the tool:
  - Backend credential values are hidden on read, so the tool reports "key (value hidden)"
    instead of guessing whether it is a literal.
  - A diagnostic setting alone logs nothing until Azure Monitor logging is enabled for APIs
    (rule OBS-004).
  - `validate-azure-ad-token` needs an audience or client application ID.
  - Classic tiers report `developerPortalStatus: Disabled`; it only applies to v2 tiers.

Check a lab run with `python lab/check.py out`.

## Roadmap

- [x] Inventory, configuration export, workload classification (aligned with `migrate-apim`)
- [x] AI governance and identity, security, drift, usage, Premium v2 and AI Gateway readiness
- [x] Excel workbook, summary report, lab and acceptance check
- [ ] Validate a Reader-only run and document the exact minimum roles
- [ ] Lab coverage for Premium features: zones, multi-region, VNet injection
- [ ] A2A agent APIs, unified model APIs and Foundry agent connections
- [ ] Re-run tracking: carry owner and status forward, show progress between runs
- [ ] Cost comparison per target from public Azure retail prices

## Out of scope

Fixing findings, deploying a new gateway, or running a migration.

## Contributing and licensing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local tests and safe contribution practices.
No license has been specified yet; contact the repository owner before reuse or distribution.

## References

- [API Management v2 tiers](https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview)
- [API Management tier features](https://learn.microsoft.com/azure/api-management/api-management-features)
- [AI gateway capabilities in API Management](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities)
- [Azure AI Gateway](https://aka.ms/aigateway/docs)
