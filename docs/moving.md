# If you consider a move

The assessment comes first. Most findings can be fixed on the tier you have today. Read this page only
if you are also considering a **v2** tier (Basic v2, Standard v2, Premium v2), or **Azure AI Gateway**, a managed
gateway for models, MCP servers and agents.

If your instance already runs on a v2 tier, the **v2 upgrade** sheet doesn't apply to it. Basic v2 and Standard v2 can be
[changed in place](https://learn.microsoft.com/azure/api-management/upgrade-and-scale), and so can the classic tiers among
themselves. Going from classic or Consumption to v2 always means a new instance.

After an assessment, write the move options file. It uses the collected data and doesn't call Azure:

```bash
python -m assess report --out out --move-options
```

`out/apim-move-options.xlsx` has two sheets, **v2 upgrade** and **Azure AI Gateway**. They tell you whether either one
makes sense, what would block it, and what to fix first. The toolkit does not run the migration.

## How the v2 tier is chosen

Each instance gets the v2 tier that matches what it uses today, not always Premium v2:

| Today | Starts at | Moves up when |
| --- | --- | --- |
| Developer, Basic | Basic v2 | Private endpoints or a VNet: Standard v2 |
| Standard | Standard v2 | Internal VNet, availability zones or more than 10 units: Premium v2 |
| Premium | Premium v2 | If no Premium-only capability is used, the sheet notes that Standard v2 may be enough |
| Consumption | Basic v2, or Standard v2 for production | Optional: only worth it for request logs, MCP servers, limits by key or token, or private backends |

Features that v2 does not offer (multi-region, self-hosted gateway, cipher settings and others) are
flagged as workarounds or blockers, with the evidence and the Learn page.

## What Microsoft provides for the move, and how this toolkit uses it

| From Microsoft | What it says or does | In this toolkit |
| --- | --- | --- |
| [v2 tiers FAQ](https://learn.microsoft.com/azure/api-management/v2-service-tiers-overview#frequently-asked-questions) | No in-place upgrade and no automated tool from classic to v2: create a v2 instance side by side | Migration approach is side by side, step by step |
| [APIOps CLI](https://github.com/Azure/apiops-cli) (`apiops extract`, then publish) | Extracts configuration from one instance and publishes it to another through Git | Step 2 of the migration approach; drift tells you what to reconcile first |
| [Azure Advisor](https://learn.microsoft.com/azure/api-management/breaking-changes/overview) | Flags affected instances for API Management breaking changes and retirements | Advisor recommendations per instance (finding ADV-001) |
| [Network guidance for v2](https://learn.microsoft.com/azure/api-management/integrate-vnet-outbound) | Standard v2 integration delegates to `Microsoft.Web/serverFarms`, Premium v2 to `Microsoft.ApiManagement/service` | Network plan per instance |
| Managed identity | The v2 instance has a new identity | Role assignments held by the current identity, to grant again |
| [`migrate-apim`](https://github.com/Azure/aigateway) | Plans and executes the move of AI workloads to Azure AI Gateway | Referenced from the Azure AI Gateway sheet |

## Works with Microsoft's `migrate-apim`

The [Azure AI Gateway plugin](https://github.com/Azure/aigateway) includes `migrate-apim`, which inventories AI
workloads and plans their move to Azure AI Gateway. Add `--migrate-apim <path>/tools/migrate-apim` to also run
its read-only `collect`; the Azure AI Gateway sheet then shows Microsoft's classification next to ours. It is optional.
Its output keeps non-secret named values verbatim, so this toolkit redacts every named-value value in it before saving.
