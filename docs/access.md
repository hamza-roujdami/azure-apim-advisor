# Access the customer grants

All roles are **read-only**. With these roles the tool *cannot* read secrets even by mistake:
listing named-value secrets or subscription keys needs `listValue` / `listSecrets` actions that
reader roles do not include.

## Minimum

| Role | Scope | Used for |
| --- | --- | --- |
| Reader | Each APIM resource group | Inventory, configuration, policies, metrics, diagnostic settings |
| Reader | The VNet resource group (if APIM is VNet-injected) | Subnet size and NSG |
| Log Analytics Reader | Workspace that receives APIM logs | Usage (requests, latency, errors, tokens) |

`API Management Service Reader Role` on each instance can replace Reader on the APIM resource
group for the API Management reads; metrics then need `Monitoring Reader` on each instance.

## Optional

| Role | Scope | Adds |
| --- | --- | --- |
| Reader | Subscription | Defender for APIs, v2 and Azure AI Gateway region availability, Azure Advisor, role assignments of the gateway identity, consumer discovery (Foundry connections, Container Apps, and VMs, AKS, App Service, public IPs and VNets to name client IPs), backend names and model deployments |
| Foundry User (formerly Azure AI User) | Foundry accounts that host agents | Reads agent definitions to see which agents call the gateway, and which bypass it |

Without them, those checks show `unknown` or appear under *Blind spots* on the End to end sheet; the run continues.
Consumer and backend discovery scans the subscriptions of the assessed instances, plus any listed under
`consumerSubscriptions` in `instances.yaml`.

App Service and Functions settings are never read: that needs more than a reader role.

Container Apps environment variable **values** are inspected in memory only to find a gateway
host name; only variable names are written. Foundry connection credentials are never requested.

## Who runs it

- **The customer's platform team** in Azure Cloud Shell (recommended: data never leaves their tenant), or
- **you**, as a guest user with the roles above.

## Status

Validated on 29 December 2026 with an identity that had only **Reader** on the subscription and **Log Analytics Reader**
on the workspace: every module ran and gave the same findings as an owner account, except agent details. Adding
**Foundry User** on the Foundry account closed that gap. Azure refused a write and a key read with this identity.

Not validated: Reader on the resource groups only (the *Minimum* table without subscription access). Expect fewer
consumer and backend names, and check the Coverage sheet.
