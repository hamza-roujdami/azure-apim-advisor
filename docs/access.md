# Access you need

All roles are **read-only**. They can't list subscription keys or named values marked as secret: that needs
`listSecrets` / `listValue` actions, which reader roles don't include.

Reader can see secrets that were never protected, such as a key typed into a policy or a plain named value. The tool
reports where it finds one, and hides the value when it recognises it.

## Minimum

| Role | Scope | Used for |
| --- | --- | --- |
| Reader | Each APIM resource group | Inventory, configuration, workspaces, policies, metrics, diagnostic settings, admin roles (counts only) |
| Reader | The VNet resource group (if APIM is VNet-injected) | Subnet size and NSG |
| Log Analytics Reader | Workspace that receives APIM logs | Usage (requests, latency, errors, tokens) |

`API Management Service Reader Role` on each instance can replace Reader on the APIM resource
group for the API Management reads; metrics then need `Monitoring Reader` on each instance.

## Optional

| Role | Scope | Adds |
| --- | --- | --- |
| Reader | Subscription | Alert rules, autoscale settings, Defender for APIs, v2 and Azure AI Gateway region availability, Azure Advisor, role assignments of the gateway identity, consumer discovery (Foundry connections, Container Apps, and VMs, AKS, App Service, public IPs and VNets to name client IPs), backend names and model deployments |
| Foundry User (formerly Azure AI User) | Foundry accounts that host agents | Reads agent definitions to see which agents call the gateway, and which bypass it |

Without them, those checks show `unknown` or appear in the Coverage sheet; the run continues.
Consumer and backend discovery scans the subscriptions of the assessed instances, plus any listed under
`consumerSubscriptions` in `instances.yaml`.

App Service and Functions settings are never read: that needs more than a reader role.

Container Apps environment variable **values** are inspected in memory only to find a gateway
host name; only variable names are written. Foundry connection credentials are never requested.

## Who runs it

- **Your platform team**, in Azure Cloud Shell or on a managed computer (recommended), or
- **an adviser**, as a guest user with the roles above.

The output stays where the tool runs until someone downloads it.

## Status

Validated on 29 December 2026, and again on 31 December with workspaces, alerts, autoscale and admin roles, with an identity that had only **Reader** on the subscription and **Log Analytics Reader**
on the workspace: every module ran and gave the same findings as an owner account, except agent details. Adding
**Foundry User** on the Foundry account closed that gap. Azure refused a write and a key read with this identity.

A new role can take several minutes to work. If every check says *not read* right after you got access, wait and sign in again.

Not validated: Reader on the resource groups only (the *Minimum* table without subscription access). Expect fewer
consumer and backend names, and check the Coverage sheet.
