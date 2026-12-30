"""Fictional ARM responses for two instances, served by a fake read-only client.

All names are fictional (Contoso). Used by tests only.
"""

from __future__ import annotations

from assess.azure import AccessError

SUB = "00000000-0000-0000-0000-000000000000"


def rid(name: str, rg: str) -> str:
    return f"/subscriptions/{SUB}/resourceGroups/{rg}/providers/Microsoft.ApiManagement/service/{name}"


def _policy(xml: str) -> dict:
    return {"properties": {"value": xml}}


def instance(name: str, rg: str, env: str) -> dict[str, dict]:
    r = rid(name, rg)
    dev = env == "dev"
    ws = f"/subscriptions/{SUB}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/law-contoso"
    d: dict[str, dict] = {
        r: {
            "name": name,
            "location": "Sweden Central",
            "sku": {"name": "Developer" if dev else "Premium", "capacity": 1},
            "zones": [] if dev else ["1", "2"],
            "identity": {"type": "None" if dev else "SystemAssigned"},
            "properties": {
                "platformVersion": "stv2",
                "developerPortalStatus": "Disabled",  # classic tiers report this, but it only applies to v2
                "virtualNetworkType": "None" if dev else "Internal",
                "virtualNetworkConfiguration": {}
                if dev
                else {
                    "subnetResourceId": f"/subscriptions/{SUB}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/vnet/subnets/apim"
                },
                "publicNetworkAccess": "Enabled",
                "customProperties": {
                    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10": "True" if dev else "False",
                    "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168": "True" if dev else "False",
                },
                "certificates": [{"storeName": "Root"}] if dev else [],
                "hostnameConfigurations": [{"type": "Proxy", "hostName": f"{name}.azure-api.net"}],
                "additionalLocations": [] if dev else [{"location": "North Europe"}],
            },
        },
        f"/subscriptions/{SUB}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/vnet/subnets/apim": {
            "properties": {"addressPrefix": "10.0.1.0/28", "networkSecurityGroup": {"id": "x"}}
        },
        f"{r}/providers/Microsoft.Insights/diagnosticSettings": {
            "value": []
            if dev
            else [
                {
                    "name": "to-law",
                    "properties": {
                        "workspaceId": ws,
                        "logAnalyticsDestinationType": "Dedicated",
                        "logs": [{"category": "GatewayLogs", "enabled": True}],
                    },
                }
            ]
        },
        f"/subscriptions/{SUB}/providers/Microsoft.Security/pricings/Api": {"properties": {"pricingTier": "Free"}},
        f"{r}/providers/Microsoft.EventGrid/eventSubscriptions": {"value": []},
        f"{r}/tenant/configuration/syncState": {"properties": {"commitId": None}},
        f"{r}/policies/policy": _policy("<policies><inbound><base /></inbound></policies>"),
        f"{r}/policyFragments": {"value": [{"name": "ai-guard"}]},
        f"{r}/policyFragments/ai-guard": _policy(
            '<fragment><llm-emit-token-metric namespace="llm"><dimension name="API ID" /></llm-emit-token-metric></fragment>'
        ),
        f"{r}/backends": {
            "value": [
                {
                    "name": "chat-openai-endpoint",
                    "properties": {
                        "url": "https://contoso-ai.openai.azure.com/openai",
                        "credentials": {"header": {"api-key": ["sk-contosofakekey1234567890abcdef" if dev else "{{chat-key}}"]}},
                    },
                },
                {"name": "partner-llm", "properties": {"url": "https://partner-ai.contoso.example/v1"}},
            ]
        },
        f"{r}/namedValues": {
            "value": [
                {
                    "name": "partner-key",
                    "properties": {
                        "displayName": "partner-key",
                        "secret": False,
                        "value": "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFy" if dev else "public-value",
                    },
                },
                {
                    "name": "chat-key",
                    "properties": {
                        "displayName": "chat-key",
                        "secret": True,
                        "keyVault": {} if dev else {"secretIdentifier": "https://kv/secrets/x", "lastStatus": {"code": "Success"}},
                    },
                },
                {
                    "name": "billing-url",
                    "properties": {
                        "displayName": "billing-url",
                        "value": "https://svc:urlpassword@billing.contoso.example/v1?code=urlsecret",
                    },
                },
                {"name": f"lc-{env}", "properties": {"displayName": f"Logger-Credentials--{env}", "secret": True}},
                {"name": "claims-host", "properties": {"displayName": "claims-host", "value": "claims.contoso.example"}},
            ]
        },
        f"{r}/apis": {
            "value": [
                {"name": "chat", "properties": {"displayName": "Chat", "path": "chat", "type": "http", "subscriptionRequired": True}},
                {
                    "name": "orders",
                    "properties": {
                        "displayName": "Orders",
                        "path": "orders",
                        "serviceUrl": "https://orders.contoso.example/api" + ("?code=urlsecret" if dev else ""),
                        "subscriptionRequired": True,
                    },
                },
                {
                    "name": "orders-mcp",
                    "properties": {
                        "displayName": "Orders MCP",
                        "path": "orders-mcp",
                        "type": "mcp",
                        "subscriptionRequired": True,
                        "mcpTools": [{"name": "list_orders", "operationId": f"{r}/apis/orders/operations/list"}],
                    },
                },
                {
                    "name": "billing",
                    "properties": {"displayName": "Billing", "path": "billing", "serviceUrl": "https://{{claims-host}}/v1"},
                },
                {
                    "name": "public-status",
                    "properties": {
                        "displayName": "Status",
                        "path": "status",
                        "subscriptionRequired": False,
                        "protocols": ["http", "https"] if dev else ["https"],
                    },
                },
            ]
            + ([] if dev else [{"name": "prod-only", "properties": {"displayName": "Prod only", "path": "p"}}])
        },
        f"{r}/apis/chat/policies/policy": _policy(
            '<policies><inbound><base /><set-backend-service backend-id="chat-openai-endpoint" />'
            + (
                '<set-header name="api-key" exists-action="override"><value>sk-literalfake0987654321zyxwvu</value></set-header>'
                if dev
                else '<validate-azure-ad-token tenant-id="{{tenant}}" /><llm-token-limit counter-key="@(context.Subscription.Id)" tokens-per-minute="1000" /><include-fragment fragment-id="ai-guard" />'
            )
            + "</inbound></policies>"
        ),
        f"{r}/apis/chat/operations": {
            "value": [{"name": "completions", "properties": {"method": "POST", "urlTemplate": "/deployments/{d}/chat/completions"}}]
        },
        f"{r}/apis/billing/policies/policy": _policy(
            '<policies><inbound><base /><set-backend-service base-url="{{billing-url}}" /><authentication-certificate certificate-id="c" />'
            '<send-request mode="new"><set-url>https://audit.contoso.example/log' + ("?code=urlsecret" if dev else "") + "</set-url>"
            '<set-header name="x-api-key"><value>{{chat-key}}</value></set-header></send-request></inbound></policies>'
        ),
        f"{r}/apis/orders/operations": {"value": [{"name": "list", "properties": {"method": "GET", "urlTemplate": "/orders"}}]},
        f"{r}/apis/orders-mcp/policies/policy": _policy(
            '<policies><outbound><set-variable name="b" value="@(context.Response.Body.As&lt;string&gt;())" /></outbound></policies>'
            if dev
            else ""
        ),
        f"{r}/products": {
            "value": [
                {
                    "name": "starter",
                    "properties": {
                        "displayName": "Starter",
                        "state": "published",
                        "subscriptionRequired": True,
                        "approvalRequired": not dev,
                    },
                }
            ]
        },
        f"{r}/products/starter/apis": {"value": [{"name": "orders"}, {"name": "chat"}]},
        f"{r}/subscriptions": {
            "value": [
                {"name": "master", "properties": {"scope": f"{r}/", "state": "active"}},
                {"name": "all-access", "properties": {"displayName": "All access", "scope": f"{r}/apis", "state": "active"}},
                {
                    "name": "team-a",
                    "properties": {"displayName": "Team A", "scope": f"{r}/products/starter", "state": "active", "ownerId": "/users/1"},
                },
            ]
        },
        f"{r}/loggers": {"value": []},
        f"{r}/diagnostics": {
            "value": [
                {
                    "name": "azuremonitor" if dev else "applicationinsights",
                    "properties": {"frontend": {"response": {"body": {"bytes": 1024 if dev else 0}}}},
                }
            ]
        },
        f"{r}/gateways": {"value": [{"name": "factory-gw"}] if dev else []},
        f"{r}/gateways/factory-gw/apis": {"value": [{"name": "orders"}]},
        f"{r}/portalsettings/signup": {"properties": {"enabled": dev}},
        f"/subscriptions/{SUB}/providers/Microsoft.ApiManagement": {
            "resourceTypes": [{"resourceType": "aigateways", "locations": ["East US 2"]}]
        },
        ws: {"properties": {"customerId": "11111111-1111-1111-1111-111111111111"}},
        f"{r}/providers/Microsoft.Insights/metrics": {
            "value": [{"name": {"value": "Capacity"}, "timeseries": [{"data": [{"average": 40, "maximum": 85}]}]}]
        },
    }
    d[f"{r}/tenant/access"] = {"properties": {"enabled": dev}}
    d[f"{r}/providers/Microsoft.Authorization/roleAssignments"] = {
        "value": [role("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "User" if n else "Group") for n in range(4 if dev else 1)]
        + [role("acdd72a7-3385-48ef-bd42-f606fba81ae7", "User")]  # Reader: not an admin role
    }
    if not dev:
        d.update(workspace(r))
    return d


def role(definition: str, kind: str) -> dict:
    return {
        "properties": {
            "roleDefinitionId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{definition}",
            "principalType": kind,
            "principalId": "22222222-2222-2222-2222-222222222222",
        }
    }


def workspace(r: str) -> dict[str, dict]:
    """A workspace that reuses names from the service level, plus one that can't be read."""
    w = f"{r}/workspaces/sales"
    return {
        f"{r}/workspaces": {"value": [{"name": "sales"}, {"name": "locked"}]},
        f"{w}/policies/policy": _policy('<policies><inbound><base /><rate-limit calls="100" renewal-period="60" /></inbound></policies>'),
        f"{w}/policyFragments": {"value": [{"name": "ai-guard"}]},
        f"{w}/policyFragments/ai-guard": _policy(
            '<fragment><validate-jwt header-name="Authorization"><audiences /></validate-jwt></fragment>'
        ),
        f"{w}/backends": {"value": [{"name": "partner-llm", "properties": {"url": "https://{{claims-host}}/v1"}}]},
        f"{w}/namedValues": {
            "value": [{"name": "claims-host", "properties": {"displayName": "claims-host", "value": "sales.contoso.example"}}]
        },
        f"{w}/apis": {
            "value": [
                {"name": "orders", "properties": {"displayName": "Sales orders", "path": "sales/orders", "subscriptionRequired": True}}
            ]
        },
        f"{w}/apis/orders/policies/policy": _policy(
            '<policies><inbound><base /><set-backend-service backend-id="partner-llm" />'
            '<include-fragment fragment-id="ai-guard" /></inbound></policies>'
        ),
        f"{w}/products": {"value": [{"name": "starter", "properties": {"displayName": "Starter", "subscriptionRequired": True}}]},
        f"{w}/products/starter/apiLinks": {"value": [{"name": "l", "properties": {"apiId": f"{w}/apis/orders"}}]},
        f"{w}/subscriptions": {
            "value": [{"name": "s1", "properties": {"displayName": "Sales app", "scope": f"{w}/apis", "state": "active", "ownerId": "x"}}]
        },
    }


AID = f"/subscriptions/{SUB}/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/fdy-contoso"
RG = f"/subscriptions/{SUB}/resourceGroups/rg-apps/providers"
OID = f"/subscriptions/{SUB}/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/contoso-ai"
PROJECT_ENDPOINT = "https://fdy-contoso.services.ai.azure.com/api/projects/proj"


def consumers() -> dict[str, dict]:
    prod = "https://apim-contoso-prod.azure-api.net"
    insights = f"/subscriptions/{SUB}/providers/Microsoft.Insights"
    return {
        f"{insights}/metricAlerts": {"value": []},
        f"{insights}/scheduledQueryRules": {"value": []},
        f"{insights}/autoscaleSettings": {"value": []},
        f"/subscriptions/{SUB}/providers/Microsoft.CognitiveServices/accounts": {
            "value": [
                {"id": AID, "name": "fdy-contoso", "kind": "AIServices", "properties": {"endpoints": {}}},
                {"id": OID, "name": "contoso-ai", "kind": "OpenAI", "properties": {"endpoint": "https://contoso-ai.openai.azure.com/"}},
            ]
        },
        f"{OID}/deployments": {"value": [{"name": "chat-prod", "properties": {"model": {"name": "gpt-4.1-mini"}}}]},
        f"/subscriptions/{SUB}/providers/Microsoft.Web/sites": {
            "value": [
                {
                    "id": f"{RG}/Microsoft.Web/sites/orders-api",
                    "name": "orders-api",
                    "kind": "app,linux",
                    "properties": {
                        "defaultHostName": "orders-api.azurewebsites.net",
                        "hostNames": ["orders.contoso.example"],
                        "outboundIpAddresses": "20.7.7.7,20.7.7.8",
                    },
                }
            ]
        },
        f"/subscriptions/{SUB}/providers/Microsoft.ContainerService/managedClusters": {
            "value": [
                {
                    "id": f"{RG}/Microsoft.ContainerService/managedClusters/aks-contoso",
                    "name": "aks-contoso",
                    "properties": {"agentPoolProfiles": [{"vnetSubnetID": f"{RG}/Microsoft.Network/virtualNetworks/vnet/subnets/aks"}]},
                }
            ]
        },
        f"/subscriptions/{SUB}/providers/Microsoft.Network/networkInterfaces": {
            "value": [
                {
                    "id": f"{RG}/Microsoft.Network/networkInterfaces/nic1",
                    "name": "nic1",
                    "properties": {
                        "virtualMachine": {"id": f"{RG}/Microsoft.Compute/virtualMachines/vm-batch"},
                        "ipConfigurations": [{"properties": {"privateIPAddress": "10.0.2.4"}}],
                    },
                }
            ]
        },
        f"/subscriptions/{SUB}/providers/Microsoft.Network/publicIPAddresses": {
            "value": [
                {
                    "id": f"{RG}/Microsoft.Network/publicIPAddresses/pip-agw",
                    "name": "pip-agw",
                    "properties": {
                        "ipAddress": "20.5.5.5",
                        "ipConfiguration": {"id": f"{RG}/Microsoft.Network/applicationGateways/agw-contoso/frontendIPConfigurations/f"},
                    },
                }
            ]
        },
        f"/subscriptions/{SUB}/providers/Microsoft.Network/virtualNetworks": {
            "value": [
                {
                    "id": f"{RG}/Microsoft.Network/virtualNetworks/vnet",
                    "name": "vnet",
                    "properties": {
                        "subnets": [
                            {
                                "id": f"{RG}/Microsoft.Network/virtualNetworks/vnet/subnets/aks",
                                "name": "aks",
                                "properties": {"addressPrefix": "10.0.3.0/24"},
                            }
                        ]
                    },
                }
            ]
        },
        f"/subscriptions/{SUB}/providers/Microsoft.ApiManagement/skus": {
            "value": [
                {"name": n, "resourceType": "service", "locations": ["Sweden Central"], "restrictions": []}
                for n in ("BasicV2", "StandardV2", "PremiumV2")
            ]
        },
        f"{AID}/projects": {"value": [{"name": "fdy-contoso/proj", "properties": {"endpoints": {"AI Foundry API": PROJECT_ENDPOINT}}}]},
        f"{AID}/projects/proj/connections": {
            "value": [
                {"name": "apim-prod-conn", "properties": {"category": "ApiManagement", "target": f"{prod}/chat", "authType": "ApiKey"}},
                {
                    "name": "search",
                    "properties": {"category": "CognitiveSearch", "target": "https://search.contoso.example", "authType": "AAD"},
                },
            ]
        },
        f"{PROJECT_ENDPOINT}/agents?api-version=v1": {
            "data": [
                {
                    "name": "support-agent",
                    "versions": {
                        "latest": {
                            "definition": {
                                "kind": "prompt",
                                "model": "apim-prod-conn/gpt-4.1-mini",
                                "tools": [{"type": "mcp", "server_label": "orders", "server_url": f"{prod}/orders-mcp/mcp"}],
                            }
                        }
                    },
                },
                {"name": "direct-agent", "versions": {"latest": {"definition": {"kind": "prompt", "model": "gpt-4.1-mini"}}}},
                {
                    "name": "orders-hosted",
                    "versions": {
                        "latest": {
                            "definition": {
                                "kind": "hosted",
                                "environment_variables": {"AZURE_AI_MODEL_DEPLOYMENT_NAME": "apim-prod-conn/gpt-4.1-mini"},
                            }
                        }
                    },
                },
            ]
        },
        f"/subscriptions/{SUB}/providers/Microsoft.App/containerApps": {
            "value": [
                {
                    "name": "orders-bot",
                    "id": f"/subscriptions/{SUB}/resourceGroups/rg-apps/providers/Microsoft.App/containerApps/orders-bot",
                    "identity": {"type": "None"},
                    "properties": {
                        "outboundIpAddresses": ["20.1.1.1"],
                        "template": {
                            "containers": [
                                {
                                    "env": [
                                        {"name": "APIM_URL", "value": f"{prod}/orders"},
                                        {"name": "APIM_KEY", "value": "plain-secret-value"},
                                        {"name": "OTHER", "secretRef": "other"},
                                    ]
                                }
                            ]
                        },
                    },
                }
            ]
        },
    }


class FakeAzure:
    """Same interface as ReadOnlyAzure; serves fixtures. Records every call."""

    data: dict[str, dict] = {}

    def __init__(self, subscription_id=None):
        self.calls = 0
        self.log: list[str] = []

    def get(self, path, api_version, params=None):
        self.calls += 1
        self.log.append(path)
        if path in self.data:
            return self.data[path]
        raise AccessError(404, path)

    def get_data(self, url, resource):
        return self.get(url, "")

    def list(self, path, api_version, params=None):
        return list(self.get(path, api_version, params).get("value", []))

    def kql(self, customer_id, query, timespan):
        self.calls += 1
        if "summarize requests=count(), p50Ms" in query:
            return [{"requests": 1000, "p50Ms": 40, "p95Ms": 300, "e4xx": 80, "e5xx": 2, "r429": 50}]
        if "by ApiId, ApimSubscriptionId, CallerIpAddress" in query:
            return [
                {"ApiId": "orders", "ApimSubscriptionId": "team-a", "CallerIpAddress": "20.1.1.1", "requests": 40, "r4xx": 0},
                {"ApiId": "chat", "ApimSubscriptionId": "team-a", "CallerIpAddress": "1.2.3.4", "requests": 10, "r4xx": 0},
                {"ApiId": "orders", "ApimSubscriptionId": "", "CallerIpAddress": "9.9.9.9", "requests": 5, "r4xx": 5},
                {"ApiId": "orders", "ApimSubscriptionId": "team-a", "CallerIpAddress": "127.0.0.1", "requests": 1, "r4xx": 0},
                {"ApiId": "public-status", "ApimSubscriptionId": "", "CallerIpAddress": "10.0.2.4", "requests": 8, "r4xx": 0},
                {"ApiId": "public-status", "ApimSubscriptionId": "", "CallerIpAddress": "20.5.5.5", "requests": 6, "r4xx": 0},
                {"ApiId": "billing", "ApimSubscriptionId": "team-a", "CallerIpAddress": "10.0.3.9", "requests": 7, "r4xx": 0},
                {"ApiId": "orders", "ApimSubscriptionId": "team-a", "CallerIpAddress": "20.7.7.7", "requests": 3, "r4xx": 0},
                {"ApiId": "[sales] orders", "ApimSubscriptionId": "s1", "CallerIpAddress": "1.2.3.5", "requests": 4, "r4xx": 0},
            ]
        if "by ClientTlsVersion" in query:
            return [{"ClientTlsVersion": "1.2", "requests": 90, "callers": 9}, {"ClientTlsVersion": "1.0", "requests": 10, "callers": 2}]
        if "where isempty(ApiId)" in query:
            return [{"requests": 30, "callers": 4}]
        if "by ApiId, BackendId, Host" in query:
            return [
                {"ApiId": "orders", "BackendId": "", "Host": "orders.contoso.example", "requests": 45, "b5xx": 1, "r429": 0, "p95Ms": 90},
                {
                    "ApiId": "orders",
                    "BackendId": "",
                    "Host": "orders-old.contoso.example",
                    "requests": 2,
                    "noAnswer": 1,
                    "b5xx": 1,
                    "r429": 0,
                    "p95Ms": 9,
                },
                {"ApiId": "chat", "BackendId": "chat-openai-endpoint", "Host": "contoso-ai.openai.azure.com", "requests": 10, "b5xx": 0},
            ]
        if "by ApiId, ModelName, DeploymentName" in query:
            return [{"ApiId": "chat", "ModelName": "gpt-4.1-mini", "DeploymentName": "chat-prod", "calls": 10}]
        if "| top 500 by requests" in query and "by ApiId" in query:
            return [
                {"ApiId": "orders", "requests": 45, "r429": 15},
                {"ApiId": "chat", "requests": 10, "r429": 0},
                {"ApiId": "public-status", "requests": 14, "r429": 0},
            ]
        if "by ModelName" in query:
            return [
                {
                    "ModelName": "gpt-4.1-mini",
                    "DeploymentName": "gpt-4.1-mini",
                    "promptTokens": 900,
                    "completionTokens": 300,
                    "totalTokens": 1200,
                    "calls": 12,
                }
            ]
        return []


def all_fixtures() -> dict[str, dict]:
    return {**instance("apim-contoso-dev", "rg-dev", "dev"), **instance("apim-contoso-prod", "rg-prod", "prod"), **consumers()}
