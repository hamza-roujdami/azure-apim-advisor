"""Azure resources around the gateway, used to name callers (by IP) and backends (by host).

ARM GET only. App settings, keys and connection strings are never requested: reading App Service
settings needs a non-GET action, so web apps are matched by host name and outbound IP only.
"""

from __future__ import annotations

import ipaddress
import re

from assess.azure import AccessError, ReadOnlyAzure

NETWORK_API = "2024-05-01"
WEB_API = "2023-12-01"
ACA_API = "2024-03-01"
AKS_API = "2025-07-01"
COG_API = "2025-06-01"

RESOURCE = re.compile(r"/resourceGroups/([^/]+)/providers/([^/]+)/([^/]+)/([^/]+)", re.IGNORECASE)
LABELS = {
    "applicationgateways": "Application Gateway",
    "azurefirewalls": "Azure Firewall",
    "bastionhosts": "Bastion",
    "loadbalancers": "Load balancer",
    "natgateways": "NAT gateway",
    "virtualnetworkgateways": "VPN or ExpressRoute gateway",
    "virtualmachines": "Virtual machine",
    "virtualmachinescalesets": "VM scale set",
    "networkinterfaces": "Network interface",
    "privateendpoints": "Private endpoint",
}
# These forward calls for someone else: they are a hop, not the consumer.
HOPS = {
    "Application Gateway",
    "Azure Firewall",
    "Load balancer",
    "NAT gateway",
    "VPN or ExpressRoute gateway",
    "Private endpoint",
    "Network interface",
    "Public IP",
    "Subnet",
}


def owner_of(resource_id: str) -> dict:
    """ARM ID of a resource or one of its children -> the top-level resource."""
    m = RESOURCE.search(resource_id or "")
    if not m:
        return {}
    rg, _, rtype, name = m.groups()
    return {"type": LABELS.get(rtype.lower(), rtype), "name": name, "resourceGroup": rg}


def is_private(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


class Estate:
    def __init__(self):
        self.notes: list[str] = []
        self.hosts: dict[str, dict] = {}
        self._ips: dict[str, list[dict]] = {}
        self._subnets: list[dict] = []
        self._az: ReadOnlyAzure | None = None

    @classmethod
    def collect(cls, az: ReadOnlyAzure, subscriptions) -> Estate:
        e = cls()
        e._az = az
        for sub in sorted(subscriptions):
            e._subscription(sub)
        return e

    def _list(self, sub: str, provider: str, version: str) -> list[dict]:
        try:
            return self._az.list(f"/subscriptions/{sub}/providers/{provider}", version)
        except AccessError as err:
            if err.status in (404, 409):  # resource provider not registered: there is nothing of this type
                return []
            self.notes.append(f"{provider.split('/')[-1]} not readable in subscription {sub[:8]}… (HTTP {err.status})")
            return []

    def _add_ip(self, ip: str, owner: dict, exact: bool):
        if ip and owner:
            entries = self._ips.setdefault(ip, [])
            if owner not in [x["owner"] for x in entries]:
                entries.append({"owner": owner, "exact": exact})

    def _subscription(self, sub: str):
        for a in self._list(sub, "Microsoft.CognitiveServices/accounts", COG_API):
            p = a.get("properties") or {}
            res = {**owner_of(a["id"]), "type": "Foundry or Azure AI account", "id": a["id"]}
            for url in [p.get("endpoint"), *(p.get("endpoints") or {}).values()]:
                m = re.match(r"^https?://([^/:]+)", url or "", re.IGNORECASE)
                # Shared regional hosts (for example swedencentral.api...) do not identify one account.
                if m and a["name"].lower() in m.group(1).lower():
                    self.hosts[m.group(1).lower()] = res

        subnet_users: dict[str, list[dict]] = {}
        env_subnets = {}
        for env in self._list(sub, "Microsoft.App/managedEnvironments", ACA_API):
            vnet = (env.get("properties") or {}).get("vnetConfiguration") or {}
            env_subnets[env["id"].lower()] = (vnet.get("infrastructureSubnetId") or "").lower()
        for app in self._list(sub, "Microsoft.App/containerApps", ACA_API):
            p = app.get("properties") or {}
            res = {**owner_of(app["id"]), "type": "Container App"}
            fqdn = ((p.get("configuration") or {}).get("ingress") or {}).get("fqdn")
            if fqdn:
                self.hosts[fqdn.lower()] = res
            for ip in p.get("outboundIpAddresses") or []:
                self._add_ip(ip, res, exact=False)
            env_id = (p.get("managedEnvironmentId") or p.get("environmentId") or "").lower()
            if env_subnets.get(env_id):
                subnet_users.setdefault(env_subnets[env_id], []).append(res)

        for site in self._list(sub, "Microsoft.Web/sites", WEB_API):
            p = site.get("properties") or {}
            kind = "Function App" if "functionapp" in (site.get("kind") or "").lower() else "App Service"
            res = {**owner_of(site["id"]), "type": kind}
            for host in {p.get("defaultHostName"), *(p.get("hostNames") or [])} - {None, ""}:
                self.hosts[host.lower()] = res
            ips = f"{p.get('outboundIpAddresses') or ''},{p.get('possibleOutboundIpAddresses') or ''}"
            for ip in filter(None, (x.strip() for x in ips.split(","))):
                self._add_ip(ip, res, exact=False)
            if p.get("virtualNetworkSubnetId"):
                subnet_users.setdefault(p["virtualNetworkSubnetId"].lower(), []).append(res)

        aks_ips: dict[str, dict] = {}
        for c in self._list(sub, "Microsoft.ContainerService/managedClusters", AKS_API):
            p = c.get("properties") or {}
            res = {**owner_of(c["id"]), "type": "AKS cluster"}
            net = p.get("networkProfile") or {}
            for profile in ("loadBalancerProfile", "natGatewayProfile"):
                for ip in (net.get(profile) or {}).get("effectiveOutboundIPs") or []:
                    aks_ips[(ip.get("id") or "").lower()] = res
            for pool in p.get("agentPoolProfiles") or []:
                for key in ("vnetSubnetID", "podSubnetID"):
                    if pool.get(key):
                        subnet_users.setdefault(pool[key].lower(), []).append(res)

        for nic in self._list(sub, "Microsoft.Network/networkInterfaces", NETWORK_API):
            p = nic.get("properties") or {}
            owner_id = (p.get("virtualMachine") or p.get("privateEndpoint") or {}).get("id") or nic["id"]
            nic_owner = owner_of(owner_id)
            for cfg in p.get("ipConfigurations") or []:
                cp = cfg.get("properties") or {}
                self._add_ip(cp.get("privateIPAddress") or "", nic_owner, exact=True)
                pip = ((cp.get("publicIPAddress") or {}).get("id") or "").lower()
                if pip:
                    aks_ips.setdefault(pip, nic_owner)

        for pip in self._list(sub, "Microsoft.Network/publicIPAddresses", NETWORK_API):
            p = pip.get("properties") or {}
            attached = (p.get("natGateway") or p.get("ipConfiguration") or {}).get("id", "")
            res = aks_ips.get(pip["id"].lower()) or owner_of(attached) or {**owner_of(pip["id"]), "type": "Public IP"}
            self._add_ip(p.get("ipAddress") or "", res, exact=True)
            fqdn = (p.get("dnsSettings") or {}).get("fqdn")
            if fqdn:
                self.hosts.setdefault(fqdn.lower(), res)

        for vnet in self._list(sub, "Microsoft.Network/virtualNetworks", NETWORK_API):
            for s in (vnet.get("properties") or {}).get("subnets") or []:
                p = s.get("properties") or {}
                users = list(subnet_users.get(s["id"].lower(), []))
                attached = (p.get("applicationGatewayIPConfigurations") or []) + (p.get("ipConfigurations") or [])
                for ref in attached:
                    o = owner_of(ref.get("id", ""))
                    if o.get("type") in HOPS - {"Private endpoint", "Network interface"} and o not in users:
                        users.append(o)
                unique = list({(u["type"], u["name"]): u for u in users}.values())
                for prefix in p.get("addressPrefixes") or [p.get("addressPrefix")]:
                    try:
                        net = ipaddress.ip_network(prefix, strict=False)
                    except (ValueError, TypeError):
                        continue
                    self._subnets.append({"net": net, "name": f"{vnet['name']}/{s['name']}", "users": unique})

    def attribute(self, ip: str) -> dict:
        """Who is behind this IP? {label, owners, exact, hop}, or {} when unknown."""
        found = self._ips.get(ip)
        if found:
            owners = [x["owner"] for x in found]
            return self._answer(owners, exact=len(owners) == 1 and found[0]["exact"])
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {}
        # Address ranges can overlap between networks, so a subnet match is never exact.
        hits = [s for s in self._subnets if addr in s["net"]]
        if not hits:
            return {}
        users = [u for s in hits for u in s["users"]]
        places = [{"type": "Subnet", "name": s["name"], "resourceGroup": ""} for s in hits]
        return self._answer(users or places, exact=False)

    @staticmethod
    def _answer(owners: list[dict], exact: bool) -> dict:
        names = [f"{o['type']} {o['name']}" for o in owners]
        label = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        return {"label": label, "owners": owners, "exact": exact, "hop": all(o["type"] in HOPS for o in owners)}

    def deployments(self, account_id: str) -> list[str] | None:
        """Model deployments of one Azure AI account, or None when not readable."""
        try:
            items = self._az.list(f"{account_id}/deployments", COG_API)
        except AccessError:
            return None
        out = []
        for d in items:
            model = ((d.get("properties") or {}).get("model") or {}).get("name", "")
            out.append(d["name"] if d["name"] == model or not model else f"{d['name']} ({model})")
        return out
