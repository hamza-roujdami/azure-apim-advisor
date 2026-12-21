"""Load config/instances.yaml."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Instance:
    name: str
    environment: str
    subscription_id: str
    resource_group: str
    log_analytics_workspace_id: str = ""
    migrate_apim_inventory: str = ""

    @property
    def resource_id(self) -> str:
        return (
            f"/subscriptions/{self.subscription_id}/resourceGroups/{self.resource_group}"
            f"/providers/Microsoft.ApiManagement/service/{self.name}"
        )


@dataclass
class Config:
    instances: list[Instance]
    usage_window_days: int = 30
    extra: dict = field(default_factory=dict)


def load_config(path: str | Path) -> Config:
    raw = yaml.safe_load(Path(path).read_text()) or {}
    instances = []
    for i in raw.get("instances", []):
        missing = [k for k in ("name", "environment", "subscriptionId", "resourceGroup") if not i.get(k)]
        if missing:
            raise ValueError(f"Instance entry is missing {missing}: {i.get('name', '?')}")
        instances.append(
            Instance(
                name=i["name"],
                environment=str(i["environment"]).lower(),
                subscription_id=i["subscriptionId"],
                resource_group=i["resourceGroup"],
                log_analytics_workspace_id=i.get("logAnalyticsWorkspaceId", "") or "",
                migrate_apim_inventory=i.get("migrateApimInventory", "") or "",
            )
        )
    if not instances:
        raise ValueError("No instances in config")
    return Config(
        instances=instances,
        usage_window_days=int(raw.get("usageWindowDays", 30)),
        extra={
            "modelProviderHosts": raw.get("modelProviderHosts") or {},
            "consumerSubscriptions": raw.get("consumerSubscriptions") or [],
        },
    )
