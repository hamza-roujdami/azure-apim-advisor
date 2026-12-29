"""Create the lab's Foundry prompt agents (LAB ONLY: writes to the lab project).

- support-agent:  model through the gateway connection with managed identity (apim-prod-models) + MCP tool on the gateway
- legacy-agent:   model through the gateway connection that uses a shared API key (apim-legacy-models)
- faq-agent:      model called directly in the project, bypassing the gateway

Usage: python lab/agents/prompt_agents.py <project-endpoint> <gateway-url> <subscription-id>
Auth: the signed-in Azure CLI user (needs the Azure AI User role on the project).
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.request

API = "v1"


def token() -> str:
    out = subprocess.run(
        ["az", "account", "get-access-token", "--subscription", sys.argv[3], "--resource", "https://ai.azure.com", "--query", "accessToken", "-o", "tsv"],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


def create(endpoint: str, name: str, definition: dict, description: str) -> None:
    url = f"{endpoint.rstrip('/')}/agents/{name}/versions?api-version={API}"
    body = json.dumps({"definition": definition, "description": description}).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Authorization", f"Bearer {token()}")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=240) as r:
            res = json.load(r)
            print(f"{name}: version {res.get('version')}")
    except urllib.error.HTTPError as e:
        print(f"{name}: HTTP {e.code} {e.read().decode()[:400]}")
        raise SystemExit(1) from None


def main() -> None:
    endpoint, gateway = sys.argv[1], sys.argv[2].rstrip("/")
    instructions = "You help colleagues with orders and product questions. Keep answers short."
    create(
        endpoint,
        "support-agent",
        {
            "kind": "prompt",
            "model": "apim-prod-models/gpt-4.1-mini",
            "instructions": instructions,
            "tools": [
                {
                    "type": "mcp",
                    "server_label": "learn",
                    "server_url": f"{gateway}/learn-mcp/mcp",
                    "require_approval": "never",
                }
            ],
        },
        "Model and MCP tool through the gateway.",
    )
    create(
        endpoint,
        "legacy-agent",
        {"kind": "prompt", "model": "apim-legacy-models/gpt-4.1-mini", "instructions": instructions},
        "Model through the gateway connection that uses a shared API key.",
    )
    create(
        endpoint,
        "faq-agent",
        {"kind": "prompt", "model": "gpt-4.1-mini", "instructions": instructions},
        "Model called directly in the project (bypasses the gateway).",
    )


if __name__ == "__main__":
    main()
