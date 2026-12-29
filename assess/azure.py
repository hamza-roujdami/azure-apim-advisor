"""Read-only Azure client.

Only two operations exist: GET on Azure Resource Manager, and KQL queries on Log Analytics.
There is deliberately no method that can create, update or delete anything.
Tokens come from the signed-in Azure CLI (`az login`).
"""

from __future__ import annotations

import http.client
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

ARM = "https://management.azure.com"
LOGS = "https://api.loganalytics.io"


class AccessError(Exception):
    """Raised for 401/403/404 so a module can mark itself skipped instead of failing the run."""

    def __init__(self, status: int, url: str, message: str = ""):
        self.status = status
        self.url = url
        super().__init__(f"HTTP {status} on {url.split('?')[0]} {message}".strip())


class ReadOnlyAzure:
    def __init__(self, subscription_id: str | None = None):
        self.subscription_id = subscription_id
        self._tokens: dict[str, tuple[str, float]] = {}
        self.calls = 0

    def _token(self, resource: str) -> str:
        cached = self._tokens.get(resource)
        if cached and cached[1] > time.time() + 120:
            return cached[0]
        cmd = ["az", "account", "get-access-token", "--resource", resource, "-o", "json"]
        if self.subscription_id:
            cmd += ["--subscription", self.subscription_id]
        out = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if out.returncode != 0:
            raise RuntimeError(f"Azure CLI token request failed. Run 'az login'. {out.stderr.strip()[:300]}")
        data = json.loads(out.stdout)
        expires = float(data.get("expires_on") or time.time() + 1800)
        self._tokens[resource] = (data["accessToken"], expires)
        return data["accessToken"]

    def _send(self, method: str, url: str, resource: str, body: dict | None = None) -> Any:
        if method not in ("GET", "QUERY"):
            raise ValueError("Read-only client: only GET and KQL queries are allowed")
        http_method = "GET" if method == "GET" else "POST"
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(5):
            req = urllib.request.Request(url, data=data, method=http_method)
            req.add_header("Authorization", f"Bearer {self._token(resource)}")
            req.add_header("Content-Type", "application/json")
            self.calls += 1
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503, 504) and attempt < 4:
                    time.sleep(int(e.headers.get("Retry-After", 2**attempt)))
                    continue
                msg = ""
                try:
                    msg = json.loads(e.read()).get("error", {}).get("code", "")
                except Exception:
                    pass
                raise AccessError(e.code, url, msg) from None
            except (OSError, http.client.HTTPException) as e:
                # Timeouts, dropped connections and DNS failures (URLError is an OSError). Reads are safe to repeat.
                if attempt < 4:
                    time.sleep(2**attempt)
                    continue
                raise ConnectionError(f"Network problem after 5 attempts on {url.split('?')[0]} ({type(e).__name__})") from None
        raise RuntimeError(f"Gave up after retries: {url}")

    def get(self, path: str, api_version: str, params: dict | None = None) -> dict:
        """GET one ARM resource. `path` starts with /subscriptions/... or /providers/..."""
        query = {"api-version": api_version, **(params or {})}
        url = f"{ARM}{path}?{urllib.parse.urlencode(query)}"
        return self._send("GET", url, ARM)

    def list(self, path: str, api_version: str, params: dict | None = None) -> list[dict]:
        """GET an ARM collection and follow nextLink."""
        page = self.get(path, api_version, params)
        items = list(page.get("value", []))
        next_link = page.get("nextLink")
        while next_link:
            page = self._send("GET", next_link, ARM)
            items.extend(page.get("value", []))
            next_link = page.get("nextLink")
        return items

    def get_data(self, url: str, resource: str) -> dict:
        """GET on a data-plane endpoint (for example Foundry agents). Same read-only rules."""
        return self._send("GET", url, resource)

    def kql(self, workspace_customer_id: str, query: str, timespan: str) -> list[dict]:
        """Run a read-only KQL query. Returns rows as dicts."""
        url = f"{LOGS}/v1/workspaces/{workspace_customer_id}/query"
        res = self._send("QUERY", url, LOGS, {"query": query, "timespan": timespan})
        tables = res.get("tables", [])
        if not tables:
            return []
        cols = [c["name"] for c in tables[0]["columns"]]
        return [dict(zip(cols, row, strict=False)) for row in tables[0]["rows"]]
