"""Tiny self-hosted 'agent' for the lab: calls a model API (and optionally other APIs) through API Management.

Runs on Azure Container Apps with only the Python standard library.
Auth: APIM_KEY when set (legacy pattern), otherwise the app's managed identity (Entra token).
"""

import json
import os
import time
import urllib.error
import urllib.request

ENDPOINT = os.environ["APIM_ENDPOINT"]
KEY = os.environ.get("APIM_KEY", "")
EXTRA = [u for u in os.environ.get("APIM_EXTRA_URLS", "").split(",") if u]
INTERVAL = int(os.environ.get("INTERVAL_SECONDS", "120"))
PROMPT = {"messages": [{"role": "user", "content": "Summarise order 1001 in five words."}], "max_tokens": 20}


def token() -> str:
    url = os.environ["IDENTITY_ENDPOINT"] + "?api-version=2019-08-01&resource=https://cognitiveservices.azure.com"
    req = urllib.request.Request(url, headers={"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]})
    return json.load(urllib.request.urlopen(req, timeout=30))["access_token"]


def call(url: str, body: dict | None = None) -> int:
    headers = {"Content-Type": "application/json"}
    if KEY:
        headers["api-key"] = KEY
        headers["Ocp-Apim-Subscription-Key"] = KEY
    else:
        headers["Authorization"] = "Bearer " + token()
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


while True:
    codes = [call(ENDPOINT, PROMPT)] + [call(u) for u in EXTRA]
    print("calls:", codes, flush=True)
    time.sleep(INTERVAL)
