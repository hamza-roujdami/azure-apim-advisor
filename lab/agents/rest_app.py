"""Lab app used as a REST backend, as an API consumer, or both. Standard library only.

Backend: answers every GET with a small JSON document on PORT.
Consumer: when CALL_URLS is set, calls each URL every INTERVAL_SECONDS (with APIM_KEY when set).
"""

import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ.get("APP_NAME", "lab-app")
URLS = [u for u in os.environ.get("CALL_URLS", "").split(",") if u]
KEY = os.environ.get("APIM_KEY", "")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        # /fail lets the lab produce backend errors.
        code = 500 if "/fail" in self.path else 200
        body = json.dumps({"service": NAME, "items": [{"id": 1}, {"id": 2}]}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):
        pass


def consume():
    while True:
        for url in URLS:
            req = urllib.request.Request(url, headers={"Ocp-Apim-Subscription-Key": KEY} if KEY else {})
            try:
                code = urllib.request.urlopen(req, timeout=30).status
            except urllib.error.HTTPError as e:
                code = e.code
            except Exception:
                code = 0
            print(url.split("?")[0], code, flush=True)
        time.sleep(int(os.environ.get("INTERVAL_SECONDS", "60")))


if URLS:
    threading.Thread(target=consume, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()
