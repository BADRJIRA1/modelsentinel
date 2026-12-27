"""ModelSentinel server (standard library only).

Local:  py server.py [port]   reachable from this computer only.
Render: started by render.yaml; public mode turns on by itself (see config.py).
"""
import json
import os
import sys
import threading
import time
import traceback
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import config
import hub

INDEX = Path(__file__).with_name("index.html")
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
       "connect-src 'self' https://huggingface.co; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class RateLimiter:
    """Sliding one-hour window, per client and for the whole service."""

    def __init__(self, per_client, total):
        self.per_client, self.total = per_client, total
        self.events, self.lock = deque(), threading.Lock()

    def allow(self, client, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            while self.events and self.events[0][0] <= now - 3600:
                self.events.popleft()
            used = sum(1 for _, c in self.events if c == client)
            if len(self.events) >= self.total or used >= self.per_client:
                return False
            self.events.append((now, client))
            return True


class Cache:
    def __init__(self, size, seconds):
        self.size, self.seconds = size, seconds
        self.items, self.lock = OrderedDict(), threading.Lock()

    def get(self, key):
        with self.lock:
            saved, value = self.items.get(key, (0, None))
            return value if value is not None and time.monotonic() - saved < self.seconds else None

    def put(self, key, value):
        with self.lock:
            self.items[key] = (time.monotonic(), value)
            self.items.move_to_end(key)
            while len(self.items) > self.size:
                self.items.popitem(last=False)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, public_host=""):
        super().__init__(address, Handler)
        self.public = bool(public_host)
        port = self.server_address[1]
        self.hosts = {public_host} if public_host else {f"localhost:{port}", f"127.0.0.1:{port}"}
        self.scan_lock = threading.Lock()
        self.limiter = RateLimiter(config.SCANS_PER_HOUR_PER_IP, config.SCANS_PER_HOUR)
        self.cache = Cache(config.CACHE_SIZE, config.CACHE_SECONDS)


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/healthz":  # the platform's probe may use an internal host name
            return self.reply(200, {"status": "ok"})
        # Refuses DNS rebinding and scans triggered by other websites.
        if self.headers.get("Host", "").lower() not in self.server.hosts:
            return self.reply(403, {"error": "Forbidden host."})
        if url.path in ("/", "/index.html"):
            return self.reply(200, INDEX.read_bytes(), "text/html; charset=utf-8")
        if url.path != "/api/scan" or self.command != "GET":
            return self.reply(404, {"error": "Not found."})
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return self.reply(403, {"error": "Cross-site request refused."})
        self.reply(*self.scan(parse_qs(url.query).get("repo", [""])[0]))

    def scan(self, repo):
        server = self.server
        if not hub.REPO_RE.fullmatch(repo):
            return 400, {"error": "Invalid repository name."}
        if server.public and (cached := server.cache.get(repo)):
            return 200, cached
        if not server.scan_lock.acquire(blocking=False):
            return 429, {"error": "Another scan is already running. Try again in a minute."}
        try:
            if server.public:
                # Render sits behind Cloudflare, which sets this header itself. The limit for
                # the whole service still holds if a client manages to forge it.
                client = self.headers.get("CF-Connecting-IP") or self.client_address[0]
                if not server.limiter.allow(client):
                    return 429, {"error": "Hourly scan limit reached. Try again later."}
            result = hub.scan(repo)
            if server.public:
                server.cache.put(repo, result)
            return 200, result
        except hub.HubError as exc:
            return 502, {"error": str(exc)}
        except Exception:
            traceback.print_exc()
            return 500, {"error": "Internal analysis error."}
        finally:
            server.scan_lock.release()

    def reply(self, status, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


if __name__ == "__main__":
    if config.PUBLIC:
        address = ("0.0.0.0", int(os.environ.get("PORT", 10000)))
        print(f"ModelSentinel: public mode for {config.PUBLIC_HOST}, port {address[1]}", flush=True)
    else:
        address = ("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5174)
        print(f"ModelSentinel: http://localhost:{address[1]}", flush=True)
    Server(address, config.PUBLIC_HOST).serve_forever()
