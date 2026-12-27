import http.client
import json
import threading
import unittest
from unittest import mock

import config
import hub
from server import RateLimiter, Server


class ServerTests(unittest.TestCase):
    def start(self, public_host=""):
        server = Server(("127.0.0.1", 0), public_host)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.server, self.host = server, public_host or f"localhost:{server.server_address[1]}"

    def get(self, path, method="GET", **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        connection.request(method, path, headers={"Host": self.host, **{k.replace("_", "-"): v for k, v in headers.items()}})
        response = connection.getresponse()
        body = response.read()
        connection.close()
        return response.status, body

    def test_access(self):
        for public in ("", "demo.onrender.com"):
            with self.subTest(public):
                self.start(public)
                self.assertEqual(self.get("/")[0], 200)
                self.assertEqual(self.get("/", "HEAD"), (200, b""))
                self.assertEqual(self.get("/", Host="evil.example")[0], 403)
                self.assertEqual(self.get("/healthz", Host="10.0.0.1")[0], 200)
                self.assertEqual(self.get("/server.py")[0], 404)
                self.assertEqual(self.get("/api/scan?repo=a/b", Sec_Fetch_Site="cross-site")[0], 403)
                self.assertEqual(self.get("/api/scan?repo=../x")[0], 400)

    def test_public_limits_and_cache(self):
        self.start("demo.onrender.com")
        with mock.patch.object(hub, "scan", side_effect=lambda repo: {"repository": repo}) as scan:
            for i in range(config.SCANS_PER_HOUR_PER_IP):
                self.assertEqual(self.get(f"/api/scan?repo=a/m{i}", CF_Connecting_IP="1.1.1.1")[0], 200)
            self.assertEqual(self.get("/api/scan?repo=a/new", CF_Connecting_IP="1.1.1.1")[0], 429)
            self.assertEqual(self.get("/api/scan?repo=a/new", CF_Connecting_IP="2.2.2.2")[0], 200)
            calls = scan.call_count
            status, body = self.get("/api/scan?repo=a/m0", CF_Connecting_IP="1.1.1.1")
            self.assertEqual((status, json.loads(body)["repository"], scan.call_count), (200, "a/m0", calls))

    def test_local_has_no_hourly_limit(self):
        self.start()
        with mock.patch.object(hub, "scan", return_value={}):
            for _ in range(config.SCANS_PER_HOUR_PER_IP + 2):
                self.assertEqual(self.get("/api/scan?repo=a/b")[0], 200)

    def test_one_scan_at_a_time_and_errors(self):
        self.start("demo.onrender.com")
        with self.server.scan_lock:
            self.assertEqual(self.get("/api/scan?repo=a/b")[0], 429)
        with mock.patch.object(hub, "scan", side_effect=hub.HubError("x")):
            self.assertEqual(self.get("/api/scan?repo=a/b")[0], 502)
        self.assertFalse(self.server.scan_lock.locked())

    def test_limiter_window(self):
        limiter = RateLimiter(1, 2)
        self.assertEqual([limiter.allow("a", 0), limiter.allow("a", 1), limiter.allow("b", 2), limiter.allow("c", 3),
                          limiter.allow("a", 3601)], [True, False, True, False, True])


if __name__ == "__main__":
    unittest.main()
