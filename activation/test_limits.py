import concurrent.futures
from http.client import HTTPMessage
from ipaddress import IPv4Address
from types import SimpleNamespace
import unittest

from android_activation import EXCHANGE, START
from pairing_limits import PairingLimits


def request(peer="127.0.0.1", *cf_addresses, path=START):
    headers = HTTPMessage()
    for address in cf_addresses:
        headers["CF-Connecting-IP"] = address
    return SimpleNamespace(path=path, client_address=(peer, 8888), headers=headers)


class LimitTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.limits = PairingLimits(trust_cloudflare=True, clock=lambda: self.now)

    def test_sliding_window_and_route_isolation(self):
        start = request()
        self.assertTrue(self.limits.allow(start))
        self.now = 1
        for _ in range(7):
            self.assertTrue(self.limits.allow(start))
        self.now = 299.999
        self.assertFalse(self.limits.allow(start))
        self.assertTrue(self.limits.allow(request(path=EXCHANGE)))
        self.assertTrue(self.limits.allow(request(path="/api/trial")))
        self.now = 300
        self.assertTrue(self.limits.allow(start))
        self.assertFalse(self.limits.allow(start))
        self.now = 301
        self.assertTrue(self.limits.allow(start))

    def test_exchange_behind_nat(self):
        exchange = request(path=EXCHANGE)
        for step in range(20):
            self.now = 3 * step
            for _ in range(9):
                self.assertTrue(self.limits.allow(exchange))
        self.assertFalse(self.limits.allow(exchange))
        self.now = 60
        self.assertTrue(self.limits.allow(exchange))

    def test_cloudflare_only_when_enabled_and_peer_local(self):
        limits = PairingLimits()
        for i in range(8):
            cf = f"192.0.2.{i}"
            self.assertTrue(limits.allow(request("127.0.0.1", cf)))
            self.assertTrue(self.limits.allow(request("198.51.100.1", cf)))
            self.assertTrue(self.limits.allow(request("::1", cf)))
        self.assertFalse(limits.allow(request("::1", "192.0.2.9")))
        self.assertFalse(self.limits.allow(request("198.51.100.1", "192.0.2.9")))
        self.assertTrue(self.limits.allow(request("::ffff:127.0.0.1", "192.0.2.9")))

    def test_no_header_shares_loopback_and_invalid_fails_closed(self):
        for i in range(8):
            req = request()
            req.headers["X-Forwarded-For"] = f"192.0.2.{i}"
            self.assertTrue(self.limits.allow(req))
        self.assertFalse(self.limits.allow(request("::1")))
        for headers in [("",), ("not-an-ip",), ("192.0.2.1, 192.0.2.2",),
                        ("192.0.2.1", "192.0.2.1"), ("fe80::1%eth0",)]:
            self.assertFalse(self.limits.allow(request("::1", *headers)))
        self.assertTrue(self.limits.allow(request("::1", "192.0.2.1")))

    def test_exact_tunnel_peer(self):
        limits = PairingLimits(cloudflare_peers=["192.0.2.3"])
        for i in range(10):
            self.assertTrue(limits.allow(request("192.0.2.3", f"198.51.100.{i}")))
            self.assertEqual(limits.allow(request("192.0.2.4", f"198.51.100.{i}")), i < 8)

    def test_prefixes_and_mapped_ipv4(self):
        for i in range(8):
            self.assertTrue(self.limits.allow(request(f"2001:db8:0:1::{i}")))
            self.assertTrue(self.limits.allow(request("192.0.2.1")))
        self.assertFalse(self.limits.allow(request("2001:db8:0:1:abcd::1")))
        self.assertTrue(self.limits.allow(request("2001:db8:0:2::1")))
        self.assertFalse(self.limits.allow(request("::ffff:192.0.2.1")))
        self.assertTrue(self.limits.allow(request("192.0.2.2")))

    def test_global_limits_and_expiration(self):
        for path, total, seconds in [(START, 230, 300), (EXCHANGE, 3600, 60)]:
            base = IPv4Address("10.0.0.1")
            for i in range(total):
                self.assertTrue(self.limits.allow(request(str(base + i), path=path)))
            for i in range(total, total + 500):
                self.assertFalse(self.limits.allow(request(str(base + i), path=path)))
            window = self.limits._windows[path]
            self.assertEqual(len(window.counts), total)
            self.assertEqual(len(window.events), total)
            self.now += seconds
            self.assertTrue(self.limits.allow(request(path=path)))
            self.assertEqual(len(window.counts), 1)
            self.assertEqual(len(window.events), 1)

    def test_concurrent_requests(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            decisions = pool.map(self.limits.allow, [request()] * 120)
            self.assertEqual(sum(decisions), 8)


if __name__ == "__main__":
    unittest.main()
