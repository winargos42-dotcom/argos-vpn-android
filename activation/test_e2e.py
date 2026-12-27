"""Loopback HTTP → private Telegram IPC → HTTP. No live accounts or VPN traffic."""
import base64
import contextlib
import hashlib
import http.client
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from android_activation import APPROVED, ERROR, PROMPT, Activation, handle_android
from bot_bridge import _Receiver, bot_reply, serve_bridge


USER = 123456
HOSTS = {"vps2": "162.35.34.118", "blr1": "vpn-blr1.argosssss.win",
         "lc1": "vpn-lc1.argosssss.win"}


def synthetic_link(node, host):
    # Match the allowlist and flat VMess schema in Android Profiles.java.
    profile = {"v": "2", "ps": "ARGOS " + node.upper(), "add": host, "port": "24443",
               "id": str(uuid.uuid4()), "aid": "0", "scy": "aes-128-gcm", "net": "tcp",
               "type": "none", "host": "", "path": "", "tls": "tls", "sni": host,
               "alpn": "", "fp": ""}
    raw = json.dumps(profile, separators=(",", ":")).encode("ascii")
    return "vmess://" + base64.b64encode(raw).decode("ascii")


class SyntheticTrial:
    def __init__(self):
        self.active = True
        self.until = int(time.time()) + 3600
        self.links = {node: synthetic_link(node, host) for node, host in HOSTS.items()}
        self.reads = []

    def status(self, uid):
        return {"active": self.active and uid == USER, "until": self.until, "nodes": list(HOSTS)}

    def key(self, uid, node):
        self.reads.append((uid, node))
        if not self.active or uid != USER:
            raise ValueError("inactive")
        return self.links[node]


class Preview(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if handle_android(self, self.server.activation):
            return
        # The existing preview handler must still see the original request body.
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux peer credentials required")
class PairingEndToEnd(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.path = root / "bot.sock"
        self.uid = os.geteuid()
        self.trial = SyntheticTrial()
        self.service = Activation(root / "pairing.db", self.trial, "SyntheticBot")
        self.server = stack.enter_context(HTTPServer(("127.0.0.1", 0), Preview))
        self.server.activation = self.service
        thread = threading.Thread(target=self.server.serve_forever, args=(0.05,))
        thread.start()
        stack.callback(thread.join)
        stack.callback(self.server.shutdown)

    def post(self, path, body, expected):
        with contextlib.closing(http.client.HTTPConnection(*self.server.server_address,
                                                           timeout=3)) as client:
            client.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
            with client.getresponse() as response:
                self.assertEqual(response.status, expected)
                if path.startswith("/api/android/"):
                    self.assertEqual(response.getheader("Cache-Control"), "no-store")
                    self.assertEqual(response.headers.get_content_type(), "application/json")
                    if expected == 202:
                        self.assertEqual(response.getheader("Retry-After"), "3")
                return json.loads(response.read())

    def exercise(self, reply):
        def send(text, **extra):
            return reply({"chat": {"type": "private", "id": USER},
                          "from": {"id": USER, "is_bot": False}, "text": text, **extra})

        def approve():
            verifier = secrets.token_urlsafe(32)
            digest = hashlib.sha256(verifier.encode("ascii")).digest()
            challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
            ticket = self.post("/api/android/start", {"challenge": challenge}, 200)
            url = urlsplit(ticket["url"])
            self.assertEqual((url.scheme, url.netloc, url.path), ("https", "t.me", "/SyntheticBot"))
            self.assertEqual(parse_qs(url.query), {"start": ["av1_" + ticket["id"]]})
            self.assertRegex(ticket["code"], r"^[0-9]{8}$")
            start = "/start " + parse_qs(url.query)["start"][0]
            confirm = "/confirm " + ticket["code"]
            exchange = {"id": ticket["id"], "verifier": verifier}
            self.assertIsNone(send(start, forward_origin={"type": "user"}))
            self.assertEqual(send(confirm), ERROR)
            self.assertEqual(send(start), PROMPT)
            self.assertIsNone(send(confirm, forward_date=1234))
            self.assertEqual(self.post("/api/android/exchange", exchange, 202), {"status": "pending"})
            self.assertEqual(send(confirm), APPROVED)
            return exchange

        self.assertIsNone(send("/start"))
        self.assertIsNone(send("/help"))
        self.assertEqual(self.post("/api/status", {"existing": True}, 200), {"existing": True})
        path = "/api/android/exchange"
        exchange = approve()
        wrong = dict(exchange, verifier=secrets.token_urlsafe(32))
        self.assertEqual(self.post(path, wrong, 403), {"error": "denied"})
        self.assertEqual(self.trial.reads, [])
        self.assertEqual(self.post(path, exchange, 200),
                         {"keys": list(self.trial.links.values()), "expires_at": self.trial.until})
        self.assertEqual(self.post(path, exchange, 410), {"error": "expired_or_used"})

        exchange = approve()
        self.trial.active = False
        self.assertEqual(self.post(path, exchange, 403), {"error": "access_inactive"})
        self.trial.active = True
        self.assertEqual(self.post(path, exchange, 410), {"error": "expired_or_used"})
        self.assertEqual(self.trial.reads, [(USER, node) for node in HOSTS])

    def test_named_unix_bridge(self):
        try:
            socket.socket(socket.AF_UNIX).close()
        except PermissionError:
            self.skipTest("local environment prohibits named AF_UNIX sockets")
        with serve_bridge(self.path, self.service, bot_uid=self.uid):
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o660)
            self.exercise(lambda msg: bot_reply(msg, self.path, preview_uid=self.uid))
        self.assertFalse(self.path.exists())

    def test_connected_unix_pair(self):
        # Restricted runners may only allow socketpair(). Replace connect and
        # accept, keeping both wire handlers and the kernel's SO_PEERCRED checks.
        server = SimpleNamespace(service=self.service, bot_uid=self.uid)

        def reply(message):
            phone, receiver = socket.socketpair()
            with phone, receiver:
                def receive():
                    with receiver:
                        _Receiver(receiver, None, server)

                thread = threading.Thread(target=receive)
                thread.start()
                try:
                    client = Mock(wraps=phone)
                    client.connect.return_value = None
                    with patch("bot_bridge.socket", AF_UNIX=socket.AF_UNIX,
                               SOL_SOCKET=socket.SOL_SOCKET, SO_PEERCRED=socket.SO_PEERCRED) as ipc:
                        ipc.socket.return_value = contextlib.nullcontext(client)
                        return bot_reply(message, self.path, preview_uid=self.uid)
                finally:
                    phone.close()
                    thread.join()

        self.exercise(reply)


if __name__ == "__main__":
    unittest.main()
