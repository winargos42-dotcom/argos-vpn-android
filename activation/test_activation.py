import base64
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
import secrets
import socket
import tempfile
from types import SimpleNamespace
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from android_activation import (APPROVED, ERROR, EXCHANGE, NO_ACCESS, NODES,
                                PROMPT, START, TTL, UNAVAILABLE, Activation,
                                handle_android)
from bot_bridge import _Receiver, _ask, bot_reply, serve_bridge


def challenge(verifier):
    raw = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def message(text, uid=123):
    return {"from": {"id": uid, "is_bot": False}, "chat": {"id": uid, "type": "private"},
            "text": text}


class TrialDouble:
    active = True
    nodes = NODES
    until = 10000

    def __init__(self):
        self.calls = []

    def status(self, uid):
        return {"active": uid in (123, 456) and self.active,
                "nodes": self.nodes, "until": self.until}

    def key(self, uid, node):
        self.calls.append((uid, node))
        return f"vmess://FAKE-{uid}-{node}"


class PairingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now, self.trial = 100, TrialDouble()
        self.db = self.root / "pairing.db"
        self.s = Activation(self.db, self.trial, "ExampleBot", now=lambda: self.now)
        self.v = secrets.token_urlsafe(32)
        self.ticket = self.begin(self.v)
        self.start = message("/start av1_" + self.ticket["id"])
        self.confirm = message("/confirm " + self.ticket["code"])

    def post(self, path, **body):
        return self.s.post(path, json.dumps(body).encode())

    def begin(self, verifier):
        status, ticket = self.post(START, challenge=challenge(verifier))
        self.assertEqual(status, 200)
        return ticket

    def finish(self):
        return self.post(EXCHANGE, id=self.ticket["id"], verifier=self.v)

    def approved(self):
        self.assertEqual(self.s.telegram(self.start), PROMPT)
        self.assertEqual(self.s.telegram(self.confirm), APPROVED)

    def test_roundtrip(self):
        self.assertEqual(self.ticket["url"], "https://t.me/ExampleBot?start=av1_" + self.ticket["id"])
        self.assertEqual(self.ticket["expires_in"], 300)
        self.assertEqual(self.finish(), (202, {"status": "pending"}))
        self.assertEqual(self.s.telegram(self.confirm), ERROR)
        self.assertEqual(self.s.telegram(self.start), PROMPT)
        self.assertEqual(self.finish()[0], 202)
        self.assertEqual(self.trial.calls, [])
        self.assertEqual(self.s.telegram(self.confirm), APPROVED)
        self.assertEqual(self.s.telegram(self.confirm), ERROR)
        self.assertEqual(self.finish(), (200, {"keys": [f"vmess://FAKE-123-{n}" for n in NODES],
                                              "expires_at": self.trial.until}))
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.trial.calls, [(123, n) for n in NODES])
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        raw = self.db.read_bytes()
        for value in (self.v, self.ticket["code"], self.ticket["id"], "vmess://"):
            self.assertNotIn(value.encode(), raw)

    def test_rfc_7636_vector(self):
        self.v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        rc, self.ticket = self.post(START, challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        self.assertEqual(rc, 200)
        self.assertEqual(self.finish()[0], 202)

    def test_no_access_no_trial_created(self):
        self.assertEqual(self.s.telegram(message(self.start["text"], 111)), NO_ACCESS)
        self.trial.nodes = NODES[:2]
        self.assertEqual(self.s.telegram(self.start), NO_ACCESS)
        self.assertEqual(self.finish()[0], 202)
        self.assertEqual(self.trial.calls, [])

    def test_no_group_or_forward_or_confused_identity(self):
        for msg in [dict(self.start, chat={"type": "group", "id": 123}),
                    dict(self.start, chat={"type": "private", "id": 1}),
                    dict(self.start, forward_origin={}), dict(self.start, via_bot={}),
                    dict(self.start, **{"from": {"id": 123, "is_bot": True}}),
                    message("/start"), message("/keys"), None]:
            self.assertIsNone(self.s.telegram(msg))
        self.assertEqual(self.s.telegram(self.confirm), ERROR)

    def test_wrong_account_cannot_replace_or_confirm(self):
        self.assertEqual(self.s.telegram(self.start), PROMPT)
        self.assertEqual(self.s.telegram(message(self.start["text"], 456)), ERROR)
        self.assertEqual(self.s.telegram(message(self.confirm["text"], 456)), ERROR)
        self.assertEqual(self.s.telegram(self.confirm), APPROVED)

    def test_no_guess_reset(self):
        wrong = "00000000" if self.ticket["code"] != "00000000" else "00000001"
        for _ in range(5):
            self.assertEqual(self.s.telegram(self.start), PROMPT)
            self.assertNotEqual(self.s.telegram(message("/confirm " + wrong)), APPROVED)
        self.assertEqual(self.s.telegram(self.confirm), ERROR)
        self.assertEqual(self.finish()[0], 410)

    def test_leading_zero_and_overwrite_pending(self):
        self.assertEqual(self.s.telegram(self.start), PROMPT)
        with patch("android_activation.secrets.randbelow", return_value=345):
            other = self.begin(secrets.token_urlsafe(32))
        self.assertEqual(other["code"], "00000345")
        self.assertEqual(self.s.telegram(message("/start av1_" + other["id"])), PROMPT)
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.s.telegram(message("/confirm 00000345")), APPROVED)

    def test_wrong_verifier_cannot_spend(self):
        self.approved()
        self.assertEqual(self.post(EXCHANGE, id=self.ticket["id"], verifier=secrets.token_urlsafe(32))[0], 403)
        self.assertEqual(self.trial.calls, [])
        self.assertEqual(self.finish()[0], 200)

    def test_expiry(self):
        self.approved()
        self.now += TTL
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.trial.calls, [])

    def test_revocation(self):
        self.approved()
        self.trial.active = False
        self.assertEqual(self.finish()[0], 403)
        self.trial.active = True
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.trial.calls, [])

    def test_transient_failure_no_partial_keys(self):
        self.approved()
        original = self.trial.key
        def fail(uid, node):
            if node == "blr1":
                raise RuntimeError("never log vmess://EXAMPLE")
            return original(uid, node)
        with patch.object(self.trial, "key", side_effect=fail):
            self.assertEqual(self.finish(), (503, {"error": "unavailable"}))
        self.assertEqual(self.finish()[0], 200)

    def test_denial_no_partial_keys(self):
        self.approved()
        with patch.object(self.trial, "key", side_effect=ValueError("revoked")):
            self.assertEqual(self.finish(), (403, {"error": "access_inactive"}))
        self.assertEqual(self.finish()[0], 410)

    def extended(self, **opts):
        request = json.dumps({"id": self.ticket["id"], "verifier": self.v}).encode()
        return self.s.post(EXCHANGE, request, want_transports=True, **opts)

    def test_status_with_is1_still_requires_separate_issuance(self):
        self.trial.nodes = (*NODES, "is1")
        self.approved()
        status, data = self.extended(want_is1=True)
        self.assertEqual(status, 200)
        self.assertEqual(set(data), {"keys", "expires_at"})
        self.assertEqual(len(data["keys"]), 3)

    def test_is1_cannot_replace_a_missing_base_grant(self):
        self.trial.nodes = (*NODES[:2], "is1")
        self.assertEqual(self.s.telegram(self.start), NO_ACCESS)
        self.assertEqual(self.trial.calls, [])

    def test_no_extra_profiles_without_capability(self):
        def unexpected(*args):
            self.trial.calls.append("unexpected")
        self.s.transport_provider = SimpleNamespace(issued=unexpected)
        self.s.is1 = SimpleNamespace(issue=unexpected)
        self.approved()
        status, data = self.finish()
        self.assertEqual(status, 200)
        self.assertEqual(set(data), {"keys", "expires_at"})
        self.assertNotIn("unexpected", self.trial.calls)

    def test_is1_timeout_preserves_three_grants(self):
        def offline(*args):
            raise TimeoutError()
        self.s.is1 = SimpleNamespace(issue=offline)
        self.approved()
        status, data = self.extended(want_is1=True)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["keys"]), 3)
        self.assertEqual(data["extra_keys"], [])
        self.assertEqual(data["extra_warning"], "is1_unavailable")
        self.assertEqual(self.extended(want_is1=True)[0], 410)

    def test_only_issued_profiles_for_approved_nodes(self):
        calls = []
        def issued(uid, node, alpn, until):
            calls.append((uid, node, alpn, until))
            if node == "lc1" and alpn == "h2":
                return "12345678-1111-4222-a333-123456789abc"
            if node == "vps2":
                raise TimeoutError("private test detail")
            return "not-a-uuid"
        self.s.transport_provider = SimpleNamespace(issued=issued)
        self.s.is1 = SimpleNamespace(issue=lambda *args: "vmess://bogus")
        self.assertEqual(self.extended(want_is1=True)[0], 202)
        self.assertEqual(calls, [])
        self.approved()
        status, data = self.extended(want_is1=True)
        self.assertEqual(status, 200)
        self.assertEqual(data["extra_keys"], [])
        self.assertEqual(len(data["transport_keys"]), 1)
        profile = json.loads(base64.b64decode(data["transport_keys"][0][8:]))
        self.assertEqual((profile["add"], profile["sni"], profile["alpn"], profile["port"]),
                         ("vpn-lc1.argosssss.win", "vpn-lc1.argosssss.win", "h2", "443"))
        self.assertNotIn("private test detail", str(data))
        self.assertEqual(self.extended(want_is1=True)[0], 410)
        self.assertEqual(calls, [(123, n, a, self.trial.until)
                                 for n in NODES for a in ("h2", "h3")])

    def test_revoked_while_obtaining_transports(self):
        def revoke(*args):
            self.trial.active = False
            return "12345678-1111-4222-a333-123456789abc"
        self.s.transport_provider = SimpleNamespace(issued=revoke)
        self.approved()
        self.assertEqual(self.extended(), (403, {"error": "access_inactive"}))
        self.assertEqual(self.extended()[0], 410)

    def test_base_keys_changed_during_optional_grant(self):
        def rotate(*args):
            self.trial.key = lambda uid, n: "vmess://REPLACED-" + n
        self.s.transport_provider = SimpleNamespace(issued=rotate)
        self.approved()
        self.assertEqual(self.extended(), (403, {"error": "access_changed"}))

    def test_ticket_expired_during_transport_read(self):
        def slow(*args):
            self.now += TTL
        self.s.transport_provider = SimpleNamespace(issued=slow)
        self.approved()
        self.assertEqual(self.extended(), (410, {"error": "expired_or_used"}))

    def test_concurrent_exchange(self):
        self.approved()
        with concurrent.futures.ThreadPoolExecutor(12) as executor:
            results = list(executor.map(lambda n: self.finish()[0], range(12)))
        self.assertEqual(sorted(results), [200] + [410] * 11)
        self.assertEqual(len(self.trial.calls), 3)

    def test_strict_payloads(self):
        for raw in [b"{}", b"[]", b"!", b"\xff", b" " * 2048,
                    b'{"challenge":"dummy","challenge":"dummy"}',
                    b'{"challenge":[]}', b'{"challenge":null}']:
            self.assertEqual(self.s.post(START, raw)[0], 400)
        for bad in ["=", "0" * 42 + "1", self.v + "=", self.v + "\n"]:
            self.assertEqual(self.post(START, challenge=bad)[0], 400)
        self.assertEqual(self.post(START, challenge=self.v, uid=123)[0], 400)
        self.assertEqual(self.post(EXCHANGE, id=[], verifier=self.v)[0], 400)
        self.assertEqual(self.s.post(EXCHANGE + "?id=foo", b"{}")[0], 404)

    def test_capacity_and_duplicate(self):
        self.assertEqual(self.post(START, challenge=challenge(self.v))[0], 409)
        self.s.capacity = 1
        self.assertEqual(self.post(START, challenge=challenge(secrets.token_urlsafe(32)))[0], 429)
        self.now += TTL
        self.begin(secrets.token_urlsafe(32))

    def test_bot_peer_credentials_and_exchange(self):
        uid = os.geteuid()
        def chat(message, allowed=uid, expected=uid):
            server = SimpleNamespace(service=self.s, bot_uid=allowed)
            with contextlib.ExitStack() as stack:
                phone, receiver = (stack.enter_context(x) for x in socket.socketpair())
                phone.settimeout(3)
                def receive():
                    with receiver:
                        _Receiver(receiver, None, server)
                thread = threading.Thread(target=receive, daemon=True)
                thread.start()
                try:
                    return _ask(phone, (123, message["text"]), expected)
                except OSError:
                    return UNAVAILABLE
                finally:
                    phone.close()
                    thread.join(3)
        self.assertEqual(chat(self.start, expected=uid+1), UNAVAILABLE)
        self.assertEqual(chat(self.start, allowed=uid+1), UNAVAILABLE)
        self.assertEqual(chat(self.confirm), ERROR)
        self.assertEqual(chat(self.start), PROMPT)
        self.assertEqual(chat(self.confirm), APPROVED)
        self.assertEqual(self.finish()[0], 200)

    def test_bot_bridge(self):
        try:
            socket.socket(socket.AF_UNIX).close()
        except PermissionError:
            self.skipTest("local environment prohibits AF_UNIX named sockets")
        sock = self.root / "bridge.sock"
        uid = os.geteuid()
        with serve_bridge(sock, self.s, bot_uid=uid):
            self.assertIsNone(bot_reply(message("/help"), sock, preview_uid=uid))
            self.assertEqual(bot_reply(self.start, sock, preview_uid=uid+1), UNAVAILABLE)
            self.assertEqual(bot_reply(self.start, sock, preview_uid=uid), PROMPT)
            self.assertEqual(bot_reply(self.confirm, sock, preview_uid=uid), APPROVED)
            self.assertEqual(self.finish()[0], 200)
        self.assertFalse(sock.exists())
        with serve_bridge(sock, self.s, bot_uid=uid+1):
            self.assertEqual(bot_reply(self.start, sock, preview_uid=uid), UNAVAILABLE)

    def test_http(self):
        activation = self.s
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                if not handle_android(self, activation):
                    self.send_error(404)
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            def request(path, data, **headers):
                with contextlib.closing(http.client.HTTPConnection(*server.server_address, timeout=3)) as c:
                    c.request("POST", path, json.dumps(data), {"Content-Type": "application/json", **headers})
                    r = c.getresponse()
                    return r.status, r.getheader("Cache-Control"), r.read()
            try:
                data = {"id": self.ticket["id"], "verifier": self.v}
                self.assertEqual(request("/normal-route", data)[0], 404)
                self.assertEqual(request(EXCHANGE, data, Origin="https://invalid.test")[0], 400)
                self.assertEqual(request(EXCHANGE, data)[0], 202)
                self.approved()
                status, cache, raw = request(EXCHANGE, data)
                self.assertEqual((status, cache), (200, "no-store"))
                self.assertEqual(len(json.loads(raw)["keys"]), 3)
                self.assertEqual(request(EXCHANGE, data)[0], 410)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
