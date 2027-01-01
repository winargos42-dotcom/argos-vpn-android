#!/usr/bin/env python3
"""Loopback-only HTTPS peer for the disposable Android pairing test.

The emulator talks to this server through adb reverse. Only synthetic trial
records and an in-process Telegram sender are used. No external API is called.
"""
import argparse
import json
import os
import ssl
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "activation"))
from android_activation import EXCHANGE, NODES, START, Activation, handle_android
from test_e2e import SyntheticTrial, USER, synthetic_link


def check(condition):
    if not condition:
        raise RuntimeError("unexpected pairing transition")


def publish(path, text):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text + "\n", encoding="ascii")
    tmp.replace(path)


class Scenario:
    def __init__(self, state):
        self.state = state
        self.lock = threading.Lock()
        self.trial = SyntheticTrial()
        self.service = Activation(state / "fixture.db", self.trial, "SyntheticBot")
        self.step = 0
        self.ticket = self.pending = None

    def issue(self, uid, keys, until):
        check(uid == USER and keys == list(self.trial.links.values()) and until == self.trial.until)
        return synthetic_link("is1", "vpn-is1.argosssss.win")

    def issued(self, uid, node, alpn, until):
        check(uid == USER and node in (*NODES, "is1") and alpn in ("h2", "h3"))
        check(until == self.trial.until and self.trial.active)
        return str(uuid.uuid4())

    def post(self, path, raw, **opts):
        check(opts == ({"want_is1": True, "want_transports": True} if path == EXCHANGE else {}))
        case, phase = divmod(self.step, 4)
        check(case in (0, 1, 2) and path == (START if phase == 0 else EXCHANGE))
        request = json.loads(raw)
        if phase == 1:
            # A temporary gateway error must not cancel the existing request or issue a key.
            check(request["id"] == self.ticket["id"] and request["code"] == self.ticket["code"])
            self.pending = request
            status, data = 503, {"error": "unavailable"}
        else:
            status, data = self.service.post(path, raw, **opts)
        print(("active", "revoked", "extended")[case], phase, status, flush=True)
        if phase == 0:
            check(status == 200 and data["url"] == "https://t.me/SyntheticBot?start=av2_" + data["id"])
            self.ticket = data
        elif phase == 1:
            check(status == 503)
        elif phase == 2:
            check(request == self.pending)
            check(status == 202 and data == {"status": "waiting_bot"})
        else:
            check(request == self.pending)
            if case == 0:
                check(status == 200 and data == {"keys": [self.trial.links[n] for n in NODES],
                                                 "expires_at": self.trial.until})
            elif case == 2:
                check(status == 200 and len(data["extra_keys"]) == 1 and len(data["transport_keys"]) == 8)
            else:
                check(status == 403 and data == {"error": "access_inactive"})
            check(self.service.post(EXCHANGE, raw) == (410, {"error": "expired_or_used"}))
            self.ticket = self.pending = None
        expected_reads = [(USER, n) for n in NODES] if self.step >= 3 else []
        if self.step == 11:
            expected_reads *= 3
        check(self.trial.reads == expected_reads)
        self.step += 1
        return status, data

    def after_response(self):
        # Simulate the user only after the actual HTTP 202 was written.
        if self.step in (3, 7, 11):
            prompt = self.service.button_event({"kind": "android_approval", "uid": USER,
                                                "action": "open", "value": self.ticket["id"]})
            check(prompt["status"] == "prompt" and prompt["label"] == self.ticket["label"])
            answer = self.service.button_event({"kind": "android_approval", "uid": USER,
                                                "action": "approve", "value": prompt["nonce"]})
            check(answer["status"] == "approved")
            if self.step == 7:
                self.trial.active = False
        if self.step == 8:
            self.trial.active = True
            self.service.is1 = self
            self.service.transport_provider = self
        if self.step == 12:
            publish(self.state / "pass", "PASS active=200,503,202,200 replay=410 revoked=200,503,202,403 "
                    "revoked_replay=410 same_verifier=true extended=12 extended_replay=410 key_reads=9")


class Handler(BaseHTTPRequestHandler):
    timeout = 8

    def log_message(self, *args):
        pass

    def do_POST(self):
        scenario = self.server.scenario
        with scenario.lock:
            step = scenario.step
            if not handle_android(self, scenario):
                self.send_error(404)
            elif scenario.step != step:
                scenario.after_response()
            else:
                print("Rejected request headers or body size", flush=True)


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # Do not log request lines, codes, URLs, profile data or exception contents.
        print("Pairing fixture error at step", self.scenario.step,
              sys.exc_info()[0].__name__, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    os.umask(0o077)
    if not args.state.is_dir() or any((args.state / f).exists() for f in ("port", "pass", "fixture.db")):
        parser.error("Provide a fresh state directory")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    with Server(("127.0.0.1", args.port), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True,
                                            do_handshake_on_connect=False)
        server.scenario = Scenario(args.state)
        publish(args.state / "port", str(server.server_port))
        print("Pairing fixture ready for HTTPS", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
