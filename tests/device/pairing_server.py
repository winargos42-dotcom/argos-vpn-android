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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "activation"))
from android_activation import APPROVED, EXCHANGE, NODES, PROMPT, START, Activation, handle_android
from test_e2e import SyntheticTrial, USER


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

    def telegram(self, text):
        return self.service.telegram({
            "from": {"id": USER, "is_bot": False},
            "chat": {"type": "private", "id": USER},
            "text": text,
        })

    def post(self, path, raw):
        case, phase = divmod(self.step, 4)
        check(case in (0, 1) and path == (START if phase == 0 else EXCHANGE))
        request = json.loads(raw)
        if phase == 1:
            # A temporary gateway error must not cancel the existing request or issue a key.
            check(request["id"] == self.ticket["id"])
            self.pending = request
            status, data = 503, {"error": "unavailable"}
        else:
            status, data = self.service.post(path, raw)
        print("active" if case == 0 else "revoked", phase, status, flush=True)
        if phase == 0:
            check(status == 200 and data["url"] == "https://t.me/SyntheticBot?start=av1_" + data["id"])
            self.ticket = data
        elif phase == 1:
            check(status == 503)
        elif phase == 2:
            check(request == self.pending)
            check(status == 202 and data == {"status": "pending"})
        else:
            check(request == self.pending)
            if case == 0:
                check(status == 200 and data == {"keys": [self.trial.links[n] for n in NODES],
                                                 "expires_at": self.trial.until})
            else:
                check(status == 403 and data == {"error": "access_inactive"})
            check(self.service.post(EXCHANGE, raw) == (410, {"error": "expired_or_used"}))
            self.ticket = self.pending = None
        expected_reads = [(USER, n) for n in NODES] if self.step >= 3 else []
        check(self.trial.reads == expected_reads)
        self.step += 1
        return status, data

    def after_response(self):
        # Simulate the user only after the actual HTTP 202 was written.
        if self.step in (3, 7):
            check(self.telegram("/start av1_" + self.ticket["id"]) == PROMPT)
            check(self.telegram("/confirm " + self.ticket["code"]) == APPROVED)
            if self.step == 7:
                self.trial.active = False
        if self.step == 8:
            publish(self.state / "pass", "PASS active=200,503,202,200 replay=410 revoked=200,503,202,403 "
                    "revoked_replay=410 same_verifier=true key_reads=3")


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
