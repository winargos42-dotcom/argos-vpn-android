#!/usr/bin/env python3
"""Offline Python/JVM pairing test with synthetic profiles, no sockets or Android runtime.

    python3 -B tests/pairing/test_pairing.py /path/android-json.jar /path/android-35/android.jar

Requires JDK 17/21, Android SDK Platform 35 and the same org.json JAR as tests/profiles
(com.vaadin.external.google:android-json:0.0.20131108.vaadin1). JARs are local inputs.
"""
import base64
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit, parse_qs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCES = ROOT / "app/src/main/java/win/argosssss/vpn"
sys.path.insert(0, str(ROOT / "activation"))
from android_activation import Activation
from telegram_buttons import telegram_button


HOSTS = {"vps2": "162.35.34.118", "blr1": "vpn-blr1.argosssss.win", "lc1": "vpn-lc1.argosssss.win"}
ALL_HOSTS = {**HOSTS, "is1": "vpn-is1.argosssss.win"}
UID = 123


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def tcp_profile(node):
    host = ALL_HOSTS[node]
    profile = {"v": "2", "ps": f"ARGOS {node.upper()} 24h", "add": host, "port": "24443",
               "id": str(uuid.uuid4()), "aid": "0", "scy": "aes-128-gcm", "net": "tcp",
               "type": "none", "host": "", "path": "", "tls": "tls", "sni": host,
               "alpn": "", "fp": ""}
    raw = json.dumps(profile, separators=(",", ":")).encode()
    return "vmess://" + base64.b64encode(raw).decode("ascii")


class SyntheticTrial:
    def __init__(self):
        self.until = int(time.time()) + 600
        self.calls = []
        self.keys = {node: tcp_profile(node) for node in HOSTS}

    def status(self, uid):
        return {"active": uid == UID, "until": self.until, "nodes": list(HOSTS)}

    def key(self, uid, node):
        require(uid == UID, "Unexpected user")
        self.calls.append(node)
        return self.keys[node]


class SyntheticExtensions:
    """Local IS1 issuer and transport lookup. The production adapter builds the XHTTP links."""
    def __init__(self, trial):
        self.trial = trial
        self.is1 = tcp_profile("is1")
        self.issues = 0
        self.calls = []
        self.ids = {(node, alpn): str(uuid.uuid4()) for node in ALL_HOSTS for alpn in ("h2", "h3")}

    def issue(self, uid, keys, until):
        self.issues += 1
        require(uid == UID and until == self.trial.until, "Unexpected IS1 grant")
        require(list(keys) == list(self.trial.keys.values()), "Wrong base profiles supplied to IS1")
        return self.is1

    def issued(self, uid, node, alpn, until):
        self.calls.append((node, alpn))
        require(uid == UID and until == self.trial.until, "Unexpected transport grant")
        return self.ids.get((node, alpn))

    def verify(self, body):
        require(self.issues == 1 and body["extra_keys"] == [self.is1], "Wrong IS1 issue count or key")
        require(self.calls == list(self.ids), "Wrong transport lookup order or count")
        require(len(body["transport_keys"]) == len(self.ids), "Incomplete transport response")
        for link, ((node, alpn), expected_id) in zip(body["transport_keys"], self.ids.items()):
            require(link.startswith("vmess://"), "Unexpected transport scheme")
            profile = json.loads(base64.b64decode(link[8:], validate=True))
            require(profile["add"] == profile["sni"] == ALL_HOSTS[node], "Wrong transport endpoint")
            require(profile["net"] == "xhttp" and profile["alpn"] == alpn, "Wrong transport order")
            require(profile["id"] == expected_id, "Transport ID does not match its grant")


def message(text):
    return {"from": {"id": UID, "is_bot": False}, "chat": {"id": UID, "type": "private"},
            "text": text}


def send(client, body):
    raw = json.dumps(body, separators=(",", ":")).encode()
    require(len(raw) <= 16384, "Response too large for Pairing.post")
    client.stdin.write(raw + b"\n")
    client.stdin.flush()


def request_body(client):
    require(select.select([client.stdout], [], [], 10)[0], "Timed out waiting for JVM request")
    line = client.stdout.readline(1026)
    require(line.endswith(b"\n"), "Missing or oversized JVM request")
    return line[:-1]


def round_trip(client, db, extended=False):
    trial = SyntheticTrial()
    if extended:
        extensions = SyntheticExtensions(trial)
        service = Activation(db, trial, "ExampleBot", is1=extensions, transport_provider=extensions)
        options = {"want_is1": True, "want_transports": True}
    else:
        service = Activation(db, trial, "ExampleBot")
        options = {}
    status, ticket = service.post("/api/android/start", request_body(client))
    require(status == 200, "Java challenge rejected")
    send(client, ticket)
    intents = json.loads(request_body(client))
    request = request_body(client)
    path = "/api/android/exchange"
    require(service.post(path, request, **options)[0] == 202, "Expected pending before confirmation")
    require(not trial.calls, "Profiles fetched early")
    if extended:
        require(not extensions.issues and not extensions.calls, "Additional profiles fetched early")
    launch = urlsplit(intents["launch"])
    require((launch.scheme, launch.netloc) == ("tg", "resolve"), "Wrong Telegram handler")
    first = parse_qs(launch.query)
    require(first == {"domain": ["ExampleBot"], "start": ["av2_" + ticket["id"]]}, "Bad start")
    outputs = []

    def send_bot(method, **args):
        outputs.append((method, args))

    def dispatch(update):
        require(telegram_button(update, 9001, send_bot, service.button_event), "Update ignored")

    # A first launch and a return to an existing chat use the same start payload.
    # Opening either conversation alone must not grant access.
    for _ in range(2 if extended else 1):
        dispatch({"message": message("/start " + first["start"][0])})
        method, args = outputs[-1]
        require(method == "sendMessage" and args["chat_id"] == UID, "Bot prompt missing")
        require(ticket["label"] in args["text"].replace(" ", ""), "Wrong matching number")
        require(service.post(path, request, **options) == (202, {"status": "waiting_approval"})
                and not trial.calls, "Start granted access")
    markup = args["reply_markup"]
    dispatch({"callback_query": {
        "id": "synthetic", "from": {"id": UID, "is_bot": False},
        "message": {"message_id": 101, "chat": {"id": UID, "type": "private"},
                    "from": {"id": 9001, "is_bot": True}, "reply_markup": markup},
        "data": markup["inline_keyboard"][0][0]["callback_data"]}})
    require(outputs[-1][0] == "editMessageText" and not trial.calls, "Confirmation failed")
    status, body = service.post(path, request, **options)
    require(status == 200 and body["expires_at"] == trial.until, "Exchange failed")
    require(service.post(path, request, **options)[0] == 410, "Ticket replay allowed")
    # Extended issuance rereads the three grants to catch revocation during the lookups.
    require(trial.calls == list(HOSTS) * (2 if extended else 1), "Wrong node order or count")
    require(body["keys"] == list(trial.keys.values()), "Base TCP profiles changed")
    if extended:
        extensions.verify(body)
    send(client, body)
    require(client.wait(timeout=10) == 0, "Java client rejected profiles")


def main(json_jar, android_jar):
    with tempfile.TemporaryDirectory() as tmp:
        # Keep the executable org.json ahead of SDK stubs in the JVM class path.
        cp = os.pathsep.join([tmp, json_jar, android_jar])
        subprocess.run(["java", "com.sun.tools.javac.Main", "-encoding", "UTF-8", "-cp", cp,
                        "-d", tmp, SOURCES / "Pairing.java", SOURCES / "Profiles.java",
                        HERE / "TestPairing.java"], check=True, timeout=30)
        for extended in (False, True):
            command = ["java", "-cp", cp, "win.argosssss.vpn.TestPairing"]
            if extended:
                command.append("--extended")
            db = Path(tmp) / ("extended.db" if extended else "pairing.db")
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as client:
                try:
                    round_trip(client, db, extended)
                finally:
                    if client.poll() is None:
                        client.kill()
    print("PASS: Java challenge, Telegram confirmation, single use, 3 TCP and 4 TCP + 8 XHTTP profiles")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
