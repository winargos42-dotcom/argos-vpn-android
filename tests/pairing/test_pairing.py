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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCES = ROOT / "app/src/main/java/win/argosssss/vpn"
sys.path.insert(0, str(ROOT / "activation"))
from android_activation import APPROVED, PROMPT, Activation


HOSTS = {"vps2": "162.35.34.118", "blr1": "vpn-blr1.argosssss.win", "lc1": "vpn-lc1.argosssss.win"}
UID = 123


def require(ok, message):
    if not ok:
        raise AssertionError(message)


class SyntheticTrial:
    def __init__(self):
        self.until = int(time.time()) + 600
        self.calls = []

    def status(self, uid):
        return {"active": uid == UID, "until": self.until, "nodes": list(HOSTS)}

    def key(self, uid, node):
        require(uid == UID, "Unexpected user")
        self.calls.append(node)
        host = HOSTS[node]
        profile = {"v": "2", "ps": f"ARGOS {node.upper()} 24h", "add": host, "port": "24443",
                   "id": str(uuid.uuid4()), "aid": "0", "scy": "aes-128-gcm", "net": "tcp",
                   "type": "none", "host": "", "path": "", "tls": "tls", "sni": host,
                   "alpn": "", "fp": ""}
        raw = json.dumps(profile, separators=(",", ":")).encode()
        return "vmess://" + base64.b64encode(raw).decode("ascii")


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


def round_trip(client, db):
    trial = SyntheticTrial()
    service = Activation(db, trial, "ExampleBot")
    status, ticket = service.post("/api/android/start", request_body(client))
    require(status == 200, "Java challenge rejected")
    send(client, ticket)
    request = request_body(client)
    path = "/api/android/exchange"
    require(service.post(path, request)[0] == 202, "Expected pending before confirmation")
    require(not trial.calls, "Profiles fetched early")
    command = "/start " + ticket["url"].split("?start=", 1)[1]
    require(service.telegram(message(command)) == PROMPT, "Telegram deep link failed")
    require(service.telegram(message("/confirm " + ticket["code"])) == APPROVED, "Confirmation failed")
    status, body = service.post(path, request)
    require(status == 200 and body["expires_at"] == trial.until, "Exchange failed")
    require(trial.calls == list(HOSTS), "Wrong node order or count")
    require(service.post(path, request)[0] == 410, "Ticket replay allowed")
    send(client, body)
    require(client.wait(timeout=10) == 0, "Java client rejected profiles")


def main(json_jar, android_jar):
    with tempfile.TemporaryDirectory() as tmp:
        # Keep the executable org.json ahead of SDK stubs in the JVM class path.
        cp = os.pathsep.join([tmp, json_jar, android_jar])
        subprocess.run(["java", "com.sun.tools.javac.Main", "-encoding", "UTF-8", "-cp", cp,
                        "-d", tmp, SOURCES / "Pairing.java", SOURCES / "Profiles.java",
                        HERE / "TestPairing.java"], check=True, timeout=30)
        with subprocess.Popen(["java", "-cp", cp, "win.argosssss.vpn.TestPairing"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
            try:
                round_trip(client, Path(tmp) / "pairing.db")
            finally:
                if client.poll() is None:
                    client.kill()
    print("PASS: Java challenge, Telegram confirmation, single use, VPS2/BLR1/LC1 and rejection cases")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
