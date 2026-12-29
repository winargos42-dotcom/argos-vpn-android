#!/usr/bin/env python3
"""Offline test. Supply Android-compatible org.json JAR and Xray 26.12.22 Linux executable.

    python3 tests/profiles/test_xray.py /path/android-json.jar /path/xray

Uses a disposable certificate and synthetic credentials only. No system routes are changed.
"""
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
PROFILES = HERE.parents[1] / 'app/src/main/java/win/argosssss/vpn/Profiles.java'
LOCAL = '127.0.0.1'
BASE = ('VPS2', 'BLR1', 'LC1', 'IS1')
NODES = BASE + ('VPS2-guest',) + tuple(n + t for n in BASE for t in ('-h2', '-h3'))


def must(value, message):
    if not value:
        raise AssertionError(message)


def new_port():
    with socket.socket() as s:
        s.bind((LOCAL, 0))
        return s.getsockname()[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        self.request.sendall(b'echo/' + read(self.request, 16))


def read(s, n):
    body = bytearray()
    while len(body) < n:
        part = s.recv(n - len(body))
        if not part:
            raise EOFError('closed')
        body.extend(part)
    return bytes(body)


@contextlib.contextmanager
def run(xray, cfg, port):
    # All test services are loopback-only, even for the simulated exit node.
    proc = subprocess.Popen([xray, 'run', '-format', 'json', '-c', 'stdin:'],
                            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        proc.stdin.write(json.dumps(cfg).encode())
        proc.stdin.close()
        if port is None:
            time.sleep(.25)
            must(proc.poll() is None, 'Xray QUIC server did not start')
            yield
            return
        for _ in range(120):
            must(proc.poll() is None, 'Xray did not start')
            try:
                with socket.create_connection((LOCAL, port), timeout=.25):
                    break
            except OSError:
                time.sleep(.025)
        else:
            raise TimeoutError('No local listener')
        yield
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def probe(port, target, correct_password=True):
    with socket.create_connection((LOCAL, port), timeout=5) as s:
        s.sendall(bytes([5, 1, 2]))
        must(read(s, 2) == bytes([5, 2]), 'Expected password authentication')
        password = b'probe-pass' if correct_password else b'wrong'
        s.sendall(bytes([1, 6]) + b'tester' + bytes([len(password)]) + password)
        answer = read(s, 2)
        if not correct_password:
            must(answer[0] == 1 and answer[1] != 0, 'Invalid password accepted')
            return
        must(answer == bytes([1, 0]), 'Password authentication failed')
        s.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(LOCAL) + struct.pack('!H', target))
        reply = read(s, 4)
        must(reply[:2] == bytes([5, 0]), 'Proxy failed to accept connection')
        read(s, {1: 4, 4: 16}[reply[3]] + 2)
        payload = os.urandom(16)
        s.sendall(payload)
        must(read(s, 21) == b'echo/' + payload, 'Unexpected echo')


def integration(xray, tmp, node):
    probe_cfg = json.loads((tmp / (node + '-probe.json')).read_text())
    outbound = probe_cfg['outbounds'][0]
    tls = outbound['streamSettings']['tlsSettings']
    server_port = new_port()
    outbound['settings'].update(address=LOCAL, port=server_port)
    # Replace the remote hostname only for the test. This certificate and trust
    # root are never included in the Java client or a packaged VPN profile.
    # The guest host is an IP literal, so test IP Subject Alternative Name verification.
    guest = node.startswith('VPS2')
    tls['serverName'] = LOCAL if guest else 'argos.test'
    san = 'IP:' + LOCAL if guest else 'DNS:argos.test'
    cert, key = str(tmp / 'cert.pem'), str(tmp / 'key.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=argos.test',
                    '-addext', 'subjectAltName=' + san], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tls.update(disableSystemRoot=True, certificates=[{'certificateFile': cert, 'usage': 'verify'}])
    peer = {'protocol': 'vmess', 'listen': LOCAL, 'port': server_port,
            'settings': {'clients': [{'id': outbound['settings']['id']}]},
            'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {
                'certificates': [{'certificateFile': cert, 'keyFile': key}]}}}
    if 'alpn' in tls:
        peer['streamSettings']['network'] = 'xhttp'
        peer['streamSettings']['tlsSettings']['alpn'] = tls['alpn']
    with socketserver.TCPServer((LOCAL, 0), Echo) as echo:
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        target = echo.server_address[1]
        test_only = {'redirect': LOCAL + ':' + str(target), 'firewall': [
            {'action': 'allow', 'network': 'tcp', 'ip': [LOCAL], 'port': target},
            {'action': 'block'}]}
        server = {'inbounds': [peer], 'outbounds': [{'protocol': 'freedom',
                  'settings': test_only}]}
        try:
            # QUIC has no TCP listener. Readiness is proved by the authenticated echo.
            with run(xray, server, None if node.endswith('-h3') else server_port):
                local_port = new_port()
                probe_cfg['inbounds'][0]['port'] = local_port
                with run(xray, probe_cfg, local_port):
                    probe(local_port, target, correct_password=False)
                    probe(local_port, target)
                tls['serverName'] = 'wrong.test'
                with run(xray, probe_cfg, local_port):
                    try:
                        probe(local_port, target)
                    except (EOFError, ConnectionResetError, BrokenPipeError):
                        pass
                    else:
                        raise AssertionError('TLS hostname mismatch accepted')
        finally:
            echo.shutdown()
    print(f'PASS {node}: SOCKS5 authentication, VMess+TLS echo, TLS hostname mismatch rejected')


def main(jar, xray):
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        subprocess.run(['java', 'com.sun.tools.javac.Main', '-source', '8', '-target', '8',
                        '-Xlint:-options', '-encoding', 'UTF-8', '-d', work, '-cp', jar, str(PROFILES),
                        str(HERE / 'TestProfiles.java')], check=True)
        subprocess.run(['java', '-cp', work + os.pathsep + jar, 'win.argosssss.vpn.TestProfiles',
                        work], check=True)
        files = list(tmp.glob('*.json'))
        must(len(files) == 2 * len(NODES), 'Expected TUN and SOCKS5 profiles for each node')
        for profile in files:
            subprocess.run([xray, 'run', '-test', '-c', str(profile)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Core launches both inbounds in the same process, passing JSON on stdin.
        for node in NODES:
            cfg = json.loads((tmp / (node + '-tun.json')).read_text())
            cfg['inbounds'] += json.loads((tmp / (node + '-probe.json')).read_text())['inbounds']
            subprocess.run([xray, 'run', '-test', '-format', 'json', '-c', 'stdin:'],
                           input=json.dumps(cfg).encode(), check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f'PASS: {3*len(NODES)} Xray configuration checks (TUN, SOCKS5, combined)')
        for node in ('BLR1', 'VPS2-guest', 'LC1-h2', 'LC1-h3', 'VPS2-h2', 'VPS2-h3'):
            integration(xray, tmp, node)


if __name__ == '__main__':
    main(*sys.argv[1:])
