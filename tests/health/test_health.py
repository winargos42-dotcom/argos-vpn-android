"""Offline selection and real HTTPS handshakes with a loopback-only fake SOCKS peer."""
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "app/src/main/java/win/argosssss/vpn/HealthProbe.java"
TEST = ROOT / "tests/health/TestHealth.java"
PRIMARY = "vpn-app.argosssss.win"
BACKUP = "www.cloudflare.com"


def serve(connection, context, host, status):
    connection.settimeout(8)
    with connection.makefile("rb", buffering=0) as stream:
        def read(n):
            data = bytearray()
            while len(data) < n:
                part = stream.read(n - len(data))
                if not part:
                    raise EOFError()
                data.extend(part)
            return bytes(data)
        assert read(3) == bytes([5, 1, 2])
        connection.sendall(bytes([5, 2]))
        assert read(1) == bytes([1])
        assert read(read(1)[0]) == b"testuser"
        assert read(read(1)[0]) == b"testpass"
        connection.sendall(bytes([1, 0]))
        assert read(4) == bytes([5, 1, 0, 3])
        assert read(read(1)[0]).decode() == host
        assert int.from_bytes(read(2), "big") == 443
        connection.sendall(bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]))
    try:
        tls = context.wrap_socket(connection, server_side=True)
    except ssl.SSLError:
        if status != "bad-name":
            raise
        return
    with tls:
        assert status != "bad-name"
        path = "/health" if host == PRIMARY else "/cdn-cgi/trace"
        with tls.makefile("rb") as f:
            assert f.readline().decode() == f"GET {path} HTTP/1.1\r\n"
            assert f.readline().decode() == f"Host: {host}\r\n"
            assert f.readline() == b"Connection: close\r\n"
            assert f.readline() == b"\r\n"
        tls.sendall(f"HTTP/1.1 {status} Result\r\nContent-Length: 0\r\n\r\n".encode())


def main():
    with tempfile.TemporaryDirectory() as tmp:
        def run(*args):
            subprocess.run(args, cwd=tmp, check=True, timeout=30)
        run("java", "com.sun.tools.javac.Main", "-d", tmp, str(SRC), str(TEST))
        java = ["java", "-cp", tmp, "-Djavax.net.ssl.trustStore=lab.p12",
                "-Djavax.net.ssl.trustStorePassword=fixture", "win.argosssss.vpn.TestHealth"]
        run(*java)
        # Trust a temporary CA exclusively in the test JVM. The peer never forwards TCP.
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=tmp, check=True, stderr=subprocess.PIPE)
        openssl("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", "ca.key",
                "-subj", "/CN=Local test CA", "-days", "1", "-out", "ca.crt")
        run("keytool", "-importcert", "-noprompt", "-alias", "lab", "-keystore", "lab.p12",
            "-storepass", "fixture", "-file", "ca.crt")
        contexts = {}
        for host in (PRIMARY, BACKUP):
            openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-keyout", "leaf.key",
                    "-subj", "/CN=lab", "-out", "leaf.csr")
            Path(tmp, "ext").write_text("subjectAltName=DNS:" + host + "\n")
            openssl("x509", "-req", "-in", "leaf.csr", "-days", "1", "-CA", "ca.crt",
                    "-CAkey", "ca.key", "-extfile", "ext", "-out", "leaf.crt")
            contexts[host] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            contexts[host].load_cert_chain(Path(tmp, "leaf.crt"), Path(tmp, "leaf.key"))
        for expected, answers in [("ok", ["200"]), ("ok", ["503", "200"]),
                                  ("fail", ["302", "403"]), ("fail", ["503", "bad-name"]),
                                  ("fail", ["2000", "204"])]:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(3)
                listener.settimeout(10)
                cmd = java + [str(listener.getsockname()[1]), expected]
                process = subprocess.Popen(cmd, cwd=tmp)
                try:
                    for host, status in zip((PRIMARY, BACKUP), answers):
                        context = contexts[PRIMARY if status == "bad-name" else host]
                        with listener.accept()[0] as connection:
                            serve(connection, context, host, status)
                    assert process.wait(timeout=10) == 0
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
        print("PASS 5 loopback SOCKS5 authentication, TLS hostname and HTTP status cases")


if __name__ == "__main__":
    main()
