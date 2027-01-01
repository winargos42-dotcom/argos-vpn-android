"""Private Linux IPC for separate Telegram bot and VPN preview service accounts."""
import contextlib
import json
import os
import pwd
import socket
import socketserver
import stat
import struct
import threading
from pathlib import Path

from android_activation import UNAVAILABLE, _private_command


def _peer_uid(sock):
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
    return struct.unpack("iII", raw)[1]


def _trusted(sock, identity):
    """Resolve DynamicUser accounts for each connection, never cache a recycled UID."""
    try:
        uid = _peer_uid(sock)
        if type(identity) is int:
            return uid == identity
        if not isinstance(identity, str) or not identity:
            return False
        return (pwd.getpwnam(identity).pw_uid == uid
                and pwd.getpwuid(uid).pw_name == identity)
    except (OSError, KeyError, ValueError, OverflowError):
        return False


class _Receiver(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        if not _trusted(self.request, self.server.bot_uid):
            return
        try:
            raw = self.rfile.readline(512)
            if raw == b"PING\n":
                self.wfile.write(b"PONG\n")
                return
            if not raw.endswith(b"\n"):
                return
            payload = json.loads(raw.decode("utf8"))
            if isinstance(payload, dict):
                if payload.get("kind") == "android_approval":
                    result = self.server.service.button_event(payload)
                    self.wfile.write(json.dumps(result).encode("utf8") + b"\n")
                return
            if not isinstance(payload, list) or len(payload) != 2:
                return
            uid, text = payload
            # The trusted bot adapter has already verified the sender and chat.
            reply = self.server.service.telegram({
                "chat": {"type": "private", "id": uid},
                "from": {"id": uid, "is_bot": False},
                "text": text,
            })
            if reply:
                self.wfile.write(reply.encode("utf8") + b"\n")
        except (ValueError, TypeError, OSError):
            return


@contextlib.contextmanager
def _run_bridge(address, service, bot_uid, *, filesystem):
    with socketserver.UnixStreamServer(address, _Receiver) as bridge:
        try:
            bridge.bot_uid, bridge.service = bot_uid, service
            if filesystem:
                os.chmod(address, 0o660)
            thread = threading.Thread(target=bridge.serve_forever, args=(0.1,), daemon=True)
            thread.start()
            try:
                yield bridge
            finally:
                bridge.shutdown()
                thread.join()
        finally:
            if filesystem:
                Path(address).unlink(missing_ok=True)


@contextlib.contextmanager
def serve_bridge(path, service, *, bot_uid):
    """A private RuntimeDirectory or a Linux abstract name with mutual peer checks."""
    if isinstance(path, str) and path.startswith("\0"):
        if not isinstance(bot_uid, str) or not bot_uid or len(path) == 1:
            raise ValueError("abstract socket requires a named service account")
        with _run_bridge(path, service, bot_uid, filesystem=False) as bridge:
            yield bridge
        return
    path = Path(path)
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o027:
        raise PermissionError("use a service-owned runtime directory, mode 0750")
    if type(bot_uid) is not int or bot_uid < 0:
        raise ValueError("invalid bot UID")
    if path.exists():
        info = path.lstat()
        if info.st_uid != os.geteuid() or not stat.S_ISSOCK(info.st_mode):
            raise FileExistsError("unexpected path in runtime directory")
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                raise RuntimeError("another bridge is running")

    with _run_bridge(str(path), service, bot_uid, filesystem=True) as bridge:
        yield bridge


def bridge_ready(path, *, preview_uid):
    """Non-mutating health check. Never transmits a Telegram message."""
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(3)
            sock.connect(str(path))
            if not _trusted(sock, preview_uid):
                return False
            sock.sendall(b"PING\n")
            with sock.makefile("rb") as stream:
                return stream.readline(16) == b"PONG\n"
    except OSError:
        return False


def bot_reply(message, path, *, preview_uid):
    """Bot side. Only accepts private commands. None means normal bot processing."""
    cmd = _private_command(message)
    if cmd is None:
        return None
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(str(path))
            return _ask(sock, cmd, preview_uid)
    except (OSError, UnicodeError):
        return UNAVAILABLE


def _ask(sock, cmd, preview_uid):
    if not _trusted(sock, preview_uid):
        return UNAVAILABLE
    sock.sendall(json.dumps(cmd, ensure_ascii=False).encode("utf8") + b"\n")
    with sock.makefile("rb") as stream:
        raw = stream.readline(2048)
    if not raw.endswith(b"\n"):
        return UNAVAILABLE
    return raw[:-1].decode("utf8")


def button_reply(event, path, *, preview_uid):
    """Call only from telegram_button after it has verified the private update."""
    if not isinstance(event, dict) or event.get("kind") != "android_approval":
        return {"status": "unavailable"}
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(str(path))
            reply = json.loads(_ask(sock, event, preview_uid))
            if isinstance(reply, dict) and isinstance(reply.get("status"), str):
                return reply
    except (OSError, ValueError, TypeError):
        pass
    return {"status": "unavailable"}
