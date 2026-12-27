"""Private Linux IPC for separate Telegram bot and VPN preview service accounts."""
import contextlib
import json
import os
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


class _Receiver(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        if _peer_uid(self.request) != self.server.bot_uid:
            return
        try:
            raw = self.rfile.readline(512)
            if not raw.endswith(b"\n"):
                return
            uid, text = json.loads(raw.decode("utf8"))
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
def serve_bridge(path, service, *, bot_uid):
    """Call from preview main thread, inside a private per-service RuntimeDirectory."""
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

    with socketserver.UnixStreamServer(str(path), _Receiver) as bridge:
        try:
            bridge.bot_uid, bridge.service = bot_uid, service
            os.chmod(path, 0o660)
            thread = threading.Thread(target=bridge.serve_forever, args=(0.1,), daemon=True)
            thread.start()
            try:
                yield bridge
            finally:
                bridge.shutdown()
                thread.join()
        finally:
            path.unlink(missing_ok=True)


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
    if _peer_uid(sock) != preview_uid:
        return UNAVAILABLE
    sock.sendall(json.dumps(cmd, ensure_ascii=False).encode("utf8") + b"\n")
    with sock.makefile("rb") as stream:
        raw = stream.readline(2048)
    if not raw.endswith(b"\n"):
        return UNAVAILABLE
    return raw[:-1].decode("utf8")
