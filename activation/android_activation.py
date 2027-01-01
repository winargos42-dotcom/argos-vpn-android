"""One-time Android pairing. The VPN preview owns this module and the trial DB.

Two Android HTTPS routes, with a separate trusted entry point for Telegram updates.
No VPN links or Telegram bot credentials are persisted in the pairing database.
"""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import time
from pathlib import Path


NODES = ("vps2", "blr1", "lc1")
HOSTS = {"vps2": "162.35.34.118", "blr1": "vpn-blr1.argosssss.win",
         "lc1": "vpn-lc1.argosssss.win", "is1": "vpn-is1.argosssss.win"}
UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
START = "/api/android/start"
EXCHANGE = "/api/android/exchange"
TTL = 300
MAX_ATTEMPTS = 5
MAX_BODY = 1024
ID_RE = re.compile(r"[A-Za-z0-9_-]{32}")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}")
ERROR = "Запрос недействителен. Начните привязку заново в приложении."
NO_ACCESS = "Нет активного доступа ко всем трём узлам. Проверьте доступ в кабинете."
UNAVAILABLE = "Сервис временно недоступен. Повторите попытку позже."
PROMPT = (
    "Вы привязываете телефон к ARGOS VPN. Если вы сами начали вход в приложении "
    "на этом телефоне, отправьте /confirm и 8 цифр с его экрана через пробел. "
    "Не используйте код из сообщения или от другого человека. "
    "Если вы не начинали вход, ничего не отправляйте."
)
APPROVED = "Вход подтверждён. Вернитесь в ARGOS VPN на телефоне."


def _digest(text):
    return hashlib.sha256(text.encode("ascii")).digest()


def _token(text):
    if not isinstance(text, str) or not TOKEN_RE.fullmatch(text):
        return False
    raw = base64.urlsafe_b64decode(text + "=")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") == text


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key")
    return result


def _error(status, detail):
    return status, {"error": detail}


def _private_command(msg):
    """Call only for current 'message' objects from authenticated Telegram updates."""
    if not isinstance(msg, dict):
        return None
    chat, author = msg.get("chat"), msg.get("from")
    if not isinstance(chat, dict) or not isinstance(author, dict):
        return None
    uid = author.get("id")
    if (type(uid) is not int or not 0 < uid < 2**63 or
            type(chat.get("id")) is not int or chat["id"] != uid or
            chat.get("type") != "private" or author.get("is_bot") is not False):
        return None
    text = msg.get("text")
    if (not isinstance(text, str) or len(text) > 100 or
            any(k in msg for k in ("forward_origin", "forward_date", "via_bot",
                                   "sender_chat", "edit_date", "business_connection_id"))):
        return None
    text = text.strip()
    if not (text.startswith("/start av1_") or text == "/confirm" or text.startswith("/confirm ")):
        return None
    return uid, text


def _transport_link(node, alpn, ident):
    # Provider returns an already activated UUID, never an arbitrary URL or core config.
    if not isinstance(ident, str) or not UUID4_RE.fullmatch(ident):
        return None
    host = HOSTS[node]
    fields = {"v": "2", "add": host, "sni": host, "id": ident, "aid": "0",
              "port": "443", "net": "xhttp", "tls": "tls", "scy": "aes-128-gcm", "alpn": alpn}
    raw = json.dumps(fields, separators=(",", ":")).encode("ascii")
    return "vmess://" + base64.b64encode(raw).decode("ascii")


def _is1_profile(link):
    if not isinstance(link, str) or not link.startswith("vmess://") or len(link) > 2056:
        return False
    try:
        fields = json.loads(base64.b64decode(link[8:], validate=True).decode("utf8"),
                            object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return False
    if not isinstance(fields, dict) or set(fields) - {
            "v", "add", "sni", "id", "aid", "port", "net", "tls", "scy",
            "type", "host", "path", "alpn", "fp", "ps"}:
        return False
    expected = {"v": "2", "add": HOSTS["is1"], "sni": HOSTS["is1"], "aid": "0",
                "port": "24443", "net": "tcp", "tls": "tls", "scy": "aes-128-gcm"}
    return (all(str(fields.get(k)) == v for k, v in expected.items())
            and fields.get("type", "none") == "none"
            and all(fields.get(k, "") == "" for k in ("host", "path", "alpn", "fp"))
            and UUID4_RE.fullmatch(str(fields.get("id"))) is not None)


class Activation:
    def __init__(self, path, trial, bot_name, *, now=time.time, capacity=256,
                 is1=None, transport_provider=None):
        self.is1, self.transport_provider = is1, transport_provider
        if not re.fullmatch(r"[a-zA-Z0-9_]{2,29}[Bb][Oo][Tt]", bot_name):
            raise ValueError("configured Telegram username required")
        self.trial, self.now, self.bot_name = trial, now, bot_name
        self.path, self.capacity = Path(path), capacity
        # Put this file in the service's own private StateDirectory.
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise PermissionError("private pairing DB required")
        finally:
            os.close(fd)
        with self._transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS pairing (
                ticket BLOB PRIMARY KEY NOT NULL, challenge BLOB NOT NULL UNIQUE,
                code_hash BLOB NOT NULL, expires INTEGER NOT NULL,
                uid INTEGER, approved INTEGER NOT NULL DEFAULT 0,
                failures INTEGER NOT NULL DEFAULT 0
            )""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_pending_per_user
                ON pairing(uid) WHERE approved=0 AND uid IS NOT NULL""")
            # Only av2 rows have an approval. The trigger also cleans up old
            # requests when legacy login, expiration or revocation removes them.
            db.execute("""CREATE TABLE IF NOT EXISTS pairing_buttons (
                ticket BLOB PRIMARY KEY NOT NULL, label TEXT NOT NULL,
                nonce_hash BLOB UNIQUE)""")
            db.execute("""CREATE TRIGGER IF NOT EXISTS pairing_button_cleanup
                AFTER DELETE ON pairing BEGIN
                DELETE FROM pairing_buttons WHERE ticket=OLD.ticket;
                END""")

    @contextlib.contextmanager
    def _transaction(self):
        with contextlib.closing(sqlite3.connect(self.path, timeout=3)) as db:
            db.row_factory = sqlite3.Row
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db

    def _access(self, uid):
        status = self.trial.status(uid)
        until = status.get("until")
        if (status.get("active") is True and type(until) is int and
                until > self.now() and set(status.get("nodes", ())) in (set(NODES), set(NODES) | {"is1"})):
            return until
        return None

    def button_event(self, event):
        """Private authenticated bot IPC only. Never called from a public HTTP handler."""
        if not isinstance(event, dict) or set(event) != {"kind", "uid", "action", "value"}:
            return {"status": "invalid"}
        action, uid, value = event["action"], event["uid"], event["value"]
        if (event["kind"] != "android_approval" or type(uid) is not int or not 0 < uid < 2**63
                or action not in ("open", "approve", "cancel")
                or not isinstance(value, str) or not ID_RE.fullmatch(value)):
            return {"status": "invalid"}
        with self._transaction() as db:
            if action == "open":
                row = db.execute("""SELECT p.*, b.label FROM pairing p
                    JOIN pairing_buttons b USING(ticket) WHERE p.ticket=?""",
                    (_digest("av2_" + value),)).fetchone()
            else:
                row = db.execute("""SELECT p.*, b.label FROM pairing p
                    JOIN pairing_buttons b USING(ticket) WHERE b.nonce_hash=? AND p.uid=?""",
                    (_digest(value), uid)).fetchone()
            if not row or row["expires"] <= self.now() or row["uid"] not in (None, uid):
                return {"status": "expired"}
            ticket = row["ticket"]
            if row["approved"]:
                return {"status": "done" if action == "open" else "expired"}
            if action == "cancel":
                db.execute("DELETE FROM pairing WHERE ticket=?", (ticket,))
                return {"status": "cancelled"}
            if not self._access(uid):
                if row["uid"] == uid:
                    db.execute("DELETE FROM pairing WHERE ticket=?", (ticket,))
                return {"status": "inactive"}
            if row["expires"] <= self.now():
                return {"status": "expired"}
            if action == "open":
                # A second launch replaces only the button. The original deadline,
                # verifier, failure counter and account binding stay unchanged.
                db.execute("DELETE FROM pairing WHERE uid=? AND approved=0 AND ticket<>?",
                           (uid, ticket))
                db.execute("UPDATE pairing SET uid=? WHERE ticket=?", (uid, ticket))
                nonce = secrets.token_urlsafe(24)
                db.execute("UPDATE pairing_buttons SET nonce_hash=? WHERE ticket=?",
                           (_digest(nonce), ticket))
                return {"status": "prompt", "nonce": nonce, "label": row["label"]}
            db.execute("UPDATE pairing SET approved=1 WHERE ticket=? AND uid=?", (ticket, uid))
            db.execute("UPDATE pairing_buttons SET nonce_hash=NULL WHERE ticket=?", (ticket,))
            return {"status": "approved"}

    def _start(self, challenge, *, button=False):
        if not _token(challenge):
            return _error(400, "bad_challenge")
        ticket = secrets.token_urlsafe(24)
        code = str(secrets.randbelow(100_000_000)).zfill(8)
        commitment = base64.urlsafe_b64decode(challenge + "=")
        # Distinct namespace, so an old /start or old exchange cannot complete av2.
        ticket_hash = _digest(("av2_" if button else "") + ticket)
        code_hash = hmac.digest(ticket_hash, code.encode("ascii"), "sha256")
        with self._transaction() as db:
            now = int(self.now())
            db.execute("DELETE FROM pairing WHERE expires <= ?", (now,))
            if db.execute("SELECT COUNT(*) FROM pairing").fetchone()[0] >= self.capacity:
                return _error(429, "busy")
            changed = db.execute("""INSERT OR IGNORE INTO pairing
                (ticket,challenge,code_hash,expires) VALUES (?,?,?,?)""",
                (ticket_hash, commitment, code_hash, now + TTL)).rowcount
            if changed != 1:
                return _error(409, "use_new_challenge")
            if button:
                label = str(secrets.randbelow(1_000_000)).zfill(6)
                db.execute("INSERT INTO pairing_buttons(ticket,label) VALUES (?,?)", (ticket_hash, label))
                return 200, {"id": ticket, "code": code, "expires_in": TTL,
                             "label": label, "approval": "button",
                             "url": f"https://t.me/{self.bot_name}?start=av2_{ticket}"}
        return 200, {"id": ticket, "code": code, "expires_in": TTL,
                     "url": f"https://t.me/{self.bot_name}?start=av1_{ticket}"}

    def _open(self, uid, ticket):
        ticket_hash = _digest(ticket)
        with self._transaction() as db:
            row = db.execute("""SELECT uid FROM pairing
                WHERE ticket=? AND expires>? AND approved=0""",
                (ticket_hash, self.now())).fetchone()
            if not row or row["uid"] not in (None, uid):
                return ERROR
            if not self._access(uid):
                return NO_ACCESS
            # A new /start replaces only a previous, unapproved request.
            db.execute("DELETE FROM pairing WHERE uid=? AND approved=0 AND ticket<>?",
                       (uid, ticket_hash))
            db.execute("UPDATE pairing SET uid=? WHERE ticket=?", (uid, ticket_hash))
            return PROMPT

    def _confirm(self, uid, code):
        with self._transaction() as db:
            row = db.execute("""SELECT ticket,code_hash,failures FROM pairing
                WHERE uid=? AND expires>? AND approved=0
                AND NOT EXISTS (SELECT 1 FROM pairing_buttons b WHERE b.ticket=pairing.ticket)""",
                (uid, self.now())).fetchone()
            if not row:
                return ERROR
            ticket = row["ticket"]
            supplied = hmac.digest(ticket, code.encode("ascii"), "sha256")
            if not hmac.compare_digest(supplied, row["code_hash"]):
                if row["failures"] + 1 >= MAX_ATTEMPTS:
                    db.execute("DELETE FROM pairing WHERE ticket=?", (ticket,))
                    return ERROR
                db.execute("UPDATE pairing SET failures=failures+1 WHERE ticket=?", (ticket,))
                return "Код не совпадает. Проверьте цифры в приложении."
            if not self._access(uid):
                db.execute("DELETE FROM pairing WHERE ticket=?", (ticket,))
                return NO_ACCESS
            db.execute("UPDATE pairing SET approved=1 WHERE ticket=?", (ticket,))
            return APPROVED

    def telegram(self, message):
        """Return safe reply text or None to pass this message to the normal bot."""
        fields = _private_command(message)
        if not fields:
            return None
        uid, text = fields
        try:
            if text.startswith("/start av1_"):
                ticket = text[len("/start av1_"):]
                return self._open(uid, ticket) if ID_RE.fullmatch(ticket) else ERROR
            match = re.fullmatch(r"/confirm +([0-9]{8})", text)
            return self._confirm(uid, match[1]) if match else PROMPT
        except Exception:
            # Never include upstream exceptions, token values, or message text.
            return UNAVAILABLE

    def _exchange(self, ticket, verifier, *, button_code=None, want_is1=False, want_transports=False):
        subject = []
        status, data = self._exchange_base(ticket, verifier, subject, button_code)
        if status != 200:
            return status, data
        use_extra = want_is1 and self.is1 is not None
        use_transports = want_transports and self.transport_provider is not None
        if not (use_extra or use_transports):
            return status, data
        # Only the winner of the one-time exchange may look up additional profiles.
        # Do this after the transaction, with an authenticated server-side identity.
        uid, until = subject[0]
        nodes = NODES
        if use_extra:
            try:
                extra = self.is1.issue(uid, list(data["keys"]), data["expires_at"])
                if _is1_profile(extra):
                    data["extra_keys"] = [extra]
                    nodes += ("is1",)
            except Exception:
                pass
            if "extra_keys" not in data:
                data.update(extra_keys=[], extra_warning="is1_unavailable")
        if use_transports:
            links = []
            for node in nodes:
                for alpn in ("h2", "h3"):
                    try:
                        ident = self.transport_provider.issued(uid, node, alpn, data["expires_at"])
                        link = _transport_link(node, alpn, ident)
                    except Exception:
                        continue
                    if link:
                        links.append(link)
            if links:
                data["transport_keys"] = links
        # Never let an optional block exceed the Android response limit.
        for key in ("transport_keys", "extra_keys"):
            if len(json.dumps(data, separators=(",", ":")).encode()) > 16384:
                data.pop(key, None)
        if self.now() >= until:
            return _error(410, "expired_or_used")
        if self._access(uid) != data["expires_at"]:
            return _error(403, "access_inactive")
        if [self.trial.key(uid, node) for node in NODES] != data["keys"]:
            return _error(403, "access_changed")
        return status, data

    def _exchange_base(self, ticket, verifier, subject, button_code=None):
        if not isinstance(ticket, str) or not ID_RE.fullmatch(ticket) or not _token(verifier):
            return _error(400, "bad_request")
        ticket_hash = _digest(("av2_" if button_code is not None else "") + ticket)
        with self._transaction() as db:
            row = db.execute("SELECT * FROM pairing WHERE ticket=?", (ticket_hash,)).fetchone()
            if not row or row["expires"] <= self.now():
                return _error(410, "expired_or_used")
            if not hmac.compare_digest(row["challenge"], _digest(verifier)):
                return _error(403, "denied")
            if button_code is not None:
                if not db.execute("SELECT 1 FROM pairing_buttons WHERE ticket=?", (ticket_hash,)).fetchone():
                    return _error(410, "expired_or_used")
                # Keep the eight-digit proof inside the app and this HTTPS exchange.
                # The separate six-digit label is for matching the prompt only.
                proof = hmac.digest(ticket_hash, button_code.encode("ascii"), "sha256")
                if not hmac.compare_digest(proof, row["code_hash"]):
                    if row["failures"] + 1 >= MAX_ATTEMPTS:
                        db.execute("DELETE FROM pairing WHERE ticket=?", (ticket_hash,))
                    else:
                        db.execute("UPDATE pairing SET failures=failures+1 WHERE ticket=?", (ticket_hash,))
                    return _error(403, "denied")
                if not row["approved"]:
                    return 202, {"status": "waiting_bot" if row["uid"] is None else "waiting_approval"}
            if not row["approved"]:
                return 202, {"status": "pending"}
            uid = row["uid"]
            until = self._access(uid)
            if until is None:
                db.execute("DELETE FROM pairing WHERE ticket=?", (ticket_hash,))
                return _error(403, "access_inactive")
            # Existing Trial.key verifies active uid, order, node and expiry.
            # Only local reads here. Never call claim(), ensure() or billing.
            try:
                keys = [self.trial.key(uid, node) for node in NODES]
            except ValueError:
                db.execute("DELETE FROM pairing WHERE ticket=?", (ticket_hash,))
                return _error(403, "access_inactive")
            if not all(isinstance(k, str) and k.startswith("vmess://")
                       and 8 < len(k) <= 4096 for k in keys) or len(set(keys)) != 3:
                return _error(503, "upstream_unavailable")
            if self._access(uid) != until:
                db.execute("DELETE FROM pairing WHERE ticket=?", (ticket_hash,))
                return _error(403, "access_changed")
            db.execute("DELETE FROM pairing WHERE ticket=?", (ticket_hash,))
            if row["expires"] <= self.now():
                return _error(410, "expired_or_used")
            subject.append((uid, row["expires"]))
            # The transaction must commit before the caller can send the keys.
            return 200, {"keys": keys, "expires_at": until}

    def post(self, path, raw, *, want_is1=False, want_transports=False):
        if path not in (START, EXCHANGE):
            return _error(404, "not_found")
        if not isinstance(raw, bytes) or len(raw) > MAX_BODY:
            return _error(400, "bad_request")
        try:
            data = json.loads(raw.decode("utf8"), object_pairs_hook=_unique)
        except (ValueError, RecursionError):
            return _error(400, "bad_request")
        if not isinstance(data, dict):
            return _error(400, "bad_request")
        try:
            if path == START and set(data) == {"challenge"}:
                return self._start(data["challenge"])
            if path == START and set(data) == {"challenge", "approval"} and data["approval"] == "button":
                return self._start(data["challenge"], button=True)
            if path == EXCHANGE and set(data) in ({"id", "verifier"}, {"id", "verifier", "code"}):
                if "code" in data and (not isinstance(data["code"], str)
                                       or not re.fullmatch(r"[0-9]{8}", data["code"])):
                    return _error(400, "bad_request")
                return self._exchange(data["id"], data["verifier"],
                                      button_code=data.get("code"), want_is1=want_is1,
                                      want_transports=want_transports)
            return _error(400, "bad_request")
        except Exception:
            return _error(503, "unavailable")


def handle_android(handler, service, *, limits=None):
    """Install at the start of preview do_POST. All other routes fall through."""
    if handler.path not in (START, EXCHANGE):
        return False
    handler.close_connection = True
    headers = handler.headers
    sizes = headers.get_all("Content-Length", [])
    if limits is not None and not limits.allow(handler):
        status, data = _error(429, "busy")
    elif ("Origin" in headers or "Transfer-Encoding" in headers or
            len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,4}", sizes[0]) or
            not 0 < int(sizes[0]) <= MAX_BODY or
            len(headers.get_all("Content-Type", [])) != 1 or
            headers.get_content_type() != "application/json"):
        status, data = _error(400, "bad_request")
    else:
        body = handler.rfile.read(int(sizes[0]))
        if len(body) != int(sizes[0]):
            status, data = _error(400, "bad_request")
        else:
            opts = {}
            if handler.path == EXCHANGE:
                if headers.get_all("X-Argos-Extra-Node", []) == ["is1"]:
                    opts["want_is1"] = True
                if headers.get_all("X-Argos-Transports", []) == ["xhttp-v1"]:
                    opts["want_transports"] = True
            status, data = service.post(handler.path, body, **opts)
    raw = json.dumps(data, separators=(",", ":")).encode("utf8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Connection", "close")
    if status in (202, 429, 503):
        handler.send_header("Retry-After", "3")
    handler.end_headers()
    handler.wfile.write(raw)
    return True
