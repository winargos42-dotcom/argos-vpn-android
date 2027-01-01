"""Private Bot API consent tests. No real message, profile or account."""
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from android_activation import Activation, START, EXCHANGE, TTL, MAX_ATTEMPTS, ERROR
from bot_bridge import button_reply, serve_bridge
from telegram_buttons import telegram_button
from test_activation import TrialDouble, challenge, message


class ButtonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.trial, self.now = TrialDouble(), 100
        self.service = Activation(self.root / "pairing.db", self.trial, "ExampleBot", now=lambda: self.now)
        self.verifier = secrets.token_urlsafe(32)
        status, self.ticket = self.post(START, challenge=challenge(self.verifier), approval="button")
        self.assertEqual(status, 200)
        self.assertEqual(self.ticket["approval"], "button")
        self.assertRegex(self.ticket["label"], r"^[0-9]{6}$")
        self.assertEqual(self.ticket["url"], "https://t.me/ExampleBot?start=av2_" + self.ticket["id"])
        self.proof = dict(id=self.ticket["id"], verifier=self.verifier, code=self.ticket["code"])
        self.logs = []

    def post(self, path, **body):
        return self.service.post(path, json.dumps(body).encode())

    def finish(self, **replacements):
        return self.post(EXCHANGE, **{**self.proof, **replacements})

    def event(self, action="open", value=None, uid=123):
        return self.service.button_event({"kind": "android_approval", "uid": uid, "action": action,
                                          "value": self.ticket["id"] if value is None else value})

    def send(self, name, **kwargs):
        self.logs.append((name, kwargs))

    def dispatch(self, update):
        return telegram_button(update, 7701, self.send, self.service.button_event)

    def start(self):
        return {"message": message("/start av2_" + self.ticket["id"])}

    def callback(self, choice=0):
        self.assertTrue(self.dispatch(self.start()))
        name, args = self.logs[-1]
        self.assertEqual(name, "sendMessage")
        self.assertTrue(args["protect_content"])
        self.assertIn(self.ticket["label"], args["text"].replace(" ", ""))
        markup = args["reply_markup"]
        data = markup["inline_keyboard"][choice][0]["callback_data"]
        self.assertRegex(data, r"^av2\.[yn]\.[A-Za-z0-9_-]{32}$")
        self.assertLessEqual(len(data.encode()), 64)
        self.assertNotIn(self.ticket["id"], data)
        return {"callback_query": {"id": "test-id", "from": {"id": 123, "is_bot": False},
                                   "message": {"chat": {"type": "private", "id": 123}, "message_id": 4,
                                               "from": {"id": 7701, "is_bot": True}, "reply_markup": markup},
                                   "data": data}}

    def test_reopen_rotates_button_and_replay_fails(self):
        self.assertEqual(self.finish(), (202, {"status": "waiting_bot"}))
        old = self.callback()
        self.assertEqual(self.finish(), (202, {"status": "waiting_approval"}))
        latest = self.callback()
        self.assertTrue(self.dispatch(old))
        self.assertEqual(self.logs[-1][0], "answerCallbackQuery")
        self.assertEqual(self.finish()[0], 202)
        self.assertTrue(self.dispatch(latest))
        self.assertEqual(self.logs[-1][0], "editMessageText")
        self.assertTrue(self.dispatch(latest))
        self.assertEqual(self.logs[-1][0], "answerCallbackQuery")
        self.assertEqual(self.event()["status"], "done")
        self.assertEqual(self.trial.calls, [])
        self.assertEqual(self.finish()[0], 200)
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.event()["status"], "expired")

    def test_legacy_commands_stay_separate(self):
        self.event()
        self.assertEqual(self.service.telegram(message("/start av1_" + self.ticket["id"])), ERROR)
        self.assertEqual(self.service.telegram(message("/confirm " + self.ticket["code"])), ERROR)
        self.assertEqual(self.post(EXCHANGE, id=self.ticket["id"], verifier=self.verifier)[0], 410)
        self.assertEqual(self.finish()[0], 202)
        self.assertFalse(self.dispatch({"message": message("/start vpn")}))
        self.assertEqual(self.trial.calls, [])

    def test_binding_and_proof(self):
        nonce = self.event()["nonce"]
        self.assertEqual(self.event(uid=456)["status"], "expired")
        for action in ("approve", "cancel"):
            self.assertEqual(self.event(action, nonce, 456)["status"], "expired")
        self.assertEqual(self.finish()[0], 202)
        self.assertEqual(self.event("approve", nonce)["status"], "approved")
        self.assertEqual(self.finish(verifier=secrets.token_urlsafe(32))[0], 403)
        self.assertEqual(self.finish(code=self.ticket["label"])[0], 400)
        self.assertEqual(self.trial.calls, [])
        self.assertEqual(self.finish()[0], 200)
        self.assertTrue(all(uid == 123 for uid, _ in self.trial.calls))

    def test_wrong_proof_limit_survives_reopen(self):
        wrong = str((1 + int(self.ticket["code"])) % 100000000).zfill(8)
        for _ in range(MAX_ATTEMPTS):
            self.assertEqual(self.event()["status"], "prompt")
            self.assertEqual(self.finish(code=wrong)[0], 403)
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.event()["status"], "expired")

    def test_cancellation_is_terminal(self):
        query = self.callback(1)
        self.assertTrue(self.dispatch(query))
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.event()["status"], "expired")
        self.assertEqual(self.trial.calls, [])

    def test_reopen_does_not_extend_lifetime(self):
        self.event()
        self.now += TTL - 1
        nonce = self.event()["nonce"]
        self.now += 1
        self.assertEqual(self.event("approve", nonce)["status"], "expired")
        self.assertEqual(self.finish()[0], 410)

    def test_expired_after_approval(self):
        self.dispatch(self.callback())
        self.now += TTL
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.trial.calls, [])

    def test_inactive_and_revocation(self):
        self.trial.active = False
        self.assertEqual(self.event()["status"], "inactive")
        self.trial.active = True
        nonce = self.event()["nonce"]
        self.trial.active = False
        self.assertEqual(self.event("approve", nonce)["status"], "inactive")
        self.assertEqual(self.finish()[0], 410)
        self.assertEqual(self.trial.calls, [])

    def test_revoke_after_approval(self):
        self.dispatch(self.callback())
        self.trial.active = False
        self.assertEqual(self.finish()[0], 403)
        self.trial.active = True
        self.assertEqual(self.finish()[0], 410)

    def test_private_callback_origin(self):
        for field, value in (("from", {"id": 123, "is_bot": False}), ("from", {"id": 2200, "is_bot": True}),
                             ("chat", {"id": 123, "type": "group"}), ("chat", {"id": 456, "type": "private"}),
                             ("forward_origin", {}), ("reply_markup", {}), ("message_id", 0)):
            update = self.callback()
            update["callback_query"]["message"][field] = value
            self.assertTrue(self.dispatch(update))
            self.assertEqual(self.finish()[0], 202)
        update = self.callback()
        update["callback_query"]["from"]["id"] = 456
        self.dispatch(update)
        self.assertEqual(self.finish()[0], 202)
        self.assertEqual(self.trial.calls, [])

    def test_ipc_identity_and_no_public_approval(self):
        data = dict(kind="android_approval", uid=123, action="open", value=self.ticket["id"])
        for path in (START, EXCHANGE):
            self.assertEqual(self.post(path, **data)[0], 400)
        self.assertEqual(self.service.button_event({**data, "uid": True})["status"], "invalid")
        self.assertEqual(self.service.button_event({**data, "extra": 1})["status"], "invalid")
        self.assertEqual(self.finish(), (202, {"status": "waiting_bot"}))

    def test_concurrent_single_use(self):
        nonce = self.event()["nonce"]
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.event("approve", nonce)["status"], range(2)))
            self.assertCountEqual(results, ["approved", "expired"])
            results = list(pool.map(lambda _: self.finish()[0], range(2)))
            self.assertCountEqual(results, [200, 410])

    def test_private_bridge(self):
        path = self.root / "test.sock"
        uid = os.geteuid()
        evt = dict(kind="android_approval", uid=123, action="open", value=self.ticket["id"])
        with serve_bridge(path, self.service, bot_uid=uid):
            self.assertEqual(button_reply(evt, path, preview_uid=uid + 1)["status"], "unavailable")
            self.assertEqual(self.finish(), (202, {"status": "waiting_bot"}))
            reply = button_reply(evt, path, preview_uid=uid)
            self.assertEqual(reply["label"], self.ticket["label"])
            evt.update(action="approve", value=reply["nonce"])
            self.assertEqual(button_reply(evt, path, preview_uid=uid)["status"], "approved")
        self.assertEqual(self.finish()[0], 200)
