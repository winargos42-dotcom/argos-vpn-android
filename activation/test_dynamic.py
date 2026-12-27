import os
import pwd
import secrets
import socket
import unittest
from unittest.mock import Mock, patch

from android_activation import UNAVAILABLE
from bot_bridge import _trusted, bot_reply, bridge_ready, serve_bridge


@unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux only")
class DynamicAccountTests(unittest.TestCase):
    def setUp(self):
        self.name = pwd.getpwuid(os.geteuid()).pw_name
        self.address = "\0argos-test-" + secrets.token_hex(16)

    def test_identity_refresh_and_fail_closed(self):
        left, right = socket.socketpair()
        with left, right:
            self.assertTrue(_trusted(left, self.name))
            with patch("bot_bridge.pwd.getpwnam", side_effect=KeyError()):
                self.assertFalse(_trusted(left, self.name))
            with patch("bot_bridge.pwd.getpwuid", return_value=Mock(pw_name="different")):
                self.assertFalse(_trusted(left, self.name))
            self.assertTrue(_trusted(left, self.name))

    def test_abstract_requires_service_name(self):
        with self.assertRaises(ValueError):
            with serve_bridge(self.address, Mock(), bot_uid=os.geteuid()):
                self.fail()

    def test_health_and_mismatches(self):
        try:
            socket.socket(socket.AF_UNIX).close()
        except PermissionError:
            self.skipTest("named AF_UNIX unavailable")
        service = Mock()
        service.telegram.return_value = "accepted"
        msg = {"chat": {"type": "private", "id": 123},
               "from": {"is_bot": False, "id": 123}, "text": "/confirm 12345678"}
        absent = "no-user-" + secrets.token_hex(8)
        with serve_bridge(self.address, service, bot_uid=self.name):
            self.assertTrue(bridge_ready(self.address, preview_uid=self.name))
            self.assertFalse(bridge_ready(self.address, preview_uid=absent))
            self.assertEqual(bot_reply(msg, self.address, preview_uid=absent), UNAVAILABLE)
            service.telegram.assert_not_called()
            self.assertEqual(bot_reply(msg, self.address, preview_uid=self.name), "accepted")
            service.telegram.assert_called_once_with(msg)
        service.reset_mock()
        with serve_bridge(self.address, service, bot_uid=absent):
            self.assertFalse(bridge_ready(self.address, preview_uid=self.name))
            self.assertEqual(bot_reply(msg, self.address, preview_uid=self.name), UNAVAILABLE)
            service.telegram.assert_not_called()
        self.assertFalse(bridge_ready(self.address, preview_uid=self.name))
