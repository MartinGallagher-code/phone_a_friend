# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""A direct message to a contact whose key changed is not sent until the
new key is accepted (PAF-039): it would go to the old key, which after a
compromise is the attacker's."""

import contextlib
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phone_a_friend import __main__ as cli  # noqa: E402
from phone_a_friend import audit, crypto, store  # noqa: E402
from phone_a_friend.store import StoreError  # noqa: E402

from test_auth import AuthCase  # noqa: E402
from test_tui import ENTER  # noqa: E402


class SendAfterKeyChangeTest(AuthCase):
    def setUp(self):
        super().setUp()
        self.a, self.b = self.make_pair()
        self.gid = self.a.create_group("ops")

    def dm_files(self):
        return self.a.list_message_files("dm", "bob")

    def test_refused_even_before_the_change_was_noticed(self):
        self.reregister("bob")
        with mock.patch.object(store.audit, "event",
                               wraps=audit.event) as event:
            with self.assertRaisesRegex(
                    StoreError, r"not sent: bob's key changed.*paf verify bob"):
                self.a.send_message("dm", "bob", "secret")
        event.assert_any_call("send_refused", "alice", peer="bob")
        self.assertEqual(self.dm_files(), [])
        self.assertIn("bob", self.a.config["key_changes"])

    def test_groups_and_other_contacts_are_unaffected(self):
        self.reregister("bob")
        self.a.send_message("grp", self.gid, "to the group")
        self.assertEqual(len(self.a.list_message_files("grp", self.gid)), 1)

    def test_sends_again_once_the_new_key_is_accepted(self):
        b2 = self.reregister("bob")
        self.a.check_contact_keys()
        _, key, changed = self.a.safety_number("bob")
        self.assertTrue(changed)
        self.a.confirm_key("bob", key)
        self.a.send_message("dm", "bob", "new key")
        self.assertEqual(self.a.config["contacts"]["bob"],
                         crypto.b64e(b2.pub))
        self.assertEqual(len(self.dm_files()), 1)

    def test_sends_again_if_the_old_key_comes_back(self):
        path = self.shared.identity_path("bob")
        with open(path, "rb") as fh:
            original = fh.read()
        self.reregister("bob")
        with self.assertRaises(StoreError):
            self.a.send_message("dm", "bob", "x")
        with open(path, "wb") as fh:
            fh.write(original + b"\n")  # the same key, a new file
        self.a.send_message("dm", "bob", "back")
        self.assertEqual(len(self.dm_files()), 1)

    def test_cli(self):
        self.reregister("bob")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"PAF_FIPS_WARNING": "0"}):
            with self.assertRaises(SystemExit) as caught:
                cli.main(["-d", self.tmp, "-u", "alice", "--passphrase", "pw",
                          "send", "--to", "bob", "secret"])
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("error: not sent: bob's key changed", err.getvalue())
        self.assertNotIn("sent\n", out.getvalue())
        self.assertEqual(self.dm_files(), [])

    def test_tui_keeps_the_text_and_says_why(self):
        self.reregister("bob")
        app, _ = self.run_app(self.a, [-1, ENTER] + list("secret") + [ENTER, -1])
        self.assertEqual(app.active, ("dm", "bob"))
        self.assertEqual(app.input, "secret")
        self.assertIn("not sent: bob's key changed", app.status)
        self.assertIn("/verify bob", app.status)
        self.assertEqual(self.dm_files(), [])


if __name__ == "__main__":
    unittest.main()
