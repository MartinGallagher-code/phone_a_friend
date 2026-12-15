# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""A member whose account is gone from the directory can still be removed
from a group, which changes its key, and is listed until then (PAF-040)."""

import contextlib
import io
import os
import shutil
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))

from phone_a_friend import __main__ as cli  # noqa: E402
from phone_a_friend import tui  # noqa: E402
from phone_a_friend.store import StoreError  # noqa: E402

from test_rekey import RekeyCase  # noqa: E402
from test_tui import fake_curses, FakeScreen  # noqa: E402


class DepartedTest(RekeyCase):
    def setUp(self):
        super().setUp()
        self.gid = self.group("bob", "carol")
        self.a = self.s["alice"]
        self.carol_keeps = dict(self.s["carol"].config["groups"][self.gid])
        shutil.rmtree(self.shared.user_dir("carol"))  # the admin deleted her

    def test_listed_while_they_may_hold_the_key(self):
        self.assertEqual(self.a.group_roster(self.gid), ["bob"])
        self.assertEqual(self.a.group_departed(self.gid), ["carol"])
        self.assertEqual(self.s["bob"].group_departed(self.gid), ["carol"])

    def test_removed_the_key_changes(self):
        old = self.key("alice", self.gid)
        note = self.a.remove_group_member(self.gid, "carol")
        self.assertEqual(
            note, "removed carol from #g (their account is gone, so no notice "
                  "was sent): new group key sent to bob")
        self.assertNotEqual(self.key("alice", self.gid), old)
        self.assertEqual(self.a.group_departed(self.gid), [])
        self.assertEqual(self.s["bob"].process_replies(),
                         ["alice changed the key of #g"])
        self.a.send_message("grp", self.gid, "after")
        self.assertEqual(self.read("bob", self.gid), ["after"])
        # a carol who kept the old key cannot read it
        c = self.s["carol"]
        c.config["groups"][self.gid] = self.carol_keeps
        files = self.a.list_message_files("grp", self.gid)
        self.assertEqual(c.load_messages("grp", self.gid, files), {})

    def test_a_name_never_in_the_group_is_still_no_such_user(self):
        with self.assertRaisesRegex(StoreError, "no such user: dave"):
            self.a.remove_group_member(self.gid, "dave")

    def test_a_departed_member_who_registers_again_is_a_new_user(self):
        from phone_a_friend.store import Session
        Session.register(self.shared, "carol", "pw2")
        self.assertEqual(self.a.group_departed(self.gid), [])

    def test_cli_status_and_remove(self):
        def run(*argv):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(
                    io.StringIO()), mock.patch.dict(
                    os.environ, {"PAF_FIPS_WARNING": "0"}):
                cli.main(["-d", self.shared.root, "-u", "alice",
                          "--passphrase", "pw", *argv])
            return out.getvalue()

        self.assertIn("    carol's account is gone but may still hold the key: "
                      "paf remove carol -g g", run("status"))
        self.assertIn("their account is gone", run("remove", "carol", "-g", "g"))
        self.assertNotIn("account is gone", run("status"))

    def test_tui_says_so_when_the_group_is_opened(self):
        app = tui.App(self.a)
        with fake_curses():
            app._main(FakeScreen([-1]))
            app._open_conv("grp", self.gid)
        self.assertEqual(
            app.status, "carol: account gone, may still hold the key - /gremove carol")
        app._remove_from_group(self.gid, "carol")
        self.assertIn("their account is gone", app.status)
        app._open_conv("grp", self.gid)
        self.assertEqual(app.status, tui.HELP)


if __name__ == "__main__":
    unittest.main()
