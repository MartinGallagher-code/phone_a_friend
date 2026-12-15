# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Tests for the command-line interface (phone_a_friend.__main__)."""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phone_a_friend import __main__ as cli
from phone_a_friend.store import SharedDir, Session


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.env = mock.patch.dict(
            os.environ, {}, clear=False
        )
        self.env.start()
        for var in ("PAF_DIR", "PAF_USER", "PAF_PASSPHRASE"):
            os.environ.pop(var, None)

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *argv, expect_exit=None):
        out, err = io.StringIO(), io.StringIO()
        code = None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        if expect_exit is not None:
            self.assertEqual(code, expect_exit)
        else:
            self.assertIsNone(code)
        return out.getvalue(), err.getvalue()

    def register(self, name, pw="tangerine kettle orbit"):
        return self.run_cli(
            "-d", self.tmp, "-u", name, "--passphrase", pw, "register"
        )

    # -------------------------------------------------------------- plumbing
    def test_version_flag(self):
        import phone_a_friend

        out, _ = self.run_cli("--version", expect_exit=0)
        first, *rest = out.strip().splitlines()
        self.assertEqual(
            first, f"phone_a_friend (paf) {phone_a_friend.__version__}"
        )
        self.assertIn(phone_a_friend.__copyright__, rest)
        self.assertTrue(any("GPL-3.0-or-later" in ln for ln in rest))
        self.assertTrue(any("no warranty" in ln for ln in rest))

    def test_no_shared_dir(self):
        _, err = self.run_cli("-u", "alice", "status", expect_exit=2)
        self.assertIn("no shared directory", err)

    def test_shared_dir_from_env(self):
        os.environ["PAF_DIR"] = self.tmp
        out, _ = self.run_cli(
            "-u", "alice", "--passphrase", "tangerine kettle orbit", "register"
        )
        self.assertIn("registered alice", out)

    def test_register_requires_user(self):
        _, err = self.run_cli(
            "-d", self.tmp, "--passphrase", "tangerine kettle orbit", "register", expect_exit=1
        )
        self.assertIn("specify --user", err)

    def test_register_takes_the_name_from_paf_user(self):
        # PAF-017: as every other subcommand does.
        os.environ["PAF_USER"] = "alice"
        out, _ = self.run_cli("-d", self.tmp, "--passphrase", "tangerine kettle orbit", "register")
        self.assertIn("registered alice", out)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "users", "alice", "identity.json")))

    def test_passphrase_from_env(self):
        os.environ["PAF_PASSPHRASE"] = "tangerine kettle orbit"
        out, _ = self.run_cli("-d", self.tmp, "-u", "alice", "register")
        self.assertIn("registered alice", out)

    def test_passphrase_prompted_with_confirm(self):
        with mock.patch.object(cli.getpass, "getpass", side_effect=["tangerine kettle orbit", "tangerine kettle orbit"]):
            out, _ = self.run_cli("-d", self.tmp, "-u", "alice", "register")
        self.assertIn("registered alice", out)

    def test_passphrase_confirm_mismatch(self):
        with mock.patch.object(cli.getpass, "getpass", side_effect=["tangerine kettle orbit", "other"]):
            _, err = self.run_cli(
                "-d", self.tmp, "-u", "alice", "register", expect_exit=1
            )
        self.assertIn("do not match", err)

    def test_open_session_login_and_username_prompt(self):
        self.register("alice")
        with mock.patch("builtins.input", return_value="alice"):
            out, _ = self.run_cli("-d", self.tmp, "--passphrase", "tangerine kettle orbit", "status")
        self.assertIn("user: alice", out)

    def test_open_session_registers_on_yes(self):
        with mock.patch("builtins.input", return_value="y"), \
                mock.patch.object(cli.getpass, "getpass", side_effect=["tangerine kettle orbit", "tangerine kettle orbit"]):
            out, _ = self.run_cli("-d", self.tmp, "-u", "newbie", "status")
        self.assertIn("user: newbie", out)

    def test_open_session_declines_registration(self):
        with mock.patch("builtins.input", return_value="n"):
            self.run_cli(
                "-d", self.tmp, "-u", "nobody", "--passphrase", "tangerine kettle orbit",
                "status", expect_exit=1,
            )

    def test_keyboard_interrupt_exit_code(self):
        with mock.patch.object(
            cli, "cmd_status", side_effect=KeyboardInterrupt
        ):
            self.run_cli(
                "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit",
                "status", expect_exit=130,
            )

    def test_tui_command_launches(self):
        self.register("alice")
        import phone_a_friend.tui as tui_mod

        with mock.patch.object(tui_mod, "run") as run:
            self.run_cli("-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit")
            self.run_cli("-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit", "tui")
        self.assertEqual(run.call_count, 2)

    # ------------------------------------------------------------- commands
    def test_full_dm_flow(self):
        self.register("alice", "alpine marmot drizzle")
        self.register("bob", "brass lantern oyster")
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle", "invite", "bob"
        )
        self.assertIn("pushed to bob", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster", "invites"
        )
        self.assertIn("chat invite from alice", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster",
            "accept", "--from", "alice",
        )
        self.assertIn("accepted: chat with alice", out)
        self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "send", "--to", "bob", "hello",
        )
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster",
            "read", "--to", "alice",
        )
        self.assertIn("[alice] hello", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster", "status"
        )
        self.assertIn("alice  (unread: 0)", out)

    def test_group_flow_and_status(self):
        self.register("alice", "alpine marmot drizzle")
        self.register("bob", "brass lantern oyster")
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "create-group", "book club",
        )
        self.assertIn("created group 'book club'", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "invite", "bob", "--group", "book club",
        )
        self.assertIn("group key for 'book club'", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster", "invites"
        )
        self.assertIn("group invite from alice", out)
        # status shows the pending group invite from alice's side
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle", "status"
        )
        self.assertIn("pending invites sent:", out)
        self.assertIn("group -> bob", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster", "accept"
        )
        self.assertIn("accepted: group 'book club'", out)
        self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "send", "--group", "book club", "welcome",
        )
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster",
            "read", "--group", "book club",
        )
        self.assertIn("[alice] welcome", out)
        # acceptance notice arrives via status
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle", "status"
        )
        self.assertIn("#book club", out)

    def test_remove_contact_and_group(self):
        shared = SharedDir(self.tmp)
        self.register("alice", "alpine marmot drizzle")
        self.register("bob", "brass lantern oyster")
        a = Session.login(shared, "alice", "alpine marmot drizzle")
        b = Session.login(shared, "bob", "brass lantern oyster")
        a.invite_contact("bob")
        fname, payload = b.list_invites()[0]
        b.accept_invite(fname, payload)
        a.process_replies()
        gid = a.create_group("g")
        a.invite_group(gid, "bob")
        fname, payload = b.list_invites()[0]
        b.accept_invite(fname, payload)

        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "remove", "bob", "--group", "g",
        )
        self.assertIn("removed bob from #g: new group key sent to nobody else", out)
        _, err = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "remove", "bob", "--group", "nope", expect_exit=1,
        )
        self.assertIn("unknown group", err)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "remove", "alice", "--group", "g",
        )
        self.assertIn("left group #g", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "remove", "bob",
        )
        self.assertIn("unfriended bob", out)

    def test_invites_empty_and_accept_nothing(self):
        self.register("alice")
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit", "invites"
        )
        self.assertIn("no pending invites", out)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit", "accept"
        )
        self.assertIn("nothing to accept", out)

    def test_send_and_read_argument_validation(self):
        self.register("alice")
        _, err = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit",
            "send", "hi", expect_exit=1,
        )
        self.assertIn("specify --to USER or --group GROUP", err)
        _, err = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit",
            "read", expect_exit=1,
        )
        self.assertIn("specify --to USER or --group GROUP", err)
        _, err = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit",
            "send", "--group", "nope", "hi", expect_exit=1,
        )
        self.assertIn("unknown group", err)
        _, err = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit",
            "read", "--group", "nope", expect_exit=1,
        )
        self.assertIn("unknown group", err)
        _, err = self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "tangerine kettle orbit",
            "invite", "bob", "--group", "nope", expect_exit=1,
        )
        self.assertIn("unknown group", err)

    def test_read_skips_undecryptable_files(self):
        self.register("alice", "alpine marmot drizzle")
        self.register("bob", "brass lantern oyster")
        self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle", "invite", "bob"
        )
        self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster", "accept"
        )
        self.run_cli(
            "-d", self.tmp, "-u", "alice", "--passphrase", "alpine marmot drizzle",
            "send", "--to", "bob", "real",
        )
        shared = SharedDir(self.tmp)
        dm_dir = Session.login(shared, "alice", "alpine marmot drizzle").dm_directory("bob")
        with open(os.path.join(dm_dir, "5-bad.json"), "w") as fh:
            json.dump({"blob": "AAAA"}, fh)
        out, _ = self.run_cli(
            "-d", self.tmp, "-u", "bob", "--passphrase", "brass lantern oyster",
            "read", "--to", "alice",
        )
        self.assertEqual(out.strip(), "[alice] real")


if __name__ == "__main__":
    unittest.main()
