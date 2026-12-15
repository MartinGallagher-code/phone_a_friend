# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""The rules for a new passphrase, and changing it (PAF-043)."""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phone_a_friend import __main__ as cli
from phone_a_friend import audit, crypto
from phone_a_friend import passphrase as rules
from phone_a_friend.store import SharedDir, Session, StoreError

GOOD = "tangerine kettle orbit"
NEW = "nectar compass willow"


class RulesTest(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for var in ("PAF_PASSPHRASE_MIN", "PAF_PASSPHRASE_BLOCKLIST"):
            os.environ.pop(var, None)

    def test_a_good_one(self):
        self.assertIsNone(rules.problem(GOOD, "alice"))
        self.assertIsNone(rules.problem("x" * 4 + "yz7!q" * 3, ""))

    def test_length(self):
        self.assertRegex(rules.problem("plum orbit", "alice"),
                         "at least 15 characters; this one has 10")
        self.assertRegex(rules.problem("abcdefghijklmn7" * 9, ""), "at most 128")
        # NFKC: a ligature is two letters, as it would be typed
        self.assertIsNone(rules.problem("ﬁve kettle orbit", ""))

    def test_the_minimum_only_rises(self):
        for value, least in (("20", 20), ("128", 128), ("8", 15), ("129", 15),
                             ("many", 15), ("", 15)):
            with mock.patch.dict(os.environ, {"PAF_PASSPHRASE_MIN": value}):
                self.assertEqual(rules.minimum(), least, value)
        with mock.patch.dict(os.environ, {"PAF_PASSPHRASE_MIN": "25"}):
            self.assertRegex(rules.problem(GOOD, "alice"), "at least 25")

    def test_predictable(self):
        for pw, why in (
                ("aaaaaaaaaaaaaaaaaaa", "too few"),
                ("ab ab ab ab ab ab ab ab", "too few"),
                ("abcdefghijklmnopqrs", "a run"),
                ("SRQPONMLKJIHGFEDCBA", "a run"),
                ("1234567890123456", "a run"),
                ("qwertyuiopasdfghjkl", "a run"),
                ("1qaz2wsx3edc4rfv", "a run"),
                ("alice-alice-alice-2026", "user name"),
                ("phoneafriend password 99", "program's name"),
                ("Correct Horse Battery Staple!", "common or leaked"),
                ("passwordpassword1", "program's name")):
            self.assertRegex(rules.problem(pw, "alice"), why, pw)
        self.assertIsNone(rules.problem("alice met a tangerine", "alice"))

    def test_a_sites_list(self):
        tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "leaked.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\nsome other phrase here\nTangerine, Kettle, Orbit\n")
        with mock.patch.dict(os.environ, {"PAF_PASSPHRASE_BLOCKLIST": path}):
            self.assertRegex(rules.problem(GOOD, "alice"), "common or leaked")
            self.assertIsNone(rules.problem(NEW, "alice"))
        missing = os.path.join(tmp, "nope.txt")
        with mock.patch.dict(os.environ, {"PAF_PASSPHRASE_BLOCKLIST": missing}):
            self.assertRegex(rules.problem(NEW, "alice"),
                             "cannot read \\$PAF_PASSPHRASE_BLOCKLIST")


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = os.path.join(self.tmp, "audit.log")
        env = mock.patch.dict(os.environ, {"PAF_AUDIT": "file:" + self.log})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(audit._handler)
        for var in ("PAF_DIR", "PAF_USER", "PAF_PASSPHRASE", "PAF_NEW_PASSPHRASE",
                    "PAF_PASSPHRASE_MIN", "PAF_PASSPHRASE_BLOCKLIST", "PAF_PIN"):
            os.environ.pop(var, None)
        fast = mock.patch.object(crypto, "PBKDF2_ITERATIONS", 1000)
        fast.start()
        self.addCleanup(fast.stop)
        self.share = os.path.join(self.tmp, "share")
        os.mkdir(self.share)
        self.shared = SharedDir(self.share)

    def audit_text(self):
        handler = audit._handler()
        if handler is not None:
            handler.flush()
        with open(self.log, encoding="utf-8") as fh:
            return fh.read()


class ChangeTest(Case):
    def test_change(self):
        alice = Session.register(self.shared, "alice", GOOD)
        other = Session.login(self.shared, "alice", GOOD)  # another device
        alice.change_passphrase(NEW)
        self.assertIn("event=passphrase_changed", self.audit_text())
        with self.assertRaisesRegex(StoreError, "wrong passphrase"):
            Session.login(self.shared, "alice", GOOD)
        again = Session.login(self.shared, "alice", NEW)
        self.assertEqual(again.pub, alice.pub)
        other.config["last_read"]["x"] = 1
        with self.assertRaisesRegex(StoreError, "the passphrase changed.*log in again"):
            other.save_config()
        with self.assertRaisesRegex(StoreError, "must not be empty"):
            again.change_passphrase("")

    def test_not_for_a_card(self):
        alice = Session.register(self.shared, "alice", GOOD)
        alice._card = object()
        with self.assertRaisesRegex(StoreError, "smart card locks this account"):
            alice.change_passphrase(NEW)


class CliTest(Case):
    def run_cli(self, *argv, code=None, answers=()):
        out, err = io.StringIO(), io.StringIO()
        got = None
        with mock.patch("getpass.getpass", side_effect=list(answers)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.main(["-d", self.share, "-u", "alice", *argv])
            except SystemExit as exc:
                got = exc.code
        self.assertEqual(got, code, err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_register_keeps_the_rules(self):
        _, err = self.run_cli("--passphrase", "pw", "register", code=1)
        self.assertIn("at least 15 characters", err)
        _, err = self.run_cli("register", code=1, answers=["alicealicealice", "alicealicealice"])
        self.assertIn("user name", err)
        self.assertFalse(self.shared.user_exists("alice"))
        out, _ = self.run_cli("register", answers=[GOOD, GOOD])
        self.assertIn("registered alice", out)

    def test_change(self):
        self.run_cli("--passphrase", GOOD, "register")
        out, _ = self.run_cli("--passphrase", GOOD, "passphrase", answers=[NEW, NEW])
        self.assertIn("passphrase is changed", out)
        self.run_cli("--passphrase", NEW, "status")
        _, err = self.run_cli("--passphrase", NEW, "passphrase", code=1,
                              answers=["short", "short"])
        self.assertIn("at least 15", err)
        with mock.patch.dict(os.environ, {"PAF_NEW_PASSPHRASE": GOOD}):
            self.run_cli("--passphrase", NEW, "passphrase")
        self.run_cli("--passphrase", GOOD, "status")
        _, err = self.run_cli("--passphrase", GOOD, "passphrase", code=1,
                              answers=[NEW, "typo"])
        self.assertIn("do not match", err)

    def test_refusals(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                cli.main(["-d", self.share, "passphrase"])
        self.assertIn("specify --user", err.getvalue())
        self.run_cli("--passphrase", GOOD, "register")
        with mock.patch.object(Session, "card_lock", return_value={"token": "CAC"}):
            _, err = self.run_cli("passphrase", code=1)
        self.assertIn("smart card locks this account", err)
