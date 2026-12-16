# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""The audit log (PAF-028): every security event is logged once, to syslog
or a file, and nothing secret ever is."""

import contextlib
import io
import json
import logging
import os
import re
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from phone_a_friend import __main__ as cli  # noqa: E402
from phone_a_friend import audit, crypto  # noqa: E402
from phone_a_friend.store import SharedDir, Session, StoreError  # noqa: E402

LINE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ event=(\w+) user=(\S+) uid=\d+")


def tmpdir(case):
    path = tempfile.mkdtemp(prefix="paf-test-")
    case.addCleanup(shutil.rmtree, path, True)
    return path


class AuditCase(unittest.TestCase):
    """Each test logs to a file of its own."""

    def setUp(self):
        self.tmp = tmpdir(self)
        self.log = os.path.join(self.tmp, "audit.log")
        env = mock.patch.dict(os.environ, {"PAF_AUDIT": "file:" + self.log})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(audit._handler)  # reopen for whatever env follows

    def lines(self):
        handler = audit._handler()
        if handler is not None:
            handler.flush()
        try:
            with open(self.log, encoding="utf-8") as fh:
                return fh.read().splitlines()
        except FileNotFoundError:
            return []

    def events(self):
        return [LINE.match(line).group(1) for line in self.lines()]


class EventsTest(AuditCase):
    def setUp(self):
        super().setUp()
        os.mkdir(os.path.join(self.tmp, "share"))
        self.shared = SharedDir(os.path.join(self.tmp, "share"))
        self.alice = Session.register(self.shared, "alice", "alice-secret-pw")
        self.bob = Session.register(self.shared, "bob", "bob-secret-pw")

    def befriend(self):
        self.alice.invite_contact("bob")
        (fname, payload), = self.bob.list_invites()
        self.bob.accept_invite(fname, payload)
        self.alice.process_replies()

    def test_accounts(self):
        Session.login(self.shared, "alice", "alice-secret-pw")
        with self.assertRaises(StoreError):
            Session.login(self.shared, "alice", "wrong")
        with self.assertRaises(StoreError):
            Session.login(self.shared, "nobody", "x")
        lines = self.lines()
        self.assertEqual(
            self.events(), ["register", "register", "login", "login_failed",
                            "login_failed"])
        self.assertIn('reason="wrong passphrase"', lines[3])
        self.assertIn("user=nobody", lines[4])
        self.assertIn(f"uid={os.getuid()}", lines[0])

    def test_contact_lifecycle(self):
        self.befriend()
        self.bob.remove_contact("alice")
        self.alice.process_replies()
        self.assertEqual(self.events()[2:], [
            "invite_sent", "invite_accepted", "reply_accepted",
            "signing_key_received", "contact_removed", "removed_by_peer",
        ])
        lines = self.lines()[2:]
        self.assertIn("user=alice", lines[0])
        self.assertIn("peer=bob kind=contact", lines[0])
        self.assertIn("user=bob", lines[1])
        self.assertIn("peer=alice", lines[1])

    def test_declines(self):
        self.alice.invite_contact("bob")
        (fname, payload), = self.bob.list_invites()
        self.bob.decline_invite(fname, payload)
        self.alice.process_replies()
        gid = self.alice.create_group("secret plans")
        self.alice.invite_group(gid, "bob")
        (fname, payload), = self.bob.list_invites()
        self.bob.decline_invite(fname, payload)
        self.alice.process_replies()
        self.assertEqual(self.events()[2:], [
            "invite_sent", "invite_declined", "reply_declined",
            "group_created", "invite_sent", "invite_declined", "reply_declined",
        ])
        self.assertIn(f"kind=group group={gid}", self.lines()[-1])

    def test_groups(self):
        gid = self.alice.create_group("secret plans")
        group_key = self.alice.config["groups"][gid]["key"]
        self.alice.invite_group(gid, "bob")
        (fname, payload), = self.bob.list_invites()
        self.bob.accept_invite(fname, payload)
        self.alice.process_replies()
        self.alice.send_message("grp", gid, "the launch codes")
        self.alice.rename_group(gid, "more secret plans")
        self.alice.remove_group_member(gid, "bob")
        self.bob.process_replies()
        self.alice.delete_group(gid)
        self.alice.remove_group_member(gid, "alice")
        self.assertEqual(self.events()[2:], [
            "group_created", "invite_sent", "invite_accepted", "reply_accepted",
            "group_renamed", "group_member_removed", "group_rekeyed",
            "removed_from_group", "group_deleted", "group_left",
        ])
        text = "\n".join(self.lines())
        self.assertEqual(text.count(f"group={gid}"), 10)
        # Nothing secret: no passphrase, group name, group key or message.
        for secret in ("alice-secret-pw", "bob-secret-pw", "secret plans",
                       "launch codes", group_key):
            self.assertNotIn(secret, text)

    def test_key_change_and_verify(self):
        self.befriend()
        other = crypto.generate_private_key()
        new = crypto.b64e(crypto.public_key_bytes(other))
        with open(self.shared.identity_path("bob"), "w") as fh:
            json.dump({"name": "bob", "v": crypto.FORMAT, "pub": new}, fh)
        self.alice.check_contact_keys()
        self.alice.check_contact_keys()  # seen once: logged once
        self.alice._ident_seen.clear()
        self.alice.check_contact_keys()
        _, key, _ = self.alice.safety_number("bob")
        self.alice.confirm_key("bob", key)
        self.alice.confirm_key("bob", key)
        self.assertEqual(self.events()[-3:],
                         ["key_changed", "key_verified", "key_verified"])
        self.assertIn("peer=bob new_key=yes", self.lines()[-2])
        self.assertIn("peer=bob new_key=no", self.lines()[-1])
        self.assertNotIn(new, "\n".join(self.lines()))

    def test_refusals(self):
        # An invite naming a user who does not exist, refused on listing.
        bad = {"type": "contact", "from": "nobody",
               "from_pub": crypto.b64e(self.bob.pub)}
        self.bob._drop_sealed(
            self.shared.invites_dir("alice"), crypto.b64e(self.alice.pub), bad)
        self.assertEqual(self.alice.list_invites(), [])
        # The same payload handed straight to accept_invite.
        with self.assertRaises(StoreError):
            self.alice.accept_invite("x.json", bad)
        # A reply from no such user, and an acceptance nobody asked for.
        box = self.shared.replies_dir("alice")
        pub = crypto.b64e(self.alice.pub)
        self.bob._drop_sealed(box, pub, {"type": "contact_accept", "from":
                                         "nobody", "from_pub": pub})
        self.bob._drop_sealed(box, pub, {"type": "contact_accept", "from": "bob",
                                         "from_pub": crypto.b64e(self.bob.pub)})
        self.alice.process_replies()
        refused = [line for line in self.lines() if "event=refused" in line]
        self.assertEqual(len(refused), 4)
        self.assertIn("no such user", refused[0])
        self.assertRegex(refused[0], r"file=\S+\.json reason=\"")
        self.assertIn("file=x.json", refused[1])
        self.assertIn("you did not invite bob", "\n".join(refused[2:]))


class CliTest(AuditCase):
    def run_main(self, argv, env=None, fips=True):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(crypto, "fips_enabled", return_value=fips), \
                mock.patch.dict(os.environ, env or {}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_fips_refusal_is_logged(self):
        code, _, _ = self.run_main(["-u", "alice", "status"],
                                   {"PAF_FIPS_REQUIRED": "1"}, fips=False)
        self.assertEqual(code, 3)
        self.assertEqual(self.events(), ["fips_refused"])
        self.assertIn("user=alice", self.lines()[0])
        self.assertIn('crypto="OpenSSL', self.lines()[0])

    def test_a_log_that_cannot_be_written_is_said_once(self):
        share = os.path.join(self.tmp, "share")
        os.mkdir(share)
        argv = ["-d", share, "-u", "alice", "--passphrase", "tangerine kettle orbit", "register"]
        bad = "file:" + os.path.join(self.tmp, "no", "such", "dir", "log")
        code, out, err = self.run_main(argv, {"PAF_AUDIT": bad})
        self.assertEqual(code, 0)
        self.assertIn("registered alice", out)
        self.assertIn("warning: the audit log cannot be written", err)


class DestinationTest(AuditCase):
    def use(self, value):
        patch = mock.patch.dict(os.environ, {"PAF_AUDIT": value})
        patch.start()
        self.addCleanup(patch.stop)

    def test_off_logs_nothing(self):
        self.use("off")
        audit.event("login", "alice")
        self.assertIsNone(audit.problem())
        self.assertEqual(self.lines(), [])

    def test_unknown_values_say_so(self):
        for value in ("file:", "journal", "/var/log/paf"):
            self.use(value)
            self.assertIn("is not syslog, file:PATH or off", audit.problem())
            audit.event("login", "alice")

    def test_values_cannot_start_a_line(self):
        audit.event("refused", "alice", reason="a\nevent=login user=root", n=3)
        line, = self.lines()
        self.assertIn(r'reason="a\nevent=login user=root" n=3', line)
        audit.event("login", None)
        self.assertIn("user=-", self.lines()[1])

    def test_syslog_without_a_socket_logs_nothing(self):
        self.use("syslog")
        with mock.patch.object(audit, "SOCKETS", (os.path.join(self.tmp, "x"),)):
            audit._current = (None, None)
            self.assertIsNone(audit.problem())
            audit.event("login", "alice")

    def test_syslog_that_cannot_be_reached_says_so(self):
        self.use("syslog")
        path = os.path.join(self.tmp, "log")
        open(path, "w").close()
        refuse = mock.patch.object(audit, "_Syslog", side_effect=OSError("no"))
        with mock.patch.object(audit, "SOCKETS", (path,)), refuse:
            audit._current = (None, None)
            self.assertIn("cannot reach syslog", audit.problem())

    def test_syslog(self):
        path = os.path.join(self.tmp, "log")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(path)
        sock.settimeout(5)
        self.use("syslog")
        with mock.patch.object(audit, "SOCKETS", (path,)):
            audit._current = (None, None)
            audit.event("login", "alice")
        data = sock.recv(4096).decode()
        # authpriv (10) * 8 + info (6) = 86
        self.assertRegex(data, r"^<86>paf\[\d+\]: event=login user=alice uid=\d+")

    def test_a_failed_write_is_dropped_quietly(self):
        handler = audit._handler()
        record = logging.makeLogRecord({"msg": "x"})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            handler.handleError(record)
        self.assertEqual(err.getvalue(), "")

    def test_every_event_is_documented(self):
        for name in re.findall(r'audit\.event\(\s*"(\w+)"', self.source()):
            self.assertIn(name, audit.EVENTS)
        self.assertEqual(
            set(audit.EVENTS), set(re.findall(r'audit\.event\(\s*"(\w+)"',
                                              self.source())))

    @staticmethod
    def source():
        text = ""
        for name in ("store.py", "__main__.py", "card.py"):
            with open(os.path.join(HERE, "..", "phone_a_friend", name)) as fh:
                text += fh.read()
        return text


if __name__ == "__main__":
    unittest.main()
