# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Forward secrecy for direct messages (PAF-026): opt-in week keys, a
history that outlives them, and nothing a 2.x client cannot read unless
both users turned it on."""

import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phone_a_friend import __main__ as cli  # noqa: E402
from phone_a_friend import audit, crypto, store  # noqa: E402
from phone_a_friend.store import SharedDir, Session, StoreError  # noqa: E402

T0 = 1_800_000_000.0  # a Thursday in 2027
WEEK = store.WEEK


def read_json(path):
    with open(path) as fh:
        return json.load(fh)


class Clock:
    def __init__(self, case):
        self.now = T0
        patch = mock.patch.object(store, "_clock", lambda: self.now)
        patch.start()
        case.addCleanup(patch.stop)

    def weeks(self, n):
        self.now += n * WEEK


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = os.path.join(self.tmp, "audit.log")
        env = mock.patch.dict(os.environ, {"PAF_AUDIT": "file:" + self.log})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(audit._handler)
        fast = mock.patch.object(crypto, "PBKDF2_ITERATIONS", 1000)
        fast.start()
        self.addCleanup(fast.stop)
        self.clock = Clock(self)
        os.mkdir(os.path.join(self.tmp, "share"))
        self.shared = SharedDir(os.path.join(self.tmp, "share"))
        self.alice = Session.register(self.shared, "alice", "pw-a")
        self.bob = Session.register(self.shared, "bob", "pw-b")
        self.alice.invite_contact("bob")
        (fname, payload), = self.bob.list_invites()
        self.bob.accept_invite(fname, payload)
        self.alice.process_replies()

    def login(self, name):
        return Session.login(self.shared, name, "pw-" + name[0])

    def files(self, s, peer):
        directory = s.dm_directory(peer)
        out = {}
        for f in sorted(os.listdir(directory)):
            with open(os.path.join(directory, f)) as fh:
                out[f] = json.load(fh)
        return out

    def texts(self, s, peer):
        msgs = s.load_messages("dm", peer, s.list_message_files("dm", peer))
        return [m["text"] for _, m in sorted(msgs.items())]

    def audit_text(self):
        handler = audit._handler()
        if handler is not None:
            handler.flush()
        with open(self.log, encoding="utf-8") as fh:
            return fh.read()

    def both_on(self):
        self.alice.set_forward_secrecy(True)
        self.bob.set_forward_secrecy(True)


class OptInTest(Case):
    def test_off_by_default(self):
        self.assertFalse(self.alice.forward_secrecy)
        self.assertFalse(self.alice.forward_secret("bob"))
        self.alice.send_message("dm", "bob", "hi")
        (wrapper,) = self.files(self.alice, "bob").values()
        self.assertEqual(wrapper["v"], crypto.FORMAT)
        self.assertFalse(os.path.exists(self.shared.epochs_path("alice")))
        self.assertEqual(self.alice._history_names("dm", "bob"), [])

    def test_one_side_on_is_not_enough(self):
        self.alice.set_forward_secrecy(True)
        self.assertFalse(self.alice.forward_secret("bob"))
        self.alice.send_message("dm", "bob", "hi")
        self.bob.send_message("dm", "alice", "hey")
        self.assertEqual({w["v"] for w in self.files(self.alice, "bob").values()},
                         {crypto.FORMAT})
        self.assertEqual(self.texts(self.bob, "alice"), ["hi", "hey"])

    def test_both_on(self):
        self.both_on()
        self.assertTrue(self.alice.forward_secret("bob"))
        doc = read_json(self.shared.epochs_path("alice"))
        now = store._week()
        self.assertEqual(sorted(map(int, doc["keys"])), list(range(now, now + 8)))
        self.alice.send_message("dm", "bob", "secret")
        (wrapper,) = self.files(self.alice, "bob").values()
        self.assertEqual(wrapper["v"], store.FS_FORMAT)
        self.assertEqual(wrapper["weeks"], [now, now])
        self.assertNotIn("from", json.dumps(wrapper))
        self.assertEqual(self.texts(self.bob, "alice"), ["secret"])
        self.assertEqual(self.texts(self.alice, "bob"), ["secret"])
        hist = self.shared.history_dir("alice")
        self.assertEqual(stat.S_IMODE(os.stat(hist).st_mode), 0o700)
        self.assertEqual(len(self.alice._history_names("dm", "bob")), 1)
        self.assertEqual(len(self.bob._history_names("dm", "alice")), 1)  # kept on read
        self.assertIn("event=forward_secrecy", self.audit_text())

    def test_a_2x_contact_or_a_forged_epochs_file(self):
        self.alice.set_forward_secrecy(True)
        path = self.shared.epochs_path("bob")
        self.bob.set_forward_secrecy(True)
        good = json.dumps(read_json(path))
        for bad in (dict(json.loads(good), name="eve"),
                    dict(json.loads(good), sig=crypto.b64e(b"x" * 64)),
                    "[1]"):
            with self.subTest(bad=bad):
                with open(path, "w") as fh:
                    fh.write(json.dumps(bad))
                self.alice._epochs_seen.clear()
                self.assertFalse(self.alice.forward_secret("bob"))
        doc = json.loads(good)
        doc["keys"] = {"1": crypto.b64e(b"\4" + b"\0" * 64)}  # not a point
        doc["sig"] = crypto.b64e(crypto.sign(self.bob.sign_priv, store._epochs_sig_data(doc)))
        with open(path, "w") as fh:
            json.dump(doc, fh)
        self.assertFalse(self.alice.forward_secret("bob"))
        os.unlink(path)
        self.assertFalse(self.alice.forward_secret("bob"))

    def test_turning_it_off(self):
        self.both_on()
        self.alice.send_message("dm", "bob", "before")
        self.bob.set_forward_secrecy(False)
        doc = read_json(self.shared.epochs_path("bob"))
        self.assertEqual(doc["keys"], {})
        self.assertEqual(len(doc["retired"]), 8)
        self.alice.send_message("dm", "bob", "after")
        self.assertEqual([w["v"] for w in self.files(self.alice, "bob").values()],
                         [store.FS_FORMAT, crypto.FORMAT])
        bob = self.login("bob")  # a fresh device: no history read yet
        shutil.rmtree(self.shared.history_dir("bob"), True)
        self.assertEqual(self.texts(bob, "alice"), ["before", "after"])


class ForgettingTest(Case):
    def test_week_keys_go_and_the_history_stays(self):
        self.both_on()
        self.alice.send_message("dm", "bob", "old news")
        sent = self.files(self.alice, "bob")
        self.clock.weeks(3)
        bob = self.login("bob")  # keeps what it reads, then deletes week 0
        self.assertNotIn(str(store._week(T0)), bob.config["epochs"])
        self.assertIn("event=epoch_keys_deleted", self.audit_text())
        self.assertEqual(self.texts(bob, "alice"), ["old news"])
        alice = self.login("alice")
        self.assertEqual(self.texts(alice, "bob"), ["old news"])
        # the point: without the history, nothing bob still holds opens it
        shutil.rmtree(self.shared.history_dir("bob"), True)
        self.assertEqual(self.texts(self.login("bob"), "alice"), [])
        self.assertEqual(self.files(alice, "bob"), sent)  # the file is still there
        # the public halves stay published, for contacts still to read
        doc = read_json(self.shared.epochs_path("alice"))
        self.assertIn(str(store._week(T0)), doc["retired"])
        self.clock.weeks(60)
        self.login("alice")
        doc = read_json(self.shared.epochs_path("alice"))
        self.assertNotIn(str(store._week(T0)), doc["retired"])

    def test_a_contact_away_for_ten_weeks(self):
        self.both_on()
        last = store._week() + 7
        self.clock.weeks(10)
        alice = self.login("alice")
        alice.send_message("dm", "bob", "where are you")
        (wrapper,) = self.files(alice, "bob").values()
        self.assertEqual(wrapper["weeks"], [store._week(), last])
        bob = self.login("bob")  # deletes week `last` only after keeping it
        self.assertEqual(self.texts(bob, "alice"), ["where are you"])

    def test_a_message_dated_before_every_key_they_publish(self):
        self.both_on()
        doc = read_json(self.shared.epochs_path("bob"))
        first = min(map(int, doc["keys"]))
        self.clock.weeks(-2)
        with mock.patch.object(self.alice, "_epoch_priv",
                               return_value=crypto.generate_private_key()):
            weeks, _ = self.alice._fs_send("bob", b"k" * 32)
        self.assertEqual(weeks[1], first)

    def test_no_key_for_this_week(self):
        self.both_on()
        with mock.patch.object(self.alice, "_epoch_priv", return_value=None):
            self.alice.send_message("dm", "bob", "plain")
        (wrapper,) = self.files(self.alice, "bob").values()
        self.assertEqual(wrapper["v"], crypto.FORMAT)

    def test_two_devices(self):
        self.both_on()
        desktop = self.login("alice")
        self.clock.weeks(1)
        laptop = self.login("alice")  # makes week +8, which desktop lacks
        self.clock.weeks(7)
        self.bob.config["epochs"].clear()  # bob: also on, new keys
        self.bob.set_forward_secrecy(True)
        laptop.send_message("dm", "bob", "from the laptop")
        self.assertEqual(self.texts(self.bob, "alice"), ["from the laptop"])
        shutil.rmtree(self.shared.history_dir("alice"))
        desktop._refreshed_at = 0
        self.assertEqual(self.texts(desktop, "bob"), ["from the laptop"])
        # a key that no device has: config.enc is read again at most a minute
        self.assertIsNone(desktop._epoch_priv(1))
        with mock.patch.object(desktop, "save_config") as save:
            self.assertIsNone(desktop._epoch_priv(2))
        save.assert_not_called()

    def test_refresh_when_off(self):
        desktop = self.login("bob")  # before bob had any week keys
        self.both_on()  # on bob's other device
        self.alice.send_message("dm", "bob", "x")
        self.assertFalse(desktop.forward_secrecy)
        self.assertEqual(self.texts(desktop, "alice"), ["x"])  # merged from disk


class HistoryTest(Case):
    def test_a_broken_history_entry_falls_back_to_the_message(self):
        self.both_on()
        self.alice.send_message("dm", "bob", "x")
        directory = self.alice._history_place("dm", "bob", False)[0]
        (fname,) = os.listdir(directory)
        with open(os.path.join(directory, fname), "w") as fh:
            fh.write("{}")
        self.assertEqual(self.texts(self.alice, "bob"), ["x"])
        blob = crypto.sym_encrypt(self.alice._history_key(False), b"[1]",
                                  self.alice._history_place("dm", "bob", False)[2]
                                  + fname.encode())
        with open(os.path.join(directory, fname), "wb") as fh:
            fh.write(store._wrap("blob", blob))
        self.assertIsNone(self.alice._history_msg("dm", "bob", fname))

    def test_kept_once(self):
        self.both_on()
        self.alice.send_message("dm", "bob", "x")
        (fname,) = self.alice._history_names("dm", "bob")
        with mock.patch.object(store, "_atomic_write") as write:
            self.alice._keep("dm", "bob", fname, {"text": "y"})
        write.assert_not_called()

    def test_unreadable_history_dir(self):
        self.both_on()
        self.alice._history_key(True)
        with mock.patch.object(store.os, "listdir", side_effect=PermissionError):
            self.assertEqual(self.alice._history_names("dm", "bob"), [])

    def test_a_message_no_week_key_opens(self):
        self.both_on()
        self.alice.send_message("dm", "bob", "x")
        path, wrapper = next(iter(self.files(self.alice, "bob").items()))
        full = os.path.join(self.alice.dm_directory("bob"), path)
        for weeks in ([store._week(), store._week() + 1], [0, 0]):
            wrapper["weeks"] = weeks
            with open(full, "w") as fh:
                json.dump(wrapper, fh)
            bob = self.login("bob")
            shutil.rmtree(self.shared.history_dir("bob"), True)
            self.assertEqual(self.texts(bob, "alice"), [])

    def test_a_format_from_the_future_is_skipped(self):
        self.both_on()
        self.alice.send_message("dm", "bob", "x")
        path, wrapper = next(iter(self.files(self.alice, "bob").items()))
        wrapper["v"] = 9
        with open(os.path.join(self.alice.dm_directory("bob"), path), "w") as fh:
            json.dump(wrapper, fh)
        self.assertEqual(self.texts(self.bob, "alice"), [])

    def test_keep_history_skips_a_chat_it_cannot_read(self):
        self.both_on()
        with mock.patch.object(self.alice, "load_messages", side_effect=StoreError("x")):
            self.alice._keep_history()


class WindowTest(unittest.TestCase):
    def test_override(self):
        for value, weeks in (("", 2), ("1", 1), ("52", 52), ("0", 2),
                             ("53", 2), ("two", 2)):
            with self.subTest(value=value), \
                    mock.patch.dict(os.environ, {"PAF_FS_KEEP_WEEKS": value}):
                self.assertEqual(store._keep_weeks(), weeks)


class GroupTest(Case):
    def setUp(self):
        super().setUp()
        self.carol = Session.register(self.shared, "carol", "pw-c")
        self.gid = self.alice.create_group("g")
        for s in (self.bob, self.carol):
            self.alice.invite_group(self.gid, s.name)
            (fname, payload), = s.list_invites()
            s.accept_invite(fname, payload)
        self.alice.process_replies()

    def read(self, s):
        files = s.list_message_files("grp", self.gid)
        return sorted(m["text"] for m in s.load_messages("grp", self.gid, files).values())

    def test_weekly_key_and_forgetting(self):
        self.both_on()
        first = self.alice.config["groups"][self.gid]["key"]
        self.bob.send_message("grp", self.gid, "week one")
        self.clock.weeks(1)
        alice = self.login("alice")  # owner: a week-old key changes
        self.assertNotEqual(alice.config["groups"][self.gid]["key"], first)
        self.assertIn("reason=weekly", self.audit_text())
        bob = self.login("bob")
        bob.process_replies()
        self.assertEqual(self.read(bob), ["week one"])
        bob.send_message("grp", self.gid, "week two")
        self.clock.weeks(3)
        bob = self.login("bob")  # keeps, then deletes the first key
        group = bob.config["groups"][self.gid]
        self.assertNotIn(first, group.get("old_keys", []))
        self.assertEqual(len(group["forgotten"]), 1)
        self.assertIn("event=group_keys_deleted", self.audit_text())
        self.assertEqual(self.read(bob), ["week one", "week two"])
        shutil.rmtree(self.shared.history_dir("bob"))
        self.assertNotIn("week one", self.read(self.login("bob")))
        # carol, still on the first key, sends it back: it is not taken
        bob = self.login("bob")
        group = bob.config["groups"][self.gid]
        payload = {"group_id": self.gid, "from": "carol", "group_key": group["key"],
                   "epoch": group["epoch"], "old_keys": [first]}
        bob._take_rekey(payload)
        self.assertNotIn(first, group["old_keys"])

    def test_only_the_owner_changes_the_key(self):
        self.both_on()
        key = self.bob.config["groups"][self.gid]["key"]
        self.clock.weeks(1)
        bob = self.login("bob")
        self.assertEqual(bob.config["groups"][self.gid]["key"], key)

    def test_a_key_that_cannot_change_waits_a_week(self):
        self.both_on()
        self.clock.weeks(1)
        with mock.patch.object(Session, "_rotation_blocker", return_value="old paf"):
            alice = self.login("alice")
        self.assertIn("event=group_key_kept", self.audit_text())
        self.assertEqual(alice.config["groups"][self.gid]["keyed_at"], self.clock.now)

    def test_an_older_group_and_a_deleted_one(self):
        self.both_on()
        del self.alice.config["groups"][self.gid]["keyed_at"]
        other = self.alice.create_group("h")
        self.alice.delete_group(other)
        self.alice._tend_groups()
        self.assertEqual(self.alice.config["groups"][self.gid]["keyed_at"], self.clock.now)
        self.assertNotIn("retired", self.alice.config["groups"][other])

    def test_old_keys_from_before_get_their_clock_started(self):
        self.both_on()
        self.clock.weeks(1)
        alice = self.login("alice")
        group = alice.config["groups"][self.gid]
        group["retired"] = {}  # as a paf before 2.11 left it
        alice._tend_groups()
        self.assertEqual(set(group["retired"]), set(group["old_keys"]))

    def test_off_changes_nothing(self):
        key = self.alice.config["groups"][self.gid]["key"]
        self.clock.weeks(5)
        self.assertEqual(self.login("alice").config["groups"][self.gid]["key"], key)


class CliTest(Case):
    def run_cli(self, user, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["-d", self.shared.root, "-u", user, "--passphrase",
                      "pw-" + user[0]] + list(argv))
        return out.getvalue()

    def test_forward_secrecy_command(self):
        os.environ["PAF_FIPS_WARNING"] = "0"
        out = self.run_cli("alice", "forward-secrecy")
        self.assertIn("forward secrecy: off", out)
        self.assertIn("bob: not forward secret\n", out)
        out = self.run_cli("alice", "forward-secrecy", "on")
        self.assertIn("forward secrecy: on", out)
        self.assertIn("must run paf 2.11", out)
        self.assertIn("bob has not turned it on", out)
        self.run_cli("bob", "forward-secrecy", "on")
        out = self.run_cli("alice", "forward-secrecy")
        self.assertIn("bob: forward secret", out)
        self.assertIn("(unread: 0)  forward secret", self.run_cli("alice", "status"))
        self.alice.create_group("club")
        self.assertIn("groups you own, whose key changes weekly: #club",
                      self.run_cli("alice", "forward-secrecy"))
        self.assertIn("forward secrecy: off", self.run_cli("alice", "forward-secrecy", "off"))


if __name__ == "__main__":
    unittest.main()
