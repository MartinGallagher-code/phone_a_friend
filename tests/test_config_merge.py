# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Two devices of one user share one config.enc: a save merges what the
other saved instead of writing over it (PAF-027)."""

import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phone_a_friend import crypto, store  # noqa: E402
from phone_a_friend.store import SharedDir, Session, _GONE, _merge  # noqa: E402


class MergeTest(unittest.TestCase):
    """The merge itself."""

    def test_one_side_changed(self):
        self.assertEqual(_merge(1, 1, 2), 2)
        self.assertEqual(_merge(1, 2, 1), 2)
        self.assertEqual(_merge(1, 2, 2), 2)
        self.assertIs(_merge(1, 1, _GONE), _GONE)  # removed there
        self.assertIs(_merge(_GONE, _GONE, _GONE), _GONE)
        self.assertEqual(_merge(_GONE, "x", _GONE), "x")  # added here
        self.assertEqual(_merge(_GONE, _GONE, "y"), "y")  # added there

    def test_a_removal_wins_over_a_change(self):
        self.assertIs(_merge("k", "k2", _GONE), _GONE)
        self.assertIs(_merge("k", _GONE, "k2"), _GONE)
        self.assertEqual(_merge({"a": 1, "b": 1}, {"a": 2}, {"a": 1, "b": 2}), {"a": 2})

    def test_dicts_merge_key_by_key(self):
        self.assertEqual(
            _merge({"a": 1}, {"a": 1, "b": 2}, {"a": 1, "c": 3}),
            {"a": 1, "b": 2, "c": 3})
        self.assertEqual(_merge(_GONE, {"a": 1}, {"b": 2}), {"a": 1, "b": 2})
        self.assertEqual(_merge({"x": {"a": 1}}, {"x": {"a": 1, "b": 2}},
                                {"x": {"a": 3}}), {"x": {"a": 3, "b": 2}})

    def test_lists_merge_as_sets(self):
        self.assertEqual(_merge([1, 2], [1, 2, 3], [2, 4]), [2, 3, 4])
        self.assertEqual(_merge(_GONE, [{"to": "a"}], [{"to": "b"}, {"to": "a"}]),
                         [{"to": "a"}, {"to": "b"}])

    def test_numbers_take_the_larger_anything_else_is_mine(self):
        self.assertEqual(_merge(1.0, 5.0, 3.0), 5.0)
        self.assertEqual(_merge(1.0, 2.0, 7), 7)
        self.assertEqual(_merge("a", "b", "c"), "b")
        self.assertIs(_merge(None, True, False), True)  # a bool is not a number
        self.assertEqual(_merge(1, "b", 3), "b")

    def test_assign_in_place(self):
        held = {"g": {"key": "k0", "old_keys": ["x"]}, "gone": {}}
        group, keys = held["g"], held["g"]["old_keys"]
        store._assign(held, {"g": {"key": "k1", "old_keys": ["x", "k0"]}, "new": [1]})
        self.assertIs(held["g"], group)
        self.assertIs(held["g"]["old_keys"], keys)
        self.assertEqual(held, {"g": {"key": "k1", "old_keys": ["x", "k0"]}, "new": [1]})
        store._assign(held, held)  # nothing to do
        store._assign(held, {"g": 5})  # a dict that became something else
        self.assertEqual(held, {"g": 5})


class DevicesCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        env = mock.patch.dict(os.environ, {"PAF_AUDIT": "off"})
        env.start()
        self.addCleanup(env.stop)
        os.mkdir(os.path.join(tmp, "share"))
        self.shared = SharedDir(os.path.join(tmp, "share"))
        Session.register(self.shared, "alice", "pw")
        self.bob = Session.register(self.shared, "bob", "pw")
        self.carol = Session.register(self.shared, "carol", "pw")
        # alice's laptop and desktop, both signed in
        self.laptop = Session.login(self.shared, "alice", "pw")
        self.desktop = Session.login(self.shared, "alice", "pw")

    def befriend(self, device, other):
        device.invite_contact(other.name)
        (fname, payload), = other.list_invites()
        other.accept_invite(fname, payload)
        device.process_replies()

    def fresh(self):
        return Session.login(self.shared, "alice", "pw").config


class DevicesTest(DevicesCase):
    def test_a_contact_and_a_group_from_two_devices_both_survive(self):
        self.befriend(self.laptop, self.bob)
        gid = self.desktop.create_group("ops")  # the desktop never saw bob
        config = self.fresh()
        self.assertIn("bob", config["contacts"])
        self.assertIn(gid, config["groups"])
        # the desktop, which saved last, now holds both
        self.assertIn("bob", self.desktop.config["contacts"])

    def test_the_merge_reaches_the_device_on_its_next_save(self):
        self.befriend(self.laptop, self.bob)
        self.desktop.set_share_presence(False)
        self.assertIn("bob", self.desktop.config["contacts"])
        self.laptop.set_share_presence(True)  # a later change of the same field
        self.assertTrue(self.fresh()["share_presence"])
        self.assertIn("bob", self.laptop.config["contacts"])

    def test_an_unfriended_contact_stays_unfriended(self):
        self.befriend(self.laptop, self.bob)
        self.desktop.save_config()  # the desktop picks up bob
        self.laptop.remove_contact("bob")
        self.desktop.config["last_read"]["dm:x"] = 1.0
        self.desktop.save_config()  # still holding bob
        self.assertNotIn("bob", self.fresh()["contacts"])
        self.assertNotIn("bob", self.desktop.config["contacts"])

    def test_read_markers_keep_the_later(self):
        self.laptop.config["last_read"]["k"] = 10.0
        self.laptop.save_config()
        self.desktop.config["last_read"]["k"] = 5.0
        self.desktop.save_config()
        self.assertEqual(self.fresh()["last_read"]["k"], 10.0)

    def test_a_group_both_devices_rekeyed_keeps_one_key_and_both_readable(self):
        gid = self.laptop.create_group("ops")
        self.desktop.save_config()
        k0 = self.desktop.config["groups"][gid]["key"]
        k1, k2 = (crypto.b64e(crypto.new_symmetric_key()) for _ in range(2))
        for device, key in ((self.laptop, k1), (self.desktop, k2)):
            group = device.config["groups"][gid]
            group.update(key=key, epoch=1, old_keys=[k0])
            device.save_config()
        group = self.fresh()["groups"][gid]
        self.assertEqual(group["key"], max(k1, k2))
        self.assertEqual(group["epoch"], 1)
        self.assertEqual(sorted(group["old_keys"]), sorted([min(k1, k2), k0]))
        # a later epoch wins whatever its key
        k3 = crypto.b64e(crypto.new_symmetric_key())
        self.laptop.config["groups"][gid].update(key=k3, epoch=5)
        self.desktop.config["groups"][gid].update(key="0" + k3[1:], epoch=2)
        self.desktop.save_config()
        self.laptop.save_config()
        self.assertEqual(self.fresh()["groups"][gid]["key"], k3)

    def test_saves_at_once_lose_nothing(self):
        errors = []

        def work(device, prefix):
            try:
                for i in range(15):
                    device.config["last_read"][f"{prefix}{i}"] = float(i)
                    device.save_config()
            except Exception as exc:  # reported below
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(d, p))
                   for d, p in ((self.laptop, "l"), (self.desktop, "d"))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        read = self.fresh()["last_read"]
        self.assertEqual({k for k in read if k[0] in "ld"},
                         {f"{p}{i}" for p in "ld" for i in range(15)})

    def test_without_a_lock_it_still_saves(self):
        with mock.patch.object(store.fcntl, "flock", side_effect=OSError("no locks")):
            self.laptop.config["last_read"]["x"] = 1.0
            self.laptop.save_config()
        self.assertEqual(self.fresh()["last_read"]["x"], 1.0)
        with mock.patch.object(store.os, "open", side_effect=OSError("read-only")), \
                mock.patch.object(store, "_atomic_write"), \
                mock.patch.object(store.os, "stat", return_value=os.stat(
                    self.shared.config_path("alice"))):
            self.laptop.save_config()  # no lock file can be made either

    def test_the_lock_file_is_private(self):
        self.laptop.save_config()
        st = os.stat(os.path.join(self.shared.user_dir("alice"), "config.lock"))
        self.assertEqual(st.st_mode & 0o777, 0o600)


class OnDiskTest(DevicesCase):
    """When the config on disk is not one to merge."""

    def path(self):
        return self.shared.config_path("alice")

    def theirs(self):
        self.laptop._cfg_seen = None
        return self.laptop._config_on_disk(self.path())

    def rewrite(self, **changes):
        with open(self.path()) as fh:
            wrapper = json.load(fh)
        wrapper.update(changes)
        with open(self.path(), "w") as fh:
            json.dump(wrapper, fh)

    def test_unchanged_since_it_was_written_is_not_read(self):
        self.laptop.save_config()
        with mock.patch("builtins.open", side_effect=AssertionError("read")):
            self.assertIsNone(self.laptop._config_on_disk(self.path()))

    def test_readable(self):
        self.assertEqual(self.theirs()["name"], "alice")

    def test_missing(self):
        os.unlink(self.path())
        self.assertIsNone(self.theirs())

    def test_not_one_this_session_opens(self):
        for changes in ({"v": None}, {"v": 9},
                        {"blob": crypto.b64e(b"y" * 40)}, {"blob": "!"}):
            with self.subTest(changes=changes):
                self.desktop.save_config()
                self.rewrite(**changes)
                self.assertIsNone(self.theirs())
        with open(self.path(), "w") as fh:
            fh.write("[1]")
        self.assertIsNone(self.theirs())

    def test_locked_with_another_key_is_not_written_over(self):
        # another log-in added or removed a smart card (PAF-022)
        self.rewrite(salt=crypto.b64e(b"x" * 16))
        with self.assertRaisesRegex(store.StoreError, "log in again"):
            self.theirs()

    def test_a_blob_that_is_not_a_config(self):
        blob = crypto.sym_encrypt(self.laptop._cfg_key, b"[1, 2]", b"paf-config")
        self.rewrite(blob=crypto.b64e(blob))
        self.assertIsNone(self.theirs())

    def test_an_older_config_gets_the_fields_it_lacks(self):
        blob = crypto.sym_encrypt(self.laptop._cfg_key, json.dumps(
            {"name": "alice", "contacts": {}}).encode(), b"paf-config")
        self.rewrite(blob=crypto.b64e(blob))
        theirs = self.theirs()
        self.assertEqual(theirs["verified"], {})
        self.assertEqual(theirs["signing_seen"], {})


if __name__ == "__main__":
    unittest.main()
