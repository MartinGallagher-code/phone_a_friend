# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""A group's key changes when a member is removed or leaves (PAF-024): the
member who is gone cannot read what is written next, and those who stay
can still read everything."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from phone_a_friend import crypto, store  # noqa: E402
from phone_a_friend.store import SharedDir, Session, StoreError  # noqa: E402

B64 = crypto.b64e


class RekeyCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        env = mock.patch.dict(os.environ, {"PAF_AUDIT": "off"})
        env.start()
        self.addCleanup(env.stop)
        os.mkdir(os.path.join(tmp, "share"))
        self.shared = SharedDir(os.path.join(tmp, "share"))
        self.s = {n: Session.register(self.shared, n, "pw")
                  for n in ("alice", "bob", "carol")}

    def group(self, *members):
        """alice's group, with ``members`` invited and in."""
        a = self.s["alice"]
        gid = a.create_group("g")
        for name in members:
            a.invite_group(gid, name)
            (fname, payload), = self.s[name].list_invites()
            self.s[name].accept_invite(fname, payload)
        a.process_replies()
        return gid

    def read(self, name, gid):
        s = self.s[name]
        files = s.list_message_files("grp", gid)
        return sorted(m["text"] for m in s.load_messages("grp", gid, files).values())

    def key(self, name, gid):
        return self.s[name].config["groups"][gid]["key"]


class RemovalTest(RekeyCase):
    def test_removed_member_cannot_read_what_comes_next(self):
        gid = self.group("bob", "carol")
        a, b, c = self.s["alice"], self.s["bob"], self.s["carol"]
        self.assertEqual(a.group_roster(gid), ["bob", "carol"])
        a.send_message("grp", gid, "before")
        old = self.key("alice", gid)
        bob_keeps = dict(b.config["groups"][gid])  # what a hostile bob keeps
        note = a.remove_group_member(gid, "bob")
        self.assertEqual(note, "removed bob from #g: new group key sent to carol")
        self.assertNotEqual(self.key("alice", gid), old)
        self.assertEqual(c.process_replies(), ["alice changed the key of #g"])
        self.assertEqual(self.key("carol", gid), self.key("alice", gid))
        c.send_message("grp", gid, "after")
        self.assertEqual(self.read("alice", gid), ["after", "before"])
        self.assertEqual(self.read("carol", gid), ["after", "before"])
        # bob's client drops the group; a bob who kept the old key reads
        # only what was sent before
        self.assertEqual(b.process_replies(), ["alice removed you from group 'g'"])
        b.config["groups"][gid] = bob_keeps
        self.assertEqual(self.read("bob", gid), ["before"])
        # the group's name, written by its owner, still opens for carol
        self.assertEqual(c.group_meta(gid)["name"], "g")
        self.assertEqual(c.group_roster(gid), ["alice"])

    def test_a_member_on_an_older_paf_keeps_the_key_unchanged(self):
        gid = self.group("bob", "carol")
        path = self.shared.identity_path("carol")
        with open(path) as fh:
            ident = json.load(fh)
        del ident["features"]
        with open(path, "w") as fh:
            json.dump(ident, fh)
        old = self.key("alice", gid)
        note = self.s["alice"].remove_group_member(gid, "bob")
        self.assertIn("the group key was not changed: carol's paf is older "
                      "than 2.4", note)
        self.assertEqual(self.key("alice", gid), old)
        # carol logs in with 2.4: her identity says so again
        Session.login(self.shared, "carol", "pw")
        with open(path) as fh:
            self.assertEqual(json.load(fh)["features"], ["group-rekey"])

    def test_alone_in_the_group(self):
        gid = self.group("bob")
        note = self.s["alice"].remove_group_member(gid, "bob")
        self.assertTrue(note.endswith("new group key sent to nobody else"))

    def test_a_re_invited_member_is_back(self):
        gid = self.group("bob", "carol")
        a, b, c = self.s["alice"], self.s["bob"], self.s["carol"]
        a.send_message("grp", gid, "before")
        a.remove_group_member(gid, "bob")
        b.process_replies()
        c.process_replies()
        a.invite_group(gid, "bob")
        (fname, payload), = b.list_invites()
        b.accept_invite(fname, payload)
        self.assertEqual(self.read("bob", gid), ["before"])  # history kept
        self.assertEqual(b.config["groups"][gid]["epoch"], 1)
        self.assertIn("bob", a.group_roster(gid))
        self.assertIn("bob", c.group_roster(gid))  # record under the new key
        # and a key change from bob is taken again
        b._rotate_group(gid, "nobody")
        self.assertEqual(c.process_replies(), ["bob changed the key of #g"])


class LeaveTest(RekeyCase):
    def test_one_member_changes_the_key_when_someone_leaves(self):
        gid = self.group("bob", "carol")
        a, b, c = self.s["alice"], self.s["bob"], self.s["carol"]
        old = self.key("alice", gid)
        self.assertEqual(c.remove_group_member(gid, "carol"), "left group #g")
        # alice comes first of those left, so she changes it; bob does not
        self.assertEqual(b.process_replies(), ["carol left #g"])
        self.assertEqual(self.key("bob", gid), old)
        notes = a.process_replies()
        self.assertEqual(notes, ["carol left #g: new group key sent to bob"])
        self.assertEqual(b.process_replies(), ["alice changed the key of #g"])
        self.assertEqual(self.key("bob", gid), self.key("alice", gid))
        self.assertNotEqual(self.key("bob", gid), old)

    def test_leave_skips_a_member_who_is_gone(self):
        gid = self.group("bob", "carol")
        shutil.rmtree(self.shared.user_dir("bob"))
        with mock.patch.object(Session, "group_roster", return_value=["alice", "bob"]):
            self.assertEqual(
                self.s["carol"].remove_group_member(gid, "carol"), "left group #g")
        self.assertEqual(self.s["alice"].process_replies()[0][:12], "carol left #")


class KeyChangeTest(RekeyCase):
    def rekey(self, sender, to, gid, **fields):
        """``sender`` drops ``to`` a group key change, signed or not."""
        s, r = self.s[sender], self.s[to]
        payload = {"type": "group_rekey", "from": sender, "group_id": gid,
                   "group_key": B64(crypto.new_symmetric_key()), "epoch": 9}
        payload.update(fields)
        signed = payload.pop("signed", True)
        if signed:
            payload = s._signed(payload, r.pub, gid)
        s._drop_sealed(self.shared.replies_dir(to), B64(r.pub), payload)
        return payload

    def test_two_changes_at_once_end_with_one_key_and_both_readable(self):
        gid = self.group("bob", "carol")
        a, b, c = self.s["alice"], self.s["bob"], self.s["carol"]
        a._rotate_group(gid, "dave")
        a.send_message("grp", gid, "from alice")
        c._rotate_group(gid, "dave")
        c.send_message("grp", gid, "from carol")
        for s in (a, b, c):
            s.process_replies()
        self.assertEqual(self.key("alice", gid), self.key("bob", gid))
        self.assertEqual(self.key("bob", gid), self.key("carol", gid))
        for name in ("alice", "bob", "carol"):
            self.assertEqual(self.read(name, gid), ["from alice", "from carol"])

    def test_an_older_change_is_kept_for_reading_only(self):
        gid = self.group("bob")
        b = self.s["bob"]
        b.config["groups"][gid]["epoch"] = 5
        current = self.key("bob", gid)
        late = self.rekey("alice", "bob", gid, epoch=2)
        b.process_replies()
        self.assertEqual(self.key("bob", gid), current)
        self.assertIn(late["group_key"], b.config["groups"][gid]["old_keys"])

    def test_a_removed_member_cannot_hand_out_a_key(self):
        gid = self.group("bob", "carol")
        a, c = self.s["alice"], self.s["carol"]
        a.remove_group_member(gid, "bob")
        c.process_replies()
        self.s["bob"].config["groups"][gid]["key"] = a.config["groups"][gid]["old_keys"][0]
        self.rekey("bob", "carol", gid, epoch=5)
        self.assertEqual(c.process_replies(), [
            "refused a group key change from bob: bob is no longer in the group"])

    def test_malformed_unsigned_and_self_removing_changes(self):
        gid = self.group("bob")
        b = self.s["bob"]
        current = self.key("bob", gid)
        self.rekey("alice", "bob", gid, epoch=0)
        self.assertEqual(b.process_replies(), [
            "refused a group key change from alice: it is malformed"])
        self.rekey("alice", "bob", gid, group_key="short")
        self.assertEqual(b.process_replies(), [
            "refused a group key change from alice: it is malformed"])
        self.rekey("alice", "bob", gid, signed=False)
        self.assertIn("ignored an unsigned group key change", b.process_replies()[0])
        self.rekey("alice", "bob", gid, removed=["bob", 7])
        self.assertEqual(b.process_replies(), [])
        self.rekey("alice", "bob", gid, removed="bob",
                   old_keys=["!!", B64(b"short"), 3, current])
        self.assertEqual(b.process_replies(), ["alice changed the key of #g"])
        self.assertEqual(b.config["groups"][gid]["old_keys"], [current])

    def test_a_change_signed_with_an_older_key_is_taken(self):
        gid = self.group("bob")
        b = self.s["bob"]
        first = self.key("bob", gid)
        b.config["groups"][gid]["key"] = B64(crypto.new_symmetric_key())
        b.config["groups"][gid]["old_keys"] = [first]
        self.rekey("alice", "bob", gid)  # signed with alice's key, bob's old one
        self.assertEqual(b.process_replies(), ["alice changed the key of #g"])
        payload = self.rekey("alice", "bob", gid)
        b.config["groups"][gid]["key"] = "not base64!"
        self.assertFalse(b._auth_ok(payload, "group_rekey"))


class HistoryTest(RekeyCase):
    def test_a_new_member_reads_from_before_the_change(self):
        gid = self.group("bob")
        a = self.s["alice"]
        a.send_message("grp", gid, "old news")
        a.remove_group_member(gid, "bob")
        a.invite_group(gid, "carol")
        c = self.s["carol"]
        (fname, payload), = c.list_invites()
        self.assertEqual(len(payload["group_old_keys"]), 1)
        c.accept_invite(fname, payload)
        self.assertEqual(self.read("carol", gid), ["old news"])

    def test_meta_that_no_key_opens(self):
        gid = self.group()
        a = self.s["alice"]
        meta_path = os.path.join(self.shared.group_dir(gid), "meta.json")
        with open(meta_path) as fh:
            meta = json.load(fh)
        meta["name_blob"] = B64(b"x" * 40)
        with open(meta_path, "w") as fh:
            json.dump(meta, fh)
        self.assertIsNone(a.group_meta(gid))
        meta["name_blob"] = "not base64!"
        with open(meta_path, "w") as fh:
            json.dump(meta, fh)
        self.assertIsNone(a.group_meta(gid))


class RosterTest(RekeyCase):
    def test_records_that_do_not_count(self):
        gid = self.group("bob")
        a = self.s["alice"]
        msgs = self.shared.group_msgs_dir(gid)
        with open(os.path.join(msgs, "junk.member"), "w") as fh:
            fh.write("not json")
        # a record naming someone else than its file's owner
        key = a._member_key(a._group_key(gid), gid)
        aad = b"paf-grp-member|" + gid.encode()
        for i, record in enumerate(({"name": "carol"}, {"name": "../x"}, {})):
            blob = crypto.sym_encrypt(key, json.dumps(record).encode(), aad)
            with open(os.path.join(msgs, f"forged{i}.member"), "w") as fh:
                fh.write(json.dumps({"v": 2, "blob": B64(blob)}))
        real = store.os.lstat

        def lstat(path, *args, **kwargs):
            st = real(path, *args, **kwargs)
            if str(path).endswith("forged0.member"):
                fields = list(st)
                fields[4] = st.st_uid + 1
                return os.stat_result(fields)
            return st

        with mock.patch.object(store.os, "lstat", lstat):
            self.assertEqual(a.group_roster(gid), ["bob"])

    def test_no_message_directory(self):
        gid = self.group()
        a = self.s["alice"]
        shutil.rmtree(self.shared.group_msgs_dir(gid))
        self.assertEqual(a.group_roster(gid), [])
        a._recorded.clear()
        with mock.patch.object(store, "_make_dir", side_effect=OSError("x")):
            a._ensure_member_record(gid)
        self.assertEqual(a._recorded, set())

    def test_a_record_is_written_once_per_key(self):
        gid = self.group()
        a = self.s["alice"]
        files = a._member_files(gid)
        a._recorded.clear()
        a.sync_groups()  # finds its record on disk
        self.assertEqual(a._member_files(gid), files)
        a._ensure_member_record("no-such-group")

    def test_unreadable_identity_blocks_a_change(self):
        a = self.s["alice"]
        os.remove(self.shared.identity_path("bob"))
        self.assertIn("bob's paf is older", a._rotation_blocker(["bob"]))

    def test_rotation_skips_a_member_who_is_gone(self):
        gid = self.group("bob", "carol")
        with mock.patch.object(Session, "_rotation_blocker", return_value=None), \
                mock.patch.object(Session, "group_roster", return_value=["bob", "carol"]):
            shutil.rmtree(self.shared.user_dir("carol"))
            note = self.s["alice"]._rotate_group(gid, "dave")
        self.assertIn("new group key sent to bob, carol", note)

    def test_a_writer_with_no_record_keeps_the_key(self):
        gid = self.group("bob", "carol")
        a, c = self.s["alice"], self.s["carol"]
        c.send_message("grp", gid, "from carol")
        # carol's paf is older than 2.4: no record of hers
        for path in a._member_files(gid):
            if a._read_member(path, gid, a._group_keys(gid))[0] == "carol":
                os.remove(path)
        old = self.key("alice", gid)
        note = a.remove_group_member(gid, "bob")
        self.assertIn("the group key was not changed: carol wrote in #g but has "
                      "no member record", note)
        self.assertEqual(self.key("alice", gid), old)
        # a name that is no registered user, or two names, read as such
        a.send_message("grp", gid, "x")
        with mock.patch.object(Session, "load_messages", return_value={
                "1": {"from": "ghost"}, "2": {"from": "carol"}, "3": {"from": 5},
                "4": {"from": "bob"}}):
            self.assertEqual(a._unlisted_writers(gid, ["alice"]), ["bob", "carol"])
        # once carol is removed, the key can change
        note = a.remove_group_member(gid, "carol")
        self.assertTrue(note.endswith("new group key sent to nobody else"), note)

    def test_key_list_and_open_any(self):
        good = B64(crypto.new_symmetric_key())
        self.assertEqual(store._key_list([good, "!!", 3]), [good])
        self.assertEqual(store._key_list("x"), [])
        keys = [crypto.new_symmetric_key() for _ in range(2)]
        blob = crypto.sym_encrypt(keys[1], b"m", b"a")
        self.assertEqual(store._open_any(keys, blob, b"a"), b"m")
        with self.assertRaises(crypto.DecryptError):
            store._open_any(keys[:1], blob, b"a")

    def test_corrupt_old_key_is_left_out(self):
        gid = self.group()
        a = self.s["alice"]
        a.config["groups"][gid]["old_keys"] = [B64(b"short"), a.config["groups"][gid]["key"]]
        self.assertEqual(len(a._group_keys(gid)), 1)
        with self.assertRaises(StoreError):
            a.config["groups"][gid]["key"] = "!!"
            a._group_keys(gid)


if __name__ == "__main__":
    unittest.main()
