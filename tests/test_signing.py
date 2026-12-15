# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Each message is signed with its sender's identity key (PAF-025): a
member who holds the group key still cannot write as another member, and a
message from a paf older than 2.5.0 is marked as unsigned."""

import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))

from phone_a_friend import __main__ as cli, crypto, store, tui  # noqa: E402
from phone_a_friend.store import SharedDir, Session, sender_label  # noqa: E402
from test_tui import FakeScreen, fake_curses  # noqa: E402


class SigningCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.log = os.path.join(tmp, "audit.log")
        env = mock.patch.dict(os.environ, {"PAF_AUDIT": "file:" + self.log})
        env.start()
        self.addCleanup(env.stop)
        os.mkdir(os.path.join(tmp, "share"))
        self.root = os.path.join(tmp, "share")
        self.shared = SharedDir(self.root)
        self.s = {n: Session.register(self.shared, n, "pw")
                  for n in ("alice", "bob", "carol")}

    def group(self):
        """alice's group #g, with bob and carol in it."""
        a = self.s["alice"]
        gid = a.create_group("g")
        for name in ("bob", "carol"):
            a.invite_group(gid, name)
            (fname, payload), = self.s[name].list_invites()
            self.s[name].accept_invite(fname, payload)
        a.process_replies()
        return gid

    def pair(self, x, y):
        """x and y, keys exchanged."""
        self.s[x].invite_contact(y)
        (fname, payload), = self.s[y].list_invites()
        self.s[y].accept_invite(fname, payload)
        self.s[x].process_replies()

    def write(self, writer, kind, target, msg, fname=None, sign_as=None):
        """Write ``msg`` into a conversation as ``writer`` would, with the
        conversation's key: signed by ``sign_as``'s key if one is named."""
        s = self.s[writer]
        directory, key, aad = s._conv(kind, target)
        fname = fname or store._msg_filename()
        if sign_as is not None:
            data = store._message_sig_data(aad, fname, msg)
            msg = dict(msg, sig=crypto.b64e(crypto.sign(self.s[sign_as].sign_priv, data)))
        os.makedirs(directory, exist_ok=True)
        blob = crypto.sym_encrypt(key, json.dumps(msg).encode(), aad)
        with open(os.path.join(directory, fname), "wb") as fh:
            fh.write(store._wrap("blob", blob))
        return fname

    def load(self, reader, kind, target):
        s = self.s[reader]
        files = s.list_message_files(kind, target)
        msgs = s.load_messages(kind, target, files)
        return [msgs[f] for f in files if f in msgs]

    def audit(self):
        try:
            with open(self.log) as fh:
                return [line for line in fh if "event=message_refused" in line]
        except FileNotFoundError:
            return []


class SignedTest(SigningCase):
    def test_messages_are_signed_and_checked(self):
        gid = self.group()
        sent = self.s["alice"].send_message("grp", gid, "hello")
        self.assertEqual(sent["auth"], "signed")
        self.s["bob"].send_message("grp", gid, "hi")
        for reader in ("alice", "bob", "carol"):
            got = self.load(reader, "grp", gid)
            self.assertEqual(
                [(m["from"], m["text"], m["auth"]) for m in got],
                [("alice", "hello", "signed"), ("bob", "hi", "signed")],
            )
            self.assertEqual([sender_label(m) for m in got], ["alice", "bob"])
        self.assertEqual(self.audit(), [])

    def test_dm_messages_are_signed_both_ways(self):
        self.pair("alice", "bob")
        self.s["alice"].send_message("dm", "bob", "one")
        self.s["bob"].send_message("dm", "alice", "two")
        for reader, peer in (("alice", "bob"), ("bob", "alice")):
            got = self.load(reader, "dm", peer)
            self.assertEqual([m["auth"] for m in got], ["signed", "signed"])

    def test_a_member_cannot_write_as_another(self):
        gid = self.group()
        # bob holds the group key, so he can write a message that opens;
        # he signs it with his own key, as he has no other
        self.write("bob", "grp", gid, {"from": "alice", "ts": 1.0, "text": "pay bob"},
                   sign_as="bob")
        for reader in ("alice", "carol"):
            (m,) = self.load(reader, "grp", gid)
            self.assertEqual(m["auth"], "refused")
            self.assertNotIn("from", m)
            self.assertEqual(sender_label(m), "?")
            self.assertEqual(
                m["text"],
                "[refused a message claiming to be from alice: "
                "it is not signed by alice's signing key]",
            )
            self.assertNotIn("pay bob", m["text"])
        # each reader logs the refusal once, however often it is loaded
        self.load("carol", "grp", gid)
        lines = self.audit()
        self.assertEqual(len(lines), 2)
        self.assertIn("user=carol", lines[1])
        self.assertIn("peer=alice", lines[1])
        self.assertIn(f"group={gid}", lines[1])

    def test_a_changed_message_is_refused(self):
        gid = self.group()
        self.s["alice"].send_message("grp", gid, "meet at 10")
        (fname,) = self.s["bob"].list_message_files("grp", gid)
        directory, key, aad = self.s["bob"]._conv("grp", gid)
        path = os.path.join(directory, fname)
        with open(path, "rb") as fh:
            blob = crypto.b64d(json.loads(fh.read())["blob"])
        msg = json.loads(crypto.sym_decrypt(key, blob, aad))
        # bob keeps alice's signature but changes the text
        self.write("bob", "grp", gid, dict(msg, text="meet at 11"), fname=fname)
        (m,) = self.load("carol", "grp", gid)
        self.assertEqual(m["auth"], "refused")
        self.assertEqual(m["ts"], msg["ts"])
        # or copies it whole into a file of another name
        os.remove(path)
        self.write("bob", "grp", gid, msg)
        (m,) = self.load("carol", "grp", gid)
        self.assertEqual(m["auth"], "refused")

    def test_a_message_is_bound_to_its_conversation(self):
        gid = self.group()
        self.pair("alice", "bob")
        self.s["alice"].send_message("dm", "bob", "for bob only")
        (fname,) = self.s["bob"].list_message_files("dm", "alice")
        directory, key, aad = self.s["bob"]._conv("dm", "alice")
        with open(os.path.join(directory, fname), "rb") as fh:
            blob = crypto.b64d(json.loads(fh.read())["blob"])
        msg = json.loads(crypto.sym_decrypt(key, blob, aad))
        # bob replays alice's DM, signature and all, into the group
        self.write("bob", "grp", gid, msg, fname=fname)
        (m,) = self.load("carol", "grp", gid)
        self.assertEqual(m["auth"], "refused")

    def test_unsigned_messages_are_marked(self):
        gid = self.group()
        self.write("alice", "grp", gid, {"from": "alice", "ts": 1.0, "text": "old"})
        (m,) = self.load("carol", "grp", gid)
        self.assertEqual((m["auth"], m["from"], m["text"]), ("unsigned", "alice", "old"))
        self.assertEqual(sender_label(m), "alice (unsigned)")
        self.assertEqual(self.audit(), [])

    def test_unsigned_after_the_sender_began_signing_is_refused(self):
        gid = self.group()
        since = self.s["alice"].signs_since
        self.assertGreater(since, 1.0)
        self.assertEqual(self.shared.read_identity("alice")["signs_since"], since)
        # bob writes as alice, leaving the signature out, dated now
        self.write("bob", "grp", gid, {"from": "alice", "ts": since + 5, "text": "x"})
        # or with no time at all: the file's name dates it
        self.write("bob", "grp", gid, {"from": "alice", "text": "y"})
        day = time.strftime("%Y-%m-%d", time.localtime(since))
        for reader in ("alice", "carol"):
            got = self.load(reader, "grp", gid)
            self.assertEqual([m["auth"] for m in got], ["refused", "refused"])
            self.assertEqual(got[0]["text"], (
                "[refused a message claiming to be from alice: it is not signed, "
                f"and alice has signed every message since {day}]"))
        self.assertEqual(len(self.audit()), 4)
        # someone whose identity.json does not say when: every unsigned one
        path = self.shared.identity_path("bob")
        with open(path) as fh:
            ident = json.load(fh)
        del ident["signs_since"]
        with open(path, "w") as fh:
            json.dump(ident, fh)
        self.write("carol", "grp", gid, {"from": "bob", "ts": 1.0, "text": "z"})
        got = self.load("carol", "grp", gid)
        self.assertEqual(got[0]["auth"], "refused")
        self.assertIsNone(store._number(True))

    def test_refusal_reasons(self):
        gid = self.group()
        self.pair("alice", "bob")
        w = self.write
        w("bob", "grp", gid, {"ts": 1.0, "text": "a", "sig": "AAAA"})
        w("bob", "grp", gid, {"from": "../x", "ts": 2.0, "text": "b", "sig": "AAAA"})
        w("bob", "grp", gid, {"from": "dave", "ts": 3.0, "text": "c"}, sign_as="bob")
        w("bob", "grp", gid, {"from": "bob", "ts": 4.0, "text": "d", "sig": None})
        w("bob", "grp", gid, {"from": "bob", "ts": 5.0, "text": "e", "sig": "!"})
        w("bob", "grp", gid, {"from": "bob", "ts": "x", "text": "f", "sig": "AAAA"})
        w("bob", "grp", gid, {"from": "bob", "ts": True, "text": "g", "sig": "AAAA"})
        w("bob", "grp", gid, {"from": "bob", "text": "h", "sig": "AAAA"})
        got = self.load("carol", "grp", gid)
        self.assertEqual([m["auth"] for m in got], ["refused"] * 8)
        self.assertEqual(
            [m["text"].split(": ", 1)[1] for m in got],
            ["it names no sender]", "it names no sender]",
             "there is no signing key for dave]"] + ["it is not signed by bob's signing key]"] * 5,
        )
        self.assertTrue(got[0]["text"].startswith(
            "[refused a message claiming to be from someone:"))
        # a time that is not a number is taken from the file's name
        self.assertEqual([m["ts"] for m in got[:5]], [1.0, 2.0, 3.0, 4.0, 5.0])
        for m in got[5:]:
            self.assertIsInstance(m["ts"], float)
            self.assertNotIn(m["ts"], (True, "x"))
        # a third person cannot write into a DM, even signing as themselves
        w("bob", "dm", "alice", {"from": "carol", "ts": 1.0, "text": "x"},
          sign_as="carol")
        (m,) = self.load("alice", "dm", "bob")
        self.assertEqual(
            m["text"],
            "[refused a message claiming to be from carol: "
            "the sender is not in this chat]",
        )
        self.assertIn('chat=bob', self.audit()[-1])

    def test_sender_whose_key_cannot_be_read(self):
        gid = self.group()
        self.s["bob"].send_message("grp", gid, "x")
        self.s["bob"].send_message("grp", gid, "y")
        os.remove(self.shared.identity_path("bob"))
        got = self.load("carol", "grp", gid)
        self.assertEqual(
            [m["text"] for m in got],
            ["[refused a message claiming to be from bob: there is no signing key for bob]"] * 2,
        )


class SigningKeyTest(SigningCase):
    """The signing key is a key of its own (SP 800-57), tied to the
    identity key by a notice signed under the pair's ECDH secret."""

    def notice(self, sender, to, signed=True, **fields):
        """Drop a sign_key notice from ``sender`` into ``to``'s replies."""
        s = self.s[sender]
        pub = self.s[to].pub
        payload = dict({"type": "sign_key", "from": sender,
                        "sign_pub": crypto.b64e(s.sign_pub)}, **fields)
        if signed:
            payload = s._signed(payload, pub)
        s._drop_sealed(self.shared.replies_dir(to), crypto.b64e(pub), payload)

    def test_a_key_of_its_own_published_and_kept(self):
        a = self.s["alice"]
        self.assertNotEqual(a.sign_pub, a.pub)
        ident = self.shared.read_identity("alice")
        self.assertEqual(ident["sign_pub"], crypto.b64e(a.sign_pub))
        self.assertIn("signed-messages", ident["features"])
        again = Session.login(self.shared, "alice", "pw")
        self.assertEqual(again.sign_pub, a.sign_pub)

    def test_contacts_pin_each_others_key(self):
        self.pair("alice", "bob")
        self.s["bob"].process_replies()
        a, b = self.s["alice"], self.s["bob"]
        self.assertEqual(a.config["signing"], {"bob": crypto.b64e(b.sign_pub)})
        self.assertEqual(b.config["signing"], {"alice": crypto.b64e(a.sign_pub)})
        # nothing is sent again at the next log-in
        Session.login(self.shared, "alice", "pw")
        self.assertEqual(os.listdir(self.shared.replies_dir("bob")), [])

    def test_a_forged_identity_does_not_move_a_contacts_key(self):
        gid = self.group()
        self.pair("alice", "bob")
        # someone who can write bob's identity.json puts their key there
        path = self.shared.identity_path("bob")
        with open(path) as fh:
            ident = json.load(fh)
        ident["sign_pub"] = crypto.b64e(self.s["carol"].sign_pub)
        with open(path, "w") as fh:
            json.dump(ident, fh)
        self.write("carol", "grp", gid, {"from": "bob", "ts": 1.0, "text": "x"},
                   sign_as="carol")
        # alice holds bob's key from his notice: refused
        (m,) = self.load("alice", "grp", gid)
        self.assertEqual(m["auth"], "refused")
        # carol (no contact of bob) goes by identity.json, as for his
        # identity key
        (m,) = self.load("carol", "grp", gid)
        self.assertEqual(m["auth"], "signed")

    def test_an_account_from_before_2_5_gets_a_key_at_log_in(self):
        self.pair("alice", "bob")
        self.s["bob"].process_replies()
        b = self.s["bob"]
        # bob's config as 2.4 left it: no signing key, nothing sent or held
        for field in ("sign_priv", "signing", "sign_sent"):
            del b.config[field]
        b.save_config()
        del self.s["alice"].config["signing"]["bob"]
        self.s["alice"].save_config()
        b2 = Session.login(self.shared, "bob", "pw")
        self.assertNotEqual(b2.sign_pub, b.sign_pub)
        self.assertEqual(self.shared.read_identity("bob")["sign_pub"],
                         crypto.b64e(b2.sign_pub))
        # alice signs, so bob asks for her key back
        a = Session.login(self.shared, "alice", "pw")
        a.process_replies()
        self.assertEqual(a.config["signing"]["bob"], crypto.b64e(b2.sign_pub))
        b2.process_replies()
        self.assertEqual(b2.config["signing"]["alice"], crypto.b64e(a.sign_pub))
        b2.send_message("dm", "alice", "new key")
        (m,) = self.load("alice", "dm", "bob")
        self.assertEqual(m["auth"], "signed")
        # what bob wrote before he upgraded stays readable, marked; an
        # unsigned one from after, his old paf's or a forger's, is refused
        self.assertEqual(a.config["sign_since"]["bob"], b2.signs_since)
        self.write("bob", "dm", "alice",
                   {"from": "bob", "ts": b2.signs_since - 60, "text": "before"})
        self.write("bob", "dm", "alice",
                   {"from": "bob", "ts": b2.signs_since + 60, "text": "after"})
        got = sorted(self.load("alice", "dm", "bob"), key=lambda m: m["ts"])
        self.assertEqual([m["auth"] for m in got], ["unsigned", "signed", "refused"])

    def test_a_contact_on_an_older_paf_is_not_asked(self):
        self.pair("alice", "bob")
        path = self.shared.identity_path("bob")
        with open(path) as fh:
            ident = json.load(fh)
        ident["features"] = ["group-rekey"]
        with open(path, "w") as fh:
            json.dump(ident, fh)
        a = self.s["alice"]
        del a.config["signing"]["bob"]
        a.announce_signing_key()
        self.assertEqual(a.config["sign_sent"]["bob"], crypto.b64e(a.sign_pub))
        os.remove(path)
        self.assertFalse(a._signs("bob"))

    def test_bad_notices_are_refused(self):
        self.pair("alice", "bob")
        self.s["bob"].process_replies()
        a = self.s["alice"]
        held = a.config["signing"]["bob"]
        self.notice("bob", "alice", sign_pub=crypto.b64e(b"\x04" + b"\x00" * 64))
        self.notice("bob", "alice", sign_pub="abc")  # not base64
        self.notice("bob", "alice", since="yesterday")
        # unsigned: refused whoever owns the file
        self.notice("bob", "alice", signed=False)
        notes = a.process_replies()  # the same refusal twice is said once
        self.assertEqual(notes[0],
                         "refused a signing key notice from bob: the key is not valid")
        self.assertIn("unsigned signing key notice from bob", notes[1])
        self.assertEqual(a.config["signing"]["bob"], held)
        # from someone who is not a contact: dropped unread
        self.notice("carol", "alice")
        self.assertEqual(a.process_replies(), [])
        self.assertNotIn("carol", a.config["signing"])

    def test_a_contact_whose_key_cannot_be_used_is_skipped(self):
        self.pair("alice", "bob")
        a = self.s["alice"]
        a.config["contacts"]["bob"] = crypto.b64e(b"\x01" * 32)  # a 0.x key
        a.config["sign_sent"].pop("bob")
        a.announce_signing_key("bob")
        self.assertNotIn("bob", a.config["sign_sent"])

    def test_a_confirmed_new_key_brings_a_new_signing_key(self):
        self.pair("alice", "bob")
        self.s["bob"].process_replies()
        a = self.s["alice"]
        a.config["signing"]["bob"] = crypto.b64e(self.s["carol"].sign_pub)
        # bob registers again (new keys); alice checks and accepts
        shutil.rmtree(self.shared.user_dir("bob"))
        b = Session.register(self.shared, "bob", "pw")
        a.process_replies()  # sees the new key
        _, current, changed = a.safety_number("bob")
        self.assertTrue(changed)
        self.assertTrue(a.confirm_key("bob", current))
        self.assertNotIn("bob", a.config["signing"])
        (fname, payload), = b.list_invites()
        b.accept_invite(fname, payload)
        a.process_replies()
        self.assertEqual(a.config["signing"]["bob"], crypto.b64e(b.sign_pub))
        b.process_replies()
        self.assertEqual(b.config["signing"]["alice"], crypto.b64e(a.sign_pub))

    def edit_identity(self, name, **fields):
        path = self.shared.identity_path(name)
        with open(path) as fh:
            ident = json.load(fh)
        for key, value in fields.items():
            if value is None:
                ident.pop(key, None)
            else:
                ident[key] = value
        with open(path, "w") as fh:
            json.dump(ident, fh)

    def test_a_key_seen_is_kept(self):
        gid = self.group()
        b, c = self.s["bob"], self.s["carol"]
        b.send_message("grp", gid, "signed")
        self.assertEqual(self.load("carol", "grp", gid)[0]["auth"], "signed")
        # bob's old device logs in: an older paf writes identity.json
        # without the signing key; carol (no contact of his) kept it
        self.edit_identity("bob", sign_pub=None, signs_since=None,
                           features=["group-rekey"])
        self.write("bob", "grp", gid,
                   {"from": "bob", "ts": b.signs_since + 60, "text": "old device"})
        got = self.load("carol", "grp", gid)
        self.assertEqual([m["auth"] for m in got], ["signed", "refused"])
        # it is kept across log-ins, with the next save of the config
        c.save_config()
        c2 = Session.login(self.shared, "carol", "pw")
        self.assertEqual(c2._signer("bob"), (b.sign_pub, b.signs_since))
        # another key in identity.json does not move it either
        self.edit_identity("bob", sign_pub=crypto.b64e(self.s["alice"].sign_pub))
        self.assertEqual(c2._signer("bob")[0], b.sign_pub)
        # a new identity key does (bob registered again), and one that is
        # not a key is no key
        self.edit_identity("bob", pub=crypto.b64e(self.s["alice"].pub),
                           sign_pub=crypto.b64e(b"\x04" + b"\x00" * 64))
        with self.assertRaises(store.StoreError):
            c2._signer("bob")
        self.edit_identity("bob", sign_pub=crypto.b64e(self.s["alice"].sign_pub))
        self.assertEqual(c2._signer("bob")[0], self.s["alice"].sign_pub)

    def test_signing_key_lookup(self):
        a = self.s["alice"]
        self.assertEqual(a._signer("alice"), (a.sign_pub, a.signs_since))
        b = self.s["bob"]
        self.assertEqual(a._signer("bob"), (b.sign_pub, b.signs_since))
        a.config["signing"]["bob"] = "abc"  # not base64
        with self.assertRaises(store.StoreError):
            a._signer("bob")
        a.config["signing"]["bob"] = crypto.b64e(b"\x04" + b"\x00" * 64)
        with self.assertRaises(store.StoreError):
            a._signer("bob")
        with self.assertRaises(store.StoreError):
            a._signer("nobody")

    def test_removing_a_contact_forgets_their_key(self):
        self.pair("alice", "bob")
        self.s["bob"].process_replies()
        self.s["alice"].remove_contact("bob")
        self.assertNotIn("bob", self.s["alice"].config["signing"])
        self.assertNotIn("bob", self.s["alice"].config["sign_sent"])


class DisplayTest(SigningCase):
    def test_cli_read_shows_the_label(self):
        self.pair("alice", "bob")
        self.s["alice"].send_message("dm", "bob", "signed one")
        self.write("alice", "dm", "bob", {"from": "alice", "ts": 1.0, "text": "old"})
        self.write("alice", "dm", "bob", {"from": "bob", "ts": 2.0, "text": "fake"},
                   sign_as="alice")
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.dict(os.environ, {"PAF_FIPS_WARNING": "0"}):
            cli.main(["-d", self.root, "-u", "bob", "--passphrase", "pw",
                      "read", "--to", "alice"])
        text = out.getvalue()
        self.assertIn("[alice] signed one", text)
        self.assertIn("[alice (unsigned)] old", text)
        self.assertIn(
            "[?] [refused a message claiming to be from bob: "
            "it is not signed by bob's signing key]", text)
        self.assertNotIn("fake", text)

    def test_tui_shows_the_label(self):
        self.pair("alice", "bob")
        a = self.s["alice"]
        a.send_message("dm", "bob", "mine")
        self.write("bob", "dm", "alice", {"from": "bob", "ts": 1.0, "text": "old"})
        self.write("bob", "dm", "alice", {"from": "alice", "ts": 2.0, "text": "fake"},
                   sign_as="bob")
        scr = FakeScreen([], rows=24, cols=120)
        app = tui.App(a)
        with fake_curses():
            app._poll()
            app._open_conv("dm", "bob")
            app._fetch_active("dm", "bob")
            app._draw(scr)
        shown = scr.rendered()
        self.assertIn("bob (unsigned): old", shown)
        self.assertIn("?: [refused a message claiming to be from alice", shown)
        self.assertIn("alice: mine", shown)
        self.assertNotIn("fake", shown)
        conv = a.conv_key("dm", "bob")
        hits = [m for m in app.msg_cache[conv].values() if m.get("auth") == "unsigned"]
        self.assertEqual(
            app._hit_line(hits[0], ["old"]).split(" ", 2)[2], "bob (unsigned): old")


if __name__ == "__main__":
    unittest.main()
