# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""The identity key on a smart card (PAF-022, tier 2): ECDH on the card,
pair keys kept in config.enc, contacts who see a key change and still read
what came before it."""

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

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from phone_a_friend import __main__ as cli  # noqa: E402
from phone_a_friend import audit, crypto  # noqa: E402
from phone_a_friend.card import CardError  # noqa: E402
from phone_a_friend.store import SharedDir, Session, StoreError  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
from test_card import SoftCard  # noqa: E402


class Card2(SoftCard):
    """A software card that also does ECDH, as a P-256 PIV card does."""

    def __init__(self):
        super().__init__()
        self.cardkeys = {}
        self.derives = 0

    def add(self, kind, key_id=b"\x03", label="KEY MAN key", token="CAC"):
        key = super().add(kind, key_id, label, token)
        self.cardkeys[key.spki] = key
        return key

    def find(self, spki):
        try:
            return self.cardkeys[spki]
        except KeyError:
            raise CardError("the card that locks this account is not in a reader")

    def derive(self, key, point):
        self.derives += 1
        priv = self.privs[key.spki]
        return priv.exchange(ec.ECDH(), crypto.load_public_key(point))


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
        os.mkdir(os.path.join(self.tmp, "share"))
        self.shared = SharedDir(os.path.join(self.tmp, "share"))
        self.alice = Session.register(self.shared, "alice", "pw-a")
        self.bob = Session.register(self.shared, "bob", "pw-b")
        self.alice.invite_contact("bob")
        (fname, payload), = self.bob.list_invites()
        self.bob.accept_invite(fname, payload)
        self.alice.process_replies()
        self.card = Card2()
        self.key = self.card.add("p256")
        self.alice.use_card(self.card, self.key, "rec")

    def texts(self, s, peer):
        msgs = s.load_messages("dm", peer, s.list_message_files("dm", peer))
        return [m["text"] for _, m in sorted(msgs.items())]

    def audit_text(self):
        handler = audit._handler()
        if handler is not None:
            handler.flush()
        with open(self.log, encoding="utf-8") as fh:
            return fh.read()

    def move(self):
        self.alice.use_card_identity(self.card, self.key)

    def login(self):
        return Session.login(self.shared, "alice", None, card=self.card)


class MoveTest(Case):
    def test_the_identity_key_moves_to_the_card(self):
        old_pub = self.alice.pub
        self.alice.send_message("dm", "bob", "before")
        self.bob.send_message("dm", "alice", "before too")
        self.move()
        self.assertTrue(self.alice.identity_on_card)
        self.assertNotEqual(self.alice.pub, old_pub)
        ident = self.shared.read_identity("alice")
        self.assertEqual(crypto.b64d(ident["pub"]), self.alice.pub)
        self.assertNotIn("priv", self.alice.config)
        self.assertEqual(len(self.alice.config["prior_privs"]), 1)
        self.assertIn("event=identity_on_card", self.audit_text())
        self.assertEqual(Session.card_lock(self.shared, "alice")["identity"],
                         {"token": "CAC", "id": "03", "label": "KEY MAN key"})

        alice = self.login()  # the card's key, and the old one to read with
        self.assertTrue(alice.identity_on_card)
        self.assertEqual(self.texts(alice, "bob"), ["before", "before too"])

        # bob sees a key change, compares safety numbers, and still reads
        bob = Session.login(self.shared, "bob", "pw-b")
        bob.check_contact_keys()
        _, new, changed = bob.safety_number("alice")
        self.assertTrue(changed)
        bob.confirm_key("alice", new)
        self.assertEqual(bob.config["prior_contact_keys"]["alice"],
                         [crypto.b64e(old_pub)])
        self.assertEqual(self.texts(bob, "alice"), ["before", "before too"])

        alice.process_replies()  # bob's invite to the new key: on the card
        alice.send_message("dm", "bob", "after")
        bob.send_message("dm", "alice", "after too")
        self.assertEqual(self.texts(bob, "alice")[-2:], ["after", "after too"])
        derives = self.card.derives
        self.assertEqual(self.texts(alice, "bob")[-2:], ["after", "after too"])
        self.texts(alice, "bob")
        self.assertEqual(self.card.derives, derives)  # the pair key is kept
        self.assertIn(crypto.b64e(bob.pub), alice.config["card_pairs"])

    def test_something_sealed_to_the_old_key(self):
        old_pub = self.alice.pub
        self.move()
        payload = {"type": "x", "from": "bob"}
        for pub in (self.alice.pub, old_pub):
            self.bob._drop_sealed(self.shared.invites_dir("alice"), crypto.b64e(pub), payload)
        alice = self.login()
        opened = [alice._read_sealed(os.path.join(self.shared.invites_dir("alice"), f))
                  for f in os.listdir(self.shared.invites_dir("alice"))]
        self.assertEqual([p["type"] for p in opened], ["x", "x"])
        # with the card gone, only what was sealed to the old key opens
        with mock.patch.object(self.card, "derive", side_effect=CardError("gone")):
            opened = [alice._read_sealed(os.path.join(self.shared.invites_dir("alice"), f))
                      for f in os.listdir(self.shared.invites_dir("alice"))]
        self.assertEqual(sorted(p is None for p in opened), [False, True])

    def test_refusals(self):
        bob_card = Card2()
        with self.assertRaisesRegex(StoreError, "paf card add"):
            self.bob.use_card_identity(bob_card, bob_card.add("p256"))
        rsa_key = self.card.add("rsa", key_id=b"\x04")
        with self.assertRaisesRegex(CardError, "must be P-256"):
            self.alice.use_card_identity(self.card, rsa_key)
        with mock.patch.object(self.card, "derive", return_value=b"x" * 32):
            with self.assertRaisesRegex(CardError, "does not match"):
                self.move()
        self.move()
        with self.assertRaisesRegex(StoreError, "already on a card"):
            self.move()
        with self.assertRaisesRegex(StoreError, "card new-identity first"):
            self.alice.use_passphrase("new")

    def test_logging_in_without_the_card(self):
        self.move()
        with self.assertRaisesRegex(StoreError, "identity key is on its smart card"):
            Session.login(self.shared, "alice", "rec")
        with self.assertRaisesRegex(StoreError, "not in a reader"):
            Session.login(self.shared, "alice", None, card=Card2())
        with self.assertRaisesRegex(StoreError, "identity key is on its smart card"):
            Session(self.shared, "alice", b"k" * 32, {"card_identity": {}})
        with mock.patch.object(self.card, "find", side_effect=CardError("no key 03")):
            with self.assertRaisesRegex(StoreError, "no key 03"):
                self.login()
        # the card is lost: a new software key, from the recovery passphrase
        alice = Session.login(self.shared, "alice", "rec", new_identity=True)
        self.assertFalse(alice.identity_on_card)
        self.assertNotIn("card_identity", alice.config)
        self.assertIn("event=identity_replaced", self.audit_text())
        self.assertEqual(crypto.b64d(self.shared.read_identity("alice")["pub"]), alice.pub)

    def test_a_lost_card_keeps_what_was_written_with_it(self):
        self.alice.send_message("dm", "bob", "software")
        self.move()
        alice = self.login()
        bob = Session.login(self.shared, "bob", "pw-b")
        bob.check_contact_keys()
        bob.confirm_key("alice", bob.safety_number("alice")[1])
        alice.process_replies()
        alice.send_message("dm", "bob", "card")
        bob.send_message("dm", "alice", "card too")
        # the card is lost: what the card's pair keys opened still opens
        alice = Session.login(self.shared, "alice", "rec", new_identity=True)
        self.assertNotIn("card_pairs", alice.config)
        self.assertEqual(list(alice.config["prior_pairs"]), [crypto.b64e(bob.pub)])
        self.assertEqual(self.texts(alice, "bob"), ["software", "card", "card too"])
        bob = Session.login(self.shared, "bob", "pw-b")
        bob.check_contact_keys()
        bob.confirm_key("alice", bob.safety_number("alice")[1])
        self.assertEqual(self.texts(bob, "alice"), ["software", "card", "card too"])

    def test_the_card_fails_while_working_out_a_pair_key(self):
        self.move()
        alice = self.login()
        alice.config.pop("card_pairs", None)
        with mock.patch.object(self.card, "derive", side_effect=CardError("pulled out")):
            with self.assertRaisesRegex(StoreError, "pulled out"):
                alice._pair(self.bob.pub)

    def test_prior_keys_that_do_not_work(self):
        self.alice.config["prior_contact_keys"] = {"bob": ["!", crypto.b64e(b"\4" + b"\0" * 64)]}
        self.assertEqual(self.alice._prior_pair_keys("bob"), [])
        self.alice.config["prior_privs"] = [self.alice.config["priv"]]
        with mock.patch.object(self.alice, "_contact_pub", side_effect=StoreError("x")):
            self.alice._prior_keys.clear()
            self.assertEqual(self.alice._prior_pair_keys("bob"), [])


class CliTest(Case):
    def setUp(self):
        super().setUp()
        for var in ("PAF_DIR", "PAF_USER", "PAF_PASSPHRASE", "PAF_PIN"):
            os.environ.pop(var, None)
        os.environ["PAF_FIPS_WARNING"] = "0"
        self.card.chosen = self.key
        patch = mock.patch.object(cli, "Card", lambda pin: self.card)
        patch.start()
        self.addCleanup(patch.stop)

    def run_cli(self, *argv, code=None, answers=()):
        out, err = io.StringIO(), io.StringIO()
        got = None
        answers = list(answers)
        prompts = mock.patch.object(cli.getpass, "getpass",
                                    side_effect=lambda prompt: answers.pop(0))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), prompts:
            try:
                cli.main(["-d", self.shared.root, "-u", "alice"] + list(argv))
            except SystemExit as exc:
                got = exc.code
        self.assertEqual(got, code, err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_identity_status_and_a_lost_card(self):
        out, _ = self.run_cli("card", "status")
        self.assertIn("identity key: software", out)
        out, _ = self.run_cli("card", "identity", "--key", "03")
        self.assertIn("identity key is now the card's key 03", out)
        out, _ = self.run_cli("card", "status")
        self.assertIn("identity key: on the card CAC, key 03 (KEY MAN key)", out)
        self.card.closed = False
        self.run_cli("status")
        self.assertFalse(self.card.closed)  # kept open: it holds the identity key
        _, err = self.run_cli("card", "new-identity", code=1)
        self.assertIn("paf --recovery card new-identity", err)
        out, _ = self.run_cli("--recovery", "card", "new-identity", answers=["rec"])
        self.assertIn("has a new identity key", out)
        out, _ = self.run_cli("card", "status")
        self.assertIn("identity key: software", out)

    def test_options(self):
        _, err = self.run_cli("card", "identity", "--with-recovery", code=1)
        self.assertIn("takes no recovery option", err)


if __name__ == "__main__":
    unittest.main()
