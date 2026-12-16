# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Smart cards lock config.enc (PAF-022, tier 1).

The store and the command line are tested with a card in software
(:class:`SoftCard`), everywhere; :mod:`phone_a_friend.card` with SoftHSM,
a PKCS#11 token in files, where PyKCS11 and SoftHSM are installed (CI's
test jobs install both).
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402

from phone_a_friend import __main__ as cli  # noqa: E402
from phone_a_friend import audit, card, crypto, store  # noqa: E402
from phone_a_friend.card import CardError, CardKey, MechanismRefused  # noqa: E402
from phone_a_friend.store import SharedDir, Session, StoreError  # noqa: E402

try:
    import PyKCS11
    from PyKCS11 import LowLevel as L
except ImportError:  # the fips job and the RPM's %check
    PyKCS11 = None

SOFTHSM_PATHS = ("/usr/lib/softhsm/libsofthsm2.so",
                 "/usr/lib64/pkcs11/libsofthsm2.so",
                 "/usr/lib64/softhsm/libsofthsm2.so")
SOFTHSM = next((p for p in SOFTHSM_PATHS if os.path.exists(p)), None)
PIN = "123456"


def spki(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


class SoftCard:
    """A card in software: its keys are cryptography's, and it unwraps as
    a PKCS#11 card would."""

    def __init__(self, sha256=True):
        self.privs = {}
        self.sha256 = sha256
        self.unwraps = 0
        self.closed = False
        self.wrong = False

    def add(self, kind, key_id=b"\x03", label="KEY MAN key", token="CAC"):
        if kind == "rsa":
            priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            priv = ec.generate_private_key(crypto.CARD_CURVES[kind]())
        key = CardKey(token, key_id, label, spki(priv.public_key()), kind, 0)
        self.privs[key.spki] = priv
        return key

    def keys(self, token=None):
        return [CardKey("CAC", b"\x03", "x", s, "rsa", 0) for s in self.privs]

    def choose(self, key_id=None, token=None):
        return self.chosen

    def unwrap(self, spec):
        self.unwraps += 1
        try:
            priv = self.privs[crypto.b64d(spec["pub"])]
        except KeyError:
            raise CardError("the card that locks this account is not in a reader")
        if self.wrong:
            return b"w" * 32
        if spec["alg"].startswith("rsa-oaep-"):
            name = spec["alg"][len("rsa-oaep-"):]
            if name == "sha256" and not self.sha256:
                raise MechanismRefused("no SHA-256")
            algorithm = crypto.OAEP_HASHES[name]()
            return priv.decrypt(crypto.b64d(spec["wrapped"]),
                                padding.OAEP(padding.MGF1(algorithm), algorithm, None))
        eph = ec.EllipticCurvePublicKey.from_encoded_point(
            priv.curve, crypto.b64d(spec["eph"]))
        return crypto.card_unwrap_ec(priv.exchange(ec.ECDH(), eph), spec)

    def close(self):
        self.closed = True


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

    def audit_lines(self):
        handler = audit._handler()
        if handler is not None:
            handler.flush()
        with open(self.log, encoding="utf-8") as fh:
            return fh.read()

    def wrapper(self, name="alice"):
        with open(self.shared.config_path(name)) as fh:
            return json.load(fh)


class CryptoTest(unittest.TestCase):
    def test_keys_that_cannot_lock(self):
        short = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        with self.assertRaisesRegex(ValueError, "too short"):
            crypto.card_public_key(spki(short.public_key()))
        k1 = ec.generate_private_key(ec.SECP256K1())
        with self.assertRaisesRegex(ValueError, "secp256k1"):
            crypto.card_public_key(spki(k1.public_key()))
        # an Ed25519 or DSA key, say; neither can be made in FIPS mode
        other = mock.patch.object(crypto.serialization, "load_der_public_key",
                                  return_value=object())
        with other, self.assertRaisesRegex(ValueError, "RSA or EC"):
            crypto.card_public_key(b"spki")

    def test_ec_unwrap_needs_the_cards_secret(self):
        soft = SoftCard()
        key = soft.add("p384")
        spec = crypto.card_wrap(key.spki, b"k" * 32)
        spec["pub"] = crypto.b64e(key.spki)
        self.assertEqual(spec["alg"], "ecdh-p384")
        self.assertEqual(soft.unwrap(spec), b"k" * 32)
        with self.assertRaises(crypto.DecryptError):
            crypto.card_unwrap_ec(b"\0" * 48, spec)


class StoreTest(Case):
    def setUp(self):
        super().setUp()
        self.alice = Session.register(self.shared, "alice", "tangerine kettle orbit")
        self.soft = SoftCard()

    def test_rsa_card_with_recovery(self):
        key = self.soft.add("rsa")
        self.alice.use_card(self.soft, key, "recover me")
        w = self.wrapper()
        self.assertEqual(w["v"], store.CARD_FORMAT)
        self.assertEqual(w["card"]["alg"], "rsa-oaep-sha256")
        self.assertEqual(w["card"]["id"], "03")
        self.assertNotIn("kdf", w)
        self.assertIn("recovery", w)
        self.assertEqual(self.soft.unwraps, 1)  # proved before the switch
        lock = Session.card_lock(self.shared, "alice")
        self.assertEqual(lock, {"token": "CAC", "id": "03", "label": "KEY MAN key",
                                "alg": "rsa-oaep-sha256", "recovery": True,
                                "identity": None})

        s = Session.login(self.shared, "alice", None, card=self.soft)
        self.assertEqual(s.priv.private_numbers(), self.alice.priv.private_numbers())
        s.config["contacts"]["x"] = "y"
        s.save_config()  # keeps the card's lock
        self.assertEqual(self.wrapper()["card"], w["card"])
        r = Session.login(self.shared, "alice", "recover me")
        self.assertEqual(r.config["contacts"]["x"], "y")
        with self.assertRaisesRegex(StoreError, "wrong passphrase"):
            Session.login(self.shared, "alice", "tangerine kettle orbit")  # the old one is gone
        log = self.audit_lines()
        self.assertIn("event=card_added", log)
        self.assertIn("recovery=yes", log)
        self.assertIn("method=card", log)
        self.assertIn("method=recovery", log)

    def test_rsa_falls_back_to_sha1(self):
        soft = SoftCard(sha256=False)
        self.alice.use_card(soft, soft.add("rsa"), None)
        self.assertEqual(self.wrapper()["card"]["alg"], "rsa-oaep-sha1")
        self.assertNotIn("recovery", self.wrapper())
        Session.login(self.shared, "alice", None, card=soft)
        self.assertIn("recovery=no", self.audit_lines())

    def test_ec_cards(self):
        for kind in ("p256", "p384"):
            with self.subTest(kind=kind):
                s = Session.login(self.shared, "alice", None, card=self.soft) \
                    if kind == "p384" else self.alice
                s.use_card(self.soft, self.soft.add(kind), None)
                self.assertEqual(self.wrapper()["card"]["alg"], "ecdh-" + kind)
                Session.login(self.shared, "alice", None, card=self.soft)

    def test_a_card_that_gives_back_another_key(self):
        self.soft.wrong = True
        with self.assertRaisesRegex(CardError, "another key"):
            self.alice.use_card(self.soft, self.soft.add("p256"), None)
        self.assertEqual(self.wrapper()["v"], crypto.FORMAT)  # unchanged

    def test_empty_recovery(self):
        with self.assertRaisesRegex(StoreError, "must not be empty"):
            self.alice.use_card(self.soft, self.soft.add("p256"), "")

    def test_back_to_a_passphrase(self):
        with self.assertRaisesRegex(StoreError, "no smart card"):
            self.alice.use_passphrase("new")
        self.alice.use_card(self.soft, self.soft.add("p256"), None)
        with self.assertRaisesRegex(StoreError, "must not be empty"):
            self.alice.use_passphrase("")
        self.alice.use_passphrase("new")
        self.assertEqual(self.wrapper()["v"], crypto.FORMAT)
        self.assertIsNone(Session.card_lock(self.shared, "alice"))
        Session.login(self.shared, "alice", "new")
        self.assertIn("event=card_removed", self.audit_lines())

    def test_log_in_the_wrong_way(self):
        with self.assertRaisesRegex(StoreError, "unlocked by a passphrase"):
            Session.login(self.shared, "alice", None, card=self.soft)
        self.alice.use_card(self.soft, self.soft.add("p256"), None)
        with self.assertRaisesRegex(StoreError, "no recovery passphrase"):
            Session.login(self.shared, "alice", "tangerine kettle orbit")
        with self.assertRaisesRegex(StoreError, "not in a reader"):
            Session.login(self.shared, "alice", None, card=SoftCard())
        self.soft.wrong = True
        with self.assertRaisesRegex(StoreError, "did not open config.enc"):
            Session.login(self.shared, "alice", None, card=self.soft)
        log = self.audit_lines()
        self.assertIn("not in a reader", log)
        self.assertIn("is not this account's", log)

    def test_card_lock_of_a_broken_wrapper(self):
        self.alice.use_card(self.soft, self.soft.add("p256"), None)
        w = self.wrapper()
        w["card"] = "x"
        with open(self.shared.config_path("alice"), "w") as fh:
            json.dump(w, fh)
        with self.assertRaisesRegex(StoreError, "could not read config file"):
            Session.card_lock(self.shared, "alice")

    def test_a_save_does_not_undo_another_devices_rekey(self):
        laptop = Session.login(self.shared, "alice", "tangerine kettle orbit")
        self.alice.use_card(self.soft, self.soft.add("p256"), None)
        laptop.config["contacts"]["x"] = "y"
        with self.assertRaisesRegex(StoreError, "log in again"):
            laptop.save_config()
        self.assertEqual(self.wrapper()["v"], store.CARD_FORMAT)

    def test_a_rekey_merges_first(self):
        laptop = Session.login(self.shared, "alice", "tangerine kettle orbit")
        laptop.config["contacts"]["bob"] = "k"
        laptop.save_config()
        self.alice.use_card(self.soft, self.soft.add("p256"), None)
        s = Session.login(self.shared, "alice", None, card=self.soft)
        self.assertEqual(s.config["contacts"], {"bob": "k"})


class CliTest(Case):
    def setUp(self):
        super().setUp()
        for var in ("PAF_DIR", "PAF_USER", "PAF_PASSPHRASE", "PAF_PIN"):
            os.environ.pop(var, None)
        os.environ["PAF_FIPS_WARNING"] = "0"
        self.soft = SoftCard()
        self.soft.chosen = self.soft.add("rsa")
        patch = mock.patch.object(cli, "Card", lambda pin: self.soft)
        patch.start()
        self.addCleanup(patch.stop)
        self.run_cli("--passphrase", "tangerine kettle orbit", "register")

    def run_cli(self, *argv, expect_exit=None, answers=()):
        out, err = io.StringIO(), io.StringIO()
        code = None
        answers = list(answers)
        prompts = mock.patch.object(cli.getpass, "getpass",
                                    side_effect=lambda prompt: answers.pop(0))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), prompts:
            try:
                cli.main(["-d", self.shared.root, "-u", "alice"] + list(argv))
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expect_exit, err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_add_status_use_remove(self):
        out, _ = self.run_cli("card", "status")
        self.assertIn("alice: unlocked by a passphrase", out)
        _, err = self.run_cli("--passphrase", "tangerine kettle orbit", "card", "add", expect_exit=1)
        self.assertIn("choose --with-recovery", err)
        out, _ = self.run_cli("--passphrase", "tangerine kettle orbit", "card", "add",
                              "--with-recovery", answers=["rhubarb cellar puzzle", "rhubarb cellar puzzle"])
        self.assertIn("now locked by the smart card CAC, key 03 (KEY MAN key), "
                      "with a recovery passphrase", out)
        self.assertTrue(self.soft.closed)
        out, _ = self.run_cli("card", "status")
        self.assertIn("locked by the smart card CAC, key 03 (KEY MAN key, "
                      "rsa-oaep-sha256)", out)
        self.assertIn("recovery passphrase: yes", out)
        out, _ = self.run_cli("status")  # by the card
        self.assertIn("user: alice", out)
        out, _ = self.run_cli("--recovery", "status", answers=["rhubarb cellar puzzle"])
        self.assertIn("user: alice", out)
        out, _ = self.run_cli("card", "remove", answers=["nectar compass willow", "nectar compass willow"])
        self.assertIn("unlocked by a passphrase again", out)
        self.run_cli("--passphrase", "nectar compass willow", "status")

    def test_add_without_recovery(self):
        out, _ = self.run_cli("--passphrase", "tangerine kettle orbit", "card", "add",
                              "--without-recovery")
        self.assertNotIn("recovery", out)
        out, _ = self.run_cli("card", "status")
        self.assertIn("recovery passphrase: no", out)

    def test_card_errors_are_errors(self):
        self.soft.chosen = SoftCard().add("p256")  # not on this card
        _, err = self.run_cli("--passphrase", "tangerine kettle orbit", "card", "add",
                              "--without-recovery", expect_exit=1)
        self.assertIn("error: the card that locks this account is not in a reader", err)

    def test_options_belong_to_add(self):
        _, err = self.run_cli("card", "status", "--key", "03", expect_exit=1)
        self.assertIn("paf card status takes no options", err)

    def test_keys(self):
        out, _ = self.run_cli("card", "keys")
        self.assertIn("CAC  --key 03  rsa  x", out)
        self.soft.privs.clear()
        out, _ = self.run_cli("card", "keys")
        self.assertIn("no card with a usable RSA or EC key", out)

    def test_needs_a_user(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                cli.main(["-d", self.shared.root, "card", "status"])
        self.assertIn("specify --user", err.getvalue())

    def test_pin(self):
        with mock.patch.dict(os.environ, {"PAF_PIN": "1234"}):
            self.assertEqual(cli._pin("CAC"), "1234")
        with mock.patch.object(cli.getpass, "getpass", return_value="5678") as ask:
            self.assertEqual(cli._pin("CAC"), "5678")
        ask.assert_called_once_with("PIN for CAC: ")


class ModuleTest(unittest.TestCase):
    """What needs no card at all."""

    def test_no_pykcs11(self):
        with mock.patch.dict(sys.modules, {"PyKCS11": None}):
            with self.assertRaisesRegex(CardError, "phoneafriend\\[card\\]"):
                card._pkcs11()

    def test_module_path(self):
        with mock.patch.dict(os.environ, {"PAF_PKCS11_MODULE": "/x.so"}):
            self.assertEqual(card.module_path(), "/x.so")
        with mock.patch.dict(os.environ, {"PAF_PKCS11_MODULE": ""}):
            with mock.patch.object(card.os.path, "exists",
                                   lambda p: p == card.MODULE_PATHS[2]):
                self.assertEqual(card.module_path(), card.MODULE_PATHS[2])
            with mock.patch.object(card.os.path, "exists", return_value=False):
                with self.assertRaisesRegex(CardError, "install OpenSC"):
                    card.module_path()

    def test_text(self):
        self.assertEqual(card._text([65, 66, 0]), "AB")
        self.assertEqual(card._text(b"CAC  "), "CAC")
        self.assertEqual(card._text("x "), "x")


def _softhsm_token(tmp):
    """A SoftHSM token, ``paf``, with the keys the tests use."""
    conf = os.path.join(tmp, "softhsm2.conf")
    os.mkdir(os.path.join(tmp, "tokens"))
    with open(conf, "w") as fh:
        fh.write(f"directories.tokendir = {tmp}/tokens\n"
                 "objectstore.backend = file\nlog.level = ERROR\n")
    os.environ["SOFTHSM2_CONF"] = conf
    subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", "paf",
                    "--pin", PIN, "--so-pin", "12345678"],
                   check=True, stdout=subprocess.DEVNULL)
    lib = PyKCS11.PyKCS11Lib()
    lib.load(SOFTHSM)
    slot = next(s for s in lib.getSlotList(tokenPresent=True)
                if lib.getTokenInfo(s).flags & L.CKF_TOKEN_INITIALIZED)
    s = lib.openSession(slot, L.CKF_SERIAL_SESSION | L.CKF_RW_SESSION)
    s.login(PIN)

    def rsa_pair(key_id, bits, label):
        return s.generateKeyPair(
            [(L.CKA_CLASS, L.CKO_PUBLIC_KEY), (L.CKA_TOKEN, True),
             (L.CKA_ENCRYPT, True), (L.CKA_MODULUS_BITS, bits),
             (L.CKA_PUBLIC_EXPONENT, (1, 0, 1)), (L.CKA_ID, key_id),
             (L.CKA_LABEL, label)],
            [(L.CKA_CLASS, L.CKO_PRIVATE_KEY), (L.CKA_TOKEN, True),
             (L.CKA_PRIVATE, True), (L.CKA_DECRYPT, True),
             (L.CKA_SENSITIVE, True), (L.CKA_ID, key_id), (L.CKA_LABEL, label)],
            PyKCS11.MechanismRSAGENERATEKEYPAIR)

    def ec_pair(key_id, oid, label):
        return s.generateKeyPair(
            [(L.CKA_CLASS, L.CKO_PUBLIC_KEY), (L.CKA_TOKEN, True),
             (L.CKA_EC_PARAMS, bytes.fromhex(oid)), (L.CKA_DERIVE, True),
             (L.CKA_ID, key_id), (L.CKA_LABEL, label)],
            [(L.CKA_CLASS, L.CKO_PRIVATE_KEY), (L.CKA_TOKEN, True),
             (L.CKA_PRIVATE, True), (L.CKA_DERIVE, True),
             (L.CKA_SENSITIVE, True), (L.CKA_ID, key_id), (L.CKA_LABEL, label)],
            PyKCS11.MechanismECGENERATEKEYPAIR)

    rsa_pair((3,), 2048, "KEY MAN key")
    ec_pair((5,), "06082a8648ce3d030107", "p256 key")
    ec_pair((6,), "06052b81040022", "p384 key")
    rsa_pair((7,), 1024, "too short")             # left out
    ec_pair((8,), "06052b81040023", "p521 key")   # left out: P-521
    _, priv = rsa_pair((9,), 2048, "public only")
    s.destroyObject(priv)
    s.logout()
    s.closeSession()


@unittest.skipUnless(PyKCS11 and SOFTHSM and shutil.which("softhsm2-util"),
                     "needs PyKCS11 and SoftHSM")
class SoftHsmTest(unittest.TestCase):
    """phone_a_friend.card against SoftHSM, a real PKCS#11 module."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="paf-hsm-")
        cls.env = mock.patch.dict(os.environ, {})
        cls.env.start()
        _softhsm_token(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()
        shutil.rmtree(cls.tmp, True)

    def setUp(self):
        self.pins = []
        self.card = card.Card(self.pin, SOFTHSM)
        self.addCleanup(self.card.close)

    def pin(self, token):
        self.pins.append(token)
        return PIN

    def key(self, key_id):
        return next(k for k in self.card.keys() if k.key_id == key_id)

    def test_keys(self):
        keys = {k.key_id: k for k in self.card.keys()}
        self.assertEqual(sorted(keys), [b"\x03", b"\x05", b"\x06", b"\x09"])
        self.assertEqual(keys[b"\x03"].kind, "rsa")
        self.assertEqual(keys[b"\x03"].label, "KEY MAN key")
        self.assertEqual(keys[b"\x03"].token, "paf")
        self.assertEqual(keys[b"\x05"].kind, "p256")
        self.assertEqual(keys[b"\x06"].kind, "p384")
        self.assertEqual(self.card.keys("other"), [])
        self.assertEqual(len(self.card.keys("paf")), 4)
        self.assertEqual(self.pins, [])  # no PIN to list them

    def test_choose(self):
        self.assertEqual(self.card.choose().key_id, b"\x03")
        self.assertEqual(self.card.choose("05").kind, "p256")
        with self.assertRaisesRegex(CardError, "no key with id 0a"):
            self.card.choose("0a")
        with self.assertRaisesRegex(CardError, "in hex"):
            self.card.choose("zz")
        with self.assertRaisesRegex(CardError, "no card with a usable"):
            self.card.choose(token="other")

    def test_choose_among_several(self):
        keys = self.card.keys()
        many = mock.patch.object(self.card, "keys")
        with many as k:
            k.return_value = [x for x in keys if x.key_id != b"\x03"]
            with self.assertRaisesRegex(CardError, "more than one key"):
                self.card.choose()
            k.return_value = [x for x in keys if x.key_id == b"\x05"]
            self.assertEqual(self.card.choose().key_id, b"\x05")
            k.return_value = keys + [keys[0]._replace(token="other")]
            with self.assertRaisesRegex(CardError, "more than one card"):
                self.card.choose()

    def test_unwrap_every_kind(self):
        for key_id, alg in ((b"\x03", "rsa-oaep-sha1"), (b"\x05", "ecdh-p256"),
                            (b"\x06", "ecdh-p384")):
            with self.subTest(alg=alg):
                key = self.key(key_id)
                spec = crypto.card_wrap(key.spki, b"d" * 32, "sha1")
                spec["pub"] = crypto.b64e(key.spki)
                self.assertEqual(spec["alg"], alg)
                self.assertEqual(self.card.unwrap(spec), b"d" * 32)
        self.assertEqual(self.pins, ["paf"])  # one log-in, kept

    def test_softhsm_refuses_oaep_sha256(self):
        key = self.key(b"\x03")
        spec = crypto.card_wrap(key.spki, b"d" * 32)
        spec["pub"] = crypto.b64e(key.spki)
        with self.assertRaises(MechanismRefused):
            self.card.unwrap(spec)

    def test_store_end_to_end(self):
        tmp = tempfile.mkdtemp(prefix="paf-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        shared = SharedDir(tmp)
        with mock.patch.object(crypto, "PBKDF2_ITERATIONS", 1000), \
                mock.patch.dict(os.environ, {"PAF_AUDIT": "off"}):
            alice = Session.register(shared, "alice", "tangerine kettle orbit")
            alice.use_card(self.card, self.card.choose(), None)
            self.assertEqual(Session.card_lock(shared, "alice")["alg"], "rsa-oaep-sha1")
            again = card.Card(self.pin, SOFTHSM)
            self.addCleanup(again.close)
            s = Session.login(shared, "alice", None, card=again)
            self.assertEqual(s.pub, alice.pub)

    def test_card_identity(self):
        """Tier 2: ECDH with the card's P-256 key, as a software key does."""
        key = self.key(b"\x05")
        ident = card.CardIdentity(self.card, key)
        eph = crypto.generate_private_key()
        self.assertEqual(crypto.ecdh(eph, crypto.public_key_bytes(ident)),
                         crypto.ecdh(ident, crypto.public_key_bytes(eph)))
        with self.assertRaisesRegex(CardError, "must be P-256"):
            card.CardIdentity(self.card, self.key(b"\x06"))
        err = PyKCS11.PyKCS11Error(L.CKR_DEVICE_ERROR)
        with mock.patch.object(self.card, "_derive", side_effect=err):
            with self.assertRaisesRegex(CardError, "could not do ECDH"):
                self.card.derive(key, crypto.public_key_bytes(eph))

    def test_wrong_pin(self):
        wrong = card.Card(lambda token: "000000", SOFTHSM)
        key = self.key(b"\x05")
        spec = crypto.card_wrap(key.spki, b"d" * 32)
        spec["pub"] = crypto.b64e(key.spki)
        with self.assertRaisesRegex(CardError, "^wrong PIN$"):
            wrong.unwrap(spec)

    def test_errors(self):
        with self.assertRaisesRegex(CardError, "could not load"):
            card.Card(self.pin, os.path.join(self.tmp, "none.so"))
        with self.assertRaisesRegex(CardError, "not in a reader"):
            self.card.find(b"nothing")
        key = self.key(b"\x09")
        spec = crypto.card_wrap(key.spki, b"d" * 32, "sha1")
        spec["pub"] = crypto.b64e(key.spki)
        with self.assertRaisesRegex(CardError, "but not its private key"):
            self.card.unwrap(spec)
        key = self.key(b"\x03")
        for alg in ("rsa-oaep-md5", "dh-p256"):
            spec = {"pub": crypto.b64e(key.spki), "alg": alg}
            with self.assertRaisesRegex(CardError, "unknown card algorithm"):
                self.card.unwrap(spec)
        spec = crypto.card_wrap(key.spki, b"d" * 32, "sha1")
        spec.update(pub=crypto.b64e(key.spki), wrapped=crypto.b64e(b"\1" * 256))
        with self.assertRaisesRegex(CardError, "could not unwrap") as got:
            self.card.unwrap(spec)
        self.assertNotIsInstance(got.exception, MechanismRefused)

    def test_cannot_read_the_cards(self):
        err = PyKCS11.PyKCS11Error(L.CKR_DEVICE_ERROR)
        with mock.patch.object(self.card._lib, "getSlotList", side_effect=err):
            with self.assertRaisesRegex(CardError, "could not read the cards"):
                self.card.keys()

    def test_other_kinds_of_key(self):
        fake = mock.Mock()
        self.assertEqual(self.card._public(fake, 1, L.CKK_DSA), (None, None))
        # a module that gives the EC point raw, not in an OCTET STRING
        point = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        fake.getAttributeValue.return_value = [
            list(bytes.fromhex("06082a8648ce3d030107")), list(point)]
        der, kind = self.card._public(fake, 1, L.CKK_EC)
        self.assertEqual(kind, "p256")

    def test_pin_errors(self):
        c = self.card

        def error(code, flags=0, info_fails=False):
            info = mock.Mock(flags=flags)
            get = (mock.Mock(side_effect=PyKCS11.PyKCS11Error(L.CKR_DEVICE_ERROR))
                   if info_fails else mock.Mock(return_value=info))
            with mock.patch.object(c._lib, "getTokenInfo", get):
                return str(c._pin_error(0, PyKCS11.PyKCS11Error(code)))

        self.assertEqual(error(L.CKR_PIN_INCORRECT), "wrong PIN")
        self.assertEqual(error(L.CKR_PIN_INCORRECT, info_fails=True), "wrong PIN")
        self.assertIn("one more wrong PIN locks",
                      error(L.CKR_PIN_LEN_RANGE, L.CKF_USER_PIN_FINAL_TRY))
        self.assertIn("is now locked",
                      error(L.CKR_PIN_INCORRECT, L.CKF_USER_PIN_LOCKED))
        self.assertIn("PIN is locked", error(L.CKR_PIN_LOCKED))
        self.assertIn("refused the PIN", error(L.CKR_DEVICE_ERROR))

    def write_certificate(self, key_id, cert_der):
        """Put a certificate for key ``key_id`` on the SoftHSM token, as a
        PIV card holds one beside each key; removed after the test."""
        lib = PyKCS11.PyKCS11Lib()
        lib.load(SOFTHSM)
        slot = self.key(key_id).slot
        s = lib.openSession(slot, L.CKF_SERIAL_SESSION | L.CKF_RW_SESSION)
        try:
            s.login(PIN)
        except PyKCS11.PyKCS11Error:
            pass  # logged in already, through self.card
        obj = s.createObject([
            (L.CKA_CLASS, L.CKO_CERTIFICATE), (L.CKA_CERTIFICATE_TYPE, L.CKC_X_509),
            (L.CKA_TOKEN, True), (L.CKA_ID, key_id), (L.CKA_VALUE, cert_der),
            (L.CKA_SUBJECT, x509.load_der_x509_certificate(cert_der).subject
             .public_bytes()),
            (L.CKA_LABEL, "Certificate for Key Management")])

        def remove():
            s.destroyObject(obj)
            s.closeSession()
        self.addCleanup(remove)

    def test_certificate_checked_against_agency_pki(self):
        """PAF-048: with PAF_CARD_TRUST, a key is used only once its card
        certificate passes; refused and passed checks are audited."""
        import pki_util
        test_pki = pki_util.Pki()
        key = self.key(b"\x05")
        leaf = test_pki.leaf(serialization.load_der_public_key(key.spki))
        self.assertIsNone(self.card.certificate(key))
        self.write_certificate(b"\x05", pki_util.der(leaf))
        self.assertEqual(self.card.certificate(key), pki_util.der(leaf))

        trust = os.path.join(self.tmp, "trust.pem")
        with open(trust, "wb") as f:
            f.write(test_pki.pem())
        other = os.path.join(self.tmp, "other.pem")
        with open(other, "wb") as f:
            f.write(pki_util.Pki().pem())
        log = os.path.join(self.tmp, "audit.log")
        spec = crypto.card_wrap(key.spki, b"d" * 32)
        spec["pub"] = crypto.b64e(key.spki)

        with mock.patch.dict(os.environ, {"PAF_CARD_TRUST": other, "PAF_AUDIT": "file:" + log}):
            with self.assertRaisesRegex(CardError, "card is refused: .*not issued by a CA"):
                self.card.unwrap(spec)
            self.assertEqual(self.pins, [])  # refused before the PIN is asked
        with mock.patch.dict(os.environ, {"PAF_CARD_TRUST": trust, "PAF_AUDIT": "file:" + log}):
            self.assertEqual(self.card.unwrap(spec), b"d" * 32)
            self.assertEqual(self.card.unwrap(spec), b"d" * 32)  # checked once
        audit._handler()  # close the log file
        with open(log) as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("event=card_certificate_refused", lines[0])
        self.assertIn("key=05", lines[0])
        self.assertIn("event=card_certificate_checked", lines[1])
        self.assertIn('subject="CN=SMITH.JOHN.1234567890"', lines[1])

        # a key with no certificate on the card is refused
        rsa_key = self.key(b"\x03")
        rsa_spec = crypto.card_wrap(rsa_key.spki, b"d" * 32, "sha1")
        rsa_spec["pub"] = crypto.b64e(rsa_key.spki)
        with mock.patch.dict(os.environ, {"PAF_CARD_TRUST": trust, "PAF_AUDIT": "off"}):
            with self.assertRaisesRegex(CardError, "holds no certificate"):
                self.card.unwrap(rsa_spec)
        audit._handler()

    def test_certificate_cannot_be_read(self):
        err = PyKCS11.PyKCS11Error(L.CKR_DEVICE_ERROR)
        key = self.key(b"\x05")
        with mock.patch.object(self.card._lib, "openSession") as opened:
            opened.return_value.findObjects.side_effect = err
            with self.assertRaisesRegex(CardError, "could not read the card's certificate"):
                self.card.certificate(key)
            opened.return_value.closeSession.assert_called_once()

    def test_close_ignores_errors(self):
        bad = mock.Mock()
        bad.logout.side_effect = PyKCS11.PyKCS11Error(L.CKR_DEVICE_ERROR)
        self.card._sessions[99] = bad
        self.card.close()
        self.assertEqual(self.card._sessions, {})


if __name__ == "__main__":
    unittest.main()
