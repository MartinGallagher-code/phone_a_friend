# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""A smart card's certificate against the agency's PKI (PAF-048)."""

import datetime
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import dsa, ed25519  # noqa: E402

from phone_a_friend import pki  # noqa: E402
from phone_a_friend.pki import CertificateRefused  # noqa: E402

from pki_util import DAY, NOW, Pki, cert, der, key, spki  # noqa: E402


class Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pki = Pki()
        cls.card_key = key()
        cls.leaf = cls.pki.leaf(cls.card_key.public_key(), serial=4242)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paf-pki-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.env = {}
        patcher = mock.patch.dict(os.environ, self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        for var in ("PAF_CARD_TRUST", "PAF_CARD_CRL"):
            os.environ.pop(var, None)

    def write(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def trust(self, *certs):
        os.environ["PAF_CARD_TRUST"] = self.write("trust.pem", self.pki.pem(*certs))

    def check(self, leaf=None, key_spki=None, now=NOW):
        leaf = self.leaf if leaf is None else leaf
        return pki.check(der(leaf) if leaf else None,
                         key_spki or spki(self.card_key.public_key()), now)


class CheckTest(Case):

    def test_nothing_set_checks_nothing(self):
        self.assertIsNone(pki.trust_path())
        self.assertIsNone(pki.crl_path())
        self.assertIsNone(pki.check(None, b"anything"))

    def test_a_good_card_passes(self):
        self.trust()
        self.assertEqual(self.check(), "CN=SMITH.JOHN.1234567890")

    def test_now_defaults_to_the_clock(self):
        self.trust()
        with self.assertRaisesRegex(CertificateRefused, "expired"):
            pki.check(der(self.pki.leaf(self.card_key.public_key(),
                                        end=datetime.datetime.now(
                                            datetime.timezone.utc) - DAY)),
                      spki(self.card_key.public_key()))

    def test_an_ec_root(self):
        ec_pki = Pki("p256")
        os.environ["PAF_CARD_TRUST"] = self.write("ec.pem", ec_pki.pem())
        leaf = ec_pki.leaf(self.card_key.public_key())
        self.assertIsNotNone(self.check(leaf))

    def test_no_certificate(self):
        self.trust()
        with self.assertRaisesRegex(CertificateRefused, "holds no certificate"):
            self.check(leaf=False)

    def test_unreadable_certificate(self):
        self.trust()
        with self.assertRaisesRegex(CertificateRefused, "cannot be read"):
            pki.check(b"not der", spki(self.card_key.public_key()), NOW)

    def test_certificate_for_another_key(self):
        self.trust()
        with self.assertRaisesRegex(CertificateRefused, "for another key"):
            self.check(key_spki=spki(key().public_key()))

    def test_not_from_a_trusted_ca(self):
        self.trust(Pki().root, Pki().intermediate)
        with self.assertRaisesRegex(CertificateRefused, "not issued by a CA in the trust"):
            self.check()

    def test_intermediate_missing(self):
        self.trust(self.pki.root)
        with self.assertRaisesRegex(CertificateRefused, "not issued by a CA"):
            self.check()

    def test_a_self_signed_card_is_not_its_own_root(self):
        own = cert("ME", self.card_key.public_key(), None, self.card_key)
        os.environ["PAF_CARD_TRUST"] = self.write("own.pem", self.pki.pem(own))
        with self.assertRaisesRegex(CertificateRefused, "not issued by a CA"):
            self.check(own)

    def test_issuer_not_a_ca(self):
        other = key()
        not_ca = cert("Test Issuing CA", other.public_key(), self.pki.root,
                      self.pki.root_key, ca=False)
        no_ext = cert("Test Issuing CA", other.public_key(), self.pki.root,
                      self.pki.root_key, constraints=False)
        leaf = cert("x", self.card_key.public_key(), not_ca, other)
        for issuer in (not_ca, no_ext):
            with self.subTest(constraints=issuer is not_ca):
                self.trust(self.pki.root, issuer)
                with self.assertRaisesRegex(CertificateRefused, "is not a CA"):
                    self.check(leaf)

    def test_expired_and_not_yet_valid(self):
        self.trust()
        with self.assertRaisesRegex(CertificateRefused, "SMITH.*has expired"):
            self.check(now=NOW + 400 * DAY)
        with self.assertRaisesRegex(CertificateRefused, "not valid yet"):
            self.check(now=NOW - 60 * DAY)

    def test_expired_intermediate(self):
        old = cert("Test Issuing CA", self.pki.int_key.public_key(), self.pki.root,
                   self.pki.root_key, ca=True, end=NOW - DAY)
        self.trust(self.pki.root, old)
        with self.assertRaisesRegex(CertificateRefused, "Issuing CA has expired"):
            self.check()

    def test_too_long(self):
        self.trust()
        with mock.patch.object(pki, "MAX_DEPTH", 2):
            with self.assertRaisesRegex(CertificateRefused, "too long"):
                self.check()

    def test_signature_kinds_refused(self):
        # a key paf cannot check a signature with, and a signature with no hash
        self.assertFalse(pki._signed_by(b"t", b"s", hashes.SHA256(),
                                        ed25519.Ed25519PrivateKey.generate().public_key()))
        leaf = self.leaf
        with mock.patch.object(type(leaf), "signature_hash_algorithm",
                               new_callable=mock.PropertyMock, return_value=None):
            self.assertFalse(pki._cert_signed_by(leaf, self.pki.intermediate))
        from cryptography.exceptions import UnsupportedAlgorithm
        with mock.patch.object(type(leaf), "signature_hash_algorithm",
                               new_callable=mock.PropertyMock,
                               side_effect=UnsupportedAlgorithm("x")):
            self.assertFalse(pki._cert_signed_by(leaf, self.pki.intermediate))
        self.assertFalse(pki._signed_by(b"t", b"bad", hashes.SHA256(),
                                        dsa.generate_private_key(2048).public_key()))
        self.assertFalse(pki._signed_by(b"t", b"bad", hashes.SHA256(),
                                        key("rsa").public_key()))

    def test_old_cryptography_times(self):
        class Old:
            not_valid_after = NOW.replace(tzinfo=None)
            next_update = None
        self.assertEqual(pki._utc(Old(), "not_valid_after"), NOW)
        self.assertIsNone(pki._utc(Old(), "next_update"))

    def test_subject_of_an_empty_name(self):
        empty = mock.Mock()
        empty.subject.rfc4514_string.return_value = ""
        self.assertEqual(pki._subject(empty), "(no subject)")


class TrustFileTest(Case):

    def test_unreadable(self):
        os.environ["PAF_CARD_TRUST"] = os.path.join(self.tmp, "missing.pem")
        with self.assertRaisesRegex(CertificateRefused, "cannot read the trust file"):
            self.check()

    def test_no_certificates(self):
        os.environ["PAF_CARD_TRUST"] = self.write("empty.pem", b"nothing\n")
        with self.assertRaisesRegex(CertificateRefused, "holds no PEM certificates"):
            self.check()

    def test_a_broken_certificate(self):
        os.environ["PAF_CARD_TRUST"] = self.write(
            "bad.pem", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
        with self.assertRaisesRegex(CertificateRefused, "cannot be read"):
            self.check()


class RevocationTest(Case):

    def setUp(self):
        super().setUp()
        self.trust()

    def crl_file(self, *crls, pem=True, name="crl.pem"):
        enc = serialization.Encoding.PEM if pem else serialization.Encoding.DER
        os.environ["PAF_CARD_CRL"] = self.write(
            name, b"".join(c.public_bytes(enc) for c in crls))
        return os.environ["PAF_CARD_CRL"]

    def both(self, **kw):
        return self.pki.crl("intermediate", **kw), self.pki.crl("root")

    def test_current_crls_pass(self):
        self.crl_file(*self.both())
        self.assertIsNotNone(self.check())

    def test_der_crls_in_a_directory(self):
        crl_dir = os.path.join(self.tmp, "crls")
        os.mkdir(crl_dir)
        os.mkdir(os.path.join(crl_dir, "subdir"))  # skipped
        for i, c in enumerate(self.both()):
            with open(os.path.join(crl_dir, f"{i}.crl"), "wb") as f:
                f.write(c.public_bytes(serialization.Encoding.DER))
        os.environ["PAF_CARD_CRL"] = crl_dir
        self.assertIsNotNone(self.check())

    def test_revoked_leaf(self):
        self.crl_file(*self.both(revoked=(4242,)))
        with self.assertRaisesRegex(CertificateRefused, "SMITH.*is revoked"):
            self.check()

    def test_revoked_intermediate(self):
        self.crl_file(self.pki.crl("intermediate"),
                      self.pki.crl("root", revoked=(self.pki.intermediate.serial_number,)))
        with self.assertRaisesRegex(CertificateRefused, "Issuing CA is revoked"):
            self.check()

    def test_stale_crl(self):
        self.crl_file(self.pki.crl("intermediate", next_update=NOW - DAY),
                      self.pki.crl("root"))
        with self.assertRaisesRegex(CertificateRefused, "no current CRL from CN=Test Issuing"):
            self.check()

    def test_crl_signed_by_another(self):
        self.crl_file(self.pki.crl("intermediate", signer=key()), self.pki.crl("root"))
        with self.assertRaisesRegex(CertificateRefused, "no current CRL"):
            self.check()

    def test_missing_crl(self):
        self.crl_file(self.pki.crl("intermediate"))
        with self.assertRaisesRegex(CertificateRefused, "no current CRL from CN=Test Root"):
            self.check()

    def test_crl_without_next_update(self):
        crl = self.pki.crl("intermediate")
        with mock.patch.object(pki, "_utc", return_value=None):
            self.crl_file(crl, self.pki.crl("root"))
            # _utc is used for validity too, so check the CRL step alone
            pki._not_revoked([self.leaf, self.pki.intermediate, self.pki.root],
                             pki.crls(os.environ["PAF_CARD_CRL"]), NOW)

    def test_unreadable_crls(self):
        os.environ["PAF_CARD_CRL"] = os.path.join(self.tmp, "missing.crl")
        with self.assertRaisesRegex(CertificateRefused, "cannot read the CRL file"):
            self.check()
        self.write("bad.crl", b"not a crl")
        os.environ["PAF_CARD_CRL"] = os.path.join(self.tmp, "bad.crl")
        with self.assertRaisesRegex(CertificateRefused, "CRL that cannot be read"):
            self.check()
        os.environ["PAF_CARD_CRL"] = self.tmp
        with mock.patch.object(os, "listdir", side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaisesRegex(CertificateRefused, "cannot read the CRL directory"):
                self.check()


if __name__ == "__main__":
    unittest.main()
