# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Test CAs, card certificates and CRLs for PAF-048's tests."""

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

NOW = datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def key(kind="p256"):
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return ec.generate_private_key(ec.SECP256R1())


def cert(subject, public_key, issuer_cert, issuer_key, ca=False,
         start=NOW - 30 * DAY, end=NOW + 365 * DAY, serial=None,
         constraints=True):
    """A certificate for ``public_key``; self-signed when issuer_cert is None."""
    builder = (x509.CertificateBuilder()
               .subject_name(name(subject))
               .issuer_name(issuer_cert.subject if issuer_cert else name(subject))
               .public_key(public_key)
               .serial_number(serial or x509.random_serial_number())
               .not_valid_before(start.replace(tzinfo=None))
               .not_valid_after(end.replace(tzinfo=None)))
    if constraints:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return builder.sign(issuer_key, hashes.SHA256())


class Pki:
    """A root, an intermediate under it, and leaves under the intermediate."""

    def __init__(self, root_kind="rsa"):
        self.root_key = key(root_kind)
        self.root = cert("Test Root CA", self.root_key.public_key(), None,
                         self.root_key, ca=True)
        self.int_key = key()
        self.intermediate = cert("Test Issuing CA", self.int_key.public_key(),
                                 self.root, self.root_key, ca=True)

    def leaf(self, public_key, subject="SMITH.JOHN.1234567890", **kw):
        return cert(subject, public_key, self.intermediate, self.int_key, **kw)

    def pem(self, *certs):
        certs = certs or (self.root, self.intermediate)
        return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)

    def crl(self, issuer="intermediate", revoked=(), next_update=NOW + 7 * DAY,
            signer=None):
        issuer_cert, issuer_key = ((self.intermediate, self.int_key)
                                   if issuer == "intermediate"
                                   else (self.root, self.root_key))
        builder = (x509.CertificateRevocationListBuilder()
                   .issuer_name(issuer_cert.subject)
                   .last_update((NOW - DAY).replace(tzinfo=None))
                   .next_update(next_update.replace(tzinfo=None)))
        for serial in revoked:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial)
                .revocation_date((NOW - DAY).replace(tzinfo=None)).build())
        return builder.sign(signer or issuer_key, hashes.SHA256())


def der(certificate):
    return certificate.public_bytes(serialization.Encoding.DER)


def spki(public_key):
    return public_key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)
