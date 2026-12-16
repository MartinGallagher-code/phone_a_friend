# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""A smart card's certificate, checked against the agency's PKI (PAF-048).

When ``PAF_CARD_TRUST`` names a PEM file of the agency's CA certificates,
a card key is used only if the card holds a certificate for it that:

* carries the key itself;
* chains, through certificates in that file, to a self-signed root in it,
  each issuer a CA (basic constraints) whose signature checks;
* and, like every certificate on the way, is inside its validity period.

When ``PAF_CARD_CRL`` also names a CRL file or a directory of them (PEM or
DER), every certificate on the way but the root must have a current CRL
from its issuer, signed by it, that does not list it. paf fetches nothing:
an air-gapped site copies its CRLs in. With neither set, cards are used as
they were before 2.14.0. Everything here fails closed: a file that cannot
be read refuses the card.

Only the X.509 APIs that cryptography 3.3, EL8's, already has are used, so
the chain is built here rather than by ``cryptography.x509.verification``.
"""

from __future__ import annotations

import datetime
import os
from typing import List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

#: How long a chain may be, root included.
MAX_DEPTH = 8


class CertificateRefused(Exception):
    """The card's certificate does not meet the site's PKI settings."""


def trust_path() -> Optional[str]:
    """``$PAF_CARD_TRUST``, or None when the site checks no certificates."""
    return os.environ.get("PAF_CARD_TRUST") or None


def crl_path() -> Optional[str]:
    """``$PAF_CARD_CRL``, or None when the site checks no revocation."""
    return os.environ.get("PAF_CARD_CRL") or None


def _read(path: str, what: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as exc:
        raise CertificateRefused(f"cannot read {what} {path}: {exc.strerror}") from exc


def _pem_certs(data: bytes, path: str) -> List[x509.Certificate]:
    marker = b"-----BEGIN CERTIFICATE-----"
    certs = []
    for block in data.split(marker)[1:]:
        try:
            certs.append(x509.load_pem_x509_certificate(marker + block))
        except ValueError as exc:
            raise CertificateRefused(f"{path} holds a certificate that cannot be read") from exc
    if not certs:
        raise CertificateRefused(f"{path} holds no PEM certificates")
    return certs


def anchors(path: str) -> List[x509.Certificate]:
    """The CA certificates in the PEM file ``path``."""
    return _pem_certs(_read(path, "the trust file"), path)


def crls(path: str) -> List[x509.CertificateRevocationList]:
    """The CRLs in ``path``, a file or a directory of them, PEM or DER."""
    if os.path.isdir(path):
        try:
            names = sorted(os.listdir(path))
        except OSError as exc:
            raise CertificateRefused(f"cannot read the CRL directory {path}: "
                                     f"{exc.strerror}") from exc
        files = [os.path.join(path, n) for n in names
                 if os.path.isfile(os.path.join(path, n))]
    else:
        files = [path]
    found = []
    for name in files:
        data = _read(name, "the CRL file")
        marker = b"-----BEGIN X509 CRL-----"
        blocks = [marker + b for b in data.split(marker)[1:]] if marker in data else [data]
        for block in blocks:
            try:
                if block.startswith(marker):
                    found.append(x509.load_pem_x509_crl(block))
                else:
                    found.append(x509.load_der_x509_crl(block))
            except ValueError as exc:
                raise CertificateRefused(f"{name} holds a CRL that cannot be read") from exc
    return found


def _utc(cert_or_crl, name: str) -> Optional[datetime.datetime]:
    """A time as an aware UTC datetime, on old and new cryptography."""
    value = getattr(cert_or_crl, name + "_utc", None)
    if value is None:  # cryptography before 42
        value = getattr(cert_or_crl, name)
        if value is not None:
            value = value.replace(tzinfo=datetime.timezone.utc)
    return value


def _subject(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string() or "(no subject)"


def _signed_by(tbs: bytes, signature: bytes, hash_algorithm, issuer_key) -> bool:
    """Whether ``issuer_key`` made ``signature`` over ``tbs``."""
    try:
        if isinstance(issuer_key, rsa.RSAPublicKey):
            issuer_key.verify(signature, tbs, padding.PKCS1v15(), hash_algorithm)
        elif isinstance(issuer_key, ec.EllipticCurvePublicKey):
            issuer_key.verify(signature, tbs, ec.ECDSA(hash_algorithm))
        else:
            return False
    except (InvalidSignature, TypeError, ValueError):
        return False
    return True


def _cert_signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        hash_algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return False
    if hash_algorithm is None:
        return False
    return _signed_by(cert.tbs_certificate_bytes, cert.signature,
                      hash_algorithm, issuer.public_key())


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _current(cert: x509.Certificate, now: datetime.datetime) -> None:
    if now < _utc(cert, "not_valid_before"):
        raise CertificateRefused(f"the certificate {_subject(cert)} is not valid yet")
    if now > _utc(cert, "not_valid_after"):
        raise CertificateRefused(f"the certificate {_subject(cert)} has expired")


def chain(leaf: x509.Certificate, cas: List[x509.Certificate],
          now: datetime.datetime) -> List[x509.Certificate]:
    """The path from ``leaf`` to a self-signed root among ``cas``, leaf
    first, each link checked; or :class:`CertificateRefused`."""
    path = [leaf]
    _current(leaf, now)
    while True:
        cert = path[-1]
        if len(path) > 1 and cert.issuer == cert.subject and _cert_signed_by(cert, cert):
            return path  # a root, from the trust file
        if len(path) >= MAX_DEPTH:
            raise CertificateRefused(f"the chain from {_subject(leaf)} is too long")
        issuers = [ca for ca in cas if ca.subject == cert.issuer
                   and ca not in path and _cert_signed_by(cert, ca)]
        if not issuers:
            raise CertificateRefused(
                f"{_subject(cert)} is not issued by a CA in the trust file")
        issuer = issuers[0]
        if not _is_ca(issuer):
            raise CertificateRefused(f"{_subject(issuer)} is not a CA")
        _current(issuer, now)
        path.append(issuer)


def _not_revoked(path: List[x509.Certificate],
                 lists: List[x509.CertificateRevocationList],
                 now: datetime.datetime) -> None:
    """Every certificate on ``path`` but its root has a current CRL from its
    issuer that does not list it."""
    for cert, issuer in zip(path, path[1:]):
        current = []
        for crl in lists:
            if crl.issuer != issuer.subject:
                continue
            if not _signed_by(crl.tbs_certlist_bytes, crl.signature,
                              crl.signature_hash_algorithm, issuer.public_key()):
                continue
            next_update = _utc(crl, "next_update")
            if next_update is not None and now > next_update:
                continue
            current.append(crl)
        if not current:
            raise CertificateRefused(
                f"no current CRL from {_subject(issuer)}: copy a newer one in")
        for crl in current:
            if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
                raise CertificateRefused(f"the certificate {_subject(cert)} is revoked")


def check(cert_der: Optional[bytes], spki: bytes,
          now: Optional[datetime.datetime] = None) -> Optional[str]:
    """Check a card key's certificate against the site's settings.

    ``cert_der`` is the certificate the card holds for the key (None if it
    holds none) and ``spki`` the key's own public key. Returns the
    certificate's subject when it passes, None when the site checks
    nothing, and raises :class:`CertificateRefused` otherwise.
    """
    trust = trust_path()
    if trust is None:
        return None
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cas = anchors(trust)
    if cert_der is None:
        raise CertificateRefused("the card holds no certificate for this key")
    try:
        leaf = x509.load_der_x509_certificate(cert_der)
    except ValueError as exc:
        raise CertificateRefused("the card's certificate cannot be read") from exc
    held = leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if held != spki:
        raise CertificateRefused("the card's certificate is for another key")
    path = chain(leaf, cas, now)
    revocation = crl_path()
    if revocation is not None:
        _not_revoked(path, crls(revocation), now)
    return _subject(leaf)
