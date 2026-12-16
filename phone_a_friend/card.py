# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Smart cards (PIV cards and CACs) through PKCS#11 (PAF-022, tier 1).

A card locks a user's ``config.enc``: the config is encrypted with a random
key, and that key is wrapped to a key on the card (:func:`crypto.card_wrap`),
so opening the config needs the card and its PIN. The card's private key
never leaves it. This module finds the card's keys and asks the card to
unwrap; it loads the PKCS#11 module (OpenSC's, unless ``PAF_PKCS11_MODULE``
names another) through PyKCS11, which is imported only when a card is used:
``pip install 'phoneafriend[card]'``.
"""

from __future__ import annotations

import os
from typing import Callable, Dict, List, NamedTuple, Optional

from . import audit, crypto, pki

#: Where OpenSC's PKCS#11 module is, on RHEL and on Debian or Ubuntu.
MODULE_PATHS = (
    "/usr/lib64/opensc-pkcs11.so",
    "/usr/lib64/pkcs11/opensc-pkcs11.so",
    "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
    "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
    "/usr/lib/opensc-pkcs11.so",
)

#: The key a card uses by default: CKA_ID 03 is the PIV key management key
#: (slot 9D) under OpenSC, the key PIV keeps for this.
PREFERRED_ID = b"\x03"

#: DER of the named-curve OIDs, as CKA_EC_PARAMS holds them.
_CURVES = {
    bytes.fromhex("06082a8648ce3d030107"): ("p256", 65),
    bytes.fromhex("06052b81040022"): ("p384", 97),
}


class CardError(Exception):
    """The card, its PIN or its PKCS#11 module said no."""


class MechanismRefused(CardError):
    """The card does not do the unwrapping asked of it (RSA-OAEP with
    SHA-256, on some cards)."""


class CardKey(NamedTuple):
    """A key on a card that can lock an account."""

    token: str     # the card's token label
    key_id: bytes  # CKA_ID
    label: str     # CKA_LABEL
    spki: bytes    # the public key, SubjectPublicKeyInfo DER
    kind: str      # "rsa", "p256" or "p384"
    slot: int


def _pkcs11():
    try:
        import PyKCS11
    except ImportError as exc:
        raise CardError(
            "smart cards need PyKCS11: pip install 'phoneafriend[card]'"
        ) from exc
    return PyKCS11


def module_path() -> str:
    """The PKCS#11 module to load: ``$PAF_PKCS11_MODULE``, else OpenSC's."""
    env = os.environ.get("PAF_PKCS11_MODULE")
    if env:
        return env
    for path in MODULE_PATHS:
        if os.path.exists(path):
            return path
    raise CardError(
        "no PKCS#11 module found: install OpenSC (dnf install opensc), "
        "or set PAF_PKCS11_MODULE"
    )


def _text(value) -> str:
    if isinstance(value, (list, tuple)):
        value = bytes(value)
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value).strip().rstrip("\0")


class Card:
    """The cards in the readers, through one PKCS#11 module.

    ``pin`` is called with a token's label when that card needs its PIN.
    """

    def __init__(self, pin: Callable[[str], str], module: Optional[str] = None):
        self._P = _pkcs11()
        self._pin = pin
        self._lib = self._P.PyKCS11Lib()
        path = module or module_path()
        try:
            self._lib.load(path)
        except self._P.PyKCS11Error as exc:
            raise CardError(f"could not load the PKCS#11 module {path}: {exc}") from exc
        self._sessions: Dict[int, object] = {}  # slot -> logged-in session
        self._checked: set = set()  # keys whose certificate passed (PAF-048)

    def _const(self, name: str) -> int:
        return getattr(self._P.LowLevel, name)

    def keys(self, token: Optional[str] = None) -> List[CardKey]:
        """The keys on the cards present (on the card ``token`` only, if
        given) that can lock an account, read without the PIN."""
        P = self._P
        found = []
        try:
            slots = self._lib.getSlotList(tokenPresent=True)
            for slot in slots:
                info = self._lib.getTokenInfo(slot)
                label = _text(info.label)
                if not info.flags & self._const("CKF_TOKEN_INITIALIZED") or (
                        token is not None and label != token):
                    continue
                found += self._slot_keys(slot, label)
        except P.PyKCS11Error as exc:
            raise CardError(f"could not read the cards: {exc}") from exc
        return found

    def _slot_keys(self, slot: int, token: str) -> List[CardKey]:
        c = self._const
        session = self._lib.openSession(slot)
        try:
            keys = []
            for obj in session.findObjects([(c("CKA_CLASS"), c("CKO_PUBLIC_KEY"))]):
                key_id, label, key_type = session.getAttributeValue(
                    obj, [c("CKA_ID"), c("CKA_LABEL"), c("CKA_KEY_TYPE")])
                spki, kind = self._public(session, obj, key_type)
                if spki is not None:
                    keys.append(CardKey(token, bytes(key_id or b""),
                                        _text(label or ""), spki, kind, slot))
            return keys
        finally:
            session.closeSession()

    def _public(self, session, obj, key_type):
        """A public key object as SPKI DER and its kind, or (None, None)
        for one that cannot lock an account."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa

        c = self._const
        if key_type == c("CKK_RSA"):
            n, e = session.getAttributeValue(
                obj, [c("CKA_MODULUS"), c("CKA_PUBLIC_EXPONENT")])
            pub = rsa.RSAPublicNumbers(
                int.from_bytes(bytes(e), "big"), int.from_bytes(bytes(n), "big")
            ).public_key()
            kind = "rsa"
        elif key_type == c("CKK_EC"):
            params, point = session.getAttributeValue(
                obj, [c("CKA_EC_PARAMS"), c("CKA_EC_POINT")])
            curve = _CURVES.get(bytes(params))
            if curve is None:
                return None, None
            kind, size = curve
            point = bytes(point)
            if len(point) == size + 2 and point[:2] == bytes([4, size]):
                point = point[2:]  # DER OCTET STRING, as PKCS#11 says
            pub = ec.EllipticCurvePublicKey.from_encoded_point(
                crypto.CARD_CURVES[kind](), point)
        else:
            return None, None
        spki = pub.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)
        try:
            crypto.card_public_key(spki)
        except ValueError:
            return None, None  # RSA under 2048 bits
        return spki, kind

    def choose(self, key_id: Optional[str] = None,
               token: Optional[str] = None) -> CardKey:
        """The key to lock an account with: the one whose CKA_ID is
        ``key_id`` (hex), else 03, else the only one there is."""
        keys = self.keys(token)
        tokens = sorted({k.token for k in keys})
        if len(tokens) > 1:
            raise CardError(
                "more than one card is present (" + ", ".join(tokens)
                + "): name one with --token")
        if key_id is not None:
            try:
                wanted = bytes.fromhex(key_id)
            except ValueError as exc:
                raise CardError(f"--key takes the key's id in hex, not {key_id!r}") from exc
            matches = [k for k in keys if k.key_id == wanted]
        else:
            matches = [k for k in keys if k.key_id == PREFERRED_ID] or keys
        if len(matches) == 1:
            return matches[0]
        if not keys:
            raise CardError("no card with a usable RSA or EC key is present")
        if not matches:
            raise CardError(f"the card has no key with id {key_id}")
        raise CardError(
            "the card has more than one key: choose one with --key "
            "(paf card keys lists them)")

    def _login(self, key: CardKey):
        if key.slot in self._sessions:
            return self._sessions[key.slot]
        P = self._P
        session = self._lib.openSession(key.slot)
        try:
            session.login(self._pin(key.token))
        except P.PyKCS11Error as exc:
            # a log-in is the whole process's: another Card may hold it
            if exc.value != self._const("CKR_USER_ALREADY_LOGGED_IN"):
                session.closeSession()
                raise self._pin_error(key.slot, exc) from exc
        self._sessions[key.slot] = session
        return session

    def _pin_error(self, slot: int, exc) -> CardError:
        c = self._const
        if exc.value in (c("CKR_PIN_INCORRECT"), c("CKR_PIN_LEN_RANGE")):
            try:
                flags = self._lib.getTokenInfo(slot).flags
            except self._P.PyKCS11Error:
                flags = 0
            if flags & c("CKF_USER_PIN_LOCKED"):
                return CardError("wrong PIN, and the card's PIN is now locked: "
                                 "ask whoever issued the card to reset it")
            if flags & c("CKF_USER_PIN_FINAL_TRY"):
                return CardError("wrong PIN: one more wrong PIN locks the card")
            return CardError("wrong PIN")
        if exc.value == c("CKR_PIN_LOCKED"):
            return CardError("the card's PIN is locked: ask whoever issued "
                             "the card to reset it")
        return CardError(f"the card refused the PIN: {exc}")

    def find(self, spki: bytes) -> CardKey:
        """The key on a card present whose public key is ``spki``."""
        for key in self.keys():
            if key.spki == spki:
                return key
        raise CardError("the card that locks this account is not in a reader")

    def certificate(self, key: CardKey) -> Optional[bytes]:
        """The DER certificate the card holds for ``key`` (the one with its
        CKA_ID), or None."""
        c = self._const
        session = self._lib.openSession(key.slot)
        try:
            certs = session.findObjects([(c("CKA_CLASS"), c("CKO_CERTIFICATE")),
                                         (c("CKA_ID"), key.key_id)])
            if not certs:
                return None
            return bytes(session.getAttributeValue(certs[0], [c("CKA_VALUE")])[0])
        except self._P.PyKCS11Error as exc:
            raise CardError(f"could not read the card's certificate: {exc}") from exc
        finally:
            session.closeSession()

    def _check_certificate(self, key: CardKey) -> None:
        """Refuse ``key`` unless its certificate meets ``PAF_CARD_TRUST``
        and ``PAF_CARD_CRL`` (:mod:`pki`); checked once per Card."""
        if pki.trust_path() is None or key.spki in self._checked:
            return
        try:
            subject = pki.check(self.certificate(key), key.spki)
        except pki.CertificateRefused as exc:
            audit.event("card_certificate_refused", None, token=key.token,
                        key=key.key_id.hex(), reason=str(exc))
            raise CardError(f"the card is refused: {exc}") from exc
        audit.event("card_certificate_checked", None, token=key.token,
                    key=key.key_id.hex(), subject=subject)
        self._checked.add(key.spki)

    def _private(self, key: CardKey):
        """(a logged-in session, the private key of ``key``), once the
        key's certificate has passed any check the site asks for."""
        self._check_certificate(key)
        session = self._login(key)
        c = self._const
        privs = session.findObjects([(c("CKA_CLASS"), c("CKO_PRIVATE_KEY")),
                                     (c("CKA_ID"), key.key_id)])
        if not privs:
            raise CardError(f"the card has the public key {key.key_id.hex()}, "
                            "but not its private key")
        return session, privs[0]

    def derive(self, key: CardKey, point: bytes) -> bytes:
        """The P-256 ECDH secret of ``key`` and the public key ``point``
        (tier 2: the identity key is the card's)."""
        session, priv = self._private(key)
        try:
            return self._derive(session, priv, point, 32)
        except self._P.PyKCS11Error as exc:
            raise CardError(f"the card could not do ECDH: {exc}") from exc

    def unwrap(self, spec: dict) -> bytes:
        """Ask the card to unwrap a key :func:`crypto.card_wrap` wrapped."""
        key = self.find(crypto.b64d(spec["pub"]))
        session, priv = self._private(key)
        c = self._const
        P = self._P
        privs = [priv]
        alg = spec["alg"]
        try:
            if alg.startswith("rsa-oaep-"):
                hash_name = alg[len("rsa-oaep-"):]
                if hash_name == "sha256":
                    mech = P.RSAOAEPMechanism(c("CKM_SHA256"), c("CKG_MGF1_SHA256"))
                elif hash_name == "sha1":
                    mech = P.RSAOAEPMechanism(c("CKM_SHA_1"), c("CKG_MGF1_SHA1"))
                else:
                    raise CardError(f"unknown card algorithm: {alg}")
                return bytes(session.decrypt(
                    privs[0], crypto.b64d(spec["wrapped"]), mech))
            if alg in ("ecdh-p256", "ecdh-p384"):
                return crypto.card_unwrap_ec(
                    self._derive(session, privs[0], crypto.b64d(spec["eph"]),
                                 32 if alg == "ecdh-p256" else 48), spec)
            raise CardError(f"unknown card algorithm: {alg}")
        except P.PyKCS11Error as exc:
            if exc.value in (c("CKR_MECHANISM_INVALID"), c("CKR_ARGUMENTS_BAD"),
                             c("CKR_MECHANISM_PARAM_INVALID")):
                raise MechanismRefused(
                    f"the card cannot unwrap with {alg}: {exc}") from exc
            raise CardError(f"the card could not unwrap the key: {exc}") from exc

    def _derive(self, session, priv, eph_point: bytes, size: int) -> bytes:
        """The ECDH secret of the card's key and ``eph_point``."""
        c = self._const
        template = [
            (c("CKA_CLASS"), c("CKO_SECRET_KEY")),
            (c("CKA_KEY_TYPE"), c("CKK_GENERIC_SECRET")),
            (c("CKA_VALUE_LEN"), size),
            (c("CKA_TOKEN"), False),
            (c("CKA_SENSITIVE"), False),
            (c("CKA_EXTRACTABLE"), True),
        ]
        secret = session.deriveKey(
            priv, template, self._P.ECDH1_DERIVE_Mechanism(eph_point))
        try:
            return bytes(session.getAttributeValue(secret, [c("CKA_VALUE")])[0])
        finally:
            session.destroyObject(secret)

    def close(self) -> None:
        """Log out of every card this logged in to."""
        for session in self._sessions.values():
            try:
                session.logout()
                session.closeSession()
            except self._P.PyKCS11Error:
                pass
        self._sessions.clear()


class CardIdentity:
    """A user's identity key on a card (PAF-022, tier 2), in place of the
    software key: it does ECDH on the card, as
    ``ec.EllipticCurvePrivateKey.exchange`` would, and knows its public
    key. Only a P-256 key can be one."""

    def __init__(self, card: Card, key: CardKey):
        from cryptography.hazmat.primitives import serialization

        if key.kind != "p256":
            raise CardError(
                f"the card's key {key.key_id.hex()} is {key.kind.upper()}, and "
                "an identity key must be P-256; paf card add can still lock "
                "config.enc with it")
        self.card = card
        self.key = key
        self._pub = serialization.load_der_public_key(key.spki)

    def public_key(self):
        return self._pub

    def exchange(self, algorithm, peer_public_key) -> bytes:
        from cryptography.hazmat.primitives import serialization

        point = peer_public_key.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return self.card.derive(self.key, point)
