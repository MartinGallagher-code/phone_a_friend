Smart cards
===========

Federal sites expect people to sign in with their PIV card, or a CAC in
the Department of Defense (HSPD-12; OMB M-19-17). From 2.9.0 a card can
lock a user's ``config.enc``, the file that holds their private keys, in
place of the passphrase: this is tier 1 below. From 2.12.0 a P-256 key
on the card can also be the identity key itself, so the key contacts
know you by never leaves the card: this is tier 2 (PAF-022).

Without a card, the passphrase protects ``config.enc``, and anyone who can
read the file, root included, can try passphrases against it offline.
With a card, there is nothing to guess: opening it takes the card and its
PIN, and the card locks after a few wrong PINs.


Using a card
------------

paf talks to the card through PKCS#11, with OpenSC's module, and needs
PyKCS11 for that::

   sudo dnf install opensc pcsc-lite      # RHEL; apt install opensc pcscd on Ubuntu
   sudo systemctl enable --now pcscd.socket
   pip install 'phoneafriend[card]'       # paf with PyKCS11

Then, with the card in the reader:

.. code-block:: bash

   paf card keys                          # the keys on the card, no PIN needed
   paf card add --with-recovery           # passphrase, then PIN, then a recovery passphrase
   paf card status                        # what locks the account
   paf                                    # from now on: the PIN, not the passphrase

``paf card add`` must be told ``--with-recovery`` or ``--without-recovery``
(see `Losing the card`_). It uses the card's key management key (PIV
slot 9D, which OpenSC shows as key id ``03``), or the only key there is;
``--key`` picks another by its id, and ``--token`` picks a card when
more than one is in a reader. Before it changes anything it asks the card
to unwrap once, with the PIN, so a card that cannot do it is found out
while the passphrase still works.

Every ``paf`` command, and the TUI, then asks for the card's PIN
(``PAF_PIN`` gives it, for scripts) in place of the passphrase.
``paf --recovery`` logs in with the recovery passphrase instead.
``paf card remove`` locks the account with a new passphrase again.
``PAF_PKCS11_MODULE`` names a PKCS#11 module other than OpenSC's.

The audit log records ``card_added`` and ``card_removed``, a log-in with
the card as ``login`` with ``method=card`` (``method=recovery`` for the
recovery passphrase), and a wrong PIN as ``login_failed``.


Checking the card's certificate
-------------------------------

A card's key alone says nothing about who issued the card, or whether it
has since been revoked. From 2.14.0 a site can make paf check the
certificate the card holds beside the key (PAF-048), with two settings,
set for every user (in ``/etc/profile.d``, say):

* ``PAF_CARD_TRUST`` names a PEM file of the agency's CA certificates: its
  roots and the CAs that issue its cards. A card key is then used only if
  the card holds a certificate for it (the one with the key's id, as PIV
  cards do) that carries that key, chains through CAs in the file to a
  self-signed root in it, and, like every certificate on the way, is
  within its validity period.
* ``PAF_CARD_CRL`` names a CRL file, or a directory of them, PEM or DER.
  With it, every certificate on the way but the root needs a current CRL
  from its issuer, signed by it, that does not list it. A CRL past its
  next update does not count, so the site must copy newer ones in before
  they lapse.

paf fetches nothing, neither CRLs nor OCSP answers: it reads only these
files, so it works the same on an air-gapped network. Without
``PAF_CARD_CRL`` a revoked card that has not expired still works; set it
where revocation matters. Everything fails closed: an unreadable file, or
a certificate paf cannot check, refuses the card.

The check runs before the card is asked for its PIN, every time paf first
uses a card key in a process: at ``paf card add`` and ``paf card
identity``, and at every log-in. A refused card says why (``the card is
refused: ...``) and is audited as ``card_certificate_refused``; a card that
passes is audited once a process as ``card_certificate_checked``, with the
certificate's subject. The recovery passphrase (``paf --recovery``) still
opens the account of a user whose card is refused.

What a card can and cannot do
-----------------------------

A PIV card holds keys that the issuing agency put there. The user cannot
add keys to an agency-issued card, so paf can only use the keys it already
carries. These are the keys that matter here:

* **Key management (slot 9D)**: for decryption or key agreement. This is
  the one paf can use.
* **PIV Authentication (9A)** and **Digital Signature (9C)**: each has its
  own purpose, and 9C asks for the PIN on every use. paf should not
  borrow either one to sign chat messages: NIST SP 800-57 asks for one
  key per purpose, and a PIN prompt per message would make chat unusable.

SP 800-78-5 lets a key-management key be RSA (2048 or 3072 bits) or
elliptic-curve (P-256 or P-384). **Which one a card carries is the
issuer's choice, and many issued cards carry RSA.** paf's identity key is
P-256, and every peer derives a conversation key from it by ECDH. So a
card's key can *be* the identity key only if it is P-256. That is why the
design has two tiers.


Tier 1: the card locks ``config.enc`` (any card)
------------------------------------------------

The config is encrypted, with AES-256-GCM as before, under a random key,
and that key is wrapped to the card's key, in software, with the card's
public key:

* **RSA card:** RSA-OAEP with SHA-256 (SP 800-56B). Some PKCS#11 modules,
  SoftHSM 2.6 among them, do OAEP only with SHA-1, which SP 800-56B also
  allows: ``paf card add`` falls back to it only when the card refuses
  SHA-256. ``paf card status`` shows which.
* **EC card (P-256 or P-384):** ECDH with an ephemeral key, HKDF-SHA256,
  and AES-256-GCM, as :func:`phone_a_friend.crypto.seal` does. The card
  does its half of the ECDH.

To log in, paf finds the card whose public key is the one in
``config.enc``, asks for the PIN, has the card unwrap the key, and
decrypts the config. From then on it runs as it does with a passphrase:
the identity and signing keys are in memory and nowhere else, and nothing
changes for the user's contacts.

What it does not give: the private keys still leave the card's protection
while paf runs, so malware running as the user can read them from memory,
as it can with a passphrase.

**The file.** A card-locked ``config.enc`` says ``"v": 3`` and holds the
card's public key, its id and label, the wrapped key, and the recovery
passphrase's wrapping of the same key, if there is one. paf 2.9.0 still
reads and writes every ``config.enc`` an earlier version wrote; an
earlier version cannot open a card-locked one, and says to upgrade.

.. warning::

   Upgrade every device an account logs in from to 2.9.0 before adding a
   card. A paf older than 2.9.0, still logged in elsewhere when the card
   is added, writes its next save over the card's lock, with the old
   passphrase. 2.9.0 itself refuses such a save and asks to log in again.

Adding a card does not change the keys inside ``config.enc``. A copy of
the file made before the card was added, a backup say, still opens with
the old passphrase.


Losing the card
---------------

A replacement card has a new key management key, and the old one is
often kept on the new card as a *retired* key. paf looks for the key by
its public key, wherever it is on the card, so a retired key that the
card's PKCS#11 module shows still opens the account.

If the issuer did not keep it, only the recovery passphrase opens the
account, if ``paf card add --with-recovery`` made one: keep it offline.
``paf --recovery card add`` then locks the account with the new card.
Without a recovery passphrase, a lost card means a new account. Which to
choose is the site's policy; agency key escrow is not built.


Tier 2: the identity key is the card's key (P-256 cards)
--------------------------------------------------------

When the card's key management key is P-256, it can be the identity key
itself. With the account already locked by the card (tier 1):

.. code-block:: bash

   paf card keys                          # is there a P-256 key? (shown as p256)
   paf card identity                      # the PIN; --key and --token as for add
   paf card status                        # identity key: on the card ...

paf first checks that the card's ECDH agrees with its public key, then:

* ``identity.json`` publishes the card key's public half. Contacts see a
  key change, as for any other, and compare safety numbers with you again
  (``paf verify``).
* The two places paf uses the identity private key, deriving a
  conversation key with a contact (:func:`phone_a_friend.crypto.pair_key`)
  and opening a sealed invite (:func:`phone_a_friend.crypto.unseal`), run
  their ECDH on the card, through
  ``card.CardIdentity``.
* A conversation key is worked out on the card once per contact and kept
  in ``config.enc``; otherwise every message would cost a card operation.
  So a stolen ``config.enc`` and PIN would open existing conversations,
  but never a new one, and no-one can be you to a new contact without the
  card itself.
* The old software identity key is kept in ``config.enc``, to read what
  was written with it; contacts keep your old public key for the same
  reason. Nothing written before the move becomes unreadable.
* The signing key stays in software, protected as in tier 1, for the
  reasons under `What a card can and cannot do`_.

The card is then needed for every log-in, and the recovery passphrase
alone no longer opens the account. ``paf card remove`` refuses, since the
key would go with the card. The audit log records ``identity_on_card``.

An RSA or P-384 card cannot take part, and ``paf card identity`` says so:
paf's identity keys are P-256 throughout the protocol, and anything else
would mean a new directory format, which every peer would need, and a
major version. Such a card still locks ``config.enc`` (tier 1).

**A lost card.** Its identity key is gone with it. If the account has a
recovery passphrase:

.. code-block:: bash

   paf --recovery card new-identity       # a new software identity key

gives the account a new identity key in software, and contacts see a key
change again. The conversation keys the card worked out are kept, so
existing conversations still read; anything sealed to the card's key
and not yet opened, such as an invite, is lost. ``paf --recovery card
add`` then locks the account with the new card, and ``paf card
identity`` moves the identity to it. The audit log records
``identity_replaced``. Without a recovery passphrase, a lost card means
a new account.

**The file.** The card lock in ``config.enc`` (``"v": 3``) gains an
``identity`` field naming the card and key that hold the identity, and
``config.enc`` itself holds ``card_identity``, the cached conversation
keys, and the old software key. paf 2.11 and earlier cannot use such an
account: upgrade every device first. Contacts on any version can still
talk to it, since to them it is a key change.


What is not verified
--------------------

The tests run against SoftHSM, a PKCS#11 token in files, with RSA-2048,
P-256 and P-384 keys, in CI, including ECDH on the token for tier 2. No
real PIV card or CAC has been tried yet, nor OpenSC's PIV driver, which is
what a site would use; whether a given card's key management key is
P-256, and so whether tier 2 is open to it, depends on its issuer.
