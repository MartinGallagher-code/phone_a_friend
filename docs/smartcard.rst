Smart-card sign-in (proposed)
=============================

.. note::

   This is a design, not a feature: nothing on this page is built. It is
   here for the owner to decide whether to build it, change it, or drop it
   (PAF-022).

Federal sites expect people to sign in with their PIV card, or a CAC in
the Department of Defense (HSPD-12; OMB M-19-17). Today paf asks for a
passphrase, and the passphrase protects ``config.enc``, which holds the
user's private keys. Anyone who can read ``config.enc``, root included,
can try passphrases against it offline. This page proposes how a card
could take the passphrase's place.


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


Tier 1: the card unlocks ``config.enc`` (any card)
--------------------------------------------------

The random key that encrypts ``config.enc`` is wrapped to the card's
key-management key, instead of being derived from the passphrase:

* **RSA card:** RSA-OAEP (SHA-256). The card decrypts.
* **EC card:** a sealed box as in :func:`phone_a_friend.crypto.seal`.
  paf stores an ephemeral public key, and the card does the ECDH.

To sign in, paf reads the card, asks for the PIN, has the card unwrap the
key once, and decrypts ``config.enc``. From then on it runs as it does
today: the identity and signing keys are in memory and nowhere else.

What it gives:

* No passphrase to guess. Root, or anyone with a backup, needs the card
  and its PIN, and the card locks after a few wrong PINs.
* It works with every PIV card and CAC, RSA or EC, and nothing changes
  for the user's contacts.
* Only ``config.enc``'s wrapper changes. A version that has this reads
  every ``config.enc`` written before it, so it is a minor version. An
  older client cannot open a card-wrapped ``config.enc``, and says so.

What it does not give: the private keys still leave the card's protection
while paf runs, so malware running as the user can read them from memory,
as it can today.

**Losing the card.** A replacement card has a new key-management key, and
the old one is usually kept on the new card as a *retired* key (up to 20
of them). paf would try the retired keys too. If the issuer did not keep
it, the account can be recovered only from a second wrapping made when
the card was added: either a recovery passphrase, kept offline, or the
agency's key escrow. Which one is a site's policy decision, and the
recovery passphrase would be optional.


Tier 2: the identity key is the card's key (P-256 cards only)
-------------------------------------------------------------

When the card's key-management key is P-256, it can be the identity key
itself:

* ``identity.json`` publishes the card key's public half, and contacts
  see a key change, which they verify as they would any other.
* The two places paf uses the identity private key, deriving a
  conversation key with a contact (:func:`phone_a_friend.crypto.pair_key`)
  and opening a sealed invite (:func:`phone_a_friend.crypto.unseal`), run
  their ECDH on the card. In the code this is a small seam: an object
  with ``exchange()`` and ``public_key()`` in place of the software key.
* Conversation keys are derived once per contact and kept in
  ``config.enc``. Otherwise every message would cost a card operation.
  Then a stolen ``config.enc`` and PIN would open existing conversations,
  but never a new one.
* The signing key stays in software, protected as in tier 1, for the
  reasons under `What a card can and cannot do`_.

An RSA card cannot take part. Making it possible would mean RSA identity
keys throughout the protocol, so every peer would have to change: a new
directory format, and a major version.


The pieces
----------

* **PKCS#11 through OpenSC**, which RHEL ships. PyKCS11 or python-pkcs11
  provides the Python binding, as an optional extra
  (``pip install phoneafriend[card]``), so ``paf.pyz`` and the RPM run
  without it. Whether EPEL packages either binding for EL8 and EL9 is
  still to check.
* **FIPS.** The card's own FIPS 140 validation covers what happens on
  it. AES-GCM, HKDF and PBKDF2 stay in the host's OpenSSL, as today.
* **Commands:** ``paf card add`` (wrap the current account to the card;
  ask for a recovery passphrase, or skip it), ``paf card remove``,
  ``paf card status``, and ``--card`` on ``paf register``. The TUI asks
  for the PIN in place of the passphrase.
* **Tests:** SoftHSM2 as the token in CI, with an RSA-2048 and a P-256
  key, and a recorded check with a real card. Coverage stays at 100%.
* **Audit log:** ``card_added``, ``card_removed``, ``login`` with
  ``method=card``, and wrong PINs.


Decisions for the owner
-----------------------

1. **Tiers.** Build tier 1 only, both tiers, or neither. Tier 1 is what a
   site asks for ("sign in with the card") and works everywhere. Tier 2
   is stronger, but only P-256 cards can use it, and it makes every
   message read touch cached keys.
2. **Recovery.** An optional recovery passphrase, agency escrow, or none
   (a lost card then means a new account).
3. **PIN and passphrase.** Card and PIN alone, or card, PIN and the
   passphrase, which sites with a "something you know" rule for the
   application may want.
4. **Binding.** PyKCS11 or python-pkcs11, after checking what EPEL ships.
