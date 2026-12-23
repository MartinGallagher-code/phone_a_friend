.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

Security model
==============

For an agency's System Security Plan, :doc:`sp800-53` maps what follows to
the NIST SP 800-53 Rev. 5 controls.

* Access control is layered: the filesystem permissions of the shared
  directory decide *who can see the files at all*; encryption decides *who
  can read the messages*.
* Direct messages are encrypted with a key derived from the static-static
  P-256 Diffie-Hellman secret of the two participants — readable only by
  someone holding one of the two private keys **and** the peer's public key.
  That holds while the key you hold for a contact really is theirs: see
  *What is authenticated*, below.
* Group messages are encrypted with a key derived from the group's symmetric
  key, held only by members who accepted an invite.
* Invites and invite replies are "sealed" (ephemeral P-256 ECDH → HKDF →
  AES-256-GCM) to the recipient's public identity key.
* All ciphertexts are authenticated (AEAD); tampered files are ignored.
* Every message is signed with its sender's signing key (since 2.5;
  *Signed messages*, below), so a member of a group cannot write as
  another.
* When someone is removed from a group or leaves it, the group gets a new
  key, sent to the members who stay (since 2.4; *Changing a group's key*,
  below).

What is authenticated
---------------------

Anyone who can write to the shared directory can drop a file into another
user's ``invites/<name>/`` or ``replies/<name>/`` (they are drop boxes,
mode 1777), and seal it to that user's public key. Before 2.1 a client
believed what such a file said, so another user of the share could put their
own key in place of a contact's and read what was sent "to" that contact,
invite people in someone else's name, end anyone's chat or throw anyone out
of a group (PAF-009). Since 2.1 every invite and reply is checked first:

* **The sender must be a registered user**: a valid name, not yours, with a
  ``users/<name>/identity.json``.
* **On a multi-user system, the file must be the sender's**: a plain file
  (not a symlink) owned by the same Unix account as the sender's
  ``identity.json``. No one else can make such a file. Where everyone shares
  one account (a service account, NFS with ``all_squash``, a Syncthing
  folder), every file passes, and the checks below are what count.
* **A key it carries must be the sender's**: an invite's or an acceptance's
  ``from_pub`` must be the P-256 key the sender's ``identity.json``
  publishes (or, from a 0.x client, the X25519 key it lists as replaced, or
  publishes while still on 0.x).
* **A public key must be a point on P-256**: a key from an
  ``identity.json`` or a stored contact is checked with
  :func:`phone_a_friend.crypto.is_public_key`, and every key agreement parses
  the peer's key again with :func:`phone_a_friend.crypto.load_public_key`.
  Both refuse a key of the wrong length or not on the curve, so no ECDH is
  ever done with an invalid point.
* **An acceptance must answer an invite you sent**: one with no matching
  invite in your config (in memory, or on disk, where another device of
  yours may have written it) is dropped, and your contacts do not change.
* **Replies that carry no key are signed**: a decline, a group join, an
  unfriend notice, a group removal, a group key change and a group leave
  notice carry
  ``"auth"``, an HMAC-SHA256 over the reply under a key derived with HKDF
  from the static-static ECDH secret of sender and recipient, which only
  those two can compute. For a group removal, key change or leave notice the
  key also takes in a key of the group (the newest the sender holds; the
  recipient tries every key of the group it holds), so only a member of the
  group can send one, and one that is not signed is refused whoever owns
  its file. The recipient checks it
  against the key it holds for the sender: their stored key if they are a
  contact, otherwise the one their ``identity.json`` publishes.
* **Clients before 2.1 sign nothing.** Their unsigned decline, join or
  unfriend notice is still honoured when the file's owner shows it is
  theirs: on a multi-user system, where the sender's ``identity.json``
  belongs to another account than yours. Elsewhere, and for any unsigned
  group removal (an account cannot show that its owner is in the group), it
  is ignored with a notice. Upgrade everyone who shares a directory.
* **A contact's key is never replaced** (trust on first use). Your client
  compares each contact's stored key with the one their ``identity.json``
  publishes, every time it polls. A different key, there or in an invite or
  reply, is not taken: it is recorded, the contact is marked ``!`` and you
  are told once, "bob's key changed — /verify bob". From 2.6.1, paf sends
  that contact no direct message until you compare safety numbers and
  accept the new key ("not sent: bob's key changed ..."), and logs
  ``send_refused``: the old key may be the one that was stolen, and the
  holder of the new one could not read it anyway. Before 2.6.1, messages
  kept going to the old key. Group messages are not held: the group key does
  not change with a member's identity key, so a member who may be
  compromised is removed from the group (which gives it a new key) and
  invited again under the new key.

Anything refused is deleted from your drop box, with a notice that names the
sender it claimed to be from ("refused a chat invite claiming to be from
alice: the key in it is not alice's"). A reply about nothing of yours (an
answer to no invite, a removal from a group you are not in) is dropped
without one.

``users/``, ``invites/`` and ``replies/`` themselves get the sticky bit
(mode 1777 when the client makes them; on login it adds the bit to one its
user owns), so no one can rename another user's directory away and put an
``identity.json`` of their own in its place. On a share set up before 2.1 by
someone else, the directories' owner, or root, can do it:
``chmod +t users invites replies``.

Since 2.1.7 ``dm/`` and ``groups/`` are made the same way, mode 1777, when
the first user registers (PAF-017). Before, they were made as the parents of
the first chat's or group's directory, with the umask of whoever made it:
often 755 or 700, so no one else could start a chat or a group, and without
the sticky bit, so anyone who could write there could rename another pair's
or group's directory away. On a share where they already exist, their owner,
or root, can run ``chmod 1777 dm groups``.

Verifying a contact
-------------------

The first key you hold for someone comes from their ``identity.json``, on
trust. To check it, compare **safety numbers**: ``/verify bob`` in the TUI
(or Verify in a chat's menu), or ``paf verify bob``. The safety number is 60
digits in 12 groups of five, from SHA-256 over both public keys, sorted, so
bob sees the same number for you, once you are his contact with your present
key and he is yours with his. Compare every digit, in person or by phone
(not through phone_a_friend itself): if they match, each of you holds the
other's real key. Say so, and paf marks the contact verified: ``✓`` in the
left pane and the chat's title, "verified" in ``paf status``. The mark is
for that key: unfriending clears it, and so does a key change.

When a contact's key changes, ``/verify`` shows the safety number for the
**new** key. Accept it only if it matches the one they read you; paf then
moves the contact to the new key, marks it verified, and sends them a chat
invite, since whoever made the new key no longer has yours. If the key
changes again while the number is on screen, nothing is accepted.

A contact who has just registered again has no contacts, so their paf shows
no number for you yet: there is nothing to compare, and paf cannot tell that
from a key someone else put there. Have them confirm in person or by phone
that they did register again before you accept. Accepting marks them verified,
so compare the numbers as soon as they have accepted your invite, and unfriend
them if a digit differs.

Mixing versions
---------------

2.1 reads everything 2.0 writes, and 2.0 reads everything 2.1 writes (it
ignores the ``"auth"`` field and the new config keys, and keeps them when it
saves). Only forged files are newly refused, and the unsigned notices of a
2.0 client, as described above.

Passphrases
-----------

Without a smart card, the passphrase is all that protects ``config.enc``,
and anyone who can read the file, root included, can guess at it offline
(below). From 2.13.0 a new passphrase must meet the rules of NIST
SP 800-63B (PAF-043), wherever it is set: ``paf register``,
``paf passphrase``, ``paf card remove`` and a card's recovery passphrase.

* **At least 15 characters**, the SP 800-63B-4 floor where a passphrase is
  the only factor, and at most 128. A site can raise the minimum with
  ``PAF_PASSPHRASE_MIN``, never lower it. A few unrelated words make a long
  passphrase that is easy to remember.
* **No composition rules**: no demand for a digit or a symbol, which
  SP 800-63B advises against.
* **Not predictable**: paf refuses one that repeats too few characters, is
  a run of letters, digits or keys (``abcdef…``, ``qwerty…``), is mostly
  the user's name or this program's, or is on a short list of long
  passphrases that are common anyway. ``PAF_PASSPHRASE_BLOCKLIST`` adds a
  site's own list, of leaked passwords say; one that cannot be read
  refuses every new passphrase rather than being skipped.

Characters are counted after Unicode NFKC normalisation, and the lists are
compared ignoring case, spaces and punctuation. A passphrase set before
2.13.0 still opens its account; ``paf passphrase`` changes it, and the
audit log records ``passphrase_changed``. A device still logged in with
the old one must log in again before it saves. Changing a passphrase does
not help if ``config.enc`` was copied first: the copy still opens with the
old one (:doc:`administration`, *When a key is compromised*).

These rules are kept by the client, and paf has no server: a user who runs
a changed paf can set any passphrase they like, as they could choose to
write it down. They hold for everyone who runs paf as it is shipped.


What the filesystem cannot stop
-------------------------------

The checks above lean on the filesystem: on who owns a file, and on the
sticky bit. Three cases fall outside them.

* **Root** can read every file in the shared directory, ``config.enc``
  included, delete or replace any file, and make a file owned by any
  account, so the ownership checks do not hold against root. What root
  holds of yours is a ciphertext to guess passphrases against, each guess
  costing 600,000 PBKDF2 iterations, so a long passphrase is the defence.
  Root could also replace someone's ``identity.json``: a contact who already
  holds their key sees a key change, since a key is never replaced; someone
  taking a first key trusts root's. Comparing safety numbers catches both.
  This says nothing of root on the machine your client runs on, which can
  watch the process itself.
* **One Unix account shared by several people** (a service account, NFS
  with ``all_squash``, a synced folder) separates no one: each of them can
  read every ``config.enc``, delete or replace any file, and every file
  passes the ownership check. Each person's passphrase is then the only
  thing between the others and their private key.
* **Several devices of one user** share one ``config.enc``. From 2.6.6 a
  save merges what another device saved since this one last read or wrote
  the file, rather than writing over it:

  * A change only one device made is kept.
  * Where both changed the same thing, read markers and times keep the
    later, lists (invites sent) are joined, and anything else is the saving
    device's.
  * A contact or group one device removed stays removed, so an unfriend or
    a leave is not undone by a device that still held it.
  * A group both devices gave a new key keeps the one with the higher
    epoch, and holds the other for reading.

  The read, merge and write run under a lock on ``users/<name>/config.lock``
  (``flock``), so two saves at once do not lose either. Where the file
  system cannot lock, the save goes ahead without it, and two saves in the
  same instant can still lose one. A device takes in what the others saved
  when it next saves; until then it shows what it read. A device on a paf
  older than 2.6.6 still writes over the file, so this holds once every
  device has been upgraded. Before 2.6.6 the last save won, and a change made on one device could be undone by
  another. An acceptance is also checked against the invites in the config
  on disk as well as in memory, as before.

Reporting a vulnerability
-------------------------

Report a vulnerability privately, through GitHub private vulnerability
reporting, not in a public issue. `SECURITY.md
<https://github.com/MartinGallagher-code/phone_a_friend/blob/main/SECURITY.md>`_
says how, what is in scope, how quickly reports are answered, and which
versions get fixes.

Signed messages
---------------

The conversation's key shows only that a message was written by someone
who holds it: in a group, any member. So since 2.5 each message also
carries ``"sig"``, an ECDSA signature (P-256, SHA-256; FIPS 186-5) by its
sender's signing key, inside the encrypted file. It covers the
conversation (its AAD: the DM's pair or the group's id), the file's name,
and the message's sender, time and text, so a signed message cannot be
changed, given another sender or time, or copied into another file or
another conversation.

Each reader checks it against the signing key it holds for the sender
(*The signing key*, below). In a direct chat the sender must also be one of the two people
in it. A message that fails is not shown as its claimed sender's: it shows
as ``?`` with "refused a message claiming to be from alice: it is not signed
by alice's signing key" in place of its text, and the refusal goes to the audit log
(``message_refused``) once per message.

A message with no signature is refused too once its sender signs: each
user's client records when it began signing every message (when the
signing key was made: at registration, or at the first log-in with 2.5),
and publishes that time with the key, as ``"signs_since"`` in
``identity.json`` and ``"since"`` in the signing key notice, which a
contact pins with the key. An unsigned message claiming to be from that
user and dated from then on is refused: "it is not signed, and alice has
signed every message since 2026-12-15". So is one from a device of theirs
still on an older paf: upgrade every device. Such a device also rewrites
``identity.json`` without the signing key each time it logs in; a member
who has seen the key keeps it, but until a 2.5 device of theirs logs in
again, one who has never seen it has no key to check their messages
against, and refuses them.

An unsigned message dated before then, or from someone whose paf does not
sign (older than 2.5, with no signing key), is shown with ``(unsigned)``
after its sender's name: the history from before 2.5 stays readable. It
proves only that its writer holds the conversation's key, as before; the
date is the writer's to choose, so someone who holds the key can still put
an ``(unsigned)`` message into the past. Read ``(unsigned)`` as "not
proven". Clients before 2.5 read signed messages as they read any other,
and pass the signature by.

The signing key
~~~~~~~~~~~~~~~

Each user has a signing key of its own, a P-256 key pair made at random
(FIPS 186-5) beside their identity key, which is used only for key
agreement: SP 800-57 Part 1 (5.2) asks that a key serve one purpose, so
neither key is used for the other's. The private signing key is kept in
``config.enc`` with the identity key; the public one is published in
``identity.json`` as ``"sign_pub"``. An account made before 2.5 gets one
the first time it logs in with 2.5.

A signing key published in ``identity.json`` shows nothing about who put
it there, so a contact's is tied to the identity key you hold for them, the
one safety numbers verify. Each client sends each contact a *signing key
notice*, a reply carrying its signing key and signed like the others with
HMAC-SHA256 under a key from the static-static ECDH secret of the two
(*What is authenticated*, above), which only the holder of that identity
key could have made. The contact keeps (pins) the key it carries, and
checks that contact's messages against it from then on, whatever
``identity.json`` later says. A notice is sent when a chat starts (an
invite accepted), at log-in to any contact who has not had the current
key, and when you accept a contact's new key with ``/verify``; a client
that lacks a contact's key asks for it in its own notice. One with no
signature is refused, whoever owns the file. A paf before 2.5 drops the
notice unread.

Messages from someone who is not your contact (another member of a group)
are checked against the signing key their ``identity.json`` publishes,
taken on trust the first time your client sees it, as their identity key is
for anything else, and kept from then on: an ``identity.json`` that later
shows another signing key, or none, does not move it, unless it also shows
another identity key (they registered again). A contact's is found the same
way until their first notice reaches you. A message signed with a key
its sender no longer has, after they registered again, is refused like any
other whose signature does not match.

Changing a group's key
----------------------

Before 2.4 a removed member's client threw the group key away when it saw
the notice, but nothing made it: a removed member who kept the key could go
on reading. Since 2.4 the group gets a new key when someone leaves it or is
removed.

* **Who is in a group.** Each member's client writes a member record into
  the group's ``msgs/`` (:doc:`storage`), encrypted under a key derived
  from the group key and owned by the member's own account. A record counts
  only when its file belongs to the account of the user it names. A
  removed member's records are ignored, unless one opens with a key the
  group got after they were removed, which only someone invited back can
  have.
* **Removing someone.** Your client sends them the removal notice, then
  makes a new random key and seals it to each other member on the list, in
  a key change signed with the old group key (*What is authenticated*,
  above), and from then on writes with the new one. The key change also
  carries the group's older keys, and the names of those removed.
* **Someone whose account is gone.** A member whose ``users/<name>/`` the
  administrator deleted has records no one can check against an account,
  so they are on no list, yet may still hold the key. Since 2.6.3 paf lists
  them (``paf status``, and the TUI when the group is opened) and removing
  them changes the key, with no notice to send. Before, ``paf remove``
  answered "no such user" and the key stayed as it was.
* **Leaving.** Your client sends each member a signed leave notice and
  forgets the group. The member whose name comes first of those left makes
  the new key, so one member does it, not all.
* **Taking a new key.** A key change is taken only from a member: one that
  is unsigned, malformed, or from someone the group has removed is refused,
  with a notice. Two members who change the key at once both send theirs;
  every client keeps the same one of the two (the one whose SHA-256 is
  lower) and holds the other too, so whatever was sent with either stays
  readable. A key change older than the key a client has is kept for
  reading only.
* **History.** Every client keeps the group's older keys and reads with
  them, and an invite carries them, so someone who joins later reads the
  group from its start, as before.
* **Older clients.** A paf older than 2.4 cannot take a new key, and would
  be cut off by one. So the key changes only if every member on the list
  publishes ``"group-rekey"`` in its ``identity.json`` (2.4 does, from its
  first log-in), and no registered user who has written in the group is
  missing from the list (a member on an older paf writes no record).
  Otherwise it stays as it was, and you are told whose paf is too old, or
  who wrote without a record: once they have run 2.4, or been removed, the
  key can change. Your client says who got the new key. A member on an
  older paf who has never written in the group cannot be seen at all, and
  loses the group at the next change, until they upgrade and are invited
  again.

What a removed member can still do: read everything written before their
removal, as they always could; and, until the new key reaches everyone,
read what a member who has not yet seen it writes with the old one.

Out of scope
------------

* Forward secrecy, unless users turn it on (:doc:`forward-secrecy`).
* Messages with no signature, shown ``(unsigned)``: those dated before
  their sender began signing, or from a member on an older paf, prove only
  that their writer holds the conversation's key (*Signed messages*,
  above).
* Your first key for someone, which comes from their ``identity.json`` on
  trust: compare safety numbers.
* Replays where everyone shares one Unix account: someone who copied a
  signed notice from your drop box before your client read it can deliver
  it again later (on a multi-user system the copy is theirs, and refused).
* Traffic analysis. DM directory names no longer show who talks to whom
  (*What a listing still shows*, below), but file names reveal timing, and
  file ownership reveals who writes where. Group names are encrypted in ``meta.json``, but its owner
  and the number and timing of a group's messages are visible.
* Cutting a removed member off from a group in which a member runs a paf
  older than 2.4 (*Changing a group's key*, below), or a member this client
  cannot see.

What a listing still shows
--------------------------

Since 2.0, a DM directory is named ``dm/<32 hex characters>``, the first
16 bytes of ``HKDF-SHA256(pair key, "paf-dm-dir-v2")``. The pair key comes
from the two users' P-256 ECDH, so only those two can compute the name or
tell whose it is; the AEAD's associated data still names the pair, so a file
cannot be moved into another pair's directory unnoticed. Anyone who can list
the shared directory still sees:

* how many DMs and groups exist, and how many messages each holds;
* sizes and times: message file names begin with their send time, and every
  file has a size and modification time;
* who wrote each file: on a multi-user system each message file is owned by
  its sender's Unix account, so ``ls -l`` in a DM directory shows the two
  accounts writing there. Encryption cannot hide this; only a shared service
  account or a setuid helper could;
* user names, group owners and presence (below);
* while a pair moves from 1.x, the old ``dm/<a>__<b>`` directory, until both
  have run 2.0: each client moves the files it owns (the sticky bit lets
  only a file's owner move it) and removes the old directory once empty.

Search
------

``/search`` decrypts messages in memory, through the same cache the TUI
keeps for open conversations, and matches there. Nothing decrypted is
written: there is no index, on the shared directory or in your home, which
would undo the encryption. A search therefore costs one decryption per
message the first time in a session, and none after.

Presence
--------

Presence, typing and read receipts are **on by default**. They are written
to ``beacons/<name>.<device>.json``; ``/presence off`` in the TUI, or
``paf presence off``, stops writing it and deletes yours. Anyone who can
list the shared directory sees, from that file's name and modification time,
*that* a user is active and roughly when, and how many conversations they
have (one entry each). Only people in a conversation can tell which entry is
theirs or read it: the read marker and typing time in it are encrypted with
keys derived from that conversation's key.

Audit log
---------

Every ``paf`` command and the TUI write one line for each security event to
an audit log, for sites whose controls (NIST SP 800-53's AU family, for
instance) need a record of them. ``PAF_AUDIT`` says where:

* ``syslog`` (the default): the local syslog socket (``/dev/log``), facility
  ``authpriv``, as ``paf[PID]``. On RHEL that lands in ``/var/log/secure``,
  which only root can read, and in the journal
  (``journalctl -t paf``, as root). Where there is no syslog socket, as in
  most containers, nothing is written.
* ``file:PATH``: appended to ``PATH``, each line after its UTC time.
* ``off``: nothing is written.

A ``file:`` that cannot be opened, or a value paf does not know, gets one
warning on stderr when paf starts, and paf runs on without a log. A line that
cannot be written is dropped without a word, so that the log can never stop
someone reading their messages.

Each line is ``key=value`` fields, starting with ``event``, ``user`` (the
paf user name) and ``uid`` (the Unix account that ran paf, which, unlike the
name, the filesystem vouches for)::

   event=invite_sent user=alice uid=1001 peer=bob kind=contact
   event=refused user=alice uid=1001 file=01765700000123456789-ab12cd34.json reason="refused a chat invite claiming to be from mallory: no such user"

A value that is not plain is written as a JSON string, so a name in a
refused file cannot start a line of its own. The events:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Event
     - When
   * - ``register``
     - a user registered
   * - ``login``
     - a user logged in (every paf command and the TUI log in)
   * - ``login_failed``
     - a log-in failed: wrong passphrase, or no such user
   * - ``fips_refused``
     - PAF_FIPS_REQUIRED=1 and OpenSSL was not in FIPS mode
   * - ``invite_sent``
     - the user invited peer to a chat, or to group
   * - ``invite_accepted``
     - the user accepted peer's invite
   * - ``invite_declined``
     - the user declined peer's invite
   * - ``reply_accepted``
     - peer accepted the user's invite
   * - ``reply_declined``
     - peer declined the user's invite
   * - ``contact_removed``
     - the user ended their chat with peer
   * - ``removed_by_peer``
     - peer ended their chat with the user
   * - ``group_member_removed``
     - the user removed peer from group
   * - ``group_left``
     - the user left group
   * - ``group_member_left``
     - peer left group
   * - ``removed_from_group``
     - peer removed the user from group
   * - ``group_rekeyed``
     - the user gave group a new key (epoch), sent to members
   * - ``group_key_kept``
     - group's key could not change, with the reason
   * - ``group_key_received``
     - peer gave group a new key (epoch)
   * - ``group_created``
     - the user created group
   * - ``group_renamed``
     - the user renamed group (the name is not logged)
   * - ``group_deleted``
     - the user deleted group
   * - ``key_changed``
     - peer's identity.json started publishing another key
   * - ``key_verified``
     - the user compared safety numbers with peer and accepted
   * - ``send_refused``
     - a message to peer was not sent: peer's key changed and the user has
       not accepted the new one
   * - ``refused``
     - an invite or reply was refused, with the reason
   * - ``signing_key_received``
     - peer's signing key came, signed under their identity key
   * - ``message_refused``
     - a message claiming to be from peer was not signed by peer's signing key, with the group or chat it was in, its file and the reason

Never logged: passphrases, keys, message text, group names (a group is named
by its id, which the shared directory already shows), and sending or reading
messages, which would record who talks to whom and when. Each client logs
what its own user does and sees, so a site that wants every user's events
in one place collects them from syslog, as it does other logs.

Cryptographic primitives
------------------------

The building blocks live in :mod:`phone_a_friend.crypto`. Every one is
FIPS-approved:

.. list-table::
   :header-rows: 1

   * - Use
     - Primitive
     - Standard
   * - identity keys, DM key agreement, sealed invites
     - ECDH on NIST P-256 (static-static for DMs, ephemeral-static for
       invites); public keys as uncompressed X9.62 points
     - SP 800-56A
   * - messages, invites and the config file
     - AES-256-GCM, 96-bit random nonce prepended, 128-bit tag
     - SP 800-38D
   * - key derivation from a shared secret or a group key
     - HKDF-SHA256
     - SP 800-56C
   * - passphrase to config key
     - PBKDF2-HMAC-SHA256, 600,000 iterations, 128-bit salt (the count is
       stored beside the config, so it can be raised later)
     - SP 800-132
   * - signatures on replies that carry no key
     - HMAC-SHA256 under an HKDF-SHA256 key from the static-static ECDH
       secret (and, for a group removal, the group key)
     - FIPS 198-1
   * - signatures on messages
     - ECDSA on NIST P-256 with SHA-256, by the sender's signing key, a key
       pair of its own, never the key-agreement key (SP 800-57 Part 1)
     - FIPS 186-5
   * - safety numbers
     - SHA-256 over both public keys
     - FIPS 180-4
   * - private keys
     - generated by OpenSSL (``ec.generate_private_key``)
     - FIPS 186
   * - symmetric keys, nonces, salts
     - ``os.urandom`` (the kernel's ``getrandom``; see below)
     - SP 800-90A

Every encrypted record is a JSON wrapper with a ``"v"`` field naming its
format (currently ``2``); ``config.enc`` also records ``"kdf"`` (algorithm
and iteration count) and ``"aead"``. A record whose ``"v"`` this client does
not know is skipped, and a ``config.enc`` of an unknown format is refused,
never guessed at.

The FIPS boundary
-----------------

The algorithms are FIPS-approved wherever paf runs; whether they run *inside
a FIPS-validated module* is decided by the host:

* All the cryptography is done by the OpenSSL that the ``cryptography``
  package is bound to. On RHEL 9 or Rocky 9 booted with ``fips=1``, the
  distribution's ``python3-cryptography`` uses the system OpenSSL 3 and its
  FIPS provider, which is the validated module (:doc:`installation`).
* The wheels of ``cryptography`` on PyPI bundle their own OpenSSL, which is
  not validated and not in FIPS mode.
* ``cryptography`` offers no public call into OpenSSL's random generator, so
  symmetric keys, nonces and salts come from the kernel (``getrandom``). On
  RHEL 9 and Rocky 9 in FIPS mode that is the kernel crypto API's
  SP 800-90A DRBG, part of the kernel's own validated module. Private keys
  are generated by OpenSSL. Message and temporary file names use Python's
  ``secrets``; they need to be unique, not secret.

At start paf checks whether that OpenSSL is in FIPS mode. When it is not,
it **warns and runs** by default: every command prints one line on stderr,
the TUI shows it on its status line, and ``PAF_FIPS_WARNING=0`` silences it.
``paf --version`` always ends with the OpenSSL version and its FIPS mode.

A site that must not run outside FIPS mode sets ``PAF_FIPS_REQUIRED=1`` (for
everyone, in ``/etc/profile.d/`` or the environment of the service that
starts paf). Then, when OpenSSL is not in FIPS mode, every ``paf`` command
and the TUI print one line on stderr saying so and exit with status 3,
before reading the shared directory or asking for a passphrase.
``PAF_FIPS_WARNING`` does not silence this. ``paf --version`` still answers,
so the reason can be seen. An environment variable is not a lock: someone
who can run paf with a different environment can unset it, so it protects
users from running paf by mistake on a host that is not in FIPS mode, not
the site from a user who means to.

What paf claims
~~~~~~~~~~~~~~~

* **paf is not a validated cryptographic module** and has no CMVP
  certificate of its own. It does no cryptography itself: it calls the
  OpenSSL that ``cryptography`` is bound to, and the kernel for random
  bytes.
* **Every algorithm paf uses is FIPS-approved** (the table above), wherever
  it runs.
* **On RHEL 9 or Rocky 9 in FIPS mode**, with the distribution's
  ``python3-cryptography``, that cryptography is done inside the host's own
  validated module, which CMVP lists as *Red Hat Enterprise Linux 9 -
  OpenSSL FIPS Provider*, and the kernel's random bytes come from the
  module CMVP lists as *Red Hat Enterprise Linux 9 Kernel Cryptographic
  API*. Rocky 9 builds the same packages but is not itself the subject of
  Red Hat's certificates; whether that is acceptable is the site's call.
* **Which certificate applies** depends on the RHEL 9 minor release and the
  version of its ``openssl-fips-provider`` package, and certificates move
  between CMVP's lists over time. In December 2026 Red Hat's own list
  named certificate #4746 for RHEL 9.0 and #4857 for 9.2 to 9.6, and a
  newer certificate, #5573, had been issued for the module, with #4857
  shown as historical. Check the `CMVP search
  <https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search>`_
  and Red Hat's compliance pages for the release you run; paf does not
  check that the provider installed is the validated version, only that
  OpenSSL reports FIPS mode.
* **Anywhere else** (the PyPI wheels of ``cryptography``, which bring their
  own OpenSSL, or a host not in FIPS mode) the algorithms are the same but
  they are not running in a validated module, and paf says so.

CI runs the whole suite on Rocky Linux 9's own ``python3-cryptography`` with
OpenSSL in FIPS mode (``OPENSSL_FORCE_FIPS_MODE=1``, RHEL's switch for the
same FIPS provider without booting the host with ``fips=1``). There, X25519
and ChaCha20 are refused by OpenSSL, which is how the job knows FIPS mode is
real.

Migrating from 0.x
------------------

phone_a_friend 0.x used X25519, ChaCha20-Poly1305 and scrypt. Those live on
only in :mod:`phone_a_friend.legacy`, which can **read** 0.x data and never
writes any; it is imported only when 0.x data is met.

* **Your account** moves the first time you log in with 1.0: your
  ``config.enc`` is decrypted the 0.x way and written again with PBKDF2 and
  AES-256-GCM, you get a new P-256 identity key, and your ``identity.json``
  publishes it beside your old X25519 key (``legacy_pub``). The old private
  key stays inside your encrypted config, to read old messages.
* **Your contacts** move when they log in with 1.0 too. Your client swaps a
  contact's old key for the new one only when their ``identity.json`` (which
  only they can write) names the old key you hold as the one it replaced.
  Until a contact has upgraded you can read everything they sent, but cannot
  send to them or invite them: their 0.x client could not read it.
* **Messages** are re-encrypted by their sender: each client rewrites its own
  0.x messages (only a file's owner may replace it in the sticky directory)
  at its first 1.0 login, and again whenever it reads one, as soon as the
  conversation has a new key. ``paf migrate`` does it for every conversation
  at once and lists what is left in the 0.x format: messages from someone
  who has not upgraded yet.
* **Invites** sealed to your old key can still be read. Accepting one waits
  until its sender has upgraded, because the reply is sealed to their new
  key; declining one from a sender still on 0.x just drops it.
* **Mixing versions**: a 0.x client cannot read anything 1.0 writes, which
  is why this is version 1.0.0. Upgrade everyone who shares a directory.

**On a FIPS host**, OpenSSL refuses the 0.x algorithms, so an account made
by 0.x cannot be migrated there: ``paf`` says so and changes nothing. Log in
once where OpenSSL is not in FIPS mode (for example with the PyPI wheel of
``cryptography`` in a virtual environment), then go back to the FIPS host.
0.x messages from contacts who never migrate stay unreadable on a FIPS host.
