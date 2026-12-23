.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

Shared-directory layout
=======================

Everything lives as plain files under the shared directory; there is no
database and no server process. The layout:

.. code-block:: text

   <shared>/
     users/<name>/identity.json     public identity (name + public key)
     users/<name>/config.enc        that user's client config, encrypted
     users/<name>/config.lock       held while a save merges config.enc
     users/<name>/epochs.json       public week keys, signed (forward secrecy)
     users/<name>/history/<tag>/    kept forward-secret messages, encrypted
     invites/<name>/<id>.json       sealed invites pushed TO <name>
     replies/<name>/<id>.json       sealed invite replies pushed TO <name>
     dm/<hidden>/<ts>-<rand>.json   direct messages, pair-key encrypted
     groups/<gid>/meta.json         group metadata, name encrypted
     groups/<gid>/msgs/<...>.json   group messages, group-key encrypted
     groups/<gid>/msgs/<...>.member a member's record, group-key encrypted
     beacons/<name>.<device>.json   presence, typing and read receipts
     banner.json                    the administrator's banner, if any

``users/``, ``invites/``, ``replies/``, ``dm/`` and ``groups/`` are made
with mode 1777 (anyone may add, the sticky bit stops anyone taking out
another's entry) when the first user registers; ``dm/`` and ``groups/`` only
since 2.1.7 (:doc:`security`, *What is authenticated*).

``banner.json`` is written by the directory's administrator, not by paf,
and is in the clear: ``{"text": "CUI", "color": "purple"}``
(:doc:`installation`, *A classification or CUI banner*).

Every encrypted file (``config.enc``, invites, replies, messages) is a JSON
object with a ``"v"`` field naming its format, currently ``2``, and its
ciphertext in base64 under ``"blob"`` or ``"sealed"``. Two kinds are ``3``,
which a paf older than the version that brought them cannot read: a
``config.enc`` a smart card locks (2.9.0, :doc:`smartcard`; from 2.12.0
its ``"identity"`` names the card and key that hold the identity key,
when one does, and paf 2.11 and earlier cannot use that account), and a
forward-secret direct message (2.10.0, :doc:`forward-secrecy`), which also
names the weeks of its two keys, ``"weeks"``. ``epochs.json``, written only
by a user who turns forward secrecy on, holds the public halves of their
week keys, signed with their signing key; ``history/`` is theirs alone
(mode 700), one file per kept message. ``identity.json``
carries ``"v"`` and the P-256 public key, and, for an account migrated from
0.x, ``"legacy_pub"``: the X25519 key it replaced. Files written by 0.x have
no ``"v"`` (:doc:`security`, *Migrating from 0.x*).

``meta.json`` holds the group's id, its owner (the user who created it,
whose directory it is) and when it was made, in the clear, and its name
encrypted (``"name_blob"``: AES-256-GCM under a key derived from the group
key), so only members can read the name. A ``meta.json`` written before 1.2
has its name in the clear; the owner's client encrypts it the next time it
runs.

Since 2.4 each member's client keeps a record in the group's ``msgs/``, a
``.member`` file holding its user's name, encrypted under a key derived from
the group key, and owned by that user's account: the group's member list,
which a key change is sent to (:doc:`security`, *Changing a group's key*).
Clients before 2.4 read only ``.json`` files there, so they pass these by.
Each record is written once per group key, so a group whose key has changed
holds one per member for each key they have held. ``identity.json`` also
lists what its user's client can do, ``"features"``: ``"group-rekey"`` from
2.4, ``"signed-messages"`` from 2.5; and since 2.5 the user's public signing
key, ``"sign_pub"``, and when it began signing every message,
``"signs_since"`` (:doc:`security`, *The signing key*).

Inside its encryption, a message is ``{"from", "ts", "text"}``, and since
2.5 ``"sig"`` too: its sender's ECDSA signature over the conversation, the
file's name and those three (:doc:`security`, *Signed messages*).

**Renaming and deleting a group** (PAF-004). Only the owner may, and the
filesystem agrees: the group directory and its ``meta.json`` belong to them.
A rename rewrites ``meta.json`` (atomically, so a reader never sees half a
file), and each member's client takes up the new name on its next poll.
``/delete`` writes ``"deleted_at"``: clients show the group as "(deleted)",
readable and read-only, for **3 days** (``GROUP_GRACE_DAYS``). After that
the next client to run forgets it, renames ``groups/<gid>`` aside to
``groups/.deleted-<gid>-<rand>`` (so a client in the middle of reading finds
it gone, not half-gone) and removes it. Two clients doing that at once are
harmless: one rename wins and the other has nothing to do. With the sticky
drop directories, only the group's owner can remove other people's message
files. So where ``groups/`` has the sticky bit the directory goes when the
owner's client next runs, and where it has not, a member's client can move
it aside and not remove it. From 2.14.3 the owner's client then does: when it
starts, and every 10 minutes, it looks for directories with exactly such a
name that belong to its user, and removes one whose ``meta.json`` says the
grace period is over, or that has none left. It follows no symlink. An owner
who no longer runs paf leaves theirs to root. Every member's client stops
showing the group either way.

**DM directories** (PAF-008) are named ``dm/<32 hex characters>``,
derived from the pair key, which only the two people can compute
(:doc:`security`, *What a listing still shows*). Directories named
``dm/<a>__<b>`` by earlier versions are still read; each client moves the
message files it owns into the new directory and removes the old one when
it is empty. A contact still on 0.x keeps the old name until they upgrade.

**Beacons** (PAF-005). Each client keeps one file,
``beacons/<name>.<device>.json``, where ``<device>`` is eight hex characters
of a hash of the host name (not the name itself). Its modification time is
the user's presence: written in the last minute is *active*, in the last 15
minutes *idle*, otherwise *away*. Inside, one entry per conversation, filed
under a tag derived from that conversation's key and encrypted under another
key derived from it: the user's read marker there, and when they last typed
in it. The TUI rewrites it at most every 15 seconds while you are active,
sooner (but not within 2 seconds) when what it says changes, every 5 seconds
while you type, and not at all once you have done nothing for 5 minutes. To
read them, each poll does one directory listing of ``beacons/`` and a
``stat`` per beacon of a contact or fellow group member, and opens a file
only when its modification time moved. A beacon that told the client
nothing, from someone it shares no conversation with, is looked at again
only every 30 seconds or when the client's own conversations change, so a
poll's cost does not grow with the number of users in the directory
(PAF-041). A typing indicator lapses after 8 seconds without a refresh.

**On NFS**, attribute caching (``acregmin``/``acdirmin``, 3 to 60 seconds by
default) delays what other clients see, so presence is coarse and a typing
indicator can arrive late or not at all. Read receipts are not affected
beyond that delay. :doc:`scale` has the numbers and the mount options.

Drop-box directories (``invites/<name>/``, ``replies/<name>/``) are created
with the sticky bit so users cannot delete each other's files.

The on-disk operations are implemented in :mod:`phone_a_friend.store`.
