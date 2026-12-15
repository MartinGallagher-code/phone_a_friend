.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

Records archive (proposed)
==========================

.. note::

   **This is a design, not a feature.** Nothing on this page is built.
   It is here for the owner to decide whether paf should have it (PAF-021),
   and for an agency to see what it would be.

Chat messages an agency's staff send for work are federal records: the
Federal Records Act and the agency's NARA-approved schedule say how long
they are kept, FOIA requests and litigation holds can ask for them, and a
messenger that can keep and produce nothing is a common reason to reject
it. paf encrypts every message end to end, to its participants only, so
today the agency has nothing to produce.

This design adds an **optional, site-configured archive**: when the
shared directory's owner turns it on, every client also seals each message
it sends to an **agency records key**, whose private half only the agency's
records officer holds. It is off unless configured, and every user sees
that it is on.

What it would add
-----------------

**The records key.** The records officer makes a P-256 key pair, on an
offline host or in an HSM, and the directory's owner publishes the public
half in ``archive.json`` at the top of the shared directory, beside
``banner.json`` and with the same rule: a regular file owned by root or
the directory's owner, writable by no one else, or paf ignores it and says
why. It holds:

.. code-block:: json

   {"v": 1, "key": "<P-256 public key, base64>", "key_id": "2027-1",
    "agency": "Example Lab Records Office", "retention_days": 2555,
    "expire": true,
    "notice": "Messages here are federal records and are archived."}

**Sealing.** With the archive on, ``send_message`` writes two files: the
message, as now, and an archive record, sealed to the records key with the
same sealed-box construction invites use (``crypto.seal``: an ephemeral
P-256 ECDH, HKDF-SHA256, AES-256-GCM). The record holds the conversation
(its kind, its participants' names, the group's id and name), the message
file's name, and the message as signed, with its ``sig`` and the sender's
signing public key, so the archive can later show who sent it, unaltered,
without trusting the archive's own copy of anything.

Records go in ``archive/<key_id>/``, a drop box of mode 1733 owned by the
records officer's account: every user can add a file, no user can list or
read the directory, and the officer can read it all. Each record is named
by a random id, not by the conversation, so the files say nothing even to
someone who could list them.

**Refusing rather than leaking.** With ``archive.json`` present, a client
that cannot write the record (the drop box missing or full, the key
malformed) refuses to send, with the reason, as a client refuses today to
send to a changed key (PAF-039). It never sends without archiving.

**Telling users.** The banner (PAF-034) gains a line, ``Archived for
records: <agency>``, on every screen and every command's output; ``paf
status`` and ``/verify`` show the records key's fingerprint. The first time
a client sees the archive on, or sees the key change, it shows the
``notice`` and the fingerprint and waits for the user to acknowledge it,
then pins the key, as it pins contacts' keys: a different key later is
refused until the user accepts it, so a directory owner cannot swap in a
key of their own without every user being asked.

**Retention.** Messages in the shared directory, which only participants
can read, expire after ``retention_days`` while ``expire`` is true: each
client deletes the message files it sent once they are older than that (only the sender can, since the
directory is sticky). The archive's records are kept on the records
officer's schedule, which can be longer.

**The records officer's tool**, ``paf archive``, run on the officer's host
with the private key (or the HSM):

* ``export --from DATE --to DATE [--user NAME] [--conversation ...]``:
  decrypts the matching records into JSON Lines, one message a line with
  its sender, participants, time and whether its signature verified, and
  optionally one RFC 5322 message a record for e-discovery tools.
* ``hold add NAME|CONVERSATION --reason TEXT`` and ``hold remove``: a
  litigation hold, kept on the officer's host. Held records are never
  purged. Clients cannot see holds, and must not: a list of names under a
  hold in the shared directory would tell everyone who is in litigation.
  So while any hold is in place the directory's owner sets ``"expire":
  false`` in ``archive.json``, and no client expires anything.
* ``purge --older-than DAYS``: deletes records past retention, except held
  ones, and logs each deletion to the audit log (PAF-028).
* ``reconcile``: compares the message files in the shared directory with
  the records, and lists messages with no record (sent by a client without
  the archive, or written around it) and records with no message (expired,
  or deleted early).

What it changes in the threat model
-----------------------------------

With the archive on, paf is no longer end-to-end encrypted to the
participants alone: it is end-to-end encrypted to the participants **and
the agency's records key**. ``docs/security.rst`` would say so in *What paf
claims*, and the banner says so on every screen.

* **The records key is the most valuable secret at the site.** Whoever
  holds it reads every archived message from when the archive was turned
  on. It belongs offline or in an HSM, used only on the officer's host. A
  new key each year (a new ``key_id``) limits what one key opens; old keys
  are kept for export and destroyed when their records are purged.
* **Forward secrecy, if paf gains it (PAF-026), does not cover archived
  copies.** That is the purpose of an archive.
* **The directory's owner could publish a key of their own.** Users are
  shown the fingerprint and asked when it changes, and each acknowledgement
  is in the audit log, but a user who acknowledges without checking it
  with the records office is not protected. The fingerprint should be
  published by the records office out of band (the intranet, the rules of
  behaviour users sign).
* **A modified or old client can send without archiving.** The archive
  cannot stop that: a client that does not cooperate can always write the
  message alone. ``reconcile`` finds the gap afterwards, and the audit log
  shows who sent it.
* **Deleting a record early.** Only the officer's account can read or
  remove files in the drop box; root can too, as for everything on the
  host. The audit log of ``purge`` and ``reconcile`` show it.
* **Nothing changes for a site that does not turn it on.** No
  ``archive.json``, no records, no banner line.

Does it change the shared-directory format?
--------------------------------------------

**No, so it is a minor version.** It adds ``archive.json`` and
``archive/``, which earlier clients never look at, and leaves message
files, keys and ``config.enc`` as they are. Earlier clients go on reading
and writing the directory, but they do not archive: a site has to upgrade
every client before it turns the archive on, and ``reconcile`` shows any
it missed. ``archive.json`` would carry the first version that archives,
for administrators' checks.

Alternatives considered
-----------------------

* **Escrowing conversation keys** (sealing each DM's and group's key to the
  records key, once). Fewer files, but the archive then holds keys, not
  records: a message deleted from the shared directory is gone, retention
  cannot be enforced on the archive, and the key opens every later message
  too, until the conversation's key changes.
* **An archive account in every conversation** (a "journal" user invited
  to every DM and group). It needs no new crypto, but paf's DMs are between
  two people, and an account the agency runs could be added or left out
  quietly; it would need to be online to keep up.
* **Server-side journaling.** paf has no server.

Size of the work, if built
--------------------------

``crypto.py`` needs nothing new (``seal`` exists). ``store.py`` gains
``archive.json`` loading and pinning, the record writer in
``send_message`` and client-side expiry; ``tui.py`` and ``__main__.py``
gain the banner line, the acknowledgement and the status lines; and a new
``paf archive`` command (or a separate tool, so the officer's host need
not be a chat client) does export, hold, purge and reconcile. Tests would
cover refusing to send without a record, the pinning, expiry and holds,
and an export whose signatures verify. ``docs/sp800-53.rst`` gains AU-11
(audit record retention) and the records controls it supports, and
``docs/administration.rst`` a procedure for the records officer.
