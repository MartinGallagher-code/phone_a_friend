Forward secrecy (proposed)
==========================

.. note::

   This is a design, not a feature: nothing on this page is built. It is
   here for the owner to decide whether to build it, change it, or drop it
   (PAF-026).

Today a chat's key comes from the two users' identity keys
(:func:`phone_a_friend.crypto.pair_key`). It never changes, so anyone who
ever gets one user's identity private key can read every message of that
user's chats: past, present and future, including messages copied out of
the shared directory years before. Forward secrecy means that a key taken
today cannot open messages sent before some point in the past.


The catch: paf's history is the shared directory
-------------------------------------------------

Forward secrecy works by deleting keys. Once a key is gone, nobody can
read what it encrypted, *including the user*. paf has no history but the
message files in the shared directory: each time it starts, it reads them
again. So deleting keys alone would also delete the user's own history.

Every design has to keep a readable copy somewhere, under a key that is
not deleted. That copy lives with the user's other keys, so it is
protected only as well as ``config.enc`` is. What forward secrecy can
still protect is narrower than it sounds:

* **Copies of the shared directory.** Backups, snapshots, NFS replicas,
  and a former member's or an administrator's copy. Today these can be
  read forever by anyone who later gets an identity key. With forward
  secrecy, nobody can read them once the keys that sealed them are gone.
* **The other side of a chat.** If bob's key is stolen, alice's history
  with bob in old copies of the directory stays closed.

It does **not** protect a user whose ``config.enc`` and passphrase (or
card and PIN) are taken. That gives the attacker their kept history, as
it would on Signal or any other system that keeps history.


Scheme: signed epoch keys in the shared directory
-------------------------------------------------

A ratchet (Signal's Double Ratchet) needs each side to keep in step after
every message. paf has several clients per user writing to one
``config.enc``, users offline for days, and no server to order messages,
so a ratchet's state would split as soon as two clients send at once.
Instead:

* **Epoch keys.** Each user publishes, under ``users/NAME/epochs/``, a P-256
  public key for each week, 8 weeks ahead, signed with their signing key.
  Any of the user's clients that runs tops the list up, under the
  existing ``config.lock``.
* **Sending.** A message to bob in week *w* is encrypted with a key from
  ECDH between alice's week-*w* key and bob's week-*w* key, plus the
  static ``pair_key``. Including the static key means that taking only
  the epoch keys is not enough either.
* **Offline for days.** Keys are published 8 weeks ahead, so a sender
  always has one. A user away for longer than that gets messages under
  the last week published, and still reads them.
* **Forgetting.** A week's private key is deleted 2 weeks after the week
  ends (a site setting). Before that, each client copies what it read
  into the user's own **history file** (``users/NAME/history/``, sealed
  to a history key kept in ``config.enc``), and reads history from
  there.
* **Groups.** A group's key already changes when a member is removed
  (PAF-024). A weekly rekey by the owner gives groups the same window,
  and needs no new format.


What it costs
-------------

* **A new directory format, so 3.0.** A 2.x client cannot read a message
  sealed with epoch keys. During a transition, a 3.x client would keep
  writing 2.x messages to a contact whose client has not yet published
  epoch keys, and would warn that this chat is not forward secret.
* **Storage.** One history file per user, the same size as what they can
  read today, and the shared directory's old message files can then be
  removed after the window.
* **The records archive.** The proposed archive seals a copy of every
  message to the agency's key, which is kept for the retention period.
  This is intentional: an agency that must keep records cannot also
  forget them. With both features, forward secrecy protects against
  everyone but the records officer.


Tests
-----

* A message sent before an epoch key was deleted cannot be opened with
  the identity key, the signing key, and every key still in
  ``config.enc``, except through the history file.
* Two clients of one user, offline for 10 weeks, and a 2.x contact.
* Coverage stays at 100%.


Decisions for the owner
-----------------------

1. **Whether the narrower protection is worth a major version.** It
   protects old copies of the shared directory and the other side of a
   chat, not a user whose account is taken.
2. **The window:** a week's keys kept for 2 weeks, or another period.
3. **Order with PAF-021 and PAF-022.** Building the archive first fixes
   how the two meet. Building the card sign-in first means the history
   key is protected by the card from the start.
