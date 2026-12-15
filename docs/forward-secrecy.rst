Forward secrecy
===============

From 2.10.0, direct messages can be forward secret, and from 2.11.0
group messages too (PAF-026). Without
forward secrecy, a chat's key comes from the two users' identity keys
(:func:`phone_a_friend.crypto.pair_key`) and never changes, so anyone who
ever gets one user's identity private key can read every message of that
user's chats: past, present and future, including messages copied out of
the shared directory years before. With it, once both users' paf have
deleted the keys for the week a message was sent in (two weeks after that
week ends), no key either user still holds opens the message file.

It is off until a user turns it on. A direct message is forward secret
only when both users in the chat have it on; a group's key changes every
week while its owner has it on, and each member who has it on deletes
the replaced keys.


Turning it on
-------------

.. code-block:: bash

   paf forward-secrecy            # on or off, and which chats are forward secret
   paf forward-secrecy on         # once every device you log in from runs 2.10
   paf forward-secrecy off

**Every device you log in from must run paf 2.11.0 or later first.** An
older paf cannot read a forward-secret message, and shows nothing for it;
and a 2.10 device does not read the history of a group whose old keys a
2.11 device deleted.
That is why it is your choice to make, and not on by default: nobody else
can know which versions your devices run. A contact on an older paf
publishes no week keys, so a chat with them stays as it was.

``paf status`` marks each forward-secret chat. Turning it off stops new
messages being forward secret; what was already sent stays readable.


What it protects, and what it does not
--------------------------------------

Forward secrecy works by deleting keys. Once a key is gone, nobody can
read what it encrypted, *including the user*. paf has no history but the
message files in the shared directory, so before it deletes a key it keeps
a readable copy of every message that key opens in the user's **history**,
under a key in ``config.enc`` that is never deleted. So the history is
protected only as well as ``config.enc`` is, and what forward secrecy
protects is narrower than it sounds:

* **Copies of the shared directory.** Backups, snapshots, NFS replicas,
  and a former member's or an administrator's copy. Without forward
  secrecy these can be read forever by anyone who later gets an identity
  key. With it, nobody can read them once both week keys that sealed them
  are gone.
* **A leaked identity key.** An identity or signing private key taken
  on its own, from a process's memory say, opens no forward-secret
  message whose week keys are gone.

It does **not** protect a user whose ``config.enc`` and passphrase (or
card and PIN, :doc:`smartcard`) are taken: that gives the attacker their
history, as it would on Signal or any other system that keeps history.
Copies of ``config.enc`` itself, a backup say, hold the week keys that
were in it when it was copied.

In a group, a member who does not turn forward secrecy on keeps the
group's old keys, so what the group wrote can be read with their
``config.enc`` and passphrase for as long as they keep it.


How it works
------------

* **Week keys.** A user with forward secrecy on has a P-256 key pair for
  each week (weeks of the Unix epoch), made 8 weeks ahead and kept in
  ``config.enc``. The public halves are in ``users/NAME/epochs.json``,
  signed with the user's signing key, so a contact knows they are theirs.
  Each log-in makes the keys still to be made, under ``config.lock``, so
  two devices of one user make the same keys.
* **Sending.** A message to bob in week *w* is encrypted with a key from
  HKDF-SHA256 over the static pair key and the ECDH secret of alice's
  week-*w* key and bob's key for week *w* (or, if bob has been away for
  more than 8 weeks, his last one): :func:`phone_a_friend.crypto.epoch_message_key`.
  Including the static key means that the week keys alone are not enough
  either. The file says ``"v": 3`` and the two weeks, and nothing else in
  the clear. Alice keeps her own copy in her history first.
* **Reading.** The reader uses their own key for one week and the
  contact's public key for the other, from ``epochs.json``, and copies
  the message into their history once its signature is checked.
* **Forgetting.** A week's private key is deleted 2 weeks (`The window`_)
  after the week ends, at the user's next log-in, after that log-in has copied every
  message it opens into the history. The audit log records
  ``epoch_keys_deleted``. The public halves stay in ``epochs.json`` for a
  year, so a contact who was away can still read what was sent to them,
  with their own key, which they have not deleted yet.
* **The history** is ``users/NAME/history/<tag>/``, one file per message,
  encrypted with AES-256-GCM under the history key; ``<tag>`` is derived
  from that key and the contact's name, so it names the chat to no one
  else. The directory is the user's alone (mode 700).

A user who does not log in for a long time keeps their week keys until
they do: forward secrecy starts when their client runs.


Groups
------

A group's key already changes when a member is removed or leaves
(PAF-024). With forward secrecy on:

* **The owner's paf changes the key once it is a week old**, at the
  owner's next log-in, and sends the new one to every member, as it does
  after a removal. While a member runs a paf older than 2.4, which could
  not take a new key, it does not change, and tries again a week later;
  the audit log says why (``group_key_kept``).
* **Each member's paf deletes a replaced key 2 weeks after the week it was
  replaced in**, at that member's next log-in, after copying every message
  of the group it can read into the history. A deleted key is not taken
  back from a later key change that still lists it. The audit log
  records ``group_keys_deleted``.
* If the owner is away, the key does not change; nobody else changes it
  on a timer.


The window
----------

Two weeks after a week ends, its keys are deleted. A site can set
another number of weeks, 1 to 52, with ``PAF_FS_KEEP_WEEKS`` for every
user (in ``/etc/profile.d/``, say). A shorter window deletes keys sooner;
nothing is lost by it, since each user's paf copies what a key opens into
their history before deleting it.


The records archive
-------------------

The proposed archive (:doc:`archive`, PAF-021) would seal a copy of every
message to the agency's key, kept for the retention period. An agency
that must keep records cannot also forget them: with both, forward
secrecy protects against everyone but the records officer.
