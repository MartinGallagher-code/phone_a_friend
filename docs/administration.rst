.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

Administrator's guide
=====================

How to set up and run a shared directory for paf at a site: who needs what
access, the site-wide settings, backup and restore, upgrades, what to do when
someone leaves, and what to do when a key is compromised. paf has no server
and no administrator account. The administrator is whoever owns the shared
directory and the Unix accounts and group that reach it, and the procedures
below are what that person, and the users, do.

Each procedure here was run once, as written, on a test directory with
separate Unix accounts (paf 2.6.2, and 2.5.1 for the upgrade; Python 3.13;
a local file system); what
it printed is quoted. NFS was not part of that run: see *On NFS*.

Before you start
----------------

* **One Unix account per person.** paf checks that each file in the
  directory is owned by the Unix account of the user it claims to be from
  (:doc:`security`, *What is authenticated*). Where several people share one
  account (a service account, NFS ``all_squash``, a synced folder), that
  check proves nothing and each person's passphrase is the only thing
  between the others and their key.
* **One Unix group for everyone who may chat**, here ``chatters``. Adding
  someone to it, and removing them, is how you give and take away access.
* **A FIPS host, if the site needs one**: RHEL 9 or Rocky 9 in FIPS mode,
  and paf on the distribution's ``python3-cryptography`` (:doc:`installation`,
  *On a FIPS host*). On a host hardened to the DISA STIG, read :doc:`stig`
  too: it needs one exception for the shared directory, and paf installed
  outside ``/home``.

Set up the shared directory
---------------------------

As root:

.. code-block:: bash

   groupadd chatters                        # if it is not there yet
   usermod -aG chatters alice               # for each user
   mkdir -p /srv/paf
   chgrp chatters /srv/paf
   chmod 3770 /srv/paf                      # group rwx, setgid, sticky; nothing for others

``3770`` is ``2770`` (setgid, so what is made in it is in ``chatters``) plus
the sticky bit, so that no member can delete or rename what another made at
the top of the directory, ``banner.json`` included. paf makes the rest
itself when the first user registers: ``users/``, ``invites/``,
``replies/``, ``dm/`` and ``groups/`` with mode 1777, so no one can take
another's entry out. Each ``config.enc`` is mode 0600 and readable by its
owner alone.

The test run, after three users registered::

   drwxrws--T 7 root chatters 4096 /srv/paf
   -rw------- 1 bob  bob      1643 /srv/paf/users/bob/config.enc
   -rw-r--r-- 1 bob  bob       335 /srv/paf/users/bob/identity.json

Then give each user the directory and the site's settings, for example in
``/etc/profile.d/paf.sh``:

.. code-block:: bash

   export PAF_DIR=/srv/paf
   export PAF_FIPS_REQUIRED=1               # refuse to run outside FIPS mode
   # PAF_AUDIT is syslog (authpriv) by default; set it only to change that

Site settings
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Setting
     - What it does
   * - ``PAF_DIR``
     - The shared directory, so users need not pass ``--dir``.
   * - ``PAF_FIPS_REQUIRED=1``
     - Every command and the TUI exit with status 3 when OpenSSL is not in
       FIPS mode (:doc:`installation`, *On a FIPS host*).
   * - ``PAF_FIPS_WARNING=0``
     - Silences the warning paf prints outside FIPS mode. Leave it unset on
       a site that needs FIPS.
   * - ``PAF_AUDIT``
     - Where the audit log goes: syslog's ``authpriv`` by default,
       ``file:PATH``, or ``off`` (:doc:`security`, *Audit log*).
   * - ``PAF_PASSPHRASE_MIN``
     - The least length of a new passphrase: 15 if not set (SP 800-63B),
       up to 128. It can be raised, never lowered.
   * - ``PAF_PASSPHRASE_BLOCKLIST``
     - A file of passphrases to refuse, one to a line, such as a list of
       leaked passwords, on top of paf's own short list of common ones.
       paf compares them ignoring case, spaces and punctuation, reading the
       file each time a passphrase is set. If it cannot be read, no new
       passphrase is accepted (:doc:`security`, *Passphrases*).
   * - ``PAF_CARD_TRUST``
     - A PEM file of the agency's CA certificates: a smart card is used
       only if its certificate carries the key, chains to a root in the
       file and has not expired (:doc:`smartcard`, *Checking the card's
       certificate*).
   * - ``PAF_CARD_CRL``
     - With ``PAF_CARD_TRUST``, a CRL file or a directory of them: a card
       is refused unless each certificate in its chain has a current CRL
       from its issuer that does not list it. paf fetches none itself.
   * - ``banner.json``
     - A classification or CUI marking on every screen and around every
       command's output (:doc:`installation`, *A classification or CUI
       banner*).
   * - ``NO_COLOR``
     - Set and not empty: the CLI prints the banner as plain text.

Do not set ``PAF_PASSPHRASE`` for anyone, nor let scripts pass
``--passphrase``: either puts a passphrase where other processes or a shell
history can read it.

On NFS
~~~~~~

Not tested for this guide: the host it was written on has no NFS client.
:doc:`scale` gives what each client asks of the filesystem, the mount
options that matter, and how to measure it on your NFS. What paf needs from
it:

* **Each user's own UID on every client**, the same on all of them: Kerberos
  (``sec=krb5p``, which also encrypts the traffic) with ``idmapd``, or
  consistent local UIDs with ``sec=sys``. Never ``all_squash``: every file
  then has one owner, and the ownership check proves nothing.
* ``root_squash`` (the default) is fine, but then root on a client is not
  root on the directory: run the procedures below as root on the server, or
  as the directory's owner.
* paf makes each file under a new name and renames it into place, so NFS's
  close-to-open consistency is enough. Attribute caching delays what other
  clients see, by up to ``acdirmax`` (:doc:`scale`).
* The one lock is each user's ``config.lock``, taken while ``config.enc`` is
  saved, so that one user's devices on different hosts do not save at once.
  Keep NFS locking on: no ``nolock``, no ``local_lock=flock`` or ``all``.

Back up and restore
-------------------

Everything paf knows is in the directory: back up the whole of it, with
owners and modes, as root:

.. code-block:: bash

   tar -C /srv -cpf /backup/paf-$(date +%F).tar --acls --xattrs paf

and restore it the same way, over an empty directory:

.. code-block:: bash

   rm -rf /srv/paf
   tar -C /srv -xpf /backup/paf-2026-12-15.tar --acls --xattrs --same-owner

In the test run, owners and modes came back as they were, and both users
read their messages after the restore::

   [bob] [alice] dm one
   [carol] [alice] group one

A backup holds every ``config.enc``: each is encrypted under its owner's
passphrase, but can be attacked offline, so keep backups as close as the
directory itself. Restore the whole directory, not a mix of files from
different times: a ``config.enc`` older than the messages around it knows
nothing of the contacts and groups added since.

Upgrade
-------

Install the new version for everyone, the same way it was installed
(:doc:`installation`): ``pip install -U phoneafriend``, a new ``paf.pyz``, or
``pip install --no-deps -U phoneafriend`` in the venv on a FIPS host. Nothing
in the directory needs converting. Clients of different versions with the
same major number meet in one directory: the formats are part of the
interface, and a change that breaks them is a new major version
(:doc:`storage`). Read ``CHANGELOG.md`` for what each version changes.

The test run, with a 2.5.1 client and a 2.6.1 client in one directory::

   [bob 2.5.1] sent
   [alice new] [bob] from the old client
   [alice new] sent
   [bob 2.5.1] [alice] from the new client
   [bob 2.5.1] sent                         (to the group)
   [alice new] [bob] old in group

An older client cannot use what came after it (a 2.4 client neither signs
its messages nor checks signatures, for example), so upgrade everyone within
a short time. Coming from 0.x, each user runs ``paf migrate`` once after the
upgrade (:doc:`security`, *Migrating from 0.x*).

When someone leaves
-------------------

In this order, so that each step can still reach them. If their files were
deleted first, removing them from a group still works from 2.6.3, and
changes its key; ``paf status`` lists them under each group they may still
hold the key of ("carol's account is gone but may still hold the key"). On
2.6.2 and earlier, ``paf remove`` then answers "no such user" and the group
keeps its key.

1. **Each group they are in: any member removes them.** This sends the group
   a new key, so what is written next is out of their reach, even with a
   copy of the old key::

      $ paf remove carol -g ops
      removed carol from #ops: new group key sent to bob

2. **Their contacts unfriend them** (optional; they can no longer reach the
   directory after step 3)::

      $ paf remove carol
      unfriended carol - a future invite can restore the chat

3. **Take them out of the group** that reaches the directory, as root::

      gpasswd -d carol chatters

   Their next attempt fails: ``ls: cannot open directory '/srv/paf':
   Permission denied``.

4. **Delete their files**, as root, if the site's retention rules allow::

      rm -rf /srv/paf/users/carol /srv/paf/invites/carol \
             /srv/paf/replies/carol /srv/paf/beacons/carol.*

   Their chats with others stay, readable by the others. Anyone who later
   registers the name ``carol`` has a new key: a contact who did not
   unfriend her sees a key change, and paf sends that name nothing until it
   is accepted (below).

What they read before they left, and any copy they made of the directory and
their ``config.enc``, stays readable to them with their passphrase. paf
cannot take that back.

When a key is compromised
-------------------------

If only someone's passphrase may be known to others, ``paf passphrase``
changes it (from 2.13.0). If their ``config.enc`` may have been copied as
well (or their Unix account was taken over), that is not enough: the copy
still opens with the old passphrase. Treat their key as compromised. paf
has no way to change a key in place: the user starts again with a new
account under the same name, and each contact moves to the new key after
comparing safety numbers.

1. **Secure the Unix account first** (new password, sessions ended, SSH keys
   checked), or the new key goes the same way.
2. **Move their account aside**, as root, keeping it for the investigation::

      mkdir -p /root/paf-quarantine
      mv /srv/paf/users/bob /root/paf-quarantine/
      rm -rf /srv/paf/invites/bob /srv/paf/replies/bob /srv/paf/beacons/bob.*

3. **They register again**, with a new passphrase: ``paf register``.
4. **Each contact confirms with them**, in person or by phone, that they
   registered again, and accepts the new key. The new account has no
   contacts, so it shows no safety number until it accepts the invite this
   sends; compare the numbers then. Until then their paf says so, and sends
   them nothing (from 2.6.1; before, messages went on to the old key, which
   the attacker holds)::

      $ paf send --to bob "are you there"
      * bob's key changed — /verify bob
      error: not sent: bob's key changed, and paf would still use the old one - compare safety numbers first (/verify bob, or paf verify bob)
      $ paf verify bob
      bob's key changed: paf still uses the old one.
      safety number with bob's NEW key:
        49088 92707 50799 79277 ...
      bob has it only if you are their contact: an account just registered again has none yet.
      Compare every digit with theirs, in person or by phone.
      accept bob's new key - do the numbers match? [y/N] y
      bob's new key accepted - verified; your key was pushed to bob as a chat invite

   The user then accepts that invite (``paf accept``), and the chat works
   again. Both now see the number (``paf verify``): compare every digit, and
   if it does not match, ``paf remove`` them. Messages from before the new
   key cannot be read on the new account.
5. **Each group they are in: any member removes them and invites them
   again.** The removal gives the group a new key, out of the old key's
   reach; the invite sends it to the new one, with the group's history::

      $ paf remove bob -g ops
      $ paf invite bob -g ops

6. **Read the audit log** for what the old key did, and for this procedure:
   ``login_failed``, ``key_changed``, ``key_verified``, ``send_refused``,
   ``group_rekeyed`` (:doc:`security`, *Audit log*).

What was sent to the old key before step 4, and every message in the
groups before step 5, can be read by whoever holds it, except direct
messages that were forward secret and whose week keys are already deleted
(:doc:`forward-secrecy`, from 2.10.0).

Review the audit log
--------------------

paf logs each security event on the machine where the client runs, to
syslog's ``authpriv`` facility as ``paf``, by default: on RHEL,
``/var/log/secure``. Collect it from every host that runs paf, as the site
collects ``sshd``'s. The events, and what each one records, are in
:doc:`security`, *Audit log*; what NIST SP 800-53 asks of it is in
:doc:`sp800-53` (AU).
