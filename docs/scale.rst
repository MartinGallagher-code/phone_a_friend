.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

How many users a shared directory holds
=======================================

paf has no server, so what a site has to size is the shared directory's
filesystem: every open ``paf`` reads it, about two and a half times a second,
and on NFS each read can be a round trip to the file server. This page gives
what one client asks of the filesystem, measured, and how it grows with the
number of users, so a site can work out what its NFS server will see. It
also says what was not measured, which is NFS itself.

What a client does
------------------

While the TUI is open it **polls** the directory every 0.4 seconds
(``POLL_MS``) when no key is pressed. A poll:

* lists the user's own invite and reply drops;
* lists the message directory of every conversation the user has, to count
  what is unread, and reads the new messages of the open one;
* lists ``beacons/`` and stats the beacons of contacts and fellow group
  members, reading those that changed, and writes the user's own every 15
  seconds while it is in use;
* lists ``users/``, for the sidebar's list of people to invite.

Every 30 seconds it also stats every user's ``identity.json`` and beacon
once, to notice accounts that went and people who joined one of its groups.

A command such as ``paf send`` or ``paf read`` does the same work once and
exits, so the polls of open TUIs are what make the load.

How it was measured
-------------------

``tools/load_test.py``, in the source tree and in the sdist, runs the TUI's
own poll (``tui.App._poll``, not a copy of it) for many users at once:

.. code-block:: bash

   mkdir /srv/paf-load
   python tools/load_test.py setup --dir /srv/paf-load --users 100
   python tools/load_test.py run --dir /srv/paf-load --seconds 60 --rate 10 --json out.json

``setup`` registers the users and makes each one a contact of the next three
round a ring, so everyone has six contacts, and puts every five consecutive
users in a group. ``run`` has each poll as an open TUI would, with a
conversation open, while ``--rate`` messages a second go round the ring. It
counts every ``listdir``, ``stat``, ``open`` and ``rename`` the client makes,
CPU time, and the delay from ``send_message`` returning to the recipient's
poll showing the message. On an NFS mount it also reads the NFS client's own
operation counts for that mount from ``/proc/self/mountstats``, before and
after, and reports them per second.

The runs below were on one host: 4 vCPUs, Linux, ext4, Python 3.13. All the
users of a run were on that host, spread over four processes, and each user
sent a message every 10 seconds on average. **That host has no NFS client**:
its kernel lists no ``nfs`` filesystem, so these are counts of filesystem
calls, not of NFS operations. They are what an NFS server would see if the
client cached nothing (``noac``), so they are an upper bound for it.

Results
-------

Since 2.6.8 (PAF-041):

.. list-table::
   :header-rows: 1
   :widths: 10 12 12 12 12 14 12 16

   * - Users
     - Polls a user a second
     - Calls a poll
     - of which ``stat``
     - ``listdir``
     - Calls a second, all users
     - CPU a poll
     - Delivery: median, 95th %, max
   * - 10
     - 2.5
     - 34
     - 13
     - 19
     - 854
     - 1.6 ms
     - 0.22, 0.37, 0.40 s
   * - 100
     - 2.5
     - 38
     - 16
     - 19
     - 9,448
     - 1.1 ms
     - 0.22, 0.39, 0.40 s
   * - 500
     - 2.5
     - 54
     - 26
     - 19
     - 66,517
     - 2.0 ms
     - 0.21, 0.40, 0.96 s

What the numbers say:

* **Delivery takes one poll.** A message shows up on the recipient's screen
  within 0.4 seconds of being sent, half the time in about 0.2, as long as
  the recipient's client keeps up with its polls; at 500 users the test
  host, running all 500 clients on 4 cores, still kept every one at 2.5
  polls a second.
* **A poll's cost hardly grows with the users in the directory**: 34 calls
  at 10 users, 54 at 500, most of it the user's own conversations and
  drops. What does grow is the recheck every 30 seconds, one ``stat`` per
  user, spread over 75 polls, and so the calls a second across a site,
  which grow with the number of clients open.
* **CPU is small.** A poll takes 1 to 2 ms of CPU: an open client uses
  under half a percent of one core.

Before 2.6.8 each poll stat'ed every user's ``identity.json`` and every
beacon, contacts or not: 231 calls a poll at 100 users and 1,066 at 500, so
a site's load grew with the square of its users. A site with clients older
than 2.6.8 still sees that from them.

What it means on NFS
--------------------

Each call above is at most one NFS operation: a ``listdir`` is a
``READDIR`` (or only a ``GETATTR`` of the directory when its cached contents
are still valid), a ``stat`` a ``GETATTR`` or ``LOOKUP``, an ``open`` an
``OPEN`` or ``LOOKUP`` and ``GETATTR`` (close-to-open consistency). The
Linux NFS client answers a ``stat`` from its attribute cache while the
cached attributes are fresh, which by default is 3 to 60 seconds
(``acregmin``, ``acregmax``, ``acdirmin``, ``acdirmax``; ``actimeo`` sets
all four). So with the default options most of the per-user ``stat`` calls
should be answered by each client's cache. That has not been measured here.

The same cache decides how soon a message arrives. A new file in a
directory is seen when the client next revalidates that directory, so with
the defaults a message can wait up to ``acdirmax`` (60 seconds) beyond the
poll, by how ``nfs(5)`` describes the cache; this too is unmeasured.
Lower ``acdirmax`` (for example ``acdirmin=1,acdirmax=3``) for faster
delivery at the cost of more ``GETATTR`` calls; never ``noac``, which turns
every call in the table into a round trip.

Locks: a save of ``config.enc`` takes an ``flock`` on the user's
``config.lock`` (PAF-027). The Linux NFS client sends it to the server as a
byte-range lock (NFSv4, or NFSv3 with ``lockd``), so a user's devices on
different hosts exclude each other. Do not mount with ``nolock`` or
``local_lock=flock`` or ``local_lock=all``: the lock is then local to each
client host, and two devices on different hosts can save at once. A save
still merges what is on disk, but one device's change can then be lost.

Sizing a site
-------------

Each open client makes about 2.5 polls a second of 35 to 55 calls each,
about 100 to 140 filesystem calls a second, whatever the size of the site.
Multiply by the clients a site expects open at once for what its file
server sees with no attribute caching: about 70,000 calls a second for 500
open clients. With the default NFS attribute cache most of the ``stat``
calls are answered by each client, so the server should see fewer; measure
on the site's own NFS before relying on it.

Measuring on your NFS
---------------------

Run the script on a client of the NFS server, in a new directory on the
export, and send the results with the mount's options:

.. code-block:: bash

   mkdir /nfs/paf-load && cd /path/to/phone_a_friend
   python tools/load_test.py setup --dir /nfs/paf-load --users 100
   python tools/load_test.py run --dir /nfs/paf-load --seconds 120 --rate 10 --json nfs-100.json
   grep ' /nfs ' /proc/mounts        # the options in force
   nfsstat -s                        # on the server, before and after, for its view

``nfs_ops_per_s`` in the output is what this client sent the server. Run
it on several client hosts at once, each with ``--users`` of its own share,
to see the server under the whole site's load; each run needs a directory
of its own on the same export, since a run's users are all in its directory. Delete the
directory after: it holds test accounts with a known passphrase.
