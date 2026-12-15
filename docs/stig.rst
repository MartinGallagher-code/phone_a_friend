.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

On a STIG-hardened RHEL 9 host
==============================

Federal hosts are often hardened to the DISA Red Hat Enterprise Linux 9
STIG. paf runs on such a host without changes to it, apart from one
exception for the shared directory, below. This page says what was tested,
which STIG rules touch paf and how it meets them, and how to set paf up
there.

What is tested
--------------

From 2.6.4, CI's **paf.pyz (Rocky Linux 9, STIG-hardened)** job runs on
every change (``tools/stig_smoke.sh``). It:

* applies the SCAP Security Guide's STIG profile to a Rocky Linux 9
  container with ``oscap xccdf eval --remediate --profile
  xccdf_org.ssgproject.content_profile_stig``;
* mounts ``/home`` ``noexec``, ``nosuid``, ``nodev``;
* sets up ``/srv/paf`` as *Setting up* says below, with a ``banner.json``;
* has three users, each in a login shell with the STIG's umask 077, with
  OpenSSL in FIPS mode and ``PAF_FIPS_REQUIRED=1``: register, chat, make a
  group, send to it, and remove a member, whose removal changes the
  group's key;
* checks the modes paf gave everything it made, that no file is
  world-writable, that every world-writable directory has the sticky bit,
  and that no message is in the clear.

A run by hand on 2026-12-15, with ``scap-security-guide`` 0.1.83, fixed 7
rules (among them the crypto policy and the umask in ``/etc/profile`` and
``/etc/bashrc``). A second evaluation after paf had been used failed only
two rules, neither about paf: ``installed_OS_is_vendor_supported`` (Rocky
is not RHEL) and ``file_permission_user_init_files_root``.

What a container cannot show: rules for the kernel, boot loader, mounts,
``auditd`` and SELinux are "not applicable" there, FIPS mode comes from
``OPENSSL_FORCE_FIPS_MODE=1`` rather than a host booted with ``fips=1``
(:doc:`installation`, *On a FIPS host*), and the scanner passed
``dir_perms_world_writable_system_owned`` there although ``find`` shows
the directories it is about (probably because the container's root is an
overlay file system, which it does not scan): on a real host, expect it to
fail (below). A run on a hardened VM has
not been done.

The rules that touch paf
------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - STIG rule
     - paf
   * - RHEL-09-411025, RHEL-09-412055, RHEL-09-412065, RHEL-09-412070:
       umask 077 for every user
     - Met. paf gives everything it makes its mode itself, whatever the
       umask: the shared directories 1777, ``identity.json`` and messages
       0644, ``config.enc`` 0600. The test checks each mode, and that no
       directory paf made is private to its maker.
   * - RHEL-09-232245: every world-writable directory has the sticky bit
     - Met. Every directory paf makes world-writable is 1777.
   * - RHEL-09-231055: ``/home`` mounted ``noexec``
     - Met, if paf is not installed in a home directory. The venv in
       ``~/paf-venv`` that :doc:`installation` suggests cannot run there
       (its ``pip`` and ``paf`` are refused, "Permission denied"). Install
       paf for everyone outside ``/home`` instead (*Setting up*, below), or
       run ``python3 paf.pyz``, which reads the file and so works from
       anywhere.
   * - RHEL-09-215105, RHEL-09-672030: the system crypto policy is ``FIPS``
     - Met. paf uses only FIPS-approved algorithms, through the system
       OpenSSL when it runs on the distribution's ``python3-cryptography``.
   * - FIPS mode (``enable_fips_mode``)
     - Met on a host booted in FIPS mode. Set ``PAF_FIPS_REQUIRED=1`` so
       that paf refuses to run anywhere else.
   * - RHEL-09-652030: ``authpriv`` is logged to ``/var/log/secure``
     - paf's audit log goes to syslog's ``authpriv`` by default, so it is
       there with ``sshd``'s (:doc:`security`, *Audit log*).
   * - ``dir_perms_world_writable_system_owned`` (in the SCAP Security
       Guide's STIG profile; 0.1.83 names no DISA ID for it)
     - **Not met: needs an exception.** See below.

The exception
~~~~~~~~~~~~~

The rule asks that every world-writable directory be owned by a system
account. paf's drop boxes (``invites/<name>/``, ``replies/<name>/``), each
chat's directory under ``dm/`` and each group's ``groups/<gid>/msgs/`` are
world-writable with the sticky bit, and owned by the user who made them.
That is the design: there is no server, so each user drops files for
another into a directory both can write, and the sticky bit, with the
ownership check on every file (:doc:`security`, *What is authenticated*),
stops anyone removing or passing off another's. On a host, find them with:

.. code-block:: bash

   find /srv/paf -xdev -type d -perm -0002 -uid +999

Making the top directories (``users``, ``invites``, ``replies``, ``dm``,
``groups``, ``beacons``) yourself, owned by root and mode 1777, before the
first user registers takes those six off the list; paf works with them so.
The ones inside them stay. Record the exception for ``/srv/paf`` (or
wherever the directory is), with this reason: world-writable, sticky,
reachable only by the members of one group (the directory above them is
3770), and every file in them checked by paf against its owner.

Setting up
----------

As root, on top of :doc:`administration`, *Set up the shared directory*:

.. code-block:: bash

   dnf install python3-cryptography
   # paf for everyone, outside the noexec /home:
   python3 -m venv --system-site-packages /opt/paf
   /opt/paf/bin/pip install --no-deps phoneafriend
   ln -s /opt/paf/bin/paf /usr/local/bin/paf
   # or the single file: install -m 0644 paf.pyz /usr/local/lib/paf.pyz,
   # and run it as python3 /usr/local/lib/paf.pyz

   cat > /etc/profile.d/paf.sh <<'EOF'
   export PAF_DIR=/srv/paf PAF_FIPS_REQUIRED=1
   EOF

Your own umask is 077 too: give the shared directory, and a ``banner.json``,
their modes yourself (``chmod 3770``, ``chmod 644``), as
:doc:`administration` does. Everything paf makes, it gives its mode itself.
