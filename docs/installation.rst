.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

Installation
============

As an RPM (RHEL, Rocky and Alma 8 and 9)
----------------------------------------

An administrator can install paf for everyone on an Enterprise Linux host
as an RPM. It puts ``paf`` in ``/usr/bin`` and its man page in section 1,
and depends on the distribution's own ``cryptography`` package, so on a
FIPS host it uses the system's validated OpenSSL. On EL9 it runs on the
system ``python3`` (and on EL10, Python 3.12); on EL8, whose ``python3``
is 3.6, it runs on the
``python39`` module stream, which dnf installs with it.

Build it from a checkout, on the release it is for (EL8, EL9 or EL10):

.. code-block:: bash

   sudo dnf install rpm-build python3-devel python3-cryptography   # EL9, EL10
   sudo dnf install rpm-build python39-devel python39-cryptography # EL8
   bash tools/rpm.sh rpm out          # out/phoneafriend-VERSION-1.elN.noarch.rpm
   sudo dnf install out/phoneafriend-*.noarch.rpm
   man paf

The build runs the whole test suite against the distribution's
``cryptography`` before it writes the RPM. CI builds and installs it on
Rocky Linux 8, 9 and 10 for every change, and has two users chat with the
installed ``paf``, with OpenSSL in FIPS mode and out.

A COPR repository, so hosts can ``dnf install phoneafriend`` and take
updates with the rest of the system, is not published yet.
``.copr/Makefile`` is ready for one, for EL8, EL9 and EL10: the README's
`Building the RPMs on COPR <https://github.com/MartinGallagher-code/phone_a_friend#building-the-rpms-on-copr>`_
says how to set it up.

The single file
---------------

phone_a_friend ships as one file, ``paf.pyz``, attached to every
`GitHub release <https://github.com/MartinGallagher-code/phone_a_friend/releases/latest>`_.
Download it anywhere you can write, and run it. It needs no root, no pip and
no installation:

.. code-block:: bash

   python3 paf.pyz --help       # or: chmod +x paf.pyz && ./paf.pyz
   alias paf='python3 ~/paf.pyz'

What the host needs:

* **Python 3.9 or newer.** RHEL 9 and Rocky 9 (3.9), Fedora, Debian 11+
  (3.9+) and Ubuntu 22.04+ (3.10+) qualify. RHEL 8's default ``python3`` is
  3.6, which is too old, and ``paf.pyz`` says so; on RHEL 8 use the RPM, or
  run it with ``python3.9`` from the ``python39`` and
  ``python39-cryptography`` packages.
* **The distribution's** ``python3-cryptography``, which is often installed
  already. Without it, ``paf.pyz`` prints one line naming the package and
  exits with status 1. Ask your administrator for it:

  .. code-block:: bash

     sudo dnf install python3-cryptography     # RHEL, Rocky, Fedora
     sudo apt install python3-cryptography     # Debian, Ubuntu

The file holds only phone_a_friend's own Python code. ``cryptography`` cannot
go in it: its compiled extension does not import from a zip, and the PyPI
wheel would bring its own OpenSSL, which is not FIPS-validated. Using the
system's package binds paf to the system OpenSSL, which on RHEL 9 or Rocky 9
in FIPS mode is the validated module (see *On a FIPS host* below).

To build it from a checkout: ``python3 tools/build_pyz.py`` writes
``dist/paf.pyz``.

From PyPI
---------

Requires Python ≥ 3.9 (Linux):

.. code-block:: bash

   pip install phoneafriend     # installs the `paf` command

From a checkout:

.. code-block:: bash

   pip install .             # or `pip install -e .` for development
   # or, without installing:
   pip install -r requirements.txt
   alias paf='python -m phone_a_friend'

Verifying a release
-------------------

From 2.6.5, every release comes with proof of where it was built, for the
supply-chain rules a federal site works under (EO 14028, NIST SP 800-218,
OMB M-22-18):

* **Build provenance** for the sdist, the wheel and ``paf.pyz``: a SLSA
  provenance attestation, signed through Sigstore with the identity of this
  repository's ``publish.yml``, saying which commit and which workflow run
  made the file. GitHub keeps it.
* **An SBOM**, ``phoneafriend-X.Y.Z.cdx.json`` (CycloneDX 1.5), attached to
  the release and attested in the same way. It names paf and its one
  dependency, ``cryptography``, which no file of the release bundles. It
  also lists each file of the release with its SHA-256 and SHA-512.

To check a file you downloaded, with the GitHub CLI (``gh`` 2.49 or later):

.. code-block:: bash

   gh attestation verify paf.pyz --repo MartinGallagher-code/phone_a_friend
   gh attestation verify phoneafriend-X.Y.Z-py3-none-any.whl \
       --repo MartinGallagher-code/phone_a_friend
   gh attestation verify paf.pyz --repo MartinGallagher-code/phone_a_friend \
       --predicate-type https://cyclonedx.org/bom   # the SBOM's attestation

Each succeeds only for a file byte for byte as ``publish.yml`` built it on
GitHub; a file changed afterwards, or built anywhere else, fails. For a
file from PyPI, ``pip download --no-deps phoneafriend==X.Y.Z`` fetches the
same wheel and sdist the attestations name. A site that cannot reach
GitHub can compare the files' SHA-256 with the SBOM's instead, but that
proves less: the SBOM is then trusted as far as where it came from is.

On a FIPS host
--------------

phone_a_friend uses only FIPS-approved algorithms (:doc:`security`), but
whether they run inside a FIPS-validated module depends on the OpenSSL that
``cryptography`` is bound to. The wheels on PyPI bundle their own OpenSSL,
which is not validated. On RHEL 9 or Rocky 9 in FIPS mode, use the
distribution's package instead, which is built against the system OpenSSL
and its FIPS provider:

.. code-block:: bash

   sudo dnf install python3-cryptography      # or ask your administrator
   python3 -m venv --system-site-packages ~/paf-venv
   ~/paf-venv/bin/pip install --no-deps phoneafriend
   ~/paf-venv/bin/paf --version               # last line: "FIPS mode on"

On a STIG-hardened host ``/home`` is mounted ``noexec`` and a venv there
cannot run: install paf for everyone under ``/opt`` instead
(:doc:`stig`).

``paf --version`` ends with the OpenSSL in use and whether it is in FIPS
mode. When it is not, every ``paf`` command prints one warning on stderr and
carries on (the TUI says so on its status line); ``PAF_FIPS_WARNING=0``
silences it. To have paf refuse to run instead, set ``PAF_FIPS_REQUIRED=1``
for everyone (for example in ``/etc/profile.d/paf.sh``): every command and
the TUI then exit with status 3 when OpenSSL is not in FIPS mode. What paf
does and does not claim about FIPS 140-3 is in :doc:`security`, *What paf
claims*.

Set up a shared directory
-------------------------

Any directory all participants can read and write works. Typical setup with
a shared POSIX group:

.. code-block:: bash

   sudo mkdir -p /srv/paf
   sudo chgrp chatters /srv/paf
   sudo chmod 2770 /srv/paf     # rwx for the group, setgid, nothing for others

The client creates its own subdirectories (drop-boxes get the sticky bit so
users cannot delete each other's files).

A classification or CUI banner
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

From 2.6.0, the directory's administrator can have every client show a
marking, such as ``CUI`` or ``UNCLASSIFIED//FOUO``, on the top and bottom
lines of the TUI, on every screen and above every popup, and above and below
the output of every ``paf`` command that opens the directory:

.. code-block:: bash

   echo '{"text": "CUI", "color": "purple"}' | sudo tee /srv/paf/banner.json
   sudo chmod 644 /srv/paf/banner.json
   sudo chmod +t /srv/paf             # so no member can delete or rename it

``"text"`` is one line, at most 200 characters. ``"color"`` is one of
``green``, ``blue``, ``red``, ``purple``, ``orange`` (drawn as yellow: a
terminal has no orange), ``yellow``, ``white`` and ``cyan``, or left out; with
none, or one paf does not know, the banner is drawn in reverse video. On
output that is not a terminal, or with ``NO_COLOR`` set, the CLI prints the
bare text.

paf honours ``banner.json`` only if it is a regular file (not a symbolic
link) owned by root or by the owner of the shared directory, that no group or
other user can write. Otherwise it shows no banner and warns, on stderr and
on the TUI's status line, so a member of the group cannot set a false
marking. A member who can write the shared directory could still delete or
rename the file, unless the directory has the sticky bit (``chmod +t``, as
above). No file, no banner. The TUI reads the file when it starts.
