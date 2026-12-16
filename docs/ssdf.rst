.. SPDX-License-Identifier: GPL-3.0-or-later
.. SPDX-FileCopyrightText: 2026 Martin J. Gallagher

Secure software development (SP 800-218)
========================================

A producer that sells software to a federal agency must sign CISA's
*Secure Software Development Attestation Form* (OMB M-22-18 and M-23-16),
which attests that the software is developed in line with the NIST Secure
Software Development Framework, SP 800-218 (SSDF). This page is the
self-assessment behind that signature: each SSDF practice, what this
project does for it, where the evidence is, and where it falls short. It
describes paf 2.14.1 (PAF-050).

It is not the form, and it signs nothing. Signing is the producer's own act,
by someone who can bind the producer, and the form's statements are theirs
to make or to qualify. Where this page says **not met** or **in part**, the
form must not claim more, or the producer submits a plan of action and
milestones with it.

Each practice says:

* **met**: the project does what the practice asks, as the evidence shows;
* **in part**: it does some of it, and the page says what is missing;
* **not met**: it does not, today.

How paf is made
---------------

paf has one maintainer, who owns the repository, decides what is built and
publishes every release. Most changes are written by Claude, Anthropic's
AI model, working in cloud sessions under the maintainer's instructions
(the commits carry a ``Co-Authored-By`` line saying so). Every change goes
through a ticket in the maintainer's ticket repository, a pull request,
and CI; a pull request is merged only once every CI job passes on it.
**No second person reviews a change before it is merged.**

Prepare the organization (PO)
-----------------------------

.. list-table::
   :header-rows: 1
   :widths: 14 10 76

   * - Practice
     - Status
     - What is done, and the evidence
   * - PO.1 Security requirements for development
     - met
     - The security requirements are written down: FIPS-approved algorithms
       only, the legacy 0.x primitives isolated (``tests/test_fips.py``
       enforces both), 100% test coverage, every security event audited,
       every change versioned (``CLAUDE.md``, *Checks*;
       :doc:`security`; :doc:`sp800-53`).
   * - PO.2 Roles and responsibilities
     - in part
     - One maintainer holds every role: owner, approver and publisher
       (``CLAUDE.md``, *Every change moves the version*). The AI author's
       part is recorded in each commit. There is no separation of duties,
       and no security training record.
   * - PO.3 Supporting toolchains
     - in part
     - Builds, tests and releases run only in GitHub Actions
       (``.github/workflows/``), on GitHub-hosted runners, with tools
       installed from PyPI and the distributions' own repositories. Actions
       are pinned to major versions (``@v4``), not to commit hashes, so a
       compromised action tag would be trusted. Dependabot proposes
       updates (``.github/dependabot.yml``, from 2.14.1).
   * - PO.4 Criteria for software security checks
     - met
     - A pull request cannot pass CI unless the suite passes with 100% line
       coverage on three Python versions and in FIPS mode, the RPM builds
       and passes on EL8, EL9 and EL10, the end-to-end chat leaks no
       plaintext, bandit and pip-audit pass, and the version is raised
       (``.github/workflows/ci.yml``).
   * - PO.5 Secure environments for development
     - in part
     - Releases are built on fresh GitHub-hosted runners and uploaded by
       PyPI trusted publishing, so no long-lived upload token exists
       (``.github/workflows/publish.yml``). Development happens in
       ephemeral cloud containers whose network the maintainer controls.
       Not verified from here: branch protection on ``main`` and
       multi-factor authentication on the maintainer's GitHub and PyPI
       accounts, which the maintainer must confirm before signing.

Protect the software (PS)
-------------------------

.. list-table::
   :header-rows: 1
   :widths: 14 10 76

   * - Practice
     - Status
     - What is done, and the evidence
   * - PS.1 Protect all forms of code
     - in part
     - The code is in one GitHub repository that only the maintainer can
       write to; every change is a reviewed-by-CI pull request with its
       history kept. The maintainer's own commits are signed; those Claude
       writes are not.
   * - PS.2 A way to verify release integrity
     - met
     - From 2.6.5 each release's sdist, wheel and ``paf.pyz`` carry
       build-provenance and SBOM attestations signed through Sigstore,
       checked with ``gh attestation verify`` (:doc:`installation`,
       *Verifying a release*; PAF-031).
   * - PS.3 Archive and protect each release
     - met
     - Each release is a GitHub release tagged on ``main``, with its
       CycloneDX SBOM attached, and the same files on PyPI; the SBOM
       lists every file's SHA-256 and SHA-512, and its one dependency.
       ``CHANGELOG.md`` records what each version changed.

Produce well-secured software (PW)
----------------------------------

.. list-table::
   :header-rows: 1
   :widths: 14 10 76

   * - Practice
     - Status
     - What is done, and the evidence
   * - PW.1 Design to meet security requirements
     - met
     - The threat model and the design of each protection are written
       down before they are built: :doc:`security` (*Security model*, *What is authenticated*, *Out of
       scope*),
       :doc:`forward-secrecy`, :doc:`smartcard`, :doc:`archive`.
   * - PW.2 Review the design
     - in part
     - Designs are written as pages and tickets and approved by the
       maintainer before they are built (the smart-card tiers and the
       records archive were designs first). No independent security
       review of the design has been done.
   * - PW.4 Reuse well-secured software
     - met
     - paf has one dependency, ``cryptography`` (pyca), bound to the
       host's OpenSSL, which on RHEL in FIPS mode is a validated module
       (:doc:`security`, *The FIPS boundary*). Smart cards use OpenSC's
       PKCS#11 module through PyKCS11, an optional extra.
   * - PW.5 Secure coding practices
     - met
     - Only FIPS-approved primitives; authenticated encryption for every
       file; every input from the shared directory checked and refused if
       malformed (:doc:`sp800-53`, SI-10); errors that never show keys or
       passphrases (SI-11).
   * - PW.6 Build configuration
     - met
     - paf is pure Python, built by setuptools from ``pyproject.toml`` in
       CI; ``tools/check_release.py sdist`` checks the sdist is complete and
       that its own suite passes inside it.
   * - PW.7 Review and analyze code
     - in part
     - From 2.14.1, CodeQL's ``security-extended`` queries
       (``.github/workflows/codeql.yml``) and bandit (CI's ``scan`` job) run
       on every pull request, bandit's findings fixed or justified inline.
       **Not met: human review.** No person other than the author's
       instructing maintainer reads a change before it is merged.
   * - PW.8 Test executable code
     - in part
     - The suite (591 tests) runs with 100% line coverage, in FIPS mode, in
       the RPMs on EL8 to EL10, on a STIG-hardened host and end to end
       (:doc:`sp800-53`, SA-11). Not done: fuzzing, and a penetration test
       by a third party. Smart cards are tested with SoftHSM, not yet with
       a real card.
   * - PW.9 Secure defaults
     - met
     - With no settings, paf warns outside FIPS mode, audits to syslog,
       writes ``config.enc`` mode 0600, refuses passphrases under 15
       characters or on its common list, and needs no root and no network
       (:doc:`administration`, *Site settings*).

Respond to vulnerabilities (RV)
-------------------------------

.. list-table::
   :header-rows: 1
   :widths: 14 10 76

   * - Practice
     - Status
     - What is done, and the evidence
   * - RV.1 Identify vulnerabilities
     - met
     - Reports come privately through GitHub's private vulnerability
       reporting, which is on (``SECURITY.md``). CodeQL also runs weekly on
       unchanged code, pip-audit on every change, and Dependabot weekly.
   * - RV.2 Assess, prioritize and remediate
     - met
     - ``SECURITY.md`` sets the timetable: acknowledged within 5 working
       days, assessed within 14, fixed within 90, published as a GitHub
       security advisory with a CVE where it qualifies.
   * - RV.3 Analyze root causes
     - in part
     - Each fix is recorded with its cause in ``CHANGELOG.md`` and in its
       ticket, and comes with the test that would have caught it. There is
       no periodic review across vulnerabilities, since none has yet been
       reported.

The attestation form
--------------------

The form asks the producer to attest four things. Against this page:

1. **The software was developed in secure environments** (PO.5, PS.1,
   PO.3): in part. Confirm branch protection and multi-factor
   authentication first; actions are pinned to tags, not hashes.
2. **The producer maintains trusted source code supply chains** (PW.4,
   RV.1, PO.3): met, with one dependency and automated scanning.
3. **The producer keeps provenance for internal code and third-party
   components** (PS.3, PO.1): met from 2.6.5, through the SBOM and the
   Sigstore attestations. PyPI's 2.1.2 predates them: publish a release
   from 2.6.5 on before attesting.
4. **The producer uses automated tools to check for security
   vulnerabilities, and has a disclosure process** (PW.7, PW.8, RV.1,
   RV.2): met for automated checks from 2.14.1 and for disclosure.

What the producer should settle before signing: that no second person
reviews code (PW.7, PO.2), whether to pin actions to commit hashes (PO.3),
and the account and branch protections only the maintainer can see
(PO.5).
