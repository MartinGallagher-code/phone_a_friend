# Changelog

Every change to phone_a_friend (`phoneafriend` on PyPI, the `paf` command) is
recorded here, newest first. Every change moves the version: a pull request
into `main` raises `__version__` in `phone_a_friend/__init__.py` and opens
this file with that version's own numbered, dated section, never an
"Unreleased" heading left for later. Patch for fixes, docs, tests and CI;
minor for anything new a user can use; major only when something that worked
stops working the way it did. `CLAUDE.md` has the rest.

Sections 0.1.0 to 0.1.3 were written afterwards, from the git history, and
are dated by their uploads to PyPI. Numbers in brackets are pull requests.

## 2.14.4 — 2026-12-30

### Fixed

- `NO_COLOR` set but empty counts as unset for the banner around a command's
  output too, as it does in the TUI and as https://no-color.org has it
  (PAF-053). It turned the banner's colour off.
- The administration guide's steps for a lost account say `paf remove`, not
  `paf unfriend`, which is no command.

## 2.14.3 — 2026-12-23

### Fixed

- A search for nothing but spaces no longer crashes the client (PAF-051).
  Ctrl-F answered with spaces matched every message, then failed showing
  the first. It now says to type at least one word. `paf search ' '`
  printed every message there is; it says the same, with exit status 1.
- `paf verify` and `/verify` no longer say a contact "sees the same number
  for you" (PAF-052). They do only if you are their contact, and an account
  just registered again has no contacts. The text says so, and the docs say
  what to do then.
- A deleted group's directory that a client moved aside to
  `groups/.deleted-…` and could not remove no longer stays for good
  (PAF-052). The group owner's client looks for them when it starts and
  every 10 minutes. It removes only a real directory of its user's own with
  exactly such a name, whose `meta.json` says the group's 3 days are over or
  is already gone. It follows no symlink. A client removing a group now
  deletes `meta.json` last, so what stays says what it was.

## 2.14.2 — 2026-12-17

### Changed

- `CLAUDE.md` no longer links the owner's ticket board, which is private
  (ST-049). It says instead never to link the board, or any `claude.ai`
  page, from this repository or anything public made from it.

## 2.14.1 — 2026-12-16

### Added

- Vulnerability scanning in CI (PAF-049; SSDF PW.7 and RV.1, SP 800-53
  RA-5 and SA-11). CodeQL's `security-extended` queries run over the
  package and the workflows on every pull request, on `main` and weekly
  (`.github/workflows/codeql.yml`). CI's new `scan` job runs bandit over
  the package and pip-audit over exactly what `pip install
  'phoneafriend[card]'` installs, failing on any known vulnerability.
  Dependabot proposes pip and Actions updates weekly. bandit's two Low
  findings, an audit event's description and a type-narrowing assert, are
  justified inline.
- `docs/ssdf.rst`, the NIST SP 800-218 self-assessment behind CISA's
  Secure Software Development Attestation Form (PAF-050): each practice,
  its evidence, and where paf falls short, including that no second person
  reviews a change. It signs nothing; the producer does.

### Changed

- The SP 800-53 mapping gains RA-5 and SA-11. `SECURITY.md` names the
  newest minor release on PyPI as supported, not 2.1.x.

## 2.14.0 — 2026-12-16

### Added

- A smart card's certificate is checked against the agency's PKI
  (PAF-048; SP 800-53 SC-17 and IA-5(2)). With `PAF_CARD_TRUST` naming a
  PEM file of the agency's CAs, a card key is used only if the card holds
  a certificate for it that carries the key, chains through those CAs to
  a self-signed root among them, and is within its validity period, like
  each CA on the way. With `PAF_CARD_CRL`, a CRL file or directory, each
  certificate on the way also needs a current CRL from its issuer that
  does not list it. paf fetches nothing, so it works air-gapped, and it
  fails closed. The check runs before the PIN is asked, at `paf card add`,
  `paf card identity` and every card log-in; the audit log gains
  `card_certificate_checked` and `card_certificate_refused`. Unset, cards
  work as before. The chain is checked with the X.509 APIs EL8's
  cryptography 3.3 has (`phone_a_friend/pki.py`).

## 2.13.2 — 2026-12-16

### Changed

- The SP 800-53 mapping (`docs/sp800-53.rst`) describes 2.13, not 2.5
  (PAF-047). CM-8, CM-14 and SI-7 say what 2.6.5's release attestations
  do (a CycloneDX SBOM and Sigstore-signed provenance, PAF-031), and that
  releases before 2.6.5, PyPI's 2.1.2 among them, carry none. SC-17 and
  the closing list no longer give PAF-022 as the home of checking a card's
  certificate against agency PKI, which it did not build.

## 2.13.1 — 2026-12-15

### Changed

- The RPM is built and tested on Rocky Linux 10 as well (PAF-046): CI's
  `rpm` job gains EL10, where paf runs on the system Python 3.12 and
  its cryptography, in and out of FIPS mode. The README's COPR steps add
  the `epel-10-x86_64` chroot.
- The README says how COPR builds paf, and what was checked before a
  COPR project exists: `.copr/Makefile` makes the source RPM in a Fedora
  container, and that source RPM builds, with its whole test suite, on
  Rocky 8, 9 and 10.

## 2.13.0 — 2026-12-15

### Added

- Passphrase rules (PAF-043, NIST SP 800-53 IA-5): a new passphrase needs
  at least 15 characters, and paf refuses one that repeats too few
  characters, is a run of letters, digits or keys, is mostly the user's
  name or this program's, or is on a short list of common ones, as
  SP 800-63B asks. There are no composition rules. They apply to
  `paf register`, `paf passphrase`, `paf card remove` and a card's
  recovery passphrase; passphrases set before keep working.
- `paf passphrase` changes a passphrase (`$PAF_NEW_PASSPHRASE` gives the
  new one, for scripts). A device still logged in with the old one must
  log in again before it saves. The audit log records
  `passphrase_changed`.
- `PAF_PASSPHRASE_MIN` raises the minimum length (never below 15), and
  `PAF_PASSPHRASE_BLOCKLIST` names a site's own list of passphrases to
  refuse, such as leaked ones. A list that cannot be read refuses every
  new passphrase.

### Changed

- The SP 800-53 mapping marks IA-5 met.
- CI's smoke tests, `tools/rpm_smoke.sh` and `tools/stig_smoke.sh`
  register with passphrases that meet the rules.

## 2.12.2 — 2026-12-15

### Added

- `CLA.md`, a contributor licence agreement: contributors keep their
  copyright and license their work to the maintainer under any terms, so
  it can be offered under commercial licences as well as
  GPL-3.0-or-later (PAF-045). `CONTRIBUTING.md` and the pull request
  template ask each contributor to agree to it, and the README links them.

## 2.12.1 — 2026-12-15

### Changed

- The package's licence is now written as an SPDX expression,
  `license = "GPL-3.0-or-later"` with `license-files = ["LICENSE"]`
  (PEP 639), in place of the TOML table and the licence classifier,
  which setuptools stops supporting after 18 February 2027 (PAF-044).
  Building from source needs setuptools 77 or later, which pip fetches
  by itself; the licence is unchanged, and so are the RPMs, which write
  their own metadata.

## 2.12.0 — 2026-12-15

### Added

- Smart cards, tier 2 (PAF-022): `paf card identity` makes a P-256 key on
  the card that locks the account its identity key, so the key contacts
  know you by never leaves the card. The card works out each conversation
  key once, and paf keeps it in `config.enc`; it also opens sealed
  invites. Contacts see a key change and compare safety numbers again,
  and both sides keep the old keys, so what was written before still
  reads. An RSA or P-384 card is refused with a clear message, and still
  locks `config.enc` as in 2.9.0.
- `paf --recovery card new-identity` gives an account whose card is lost
  a new software identity key; the conversation keys the card worked out
  are kept, so existing conversations still read.
- `paf card status` says where the identity key is. The audit log
  records `identity_on_card` and `identity_replaced`.

### Changed

- Once the identity key is on a card, every log-in needs the card: the
  recovery passphrase alone opens the account only to replace the key,
  and `paf card remove` refuses. paf 2.11 and earlier cannot use such an
  account.

## 2.11.0 — 2026-12-15

### Added

- Forward secrecy for groups (PAF-026). While a group's owner has forward
  secrecy on, their paf changes the group's key once it is a week old, at
  their next log-in, and sends the new one to every member, as after a
  removal. Each member who has it on deletes a replaced key 2 weeks after
  the week it was replaced in, once every message of the group it can read
  is in their history, and does not take a deleted key back from a later
  key change. The audit log records `group_keys_deleted`, and
  `group_rekeyed` with `reason=weekly`. `paf forward-secrecy` lists the
  groups whose key changes weekly.
- `PAF_FS_KEEP_WEEKS` sets how many weeks keys are kept after their week,
  1 to 52, in place of 2, for a site that wants another window.
- The README and the site say that commercial licences and paid support
  are available, alongside GPL-3.0-or-later (PAF-042).

### Changed

- Turning forward secrecy on now asks for paf 2.11 on every device: a 2.10
  device does not read the history of a group whose old keys were deleted.
- CI's RPM jobs install their build tools with `--nobest`, and try once
  more from a fresh mirror, so a Rocky mirror caught mid-sync does not fail
  the build.

## 2.10.0 — 2026-12-15

### Added

- Forward secrecy for direct messages (PAF-026), opt-in. `paf
  forward-secrecy on` gives a user a P-256 key for each week, made 8 weeks
  ahead and published, signed, in `users/NAME/epochs.json`. A direct
  message between two users who both turned it on is encrypted with a key
  that also takes in their two week keys, and each week key is deleted 2
  weeks after its week ends, at the next log-in. Once both are gone, no key
  either user holds opens the message file.
- The history: before a week key is deleted, and when a forward-secret
  message is sent or first read, a copy goes into `users/NAME/history/`,
  encrypted under a key in `config.enc` that is never deleted, so the user
  keeps reading their own chats.
- `paf forward-secrecy [on|off]` shows which chats are forward secret, and
  `paf status` marks them. The audit log records `forward_secrecy` and
  `epoch_keys_deleted`.
- `docs/forward-secrecy.rst` describes it, and what it does and does not
  protect. The SP 800-53 report's SC-12 row says so.

### Not changed

- It is off until a user turns it on, and used only between two users who
  both did, so no paf older than 2.10 is sent anything it cannot read. A
  user turns it on once every device they log in from runs 2.10: an older
  one shows nothing for a forward-secret message. Group messages are not
  forward secret.

## 2.9.0 — 2026-12-15

### Added

- Smart cards lock an account (PAF-022, tier 1). `paf card add` locks
  `config.enc` with a key on a PIV card or CAC, RSA or EC (P-256, P-384),
  in place of the passphrase: opening the account then takes the card and
  its PIN. It must be told `--with-recovery` (a recovery passphrase opens
  it too, and `paf --recovery` uses it) or `--without-recovery`, and it has
  the card unwrap once before it changes anything. `paf card keys` lists a
  card's keys without its PIN, `paf card status` shows what locks an
  account, and `paf card remove` goes back to a passphrase. The PIN is
  asked for, or `PAF_PIN` gives it; `PAF_PKCS11_MODULE` names a module
  other than OpenSC's. It needs the `card` extra
  (`pip install 'phoneafriend[card]'`, for PyKCS11).
- A card-locked `config.enc` says `"v": 3`: an older paf cannot open it,
  and says to upgrade. Every `config.enc` an earlier version wrote still
  opens. Upgrade every device an account uses before adding a card.
- The audit log records `card_added` and `card_removed`, and `login` with
  `method=card` or `method=recovery`.
- `docs/smartcard.rst` describes the feature; tier 2 (the card's key as the
  identity key) stays a proposal. The SP 800-53 report's IA-2(1) row is now
  met in part.

### Changed

- A save that finds `config.enc` locked with another key since this
  log-in (a card added or removed elsewhere) refuses, and asks to log in
  again, instead of writing over it.
- CI's test jobs install SoftHSM and PyKCS11, and `tests/test_card.py` runs
  `phone_a_friend/card.py` against a SoftHSM token.
- The man page lists `PAF_PIN` and `PAF_PKCS11_MODULE`, and shows an option
  that takes no value without one.

## 2.8.1 — 2026-12-15

Two designs for the owner to decide on: smart-card sign-in (PAF-022) and
forward secrecy (PAF-026). Nothing is built.

### Added

- **"Smart-card sign-in (proposed)"** (`docs/smartcard.rst`). An agency's
  PIV card or CAC carries keys that the user cannot change, and its
  key-management key may be RSA or elliptic-curve. So the design has two
  tiers. In the first, the card unlocks `config.enc`; it works with any
  card and is a minor version. In the second, a P-256 card's key is the
  identity key, and its ECDH runs on the card. It also covers recovery
  after a lost card, PKCS#11 through OpenSC as an optional extra, and
  testing with SoftHSM2.
- **"Forward secrecy (proposed)"** (`docs/forward-secrecy.rst`). Weekly
  signed epoch keys in the shared directory, deleted after a window, with
  each user's history kept in their own history file. It says what this
  protects: old copies of the shared directory, and the other side of a
  chat, but not a user whose account is taken. It would need a new
  directory format (3.0), and it explains how it meets the records
  archive.
- The SP 800-53 mapping's IA-2(1) and SC-12 rows point to them.

## 2.8.0 — 2026-12-15

paf with a screen reader, and a Section 508 conformance report (PAF-033).

### Added

- **"Accessibility (Section 508)"** in the manual (`docs/accessibility.rst`):
  an Accessibility Conformance Report in the VPAT 2.x Section 508 layout,
  covering WCAG 2.0 A and AA and the Revised 508 chapters, row by row. It
  says how each row was tested and what was not, and includes what Orca
  says on each screen.
- **`NO_COLOR`.** Set and not empty, the TUI uses no colours
  (https://no-color.org), except a classification banner's. `man paf` lists
  it.
- **`tools/orca_session.py`** runs this checkout's `paf` under Orca in GNOME
  Terminal on a virtual display, drives it with real keystrokes, and writes
  down what Orca says (`docs/orca/`). `--baseline REF` runs the same keys on
  an older `tui.py`.

### Changed

- **A screen reader reads the selection.** After Up or Down, the terminal's
  cursor sits on the selected sidebar row, so Orca reads it out; any other
  key puts the cursor back in the input line. Before, Orca said nothing as
  the selection moved.
- **The selection is not shown by colour alone.** The selected row in the
  sidebar and in menus starts with `›`, and is in reverse video when there
  are no colours.
- **The manual meets WCAG 2.2 AA's automated checks.** Darker link, code and
  signature colours and a darker sidebar header, links underlined in
  running text, larger navigation buttons, and scrolling code blocks and
  tables reachable with Tab (`docs/_static/`). axe-core finds no violations
  on any page.

## 2.7.1 — 2026-12-15

A design for an optional records archive, for the owner to decide on
(PAF-021). Nothing is built.

### Added

- **"Records archive (proposed)"** in the manual (`docs/archive.rst`): an
  agency records key published in the shared directory, to which every
  client also seals each message it sends, with the sender's signature;
  refusing to send rather than skipping the archive; a banner line, a
  pinned and acknowledged key, client-side expiry, and a records officer's
  tool to export, hold, purge and reconcile. It says what it does to the
  threat model (paf would be end-to-end encrypted to the participants and
  the agency's key), that it would not change the directory's format (a
  minor version), and which alternatives it rejects. The SP 800-53
  mapping's records row points to it.

## 2.7.0 — 2026-12-15

paf as an RPM for Enterprise Linux 8 and 9, with a man page (PAF-035).

### Added

- **RPMs.** `tools/rpm.sh rpm OUTDIR` builds a source RPM and a noarch RPM
  from a checkout, on EL8 or EL9, from `packaging/phoneafriend.spec.in`
  (the version and date come from `__version__` and this file, so the spec
  holds neither). The RPM installs `/usr/bin/paf`, the package and its
  metadata, and `man paf`, and depends on the distribution's own
  `cryptography`: `python3-cryptography` on EL9, and on EL8, whose
  `python3` is 3.6, the `python39` stream's `python39-cryptography`. Its
  `%check` runs the whole suite against that package.
- **`man paf`**, written at build time by `tools/make_man.py` from paf's own
  parser, so it names every command and option `paf --help` does, and every
  `PAF_*` variable the code reads (`tests/test_man.py` checks).
- **CI's rpm job** builds the RPMs on Rocky Linux 8 and 9, installs each
  with dnf, and has two users chat with the installed `paf`, with OpenSSL in
  FIPS mode and out (`tools/rpm_smoke.sh`).
- **`.copr/Makefile`**, so COPR can build the RPMs from the repository; the
  README's *Building the RPMs on COPR* says how to set the project up. No
  COPR project is published yet.

### Changed

- **`cryptography` 3.3 or newer**, not 3.4: EL8's `python39-cryptography`
  is 3.3.1, and the whole suite passes on it.
- The command line is built by `build_parser()` in `__main__.py`, which
  `main()` and the man page both use.

## 2.6.8 — 2026-12-15

A poll's cost no longer grows with the number of users in the shared
directory (PAF-041).

### Fixed

- **Each poll stat'ed every user in the directory, twice.** Once for each
  user's `identity.json`, for the sidebar's list of people to invite, and
  once for each user's beacon, contacts or not. So the calls a site's
  clients made together grew with the square of its users. Now the list of
  users checks only names it has not seen, and a beacon from someone you
  share no conversation with is looked at every 30 seconds, or at once when
  your own conversations change. Contacts' beacons are read every poll, as
  before. Measured with `tools/load_test.py`, filesystem calls a poll: 47 to
  34 at 10 users, 231 to 38 at 100, 1,066 to 54 at 500.

### Changed

- "How many users a shared directory holds" (`docs/scale.rst`) gives the
  new figures and replaces its interim advice of about 100 users per
  directory with a sizing rule: about 100 to 140 filesystem calls a second
  for each open client.

## 2.6.7 — 2026-12-15

How many users a shared directory holds, measured (PAF-036).

### Added

- **`tools/load_test.py`**, a load test for a shared directory. `setup`
  registers N users and connects them; `run` has each of them poll as an
  open TUI does, by running the TUI's own poll, while messages go round. It
  reports filesystem calls per poll by kind, CPU, delivery latency and, on
  an NFS mount, the NFS client's own operation counts. `tests/test_load.py`
  runs it small, so it keeps working.
- **"How many users a shared directory holds"** in the manual
  (`docs/scale.rst`): results for 10, 100 and 500 users, what they mean on
  NFS (attribute caching, delivery delay, locking options), and how to
  measure on a site's own NFS. The host it was measured on has no NFS
  client, so the numbers are filesystem calls, an upper bound on NFS
  operations; NFS itself is still to be measured.

### Found

- A poll stats every user's `identity.json` and every beacon in the
  directory, contacts or not, so a poll's cost grows with the number of
  users (47 calls at 10 users, 1,066 at 500) and a site's load with its
  square. Filed as PAF-041.

### Fixed

- The administrator's guide said paf takes no locks on NFS; since 2.6.6 it
  takes one per user while saving `config.enc`, so NFS locking must stay on.
- `test_config_encrypted_and_persistent` failed about one run in 200: it
  looked for "bob" in `config.enc`, whose base64 ciphertext spells it now
  and then by chance. It now looks in the wrapper's fields and the
  ciphertext's bytes.

## 2.6.6 — 2026-12-15

Several devices of one user no longer undo each other's changes (PAF-027).

### Fixed

- **A save merges `config.enc` instead of writing over it.** Before, each
  device wrote back the whole config it held, so the last save won, and a
  contact added or a group joined on one device could vanish when another
  device that was already running saved.

  Now a save re-reads the file and makes a three-way merge, against what
  this device last read or wrote:
  - a change only one device made is kept;
  - read markers and times keep the later;
  - lists are joined;
  - a contact or group one device removed stays removed;
  - a group both devices re-keyed keeps the higher epoch's key, and holds
    the other for reading.

  The merge updates the device's config in place, and runs under an
  `flock` on `users/<name>/config.lock` (new, mode 0600), so two saves at
  once lose nothing. Where the file system cannot lock, the save goes
  ahead without it. A device still on an older paf writes over the file
  as before, so upgrade every device.
- `docs/security.rst` (*Several devices of one user*), README and
  `docs/storage.rst` (the layout) are updated.

## 2.6.5 — 2026-12-15

An SBOM and signed build provenance with every release (PAF-031).

### Added

- **`publish.yml` has an `attest` job**, which the PyPI upload and the
  `paf.pyz` attachment wait for. It writes a CycloneDX 1.5 SBOM of the
  release, `phoneafriend-X.Y.Z.cdx.json`. It then signs, through Sigstore,
  build-provenance and SBOM attestations for the sdist, the wheel and
  `paf.pyz`, which GitHub keeps. On a release, it attaches the SBOM to it.
- **`tools/check_release.py sbom --out FILE FILE...`** writes the SBOM,
  using the standard library only. The SBOM names paf, its one dependency
  (`cryptography`, read from `pyproject.toml`) and each file of the release
  with its SHA-256 and SHA-512. Its serial number follows the files'
  hashes. `tests/test_release.py` covers the SBOM and the new job; the
  output passes the CycloneDX 1.5 schema (checked by hand with
  `cyclonedx-python-lib`, strict).
- **Verifying a release** (`docs/installation.rst`) says how a site checks
  a downloaded file with `gh attestation verify`. README's release runbook
  includes the check.

Not yet run: `publish.yml` runs only on a release, which a cloud session
cannot make (PAF-010). The first release after this one is the first run.

## 2.6.4 — 2026-12-15

paf on a DISA STIG-hardened RHEL 9 host (PAF-030).

### Added

- **CI job `paf.pyz (Rocky Linux 9, STIG-hardened)`** (`tools/stig_smoke.sh`).
  It applies the SCAP Security Guide's STIG profile to a Rocky 9 container
  with `/home` mounted noexec. Three users, each in a login shell with umask
  077, OpenSSL in FIPS mode and `PAF_FIPS_REQUIRED=1`, register, chat, make
  a group and remove a member. The job checks every mode paf set, that no
  file is world-writable, that every world-writable directory is sticky,
  and that no message is in the clear.
- **`docs/stig.rst`, *On a STIG-hardened RHEL 9 host*.** It covers:
  - what the job shows, and what a container cannot;
  - each STIG rule that touches paf, by its RHEL-09 ID, and how paf meets
    it;
  - the one exception the shared directory needs
    (`dir_perms_world_writable_system_owned`, for its sticky drop boxes);
  - setup: paf installed under `/opt`, since a venv in a noexec `/home`
    cannot run.

  The page is linked from README, the administrator's guide, the
  installation page and the SP 800-53 mapping (CM-6).
- `MANIFEST.in` puts `tools/*.sh` in the sdist too, so it carries the
  new script.

## 2.6.3 — 2026-12-15

A member whose account is gone can still be removed from a group (PAF-040).

### Fixed

- **Removing someone whose account the administrator already deleted now
  changes the group's key.** Before, `paf remove carol -g ops` answered "no
  such user: carol" once `users/carol/` was gone, and the group kept the key
  carol may still hold. She was on no roster either, since her member
  records can no longer be checked against an account. Now no notice is
  sent to her, but the key changes for everyone else. Found while running
  the administrator's guide's procedure for someone leaving.

### Added

- **Members whose account is gone are listed**, under each group in `paf
  status` ("carol's account is gone but may still hold the key: paf remove
  carol -g ops") and on the TUI's status line when the group is opened
  (`/gremove carol`). `docs/security.rst` (*Changing a group's key*) and the
  administrator's guide say so.

## 2.6.2 — 2026-12-15

An administrator's guide (PAF-037).

### Added

- **`docs/administration.rst`, *Administrator's guide*.** Setting up the
  shared directory (one Unix account per person, a `chatters` group, mode
  3770), the site settings in one table (`PAF_DIR`, `PAF_FIPS_REQUIRED`,
  `PAF_FIPS_WARNING`, `PAF_AUDIT`, `banner.json`, `NO_COLOR`), what paf needs
  from NFS, backup and restore with `tar`, upgrades and mixed versions, what
  to do when someone leaves, and what to do when a key is compromised. Each
  procedure was run once on a test directory with separate Unix accounts,
  and the guide quotes what paf printed; NFS was not part of that run.
  Linked from README, the Sphinx index and the Pages site.

## 2.6.1 — 2026-12-15

Nothing more goes to a contact's old key once their key has changed
(PAF-039).

### Fixed

- **A direct message to a contact whose key changed is refused** until you
  compare safety numbers and accept the new key: "not sent: bob's key
  changed, and paf would still use the old one - compare safety numbers
  first". Before, `paf send` answered "sent" and encrypted it to the old
  key, which after a compromise is the attacker's. paf checks the contact's
  `identity.json` as it sends, so a change it had not noticed yet counts
  too. The TUI keeps what you typed. Group messages are unaffected. Found
  while running the administrator's guide's key-compromise procedure on a
  test directory.

### Added

- Audit event `send_refused` (peer), listed in `docs/security.rst`.

## 2.6.0 — 2026-12-15

A classification or CUI banner, set by the directory's administrator
(PAF-034).

### Added

- **`banner.json` in the shared directory.** `{"text": "CUI", "color":
  "purple"}` puts the marking on the TUI's top and bottom lines, on every
  screen and above every popup, and prints it above and below the output of
  every `paf` command that opens the directory (coloured on a terminal, the
  bare text otherwise or with `NO_COLOR`). Colours: green, blue, red, purple,
  orange (drawn as yellow), yellow, white, cyan; none, reverse video. No
  file, no banner.
- **Only the administrator's banner counts.** paf honours the file only if
  it is a regular file owned by root or the shared directory's owner that no
  group or other user can write; otherwise it shows none and warns on stderr
  and the TUI's status line. README and `docs/installation.rst` say how to
  set it up, with `chmod +t` on the directory so no member can delete it.
  `docs/sp800-53.rst` (AC-8) says what it is and is not.

### Fixed

- "terminal too small" no longer raises if curses refuses to draw it.

## 2.5.1 — 2026-12-15

A NIST SP 800-53 control mapping for agencies (PAF-029).

### Added

- **`docs/sp800-53.rst`, *NIST SP 800-53 control mapping*.** For an
  agency's System Security Plan: the controls of SP 800-53 Rev. 5 that paf
  touches, in the AC, AU, CM, IA, SC and SI families, each marked paf,
  host or not met, with how and where the code or docs show it, and a list
  of what the agency still has to provide. Linked from `docs/security.rst`,
  the README and the website.

## 2.5.0 — 2026-12-15

Every message is signed by its sender (PAF-025).

### Added

- **Signed messages.** Every message paf sends carries an ECDSA signature
  (P-256, SHA-256; FIPS 186-5) by its sender's signing key, inside the
  encryption. It covers the conversation, the file's name, and the sender,
  time and text. Each reader checks it against the key it holds for the
  sender, so a member who holds a group's key can no longer write in it as
  another member, change someone's message, or copy it into another file or
  conversation. A message that fails shows as `?` with "refused a message
  claiming to be from alice: …" in place of its text, in the TUI, `paf read`
  and `paf search`, and is never shown as that sender's.
- **A signing key for each user**, separate from the identity key, which
  is used only for key agreement (SP 800-57 Part 1: one key, one purpose).
  It is made at registration, or at the first log-in with 2.5, kept in
  `config.enc`, and published in `identity.json` as `"sign_pub"`. Each
  client sends each contact a *signing key notice*, signed under the ECDH
  secret of the two, so a contact's signing key is tied to the identity key
  safety numbers verify and is pinned; a changed `identity.json` does not
  move it. Members who are not contacts are checked against the key their
  `identity.json` publishes, taken on trust the first time it is seen and
  kept until their identity key changes. `identity.json` lists the feature
  `"signed-messages"`.
- **`message_refused`** in the audit log, once per refused message, with
  the group or chat, the file and the reason; and **`signing_key_received`**
  when a contact's signing key is pinned.
- `docs/security.rst`, *Signed messages* and *The signing key*; the
  signature in its table of algorithms; the message format and
  `"sign_pub"` in `docs/storage.rst`.

### Changed

- **A message with no signature is refused once its sender signs.** Each
  client records when it began signing every message (`"signs_since"` in
  `identity.json`, and `"since"` in the signing key notice, pinned with the
  key); an unsigned message claiming to be from that user and dated from
  then on is refused, so a member cannot write as another by leaving the
  signature out. One dated before then, or from someone on an older paf,
  shows `(unsigned)` after the sender's name: it proves only that its
  writer holds the conversation's key. Upgrade every device: an older paf's
  messages from a user who signs are refused. Older clients read signed
  messages as before.
- `.claude/settings.json` lets Claude Code write the ticket board's
  database (`db_write_files`, `db_write`, `db_str_replace`) without asking,
  at the owner's request (PAF-038).
- The website no longer says paf has no key rotation (groups have had it
  since 2.4.0), and its table of protections lists message signatures.

## 2.4.0 — 2026-12-15

A group's key changes when someone is removed or leaves (PAF-024).

### Added

- **A new group key after a removal.** Removing someone from a group now
  also gives the group a new random key, sealed to each member who stays
  in a signed key change, so a removed member whose client kept the old
  key cannot read what is written next. Leaving sends the others a signed
  leave notice, and the member whose name comes first of those left makes
  the new key. Older keys are kept, and carried in invites, so a group's
  history stays readable to everyone in it, newcomers included. Two
  changes at once settle on the same key everywhere. A key change that is
  unsigned, malformed or from someone removed is refused, with a notice.
- **Member records.** Each client keeps a `.member` record, encrypted
  under the group key, in the group's `msgs/`: the member list a key change
  goes to. A record counts only when its file belongs to the account of the
  user it names.
- **`identity.json` lists `"features"`**, `["group-rekey"]` from 2.4.
- **Audit events** `group_rekeyed`, `group_key_kept`, `group_key_received`
  and `group_member_left`.
- **Docs:** `docs/security.rst` gains *Changing a group's key*; README,
  `docs/storage.rst` and the website describe it.

### Changed

- **Removing someone from a group says what happened to the key**, in the
  TUI's status line and from `paf remove --group`: who the new key went to,
  or why it was not changed. Leaving says "left group #NAME".
- **Mixing with paf before 2.4.** Older clients pass member records by and
  never take a new key, so the key changes only when every member on the
  list runs 2.4 or later and nobody who has written in the group is missing
  from the list; otherwise it stays as it was and the user is told whose
  paf is too old, or who wrote without a record. A member on an older paf
  who has never written in the group cannot be seen, and loses the group
  at the next change until they upgrade and are invited again.

## 2.3.0 — 2026-12-15

An audit log (PAF-028).

### Added

- **The audit log.** Every `paf` command and the TUI write one line for
  each security event: register, log-in, failed log-in, FIPS refusal,
  invites sent, accepted and declined (both ways), chats ended, group
  members removed, groups left, created, renamed and deleted, key changes,
  verifications, and every refused invite or reply, with its reason. Lines
  are `key=value`, with the paf user and the Unix uid. They go to syslog,
  facility `authpriv`, as `paf[PID]` (on RHEL, `/var/log/secure` and the
  journal); `PAF_AUDIT=file:PATH` appends to a file instead and
  `PAF_AUDIT=off` turns it off. Passphrases, keys, message text, group
  names and message traffic are never logged. A log that cannot be opened
  is said once on stderr, and paf runs on.
- **Docs:** `docs/security.rst` gains *Audit log*, with every event; README
  lists it; the API reference documents `phone_a_friend.audit`.

## 2.2.0 — 2026-12-15

A mode that refuses to run outside FIPS, and the exact FIPS claim
(PAF-023).

### Added

- **`PAF_FIPS_REQUIRED=1`**: when OpenSSL is not in FIPS mode, every `paf`
  command and the TUI print one line saying so and exit with status 3,
  before reading the shared directory or asking for a passphrase. Without
  it paf warns and runs, as before. `paf --version` still answers.
- **Docs:** `docs/security.rst` gains *What paf claims*: paf is not a
  validated module; every algorithm is FIPS-approved; on RHEL 9 in FIPS
  mode the cryptography runs in *Red Hat Enterprise Linux 9 - OpenSSL FIPS
  Provider* and the random bytes come from the kernel's validated module;
  which CMVP certificate applies depends on the release, and where to
  check. The installation docs, README and website describe the new
  setting and link to the claim.
- **CI:** the fips job's smoke test runs with `PAF_FIPS_REQUIRED=1`, and
  the other smoke test checks that it refuses, with status 3, where OpenSSL
  is not in FIPS mode.

## 2.1.8 — 2026-12-15

A security policy (PAF-032). Nothing paf does changes.

### Added

- **`SECURITY.md`**: how to report a vulnerability privately, through
  GitHub private vulnerability reporting; what happens next and how
  quickly (an answer within 5 working days, a decision within 14, a fix
  within 90); which versions get fixes (the newest 2.1); what is in scope
  and what the security model already leaves out; and a safe harbour for
  research in good faith. README.md, `docs/security.rst` (*Reporting a
  vulnerability*) and the website's Security section link to it, and the
  sdist carries it.

## 2.1.7 — 2026-12-12

Fixes for what writing the book (PAF-016) turned up (PAF-017). 2.1.6 is the
book's own pull request, which only adds a pointer to it.

- **`dm/` and `groups/` are made with mode 1777** when the first user
  registers, as `users/`, `invites/` and `replies/` are, and a login adds the
  sticky bit to one its user owns. Before, they were made later, as the
  parents of the first chat's or group's directory, with the umask of
  whoever made it (often 755 or 700), so no one else could start a chat or
  a group until an administrator ran `chmod`.
- **`paf register` reads `PAF_USER`**, as every other subcommand does.
- **`PAF_FIPS_WARNING=0` also silences the TUI**: the first status line no
  longer says "OpenSSL is not in FIPS mode".
- **A search's status line shows its result**: "3 found in 2
  conversation(s)" is drawn before the results box, where "searching 2/2"
  used to stay behind it.
- **`/unfriend` and `/leave` ask first**, `[y/N]`, as Unfriend and Leave in
  the menus always have. `/unfriend` of someone who is not a contact still
  says so without asking.
- **Docs:** README, the Sphinx pages and the website list Ctrl-F, the group
  menu's Rename (owner) and Delete (owner), and `/exit` and `/q` beside
  `/quit`; the key reference names them too. `docs/security.rst` gains *What
  the filesystem cannot stop* (root, one account shared by several people,
  several devices of one user), says that every public key must be a point
  on P-256, and says how `dm/` and `groups/` are made.
- **The website's pictures:** `shot-search.png` shows the search's result
  on the status line, and `shot-start.png` no longer has the FIPS words
  crowding it (`tools/site_shots.py` sets `PAF_FIPS_WARNING=0`).
  `tools/site_shots.py` no longer hangs on macOS when it closes a terminal
  whose client outlives SIGTERM.

## 2.1.6 — 2026-12-12

A book about paf (PAF-016). Nothing paf does changes.

### Added

- **The book.** *phone_a_friend: Serverless Encrypted Chat in a Shared
  Linux Directory* is a guide by task, how paf works, and a full reference
  with a glossary and an index, for 2.1.5, made for Lulu as a paperback and
  an eBook; its source and build are in the books repository,
  <https://github.com/MartinGallagher-code/books/tree/main/phone-a-friend>.
  Every screen and command-line session in it comes from paf itself:
  `tools/site_shots.py`'s harness runs the pinned checkout. README.md links
  to it.

## 2.1.5 — 2026-12-10

The website is redesigned (PAF-015). Nothing paf does changes.

### Changed

- **The website has a design of its own.** The owner chose between three
  directions shown as mock-ups, and took the first, "the dead drop", with
  parts of the second, "the datasheet". The page is dark by default, in the
  terminal's own cyan and green, with a light theme in white and cobalt.
- **The first screen shows paf working.** alice's and bob's real terminals
  play the recorded chat, and between them the shared directory gains each
  message file as it is written, while each person's beacon shows when they
  are typing and when they have read. The directory's name and the file
  sizes come from the recording's own shared directory: `tools/site_shots.py`
  now marks those moments in `demo-chat.json`, writes each terminal of the
  chat as a picture of its own (`demo-chat-alice.png`, `demo-chat-bob.png`),
  and fills the listing into the page (`<!-- drop -->`).
- **A specification table** beside "What it does", the first screenshot as
  Figure 1 with numbered callouts, and the security section opening with
  what a directory listing shows beside what only the two clients hold.
- **The fonts are served from the site:** Latin subsets of Inter and
  JetBrains Mono in `docs/assets/fonts/` (146 KB), under the SIL Open Font
  License 1.1 (`LICENSES/OFL-1.1.txt`). The page still loads nothing from
  any other site.

## 2.1.4 — 2026-12-09

The website's pictures are PNG instead of WebP (PAF-014). Nothing paf does
changes.

### Fixed

- **The screenshots and the demos' still pictures did not show behind some
  workplace web filters.** A filter that blocks WebP files let the page
  through but not its pictures, so a visitor saw only their descriptions.
  All 13 pictures in `docs/assets/` are now PNG, and the page, its full-size
  viewer and its `og:image` point at them. `tools/site_shots.py` writes them
  as 256-colour PNGs: the 192 commonest colours of each picture, over 99% of
  its pixels, are kept exactly, and no channel of any other pixel moves by
  more than 14 levels in 255. They come to 722 KB in all, against 543 KB as
  WebP and 2.0 MB as full-colour PNG, and a second run of the script still
  rewrites every file byte for byte.

## 2.1.3 — 2026-12-09

The website is rebuilt from the real client (PAF-013). Nothing paf does
changes.

### Changed

- **`docs/index.html`, the GitHub Pages site, is new.** It covers 2.1.2:
  `paf.pyz` first among the ways to install, presence, typing and read
  receipts, search, safety numbers with `✓` and `!`, renaming and deleting
  groups, chat directories that do not name the pair, FIPS mode on RHEL 9
  and Rocky 9, `paf migrate`, and all 16 subcommands. It has seven
  screenshots of the TUI, three recordings of two clients side by side
  (a chat with typing and read receipts, an invite, two people comparing
  safety numbers), which the page plays back as text, and three drawings:
  the shared directory, an invite, and how a safety number is made. A light
  and a dark theme (following the system until you choose), copy buttons,
  a download button for `paf.pyz`, a short "What's new", and questions
  answered from the README. It loads nothing from any other site (the
  badges are gone), works without JavaScript, and has no sideways scroll on
  a phone.
- **`tools/site_shots.py` makes the page's pictures, recordings and command
  line session, and README's screen, from the client itself.** It runs this
  checkout's `paf` in pseudo-terminals under the pyte terminal emulator,
  with keys from fixed seeds and a fixed clock, so a second run gives the
  same files. `CLAUDE.md` says when to run it.
- **README's screen is a real one.** The drawing at its top, which showed
  a key bar and borders the TUI no longer has, is now the client's own
  screen, written by `tools/site_shots.py` between `<!-- screen -->`
  markers.

### Fixed

- **The links to the manual went nowhere.** The Read the Docs project is
  `phone-a-friend`, so <https://phone-a-friend.readthedocs.io/>, but README
  (its badge, its *Documentation* line and two links in *Security model*)
  and `pyproject.toml`'s *Documentation* URL, which PyPI shows, named
  `phoneafriend.readthedocs.io`, where Read the Docs answers "Project not
  found". They, and the new page, now name the real one.

## 2.1.2 — 2026-11-20

The release workflow checks what it ships, and the sdist is complete
(PAF-012). Nothing a user installs from the wheel or `paf.pyz` changes.

### Changed

- **`publish.yml` refuses to publish the wrong thing.** A first job,
  `verify` (`tools/check_release.py tag`), fails the run with one line unless
  a release's tag is exactly `v` + `__version__` and tags a commit on `main`,
  or a manual run is on `main`. Before this, any `v*` tag on any commit
  published whatever `__version__` said, and with `skip-existing` a tag such
  as `v2.2.0` on a 2.1.1 commit went green and attached a 2.1.1 `paf.pyz` to
  a release called v2.2.0.
- **Nothing is uploaded until the whole of CI passes on that commit.**
  `ci.yml` can now be called (`workflow_call`), and `publish.yml` runs it
  after `verify`: the suite with the coverage gate on 3.9, 3.11 and 3.13,
  FIPS on Rocky Linux 9, `paf.pyz` on Rocky Linux 9, version, reuse and the
  build. PyPI then gets the sdist and wheel that CI built and tested, and the
  release gets the `paf.pyz` CI ran on Rocky, once `python3 paf.pyz
  --version` says the tag's version (`check_release.py pyz`).
- **A published release is the one route that ships both.** The `push: tags`
  trigger is gone (the owner's decision): pushing a tag publishes nothing. A
  release uploads to PyPI and attaches `paf.pyz`; a manual run from `main`
  uploads to PyPI only. Runs for one tag wait for each other (`concurrency`).
  A run uses the workflow at the commit it publishes, so all this holds from
  2.1.2 on.
- README's *Releasing to PyPI* is now a runbook: merge, draft a release
  tagged `vX.Y.Z` on `main`, publish, and what to check afterwards, with what
  the workflow refuses.

### Fixed

- **The sdist's own tests failed.** With no `MANIFEST.in`, the sdist left
  out `tests/v0_store.py` and `tools/`, so `python -m unittest discover -s
  tests` run from an unpacked 2.1.1 (or 2.1.0) sdist loaded 190 tests rather
  than 280 and reported `FAILED (errors=3)`. A new `MANIFEST.in` adds them,
  and `CHANGELOG.md`, `LICENSES/` and `REUSE.toml` too. CI's build job now
  installs the sdist and runs `tools/check_release.py sdist`, which fails if
  the sdist leaves out a file of the checkout's package, tests, tools or
  licences, loads a different number of tests than the checkout, or fails
  its suite run from inside it. The wheel is unchanged.

## 2.1.1 — 2026-11-17

The publish workflow skips what is already on PyPI (PAF-011).

### Changed

- **`publish.yml` passes `skip-existing: true` to the PyPI upload.** It runs
  on a pushed `v*` tag, a published GitHub release and a manual run, so two
  of them for one version, or a release made after its version was
  uploaded by hand, no longer fail with "400 File already exists": the
  upload is skipped and the release still gets `paf.pyz`. A run uses the
  workflow as it is at the commit it builds, so this holds from 2.1.1 on.
  Nothing a user installs changes.

## 2.1.0 — 2026-11-17

Invites and replies are checked before they are acted on, so no one on the
share can swap a contact's key, and safety numbers let people verify each
other (PAF-009). Everything 2.0 wrote still loads; only forged files are
newly refused, and the unsigned notices of a 2.0 client where nothing shows
who sent them.

### Fixed

- **A contact's key could be swapped by anyone who could write to the
  share.** A forged acceptance dropped in `replies/<you>/` replaced the
  stored key, and what you then sent "to" that contact was readable by
  whoever forged it. Now the key in an invite or an acceptance must be the
  one the sender's `identity.json` publishes, an acceptance must answer an
  invite you sent, and on a multi-user system the file must belong to the
  sender's own Unix account. Anything else is refused, with a notice naming
  the sender it claimed to be from.
- **Invites in someone else's name** are refused the same way.
- **Forged removals.** Declines, group joins, unfriend notices and group
  removals are now signed (HMAC-SHA256 under a key from the sender's and
  recipient's ECDH secret; a group removal's key also takes in the group
  key, so only a member can send one). An unsigned one, from a client
  before 2.1, still counts when its file's Unix owner shows who sent it,
  except a group removal.
- **`users/`, `invites/` and `replies/` get the sticky bit**, so no one can
  rename another user's directory away and plant their own
  `identity.json`: 1777 when the client makes them, and the bit added on
  login to one its user owns.
- A user name may no longer end in a newline (`$` in the name pattern also
  matched before one).
- A malformed invite or reply (a list where a name belongs) is dropped
  instead of stopping the client.

### Added

- **A contact's key is never replaced silently.** When their
  `identity.json` (or an invite or reply) shows another key, paf keeps the
  old one, marks them `!` in the left pane and says "bob's key changed —
  /verify bob" once.
- **Safety numbers**: `/verify USER` in the TUI (also Verify in a chat's
  menu, and `/verify` alone in an open chat) and `paf verify USER` show 60
  digits, SHA-256 over both public keys, the same on both sides. If they
  match, mark the contact verified: `✓` in the left pane and the chat's
  title, "verified" in `paf status`. For a changed key the number is for the
  new key, and accepting it moves the contact to it and sends them your key
  again as a chat invite.
- **Docs**: what is authenticated and what is not, verifying a contact, and
  mixing versions (`docs/security.rst`, README, `docs/usage.rst`).

## 2.0.0 — 2026-11-17

DM directories no longer show who talks to whom (PAF-008). This is 2.0.0
because a 1.x client looks for DMs under `dm/<a>__<b>` and does not find
what 2.0 writes: upgrade everyone who shares a directory.

### Changed

- **DM directories are named from the pair key**: `dm/<32 hex characters>`,
  the first 16 bytes of HKDF-SHA256 over the two users' P-256 shared secret.
  Only the two of them can compute it; the AEAD's associated data still
  names the pair, so messages decrypt unchanged wherever they sit.
- **Old directories are migrated without losing messages.** 2.0 reads both
  `dm/<a>__<b>` and the new directory, and each client moves the message
  files it owns into the new one (the sticky bit lets only a file's owner
  move it), removing the old directory once it is empty. A contact still on
  0.x keeps the old name until they upgrade.

### Added

- **Docs: what a directory listing still shows**: how many DMs and messages
  there are, sizes and times, and, on a multi-user system, which Unix
  account owns each message file, which encryption cannot hide (README,
  `docs/security.rst`).

## 1.4.0 — 2026-11-17

Search every conversation (PAF-006).

### Added

- **`/search WORDS`**, and **Ctrl-F**, find every message containing all
  the words, ignoring case, in every chat and group you can read. The
  status line counts conversations and hits as it goes, and Esc cancels.
  Hits are listed by conversation (the one with the newest hit first),
  newest first, with the date, the sender and the text around the first
  word. Enter opens the conversation scrolled to the message, highlighted.
- **`paf search WORDS`** prints the same, grouped by conversation.
- **Nothing decrypted is written.** Search decrypts in memory, through the
  TUI's own message cache, so a second search decrypts only what arrived
  since. 5,000 messages are searched in well under a second on a local
  disk (the test allows 1 s for the first results).

## 1.3.0 — 2026-11-17

Presence, typing indicators and read receipts (PAF-005), on by default.

### Added

- **Presence.** Contacts who are active are marked `•` in the left pane,
  idle ones `◦`, and an open chat's title says "(active)", "(idle)" or
  "(away)".
- **Typing.** "bob is typing..." under the conversation while someone in it
  types; it lapses 8 seconds after they stop.
- **Read receipts.** "✓ read by bob, carol" under your newest message, in
  chats and groups.
- **One beacon file per user and device**, `beacons/<name>.<device>.json`:
  presence is its age, and inside it each conversation's read marker and
  typing time are encrypted with keys derived from that conversation's key,
  under tags only its members can recognise. Clients write it at most every
  15 seconds while active (sooner on a change, every 5 s while typing,
  never after 5 idle minutes) and read everyone's with one directory listing
  per poll, opening only files whose modification time moved.
- **`/presence on|off`** and **`paf presence [on|off]`**. Off stops writing
  the beacon and deletes yours; `paf presence` lists your contacts' presence.
- Docs: what an outsider can still see (that a user is active, and when), in
  `docs/security.rst`; the beacon format, write throttling and the NFS
  attribute-caching caveat in `docs/storage.rst`.

## 1.2.0 — 2026-11-17

Groups can be renamed and deleted, and their names are no longer in the
clear (PAF-004).

### Added

- **`/rename NAME` and `/delete`** for the open group, also on the group's
  right-click menu, and `paf rename-group` / `paf delete-group`. Only the
  group's owner (the user who created it, as `meta.json` records) may; the
  others are told who can.
- **A deleted group stays readable for 3 days.** It is marked "(deleted)"
  in the left pane, its title says until when, and it is read-only. After 3
  days the next client to run removes it: it renames the directory aside and
  then deletes it, so two clients doing it at once do no harm.
- **Members see a rename** on their next poll, with a notice.

### Changed

- **Group names are encrypted** in `meta.json`, under a key derived from the
  group key, so a listing of the shared directory no longer shows them. The
  owner's client encrypts a name written by an earlier version the next time
  it runs; until then members read it as before.

## 1.1.0 — 2026-11-17

phone_a_friend as one file, `paf.pyz`, that runs with `python3 paf.pyz`, with
no root, no pip and nothing to install (PAF-007).

### Added

- **`paf.pyz`**, a zipapp of the pure-Python package, attached to every
  GitHub release by `publish.yml`. `tools/build_pyz.py` builds it. It holds
  no compiled code and no OpenSSL: it uses the host's
  `python3-cryptography`, so on a FIPS host it runs on the system's
  validated OpenSSL.
- **A plain message when the host cannot run it.** Without
  `python3-cryptography`, `paf.pyz` prints one line naming the package and
  exits with status 1, and on a Python older than 3.9 it says which version
  it needs.
- **CI**: builds `paf.pyz`, checks it holds no `.so`, then on a clean Rocky
  Linux 9 container with only dnf's `python3-cryptography` (no pip), runs
  it as an unprivileged user: two users register, invite, accept, send and
  read, with OpenSSL in and out of FIPS mode; then removes the package and
  checks the one-line message and exit 1. `tests/test_pyz.py` does the same
  locally.
- **Docs**: the installation page and README lead with the single file and
  say which distributions' Python qualifies.

## 1.0.0 — 2026-11-17

phone_a_friend now uses only FIPS-approved cryptography (PAF-003). This is
1.0.0 because the shared directory's formats changed: a 0.x client cannot
read what 1.0 writes. 1.0 reads everything 0.x wrote and migrates it, so
upgrade everyone who shares a directory.

### Changed

- **FIPS-approved primitives only.** Identity keys, DM key agreement and
  sealed invites are ECDH on NIST P-256 (was X25519); messages, invites and
  the config are AES-256-GCM with a 96-bit random nonce (was
  ChaCha20-Poly1305); the passphrase key is PBKDF2-HMAC-SHA256 with 600,000
  iterations (was scrypt N=2^14); HKDF-SHA256 stays. Group messages use a
  key derived from the group key rather than the group key itself.
- **Every encrypted record names its format**: `"v": 2` in `config.enc`,
  invites, replies, messages and `identity.json`, and `config.enc` records
  its KDF, iteration count and AEAD. A record of an unknown format is
  skipped, and such a `config.enc` refused, never misread.
- **0.x data is migrated, not dropped.** The first 1.0 login moves an
  account to a new P-256 identity, keeping its X25519 key only to read old
  messages; `identity.json` publishes the new key beside the old one, and a
  contact's client takes it up only when the old key matches the one it
  holds. Each client re-encrypts its own 0.x messages once the conversation
  has a new key. Until a contact upgrades, their messages read but nothing
  can be sent to them. The 0.x algorithms are in `phone_a_friend/legacy.py`,
  read-only, imported only when 0.x data is met.

### Added

- **FIPS mode is reported.** `paf --version` ends with the OpenSSL in use
  and whether it is in FIPS mode. When it is not, each command warns once on
  stderr and runs, and the TUI says so on its status line;
  `PAF_FIPS_WARNING=0` silences it.
- **`paf migrate`** re-encrypts every 0.x message of yours that can be, and
  lists what is still in the 0.x format.
- **CI's fips job** runs the suite on Rocky Linux 9's own
  `python3-cryptography` with OpenSSL in FIPS mode, plus the two-user smoke
  test. Known-answer tests for AES-256-GCM, PBKDF2-HMAC-SHA256 and
  HKDF-SHA256, a check that nothing but `legacy.py` imports X25519,
  ChaCha20-Poly1305 or scrypt, and migration tests against a directory
  written the way 0.3.0 wrote it.
- **Docs**: `docs/security.rst` lists the primitives and their standards,
  the FIPS boundary and how migration works; `docs/installation.rst` says how
  to run on a FIPS host.

## 0.3.0 — 2026-11-17

The key bar along the bottom is gone, and the key reference is on screen
instead (PAF-002). Nothing in the shared directory changed: 0.1.x, 0.2.0 and
this client chat with each other in the same directory.

### Changed

- **The key bar is gone.** 0.2.0 drew `1Help 2Invite 3Group 4GInvite 9Menu
  10Quit` on the bottom row, and a click on a label pressed that key. It did
  not work as it looked. Several of its keys are ones terminals keep for
  themselves: GNOME Terminal, Konsole and xfce4-terminal open their own
  manual on F1 (often a web page), and some take F10 for their menu bar. Its
  labels were buttons only where the terminal reports clicks. The bottom row
  is now the status line, and the conversation and the left pane each get a
  row back. Prompts (accept an invite, a group's name, quit) appear there,
  as before.
- **Nothing on screen asks for a function key.** The status line always
  ends with `/help: keys`. Its standing hint, the help box, the welcome text
  and the messages that used to name F3 or F4 point to the Ctrl keys and the
  slash commands, which reach paf in any terminal.
- **The key reference is on screen.** With no conversation open, the right
  pane is the whole reference: the keys, the mouse and the slash commands.
  It reads from the top and scrolls with PgUp/PgDn and the wheel, with ▲ / ▼
  where lines are hidden. `/help` shows the same list over an open
  conversation.
- **F1, F2, F3, F4, F9 and F10 still work** where the terminal passes them
  on, doing what they did in 0.2.0. They are only no longer shown.
- **The smallest screen is a row shorter:** 6 rows by 40 columns, since the
  bar's row is free.
- paf never started a browser or any other program, and it still does not:
  a web page on F1 was the terminal's own help.

### Docs

- The README, `docs/usage.rst`, `docs/index.html` and the `tui` module's
  docstring describe the screen without the bar.
- The four screens on the project page are new captures of this version,
  taken from `paf` running in a terminal emulator against a shared directory
  set up as before.

### Tests

- The key bar's tests are replaced:
  - a click on any column of the bottom row (now the status line) runs no
    action, at 24 rows and at 12;
  - the status line is the last row, ends with `/help: keys`, and a prompt
    is drawn there.
- **No function key named:** nothing paf draws names one (at start-up, in a
  conversation, in the help box, in a menu, and in the messages that did),
  and nor do the hint, help and welcome texts.
- **The reference matches the code:** it lists exactly the commands `/help`'s
  usage line names, its Ctrl keys are bound to what it says, and it fits the
  welcome pane.
- **The welcome pane scrolls:** with PgUp/PgDn and the wheel, its last line
  can be reached on a 12-row screen, and an open conversation replaces it.
- **The smallest screen,** 6 × 40, draws the input line, and one row fewer is
  "too small".
- **No other program:** importing the TUI and the command imports neither
  `webbrowser` nor `subprocess`.
- **Rows that moved:** the mouse tests that name a row moved down with it.
  148 tests; coverage stays at 100%.

## 0.2.0 — 2026-11-16

The TUI's keyboard and mouse now work the way Meridian Commander's do
(PAF-001). Nothing in the shared directory changed: 0.1.x clients and this
one chat with each other in the same directory.

0.1.4 was not published to PyPI on its own: PyPI goes from 0.1.3 to 0.2.0,
so this release also carries 0.1.4's changes, below.

### Fixed

- **Typed text in any language arrives as typed.** Keys were read one byte
  at a time, so "é" became "Ã©", and that corrupted text was what got
  encrypted and sent. Keys are now read with `get_wch()`, whole, in the
  input line and in every prompt (F2, F3, F4 and the yes/no questions).
- **Keys that are not text no longer type characters.** Left, Home, Delete,
  F1, F5 and the like each used to leave a stray character (`Ą`, `Ć`, …) in
  the input line or a prompt.
- **The left pane scrolls.** With more chats, groups and users than the
  terminal has rows, the rest could not be seen or clicked, and the
  selection walked off the screen.
- **A slow click cannot answer a question.** The release of a click that
  opened a prompt was typed into it, so the answer was neither yes nor no.
  Mouse events now never type into a prompt.

### Added

- **An editable input line:** ← and → move the cursor, Home and End (and
  Ctrl-A and Ctrl-E) jump to its ends, Backspace and Delete remove the
  character before or under the cursor, and a line wider than the pane
  scrolls sideways. Widths are counted in terminal columns, so CJK and emoji
  take two.
- **The mouse wheel** scrolls whatever is under the pointer, three lines a
  notch: the conversation (back at the bottom, it is marked read) or the left
  pane.
- **Double-click** opens or acts on any item. A single click still opens a
  chat or group; on an invite or a name under USERS it only selects, so a
  stray click cannot pop up a question.
- **A right-click menu** of what you can do with an item: Open, Unfriend and
  Invite to a group on a chat; Open, Invite a user, Remove a member and Leave
  on a group; Accept and Decline on an invite; Send a chat invite on a name
  under USERS. **F9** and **`/menu`** open it on the selected item.
- **A key bar** along the bottom, `1Help 2Invite 3Group 4GInvite 9Menu
  10Quit`, whose keys can be clicked. Status messages moved to a line just
  above it, so the conversation is one row shorter.
- **F1 and `/help`** open a help screen with the keys, the mouse and the
  slash commands.
- **`/leave`** leaves the open (or selected) group, as the menu's Leave does.

### Changed

- Esc acts at once: curses waited a second after it for the rest of an
  escape sequence, and now waits 25 ms, as Meridian does. An `ESCDELAY` set
  in the environment is left alone.
- The welcome screen describes the mouse and points at F1.
- The README, the Read the Docs usage page and the GitHub Pages site describe
  the new keys and the mouse, and the site's four TUI captures were taken
  again from this version.

## 0.1.4 — 2026-11-16

The first numbered section since 0.1.3. It also covers four changes that
reached `main` after 0.1.3 was published, without moving the number, so
`main` said 0.1.3 but no longer matched what PyPI has as 0.1.3. Publishing
0.1.4 to PyPI is a separate step.

### Added

- **Every change moves the version.** `tests/check_version.sh`, copied from
  shared_tools' template, fails when `__version__` and the top of this file
  disagree, or when this file has an "Unreleased" heading. CI's new
  `version` job runs it, and also fails a pull request whose version is not
  greater than its base branch's, and a push to `main` whose version is not
  greater than what `main` had before it.
- **This changelog**, with sections for 0.1.0 to 0.1.3 rebuilt from the git
  history.
- **`CLAUDE.md`**, notes for Claude sessions working here: what the
  repository is, its checks, the version rule, the shared ticket board and
  bundling. phone_a_friend is now a project on that board, with tickets
  PAF-001 onwards (shared_tools ST-031).

### Changed

- The README's *Releasing to PyPI* section says every pull request moves the
  version and adds its section here, and that publishing is a separate step.
- `paf --version` gives the copyright holder as "Martin J. Gallagher", with
  the middle initial every other tool in the suite uses (#14).
- The licence notices match the rest of the suite: the two-line SPDX header
  in every file, the same README badge and *License* section, and a
  `REUSE.toml` that covers everything else, so `reuse lint` passes (#15).
- The README's licence section has no relative links, which were dead on
  PyPI and in Sphinx builds (#15).
- CI keeps its build artifacts for 7 days instead of 90 (#15).
- CI tests Python 3.9 on Ubuntu 24.04: `ubuntu-latest` is now Ubuntu 26.04,
  which has no Python 3.9 for `setup-python`. 3.11 and 3.13 stay on
  `ubuntu-latest`, and 3.9 is still the floor.

## 0.1.3 — 2026-08-12

### Added

- Documentation on Read the Docs, <https://phoneafriend.readthedocs.io/>: a
  Sphinx site with installation, usage, the security model, the
  shared-directory layout and an API reference, built with warnings as
  errors. The README and the PyPI page link to it (#12).

### Fixed

- The `tui` module's docstring is valid reStructuredText, so the API
  reference builds without warnings (#12).

## 0.1.2 — 2026-07-23

### Added

- **Unfriend and remove.** `paf remove USER [--group GROUP]`, and `/unfriend`
  and `/gremove` in the TUI: stop chatting with a contact, or remove a
  member from a group (removing yourself leaves it). The other side gets a
  sealed notice and forgets the keys. Message files stay, so a later invite
  makes the old conversation readable again. Removal is cooperative, and the
  group key is not rotated (#9).
- F10 quits the TUI, and the open conversation closes by itself when the
  peer unfriends you or you are removed from the group (#9).
- A project website on GitHub Pages, with real TUI screenshots, deployed by
  `pages.yml` (#10).

### Changed

- The PyPI page's Homepage is the GitHub Pages site (#11).

## 0.1.1 — 2026-07-23

### Added

- `paf --version`, GNU style: the name and version, the copyright, the
  licence and the warranty notice (#5, #6).

### Changed

- The version is written in one place, `__version__` in
  `phone_a_friend/__init__.py`, and `pyproject.toml` reads it from there
  (#6).
- The screen sketch at the top of the README lines up.

## 0.1.0 — 2026-07-23

The first release, on PyPI as `phoneafriend`.

- Serverless, end-to-end-encrypted chat for people who share a Linux
  directory. There is no server process: every client reads and writes plain
  files there and does its own encryption (#1).
- Register with a username and passphrase, which makes an X25519 identity
  key. Invites exchange keys for one-to-one chats. Groups have a symmetric
  key that any member can pass on by invite. Each user's config is kept in
  the shared directory, encrypted with a key derived from the passphrase
  (scrypt and ChaCha20-Poly1305) (#1).
- A curses TUI, with mouse support and unread badges, and `paf` commands for
  scripting: `register`, `invite`, `invites`, `accept`, `create-group`,
  `send`, `read` and `status` (#1).
- The TUI lists registered users you have not connected with under USERS, so
  two new users can find each other. F2, F3 and F4, and the slash commands
  `/invite`, `/group`, `/ginvite` and `/quit`, work where a host application
  takes Ctrl-N, Ctrl-G or Ctrl-O (#2).
- Packaging for PyPI, CI with a 100% coverage gate, and REUSE compliance
  (#2). Publishing by PyPI trusted publishing on a release, a `v*` tag or a
  manual run (#3), under the distribution name `phoneafriend` (#4).
