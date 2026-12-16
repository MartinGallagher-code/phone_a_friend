# phone_a_friend

[![PyPI](https://img.shields.io/pypi/v/phoneafriend?label=PyPI)](https://pypi.org/project/phoneafriend/)
[![Python versions](https://img.shields.io/pypi/pyversions/phoneafriend)](https://pypi.org/project/phoneafriend/)
[![CI](https://github.com/MartinGallagher-code/phone_a_friend/actions/workflows/ci.yml/badge.svg)](https://github.com/MartinGallagher-code/phone_a_friend/actions/workflows/ci.yml)
[![Documentation Status](https://readthedocs.org/projects/phone-a-friend/badge/?version=latest)](https://phone-a-friend.readthedocs.io/en/latest/)
[![Coverage](https://img.shields.io/badge/coverage-100%25-brightgreen)](https://github.com/MartinGallagher-code/phone_a_friend/actions/workflows/ci.yml)
[![REUSE status](https://api.reuse.software/badge/github.com/MartinGallagher-code/phone_a_friend)](https://api.reuse.software/info/github.com/MartinGallagher-code/phone_a_friend)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.html)

**Website:** <https://martingallagher-code.github.io/phone_a_friend/>
**Documentation:** <https://phone-a-friend.readthedocs.io/>
**The book:** *phone_a_friend: Serverless Encrypted Chat in a Shared Linux Directory*, a guide by task and a full reference for 2.1.5, as a paperback and an eBook; its source is <https://github.com/MartinGallagher-code/books/tree/main/phone-a-friend>

Serverless, end-to-end-encrypted chat for people who share access to the same
Linux directory (an NFS mount, a group-writable `/srv/chat`, a shared home
server, ...). There is **no server process**: every client reads and writes
plain files in the shared directory and does all encryption, decryption,
sending and receiving itself. A curses TUI runs in any bash terminal.

<!-- screen -->
```
INVITES               │ chat with bob (active) - verified ✓
 ✉ carol (chat)       │ ───────────────────────────────────────────────
CHATS                 │
›•bob ✓               │
 ◦dave ●2             │
  frank               │
GROUPS                │ 08:58 bob: morning! still on for lunch?
  #book-club ●1       │ 08:59 alice: yes, where?
USERS                 │ 09:01 bob: the noodle place on fifth
 + carol              │ 09:03 alice: see you at noon then
 + erin               │   ✓ read by bob
                      │   bob is typing...
                      │ ───────────────────────────────────────────────
                      │ > I'll bring the book
 Enter open/send  right-click or /menu: menu               /help: keys
```
<!-- /screen -->

## Features

* **Register** with a username + passphrase; a P-256 identity keypair is
  generated for you. A passphrase needs at least 15 characters, and paf
  refuses predictable or common ones (NIST SP 800-63B); `paf passphrase`
  changes it.
* **Invite people to chat** — key exchange is push-based: the invite pushes
  your public key to them; accepting pushes their public key back to you.
  Without an accepted exchange, messages cannot be sent or decrypted. Every
  invite and reply is checked against the sender's registered key before it
  is acted on, and a contact's key is never swapped behind your back (see
  *Security model*, below).
* **Verify a contact** — `/verify USER` (or `paf verify USER`) shows the
  pair's *safety number*, 60 digits that are the same on both sides. Compare
  it in person or by phone; if it matches, mark the contact verified and
  the left pane shows `✓` beside them. If a contact's key ever changes, paf
  keeps the old one, shows `!`, and says "bob's key changed — /verify bob".
  Until you accept the new key, paf will not send bob a direct message: it
  would go to the old key, which may be in someone else's hands (from 2.6.1).
* **Create groups and invite people** — each group has a random symmetric
  key; inviting someone pushes the group key to them (sealed to their public
  key). Any member can invite others.
* **Rename and delete groups** — the group's owner (whoever created it) can
  rename it (`/rename NAME`) or delete it (`/delete`). A deleted group stays
  readable, read-only, for 3 days, marked "(deleted)", and then the next
  client to run removes it. Group names are encrypted, so a listing of the
  shared directory does not show them.
* **Unfriend and remove** — stop chatting with a contact (`/unfriend`); a
  future invite rebuilds the friendship and the previous chat becomes
  readable again. Any group member can remove another member (`/gremove`),
  mirroring invites; removing yourself leaves the group. Since 2.4 the
  group then gets a new key, sent to everyone still in it, so a removed
  member who kept the old key cannot read what is written next; history
  stays readable. If a member's paf is older than 2.4 the key is left as it
  was, and you are told why. See
  [Changing a group's key](https://phone-a-friend.readthedocs.io/en/latest/security.html#changing-a-group-s-key).
* **Presence, typing and read receipts** — the left pane marks contacts who
  are active (`•`) or idle (`◦`), the conversation shows "bob is typing..."
  and "✓ read by bob" under your newest message. Each client keeps one small,
  encrypted beacon file in the shared directory. On by default;
  `/presence off` (or `paf presence off`) stops writing it.
* **Search** — `/search WORDS` (or Ctrl-F) finds every message containing all
  the words, ignoring case, in every chat and group you can read. Hits are
  listed by conversation, newest first; Enter opens the conversation at the
  message. Esc cancels a search in progress. What is decrypted stays in
  memory: no index is written anywhere.
* **An audit log** — sign-ins, failed sign-ins, invites, removals, key
  changes, verifications and refused files, one line each, to syslog
  (`authpriv`, as `paf`) by default; never passphrases, keys, messages or
  group names. `PAF_AUDIT=file:PATH` writes a file instead, `PAF_AUDIT=off`
  nothing. See
  [Audit log](https://phone-a-friend.readthedocs.io/en/latest/security.html#audit-log).
* **See who's around** — registered users you have not connected with yet
  are listed under USERS in the left pane; double-click one (or select it
  and press Enter) to send a chat invite.
* **Send/receive messages** to users or groups. The left-hand pane lists
  invites, chats and groups; click one, or use ↑/↓ + Enter, to open it and
  read its messages. New messages in the open conversation appear
  immediately; elsewhere an unread badge (`●3`) lights up next to the chat or
  group. Type in any language: accents, CJK and emoji go in exactly as typed,
  and the input line can be edited (←/→, Home/End, Delete).
* **Mouse, as in Meridian Commander** — click, double-click, right-click for
  a menu of what you can do with a chat, group, invite or user, and the
  wheel to scroll.
* **The keys on screen** — with no conversation open, the right pane is the
  whole key reference, and `/help` shows it over an open one. Every terminal
  passes `/help` on, which is not true of F1.
* **Encrypted per-user config** — each client maintains its user's config
  file (private key, contact keys, group keys, read state) in the shared
  directory, encrypted with a key derived from the passphrase (PBKDF2-SHA256
  + AES-256-GCM).
* **FIPS-approved cryptography only** — P-256 ECDH, AES-256-GCM, HKDF-SHA256
  and PBKDF2-HMAC-SHA256, on whatever OpenSSL `cryptography` is bound to.
  Bound to a FIPS-validated OpenSSL in FIPS mode (RHEL 9 or Rocky 9 with
  their own `python3-cryptography`), that is FIPS-validated crypto; anywhere
  else paf warns at start, and runs, or, with `PAF_FIPS_REQUIRED=1`, refuses
  to run. paf itself is not a validated module: see
  [What paf claims](https://phone-a-friend.readthedocs.io/en/latest/security.html#what-paf-claims).

## Security model

* Access control is layered: the filesystem permissions of the shared
  directory decide *who can see the files at all*; encryption decides *who
  can read the messages*.
* Direct messages are encrypted with a key derived from the static-static
  P-256 Diffie-Hellman secret of the two participants — readable only by
  someone holding one of the two private keys **and** the peer's public key.
  That holds as long as the key you hold for a contact really is theirs,
  which is what the next points are for.
* **Invites and replies are checked before anything is done with them**
  (since 2.1): the sender they name must be a registered user, a key they
  carry must be the one that user's `identity.json` publishes, an
  acceptance must answer an invite you sent, and on a multi-user system the
  file must belong to the sender's own Unix account. Declines, group joins
  and removals carry no key, so they are signed (HMAC-SHA256 under the
  sender's and recipient's ECDH secret; a group removal also needs the group
  key, so only a member can send one). Anything else is refused, with a
  notice naming who it claimed to be from. No one on the share can put their
  key in place of a contact's, invite you in someone else's name, end your
  chats or throw you out of a group.
* **A contact's key is never replaced.** If their `identity.json` starts
  publishing another key (they made their account again, or someone
  tampered with it), paf keeps the old one, marks them `!`, and tells you to
  `/verify` them. The safety number then shown is for the new key; accept
  it only if it matches theirs.
* Group messages are encrypted with the group's symmetric key, held only by
  members who accepted an invite.
* Invites and invite replies are "sealed" (ephemeral P-256 ECDH → HKDF →
  AES-256-GCM) to the recipient's public identity key.
* All ciphertexts are authenticated (AEAD); tampered files are ignored.
* Every encrypted file names its format (`"v": 2`). Accounts and messages
  that 0.x wrote with X25519, ChaCha20-Poly1305 and scrypt are migrated, not
  dropped: see
  [Migrating from 0.x](https://phone-a-friend.readthedocs.io/en/latest/security.html#migrating-from-0-x).
* Every message is signed with its sender's signing key (ECDSA P-256,
  since 2.5: a key of its own, never the key-agreement key, as SP 800-57
  asks, tied to the identity key by a notice only its holder could sign), so
  a group member cannot write as another: a message whose signature is not
  its sender's shows as refused, and so does one with no signature dated
  after its sender began signing; an older one (from before 2.5) is marked
  `(unsigned)`. See
  [Signed messages](https://phone-a-friend.readthedocs.io/en/latest/security.html#signed-messages).
* Forward secrecy is opt-in: `paf forward-secrecy on`, once every device
  you use runs 2.11. Direct messages are forward secret between two users
  who both turned it on; a group's key changes weekly while its owner has it
  on. See
  [Forward secrecy](https://phone-a-friend.readthedocs.io/en/latest/forward-secrecy.html).
* Out of scope: unsigned messages, which prove only that
  their writer holds the conversation's key; a user's *first* key, which is taken from
  their `identity.json` on trust, so compare safety numbers for anyone who
  matters; traffic analysis (filenames reveal timing; file ownership and
  counts are visible, below); and cutting a removed member off from a group
  that still has a member on paf older than 2.4. See
  [What is authenticated](https://phone-a-friend.readthedocs.io/en/latest/security.html#what-is-authenticated).
* **Running it in an agency?** The
  [NIST SP 800-53 control mapping](https://phone-a-friend.readthedocs.io/en/latest/sp800-53.html)
  says, control by control, what paf meets, what the host must, and what is
  not met yet, for a System Security Plan. The
  [secure software development self-assessment](https://phone-a-friend.readthedocs.io/en/latest/ssdf.html)
  maps NIST SP 800-218 to the project, for CISA's attestation form. The
  [administrator's guide](https://phone-a-friend.readthedocs.io/en/latest/administration.html)
  says how to set up the shared directory, back it up, upgrade, and what to
  do when someone leaves or a key is compromised;
  [On a STIG-hardened RHEL 9 host](https://phone-a-friend.readthedocs.io/en/latest/stig.html)
  says what the DISA STIG means for paf, tested in CI on every change;
  [How many users a shared directory holds](https://phone-a-friend.readthedocs.io/en/latest/scale.html)
  gives the load each client puts on the filesystem, measured up to 500
  users, and what it means on NFS. For procurement,
  [Accessibility (Section 508)](https://phone-a-friend.readthedocs.io/en/latest/accessibility.html)
  is the Accessibility Conformance Report (VPAT), with what the Orca screen
  reader says on each screen; `NO_COLOR=1` turns the TUI's colours off.
* **Found a vulnerability?** Report it privately, not in a public issue:
  [SECURITY.md](https://github.com/MartinGallagher-code/phone_a_friend/blob/main/SECURITY.md)
  says how, what is in scope, and which versions get fixes.

### What a directory listing still shows

DM directories are named `dm/<32 hex characters>`, derived from the pair's
shared key, so only the two people in a DM can tell whose it is. Anyone who
can list the shared directory still sees:

* **how many** DMs and groups there are, and how many messages each holds;
* **sizes and times**: each message's file name starts with when it was
  sent, and every file has a size and modification time;
* **who wrote each file**: on a multi-user system every message file is
  owned by its sender's Unix account, so `ls -l` in a DM directory shows
  the two accounts writing there. Encryption cannot hide that; only a
  shared service account or a setuid helper could;
* user names (`users/`, `invites/`, `replies/`, `beacons/`), group owners,
  and when people are active (see Presence in the security docs);
* while a pair moves from 1.x, the old `dm/<a>__<b>` directory, until both
  people have run 2.0 once (each client moves the files its user owns).

## Install

**As an RPM, on RHEL, Rocky or Alma 8, 9 and 10:** `bash tools/rpm.sh rpm out`
on the release it is for, then `sudo dnf install out/phoneafriend-*.noarch.rpm`.
It installs `paf` and `man paf`, and uses the distribution's
`cryptography` (on EL8, the `python39` stream's); CI builds, installs and
runs it on Rocky 8, 9 and 10.
[Installation](https://phone-a-friend.readthedocs.io/en/latest/installation.html)
has the details.

**One file, no root, no pip.** Download `paf.pyz` from the
[latest release](https://github.com/MartinGallagher-code/phone_a_friend/releases/latest)
and run it:

```bash
python3 paf.pyz --help       # or: chmod +x paf.pyz && ./paf.pyz
```

It needs Python ≥ 3.9 and the distribution's `python3-cryptography`, which
most hosts already have (RHEL 9, Rocky 9, Fedora, Debian 11+, Ubuntu
22.04+). Without it, `paf.pyz` says so in one line and exits. The file
carries no compiled code and no OpenSSL of its own, so on a FIPS host it uses
the system's FIPS-validated OpenSSL. RHEL 8's default `python3` is 3.6, too
old.

Or from PyPI:

```bash
pip install phoneafriend     # installs the `paf` command
```

From a checkout:

```bash
pip install .             # or `pip install -e .` for development
# or, without installing:
pip install -r requirements.txt
alias paf='python -m phone_a_friend'
python3 tools/build_pyz.py   # builds dist/paf.pyz
```

## Set up a shared directory

Any directory all participants can read and write works. Typical setup with
a shared POSIX group:

```bash
sudo mkdir -p /srv/paf
sudo chgrp chatters /srv/paf
sudo chmod 2770 /srv/paf     # rwx for the group, setgid, nothing for others
```

The client creates its own subdirectories (drop-boxes get the sticky bit so
users cannot delete each other's files). `users/`, `invites/` and `replies/`
are sticky too, so no one can rename another user's directory away and put
their own `identity.json` in its place: a new directory gets mode 1777, and
the client adds the sticky bit to one its user owns. From 2.1.7, `dm/` and
`groups/` are made the same way when the first user registers, so that
everyone can start a chat or a group whatever the first user's umask; before,
they were made later with the umask of whoever sent the first message or made
the first group, often 755 or 700. For a directory made before then by
someone else, its owner (or root) can run
`chmod 1777 /srv/paf/dm /srv/paf/groups` and
`chmod +t /srv/paf/users /srv/paf/invites /srv/paf/replies`.

### A classification or CUI banner

From 2.6.0, the directory's administrator can have every client show a
marking, such as `CUI` or `UNCLASSIFIED//FOUO`, on the top and bottom lines
of the TUI, on every screen and above every popup, and above and below the
output of every `paf` command that opens the directory:

```bash
echo '{"text": "CUI", "color": "purple"}' | sudo tee /srv/paf/banner.json
sudo chmod 644 /srv/paf/banner.json
sudo chmod +t /srv/paf             # so no member can delete or rename it
```

The colours are `green`, `blue`, `red`, `purple`, `orange` (drawn as yellow:
a terminal has no orange), `yellow`, `white` and `cyan`; with none, the
banner is drawn in reverse video, and on output that is not a terminal (or
with `NO_COLOR` set) it is the bare text. paf honours `banner.json` only if
it is a regular file owned by root or by the shared directory's owner, that
no group or other user can write; otherwise it shows no banner and warns, on
stderr and on the TUI's status line, so a member cannot set a false marking.
No file, no banner. The TUI reads it when it starts. The text is one line,
at most 200 characters.

## Use

```bash
paf --dir /srv/paf                 # launch the TUI (register on first run)
PAF_DIR=/srv/paf paf               # same, via environment variable
```

In the TUI:

| Key                | Action                                                 |
|--------------------|--------------------------------------------------------|
| ↑ / ↓              | select a chat, group, user or invite in the left pane  |
| Enter              | open selection — or send, if the input line has text   |
| Ctrl-N             | invite a user to chat (pushes your public key)         |
| Ctrl-G             | create a group                                         |
| Ctrl-O             | invite a user to the open group (pushes the group key) |
| Ctrl-F             | search every conversation (as `/search`)               |
| PgUp / PgDn        | scroll message history, or the key reference           |
| ← / →              | move the cursor in the input line                      |
| Home / End         | start / end of the input line (also Ctrl-A / Ctrl-E)   |
| Backspace / Delete | delete the character before / under the cursor         |
| Esc                | clear input line / quit                                |

Pressing Enter on an incoming invite prompts you to accept (`y`) or decline
(`n`); on a name under USERS it prompts to send them a chat invite.

The left pane scrolls when it has more rows than the terminal; ▲ and ▼ on its
border show that rows are hidden above or below. The bottom row is the status
line, which always ends with `/help: keys`. While no conversation is open, the
right pane shows the key reference: the keys, the mouse and the slash
commands. It scrolls with PgUp/PgDn and the wheel, and `/help` shows the same
list over an open conversation.

F1, F2, F3, F4, F9 and F10 still do what they did in 0.2.0 (help, invite,
group, group invite, menu, quit), but the screen no longer names them. Many
terminals keep some function keys for themselves: GNOME Terminal, Konsole and
xfce4-terminal open their own manual on F1, often a web page, and some take
F10 for their menu bar. So paf points to `/help` and the Ctrl keys, which
reach it in any terminal. 0.2.0's key bar along the bottom is gone (PAF-002).

Typing takes any character — accents, CJK, emoji — exactly as typed, and
widths are counted in terminal columns, so a line of double-width characters
wider than the pane scrolls sideways with the cursor kept on screen. (Emoji
widths differ between terminals, so on some the cursor can sit a column off
after an emoji; the text sent is unaffected.)

### Mouse

| Mouse        | Action                                                          |
|--------------|-----------------------------------------------------------------|
| click        | open a chat or group; on an invite or a name under USERS, select it |
| double-click | open or act on any item: answer an invite, invite a user to chat |
| right-click  | a menu of the item's actions (below)                            |
| wheel        | scroll what is under the pointer: the conversation, or the left pane (3 lines a notch) |

A single click on an invite or a name under USERS only selects it, so a
stray click cannot pop up a question; double-click it, or press Enter.
Scrolling the conversation back to the bottom marks it read, as PgDn does.

The menu (right-click or `/menu`) offers, for

* a chat: Open, Unfriend, Verify (safety number), Invite to a group;
* a group: Open, Invite a user, Remove a member, Leave, Rename (owner),
  Delete (owner);
* an invite: Accept, Decline;
* a name under USERS: Send a chat invite.

Each item does exactly what its key or slash command does, and asks the same
questions: Unfriend, Leave and Delete ask `[y/N]` first, as `/unfriend`,
`/leave` and `/delete` do. Rename and Delete are on every member's menu, but
only the group's owner can use them. Esc, or a click outside the menu,
closes it without doing anything.

Every action is also available as a **slash command** typed into the input
line — these work in any terminal, including ones whose host application
intercepts Ctrl or function keys (the VS Code integrated terminal binds
Ctrl-N/Ctrl-G/Ctrl-O itself):

```
/invite USER     invite a user to chat
/unfriend USER   stop chatting with a user (a new invite can restore it)
/verify USER     compare safety numbers with a contact, to check their key
/group NAME      create a group
/ginvite USER    invite a user to the open (or selected) group
/gremove USER    remove a user from the open (or selected) group
/leave           leave the open (or selected) group
/rename NAME     rename the open group (its owner only)
/delete          delete the open group for everyone (its owner only)
/presence on|off share when you are active, typing, and what you have read
/search WORDS    every message containing all the words, in every chat and group
/menu            the selected item's menu
/help            the key reference, over an open conversation
/quit            exit (also /exit or /q)
```

### Scripting / headless use

Every operation is also available as a subcommand, which is handy for
testing and automation (`--passphrase` / `$PAF_PASSPHRASE` avoid the prompt):

```bash
paf -d /srv/paf -u alice register
paf -d /srv/paf -u alice passphrase          # change it: the old one, then the new
paf -d /srv/paf -u alice invite bob            # chat invite
paf -d /srv/paf -u bob   invites               # list incoming
paf -d /srv/paf -u bob   accept --from alice
paf -d /srv/paf -u alice send --to bob "hello"
paf -d /srv/paf -u bob   read --to alice
paf -d /srv/paf -u alice create-group "book club"
paf -d /srv/paf -u alice invite bob --group "book club"
paf -d /srv/paf -u alice send --group "book club" "welcome"
paf -d /srv/paf -u alice remove bob            # unfriend
paf -d /srv/paf -u alice verify bob            # safety number; mark verified
paf -d /srv/paf -u alice remove bob --group "book club"
paf -d /srv/paf -u alice remove alice --group "book club"   # leave
paf -d /srv/paf -u alice rename-group "book club" "reading group"
paf -d /srv/paf -u alice delete-group "reading group"
paf -d /srv/paf -u alice presence              # contacts: active / idle / away
paf -d /srv/paf -u alice presence off          # stop sharing yours
paf -d /srv/paf -u alice search pizza friday    # messages with both words
paf -d /srv/paf -u bob   status                # contacts, groups, unread
paf -d /srv/paf -u alice forward-secrecy on    # once every device you use runs 2.11
```

### Smart cards

From 2.9.0 a PIV card or CAC can lock your account in place of the
passphrase: opening it then takes the card and its PIN. It needs OpenSC
and the `card` extra (`pip install 'phoneafriend[card]'`, for PyKCS11):

```bash
paf -d /srv/paf -u alice card keys                    # the card's keys
paf -d /srv/paf -u alice card add --with-recovery     # or --without-recovery
paf -d /srv/paf -u alice card status
paf -d /srv/paf -u alice --recovery status            # the recovery passphrase, not the card
paf -d /srv/paf -u alice card remove                  # back to a passphrase
```

From 2.12.0, on a card whose key is P-256, `paf card identity` makes the
card's key your identity key, so it never leaves the card; contacts see a
key change and verify you again. If that card is lost,
`paf --recovery card new-identity` gives the account a new key.

From 2.14.0 a site can have paf check each card's certificate against
the agency's PKI before using its key: `PAF_CARD_TRUST` names a PEM file
of the agency's CAs, and `PAF_CARD_CRL` a file or directory of their CRLs.
A card whose certificate does not chain to those CAs, has expired or is
revoked is refused. paf fetches nothing itself.

Upgrade every device you log in from to 2.9.0 first (2.12.0 for
`card identity`). The
[smart card page](https://phone-a-friend.readthedocs.io/en/latest/smartcard.html)
has the details: what it protects, recovery, and what is not yet tested.

## Test

```bash
python -m unittest discover -s tests -v
```

Coverage is 100% and enforced in CI (`fail_under = 100` in `pyproject.toml`):

```bash
pip install coverage
coverage run -m unittest discover -s tests && coverage report
```

The sdist carries the whole suite and the tools it uses, so the same command
works from an unpacked sdist. CI checks that on every build:

```bash
python -m build && python tools/check_release.py sdist dist/phoneafriend-*.tar.gz
```

## Releasing to PyPI

The version is single-sourced from `__version__` in
`phone_a_friend/__init__.py`. Every change moves it: each pull request bumps
it there (and only there) and opens `CHANGELOG.md` with that version's own
dated section, and CI's `version` job (`tests/check_version.sh`) fails a pull
request that does not. Publishing is a separate step, taken when wanted.

Publishing is `.github/workflows/publish.yml`, using PyPI
[trusted publishing](https://docs.pypi.org/trusted-publishers/) — no API
token is stored in the repo. (One-time setup on pypi.org: a GitHub publisher
for `MartinGallagher-code/phone_a_friend`, workflow `publish.yml`,
environment `pypi`.) A published GitHub release is the one route that ships
both the PyPI upload and `paf.pyz`:

1. Merge the pull request that bumps the version, and let CI on `main` go
   green.
2. On GitHub: **Releases → Draft a new release**. Under *Choose a tag*, type
   `vX.Y.Z` — exactly `v` and `__version__` — and create it on publish, with
   target `main`. Title it `vX.Y.Z`, paste that version's `CHANGELOG.md`
   section as the notes, and click **Publish release**.
3. Watch **Actions → Publish to PyPI** (about ten minutes). It checks the
   tag and runs the whole of CI on that commit. Then (from 2.6.5) it writes
   a CycloneDX SBOM, and signs build-provenance and SBOM attestations for
   the sdist, the wheel and `paf.pyz`. Only then does it upload the sdist
   and wheel CI built to PyPI, and attach the `paf.pyz` CI ran on Rocky
   Linux 9, and the SBOM, to the release.
4. Check that [PyPI](https://pypi.org/project/phoneafriend/) shows `X.Y.Z`,
   that the release lists `paf.pyz` and `phoneafriend-X.Y.Z.cdx.json` under
   *Assets*, and that the
   [latest release](https://github.com/MartinGallagher-code/phone_a_friend/releases/latest)
   link downloads a `paf.pyz` whose `python3 paf.pyz --version` says
   `X.Y.Z`. Then check the attestation, as a site would:
   `gh attestation verify paf.pyz --repo MartinGallagher-code/phone_a_friend`
   ([Verifying a release](https://phone-a-friend.readthedocs.io/en/latest/installation.html#verifying-a-release)).

The workflow refuses, failing the run with one line and uploading nothing:

* a release whose tag is not exactly `v` + `__version__` (on 2.1.2:
  `v2.1.3`, `2.1.2` and `v2.1.2rc1` are all refused);
* a release whose tag is on a commit that is not on `main`;
* a manual run (Actions → Publish to PyPI → Run workflow) from any branch but
  `main`; from `main` it uploads `v` + `__version__` to PyPI and attaches
  nothing;
* anything at all, if any CI job fails on the commit;
* a `paf.pyz` whose `--version` is not the tag's;
* anything at all, if the SBOM or an attestation cannot be made.

Pushing a tag on its own publishes nothing. A refused release can be
deleted, with its tag, and made again once the fix is merged (under the
fix's own version, since every change moves it); a run that failed on
something passing, such as a network error, can be re-run from its page.
A version already on PyPI is skipped rather than failing the run, so a
re-run, or a release made after a manual run uploaded its version, still
attaches `paf.pyz`. A run uses `publish.yml` as it is at the commit it
publishes, so these checks hold from 2.1.2 on.

## Building the RPMs on COPR

The RPMs (`packaging/phoneafriend.spec.in`, `tools/rpm.sh`) can be built
and served by [COPR](https://copr.fedorainfracloud.org), Fedora's build
service, so EL hosts install paf with dnf and take updates with the rest of
the system. It needs a Fedora account; the owner sets it up once:

1. In COPR, **New project** `phoneafriend`, with the chroots
   `epel-8-x86_64`, `epel-9-x86_64` and `epel-10-x86_64`.
2. **Packages → New package**: source type **SCM**, clone URL
   `https://github.com/MartinGallagher-code/phone_a_friend`, committish
   `main`, build method **make srpm** (it runs `.copr/Makefile`, which
   writes the spec from `__version__` and builds the source RPM).
3. **Rebuild** it after each release, or turn on its GitHub webhook to
   rebuild on every push to `main`.

Hosts then install it with:

```bash
sudo dnf install dnf-plugins-core
sudo dnf copr enable OWNER/phoneafriend
sudo dnf install phoneafriend
```

COPR makes the source RPM once, in a Fedora chroot, and builds it again in
each EPEL chroot, where the spec picks that release's Python: `python39` on
EL8, the system `python3` on EL9 and EL10. Both steps were run by hand in
containers for 2.13.0 (PAF-046): the source RPM from `.copr/Makefile` on
Fedora, then the build, with its full test suite, on Rocky 8, 9 and 10. No
build has run on COPR itself until the project exists.

COPR signs the packages with the project's own key. A site that only
installs from its own signed repositories (Satellite, Pulp) mirrors them and
signs them again.

## Shared-directory layout

```
<shared>/
  users/<name>/identity.json     public identity (name + public key)
  users/<name>/config.enc        that user's client config, encrypted
  users/<name>/config.lock       held while a save merges config.enc
  users/<name>/epochs.json       public week keys, signed (forward secrecy)
  users/<name>/history/<tag>/    kept copies of forward-secret messages, encrypted
  invites/<name>/<id>.json       sealed invites pushed TO <name>
  replies/<name>/<id>.json       sealed invite replies pushed TO <name>
  dm/<hidden>/<ts>-<rand>.json   direct messages, pair-key encrypted
  groups/<gid>/meta.json         public group metadata
  groups/<gid>/msgs/<...>.json   group messages, group-key encrypted
  groups/<gid>/msgs/<...>.member a member's record, group-key encrypted
  beacons/<name>.<device>.json   presence, typing and read receipts
  banner.json                    the administrator's banner, if any
```

## License

Copyright (C) 2026 Martin J. Gallagher

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program. If not, see <https://www.gnu.org/licenses/>.

Full text: the `LICENSE` file at the repository root, or
<https://www.gnu.org/licenses/gpl-3.0.html> — SPDX identifier
`GPL-3.0-or-later`. This repository follows the
[REUSE Specification](https://reuse.software/): source files carry SPDX
copyright and licence headers, and the licence text lives in `LICENSES/`.

### Commercial licences and support

phone_a_friend stays free software under GPL-3.0-or-later. Where the GPL does
not suit an organisation, for example to ship paf inside a product under other
terms, the copyright holder also offers commercial licences, and paid support:
installation, hardening and certification help, and fixes on a schedule. Ask
through [GitHub](https://github.com/MartinGallagher-code).

### Contributing

Contributions are welcome. So that they can be offered under both licences,
each pull request needs its author's agreement to the
[contributor licence agreement](https://github.com/MartinGallagher-code/phone_a_friend/blob/main/CLA.md);
you keep the copyright in your work.
[CONTRIBUTING.md](https://github.com/MartinGallagher-code/phone_a_friend/blob/main/CONTRIBUTING.md)
says how.
