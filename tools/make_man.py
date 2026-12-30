#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Write paf(1), the man page, from the ``paf`` command line itself (PAF-035).

    python tools/make_man.py paf.1

The options and subcommands come from ``phone_a_friend.__main__.
build_parser()``, so the page says what ``paf --help`` says; the rest
(environment, files, exit status) is written here. Its date is that of the
newest CHANGELOG.md section, so a run with nothing changed writes the same
bytes. The RPM's spec runs it at build time, so no copy is kept in the
tree; ``tests/test_man.py`` fails if it leaves out a command, an option or a
``PAF_*`` variable the code reads.
"""

import argparse
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from phone_a_friend import __version__  # noqa: E402
from phone_a_friend.__main__ import build_parser  # noqa: E402

ENVIRONMENT = [
    ("PAF_DIR", "The shared directory, if --dir is not given."),
    ("PAF_USER", "The user name, if --user is not given."),
    ("PAF_PASSPHRASE",
     "The passphrase, if --passphrase is not given; otherwise paf asks for "
     "it. Other processes of the same user can read a process's "
     "environment: prefer the prompt."),
    ("PAF_NEW_PASSPHRASE",
     "The new passphrase for paf passphrase; otherwise paf asks for it "
     "twice. The same caution as PAF_PASSPHRASE applies."),
    ("PAF_PASSPHRASE_MIN",
     "The least length of a new passphrase, 15 to 128; 15 if not set, and "
     "never lower. A site sets it for every user, in /etc/profile.d say."),
    ("PAF_PASSPHRASE_BLOCKLIST",
     "A file of passphrases to refuse, one to a line, such as a list of "
     "leaked ones, on top of paf's own short list. Compared ignoring case, "
     "spaces and punctuation. If it cannot be read, every new passphrase "
     "is refused."),
    ("PAF_AUDIT",
     "Where the audit log goes: syslog (the default; facility authpriv, "
     "so /var/log/secure on RHEL), file:PATH, or off."),
    ("PAF_CARD_CRL",
     "A CRL file, or a directory of them (PEM or DER): with PAF_CARD_TRUST, "
     "a card is refused unless each certificate in its chain has a current "
     "CRL from its issuer that does not list it."),
    ("PAF_CARD_TRUST",
     "A PEM file of the agency's CA certificates: a smart card is used only "
     "if its certificate holds the key and chains to a root in the file, "
     "all of it unexpired."),
    ("PAF_FIPS_REQUIRED",
     "1 to refuse to run unless OpenSSL is in FIPS mode."),
    ("PAF_FIPS_WARNING",
     "0 to silence the warning printed when OpenSSL is not in FIPS mode."),
    ("PAF_FS_KEEP_WEEKS",
     "Weeks a forward-secrecy key is kept after its week ends, 1 to 52; 2 "
     "if not set. A site sets it for every user, in /etc/profile.d say."),
    ("PAF_PIN",
     "A smart card's PIN; otherwise paf asks for it. The same caution as "
     "PAF_PASSPHRASE applies, and more: wrong PINs lock the card."),
    ("PAF_PKCS11_MODULE",
     "The PKCS#11 module for smart cards; OpenSC's opensc-pkcs11.so if not "
     "set."),
    ("NO_COLOR",
     "Set and not empty: the TUI uses no colours but a classification "
     "banner's, and a command prints the banner as plain text "
     "(https://no-color.org)."),
]

FILES = [
    ("$PAF_DIR/users/NAME/identity.json",
     "NAME's public keys, readable by everyone sharing the directory."),
    ("$PAF_DIR/users/NAME/config.enc",
     "NAME's private keys, contacts and groups, encrypted with a key made "
     "from the passphrase, or one a smart card unwraps."),
    ("$PAF_DIR/users/NAME/epochs.json",
     "NAME's public week keys for forward secrecy, signed."),
    ("$PAF_DIR/users/NAME/history/",
     "NAME's kept copies of forward-secret messages, encrypted; NAME's alone."),
    ("$PAF_DIR/banner.json",
     "An optional classification banner, shown on every screen; owned by "
     "root or the directory's owner."),
]


def esc(text: str) -> str:
    """Text made safe for roff: backslashes, and hyphens in options."""
    text = text.replace("\\", "\\e")
    text = re.sub(r"(?<![\w-])-(?=[\w-])", r"\\-", text)
    text = re.sub(r"(?<=\\-)-", r"\\-", text)
    if text[:1] in (".", "'"):
        text = "\\&" + text
    return text


def changelog_date() -> str:
    with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"## \S+ — (\d{4}-\d{2}-\d{2})", line)
            if m:
                return m.group(1)
    raise SystemExit("CHANGELOG.md has no dated section")


def _usage(action: argparse.Action) -> str:
    if action.option_strings:
        flags = ", ".join(f"\\fB{esc(o)}\\fR" for o in action.option_strings)
        if action.nargs == 0:
            return flags
        return f"{flags} \\fI{esc(action.dest.upper())}\\fR"
    name = action.metavar or action.dest
    if action.choices:
        name = "|".join(action.choices)
    if action.nargs == "+":
        return f"\\fI{esc(name)}\\fR ..."
    if action.nargs == "?":
        return f"[\\fI{esc(name)}\\fR]"
    return f"\\fI{esc(name)}\\fR"


def _synopsis(action: argparse.Action) -> str:
    """An argument as a command's one-line synopsis shows it: an option in
    brackets, by its first name."""
    if not action.option_strings:
        return _usage(action)
    if action.nargs == 0:
        return f"[\\fB{esc(action.option_strings[0])}\\fR]"
    return f"[\\fB{esc(action.option_strings[0])}\\fR \\fI{esc(action.dest.upper())}\\fR]"


def render() -> str:
    parser = build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    helps = {c.dest: c.help for c in sub._choices_actions}
    lines = [
        # the page's own licence header, not this file's
        # REUSE-IgnoreStart
        '.\\" SPDX-License-Identifier: GPL-3.0-or-later',
        '.\\" SPDX-FileCopyrightText: 2026 Martin J. Gallagher',
        # REUSE-IgnoreEnd
        '.\\" Written by tools/make_man.py from paf\'s own parser: do not edit.',
        f'.TH PAF 1 "{changelog_date()}" "phoneafriend {__version__}" "User Commands"',
        ".SH NAME",
        "paf \\- encrypted chat over a shared directory",
        ".SH SYNOPSIS",
        ".B paf",
        "[\\fIOPTIONS\\fR] [\\fICOMMAND\\fR [\\fIARGUMENTS\\fR]]",
        ".SH DESCRIPTION",
        "\\fBpaf\\fR (phone_a_friend) is end-to-end-encrypted chat for people who",
        "share a directory on a Linux host or an NFS export. There is no server:",
        "each client reads and writes files in the shared directory and does its",
        "own encryption, with FIPS-approved algorithms (P-256, AES-256-GCM,",
        "HKDF-SHA256, PBKDF2-HMAC-SHA256).",
        ".PP",
        "With no command, \\fBpaf\\fR opens the TUI. The commands below do one",
        "thing each and exit, for scripts and for people who prefer a shell.",
        ".SH OPTIONS",
    ]
    for action in parser._actions:
        if not action.option_strings:
            continue
        lines += [".TP", _usage(action), esc(action.help or "")]
    lines.append(".SH COMMANDS")
    for name, cmd in sub.choices.items():
        args = [_synopsis(a) for a in cmd._actions
                if not isinstance(a, argparse._HelpAction)]
        lines += [".TP", " ".join([f"\\fB{esc(name)}\\fR"] + args),
                  esc(helps.get(name) or "") + "."]
        for action in cmd._actions:
            if action.option_strings and not isinstance(action, argparse._HelpAction):
                lines += [".RS", ".TP", _usage(action), esc(action.help or ""), ".RE"]
    lines.append(".SH ENVIRONMENT")
    for name, text in ENVIRONMENT:
        lines += [".TP", f"\\fB{name}\\fR", esc(text)]
    lines.append(".SH FILES")
    for path, text in FILES:
        lines += [".TP", f"\\fI{esc(path)}\\fR", esc(text)]
    lines += [
        ".SH EXIT STATUS",
        "0 on success, 1 when a command fails (the reason is printed on",
        "standard error), 2 for a usage error, 130 when interrupted.",
        ".SH SEE ALSO",
        "The manual: \\fIhttps://phone\\-a\\-friend.readthedocs.io/\\fR",
        ".PP",
        "The administrator's guide, for whoever runs the shared directory:",
        "\\fIhttps://phone\\-a\\-friend.readthedocs.io/en/latest/administration.html\\fR",
    ]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("out", help="where to write the page, e.g. paf.1")
    args = ap.parse_args(argv)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(render())
    return 0


if __name__ == "__main__":
    sys.exit(main())
