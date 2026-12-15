# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher
"""The rules a new passphrase must meet (PAF-043, NIST SP 800-53 IA-5).

They follow NIST SP 800-63B: a minimum length, no composition rules (no
"one digit and one symbol"), and a check against passphrases that are
common, predictable or known to have leaked. They apply when a person sets
a passphrase: ``paf register``, ``paf passphrase``, ``paf card remove`` and
a card's recovery passphrase. A passphrase set before 2.13 still opens its
account.

``$PAF_PASSPHRASE_MIN`` raises the minimum length above 15, never below it.
``$PAF_PASSPHRASE_BLOCKLIST`` names a file of passphrases to refuse, one to
a line, such as a list of leaked ones, on top of the short list built in
here.
"""

import os
import unicodedata
from typing import Iterable, Optional

#: The least length, in characters. SP 800-63B-4 asks for 15 where a
#: passphrase is the only factor, as it is here without a smart card.
MIN_LENGTH = 15
MAX_LENGTH = 128

# Long passphrases that are common anyway, as ``_plain`` leaves them. A
# site adds its own list, of leaked ones say, with $PAF_PASSPHRASE_BLOCKLIST.
COMMON = frozenset("""
passwordpassword passwordpassword1 password123456789 mypasswordispassword
iloveyouiloveyou iloveyou123456789 letmeinletmein letmeinletmein1
trustno1trustno1 welcomewelcome welcome123456789 changemechangeme
correcthorsebatterystaple thequickbrownfoxjumpsoverthelazydog
qwertyuiopasdfghjkl qwertyuiopasdfghjklzxcvbnm qwertyqwertyqwerty
1q2w3e4r5t6y7u8i9o0p q1w2e3r4t5y6u7i8o9p0 1qaz2wsx3edc4rfv5tgb
zaq12wsxcde34rfv abc123abc123abc123 123qweasdzxc123qwe
administratoradministrator superman123456789 football123456789
baseball123456789 dragondragondragon monkeymonkeymonkey sunshinesunshine
princessprincess starwarsstarwars whateverwhatever opensesameopensesame
""".split())

SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiopasdfghjklzxcvbnm",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
)

LISTED = "that passphrase is on a list of common or leaked ones"

# Words a guesser tries first for this program.
CONTEXT = ("phoneafriend", "password", "passphrase", "paf")


def minimum() -> int:
    """The least length: 15, or more where ``$PAF_PASSPHRASE_MIN`` says."""
    try:
        n = int(os.environ.get("PAF_PASSPHRASE_MIN", ""))
    except ValueError:
        return MIN_LENGTH
    return n if MIN_LENGTH <= n <= MAX_LENGTH else MIN_LENGTH


def _normal(text: str) -> str:
    """NFKC, as SP 800-63B asks, so look-alike forms count once."""
    return unicodedata.normalize("NFKC", text)


def _plain(text: str) -> str:
    """Lower case, letters and digits only: how the lists compare."""
    return "".join(c for c in _normal(text).lower() if c.isalnum())


def _sequential(plain: str) -> bool:
    for seq in SEQUENCES:
        run = seq * (len(plain) // len(seq) + 2)
        if plain in run or plain[::-1] in run:
            return True
    return False


def _listed(plain: str, lines: Iterable[str]) -> bool:
    return any(_plain(line) == plain for line in lines if line.strip())


def _site_list(plain: str) -> Optional[str]:
    """Why the site's list refuses ``plain``, or None. A list that cannot
    be read refuses every passphrase, so that it is never skipped."""
    path = os.environ.get("PAF_PASSPHRASE_BLOCKLIST")
    if not path:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            listed = _listed(plain, fh)
    except OSError as exc:
        return f"cannot read $PAF_PASSPHRASE_BLOCKLIST ({path}): {exc.strerror}"
    return LISTED if listed else None


def problem(passphrase: str, name: str = "") -> Optional[str]:
    """Why ``passphrase`` may not be set for the user ``name``, or None
    when it may."""
    text = _normal(passphrase)
    least = minimum()
    if len(text) < least:
        return (f"a passphrase needs at least {least} characters; this one "
                f"has {len(text)}. A few unrelated words make a long one "
                "that is easy to remember")
    if len(text) > MAX_LENGTH:
        return f"a passphrase may have at most {MAX_LENGTH} characters"
    plain = _plain(text)
    if len(set(plain)) < 4:
        return "that passphrase repeats too few characters"
    if _sequential(plain):
        return "that passphrase is a run of letters, digits or keys"
    rest = plain
    for word in sorted({_plain(name), *CONTEXT}, key=len, reverse=True):
        if word:
            rest = rest.replace(word, "")
    if len(set(c for c in rest if not c.isdigit())) < 4:
        return "that passphrase is mostly your user name or this program's name"
    if plain in COMMON:
        return LISTED
    return _site_list(plain)
