# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""The audit log (PAF-028): one line per security event, never a secret.

Each event is one line of ``key=value`` fields, starting with ``event=``,
``user=`` (the paf user name) and ``uid=`` (the Unix account that ran paf)::

    event=invite_sent user=alice uid=1001 peer=bob kind=contact

Where it goes is set by ``PAF_AUDIT``:

* ``syslog`` (the default): the local syslog socket (``/dev/log``), facility
  ``authpriv``, as ``paf[PID]``. On RHEL that is ``/var/log/secure``, which
  only root can read, and journald. Where there is no syslog socket, nowhere.
* ``file:PATH``: appended to ``PATH``, each line after a UTC time.
* ``off``: nowhere.

What is logged is listed in :data:`EVENTS`. Messages, passphrases, keys,
group names and message counts never are: a group is named by its id,
which the shared directory already shows. A value that is not plain (a
name a refused file claimed, a reason) is written as a JSON string, so it
cannot start a line of its own.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import re
import time
from typing import Optional, Tuple

#: Every event paf logs, and when.
EVENTS = {
    "register": "a user registered",
    "login": "a user logged in (every paf command and the TUI log in); "
    "method=card or method=recovery when a smart card locks the account",
    "login_failed": "a log-in failed: wrong passphrase or PIN, no such user, "
    "or the card refused",
    "card_added": "the user locked their account with a smart card key, "
    "with or without a recovery passphrase",
    "card_removed": "the user went back to a passphrase from a smart card",
    "card_certificate_checked": "a smart card's certificate passed the "
    "site's PKI check (PAF_CARD_TRUST), before its key was first used",
    "card_certificate_refused": "a smart card was refused: its certificate "
    "failed the site's PKI check (missing, untrusted, expired or revoked)",
    # bandit B105 reads this description as a password; it is not one
    "passphrase_changed": "the user changed the passphrase that locks their "  # nosec B105
    "account",
    "identity_on_card": "the user made a key on their smart card their "
    "identity key (key); contacts see a key change",
    "identity_replaced": "the user, logged in with the recovery passphrase, "
    "gave the account a new identity key in place of a lost card's",
    "forward_secrecy": "the user turned forward secrecy on or off (state)",
    "epoch_keys_deleted": "paf deleted the user's week keys whose time was "
    "up (weeks: how many), after copying what they open into the history",
    "group_keys_deleted": "paf deleted group's replaced keys whose time was "
    "up (keys: how many), after copying what they open into the history",
    "fips_refused": "PAF_FIPS_REQUIRED=1 and OpenSSL was not in FIPS mode",
    "invite_sent": "the user invited peer to a chat, or to group",
    "invite_accepted": "the user accepted peer's invite",
    "invite_declined": "the user declined peer's invite",
    "reply_accepted": "peer accepted the user's invite",
    "reply_declined": "peer declined the user's invite",
    "contact_removed": "the user ended their chat with peer",
    "removed_by_peer": "peer ended their chat with the user",
    "group_member_removed": "the user removed peer from group",
    "group_left": "the user left group",
    "group_member_left": "peer left group",
    "removed_from_group": "peer removed the user from group",
    "group_rekeyed": "the user gave group a new key (epoch), sent to members; "
    "reason=weekly when forward secrecy changed it",
    "group_key_kept": "group's key could not change, with the reason",
    "group_key_received": "peer gave group a new key (epoch)",
    "group_created": "the user created group",
    "group_renamed": "the user renamed group (the name is not logged)",
    "group_deleted": "the user deleted group",
    "key_changed": "peer's identity.json started publishing another key",
    "key_verified": "the user compared safety numbers with peer and accepted",
    "send_refused": (
        "a message to peer was not sent: peer's key changed and the user "
        "has not accepted the new one"
    ),
    "refused": "an invite or reply was refused, with the reason",
    "signing_key_received": "peer's signing key came, signed under their identity key",
    "message_refused": (
        "a message claiming to be from peer was not signed by peer's signing key, "
        "with the group or chat it was in, its file and the reason"
    ),
}

SOCKETS = ("/dev/log", "/var/run/syslog")
_PLAIN = re.compile(r"[A-Za-z0-9_.:/@+-]+\Z")
_LOGGER = logging.getLogger("phone_a_friend.audit")
_LOGGER.propagate = False
_LOGGER.setLevel(logging.INFO)
_current: Tuple[Optional[str], Optional[logging.Handler]] = (None, None)
_problem: Optional[str] = None


class _Quiet:
    """A handler mixin that drops an event it cannot write rather than
    print a traceback over the TUI: paf goes on, as without a log."""

    def handleError(self, record) -> None:  # noqa: N802 (logging's name)
        pass


class _Syslog(_Quiet, logging.handlers.SysLogHandler):
    pass


class _File(_Quiet, logging.FileHandler):
    pass


class _UTC(logging.Formatter):
    converter = time.gmtime


def _open(where: str) -> Tuple[Optional[logging.Handler], Optional[str]]:
    """The handler ``PAF_AUDIT=where`` asks for, and why there is none."""
    if where == "off":
        return None, None
    if where == "syslog":
        socket = next((s for s in SOCKETS if os.path.exists(s)), None)
        if socket is None:
            return None, None
        try:
            handler = _Syslog(
                address=socket,
                facility=logging.handlers.SysLogHandler.LOG_AUTHPRIV,
            )
        except OSError as exc:
            return None, f"the audit log cannot reach syslog ({socket}): {exc}"
        handler.ident = f"paf[{os.getpid()}]: "
        return handler, None
    if where.startswith("file:") and len(where) > 5:
        try:
            handler = _File(where[5:], encoding="utf-8")
        except OSError as exc:
            return None, f"the audit log cannot be written: {exc}"
        handler.setFormatter(_UTC("%(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%SZ"))
        return handler, None
    return None, (
        f"PAF_AUDIT={where!r} is not syslog, file:PATH or off; "
        "nothing is being logged"
    )


def _handler() -> Optional[logging.Handler]:
    """The handler for the current ``PAF_AUDIT``, opened once per value."""
    global _current, _problem
    where = os.environ.get("PAF_AUDIT", "syslog")
    if _current[0] != where:
        old = _current[1]
        if old is not None:
            _LOGGER.removeHandler(old)
            old.close()
        handler, _problem = _open(where)
        if handler is not None:
            _LOGGER.addHandler(handler)
        _current = (where, handler)
    return _current[1]


def problem() -> Optional[str]:
    """Why ``PAF_AUDIT`` logs nothing it was asked to, or None."""
    _handler()
    return _problem


def _value(value) -> str:
    text = str(value)
    return text if _PLAIN.match(text) else json.dumps(text)


def event(name: str, user: Optional[str], **fields) -> None:
    """Log one event. Fields that are None are left out."""
    if _handler() is None:
        return
    parts = [f"event={name}", f"user={_value(user or '-')}", f"uid={os.getuid()}"]
    parts += [f"{key}={_value(val)}" for key, val in fields.items() if val is not None]
    _LOGGER.info(" ".join(parts))
