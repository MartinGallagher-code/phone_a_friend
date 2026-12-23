# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Shared-directory message store for phone_a_friend.

There is no server: every client reads and writes plain files inside one
shared directory. Layout::

    <shared>/
      users/<name>/identity.json     public identity (name + public key)
      users/<name>/config.enc        that user's encrypted client config
      invites/<name>/<id>.json       sealed invites pushed TO <name>
      replies/<name>/<id>.json       sealed invite replies pushed TO <name>
      dm/<hidden>/<ts>-<rand>.json   direct messages (pair-key encrypted); the
                                     directory is named from the pair key
      groups/<gid>/meta.json         group metadata (name encrypted)
      groups/<gid>/msgs/<...>.json   group messages (group-key encrypted)
      beacons/<name>.<device>.json   presence, typing and read receipts

Access control = filesystem permissions on the shared directory plus
encryption: a message can only be decrypted by holders of the right keys.

Every encrypted record (``config.enc``, invites, replies and messages) is a
JSON wrapper with a ``"v"`` field naming its format, currently
:data:`crypto.FORMAT`. Records written by 0.x have no ``"v"``; they are read
through :mod:`phone_a_friend.legacy` and migrated (see :meth:`Session.login`
and :meth:`Session.migrate`). A record with a ``"v"`` this client does not
know is never guessed at: it is skipped, or refused for ``config.enc``.

Invites and replies are checked before anything is done with them (PAF-009),
because anyone who can write to the shared directory can drop a file into
another user's ``invites/`` or ``replies/``:

* the sender they name must be a registered user, and on a multi-user system
  the file must belong to the same Unix account as that user's
  ``identity.json``;
* a key they carry must be the one that user's ``identity.json`` publishes;
* an acceptance must answer an invite we sent;
* a decline, a group join and a removal carry no key, so 2.1 signs them
  (HMAC-SHA256 under a key derived from the sender's and the recipient's
  P-256 ECDH secret, and for a group removal the group key too);
* a contact's stored key is never replaced: a different one is recorded as
  a key change, and the contact moves to it only when the user has compared
  safety numbers (:meth:`Session.safety_number`, :meth:`Session.confirm_key`).
"""

from __future__ import annotations

import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
import socket
import secrets
import stat
import time
from typing import Dict, List, Optional, Set, Tuple

from . import audit, crypto
from . import card as card_mod

# \Z, not $: "$" also matches before a trailing newline, so "bob\n" passed
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}\Z")

# Directories other users must be able to drop files into. The sticky bit
# keeps writers from deleting each other's files while still letting the
# directory owner clean up.
DROP_DIR_MODE = 0o1777
USER_DIR_MODE = 0o755
PUBLIC_FILE_MODE = 0o644
PRIVATE_FILE_MODE = 0o600
PRIVATE_DIR_MODE = 0o700


# 0.x identity keys were raw X25519 public keys, 32 bytes long.
LEGACY_PUB_LEN = 32

#: Presence, from the age of a user's newest beacon file (PAF-005).
PRESENCE_ACTIVE = 60          # seconds: "active"
PRESENCE_IDLE = 15 * 60       # seconds: "idle"; older than this is "away"
#: How long a typing indicator lasts without being refreshed.
TYPING_TTL = 8
#: Seconds between checks of things that seldom change, which a poll would
#: otherwise stat once for every user in the directory (PAF-041): each
#: known user's identity.json, and the beacons of users we share no
#: conversation with.
RECHECK_EVERY = 30

#: How often, in seconds, a client looks for deleted groups' directories of
#: its user's that another client moved aside but could not remove.
SWEEP_EVERY = 600

#: What :meth:`Session.cleanup_group` renames a deleted group's directory to.
ASIDE = re.compile(r"\.deleted-([0-9a-f]{16})-[0-9a-f]{8}")

#: How long a deleted group stays readable before clients remove it.
GROUP_GRACE_DAYS = 3
GROUP_GRACE = GROUP_GRACE_DAYS * 24 * 3600

#: Invites and replies, by their "type", as notices name them.
WHAT = {
    "contact": "chat invite",
    "group": "group invite",
    "contact_accept": "chat acceptance",
    "contact_decline": "chat decline",
    "group_accept": "group acceptance",
    "group_decline": "group decline",
    "contact_removed": "chat removal notice",
    "group_removed": "group removal notice",
    "group_rekey": "group key change",
    "group_left": "group leave notice",
    "sign_key": "signing key notice",
}
#: Replies that carry no key, so that only a signature (or, from a client
#: older than 2.1, which signs nothing, the file's owner) shows who sent them.
SIGNED = {
    "contact_decline", "group_accept", "group_decline",
    "contact_removed", "group_removed", "group_rekey", "group_left",
    "sign_key",
}
#: Replies signed with the group key as well, so only a member can send one,
#: and refused unsigned, whoever owns the file.
GROUP_SIGNED = {"group_removed", "group_rekey", "group_left"}
#: Replies refused unsigned whoever owns their file: no client before 2.1,
#: which signs nothing, sends them.
STRICT = GROUP_SIGNED | {"sign_key"}
#: What this client can do, published in identity.json for others to see:
#: "group-rekey" takes a new group key (PAF-024); "signed-messages" signs
#: its messages and takes a signing key notice (PAF-025).
NEEDS_CARD = (
    "this account's identity key is on its smart card: log in with the card "
    "(if it is lost: paf --recovery card new-identity)")

#: The ``v`` of a config.enc a smart card locks (PAF-022). Its key is random
#: and wrapped to the card; a phone_a_friend older than 2.9 says to upgrade.
CARD_FORMAT = 3

# Forward secrecy for direct messages (PAF-026), opt-in per user: a message
# between two users who both turned it on says ``"v": 3`` and names the
# weeks of the two keys it used. A user's week keys are made 8 weeks ahead
# and deleted 2 weeks after their week ends.
FS_FORMAT = 3
WEEK = 7 * 24 * 3600
EPOCHS_AHEAD = 8
EPOCHS_KEEP = 2
#: How long a deleted week key's public half stays in epochs.json, for
#: contacts who have still to read what was sent with it.
RETIRED_KEEP = 52
#: How often, at most, a missing week key makes paf look at config.enc again.
REFRESH_SECONDS = 60


def _keep_weeks() -> int:
    """Weeks a week's key, or a group's replaced key, is kept after it ends:
    EPOCHS_KEEP, or ``$PAF_FS_KEEP_WEEKS`` (1 to 52) where a site sets it."""
    try:
        weeks = int(os.environ.get("PAF_FS_KEEP_WEEKS", ""))
    except ValueError:
        return EPOCHS_KEEP
    return weeks if 1 <= weeks <= 52 else EPOCHS_KEEP


def _clock() -> float:
    return time.time()


def _week(ts: Optional[float] = None) -> int:
    return int((_clock() if ts is None else ts) // WEEK)


def _key_hash(key_b64: str) -> str:
    """What a group remembers of a key it deleted: enough to refuse it."""
    return hashlib.sha256(key_b64.encode()).hexdigest()


def _epochs_sig_data(doc: dict) -> bytes:
    body = {k: doc[k] for k in ("name", "keys", "retired")}
    return b"paf-epochs-v1|" + json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()

FEATURES = ["group-rekey", "signed-messages"]
#: Every kind of reply.
REPLIES = SIGNED | {"contact_accept"}


#: The banner's colours, as the CUI and classification markings name them
#: (curses has no orange, so ``orange`` is drawn as yellow).
BANNER_COLORS = ("green", "blue", "red", "purple", "orange", "yellow",
                 "white", "cyan")

#: The longest banner text paf shows: one line, cut to the screen after.
BANNER_MAX = 200


class StoreError(Exception):
    pass


def _not_upgraded(name: str) -> StoreError:
    return StoreError(
        f"{name} has not upgraded to phone_a_friend 1.0 yet - "
        "their messages so far can still be read"
    )


def _wrap(field: str, blob: bytes) -> bytes:
    """An encrypted record as written to disk: its format, then its bytes."""
    return json.dumps({"v": crypto.FORMAT, field: crypto.b64e(blob)}).encode()


_GONE = object()  # a key one side of a merge does not have


def _merge(base, mine, theirs):
    """Three-way merge of two devices' copies of a JSON value (PAF-027):
    ``base`` is what this device last read or wrote, ``mine`` what it holds
    now, ``theirs`` what another device wrote since. ``_GONE`` stands for a
    key that is not there. What only one side changed is taken from that
    side. Where both changed: a key either side removed stays removed (an
    unfriended contact or a group left is not brought back); dicts merge key
    by key; lists merge as sets; numbers take the larger (read markers,
    times); anything else is this device's."""
    if _same(mine, theirs):
        return mine
    if _same(mine, base):
        return theirs
    if _same(theirs, base):
        return mine
    if mine is _GONE or theirs is _GONE:
        return _GONE  # one side removed what the other changed: removed
    if isinstance(mine, dict) and isinstance(theirs, dict):
        old = base if isinstance(base, dict) else {}
        out = {}
        for key in list(mine) + [k for k in theirs if k not in mine]:
            value = _merge(old.get(key, _GONE), mine.get(key, _GONE),
                           theirs.get(key, _GONE))
            if value is not _GONE:
                out[key] = value
        return out
    if isinstance(mine, list) and isinstance(theirs, list):
        dropped = {_ident(x) for x in (base if isinstance(base, list) else [])
                   if _ident(x) not in {_ident(y) for y in mine}
                   or _ident(x) not in {_ident(y) for y in theirs}}
        out, seen = [], set()
        for item in mine + theirs:
            key = _ident(item)
            if key not in seen and key not in dropped:
                seen.add(key)
                out.append(item)
        return out
    if _number(mine) is not None and _number(theirs) is not None:
        return max(mine, theirs)
    return mine


def _same(a, b) -> bool:
    return a is b or (a is not _GONE and b is not _GONE and a == b)


def _ident(value) -> str:
    return json.dumps(value, sort_keys=True)


def _merge_config(base: dict, mine: dict, theirs: dict) -> dict:
    """:func:`_merge` for a whole config. A group both devices gave a new
    key keeps the one with the higher epoch (the larger key on a tie, as
    every device would choose), and holds the other for reading."""
    merged = _merge(base, mine, theirs)
    for gid, group in merged.get("groups", {}).items():
        a = mine.get("groups", {}).get(gid)
        b = theirs.get("groups", {}).get(gid)
        if not (isinstance(a, dict) and isinstance(b, dict)) or a.get("key") == b.get("key"):
            continue
        first = max((a, b), key=lambda g: (_number(g.get("epoch")) or 0, str(g.get("key"))))
        other = b if first is a else a
        group["key"], group["epoch"] = first.get("key"), first.get("epoch", 0)
        old = [k for k in group.get("old_keys", []) if k != group["key"]]
        if other.get("key") not in old:
            old.insert(0, other.get("key"))
        group["old_keys"] = old
    return merged


def _assign(target: dict, source: dict) -> None:
    """Make ``target`` equal ``source`` in place, so that what still holds
    one of its dicts or lists (a group's entry, the pending list) sees the
    merged values."""
    if target is source:
        return
    for key in [k for k in target if k not in source]:
        del target[key]
    for key, value in source.items():
        held = target.get(key)
        if isinstance(value, dict) and isinstance(held, dict):
            _assign(held, value)
        elif isinstance(value, list) and isinstance(held, list) and held is not value:
            held[:] = value
        else:
            target[key] = value


def _atomic_write(path: str, data: bytes, mode: int) -> None:
    tmp = os.path.join(
        os.path.dirname(path), f".tmp-{secrets.token_hex(6)}"
    )
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


#: To open a directory, and nothing a symlink leads to.
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _try(call, *args, **kwargs) -> bool:
    """Whether ``call`` worked; False when the filesystem refused it."""
    try:
        call(*args, **kwargs)
    except OSError:
        return False
    return True


def _empty_dir(fd: int) -> None:
    """Delete what this user may of everything in the open directory ``fd``,
    following no symlink. Its meta.json goes last, and only when nothing
    else is left, so that a directory that stays still says what it was.
    Working from ``fd`` and not from a path, it cannot be led to another
    directory by a rename."""
    top = os.fstat(fd)
    # someone else may be emptying it too, or have nested it past Python's
    # depth: what is left waits for the next sweep
    with contextlib.suppress(OSError, RecursionError):
        for _, dirs, files, at in os.fwalk(".", topdown=False, dir_fd=fd):
            for name in dirs + files:
                if name == "meta.json" and os.path.samestat(os.fstat(at), top):
                    continue
                # fwalk lists a symlink to a directory as a directory
                if not _try(os.unlink, name, dir_fd=at):
                    _try(os.rmdir, name, dir_fd=at)
        if os.listdir(fd) == ["meta.json"]:
            os.unlink("meta.json", dir_fd=fd)


def _expired(fd: int, now: float) -> bool:
    """Whether the group directory open as ``fd`` is a deleted group's whose
    grace period is over: its meta.json says so, or is not there (paf before
    2.14.3 could delete it and not the rest)."""
    try:
        with open(os.open("meta.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=fd), "rb") as fh:
            if os.fstat(fh.fileno()).st_uid != os.getuid():
                return False
            deleted = json.loads(fh.read())["deleted_at"]
    except FileNotFoundError:
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return isinstance(deleted, (int, float)) and now >= deleted + GROUP_GRACE


def _make_dir(path: str, mode: int) -> None:
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass  # not the owner; permissions were set by whoever created it


def _sticky_dir(path: str) -> None:
    """Make ``path`` a directory everyone can add to and no one can take
    another's entry from: created with mode 1777, or, if it exists and is
    ours, given the sticky bit it lacks. Without it, anyone who can write to
    ``users/`` could rename another user's directory away and put their own
    ``identity.json`` in its place."""
    try:
        os.mkdir(path)
    except FileExistsError:
        try:
            st = os.stat(path)
            if st.st_uid == os.getuid() and not st.st_mode & stat.S_ISVTX:
                os.chmod(path, stat.S_IMODE(st.st_mode) | stat.S_ISVTX)
        except OSError:
            pass  # not ours to change
        return
    _make_dir(path, DROP_DIR_MODE)


#: The fields each kind of invite or reply needs, all strings.
FIELDS = {
    "contact": ("from", "from_pub"),
    "group": ("from", "from_pub", "group_id", "group_name", "group_key"),
    "contact_accept": ("from", "from_pub"),
    "contact_decline": ("from",),
    "group_accept": ("from", "group_id"),
    "group_decline": ("from", "group_id"),
    "contact_removed": ("from",),
    "group_removed": ("from", "group_id"),
    "group_rekey": ("from", "group_id", "group_key"),
    "group_left": ("from", "group_id"),
    "sign_key": ("from", "sign_pub"),
}


def _well_formed(payload: dict, kind: str) -> bool:
    """Whether an invite or reply has the fields its kind needs, as strings
    (a list where a name belongs must not crash a reader)."""
    return all(isinstance(payload.get(f), str) for f in FIELDS[kind])


def _open_any(keys: List[bytes], blob: bytes, aad: bytes) -> bytes:
    """Decrypt ``blob`` with the first of ``keys`` that opens it."""
    for key in keys[:-1]:
        try:
            return crypto.sym_decrypt(key, blob, aad)
        except crypto.DecryptError:
            continue
    return crypto.sym_decrypt(keys[-1], blob, aad)


def _key_list(value) -> List[str]:
    """The group keys in an invite's or key change's list: each base64 of
    a key of the right length; anything else is left out."""
    out = []
    for item in value if isinstance(value, list) else []:
        try:
            if isinstance(item, str) and len(crypto.b64d(item)) == crypto.KEY_LEN:
                out.append(item)
        except ValueError:
            continue
    return out


def _auth_data(payload: dict) -> bytes:
    """The bytes a reply's signature covers: every field but the signature,
    in one canonical form."""
    body = {k: v for k, v in payload.items() if k != "auth"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _msg_filename() -> str:
    return f"{time.time_ns():020d}-{secrets.token_hex(4)}.json"


def _message_sig_data(aad: bytes, fname: str, msg: dict) -> bytes:
    """What a message's signature covers (PAF-025): its conversation (by its
    AAD), its file name, so it cannot be copied into another file, and its
    sender, time and text."""
    return json.dumps(
        ["paf-msg-sig-v1", aad.hex(), fname, msg["from"], msg["ts"], msg["text"]]
    ).encode()


def _number(value) -> Optional[float]:
    """``value`` as a float if it is a number (not a bool), else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def sender_label(msg: dict) -> str:
    """Who a loaded message is from, as it is to be shown: the sender's name,
    with "(unsigned)" after it for a message that carries no signature (one
    written by paf before 2.5.0), and "?" for one that was refused."""
    sender = msg.get("from")
    if not isinstance(sender, str):
        return "?"
    if msg.get("auth") == "unsigned":
        return f"{sender} (unsigned)"
    return sender


def _ts_of(filename: str) -> float:
    try:
        return int(filename.split("-", 1)[0]) / 1e9
    except (ValueError, IndexError):
        return 0.0


class SharedDir:
    """Path helpers + public (unauthenticated) reads on the shared dir."""

    def __init__(self, root: str):
        self.root = os.path.abspath(os.path.expanduser(root))

    # -- layout ------------------------------------------------------------
    def users_dir(self) -> str:
        return os.path.join(self.root, "users")

    def harden(self) -> None:
        """Give ``users/``, ``invites/``, ``replies/``, ``dm/`` and
        ``groups/`` the sticky bit (:func:`_sticky_dir`): created so, or
        added where this user owns them. ``dm/`` and ``groups/`` would
        otherwise be made later as the parents of a chat's or a group's
        directory, with the creating user's umask (PAF-017)."""
        for top in ("users", "invites", "replies", "dm", "groups"):
            _sticky_dir(os.path.join(self.root, top))

    def user_dir(self, name: str) -> str:
        return os.path.join(self.root, "users", name)

    def identity_path(self, name: str) -> str:
        return os.path.join(self.user_dir(name), "identity.json")

    def config_path(self, name: str) -> str:
        return os.path.join(self.user_dir(name), "config.enc")

    def invites_dir(self, name: str) -> str:
        return os.path.join(self.root, "invites", name)

    def replies_dir(self, name: str) -> str:
        return os.path.join(self.root, "replies", name)

    def dm_dir(self, a: str, b: str) -> str:
        """The DM directory by its names, as before 2.0: still read, and
        emptied into the hidden one (:meth:`Session.dm_directory`)."""
        lo, hi = sorted([a, b])
        return os.path.join(self.root, "dm", f"{lo}__{hi}")

    def group_dir(self, gid: str) -> str:
        return os.path.join(self.root, "groups", gid)

    def group_msgs_dir(self, gid: str) -> str:
        return os.path.join(self.group_dir(gid), "msgs")

    def epochs_path(self, name: str) -> str:
        return os.path.join(self.user_dir(name), "epochs.json")

    def history_dir(self, name: str) -> str:
        return os.path.join(self.user_dir(name), "history")

    def beacons_dir(self) -> str:
        return os.path.join(self.root, "beacons")

    # -- public reads --------------------------------------------------------
    def ensure_root(self) -> None:
        if not os.path.isdir(self.root):
            raise StoreError(
                f"shared directory does not exist: {self.root}"
            )

    def banner_path(self) -> str:
        return os.path.join(self.root, "banner.json")

    def banner(self) -> Tuple[Optional[Tuple[str, str]], Optional[str]]:
        """The marking the directory's administrator set (PAF-034):
        ``((text, colour), None)``, ``(None, None)`` when there is no
        ``banner.json``, or ``(None, why)`` when there is one paf will not
        show. Only a regular file owned by root or by the shared
        directory's owner, that no group or other user can write, is
        honoured: anyone else could otherwise set a false marking. Colour
        is ``""`` when the file names none, or one paf does not know."""
        path = self.banner_path()
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            return None, f"cannot read {path}: {exc.strerror}"
        try:
            admin = os.stat(self.root).st_uid
        except OSError as exc:
            return None, f"cannot read {self.root}: {exc.strerror}"
        if not stat.S_ISREG(st.st_mode):
            return None, f"ignored {path}: it is not a regular file"
        if st.st_uid not in (0, admin):
            return None, (f"ignored {path}: it is not owned by root or by "
                          "the shared directory's owner")
        if st.st_mode & 0o022:
            return None, (f"ignored {path}: a group or other users can "
                          "write it")
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as exc:
            return None, f"ignored {path}: {exc}"
        text = data.get("text") if isinstance(data, dict) else None
        if not isinstance(text, str):
            return None, f"ignored {path}: it has no \"text\""
        text = " ".join("".join(
            ch if ch.isprintable() else " " for ch in text
        ).split())[:BANNER_MAX]
        if not text:
            return None, f"ignored {path}: its \"text\" is empty"
        color = data.get("color", "")
        if not isinstance(color, str) or color.lower() not in BANNER_COLORS:
            return (text, ""), (None if color == "" else
                                f"{path}: unknown colour {color!r}, "
                                "shown without one")
        return (text, color.lower()), None

    def user_exists(self, name: str) -> bool:
        return os.path.isfile(self.identity_path(name))

    def list_users(self, known: Optional[Set[str]] = None) -> List[str]:
        """Registered users. With ``known``, a set of names already found
        to be users, which this updates, only new names are checked, so a
        call is one listdir and not a stat per user (PAF-041); clear it now
        and then to notice an account whose identity went but whose
        directory stayed."""
        try:
            names = os.listdir(self.users_dir())
        except FileNotFoundError:
            names = []
        if known is None:
            return sorted(n for n in names if self.user_exists(n))
        known.intersection_update(names)
        known.update(n for n in names if n not in known and self.user_exists(n))
        return sorted(known)

    def read_identity(self, name: str) -> dict:
        try:
            with open(self.identity_path(name), "rb") as fh:
                ident = json.loads(fh.read())
        except (OSError, ValueError) as exc:
            raise StoreError(f"no such user: {name}") from exc
        if ident.get("name") != name or "pub" not in ident:
            raise StoreError(f"corrupt identity for {name}")
        return ident

    def read_group_meta(self, gid: str) -> dict:
        try:
            with open(os.path.join(self.group_dir(gid), "meta.json"), "rb") as fh:
                return json.loads(fh.read())
        except (OSError, ValueError) as exc:
            raise StoreError(f"no such group: {gid}") from exc


class Session:
    """A logged-in user: private key + decrypted config + store operations."""

    def __init__(self, shared: SharedDir, name: str, key: bytes, config: dict,
                 identity=None):
        self.shared = shared
        self.name = name
        self._cfg_key = key  # passphrase-derived key protecting config.enc
        self._salt = b""
        self._iterations = 0
        self._card: Optional[dict] = None      # the card that locks it (PAF-022)
        self._recovery: Optional[dict] = None  # its recovery passphrase's wrap
        self.config = config
        Session._config_defaults(config)
        if "card_identity" in config:
            # PAF-022 tier 2: the identity key is on a card
            if identity is None:
                raise StoreError(NEEDS_CARD)
            self.priv = identity
        else:
            self.priv = crypto.private_key_from_bytes(crypto.b64d(config["priv"]))
        self.pub = crypto.public_key_bytes(self.priv)
        self._prior_keys: Dict[str, List[bytes]] = {}  # contact -> old pair keys
        # PAF-025: messages are signed with a key of their own, never the
        # key-agreement key (SP 800-57: one key, one purpose)
        # what config.enc held when this device read it: the base a save
        # merges another device's changes against (PAF-027)
        self._cfg_base = copy.deepcopy(config)
        self._cfg_seen: Optional[tuple] = None
        self._new_sign_key = "sign_priv" not in config
        if self._new_sign_key:
            config["sign_priv"] = crypto.b64e(
                crypto.private_key_bytes(crypto.generate_private_key())
            )
            # from now on every message of ours is signed: an unsigned one
            # dated after this is not ours, and is refused
            config["signs_since"] = time.time()
        self.sign_priv = crypto.private_key_from_bytes(
            crypto.b64d(config["sign_priv"])
        )
        self.sign_pub = crypto.public_key_bytes(self.sign_priv)
        self.signs_since = _number(config.get("signs_since")) or 0.0
        self._legacy = None  # the 0.x X25519 key, loaded when first needed
        self._hidden_dm: Dict[str, str] = {}  # contact -> hidden DM directory
        self._moved_dm: set = set()  # contacts whose old directory we emptied
        self._notices: List[str] = []  # from list_invites: take_notices()
        self._ident_seen: Dict[str, tuple] = {}  # check_contact_keys' cache
        self._recorded: set = set()  # (gid, key) we hold a member record for
        self._swept_at: Optional[float] = None  # when sweep_groups last looked
        self._refused_msgs: set = set()  # (target, file) of refused messages logged
        self._epochs_seen: Dict[str, tuple] = {}  # name -> (stat, their epochs)
        self._refreshed_at = 0.0  # when a missing week key last re-read config.enc

    # ------------------------------------------------------------ accounts
    @staticmethod
    def register(shared: SharedDir, name: str, passphrase: str) -> "Session":
        shared.ensure_root()
        if not SAFE_NAME.match(name):
            raise StoreError(
                "username must be 1-32 chars: letters, digits, _ . - "
                "(starting with a letter or digit)"
            )
        if shared.user_exists(name):
            raise StoreError(f"user already exists: {name}")
        if not passphrase:
            raise StoreError("passphrase must not be empty")

        priv = crypto.generate_private_key()
        config = {
            "v": crypto.FORMAT,
            "name": name,
            "priv": crypto.b64e(crypto.private_key_bytes(priv)),
            "contacts": {},        # name -> public key (b64)
            "groups": {},          # gid  -> {"name":..., "key": b64}
            "last_read": {},       # conv key -> unix timestamp
            "pending": [],         # invites we sent, awaiting a reply
        }

        shared.harden()
        _make_dir(shared.user_dir(name), USER_DIR_MODE)
        _make_dir(shared.invites_dir(name), DROP_DIR_MODE)
        _make_dir(shared.replies_dir(name), DROP_DIR_MODE)

        salt = crypto.random_bytes(crypto.SALT_LEN)
        iterations = crypto.PBKDF2_ITERATIONS
        key = crypto.derive_passphrase_key(passphrase, salt, iterations)
        session = Session(shared, name, key, config)
        session._salt = salt
        session._iterations = iterations
        session._write_identity()
        session.save_config()
        audit.event("register", name)
        return session

    @staticmethod
    def _config_defaults(config: dict) -> None:
        """The fields a config may lack, written by an older paf."""
        config.setdefault("legacy_contacts", {})
        config.setdefault("verified", {})     # contact -> the key verified
        config.setdefault("key_changes", {})  # contact -> new key, not taken
        config.setdefault("signing", {})     # contact -> their signing key
        config.setdefault("sign_sent", {})   # contact -> our key we sent them
        config.setdefault("sign_since", {})  # contact -> when they began signing
        # anyone else -> {"pub", "sign_pub", "since"}, as their identity.json
        # first showed them: kept while their identity key stays the same
        config.setdefault("signing_seen", {})
        config.setdefault("epochs", {})  # week -> our key for it (PAF-026)

    def _write_identity(self) -> None:
        identity = {
            "name": self.name,
            "v": crypto.FORMAT,
            "pub": crypto.b64e(self.pub),
            "sign_pub": crypto.b64e(self.sign_pub),
            "signs_since": self.signs_since,
            "features": FEATURES,
        }
        if "legacy_pub" in self.config:
            # lets contacts who hold our 0.x key move to the new one
            identity["legacy_pub"] = self.config["legacy_pub"]
        _atomic_write(
            self.shared.identity_path(self.name),
            json.dumps(identity, indent=2).encode(),
            PUBLIC_FILE_MODE,
        )

    @staticmethod
    def _read_wrapper(shared: SharedDir, name: str) -> dict:
        try:
            with open(shared.config_path(name), "rb") as fh:
                wrapper = json.loads(fh.read())
            if not isinstance(wrapper, dict):
                raise ValueError("not a config wrapper")
        except (OSError, ValueError) as exc:
            raise StoreError("could not read config file") from exc
        return wrapper

    @staticmethod
    def card_lock(shared: SharedDir, name: str) -> Optional[dict]:
        """What locks ``name``'s config.enc, read without opening it:
        ``None`` for a passphrase, else the card's key (``token``, ``id``,
        ``label``, ``alg``) and whether a recovery passphrase opens it too
        (``recovery``)."""
        wrapper = Session._read_wrapper(shared, name)
        if wrapper.get("v") != CARD_FORMAT:
            return None
        try:
            lock = {k: wrapper["card"].get(k) for k in ("token", "id", "label", "alg")}
        except (KeyError, AttributeError) as exc:
            raise StoreError("could not read config file") from exc
        lock["recovery"] = "recovery" in wrapper
        lock["identity"] = wrapper.get("identity")
        return lock

    @staticmethod
    def login(shared: SharedDir, name: str, passphrase: Optional[str],
              card=None, new_identity: bool = False) -> "Session":
        """Open ``name``'s account with their passphrase, or, for one a
        smart card locks, with ``card`` (a :class:`card.Card`) or the
        recovery passphrase."""
        shared.ensure_root()
        if not shared.user_exists(name):
            audit.event("login_failed", name, reason="no such user")
            raise StoreError(f"no such user: {name}")
        wrapper = Session._read_wrapper(shared, name)
        version = wrapper.get("v")
        method = None
        lock = recovery = None
        try:
            if version == CARD_FORMAT:
                salt = crypto.b64d(wrapper["salt"])
                lock = wrapper["card"]
                recovery = wrapper.get("recovery")
                iterations = 0
                if card is not None:
                    method = "card"
                    try:
                        key = card.unwrap(lock)
                    except card_mod.CardError as exc:
                        audit.event("login_failed", name, reason=str(exc))
                        raise StoreError(str(exc)) from exc
                elif recovery is None:
                    raise StoreError(
                        f"a smart card locks {name}'s account, and it has no "
                        "recovery passphrase: log in with the card")
                else:
                    method = "recovery"
                    key = crypto.sym_decrypt(
                        crypto.derive_passphrase_key(
                            passphrase, crypto.b64d(recovery["salt"]),
                            int(recovery["kdf"]["iterations"])),
                        crypto.b64d(recovery["wrapped"]), b"paf-config-key")
                config = json.loads(
                    crypto.sym_decrypt(
                        key, crypto.b64d(wrapper["blob"]), b"paf-config"
                    )
                )
                migrated = False
            elif card is not None:
                raise StoreError(
                    f"{name}'s account is unlocked by a passphrase, not a "
                    "smart card (paf card add locks it with one)")
            elif version == crypto.FORMAT:
                salt = crypto.b64d(wrapper["salt"])
                iterations = int(wrapper["kdf"]["iterations"])
                key = crypto.derive_passphrase_key(passphrase, salt, iterations)
                config = json.loads(
                    crypto.sym_decrypt(
                        key, crypto.b64d(wrapper["blob"]), b"paf-config"
                    )
                )
                migrated = False
            elif version is None:
                config = Session._read_legacy_config(wrapper, passphrase)
                salt = crypto.random_bytes(crypto.SALT_LEN)
                iterations = crypto.PBKDF2_ITERATIONS
                key = crypto.derive_passphrase_key(passphrase, salt, iterations)
                Session._migrate_config(config)
                migrated = True
            else:
                raise StoreError(
                    f"config.enc is in format {version!r}, which this "
                    "phone_a_friend does not know - upgrade it"
                )
        except (KeyError, TypeError, ValueError) as exc:
            raise StoreError("could not read config file") from exc
        except crypto.DecryptError as exc:
            if method == "card":
                audit.event("login_failed", name, reason="the card's key is not this account's")
                raise StoreError("the card's key did not open config.enc") from exc
            audit.event("login_failed", name, reason="wrong passphrase")
            raise StoreError("wrong passphrase") from exc
        identity = None
        as_read = copy.deepcopy(config)
        if "card_identity" in config:
            if card is not None:
                try:
                    identity = card_mod.CardIdentity(card, card.find(
                        crypto.b64d(config["card_identity"]["spki"])))
                except card_mod.CardError as exc:
                    raise StoreError(str(exc)) from exc
            elif new_identity:
                Session._new_identity(config)
            else:
                raise StoreError(NEEDS_CARD)
        session = Session(shared, name, key, config, identity)
        # a save merges against what was read, so a card identity dropped
        # here counts as dropped, not as one another device added
        session._cfg_base = as_read
        session._salt = salt
        session._iterations = iterations
        session._card = lock
        session._recovery = recovery
        shared.harden()
        if migrated or session._new_sign_key or new_identity:
            session.save_config()
        if new_identity:
            audit.event("identity_replaced", name)
        try:
            ident = shared.read_identity(name)
            published = (
                ident.get("pub"), ident.get("sign_pub"), ident.get("signs_since"),
                ident.get("features"),
            )
        except (StoreError, AttributeError):
            published = None
        mine = (
            crypto.b64e(session.pub), crypto.b64e(session.sign_pub),
            session.signs_since, FEATURES,
        )
        if published != mine:
            session._write_identity()
        if not migrated:
            session.announce_signing_key()
        session.tend_epochs()
        if migrated:
            session.migrate()
        if method is None:
            audit.event("login", name)
        else:
            audit.event("login", name, method=method)
        return session

    @staticmethod
    def _read_legacy_config(wrapper: dict, passphrase: str) -> dict:
        """Decrypt a config.enc written by 0.x (scrypt + ChaCha20-Poly1305)."""
        from . import legacy

        kdf = wrapper.get("kdf", {})
        try:
            key = legacy.derive_passphrase_key(
                passphrase,
                crypto.b64d(wrapper["salt"]),
                kdf.get("n", 2 ** 14),
                kdf.get("r", 8),
                kdf.get("p", 1),
            )
            return json.loads(
                legacy.sym_decrypt(key, crypto.b64d(wrapper["blob"]), b"paf-config")
            )
        except crypto.LegacyUnavailable as exc:
            raise StoreError(
                "this account was made by phone_a_friend 0.x, and moving it "
                "to the FIPS algorithms needs its old ones (scrypt, X25519, "
                "ChaCha20-Poly1305), which this OpenSSL refuses in FIPS mode: "
                "log in once where OpenSSL is not in FIPS mode "
                "(docs/security.rst, Migrating from 0.x)"
            ) from exc

    @staticmethod
    def _migrate_config(config: dict) -> None:
        """Give a 0.x config a P-256 identity, keeping its X25519 key and
        its contacts' X25519 keys only to read what 0.x wrote."""
        from . import legacy

        old = legacy.private_key_from_bytes(crypto.b64d(config["priv"]))
        config["legacy_priv"] = config["priv"]
        config["legacy_pub"] = crypto.b64e(legacy.public_key_bytes(old))
        config["legacy_contacts"] = dict(config.get("contacts", {}))
        config["priv"] = crypto.b64e(
            crypto.private_key_bytes(crypto.generate_private_key())
        )
        config["v"] = crypto.FORMAT

    def _legacy_priv(self):
        """Our 0.x X25519 key, or None for an account that never had one.
        Raises crypto.LegacyUnavailable where OpenSSL refuses X25519."""
        if self._legacy is None and "legacy_priv" in self.config:
            from . import legacy

            self._legacy = legacy.private_key_from_bytes(
                crypto.b64d(self.config["legacy_priv"])
            )
        return self._legacy

    def save_config(self, change=None, after=None) -> None:
        """Write the config, merged first with what another device of this
        user saved since this one last read or wrote it (PAF-027), under a
        lock so that two saves at once do not lose either. ``change``, if
        given, is called between the merge and the write (to change the key
        it is written with, or to add what must be made once for every
        device); ``after``, once it is written, still under the lock."""
        path = self.shared.config_path(self.name)
        with self._config_lock():
            theirs = self._config_on_disk(path)
            if theirs is not None:
                _assign(self.config, _merge_config(self._cfg_base, self.config, theirs))
            if change is not None:
                change()
            self._write_config(path)
            self._cfg_base = copy.deepcopy(self.config)
            if after is not None:
                after()

    @contextlib.contextmanager
    def _config_lock(self):
        """An exclusive lock on ``users/<name>/config.lock`` while a save
        reads, merges and writes. Where it cannot be had (a file system
        without locks), the save goes ahead unlocked, as before 2.6.6."""
        fd = None
        try:
            fd = os.open(
                os.path.join(self.shared.user_dir(self.name), "config.lock"),
                os.O_RDWR | os.O_CREAT, PRIVATE_FILE_MODE,
            )
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            pass
        try:
            yield
        finally:
            if fd is not None:
                os.close(fd)

    def _config_on_disk(self, path: str) -> Optional[dict]:
        """The config another device saved since this one last read or
        wrote config.enc, or None: unchanged, missing, or not one this
        session's key opens."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        seen = (st.st_mtime_ns, st.st_size, st.st_ino)
        if seen == self._cfg_seen:
            return None
        try:
            with open(path, "rb") as fh:
                wrapper = json.loads(fh.read())
            if wrapper.get("v") not in (crypto.FORMAT, CARD_FORMAT):
                return None
            if crypto.b64d(wrapper["salt"]) != self._salt:
                # another log-in locked it with another key (a card added
                # or removed): writing ours would undo that
                raise StoreError(
                    "config.enc was locked with another key since you logged "
                    "in (the passphrase changed, or a smart card added or "
                    "removed): log in again")
            theirs = json.loads(crypto.sym_decrypt(
                self._cfg_key, crypto.b64d(wrapper["blob"]), b"paf-config"))
        except (OSError, ValueError, KeyError, TypeError, AttributeError,
                crypto.DecryptError):
            return None
        if not isinstance(theirs, dict):
            return None
        Session._config_defaults(theirs)
        return theirs

    def _write_config(self, path: str) -> None:
        blob = crypto.sym_encrypt(
            self._cfg_key,
            json.dumps(self.config).encode(),
            b"paf-config",
        )
        if self._card is None:
            wrapper = {
                "v": crypto.FORMAT,
                "salt": crypto.b64e(self._salt),
                "kdf": {"alg": crypto.KDF_NAME, "iterations": self._iterations},
                "aead": crypto.AEAD_NAME,
                "blob": crypto.b64e(blob),
            }
        else:
            # the salt is only the data key's name here: what a save
            # compares, to see the key has not changed under it
            wrapper = {
                "v": CARD_FORMAT,
                "salt": crypto.b64e(self._salt),
                "aead": crypto.AEAD_NAME,
                "card": self._card,
                "blob": crypto.b64e(blob),
            }
            if self._recovery is not None:
                wrapper["recovery"] = self._recovery
            if "card_identity" in self.config:
                wrapper["identity"] = {k: self.config["card_identity"][k]
                                       for k in ("token", "id", "label")}
        _atomic_write(path, json.dumps(wrapper).encode(), PRIVATE_FILE_MODE)
        st = os.stat(path)
        self._cfg_seen = (st.st_mtime_ns, st.st_size, st.st_ino)

    # ------------------------------------------------ smart cards (PAF-022)
    def use_card(self, card, key, recovery: Optional[str]) -> None:
        """Lock config.enc with ``key``, a :class:`card.CardKey` on
        ``card``, instead of the passphrase, and with ``recovery`` as well,
        if given. The card is asked to unwrap once, with its PIN, before the
        file changes."""
        data_key = crypto.new_symmetric_key()
        lock = self._card_lock(card, key, data_key)
        rec = None
        if recovery is not None:
            if not recovery:
                raise StoreError("the recovery passphrase must not be empty")
            salt = crypto.random_bytes(crypto.SALT_LEN)
            iterations = crypto.PBKDF2_ITERATIONS
            rec = {
                "salt": crypto.b64e(salt),
                "kdf": {"alg": crypto.KDF_NAME, "iterations": iterations},
                "wrapped": crypto.b64e(crypto.sym_encrypt(
                    crypto.derive_passphrase_key(recovery, salt, iterations),
                    data_key, b"paf-config-key")),
            }

        def rekey():
            self._cfg_key = data_key
            self._salt = crypto.random_bytes(crypto.SALT_LEN)
            self._card = lock
            self._recovery = rec

        self.save_config(rekey)
        audit.event("card_added", self.name, key=f"{key.token}/{key.key_id.hex()}",
                    recovery="yes" if rec else "no")

    # tier 2: the identity key is the card's own key
    @property
    def identity_on_card(self) -> bool:
        return isinstance(self.priv, card_mod.CardIdentity)

    def use_card_identity(self, card, key) -> None:
        """Make ``key``, a P-256 key on ``card``, this account's identity
        key. Contacts see a key change, and compare safety numbers again.
        The software key is kept, to read what was written with it."""
        if self._card is None:
            raise StoreError("lock the account with the card first: paf card add")
        if self.identity_on_card:
            raise StoreError("the identity key is already on a card")
        identity = card_mod.CardIdentity(card, key)
        eph = crypto.generate_private_key()
        mine = crypto.public_key_bytes(identity)
        if card.derive(key, crypto.public_key_bytes(eph)) != crypto.ecdh(eph, mine):
            raise card_mod.CardError("the card's ECDH does not match its public key")

        def change():
            if "priv" in self.config:
                self.config.setdefault("prior_privs", []).append(self.config.pop("priv"))
            self.config["card_identity"] = {
                "spki": crypto.b64e(key.spki), "id": key.key_id.hex(),
                "token": key.token, "label": key.label,
            }
            self.config.pop("card_pairs", None)

        self.save_config(change)
        self.priv, self.pub = identity, mine
        self._hidden_dm.clear()
        self._prior_keys.clear()
        self._write_identity()
        audit.event("identity_on_card", self.name, key=f"{key.token}/{key.key_id.hex()}")

    @staticmethod
    def _new_identity(config: dict) -> None:
        """A new software identity key, for an account whose card is lost:
        the card's key is gone with it. The pair keys the card worked out
        are kept, to read the conversations written with them."""
        config.pop("card_identity", None)
        prior = config.setdefault("prior_pairs", {})
        for theirs, pair in config.pop("card_pairs", {}).items():
            prior.setdefault(theirs, []).append(pair)
        config["priv"] = crypto.b64e(crypto.private_key_bytes(crypto.generate_private_key()))

    def _pair(self, their_pub: bytes) -> bytes:
        """The pair key with ``their_pub``. With the identity key on a card
        it is worked out on the card once, and kept in config.enc."""
        if not self.identity_on_card:
            return crypto.pair_key(self.priv, their_pub)
        cache = self.config.setdefault("card_pairs", {})
        name = crypto.b64e(their_pub)
        if name not in cache:
            try:
                cache[name] = crypto.b64e(crypto.pair_key(self.priv, their_pub))
            except card_mod.CardError as exc:
                raise StoreError(str(exc)) from exc
            self.save_config()
        return crypto.b64d(cache[name])

    def _prior_privs(self) -> list:
        return [crypto.private_key_from_bytes(crypto.b64d(p))
                for p in self.config.get("prior_privs", [])]

    def _unseal(self, blob: bytes) -> bytes:
        """Open something sealed to our identity key, or to one we had."""
        for priv in [self.priv] + self._prior_privs():
            try:
                return crypto.unseal(priv, blob)
            except (crypto.DecryptError, card_mod.CardError):
                continue
        raise crypto.DecryptError("sealed to no key we hold")

    def _prior_pair_keys(self, target: str) -> List[bytes]:
        """The pair keys with ``target`` from before either of us changed
        identity key, to read what was written with them."""
        if target not in self._prior_keys:
            keys: List[bytes] = []
            olds = list(self.config.get("prior_contact_keys", {}).get(target, []))
            for old in olds:
                try:
                    keys.append(self._pair(crypto.b64d(old)))
                except (ValueError, StoreError):
                    continue
            try:
                theirs = self._contact_pub(target)
                keys += [crypto.pair_key(p, theirs) for p in self._prior_privs()]
                olds.append(crypto.b64e(theirs))
            except StoreError:
                pass
            pairs = self.config.get("prior_pairs", {})
            for old in olds:  # worked out by a card that is gone
                keys += [crypto.b64d(k) for k in pairs.get(old, [])]
            self._prior_keys[target] = keys
        return self._prior_keys[target]

    @staticmethod
    def _card_lock(card, key, data_key: bytes) -> dict:
        """``data_key`` wrapped to ``key``, once the card has unwrapped it:
        RSA-OAEP with SHA-256, or with SHA-1 if the card does only that."""
        if key.kind == "rsa":
            try:
                return Session._try_lock(card, key, data_key, "sha256")
            except card_mod.MechanismRefused:
                return Session._try_lock(card, key, data_key, "sha1")
        return Session._try_lock(card, key, data_key, "sha256")

    @staticmethod
    def _try_lock(card, key, data_key: bytes, oaep: str) -> dict:
        lock = crypto.card_wrap(key.spki, data_key, oaep)
        lock.update(pub=crypto.b64e(key.spki), id=key.key_id.hex(),
                    label=key.label, token=key.token)
        if card.unwrap(lock) != data_key:
            raise card_mod.CardError("the card gave back another key")
        return lock

    def use_passphrase(self, passphrase: str) -> None:
        """Lock config.enc with ``passphrase`` again, instead of a card."""
        if self._card is None:
            raise StoreError("no smart card locks this account")
        if "card_identity" in self.config:
            raise StoreError("the identity key is on the card, so the card "
                             "stays: paf card new-identity first")
        if not passphrase:
            raise StoreError("passphrase must not be empty")
        salt = crypto.random_bytes(crypto.SALT_LEN)
        iterations = crypto.PBKDF2_ITERATIONS
        key = crypto.derive_passphrase_key(passphrase, salt, iterations)

        def rekey():
            self._cfg_key = key
            self._salt = salt
            self._iterations = iterations
            self._card = None
            self._recovery = None

        self.save_config(rekey)
        audit.event("card_removed", self.name)

    def change_passphrase(self, passphrase: str) -> None:
        """Lock config.enc with a new ``passphrase`` (PAF-043). Another
        device still logged in with the old one must log in again before it
        can save."""
        if self._card is not None:
            raise StoreError("a smart card locks this account, not a "
                             "passphrase: paf card remove goes back to one")
        if not passphrase:
            raise StoreError("passphrase must not be empty")
        salt = crypto.random_bytes(crypto.SALT_LEN)
        iterations = crypto.PBKDF2_ITERATIONS
        key = crypto.derive_passphrase_key(passphrase, salt, iterations)

        def rekey():
            self._cfg_key = key
            self._salt = salt
            self._iterations = iterations

        self.save_config(rekey)
        audit.event("passphrase_changed", self.name)

    # ------------------------------------------- forward secrecy (PAF-026)
    @property
    def forward_secrecy(self) -> bool:
        """Whether this user turned forward secrecy on."""
        return self.config.get("fs") is True

    def set_forward_secrecy(self, on: bool) -> None:
        """Turn forward secrecy on or off. On, this user's week keys are
        published, and a contact who has it on too gets forward-secret
        messages. Off, they are no longer offered; the keys already made
        stay until their time, to read what was sent with them."""
        def change():
            self.config["fs"] = on
            if on:
                self._top_up_epochs()

        self.save_config(change, self._publish_epochs)
        audit.event("forward_secrecy", self.name, state="on" if on else "off")

    def _top_up_epochs(self) -> None:
        now = _week()
        for week in range(now, now + EPOCHS_AHEAD):
            self.config["epochs"].setdefault(str(week), crypto.b64e(
                crypto.private_key_bytes(crypto.generate_private_key())))

    def _due_epochs(self, now: int) -> List[str]:
        """Our week keys whose time is up."""
        return [w for w in self.config["epochs"] if int(w) + 1 + _keep_weeks() <= now]

    def tend_epochs(self) -> None:
        """Make the week keys still to be made, and delete those whose time
        is up, once what they open is in the history; and, with forward
        secrecy on, change the keys of the groups this user owns once a week
        and delete replaced group keys whose time is up. Every log-in does
        it."""
        if self.forward_secrecy:
            self._tend_groups()
        now = _week()
        missing = self.forward_secrecy and any(
            str(w) not in self.config["epochs"] for w in range(now, now + EPOCHS_AHEAD))
        due = self._due_epochs(now)
        if not (missing or due):
            return
        if due:
            self._keep_history()

        def change():
            for week in self._due_epochs(now):
                del self.config["epochs"][week]
            if self.forward_secrecy:
                self._top_up_epochs()

        self.save_config(change, self._publish_epochs)
        if due:
            audit.event("epoch_keys_deleted", self.name, weeks=len(due))

    def _tend_groups(self) -> None:
        """Group forward secrecy (PAF-026): a week-old key of a group we own
        is changed; a replaced key whose time is up is deleted, once what it
        opens is in the history."""
        now = _clock()
        changed = False
        for gid in sorted(self.config["groups"]):
            group = self.config["groups"][gid]
            if self.group_deleted_until(gid) is not None:
                continue
            if "keyed_at" not in group:
                group["keyed_at"] = now  # the week starts now
                changed = True
            meta = self.group_meta(gid) or {}
            if meta.get("owner") == self.name and now - group["keyed_at"] >= WEEK:
                self._rotate_group(gid, None)  # saves
            retired = group.setdefault("retired", {})
            for key in group.get("old_keys", []):
                if key not in retired:
                    retired[key] = now
                    changed = True
            due = [k for k in group.get("old_keys", [])
                   if _week(retired[k]) + 1 + _keep_weeks() <= _week(now)]
            if due:
                self._keep_group_history(gid)
                group["old_keys"] = [k for k in group["old_keys"] if k not in due]
                forgotten = group.setdefault("forgotten", [])
                for key in due:
                    del retired[key]
                    forgotten.append(_key_hash(key))
                changed = True
                audit.event("group_keys_deleted", self.name, group=gid, keys=len(due))
        if changed:
            self.save_config()

    def _keep_group_history(self, gid: str) -> None:
        """Copy every message of a group we can read into the history."""
        files = self.list_message_files("grp", gid)
        for fname, msg in self.load_messages("grp", gid, files).items():
            if msg.get("auth") != "refused":
                self._keep("grp", gid, fname,
                           {k: v for k, v in msg.items() if k != "auth"})

    def _publish_epochs(self) -> None:
        """Write users/<name>/epochs.json: the public halves of the week
        keys we hold, signed, to send with (none while forward secrecy is
        off), and for a year those of the keys deleted, to read with."""
        path = self.shared.epochs_path(self.name)
        now = _week()
        keys = {
            w: crypto.b64e(crypto.public_key_bytes(
                crypto.private_key_from_bytes(crypto.b64d(priv))))
            for w, priv in self.config["epochs"].items()
        }
        old = self._read_epochs(self.name, path) or {"keys": {}, "retired": {}}
        retired = {}
        for week, pub in list(old["retired"].items()) + list(old["keys"].items()):
            if str(week) not in self.config["epochs"] and week + RETIRED_KEEP >= now:
                retired[str(week)] = crypto.b64e(pub)
        if not self.forward_secrecy:
            retired.update(keys)
            keys = {}
        doc = {"v": crypto.FORMAT, "name": self.name, "keys": keys, "retired": retired}
        doc["sig"] = crypto.b64e(crypto.sign(self.sign_priv, _epochs_sig_data(doc)))
        _atomic_write(path, json.dumps(doc).encode(), PUBLIC_FILE_MODE)

    def _read_epochs(self, name: str, path: str) -> Optional[dict]:
        """``name``'s epochs.json, its signature checked: {"keys": {week:
        public key}, "retired": {...}}, or None."""
        try:
            with open(path, "rb") as fh:
                doc = json.loads(fh.read())
            if doc.get("name") != name:
                return None
            if not crypto.verify(self._signer(name)[0], _epochs_sig_data(doc),
                                 crypto.b64d(doc["sig"])):
                return None
            out = {}
            for part in ("keys", "retired"):
                out[part] = {}
                for week, pub in doc[part].items():
                    raw = crypto.b64d(pub)
                    if crypto.is_public_key(raw):
                        out[part][int(week)] = raw
            return out
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StoreError):
            return None

    def _peer_epochs(self, name: str) -> Optional[dict]:
        """A contact's epochs.json (:meth:`_read_epochs`), read again only
        when it changes."""
        path = self.shared.epochs_path(name)
        try:
            st = os.stat(path)
        except OSError:
            return None
        seen = (st.st_mtime_ns, st.st_size, st.st_ino)
        cached = self._epochs_seen.get(name)
        if cached is None or cached[0] != seen:
            cached = self._epochs_seen[name] = (seen, self._read_epochs(name, path))
        return cached[1]

    def forward_secret(self, name: str) -> bool:
        """Whether a direct message to ``name`` would be forward secret:
        both of us have it on."""
        if not self.forward_secrecy:
            return False
        theirs = self._peer_epochs(name)
        return bool(theirs and theirs["keys"])

    def _epoch_priv(self, week: int):
        """Our key for ``week``, or None. One that is missing may have been
        made by another device, or be due: config.enc is merged in again
        (and the keys topped up), at most once a minute."""
        raw = self.config["epochs"].get(str(week))
        if raw is None and _clock() - self._refreshed_at >= REFRESH_SECONDS:
            self._refreshed_at = _clock()
            if self.forward_secrecy:
                self.save_config(self._top_up_epochs, self._publish_epochs)
            else:
                self.save_config()
            raw = self.config["epochs"].get(str(week))
        return None if raw is None else crypto.private_key_from_bytes(crypto.b64d(raw))

    def _fs_send(self, target: str, pair: bytes) -> Optional[Tuple[list, bytes]]:
        """([our week, their week], key) for a forward-secret message to
        ``target``, or None if one of us does not have it on."""
        if not self.forward_secrecy:
            return None
        theirs = self._peer_epochs(target)
        if not theirs or not theirs["keys"]:
            return None
        now = _week()
        mine = self._epoch_priv(now)
        if mine is None:
            return None
        keys = theirs["keys"]
        earlier = [w for w in keys if w <= now]
        week = max(earlier) if earlier else min(keys)
        return [now, week], crypto.epoch_message_key(pair, mine, keys[week])

    def _fs_open(self, target: str, pairs: List[bytes], wrapper: dict,
                 blob: bytes, aad: bytes) -> bytes:
        """Decrypt a forward-secret message: with our key for one of its
        weeks and the contact's public key for the other, and the pair key
        (or one from before a key change)."""
        sent, recv = (int(w) for w in wrapper["weeks"])
        theirs = self._peer_epochs(target) or {"keys": {}, "retired": {}}
        for own, other in {(recv, sent), (sent, recv)}:
            pub = theirs["keys"].get(other) or theirs["retired"].get(other)
            priv = self._epoch_priv(own) if pub is not None else None
            for pair in pairs if priv is not None else []:
                try:
                    return crypto.sym_decrypt(
                        crypto.epoch_message_key(pair, priv, pub), blob, aad)
                except crypto.DecryptError:
                    continue
        raise crypto.DecryptError("no week key opens it")

    # The history (PAF-026): a copy of every forward-secret message this
    # user has read or sent, in users/<name>/history/<tag>/, encrypted with
    # a key that is kept in config.enc and never deleted, so that deleting
    # the week keys does not delete the user's own history. <tag> names the
    # chat to no one else.
    def _history_key(self, make: bool) -> Optional[bytes]:
        if "history_key" not in self.config:
            if not make:
                return None
            self.save_config(lambda: self.config.setdefault(
                "history_key", crypto.b64e(crypto.new_symmetric_key())))
        return crypto.b64d(self.config["history_key"])

    def _history_place(self, kind: str, target: str,
                       make: bool) -> Optional[Tuple[str, bytes, bytes]]:
        key = self._history_key(make)
        if key is None:
            return None
        tag = crypto.hkdf(
            key, b"paf-history|" + kind.encode() + b"|" + target.encode()).hex()[:32]
        return (os.path.join(self.shared.history_dir(self.name), tag), key,
                b"paf-history|" + tag.encode() + b"|")

    def _keep(self, kind: str, target: str, fname: str, msg: dict) -> None:
        """Copy a message into the history."""
        directory, key, aad = self._history_place(kind, target, True)
        path = os.path.join(directory, fname)
        if os.path.exists(path):
            return
        _make_dir(self.shared.history_dir(self.name), PRIVATE_DIR_MODE)
        _make_dir(directory, PRIVATE_DIR_MODE)
        blob = crypto.sym_encrypt(key, json.dumps(msg).encode(), aad + fname.encode())
        _atomic_write(path, _wrap("blob", blob), PRIVATE_FILE_MODE)

    def _history_names(self, kind: str, target: str) -> List[str]:
        place = self._history_place(kind, target, False)
        if place is None:
            return []
        try:
            return [f for f in os.listdir(place[0]) if f.endswith(".json")]
        except OSError:
            return []

    def _history_msg(self, kind: str, target: str, fname: str) -> Optional[dict]:
        """A message from the history (which exists: it lists ``fname``)."""
        directory, key, aad = self._history_place(kind, target, True)
        try:
            with open(os.path.join(directory, fname), "rb") as fh:
                wrapper = json.loads(fh.read())
            msg = json.loads(crypto.sym_decrypt(
                key, crypto.b64d(wrapper["blob"]), aad + fname.encode()))
        except (OSError, ValueError, KeyError, TypeError, AttributeError,
                crypto.DecryptError):
            return None
        return msg if isinstance(msg, dict) and "text" in msg else None

    def _keep_history(self) -> None:
        """Read every chat, which copies its forward-secret messages into
        the history, before week keys are deleted."""
        for target in sorted(self.config["contacts"]):
            try:
                self.load_messages("dm", target, self.list_message_files("dm", target))
            except StoreError:
                continue

    # --------------------------------------------------------- peer keys
    def _identity_pub(self, name: str) -> bytes:
        """A user's current public key, from their identity.json."""
        ident = self.shared.read_identity(name)
        if ident.get("v") != crypto.FORMAT:
            raise _not_upgraded(name)
        try:
            raw = crypto.b64d(ident["pub"])
        except ValueError as exc:
            raise StoreError(f"corrupt identity for {name}") from exc
        if not crypto.is_public_key(raw):
            raise StoreError(f"corrupt identity for {name}")
        return raw

    def _peer_pub(self, name: str, pub_b64: str) -> bytes:
        """The P-256 key to use for a peer we know by ``pub_b64``.

        A 0.x (X25519) key is swapped for the peer's new one once their
        identity.json says it replaced exactly that key. Raises StoreError
        when the peer has not upgraded, or the key is corrupt."""
        try:
            raw = crypto.b64d(pub_b64)
        except ValueError as exc:
            raise StoreError(f"corrupt key stored for {name}") from exc
        if crypto.is_public_key(raw):
            return raw
        if len(raw) != LEGACY_PUB_LEN:
            raise StoreError(f"corrupt key stored for {name}")
        try:
            ident = self.shared.read_identity(name)
        except StoreError:
            raise _not_upgraded(name)
        if ident.get("legacy_pub") != pub_b64:
            raise _not_upgraded(name)
        return self._identity_pub(name)

    def _contact_pub(self, name: str) -> bytes:
        """A contact's P-256 key, upgrading a stored 0.x key when it can."""
        pub_b64 = self.config["contacts"][name]  # _conv_location checked it
        raw = self._peer_pub(name, pub_b64)
        new_b64 = crypto.b64e(raw)
        if new_b64 != pub_b64:
            self.config["contacts"][name] = new_b64
            self.save_config()
        return raw

    def _same_key(self, name: str, a_b64: str, b_b64: str) -> bool:
        """Whether two keys for ``name`` are one key: equal, or a 0.x key
        and the P-256 key ``name``'s identity.json says replaced it."""
        if a_b64 == b_b64:
            return True
        try:
            return self._peer_pub(name, a_b64) == self._peer_pub(name, b_b64)
        except StoreError:
            return False

    def _stored_is(self, name: str, raw: bytes) -> bool:
        """Whether the key stored for contact ``name`` is ``raw``."""
        try:
            return self._peer_pub(name, self.config["contacts"][name]) == raw
        except StoreError:
            return False

    def _known_key_differs(self, name: str, pub_b64: str) -> bool:
        """True when ``name`` is a contact whose stored key is not this one."""
        stored = self.config["contacts"].get(name)
        return stored is not None and not self._same_key(name, stored, pub_b64)

    def _key_changed(self, name: str, pub_b64: str) -> str:
        """Record that ``name`` now has another key, without taking it, and
        return the notice for the user."""
        try:
            new = crypto.b64e(self._peer_pub(name, pub_b64))
        except StoreError:
            new = pub_b64
        if self.config["key_changes"].get(name) != new:
            self.config["key_changes"][name] = new
            self.save_config()
            audit.event("key_changed", self.name, peer=name)
        return f"{name}'s key changed — /verify {name}"

    def _add_contact(self, name: str, pub_b64: str) -> None:
        """Store ``name``'s key. A contact's key is never replaced: the same
        key again changes nothing, and a different one is refused and
        recorded as a key change (StoreError)."""
        try:
            raw = crypto.b64d(pub_b64)
        except ValueError as exc:
            raise StoreError(f"corrupt key from {name}") from exc
        if name in self.config["contacts"]:
            if self._known_key_differs(name, pub_b64):
                raise StoreError(self._key_changed(name, pub_b64))
            return
        if len(raw) == LEGACY_PUB_LEN:
            self.config["legacy_contacts"][name] = pub_b64
        self.config["contacts"][name] = pub_b64

    def _forget(self, name: str) -> None:
        """Drop what we kept about a contact besides their key."""
        self.config["verified"].pop(name, None)
        self.config["key_changes"].pop(name, None)
        self.config["signing"].pop(name, None)
        self.config["sign_sent"].pop(name, None)
        self.config["sign_since"].pop(name, None)
        self.config["signing_seen"].pop(name, None)
        self._hidden_dm.pop(name, None)
        self._moved_dm.discard(name)
        self._ident_seen.pop(name, None)

    # ------------------------------------------------- who sent an invite
    def _is_identity_key(self, name: str, pub_b64) -> bool:
        """Whether ``pub_b64`` is the key ``name``'s identity.json publishes:
        its P-256 key, or a 0.x (X25519) key it lists as replaced
        (``legacy_pub``), or, while ``name`` is still on 0.x, its key."""
        try:
            raw = crypto.b64d(pub_b64)
            ident = self.shared.read_identity(name)
            if ident.get("v") == crypto.FORMAT:
                known = (
                    ident["pub"] if len(raw) != LEGACY_PUB_LEN
                    else ident.get("legacy_pub")
                )
            elif "v" not in ident:
                known = ident["pub"]
            else:
                return False
            return known is not None and crypto.b64d(known) == raw
        except (StoreError, ValueError, TypeError, AttributeError):
            return False

    def _owner_ok(self, path: str, name: str) -> bool:
        """Whether ``path`` is a plain file owned by the Unix account that
        owns ``name``'s identity.json. On a multi-user system no one else
        can make such a file; where everyone shares one account, every file
        passes, and this proves nothing."""
        try:
            st = os.lstat(path)
            owner = os.lstat(self.shared.identity_path(name)).st_uid
        except OSError:
            return False
        return stat.S_ISREG(st.st_mode) and st.st_uid == owner

    def _owner_proves(self, name: str) -> bool:
        """Whether a file's owner can show it is ``name``'s: true when
        ``name``'s identity.json belongs to another account than ours."""
        try:
            return os.lstat(self.shared.identity_path(name)).st_uid != os.getuid()
        except OSError:
            return False

    def _check_claim(self, payload: dict, kind: str, needs_key: bool) -> Optional[str]:
        """Why an invite or reply cannot be from the sender it names, or None:
        no such user, or (``needs_key``) a key that is not theirs."""
        what = WHAT[kind]
        sender = payload.get("from")
        if not isinstance(sender, str) or not SAFE_NAME.match(sender):
            return f"refused a {what} with no valid sender"
        if sender == self.name:
            return f"refused a {what} claiming to be from you"
        if not self.shared.user_exists(sender):
            return f"refused a {what} claiming to be from {sender}: no such user"
        if needs_key and not self._is_identity_key(sender, payload.get("from_pub")):
            return (
                f"refused a {what} claiming to be from {sender}: "
                f"the key in it is not {sender}'s"
            )
        return None

    def _check_sender(
        self, path: str, payload: dict, kind: str, needs_key: bool
    ) -> Optional[str]:
        """:meth:`_check_claim`, and the file's owner (:meth:`_owner_ok`)."""
        refusal = self._check_claim(payload, kind, needs_key)
        if refusal is None and not self._owner_ok(path, payload["from"]):
            sender = payload["from"]
            refusal = (
                f"refused a {WHAT[kind]} claiming to be from {sender}: "
                f"its file belongs to another account than {sender}'s"
            )
        return refusal

    # ------------------------------------------------------ signed replies
    def _known_pub(self, name: str) -> bytes:
        """The key we hold for ``name``: their stored key if they are a
        contact (never one from their identity.json that differs from it),
        else the one their identity.json publishes."""
        if name in self.config["contacts"]:
            return self._contact_pub(name)
        return self._identity_pub(name)

    def _auth_key(
        self, peer_pub: bytes, gid: Optional[str] = None,
        group_key: Optional[bytes] = None,
    ) -> bytes:
        """The key a reply between us and ``peer_pub`` is signed with: from
        our ECDH secret, which only the two of us can compute, and for a
        group removal the group key as well, which only members hold."""
        secret = self._pair(peer_pub)
        if gid is None:
            return crypto.hkdf(secret, b"paf-reply-auth-v1")
        if group_key is None:
            group_key = self._group_key(gid)
        return crypto.hkdf(
            secret + group_key, b"paf-reply-auth-grp-v1|" + gid.encode()
        )

    def _signed(self, payload: dict, peer_pub: bytes, gid: Optional[str] = None) -> dict:
        tag = crypto.mac(self._auth_key(peer_pub, gid), _auth_data(payload))
        return dict(payload, auth=crypto.b64e(tag))

    def _auth_ok(self, payload: dict, kind: str) -> bool:
        """Whether a reply's signature is its sender's. One signed with a
        group key may be signed with any key of the group we hold: a sender
        who has not yet seen the latest key change signs with the one before."""
        try:
            peer = self._known_pub(payload["from"])
            tag = crypto.b64d(payload["auth"])
            if kind not in GROUP_SIGNED:
                keys = [self._auth_key(peer)]
            else:
                gid = payload["group_id"]
                keys = [self._auth_key(peer, gid, k) for k in self._group_keys(gid)]
        except (StoreError, ValueError, TypeError, AttributeError, KeyError):
            return False
        return any(crypto.mac_ok(key, _auth_data(payload), tag) for key in keys)

    def _check_reply(self, path: str, payload: dict, kind: str) -> Optional[str]:
        """Why a reply cannot be acted on, or None (see the module's
        docstring)."""
        refusal = self._check_sender(path, payload, kind, kind == "contact_accept")
        if refusal is not None:
            return refusal
        sender, what = payload["from"], WHAT[kind]
        if "auth" in payload:
            if not self._auth_ok(payload, kind):
                return (
                    f"refused a {what} claiming to be from {sender}: "
                    f"it is not signed with {sender}'s key"
                )
        elif kind in SIGNED and (
            kind in STRICT or not self._owner_proves(sender)
        ):
            return (
                f"ignored an unsigned {what} from {sender}: nothing shows it "
                f"is {sender}'s (phone_a_friend before 2.1 signs none)"
            )
        return None

    def take_notices(self) -> List[str]:
        """Notices :meth:`list_invites` queued (invites it refused), once.
        :meth:`process_replies` returns them too, last."""
        notices, self._notices = self._notices, []
        return notices

    # ----------------------------------------------------- safety numbers
    def check_contact_keys(self) -> List[str]:
        """Compare each contact's stored key with the one their identity.json
        publishes now. A different one is not taken: it is recorded, and the
        user is told once, until they compare safety numbers and accept it
        (:meth:`confirm_key`). A contact whose identity.json is back to the
        stored key is no longer marked. Returns notices."""
        notices = []
        for name in sorted(self.config["contacts"]):
            try:
                st = os.stat(self.shared.identity_path(name))
            except OSError:
                continue
            seen = (st.st_mtime_ns, st.st_size, st.st_ino,
                    self.config["contacts"][name])
            if self._ident_seen.get(name) == seen:
                continue
            self._ident_seen[name] = seen
            try:
                current = self._identity_pub(name)
            except StoreError:
                continue  # still on 0.x, or unreadable: nothing to compare
            if self._stored_is(name, current):
                if self.config["key_changes"].pop(name, None) is not None:
                    self.save_config()
            elif self.config["key_changes"].get(name) != crypto.b64e(current):
                notices.append(self._key_changed(name, crypto.b64e(current)))
        return notices

    def safety_number(self, name: str) -> Tuple[str, str, bool]:
        """(safety number, the key it is for, whether that is a new key the
        contact has not been moved to). The number is the same on both
        sides, once each is the other's contact; comparing it out of band
        shows that each holds the other's real key. For a contact with a key change, it is for the new key in
        their identity.json."""
        if name not in self.config["contacts"]:
            raise StoreError(
                f"{name} is not a contact - send or accept an invite first"
            )
        changed = False
        if name in self.config["key_changes"]:
            their = self._identity_pub(name)
            changed = not self._stored_is(name, their)
        else:
            their = self._contact_pub(name)
        return crypto.safety_number(self.pub, their), crypto.b64e(their), changed

    def is_verified(self, name: str) -> bool:
        """Whether the user compared safety numbers for ``name``'s key."""
        key = self.config["verified"].get(name)
        return (
            key is not None
            and key == self.config["contacts"].get(name)
            and name not in self.config["key_changes"]
        )

    def confirm_key(self, name: str, key_b64: str) -> bool:
        """The user compared the safety number for ``key_b64`` (from
        :meth:`safety_number`) and it matched: mark ``name`` verified, moving
        them to that key if it is a new one. Returns True if they moved; a
        contact with a new key no longer has ours, so it is pushed to them
        again, as an invite."""
        _, current, changed = self.safety_number(name)
        if key_b64 != current:
            raise StoreError(f"{name}'s key changed again — /verify {name}")
        if changed:
            # kept, to read what was written with it (PAF-022)
            olds = self.config.setdefault("prior_contact_keys", {}).setdefault(name, [])
            if self.config["contacts"][name] not in olds:
                olds.append(self.config["contacts"][name])
            self._prior_keys.pop(name, None)
            self.config["contacts"][name] = current
            self.config["signing"].pop(name, None)
            self.config["sign_sent"].pop(name, None)
            self._hidden_dm.pop(name, None)
            self._moved_dm.discard(name)
            self._push_invite(name, crypto.b64d(current))
        self.config["key_changes"].pop(name, None)
        self.config["verified"][name] = current
        self.save_config()
        if changed:
            self.announce_signing_key(name)
        audit.event(
            "key_verified", self.name, peer=name, new_key="yes" if changed else "no"
        )
        return changed

    # ------------------------------------------------------------- invites
    def invite_contact(self, other: str) -> None:
        """Push a chat invite (containing our public key) to another user."""
        if other == self.name:
            raise StoreError("cannot invite yourself")
        if other in self.config["contacts"]:
            raise StoreError(f"{other} is already a contact")
        if any(
            p["type"] == "contact" and p["to"] == other
            for p in self.config["pending"]
        ):
            raise StoreError(f"invite to {other} is already pending")
        self._push_invite(other, self._identity_pub(other))
        self.save_config()
        audit.event("invite_sent", self.name, peer=other, kind="contact")

    def _push_invite(self, other: str, pub: bytes) -> None:
        """Drop a chat invite with our key for ``other``, and remember it."""
        payload = {
            "type": "contact",
            "from": self.name,
            "from_pub": crypto.b64e(self.pub),
            "ts": time.time(),
        }
        self._drop_sealed(self.shared.invites_dir(other), crypto.b64e(pub), payload)
        pending = {"type": "contact", "to": other}
        if pending not in self.config["pending"]:
            self.config["pending"].append(pending)

    def invite_group(self, gid: str, other: str) -> None:
        """Push a group invite (containing the group key) to another user."""
        group = self.config["groups"].get(gid)
        if group is None:
            raise StoreError("you are not a member of that group")
        if other == self.name:
            raise StoreError("cannot invite yourself")
        pub = self._identity_pub(other)
        payload = {
            "type": "group",
            "from": self.name,
            "from_pub": crypto.b64e(self.pub),
            "group_id": gid,
            "group_name": group["name"],
            "group_key": group["key"],
            # PAF-024: the keys the group had before, so its history stays
            # readable, and how many times its key has changed
            "group_old_keys": list(group.get("old_keys", [])),
            "group_epoch": group.get("epoch", 0),
            "ts": time.time(),
        }
        self._drop_sealed(self.shared.invites_dir(other), crypto.b64e(pub), payload)
        self.config["pending"].append({"type": "group", "to": other, "group_id": gid})
        group.get("removed", {}).pop(other, None)
        self.save_config()
        audit.event("invite_sent", self.name, peer=other, kind="group", group=gid)

    def _drop_sealed(self, directory: str, pub_b64: str, payload: dict) -> None:
        _make_dir(directory, DROP_DIR_MODE)
        blob = crypto.seal(crypto.b64d(pub_b64), json.dumps(payload).encode())
        _atomic_write(
            os.path.join(directory, _msg_filename()),
            _wrap("sealed", blob),
            PUBLIC_FILE_MODE,
        )

    def list_invites(self) -> List[Tuple[str, dict]]:
        """Incoming invites we can decrypt and that are from who they say:
        [(filename, payload)]. Anything else is discarded, with a notice
        (:meth:`take_notices`) when it was refused."""
        out = []
        directory = self.shared.invites_dir(self.name)
        try:
            names = sorted(os.listdir(directory))
        except FileNotFoundError:
            return out
        for fname in names:
            if not fname.endswith(".json"):
                continue
            path = os.path.join(directory, fname)
            payload = self._read_sealed(path)
            if payload is None:
                continue
            kind = payload.get("type")
            if kind not in ("contact", "group") or not _well_formed(payload, kind):
                self._discard(path)
                continue
            refusal = self._check_sender(path, payload, kind, needs_key=True)
            if refusal is not None:
                audit.event("refused", self.name, file=fname, reason=refusal)
            elif self._known_key_differs(payload["from"], payload["from_pub"]):
                refusal = self._key_changed(payload["from"], payload["from_pub"])
            if refusal is not None:
                self._notices.append(refusal)
                self._discard(path)
                continue
            if kind == "contact" and payload["from"] in self.config["contacts"]:
                # stale invite from someone who is already a contact
                self._discard(path)
                continue
            if kind == "group" and payload.get("group_id") in self.config["groups"]:
                self._discard(path)
                continue
            out.append((fname, payload))
        return out

    def _read_sealed(self, path: str) -> Optional[dict]:
        """Open an invite or reply: the current format, or one 0.x sealed
        to our old key. Anything else (or undecryptable) is None."""
        try:
            with open(path, "rb") as fh:
                wrapper = json.loads(fh.read())
            version = wrapper.get("v")
            blob = crypto.b64d(wrapper["sealed"])
            if version == crypto.FORMAT:
                plain = self._unseal(blob)
            elif version is None and "legacy_priv" in self.config:
                from . import legacy

                plain = legacy.unseal(self._legacy_priv(), blob)
            else:
                return None
            payload = json.loads(plain)
            return payload if isinstance(payload, dict) else None
        except (
            OSError, ValueError, KeyError, TypeError, AttributeError,
            crypto.DecryptError, crypto.LegacyUnavailable,
        ):
            return None

    @staticmethod
    def _discard(path: str) -> None:
        try:
            os.unlink(path)
        except OSError:
            pass

    def accept_invite(self, fname: str, payload: dict) -> str:
        """Accept an invite; returns a human-readable description."""
        sender = payload["from"]
        if payload["type"] not in ("contact", "group"):
            raise StoreError(f"unknown invite type: {payload['type']}")
        # list_invites checked the file; a payload can come from anywhere
        refusal = self._check_claim(payload, payload["type"], needs_key=True)
        if refusal is not None:
            audit.event("refused", self.name, file=fname, reason=refusal)
            raise StoreError(refusal)
        if self._known_key_differs(sender, payload["from_pub"]):
            raise StoreError(self._key_changed(sender, payload["from_pub"]))
        # where the reply goes: an invite 0.x sealed carries an X25519 key
        reply_pub = self._peer_pub(sender, payload["from_pub"])
        if payload["type"] == "contact":
            self._add_contact(sender, payload["from_pub"])
            desc = f"chat with {sender}"
            reply = {
                "type": "contact_accept",
                "from": self.name,
                "from_pub": crypto.b64e(self.pub),
            }
        else:
            gid = payload["group_id"]
            self.config["groups"][gid] = {
                "name": payload["group_name"],
                "key": payload["group_key"],
            }
            old = _key_list(payload.get("group_old_keys"))
            epoch = payload.get("group_epoch")
            if old:
                self.config["groups"][gid]["old_keys"] = old
            if isinstance(epoch, int) and epoch > 0:
                self.config["groups"][gid]["epoch"] = epoch
            desc = f"group '{payload['group_name']}'"
            reply = {
                "type": "group_accept",
                "from": self.name,
                "group_id": gid,
                "group_name": payload["group_name"],
            }

        self.save_config()
        self._drop_sealed(
            self.shared.replies_dir(sender),
            crypto.b64e(reply_pub),
            self._signed(reply, reply_pub),
        )
        self._discard(os.path.join(self.shared.invites_dir(self.name), fname))
        if payload["type"] == "group":
            self._ensure_member_record(payload["group_id"])
        else:
            self.announce_signing_key(sender)
        audit.event(
            "invite_accepted", self.name, peer=sender, kind=payload["type"],
            group=payload.get("group_id"),
        )
        return desc

    def decline_invite(self, fname: str, payload: dict) -> None:
        reply = {
            "type": f"{payload['type']}_decline",
            "from": self.name,
            "group_id": payload.get("group_id"),
        }
        from_pub = payload["from_pub"]
        pub = None
        # no answer to an invite that is not from who it says
        if self._check_claim(payload, payload["type"], needs_key=True) is None:
            try:
                pub = self._peer_pub(payload["from"], from_pub)
            except StoreError:
                pass  # a 0.x sender could not read the reply anyway
        if pub is not None:
            self._drop_sealed(
                self.shared.replies_dir(payload["from"]),
                crypto.b64e(pub),
                self._signed(reply, pub),
            )
        self._discard(os.path.join(self.shared.invites_dir(self.name), fname))
        audit.event(
            "invite_declined", self.name, peer=payload.get("from"),
            kind=payload["type"], group=payload.get("group_id"),
        )

    def remove_contact(self, other: str) -> None:
        """Unfriend: forget the contact's key and ask them to forget ours.

        Message files are left in place — the pair key is derived from the
        two static identity keys, so a future re-invite makes the old
        conversation readable again."""
        pub_b64 = self.config["contacts"].pop(other, None)
        if pub_b64 is None:
            raise StoreError(f"{other} is not a contact")
        self._forget(other)
        self.save_config()
        audit.event("contact_removed", self.name, peer=other)
        try:
            pub = self._peer_pub(other, pub_b64)
        except StoreError:
            return  # a 0.x client could not read the notice anyway
        self._drop_sealed(
            self.shared.replies_dir(other),
            crypto.b64e(pub),
            self._signed({"type": "contact_removed", "from": self.name}, pub),
        )

    def remove_group_member(self, gid: str, other: str) -> str:
        """Remove a user from a group; any member can, mirroring invites.
        Returns what happened, for the user.

        Removing yourself leaves the group, and tells the other members
        (PAF-024) so that one of them changes the key. Removing someone else
        sends them a notice, signed with the group key so only a member can
        send one, and then changes the group key (:meth:`_rotate_group`), so
        that a removed client that keeps the old key cannot read what is
        written next. A member whose account is gone from the directory
        (:meth:`group_departed`) gets no notice, but the key still changes."""
        group = self.config["groups"].get(gid)
        if group is None:
            raise StoreError("you are not a member of that group")
        if other == self.name:
            notice = {"type": "group_left", "from": self.name, "group_id": gid}
            for name in self.group_roster(gid):
                try:
                    pub = self._identity_pub(name)
                except StoreError:
                    continue
                self._drop_sealed(
                    self.shared.replies_dir(name), crypto.b64e(pub),
                    self._signed(notice, pub, gid),
                )
            del self.config["groups"][gid]
            self.save_config()
            audit.event("group_left", self.name, group=gid)
            return f"left group #{group['name']}"
        if not self.shared.user_exists(other) and other in self.group_departed(gid):
            audit.event("group_member_removed", self.name, peer=other, group=gid)
            return (f"removed {other} from #{group['name']} (their account is "
                    "gone, so no notice was sent): " + self._rotate_group(gid, other))
        pub = self._identity_pub(other)
        notice = {
            "type": "group_removed",
            "from": self.name,
            "group_id": gid,
            "group_name": group["name"],
        }
        self._drop_sealed(
            self.shared.replies_dir(other),
            crypto.b64e(pub),
            self._signed(notice, pub, gid),
        )
        audit.event("group_member_removed", self.name, peer=other, group=gid)
        return f"removed {other} from #{group['name']}: " + self._rotate_group(gid, other)

    # ------------------------------------------------- group keys (PAF-024)
    def _group_keys(self, gid: str) -> List[bytes]:
        """Every key of the group we hold, the current one first."""
        keys = [self._group_key(gid)]
        for item in self.config["groups"][gid].get("old_keys", []):
            key = crypto.b64d(item)
            if len(key) == crypto.KEY_LEN and key not in keys:
                keys.append(key)
        return keys

    @staticmethod
    def _member_key(group_key: bytes, gid: str) -> bytes:
        return crypto.hkdf(group_key, b"paf-grp-member-v1|" + gid.encode())

    def _member_files(self, gid: str) -> List[str]:
        directory = self.shared.group_msgs_dir(gid)
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            return []
        return [os.path.join(directory, n) for n in names if n.endswith(".member")]

    def _read_member(
        self, path: str, gid: str, keys: List[bytes], owned: bool = True
    ) -> Tuple[Optional[str], int]:
        """(the name in a member record, the index in ``keys`` of the key it
        opens with), if it opens with one and (when ``owned``) its file
        belongs to that user's account; else (None, -1)."""
        aad = b"paf-grp-member|" + gid.encode()
        try:
            with open(path, "rb") as fh:
                blob = crypto.b64d(json.loads(fh.read())["blob"])
        except (OSError, ValueError, KeyError, TypeError):
            return None, -1
        for index, key in enumerate(keys):
            try:
                record = json.loads(crypto.sym_decrypt(self._member_key(key, gid), blob, aad))
                name = record["name"]
            except (crypto.DecryptError, ValueError, KeyError, TypeError):
                continue
            if isinstance(name, str) and SAFE_NAME.match(name) and (
                    not owned or self._owner_ok(path, name)):
                return name, index
            return None, -1
        return None, -1

    def group_roster(self, gid: str) -> List[str]:
        """The other members of a group, as far as this client can tell:
        everyone with a member record (``groups/<gid>/msgs/*.member``)
        that opens with a key of the group we hold, less anyone removed
        since, unless their record opens with the current key: someone
        removed and then invited again. That is a current key other than
        the one the group had when they were removed, which they kept.
        A member whose paf is older than 2.4 writes no record, so is not
        on it."""
        group = self.config["groups"][gid]
        keys = self._group_keys(gid)
        removed = group.get("removed", {})
        names = set()
        for path in self._member_files(gid):
            name, index = self._read_member(path, gid, keys)
            if name is not None and name != self.name and (
                name not in removed
                or (index == 0 and removed[name] != group["key"])
            ):
                names.add(name)
        return sorted(names)

    def group_departed(self, gid: str) -> List[str]:
        """Members of a group whose account is gone from the directory
        (PAF-040): a member record opens with a key of the group we hold,
        and names a user with no ``identity.json`` who has not been removed.
        They are on no roster, since their record's owner can no longer be
        checked, but they may still hold the key: removing them
        (:meth:`remove_group_member`) changes it. Only a member could have
        written such a record, so one that names someone who never was is
        a member's doing, and removing that name costs only a new key."""
        group = self.config["groups"][gid]
        keys = self._group_keys(gid)
        removed = group.get("removed", {})
        names = set()
        for path in self._member_files(gid):
            name, _ = self._read_member(path, gid, keys, owned=False)
            if (name is not None and name != self.name and name not in removed
                    and not self.shared.user_exists(name)):
                names.add(name)
        return sorted(names)

    def _ensure_member_record(self, gid: str) -> None:
        """Write our member record under the group's current key, once."""
        group = self.config["groups"].get(gid)
        if group is None or (gid, group["key"]) in self._recorded:
            return
        key = self._group_key(gid)
        for path in self._member_files(gid):
            if self._read_member(path, gid, [key])[0] == self.name:
                self._recorded.add((gid, group["key"]))
                return
        record = json.dumps({"name": self.name, "ts": time.time()}).encode()
        blob = crypto.sym_encrypt(
            self._member_key(key, gid), record, b"paf-grp-member|" + gid.encode()
        )
        directory = self.shared.group_msgs_dir(gid)
        try:
            _make_dir(directory, DROP_DIR_MODE)
            _atomic_write(
                os.path.join(directory, secrets.token_hex(8) + ".member"),
                _wrap("blob", blob), PUBLIC_FILE_MODE,
            )
        except OSError:
            return  # a group being removed; nothing to record
        self._recorded.add((gid, group["key"]))

    def _rotation_blocker(self, roster: List[str]) -> Optional[str]:
        """Why the group key cannot change: a member whose paf could not
        take the new one."""
        for name in roster:
            try:
                features = self.shared.read_identity(name).get("features")
            except (StoreError, AttributeError):
                features = None
            if not isinstance(features, list) or "group-rekey" not in features:
                return f"{name}'s paf is older than 2.4 and could not take a new key"
        return None

    def _unlisted_writers(self, gid: str, listed: List[str]) -> List[str]:
        """Registered users who have written in the group but are not in
        ``listed``: members whose paf is older than 2.4, which writes no
        member record, so a new key would cut them off."""
        msgs = self.load_messages("grp", gid, self.list_message_files("grp", gid))
        names = {m.get("from") for m in msgs.values()}
        return sorted(
            n for n in names
            if isinstance(n, str) and SAFE_NAME.match(n) and n not in listed
            and self.shared.user_exists(n)
        )

    def _rotate_group(self, gid: str, gone: Optional[str]) -> str:
        """Give the group a new key, sealed to each member on its roster,
        after ``gone`` was removed or left, or (``gone`` None) because the
        key is a week old and forward secrecy is on. Returns what happened,
        for the user. The key does not change while a member on the roster runs a
        paf that could not take it, or while someone who has written in the
        group is not on the roster: nobody is cut off silently."""
        group = self.config["groups"][gid]
        if gone is not None:
            # who is out, and the key they could hold when they went
            group.setdefault("removed", {}).setdefault(gone, group["key"])
        removed = sorted(group.get("removed", {}))
        roster = [n for n in self.group_roster(gid) if n != gone]
        blocker = self._rotation_blocker(roster)
        unlisted = self._unlisted_writers(gid, roster + removed + [self.name])
        if blocker is None and unlisted:
            blocker = (
                f"{', '.join(unlisted)} wrote in #{group['name']} but "
                f"{'has' if len(unlisted) == 1 else 'have'} no member record "
                "(paf older than 2.4?): once they have run 2.4, or have been "
                "removed, the key can change"
            )
        if blocker is not None:
            group["keyed_at"] = _clock()  # try again in a week, not every log-in
            self.save_config()
            audit.event("group_key_kept", self.name, group=gid, reason=blocker)
            return f"the group key was not changed: {blocker}"
        new = crypto.b64e(crypto.new_symmetric_key())
        epoch = group.get("epoch", 0) + 1
        old_keys = [group["key"]] + [
            k for k in group.get("old_keys", []) if k != group["key"]
        ]
        for name in roster:
            try:
                pub = self._identity_pub(name)
            except StoreError:
                continue
            payload = {
                "type": "group_rekey", "from": self.name, "group_id": gid,
                "group_key": new, "epoch": epoch, "removed": removed,
                "old_keys": old_keys,
            }
            # signed with the key it replaces, which every member holds
            self._drop_sealed(
                self.shared.replies_dir(name), crypto.b64e(pub),
                self._signed(payload, pub, gid),
            )
        group["old_keys"] = old_keys
        group["key"] = new
        group["epoch"] = epoch
        group["keyed_at"] = _clock()
        group.setdefault("retired", {}).setdefault(old_keys[0], _clock())
        self.save_config()
        self._ensure_member_record(gid)
        audit.event(
            "group_rekeyed", self.name, group=gid, epoch=epoch, members=len(roster),
            reason="weekly" if gone is None else None,
        )
        sent = ", ".join(roster) if roster else "nobody else"
        return f"new group key sent to {sent}"

    def _take_rekey(self, payload: dict) -> Tuple[Optional[str], Optional[str]]:
        """Act on a group key change. Returns (notice, refusal)."""
        gid, sender = payload["group_id"], payload["from"]
        group = self.config["groups"][gid]
        what = WHAT["group_rekey"]
        removed = payload.get("removed")
        removed = [n for n in removed if isinstance(n, str)] if isinstance(removed, list) else []
        epoch = payload.get("epoch")
        if sender in group.get("removed", {}) and sender not in self.group_roster(gid):
            return None, (
                f"refused a {what} from {sender}: {sender} is no longer in the group"
            )
        if not _key_list([payload["group_key"]]) or not isinstance(epoch, int) or epoch < 1:
            return None, f"refused a {what} from {sender}: it is malformed"
        if self.name in removed:
            return None, None  # the removal notice says the rest
        new = payload["group_key"]
        known = [group["key"]] + group.get("old_keys", [])
        old_keys = list(group.get("old_keys", []))
        forgotten = set(group.get("forgotten", []))
        for item in _key_list(payload.get("old_keys")) + [new]:
            # a key deleted for forward secrecy is not taken back
            if item not in known and item not in old_keys and _key_hash(item) not in forgotten:
                old_keys.append(item)
        mine = group.get("epoch", 0)

        def rank(item):
            return hashlib.sha256(item.encode()).hexdigest()

        # those it names as removed are out from the key we hold now on
        for name in removed:
            group.setdefault("removed", {}).setdefault(name, group["key"])
        if epoch > mine or (epoch == mine and new != group["key"]
                            and rank(new) < rank(group["key"])):
            # two members who changed the key at once: everyone keeps the
            # same one of the two, and can still read what was sent with both
            if group["key"] not in old_keys:
                old_keys.append(group["key"])
            old_keys = [k for k in old_keys if k != new]
            group["key"], group["epoch"] = new, epoch
            group["keyed_at"] = _clock()
        group["old_keys"] = old_keys
        retired = group.setdefault("retired", {})
        for item in old_keys:
            retired.setdefault(item, _clock())  # replaced from now on
        audit.event("group_key_received", self.name, peer=sender, group=gid, epoch=epoch)
        self._ensure_member_record(gid)
        return f"{sender} changed the key of #{group['name']}", None

    def _take_leave(self, payload: dict) -> str:
        """A member left: note it, and if we come first of those who are
        left, change the key (one member does, not all)."""
        gid, sender = payload["group_id"], payload["from"]
        group = self.config["groups"][gid]
        group.setdefault("removed", {}).setdefault(sender, group["key"])
        audit.event("group_member_left", self.name, peer=sender, group=gid)
        notice = f"{sender} left #{group['name']}"
        if min(self.group_roster(gid) + [self.name]) == self.name:
            notice += ": " + self._rotate_group(gid, sender)
        return notice

    def process_replies(self) -> List[str]:
        """Consume invite replies addressed to us. Returns notices: what
        happened, then anything refused or changed (refusals, key changes,
        and the notices :meth:`list_invites` queued), so that the last one,
        which the TUI's status line keeps, is the one that matters most."""
        notices: List[str] = []
        warnings = self.check_contact_keys()
        directory = self.shared.replies_dir(self.name)
        try:
            names = sorted(os.listdir(directory))
        except FileNotFoundError:
            names = []
        changed = False
        for fname in names:
            if not fname.endswith(".json"):
                continue
            path = os.path.join(directory, fname)
            payload = self._read_sealed(path)
            if payload is None:
                continue
            kind = payload.get("type")
            relevant = (
                kind in REPLIES
                and _well_formed(payload, kind)
                and self._concerns_us(payload, kind)
            )
            refusal = self._check_reply(path, payload, kind) if relevant else None
            self._discard(path)
            if not relevant:
                continue  # unknown, malformed, or about nothing of ours
            sender = payload["from"]
            if refusal is None and kind == "contact_accept" and not self._has_pending(
                "contact", sender
            ):
                refusal = (
                    f"ignored a chat acceptance from {sender}: "
                    f"you did not invite {sender}"
                )
            if refusal is not None:
                audit.event("refused", self.name, file=fname, reason=refusal)
                warnings.append(refusal)
                continue
            changed = True
            if kind == "contact_accept":
                self._clear_pending("contact", sender)
                if self._known_key_differs(sender, payload["from_pub"]):
                    warnings.append(self._key_changed(sender, payload["from_pub"]))
                else:
                    self._add_contact(sender, payload["from_pub"])
                    audit.event("reply_accepted", self.name, peer=sender, kind="contact")
                    notices.append(f"{sender} accepted your chat invite")
                    self.announce_signing_key(sender)
            elif kind == "contact_decline":
                self._clear_pending("contact", sender)
                audit.event("reply_declined", self.name, peer=sender, kind="contact")
                notices.append(f"{sender} declined your chat invite")
            elif kind == "group_accept":
                self._clear_pending("group", sender, payload.get("group_id"))
                audit.event(
                    "reply_accepted", self.name, peer=sender, kind="group",
                    group=payload.get("group_id"),
                )
                notices.append(
                    f"{sender} joined group '{payload.get('group_name', '?')}'"
                )
            elif kind == "group_decline":
                self._clear_pending("group", sender, payload.get("group_id"))
                audit.event(
                    "reply_declined", self.name, peer=sender, kind="group",
                    group=payload.get("group_id"),
                )
                notices.append(f"{sender} declined a group invite")
            elif kind == "contact_removed":
                del self.config["contacts"][sender]
                self._forget(sender)
                audit.event("removed_by_peer", self.name, peer=sender)
                notices.append(
                    f"{sender} ended your chat - a new invite can restore it"
                )
            elif kind == "group_rekey":
                notice, refused = self._take_rekey(payload)
                if refused is not None:
                    audit.event("refused", self.name, file=fname, reason=refused)
                    warnings.append(refused)
                elif notice is not None:
                    notices.append(notice)
            elif kind == "group_left":
                notices.append(self._take_leave(payload))
            elif kind == "sign_key":
                refused = self._take_sign_key(payload)
                if refused is not None:
                    audit.event("refused", self.name, file=fname, reason=refused)
                    warnings.append(refused)
            else:  # group_removed
                group = self.config["groups"].pop(payload["group_id"])
                audit.event(
                    "removed_from_group", self.name, peer=sender,
                    group=payload["group_id"],
                )
                notices.append(f"{sender} removed you from group '{group['name']}'")
        if changed:
            self.save_config()
        # a key change can be seen twice in one pass: say it once
        return notices + list(dict.fromkeys(warnings + self.take_notices()))

    def _concerns_us(self, payload: dict, kind: str) -> bool:
        """Whether a reply is about something of ours: an invite we sent, a
        contact we have, a group we are in. One that is not is dropped
        unread, with no notice. An acceptance of an invite we never sent is
        the exception: it is checked, and the notice says so."""
        sender = payload.get("from")
        if kind == "contact_accept":
            return True
        if kind in ("contact_decline", "group_accept", "group_decline"):
            gid = None if kind == "contact_decline" else payload.get("group_id")
            return self._has_pending(kind.split("_")[0], sender, gid)
        if kind in ("contact_removed", "sign_key"):
            return sender in self.config["contacts"]
        # group_removed, group_rekey, group_left
        return payload.get("group_id") in self.config["groups"]

    # ------------------------------------------------------ signing keys
    def announce_signing_key(self, only: Optional[str] = None) -> None:
        """Send our signing key to each contact (or only ``only``) that has
        not had it, as a reply signed under our ECDH secret with them, which
        ties the signing key to the identity key they hold for us, the one
        safety numbers verify (PAF-025). Asks back (``"need"``) a contact
        whose own we lack, if their paf signs messages. A paf before 2.5
        drops the notice unread."""
        mine = crypto.b64e(self.sign_pub)
        sent = False
        for name in sorted(self.config["contacts"]) if only is None else [only]:
            need = name not in self.config["signing"] and self._signs(name)
            if self.config["sign_sent"].get(name) == mine and not need:
                continue
            try:
                pub = self._peer_pub(name, self.config["contacts"][name])
            except StoreError:
                continue  # still on 0.x: it could not read the notice
            notice = {"type": "sign_key", "from": self.name, "sign_pub": mine,
                      "since": self.signs_since, "need": need}
            self._drop_sealed(
                self.shared.replies_dir(name), crypto.b64e(pub),
                self._signed(notice, pub),
            )
            self.config["sign_sent"][name] = mine
            sent = True
        if sent:
            self.save_config()

    def _signs(self, name: str) -> bool:
        """Whether ``name``'s paf signs its messages, by their identity.json."""
        try:
            features = self.shared.read_identity(name).get("features")
        except (StoreError, AttributeError):
            return False
        return isinstance(features, list) and "signed-messages" in features

    def _take_sign_key(self, payload: dict) -> Optional[str]:
        """Pin a contact's signing key from their signed notice; returns a
        refusal, or None. Sends ours back if they asked for it."""
        sender = payload["from"]
        try:
            ok = crypto.is_public_key(crypto.b64d(payload["sign_pub"]))
        except ValueError:
            ok = False
        since = _number(payload.get("since"))
        if not ok or since is None:
            return f"refused a signing key notice from {sender}: the key is not valid"
        self.config["sign_since"][sender] = since
        if self.config["signing"].get(sender) != payload["sign_pub"]:
            self.config["signing"][sender] = payload["sign_pub"]
            audit.event("signing_key_received", self.name, peer=sender)
        if payload.get("need") is True:
            self.config["sign_sent"].pop(sender, None)
            self.announce_signing_key(sender)
        return None

    def _signer(self, name: str) -> Tuple[bytes, float]:
        """(the key ``name``'s messages are checked against, the time from
        which they sign every message): ours; a contact's, from their signed
        notice; otherwise, for someone who is not a contact (or whose notice
        has not come yet), what their identity.json publishes, on trust, as
        their identity key is. StoreError if they have no signing key."""
        if name == self.name:
            return self.sign_pub, self.signs_since
        pinned = self.config["signing"].get(name)
        try:
            if pinned is not None:
                raw = crypto.b64d(pinned)
                since = _number(self.config["sign_since"].get(name))
            else:
                raw, since = self._seen_signer(name)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise StoreError(f"no signing key for {name}") from exc
        if not crypto.is_public_key(raw):
            raise StoreError(f"no signing key for {name}")
        return raw, since or 0.0

    def _seen_signer(self, name: str) -> Tuple[bytes, Optional[float]]:
        """The signing key of someone whose notice we do not hold, from their
        identity.json the first time it shows one, and kept: an
        identity.json that later drops it (rewritten by an older paf) or
        shows another does not move it, unless their identity key changed
        too (they registered again). Raises KeyError, ValueError and the
        like when there is none."""
        ident = self.shared.read_identity(name)
        seen = self.config["signing_seen"].get(name)
        if not isinstance(seen, dict) or seen.get("pub") != ident.get("pub"):
            seen = {"pub": ident["pub"], "sign_pub": ident["sign_pub"],
                    "since": _number(ident.get("signs_since"))}
            if not crypto.is_public_key(crypto.b64d(seen["sign_pub"])):
                raise ValueError("not a signing key")
            # kept with the next save of the config, not written now:
            # reading (a search) writes nothing
            self.config["signing_seen"][name] = seen
        return crypto.b64d(seen["sign_pub"]), _number(seen.get("since"))

    def _has_pending(self, kind: str, to, gid: Optional[str] = None) -> bool:
        """Whether we sent ``to`` an invite of this kind, still unanswered:
        in this session's config, or in the one on disk, which another
        device of ours may have written since we read it."""
        def match(pending):
            return any(
                isinstance(p, dict)
                and p.get("type") == kind
                and p.get("to") == to
                and (kind != "group" or p.get("group_id") == gid)
                for p in pending
            )

        return match(self.config["pending"]) or match(self._pending_on_disk())

    def _pending_on_disk(self) -> list:
        """The pending invites in our config.enc as it is on disk now, or []
        if it cannot be read with this session's key."""
        try:
            with open(self.shared.config_path(self.name), "rb") as fh:
                wrapper = json.loads(fh.read())
            config = json.loads(
                crypto.sym_decrypt(
                    self._cfg_key, crypto.b64d(wrapper["blob"]), b"paf-config"
                )
            )
            return list(config["pending"])
        except (
            OSError, ValueError, KeyError, TypeError, AttributeError,
            crypto.DecryptError,
        ):
            return []

    def _clear_pending(self, kind: str, to: str, gid: Optional[str] = None) -> None:
        self.config["pending"] = [
            p
            for p in self.config["pending"]
            if not (
                p["type"] == kind
                and p["to"] == to
                and (kind != "group" or p.get("group_id") == gid)
            )
        ]

    # -------------------------------------------------------------- groups
    def create_group(self, group_name: str) -> str:
        if not group_name.strip():
            raise StoreError("group name must not be empty")
        gid = crypto.random_bytes(8).hex()
        key = crypto.new_symmetric_key()
        _make_dir(self.shared.group_dir(gid), USER_DIR_MODE)
        _make_dir(self.shared.group_msgs_dir(gid), DROP_DIR_MODE)
        self.config["groups"][gid] = {
            "name": group_name.strip(),
            "key": crypto.b64e(key),
            "keyed_at": _clock(),
        }
        self._write_group_meta(
            gid, {"id": gid, "owner": self.name, "created": time.time()},
            group_name.strip(),
        )
        self.save_config()
        self._ensure_member_record(gid)
        audit.event("group_created", self.name, group=gid)
        return gid

    # meta.json: the group's owner, when it was made, and (once deleted) when
    # it was deleted, in the clear; its name encrypted with a key derived from
    # the group key, so a listing of the shared directory does not show it.
    def _group_meta_key(self, gid: str) -> bytes:
        return crypto.hkdf(self._group_key(gid), b"paf-grp-meta-v2|" + gid.encode())

    def _write_group_meta(self, gid: str, meta: dict, name: str) -> None:
        meta = {k: v for k, v in meta.items() if k != "name"}
        meta["v"] = crypto.FORMAT
        meta["name_blob"] = crypto.b64e(
            crypto.sym_encrypt(
                self._group_meta_key(gid), name.encode(), b"paf-grp-meta|" + gid.encode()
            )
        )
        _atomic_write(
            os.path.join(self.shared.group_dir(gid), "meta.json"),
            json.dumps(meta, indent=2).encode(),
            PUBLIC_FILE_MODE,
        )

    def group_meta(self, gid: str) -> Optional[dict]:
        """The group's meta.json with its name decrypted into ``"name"``,
        or None when the group is gone or its meta cannot be read. A meta
        written before names were encrypted has its name in the clear."""
        try:
            meta = self.shared.read_group_meta(gid)
        except StoreError:
            return None
        if not isinstance(meta, dict):
            return None
        if "name_blob" in meta:
            # the owner writes it with the key it holds; after a key change
            # by someone else, that can be one of the group's older keys
            try:
                blob = crypto.b64d(meta["name_blob"])
                keys = self._group_keys(gid)
            except (StoreError, ValueError, TypeError, AttributeError):
                return None
            for key in keys:
                try:
                    meta["name"] = crypto.sym_decrypt(
                        crypto.hkdf(key, b"paf-grp-meta-v2|" + gid.encode()),
                        blob, b"paf-grp-meta|" + gid.encode(),
                    ).decode()
                    break
                except (crypto.DecryptError, ValueError):
                    continue
            else:
                return None
        if not isinstance(meta.get("name"), str):
            return None
        return meta

    def _owned_meta(self, gid: str, verb: str) -> dict:
        if gid not in self.config["groups"]:
            raise StoreError("you are not a member of that group")
        meta = self.group_meta(gid)
        if meta is None:
            raise StoreError("that group's metadata cannot be read")
        if meta.get("owner") != self.name:
            raise StoreError(
                f"only the group's owner, {meta.get('owner', '?')}, can {verb} it"
            )
        if meta.get("deleted_at") is not None:
            raise StoreError("that group has been deleted")
        return meta

    def rename_group(self, gid: str, new_name: str) -> None:
        """Rename a group (its owner only); members see it on their next poll."""
        new_name = new_name.strip()
        if not new_name:
            raise StoreError("group name must not be empty")
        meta = self._owned_meta(gid, "rename")
        self._write_group_meta(gid, meta, new_name)
        self.config["groups"][gid]["name"] = new_name
        self.save_config()
        audit.event("group_renamed", self.name, group=gid)

    def delete_group(self, gid: str) -> float:
        """Delete a group (its owner only). It stays readable, and read-only,
        for GROUP_GRACE; returns the time after which it is removed."""
        meta = self._owned_meta(gid, "delete")
        meta["deleted_at"] = time.time()
        self._write_group_meta(gid, meta, meta["name"])
        self.config["groups"][gid]["deleted_at"] = meta["deleted_at"]
        self.save_config()
        audit.event("group_deleted", self.name, group=gid)
        return meta["deleted_at"] + GROUP_GRACE

    def group_deleted_until(self, gid: str) -> Optional[float]:
        """When a deleted group goes away, or None if it is not deleted."""
        deleted = self.config["groups"].get(gid, {}).get("deleted_at")
        return None if deleted is None else deleted + GROUP_GRACE

    def sync_groups(self) -> List[str]:
        """Bring every group up to date with its meta.json: renames,
        deletions, and removal once a deleted group's grace period is over.
        Returns notices for the user."""
        notices = []
        changed = False
        now = time.time()
        for gid in list(self.config["groups"]):
            group = self.config["groups"][gid]
            meta = self.group_meta(gid)
            if meta is None:
                if not os.path.isdir(self.shared.group_dir(gid)):
                    del self.config["groups"][gid]
                    notices.append(f"group #{group['name']} is gone")
                    changed = True
                continue
            if meta["name"] != group["name"]:
                notices.append(f"#{group['name']} is now #{meta['name']}")
                group["name"] = meta["name"]
                changed = True
            if "name_blob" not in meta and meta.get("owner") == self.name:
                self._write_group_meta(gid, meta, meta["name"])  # encrypt it
            if meta.get("deleted_at") is None:
                self._ensure_member_record(gid)
            deleted = meta.get("deleted_at")
            if isinstance(deleted, (int, float)) and group.get("deleted_at") != deleted:
                group["deleted_at"] = deleted
                notices.append(
                    f"#{group['name']} was deleted - readable until "
                    + time.strftime("%Y-%m-%d %H:%M", time.localtime(deleted + GROUP_GRACE))
                )
                changed = True
            if isinstance(deleted, (int, float)) and now >= deleted + GROUP_GRACE:
                del self.config["groups"][gid]
                self.cleanup_group(gid)
                notices.append(f"deleted group #{group['name']} removed")
                changed = True
        if changed:
            self.save_config()
        mono = time.monotonic()
        if self._swept_at is None or mono - self._swept_at >= SWEEP_EVERY:
            self._swept_at = mono
            self.sweep_groups(now)
        return notices

    def cleanup_group(self, gid: str) -> bool:
        """Remove a group's directory: rename it aside, so a client in the
        middle of reading sees it gone at once, then delete it. Two clients
        doing this at once are harmless: one rename wins, and the other
        finds nothing to do. What this client may not delete stays for the
        group's owner (:meth:`sweep_groups`). Returns True if this client
        moved it."""
        aside = os.path.join(
            self.shared.root, "groups", f".deleted-{gid}-{secrets.token_hex(4)}"
        )
        try:
            fd = os.open(self.shared.group_dir(gid), _DIR_FLAGS)
        except OSError:
            return False  # gone already, or not a directory
        try:
            if not _try(os.rename, self.shared.group_dir(gid), aside):
                return False  # gone since, or not ours to move
            _empty_dir(fd)
        finally:
            os.close(fd)
        _try(os.rmdir, aside)
        return True

    def sweep_groups(self, now: float) -> None:
        """Remove what is left of deleted groups that another client moved
        aside (:meth:`cleanup_group`) and could not delete, or was stopped
        while deleting. Only a directory named as that names it, that is a
        real directory and this user's own: the group's owner, who alone can
        delete all of it. And only once its meta.json says the group was
        deleted and its grace period is over, or is gone with the rest: a
        live group that someone renamed to look like one is left alone."""
        groups = os.path.join(self.shared.root, "groups")
        try:
            names = os.listdir(groups)
        except OSError:
            return
        for name in names:
            if not ASIDE.fullmatch(name):
                continue
            path = os.path.join(groups, name)
            try:
                fd = os.open(path, _DIR_FLAGS)
            except OSError:
                continue  # gone, a symlink, or not ours to look into
            try:
                if os.fstat(fd).st_uid != os.getuid() or not _expired(fd, now):
                    continue
                _empty_dir(fd)
            finally:
                os.close(fd)
            _try(os.rmdir, path)  # an empty directory, or nothing

    def group_by_name(self, name: str) -> Optional[str]:
        for gid, g in self.config["groups"].items():
            if g["name"] == name or gid == name:
                return gid
        return None

    # ------------------------------------------------------------ messages
    def _conv_location(self, kind: str, target: str) -> Tuple[str, bytes]:
        """Resolve (directory, aad) for a conversation we belong to."""
        if kind == "dm":
            if target not in self.config["contacts"]:
                raise StoreError(
                    f"no key exchanged with {target} - send or accept an invite first"
                )
            directory, legacy = self._dm_dirs(target)
            # the AAD keeps naming the pair, so files decrypt in either place
            aad = os.path.basename(self.shared.dm_dir(self.name, target)).encode()
            return directory, b"paf-dm|" + aad
        if kind == "grp":
            if target not in self.config["groups"]:
                raise StoreError("no key for that group - accept an invite first")
            return self.shared.group_msgs_dir(target), b"paf-grp|" + target.encode()
        raise StoreError(f"bad conversation kind: {kind}")

    # DM directories are named dm/<32 hex characters> derived from the pair
    # key, which only the two parties can compute, so a listing does not
    # show who talks to whom (PAF-008). Until a contact has a P-256 key the
    # directory keeps its old name, dm/<a>__<b>.
    def _dm_dirs(self, target: str) -> Tuple[str, Optional[str]]:
        """(directory to write, old-named directory to read too, or None)."""
        legacy = self.shared.dm_dir(self.name, target)
        hidden = self._hidden_dm.get(target)
        if hidden is None:
            try:
                key = self._pair(self._contact_pub(target))
            except StoreError:
                return legacy, None
            hidden = self._hidden_dm[target] = self._dm_dir_of(key)
        return hidden, legacy

    def _dm_dir_of(self, key: bytes) -> str:
        return os.path.join(
            self.shared.root, "dm", crypto.hkdf(key, b"paf-dm-dir-v2").hex()[:32])

    def dm_directory(self, target: str) -> str:
        """Where new direct messages with ``target`` go."""
        return self._conv_location("dm", target)[0]

    def _message_dirs(self, kind: str, target: str) -> List[str]:
        directory, _ = self._conv_location(kind, target)
        if kind != "dm":
            return [directory]
        hidden, legacy = self._dm_dirs(target)
        prior = [self._dm_dir_of(k) for k in self._prior_pair_keys(target)]
        if legacy is not None:
            self._move_own_dm_files(target, hidden, legacy)
            return [hidden, legacy] + prior
        return [hidden] + prior

    def _move_own_dm_files(self, target: str, hidden: str, legacy: str) -> None:
        """Move the message files we own from dm/<a>__<b> into the hidden
        directory (the sticky bit lets only a file's owner move it), once a
        session, and remove the old directory when it is empty."""
        if target in self._moved_dm:
            return
        self._moved_dm.add(target)
        try:
            names = os.listdir(legacy)
        except FileNotFoundError:
            return
        _make_dir(hidden, DROP_DIR_MODE)
        uid = os.getuid()
        for fname in names:
            path = os.path.join(legacy, fname)
            try:
                if fname.endswith(".json") and os.lstat(path).st_uid == uid:
                    os.rename(path, os.path.join(hidden, fname))
            except OSError:
                continue  # not ours to move: its sender's client will
        try:
            os.rmdir(legacy)
        except OSError:
            pass  # the peer's files are still there

    def _message_path(self, dirs: List[str], fname: str) -> str:
        for directory in dirs[1:]:
            path = os.path.join(directory, fname)
            if os.path.exists(path):
                return path
        return os.path.join(dirs[0], fname)

    def _group_key(self, gid: str) -> bytes:
        try:
            key = crypto.b64d(self.config["groups"][gid]["key"])
        except ValueError as exc:
            raise StoreError("corrupt key stored for that group") from exc
        if len(key) != crypto.KEY_LEN:
            raise StoreError("corrupt key stored for that group")
        return key

    def _conv(self, kind: str, target: str) -> Tuple[str, bytes, bytes]:
        """Resolve (directory, key, aad) for a conversation's new messages."""
        directory, aad = self._conv_location(kind, target)
        if kind == "dm":
            key = self._pair(self._contact_pub(target))
        else:
            key = crypto.group_message_key(self._group_key(target), target)
        return directory, key, aad

    def _legacy_key(self, kind: str, target: str) -> Optional[bytes]:
        """The key 0.x used for this conversation, or None if there is none
        (or this OpenSSL refuses the 0.x algorithms)."""
        try:
            if kind == "grp":
                return self._group_key(target)
            their = self.config["legacy_contacts"].get(target)
            if their is None or "legacy_priv" not in self.config:
                return None
            from . import legacy

            return legacy.pair_key(self._legacy_priv(), crypto.b64d(their))
        except (StoreError, ValueError, crypto.LegacyUnavailable):
            return None

    def send_message(self, kind: str, target: str, text: str) -> dict:
        """Encrypt, sign and write a message. A direct message to a contact
        whose key changed is refused until the user compares safety numbers
        and accepts the new key (PAF-039): it would go to the old key, which
        after a compromise is the attacker's."""
        if kind == "dm" and target in self.config["contacts"]:
            self.check_contact_keys()
            if target in self.config["key_changes"]:
                audit.event("send_refused", self.name, peer=target)
                raise StoreError(
                    f"not sent: {target}'s key changed, and paf would still "
                    f"use the old one - compare safety numbers first "
                    f"(/verify {target}, or paf verify {target})"
                )
        directory, key, aad = self._conv(kind, target)
        if kind == "grp" and self.group_deleted_until(target) is not None:
            raise StoreError("that group has been deleted - it is read-only")
        _make_dir(directory, DROP_DIR_MODE)
        fname = _msg_filename()
        msg = {"from": self.name, "ts": time.time(), "text": text}
        sig = crypto.sign(self.sign_priv, _message_sig_data(aad, fname, msg))
        msg["sig"] = crypto.b64e(sig)
        fs = self._fs_send(target, key) if kind == "dm" else None
        if fs is None:
            data = _wrap("blob", crypto.sym_encrypt(key, json.dumps(msg).encode(), aad))
        else:
            weeks, fs_key = fs
            # our copy first: once our week key is gone, it is the only one
            self._keep("dm", target, fname, msg)
            data = json.dumps({"v": FS_FORMAT, "weeks": weeks, "blob": crypto.b64e(
                crypto.sym_encrypt(fs_key, json.dumps(msg).encode(), aad))}).encode()
        _atomic_write(os.path.join(directory, fname), data, PUBLIC_FILE_MODE)
        return dict(msg, auth="signed")

    def list_message_files(self, kind: str, target: str) -> List[str]:
        names = set(self._history_names(kind, target))
        for directory in self._message_dirs(kind, target):
            try:
                names.update(f for f in os.listdir(directory) if f.endswith(".json"))
            except FileNotFoundError:
                continue
        return sorted(names)

    def load_messages(
        self, kind: str, target: str, filenames: List[str]
    ) -> Dict[str, dict]:
        """Decrypt the given message files; undecryptable files are skipped.

        Each message's signature is checked (:meth:`_vet_message`): a
        message gets ``"auth"``, which is ``"signed"``, ``"unsigned"`` or
        ``"refused"``; a refused one is replaced by a notice with no
        ``"from"``, so it is never shown as its claimed sender's.

        A message 0.x wrote is read with the 0.x key; if it is one of ours
        and the conversation has a current key, it is re-encrypted in place
        (only its owner may replace a file in the sticky directory)."""
        _, aad = self._conv_location(kind, target)
        dirs = self._message_dirs(kind, target)
        try:
            key: Optional[bytes] = self._conv(kind, target)[1]
        except StoreError:
            key = None  # e.g. a contact who has not upgraded yet
        keys = [key] if key is not None else []
        if kind == "dm" and key is not None:
            keys += self._prior_pair_keys(target)  # from before a key change
        if kind == "grp" and key is not None:
            # PAF-024: what was sent before a key change opens with an old key
            keys = [crypto.group_message_key(k, target) for k in self._group_keys(target)]
        legacy_key = None
        pubs: Dict[str, Optional[bytes]] = {}
        out: Dict[str, dict] = {}
        kept_names = set(self._history_names(kind, target))
        for fname in filenames:
            kept = self._history_msg(kind, target, fname) if fname in kept_names else None
            if kept is not None:
                out[fname] = self._vet_message(kind, target, aad, fname, kept, pubs)
                continue
            path = self._message_path(dirs, fname)
            try:
                with open(path, "rb") as fh:
                    wrapper = json.loads(fh.read())
                version = wrapper.get("v")
                blob = crypto.b64d(wrapper["blob"])
                if version == crypto.FORMAT and keys:
                    plain = _open_any(keys, blob, aad)
                elif version == FS_FORMAT and kind == "dm" and key is not None:
                    plain = self._fs_open(target, keys, wrapper, blob, aad)
                elif version is None:
                    if legacy_key is None:
                        legacy_key = self._legacy_key(kind, target)
                    if legacy_key is None:
                        continue
                    from . import legacy

                    plain = legacy.sym_decrypt(legacy_key, blob, aad)
                else:
                    continue
                msg = json.loads(plain)
                if isinstance(msg, dict) and "text" in msg:
                    out[fname] = self._vet_message(kind, target, aad, fname, msg, pubs)
                    if version == FS_FORMAT and out[fname]["auth"] == "signed":
                        self._keep("dm", target, fname, msg)
                    if (
                        version is None
                        and key is not None
                        and msg.get("from") == self.name
                    ):
                        self._reencrypt(path, key, plain, aad)
            except (
                OSError, ValueError, KeyError, TypeError, AttributeError,
                crypto.DecryptError, crypto.LegacyUnavailable,
            ):
                continue
        return out

    def _vet_message(
        self, kind: str, target: str, aad: bytes, fname: str, msg: dict,
        pubs: Dict[str, Optional[Tuple[bytes, float]]],
    ) -> dict:
        """A decrypted message as it is to be shown (PAF-025).

        One whose signature is not its claimed sender's, by the signing key
        we hold for them (:meth:`_signer`), is refused: it comes back as a
        notice with no sender, and the refusal is logged once. So is one
        with no signature dated after its sender began signing every
        message. One with no signature from before then, or from someone
        whose paf does not sign (older than 2.5), is marked ``"unsigned"``.
        ``pubs`` caches each sender's key for one call."""
        sender = msg.get("from")
        named = isinstance(sender, str) and bool(SAFE_NAME.match(sender))
        ts = _number(msg.get("ts"))
        if ts is None:
            ts = _ts_of(fname)
        if named and sender not in pubs:
            try:
                pubs[sender] = self._signer(sender)
            except StoreError:
                pubs[sender] = None
        signer = pubs.get(sender) if named else None
        reason = None
        if "sig" not in msg:
            if signer is None or ts < signer[1]:
                return dict(msg, auth="unsigned")
            since = time.strftime("%Y-%m-%d", time.localtime(signer[1]))
            reason = (
                f"it is not signed, and {sender} has signed every message "
                f"since {since}"
            )
        elif not named:
            reason = "it names no sender"
        elif kind == "dm" and sender not in (self.name, target):
            reason = "the sender is not in this chat"
        else:
            pub = None if signer is None else signer[0]
            try:
                good = pub is not None and crypto.verify(
                    pub, _message_sig_data(aad, fname, msg), crypto.b64d(msg["sig"])
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                good = False
            if pub is None:
                reason = f"there is no signing key for {sender}"
            elif not good:
                reason = f"it is not signed by {sender}'s signing key"
        if reason is None:
            return dict(msg, auth="signed")
        if (target, fname) not in self._refused_msgs:
            self._refused_msgs.add((target, fname))
            where = {"group": target} if kind == "grp" else {"chat": target}
            audit.event(
                "message_refused", self.name, peer=sender if named else None,
                file=fname, reason=reason, **where,
            )
        claimed = sender if named else "someone"
        return {
            "ts": ts, "auth": "refused",
            "text": f"[refused a message claiming to be from {claimed}: {reason}]",
        }

    @staticmethod
    def _reencrypt(path: str, key: bytes, plain: bytes, aad: bytes) -> None:
        blob = crypto.sym_encrypt(key, plain, aad)
        try:
            _atomic_write(path, _wrap("blob", blob), PUBLIC_FILE_MODE)
        except OSError:
            pass  # not our file after all; it stays as it was

    def migrate(self) -> List[Tuple[str, int]]:
        """Re-encrypt every 0.x message of ours that can be, now.

        Returns (conversation, files still in the 0.x format) for each
        conversation that has any left: messages from a contact who has not
        upgraded yet, or anything this OpenSSL cannot read."""
        left = []
        convs = [("dm", c, c) for c in sorted(self.config["contacts"])] + [
            ("grp", gid, "#" + g["name"])
            for gid, g in sorted(self.config["groups"].items())
        ]
        for kind, target, label in convs:
            dirs = self._message_dirs(kind, target)
            files = self.list_message_files(kind, target)
            self.load_messages(kind, target, files)
            remaining = 0
            for fname in files:
                try:
                    with open(self._message_path(dirs, fname), "rb") as fh:
                        wrapper = json.loads(fh.read())
                    remaining += isinstance(wrapper, dict) and "v" not in wrapper
                except (OSError, ValueError):
                    continue
            if remaining:
                left.append((label, remaining))
        return left

    # -------------------------------------------------------------- beacons
    # One small file per user and device, beacons/<name>.<device>.json. Its
    # mtime is the user's presence. Inside, one entry per conversation,
    # encrypted with a key derived from that conversation's key and filed
    # under a tag derived from it too, so only people in the conversation
    # can tell which conversation an entry is for or read it: the user's
    # read marker there, and when they last typed in it.

    @property
    def device(self) -> str:
        """This machine, as an opaque 8-character id (not its hostname)."""
        return hashlib.sha256(socket.gethostname().encode()).hexdigest()[:8]

    @property
    def shares_presence(self) -> bool:
        return self.config.get("share_presence", True)

    def set_share_presence(self, on: bool) -> None:
        """Turn beacons on or off. Off removes this user's beacon files."""
        self.config["share_presence"] = bool(on)
        self.save_config()
        if not on:
            prefix = self.name + "."
            try:
                names = os.listdir(self.shared.beacons_dir())
            except FileNotFoundError:
                names = []
            for fname in names:
                if fname.startswith(prefix) and fname.endswith(".json"):
                    self._discard(os.path.join(self.shared.beacons_dir(), fname))

    def _beacon_keys(self, kind: str, target: str, user: str) -> Tuple[str, bytes]:
        """(tag, key) of ``user``'s beacon entry for a conversation."""
        root = self._conv(kind, target)[1]
        tag = crypto.hkdf(root, b"paf-beacon-tag-v2|" + user.encode())[:16].hex()
        key = crypto.hkdf(root, b"paf-beacon-v2|" + user.encode())
        return tag, key

    def conversations(self) -> List[Tuple[str, str]]:
        """Every conversation we are in: ("dm", contact) and ("grp", gid)."""
        return [("dm", c) for c in sorted(self.config["contacts"])] + [
            ("grp", g) for g in sorted(self.config["groups"])
        ]

    def write_beacon(
        self, typing: Optional[Tuple[str, str]] = None, now: Optional[float] = None
    ) -> bool:
        """Write this device's beacon; False (writing nothing) when presence
        sharing is off. ``typing`` is the conversation being typed in."""
        if not self.shares_presence:
            return False
        now = time.time() if now is None else now
        entries = {}
        for kind, target in self.conversations():
            try:
                tag, key = self._beacon_keys(kind, target, self.name)
            except StoreError:
                continue  # e.g. a contact still on 0.x
            state = {
                "read": self.config["last_read"].get(self.conv_key(kind, target), 0.0)
            }
            if typing == (kind, target):
                state["typing_at"] = now
            entries[tag] = crypto.b64e(
                crypto.sym_encrypt(
                    key, json.dumps(state).encode(), b"paf-beacon|" + tag.encode()
                )
            )
        _make_dir(self.shared.beacons_dir(), DROP_DIR_MODE)
        body = {"v": crypto.FORMAT, "entries": entries}
        _atomic_write(
            os.path.join(self.shared.beacons_dir(), f"{self.name}.{self.device}.json"),
            json.dumps(body).encode(),
            PUBLIC_FILE_MODE,
        )
        return True

    def read_beacons(
        self, cache: Dict[str, tuple], now: Optional[float] = None
    ) -> Dict[str, dict]:
        """Everyone else's beacons, as {user: {"mtime": newest, "convs":
        {conv_key: {"read": t, "typing_at": t}}}}.

        One listdir and a stat per file; a file is read only when its mtime
        differs from the one in ``cache`` (which this updates), so a tick in
        which nothing changed reads nothing. A beacon that told us nothing
        last time, from someone not a contact, is one we share no
        conversation with: it is not looked at again for
        :data:`RECHECK_EVERY` seconds, or until our conversations change,
        so a tick costs a stat per contact and fellow group member, not per
        user in the directory (PAF-041)."""
        now = time.time() if now is None else now
        ours = repr(self.conversations())
        directory = self.shared.beacons_dir()
        try:
            names = os.listdir(directory)
        except FileNotFoundError:
            names = []
        seen = set()
        for fname in names:
            parts = fname.rsplit(".", 2)
            if len(parts) != 3 or parts[2] != "json" or parts[0] == self.name:
                continue
            entry = cache.get(fname)
            unrelated = (entry is not None and not entry[1] and entry[3] == ours
                         and parts[0] not in self.config["contacts"]
                         and 0 <= now - entry[2] < RECHECK_EVERY)
            if unrelated or self._look_at_beacon(
                    cache, os.path.join(directory, fname), fname, entry, now, ours):
                seen.add(fname)
        for fname in set(cache) - seen:
            del cache[fname]
        out: Dict[str, dict] = {}
        for fname, (mtime, convs, _, _) in cache.items():
            user = fname.rsplit(".", 2)[0]
            entry = out.setdefault(user, {"mtime": 0.0, "convs": {}})
            entry["mtime"] = max(entry["mtime"], mtime)
            for conv, state in convs.items():
                merged = entry["convs"].setdefault(conv, {})
                for field in ("read", "typing_at"):
                    if field in state:
                        merged[field] = max(merged.get(field, 0.0), state[field])
        return out

    def _look_at_beacon(
        self, cache: Dict[str, tuple], path: str, fname: str,
        entry: Optional[tuple], now: float, ours: str
    ) -> bool:
        """Stat one beacon, and read it if it changed, into ``cache``; False
        if it is gone."""
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            return False
        if entry is not None and entry[0] == mtime and entry[3] == ours:
            cache[fname] = (mtime, entry[1], now, ours)
        else:
            user = fname.rsplit(".", 2)[0]
            cache[fname] = (mtime, self._decode_beacon(user, path), now, ours)
        return True

    def _decode_beacon(self, user: str, path: str) -> dict:
        try:
            with open(path, "rb") as fh:
                body = json.loads(fh.read())
            if body.get("v") != crypto.FORMAT:
                return {}
            entries = body["entries"]
        except (OSError, ValueError, KeyError, AttributeError):
            return {}
        convs = {}
        for kind, target in self.conversations():
            if kind == "dm" and target != user:
                continue
            try:
                tag, key = self._beacon_keys(kind, target, user)
                if tag not in entries:
                    continue
                state = json.loads(
                    crypto.sym_decrypt(
                        key, crypto.b64d(entries[tag]), b"paf-beacon|" + tag.encode()
                    )
                )
                convs[self.conv_key(kind, target)] = {
                    k: float(state[k]) for k in ("read", "typing_at") if k in state
                }
            except (StoreError, ValueError, TypeError, AttributeError,
                    crypto.DecryptError):
                continue
        return convs

    @staticmethod
    def presence(beacon: Optional[dict], now: Optional[float] = None) -> str:
        """"active", "idle" or "away" from a read_beacons() entry."""
        if not beacon:
            return "away"
        age = (time.time() if now is None else now) - beacon["mtime"]
        if age < PRESENCE_ACTIVE:
            return "active"
        if age < PRESENCE_IDLE:
            return "idle"
        return "away"

    # --------------------------------------------------------------- search
    @staticmethod
    def matches(text: str, terms: List[str]) -> bool:
        """True when ``text`` contains every term, ignoring case. No terms
        match nothing."""
        folded = text.casefold()
        return bool(terms) and all(term.casefold() in folded for term in terms)

    def search_conversation(
        self,
        kind: str,
        target: str,
        terms: List[str],
        cache: Optional[Dict[str, Dict[str, dict]]] = None,
    ) -> List[Tuple[str, dict]]:
        """[(filename, message)] in one conversation containing every term,
        newest first. ``cache`` (conv key -> {filename: message}, the TUI's
        own) is filled as messages are decrypted, so a second search
        decrypts nothing. The plaintext stays in memory: nothing is
        written."""
        cache = {} if cache is None else cache
        seen = cache.setdefault(self.conv_key(kind, target), {})
        try:
            files = self.list_message_files(kind, target)
            new = [f for f in files if f not in seen]
            if new:
                seen.update(self.load_messages(kind, target, new))
        except StoreError:
            return []
        hits = [
            (fname, msg) for fname, msg in seen.items()
            if isinstance(msg.get("text"), str) and self.matches(msg["text"], terms)
        ]
        return sorted(hits, key=lambda h: h[0], reverse=True)

    def search(
        self, terms: List[str], cache: Optional[Dict[str, Dict[str, dict]]] = None
    ) -> List[Tuple[str, str, List[Tuple[str, dict]]]]:
        """Every conversation with hits, as (kind, target, hits), the one
        with the newest hit first."""
        found = []
        for kind, target in self.conversations():
            hits = self.search_conversation(kind, target, terms, cache)
            if hits:
                found.append((kind, target, hits))
        return sorted(found, key=lambda c: c[2][0][0], reverse=True)

    # ----------------------------------------------------------- read state
    @staticmethod
    def conv_key(kind: str, target: str) -> str:
        return f"{kind}:{target}"

    def unread_count(self, kind: str, target: str) -> int:
        try:
            files = self.list_message_files(kind, target)
        except StoreError:
            return 0
        last = self.config["last_read"].get(self.conv_key(kind, target), 0.0)
        return sum(1 for f in files if _ts_of(f) > last)

    def mark_read(self, kind: str, target: str) -> bool:
        """Advance the read marker to the newest message; True if changed."""
        try:
            files = self.list_message_files(kind, target)
        except StoreError:
            return False
        newest = max((_ts_of(f) for f in files), default=0.0)
        ck = self.conv_key(kind, target)
        if newest > self.config["last_read"].get(ck, 0.0):
            self.config["last_read"][ck] = newest
            self.save_config()
            return True
        return False
