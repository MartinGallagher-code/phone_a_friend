# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Entry point: `python -m phone_a_friend` (or the `paf` script).

By default launches the TUI. A few subcommands are provided for scripting
and testing without a terminal UI.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import time

from . import __copyright__, __version__, audit, crypto
from . import passphrase as passphrase_rules
from .card import Card, CardError
from .store import SharedDir, Session, StoreError, sender_label

VERSION_TEXT = f"""\
phone_a_friend (paf) {__version__}
{__copyright__}
License: GPL-3.0-or-later <https://www.gnu.org/licenses/gpl-3.0.html>
This is free software: you are free to change and redistribute it.
There is no warranty, to the extent permitted by law.
Crypto: {{crypto}}"""

FIPS_WARNING = (
    "warning: {status}: phone_a_friend uses only FIPS-approved algorithms, "
    "but this OpenSSL is not running as a FIPS-validated module "
    "(set PAF_FIPS_WARNING=0 to silence)"
)


FIPS_REFUSAL = (
    "error: {status}: PAF_FIPS_REQUIRED=1, and this OpenSSL is not running "
    "as a FIPS-validated module, so paf will not run"
)


def fips_required() -> bool:
    """True when the site asks paf to refuse to run outside FIPS mode."""
    return os.environ.get("PAF_FIPS_REQUIRED") == "1"


def fips_warning(user=None) -> None:
    """Warn on stderr when OpenSSL is not in FIPS mode; with
    ``PAF_FIPS_REQUIRED=1``, refuse instead (exit status 3)."""
    if crypto.fips_enabled():
        return
    if fips_required():
        audit.event("fips_refused", user, crypto=crypto.fips_status())
        print(FIPS_REFUSAL.format(status=crypto.fips_status()), file=sys.stderr)
        sys.exit(3)
    if os.environ.get("PAF_FIPS_WARNING") == "0":
        return
    print(FIPS_WARNING.format(status=crypto.fips_status()), file=sys.stderr)


#: ANSI background and text colours for each banner colour, on a terminal.
BANNER_ANSI = {
    "green": "42;30", "blue": "44;97", "red": "41;97", "purple": "45;97",
    "orange": "43;30", "yellow": "43;30", "white": "47;30", "cyan": "46;30",
}

#: The banner line printed above a command's output, to print again below
#: it (PAF-034); empty when there is no banner, or none printed yet.
_banner_shown: list = []


def _banner_line(text: str, color: str) -> str:
    """The banner as a line of output: coloured on a terminal (unless
    ``NO_COLOR`` is set and not empty), the bare text otherwise."""
    if color and sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        return f"\x1b[{BANNER_ANSI[color]}m  {text}  \x1b[0m"
    return text


def _shared_dir(args) -> SharedDir:
    path = args.dir or os.environ.get("PAF_DIR")
    if not path:
        print(
            "error: no shared directory given (use --dir or set PAF_DIR)",
            file=sys.stderr,
        )
        sys.exit(2)
    shared = SharedDir(path)
    shared.ensure_root()
    banner, problem = shared.banner()
    if problem:
        print(f"warning: {problem}", file=sys.stderr)
    # the TUI draws its own; a command prints it above and below its output
    if banner and args.command not in (None, "tui") and not _banner_shown:
        _banner_shown.append(_banner_line(*banner))
        print(_banner_shown[0])
    return shared


def _passphrase(args, confirm: bool = False, what: str = "passphrase") -> str:
    if args.passphrase is not None:
        return args.passphrase
    env = os.environ.get("PAF_PASSPHRASE")
    if env:
        return env
    return _new_passphrase(what, confirm)


def _new_passphrase(what: str, confirm: bool = True) -> str:
    """A passphrase from the prompt only, asked twice if ``confirm``."""
    pw = getpass.getpass(f"{what}: ")
    if confirm:
        again = getpass.getpass(f"repeat {what}: ")
        if pw != again:
            print("error: passphrases do not match", file=sys.stderr)
            sys.exit(1)
    return pw


def _checked(passphrase: str, user: str) -> str:
    """``passphrase``, if it meets the rules for a new one (PAF-043)."""
    why = passphrase_rules.problem(passphrase, user)
    if why:
        raise StoreError(why)
    return passphrase


def _pin(token: str) -> str:
    """A card's PIN: ``$PAF_PIN``, else asked for."""
    return os.environ.get("PAF_PIN") or getpass.getpass(f"PIN for {token}: ")


def _login(args, shared: SharedDir, user: str, new_identity: bool = False) -> Session:
    """Log in with the passphrase, or with the smart card that locks the
    account (its recovery passphrase with --recovery). A card that holds
    the identity key stays open, logged in, until paf exits."""
    if Session.card_lock(shared, user) is None or args.recovery:
        what = "recovery passphrase" if args.recovery else "passphrase"
        return Session.login(shared, user, _passphrase(args, what=what),
                             new_identity=new_identity)
    card = Card(_pin)
    session = None
    try:
        session = Session.login(shared, user, None, card=card)
        return session
    finally:
        if session is None or not session.identity_on_card:
            card.close()


def _open_session(args) -> Session:
    shared = _shared_dir(args)
    user = args.user or os.environ.get("PAF_USER") or input("username: ").strip()
    if shared.user_exists(user):
        return _login(args, shared, user)
    answer = input(f"user '{user}' not found - register? [y/N] ")
    if not answer.strip().lower().startswith("y"):
        sys.exit(1)
    return Session.register(shared, user,
                            _checked(_passphrase(args, confirm=True), user))


def _open_session_synced(args) -> Session:
    """Open a session and consume pending invite replies first, so that
    freshly accepted invites are usable immediately."""
    session = _open_session(args)
    for notice in session.process_replies() + session.sync_groups():
        print(f"* {notice}")
    return session


def cmd_tui(args) -> None:
    session = _open_session(args)
    from . import tui  # imported lazily: curses needs a real terminal

    tui.run(session)


def cmd_register(args) -> None:
    shared = _shared_dir(args)
    user = args.user or os.environ.get("PAF_USER")
    if not user:
        raise StoreError("specify --user (or set PAF_USER)")
    Session.register(shared, user, _checked(_passphrase(args, confirm=True), user))
    print(f"registered {user}")


def cmd_invite(args) -> None:
    s = _open_session_synced(args)
    if args.group:
        gid = s.group_by_name(args.group)
        if gid is None:
            raise StoreError(f"unknown group: {args.group}")
        s.invite_group(gid, args.to)
        print(f"group key for '{args.group}' pushed to {args.to}")
    else:
        s.invite_contact(args.to)
        print(f"chat invite (with your public key) pushed to {args.to}")


def cmd_remove(args) -> None:
    s = _open_session_synced(args)
    if args.group:
        gid = s.group_by_name(args.group)
        if gid is None:
            raise StoreError(f"unknown group: {args.group}")
        print(s.remove_group_member(gid, args.to))
    else:
        s.remove_contact(args.to)
        print(f"unfriended {args.to} - a future invite can restore the chat")


def _print_notices(s: Session) -> None:
    """Print what list_invites refused."""
    for notice in s.take_notices():
        print(f"* {notice}")


def cmd_invites(args) -> None:
    s = _open_session_synced(args)
    invites = s.list_invites()
    _print_notices(s)
    if not invites:
        print("no pending invites")
        return
    for fname, payload in invites:
        if payload["type"] == "contact":
            print(f"{fname}: chat invite from {payload['from']}")
        else:
            print(
                f"{fname}: group invite from {payload['from']} "
                f"to '{payload['group_name']}'"
            )


def cmd_accept(args) -> None:
    s = _open_session_synced(args)
    accepted = 0
    invites = s.list_invites()
    _print_notices(s)
    for fname, payload in invites:
        if args.sender in (None, payload["from"]):
            print("accepted:", s.accept_invite(fname, payload))
            accepted += 1
    if not accepted:
        print("nothing to accept")


def cmd_create_group(args) -> None:
    s = _open_session_synced(args)
    gid = s.create_group(args.name)
    print(f"created group '{args.name}' ({gid})")


def _group_arg(s: Session, name: str) -> str:
    gid = s.group_by_name(name)
    if gid is None:
        raise StoreError(f"unknown group: {name}")
    return gid


def cmd_rename_group(args) -> None:
    s = _open_session_synced(args)
    s.rename_group(_group_arg(s, args.group), args.name)
    print(f"renamed '{args.group}' to '{args.name.strip()}'")


def cmd_delete_group(args) -> None:
    s = _open_session_synced(args)
    until = s.delete_group(_group_arg(s, args.group))
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(until))
    print(f"deleted '{args.group}' - readable until {when}")


def cmd_send(args) -> None:
    s = _open_session_synced(args)
    if not args.group and not args.to:
        raise StoreError("specify --to USER or --group GROUP")
    if args.group:
        gid = s.group_by_name(args.group)
        if gid is None:
            raise StoreError(f"unknown group: {args.group}")
        s.send_message("grp", gid, args.text)
    else:
        s.send_message("dm", args.to, args.text)
    print("sent")


def cmd_read(args) -> None:
    s = _open_session_synced(args)
    if not args.group and not args.to:
        raise StoreError("specify --to USER or --group GROUP")
    if args.group:
        gid = s.group_by_name(args.group)
        if gid is None:
            raise StoreError(f"unknown group: {args.group}")
        kind, target = "grp", gid
    else:
        kind, target = "dm", args.to
    files = s.list_message_files(kind, target)
    msgs = s.load_messages(kind, target, files)
    for fname in files:
        m = msgs.get(fname)
        if m:
            print(f"[{sender_label(m)}] {m['text']}")
    s.mark_read(kind, target)


def cmd_migrate(args) -> None:
    s = _open_session_synced(args)
    left = s.migrate()
    if not left:
        print("everything you can read is in the current format")
        return
    for label, count in left:
        print(
            f"{label}: {count} message(s) still in the 0.x format - "
            "theirs, until they run phone_a_friend 1.0, or unreadable here"
        )


def cmd_search(args) -> None:
    terms = " ".join(args.terms).split()
    if not terms:
        raise StoreError("type at least one word to search for")
    s = _open_session_synced(args)
    found = s.search(terms)
    if not found:
        print(f"no messages contain: {' '.join(terms)}")
        return
    for kind, target, hits in found:
        name = target if kind == "dm" else "#" + s.config["groups"][target]["name"]
        print(f"{name}:")
        for _, m in hits:
            stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(m.get("ts", 0)))
            print(f"  {stamp} [{sender_label(m)}] {m['text']}")


def cmd_presence(args) -> None:
    s = _open_session_synced(args)
    if args.state is not None:
        s.set_share_presence(args.state == "on")
        s.write_beacon()
    print(f"sharing presence: {'on' if s.shares_presence else 'off'}")
    beacons = s.read_beacons({})
    for c in sorted(s.config["contacts"]):
        print(f"  {c}: {Session.presence(beacons.get(c))}")


def cmd_verify(args) -> None:
    s = _open_session_synced(args)
    name = args.contact
    number, key, changed = s.safety_number(name)
    groups = number.split()
    if changed:
        print(f"{name}'s key changed: paf still uses the old one.")
        print(f"safety number with {name}'s NEW key:")
    else:
        print(f"safety number with {name}:")
    for i in range(0, len(groups), 4):
        print("  " + " ".join(groups[i:i + 4]))
    if not changed and s.is_verified(name):
        print(f"{name} is verified")
        return
    if changed:
        print(f"{name} has it only if you are their contact: an account just "
              "registered again has none yet.")
    else:
        print(f"{name} has a number for you only if you are their contact.")
    print("Compare every digit with theirs, in person or by phone.")
    question = (
        f"accept {name}'s new key - do the numbers match? [y/N] " if changed
        else f"do the numbers match? mark {name} verified [y/N] "
    )
    try:
        answer = input(question)
    except EOFError:
        answer = ""  # nobody to ask: a script, or input from /dev/null
    if not answer.strip().lower().startswith("y"):
        print(f"{name} is not verified")
        return
    moved = s.confirm_key(name, key)
    if moved:
        print(f"{name}'s new key accepted - verified; "
              f"your key was pushed to {name} as a chat invite")
    else:
        print(f"{name} verified")


def _key_note(s: Session, name: str) -> str:
    if name in s.config["key_changes"]:
        note = f"  key changed: paf verify {name}"
    else:
        note = "  verified" if s.is_verified(name) else ""
    return note + ("  forward secret" if s.forward_secret(name) else "")


def cmd_forward_secrecy(args) -> None:
    s = _open_session_synced(args)
    if args.state is not None:
        s.set_forward_secrecy(args.state == "on")
    print(f"forward secrecy: {'on' if s.forward_secrecy else 'off'}")
    if args.state == "on":
        print("every device you log in from must run paf 2.11 or later: an "
              "older one cannot read forward-secret messages")
    for c in sorted(s.config["contacts"]):
        if s.forward_secret(c):
            print(f"  {c}: forward secret")
        else:
            print(f"  {c}: not forward secret" + (
                "" if not s.forward_secrecy else
                f" ({c} has not turned it on, or runs a paf older than 2.10)"))
    owned = [g["name"] for gid, g in sorted(s.config["groups"].items())
             if (s.group_meta(gid) or {}).get("owner") == s.name]
    if s.forward_secrecy and owned:
        print("groups you own, whose key changes weekly: "
              + ", ".join("#" + n for n in owned))


def cmd_passphrase(args) -> None:
    shared = _shared_dir(args)
    user = args.user or os.environ.get("PAF_USER")
    if not user:
        raise StoreError("specify --user (or set PAF_USER)")
    if Session.card_lock(shared, user) is not None:
        raise StoreError("a smart card locks this account, not a passphrase: "
                         "paf card remove goes back to one")
    s = _login(args, shared, user)
    new = os.environ.get("PAF_NEW_PASSPHRASE") or _new_passphrase("new passphrase")
    s.change_passphrase(_checked(new, user))
    print(f"{user}'s passphrase is changed; log in again on any other device")


def cmd_status(args) -> None:
    s = _open_session_synced(args)
    print(f"user: {s.name}")
    print("contacts:")
    for c in sorted(s.config["contacts"]):
        print(f"  {c}  (unread: {s.unread_count('dm', c)}){_key_note(s, c)}")
    print("groups:")
    for gid, g in s.config["groups"].items():
        print(f"  #{g['name']} [{gid}]  (unread: {s.unread_count('grp', gid)})")
        for name in s.group_departed(gid):
            print(f"    {name}'s account is gone but may still hold the key: "
                  f"paf remove {name} -g {g['name']}")
    if s.config["pending"]:
        print("pending invites sent:")
        for p in s.config["pending"]:
            print(f"  {p['type']} -> {p['to']}")


def _key_line(key) -> str:
    return f"  {key.token}  --key {key.key_id.hex() or '-'}  {key.kind}  {key.label}"


def cmd_card(args) -> None:
    if args.action != "add" and (args.with_recovery or args.without_recovery):
        raise StoreError(f"paf card {args.action} takes no recovery option")
    if args.action not in ("add", "identity") and (args.key or args.token):
        raise StoreError(f"paf card {args.action} takes no options")
    if args.action == "keys":
        card = Card(_pin)
        keys = card.keys()
        if not keys:
            print("no card with a usable RSA or EC key is present")
        for key in keys:
            print(_key_line(key))
        return
    shared = _shared_dir(args)
    user = args.user or os.environ.get("PAF_USER")
    if not user:
        raise StoreError("specify --user (or set PAF_USER)")
    if args.action == "status":
        lock = Session.card_lock(shared, user)
        if lock is None:
            print(f"{user}: unlocked by a passphrase")
            return
        print(f"{user}: locked by the smart card {lock['token']}, "
              f"key {lock['id']} ({lock['label']}, {lock['alg']})")
        print("recovery passphrase: " + ("yes" if lock["recovery"] else "no"))
        ident = lock["identity"]
        print("identity key: " + ("software" if not ident else
              f"on the card {ident['token']}, key {ident['id']} ({ident['label']})"))
        return
    if args.action == "new-identity":
        if not args.recovery:
            raise StoreError("paf --recovery card new-identity: it is for a "
                             "lost card, so it logs in with the recovery passphrase")
        _login(args, shared, user, new_identity=True)
        print(f"{user} has a new identity key: contacts see a key change, and "
              "compare safety numbers with you again")
        return
    if args.action == "identity":
        s = _login(args, shared, user)
        card = Card(_pin)
        key = card.choose(args.key, args.token)
        s.use_card_identity(card, key)
        print(f"{user}'s identity key is now the card's key {key.key_id.hex()} "
              f"({key.label}): contacts see a key change, and compare safety "
              "numbers with you again")
        return
    if args.action == "remove":
        s = _login(args, shared, user)
        s.use_passphrase(_checked(_new_passphrase("new passphrase"), user))
        print(f"{user} is unlocked by a passphrase again")
        return
    if args.with_recovery == args.without_recovery:
        raise StoreError(
            "choose --with-recovery (a passphrase opens the account too, if "
            "the card is lost) or --without-recovery (only the card does)")
    s = _login(args, shared, user)
    card = Card(_pin)
    try:
        key = card.choose(args.key, args.token)
        recovery = (_checked(_new_passphrase("recovery passphrase"), user)
                    if args.with_recovery else None)
        s.use_card(card, key, recovery)
    finally:
        card.close()
    print(f"{user} is now locked by the smart card {key.token}, key "
          f"{key.key_id.hex()} ({key.label})"
          + (", with a recovery passphrase" if recovery else ""))


def build_parser() -> argparse.ArgumentParser:
    """The ``paf`` command line; ``tools/make_man.py`` writes the man page
    from it."""
    parser = argparse.ArgumentParser(
        prog="paf",
        description="phone_a_friend - encrypted chat over a shared directory",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=VERSION_TEXT.format(crypto=crypto.fips_status()),
    )
    parser.add_argument("--dir", "-d", help="shared directory (or $PAF_DIR)")
    parser.add_argument("--user", "-u", help="username (or $PAF_USER)")
    parser.add_argument(
        "--passphrase",
        help="passphrase (or $PAF_PASSPHRASE; prompted if omitted)",
    )
    parser.add_argument(
        "--recovery", action="store_true",
        help="log in with the recovery passphrase, not the smart card",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("tui", help="launch the TUI (default)")
    sub.add_parser("register", help="register a new user")
    p = sub.add_parser("invite", help="invite a user to chat or to a group")
    p.add_argument("to")
    p.add_argument("--group", "-g", help="push this group's key instead")
    p = sub.add_parser(
        "remove", help="unfriend a user, or remove a user from a group"
    )
    p.add_argument("to")
    p.add_argument(
        "--group", "-g", help="remove from this group instead (yourself = leave)"
    )
    p = sub.add_parser(
        "verify",
        help="show a contact's safety number, to compare with theirs, "
        "and mark them verified",
    )
    p.add_argument("contact")
    sub.add_parser("invites", help="list incoming invites")
    p = sub.add_parser("accept", help="accept pending invites")
    p.add_argument("--from", dest="sender", help="only invites from this user")
    p = sub.add_parser("create-group", help="create a group")
    p.add_argument("name")
    p = sub.add_parser("rename-group", help="rename a group you own")
    p.add_argument("group")
    p.add_argument("name")
    p = sub.add_parser(
        "delete-group",
        help="delete a group you own (readable for a few days, then removed)",
    )
    p.add_argument("group")
    p = sub.add_parser("send", help="send a message")
    p.add_argument("--to", help="recipient user")
    p.add_argument("--group", "-g", help="recipient group")
    p.add_argument("text")
    p = sub.add_parser("read", help="print a conversation")
    p.add_argument("--to", help="peer user")
    p.add_argument("--group", "-g", help="group")
    sub.add_parser("status", help="show contacts, groups and unread counts")
    p = sub.add_parser(
        "search", help="print every message containing all the words"
    )
    p.add_argument("terms", nargs="+")
    p = sub.add_parser(
        "presence",
        help="show contacts' presence; on/off: share yours (default on)",
    )
    p.add_argument("state", nargs="?", choices=["on", "off"])
    sub.add_parser(
        "migrate", help="re-encrypt your 0.x messages with the FIPS algorithms"
    )
    p = sub.add_parser(
        "forward-secrecy",
        help="show which chats are forward secret; on/off: turn it on for "
        "yours (every device you use must run paf 2.11 or later)",
    )
    p.add_argument("state", nargs="?", choices=["on", "off"])
    sub.add_parser(
        "passphrase",
        help="change your passphrase: the old one, then the new one twice "
        "($PAF_NEW_PASSPHRASE gives it, for scripts)",
    )
    p = sub.add_parser(
        "card",
        help="lock your account with a smart card (PIV or CAC) instead of "
        "a passphrase: keys lists the cards' keys, add locks it, status "
        "shows what locks it, remove goes back to a passphrase; identity "
        "makes a P-256 key on the card your identity key, new-identity "
        "replaces it when the card is lost",
    )
    p.add_argument("action", choices=["keys", "add", "status", "remove",
                                      "identity", "new-identity"])
    p.add_argument("--with-recovery", action="store_true",
                   help="add: keep a recovery passphrase too, asked for")
    p.add_argument("--without-recovery", action="store_true",
                   help="add: only the card opens the account")
    p.add_argument("--key", help="add, identity: the card key's id in hex "
                   "(default 03, PIV key management, else the only one)")
    p.add_argument("--token", help="add, identity: the card's label, if "
                   "several are present")
    return parser


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)

    handlers = {
        None: cmd_tui,
        "tui": cmd_tui,
        "register": cmd_register,
        "invite": cmd_invite,
        "remove": cmd_remove,
        "verify": cmd_verify,
        "invites": cmd_invites,
        "accept": cmd_accept,
        "create-group": cmd_create_group,
        "rename-group": cmd_rename_group,
        "delete-group": cmd_delete_group,
        "send": cmd_send,
        "read": cmd_read,
        "status": cmd_status,
        "migrate": cmd_migrate,
        "presence": cmd_presence,
        "search": cmd_search,
        "card": cmd_card,
        "forward-secrecy": cmd_forward_secrecy,
        "passphrase": cmd_passphrase,
    }
    problem = audit.problem()
    if problem:
        print(f"warning: {problem}", file=sys.stderr)
    fips_warning(args.user or os.environ.get("PAF_USER"))
    _banner_shown.clear()
    try:
        handlers[args.command](args)
    except (StoreError, CardError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(130)
    finally:
        if _banner_shown:
            print(_banner_shown.pop())


if __name__ == "__main__":
    main()
