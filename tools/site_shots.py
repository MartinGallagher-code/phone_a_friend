#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher
"""Make the website's pictures from the real client (PAF-013).

    pip install pyte playwright pillow && playwright install chromium
    python tools/site_shots.py

Builds a few people's chats in a throwaway shared directory through paf's
own API, then runs ``paf`` itself (this checkout's) in pseudo-terminals
under the pyte terminal emulator, presses keys, and records what the
screens show. Nothing is drawn by hand: every character in the pictures
came out of the client.

It writes, under ``docs/assets/``:

- ``shot-*.png``: screenshots of one terminal, for the page's gallery;
- ``demo-*.json``: recordings of two terminals side by side, which the
  page's own small player plays back as text;
- ``demo-*.png``: a still of each recording, shown when it cannot play,
  and ``demo-*-tall.png``, the same with the terminals one above the
  other, for phones; and ``demo-chat-alice.png`` and ``demo-chat-bob.png``,
  each terminal of the chat on its own, for the page's first screen;

The pictures are PNG, not WebP, because some workplace web filters block
WebP files while letting the page through (PAF-014). Each is an indexed
PNG of 256 colours: see ``indexed()``.

(``logo.svg`` there is drawn by hand). It also writes what the client
prints into the text: the screen at the top of ``README.md`` (between its
``<!-- screen -->`` markers), and in ``docs/index.html`` a session with the
command line (``<!-- cli -->``), the safety number in the drawing
(``<!-- safety -->``), which is alice's and dave's, as in the recording,
and the chat's message files in the first screen's drawing of the shared
directory (``<!-- drop -->``), as the chat's recording left them.

So that a re-run gives the same pictures, the keys are made from fixed
seeds and the client's clock is set to a fixed morning (the clients run
with ``time.time`` shifted, nothing else changed), and a recording keeps
only the screens at set points, with set times between them, rather than
whatever the machine's timing happened to catch. The screens are real;
the pace of the playback is the script's.

The screenshots are drawn in a browser with JetBrains Mono when it is
installed (the font is used, not shipped). Where Playwright's own Chromium
is not installed, set ``PAF_SHOTS_CHROMIUM`` to a Chromium binary.
"""

import argparse
import calendar
import contextlib
import fcntl
import hashlib
import html
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import sys
import tempfile
import termios
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(REPO, "docs", "assets")
README = os.path.join(REPO, "README.md")
PAGE = os.path.join(REPO, "docs", "index.html")
PASSPHRASE = "correct horse amber lagoon"
#: The morning the clients think it is, in UTC.
BASE = calendar.timegm((2026, 12, 7, 0, 0, 0))
OFFSET_ENV = "PAF_SHOTS_OFFSET_NS"
#: The order of the P-256 group, for keys made from a seed.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

UP, DOWN, ESC, ENTER = "\x1bOA", "\x1bOB", "\x1b", "\r"


# --------------------------------------------------------------- the clock
def _shift_time(offset_ns: int) -> None:
    """Make ``time.time`` and ``time.time_ns`` run ``offset_ns`` behind."""
    real_time, real_time_ns = time.time, time.time_ns
    time.time = lambda: real_time() - offset_ns / 1e9
    time.time_ns = lambda: real_time_ns() - offset_ns


class Clock:
    """This process's clock, set to chosen times of the fixed morning. The
    clients started from here run on the same clock (``OFFSET_ENV``)."""

    def __init__(self):
        self.real_ns = time.time_ns
        self.offset_ns = 0
        time.time = lambda: (self.real_ns() - self.offset_ns) / 1e9
        time.time_ns = lambda: self.real_ns() - self.offset_ns

    def set(self, hhmm: str, day: int = 0) -> None:
        hours, minutes = (int(p) for p in hhmm.split(":"))
        target = BASE + day * 86400 + hours * 3600 + minutes * 60
        self.offset_ns = self.real_ns() - target * 10**9

    @staticmethod
    def now() -> float:
        return time.time()


# -------------------------------------------------------------- the people
def seeded_key(seed: str):
    from cryptography.hazmat.primitives.asymmetric import ec

    digest = hashlib.sha256(b"paf-site-shots|" + seed.encode()).digest()
    return ec.derive_private_key(
        int.from_bytes(digest, "big") % (P256_N - 1) + 1, ec.SECP256R1()
    )


@contextlib.contextmanager
def keys_from(seed: str):
    """While inside, the next identity key paf makes comes from ``seed``."""
    from phone_a_friend import crypto

    real = crypto.generate_private_key
    crypto.generate_private_key = lambda: seeded_key(seed)
    try:
        yield
    finally:
        crypto.generate_private_key = real


class World:
    """A shared directory and the people in it, made through paf's API."""

    def __init__(self, clock: Clock):
        from phone_a_friend.store import SharedDir

        self.clock = clock
        self.dir = tempfile.mkdtemp(prefix="paf-site-")
        self.shared = SharedDir(self.dir)
        self.people = {}

    def register(self, *names: str) -> None:
        from phone_a_friend.store import Session

        for name in names:
            with keys_from(name):
                self.people[name] = Session.register(self.shared, name, PASSPHRASE)

    def __getitem__(self, name: str):
        return self.people[name]

    def connect(self, a: str, b: str) -> None:
        """``a`` invites ``b`` to chat, and ``b`` accepts."""
        x, y = self[a], self[b]
        x.invite_contact(b)
        invite = next(i for i in y.list_invites() if i[1]["from"] == a)
        y.accept_invite(*invite)
        x.process_replies()

    def group(self, owner: str, name: str, *members: str) -> str:
        gid = self[owner].create_group(name)
        for member in members:
            self[owner].invite_group(gid, member)
            invite = next(
                i for i in self[member].list_invites() if i[1]["type"] != "contact"
            )
            self[member].accept_invite(*invite)
        self[owner].process_replies()
        return gid

    def say(self, hhmm: str, who: str, where: str, text: str, day: int = 0) -> None:
        """``who`` sends ``text`` at ``hhmm`` to a person, or to ``#gid``."""
        self.clock.set(hhmm, day)
        if where.startswith("#"):
            self[who].send_message("grp", where[1:], text)
        else:
            self[who].send_message("dm", where, text)

    def read(self, who: str, where: str) -> None:
        kind, target = ("grp", where[1:]) if where.startswith("#") else ("dm", where)
        self[who].mark_read(kind, target)

    def verify(self, who: str, contact: str) -> None:
        _, key, _ = self[who].safety_number(contact)
        self[who].confirm_key(contact, key)

    def beacon(self, who: str, typing: str = "", idle_for: float = 0.0) -> None:
        """Write ``who``'s presence beacon, typing in ``typing`` if given;
        ``idle_for`` seconds makes it as old as that (idle at 60 s)."""
        conv = None
        if typing:
            conv = ("grp", typing[1:]) if typing.startswith("#") else ("dm", typing)
        self[who].write_beacon(conv, self.clock.now())
        if idle_for:
            path = os.path.join(
                self.shared.beacons_dir(), f"{who}.{self[who].device}.json"
            )
            when = self.clock.now() - idle_for
            os.utime(path, (when, when))

    def new_key(self, who: str, seed: str) -> None:
        """Publish another key in ``who``'s identity.json, as making the
        account again would."""
        from phone_a_friend import crypto

        path = self.shared.identity_path(who)
        with open(path) as fh:
            identity = json.load(fh)
        identity["pub"] = crypto.b64e(crypto.public_key_bytes(seeded_key(seed)))
        with open(path, "w") as fh:
            json.dump(identity, fh, indent=2)

    def remove(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


# ----------------------------------------------------------- the terminals
def emulator(cols: int, rows: int):
    """A pyte screen and stream that also know the three sequences ncurses
    sends an xterm-256color terminal and pyte ignores: REP (repeat the last
    character), SU and SD (scroll the region). Without them a repeated run
    of spaces is skipped and old characters show through."""
    import pyte

    class Screen(pyte.Screen):
        last = " "

        def draw(self, data):
            super().draw(data)
            if data:
                self.last = data[-1]

        def repeat_last(self, count=None, private=False):  # CSI n b
            self.draw(self.last * (count or 1))

        def scroll_up(self, count=None, private=False):  # CSI n S
            self._scroll(self.delete_lines, count)

        def scroll_down(self, count=None, private=False):  # CSI n T
            self._scroll(self.insert_lines, count)

        def _scroll(self, shift, count):
            x, y = self.cursor.x, self.cursor.y
            self.cursor.y = (self.margins or (0, self.lines - 1))[0]
            shift(count or 1)
            self.cursor.x, self.cursor.y = x, y

    class Stream(pyte.ByteStream):
        csi = dict(pyte.ByteStream.csi, b="repeat_last", S="scroll_up",
                   T="scroll_down")

    screen = Screen(cols, rows)
    return screen, Stream(screen)


def child_env(world: World) -> dict:
    """The environment ``paf`` runs in, on ``world``'s clock."""
    env = dict(
        os.environ,
        TERM="xterm-256color",
        LANG="C.UTF-8",
        LC_ALL="C.UTF-8",
        NCURSES_NO_UTF8_ACS="1",
        TZ="UTC",
        PAF_PASSPHRASE=PASSPHRASE,
        PAF_FIPS_WARNING="0",
        PYTHONPATH=REPO,
    )
    env[OFFSET_ENV] = str(world.clock.offset_ns)
    env.pop("ESCDELAY", None)
    return env


class Term:
    """``paf`` running in a pseudo-terminal, read through pyte."""

    def __init__(self, world: World, user: str, cols: int, rows: int):
        self.user, self.cols, self.rows = user, cols, rows
        self.screen, self.stream = emulator(cols, rows)
        self.log = None
        if os.environ.get("PAF_SHOTS_LOG"):  # the raw output, for debugging
            self.log = open(f"{os.environ['PAF_SHOTS_LOG']}-{user}-{os.getpid()}.raw", "ab")
        env = child_env(world)
        pid, fd = pty.fork()
        if pid == 0:  # pragma: no cover - the child
            os.execvpe(
                sys.executable,
                [sys.executable, os.path.abspath(__file__), "--child",
                 "--dir", world.dir, "--user", user],
                env,
            )
        self.pid, self.fd = pid, fd
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.last_output = time.monotonic()

    def feed(self) -> bool:
        try:
            data = os.read(self.fd, 65536)
        except OSError:
            return False
        self.stream.feed(data)
        if self.log:
            self.log.write(data)
        self.last_output = time.monotonic()
        return True

    def send(self, keys: str) -> None:
        os.write(self.fd, keys.encode())

    def text(self) -> str:
        return "\n".join(self.screen.display)

    def input_line(self) -> str:
        """What the input line shows, after the pane's border."""
        return self.screen.display[self.rows - 2].split("│", 1)[-1].rstrip()

    def selected(self) -> str:
        """The left pane's selected row (drawn black on cyan)."""
        for y in range(self.rows):
            row = self.screen.buffer[y]
            if row[1].bg == "cyan":
                return "".join(row[x].data for x in range(self.cols // 3)).split("│")[0]
        return ""

    def pause(self) -> None:
        """Stop the client where it is (it neither reads nor draws), so the
        other side can act first. A recording's steps happen in a set order
        this way, whatever the machine's timing."""
        os.kill(self.pid, signal.SIGSTOP)

    def resume(self) -> None:
        os.kill(self.pid, signal.SIGCONT)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.kill(self.pid, signal.SIGCONT)
            os.kill(self.pid, signal.SIGTERM)
        # On macOS a client can outlive SIGTERM (seen waiting on its
        # pseudo-terminal), and a plain waitpid then hangs the whole run.
        # Give it two seconds, then SIGKILL.
        with contextlib.suppress(OSError, ChildProcessError):
            deadline = time.monotonic() + 2
            while os.waitpid(self.pid, os.WNOHANG) == (0, 0):
                if time.monotonic() > deadline:
                    os.kill(self.pid, signal.SIGKILL)
                    os.waitpid(self.pid, 0)
                    break
                time.sleep(0.05)
        with contextlib.suppress(OSError):
            os.close(self.fd)


class Stage:
    """Some terminals, read together, and what is recorded from them."""

    def __init__(self, *terms: Term):
        self.terms = list(terms)
        self.t = 0  # ms: the recording's clock
        self.frames = []
        self.last = {}  # pane -> (rows, cursor) last recorded
        self.marks = {}
        self.inputs = {}  # user -> what is typed in their input line

    def pump(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            ready, _, _ = select.select([t.fd for t in self.terms], [], [], min(left, 0.05))
            for term in self.terms:
                if term.fd in ready:
                    term.feed()

    def settle(self, quiet: float = 0.3, limit: float = 10.0) -> None:
        """Until no terminal has written for ``quiet`` seconds."""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            self.pump(0.05)
            if all(time.monotonic() - t.last_output >= quiet for t in self.terms):
                return

    def wait(self, term: Term, must=(), must_not=(), timeout: float = 30.0,
             test=None) -> None:
        """Until ``term`` shows every string in ``must`` and none in
        ``must_not`` (and ``test(term)`` holds), and has stopped drawing."""

        def done():
            text = term.text()
            return (
                all(s in text for s in must)
                and not any(s in text for s in must_not)
                and (test is None or test(term))
            )

        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.pump(0.05)
            if done():
                self.settle()
                if done():
                    return
        raise SystemExit(
            f"site_shots: {term.user}'s screen never showed {list(must)}"
            f" without {list(must_not)}:\n{term.text()}"
        )

    def press(self, term: Term, keys: str, must=(), must_not=()) -> None:
        term.send(keys)
        if ENTER in keys or keys == ESC:
            self.inputs[term.user] = ""
        self.wait(term, must, must_not)

    # ------------------------------------------------------------ recording
    def record(self, term: Term, after_ms: int = 0, mark: str = "") -> None:
        """Keep ``term``'s screen as the next frame, ``after_ms`` after the
        last one, if it changed."""
        self.t += after_ms
        pane = self.terms.index(term)
        rows, cursor = grab(term)
        before, before_cursor = self.last.get(pane, (None, None))
        changed = {
            str(y): row for y, row in enumerate(rows)
            if before is None or before[y] != row
        }
        self.last[pane] = (rows, cursor)
        if changed or cursor != before_cursor or before is None:
            self.frames.append([self.t, pane, changed, cursor])
        if mark:
            self.marks[mark] = len(self.frames) - 1

    def mark(self, name: str) -> None:
        """Name the last frame kept, for the page to act on (the hero)."""
        self.marks[name] = len(self.frames) - 1

    def type(self, term: Term, text: str, per_char_ms: int = 70) -> None:
        """Type ``text`` into ``term``'s input line, a frame a character."""
        for ch in text:
            typed = self.inputs[term.user] = self.inputs.get(term.user, "") + ch
            before = (term.text(), term.screen.cursor.x)
            term.send(ch)
            self.wait(term, test=lambda t: (t.text(), t.screen.cursor.x) != before
                      and t.input_line().endswith(typed.rstrip()))
            self.record(term, per_char_ms)

    def select(self, term: Term, label: str, record: bool = False) -> None:
        """Move the left pane's selection to the row showing ``label``."""
        for keys in [DOWN] * 12 + [UP] * 24:
            if label in term.selected():
                return
            before = term.selected()
            term.send(keys)
            end = time.monotonic() + 3
            while term.selected() == before and time.monotonic() < end:
                self.pump(0.05)
            self.settle(0.15)
            if record:
                self.record(term, 260)
        if label not in term.selected():
            raise SystemExit(f"site_shots: no row {label!r} in {term.user}'s list")

    def close(self) -> None:
        for term in self.terms:
            term.close()


#: pyte's colour names, as the page's class names.
COLOURS = {
    "black": "black", "red": "red", "green": "green", "brown": "yellow",
    "yellow": "yellow", "blue": "blue", "magenta": "magenta", "cyan": "cyan",
    "white": "white",
}


def _style(cell) -> str:
    """A cell's look as the page's class names: "fg" and "bg" are the
    terminal's own colours, which need no class unless swapped."""
    fg, bg = COLOURS.get(cell.fg, "fg"), COLOURS.get(cell.bg, "bg")
    if cell.reverse:
        if (fg, bg) == ("fg", "bg"):
            return ("b " if cell.bold else "") + "rev"
        fg, bg = bg, fg
    parts = ["b"] if cell.bold else []
    if fg != "fg":
        parts.append("f-" + fg)
    if bg != "bg":
        parts.append("k-" + bg)
    return " ".join(parts)


def grab(term: Term):
    """The screen as rows of [text, class] runs, and the cursor's [y, x]
    (None when hidden)."""
    rows = []
    for y in range(term.rows):
        line = term.screen.buffer[y]
        cells = [line[x] for x in range(term.cols)]
        last = len(cells) - 1
        while last >= 0 and cells[last].data == " " and _style(cells[last]) in ("", "b"):
            last -= 1
        runs = []
        for cell in cells[:last + 1]:
            if cell.data == "":  # the second column of a wide character
                continue
            style = _style(cell)
            if runs and runs[-1][1] == style:
                runs[-1][0] += cell.data
            else:
                runs.append([cell.data, style])
        rows.append(runs)
    cur = term.screen.cursor
    return rows, (None if cur.hidden else [cur.y, cur.x])


# -------------------------------------------------------------- the scenes
def scene_home(clock: Clock) -> World:
    """alice's morning: the scene of the screenshots and README's screen."""
    w = World(clock)
    clock.set("08:00", day=-1)
    w.register("alice", "bob", "carol", "dave", "erin", "frank")
    w.connect("alice", "bob")
    w.connect("alice", "dave")
    w.connect("frank", "alice")
    w.verify("alice", "bob")
    gid = w.group("bob", "book-club", "alice", "dave")
    w.say("17:20", "frank", "alice", "could you look at my backup script?", day=-1)
    w.say("17:31", "alice", "frank", "sure, send me the path", day=-1)
    w.read("frank", "alice")
    w.read("alice", "frank")
    w.say("08:30", "bob", "#" + gid, "chapter 4 for thursday?")
    w.say("08:41", "alice", "#" + gid, "halfway through it")
    w.say("08:47", "dave", "#" + gid, "I'm still on chapter 3")
    w.read("alice", "#" + gid)
    w.read("bob", "#" + gid)
    w.read("dave", "#" + gid)
    w.say("09:08", "bob", "#" + gid, "then let's meet at noon on thursday")
    w.say("08:40", "alice", "dave", "did the slides come through?")
    w.read("alice", "dave")
    w.say("09:05", "dave", "alice", "got them, thanks")
    w.say("09:06", "dave", "alice", "lunch at noon tomorrow?")
    w.say("08:58", "bob", "alice", "morning! still on for lunch?")
    w.say("08:59", "alice", "bob", "yes, where?")
    w.say("09:01", "bob", "alice", "the noodle place on fifth")
    w.say("09:03", "alice", "bob", "see you at noon then")
    w.read("alice", "bob")
    w.read("bob", "alice")
    w.read("bob", "#" + gid)
    w["carol"].invite_contact("alice")
    clock.set("09:12")
    w.beacon("bob")
    w.beacon("dave", idle_for=420)
    w.gid = gid
    return w


def shoot_home(clock: Clock):
    """The gallery's screenshots, all from alice's client."""
    w = scene_home(clock)
    alice = Term(w, "alice", 100, 28)
    st = Stage(alice)
    shots = {}
    try:
        st.wait(alice, ["Welcome!", "✉ carol (chat)", "•bob ✓", "◦dave ●2",
                        "#book-club ●1", "+ erin"])
        shots["start"] = grab(alice)

        st.select(alice, "bob ✓")
        w.read("bob", "alice")
        w.beacon("bob", typing="alice")
        st.press(alice, ENTER, ["chat with bob (active) - verified ✓",
                                "✓ read by bob", "bob is typing..."])
        for ch in "I'll bring the book":
            alice.send(ch)
        st.wait(alice, ["> I'll bring the book"])
        shots["chat"] = grab(alice)
        st.press(alice, ESC, must_not=["> I'll"])

        w.beacon("bob")
        st.select(alice, "#book-club")
        st.press(alice, ENTER, ["then let's meet at noon on thursday",
                                "✓ read by bob, dave"])
        shots["group"] = grab(alice)

        st.select(alice, "carol (chat)")
        st.press(alice, ENTER, ["accept? [y=yes"])
        shots["invite"] = grab(alice)
        st.press(alice, ESC, must_not=["accept? [y=yes"])

        st.select(alice, "dave")
        st.press(alice, ENTER, ["chat with dave (idle)", "lunch at noon tomorrow?"])
        alice.send("/verify dave")
        st.wait(alice, ["/verify dave"])
        st.press(alice, ENTER, ["safety number with dave", "not verified yet"])
        shots["verify"] = grab(alice)
        st.press(alice, ESC, ["mark dave verified [y/N]"])
        st.press(alice, "n" + ENTER, must_not=["mark dave verified"])

        alice.send("/search noon")
        st.wait(alice, ["/search noon"])
        st.press(alice, ENTER, ["search: noon - Enter opens", "see you at noon then"])
        shots["search"] = grab(alice)
        st.press(alice, ESC, must_not=["search: noon - Enter opens"])

        w.new_key("frank", "frank, again")
        st.wait(alice, ["frank !", "frank's key changed"])
        st.select(alice, "frank !")
        st.press(alice, ENTER, ["chat with frank - key changed: /verify frank"])
        alice.send("/verify frank")
        st.wait(alice, ["/verify frank"])
        st.press(alice, ENTER, ["frank's key changed", "safety number with the new key"])
        shots["keychange"] = grab(alice)
    finally:
        st.close()
        w.remove()
    return shots


def readme_screen(clock: Clock) -> str:
    """The README's screen: alice's chat with bob, in a small terminal."""
    w = scene_home(clock)
    alice = Term(w, "alice", 72, 15)
    st = Stage(alice)
    try:
        st.wait(alice, ["✉ carol (chat)", "•bob ✓"])
        st.select(alice, "bob ✓")
        w.read("bob", "alice")
        w.beacon("bob", typing="alice")
        st.press(alice, ENTER, ["✓ read by bob", "bob is typing..."])
        for ch in "I'll bring the book":
            alice.send(ch)
        st.wait(alice, ["> I'll bring the book"])
        lines = [line.rstrip() for line in alice.screen.display]
    finally:
        st.close()
        w.remove()
    return "\n".join(lines)


def demo_chat(clock: Clock) -> dict:
    """alice writes to bob: he sees her typing, then the message, and she
    sees that he read it; then the same the other way.

    The marks name the moments the page's first screen shows in its drawing
    of the shared directory: each typing indicator, each message file
    written, each read receipt. ``rec["drop"]`` is that directory's chat, as
    the clients left it (see ``drop_html()``); main() takes it out before
    the recording is written."""
    w = World(clock)
    clock.set("08:00")
    w.register("alice", "bob", "carol")
    w.connect("alice", "bob")
    w.connect("alice", "carol")
    w.say("08:52", "bob", "alice", "did you finish the book?")
    w.say("08:55", "alice", "bob", "last night. the ending!")
    w.read("alice", "bob")
    w.read("bob", "alice")
    clock.set("09:12")
    w.beacon("carol", idle_for=300)
    chat = w["alice"].dm_directory("bob")
    before = sorted(os.listdir(chat))
    alice, bob = Term(w, "alice", 72, 18), Term(w, "bob", 72, 18)
    st = Stage(alice, bob)
    try:
        st.wait(alice, ["•bob"])
        st.wait(bob, ["•alice"])
        st.select(alice, "bob")
        st.press(alice, ENTER, ["chat with bob (active)", "the ending!"])
        st.select(bob, "alice")
        st.press(bob, ENTER, ["chat with alice (active)", "the ending!"])
        st.record(alice)
        st.record(bob)
        st.t += 900
        st.type(alice, "are you coming to book club ")
        st.wait(bob, ["alice is typing..."])
        st.record(bob, 40)
        st.mark("type1")
        st.type(alice, "tonight?")
        st.t += 500
        bob.pause()
        st.press(alice, ENTER, ["are you coming to book club", "tonight?"], ["> are"])
        st.record(alice)
        st.mark("send1")
        bob.resume()
        st.wait(bob, ["are you coming to book club", "tonight?"], ["alice is typing"])
        st.record(bob, 450)
        st.wait(alice, ["✓ read by bob"])
        st.record(alice, 900)
        st.mark("read1")
        st.t += 1200
        st.type(bob, "yes, I'll bring snacks")
        st.wait(alice, ["bob is typing..."])
        st.record(alice, 40)
        st.mark("type2")
        st.t += 500
        alice.pause()
        st.press(bob, ENTER, ["yes, I'll bring snacks"], ["> yes"])
        st.record(bob)
        st.mark("send2")
        alice.resume()
        st.wait(alice, ["yes, I'll bring snacks"], ["bob is typing"])
        st.record(alice, 450)
        st.wait(bob, ["✓ read by alice"])
        st.record(bob, 900, mark="still")
        st.mark("read2")
        st.t += 4000
        files = sorted(f for f in os.listdir(chat) if f.endswith(".json"))
        new = [f for f in files if f not in before]
        if len(new) != 2:
            raise SystemExit(f"site_shots: the chat wrote {new}, not two messages")
        drop = {
            "dir": os.path.basename(chat),
            "files": [
                (f, os.path.getsize(os.path.join(chat, f)),
                 {new[0]: "send1", new[1]: "send2"}.get(f, ""))
                for f in files
            ],
        }
    finally:
        st.close()
        w.remove()
    rec = recording(st, "alice and bob chat")
    rec["drop"] = drop
    return rec


def demo_invite(clock: Clock) -> dict:
    """alice invites erin, who accepts: the key exchange, from both sides."""
    w = World(clock)
    clock.set("08:00")
    w.register("alice", "bob", "erin")
    w.connect("alice", "bob")
    clock.set("09:12")
    w.beacon("bob", idle_for=200)
    alice, erin = Term(w, "alice", 72, 18), Term(w, "erin", 72, 18)
    st = Stage(alice, erin)
    try:
        st.wait(alice, ["+ erin", "◦bob"])
        st.wait(erin, ["+ alice", "+ bob"])
        st.record(alice)
        st.record(erin)
        st.t += 900
        st.type(alice, "/invite erin")
        st.t += 400
        st.press(alice, ENTER, ["erin (invited...)"], ["/invite erin"])
        st.record(alice)
        st.wait(erin, ["✉ alice (chat)"])
        st.record(erin, 700)
        st.t += 600
        st.select(erin, "alice (chat)", record=True)
        st.t += 300
        st.press(erin, ENTER, ["chat invite from alice - accept?"])
        st.record(erin)
        st.t += 1300
        st.press(erin, "y", ["accept? [y=yes / n=decline / Esc] y"])
        st.record(erin)
        st.t += 400
        st.press(erin, ENTER, ["•alice"], ["accept?", "✉ alice"])
        st.record(erin)
        st.wait(alice, ["erin accepted"], ["(invited...)"])
        st.record(alice, 700)
        st.t += 1000
        st.select(erin, "alice", record=True)
        st.press(erin, ENTER, ["chat with alice (active)"])
        st.record(erin, 300)
        st.t += 500
        st.type(erin, "thanks! this works")
        st.t += 400
        alice.pause()
        st.press(erin, ENTER, ["09:12 erin: thanks! this works"], ["> thanks"])
        st.record(erin)
        alice.resume()
        st.wait(alice, ["•erin ●1"])
        st.record(alice, 600, mark="still")
        st.t += 4000
    finally:
        st.close()
        w.remove()
    return recording(st, "alice invites erin")


def demo_verify(clock: Clock) -> dict:
    """alice and dave compare safety numbers, and each marks the other
    verified."""
    w = World(clock)
    clock.set("08:00")
    w.register("alice", "dave")
    w.connect("dave", "alice")
    w.say("09:02", "dave", "alice", "call you in five to check our numbers?")
    w.say("09:03", "alice", "dave", "ok")
    w.read("dave", "alice")
    w.read("alice", "dave")
    clock.set("09:12")
    alice, dave = Term(w, "alice", 72, 18), Term(w, "dave", 72, 18)
    st = Stage(alice, dave)
    try:
        st.wait(alice, ["•dave"])
        st.wait(dave, ["•alice"])
        st.select(alice, "dave")
        st.press(alice, ENTER, ["chat with dave (active)"])
        st.select(dave, "alice")
        st.press(dave, ENTER, ["chat with alice (active)"])
        st.record(alice)
        st.record(dave)
        st.t += 900
        st.type(alice, "/verify dave")
        st.t += 300
        st.press(alice, ENTER, ["safety number with dave"])
        st.record(alice)
        st.t += 700
        st.type(dave, "/verify alice")
        st.t += 300
        st.press(dave, ENTER, ["safety number with alice"])
        st.record(dave, mark="still")
        st.t += 3500
        st.press(alice, ESC, ["mark dave verified [y/N]"])
        st.record(alice)
        st.t += 900
        st.press(alice, "y", ["[y/N] y"])
        st.record(alice)
        st.t += 400
        st.press(alice, ENTER, ["dave verified ✓", "dave ✓"])
        st.record(alice)
        st.t += 800
        st.press(dave, ESC, ["mark alice verified [y/N]"])
        st.record(dave)
        st.t += 900
        st.press(dave, "y", ["[y/N] y"])
        st.record(dave)
        st.t += 400
        st.press(dave, ENTER, ["alice verified ✓", "alice ✓"])
        st.record(dave)
        st.t += 4000
    finally:
        st.close()
        w.remove()
    return recording(st, "alice and dave compare safety numbers")


def cli_session(clock: Clock) -> str:
    """A short session with the command line, run for real, as the page
    shows it: each command, then what it printed."""
    import shlex
    import subprocess

    w = World(clock)
    clock.set("09:00")
    steps = [  # (user, arguments, shown)
        ("alice", ["register"], True),
        ("bob", ["register"], False),
        ("alice", ["invite", "bob"], True),
        ("bob", ["accept", "--from", "alice"], True),
        ("bob", ["send", "--to", "alice", "lunch at noon?"], True),
        ("alice", ["status"], True),
        ("alice", ["read", "--to", "bob"], True),
    ]
    out = []
    try:
        for user, args, shown in steps:
            run = subprocess.run(
                [sys.executable, os.path.abspath(__file__), "--child",
                 "--dir", w.dir, "--user", user, *args],
                env=child_env(w), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, check=False,
            )
            if run.returncode or run.stderr:
                raise SystemExit(f"site_shots: paf {' '.join(args)} failed:\n"
                                 f"{run.stdout}{run.stderr}")
            if shown:
                out.append("$ paf -d /srv/paf -u " + shlex.join([user, *args]))
                out.append(run.stdout.rstrip("\n"))
    finally:
        w.remove()
    return "\n".join(out)


def safety_digits(clock: Clock) -> str:
    """alice's and dave's safety number, from the keys the recording uses."""
    w = World(clock)
    try:
        w.register("alice", "dave")
        w.connect("dave", "alice")
        number, _, _ = w["alice"].safety_number("dave")
    finally:
        w.remove()
    return number


def recording(st: Stage, title: str) -> dict:
    term = st.terms[0]
    return {
        "title": title,
        "cols": term.cols,
        "rows": term.rows,
        "panes": [t.user for t in st.terms],
        "length": st.t,
        "still": st.marks.get("still", len(st.frames) - 1),
        "marks": {k: v for k, v in st.marks.items() if k != "still"},
        "frames": st.frames,
    }


def replay(rec: dict, upto: int):
    """Each pane's screen after frame ``upto``, as grab() gives it."""
    screens = [[[[] for _ in range(rec["rows"])], None] for _ in rec["panes"]]
    for _, pane, rows, cursor in rec["frames"][:upto + 1]:
        for y, runs in rows.items():
            screens[pane][0][int(y)] = runs
        screens[pane][1] = cursor
    return screens


# ------------------------------------------------------------- the drawing
#: Mirrors the page's terminal colours (docs/index.html, .term).
TERM_CSS = """
:root { --t-bg:#1c1f23; --t-fg:#d9d5cc; --t-bar:#2a2e33; --t-mut:#9aa0a6;
  --t-black:#1c1f23; --t-red:#e8877c; --t-green:#a3cf8a; --t-yellow:#e3bd6d;
  --t-blue:#93abdc; --t-magenta:#cfa3dc; --t-cyan:#80c4cc; --t-white:#d3cec4; }
* { box-sizing: border-box; margin: 0; }
body { background: transparent; padding: 0; }
.stage { display: inline-flex; gap: 22px; padding: 1px; }
.stage.tall { flex-direction: column; gap: 14px; }
.win { background: var(--t-bg); border-radius: 9px; overflow: hidden;
  border: 1px solid #3a3f45; }
.bar { background: var(--t-bar); color: var(--t-mut); font: 600 12.5px/1
  system-ui, sans-serif; padding: 8px 12px; display: flex; gap: 10px; }
.bar b { color: #e6e2da; font-weight: 600; }
.scr { padding: 8px 10px 10px; color: var(--t-fg);
  font: 14px/18px "JetBrains Mono", "DejaVu Sans Mono", monospace;
  font-variant-ligatures: none; }
.r { height: 18px; white-space: pre; overflow: hidden; }
.g { display: inline-block; width: 1ch; text-align: center; font-style: normal; }
.b { font-weight: 700; }
.rev, .cur { color: var(--t-bg); background: var(--t-fg); }
.f-black { color: var(--t-black); } .k-black { background: var(--t-black); }
.f-red { color: var(--t-red); } .k-red { background: var(--t-red); }
.f-green { color: var(--t-green); } .k-green { background: var(--t-green); }
.f-yellow { color: var(--t-yellow); } .k-yellow { background: var(--t-yellow); }
.f-blue { color: var(--t-blue); } .k-blue { background: var(--t-blue); }
.f-magenta { color: var(--t-magenta); } .k-magenta { background: var(--t-magenta); }
.f-cyan { color: var(--t-cyan); } .k-cyan { background: var(--t-cyan); }
.f-white { color: var(--t-white); } .k-white { background: var(--t-white); }
.f-bg { color: var(--t-bg); } .k-fg { background: var(--t-fg); }
"""


def glyphs(text: str) -> str:
    """Escape ``text``, putting each character a fallback font may draw at
    another width in a box exactly one column wide."""
    out = []
    for ch in text:
        code = ord(ch)
        if code < 0x80 or 0x2500 <= code <= 0x257F:
            out.append(html.escape(ch, quote=False))
        else:
            vs = "︎" if ch == "✉" else ""
            out.append(f'<i class="g">{html.escape(ch)}{vs}</i>')
    return "".join(out)


def screen_html(rows, cursor) -> str:
    out = []
    for y, runs in enumerate(rows):
        cells = []  # (char, class) per column, for placing the cursor
        for text, style in runs:
            cells.extend((ch, style) for ch in text)
        if cursor and cursor[0] == y:
            while len(cells) <= cursor[1]:
                cells.append((" ", ""))
            ch, style = cells[cursor[1]]
            cells[cursor[1]] = (ch, (style + " cur").strip())
        line, run, cls = [], "", None
        for ch, style in cells + [("", None)]:
            if style != cls and run:
                body = glyphs(run)
                line.append(f'<span class="{cls}">{body}</span>' if cls else body)
                run = ""
            cls = style
            run += ch
        out.append(f'<div class="r">{"".join(line)}</div>')
    return "".join(out)


def window_html(user: str, screen) -> str:
    rows, cursor = screen
    return (
        f'<div class="win"><div class="bar"><b>{html.escape(user)}</b>'
        f"<span>paf --dir /srv/paf</span></div>"
        f'<div class="scr">{screen_html(rows, cursor)}</div></div>'
    )


#: How many of a picture's commonest colours ``indexed()`` keeps exactly.
EXACT_COLOURS = 192


def indexed(image):
    """``image`` (RGBA) as a 256-colour palette image, for a small PNG.

    A screen drawn this way has under 2,000 colours, nearly all of them the
    anti-aliased edges of letters. The 192 commonest (the background, the
    text colours: over 99% of the pixels) go into the palette exactly. The
    other 64 slots are filled from the rest, each time with the colour
    farthest from what the palette holds already, weighted by how often it
    occurs, and every remaining colour is drawn with its nearest entry. No
    channel of any pixel moves by more than a few levels, which cannot be
    seen, and the file is a third of a full-colour PNG's size. Ties are
    broken on the colour itself, so the same screen always gives the same
    bytes.
    """
    from PIL import Image

    def dist(a, b):
        return sum((x - y) ** 2 for x, y in zip(a, b))

    colours = sorted(image.getcolors(maxcolors=1 << 24), key=lambda nc: (-nc[0], nc[1]))
    palette = [c for _, c in colours[:EXACT_COLOURS]]
    rest = {c: n for n, c in colours[EXACT_COLOURS:]}
    gap = {c: min(dist(c, p) for p in palette) for c in rest}
    while len(palette) < 256 and gap:
        pick = max(gap, key=lambda c: (gap[c] * rest[c] ** 0.5, c))
        palette.append(pick)
        del gap[pick]
        for c in gap:
            gap[c] = min(gap[c], dist(c, pick))
    index = {c: i for i, c in enumerate(palette)}
    for c in rest:
        if c not in index:
            index[c] = min(range(len(palette)), key=lambda i: (dist(palette[i], c), i))
    pixels = getattr(image, "get_flattened_data", image.getdata)()  # getdata before Pillow 13
    out = Image.frombytes("P", image.size, bytes(index[p] for p in pixels))
    out.putpalette([v for c in palette for v in c[:3]])
    out.info["transparency"] = bytes(c[3] for c in palette)
    return out


def render(pages, out_dir: str) -> None:
    """Draw each (name, [(user, screen), ...], tall) as out_dir/name.png,
    the terminals side by side, or one above the other when ``tall``."""
    from PIL import Image
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        exe = os.environ.get("PAF_SHOTS_CHROMIUM")
        browser = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()
        page = browser.new_page(device_scale_factor=2, viewport={"width": 2000, "height": 900})
        for name, windows, tall in pages:
            body = "".join(window_html(u, s) for u, s in windows)
            page.set_content(
                f"<!doctype html><meta charset=utf-8><style>{TERM_CSS}</style>"
                f'<div class="stage{" tall" if tall else ""}">{body}</div>'
            )
            page.evaluate("document.fonts.ready")
            png = page.locator(".stage").screenshot(omit_background=True)
            image = Image.open(io.BytesIO(png)).convert("RGBA")
            path = os.path.join(out_dir, name + ".png")
            indexed(image).save(path, "PNG", optimize=True)
            print(f"  {name}.png  {image.width}x{image.height}  {os.path.getsize(path):,} bytes")
        browser.close()


def drop_html(drop: dict) -> str:
    """The chat's directory as the page's first screen lists it: the real
    (hidden) directory name, shortened, and each message file's time and
    size. The names themselves hold the time to the nanosecond and a random
    tag, which change from run to run, so they are not shown; the page says
    what they are made of. ``data-show`` names the mark at which the file
    appears while the recording plays."""
    rows = [
        f'\n<li class="dm"><span class="n">dm/{drop["dir"][:8]}…/</span>'
        '<span class="m">their chat, name hidden</span></li>'
    ]
    for name, size, mark in drop["files"]:
        when = time.strftime("%H:%M", time.gmtime(int(name.split("-")[0]) // 10**9))
        show = f' data-show="{mark}"' if mark else ""
        rows.append(
            f'\n<li class="msg"{show}><span class="n">{when}</span>'
            f'<span class="m">{size} bytes, sealed</span></li>'
        )
    return "".join(rows) + "\n"


def fill(path: str, marker: str, body: str) -> None:
    """Put ``body`` between ``path``'s <!-- marker --> and <!-- /marker -->."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    block = f"<!-- {marker} -->{body}<!-- /{marker} -->"
    new, n = re.subn(rf"<!-- {marker} -->.*?<!-- /{marker} -->",
                     lambda m: block, text, flags=re.S)
    if n != 1:
        raise SystemExit(f"site_shots: {path} has no <!-- {marker} --> block")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(new)


def safety_svg(number: str) -> str:
    """The drawing's three lines of four groups."""
    groups = number.split()
    lines = [" ".join(groups[i:i + 4]) for i in range(0, len(groups), 4)]
    return "\n            ".join(
        f'<text x="200" y="{212 + 26 * i}">{line}</text>' for i, line in enumerate(lines)
    )


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", default=ASSETS, help="where the pictures go")
    parser.add_argument("--only-pictures", action="store_true",
                        help="leave README.md and docs/index.html alone")
    args = parser.parse_args(argv)
    sys.path.insert(0, REPO)
    os.environ["TZ"] = "UTC"
    time.tzset()
    clock = Clock()
    os.makedirs(args.out, exist_ok=True)

    print("capturing the screenshots...")
    shots = shoot_home(clock)
    print("capturing README's screen...")
    screen = readme_screen(clock)
    demos = {}
    for name, make in (("chat", demo_chat), ("invite", demo_invite),
                       ("verify", demo_verify)):
        print(f"recording demo-{name}...")
        demos[name] = make(clock)
    print("running the command line...")
    cli = cli_session(clock)
    number = safety_digits(clock)
    shown = json.dumps(demos["verify"], ensure_ascii=False)
    if any(group not in shown for group in number.split()):
        raise SystemExit("site_shots: the recording shows another safety number")

    drop = demos["chat"].pop("drop")
    for name, rec in demos.items():
        with open(os.path.join(args.out, f"demo-{name}.json"), "w") as fh:
            json.dump(rec, fh, ensure_ascii=False, separators=(",", ":"))
            fh.write("\n")
    pages = [(f"shot-{n}", [("alice", s)], False) for n, s in shots.items()]
    for name, rec in demos.items():
        still = list(zip(rec["panes"], replay(rec, rec["still"])))
        pages.append((f"demo-{name}", still, False))
        pages.append((f"demo-{name}-tall", still, True))
        if name == "chat":  # the first screen: each terminal on its own
            pages += [(f"demo-chat-{user}", [pane], False) for user, pane in
                      zip(rec["panes"], still)]
    print("drawing...")
    render(pages, args.out)
    if not args.only_pictures:
        fill(README, "screen", "\n```\n" + screen + "\n```\n")
        fill(PAGE, "cli", html.escape(cli, quote=False))
        fill(PAGE, "safety", safety_svg(number))
        fill(PAGE, "drop", drop_html(drop))
        print("README.md's screen and docs/index.html's session redrawn")


def child(argv) -> None:  # pragma: no cover - runs in the terminal
    _shift_time(int(os.environ[OFFSET_ENV]))
    from phone_a_friend.__main__ import main as paf

    sys.argv = ["paf"] + argv
    paf(argv)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        child(sys.argv[2:])
    else:
        main()
