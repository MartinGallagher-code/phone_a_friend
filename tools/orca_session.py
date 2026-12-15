# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Run paf under the Orca screen reader and write down what Orca says
(PAF-033).

Nothing here is simulated but the loudspeaker: a virtual X display
(Xvfb), the AT-SPI accessibility bus, Orca, and GNOME Terminal running
this checkout's ``paf``, driven by xdotool keystrokes. Orca's own logic
decides what to say; its speech-dispatcher client is replaced by one that
writes each utterance to a file, because there is no audio device here.

Ubuntu 24.04 needs::

    apt-get install orca gnome-terminal xvfb xdotool dbus-x11 at-spi2-core

and Orca must run on the Python its ``gi`` was built for (``python3.12``
there; set ``PAF_ORCA_PYTHON`` for another). Then::

    python tools/orca_session.py [SCENARIO ...] [--out docs/orca]

writes ``SCENARIO.txt`` for each scenario (all of them by default), and
``--baseline REF`` runs them on ``tui.py`` as it was at a git ref, to see
what a change did. Each run takes about half a minute.
"""

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: What each scenario does: ("key", xdotool key), ("type", text) or
#: ("bob", a message bob sends alice while it runs)
SCENARIOS = {
    "sidebar": [("key", "Down"), ("key", "Down"), ("key", "Up"), ("key", "Escape")],
    "chat": [("key", "Return"), ("type", "hello bob"), ("key", "Return"),
             ("bob", "are you there?")],
    "menu": [("type", "/menu"), ("key", "Return"), ("key", "Down"),
             ("key", "Down"), ("key", "Escape")],
    "error": [("key", "Return"), ("type", "/nosuch"), ("key", "Return")],
}

#: Orca's customisations file: line-buffer its debug log and stand in for
#: speech-dispatcher with a client that writes what it is asked to say
CUSTOMIZATIONS = '''
import os, time
import orca.debug as d
if d.debugFile is not None:
    d.debugFile = open(d.debugFile.name, "a", buffering=1)
import speechd
_out = open(os.environ["PAF_ORCA_SPOKEN"], "a", buffering=1)

class _Client:
    def __init__(self, *a, **k):
        pass
    def speak(self, text, callback=None, event_types=None):
        _out.write("say %s\\n" % text.replace("\\n", "\\\\n"))
        if callback:
            try:
                callback(speechd.CallbackType.BEGIN)
                callback(speechd.CallbackType.END)
            except Exception:
                pass
    def char(self, c):
        _out.write("char %s\\n" % c)
    key = char
    def list_output_modules(self):
        return ["log"]
    def list_synthesis_voices(self, *a, **k):
        return []
    def get_output_module(self):
        return "log"
    def __getattr__(self, name):
        return lambda *a, **k: None

speechd.SSIPClient = _Client
'''


def make_users(shared: str) -> None:
    """alice and bob, who have accepted each other, carol, whom alice has
    not met, and one unread message from bob."""
    sys.path.insert(0, ROOT)
    from phone_a_friend.store import Session, SharedDir

    sh = SharedDir(shared)
    a = Session.register(sh, "alice", "pw")
    b = Session.register(sh, "bob", "pw")
    Session.register(sh, "carol", "pw")
    a.invite_contact("bob")
    fname, payload = b.list_invites()[0]
    b.accept_invite(fname, payload)
    a.process_replies()
    b.send_message("dm", "alice", "hello from bob")


def bob_says(shared: str, text: str) -> None:
    from phone_a_friend.store import Session, SharedDir

    Session.login(SharedDir(shared), "bob", "pw").send_message("dm", "alice", text)


def clean(raw: str) -> str:
    """Orca's utterances, without its SSML marks; a typed word on one line;
    and a run of rows that are only the pane divider (Orca reads every row
    a redraw changed) counted rather than repeated."""
    out = []
    word = []

    def flush():
        if word:
            out.append("  echo: " + "".join(word))
            word.clear()

    for line in raw.splitlines():
        if line.startswith("== "):
            flush()
            out.append(line)
            continue
        kind, _, text = line.partition(" ")
        if kind == "char":
            word.append(text or " ")
            continue
        flush()
        text = re.sub(r"<mark[^>]*/>", "", text)
        text = re.sub(r"</?speak>", "", text).replace("&gt;", ">").replace("&lt;", "<")
        rows = [r.rstrip() for r in text.split("\\n")]
        blank = 0
        said = []
        for r in rows:
            if r.strip() in ("", "│"):
                blank += 1
                continue
            if blank:
                said.append(f"[{blank} empty row{'s' if blank > 1 else ''}]")
                blank = 0
            said.append(r)
        if blank and said:
            said.append(f"[{blank} empty row{'s' if blank > 1 else ''}]")
        if said:
            out.append("  says: " + said[0])
            out.extend("        " + s for s in said[1:])
    flush()
    return "\n".join(out) + "\n"


def stop(marker: str, rundir: str) -> None:
    """Stop every process of this run, and nothing else: D-Bus starts
    helpers (portals, gvfs, dconf, speech-dispatcher) of its own, so look
    for the run's own variable in each process's environment."""
    tag = ("PAF_ORCA_SPOKEN=" + marker).encode()
    for _ in range(2):
        for pid in os.listdir("/proc"):
            if not pid.isdigit() or int(pid) == os.getpid():
                continue
            try:
                with open(f"/proc/{pid}/environ", "rb") as f:
                    if tag in f.read().split(b"\0"):
                        os.kill(int(pid), signal.SIGTERM)
            except (OSError, ProcessLookupError):
                pass
        time.sleep(1)
    # the document portal's FUSE mount, if it outlived its process
    subprocess.run(["fusermount", "-u", "-z", os.path.join(rundir, "doc")],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def run(name: str, steps, work: str, orca_python: str) -> str:
    shared = os.path.join(work, "shared")
    shutil.rmtree(shared, ignore_errors=True)
    os.mkdir(shared, 0o3770)
    make_users(shared)
    home = os.path.join(work, "home")
    custom = os.path.join(home, ".local", "share", "orca")
    os.makedirs(custom, exist_ok=True)
    with open(os.path.join(custom, "orca-customizations.py"), "w") as f:
        f.write(CUSTOMIZATIONS)
    rundir = os.path.join(work, "run")
    os.makedirs(rundir, mode=0o700, exist_ok=True)
    spoken = os.path.join(work, "spoken.txt")
    open(spoken, "w").close()
    launcher = os.path.join(work, "paf.sh")
    with open(launcher, "w") as f:
        f.write(f"#!/bin/sh\ncd {ROOT}\nexec {sys.executable} -m phone_a_friend\n")
    os.chmod(launcher, 0o755)

    env = dict(os.environ, HOME=home, XDG_RUNTIME_DIR=rundir, DISPLAY=":77",
               LANG="C.UTF-8", LC_ALL="C.UTF-8", PAF_ORCA_SPOKEN=spoken,
               PAF_AUDIT="off", PAF_DIR=shared, PAF_USER="alice",
               PAF_PASSPHRASE="pw")
    env.pop("PYTHONPATH", None)

    def start(*cmd):
        subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)

    def note(text):
        with open(spoken, "a") as f:
            f.write(f"== {text}\n")

    try:
        start("Xvfb", ":77", "-screen", "0", "1280x800x24")
        time.sleep(1)
        out = subprocess.run(["dbus-launch", "--sh-syntax"], env=env,
                             capture_output=True, text=True, check=True).stdout
        for k, v in re.findall(r"(\w+)='([^']*)'", out):
            env[k] = v
        start("/usr/libexec/at-spi-bus-launcher", "--launch-immediately")
        time.sleep(1)
        start("/usr/libexec/at-spi2-registryd")
        time.sleep(1)
        start(orca_python, "/usr/bin/orca", "--replace",
              "--debug-file=" + os.path.join(work, "orca-debug.out"))
        time.sleep(6)
        subprocess.run([orca_python, "/usr/bin/gnome-terminal", "--geometry=100x30",
                        "--", launcher], env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(8)
        open(spoken, "w").close()  # from here on, what the steps cause
        for verb, arg in steps:
            if verb == "key":
                note(f"press {arg}")
                subprocess.run(["xdotool", "key", arg], env=env, check=True)
                time.sleep(2.5)
            elif verb == "type":
                note(f"type {arg!r}")
                subprocess.run(["xdotool", "type", "--delay", "120", arg], env=env, check=True)
                time.sleep(2)
            else:
                note(f"bob sends {arg!r}")
                bob_says(shared, arg)
                time.sleep(4)
    finally:
        stop(spoken, rundir)
    with open(spoken) as f:
        return clean(f.read())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("scenarios", nargs="*", metavar="SCENARIO",
                    help=f"{', '.join(SCENARIOS)} (default: all of them)")
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "orca"))
    ap.add_argument("--baseline", metavar="REF",
                    help="run on phone_a_friend/tui.py as it was at REF")
    args = ap.parse_args(argv)
    names = args.scenarios or list(SCENARIOS)
    unknown = sorted(set(names) - set(SCENARIOS))
    if unknown:
        ap.error("no such scenario: " + ", ".join(unknown))
    orca_python = os.environ.get("PAF_ORCA_PYTHON", "python3.12")
    os.makedirs(args.out, exist_ok=True)
    tui = os.path.join(ROOT, "phone_a_friend", "tui.py")
    saved = None
    if args.baseline:
        saved = open(tui, "rb").read()
        old = subprocess.run(["git", "-C", ROOT, "show", f"{args.baseline}:phone_a_friend/tui.py"],
                             capture_output=True, check=True).stdout
        open(tui, "wb").write(old)
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
            for name in names:
                text = run(name, SCENARIOS[name], work, orca_python)
                suffix = "-baseline" if args.baseline else ""
                path = os.path.join(args.out, f"{name}{suffix}.txt")
                with open(path, "w") as f:
                    f.write(text)
                print(path)
    finally:
        if saved is not None:
            open(tui, "wb").write(saved)
    return 0


if __name__ == "__main__":
    sys.exit(main())
