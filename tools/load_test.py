#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""Load test for a shared directory: how many users can share it (PAF-036).

Every open ``paf`` polls the shared directory about every 0.4 s, and every
poll lists and stats files there. On NFS each of those calls can be a round
trip to the server, so what limits a site is the number of filesystem
operations all its clients make together. This script measures it, by
running the TUI's own poll (``tui.App._poll``) for many users at once.

    python tools/load_test.py setup --dir DIR --users 100
    python tools/load_test.py run --dir DIR --seconds 60 --json out.json

``setup`` registers ``--users`` users in DIR (an empty directory, on the
filesystem to be measured), makes each a contact of the next ``--contacts``
users round a ring, and puts every ``--group-size`` consecutive users in a
group. ``run`` logs them all in, spread over ``--procs`` processes, and has
each poll as an open TUI would, with its conversation with the previous user
open, while ``--rate`` messages a second go round the ring. It reports:

* filesystem calls per poll and per second, by kind, counted in the
  process: ``readdir`` (listdir), ``getattr`` (stat, lstat and the checks
  built on them), ``open`` and ``modify`` (rename, unlink, mkdir, chmod);
* the server's view where the client can see it: on Linux, the NFS client's
  own count of operations for the mount (``/proc/self/mountstats``), before
  and after, so the operations the attribute cache saved are not counted;
* CPU seconds the clients used, per user per second;
* delivery latency, from ``send_message`` returning to the recipient's poll
  showing the message, as median, 95th percentile and maximum;
* how often each user really polled, against the 0.4 s an idle TUI aims at;
  a client that cannot keep up polls less often, which the numbers show.

All the users run on this one host, so CPU and the poll rate are this host's;
the filesystem calls per poll do not depend on that. The passphrase KDF is
cut to 1000 iterations for the test users only, since it costs at login, not
while polling.
"""

import argparse
import builtins
import json
import multiprocessing
import os
import random
import resource
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("PAF_AUDIT", "off")
os.environ.setdefault("PAF_FIPS_WARNING", "0")

from phone_a_friend import crypto, tui  # noqa: E402
from phone_a_friend.store import Session, SharedDir  # noqa: E402

PASSPHRASE = "load test passphrase"
TEST_ITERATIONS = 1000


def user_name(i: int) -> str:
    return f"u{i:04d}"


# ------------------------------------------------------------------ setup
def setup(root: str, users: int, contacts: int, group_size: int) -> dict:
    """Register the users and connect them; returns what was made."""
    crypto.PBKDF2_ITERATIONS = TEST_ITERATIONS
    shared = SharedDir(root)
    shared.ensure_root()
    names = [user_name(i) for i in range(users)]
    sessions = {n: Session.register(shared, n, PASSPHRASE) for n in names}

    def settle():
        for s in sessions.values():
            for fname, payload in s.list_invites():
                s.accept_invite(fname, payload)
        for s in sessions.values():
            s.process_replies()

    for i, name in enumerate(names):
        for step in range(1, min(contacts, users - 1) + 1):
            other = names[(i + step) % users]
            if other not in sessions[name].config["contacts"]:
                sessions[name].invite_contact(other)
        if i % 50 == 49:
            settle()
    settle()
    groups = 0
    if group_size > 1:
        for start in range(0, users - group_size + 1, group_size):
            owner = sessions[names[start]]
            gid = owner.create_group(f"g{start // group_size}")
            for other in names[start + 1:start + group_size]:
                owner.invite_group(gid, other)
            groups += 1
        settle()
    return {"users": users, "contacts": contacts, "group_size": group_size,
            "groups": groups}


# -------------------------------------------------------------- counting
KINDS = ("readdir", "getattr", "open", "modify")


class Counter:
    """Counts filesystem calls made in this process, by kind."""

    def __init__(self):
        self.counts = dict.fromkeys(KINDS, 0)
        self._real = {}

    def install(self):
        wrap = {
            "readdir": [(os, "listdir"), (os, "scandir")],
            "getattr": [(os, "stat"), (os, "lstat")],
            "open": [(os, "open"), (builtins, "open")],
            "modify": [(os, "replace"), (os, "rename"), (os, "unlink"),
                       (os, "mkdir"), (os, "rmdir"), (os, "chmod")],
        }
        for kind, targets in wrap.items():
            for module, attr in targets:
                real = getattr(module, attr)
                self._real[(module, attr)] = real
                setattr(module, attr, self._counting(kind, real))

    def _counting(self, kind, real):
        counts = self.counts

        def call(*args, **kwargs):
            counts[kind] += 1
            return real(*args, **kwargs)

        return call

    def snapshot(self) -> dict:
        return dict(self.counts)


def nfs_ops(root: str, stats: str = "/proc/self/mountstats"):
    """{op: count} from the NFS client for the mount holding ``root``, or
    None when it is not on NFS (or this is not Linux)."""
    try:
        with open(stats) as f:
            text = f.read()
    except OSError:
        return None
    root = os.path.realpath(root)
    best, ops = "", None
    for block in text.split("device ")[1:]:
        words = block.split()
        # "server:/export mounted on /mnt with fstype nfs4 statvers=1.1"
        if len(words) < 7 or not words[6].startswith("nfs"):
            continue
        mount = words[3]
        if not (root == mount or root.startswith(mount.rstrip("/") + "/")):
            continue
        if len(mount) <= len(best):
            continue
        counts = {}
        in_ops = False
        for line in block.splitlines():
            line = line.strip()
            if line.startswith("per-op statistics"):
                in_ops = True
                continue
            if in_ops and ":" in line:
                op, _, rest = line.partition(":")
                fields = rest.split()
                if fields and fields[0].isdigit():
                    counts[op] = int(fields[0])
        best, ops = mount, counts
    return ops


# ------------------------------------------------------------------- run
def _worker(root, names, ring, users, seconds, rate, poll_ms, start_at, queue):
    crypto.PBKDF2_ITERATIONS = TEST_ITERATIONS
    shared = SharedDir(root)
    apps = {}
    for name in names:
        app = tui.App(Session.login(shared, name, PASSPHRASE))
        prev = ring[name][0]
        if prev in app.s.config["contacts"]:
            app.active = ("dm", prev)
        app._poll()  # load what is there before the clock starts
        apps[name] = app
    counter = Counter()
    counter.install()
    rng = random.Random(hash(tuple(names)))
    latencies = []
    polls = 0
    sent = 0
    seen = {name: set(app.msg_cache.get(_conv(app), {})) for name, app in apps.items()}
    while time.time() < start_at:
        time.sleep(0.01)
    usage0 = resource.getrusage(resource.RUSAGE_SELF)
    before = counter.snapshot()
    end = start_at + seconds
    next_poll = {name: start_at + rng.random() * poll_ms / 1000 for name in names}
    # this process's share of the messages: rate * len(names) / users a second
    send_every = users / (rate * len(names)) if rate > 0 else None
    next_send = start_at + (rng.random() * send_every if send_every else seconds + 1)
    while True:
        now = time.time()
        if now >= end:
            break
        if send_every and now >= next_send:
            sender = rng.choice(names)
            nxt = ring[sender][1]
            if nxt in apps[sender].s.config["contacts"]:
                apps[sender].s.send_message("dm", nxt, f"load {time.time():.6f}")
                sent += 1
            next_send += send_every
        name = min(next_poll, key=next_poll.get)
        if next_poll[name] > now:
            time.sleep(min(next_poll[name] - now, 0.01))
            continue
        app = apps[name]
        app._last_activity = now  # an open TUI in use, not an idle one
        app._poll()
        polls += 1
        cache = app.msg_cache.get(_conv(app), {})
        arrived = time.time()
        for fname in set(cache) - seen[name]:
            text = cache[fname].get("text", "")
            if text.startswith("load "):
                latencies.append(arrived - float(text[5:]))
        seen[name] = set(cache)
        next_poll[name] = max(next_poll[name] + poll_ms / 1000, time.time())
    after = counter.snapshot()
    usage1 = resource.getrusage(resource.RUSAGE_SELF)
    cpu = (usage1.ru_utime - usage0.ru_utime) + (usage1.ru_stime - usage0.ru_stime)
    queue.put({
        "polls": polls,
        "sent": sent,
        "cpu": cpu,
        "calls": {k: after[k] - before[k] for k in KINDS},
        "latencies": latencies,
    })


def _conv(app):
    return app.s.conv_key(*app.active) if app.active else ""


def run(root, seconds, rate, procs, poll_ms):
    shared = SharedDir(root)
    names = sorted(shared.list_users())
    if not names:
        raise SystemExit(f"no users in {root}: run setup first")
    ring = {n: (names[i - 1], names[(i + 1) % len(names)]) for i, n in enumerate(names)}
    procs = max(1, min(procs, len(names)))
    shares = [names[i::procs] for i in range(procs)]
    queue = multiprocessing.Queue()
    # time to log in, which is slow for many users, before anyone starts
    start_at = time.time() + 2 + 0.05 * len(names) / procs
    workers = [
        multiprocessing.Process(
            target=_worker,
            args=(root, share, ring, len(names), seconds, rate, poll_ms, start_at,
                  queue),
        )
        for share in shares
    ]
    for w in workers:
        w.start()
    while time.time() < start_at:
        time.sleep(0.01)
    nfs_before = nfs_ops(root)
    results = [queue.get() for _ in workers]
    nfs_after = nfs_ops(root)
    for w in workers:
        w.join()
    return summarize(names, seconds, rate, procs, poll_ms, results,
                     nfs_before, nfs_after)


def summarize(names, seconds, rate, procs, poll_ms, results, nfs_before, nfs_after):
    users = len(names)
    polls = sum(r["polls"] for r in results)
    calls = {k: sum(r["calls"][k] for r in results) for k in KINDS}
    total = sum(calls.values())
    lat = sorted(x for r in results for x in r["latencies"])
    out = {
        "users": users,
        "seconds": seconds,
        "procs": procs,
        "poll_ms": poll_ms,
        "rate": rate,
        "sent": sum(r["sent"] for r in results),
        "delivered": len(lat),
        "polls": polls,
        "polls_per_user_per_s": round(polls / users / seconds, 3),
        "target_polls_per_user_per_s": round(1000 / poll_ms, 3),
        "calls_per_poll": {k: round(v / max(polls, 1), 1) for k, v in calls.items()},
        "calls_per_poll_total": round(total / max(polls, 1), 1),
        "calls_per_s": round(total / seconds),
        "cpu_s_per_user_per_s": round(sum(r["cpu"] for r in results) / users / seconds, 5),
        "cpu_ms_per_poll": round(1000 * sum(r["cpu"] for r in results) / max(polls, 1), 2),
        "latency_s": None,
        "nfs_ops_per_s": None,
    }
    if lat:
        out["latency_s"] = {
            "median": round(statistics.median(lat), 3),
            "p95": round(lat[int(0.95 * (len(lat) - 1))], 3),
            "max": round(lat[-1], 3),
        }
    if nfs_before is not None and nfs_after is not None:
        diff = {op: nfs_after.get(op, 0) - nfs_before.get(op, 0) for op in nfs_after}
        out["nfs_ops_per_s"] = {
            op: round(n / seconds, 1) for op, n in sorted(diff.items()) if n
        }
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("setup", help="register and connect the test users")
    p.add_argument("--dir", required=True)
    p.add_argument("--users", type=int, default=10)
    p.add_argument("--contacts", type=int, default=3,
                   help="contacts each user makes, round a ring (default 3)")
    p.add_argument("--group-size", type=int, default=5,
                   help="users in each group, 0 for none (default 5)")
    p = sub.add_parser("run", help="poll and send as open TUIs would")
    p.add_argument("--dir", required=True)
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--rate", type=float, default=1.0,
                   help="messages a second, across all users (default 1)")
    p.add_argument("--procs", type=int, default=os.cpu_count() or 1)
    p.add_argument("--poll-ms", type=int, default=tui.POLL_MS)
    p.add_argument("--json", help="also write the results to this file")
    args = parser.parse_args(argv)
    if args.cmd == "setup":
        made = setup(args.dir, args.users, args.contacts, args.group_size)
        print(json.dumps(made))
        return 0
    out = run(args.dir, args.seconds, args.rate, args.procs, args.poll_ms)
    text = json.dumps(out, indent=2)
    print(text)
    if args.json:
        with open(args.json, "w") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
