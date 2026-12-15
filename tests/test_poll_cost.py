# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""A poll's cost does not grow with the users in the directory (PAF-041).

PAF-036's load test found a poll stat'ing every user's identity.json, for
the sidebar's list of people to invite, and every user's beacon. These
tests count the filesystem calls one TUI poll makes with few and with many
strangers in the directory, and check what the caches still notice."""

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from phone_a_friend import store, tui  # noqa: E402
from test_tui import TuiCase  # noqa: E402


def add_strangers(shared, first, count):
    """Users who are no one's contact: an identity file and a beacon each,
    which is all a poll of someone else's looks at."""
    os.makedirs(shared.beacons_dir(), exist_ok=True)
    for i in range(first, first + count):
        name = f"stranger{i}"
        os.makedirs(shared.user_dir(name))
        with open(shared.identity_path(name), "w") as fh:
            json.dump({"name": name}, fh)
        with open(os.path.join(shared.beacons_dir(), f"{name}.dev.json"), "w") as fh:
            json.dump({"v": 2, "entries": {}}, fh)


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class PollCostTest(TuiCase):
    def poll_calls(self, app):
        counts = {"stat": 0, "listdir": 0}
        real_stat, real_listdir = os.stat, os.listdir

        def stat(*args, **kw):
            counts["stat"] += 1
            return real_stat(*args, **kw)

        def listdir(*args, **kw):
            counts["listdir"] += 1
            return real_listdir(*args, **kw)

        with mock.patch.object(os, "stat", stat), \
                mock.patch.object(os, "listdir", listdir):
            app._poll()
        return counts

    def test_a_poll_costs_the_same_with_ten_or_two_hundred_strangers(self):
        a, b = self.make_pair()
        a.write_beacon()
        add_strangers(self.shared, 0, 10)
        app = tui.App(b)
        app._clock = Clock(1000.0)
        app._last_activity = 1000.0
        app.active = ("dm", "alice")
        app._poll()
        few = self.poll_calls(app)
        add_strangers(self.shared, 10, 190)
        app._clock.t = 1001.0
        app._last_activity = 1001.0
        app._poll()  # the new names are looked at once ...
        app._clock.t = 1002.0
        app._last_activity = 1002.0
        many = self.poll_calls(app)  # ... and then not again
        self.assertEqual(few, many)
        self.assertLess(many["stat"], 20)
        # they are all in the sidebar, to be invited
        users = [d for k, d in app.items if k == "usr"]
        self.assertEqual(len(users), 200)

    def test_list_users_checks_only_new_names(self):
        a, b = self.make_pair()
        known = set()
        self.assertEqual(self.shared.list_users(known), ["alice", "bob"])
        self.assertEqual(known, {"alice", "bob"})
        # a directory being registered, not a user yet: checked every time
        os.makedirs(self.shared.user_dir("carol"))
        with mock.patch.object(self.shared, "user_exists",
                               wraps=self.shared.user_exists) as exists:
            self.assertEqual(self.shared.list_users(known), ["alice", "bob"])
            self.assertEqual([c.args for c in exists.call_args_list], [("carol",)])
        with open(self.shared.identity_path("carol"), "w") as fh:
            fh.write("{}")
        self.assertEqual(self.shared.list_users(known), ["alice", "bob", "carol"])
        # an account moved aside goes at once
        os.rename(self.shared.user_dir("carol"), os.path.join(self.tmp, "carol.gone"))
        self.assertEqual(self.shared.list_users(known), ["alice", "bob"])
        # without the set, every name is checked, as before
        self.assertEqual(self.shared.list_users(), ["alice", "bob"])
        os.rename(self.shared.users_dir(), os.path.join(self.tmp, "nobody"))
        self.assertEqual(self.shared.list_users(known), [])
        self.assertEqual(self.shared.list_users(), [])

    def test_an_identity_removed_in_place_goes_at_the_recheck(self):
        a, b = self.make_pair()
        add_strangers(self.shared, 0, 1)
        app = tui.App(b)
        app._clock = Clock(1000.0)
        app._poll()
        self.assertIn(("usr", "stranger0"), app.items)
        os.remove(self.shared.identity_path("stranger0"))
        app._clock.t = 1000.0 + store.RECHECK_EVERY - 1
        app._poll()
        self.assertIn(("usr", "stranger0"), app.items)
        app._clock.t = 1000.0 + store.RECHECK_EVERY
        app._poll()
        self.assertNotIn(("usr", "stranger0"), app.items)


if __name__ == "__main__":
    unittest.main()
