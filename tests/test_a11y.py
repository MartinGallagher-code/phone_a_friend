# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""The TUI for people who cannot see colour, or who use a screen reader
(PAF-033). These tests run with ``NO_COLOR`` set, and ``fake_curses`` gives
every colour pair as 0, so what they see is what a terminal without colour
shows."""

import curses
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from phone_a_friend import tui  # noqa: E402
from phone_a_friend.store import Session  # noqa: E402
from test_tui import FakeScreen, TuiCase, fake_curses  # noqa: E402


class Screen(FakeScreen):
    """Remembers each drawn row's text and attributes, and the cursor."""

    def __init__(self, keys=(), rows=24, cols=80):
        super().__init__(keys, rows, cols)
        self.cells = {}
        self.cursor = None
        self.frames = []

    def addnstr(self, y, x, s, n, *attr):
        super().addnstr(y, x, s, n, *attr)
        self.cells[(y, x)] = (str(s), attr[0] if attr else 0)

    def erase(self):
        self.cells = {}

    def move(self, y, x):
        super().move(y, x)
        self.cursor = (y, x)

    def refresh(self):
        self.frames.append((dict(self.cells), self.cursor))

    def row(self, y, cells=None):
        cells = self.cells if cells is None else cells
        return "".join(t for (r, _), (t, _) in sorted(cells.items()) if r == y)


class A11yTest(TuiCase):
    def setUp(self):
        super().setUp()
        self.a, self.b = self.make_pair()
        Session.register(self.shared, "carol", "pw")

    def run_keys(self, keys):
        scr = Screen(keys)
        app = tui.App(self.a)
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}), fake_curses():
            app._main(scr)
        return app, scr

    def selected(self, cells):
        return [(y, t, a) for (y, x), (t, a) in cells.items()
                if x == 0 and t.startswith(tui.SELECT_MARK)]

    def test_the_selection_is_marked_not_only_coloured(self):
        app, scr = self.run_keys([curses.KEY_DOWN])
        cells, _ = scr.frames[-1]
        (y, text, attr), = self.selected(cells)
        self.assertIn("carol", text)  # Down from bob
        self.assertTrue(attr & curses.A_REVERSE)
        # every other row starts with a space, so the mark is the only one
        for (r, x), (t, _) in cells.items():
            if x == 0 and r != y:
                self.assertFalse(t.startswith(tui.SELECT_MARK), t)

    def test_the_cursor_follows_the_selection_then_returns(self):
        down = curses.KEY_DOWN
        app, scr = self.run_keys([down, down, "h", "i"])
        # after each Down, the cursor is on the selected row, at its start
        for cells, cursor in scr.frames[1:3]:
            (y, text, _), = self.selected(cells)
            self.assertEqual(cursor, (y, 0), text)
        # after typing, it is back in the input line, after what was typed
        cells, cursor = scr.frames[-1]
        self.assertEqual(cursor, app._cursor_at)
        self.assertNotEqual(cursor[1], 0)

    def test_menus_mark_the_chosen_line(self):
        app, scr = self.run_keys([curses.KEY_DOWN] + list("/menu") + [10, curses.KEY_DOWN, 27])
        marked = [(t, a, cur) for cells, cur in scr.frames for (y, x), (t, a) in cells.items()
                  if x > 0 and t.startswith(tui.SELECT_MARK)]
        self.assertTrue(marked)
        for text, attr, _ in marked:
            self.assertTrue(attr & curses.A_REVERSE, text)

    def test_every_state_is_in_the_text(self):
        """With no colour at all, unread counts, verified and changed keys,
        invites and pending invites still read as text. (A refused message
        is a notice in words: see ``Session.load_messages``.)"""
        _, key, _ = self.a.safety_number("bob")
        self.a.confirm_key("bob", key)
        self.b.send_message("dm", "alice", "hello")
        dave = Session.register(self.shared, "dave", "pw")
        dave.invite_contact("alice")
        self.a.invite_contact("carol")
        app, scr = self.run_keys([])
        side = [scr.row(y) for y in range(scr.rows)]
        text = "\n".join(side)
        self.assertRegex(text, r"bob ✓ ●1")      # verified, one unread
        self.assertIn("✉ dave (chat)", text)      # an invite to answer
        self.assertIn("carol (invited...)", text)  # one we sent
        self.a.config["key_changes"]["bob"] = key
        self.assertEqual(app._key_mark("bob"), " !")

    def test_no_color(self):
        """NO_COLOR set: no colour pair is made, and the selection is marked
        and in reverse video. Unset: the selection is the CP_SELECT bar
        (reverse video on it would undo the bar) and still marked."""
        for value, made in (("", True), ("1", False)):
            pairs = []
            with mock.patch.dict(os.environ, {"NO_COLOR": value}), fake_curses(), \
                    mock.patch.object(curses, "init_pair", lambda *a: pairs.append(a)), \
                    mock.patch.object(curses, "color_pair", lambda n: n << 8):
                scr = Screen([curses.KEY_DOWN])
                tui.App(self.a)._main(scr)
            self.assertEqual(bool(pairs), made, value)
            (_, text, attr), = self.selected(scr.frames[-1][0])
            if made:
                self.assertEqual(attr, tui.CP_SELECT << 8)
            else:
                self.assertEqual(attr, curses.A_REVERSE)


if __name__ == "__main__":
    unittest.main()
