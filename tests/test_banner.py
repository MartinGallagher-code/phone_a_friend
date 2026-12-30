# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""The classification banner (PAF-034): ``banner.json`` in the shared
directory, shown on every TUI screen and around CLI output."""

import contextlib
import curses
import io
import json
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phone_a_friend import __main__ as cli
from phone_a_friend import store, tui
from phone_a_friend.store import Session

from test_tui import FakeScreen, TuiCase, fake_curses


def write_banner(root, data, mode=0o644):
    path = os.path.join(root, "banner.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))
    os.chmod(path, mode)
    return path


class BannerSettingTest(TuiCase):
    """SharedDir.banner(): what it honours and what it ignores."""

    def banner(self, data=None, mode=0o644):
        if data is not None:
            write_banner(self.tmp, data, mode)
        return self.shared.banner()

    def test_no_file_no_banner(self):
        self.assertEqual(self.banner(), (None, None))

    def test_text_and_colour(self):
        self.assertEqual(self.banner({"text": "CUI", "color": "Purple"}),
                         (("CUI", "purple"), None))

    def test_every_colour_is_known_to_the_tui_and_the_cli(self):
        for color in store.BANNER_COLORS:
            self.assertIn(color, tui.BANNER_PAIRS)
            self.assertIn(color, cli.BANNER_ANSI)

    def test_no_colour(self):
        self.assertEqual(self.banner({"text": "UNCLASSIFIED"}),
                         (("UNCLASSIFIED", ""), None))

    def test_unknown_colour_is_shown_without_one(self):
        for color in ("mauve", 3):
            banner, problem = self.banner({"text": "CUI", "color": color})
            self.assertEqual(banner, ("CUI", ""))
            self.assertIn("unknown colour", problem)

    def test_text_is_one_printable_line(self):
        banner, _ = self.banner({"text": " CUI\n//\tSP-PRVCY\x1b[31m "})
        self.assertEqual(banner[0], "CUI // SP-PRVCY [31m")
        banner, _ = self.banner({"text": "X" * 500})
        self.assertEqual(len(banner[0]), store.BANNER_MAX)

    def test_writable_by_others_is_ignored(self):
        for mode in (0o664, 0o646):
            banner, problem = self.banner({"text": "CUI"}, mode)
            self.assertIsNone(banner)
            self.assertIn("a group or other users can write it", problem)

    def test_a_symlink_is_ignored(self):
        target = os.path.join(self.tmp, "elsewhere.json")
        with open(target, "w") as f:
            json.dump({"text": "SECRET"}, f)
        os.symlink(target, os.path.join(self.tmp, "banner.json"))
        banner, problem = self.banner()
        self.assertIsNone(banner)
        self.assertIn("not a regular file", problem)

    def test_owned_by_someone_else_is_ignored(self):
        path = write_banner(self.tmp, {"text": "CUI"})
        real = os.lstat
        owner = os.stat(self.tmp).st_uid

        def lstat(p):
            st = real(p)
            if p != path:
                return st
            return types.SimpleNamespace(st_mode=st.st_mode,
                                         st_uid=owner + 4242)

        with mock.patch.object(store.os, "lstat", lstat):
            banner, problem = self.shared.banner()
        self.assertIsNone(banner)
        self.assertIn("not owned by root or by the shared directory's owner",
                      problem)

    def test_owned_by_root_is_honoured(self):
        path = write_banner(self.tmp, {"text": "CUI"})
        real = os.lstat

        def lstat(p):
            st = real(p)
            if p != path:
                return st
            return types.SimpleNamespace(st_mode=st.st_mode, st_uid=0)

        with mock.patch.object(store.os, "lstat", lstat):
            self.assertEqual(self.shared.banner(), (("CUI", ""), None))

    def test_bad_contents_are_ignored(self):
        for data, why in (
            ("{not json", "ignored"),
            ([1, 2], 'has no "text"'),
            ({"color": "red"}, 'has no "text"'),
            ({"text": 7}, 'has no "text"'),
            ({"text": " \n\t "}, '"text" is empty'),
        ):
            banner, problem = self.banner(data)
            self.assertIsNone(banner, data)
            self.assertIn(why, problem)

    def test_unreadable_file(self):
        write_banner(self.tmp, {"text": "CUI"})
        with mock.patch("builtins.open", side_effect=PermissionError(
                13, "Permission denied")):
            banner, problem = self.shared.banner()
        self.assertIsNone(banner)
        self.assertIn("Permission denied", problem)

    def test_lstat_fails(self):
        with mock.patch.object(store.os, "lstat", side_effect=PermissionError(
                13, "Permission denied")):
            banner, problem = self.shared.banner()
        self.assertIsNone(banner)
        self.assertIn("cannot read", problem)

    def test_root_unreadable(self):
        write_banner(self.tmp, {"text": "CUI"})
        with mock.patch.object(store.os, "stat", side_effect=PermissionError(
                13, "Permission denied")):
            banner, problem = self.shared.banner()
        self.assertIsNone(banner)
        self.assertIn(f"cannot read {self.tmp}", problem)


class Terminal(io.StringIO):
    """Standard output that says it is a terminal."""

    def isatty(self):
        return True


class BannerCliTest(TuiCase):
    """The banner above and below a command's output."""

    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {"PAF_AUDIT": "off",
                                           "PAF_FIPS_WARNING": "0"})
        env.start()
        self.addCleanup(env.stop)
        for var in ("PAF_DIR", "PAF_USER", "PAF_PASSPHRASE", "NO_COLOR"):
            os.environ.pop(var, None)
        Session.register(self.shared, "alice", "pw")

    def run_cli(self, *argv, expect_exit=None, out=None):
        out, err = out or io.StringIO(), io.StringIO()
        code = None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expect_exit)
        return out.getvalue(), err.getvalue()

    def status(self, **kw):
        """``paf status`` as alice: (stdout, stderr)."""
        return self.run_cli("-d", self.tmp, "-u", "alice", "--passphrase",
                            "pw", "status", **kw)

    def test_no_banner(self):
        out, err = self.status()
        self.assertTrue(out.startswith("user: alice"))
        self.assertEqual(err, "")

    def test_above_and_below(self):
        write_banner(self.tmp, {"text": "CUI", "color": "purple"})
        out, _ = self.status()
        lines = out.splitlines()
        self.assertEqual(lines[0], "CUI")
        self.assertEqual(lines[-1], "CUI")
        self.assertEqual(lines.count("CUI"), 2)
        self.assertIn("user: alice", lines)

    def test_below_an_error_too(self):
        write_banner(self.tmp, {"text": "CUI"})
        out, err = self.run_cli("-d", self.tmp, "-u", "alice", "--passphrase",
                                "pw", "read", "--to", "nobody",
                                expect_exit=1)
        self.assertEqual(out.splitlines(), ["CUI", "CUI"])
        self.assertIn("error:", err)

    def test_coloured_on_a_terminal(self):
        write_banner(self.tmp, {"text": "CUI", "color": "purple"})
        out, _ = self.status(out=Terminal())
        line = "\x1b[45;97m  CUI  \x1b[0m"
        self.assertEqual(out.splitlines()[0], line)
        self.assertEqual(out.splitlines()[-1], line)
        os.environ["NO_COLOR"] = "1"
        out, _ = self.status(out=Terminal())
        self.assertEqual(out.splitlines()[0], "CUI")
        # empty is unset, as https://no-color.org has it (PAF-053)
        os.environ["NO_COLOR"] = ""
        out, _ = self.status(out=Terminal())
        self.assertEqual(out.splitlines()[0], line)

    def test_ignored_banner_warns(self):
        write_banner(self.tmp, {"text": "CUI"}, 0o666)
        out, err = self.status()
        self.assertNotIn("CUI", out)
        self.assertIn("warning: ignored", err)

    def test_not_printed_for_the_tui(self):
        write_banner(self.tmp, {"text": "CUI"})
        with mock.patch.object(tui, "run") as run:
            out, _ = self.run_cli("-d", self.tmp, "-u", "alice",
                                  "--passphrase", "pw")
        run.assert_called_once()
        self.assertEqual(out, "")


class Recorder(FakeScreen):
    """A FakeScreen that remembers the row of each thing drawn."""

    def __init__(self, keys=(), rows=24, cols=80):
        super().__init__(keys, rows, cols)
        self.at = []  # (row, text)

    def addnstr(self, y, x, s, n, *attr):
        self.at.append((y, s))
        super().addnstr(y, x, s, n, *attr)

    def addstr(self, y, x, s, *attr):
        self.at.append((y, s))
        super().addstr(y, x, s, *attr)

    def addch(self, y, x, ch, *attr):
        self.at.append((y, ch))
        super().addch(y, x, ch, *attr)

    def hline(self, y, x, ch, n):
        self.at.append((y, ch))
        super().hline(y, x, ch, n)


class BannerTuiTest(TuiCase):
    """The banner on the TUI's top and bottom lines."""

    def test_no_banner_draws_from_the_top(self):
        a = Session.register(self.shared, "alice", "pw")
        _, scr = self.run_app(a, [-1], scr=Recorder())
        self.assertIn(0, {y for y, _ in scr.at})

    def test_banner_on_the_top_and_bottom_lines(self):
        write_banner(self.tmp, {"text": "CUI", "color": "purple"})
        a = Session.register(self.shared, "alice", "pw")
        pairs = []
        scr = Recorder([-1], rows=24, cols=80)
        app = tui.App(a)
        with fake_curses(), mock.patch.object(
                curses, "init_pair", lambda *p: pairs.append(p)):
            app._main(scr)
        self.assertIn((tui.CP_BANNER, curses.COLOR_WHITE,
                       curses.COLOR_MAGENTA), pairs)
        top = [s for y, s in scr.at if y == 0]
        bottom = [s for y, s in scr.at if y == 23]
        self.assertTrue(top and bottom)
        for drawn in (top, bottom):
            self.assertTrue(all(s.strip() == "CUI" for s in drawn))
            self.assertEqual(len(drawn[0]), 80)
            self.assertEqual(drawn[0].index("CUI"), 38)
        # the status line moves up one, above the bottom banner
        self.assertTrue(any(y == 22 and "logged in as alice" in str(s)
                            for y, s in scr.at))

    def test_popups_stay_between_the_banners(self):
        write_banner(self.tmp, {"text": "CUI"})
        a = Session.register(self.shared, "alice", "pw")
        _, scr = self.run_app(a, [curses.KEY_F1, -1, 27], scr=Recorder())
        self.assertIn("help - Up/Down scroll", scr.rendered())
        self.assertTrue(all(s.strip() == "CUI"
                            for y, s in scr.at if y in (0, 23)))

    def test_no_colour_terminal(self):
        write_banner(self.tmp, {"text": "CUI", "color": "red"})
        a = Session.register(self.shared, "alice", "pw")
        scr = Recorder([-1])
        with fake_curses(), mock.patch.object(curses, "has_colors",
                                              lambda: False):
            tui.App(a)._main(scr)
        self.assertTrue(any(y == 0 and s.strip() == "CUI"
                            for y, s in scr.at))

    def test_one_line_terminal(self):
        write_banner(self.tmp, {"text": "CUI"})
        a = Session.register(self.shared, "alice", "pw")
        _, scr = self.run_app(a, [-1], scr=Recorder(rows=1))
        self.assertEqual({s.strip() for y, s in scr.at if y == 0}, {"CUI"})

    def test_clicks_count_from_below_the_banner(self):
        write_banner(self.tmp, {"text": "CUI"})
        a, b = self.make_pair()
        # sidebar row 1 (alice) is the terminal's row 2, under the banner
        app, _ = self.run_app(
            b, [curses.KEY_MOUSE],
            mouse_events=[(0, 2, 2, 0, curses.BUTTON1_CLICKED)],
        )
        self.assertEqual(app.active, ("dm", "alice"))
        app, _ = self.run_app(
            b, [curses.KEY_MOUSE],
            mouse_events=[(0, 2, 1, 0, curses.BUTTON1_CLICKED)],  # header
        )
        self.assertIsNone(app.active)

    def test_every_drawing_call_moves_down_one_line(self):
        rec = Recorder(rows=10)
        scr = tui._Banner(rec, "CUI", 0)
        self.assertEqual(scr.getmaxyx(), (8, 80))
        scr.addstr(0, 0, "a")
        scr.addnstr(0, 0, "b", 1)
        scr.addch(0, 0, "c")
        scr.hline(0, 0, "d", 1)
        self.assertEqual(rec.at, [(1, "a"), (1, "b"), (1, "c"), (1, "d")])
        scr.refresh()  # anything else goes straight to the screen

    def test_ignored_banner_is_on_the_status_line(self):
        write_banner(self.tmp, {"text": "CUI"}, 0o666)
        a = Session.register(self.shared, "alice", "pw")
        app = tui.App(a)
        self.assertIsNone(app.banner)
        self.assertIn("warning: ignored", app.status)


if __name__ == "__main__":
    unittest.main()
