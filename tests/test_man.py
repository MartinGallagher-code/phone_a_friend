# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""paf(1), written by tools/make_man.py from paf's own parser (PAF-035):
it names every command, option and PAF_* variable there is, and NO_COLOR."""

import argparse
import glob
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import make_man  # noqa: E402

from phone_a_friend import __version__  # noqa: E402
from phone_a_friend.__main__ import build_parser  # noqa: E402


def plain(roff: str) -> str:
    """The page's words, without font changes and escapes."""
    return re.sub(r"\\f[BIR]", "", roff).replace("\\-", "-").replace("\\e", "\\")


class ManPageTest(unittest.TestCase):
    def setUp(self):
        self.page = make_man.render()
        self.text = plain(self.page)

    def test_header(self):
        self.assertIn(f'"phoneafriend {__version__}"', self.page)
        self.assertRegex(self.page, r'\.TH PAF 1 "\d{4}-\d{2}-\d{2}"')
        self.assertIn(f'"{make_man.changelog_date()}"', self.page)
        for section in ("NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "COMMANDS",
                        "ENVIRONMENT", "FILES", "EXIT STATUS", "SEE ALSO"):
            self.assertIn(f".SH {section}\n", self.page)

    def test_every_command_and_option(self):
        parser = build_parser()
        sub = next(a for a in parser._actions
                   if isinstance(a, argparse._SubParsersAction))
        for name, cmd in sub.choices.items():
            self.assertIn(f"\n{name}", self.text)
            for action in cmd._actions:
                for flag in action.option_strings:
                    self.assertIn(flag, self.text, (name, flag))
        for action in parser._actions:
            for flag in action.option_strings:
                self.assertIn(flag, self.text)
        self.assertIn("presence [on|off]", self.text)
        self.assertIn("search terms ...", self.text)
        self.assertIn("send [--to TO] [--group GROUP] text", self.text)

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "docs")),
                         "the sdist has no docs/")
    def test_the_documents_name_only_real_commands(self):
        parser = build_parser()
        sub = next(a for a in parser._actions
                   if isinstance(a, argparse._SubParsersAction))
        paths = glob.glob(os.path.join(ROOT, "docs", "*.rst"))
        for path in paths + [os.path.join(ROOT, "README.md")]:
            with open(path, encoding="utf-8") as fh:
                named = set(re.findall(r"`paf ([a-z][a-z-]*)", fh.read()))
            if path.endswith("archive.rst"):    # a design, not built yet
                named.discard("archive")
            self.assertEqual(named - set(sub.choices), set(), path)

    def test_every_variable_the_code_reads(self):
        read = set()
        for path in glob.glob(os.path.join(ROOT, "phone_a_friend", "*.py")):
            with open(path, encoding="utf-8") as fh:
                read.update(re.findall(r"\b(?:PAF_[A-Z0-9_]+|NO_COLOR)\b", fh.read()))
        documented = {name for name, _ in make_man.ENVIRONMENT}
        self.assertEqual(read, documented)

    def test_escapes(self):
        self.assertEqual(make_man.esc("a\\b --dir -d x-y"), "a\\eb \\-\\-dir \\-d x-y")
        self.assertEqual(make_man.esc(".hidden"), "\\&.hidden")
        self.assertEqual(make_man.esc("'quote"), "\\&'quote")
        # no line of the page starts a request by accident
        for line in self.page.splitlines():
            if line[:1] in (".", "'"):
                self.assertRegex(line, r"^\.(\\\"|[A-Z]{1,2}\b)", line)

    def test_main_writes_the_page(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        out = os.path.join(tmp, "paf.1")
        self.assertEqual(make_man.main([out]), 0)
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.page)

    def test_a_changelog_without_a_dated_section(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        with open(os.path.join(tmp, "CHANGELOG.md"), "w") as fh:
            fh.write("# Changelog\n")
        real = make_man.ROOT
        make_man.ROOT = tmp
        self.addCleanup(setattr, make_man, "ROOT", real)
        with self.assertRaises(SystemExit):
            make_man.changelog_date()


if __name__ == "__main__":
    unittest.main()
