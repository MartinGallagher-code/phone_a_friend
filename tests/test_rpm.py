# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""The RPM's spec template and the script that fills it in (PAF-035).

CI's rpm job builds, installs and runs the RPM on Rocky Linux 8 and 9;
these check, without rpmbuild, what would break it quietly: a placeholder
gone, a packaged file renamed, the changelog's date no longer found."""

import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from phone_a_friend import __version__  # noqa: E402


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class SpecTest(unittest.TestCase):
    def setUp(self):
        self.spec = read("packaging", "phoneafriend.spec.in")

    def test_placeholders_and_no_version_of_its_own(self):
        self.assertIn("Version:        @VERSION@", self.spec)
        self.assertIn("* @DATE@ ", self.spec)
        self.assertNotRegex(self.spec, r"\b\d+\.\d+\.\d+\b")

    def test_the_files_it_packages_exist(self):
        files = self.spec.split("%files", 1)[1].split("%changelog", 1)[0]
        for line in files.splitlines():
            if line.startswith(("%license", "%doc")):
                for name in line.split()[1:]:
                    self.assertTrue(os.path.isfile(os.path.join(ROOT, name)), name)

    def test_it_depends_on_the_distributions_cryptography(self):
        self.assertIn("Requires:       python%{python3_pkgversion}-cryptography", self.spec)
        self.assertIn("%global python3_pkgversion 39", self.spec)
        floor = re.search(r'"cryptography>=([\d.]+)"', read("pyproject.toml")).group(1)
        self.assertIn(f"Requires-Dist: cryptography>={floor}", self.spec)

    def test_rpm_sh_finds_the_version_and_date(self):
        script = read("tools", "rpm.sh")
        version = re.search(r"^version=\$\((.*)\)$", script, re.M).group(1)
        day = re.search(r"^day=\$\((.*)\)$", script, re.M).group(1)
        out = subprocess.run(["bash", "-c", f"{version}; {day}"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.split()
        self.assertEqual(out[0], __version__)
        self.assertRegex(out[1], r"^\d{4}-\d{2}-\d{2}$")

    def test_copr_runs_rpm_sh(self):
        self.assertIn("bash tools/rpm.sh srpm $(outdir)", read(".copr", "Makefile"))


if __name__ == "__main__":
    unittest.main()
