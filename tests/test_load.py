# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Martin J. Gallagher

"""tools/load_test.py, the shared-directory load test (PAF-036), run small:
it must keep working as the client changes, since its numbers are in the
docs."""

import os
import shutil
import sys
import tempfile
import contextlib
import io
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import load_test  # noqa: E402

from phone_a_friend import crypto  # noqa: E402

MOUNTSTATS = """\
device rootfs mounted on / with fstype rootfs
device srv:/export mounted on {mount} with fstype nfs4 statvers=1.1
\topts:\trw,vers=4.2,actimeo=3
\tper-op statistics
\t        NULL: 0 0 0 0 0 0 0 0
\t     GETATTR: 120 120 0 1 2 3 4 5
\t     READDIR: 7 7 0 1 2 3 4 5
device srv:/other mounted on {mount}/deeper with fstype nfs statvers=1.1
\tper-op statistics
\t     GETATTR: 9 9 0 1 2 3 4 5
device /dev/vda mounted on /data with fstype ext4
"""


class LoadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paf-load-")
        self.iterations = crypto.PBKDF2_ITERATIONS
        self.addCleanup(setattr, crypto, "PBKDF2_ITERATIONS", self.iterations)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_setup_and_run(self):
        root = os.path.join(self.tmp, "shared")
        os.mkdir(root)
        made = load_test.setup(root, users=4, contacts=1, group_size=2)
        self.assertEqual(made["groups"], 2)
        out = load_test.run(root, seconds=2, rate=4, procs=2, poll_ms=100)
        self.assertEqual(out["users"], 4)
        self.assertGreater(out["polls"], 0)
        self.assertGreater(out["calls_per_poll"]["readdir"], 0)
        self.assertGreater(out["calls_per_poll"]["getattr"], 0)
        self.assertGreater(out["sent"], 0)
        self.assertGreater(out["delivered"], 0)
        self.assertLessEqual(out["latency_s"]["median"], out["latency_s"]["max"])
        self.assertIsNone(out["nfs_ops_per_s"])  # not on NFS

    def test_run_needs_users(self):
        with self.assertRaises(SystemExit):
            load_test.run(self.tmp, seconds=1, rate=1, procs=1, poll_ms=100)

    def test_nfs_ops(self):
        mount = os.path.join(self.tmp, "mnt")
        os.makedirs(os.path.join(mount, "deeper"))
        stats = os.path.join(self.tmp, "mountstats")
        with open(stats, "w") as f:
            f.write(MOUNTSTATS.format(mount=mount))
        self.assertEqual(
            load_test.nfs_ops(mount, stats), {"NULL": 0, "GETATTR": 120, "READDIR": 7}
        )
        # the deepest mount holding the directory is the one that counts
        self.assertEqual(load_test.nfs_ops(os.path.join(mount, "deeper", "x"), stats),
                         {"GETATTR": 9})
        self.assertIsNone(load_test.nfs_ops("/data/paf", stats))
        self.assertIsNone(load_test.nfs_ops(mount, os.path.join(self.tmp, "none")))

    def test_summary_with_nfs(self):
        result = {"polls": 10, "sent": 1, "cpu": 0.5, "latencies": [0.2],
                  "calls": dict.fromkeys(load_test.KINDS, 5)}
        out = load_test.summarize(["a", "b"], 5, 1, 1, 400, [result],
                                  {"GETATTR": 10, "READ": 3}, {"GETATTR": 60, "READ": 3})
        self.assertEqual(out["nfs_ops_per_s"], {"GETATTR": 10.0})
        self.assertEqual(out["calls_per_poll_total"], 2.0)  # 4 kinds x 5, over 10 polls
        self.assertEqual(out["latency_s"], {"median": 0.2, "p95": 0.2, "max": 0.2})

    def test_main(self):
        root = os.path.join(self.tmp, "shared")
        os.mkdir(root)
        out = os.path.join(self.tmp, "out.json")
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(load_test.main(["setup", "--dir", root, "--users", "2",
                                             "--group-size", "0"]), 0)
            self.assertEqual(load_test.main(["run", "--dir", root, "--seconds", "1",
                                             "--procs", "1", "--json", out]), 0)
        self.assertIn('"users": 2', printed.getvalue())
        self.assertTrue(os.path.getsize(out) > 0)


if __name__ == "__main__":
    unittest.main()
