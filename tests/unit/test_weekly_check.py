# SPDX-License-Identifier: AGPL-3.0-or-later
"""The weekly check reads one fixed part after the other, so the whole backup gets its turn."""
import glob
import os
import shutil
import subprocess
import tempfile
import unittest

import _env  # noqa: F401

from bro import backup, core, recovery
from test_locks import LOCKED, Cleanup

DAMAGED = "restic repair packs " + "ab" * 32 + "\n"


class WeeklyCheck(Cleanup):
    def setUp(self):
        super().setUp()
        self.check, self.subsets = subprocess.CompletedProcess([], 0, "", ""), []
        fake = backup.restic.side_effect

        def restic(d, *a, **k):
            if "check" in a:
                self.subsets.append(a[-1])
                return self.check
            return fake(d, *a, **k)
        backup.restic.side_effect = restic

    def week(self):
        core.update_dest(self.d["id"], last_check=None)
        backup.run_backup(self.d["id"])
        return core.get_dest(self.d["id"])

    def test_every_part_in_turn(self):
        for _ in range(34):
            self.week()
        self.assertEqual(self.subsets, [f"--read-data-subset={n}/33" for n in [*range(1, 34), 1]])

    def test_only_once_a_week(self):
        self.week()
        backup.run_backup(self.d["id"])
        self.assertEqual(len(self.subsets), 1)

    def test_a_check_that_did_not_run_keeps_its_turn(self):
        self.week()
        for out in (LOCKED, "Fatal: connection refused\n"):
            self.check = subprocess.CompletedProcess([], 1, "", out)
            self.assertEqual(self.week()["last_check_part"], 1)
        self.assertEqual(self.subsets[1:], ["--read-data-subset=2/33"] * 2)

    def test_damage_does_not_block_the_next_parts(self):
        self.check = subprocess.CompletedProcess([], 1, "", DAMAGED)
        d = self.week()
        self.assertIn("Integrity check found problems", d["last_error"])
        self.assertEqual(d["full_check"]["packs"], ["ab" * 32])
        self.check = subprocess.CompletedProcess([], 0, "", "")
        d = self.week()
        self.assertIsNone(d["last_error"])
        self.assertFalse(d["full_check"]["ok"])  # still red until repaired
        self.assertEqual(self.subsets[-1], "--read-data-subset=2/33")

    def test_not_in_the_key_copy(self):
        self.week()
        self.assertNotIn("last_check_part", recovery.recovery_bundle(core.load_state())["destinations"][0])


@unittest.skipUnless(shutil.which(core.RESTIC) or os.path.exists(core.RESTIC), "needs the restic binary")
class RealRestic(unittest.TestCase):
    def test_a_damaged_file_is_found_in_exactly_one_part(self):
        repo, src = tempfile.mkdtemp(), tempfile.mkdtemp()
        with open(os.path.join(src, "f"), "wb") as f:
            f.write(os.urandom(1024 ** 2))
        env = dict(os.environ, RESTIC_REPOSITORY=repo, RESTIC_PASSWORD="test-password-1")

        def r(*args):
            return subprocess.run([core.RESTIC, *args], env=env, capture_output=True, text=True, timeout=120)
        r("init")
        r("backup", src)
        pack = max(glob.glob(os.path.join(repo, "data", "*", "*")), key=os.path.getsize)
        os.chmod(pack, 0o600)
        with open(pack, "r+b") as f:
            f.seek(1000)
            byte = f.read(1)
            f.seek(1000)
            f.write(bytes([byte[0] ^ 1]))
        bad = [n for n in range(1, backup.CHECK_PARTS + 1)
               if r("check", f"--read-data-subset={n}/{backup.CHECK_PARTS}").returncode]
        self.assertEqual(bad, [int(os.path.basename(pack)[:2], 16) % backup.CHECK_PARTS + 1])


del Cleanup  # its own tests run in test_locks

if __name__ == "__main__":
    unittest.main()
