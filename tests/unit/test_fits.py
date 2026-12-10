# SPDX-License-Identifier: AGPL-3.0-or-later
"""A first backup that cannot fit in the space the bro gave is not started."""
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import _env

from bro import alarm, backup, core
from test_alarm import item
from test_peers import mk_dest

GIB = core.GIB


class Fits(unittest.TestCase):
    def setUp(self):
        _env.reset()
        core.sources_size.clear()
        self.d = mk_dest()
        self.calls = []
        ok = subprocess.CompletedProcess([], 0, "", "")
        for p in (mock.patch.object(backup.procs, "ensure_tunnel"), mock.patch.object(backup, "ensure_repo"),
                  mock.patch.object(backup, "restic_env", return_value={}), mock.patch.object(backup, "notify"),
                  mock.patch.object(alarm, "notify"), mock.patch.object(alarm, "inspect", return_value=([], [])),
                  mock.patch.object(backup, "restic", return_value=ok),
                  mock.patch.object(backup, "restic_backup", side_effect=lambda *a, **k: self.calls.append(1) or (
                      {"data_added": 1, "data_added_packed": 1, "total_bytes_processed": 1, "files_new": 0, "files_changed": 0,
                       "files_unmodified": 1}, None, [item("photos", 0, 0, 1, "s2")]))):
            p.start()
        self.addCleanup(mock.patch.stopall)

    def run_with(self, quota_gib, usage, size):
        with mock.patch.object(backup.procs, "pair_call", return_value={"usage": usage, "quota_gib": quota_gib}), \
                mock.patch.object(backup, "sources_bytes", return_value=size):
            backup.run_backup(self.d["id"])
        return core.get_dest(self.d["id"])

    def test_too_big_is_not_started(self):
        d = self.run_with(100, 869 * 1024 ** 2, int(763.5 * GIB))
        self.assertEqual(self.calls, [])
        self.assertIn("Not started: your folders hold 763.5 GiB, and Bob gave you 100 GiB", d["last_error"])

    def test_start_anyway_skips_the_estimate_once(self):
        d = self.run_with(100, 0, 763 * GIB)
        self.assertTrue(d["no_room"])
        self.assertIn("Start anyway lets the backup try", d["last_error"])
        core.update_dest(self.d["id"], fit_override={"key": backup.sources_key(d=d)})
        d = self.run_with(100, 0, 763 * GIB)
        self.assertEqual(self.calls, [1])
        self.assertTrue(d["last_ok"])
        self.assertIsNone(d.get("fit_override"))  # gone after a good backup: the next change is checked again

    def test_start_anyway_is_for_these_folders_only(self):
        core.update_dest(self.d["id"], fit_override={"key": "other folders"})
        self.run_with(100, 0, 763 * GIB)
        self.assertEqual(self.calls, [])

    def test_fits_and_later_backups_are_not_measured(self):
        d = self.run_with(100, 0, 90 * GIB)
        self.assertEqual(self.calls, [1])
        self.assertTrue(d["last_ok"])
        with mock.patch.object(backup, "sources_bytes", side_effect=AssertionError("measured again")), \
                mock.patch.object(backup.procs, "pair_call", return_value={"usage": 95 * GIB, "quota_gib": 100}):
            backup.run_backup(self.d["id"])  # same folders as last time: only the quota check counts
        self.assertEqual(len(self.calls), 2)

    def test_folders_added_are_checked_again(self):
        self.run_with(100, 0, 90 * GIB)
        with core.mutate() as st:
            st["settings"]["sources"] = ["/nas/photos", "/nas/videos"]
        d = self.run_with(100, 80 * GIB, 500 * GIB)
        self.assertIn("Not started", d["last_error"])

    def test_backup_from_before_1_2_is_not_a_first_backup(self):
        # The screenshot case: backed up with 1.1.x (no folders recorded), 685.9 GiB of 1000 GiB used.
        core.update_dest(self.d["id"], last_ok=core.iso(core.now()), history=[{"added": 2 * GIB}])
        with mock.patch.object(backup, "estimate_added", return_value=1 * GIB) as est, \
                mock.patch.object(backup, "sources_bytes", side_effect=AssertionError("measured as a first backup")):
            d = self.run_with(1000, int(685.9 * GIB), int(763.7 * GIB))
        est.assert_not_called()  # 314 GiB free: plenty of room
        self.assertEqual(self.calls, [1])
        self.assertIsNone(d["last_error"])

    def test_interrupted_first_backup_counts_what_is_there(self):
        with mock.patch.object(backup, "estimate_added", return_value=70 * GIB) as est:
            d = self.run_with(1000, int(685.9 * GIB), int(763.7 * GIB))
        est.assert_called_once()  # rough estimate fits, the dry run says exactly
        self.assertEqual(self.calls, [1])
        self.assertIsNone(d["last_error"])

    def test_interrupted_first_backup_that_cannot_fit(self):
        with mock.patch.object(backup, "estimate_added") as est:
            d = self.run_with(500, 400 * GIB, 900 * GIB)
        est.assert_not_called()
        self.assertEqual(self.calls, [])
        self.assertIn("400.0 GiB of it may already be at Bob", d["last_error"])

    def test_other_folders_with_the_data_already_there(self):
        self.run_with(1000, 0, 1 * GIB)
        with core.mutate() as st:
            st["settings"]["sources"] = ["/nas/data/photos", "/nas/data/docs"]
        with mock.patch.object(backup, "estimate_added", return_value=0) as est:
            d = self.run_with(1000, int(685.9 * GIB), int(763.7 * GIB))
        est.assert_called_once()
        self.assertEqual(len(self.calls), 2)
        self.assertIsNone(d["last_error"])

    def test_a_started_first_backup_is_not_measured_again(self):
        # the first backup was interrupted (window, update): the next try trusts the check it passed
        with mock.patch.object(backup, "restic_backup", side_effect=RuntimeError("interrupted")):
            self.run_with(1000, 0, 700 * GIB)
        self.assertEqual(core.get_dest(self.d["id"])["fit_ok"]["quota"], 1000)
        with mock.patch.object(backup, "sources_bytes", side_effect=AssertionError("measured again")):
            d = self.run_with_measured(1000, 300 * GIB)
        self.assertEqual(self.calls, [1])
        self.assertTrue(d["last_ok"])
        self.assertIsNone(d.get("fit_ok"))

    def run_with_measured(self, quota_gib, usage):
        with mock.patch.object(backup.procs, "pair_call", return_value={"usage": usage, "quota_gib": quota_gib}):
            backup.run_backup(self.d["id"])
        return core.get_dest(self.d["id"])

    def test_less_space_than_when_it_passed_checks_again(self):
        with mock.patch.object(backup, "restic_backup", side_effect=RuntimeError("interrupted")):
            self.run_with(1000, 0, 700 * GIB)
        d = self.run_with(500, 100 * GIB, 700 * GIB)
        self.assertIn("Not started", d["last_error"])

    def test_measurement_survives_a_restart(self):
        src = tempfile.mkdtemp()
        with open(os.path.join(src, "f"), "wb") as f:
            f.write(b"x" * 1234)
        with core.mutate() as st:
            st["settings"]["sources"] = [src]
        self.assertEqual(backup.sources_bytes(), 1234)
        core.sources_size.clear()  # the app restarted
        with mock.patch.object(backup, "tree_size", side_effect=AssertionError("walked again")):
            self.assertEqual(backup.sources_bytes(), 1234)
        with core.mutate() as st:
            for m in st["sources_measured"].values():
                m["at"] -= backup.SIZE_FRESH + 1
        core.sources_size.clear()
        self.assertEqual(backup.sources_bytes(), 1234)  # older than a week: measured again
        with core.mutate() as st:
            st["settings"]["sources"] = [src, tempfile.mkdtemp()]
        with mock.patch.object(backup, "tree_size", return_value=5) as walk:
            self.assertEqual(backup.sources_bytes(), 10)  # other folders: measured again
        self.assertEqual(walk.call_count, 2)

    def test_no_quota_no_check(self):
        self.run_with(0, 0, 10 ** 15)
        self.assertEqual(self.calls, [1])

    def later(self, usage, history_added, added):
        self.run_with(100, 0, 1 * GIB)  # a first backup that fits
        core.update_dest(self.d["id"], history=[{"added": history_added}])
        with mock.patch.object(backup, "estimate_added", return_value=added) as est:
            d = self.run_with(100, usage, 1 * GIB)
        return d, est

    def test_later_backup_with_room_is_not_dry_run(self):
        d, est = self.later(10 * GIB, 1 * GIB, 0)
        est.assert_not_called()
        self.assertEqual(len(self.calls), 2)

    def test_later_backup_that_does_not_fit_sends_nothing(self):
        d, est = self.later(95 * GIB, 2 * GIB, 8 * GIB)
        est.assert_called_once()
        self.assertEqual(len(self.calls), 1)
        self.assertIn("this backup would add 8.0 GiB at Bob, and only 5.0 GiB", d["last_error"])
        self.assertIn("Nothing was sent", d["last_error"])

    def test_later_backup_that_fits_runs(self):
        d, est = self.later(95 * GIB, 2 * GIB, 3 * GIB)
        est.assert_called_once()
        self.assertEqual(len(self.calls), 2)
        self.assertIsNone(d["last_error"])

    def test_unknown_estimate_does_not_block(self):
        d, est = self.later(95 * GIB, 2 * GIB, None)
        self.assertEqual(len(self.calls), 2)


@unittest.skipUnless(shutil.which(core.RESTIC), "needs the restic binary")
class DryRun(unittest.TestCase):
    def test_estimate_matches_what_restic_adds(self):
        _env.reset()
        d = mk_dest()
        repo, src = tempfile.mkdtemp(), tempfile.mkdtemp()
        env = dict(os.environ, RESTIC_REPOSITORY=repo, RESTIC_PASSWORD="pw-test-1", RESTIC_CACHE_DIR=tempfile.mkdtemp())
        subprocess.run([core.RESTIC, "init"], env=env, capture_output=True, check=True)
        with open(os.path.join(src, "a"), "wb") as f:
            f.write(os.urandom(3_000_000))
        item = {"key": "x", "root": src, "target": ".", "cwd": src}
        with mock.patch.object(backup, "restic_env", return_value=env):
            first = backup.estimate_added(d, [item], dict(core.settings(), name="Alice"))
            subprocess.run(backup.backup_args(d, item, core.settings(), "alice"), cwd=src, env=env, capture_output=True, check=True)
            again = backup.estimate_added(d, [item], dict(core.settings(), name="Alice"))
        self.assertGreater(first, 2_900_000)
        self.assertLess(again, 100_000)  # nothing new: only a little metadata
        self.assertEqual(os.listdir(os.path.join(repo, "snapshots")).__len__(), 1)  # the dry runs wrote nothing


if __name__ == "__main__":
    unittest.main()
