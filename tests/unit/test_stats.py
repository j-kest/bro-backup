# SPDX-License-Identifier: AGPL-3.0-or-later
"""Statistics: growth, when space runs out, reliability, folders, savings, and the page itself."""
import datetime
import subprocess
import unittest
from unittest import mock

import _env

from bro import alarm, backup, core, stats
from test_alarm import item
from test_peers import mk_dest, mk_receiver
from test_security import WebBase

GIB = core.GIB


def ago(days):
    return core.iso(core.now() - datetime.timedelta(days=days))


class Forecast(unittest.TestCase):
    def test_growth_and_full_in(self):
        t0 = core.now()
        pts = [(t0 - datetime.timedelta(days=20 - i), 50 * GIB + i * GIB) for i in range(21)]  # 1 GiB a day
        self.assertAlmostEqual(stats.growth_per_day(pts), GIB, delta=1)
        days, g = stats.full_in(pts, 100 * GIB)
        self.assertAlmostEqual(days, 30, delta=0.1)
        self.assertEqual(stats.full_in(pts[:2], 100 * GIB), (None, None))  # too little history
        flat = [(t, 10) for t, _ in pts]
        self.assertEqual(stats.full_in(flat, 100), (None, 0.0))

    def test_running_out_is_told_once(self):
        _env.reset()
        d = mk_dest()
        core.update_dest(d["id"], remote_quota_gib=100, remote_usage=85 * GIB,
                         history=[{"at": ago(10 - i), "usage": (75 + i) * GIB} for i in range(11)])
        sent = []
        with mock.patch.object(stats, "notify", lambda t, m, priority="high": sent.append(t)):
            stats.check_running_out()
            stats.check_running_out()
        self.assertEqual(sent, ["Your space at Bob is full in about 15 days"])


class PerBro(unittest.TestCase):
    def setUp(self):
        _env.reset()
        self.d = mk_dest()

    def test_reliability_paths_savings_folders(self):
        core.update_dest(self.d["id"], runs=[{"at": ago(40), "outcome": "failed"}] +
                         [{"at": ago(12), "outcome": "failed"}] * 20 +  # a bad day: twenty hourly retries
                         [{"at": ago(i), "outcome": "ok"} for i in range(9)] + [{"at": ago(3), "outcome": "failed"},
                                                                               {"at": ago(2), "outcome": "interrupted"}],
                         history=[{"at": ago(i), "seconds": 60, "added": 100 * 1024 ** 2, "path": "direct" if i else "relay",
                                   "src_added": {"photos": 10, "docs": 2}} for i in range(4)],
                         repo_stats={"at": ago(1), "stored": 60, "uncompressed": 90, "files": 100})
        d = core.get_dest(self.d["id"])
        r = stats.reliability(d)
        # days, not attempts: day 3 had a failure and a success, so it is a good day
        self.assertEqual((r["runs"], r["ok"], r["failed"], r["interrupted"], r["attempts"]), (10, 9, 1, 1, 21))
        self.assertEqual(r["avg_seconds"], 60)
        self.assertEqual(stats.paths(d), ({"direct": 3, "relay": 1}, 4))
        self.assertEqual(stats.savings(d)["share"], 0.4)
        self.assertEqual(stats.folder_growth(), [{"key": "photos", "bytes": 40}, {"key": "docs", "bytes": 8}])
        self.assertAlmostEqual(stats.speeds(d)[0]["bps"], 100 * 1024 ** 2 * 8 / 60)


class Recording(unittest.TestCase):
    def setUp(self):
        _env.reset()
        self.d = mk_dest()
        ok = subprocess.CompletedProcess([], 0, "{}", "")
        for p in (mock.patch.object(backup.procs, "ensure_tunnel"), mock.patch.object(backup, "check_quota"),
                  mock.patch.object(backup, "ensure_repo"), mock.patch.object(backup, "restic_env", return_value={}),
                  mock.patch.object(backup, "notify"), mock.patch.object(alarm, "notify"),
                  mock.patch.object(alarm, "inspect", return_value=([], [])),
                  mock.patch.object(backup, "restic", return_value=ok)):
            p.start()
        self.addCleanup(mock.patch.stopall)

    def test_runs_and_folder_bytes_are_recorded(self):
        info = dict(item("photos", 1, 0, 1, "s2"), data_added=12345)
        with mock.patch.object(backup, "restic_backup", return_value=(
                {"data_added": 12345, "total_bytes_processed": 1, "files_new": 1, "files_changed": 0,
                 "files_unmodified": 1}, None, [info])):
            backup.run_backup(self.d["id"])
        with mock.patch.object(backup, "restic_backup", side_effect=backup.JobError("boom")):
            backup.run_backup(self.d["id"])
        d = core.get_dest(self.d["id"])
        self.assertEqual([r["outcome"] for r in d["runs"]], ["ok", "failed"])
        self.assertEqual(d["history"][-1]["src_added"], {"photos": 12345})

    def test_a_big_backup_is_measured_right_away(self):
        core.update_dest(self.d["id"], remote_usage=1000 * GIB, repo_stats={"at": ago(2), "stored": 1, "files": 1},
                         history=[{"at": ago(3), "usage": 1000 * GIB, "sent": 0}])
        for sent, measured in ((GIB, 0), (500 * GIB, 1)):
            with mock.patch.object(backup, "restic_backup", return_value=(
                    {"data_added": sent, "data_added_packed": sent}, None, [item("photos", 1, 0, 1, "s2")])), \
                    mock.patch.object(backup, "measure_repo") as m:
                backup.run_backup(self.d["id"])
            self.assertEqual(m.call_count, measured)

    def test_daily_samples(self):
        user, _ = mk_receiver("Carol")
        core.receive_stats[user] = {"usage": 5 * GIB}
        stats.sample_daily()
        stats.sample_daily()  # the same day: one sample
        st = core.load_state()
        self.assertEqual(len(st["recv_history"][user]), 1)
        self.assertEqual(len(st["space_history"]), 1)


class MeasureAgain(unittest.TestCase):
    """What compression saves is measured weekly, and right after the backup at the bro grew a lot."""
    def dest(self, *history, at=2):
        return {"repo_stats": {"at": ago(at), "stored": 1, "files": 1}, "history": list(history)}

    def test_weekly(self):
        self.assertTrue(backup.stats_due({}))
        self.assertTrue(backup.stats_due(self.dest(at=8)))
        self.assertFalse(backup.stats_due(self.dest(at=2)))

    def test_one_big_backup(self):
        before = {"at": ago(3), "usage": 1000 * GIB, "sent": 10 * GIB}
        self.assertTrue(backup.stats_due(self.dest(before, {"at": ago(0), "usage": 1010 * GIB, "sent": 4000 * GIB})))
        self.assertFalse(backup.stats_due(self.dest(before, {"at": ago(0), "usage": 1010 * GIB, "sent": 20 * GIB})))

    def test_big_backup_over_several_nights(self):
        # the interrupted nights are not in the history: the last run sent little, the space used tells
        self.assertTrue(backup.stats_due(self.dest({"at": ago(3), "usage": 1000 * GIB, "sent": 0},
                                                   {"at": ago(0), "usage": 5000 * GIB, "sent": GIB})))

    def test_small_backups_add_up(self):
        days = [{"at": ago(4 - i), "usage": (200 + 6 * i) * GIB, "added": 6 * GIB} for i in range(5)]
        self.assertFalse(backup.stats_due(self.dest(*days[:4], at=2.5)))
        self.assertTrue(backup.stats_due(self.dest(*days, at=3.5)))

    def test_bro_that_gives_no_usage(self):
        self.assertFalse(backup.stats_due(self.dest({"at": ago(3), "usage": None, "sent": 0},
                                                    {"at": ago(0), "usage": None, "sent": 900 * GIB})))



class Page(WebBase):
    def test_page_renders(self):
        self.login()
        d = mk_dest()
        core.update_dest(d["id"], remote_quota_gib=100, remote_usage=85 * GIB,
                         runs=[{"at": ago(1), "outcome": "ok"}],
                         history=[{"at": ago(10 - i), "usage": (75 + i) * GIB, "added": GIB, "seconds": 100,
                                   "path": "lan", "src_added": {"photos": GIB}} for i in range(11)],
                         repo_stats={"at": "2026-12-16T03:12:00+00:00", "stored": 60 * GIB, "files": 100 * GIB})
        page = self.c.get("/stats").get_data(as_text=True)
        for text in ("When space runs out", "Your space at Bob", "100%", "local network 100%", "photos", "around", "measured 2026-12-16"):
            self.assertIn(text, page)
        self.assertIn("Upload speed per backup", self.c.get(f"/dest/{d['id']}/history").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()


class ResetCount(WebBase):
    def test_reset_starts_counting_again(self):
        self.login()
        d = mk_dest()
        core.update_dest(d["id"], runs=[{"at": ago(9), "outcome": "failed"}] * 30 + [{"at": ago(1), "outcome": "ok"}],
                         history=[{"at": ago(1), "seconds": 60, "added": 1}])
        page = self.c.get("/stats").get_data(as_text=True)
        self.assertIn("50%", page)
        self.assertIn("(1 of 2 days", page)
        self.assertIn(f"/dest/{d['id']}/reset-runs", page)
        self.c.post(f"/dest/{d['id']}/reset-runs", data={"csrf": self.csrf("/stats")})
        d = core.get_dest(d["id"])
        self.assertEqual(d["runs"], [])
        self.assertTrue(d["history"])  # the backups and their charts stay
        page = self.c.get("/stats").get_data(as_text=True)
        self.assertIn("counting since", page)
        self.assertNotIn("last failure", page)
        self.assertEqual(self.c.post(f"/dest/{d['id']}/reset-runs").status_code, 400)  # needs the form token
