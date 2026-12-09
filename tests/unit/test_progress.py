# SPDX-License-Identifier: AGPL-3.0-or-later
"""How far a running backup is: one bar over all folders, the sending speed, and the furthest point of a first
backup that runs over several nights."""
import os
import shutil
import tempfile
from unittest import mock

import _env  # noqa: F401

from bro import backup, core, web
from test_folders import mk
from test_peers import mk_dest
from test_security import WebBase

GIB = core.GIB


def status(done, total):
    return {"message_type": "status", "bytes_done": done, "total_bytes": total, "percent_done": done / total}


class ProgressBase(WebBase):
    def setUp(self):
        super().setUp()
        shutil.rmtree(core.NAS_DIR, ignore_errors=True)
        os.makedirs(core.NAS_DIR)
        self.addCleanup(shutil.rmtree, core.NAS_DIR, True)
        self.a, self.b = mk("data", "a"), mk("data", "b")
        with core.mutate() as st:
            st["settings"]["sources"] = [self.a, self.b]
        core.sources_size.clear()
        core.progress.clear()
        self.addCleanup(core.progress.clear)
        self.sent = [0]
        mock.patch.object(backup, "net_sent", side_effect=lambda: self.sent[0]).start()

    def dest(self, **fields):
        d = mk_dest()
        core.update_dest(d["id"], **fields)
        return core.get_dest(d["id"])

    def track(self, d):
        return backup.Progress(d, backup.backup_plan(d))


class Overall(ProgressBase):
    def test_over_all_folders_with_sizes_from_the_last_backup(self):
        d = self.dest(last_ok=core.iso(core.now()), folder_bytes={"data/a": 30 * GIB, "data/b": 70 * GIB})
        d = self.dest(last_ok=core.iso(core.now()), folder_bytes={"data/a": 30 * GIB, "data/b": 70 * GIB},
                      last_sources_key=backup.sources_key(d=d))
        t = self.track(d)
        t.status(status(15 * GIB, 30 * GIB), t=1000)
        self.assertEqual(core.progress[d["id"]]["pct"], 15)  # 15 of 30 + 70, not 50% of the first folder
        t.folder_done({"key": "data/a"}, {"total_bytes_processed": 30 * GIB})
        t.item = 2
        t.status(status(35 * GIB, 70 * GIB), t=1010)
        self.assertEqual(core.progress[d["id"]]["pct"], 65)
        self.assertIn("65.0 GiB of 100.0 GiB", core.progress[d["id"]]["text"])

    def test_first_backup_uses_the_measured_total(self):
        d = self.dest()
        core.sources_size[backup.sources_key(d=d)] = {"bytes": 200 * GIB, "at": 1e12}
        t = self.track(d)
        t.status(status(50 * GIB, 60 * GIB), t=1000)
        self.assertEqual(core.progress[d["id"]]["pct"], 25)

    def test_unknown_total_shows_what_was_read(self):
        d = self.dest()
        t = self.track(d)
        t.status(status(5 * GIB, 10 * GIB), t=1000)
        self.assertIsNone(core.progress[d["id"]]["pct"])
        self.assertIn("5.0 GiB read", core.progress[d["id"]]["text"])

    def test_calculates_every_few_seconds_only(self):
        d = self.dest()
        t = self.track(d)
        t.status(status(1 * GIB, 10 * GIB), t=1000)
        t.status(status(9 * GIB, 10 * GIB), t=1001)
        self.assertIn("1.0 GiB", core.progress[d["id"]]["text"])


class SpeedAndTime(ProgressBase):
    def test_sending_speed_and_time_left_for_a_first_backup(self):
        d = self.dest()
        core.sources_size[backup.sources_key(d=d)] = {"bytes": 100 * GIB, "at": 1e12}
        t = self.track(d)
        t.status(status(10 * GIB, 100 * GIB), t=1000)
        self.sent[0] = 600 * 1024 * 1024  # 10 MiB/s over a minute
        t.status(status(11 * GIB, 100 * GIB), t=1060)
        text = core.progress[d["id"]]["text"]
        self.assertIn("sending 10.0 MiB/s", text)
        self.assertIn("left", text)  # 89 GiB at 10 MiB/s: about 2.5 h
        self.assertIn("2.5 h", text)

    def test_net_sent_leaves_out_loopback(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("Inter-|   Receive |  Transmit\n face |bytes packets|bytes packets\n"
                    "    lo: 500 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0\n"
                    "  eth0: 700 2 0 0 0 0 0 0 1234 3 0 0 0 0 0 0\n")
        self.addCleanup(os.remove, f.name)
        mock.patch.stopall()
        self.assertEqual(backup.net_sent(f.name), 1234)
        self.assertIsNone(backup.net_sent("/nonexistent"))


class FirstBackupOverNights(ProgressBase):
    def test_keeps_the_furthest_point_and_shows_it_when_stopped(self):
        d = self.dest()
        core.sources_size[backup.sources_key(d=d)] = {"bytes": 100 * GIB, "at": 1e12}
        t = self.track(d)
        t.status(status(40 * GIB, 100 * GIB), t=1000)
        t.save()
        d = core.get_dest(d["id"])
        self.assertEqual(d["first_progress"]["done"], 40 * GIB)
        fp = web.first_progress(d)
        self.assertEqual(fp["pct"], 40)
        self.assertIn("First backup: 40% done", fp["text"])
        t2 = self.track(d)  # the next night restic starts at 0 again: the bar does not go back
        t2.status(status(5 * GIB, 100 * GIB), t=5000)
        self.assertEqual(core.progress[d["id"]]["pct"], 40)
        t2.status(status(55 * GIB, 100 * GIB), t=5010)
        self.assertEqual(core.progress[d["id"]]["pct"], 55)

    def test_gone_after_the_first_good_backup_or_other_folders(self):
        d = self.dest()
        core.update_dest(d["id"], first_progress={"key": backup.sources_key(d=d), "done": GIB, "total": 2 * GIB})
        self.assertIsNotNone(web.first_progress(core.get_dest(d["id"])))
        core.update_dest(d["id"], sources=[self.a])  # other folders: that measurement no longer applies
        self.assertIsNone(web.first_progress(core.get_dest(d["id"])))
        core.update_dest(d["id"], sources=None, last_ok=core.iso(core.now()))
        d = core.get_dest(d["id"])
        core.update_dest(d["id"], last_sources_key=backup.sources_key(d=d))
        self.assertIsNone(web.first_progress(core.get_dest(d["id"])))


class DuringABackup(ProgressBase):
    def test_restic_backup_reports_and_cleans_up(self):
        d = self.dest()
        seen = []

        def run(d_, item, step, totals, s, host, repo_path, deadline, force, on_status=None):
            on_status(status(GIB, 2 * GIB))
            seen.append(dict(core.progress.get(d["id"]) or {}))
            return 0, "", None, {"total_bytes_processed": 2 * GIB}
        with mock.patch.object(backup, "_run_restic_item", side_effect=run), \
                mock.patch.object(backup.time, "time", side_effect=iter(range(1000, 100000, 5)).__next__):
            backup.restic_backup(d, "Backup")
        self.assertTrue(seen[0].get("text"))
        self.assertNotIn(d["id"], core.progress)  # no bar left while forgetting old versions
        self.assertEqual(core.get_dest(d["id"])["folder_bytes"], {"data/a": 2 * GIB, "data/b": 2 * GIB})

    def test_overview_and_live_json_show_the_bar(self):
        d = self.dest()
        self.login()
        core.activity[d["id"]] = "Backup 1/2 (data/a): 50%"
        core.progress[d["id"]] = {"pct": 25, "text": "25% · 1.0 GiB of 4.0 GiB"}
        self.addCleanup(core.activity.pop, d["id"], None)
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn('data-progress="%s"' % d["id"], page)
        self.assertIn('value="25"', page)
        self.assertIn("25% · 1.0 GiB of 4.0 GiB", page)
        j = self.c.get("/live.json").get_json()
        self.assertEqual(j["progress"][d["id"]]["pct"], 25)
