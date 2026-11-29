# SPDX-License-Identifier: AGPL-3.0-or-later
"""With more than one bro, scheduled backups run one after the other: less load on the disks, one upload each."""
import threading
import unittest
from unittest import mock

import _env

from bro import web  # noqa: F401  (web first: the modules import each other)
from bro import backup, core, scheduler
from test_peers import mk_dest


class OneByOne(unittest.TestCase):
    def setUp(self):
        _env.reset()
        scheduler._queue.clear()
        scheduler._runner.clear()
        core.activity.clear()
        self.a = mk_dest(name="Alice")
        self.b = mk_dest(name="Bob")
        self.c = mk_dest(name="Carol")
        core.update_dest(self.a["id"], last_ok="2026-11-28T02:30:00+00:00")
        core.update_dest(self.b["id"], last_ok="2026-11-20T02:30:00+00:00")  # waited longest: first
        core.update_dest(self.c["id"], last_ok="2026-11-27T02:30:00+00:00")
        self.ids = [self.a["id"], self.b["id"], self.c["id"]]
        self.order, self.overlap, self.busy = [], [], []

    def fake_run(self, dest_id, scheduled=False):
        if self.busy:
            self.overlap.append(dest_id)
        self.busy.append(dest_id)
        self.order.append(dest_id)
        core.update_dest(dest_id, last_run=core.iso(core.now()))
        self.busy.remove(dest_id)

    def test_one_after_the_other_longest_waiting_first(self):
        with mock.patch.object(backup, "run_backup", side_effect=self.fake_run), \
                mock.patch.object(scheduler.threading, "Thread", _env.SyncThread):
            scheduler.start_scheduled(self.ids, core.load_state())
        self.assertEqual(self.order, [self.b["id"], self.c["id"], self.a["id"]])
        self.assertEqual(self.overlap, [])
        self.assertEqual(scheduler._queue, [])
        self.assertEqual(scheduler._runner, [])
        self.assertEqual(core.activity, {})

    def test_waiting_bros_show_it_and_are_not_queued_twice(self):
        started = []
        with mock.patch.object(scheduler.threading, "Thread", lambda target, daemon: started.append(target) or
                               mock.Mock()):
            scheduler.start_scheduled(self.ids, core.load_state())
            scheduler.start_scheduled(self.ids, core.load_state())  # the next minute: still due
        self.assertEqual(len(started), 1)
        self.assertEqual(scheduler._queue, [self.b["id"], self.c["id"], self.a["id"]])
        self.assertNotIn(self.b["id"], core.activity)  # it starts first
        self.assertEqual(core.activity[self.a["id"]], scheduler.WAITING)

    def test_done_meanwhile_is_skipped(self):
        def run(dest_id, scheduled=False):
            self.fake_run(dest_id)
            if dest_id == self.b["id"]:  # meanwhile "Back up now" for Alice
                core.update_dest(self.a["id"], last_run=core.iso(core.now()))
        with mock.patch.object(backup, "run_backup", side_effect=run), \
                mock.patch.object(scheduler.threading, "Thread", _env.SyncThread):
            scheduler.start_scheduled(self.ids, core.load_state())
        self.assertEqual(self.order, [self.b["id"], self.c["id"]])

    def test_window_closed_while_waiting(self):
        with mock.patch.object(backup, "run_backup", side_effect=self.fake_run), \
                mock.patch.object(backup, "in_window", side_effect=lambda *a: not self.order), \
                mock.patch.object(scheduler.threading, "Thread", _env.SyncThread):
            scheduler.start_scheduled(self.ids, core.load_state())
        self.assertEqual(self.order, [self.b["id"]])  # the others wait for the next night
        self.assertEqual(core.activity, {})

    def test_at_the_same_time_when_switched_off(self):
        with core.mutate() as st:
            st["settings"]["backups_one_by_one"] = False
        threads = []
        real = threading.Thread
        with mock.patch.object(scheduler.threading, "Thread",
                               lambda target, args, daemon: threads.append(args) or real(target=lambda: None)):
            scheduler.start_scheduled(self.ids, core.load_state())
        self.assertEqual(sorted(a[0] for a in threads), sorted(self.ids))
        self.assertEqual(scheduler._queue, [])


if __name__ == "__main__":
    unittest.main()
