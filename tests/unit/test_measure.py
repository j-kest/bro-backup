# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measuring folders the way restic reads them: what a backup leaves out does not count, and a file with
several hard links counts once. Without that, a Synology share with visible snapshots (#snapshot) or a full
recycle bin (#recycle) measured many times what the backup stores, and the space check asked for room in vain."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

import _env

from bro import backup, core, nas, web
from test_peers import mk_dest
from test_security import WebBase


def put(path, size):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"x" * size)


class Skips(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def p(self, *parts):
        return os.path.join(self.root, *parts)

    def test_synology_snapshot_and_recycle_bin_do_not_count(self):
        put(self.p("share", "photo.jpg"), 1000)
        put(self.p("share", "#snapshot", "GMT+01-2026.12.01", "photo.jpg"), 1000)
        put(self.p("share", "#snapshot", "GMT+01-2026.12.02", "photo.jpg"), 1000)
        put(self.p("share", "#recycle", "old.jpg"), 500)
        put(self.p("share", "@eaDir", "photo.jpg", "SYNOPHOTO_THUMB_XL.jpg"), 300)
        put(self.p("share", "a.tmp"), 70)
        self.assertEqual(core.tree_size(self.p("share")), 3870)  # the old measurement
        self.assertEqual(core.tree_size(self.p("share"), skips=core.Skips(core.DEFAULT_EXCLUDES)), 1000)

    def test_patterns_like_restic(self):
        s = core.Skips(["a/b", "/x/rooted", "appdata_*/preview", "**/deep/*.log", "!keep"])
        self.assertTrue(s.path("/nas/share/a/b"))
        self.assertTrue(s.path("/nas/share/z/a/b"))
        self.assertFalse(s.path("/nas/share/a/c"))
        self.assertTrue(s.path("/x/rooted"))
        self.assertFalse(s.path("/nas/x/rooted"))  # a leading / starts at the root
        self.assertTrue(s.path("/nas/nc/data/appdata_oc123/preview"))
        self.assertTrue(s.path("/nas/one/two/deep/err.log"))
        self.assertFalse(s.path("/nas/one/deep/sub/err.log"))  # * never crosses a /
        self.assertFalse(s.path("/nas/keep"))

    def test_hard_links_count_once_also_over_folders(self):
        put(self.p("a", "big"), 1000)
        os.makedirs(self.p("b"))
        os.link(self.p("a", "big"), self.p("a", "big2"))
        os.link(self.p("a", "big"), self.p("b", "big3"))
        s = core.Skips()
        self.assertEqual(core.tree_size(self.p("a"), skips=s) + core.tree_size(self.p("b"), skips=s), 1000)

    def test_caches_and_size_limit(self):
        put(self.p("t", "cache", "c"), 400)
        with open(self.p("t", "cache", "CACHEDIR.TAG"), "wb") as f:
            f.write(core.CACHEDIR_SIGNATURE + b"\n")
        put(self.p("t", "notacache", "c"), 400)
        put(self.p("t", "notacache", "CACHEDIR.TAG"), 10)  # without the signature restic keeps it
        put(self.p("t", "huge.iso"), 3 * 1024 * 1024)
        self.assertEqual(core.tree_size(self.p("t"), skips=core.Skips(larger_than=1024 * 1024)), 410)

    def test_record_per_folder_uses_the_same_rules(self):
        put(self.p("s", "photos", "p"), 100)
        put(self.p("s", "#snapshot", "x", "p"), 100)
        found = {}
        core.tree_size(self.p("s"), found, 1, skips=core.Skips(core.DEFAULT_EXCLUDES))
        self.assertEqual(found[self.p("s")], 100)
        self.assertEqual(found[self.p("s", "photos")], 100)


class FromSettings(unittest.TestCase):
    def setUp(self):
        _env.reset()
        core.sources_size.clear()
        shutil.rmtree(core.NAS_DIR, ignore_errors=True)
        put(os.path.join(core.NAS_DIR, "share", "p"), 1000)
        put(os.path.join(core.NAS_DIR, "share", "#recycle", "r"), 5000)
        put(os.path.join(core.NAS_DIR, "share", "skip.me"), 700)
        self.addCleanup(shutil.rmtree, core.NAS_DIR, True)
        with core.mutate() as st:
            st["settings"]["sources"] = [os.path.join(core.NAS_DIR, "share")]

    def test_space_check_measures_with_the_settings_and_again_when_they_change(self):
        self.assertEqual(backup.sources_bytes(), 1700)
        with core.mutate() as st:
            st["settings"]["excludes"] = ["*.me"]
        self.assertEqual(backup.sources_bytes(), 1000)  # other exclusions: not the cached 1700
        with core.mutate() as st:
            st["settings"]["exclude_defaults"] = False
        self.assertEqual(backup.sources_bytes(), 6000)

    def test_folder_picker_measures_the_same_way(self):
        nas._sizes.clear()
        with mock.patch.object(nas.threading, "Thread", _env.SyncThread):
            known, waiting = nas.folder_sizes([os.path.join(core.NAS_DIR, "share")])
            known, waiting = nas.folder_sizes([os.path.join(core.NAS_DIR, "share")])
        self.assertEqual(known[os.path.join(core.NAS_DIR, "share")], 1700)
        self.assertFalse(waiting)


class SentAfterCompression(WebBase):
    def test_overview_history_and_stats_use_what_was_sent(self):
        from bro import stats
        self.login()
        d = mk_dest()
        core.update_dest(d["id"], last_ok=core.iso(core.now()), last_added=600 * core.GIB, last_sent=450 * core.GIB,
                         history=[{"at": core.iso(core.now()), "added": 600 * core.GIB, "sent": 450 * core.GIB,
                                   "seconds": 3600}, {"at": core.iso(core.now()), "added": 10 * core.GIB}])
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn("new data: 600.0 GiB, sent after compression: 450.0 GiB", page)
        d = core.get_dest(d["id"])
        self.assertEqual([stats.sent_of(h) for h in d["history"]], [450 * core.GIB, 10 * core.GIB])
        self.assertEqual(stats.speeds(d)[0]["bps"], 450 * core.GIB * 8 / 3600)
        hist = self.c.get(f"/dest/{d['id']}/history").get_data(as_text=True)
        self.assertIn("450.0 GiB", hist)

    def test_old_backups_keep_their_label(self):
        self.login()
        d = mk_dest()
        core.update_dest(d["id"], last_ok=core.iso(core.now()), last_added=5 * core.GIB)
        self.assertIn("new data sent: 5.0 GiB", self.c.get("/").get_data(as_text=True))


class StartAnyway(WebBase):
    def test_button_only_after_no_room_and_it_starts(self):
        self.login()
        d = mk_dest()
        core.update_dest(d["id"], last_error="Not started: ...", no_room=None)
        self.assertNotIn("Start anyway</button>", self.c.get("/").get_data(as_text=True))
        self.assertEqual(self.c.post(f"/dest/{d['id']}/start-anyway", data={"csrf": self.csrf("/")}).status_code, 404)
        core.update_dest(d["id"], no_room=True)
        self.assertIn("Start anyway</button>", self.c.get("/").get_data(as_text=True))
        with mock.patch.object(web.backup, "run_backup") as run, \
                mock.patch.object(web.threading, "Thread", _env.SyncThread):
            page = self.c.post(f"/dest/{d['id']}/start-anyway", data={"csrf": self.csrf("/")},
                               follow_redirects=True).get_data(as_text=True)
        run.assert_called_once_with(d["id"])
        self.assertIn("Backup started without the space check", page)
        self.assertEqual(core.get_dest(d["id"])["fit_override"]["key"], backup.sources_key(d=core.get_dest(d["id"])))
        self.assertEqual(self.c.post(f"/dest/{d['id']}/start-anyway").status_code, 400)  # needs the form token
