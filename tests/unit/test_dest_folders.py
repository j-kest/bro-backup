# SPDX-License-Identifier: AGPL-3.0-or-later
"""Each bro can get the folders in Settings, or a choice of his own."""
import os
import shutil
import time
from unittest import mock

import _env  # noqa: F401

from bro import backup, core, web
from test_folders import mk
from test_peers import mk_dest
from test_security import PW, WebBase


class DestFolders(WebBase):
    def setUp(self):
        super().setUp()
        shutil.rmtree(core.NAS_DIR, ignore_errors=True)
        os.makedirs(core.NAS_DIR)
        self.addCleanup(shutil.rmtree, core.NAS_DIR, True)
        self.photos, self.docs, self.films = mk("data", "photos"), mk("data", "docs"), mk("data", "films")
        with core.mutate() as st:
            st["settings"]["sources"] = [self.photos, self.docs, self.films]
        self.d = mk_dest()
        self.url = f"/dest/{self.d['id']}/folders"
        self.notify = mock.patch.object(web, "notify").start()
        core.sources_size.clear()

    def post(self, **data):
        data.setdefault("csrf", self.csrf(self.url))
        return self.c.post(self.url, data=data, follow_redirects=True).get_data(as_text=True)

    def own(self):
        return core.get_dest(self.d["id"]).get("sources")

    def test_follows_settings_until_he_gets_his_own(self):
        self.assertEqual(core.dest_sources(self.d), [self.photos, self.docs, self.films])
        self.assertEqual([i["key"] for i in backup.backup_plan(self.d)], ["data/docs", "data/films", "data/photos"])
        own = dict(self.d, sources=[self.photos])
        self.assertEqual([i["key"] for i in backup.backup_plan(own)], ["data/photos"])
        self.assertNotEqual(backup.sources_key(d=own), backup.sources_key(d=self.d))

    def test_own_data_folder_is_never_backed_up(self):
        """A chosen folder with BRO Backup's own data is skipped with a warning, not backed up as an empty version."""
        for marker, folder in ((core.DATA_MARKER, self.docs), (core.SEED_MARKER, self.films)):
            with open(os.path.join(folder, marker), "w") as f:
                f.write("x")
        self.assertEqual([i["key"] for i in backup.backup_plan(self.d)], ["data/photos"])
        self.assertEqual(backup.own_data_sources(self.d), ["data/docs", "data/films"])
        os.makedirs(os.path.join(self.photos, "inner"))  # deeper down restic leaves it out by itself
        open(os.path.join(self.photos, "inner", core.DATA_MARKER), "w").close()
        self.assertEqual([i["key"] for i in backup.backup_plan(self.d)], ["data/photos"])
        with mock.patch.object(backup, "_run_restic_item", return_value=(0, "", None, {})) as run:
            _totals, warning, _info = backup.restic_backup(self.d, "Backup")
        self.assertEqual(run.call_count, 1)
        self.assertIn("data/docs: holds BRO Backup's own data", warning)
        self.assertIn("data/films: holds BRO Backup's own data", warning)
        only = dict(self.d, sources=[self.docs])
        with self.assertRaisesRegex(backup.JobError, "Nothing to back up"):
            backup.restic_backup(only, "Backup")

    def test_adding_needs_no_password_leaving_out_does(self):
        self.login()
        page = self.c.get(self.url).get_data(as_text=True)
        self.assertIn("The same folders as in", page)
        self.assertIn('data-sizes="/folder-sizes.json"', page)
        extra = mk("data", "music")
        self.post(which="own", src=[self.photos, self.docs, self.films, extra])  # more than before: no password
        self.assertEqual(sorted(self.own()), sorted([self.photos, self.docs, self.films, extra]))
        page = self.post(which="own", src=[self.photos])  # leaves folders out
        self.assertEqual(len(self.own()), 4)
        self.assertIn("password", page.lower())
        self.post(which="own", src=[self.photos], current_pw=PW)
        self.assertEqual(self.own(), [self.photos])
        self.assertIn("Fewer folders go to Bob", self.notify.call_args[0][0])
        self.post(which="same")  # back to all folders in Settings: adds, no password
        self.assertIsNone(self.own())
        self.assertIn('href="/dest/%s/folders">Folders</a>' % self.d["id"], self.c.get("/").get_data(as_text=True))

    def test_own_choice_needs_a_folder_and_stays_inside_the_nas(self):
        self.login()
        self.assertIn("Choose at least one folder", self.post(which="own"))
        self.post(which="own", src=[self.photos, self.docs, self.films, "/etc"])
        self.assertEqual(sorted(self.own()), sorted([self.photos, self.docs, self.films]))
        self.assertIn("3 own", self.c.get("/").get_data(as_text=True))

    def test_space_check_measures_his_folders(self):
        with open(os.path.join(self.photos, "p"), "wb") as f:
            f.write(b"x" * 1000)
        with open(os.path.join(self.films, "f"), "wb") as f:
            f.write(b"x" * 50000)
        self.assertEqual(backup.sources_bytes(d=self.d), 51000)
        self.assertEqual(backup.sources_bytes(d=dict(self.d, sources=[self.photos])), 1000)
        self.assertEqual(len(backup.measured()), 2)  # both kept, each under its own folders

    def test_measurement_from_before_1_5_is_read(self):
        key = backup.sources_key()
        with core.mutate() as st:
            st["sources_measured"] = {"key": key, "bytes": 77, "at": time.time()}
        core.sources_size.clear()
        self.assertEqual(backup.measured()[key]["bytes"], 77)
        # measured without the exclusions (before 1.10): measured once more, now the way restic reads
        self.assertNotEqual(backup.sources_bytes(), 77)
        self.assertEqual(backup.measured()[key]["rules"], core.Skips.from_settings().signature())


class NoAllGoodDuringAlarm(WebBase):
    def test_alarm_hides_all_good(self):
        self.login()
        mock.patch.dict(core.my_tickets, {"data": "t1", "pair": "t2"}).start()  # the connection is up
        d = mk_dest()
        core.update_dest(d["id"], last_ok=core.iso(core.now()), last_added=0)
        with core.mutate() as st:
            st["settings"]["sources"] = [core.NAS_DIR]
        self.assertIn("All good", self.c.get("/").get_data(as_text=True))
        with core.mutate() as st:
            st["alarm"] = {"at": core.iso(core.now()), "dest": "Bob", "examples": [], "snaps": {}, "before": {},
                           "reasons": ["data/nextcloud: 16807 of 49123 files new or changed (34%, normally about 1%)"]}
        page = self.c.get("/").get_data(as_text=True)
        self.assertNotIn("All good", page)
        self.assertIn("Possible ransomware", page)


class PageWidth(WebBase):
    def test_choose_page_width(self):
        self.login()
        page = self.c.get("/settings").get_data(as_text=True)
        self.assertIn('<body class="w-normal">', page)
        data = {"csrf": self.csrf("/settings"), "backup_hour": "2", "alert_hours": "72", "default_quota_gib": "500",
                "retention": "standard", "ransomware_watch": "1", "alert_receivers": "1", "restore_test": "1",
                "report_day": "0", "exclude_defaults": "1", "exclude_nextcloud_previews": "1", "page_width": "wide"}
        self.assertIn("Settings saved", self.c.post("/settings", data=data, follow_redirects=True).get_data(as_text=True))
        self.assertEqual(core.settings()["page_width"], "wide")
        self.assertIn('<body class="w-wide">', self.c.get("/").get_data(as_text=True))
        data.update(csrf=self.csrf("/settings"), page_width="huge")  # not a choice: unchanged
        self.c.post("/settings", data=data)
        self.assertEqual(core.settings()["page_width"], "wide")
        self.c.post("/logout", data={"csrf": self.csrf("/")})
        self.assertIn('<body class="w-wide">', self.c.get("/login").get_data(as_text=True))  # also before login


class SettingsTabs(WebBase):
    def test_every_section_has_a_tab(self):
        self.login()
        page = self.c.get("/settings").get_data(as_text=True)
        for tab in ("folders", "schedule", "notifications", "bros", "system"):
            self.assertIn(f'data-tab-for="{tab}"', page)
            self.assertIn(f'data-tab="{tab}"', page)
        self.assertEqual(page.count("<section"), page.count("data-tab=\""))  # no section outside the tabs
        self.assertLess(page.index('id="recovery"'), page.index('id="settings-form"'))  # its forms are not nested
        self.assertIn('href="/settings#recovery"', self.c.get("/").get_data(as_text=True))  # a to-do opens its tab
