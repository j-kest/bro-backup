# SPDX-License-Identifier: AGPL-3.0-or-later
"""Installing an update: the app only asks (a file), the NAS installs it. And the installer's cron job."""
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

import _env

from bro import web  # noqa: F401  (web first: the modules import each other)
from bro import core, updates
from test_security import WebBase

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")


def newer_known(version="9.9.9"):
    with core.mutate() as st:
        st["update"] = {"latest": version, "checked_at": core.iso(core.now()), "url": updates.RELEASES_URL}


class Asking(unittest.TestCase):
    def setUp(self):
        _env.reset()
        for f in (updates.UPDATE_FLAG, updates.BUSY_FLAG):
            if os.path.lexists(f):
                os.remove(f)
        core.job_locks.clear()
        core.recv_activity.clear()
        self.sent = []
        mock.patch.object(updates, "notify", lambda t, m, priority=None: self.sent.append(t)).start()
        self.env = mock.patch.dict(os.environ, {"BRO_UPDATER": "truenas-cron"})
        self.env.start()
        self.addCleanup(mock.patch.stopall)

    def test_ask_writes_only_a_file(self):
        newer_known()
        updates.request()
        with open(updates.UPDATE_FLAG) as f:
            self.assertEqual(json.load(f)["version"], "9.9.9")
        r = updates.requested()
        self.assertEqual((r["version"], r["by"], r["late"]), ("9.9.9", "you", None))

    def test_nothing_to_ask(self):
        with self.assertRaises(ValueError):
            updates.request()  # nothing newer known
        newer_known()
        with mock.patch.dict(os.environ, {"BRO_UPDATER": ""}), self.assertRaises(ValueError):
            updates.request()  # nothing on this NAS installs it
        self.assertFalse(os.path.lexists(updates.UPDATE_FLAG))

    def test_busy_file_follows_the_jobs(self):
        lock = core.job_locks.setdefault("d1", threading.Lock())
        updates.mark_busy()
        self.assertFalse(os.path.lexists(updates.BUSY_FLAG))
        with lock:
            updates.mark_busy()
            self.assertTrue(os.path.isfile(updates.BUSY_FLAG))
        updates.mark_busy()
        self.assertFalse(os.path.lexists(updates.BUSY_FLAG))
        core.recv_activity["bob"] = "Importing: 10%"
        updates.mark_busy()
        self.assertTrue(os.path.isfile(updates.BUSY_FLAG))

    def test_late(self):
        newer_known()
        updates.request()
        with core.mutate() as st:
            st["update"]["requested"]["at"] = "2026-01-01T00:00:00+00:00"
        self.assertEqual(updates.requested()["late"], "not_picked_up")  # the file is still there
        os.remove(updates.UPDATE_FLAG)  # the NAS took it, but the old version still runs
        self.assertEqual(updates.requested()["late"], "failed")

    def test_after_the_update(self):
        newer_known("1.0.0")
        with mock.patch.object(updates, "VERSION", "0.9.0"):
            updates.request()
        updates.after_start()  # now runs the real VERSION, newer than 1.0.0
        self.assertEqual(self.sent, [f"BRO Backup is updated to {core.VERSION}"])
        self.assertIsNone(updates.requested())
        self.assertFalse(os.path.lexists(updates.UPDATE_FLAG))

    def test_automatic_only_when_on_and_idle(self):
        newer_known()
        updates.auto()
        self.assertFalse(os.path.lexists(updates.UPDATE_FLAG))  # off by default
        with core.mutate() as st:
            st["settings"]["auto_update"] = True
        with core.job_locks.setdefault("d1", threading.Lock()):
            updates.auto()
            self.assertFalse(os.path.lexists(updates.UPDATE_FLAG))  # a backup runs
        updates.auto()
        self.assertEqual(updates.requested()["by"], "automatic")


class Page(WebBase):
    def setUp(self):
        super().setUp()
        for f in (updates.UPDATE_FLAG, updates.BUSY_FLAG):
            if os.path.lexists(f):
                os.remove(f)
        self.addCleanup(mock.patch.stopall)

    def test_button_only_with_an_updater(self):
        self.login()
        newer_known()
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn("How to update", page)
        self.assertNotIn("Install update", page)
        mock.patch.dict(os.environ, {"BRO_UPDATER": "truenas-cron"}).start()
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn("Install update</button>", page)
        self.assertIn('name="auto_update"', self.c.get("/settings").get_data(as_text=True))
        page = self.c.post("/update/install", data={"csrf": self.csrf("/")}, follow_redirects=True).get_data(as_text=True)
        self.assertIn("Within 15 minutes the NAS fetches the new version", page)
        self.assertIn("Update to 9.9.9 asked", page)
        self.assertTrue(os.path.isfile(updates.UPDATE_FLAG))
        self.assertEqual(self.c.post("/update/install").status_code, 400)  # needs the form token


class Installer(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("ti", os.path.join(ROOT, "install", "truenas-install.py"))
        self.ti = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.ti)
        self.ti.DRY = False
        self.ti.SETTING_UP = True

    def test_cron_job_created_once_then_updated(self):
        calls, jobs = [], []
        def call(method, *args, write=False):
            calls.append((method, args))
            if method == "cronjob.query":
                return jobs
            if method == "cronjob.create":
                jobs.append(dict(json.loads(args[0]), id=7))
        with mock.patch.object(self.ti, "call", call):
            self.ti.ensure_update_job("tank")
            self.ti.ensure_update_job("tank")
        made = [c for c in calls if c[0] in ("cronjob.create", "cronjob.update")]
        self.assertEqual([c[0] for c in made], ["cronjob.create", "cronjob.update"])
        data = json.loads(made[0][1][0])
        self.assertEqual((data["user"], data["schedule"]["minute"], data["stdout"]), ("root", "*/15", True))
        self.assertIn('F="/mnt/tank/bro-backup/update-requested"', data["command"])
        self.assertIn("app.pull_images bro-backup", data["command"])
        self.assertNotIn("%", data["command"])  # cron would read % as a new line
        self.assertEqual(made[1][1][0], "7")

    def folder(self, mounted=True):
        """A folder that stands in for /mnt/tank/bro-backup."""
        d = os.path.realpath(tempfile.mkdtemp())
        join = os.path.join
        mock.patch.object(self.ti.os.path, "ismount", lambda p: mounted).start()
        mock.patch.object(self.ti.os.path, "join",
                          lambda a, *b: join(d if a == "/mnt/tank/bro-backup" else a, *b)).start()
        self.addCleanup(mock.patch.stopall)
        return d

    def test_data_folder_gets_an_id_once(self):
        d = self.folder()
        first = self.ti.mark_data_folder("tank")
        self.assertRegex(first, r"^[0-9a-f]{32}$")
        self.assertEqual(self.ti.mark_data_folder("tank"), first)
        self.assertEqual(os.listdir(d), [".bro-data-id"])
        with open(d + "/.bro-data-id", "w") as f:
            f.write('x"\n    privileged: true')  # the app can write here: only a plain id may reach the compose file
        self.assertRegex(self.ti.mark_data_folder("tank"), r"^[0-9a-f]{32}$")
        self.ti.DATA_ID = first
        self.assertIn(f'BRO_DATA_ID: "{first}"', self.ti.compose("tank", [], 8484))

    def test_data_folder_link_or_not_mounted(self):
        d = self.folder()
        with open(d + "/target", "w") as f:
            f.write("host file")
        os.symlink(d + "/target", d + "/.bro-data-id")
        with self.assertRaises(self.ti.ApiError):
            self.ti.mark_data_folder("tank")
        self.assertEqual(open(d + "/target").read(), "host file")
        mock.patch.stopall()
        d = self.folder(mounted=False)
        with self.assertRaises(self.ti.ApiError):
            self.ti.mark_data_folder("tank")
        self.assertEqual(os.listdir(d), [])

    def test_dataset_encryption(self):
        e = self.ti.dataset_encryption
        self.assertEqual(e({"id": "tank/a", "encrypted": False, "key_format": {"value": None}}), "none")
        self.assertEqual(e({"id": "tank/a", "encrypted": True, "key_format": {"value": "PASSPHRASE"}}), "passphrase")
        self.assertEqual(e({"id": "tank/a", "encrypted": True, "key_format": "HEX"}), "key")
        self.assertEqual(e(None), "")
        self.assertEqual(e({"id": "tank/a"}), "")  # never claim what TrueNAS did not say
        inherited = {"id": "tank/a", "encrypted": True, "encryption_root": "tank", "key_format": {"value": None}}
        with mock.patch.object(self.ti, "query_dataset", return_value={"id": "tank", "encrypted": True,
                                                                       "key_format": {"value": "HEX"}}):
            self.assertEqual(e(inherited), "key")
        with mock.patch.object(self.ti, "query_dataset", return_value=None):
            self.assertEqual(e(inherited), "encrypted")

    def test_theft_warning(self):
        def said(kind, exists):
            with mock.patch("sys.stdout", io.StringIO()) as out:
                self.ti.theft_warning(kind, "tank/bro-backup", exists)
            return out.getvalue()
        self.assertIn("will not be encrypted", said("none", False))
        self.assertIn("Answer n below", said("none", False))
        self.assertIn("cannot get it afterwards", said("none", True))
        self.assertIn("not a stolen NAS", said("key", True))
        self.assertIn("passphrase", said("passphrase", True))
        self.assertEqual(said("", True) + said("encrypted", True), "")
        self.assertNotIn("BRO_DATASET_ENCRYPTION", self.ti.compose("tank", [], 8484))
        self.ti.ENCRYPTION = "none 2026-12-28"
        self.assertIn('BRO_DATASET_ENCRYPTION: "none 2026-12-28"', self.ti.compose("tank", [], 8484))

    def test_compose_says_who_installs(self):
        self.assertNotIn("BRO_UPDATER", self.ti.compose("tank", [], 8484))
        self.ti.UPDATER = True
        self.assertIn('BRO_UPDATER: "truenas-cron"', self.ti.compose("tank", [], 8484))


if __name__ == "__main__":
    unittest.main()
