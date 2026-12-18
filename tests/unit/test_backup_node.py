# SPDX-License-Identifier: AGPL-3.0-or-later
"""A backup node: this NAS only stores backups of bros and backs up nothing of its own."""
import unittest
from unittest import mock

import _env  # noqa: F401

from bro import backup, core, selfcheck, web
from test_security import PW, WebBase
from test_settings_form import MAIL


class BackupNode(WebBase):
    def setUp(self):
        super().setUp()
        self.login()
        self.runs = []
        mock.patch.object(web.backup, "run_backup", lambda dest_id, *a: self.runs.append(dest_id)).start()

    def node(self, on=True):
        with core.mutate() as st:
            st["settings"]["receive_only"] = on

    def test_overview_without_folder_warning(self):
        mock.patch.dict(web.my_tickets, {"data": "t", "pair": "t"}).start()
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn("You have not selected any folders yet", page)
        self.node()
        page = self.c.get("/").get_data(as_text=True)
        self.assertNotIn("You have not selected any folders yet", page)
        self.assertNotIn("How safe is your data", page)
        self.assertNotIn("My backups at bros", page)
        self.assertNotIn("Got a code from a bro", page)
        self.assertNotIn('name="mutual_ok"', page)
        self.assertIn("Backup node: stores backups of 0 bro(s)", page)
        self.assertIn("No bro stores backups here yet", page)

    def test_old_bros_stay_visible_without_now_button(self):
        with core.mutate() as st:
            st["destinations"] = [{"id": "d1", "name": "Bob", "mode": "online"}]
        self.node()
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn("nothing is sent to these bros anymore", page)
        self.assertNotIn("/dest/d1/run", page)

    def test_invite_never_asks_space_back(self):
        self.node()
        with mock.patch.object(web.pairing, "make_invite", return_value="CODE") as mk:
            self.c.post("/invite", data={"csrf": self.csrf(), "name": "Bob", "quota": "100", "mutual_ok": "1"})
        self.assertIs(mk.call_args.kwargs["mutual_ok"], False)

    def test_code_from_a_bro_and_backup_now_are_refused(self):
        with core.mutate() as st:
            st["destinations"] = [{"id": "d1", "name": "Bob", "mode": "online"}]
        self.node()
        with mock.patch.object(web.pairing, "accept_code") as acc:
            page = self.c.post("/add", data={"csrf": self.csrf(), "code": "x", "quota": "1"},
                               follow_redirects=True).get_data(as_text=True)
        acc.assert_not_called()
        self.assertIn("This NAS is a backup node", page)
        self.c.post("/dest/d1/run", data={"csrf": self.csrf()})
        self.assertEqual(self.runs, [])

    def test_run_backup_does_nothing(self):
        with core.mutate() as st:
            st["destinations"] = [{"id": "d1", "name": "Bob", "mode": "online"}]
        self.node()
        with mock.patch.object(backup.procs, "ensure_tunnel") as tun:
            backup.run_backup("d1", True)
        tun.assert_not_called()
        self.assertIsNone(core.get_dest("d1").get("last_run"))

    def test_turning_it_on_needs_the_password(self):
        base = dict(MAIL, restore_test="1", ransomware_watch="1", alert_receivers="1")
        self.assertEqual(self.c.post("/settings", data=dict(base, csrf=self.csrf("/settings"), current_pw=PW)).status_code, 302)
        r = self.c.post("/settings", data=dict(base, csrf=self.csrf("/settings"), receive_only="1"))
        self.assertEqual(r.status_code, 400)
        self.assertIn("backup node", r.get_data(as_text=True))
        self.assertFalse(core.settings()["receive_only"])
        r = self.c.post("/settings", data=dict(base, csrf=self.csrf("/settings"), receive_only="1", current_pw=PW))
        self.assertEqual(r.status_code, 302)
        self.assertTrue(core.settings()["receive_only"])
        r = self.c.post("/settings", data=dict(base, csrf=self.csrf("/settings")))  # turning it off is harmless
        self.assertEqual(r.status_code, 302)
        self.assertFalse(core.settings()["receive_only"])


class SelfCheck(unittest.TestCase):
    def test_does_not_ask_for_folders(self):
        _env.reset()
        with core.mutate() as st:
            st["settings"]["receive_only"] = True
        with mock.patch.object(selfcheck, "_reach", return_value=(True, "ok")):
            rows = [c for c in selfcheck.selfcheck_checks() if c["name"] == "Folders to back up"]
        self.assertEqual([c["status"] for c in rows], ["ok"])


if __name__ == "__main__":
    unittest.main()
