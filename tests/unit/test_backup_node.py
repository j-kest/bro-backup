# SPDX-License-Identifier: AGPL-3.0-or-later
"""A backup node: this NAS only stores backups of bros and backs up nothing of its own."""
import unittest
from unittest import mock

import _env  # noqa: F401

from bro import backup, core, reports, selfcheck, web
from test_peers import mk_receiver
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

    def test_no_safety_score(self):
        _env.reset()
        for node in (True, False):
            with core.mutate() as st:
                st["settings"]["receive_only"] = node
            with mock.patch.object(selfcheck, "_reach", return_value=(True, "ok")):
                names = [c["name"] for c in selfcheck.selfcheck_checks()]
            self.assertEqual("Safety score" in names, not node)

    def test_weekly_report(self):
        _env.reset()
        user, _ = mk_receiver("Carol")
        with core.mutate() as st:
            st["settings"]["receive_only"] = True
            st["destinations"] = [{"id": "d1", "name": "Bob", "mode": "online", "last_error": "old"}]
            st["receivers"][user]["accepted"] = True
        title, body = reports.status_report()
        self.assertIn("all good", title)
        self.assertTrue(body.startswith("Backup node: stores backups of 1 bro(s)"))
        self.assertIn("backs up to you", body)
        self.assertNotIn("Safety:", body)
        self.assertNotIn("Bob", body)
        with core.mutate() as st:
            st["settings"]["receive_only"] = False
        title, body = reports.status_report()
        self.assertIn("1 problem", title)
        self.assertTrue(body.startswith("Safety:"))

    def test_stolen_nas(self):
        sends, node = {"destinations": [{"id": "d1"}]}, {"destinations": []}
        def row(value, st, **env):
            env = dict(env, **({"BRO_DATASET_ENCRYPTION": value} if value else {}))
            with mock.patch.dict(selfcheck.os.environ, env):
                r = selfcheck.theft_row(st)
            return r and (r[2], r[3])
        self.assertEqual(row("none 2026-12-28", sends)[0], "warn")
        self.assertIn("2026-12-28", row("none 2026-12-28", sends)[1])
        self.assertEqual(row("key 2026-12-28", sends)[0], "warn")
        self.assertEqual(row("none 2026-12-28", node)[0], "info")  # no keys of its own backups
        self.assertEqual(row("passphrase 2026-12-28", sends)[0], "ok")
        self.assertEqual(row("encrypted", sends)[0], "info")
        self.assertIsNone(row("", sends))  # another host: nothing known, nothing said
        self.assertEqual(row("", sends, BRO_DATA_ID="x")[0], "info")


if __name__ == "__main__":
    unittest.main()
