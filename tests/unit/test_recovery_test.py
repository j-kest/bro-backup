# SPDX-License-Identifier: AGPL-3.0-or-later
"""Testing the recovery code, and the yearly reminder."""
import datetime
import unittest
from unittest import mock

import _env  # noqa: F401

from bro import core, recovery, safety, selfcheck, web
from test_peers import mk_dest
from test_security import WebBase

CODE = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789"


def ago(days):
    return core.iso(core.now() - datetime.timedelta(days=days))


class RecoveryTest(WebBase):
    def setUp(self):
        super().setUp()
        self.login()
        recovery.set_recovery_code(CODE)
        self.notify = mock.patch.object(recovery, "notify").start()

    def rec(self, **kw):
        with core.mutate() as st:
            st["recovery"].update(kw)
        return core.load_state()["recovery"]

    def try_code(self, code):
        return self.c.post("/recovery-code/test", data={"csrf": self.csrf("/settings"), "rc": code},
                           follow_redirects=True).get_data(as_text=True)

    def test_right_code_also_without_dashes(self):
        d = mk_dest("Bob")
        core.update_dest(d["id"], escrow_at=ago(1), escrow_hash="h")
        before = self.rec()
        page = self.try_code(CODE.lower().replace("-", " "))
        self.assertIn("This is the right recovery code", page)
        self.assertIn("help code from Bob", page)
        after = self.rec()
        self.assertTrue(after["tested"])
        self.assertIs(after["confirmed"], True)
        self.assertEqual((after["key"], after["salt"]), (before["key"], before["salt"]))
        self.assertEqual(core.get_dest(d["id"])["escrow_hash"], "h")  # key copies are not sent again

    def test_wrong_code_changes_nothing_and_is_not_shown_again(self):
        before = self.rec()
        wrong = CODE[:-1] + "8"
        page = self.try_code(wrong)
        self.assertIn("not your current recovery code", page)
        self.assertNotIn(wrong, page)
        self.assertEqual(self.rec(), before)
        self.assertFalse(recovery.test_code(""))

    def test_needs_a_login(self):
        c = web.app.test_client()
        c.post("/recovery-code/test", data={"rc": CODE})
        self.assertNotIn("tested", self.rec())

    def test_without_a_code(self):
        with core.mutate() as st:
            st["recovery"] = {}
        self.assertFalse(recovery.test_code(CODE))
        self.assertFalse(recovery.test_due())

    def test_a_code_never_confirmed_costs_points(self):
        def ok():
            return any(i["ok"] and i["text"] == "Recovery code set" for i in safety.compute()["checks"])
        self.assertFalse(ok())
        with self.c.session_transaction() as s:
            web._live[s["sid"]]["data"]["show_rc"] = CODE
        self.c.post("/recovery-code", data={"csrf": self.csrf("/recovery-code"), "last": "6789"})
        self.assertTrue(ok())
        with core.mutate() as st:
            st["recovery"].pop("confirmed")  # made before 1.16.0
        self.assertTrue(ok())

    def test_reminder_once_a_year_until_tested(self):
        recovery.remind_test()
        self.notify.assert_not_called()
        self.rec(created=ago(366))
        self.assertIn("Do you still have your recovery code?", self.c.get("/").get_data(as_text=True))
        recovery.remind_test()
        recovery.remind_test()
        self.assertEqual(self.notify.call_count, 1)
        self.rec(reminded=ago(366))
        recovery.remind_test()
        self.assertEqual(self.notify.call_count, 2)
        self.try_code(CODE)
        self.assertNotIn("reminded", self.rec())
        self.assertNotIn("Do you still have your recovery code?", self.c.get("/").get_data(as_text=True))
        recovery.remind_test()
        self.assertEqual(self.notify.call_count, 2)

    def test_not_on_a_backup_node(self):
        self.rec(created=ago(800))
        with core.mutate() as st:
            st["settings"]["receive_only"] = True
        self.assertFalse(recovery.test_due())

    def test_recovering_counts_as_a_test(self):
        bundle = recovery.recovery_bundle(core.load_state())
        recovery.apply_bundle(bundle, "ab" * 32, "cd" * 16)
        self.assertTrue(self.rec()["tested"])


class SelfCheck(unittest.TestCase):
    def test_row(self):
        _env.reset()
        recovery.set_recovery_code(CODE)

        def row(**kw):
            with core.mutate() as st:
                st["recovery"].update(kw)
            with mock.patch.object(selfcheck, "_reach", return_value=(True, "ok")):
                return next(c["status"] for c in selfcheck.selfcheck_checks() if c["name"] == "Recovery code")
        self.assertEqual(row(), "warn")
        self.assertEqual(row(confirmed=True), "ok")
        self.assertEqual(row(created=ago(400)), "warn")
        self.assertEqual(row(tested=ago(3)), "ok")


if __name__ == "__main__":
    unittest.main()
