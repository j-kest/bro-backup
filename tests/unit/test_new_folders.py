# SPDX-License-Identifier: AGPL-3.0-or-later
"""New folders on the NAS that go to no bro: one notification, then Include or Leave out."""
import datetime
import os
import shutil
import unittest
from unittest import mock

import _env  # noqa: F401

from bro import core, web, nas, newfolders, selfcheck  # web first: nas alone is a circular import
from test_peers import mk_dest
from test_security import WebBase

NAS = os.path.realpath(core.NAS_DIR)


class Base(WebBase):
    def setUp(self):
        super().setUp()
        self.clean()
        self.addCleanup(self.clean)
        self.notify = mock.patch.object(newfolders, "notify").start()
        self.later = datetime.timedelta()
        real = core.now
        mock.patch.object(newfolders, "now", lambda: real() + self.later).start()
        self.mk("tank/photos", "tank/old", "scratch/junk")
        self.tick("tank/photos")

    def clean(self):
        os.makedirs(NAS, exist_ok=True)  # other tests take the whole folder away
        for n in os.listdir(NAS):
            shutil.rmtree(os.path.join(NAS, n), ignore_errors=True)

    def mk(self, *names, empty=False):
        for n in names:
            os.makedirs(os.path.join(NAS, n), exist_ok=True)
            if not empty:
                with open(os.path.join(NAS, n, "file"), "w") as f:
                    f.write("x")

    def tick(self, *names):
        with core.mutate() as st:
            st["settings"]["sources"] = [os.path.join(NAS, n) for n in names]

    def hours(self, n):
        self.later += datetime.timedelta(hours=n)
        newfolders.check()

    def waiting(self):
        return [x["name"] for x in newfolders.pending()]


class NewFolders(Base):
    def test_one_notification_after_a_day(self):
        self.hours(0)
        self.mk("tank/family", "usb")
        self.hours(1)
        self.hours(23)
        self.notify.assert_not_called()
        self.assertEqual(self.waiting(), [])
        self.hours(1)
        self.assertEqual(self.notify.call_count, 1)
        self.assertIn("2 new folders", self.notify.call_args.args[0])
        self.assertEqual(self.waiting(), ["tank/family", "usb"])
        self.hours(500)
        self.assertEqual(self.notify.call_count, 1)

    def test_what_was_there_is_silent_but_in_the_self_check(self):
        self.hours(0)
        self.hours(48)
        self.notify.assert_not_called()
        self.assertEqual(newfolders.old_ones(), ["scratch", "tank/old"])

    def test_empty_and_short_lived_folders_give_no_noise(self):
        self.hours(0)
        self.mk("tank/empty", empty=True)
        self.mk("tank/moment")
        self.hours(1)
        shutil.rmtree(os.path.join(NAS, "tank/moment"))
        self.hours(10)
        self.mk("tank/moment")  # back again: a day counts from now
        self.hours(1)
        self.hours(20)
        self.notify.assert_not_called()
        self.hours(5)
        self.assertEqual(self.waiting(), ["tank/moment"])

    def test_inside_a_ticked_folder_everything_goes_along(self):
        self.hours(0)
        self.mk("tank/photos/2027")
        self.hours(1)
        self.hours(30)
        self.notify.assert_not_called()

    def test_next_to_a_ticked_folder_deeper_down(self):
        self.mk("tank/docs/a/x")
        self.tick("tank/docs/a/x")
        self.hours(0)
        self.mk("tank/docs/a/y")
        self.hours(1)
        self.hours(24)
        self.assertEqual(self.waiting(), ["tank/docs/a/y"])

    def test_a_pool_without_ticked_folders_only_new_datasets(self):
        self.hours(0)
        self.mk("scratch/plain", "scratch/dataset")
        with mock.patch.object(nas, "sub_datasets",
                               lambda p: [NAS + "/scratch/dataset"] if p == NAS + "/scratch" else []):
            self.hours(1)
            self.hours(24)
        self.assertEqual(self.waiting(), ["scratch/dataset"])

    def test_a_new_pool_counts_once(self):
        self.hours(0)
        self.mk("pool2", "pool2/data")
        with mock.patch.object(nas, "sub_datasets", lambda p: [NAS + "/pool2/data"] if p == NAS + "/pool2" else []):
            self.hours(1)
            self.hours(24)
        self.assertEqual(self.waiting(), ["pool2"])

    def test_other_folders_ticked_is_a_choice(self):
        self.tick("tank")
        self.hours(0)
        self.tick("tank/photos")  # tank/old no longer goes along, on purpose
        self.hours(1)
        self.hours(48)
        self.notify.assert_not_called()

    def test_one_bro_is_enough(self):
        d = mk_dest("Bob")
        mk_dest("Carol")
        self.hours(0)
        core.update_dest(d["id"], sources=[NAS + "/tank/photos", NAS + "/tank/family"])
        self.mk("tank/family")
        self.hours(1)
        self.hours(48)
        self.notify.assert_not_called()

    def test_not_on_a_backup_node_nor_what_you_exclude(self):
        self.hours(0)
        self.mk("tank/skipme")
        with core.mutate() as st:
            st["settings"]["excludes"] = ["skipme"]
        self.hours(1)
        self.hours(48)
        self.mk("tank/family")
        with core.mutate() as st:
            st["settings"]["receive_only"] = True
        self.hours(1)
        self.hours(48)
        self.notify.assert_not_called()

    def test_a_disk_that_comes_and_goes_is_not_new_twice(self):
        self.hours(0)
        self.mk("usb")
        self.hours(1)
        self.hours(24)
        shutil.rmtree(os.path.join(NAS, "usb"))
        self.hours(1)
        self.assertEqual(self.waiting(), [])
        self.mk("usb")
        self.hours(48)
        self.assertEqual((self.notify.call_count, self.waiting()), (1, ["usb"]))

    def test_strange_names(self):
        self.hours(0)
        name = os.fsdecode(b"tank/caf\xe9\n<b>")
        self.mk(name)
        self.hours(1)
        self.hours(24)
        self.login()
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn("tank/caf? &lt;b&gt;", page)
        self.notify.call_args.args[1].encode()


class Buttons(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.hours(0)
        self.mk("tank/family", "tank/work")
        self.hours(1)
        self.hours(24)

    def choose(self, name, choice):
        return self.c.post("/new-folder", data={"csrf": self.csrf(), "key": newfolders.key(name), "choice": choice},
                           follow_redirects=True).get_data(as_text=True)

    def test_include(self):
        mk_dest("Bob")
        self.assertIn("goes along from the next backup", self.choose("tank/family", "include"))
        self.assertIn(NAS + "/tank/family", core.settings()["sources"])
        self.assertEqual(self.waiting(), ["tank/work"])  # the other one still waits
        self.mk("tank/third")
        self.hours(1)  # and a folder of the last hour is still new
        self.hours(24)
        self.assertEqual(self.waiting(), ["tank/third", "tank/work"])

    def test_leave_out_is_for_good(self):
        self.choose("tank/family", "out")
        self.assertEqual(self.waiting(), ["tank/work"])
        self.assertNotIn("tank/family", newfolders.old_ones())
        self.hours(100)
        self.assertEqual(self.notify.call_count, 1)

    def test_every_bro_has_a_choice_of_his_own(self):
        d = mk_dest("Bob")
        core.update_dest(d["id"], sources=[NAS + "/tank/photos"])
        self.assertIn("Click Folders next to a bro", self.choose("tank/family", "include"))
        self.assertNotIn(NAS + "/tank/family", core.settings()["sources"])
        self.assertIn("tank/family", self.waiting())

    def test_not_all_good_while_a_folder_waits(self):
        core.update_dest(mk_dest("Bob")["id"], last_ok=core.iso(core.now()), last_added=1, last_sent=1)
        with mock.patch.dict(web.my_tickets, {"data": "t", "pair": "t"}):
            self.assertNotIn("All good", self.c.get("/").get_data(as_text=True))
            self.choose("tank/family", "out")
            self.assertIn("All good", self.choose("tank/work", "out"))

    def test_unknown_folder_or_choice(self):
        self.assertIn("no longer waits", self.choose("etc", "include"))
        r = self.c.post("/new-folder", data={"csrf": self.csrf(), "key": newfolders.key("tank/work"), "choice": "x"})
        self.assertEqual(r.status_code, 400)


class SelfCheck(unittest.TestCase):
    def test_rows(self):
        _env.reset()
        for n in ("a", "b"):
            os.makedirs(os.path.join(NAS, n), exist_ok=True)
            self.addCleanup(shutil.rmtree, os.path.join(NAS, n), True)
            open(os.path.join(NAS, n, "f"), "w").write("x")
        with core.mutate() as st:
            st["settings"]["sources"] = [os.path.join(NAS, "a")]
        with mock.patch.object(selfcheck, "_reach", return_value=(True, "ok")):
            row = next(c for c in selfcheck.selfcheck_checks() if c["name"] == "Folders in no backup")
        self.assertEqual(row["status"], "info")
        self.assertIn("b", row["text"])


if __name__ == "__main__":
    unittest.main()
