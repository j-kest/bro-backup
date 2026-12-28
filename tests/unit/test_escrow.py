# SPDX-License-Identifier: AGPL-3.0-or-later
"""Key copies of bros: a stolen login can replace or remove one, so the old ones stay for a few days."""
import base64
import datetime
import json
import os
import re
import shutil
import subprocess
import unittest
from unittest import mock

import _env

from bro import web  # first: pair_api needs it
from bro import core, escrow, pair_api, pairing, peers, pickup, recovery
from test_peers import mk_receiver
from test_pickup import RC, Base as DiskBase, fake_repo, sealed_bundle
from test_security import PW, WebBase

NEW_RC = "ZZZZ-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789"
T0 = datetime.datetime(2026, 12, 28, 9, 0, tzinfo=datetime.timezone.utc)


def blob(ct, salt="aa"):
    return {"v": 1, "salt": salt, "nonce": "bb", "ct": ct}


def reseal(bundle_blob, code, change):
    """What a thief can make: he has the key, so he can seal anything he likes."""
    bundle, _ = recovery.unseal(bundle_blob, RC)
    change(bundle)
    salt = os.urandom(16)
    return recovery.seal(bundle, recovery.derive_key(code, salt).hex(), salt.hex())


class Clock:
    def __init__(self, case):
        self.t = T0
        for mod in (escrow, peers):
            p = mock.patch.object(mod, "now", lambda: self.t)
            p.start()
            case.addCleanup(p.stop)

    def forward(self, **kw):
        self.t += datetime.timedelta(**kw)


class Keeping(unittest.TestCase):
    def setUp(self):
        _env.reset()
        self.clock = Clock(self)
        self.user, _ = mk_receiver("Alice")

    def cts(self):
        return [escrow.read(escrow.old_path(self.user, c["id"]))["blob"]["ct"] for c in escrow.old(self.user)]

    def test_a_flood_never_pushes_out_the_good_copy(self):
        escrow.store(self.user, blob("GOOD"))
        self.clock.forward(days=1)
        for n in range(200):
            escrow.store(self.user, blob(f"EVIL{n}"))
            self.clock.forward(seconds=1)
        self.assertEqual(self.cts(), ["GOOD"])
        for _ in range(5):  # and it goes on for days
            self.clock.forward(days=1)
            escrow.store(self.user, blob("EVIL"))
            escrow.sweep()
        self.assertIn("GOOD", self.cts())
        self.assertLessEqual(len(self.cts()), 6)

    def test_seven_days_and_no_longer(self):
        escrow.store(self.user, blob("GOOD"))
        escrow.store(self.user, blob("NEW"))
        self.clock.forward(days=6, hours=23)
        escrow.sweep()
        self.assertEqual(self.cts(), ["GOOD"])
        self.clock.forward(hours=2)
        escrow.sweep()
        self.assertEqual(self.cts(), [])
        self.assertFalse(os.path.exists(os.path.join(escrow.OLD_DIR, self.user)))
        self.assertEqual(escrow.read(escrow.path(self.user))["blob"]["ct"], "NEW")  # the newest one always stays

    def test_an_open_help_code_keeps_its_copy(self):
        escrow.store(self.user, blob("GOOD"))
        escrow.store(self.user, blob("NEW"))
        with core.mutate() as st:
            st["receivers"][self.user].update(help_token="t", help_copy=escrow.old(self.user)[0]["id"])
        self.clock.forward(days=8)
        escrow.sweep()
        self.assertEqual(self.cts(), ["GOOD"])
        with core.mutate() as st:
            st["receivers"][self.user].pop("help_token")
        escrow.sweep()
        self.assertEqual(self.cts(), [])

    def test_goodbye_keeps_the_last_one_too(self):
        with mock.patch.object(peers, "notify") as notify:
            escrow.store(self.user, blob("GOOD"))
            self.clock.forward(hours=1)
            escrow.store(self.user, blob("LATER"))
            self.clock.forward(hours=1)
            peers.receive_goodbye(self.user, {"leave": True, "delete": True})
        self.assertFalse(escrow.has(self.user))
        self.assertEqual(self.cts(), ["LATER", "GOOD"])
        self.assertIn("Copy to disk", notify.call_args.args[1])
        self.assertEqual(peers.leftover_data()[0]["keys"], 2)

    def test_goes_together_with_the_backups(self):
        escrow.store(self.user, blob("A"))
        escrow.store(self.user, blob("B"))
        peers.revoke_receiver(self.user, delete_data=True)
        self.assertEqual(self.cts(), [])
        self.assertFalse(escrow.has(self.user))

    def test_scheduled_delete_waits_for_the_copy_to_disk(self):
        with mock.patch.object(peers, "notify"):
            peers.receive_goodbye(self.user, {"leave": True, "delete": True})
            self.clock.forward(days=8)
            with mock.patch.dict(core.recv_activity, {self.user: "Copying to disk"}):
                peers.run_scheduled_deletes()
                self.assertTrue(os.path.isdir(peers.receiver_dir(self.user)))
            peers.run_scheduled_deletes()
        self.assertFalse(os.path.isdir(peers.receiver_dir(self.user)))

    def test_names_cannot_leave_the_folder(self):
        for user, copy in (("../x", "20261228-090000"), (self.user, "../../state"), (self.user, None), (None, None)):
            self.assertIsNone(escrow.old_path(user, copy))
        self.assertEqual(escrow.old("../.."), [])
        escrow.forget("../..")  # does nothing
        self.assertTrue(os.path.isdir(core.ESCROW_DIR))

    def test_broken_files_are_skipped(self):
        os.makedirs(os.path.join(escrow.OLD_DIR, self.user))
        for name, body in (("20261228-080000.json", "{"), ("20261228-070000.json", "[]"), ("notes.txt", "x")):
            with open(os.path.join(escrow.OLD_DIR, self.user, name), "w") as f:
                f.write(body)
        self.assertEqual(escrow.old(self.user), [])
        with open(escrow.path(self.user), "w") as f:
            f.write("{broken")
        self.assertFalse(escrow.store(self.user, blob("NEW")))
        self.assertEqual(escrow.for_disk(self.user), (escrow.path(self.user), []))


class PairApi(unittest.TestCase):
    def setUp(self):
        _env.reset()
        self.clock = Clock(self)
        self.user, pw = mk_receiver("Alice")
        self.c = pair_api.pair_app.test_client()
        self.h = {"Authorization": "Basic " + base64.b64encode(f"{self.user}:{pw}".encode()).decode()}
        core.my_tickets.update(pair=_env.ticket("aa" * 32), data=_env.ticket("aa" * 32))
        self.notify = mock.patch.object(peers, "notify").start()
        mock.patch.object(pair_api.time, "sleep").start()
        self.addCleanup(mock.patch.stopall)

    def put(self, b):
        self.assertEqual(self.c.post("/bro/escrow", json={"blob": b}, headers=self.h).status_code, 200)

    def fetch(self, copy=None):
        pairing.make_help_code(self.user, copy)
        tok = core.load_state()["receivers"][self.user]["help_token"]
        return self.c.post("/bro/recover", json={"tok": tok})

    def test_help_code_newest_by_default_and_old_on_request(self):
        self.put(blob("GOOD"))
        self.put(blob("EVIL"))
        copy = escrow.old(self.user)[0]["id"]
        self.assertEqual(self.fetch(copy).get_json()["blob"]["ct"], "GOOD")
        self.assertEqual(self.fetch().get_json()["blob"]["ct"], "EVIL")  # a new code forgets the choice
        with self.assertRaises(RuntimeError):
            pairing.make_help_code(self.user, "20200101-000000")

    def test_deleted_copy_is_refused_not_swapped(self):
        self.put(blob("GOOD"))
        self.put(blob("EVIL"))
        pairing.make_help_code(self.user, escrow.old(self.user)[0]["id"])
        tok = core.load_state()["receivers"][self.user]["help_token"]
        escrow.delete_old(self.user)
        self.assertEqual(self.c.post("/bro/recover", json={"tok": tok}).status_code, 403)

    def test_told_once_a_day_about_a_new_recovery_code(self):
        self.put(blob("A", "aa"))
        self.put(blob("B", "aa"))
        self.notify.assert_not_called()
        for n in range(5):
            self.put(blob("C", f"c{n}"))
        self.assertEqual(self.notify.call_count, 1)
        self.assertTrue(escrow.old(self.user)[0]["other_code"])
        self.clock.forward(hours=25)
        self.put(blob("C", "dd"))
        self.assertEqual(self.notify.call_count, 2)


class Page(WebBase):
    def setUp(self):
        super().setUp()
        self.user, _ = mk_receiver("Alice")
        escrow.store(self.user, blob("GOOD"))
        core.my_tickets.update(pair=_env.ticket("aa" * 32), data=_env.ticket("aa" * 32))
        self.page = f"/receiver/{self.user}/key-copies"
        self.notify = mock.patch.object(web, "notify").start()

    def post(self, path, **data):
        return self.c.post(path, data={"csrf": self.csrf(self.page), **data})

    def test_link_only_with_old_copies(self):
        self.login()
        self.assertNotIn("Key copies", self.c.get("/").get_data(as_text=True))
        escrow.store(self.user, blob("EVIL", "zz"))
        self.assertIn(self.page, self.c.get("/").get_data(as_text=True))
        self.assertIn("other recovery code", self.c.get(self.page).get_data(as_text=True))
        self.assertEqual(self.c.get("/receiver/nobody/key-copies").status_code, 404)

    def test_needs_a_login(self):
        self.assertEqual(self.c.get(self.page).status_code, 302)

    def test_help_code_for_an_old_copy(self):
        self.login()
        escrow.store(self.user, blob("EVIL"))
        copy = escrow.old(self.user)[0]["id"]
        self.assertEqual(self.post(self.page + "/help", copy=copy).status_code, 302)
        self.assertEqual(core.load_state()["receivers"][self.user]["help_copy"], copy)
        self.assertIn("BROH1.", self.c.get("/").get_data(as_text=True))

    def test_deleting_needs_the_password(self):
        self.login()
        escrow.store(self.user, blob("EVIL"))
        self.post(self.page + "/delete", current_pw="wrong")
        self.assertEqual(len(escrow.old(self.user)), 1)
        self.post(self.page + "/delete", current_pw=PW)
        self.assertEqual(escrow.old(self.user), [])
        self.assertTrue(escrow.has(self.user))
        self.notify.assert_called_once()

    def test_thief_deleted_everything_and_left(self):
        self.login()
        pack = os.path.join(core.RECEIVE_DIR, self.user, "data", "pack")
        web.kept.sweep(self.user)  # the hourly round, before the theft
        os.remove(pack)
        peers.receive_goodbye(self.user, {"leave": True, "delete": True})
        self.assertIn("Put back", peers.notify.call_args.args[1])
        self.assertIn(f"/receiver/{self.user}/put-back", self.c.get("/").get_data(as_text=True))
        self.post(f"/receiver/{self.user}/put-back")
        self.assertTrue(os.path.isfile(pack))
        self.assertEqual(self.post("/receiver/nobody/put-back").status_code, 404)

    def test_bro_that_left(self):
        self.login()
        peers.receive_goodbye(self.user, {"leave": True})
        overview = self.c.get("/").get_data(as_text=True)
        self.assertIn(self.page, overview)
        self.assertIn(f"/receiver/{self.user}/pickup", overview)
        html = self.c.get(self.page).get_data(as_text=True)
        self.assertIn("Alice", html)
        self.assertIsNone(re.search(r"key-copies/help", html))
        self.assertEqual(self.post(self.page + "/help", copy="x").status_code, 404)


class Disk(DiskBase):
    def attacked(self, evil):
        """Alice's NAS is stolen: her key copy is replaced, then the thief says goodbye. Bob makes a disk."""
        user, _ = mk_receiver("Alice")
        good = sealed_bundle(user)
        with mock.patch.object(peers, "notify"):
            escrow.store(user, good)
            escrow.store(user, evil(good, user))
            with mock.patch.object(escrow, "now", lambda: core.now() + datetime.timedelta(seconds=5)):
                peers.receive_goodbye(user, {"leave": True, "delete": True})
        return user

    def test_thief_made_a_new_code_and_left(self):
        user = self.attacked(lambda good, u: reseal(good, NEW_RC, lambda b: None))
        fake_repo(user)
        target, _, _ = pickup.make_pickup(user)
        self.assertIn("backup-of-alice", target)
        self.assertTrue(pickup.read_marker(target)["escrow"])
        self.assertEqual(len(os.listdir(os.path.join(target, pickup.OLD_ESCROWS))), 1)
        _, m, d = pickup.recover_from_disk(target, RC)
        self.assertTrue(m["older_keys"])
        self.assertEqual(d["repo_password"], "repo-pw")
        with self.assertRaises(ValueError):
            pickup.open_escrow(target, "WRONG", user)

    def test_old_copies_from_a_link_are_ignored(self):
        user = self.attacked(lambda good, u: reseal(good, NEW_RC, lambda b: None))
        fake_repo(user)
        target, _, _ = pickup.make_pickup(user)
        folder = os.path.join(target, pickup.OLD_ESCROWS)
        os.rename(folder, folder + "2")
        os.symlink(folder + "2", folder)
        with self.assertRaises(ValueError):
            pickup.open_escrow(target, RC, user)

    @unittest.skipUnless(shutil.which(core.RESTIC), "restic not installed")
    def test_useless_contents_under_the_right_code(self):
        def evil(good, user):
            def change(b):
                b["destinations"][0]["repo_password"] = "nonsense"
            return reseal(good, RC, change)
        user = self.attacked(evil)
        env = dict(os.environ, RESTIC_REPOSITORY=os.path.join(core.RECEIVE_DIR, user), RESTIC_PASSWORD="repo-pw")
        shutil.rmtree(env["RESTIC_REPOSITORY"])
        subprocess.run([core.RESTIC, "--no-cache", "init"], env=env, check=True, capture_output=True)
        target, _, _ = pickup.make_pickup(user)
        bundle, _, _, older = pickup.open_escrow(target, RC, user)
        self.assertTrue(older)
        self.assertEqual(bundle["destinations"][0]["repo_password"], "repo-pw")

    def test_disk_of_an_older_version(self):
        user, _ = mk_receiver("Alice")
        escrow.store(user, sealed_bundle(user))
        fake_repo(user)
        target, _, _ = pickup.make_pickup(user)
        self.assertFalse(os.path.exists(os.path.join(target, pickup.OLD_ESCROWS)))
        with open(os.path.join(target, pickup.ESCROW_FILE)) as f:
            self.assertIn("blob", json.load(f))
        self.assertIsNone(pickup.recover_from_disk(target, RC)[1]["older_keys"])


if __name__ == "__main__":
    unittest.main()
