# SPDX-License-Identifier: AGPL-3.0-or-later
"""The overview and the self-check show which version each bro runs."""
import unittest
from unittest import mock

import _env  # noqa: F401

from bro import core, selfcheck, web
from test_peers import mk_dest, mk_receiver
from test_security import WebBase


class Badge(unittest.TestCase):
    def test_older_same_newer_unknown(self):
        with mock.patch.object(web, "VERSION", "1.1.0"):
            self.assertEqual(web.bro_version("1.0.1")["cls"], "warn")
            self.assertEqual(web.bro_version("1.0.1")["text"], "v1.0.1 · older")
            self.assertEqual(web.bro_version("v1.1.0")["text"], "v1.1.0")
            self.assertEqual(web.bro_version("1.2.0")["text"], "v1.2.0 · newer")
            self.assertEqual(web.bro_version(None)["text"], "version unknown")
            self.assertEqual(web.bro_version("<b>")["text"], "version unknown")


class Pages(WebBase):
    def test_overview_and_selfcheck(self):
        self.login()
        d = mk_dest("Bob")
        core.update_dest(d["id"], peer_version="0.10.13")
        user, _ = mk_receiver("Carol")
        with core.mutate() as st:
            st["receivers"][user]["peer_version"] = core.VERSION
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn("v0.10.13 · older", page)
        self.assertIn(f">v{core.VERSION}</span>", page)
        row = selfcheck.versions_row(core.load_state())
        self.assertEqual(row[2], "warn")
        self.assertIn("Bob (0.10.13)", row[3])
        core.update_dest(d["id"], peer_version=core.VERSION)
        self.assertEqual(selfcheck.versions_row(core.load_state())[2], "ok")


class PostQuantum(WebBase):
    def test_badge_and_self_check(self):
        self.login()
        d = mk_dest("Bob")
        for v, status, badge in ((None, "info", 0), ("1.14.1", "warn", 1), ("1.14.2", "ok", 0), (core.VERSION, "ok", 0)):
            core.update_dest(d["id"], peer_version=v)
            self.assertEqual(selfcheck.post_quantum_row(core.load_state())[2], status)
            self.assertEqual(self.c.get("/").get_data(as_text=True).count(">no post-quantum</span>"), badge)
        user, _ = mk_receiver("Carol")
        with core.mutate() as st:
            st["receivers"][user].update(peer_version="1.13.0", accepted=True)
        row = selfcheck.post_quantum_row(core.load_state())
        self.assertEqual(row[2], "warn")
        self.assertIn("1.13.0", row[3])
        self.assertIn(">no post-quantum</span>", self.c.get("/").get_data(as_text=True))
        with core.mutate() as st:
            st["destinations"], st["receivers"] = [], {}
        self.assertIsNone(selfcheck.post_quantum_row(core.load_state()))


class Fresh(unittest.TestCase):
    def setUp(self):
        import _env as e
        e.reset()

    def test_hello_right_after_an_update(self):
        from bro import peers
        d = mk_dest("Bob")
        core.my_tickets.update(data="endpointaaaa", pair="endpointbbbb")
        cur = peers.current_tickets()
        core.update_dest(d["id"], helloed=cur, hello_at=core.iso(core.now()), peer_version="1.1.1", hello_v="1.1.1")
        with mock.patch.object(peers, "VERSION", "1.1.3"), mock.patch.object(peers, "hello") as h, \
                mock.patch.object(peers, "push_address"):
            peers.keep_in_touch()
        h.assert_called_once()

    def test_status_call_updates_the_version(self):
        from bro import backup
        d = mk_dest("Bob")
        core.update_dest(d["id"], peer_version="1.1.1")
        with mock.patch.object(backup.procs, "pair_call", return_value={"usage": 1, "quota_gib": 5, "v": "1.1.3"}):
            backup.check_quota(core.get_dest(d["id"]))
        self.assertEqual(core.get_dest(d["id"])["peer_version"], "1.1.3")


if __name__ == "__main__":
    unittest.main()
