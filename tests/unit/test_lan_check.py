# SPDX-License-Identifier: AGPL-3.0-or-later
"""The addresses under Settings, Local network: does each one still reach this NAS?"""
import http.server
import socket
import threading
import unittest
from unittest import mock

import _env

from bro import core, lan, web


def _closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Other(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello from a printer")

    def log_message(self, *a):
        pass


class Probe(unittest.TestCase):
    def serve(self, handler):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def test_our_own_page_answers(self):
        app = web.app

        class Ours(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                r = app.test_client().get(self.path)
                self.send_response(r.status_code)
                self.end_headers()
                self.wfile.write(r.data)

            def log_message(self, *a):
                pass
        _env.reset()  # no setup yet: the address check must work anyway, without a login
        self.assertEqual(lan.probe("127.0.0.1", self.serve(Ours))[0], "ok")

    def test_another_device(self):
        self.assertEqual(lan.probe("127.0.0.1", self.serve(_Other))[0], "other")

    def test_nothing_there(self):
        self.assertEqual(lan.probe("127.0.0.1", _closed_port())[0], "refused")


class Check(unittest.TestCase):
    def setUp(self):
        _env.reset()
        lan._seen_mem.clear()
        with core.mutate() as st:
            st["settings"]["lan_addrs"] = ["192.168.0.32"]
        self.notes = []
        p = mock.patch.object(lan, "notify", lambda title, msg, **k: self.notes.append(title))
        p.start()
        self.addCleanup(p.stop)

    def run_with(self, *answers, gateway="ok"):
        def probe(ip, *a, **k):
            return (gateway, "") if ip == "172.17.0.1" else answers[0]
        with mock.patch.object(lan, "probe", probe), mock.patch.object(lan, "gateway", return_value="172.17.0.1"):
            return lan.check()

    def test_warns_once_after_two_checks(self):
        self.run_with(("none", "no answer"))
        self.assertEqual(lan.stale(), [])  # one miss: a switch that reboots
        self.assertEqual(self.notes, [])
        self.run_with(("none", "no answer"))
        self.assertEqual(lan.stale(), ["192.168.0.32"])
        self.assertEqual(self.notes, ["The address 192.168.0.32 is no longer this NAS"])
        self.run_with(("none", "no answer"))
        self.assertEqual(len(self.notes), 1)  # not every 10 minutes
        self.run_with(("ok", "this NAS"))
        self.assertEqual(lan.stale(), [])

    def test_another_device_on_the_old_address(self):
        for _ in range(2):
            self.run_with(("refused", "nothing answers on port 8484"))
        self.assertEqual(lan.stale(), ["192.168.0.32"])  # through the gateway our page answers: so not us

    def test_no_alarm_when_the_port_is_unknown(self):
        for _ in range(3):
            out = self.run_with(("refused", "nothing answers on port 8484"), gateway="refused")
        self.assertEqual(out["192.168.0.32"]["state"], "unknown")  # maybe another port is published
        self.assertEqual(self.notes, [])

    def test_no_alarm_when_a_firewall_blocks_the_check(self):
        # A firewall on the NAS (Synology) that drops the Docker network: through the gateway no answer either
        for _ in range(3):
            out = self.run_with(("none", "no answer"), gateway="none")
        self.assertEqual(out["192.168.0.32"]["state"], "unknown")
        self.assertEqual(self.notes, [])

    def test_opened_in_the_browser_is_this_nas(self):
        lan.seen_in_browser("192.168.0.32:9484")
        for _ in range(3):
            out = self.run_with(("none", "no answer"))  # even with a gateway that answers
        self.assertEqual(out["192.168.0.32"]["state"], "ok")
        self.assertEqual(lan.stale(), [])
        self.assertEqual(self.notes, [])

    def test_learned_port_is_asked(self):
        lan._seen_mem.clear()
        lan.seen_in_browser("192.168.0.32:9484")
        ports = []
        with mock.patch.object(lan, "probe", lambda ip, port=None, **k: (ports.append(port), ("ok", ""))[1]):
            lan.check()
        self.assertEqual(ports, [9484])

    def test_other_address_in_the_browser_changes_nothing(self):
        lan._seen_mem.clear()
        lan.seen_in_browser("nas.local:8484")
        lan.seen_in_browser("192.168.0.99:8484")
        self.assertEqual(core.load_state().get("lan_check") or {}, {})

    def test_overview_banner(self):
        with core.mutate() as st:
            st["lan_check"] = {"192.168.0.32": {"state": "gone", "detail": "no answer", "at": core.iso(core.now())}}
        self.assertEqual(lan.stale(), ["192.168.0.32"])
        with core.mutate() as st:
            st["settings"]["lan_addrs"] = ["192.168.0.40"]  # filled in the new one: the old result no longer counts
        self.assertEqual(lan.stale(), [])


if __name__ == "__main__":
    unittest.main()
