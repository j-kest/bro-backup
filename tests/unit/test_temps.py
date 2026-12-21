# SPDX-License-Identifier: AGPL-3.0-or-later
"""Disk temperatures: finding the disks in /sys, measuring, keeping 30 days, the bands, the chart and the page."""
import datetime
import os
import shutil
import tempfile
import threading
import unittest
import xml.dom.minidom
from unittest import mock

import _env

from bro import charts, core, temps
from test_peers import mk_dest, mk_receiver
from test_security import WebBase


def fake_hwmon():
    """What the ProDesk shows: an NVMe boot drive, CPU sensors and two SATA disks via drivetemp."""
    root = tempfile.mkdtemp(prefix="hwmon-")
    devs = os.path.join(root, "devices")

    def put(path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text + "\n")

    def hw(n, name, temp=None, dev=None, mx=None):
        h = os.path.join(root, f"hwmon{n}")
        put(os.path.join(h, "name"), name)
        if temp is not None:
            put(os.path.join(h, "temp1_input"), str(temp))
        if mx is not None:
            put(os.path.join(h, "temp1_max"), str(mx))
        if dev:
            os.symlink(dev, os.path.join(h, "device"))

    nvme = os.path.join(devs, "nvme0")
    put(os.path.join(nvme, "model"), "KINGSTON SNV2S250G   ")
    put(os.path.join(nvme, "serial"), "50026B7")
    os.makedirs(os.path.join(nvme, "nvme0n1"))
    hw(0, "nvme", 31850, nvme)
    hw(1, "pch_cannonlake", 57000)
    hw(2, "hp")
    hw(3, "coretemp", 60000)
    for n, blk, wwid in ((4, "sda", "naa.5000c500a1"), (5, "sdb", "naa.5000c500b2")):
        d = os.path.join(devs, f"0:0:{n}:0")
        put(os.path.join(d, "model"), "WDC WD201KFGX-68")
        put(os.path.join(d, "wwid"), wwid)
        os.makedirs(os.path.join(d, "block", blk))
        hw(n, "drivetemp", 42000, d, mx=65000)
    return root


class Base(unittest.TestCase):
    def setUp(self):
        _env.reset()
        self.root = fake_hwmon()
        self.addCleanup(shutil.rmtree, self.root, True)
        for p in (mock.patch.object(temps, "HWMON_DIR", self.root), mock.patch.dict(temps._data, clear=True)):
            p.start()
        self.addCleanup(mock.patch.stopall)
        if os.path.exists(temps.TEMPS_FILE):
            os.remove(temps.TEMPS_FILE)


class Find(Base):
    def test_only_disks_with_a_stable_key(self):
        found = temps.find_disks()
        self.assertEqual([x["name"] for x in found], ["nvme0n1", "sda", "sdb"])
        self.assertEqual([x["key"] for x in found], ["50026B7", "naa.5000c500a1", "naa.5000c500b2"])
        self.assertEqual(found[0]["model"], "KINGSTON SNV2S250G")
        self.assertEqual(found[1]["max"], 65.0)
        self.assertIsNone(found[0]["max"])

    def test_nothing_there(self):
        self.assertEqual(temps.find_disks(os.path.join(self.root, "missing")), [])


class Sample(Base):
    def test_measures_and_keeps(self):
        s = temps.sample(force=True)
        self.assertEqual(s["t"], {"50026B7": 31.9, "naa.5000c500a1": 42.0, "naa.5000c500b2": 42.0})
        self.assertNotIn("out", s)
        self.assertIsNone(temps.sample())  # not again within 10 minutes
        temps._data.clear()
        self.assertEqual(len(temps._load()["samples"]), 1)  # saved to temps.json

    def test_off_in_settings(self):
        with core.mutate() as st:
            st["settings"]["disk_temps"] = False
        self.assertIsNone(temps.sample(force=True))
        self.assertFalse(os.path.exists(temps.TEMPS_FILE))

    def test_what_runs_is_noted(self):
        d = mk_dest("Bob")
        user, _ = mk_receiver("Carl")
        os.makedirs(os.path.join(core.RECEIVE_DIR, user, "locks"))
        open(os.path.join(core.RECEIVE_DIR, user, "locks", "abc"), "w").close()
        lock = core.job_locks.setdefault(d["id"], threading.Lock())
        with lock:
            s = temps.sample(force=True)
        self.assertEqual((s["out"], s["in"]), (["Bob"], ["Carl"]))


class Alerts(Base):
    def setUp(self):
        super().setUp()
        self.sent = []
        mock.patch.object(temps, "notify", lambda t, m: self.sent.append((t, m))).start()

    def heat(self, milli, minutes=0, disk="hwmon4"):
        with open(os.path.join(self.root, disk, "temp1_input"), "w") as f:
            f.write(str(milli))
        with mock.patch.object(temps, "now", lambda: core.now() + datetime.timedelta(minutes=minutes)):
            temps.sample(force=True)

    def test_limits(self):
        disk, nvme = temps.find_disks()[1], temps.find_disks()[0]
        self.assertEqual(temps.alert_limit(disk), 60)  # 5 below its own maximum of 65
        self.assertEqual(temps.alert_limit(nvme), 70)  # gives no maximum
        self.assertEqual(temps.alert_limit(dict(disk, max=None)), 55)
        # Seagate Exos X20 reports a maximum of 40 °C and runs at 42 °C: not a limit to warn by
        self.assertEqual(temps.alert_limit(dict(disk, max=40.0, crit=None)), 55)
        self.assertEqual(temps.alert_limit(dict(disk, max=40.0, crit=70.0)), 65)
        self.assertIsNone(temps.drive_max(dict(disk, max=40.0, crit=None)))
        with core.mutate() as st:
            st["settings"]["temp_alert_c"] = 50
        self.assertEqual(temps.alert_limit(disk), 50)

    def test_seagate_at_42_says_nothing(self):
        with open(os.path.join(self.root, "hwmon4", "temp1_max"), "w") as f:
            f.write("40000\n")
        self.heat(42000)
        self.assertEqual(self.sent, [])

    def test_once_then_daily_then_again_after_cooling(self):
        d = mk_dest("Bob")
        lock = core.job_locks.setdefault(d["id"], threading.Lock())
        with lock:
            self.heat(61000)
        self.assertEqual(len(self.sent), 1)
        title, msg = self.sent[0]
        self.assertEqual(title, "Disk sda is 61 °C")
        self.assertIn("sda (WDC WD201KFGX-68) is 61 °C, above 60 °C. Right now a backup to Bob is running.", msg)
        self.heat(62000, 10)
        self.assertEqual(len(self.sent), 1)  # still hot: no second message within a day
        self.heat(62000, 24 * 60 + 10)
        self.assertEqual(len(self.sent), 2)  # a reminder after a day
        self.heat(58000, 24 * 60 + 20)
        self.heat(61000, 24 * 60 + 30)
        self.assertEqual(len(self.sent), 2)  # 58 is not cool enough to count as a new time
        self.heat(56000, 24 * 60 + 40)
        self.heat(61000, 24 * 60 + 50)
        self.assertEqual(len(self.sent), 3)

    def test_normal_temperatures_say_nothing(self):
        self.heat(45000)
        self.assertEqual(self.sent, [])


class Compact(unittest.TestCase):
    def test_hourly_after_seven_days_gone_after_thirty(self):
        t = core.now()
        at = lambda days, mins=0: core.iso(t - datetime.timedelta(days=days, minutes=mins))
        old_hour = (t - datetime.timedelta(days=10)).replace(minute=5)
        samples = [{"at": at(40), "t": {"a": 30}},
                   {"at": core.iso(old_hour), "t": {"a": 35}},
                   {"at": core.iso(old_hour + datetime.timedelta(minutes=10)), "t": {"a": 41}, "out": ["Bob"]},
                   {"at": core.iso(old_hour + datetime.timedelta(minutes=20)), "t": {"a": 38}, "in": ["Carl"]},
                   {"at": at(1), "t": {"a": 33}}, {"at": at(1, 10), "t": {"a": 34}}]
        out = temps.compact(samples, t)
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0]["t"], {"a": 41})
        self.assertEqual((out[0]["out"], out[0]["in"]), (["Bob"], ["Carl"]))


class Bands(unittest.TestCase):
    def test_history_and_samples_merge(self):
        t = core.now()
        start = t - datetime.timedelta(days=1)
        st = {"destinations": [{"name": "Bob", "history": [
            {"at": core.iso(t - datetime.timedelta(hours=3)), "seconds": 1800},
            {"at": core.iso(t - datetime.timedelta(days=3)), "seconds": 1800}]}]}  # outside the range
        samples = [{"at": core.iso(t - datetime.timedelta(hours=3, minutes=10)), "out": ["Bob"]},
                   {"at": core.iso(t - datetime.timedelta(hours=1)), "in": ["Carl"]}]
        b = temps.bands(samples, st, start, t)
        self.assertEqual(len(b["out"]), 1)
        a, z, names = b["out"][0]
        self.assertEqual((names, round((z - a).total_seconds())), (["Bob"], 1800))
        self.assertEqual(b["in"][0][2], ["Carl"])


class Chart(unittest.TestCase):
    def test_valid_svg_with_bands_and_tooltips(self):
        t = core.now()
        start = t - datetime.timedelta(days=1)
        pts = [{"at": core.iso(start + datetime.timedelta(minutes=10 * i)), "v": 38 + (i % 30) / 5} for i in range(144)]
        bands = {"out": [(t - datetime.timedelta(hours=5), t - datetime.timedelta(hours=4), ["Bob"])], "in": []}
        svg = charts.temps(pts, bands, start, t, "Temperature of sda", limit=55, chart_id="t0")
        xml.dom.minidom.parseString(svg)
        self.assertIn("drive maximum 55 °C", svg)
        self.assertIn("Backup to Bob", svg)
        self.assertLessEqual(svg.count("<title>"), 160)
        self.assertIsNone(charts.temps(pts[:1], bands, start, t, "x"))

    def test_gap_breaks_the_line(self):
        t = core.now()
        start = t - datetime.timedelta(days=1)
        pts = [{"at": core.iso(start + datetime.timedelta(minutes=10 * i)), "v": 40} for i in range(144) if not 40 < i < 80]
        svg = charts.temps(pts, {}, start, t, "x")
        self.assertEqual(svg.count("<polyline"), 2)


class Page(WebBase):
    def setUp(self):
        super().setUp()
        self.root = fake_hwmon()
        self.addCleanup(shutil.rmtree, self.root, True)
        mock.patch.object(temps, "HWMON_DIR", self.root).start()
        mock.patch.dict(temps._data, clear=True).start()
        if os.path.exists(temps.TEMPS_FILE):
            os.remove(temps.TEMPS_FILE)
        self.login()

    def test_chart_after_two_samples(self):
        page = self.c.get("/stats").get_data(as_text=True)
        self.assertIn("The first measurement follows within 10 minutes", page)
        temps.sample(force=True)
        with mock.patch.object(temps, "now", lambda: core.now() + datetime.timedelta(minutes=10)):
            temps.sample(force=True)
        page = self.c.get("/stats?temp=7").get_data(as_text=True)
        self.assertIn("Temperature of sda", page)
        self.assertIn('<strong aria-current="true">7 days</strong>', page)

    def test_not_supported(self):
        with mock.patch.object(temps, "HWMON_DIR", os.path.join(self.root, "missing")):
            page = self.c.get("/stats").get_data(as_text=True)
            self.assertIn("Not supported on this NAS", page)
            self.assertIn("Not supported on this NAS", self.c.get("/settings").get_data(as_text=True))

    def test_limit_on_the_page(self):
        temps.sample(force=True)
        with mock.patch.object(temps, "now", lambda: core.now() + datetime.timedelta(minutes=10)):
            temps.sample(force=True)
        self.assertIn("notify above 60 °C", self.c.get("/stats").get_data(as_text=True))

    def test_settings_lists_disks(self):
        self.assertIn("Found: nvme0n1 (KINGSTON SNV2S250G), sda (WDC WD201KFGX-68)", self.c.get("/settings").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
