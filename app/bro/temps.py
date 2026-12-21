# version : 1.0.1
# created by : JK and CF
# last edited : 21/12/2026
# Name : bro-backup (bro/temps.py)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
"""Disk temperatures, every 10 minutes, with what BRO Backup was doing at that moment.

The kernel puts the temperature of SATA disks (driver drivetemp) and NVMe drives in /sys/class/hwmon, and a
container sees the host's /sys read-only: no extra rights, devices or capabilities are needed. TrueNAS 25.10
loads drivetemp. Synology DSM mostly runs a kernel without it: then nothing is found and the page says so.

Kept in config/temps.json, apart from the state: every sample for 7 days, then the hottest per hour, 30 days."""

import datetime
import json
import os
import threading
import time

from . import incoming
from .core import CONFIG_DIR, iso, job_locks, load_state, log, notify, now, parse, settings

HWMON_DIR = os.environ.get("HWMON_DIR", "/sys/class/hwmon")
TEMPS_FILE = os.path.join(CONFIG_DIR, "temps.json")
DISK_DRIVERS = {"drivetemp": "disk", "nvme": "NVMe"}
SAMPLE_SECONDS = int(os.environ.get("TEMP_SAMPLE_SECONDS", "600"))
FULL_DAYS = 7      # every sample kept this long
KEEP_DAYS = 30     # after that one per hour, the hottest
RANGES = {1: "24 hours", 7: "7 days", 30: "30 days"}
ALERT_BELOW_MAX = 5           # automatic: notify this many degrees below the drive's own maximum
ALERT_DEFAULT = {"disk": 55, "NVMe": 70}   # when the drive gives no usable maximum
PLAUSIBLE_MAX = (50, 100)     # a maximum outside this is not one to warn by: Seagate Exos disks report 40 °C
ALERT_CLEAR = 3               # cooled this much below the limit: the next time is a new alert
ALERT_AGAIN = datetime.timedelta(hours=24)  # still too hot: remind once a day

_lock = threading.Lock()
_data = {}                # what temps.json holds, loaded once
_last = {"at": 0.0}


def _read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def find_disks(root=None):
    """[{"key", "name", "model", "kind", "input", "max"}] for every disk whose temperature the kernel shows.

    The key stays the same when the disk gets another name after a reboot (sda becomes sdb): its WWID or
    serial number when the kernel gives one, else its name."""
    root = root or HWMON_DIR
    try:
        entries = sorted(os.listdir(root), key=lambda n: (len(n), n))
    except OSError:
        return []
    out = []
    for e in entries:
        h = os.path.join(root, e)
        driver = _read(os.path.join(h, "name"))
        if driver not in DISK_DRIVERS or not os.path.exists(os.path.join(h, "temp1_input")):
            continue
        dev = os.path.join(h, "device")
        name = ""
        try:
            if driver == "drivetemp":
                name = next(iter(sorted(os.listdir(os.path.join(dev, "block")))), "")
            else:
                ctrl = os.path.basename(os.path.realpath(dev))
                name = next((n for n in sorted(os.listdir(dev)) if n.startswith(ctrl + "n")), ctrl)
        except OSError:
            pass
        ident = _read(os.path.join(dev, "wwid")) or _read(os.path.join(dev, "serial"))
        model = " ".join(_read(os.path.join(dev, "model")).split())
        mx, crit = (_read(os.path.join(h, f"temp1_{k}")) for k in ("max", "crit"))
        out.append({"key": ident or name or e, "name": name or e, "model": model, "kind": DISK_DRIVERS[driver],
                    "input": os.path.join(h, "temp1_input"),
                    "max": int(mx) / 1000 if mx.lstrip("-").isdigit() else None,
                    "crit": int(crit) / 1000 if crit.lstrip("-").isdigit() else None})
    return out


def enabled(s=None):
    return (s or settings()).get("disk_temps", True)


def _load():
    if not _data:
        try:
            with open(TEMPS_FILE) as f:
                d = json.load(f)
        except (OSError, ValueError):
            d = {}
        _data.update(disks=d.get("disks") or {}, samples=d.get("samples") or [], alerts=d.get("alerts") or {})
    return _data


def _save(d):
    tmp = TEMPS_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, separators=(",", ":"))
    os.replace(tmp, TEMPS_FILE)


def compact(samples, t):
    """Every sample of the last 7 days; older ones become one per hour (the hottest, and whatever ran in that hour).
    Older than 30 days goes."""
    full_from, keep_from = t - datetime.timedelta(days=FULL_DAYS), t - datetime.timedelta(days=KEEP_DAYS)
    out, hours = [], {}
    for x in samples:
        at = parse(x.get("at"))
        if not at or at < keep_from:
            continue
        if at >= full_from:
            out.append(x)
            continue
        hour = at.replace(minute=0, second=0, microsecond=0)
        h = hours.get(hour)
        if h is None:
            hours[hour] = h = {"at": x["at"], "t": {}}
            out.append(h)
        h["at"] = x["at"]
        for k, v in (x.get("t") or {}).items():
            h["t"][k] = max(v, h["t"].get(k, v))
        for side in ("out", "in"):
            names = sorted(set(h.get(side) or []) | set(x.get(side) or []))
            if names:
                h[side] = names
    return out


def busy(st=None):
    """(backups of our own that run now, bros that send to us now): names, for the chart."""
    st = st or load_state()
    out = sorted(d["name"] for d in st["destinations"] if job_locks.get(d["id"]) and job_locks[d["id"]].locked())
    inc = []
    for user, r in (st.get("receivers") or {}).items():
        age = incoming.lock_age(user)
        if r.get("accepted") and age is not None and age < incoming.LOCK_FRESH:
            inc.append(r.get("bro_name") or r["name"])
    return out, sorted(inc)


def drive_max(disk):
    """The drive's own maximum: its recommended maximum, else its critical limit, when that is a believable value
    (from 50 to 100 °C). Seagate Exos X20 disks report a maximum of 40 °C while they run at 42 °C all day."""
    for v in (disk.get("max"), disk.get("crit")):
        if v and PLAUSIBLE_MAX[0] <= v <= PLAUSIBLE_MAX[1]:
            return v
    return None


def alert_limit(disk, s=None):
    """The temperature above which we notify: the one in Settings, else 5 below the drive's own maximum, else
    55 °C for a disk and 70 °C for an NVMe drive."""
    own = int((s or settings()).get("temp_alert_c") or 0)
    if own > 0:
        return own
    mx = drive_max(disk)
    if mx:
        return mx - ALERT_BELOW_MAX
    return ALERT_DEFAULT.get(disk.get("kind"), 55)


def check_alerts(d, disks, smp, t):
    """[(title, message)] for every disk that got too hot in sample smp. Marks them in d["alerts"]: one
    notification, a reminder after a day when it stays hot, and a new one only after it cooled down."""
    alerts = d.setdefault("alerts", {})
    out = []
    for x in disks:
        v = (smp.get("t") or {}).get(x["key"])
        if v is None:
            continue
        limit = alert_limit(x)
        last = parse(alerts.get(x["key"]))
        if v > limit and (not last or t - last >= ALERT_AGAIN):
            alerts[x["key"]] = iso(t)
            what = []
            if smp.get("out"):
                what.append(f"a backup to {', '.join(smp['out'])} is running")
            if smp.get("in"):
                what.append(f"{', '.join(smp['in'])} is sending data here")
            name = f"{x['name']} ({x['model']})" if x.get("model") else x["name"]
            msg = f"{name} is {v:g} °C, above {limit:g} °C."
            if what:
                msg += f" Right now {' and '.join(what)}."
            out.append((f"Disk {x['name']} is {v:g} °C", msg + " Check the fans and the air around the NAS. "
                                                               "The chart is under Statistics."))
        elif last and v <= limit - ALERT_CLEAR:
            alerts.pop(x["key"], None)
    return out


def sample(force=False):
    """One measurement of every disk, at most every 10 minutes. Called from the scheduler loop."""
    with _lock:
        if not force and time.time() - _last["at"] < SAMPLE_SECONDS:
            return None
        _last["at"] = time.time()
    if not enabled():
        return None
    disks = find_disks()
    if not disks:
        return None
    temps = {}
    for x in disks:
        v = _read(x["input"])
        if v.lstrip("-").isdigit():
            temps[x["key"]] = round(int(v) / 1000, 1)
    if not temps:
        return None
    t = now()
    out, inc = busy()
    s = {"at": iso(t), "t": temps}
    if out:
        s["out"] = out
    if inc:
        s["in"] = inc
    with _lock:
        d = _load()
        for x in disks:
            d["disks"][x["key"]] = {k: x[k] for k in ("name", "model", "kind", "max", "crit")}
        d["samples"] = compact(d["samples"] + [s], t)
        alerts = check_alerts(d, disks, s, t)
        try:
            _save(d)
        except OSError as e:
            log.warning("Could not save disk temperatures: %s", e)
    for title, message in alerts:
        notify(title, message)
    return s


def _merge(spans):
    """Overlapping (start, end, names) spans become one, with the names of both."""
    out = []
    for a, b, names in sorted(spans, key=lambda x: x[0]):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(b, out[-1][1]), out[-1][2] | names)
        else:
            out.append((a, b, set(names)))
    return [(a, b, sorted(n)) for a, b, n in out]


def bands(samples, st, start, end):
    """{"out": [(start, end, [names])], "in": [...]}: when our own backups ran and when bros sent data to us.

    Our own: every successful backup from its history (it knows when it ended and how long it took), and what ran
    at a sample (also a backup that failed). Bros: a lock refreshed in the 10 minutes before a sample."""
    half = datetime.timedelta(seconds=SAMPLE_SECONDS / 2)
    out, inc = [], []
    for x in samples:
        at = parse(x.get("at"))
        if not at:
            continue
        if x.get("out"):
            out.append((at - half, at + half, set(x["out"])))
        if x.get("in"):
            inc.append((at - 2 * half, at, set(x["in"])))
    for d in st.get("destinations") or []:
        for h in d.get("history") or []:
            b = parse(h.get("at"))
            if b and b >= start and h.get("seconds"):
                out.append((b - datetime.timedelta(seconds=h["seconds"]), b, {d["name"]}))
    clip = lambda spans: [(max(a, start), min(b, end), n) for a, b, n in _merge(spans) if b > start and a < end]
    return {"out": clip(out), "in": clip(inc)}


def history(days=1, st=None):
    """The last `days` days for the charts: {"disks": [{"key", "name", "model", "kind", "max", "here", "now",
    "hottest", "samples": [{"at", "v"}]}], "bands", "start", "end"}. The disks that are here now come first."""
    t = now()
    start = t - datetime.timedelta(days=days)
    with _lock:
        d = _load()
        samples = [x for x in d["samples"] if (parse(x.get("at")) or start) >= start]
        known = dict(d["disks"])
    present = {x["key"] for x in find_disks()}
    disks = []
    for key, info in known.items():
        pts = [{"at": x["at"], "v": x["t"][key]} for x in samples if key in (x.get("t") or {})]
        if not pts:
            continue
        disks.append(dict(info, key=key, here=key in present, now=pts[-1]["v"], hottest=max(p["v"] for p in pts),
                          samples=pts))
    disks.sort(key=lambda x: (not x["here"], x["kind"] != "disk", x["name"]))
    return {"disks": disks, "bands": bands(samples, st or load_state(), start, t), "start": start, "end": t}
