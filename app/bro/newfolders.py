# version : 1.17.0
# created by : JK and CF
# last edited : 31/12/2026
# Name : bro-backup (bro/newfolders.py)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
"""A new folder on the NAS that goes to no bro: you hear it once, instead of at the first restore.

You tick folders once. A dataset or share you make later is in no backup until you tick it too. So every hour
this looks at the folders on the NAS (names only), in the places where you would expect to be asked:
- the top level under /nas (a pool, a share);
- next to every folder that does go to a bro, at any depth;
- in a pool or share where nothing is ticked: only new datasets, not every folder somebody makes there.

What is there the first time, or when you change your choice of folders, is a choice you made or saw: it is
remembered without a word. A folder that shows up later, holds something and goes to no bro gets one notification
after WAIT_HOURS, so a folder that is only there for a moment gives no noise. Include and Leave out are on the
overview. Everything is in state["folders_seen"]:
{"choice": the ticked folders this was seen with, "known": {folder: "old" or "out"}, "new": {folder: {"at", "told"}}}
"""

import datetime
import hashlib
import json
import os

from . import nas
from .core import NAS_DIR, dest_sources, iso, load_state, log, mutate, notify, now, parse, receive_only

WAIT_HOURS = 24
SHOW = 5  # names in one notification


def _sources(st):
    """The folders that go to at least one bro, as real paths. Without a bro yet: the ones ticked in Settings."""
    s = st["settings"]
    dests = [d for d in st["destinations"] if d.get("mode") != "revoked"]
    paths = {p for d in dests for p in dest_sources(d, s)} if dests else set(s["sources"])
    return {os.path.realpath(p) for p in paths}


def _choice(st):
    """Changes when other folders are ticked; empty when none are."""
    sources = sorted(_sources(st))
    return hashlib.sha256(json.dumps(sources).encode()).hexdigest() if sources else ""


def _holds_something(path):
    try:
        with os.scandir(path) as it:
            return any(e.name not in (".zfs", "@eaDir", "#recycle", "#snapshot", ".DS_Store", "Thumbs.db", "desktop.ini")
                       for e in it)
    except OSError:
        return False


def uncovered(st=None):
    """The folders that go to no bro, in the places described above: {name under /nas: real path}."""
    st = st or load_state()
    base = os.path.realpath(NAS_DIR)
    sources = _sources(st)
    skip = {os.path.realpath(x["path"]) for x in (st.get("urbackup") or {}).get("storages") or []}  # has its own notice
    out = {}

    def add(path):
        if path not in skip and not nas.left_out([path]) and _holds_something(path):
            out[os.path.relpath(path, base)] = path

    def walk(path, depth):
        for e in nas.visible_subdirs(path):
            p = os.path.join(path, e.name)
            if p in sources:
                continue  # everything in it goes along
            if any(x.startswith(p + os.sep) for x in sources):
                walk(p, depth + 1)
                continue
            add(p)
            if depth == 1:
                for c in nas.sub_datasets(p):
                    if os.path.dirname(c) == p and nas.is_visible(c):
                        add(c)
    if base not in sources:
        walk(base, 1)
    return out


def _below(name, others):
    return any(name.startswith(x + os.sep) for x in others)


def check():
    """Hourly: remember what is there, and tell about what is new and goes to no bro."""
    st = load_state()
    if receive_only(st["settings"]):
        return
    choice = _choice(st)
    cur = uncovered(st)
    due = []
    with mutate() as st2:
        seen = st2.setdefault("folders_seen", {})
        known, new = seen.setdefault("known", {}), seen.setdefault("new", {})
        for name in [n for n in new if n not in cur and (not new[n].get("told") or os.path.isdir(os.path.join(NAS_DIR, n)))]:
            new.pop(name)  # goes to a bro now, is empty, or was there for a moment only
        same = choice and seen.get("choice") == choice
        for name in cur:
            if name in known or name in new:
                continue
            if not same:
                known[name] = "old"
            elif not _below(name, [n for n, how in known.items() if how == "out"]) and not _below(name, new):
                new[name] = {"at": iso(now())}
        seen["choice"] = choice
        for name, x in sorted(new.items()):
            if name in cur and not x.get("told") and now() - parse(x["at"]) >= datetime.timedelta(hours=WAIT_HOURS):
                x["told"] = iso(now())
                due.append(name)
    if due:
        names = ", ".join(show(n) for n in due[:SHOW]) + (f" and {len(due) - SHOW} more" if len(due) > SHOW else "")
        log.info("New folder(s) that go to no bro: %s", names)
        notify("A new folder is in no backup" if len(due) == 1 else f"{len(due)} new folders are in no backup",
               f"{names}: no bro gets this. Open the overview and choose Include or Leave out.", priority="default")


def show(name):
    """The name for people: one line, and always possible to write as UTF-8."""
    return " ".join(name.encode("utf-8", "replace").decode().split())


def key(name):
    """Stands for the folder in a form: a name on the NAS can hold bytes that a browser would send back changed."""
    return hashlib.sha256(os.fsencode(name)).hexdigest()[:24]


def pending(st=None):
    """New folders you were told about and that still wait for your choice, for the overview."""
    st = st or load_state()
    if receive_only(st["settings"]):
        return []
    sources = _sources(st)
    base = os.path.realpath(NAS_DIR)
    out = []
    for name, x in sorted(((st.get("folders_seen") or {}).get("new") or {}).items()):
        p = os.path.join(base, name)
        if x.get("told") and os.path.isdir(p) and not any(p == s or p.startswith(s + os.sep) for s in sources):
            out.append({"key": key(name), "name": name, "show": show(name), "at": x["at"]})
    return out


def include(name):
    """Add the folder to the ones in Settings. False when that brings it to no bro: they all have a choice of their own."""
    path = os.path.join(os.path.realpath(NAS_DIR), name)
    with mutate() as st:
        dests = [d for d in st["destinations"] if d.get("mode") != "revoked"]
        if dests and all(d.get("sources") is not None for d in dests):
            return False
        st["settings"]["sources"] = nas.clean_sources((st["settings"].get("sources") or []) + [path])
        seen = st.setdefault("folders_seen", {})
        seen.setdefault("new", {}).pop(name, None)
        seen["choice"] = _choice(st)  # you did not go through the other folders: those stay new
    return True


def leave_out(name):
    """Never ask about this folder again, nor about what is in it."""
    with mutate() as st:
        seen = st.setdefault("folders_seen", {})
        seen.setdefault("new", {}).pop(name, None)
        seen.setdefault("known", {})[name] = "out"


def old_ones(st=None):
    """For the self-check: folders that go to no bro and that you never said Leave out for."""
    st = st or load_state()
    known = (st.get("folders_seen") or {}).get("known") or {}
    cur = uncovered(st)
    out = [n for n in cur if known.get(n) != "out" and not _below(n, [k for k, how in known.items() if how == "out"])]
    return [show(n) for n in sorted(out) if not _below(n, out)]
