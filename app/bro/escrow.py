# version : 0.1
# created by : JK and CF
# last edited : 28/12/2026
# Name : bro-backup (bro/escrow.py)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
"""The key copies of the bros that back up here.

A key copy is sealed with the recovery code of its owner: this NAS cannot open it. The login of a stolen NAS can
replace it or say goodbye, and then the owner could no longer recover. So a replaced or removed key copy stays here
for KEEP_DAYS days, out of reach of his login.

  escrow/<user>.json                      the newest one, {"blob": ..., "stored": ...}
  escrow/old/<user>/YYYYMMDD-HHMMSS.json  older ones, named after the moment they were replaced (UTC)

A login can send as many key copies as it likes, so only the first one replaced on a day is kept: what was here at
the start of that day. Sending many never pushes a good one out, and the disk never fills up.

This NAS cannot tell a new recovery code of the owner from one of a thief: the thief has the same login. An old copy
opens with the recovery code of that time, also after a new one was made because the old code leaked. Hence the
short time, and "Delete old copies" on the page of the bro."""

import datetime
import json
import os
import re
import shutil
import threading

from .core import ESCROW_DIR, iso, load_state, log, now

KEEP_DAYS = 7
OLD_DIR = os.path.join(ESCROW_DIR, "old")
USER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
COPY_RE = re.compile(r"^\d{8}-\d{6}$")
_lock = threading.RLock()


def path(user):
    return os.path.join(ESCROW_DIR, f"{user}.json")


def old_path(user, copy):
    """The file of an old copy, or None when there is no such copy (any more)."""
    if not USER_RE.match(user or "") or not COPY_RE.match(copy or ""):
        return None
    p = os.path.join(OLD_DIR, user, f"{copy}.json")
    return p if os.path.isfile(p) else None


def has(user):
    return os.path.isfile(path(user))


def read(p):
    """What is stored in a file, or None when it is not a key copy."""
    try:
        with open(p) as f:
            item = json.load(f)
    except (OSError, ValueError):
        return None
    return item if isinstance(item, dict) and isinstance(item.get("blob"), dict) else None


def _names(user):
    if not USER_RE.match(user or ""):
        return []
    try:
        return sorted((fn[:-5] for fn in os.listdir(os.path.join(OLD_DIR, user))
                       if fn.endswith(".json") and COPY_RE.match(fn[:-5])), reverse=True)
    except OSError:
        return []


def _when(copy):
    return datetime.datetime.strptime(copy, "%Y%m%d-%H%M%S").replace(tzinfo=datetime.timezone.utc)


def old(user):
    """Old copies of a bro, newest first. other_code: sealed with another recovery code than the newest one."""
    current = read(path(user))
    out = []
    for copy in _names(user):
        item = read(old_path(user, copy) or "")
        if item:
            out.append({"id": copy, "stored": item.get("stored"), "replaced": iso(_when(copy)),
                        "until": iso(_when(copy) + datetime.timedelta(days=KEEP_DAYS)),
                        "other_code": bool(current) and current["blob"].get("salt") != item["blob"].get("salt")})
    return out


def _stamp():
    return now().astimezone(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")


def _new_old_file(user, stamp):
    os.makedirs(os.path.join(OLD_DIR, user), mode=0o700, exist_ok=True)
    return os.path.join(OLD_DIR, user, f"{stamp}.json")


def _keep_replaced(user):
    """Keep the copy that is about to be replaced, unless one was kept today already."""
    stamp = _stamp()
    if any(n[:8] == stamp[:8] for n in _names(user)):
        return
    target = _new_old_file(user, stamp)
    shutil.copyfile(path(user), target + ".tmp")  # a copy: the newest one stays until the new one is complete
    os.chmod(target + ".tmp", 0o600)
    os.replace(target + ".tmp", target)


def store(user, blob):
    """A new key copy from a bro. Returns True when it is sealed with another recovery code than the last one."""
    with _lock:
        before = read(path(user))
        if before:
            _keep_replaced(user)
        os.makedirs(ESCROW_DIR, exist_ok=True)
        tmp = path(user) + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"blob": blob, "stored": iso(now())}, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path(user))
    return bool(before) and before["blob"].get("salt") != blob.get("salt")


def retire(user):
    """The bro stopped here, or his login said so: his key copy becomes an old one."""
    with _lock:
        if has(user):
            stamp = _stamp()
            if stamp not in _names(user):  # replaced this very second: what was there before is the good one
                os.replace(path(user), _new_old_file(user, stamp))
            else:
                os.remove(path(user))


def delete_old(user):
    """Returns how many old copies there were."""
    with _lock:
        n = len(_names(user))
        if n:
            shutil.rmtree(os.path.join(OLD_DIR, user))
        return n


def forget(user):
    """Everything, together with the backups of this bro."""
    if not USER_RE.match(user or ""):
        return
    with _lock:
        delete_old(user)
        try:
            os.remove(path(user))
        except FileNotFoundError:
            pass


def sweep():
    """Hourly: delete old copies after KEEP_DAYS. One with an open help code waits until that code has expired."""
    try:
        users = os.listdir(OLD_DIR)
    except OSError:
        return
    receivers = load_state()["receivers"]
    limit = now() - datetime.timedelta(days=KEEP_DAYS)
    for user in users:
        r = receivers.get(user) or {}
        in_use = r.get("help_copy") if r.get("help_token") else None
        with _lock:
            for copy in _names(user):
                try:
                    if copy != in_use and _when(copy) <= limit:
                        os.remove(os.path.join(OLD_DIR, user, f"{copy}.json"))
                        log.info("Old key copy %s of %s deleted after %s days", copy, user, KEEP_DAYS)
                except (OSError, ValueError) as e:
                    log.warning("Old key copy %s of %s not deleted: %s", copy, user, e)
            try:
                os.rmdir(os.path.join(OLD_DIR, user))
            except OSError:
                pass  # not empty: there are newer ones


def for_disk(user):
    """(newest file, [older files]) to put on a disk. After a goodbye the newest one is an old copy."""
    files = [p for p in [path(user)] + [old_path(user, c) for c in _names(user)] if p and read(p)]
    return (files[0], files[1:]) if files else (None, [])
