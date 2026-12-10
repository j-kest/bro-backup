# version : 1.9.0
# created by : JK and CF
# last edited : 10/12/2026
# Name : bro-backup (bro/updates.py)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
"""Is there a newer version? Once a day we ask GitHub for the latest release.

Only a plain GET to the GitHub API, with "bro-backup/<version>" as user agent. Nothing about this
NAS, its bros or its backups is sent. Can be turned off under Settings. Drafts and pre-releases
are never offered (GitHub's "latest release" leaves them out). The overview shows a notice, and
one notification goes out per new version.

Installing an update: the app cannot update itself. That would need the TrueNAS API or the Docker socket, and
with either one whoever gets into the app could take over the whole NAS. So the app only *asks*: it writes the
file update-requested in its data folder. A cron job on TrueNAS (made by the installer) or a scheduled task in
DSM looks for that file every 15 minutes, as root on the NAS, and then fetches the new image and restarts the
app. That job reads nothing else from the app: no command, no version, no path comes from the app.
While a backup, restore or check runs, the app keeps the file update-busy fresh, and the job waits.
"""

import json
import os
import re
import urllib.request

from .core import DATA_DIR, VERSION, iso, job_locks, load_state, log, mutate, notify, now, parse, recv_activity

REPO = os.environ.get("UPDATE_REPO", "j-kest/bro-backup")
API_URL = os.environ.get("UPDATE_URL", f"https://api.github.com/repos/{REPO}/releases/latest")
RELEASES_URL = f"https://github.com/{REPO}/releases"
CHECK_SECONDS = 24 * 3600
RETRY_SECONDS = 3600
NOW_SECONDS = 60           # "Check now" asks GitHub at most once a minute (GitHub allows 60 questions an hour)
TAG_RE = re.compile(r"^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
UPDATE_FLAG = os.path.join(DATA_DIR, "update-requested")   # the NAS installs the update when this exists
BUSY_FLAG = os.path.join(DATA_DIR, "update-busy")          # ... unless this was touched in the last 12 hours
UPDATERS = {"truenas-cron": "a cron job on this TrueNAS", "synology-task": "a scheduled task in DSM"}
PICKUP_MINUTES = 45        # the job runs every 15 minutes: after this the request was not picked up


def parse_version(text):
    """'v0.10.2' or '0.10.2' -> (0, 10, 2); anything else -> None."""
    m = TAG_RE.match(str(text or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def newer(latest, current=None):
    a, b = parse_version(latest), parse_version(current or VERSION)
    return bool(a and b and a > b)


def info():
    """What the overview and the self-check show: {} when nothing is known yet."""
    return dict(load_state().get("update") or {})


def available():
    """The newer version to show, or None. Hidden when turned off, already installed or dismissed."""
    st = load_state()
    u = st.get("update") or {}
    if not st["settings"].get("update_check", True) or not newer(u.get("latest")):
        return None
    if u.get("dismissed") == u.get("latest"):
        return None
    return {"version": u["latest"], "url": u.get("url") or RELEASES_URL}


def _due(u):
    t = parse(u.get("checked_at"))
    wait = RETRY_SECONDS if u.get("error") else CHECK_SECONDS
    return not t or (now() - t).total_seconds() >= wait


def fetch(timeout=15):
    """Ask GitHub. Returns (version, release page url). Raises on anything unexpected."""
    req = urllib.request.Request(API_URL, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": f"bro-backup/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read(200_000).decode("utf-8", "replace"))
    tag = data.get("tag_name") if isinstance(data, dict) else None
    v = parse_version(tag)
    if not v:
        raise ValueError(f"unexpected release tag {str(tag)[:40]!r}")
    url = data.get("html_url")
    if not (isinstance(url, str) and url.startswith(f"https://github.com/{REPO}/releases/")):
        url = RELEASES_URL  # only ever link to our own release pages
    return ".".join(map(str, v)), url


def check(force=False):
    """Slow-loop task. Returns the update info after checking (or {} when turned off)."""
    st = load_state()
    if not st["settings"].get("update_check", True):
        return {}
    u = st.get("update") or {}
    if not force and not _due(u):
        return u
    return _ask_github()


def check_now():
    """The Check now button: also when the daily check is off, since you ask for it yourself. Within a minute
    of the last good answer that answer is used again. Returns the update info."""
    u = info()
    t = parse(u.get("checked_at"))
    if t and not u.get("error") and (now() - t).total_seconds() < NOW_SECONDS:
        return u
    return _ask_github()


def _ask_github():
    try:
        latest, url = fetch()
        fields = {"checked_at": iso(now()), "latest": latest, "url": url, "error": None}
    except Exception as e:
        log.info("Checking for a new version failed: %s", e)
        fields = {"checked_at": iso(now()), "error": str(e)[:200]}
    with mutate() as st2:
        u = st2.setdefault("update", {})
        u.update(fields)
        tell = newer(u.get("latest")) and u.get("notified") != u.get("latest")
        if tell:
            u["notified"] = u["latest"]
        u = dict(u)
    if tell:
        notify(f"BRO Backup {u['latest']} is available",
               f"This NAS runs {VERSION}. What changed and how to update: {u.get('url') or RELEASES_URL}",
               priority="default")
    return u


def dismiss():
    with mutate() as st:
        u = st.setdefault("update", {})
        u["dismissed"] = u.get("latest")


# ---------------------------------------------------------------- installing
def updater():
    """Who installs a requested update on this NAS (set by the installer), or None: then only the manual way."""
    return os.environ.get("BRO_UPDATER") if os.environ.get("BRO_UPDATER") in UPDATERS else None


def busy():
    """A backup, restore or check runs here, or a bro's import or copy: not the moment to restart."""
    return any(lock.locked() for lock in list(job_locks.values())) or bool(recv_activity)


def mark_busy():
    """Every minute: keep update-busy fresh while something runs, remove it when idle."""
    try:
        if busy():
            with open(BUSY_FLAG, "w") as f:
                f.write(iso(now()) + "\n")
        elif os.path.lexists(BUSY_FLAG):
            os.remove(BUSY_FLAG)
    except OSError as e:
        log.info("Cannot update %s: %s", BUSY_FLAG, e)


def request(by="you"):
    """Ask the NAS to install the newest version. Raises ValueError when there is nothing to ask."""
    u = info()
    if not newer(u.get("latest")):
        raise ValueError("This NAS already runs the newest version.")
    if not updater():
        raise ValueError("Nothing on this NAS installs updates for the app. Update it by hand (How to update).")
    tmp = UPDATE_FLAG + ".tmp"
    with open(tmp, "w") as f:
        f.write(json.dumps({"version": u["latest"], "at": iso(now()), "by": by}) + "\n")
    os.replace(tmp, UPDATE_FLAG)
    with mutate() as st:
        st.setdefault("update", {})["requested"] = {"version": u["latest"], "at": iso(now()), "by": by}
    log.warning("Update to %s requested (%s)", u["latest"], by)


def requested():
    """The pending request: {"version", "at", "by", "late"}, or None."""
    r = (load_state().get("update") or {}).get("requested")
    if not r or not newer(r.get("version")):
        return None
    t = parse(r.get("at"))
    late = None
    if t and (now() - t).total_seconds() > PICKUP_MINUTES * 60 and not busy():
        # still there: nothing picks it up (job missing or off); gone: picked up, but the new version does not run
        late = "not_picked_up" if os.path.lexists(UPDATE_FLAG) else "failed"
    return dict(r, late=late)


def after_start():
    """At start: did a requested update just get installed? Then say so once, and clean up."""
    with mutate() as st:
        u = st.setdefault("update", {})
        r = u.get("requested")
        done = r and not newer(r.get("version"))
        if done:
            u.pop("requested", None)
    if done:
        notify(f"BRO Backup is updated to {VERSION}", "The new version runs. What changed: " + RELEASES_URL,
               priority="low")
    if os.path.lexists(UPDATE_FLAG) and not newer((info().get("latest"))):
        try:
            os.remove(UPDATE_FLAG)  # nothing newer to install any more
        except OSError:
            pass
    if os.path.lexists(BUSY_FLAG):
        try:
            os.remove(BUSY_FLAG)  # left from before the restart
        except OSError:
            pass


def auto():
    """Slow loop: with "install automatically" on, ask for a new version as soon as nothing runs."""
    st = load_state()
    if not st["settings"].get("auto_update") or not updater() or busy():
        return
    if newer((st.get("update") or {}).get("latest")) and not requested():
        request(by="automatic")
