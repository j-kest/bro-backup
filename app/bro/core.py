# version : 1.14.5
# created by : JK and CF
# last edited : 24/12/2026
# Name : bro-backup (bro/core.py)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
"""Settings, state, paths, logging and small helpers shared by every part."""

import base64
import datetime
import fcntl
import fnmatch
import functools
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import smtplib
import stat
import struct
import urllib.parse
import ssl
import threading
import urllib.error
import urllib.request
from collections import deque
from contextlib import contextmanager
from email.message import EmailMessage

VERSION = "1.14.5"
# AGPL-3.0 section 13: users interacting over a network must be able to get the source.
# Change this when you run a modified version.
SOURCE_URL = os.environ.get("SOURCE_URL", "https://github.com/j-kest/bro-backup")

# ---------------------------------------------------------------- paths and ports
DATA_DIR = os.environ.get("DATA_DIR", "/data")
NAS_DIR = os.environ.get("NAS_DIR", "/nas")
SEED_MOUNT = os.environ.get("SEED_MOUNT", "/seed")   # optional: external disk
CONFIG_DIR = os.path.join(DATA_DIR, "config")
RECEIVE_DIR = os.path.join(DATA_DIR, "receive")
RESTORE_DIR = os.path.join(DATA_DIR, "restore")
IMPORT_DIR = os.path.join(DATA_DIR, "import")
ESCROW_DIR = os.path.join(CONFIG_DIR, "escrow")
STATE_FILE = os.path.join(CONFIG_DIR, "state.json")
HTPASSWD = os.path.join(RECEIVE_DIR, ".htpasswd")

UI_PORT = int(os.environ.get("UI_PORT", "8484"))
PAIR_PORT = int(os.environ.get("PAIR_PORT", "8485"))
REST_PORT = int(os.environ.get("REST_PORT", "8000"))
IROH_DATA_PORT = int(os.environ.get("IROH_DATA_PORT", "7841"))
IROH_PAIR_PORT = int(os.environ.get("IROH_PAIR_PORT", "7842"))
SLOW_LOOP_SECONDS = int(os.environ.get("SLOW_LOOP_SECONDS", "600"))  # seed status, key copies, pending

RESTIC = os.environ.get("RESTIC_BIN", "restic")
REST_SERVER = os.environ.get("REST_SERVER_BIN", "rest-server")
DUMBPIPE = os.environ.get("DUMBPIPE_BIN", "dumbpipe")

GIB = 1024 ** 3
CODE_DAYS = 7
SEED_MARKER = "bro-seed.json"
DATA_ID_FILE = ".bro-data-id"  # says that the real data folder is mounted, see server.data_folder_problem
DATA_MARKER = ".bro-backup-data"  # any folder containing this file is never backed up
SKIP_DIRS = {"ix-apps", ".ix-apps", "ix-applications", ".system", "lost+found", ".zfs"}
RETENTION_PRESETS = {
    "short": ["--keep-daily", "7", "--keep-weekly", "4"],
    "standard": ["--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "12"],
    "long": ["--keep-daily", "14", "--keep-weekly", "8", "--keep-monthly", "24", "--keep-yearly", "5"],
}
LEGACY_RETENTION = {"kort": "short", "standaard": "standard", "lang": "long"}  # v0.3 values
DEFAULT_SETTINGS = {"name": "", "pw_hash": "", "sources": [], "backup_hour": 2,
                    "retention": "standard", "limit_upload_kib": 0, "ntfy_url": "",
                    "ntfy_token": "", "append_only": False, "alert_hours": 72,
                    "default_quota_gib": 500, "use_zfs_snapshots": True, "snapshot_max_age_h": 26,
                    "restore_test": True, "backup_end_hour": -1, "backups_one_by_one": True, "auto_update": False, "totp_secret": "", "totp_last": -1, "sqlite_dbs": [], "limit_night_kib": -1, "night_start": 22, "night_end": 7,
                    "recv_limit_kib": 0, "recv_limit_night_kib": -1, "keep_deleted_days": 7,
                    "smtp_host": "", "smtp_port": 587, "smtp_security": "starttls", "smtp_user": "",
                    "smtp_password": "", "mail_from": "", "mail_to": "",
                    "exclude_defaults": True, "exclude_nextcloud_previews": True, "exclude_abb_virtual": True, "excludes": [], "exclude_larger_gb": 0,
                    "report_day": 0, "page_width": "normal", "alert_receivers": True, "update_check": True, "ransomware_watch": True,
                    "lan_addrs": None, "mail_method": "smtp", "m365_tenant": "", "m365_client_id": "",
                    "m365_secret": "", "m365_sender": "", "m365_secret_expires": "", "receive_only": False,
                    "disk_temps": True, "temp_alert_c": 0}
# Junk most people never want in a backup: OS thumbnails and trash, Synology system folders,
# Office lock files and temporary files
DEFAULT_EXCLUDES = ["Thumbs.db", "desktop.ini", ".DS_Store", "._*", "@eaDir", "#recycle", "#snapshot",
                    ".Trash-*", ".recycle", "~$*", "*.tmp", "*.part", "*.crdownload",
                    "urbackup_tmp_files"]
# Active Backup for Business keeps its real, deduplicated data in @ActiveBackup. ActiveBackupData next to it only
# holds virtual files: every version as a full disk image, hundreds of TB to read for a few TB of data. Synology:
# back up @ActiveBackup, "The ActiveBackupData folder only contains virtual files, and does not need to be backed up"
# (kb.synology.com, How_to_backup_and_relink_Active_Backup_for_Business_with_DSM_backup_packages). Relink in ABB
# then works on the restored share.
ABB_VIRTUAL = "ActiveBackupData"
REPORT_HOUR = 9  # weekly report goes out at 09:00 local time
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
PACK_REPAIR_RE = re.compile(r"restic repair packs ((?:[0-9a-f]{64}\s*)+)")
SMTP_SECURITY = ("starttls", "ssl", "none")
# default iroh relays used by dumbpipe (only used by the self-check to test reachability)
IROH_RELAYS = ("euc1-1.relay.n0.iroh.link", "use1-1.relay.n0.iroh.link", "usw1-1.relay.n0.iroh.link",
               "aps1-1.relay.n0.iroh.link")
IROH_DNS = "dns.iroh.link"
SEED_MODES = ("seeding", "seed_ready", "seed_error")
PAUSED_MODES = SEED_MODES + ("hold", "revoked")  # hold = paused after a recovery, revoked = the bro stopped
RC_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no I, O, 0, 1: nothing to confuse
SNAP_TIME_RE = re.compile(r"(\d{4})-?(\d{2})-?(\d{2})[_T. -]?(\d{2})[-:.]?(\d{2})")
RESTORE_TEST_DAYS = 30
RESTORE_TEST_FILES = 20
RESTORE_TEST_MAX_BYTES = 200 * 1024 ** 2
SPEED_SECONDS = int(os.environ.get("SPEED_SECONDS", "10"))   # length of each speed test direction
SPEED_MAX_BYTES = 2 * 1024 ** 3                               # never transfer more than this per direction
SPEED_PART = 8 * 1024 ** 2   # the upload test sends parts of this size: the pair server accepts no larger request
# iroh logs which network path a connection uses; we only ask dumbpipe for those events
PATH_LOG = "warn,iroh::_events::path=debug"
PATH_RE = re.compile(r"_events::path::selected.*?network_path=(Ip|Relay)\(([^)]*)\)")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
log = logging.getLogger("bro-backup")
logging.getLogger("werkzeug").setLevel(logging.WARNING)


class LogRing(logging.Handler):
    """Keeps the most recent log lines in memory for the Logs page."""
    def __init__(self, size=3000):
        super().__init__()
        self.lines = deque(maxlen=size)
        self.setFormatter(logging.Formatter(LOG_FORMAT))

    def emit(self, record):
        try:
            self.lines.append((record.levelno, redact_text(self.format(record))))
        except Exception:
            pass


SECRET_KEYS = {"metrics_pw", "password", "repo_password", "pw_hash", "pw_sha", "token", "help_token", "ntfy_token", "smtp_password", "m365_secret", "totp_secret",
               "data_secret", "pair_secret", "salt", "ct", "nonce", "htpasswd", "pw", "tok", "lk", "link_key"}
TICKET_KEYS = {"data_ticket", "pair_ticket", "dt", "pt", "peer_pt", "pushed", "helloed"}


def redact_text(text):
    """Remove anything secret-like from text that may end up in logs or a diagnostics bundle."""
    text = re.sub(r"\b(endpoint[a-z0-9]{10})[a-z0-9]{10,}", r"\1…", text or "")
    text = re.sub(r"(\b[a-z][a-z0-9+.-]*://[^:/@\s]+:)[^@\s]+@", r"\1***@", text)  # user:password@ in any URL
    text = re.sub(r"\b(BRO1|BROH1)\.[A-Za-z0-9_-]{8,}", r"\1.***", text)
    return text


# Not secret like a password, but not for a diagnostics zip either: on ntfy.sh the topic name is the only
# secret, and addresses and tenant names say who you are. A support person never needs them.
PERSONAL_KEYS = {"mail_to", "mail_from", "smtp_user", "m365_sender", "m365_tenant", "m365_client_id"}


def _ntfy_host(v):
    """Only the scheme and server of the ntfy URL: no user:password@, no topic."""
    try:
        u = urllib.parse.urlsplit(str(v))
        host = u.hostname or ""
        if u.port:
            host += f":{u.port}"
    except ValueError:
        return "***"
    return f"{u.scheme}://{host}/***" if u.scheme and host else "***"


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("***" if (k in SECRET_KEYS or k in PERSONAL_KEYS) and v else
                    _ntfy_host(v) if k == "ntfy_url" and v else
                    (str(v)[:18] + "…" if k in TICKET_KEYS and v else redact(v))) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return redact_text(obj) if isinstance(obj, str) else obj


log_ring = LogRing()
logging.getLogger().addHandler(log_ring)

state_lock = threading.RLock()
job_locks = {}
activity = {}          # dest_id -> current action (sending)
progress = {}          # dest_id -> how far a running backup is over all its folders: {pct, text}
recv_activity = {}     # user -> current action (receiving, e.g. import)
receive_stats = {}     # user -> {"usage", "last_seen", "snapshots"}
my_tickets = {}        # "data"/"pair" -> this NAS's ticket
dest_ports = {}        # dest_id -> local tunnel port
conn_paths = {}        # dest_id -> {"type": direct|lan|relay, "detail", "at"}
sources_size = {}      # cache: {"bytes", "at"}
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy


# ---------------------------------------------------------------- helpers
def now():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt):
    return dt.isoformat(timespec="seconds") if dt else None


def parse(s):
    return datetime.datetime.fromisoformat(s) if s else None


def human_bytes(n):
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def human_secs(s):
    s = int(s or 0)
    if s < 1:
        return "under a second"
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{s // 60} min"
    if s < 172800:
        return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} days"


def local_time(s):
    if isinstance(s, str):
        s = re.sub(r"(\.\d{6})\d+", r"\1", s).replace("Z", "+00:00")  # restic returns nanoseconds
        try:
            s = datetime.datetime.fromisoformat(s)
        except ValueError:
            return s[:16]
    return s.astimezone().strftime("%Y-%m-%d %H:%M") if s else "-"


def sha256(s):
    return hashlib.sha256(s.encode()).hexdigest()


def clean_name(value, maxlen=40):
    """A name that came from another bro: plain text only. No control characters or line breaks (fake
    log lines), bounded length, always a string (a list or number would break the pages that use it)."""
    if not isinstance(value, str):
        return ""
    value = re.sub(r"[\x00-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069]", " ", value)
    return re.sub(r"\s+", " ", value).strip()[:maxlen]


VERSION_RE = re.compile(r"^[0-9A-Za-z.+-]{1,32}$")


def int_or_none(v, lo=0, hi=10 ** 18):
    """A number from a bro, only when it really is a sane integer (a bro is not trusted for types)."""
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def version_or_none(v):
    return v if isinstance(v, str) and VERSION_RE.match(v) else None


def tag_enc(v):
    """A folder name as a restic tag value: restic splits --tag on commas, so encode them (and %)."""
    return str(v).replace("%", "%25").replace(",", "%2C")


def tag_dec(v):
    return None if v is None else v.replace("%2C", ",").replace("%25", "%")


def slug(s, maxlen=32):
    return re.sub(r"[^a-z0-9-]+", "-", (s or "").lower()).strip("-")[:maxlen] or "bro"


def last_lines(text, n=6):
    return "\n".join([x for x in (text or "").strip().splitlines() if x][-n:])


def dir_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            try:
                total += os.lstat(os.path.join(root, fn)).st_size
            except OSError:
                pass
    return total


CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"  # what restic's --exclude-caches looks for


def exclude_patterns(s=None):
    """The patterns a backup leaves out (restic --exclude), from the settings."""
    s = s or settings()
    pats = (DEFAULT_EXCLUDES if s.get("exclude_defaults", True) else []) + list(s.get("excludes") or [])
    if s.get("exclude_nextcloud_previews", True):
        from .nextcloud import PREVIEW_EXCLUDE  # thumbnails: Nextcloud makes them again, and they churn
        pats.append(PREVIEW_EXCLUDE)
    if s.get("exclude_abb_virtual", True):
        pats.append(ABB_VIRTUAL)
    return pats


@functools.lru_cache(maxsize=512)
def _glob(part):
    return re.compile(fnmatch.translate(part.replace("[^", "[!")))


def _match(pat, comps):
    """restic's rule for one pattern: the parts match the path parts one by one, "**" matches any number of
    parts, and "*" or "?" never match a "/"."""
    if not pat:
        return not comps
    if pat[0] == "**":
        return any(_match(pat[1:], comps[i:]) for i in range(len(comps) + 1))
    return bool(comps) and bool(_glob(pat[0]).fullmatch(comps[0])) and _match(pat[1:], comps[1:])


class Skips:
    """What a backup leaves out, so a measured size is what restic will read: the exclude patterns (a pattern
    with a leading "/" from the root of the path, any other one at any depth, as restic does), folders with a
    CACHEDIR.TAG, files over the size limit, and a file with several hard links only once."""

    def __init__(self, patterns=(), larger_than=0, caches=True):
        self.rooted, self.loose = [], []
        for p in patterns:
            p = (p or "").strip()
            if not p or p.startswith("!"):  # restic's "not this": rare, so measured as if included
                continue
            parts = [x for x in p.split("/") if x]
            (self.rooted if p.startswith("/") else self.loose).append(parts)
        self.larger_than = larger_than
        self.caches = caches
        self.seen = set()

    @classmethod
    def from_settings(cls, s=None):
        s = s or settings()
        gb = float(s.get("exclude_larger_gb") or 0)
        return cls(exclude_patterns(s), int(gb * 1024) * 1024 * 1024 if gb > 0 else 0)

    def signature(self):
        """Changes when the rules change, so a size measured under other rules is not used."""
        return hashlib.sha256(json.dumps([self.rooted, self.loose, self.larger_than, self.caches, SIZE_METHOD]).encode()
                              ).hexdigest()[:16]

    def path(self, path):
        comps = [c for c in path.split(os.sep) if c]
        if any(_match(p, comps) for p in self.rooted):
            return True
        for p in self.loose:
            if "**" in p:
                if _match(["**"] + p, comps):
                    return True
            elif len(p) <= len(comps) and _match(p, comps[-len(p):]):
                return True
        return False

    def cache_dir(self, cur, files):
        if not self.caches or "CACHEDIR.TAG" not in files:
            return False
        try:
            with open(os.path.join(cur, "CACHEDIR.TAG"), "rb") as f:
                return f.read(len(CACHEDIR_SIGNATURE)) == CACHEDIR_SIGNATURE
        except OSError:
            return False

    def file_size(self, path, st, shared=None, tag=None):
        """The bytes this file adds to a backup: 0 when left out or already counted through another hard link."""
        if self.larger_than and st.st_size > self.larger_than:
            return 0
        if st.st_nlink > 1 and stat.S_ISREG(st.st_mode):
            key = (st.st_dev, st.st_ino)
            if key in self.seen:
                return 0
            self.seen.add(key)
        return data_size(path, st, shared, tag)


SIZE_METHOD = 2  # 2: holes and shared blocks (1.13.2); a new method measures again, not a week later
SPARSE_MIN = 64 * 1024 * 1024  # smaller files are not looked at for holes or shared blocks: not worth opening
FS_IOC_FIEMAP = 0xC020660B
FIEMAP_BATCH = 512
FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_UNKNOWN, FIEMAP_EXTENT_SHARED = 0x1, 0x2, 0x2000
SHARED_COMPACT = 500_000  # shared pieces kept before overlapping ones are merged (memory on a small NAS)
SHARED_MAX = 1_000_000  # still more after merging: the rest counts as if not shared


def _fiemap(fd, size):
    """The extents of an open file as (physical, length, shared), or None where the filesystem has no FIEMAP."""
    out, start = [], 0
    while start < size:
        req = bytearray(struct.pack("=QQIIII", start, size - start, 0, 0, FIEMAP_BATCH, 0) + bytes(56 * FIEMAP_BATCH))
        try:
            fcntl.ioctl(fd, FS_IOC_FIEMAP, req)
        except OSError:
            return None
        n = struct.unpack_from("=I", req, 20)[0]
        if not n:
            break
        last = False
        for i in range(n):
            logical, phys, length, _, _, flags = struct.unpack_from("=QQQQQI", req, 32 + 56 * i)
            length = min(length, max(0, size - logical))
            shared = bool(flags & FIEMAP_EXTENT_SHARED) and not flags & FIEMAP_EXTENT_UNKNOWN and phys
            out.append((phys, length, shared))
            start = logical + length
            last = last or bool(flags & FIEMAP_EXTENT_LAST)
        if last:
            break
    return out


def _seek_data(fd, size):
    total, pos = 0, 0
    while pos < size:
        try:
            start = os.lseek(fd, pos, os.SEEK_DATA)
        except OSError:  # ENXIO: only a hole after pos
            break
        end = os.lseek(fd, start, os.SEEK_HOLE)
        total += end - start
        pos = end
    return total


def data_size(path, st, shared=None, tag=None):
    """The bytes of a file that hold data of its own.

    A sparse file (a disk image of Active Backup for Business, a VM disk) has the size of the whole disk but only
    stores what was written; restic stores the holes as almost nothing. And on btrfs, the versions of Active
    Backup for Business are copies that share their unchanged blocks with the version before (reflinks): 30
    versions of a 400 GB image are not 12 TB. So for a large file the blocks are asked from the filesystem
    (FIEMAP): blocks of its own count here, shared blocks go into `shared` as (start, end, tag), so the walk
    counts every shared block once. No FIEMAP (ZFS): the holes are skipped with SEEK_DATA/SEEK_HOLE."""
    size = st.st_size
    if size < SPARSE_MIN or not stat.S_ISREG(st.st_mode):
        return size
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return size
    try:
        ext = _fiemap(fd, size)
        if ext is not None:
            own = 0
            for phys, length, is_shared in ext:
                if is_shared and shared is not None and len(shared) and len(shared) % SHARED_COMPACT == 0:
                    _merge(shared)  # every SHARED_COMPACT new pieces
                if is_shared and shared is not None and len(shared) < SHARED_MAX:
                    if shared and shared[-1][2] == tag and shared[-1][1] == phys:  # the next block on disk
                        shared[-1] = (shared[-1][0], phys + length, tag)
                    else:
                        shared.append((phys, phys + length, tag))
                else:
                    own += length
            return own
        if st.st_blocks * 512 >= size // 2:  # hardly any holes (or only compression): not worth the seeks
            return size
        return _seek_data(fd, size)
    except (OSError, AttributeError):  # no SEEK_DATA here: the size as it was
        return size
    finally:
        os.close(fd)


def _merge(shared):
    """Overlapping and touching pieces become one, with the folder of the first: the same bytes, fewer pieces."""
    shared.sort(key=lambda x: (x[0], -x[1]))
    out = []
    for start, end, tag in shared:
        if out and start <= out[-1][1]:
            if end > out[-1][1]:
                out[-1] = (out[-1][0], end, out[-1][2])
        else:
            out.append((start, end, tag))
    shared[:] = out


def shared_once(shared, sizes):
    """Adds every shared block once to sizes, to the folder that holds the first copy of it (by place on disk)."""
    shared.sort(key=lambda x: (x[0], -x[1]))
    covered = -1
    for start, end, tag in shared:
        new = end - max(start, covered)
        if new > 0:
            sizes[tag] = sizes.get(tag, 0) + new
            covered = end
    shared.clear()


def tree_size(root, record=None, depth=0, skips=None):
    """What a backup of root would store: the size of its files, without folders a backup skips (our own data
    folder, a seed, anything holding DATA_MARKER), without ZFS's .zfs snapshot folder, and with `skips`
    (Skips) without what restic leaves out. Holes in sparse files do not count, blocks that files share on
    btrfs count once (see data_size). With `record`, also fills record[folder] with the size of every
    folder up to `depth` levels below root (one walk for a whole tree)."""
    root = os.path.normpath(root)
    base = root.count(os.sep)
    sizes = {}
    shared = []
    for cur, dirs, files in os.walk(root):
        if DATA_MARKER in files or SEED_MARKER in files or (skips and skips.cache_dir(cur, files)):
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d != ".zfs" and not (skips and skips.path(os.path.join(cur, d)))]
        level = cur.count(os.sep) - base
        bucket = cur if level <= depth else os.sep.join(cur.split(os.sep)[:base + depth + 1])
        n = 0
        for fn in files:
            p = os.path.join(cur, fn)
            if skips and skips.path(p):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            n += skips.file_size(p, st, shared, bucket) if skips else data_size(p, st, shared, bucket)
        sizes[bucket] = sizes.get(bucket, 0) + n
        if level < depth:  # folders skipped below still show, as 0
            for d in dirs:
                sizes.setdefault(os.path.join(cur, d), 0)
    shared_once(shared, sizes)
    for folder in sorted(sizes, key=lambda p: -p.count(os.sep)):  # add every folder to its parent
        if folder != root:
            sizes[os.path.dirname(folder)] += sizes[folder]
    if record is not None:
        record.update(sizes)
    return sizes.get(root, 0)


def b64e(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------- state
STATE_BAK = STATE_FILE + ".bak"


def _read_state():
    """state.json, or its previous version when it is missing or damaged (a crash or a full disk while
    writing). Only when neither exists is this a new install. When both are damaged we stop: starting the
    setup wizard over an existing install would lose every key."""
    errors = []
    for path in (STATE_FILE, STATE_BAK):
        try:
            with open(path) as f:
                st = json.load(f)
            if not isinstance(st, dict):
                raise ValueError("not an object")
            if path == STATE_BAK:
                log.error("state.json was missing or damaged (%s): using state.json.bak",
                                               "; ".join(errors) or "missing")
            return st
        except FileNotFoundError:
            errors.append(f"{os.path.basename(path)} missing")
        except (ValueError, UnicodeDecodeError) as e:
            errors.append(f"{os.path.basename(path)}: {e}")
    if all(x.endswith("missing") for x in errors):
        return {}
    raise RuntimeError("state.json and its copy are damaged (" + "; ".join(errors) + "). Restore it from a "
                       "ZFS snapshot of the bro-backup folder (config/state.json).")


def load_state():
    st = _read_state()
    st.setdefault("settings", {})
    for k, v in DEFAULT_SETTINGS.items():
        st["settings"].setdefault(k, v)
    st["settings"]["retention"] = LEGACY_RETENTION.get(st["settings"]["retention"], st["settings"]["retention"])
    for k, v in (("identity", {}), ("destinations", []), ("receivers", {}),
                 ("pending_accepts", []), ("recovery", {}), ("revoked", {}), ("pending_goodbyes", []),
                 ("pending_deletes", {})):
        st.setdefault(k, v)
    return st


def save_state(st):
    """Written to a new file, synced to disk, then swapped in. The version before stays as state.json.bak."""
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    if os.path.exists(STATE_FILE):  # the copy is a second name for the current file: state.json never disappears
        new_bak = STATE_BAK + ".new"
        try:
            if os.path.lexists(new_bak):
                os.remove(new_bak)
            os.link(STATE_FILE, new_bak)
            os.replace(new_bak, STATE_BAK)
        except OSError:
            shutil.copy2(STATE_FILE, STATE_BAK)
    os.replace(tmp, STATE_FILE)
    try:
        fd = os.open(os.path.dirname(STATE_FILE), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


@contextmanager
def mutate():
    with state_lock:
        st = load_state()
        yield st
        save_state(st)


def settings():
    return load_state()["settings"]


def dest_sources(d=None, s=None):
    """The folders a backup to this bro reads: his own choice, or (None) the folders in Settings."""
    own = (d or {}).get("sources")
    return list(own) if own is not None else list((s or settings())["sources"])


def receive_only(s=None):
    """A backup node: this NAS only stores backups of bros and backs up nothing of its own."""
    return bool((s or settings()).get("receive_only"))


def backups_paused(st=None):
    """The pause the user set ({"at", "until"}; until None = until he resumes), or None. An expired pause is none."""
    p = (st or load_state()).get("pause")
    if not p:
        return None
    until = parse(p.get("until"))
    if until and now() >= until:
        return None
    return p


def setup_done():
    s = settings()
    return bool(s["pw_hash"] and s["name"])


def get_dest(dest_id):
    return next((d for d in load_state()["destinations"] if d["id"] == dest_id), None)


def update_dest(dest_id, **fields):
    with mutate() as st:
        for d in st["destinations"]:
            if d["id"] == dest_id:
                d.update(fields)


def ensure_identity():
    with mutate() as st:
        st["identity"].setdefault("data_secret", secrets.token_hex(32))
        st["identity"].setdefault("pair_secret", secrets.token_hex(32))


def hash_ui_password(pw):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_ui_password(pw, stored):
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1)
        return secrets.compare_digest(calc.hex(), h)
    except Exception:
        return False


def header_text(text):
    """A header value: as it is when it is plain ASCII, else RFC 2047 encoded (ntfy reads that), so a bro called
    Łukasz does not make the notification fail."""
    try:
        text.encode("ascii")
        return text
    except UnicodeEncodeError:
        return "=?UTF-8?B?" + base64.b64encode(text.encode()).decode() + "?="


def send_ntfy(s, title, message, priority="high"):
    headers = {"Title": header_text(title), "Priority": priority, "Tags": "floppy_disk"}
    if s["ntfy_token"]:
        if not s["ntfy_url"].lower().startswith("https://"):  # settings from before 1.8.2 can still hold this
            raise RuntimeError("ntfy message not sent: the token would go to a plain http address. "
                               "Use an https:// address under Settings, Notifications.")
        headers["Authorization"] = f"Bearer {s['ntfy_token']}"
    urllib.request.urlopen(urllib.request.Request(s["ntfy_url"], data=message.encode(),
                                                  headers=headers), timeout=10)


def send_mail(s, title, message):
    if s.get("mail_method") == "m365":
        from . import m365  # Microsoft 365 via the Graph API: no SMTP, no Basic authentication
        return m365.send(s, title, message, f"BRO Backup on {s['name'] or 'your NAS'}")
    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = s["mail_from"] or s["smtp_user"] or f"bro-backup@{slug(s['name']) or 'nas'}.local"
    msg["To"] = s["mail_to"]
    msg.set_content(f"{message}\n\n-- \nBRO Backup on {s['name'] or 'your NAS'}")
    if s["smtp_security"] == "none" and s["smtp_user"]:  # settings from before 1.8.2 can still hold this
        raise RuntimeError("Mail not sent: a login without STARTTLS or SSL/TLS would send the password as plain text. "
                           "Choose STARTTLS or SSL/TLS under Settings, Notifications.")
    port = int(s["smtp_port"] or (465 if s["smtp_security"] == "ssl" else 587))
    ctx = ssl.create_default_context()
    if s["smtp_security"] == "ssl":
        server = smtplib.SMTP_SSL(s["smtp_host"], port, timeout=20, context=ctx)
    else:
        server = smtplib.SMTP(s["smtp_host"], port, timeout=20)
    with server:
        if s["smtp_security"] == "starttls":
            server.starttls(context=ctx)
        if s["smtp_user"]:
            server.login(s["smtp_user"], s["smtp_password"])
        server.send_message(msg)


def notification_channels(s):
    out = []
    if s["ntfy_url"]:
        out.append("ntfy")
    if s.get("mail_method") == "m365":
        from . import m365
        if m365.configured(s):
            out.append("email")
    elif s["smtp_host"] and s["mail_to"]:
        out.append("email")
    return out


def notify(title, message, priority="high", s=None):
    """Sends to every channel that is set up (in s: settings not saved yet, for a test). Returns {channel: None
    (sent) or error text}."""
    log.warning("%s: %s", title, message)
    s = s or settings()
    result = {}
    for ch in notification_channels(s):
        try:
            send_ntfy(s, title, message, priority) if ch == "ntfy" else send_mail(s, title, message)
            result[ch] = None
        except Exception as e:
            result[ch] = str(e) or e.__class__.__name__
            log.error("%s notification failed: %s", ch, result[ch])
    return result


