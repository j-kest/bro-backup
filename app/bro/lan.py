# version : 1.3.1
# created by : JK and CF
# last edited : 20/12/2026
# Name : bro-backup (bro/lan.py)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
"""Direct connections between bros on the same network.

BRO Backup runs in a Docker network of its own, so it only sees its internal address (172.x) and never
the address of the NAS itself. Two bros on the same LAN, or on VLANs that reach each other, then fall
back to a relay: they hand each other addresses the other cannot reach, and a router rarely sends
traffic for its own public address back inside.

With the addresses of the NAS on your network filled in (Settings, or BRO_LAN_ADDRS from the installer),
they are added to the tickets this NAS hands out, with the UDP ports the app listens on (7841 data,
7842 pairing). The bro then tries those first. For that to work the app must publish those UDP ports
on the same port numbers ("7841:7841/udp", "7842:7842/udp")."""

import base64
import hashlib
import hmac
import http.client
import ipaddress
import os
import re
import secrets
import socket


from .core import (IROH_DATA_PORT, IROH_PAIR_PORT, IROH_RELAYS, UI_PORT, iso, load_state, log, my_tickets, mutate,
                   notify, now, parse, settings)

ENV = "BRO_LAN_ADDRS"
MAX_ADDRS = 4
PORTS = {"data": IROH_DATA_PORT, "pair": IROH_PAIR_PORT}


def parse_addrs(text):
    """'192.168.1.50, 192.168.20.50' -> (["192.168.1.50", "192.168.20.50"], [what was not usable])."""
    good, bad = [], []
    for part in str(text or "").replace(",", " ").replace(";", " ").split():
        try:
            ip = ipaddress.ip_address(part.strip("[]"))
        except ValueError:
            bad.append(part)
            continue
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            bad.append(part)
        elif str(ip) not in good:
            good.append(str(ip))
    if len(good) > MAX_ADDRS:
        bad += good[MAX_ADDRS:]
        good = good[:MAX_ADDRS]
    return good, bad


def configured(s=None):
    """The addresses to hand out: the setting when it was saved, else what the installer passed in."""
    s = s or settings()
    if s.get("lan_addrs") is not None:
        return list(s["lan_addrs"])
    return parse_addrs(os.environ.get(ENV, ""))[0]


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_varint(raw, i):
    val = shift = 0
    while True:
        b = raw[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7


def _entries(raw):
    """The address entries of a ticket as raw byte strings, or None when the layout is not the one we know."""
    try:
        if raw[0] != 0 or len(raw) < 34:
            return None
        n, i = _read_varint(raw, 33)
        entries = []
        for _ in range(n):
            start, kind = i, raw[i]
            i += 1
            if kind == 0:  # relay url
                ln, i = _read_varint(raw, i)
                i += ln
            elif kind == 1:  # ip address and port
                fam = raw[i]
                if fam not in (0, 1):
                    return None
                i += 1 + (4 if fam == 0 else 16)
                _, i = _read_varint(raw, i)
            else:
                return None
            if i > len(raw):
                return None
            entries.append(bytes(raw[start:i]))
        return entries if i == len(raw) else None
    except IndexError:
        return None


def _entry(ip, port):
    ip = ipaddress.ip_address(ip)
    return bytes([1, 0 if ip.version == 4 else 1]) + ip.packed + _varint(port)


def with_addrs(ticket, ips, port):
    """The same ticket with these direct addresses added. Anything unexpected: the ticket unchanged."""
    if not ticket or not ips or not ticket.startswith("endpoint"):
        return ticket
    s = ticket[len("endpoint"):].upper()
    try:
        raw = base64.b32decode(s + "=" * (-len(s) % 8))
    except ValueError:
        return ticket
    entries = _entries(raw)
    if entries is None:
        return ticket
    for ip in ips:
        e = _entry(ip, port)
        if e not in entries:
            entries.append(e)
    new = raw[:33] + _varint(len(entries)) + b"".join(entries)
    return "endpoint" + base64.b32encode(new).decode().rstrip("=").lower()


def advertised(kind):
    """This NAS's ticket as bros get it: dumbpipe's own ticket plus the addresses on your network."""
    t = my_tickets.get(kind)
    return with_addrs(t, configured(), PORTS[kind]) if t else t


RELAY_SUFFIX = ".relay.n0.iroh.link"  # n0's relays; the list in core may grow, the domain stays theirs
LOW_PORTS = 1024


RELAY_URL_RE = re.compile(r"^https?://([a-z0-9-]+(?:\.[a-z0-9-]+)+)\.?(?::[0-9]{1,5})?/?$")


def _relay_ok(entry):
    """Only a plain relay URL: scheme, host name, an optional port, nothing else. Parsers disagree on URLs with
    a backslash, user info or a path (Python and dumbpipe could see a different host), so those are refused."""
    ln, i = _read_varint(entry, 1)
    try:
        url = entry[i:i + ln].decode("ascii").lower()
    except UnicodeDecodeError:
        return False
    m = RELAY_URL_RE.match(url)
    if not m:
        return False
    host = m.group(1)
    return host in IROH_RELAYS or host.endswith(RELAY_SUFFIX)


def _direct_ok(entry):
    fam = entry[1]
    size = 4 if fam == 0 else 16
    ip = ipaddress.ip_address(bytes(entry[2:2 + size]))
    port, _ = _read_varint(entry, 2 + size)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return port >= LOW_PORTS and not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                                      or ip.is_reserved)


def clean_peer_ticket(ticket):
    """A bro's ticket with only addresses we are willing to send packets to. A bro could otherwise make our
    dumbpipe connect to any address he likes: a relay of his own choosing, or a service on this NAS or our
    network (localhost, ports below 1024). Addresses on your network stay: bros on the same LAN need them.
    A ticket we cannot read entry by entry is refused (None): what we cannot check, we do not use."""
    if not ticket or not isinstance(ticket, str) or not ticket.startswith("endpoint"):
        return None
    s = ticket[len("endpoint"):].upper()
    try:
        raw = base64.b32decode(s + "=" * (-len(s) % 8))
    except ValueError:
        return None
    entries = _entries(raw)
    if entries is None:
        return None
    keep = [e for e in entries if (_relay_ok(e) if e[0] == 0 else _direct_ok(e))]
    if len(keep) == len(entries):
        return ticket
    new = raw[:33] + _varint(len(keep)) + b"".join(keep)
    return "endpoint" + base64.b32encode(new).decode().rstrip("=").lower()


# ---------------------------------------------------------------- is the address in Settings still this NAS?
# A switch, router or DHCP change can give the NAS another address while Settings keeps the old one. The bros
# then try an address that is no longer there, and a tunnel that ran over it can hang. So every check asks its
# own web page through each address, with a question only this app can answer. Docker publishes the web port on
# every address of the NAS, so through a right address the answer comes back from this very app.
CHECK_PATH = "/lan-check"
_secret = secrets.token_bytes(32)  # new at every start: an answer from an older copy of the app does not count
FAILS_TO_WARN = 2  # two checks in a row (about 20 minutes): a reboot of the switch is no reason for an alarm
# The web port as published on the NAS ("9484:8484" in the compose file: 9484). The check asks the NAS on that port.
HOST_PORT = int(os.environ.get("UI_HOST_PORT") or UI_PORT)
SEEN_VALID = 24 * 3600  # you opened this page through the address less than a day ago: it is this NAS
_seen_mem = {}  # ip -> time last written, so a page load does not write the state every time


def proof(nonce):
    return hmac.new(_secret, str(nonce).encode(), hashlib.sha256).hexdigest()


def gateway():
    """The container's default gateway: in a Docker network that is the NAS itself. None if unknown."""
    try:
        with open("/proc/net/route") as f:
            for row in f.read().splitlines()[1:]:
                cols = row.split()
                if len(cols) > 2 and cols[1] == "00000000":
                    return socket.inet_ntoa(int(cols[2], 16).to_bytes(4, "little"))
    except (OSError, ValueError):
        pass
    return None


def probe(ip, port=UI_PORT, timeout=5):
    """Ask our own web page through ip. Returns ("ok"|"other"|"none"|"refused", detail)."""
    nonce = secrets.token_hex(16)
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        try:
            conn.request("GET", f"{CHECK_PATH}?n={nonce}")
            r = conn.getresponse()
            body = r.read(200).decode("ascii", "replace").strip()
        finally:
            conn.close()
    except ConnectionRefusedError:
        return "refused", f"nothing answers on port {port}"
    except (TimeoutError, socket.timeout):
        return "none", "no answer"
    except OSError as e:
        return "none", f"not reachable ({e.strerror or e.__class__.__name__})"
    except http.client.HTTPException as e:
        return "other", f"another device answers ({e.__class__.__name__})"
    if r.status == 200 and hmac.compare_digest(body, proof(nonce)):
        return "ok", "this NAS"
    return "other", "another device answers"


def _recent(stamp, seconds):
    try:
        return stamp and (now() - parse(stamp)).total_seconds() < seconds
    except (TypeError, ValueError):
        return False


def seen_in_browser(host, https=False):
    """A logged-in page was opened through this Host ("192.168.1.50:8484"). When that address is in Settings, it
    is this NAS beyond doubt, and the port is the one the NAS publishes. Remembered, so check() trusts it even
    where the app cannot ask itself through the NAS (a firewall on the NAS that blocks the Docker network)."""
    host = str(host or "").strip()
    m = re.match(r"^\[?([0-9a-fA-F:.]+?)\]?(?::([0-9]{1,5}))?$", host)
    if not m:
        return
    try:
        ip = str(ipaddress.ip_address(m.group(1)))
    except ValueError:
        return
    port = int(m.group(2)) if m.group(2) else None
    t = now().timestamp()
    if t - _seen_mem.get(ip, 0) < 300 or ip not in configured():
        return
    _seen_mem[ip] = t
    with mutate() as st:
        checks = st.setdefault("lan_check", {})
        c = dict(checks.get(ip) or {})
        c.update(state="ok", detail="you opened this page through it", at=iso(now()), seen_at=iso(now()), fails=0)
        c.pop("warned", None)
        if port and not https and 0 < port < 65536 and not c.get("ok_at"):
            c["port"] = port  # only when the app could not ask itself yet: a working port stays
        checks[ip] = c


def check():
    """Check every address in Settings, Local network. Warns once per address that stops being this NAS.

    An address is only called "gone" when the check is known to work on this NAS: the app reached its own page
    through the NAS (the Docker gateway), or earlier through that very address. Otherwise a firewall on the NAS,
    another published port or Docker's own rules could make every address look gone (a false alarm)."""
    ips = configured()
    st = load_state()
    old = st.get("lan_check") or {}
    if not ips:
        if old:
            with mutate() as st2:
                st2.pop("lan_check", None)
        return {}
    gw_ok = None  # is our own web page reachable through the NAS at all (port and Docker as we expect)?
    out = {}
    for ip in ips:
        prev = dict(old.get(ip) or {})
        port = int(prev.get("port") or HOST_PORT)
        kind, detail = probe(ip, port)
        if kind == "ok":
            out[ip] = dict(prev, state="ok", detail="this NAS", ok_at=iso(now()), at=iso(now()),
                           fails=0)
            out[ip].pop("warned", None)
            if prev.get("warned"):
                log.info("The address %s reaches this NAS again", ip)
            continue
        if _recent(prev.get("seen_at"), SEEN_VALID):  # opened in the browser through it: this NAS, whatever we see
            out[ip] = dict(prev, state="ok", detail="you opened this page through it", at=iso(now()), fails=0)
            continue
        if gw_ok is None:
            gw = gateway()
            gw_ok = bool(gw) and probe(gw, port)[0] == "ok"
        if not (gw_ok or prev.get("ok_at")):  # this NAS cannot ask itself: no way to tell, so no alarm
            out[ip] = dict(prev, state="unknown", detail=detail, at=iso(now()), fails=0)
            continue
        fails = int(prev.get("fails") or 0) + 1
        out[ip] = dict(prev, state="gone" if fails >= FAILS_TO_WARN else prev.get("state") or "checking",
                       detail=detail, at=iso(now()), fails=fails)
        if fails >= FAILS_TO_WARN and not prev.get("warned"):
            out[ip]["warned"] = iso(now())
            notify(f"The address {ip} is no longer this NAS",
                   f"Settings, Local network still has {ip}, but that address does not reach this NAS ({detail}). "
                   "Did the NAS get another address, after a change to the switch, router or DHCP? Your bros then "
                   "try the old address, and backups over it can get stuck. Fill in the new address of this NAS "
                   "under Settings, Local network.")
    with mutate() as st2:
        cur = st2.get("lan_check") or {}
        for ip, c in out.items():  # a page opened through the address while we checked wins
            if _recent((cur.get(ip) or {}).get("seen_at"), 60) and c.get("state") != "ok":
                out[ip] = dict(cur[ip])
        st2["lan_check"] = out
    return out


def stale(st=None):
    """The addresses in Settings that are no longer this NAS (after FAILS_TO_WARN checks in a row)."""
    checks = (st or load_state()).get("lan_check") or {}
    return [ip for ip in configured((st or load_state())["settings"]) if (checks.get(ip) or {}).get("state") == "gone"]
