# version : 1.0.0
# created by : JK and CF
# last edited : 12/12/2026
# Name : bro-backup (bro/tls.py)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
"""HTTPS for the web page, inside the container.

Waitress cannot do TLS itself, and a TLS socket handed to it fails under load (tested with waitress 3.0.2).
So a small TLS proxy built on asyncio (standard library, no extra package) listens on HTTPS_PORT and passes
each request on to a second waitress server that only listens on 127.0.0.1. On the way it adds who asked
(X-Forwarded-For) and that it came over https (X-Forwarded-Proto), after removing any such header the browser
sent, so the app sees the real address (for the login limit) and knows the page is https.

The certificate: your own when /data/config/tls/own.crt and own.key exist (for example exported from TrueNAS
or DSM), otherwise one the app makes itself on the first start. A browser warns once about a certificate the
app made; the page and the container log show its fingerprint to compare before accepting it."""
import asyncio
import datetime
import ipaddress
import logging
import os
import ssl
import threading

from .core import CONFIG_DIR

log = logging.getLogger("bro")

HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "8443"))           # 0: no https
BACKEND_PORT = int(os.environ.get("HTTPS_BACKEND_PORT", "8486"))  # waitress for https, on 127.0.0.1 only
HOST_PORT = int(os.environ.get("HTTPS_HOST_PORT") or HTTPS_PORT)  # the port on the NAS, for links (compose maps it)
TLS_DIR = os.path.join(CONFIG_DIR, "tls")
OWN_CERT, OWN_KEY = os.path.join(TLS_DIR, "own.crt"), os.path.join(TLS_DIR, "own.key")
SELF_CERT, SELF_KEY = os.path.join(TLS_DIR, "self.crt"), os.path.join(TLS_DIR, "self.key")
SELF_DAYS = 3650          # a certificate you accept yourself has no expiry rules; ten years spares a new warning
MAX_HEADER = 64 << 10     # one request's headers, as for the pair API
HANDSHAKE_SECONDS = 10
IDLE_SECONDS = 120        # a connection with nothing going on is closed
STRIP = (b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"x-forwarded-port", b"forwarded",
         b"x-real-ip")

state = {"running": False, "error": None}


def cert_files():
    """(certificate, key, own?) to use: your own pair when both files exist, else the one the app made."""
    if os.path.isfile(OWN_CERT) and os.path.isfile(OWN_KEY):
        return OWN_CERT, OWN_KEY, True
    return SELF_CERT, SELF_KEY, False


def ensure_self_signed(names=()):
    """Makes the app's own certificate once (ECDSA P-256), kept in TLS_DIR with the key readable by us only."""
    if os.path.isfile(SELF_CERT) and os.path.isfile(SELF_KEY):
        return
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    os.makedirs(TLS_DIR, mode=0o700, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BRO Backup")])
    sans = [x509.DNSName("localhost"), x509.DNSName("bro-backup")]
    for n in names:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            sans.append(x509.DNSName(n))
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(start + datetime.timedelta(days=SELF_DAYS))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    fd = os.open(SELF_KEY, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(SELF_CERT, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def fingerprint(path=None):
    """SHA-256 fingerprint of the certificate, as browsers show it (AB:CD:...), or None."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    path = path or cert_files()[0]
    try:
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return None
    return ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256()))


def info():
    """For the page: is https on, which certificate, its fingerprint and until when it is valid."""
    if not HTTPS_PORT:
        return {"on": False}
    cert, _key, own = cert_files()
    until = None
    try:
        from cryptography import x509
        with open(cert, "rb") as f:
            until = x509.load_pem_x509_certificate(f.read()).not_valid_after_utc
    except (OSError, ValueError, ImportError):
        pass
    return {"on": True, "running": state["running"], "error": state["error"], "port": HOST_PORT, "own": own,
            "fingerprint": fingerprint(cert), "until": until}


def context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def _headers(raw, peer):
    """The request head with the forwarding headers replaced by ours. Returns (head, body length or None for
    chunked/unknown, keep the connection open?)."""
    lines = raw.split(b"\r\n")
    out, length, chunked, close = [lines[0]], 0, False, False
    for line in lines[1:]:
        if not line:
            continue
        name, _, value = line.partition(b":")
        low = name.strip().lower()
        if low in STRIP:
            continue
        if low == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                return None, None, False
        elif low == b"transfer-encoding":
            chunked = True
        elif low == b"connection" and b"close" in value.lower():
            close = True
        out.append(line)
    out += [b"X-Forwarded-For: " + peer.encode(), b"X-Forwarded-Proto: https"]
    return b"\r\n".join(out) + b"\r\n\r\n", (None if chunked else length), not close


async def _pipe(reader, writer):
    try:
        while data := await asyncio.wait_for(reader.read(65536), IDLE_SECONDS):
            writer.write(data)
            await writer.drain()
    except (OSError, ssl.SSLError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def _requests(creader, uwriter, peer):
    """Browser to app: request by request, so every request carries our headers. A chunked body (rare from a
    browser) is passed on as it comes, and the headers of later requests on that connection are not touched,
    so then the connection ends after it."""
    try:
        while True:
            try:
                raw = await asyncio.wait_for(creader.readuntil(b"\r\n\r\n"), IDLE_SECONDS)
            except asyncio.LimitOverrunError:
                return
            head, length, keep = _headers(raw[:-4], peer)
            if head is None:
                return
            if length is None:
                uwriter.write(head.replace(b"\r\n\r\n", b"\r\nConnection: close\r\n\r\n", 1))
                while data := await asyncio.wait_for(creader.read(65536), IDLE_SECONDS):
                    uwriter.write(data)
                    await uwriter.drain()
                return
            uwriter.write(head)
            while length > 0:
                data = await asyncio.wait_for(creader.read(min(length, 65536)), IDLE_SECONDS)
                if not data:
                    return
                uwriter.write(data)
                length -= len(data)
            await uwriter.drain()
            if not keep:
                return
    except (OSError, ssl.SSLError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        uwriter.close()


async def _handle(creader, cwriter, backend_port):
    peer = (cwriter.get_extra_info("peername") or ("unknown",))[0]
    try:
        ureader, uwriter = await asyncio.open_connection("127.0.0.1", backend_port)
    except OSError:
        cwriter.close()
        return
    await asyncio.gather(_requests(creader, uwriter, peer), _pipe(ureader, cwriter))


async def _serve(port, backend_port, ctx, started=None):
    server = await asyncio.start_server(lambda r, w: _handle(r, w, backend_port), host="0.0.0.0", port=port,
                                        ssl=ctx, ssl_handshake_timeout=HANDSHAKE_SECONDS, limit=MAX_HEADER,
                                        reuse_address=True)
    if started:
        started.set()
    async with server:
        await server.serve_forever()


def start(port=HTTPS_PORT, backend_port=BACKEND_PORT, names=()):
    """Starts the TLS proxy in its own thread. Returns the thread, or None when https is off or failed."""
    if not port:
        return None
    try:
        ensure_self_signed(names)
        cert, key, own = cert_files()
        ctx = context(cert, key)
    except Exception as e:  # a broken own certificate: the page still works over http
        state["error"] = f"https not started: {e}"
        log.error("%s", state["error"])
        return None
    started = threading.Event()

    def run():
        try:
            asyncio.run(_serve(port, backend_port, ctx, started))
        except Exception as e:
            state["running"] = False
            state["error"] = f"https stopped: {e}"
            log.error("%s", state["error"])
            started.set()
    t = threading.Thread(target=run, name="https", daemon=True)
    t.start()
    started.wait(10)
    state["running"] = state["error"] is None
    if state["running"]:
        log.info("Web UI over https on port %s (%s certificate, SHA-256 fingerprint %s)", port,
                 "your own" if own else "the app's own", fingerprint(cert))
    return t

