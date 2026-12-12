# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTPS for the web page: the app's own certificate, your own one, the TLS proxy in front of waitress and the
Secure cookie. The proxy tests run against the real waitress (installed in CI); without it they are skipped."""
import http.client
import os
import shutil
import socket
import ssl
import tempfile
import threading
import unittest
from unittest import mock

import _env  # noqa: F401

from bro import tls, web
from test_security import WebBase

try:
    from waitress import create_server
except ImportError:
    create_server = None


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TlsDir(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        for name, file in (("TLS_DIR", ""), ("SELF_CERT", "self.crt"), ("SELF_KEY", "self.key"),
                           ("OWN_CERT", "own.crt"), ("OWN_KEY", "own.key")):
            p = mock.patch.object(tls, name, os.path.join(self.dir, file) if file else self.dir)
            p.start()
            self.addCleanup(p.stop)
        tls.state.update(running=False, error=None)
        self.addCleanup(tls.state.update, running=False, error=None)


class Certificates(TlsDir):
    def test_own_certificate_made_once_with_a_private_key(self):
        tls.ensure_self_signed(["192.168.1.20", "nas.lan"])
        first = tls.fingerprint()
        self.assertRegex(first, r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        self.assertEqual(os.stat(tls.SELF_KEY).st_mode & 0o777, 0o600)
        tls.ensure_self_signed()
        self.assertEqual(tls.fingerprint(), first)  # not a new one at every start: no new browser warning
        from cryptography import x509
        with open(tls.SELF_CERT, "rb") as f:
            san = x509.load_pem_x509_certificate(f.read()).extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value
        self.assertIn("nas.lan", san.get_values_for_type(x509.DNSName))

    def test_your_own_certificate_wins(self):
        tls.ensure_self_signed()
        shutil.copy(tls.SELF_CERT, tls.OWN_CERT)
        self.assertFalse(tls.cert_files()[2])  # only the certificate, no key: not used
        shutil.copy(tls.SELF_KEY, tls.OWN_KEY)
        self.assertEqual(tls.cert_files(), (tls.OWN_CERT, tls.OWN_KEY, True))

    def test_a_broken_own_certificate_leaves_http_working(self):
        with open(tls.OWN_CERT, "w") as f:
            f.write("not a certificate")
        with open(tls.OWN_KEY, "w") as f:
            f.write("not a key")
        self.assertIsNone(tls.start(port=free_port(), backend_port=free_port()))
        self.assertIn("https not started", tls.state["error"])
        self.assertFalse(tls.state["running"])


class Headers(unittest.TestCase):
    def test_forwarding_headers_from_the_browser_are_replaced(self):
        head, length, keep = tls._headers(b"POST /x HTTP/1.1\r\nHost: nas\r\nX-Forwarded-For: 6.6.6.6\r\n"
                                          b"Forwarded: for=6.6.6.6\r\nx-forwarded-proto: http\r\nContent-Length: 5", "10.0.0.7")
        self.assertNotIn(b"6.6.6.6", head)
        self.assertIn(b"X-Forwarded-For: 10.0.0.7\r\n", head)
        self.assertIn(b"X-Forwarded-Proto: https\r\n", head)
        self.assertEqual((length, keep), (5, True))
        self.assertTrue(head.endswith(b"\r\n\r\n"))

    def test_chunked_and_close(self):
        _h, length, keep = tls._headers(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: close", "x")
        self.assertEqual((length, keep), (None, False))
        self.assertEqual(tls._headers(b"GET / HTTP/1.1\r\nContent-Length: nope", "x")[0], None)


@unittest.skipUnless(create_server, "needs the real waitress (installed in CI)")
class ThroughTheProxy(TlsDir):
    """The real chain: TLS proxy, waitress with trusted_proxy as in server.py, a small app that shows what it sees."""

    def setUp(self):
        super().setUp()

        def app(env, start):
            if env["PATH_INFO"] == "/big":
                body = b"x" * 3_000_000
            else:
                n = int(env.get("CONTENT_LENGTH") or 0)
                got = env["wsgi.input"].read(n) if n else env["wsgi.input"].read()
                body = f"{env['REMOTE_ADDR']}|{env['wsgi.url_scheme']}|{len(got)}".encode()
            start("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
            return [body]
        self.backend = free_port()
        srv = create_server(app, host="127.0.0.1", port=self.backend, threads=4, trusted_proxy="127.0.0.1",
                            trusted_proxy_count=1, trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto"},
                            clear_untrusted_proxy_headers=True)
        threading.Thread(target=srv.run, daemon=True).start()
        self.addCleanup(srv.close)
        self.port = free_port()
        self.assertIsNotNone(tls.start(port=self.port, backend_port=self.backend))
        self.assertTrue(tls.state["running"])
        self.ctx = ssl._create_unverified_context()

    def conn(self):
        return http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=10)

    def test_app_sees_https_and_the_real_address_not_a_forged_one(self):
        c = self.conn()
        c.request("GET", "/", headers={"X-Forwarded-For": "6.6.6.6", "X-Forwarded-Proto": "http"})
        self.assertEqual(c.getresponse().read(), b"127.0.0.1|https|0")

    def test_several_requests_on_one_connection_with_bodies(self):
        c = self.conn()
        for size in (10, 0, 70_000):
            c.request("POST", "/", body=b"a" * size)
            self.assertEqual(c.getresponse().read(), f"127.0.0.1|https|{size}".encode())

    def test_chunked_body(self):
        c = self.conn()
        c.request("POST", "/", body=iter([b"abc", b"defg"]), encode_chunked=True)
        self.assertEqual(c.getresponse().read(), b"127.0.0.1|https|7")

    def test_big_download_and_many_at_once(self):
        c = self.conn()
        c.request("GET", "/big")
        self.assertEqual(len(c.getresponse().read()), 3_000_000)
        codes = []

        def one():
            try:
                k = self.conn()
                k.request("GET", "/")
                codes.append(k.getresponse().status)
            except OSError as e:
                codes.append(repr(e))
        ts = [threading.Thread(target=one) for _ in range(40)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(codes, [200] * 40)

    def test_a_hanging_client_or_plain_http_blocks_nobody(self):
        hang = socket.create_connection(("127.0.0.1", self.port))
        self.addCleanup(hang.close)
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            try:
                s.recv(100)
            except OSError:
                pass
        c = self.conn()
        c.request("GET", "/")
        self.assertEqual(c.getresponse().status, 200)


class CookieAndPages(WebBase):
    def test_over_https_the_cookie_is_secure_and_has_its_own_name(self):
        c = web.app.test_client()
        r = c.get("/login", base_url="https://nas:8443")
        cookie = r.headers.get("Set-Cookie", "")
        self.assertIn("bro_backup_session_https=", cookie)
        self.assertIn("Secure", cookie)
        r = web.app.test_client().get("/login")
        self.assertIn("bro_backup_session=", r.headers.get("Set-Cookie", ""))
        self.assertNotIn("Secure", r.headers.get("Set-Cookie", ""))

    def test_login_over_http_points_to_https_with_the_fingerprint(self):
        with mock.patch.dict(tls.state, running=True), mock.patch.object(tls, "fingerprint", return_value="AB:CD"):
            page = web.app.test_client().get("/login?next=/settings", base_url="http://192.168.1.20:8484").get_data(as_text=True)
            self.assertIn("https://192.168.1.20:%d/login?next=/settings" % tls.HOST_PORT, page)
            self.assertIn("AB:CD", page)
            page = web.app.test_client().get("/login", base_url="https://192.168.1.20:8443").get_data(as_text=True)
            self.assertNotIn("Log in over https", page)  # already https
        self.assertNotIn("Log in over https", web.app.test_client().get("/login").get_data(as_text=True))

    def test_settings_show_the_certificate(self):
        self.login()
        with mock.patch.dict(tls.state, running=True), \
                mock.patch.object(tls, "info", return_value={"on": True, "running": True, "error": None, "port": 8443,
                                                             "own": False, "fingerprint": "AB:CD", "until": None}):
            page = self.c.get("/settings").get_data(as_text=True)
        self.assertIn("SHA-256 fingerprint", page)
        self.assertIn("AB:CD", page)
        self.assertIn("config/tls/own.crt", page)

    def test_setup_over_http_points_to_https_keeping_the_code(self):
        _env.reset()
        with mock.patch.dict(tls.state, running=True), mock.patch.object(tls, "fingerprint", return_value="AB:CD"):
            page = web.app.test_client().get("/setup?code=abc", base_url="http://nas:8484").get_data(as_text=True)
        self.assertIn("Welcome to BRO Backup", page)
        self.assertIn("https://nas:%d/setup?code=abc" % tls.HOST_PORT, page)
