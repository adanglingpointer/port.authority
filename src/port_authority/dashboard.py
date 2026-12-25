"""Local web dashboard.

Security model:

* Listens on 127.0.0.1:9878 by default and only answers addresses in ``[dashboard] allow``.
  For remote use, tunnel it (``ssh -L 9878:127.0.0.1:9878 server``) or set ``tls_cert``/``tls_key``.
* No passwords. Log in with a **one-time link** created on the server:
  ``port-authority dashboard login`` prints a URL valid for 5 minutes, carrying the role of the
  user who ran it (viewer or admin). Root-only operations are never available from the web.
* Sessions: random 256-bit IDs in an ``HttpOnly; SameSite=Strict`` cookie (``Secure`` with TLS).
  Every state-changing request needs the per-session CSRF token header.
* Strict Content-Security-Policy, no third-party assets: works on air-gapped servers.
* Every action goes through the same dispatcher, RBAC and audit log as the CLI.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import secrets
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler

from .httpserver import GuardedHTTPServer, read_body, tls_context
from importlib import resources
from typing import Callable, Dict, Optional
from urllib.parse import parse_qs, urlparse

from .auth import Identity
from .config import DashboardConfig

log = logging.getLogger(__name__)

LOGIN_TTL = 300
VIEW_COMMANDS = {"status", "whoami", "events.list", "events.get", "ban.list", "allow.list", "deny.list",
                 "intel.status", "geo.status", "ja4.top", "suppress.list", "mode.get", "alerts.status",
                 "fleet.status", "feedback.status", "llm.usage", "incidents.list", "campaigns.list",
                 "playbook.pending", "patch.list", "setup.status", "setup.detect", "protection.get",
                 "inventory.status"}
ACTION_COMMANDS = {"ban.add", "ban.remove", "allow.add", "allow.remove", "deny.add", "deny.remove", "events.mark",
                   "mode.set", "suppress.remove", "intel.update", "llm.pause", "llm.resume",
                   "setup.apply", "protection.set"}
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

Dispatcher = Callable[[Identity, str, dict], dict]


class Sessions:
    def __init__(self, ttl: int) -> None:
        self.ttl = ttl
        self._logins: Dict[str, tuple] = {}
        self._sessions: Dict[str, dict] = {}
        self._lock = threading.Lock()

    def create_login(self, identity: Identity) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._logins[token] = (identity, time.time() + LOGIN_TTL)
        return token

    def redeem(self, token: str) -> Optional[dict]:
        with self._lock:
            item = self._logins.pop(token, None)  # single use
            if item is None or item[1] < time.time():
                return None
            identity = item[0]
            sid = secrets.token_urlsafe(32)
            session = {"id": sid, "csrf": secrets.token_urlsafe(24), "expires": time.time() + self.ttl,
                       "identity": Identity(uid=-1, user=f"web:{identity.user}", role=identity.role, is_root=False,
                                            groups=identity.groups)}
            self._sessions[sid] = session
            return session

    def get(self, sid: Optional[str]) -> Optional[dict]:
        if not sid:
            return None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None or s["expires"] < time.time():
                self._sessions.pop(sid, None)
                return None
            return s

    def end(self, sid: Optional[str]) -> None:
        with self._lock:
            self._sessions.pop(sid or "", None)


def _asset(name: str) -> bytes:
    return resources.files("port_authority.web").joinpath(name).read_bytes()


class Dashboard:
    def __init__(self, cfg: DashboardConfig, dispatcher: Dispatcher) -> None:
        self.cfg = cfg
        self.dispatcher = dispatcher
        self.sessions = Sessions(cfg.session_ttl)
        self.tls = bool(cfg.tls_cert)
        allow = [ipaddress.ip_network(n) for n in cfg.allow]
        host, _, port = cfg.listen.rpartition(":")
        host = host.strip("[]")
        outer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "port.authority"
            sys_version = ""

            def log_message(self, *args) -> None:
                pass

            # -------------------------------------------------- helpers
            def _client_ok(self) -> bool:
                try:
                    ip = ipaddress.ip_address(self.client_address[0].split("%")[0])
                    if getattr(ip, "ipv4_mapped", None):
                        ip = ip.ipv4_mapped  # type: ignore[union-attr,assignment]
                except ValueError:
                    return False
                return any(ip in n for n in allow if n.version == ip.version)

            def _headers(self, status: int, ctype: str, length: int, extra: Optional[Dict[str, str]] = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(length))
                self.send_header("Content-Security-Policy", CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                if outer.tls:
                    self.send_header("Strict-Transport-Security", "max-age=31536000")
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()

            def _json(self, status: int, obj: dict) -> None:
                body = json.dumps(obj, default=str).encode()
                self._headers(status, "application/json", len(body))
                self.wfile.write(body)

            def _session(self) -> Optional[dict]:
                jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
                morsel = jar.get("pa_session")
                return outer.sessions.get(morsel.value if morsel else None)

            def _cookie(self, value: str, max_age: int) -> str:
                return (f"pa_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
                        + ("; Secure" if outer.tls else ""))

            # -------------------------------------------------- routes
            def do_GET(self) -> None:  # noqa: N802
                if not self._client_ok():
                    self.send_error(403)
                    return
                url = urlparse(self.path)
                if url.path == "/login":
                    token = parse_qs(url.query).get("t", [""])[0]
                    session = outer.sessions.redeem(token)
                    if session is None:
                        body = (b"<!doctype html><meta charset=utf-8><title>port.authority</title>"
                                b"<p>This login link is invalid, expired or already used. Run "
                                b"<code>port-authority dashboard login</code> on the server for a new one.</p>")
                        self._headers(403, "text/html; charset=utf-8", len(body))
                        self.wfile.write(body)
                        return
                    self._headers(302, "text/plain", 0, {"Location": "/",
                                                         "Set-Cookie": self._cookie(session["id"], outer.cfg.session_ttl)})
                    return
                if url.path == "/logout":
                    s = self._session()
                    outer.sessions.end(s["id"] if s else None)
                    self._headers(302, "text/plain", 0, {"Location": "/", "Set-Cookie": self._cookie("", 0)})
                    return
                if url.path in STATIC:
                    name, ctype = STATIC[url.path]
                    body = _asset(name)
                    self._headers(200, ctype, len(body))
                    self.wfile.write(body)
                    return
                if url.path.startswith("/api/"):
                    s = self._session()
                    if s is None:
                        self._json(401, {"ok": False, "error": "not logged in"})
                        return
                    cmd = url.path[5:]
                    if cmd == "session":
                        ident = s["identity"]
                        self._json(200, {"ok": True, "result": {"user": ident.user, "role": ident.role,
                                                                "csrf": s["csrf"]}})
                        return
                    if cmd not in VIEW_COMMANDS:
                        self._json(404, {"ok": False, "error": "unknown endpoint"})
                        return
                    args = {k: v[0] for k, v in parse_qs(url.query).items()}
                    self._json(200, outer.dispatcher(s["identity"], cmd, args))
                    return
                self.send_error(404)

            def do_POST(self) -> None:  # noqa: N802
                if not self._client_ok():
                    self.send_error(403)
                    return
                url = urlparse(self.path)
                s = self._session()
                if s is None:
                    self._json(401, {"ok": False, "error": "not logged in"})
                    return
                if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
                    self._json(403, {"ok": False, "error": "missing or invalid CSRF token"})
                    return
                cmd = url.path[5:] if url.path.startswith("/api/") else ""
                if cmd not in ACTION_COMMANDS:
                    self._json(404, {"ok": False, "error": "unknown endpoint"})
                    return
                try:
                    args = json.loads(read_body(self, 65536) or b"{}")
                    if not isinstance(args, dict):
                        raise ValueError
                except ValueError:
                    self._json(400, {"ok": False, "error": "invalid JSON"})
                    return
                self._json(200, outer.dispatcher(s["identity"], cmd, args))

        self.httpd = GuardedHTTPServer((host, int(port)), Handler,
                                       tls=tls_context(cfg.tls_cert, cfg.tls_key) if self.tls else None)
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    def login_url(self, identity: Identity) -> str:
        token = self.sessions.create_login(identity)
        host, _, _ = self.cfg.listen.rpartition(":")
        shown = "127.0.0.1" if host in ("0.0.0.0", "::", "[::]") else host  # noqa: S104 - display only
        return f"{'https' if self.tls else 'http'}://{shown}:{self.port}/login?t={token}"

    def start(self) -> None:
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="dashboard", daemon=True)
        self._thread.start()
        log.info("dashboard on %s://%s", "https" if self.tls else "http", self.cfg.listen)

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
