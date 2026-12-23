"""Reverse-proxy decision hook: judge *decrypted* HTTPS requests, and challenge instead of only blocking.

Packet inspection cannot read HTTPS. The web server or reverse proxy can, so it asks port.authority
about every request before passing it on (nginx ``auth_request``, Caddy ``forward_auth``, Traefik
``forwardAuth``, Envoy ``ext_authz``, HAProxy via the Lua snippet in docs/proxy.md):

    GET/POST http://127.0.0.1:9878/v1/check     (original method/URI/headers, body if the proxy sends it)
      200  allow
      401  challenge: the body is the challenge page (nginx: error_page 401 -> /.pa/challenge)
      403  block

The request runs through the full pipeline (signatures, ET/CRS rules, model, virtual patches, API
schemas, campaigns, fingerprints ...) plus the lists, bans, threat intel and geo checks for the real
client address, taken from ``X-Real-IP``/``X-Forwarded-For`` only when the peer is a trusted proxy.

**Challenges** (``[proxy]``):

* *JavaScript proof-of-work*: the browser finds a SHA-256 hash with ``pow_difficulty`` leading zero
  bits (well under a second for a person, real CPU cost for a bot farm), then gets a signed pass
  cookie valid for ``pass_ttl``. Used for suspicious-but-not-malicious requests
  (``challenge_threshold``), clients over the rate limit, ``challenge_paths`` and ``challenge_countries``.
* *Password*: ``password_paths`` need a shared password (``integrations.proxy_password`` secret).
* *Waiting room*: above ``waiting_room_rps`` new visitors without a pass wait and retry, so a flood
  cannot take the site down while people who already passed keep browsing.

Pass cookies are HMAC-signed, bound to the client's /24 (/48 for IPv6) and User-Agent, and never
override an attack verdict: a client with a pass that sends an exploit is still blocked.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler

from .httpserver import BadRequest, GuardedHTTPServer, read_body
from typing import Callable, Deque, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .config import ProxyConfig
from .engine.pipeline import Observation

log = logging.getLogger(__name__)

PUBLIC_PREFIX = "/.pa/"
_HOP = {"connection", "keep-alive", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
        "content-length", "host"}
_OURS = ("x-pa-", "x-forwarded-", "x-original-", "x-real-ip", "x-envoy-")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def client_net(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{addr}/{24 if addr.version == 4 else 48}", strict=False))


def leading_zero_bits(digest: bytes) -> int:
    n = 0
    for b in digest:
        if b == 0:
            n += 8
            continue
        return n + (8 - b.bit_length())
    return n


class Challenger:
    """Signs and verifies pass cookies and proof-of-work tokens (stateless)."""

    def __init__(self, secret: bytes, clock: Callable[[], float] = time.time) -> None:
        self.secret = secret
        self.clock = clock

    def _sign(self, payload: dict) -> str:
        body = _b64(json.dumps(payload, separators=(",", ":")).encode())
        mac = _b64(hmac.new(self.secret, body.encode(), hashlib.sha256).digest()[:18])
        return f"{body}.{mac}"

    def _open(self, token: str) -> Optional[dict]:
        try:
            body, mac = token.split(".", 1)
            want = _b64(hmac.new(self.secret, body.encode(), hashlib.sha256).digest()[:18])
            if not hmac.compare_digest(mac, want):
                return None
            data = json.loads(_unb64(body))
        except (ValueError, TypeError):
            return None
        return data if data.get("exp", 0) > self.clock() else None

    @staticmethod
    def _ua(ua: str) -> str:
        return hashlib.sha256(ua.encode("utf-8", "replace")).hexdigest()[:12]

    def issue_pass(self, ip: str, ua: str, ttl: int, kind: str = "pow") -> str:
        return self._sign({"n": client_net(ip), "u": self._ua(ua), "exp": int(self.clock()) + ttl, "k": kind})

    def check_pass(self, token: Optional[str], ip: str, ua: str, kind: Optional[str] = None) -> bool:
        data = self._open(token) if token else None
        return data is not None and bool(data) and data.get("n") == client_net(ip) and data.get("u") == self._ua(ua) \
            and (kind is None or data.get("k") == kind)

    def issue_pow(self, ip: str, difficulty: int, ttl: int = 300) -> str:
        return self._sign({"c": secrets.token_hex(8), "n": client_net(ip), "d": difficulty,
                           "exp": int(self.clock()) + ttl})

    def check_pow(self, token: str, solution: str, ip: str) -> bool:
        data = self._open(token)
        if not data or data.get("n") != client_net(ip) or len(solution) > 32:
            return False
        digest = hashlib.sha256(f"{data['c']}:{solution}".encode()).digest()
        return leading_zero_bits(digest) >= int(data["d"])


def _load_js() -> str:
    with open(os.path.join(os.path.dirname(__file__), "web", "pow.js"), encoding="utf-8") as fh:
        return fh.read()


_JS_SHA256 = _load_js()


def _page(title: str, body: str, script: str = "") -> bytes:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport"
content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>{html.escape(title)}</title>
<style>body{{font:16px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0;
background:#f6f7f9;color:#1d2433}}main{{max-width:28rem;padding:2rem;background:#fff;border:1px solid #e2e5ea;
border-radius:10px;text-align:center}}input,button{{font:inherit;padding:.5rem .8rem;margin:.3rem}}.m{{color:#667}}</style>
</head><body><main>{body}</main>{script}</body></html>""".encode()


def safe_back(value: Optional[str]) -> str:
    """Where a visitor goes after a challenge: a path on this site, or "/".

    The address comes from the request (the ``back`` field or the web server's X-Original-URI), and these
    pages are served under the protected site's own name. Unchecked it was written into a script
    (``</script><script>...`` and ``javascript:`` both ran there), into the Location header (line breaks
    added headers of the sender's choosing, ``/\\evil.example`` left the site) and crashed the handler
    when it held characters a header cannot carry."""
    if (not value or len(value) > 2000 or not value.startswith("/") or value.startswith("//") or "\\" in value
            or any(not "!" <= c <= "~" for c in value)):
        return "/"
    return value


def _js(value: str) -> str:
    """A string for use inside a <script> block: JSON, with the characters that could end the block or start
    markup written as escapes."""
    return (json.dumps(value).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


class ProxyHook:
    def __init__(self, cfg_getter: Callable[[], ProxyConfig], *, pipeline_getter: Callable, lists, mode_getter,
                 intel=None, geo=None, password_getter: Callable[[], Optional[str]] = lambda: None,
                 key_getter: Callable[[], Optional[str]] = lambda: None, api_guard=None,
                 state_dir: Optional[str] = None, clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self.pipeline_getter = pipeline_getter
        self.lists = lists
        self.mode_getter = mode_getter
        self.intel = intel
        self.geo = geo
        self.password_getter = password_getter
        self.key_getter = key_getter
        self.api_guard = api_guard
        self.clock = clock
        self.challenger = Challenger(self._secret(state_dir), clock)
        self._rate: OrderedDict[str, Deque[float]] = OrderedDict()
        self._admits: Deque[float] = deque()
        self._lock = threading.Lock()
        self.stats = {"checked": 0, "allowed": 0, "blocked": 0, "challenged": 0, "passed": 0, "waiting": 0,
                      "password": 0}
        self.httpd: Optional[GuardedHTTPServer] = None

    @property
    def cfg(self) -> ProxyConfig:
        return self._cfg()

    @staticmethod
    def _secret(state_dir: Optional[str]) -> bytes:
        if not state_dir:
            return secrets.token_bytes(32)
        path = os.path.join(state_dir, "challenge_secret")
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            if len(data) >= 32:
                return data
        except OSError:
            pass
        data = secrets.token_bytes(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return data

    # ------------------------------------------------------------------ request reconstruction
    def client_ip(self, peer: str, headers) -> str:
        trusted = [ipaddress.ip_network(n, strict=False) for n in self.cfg.trusted_proxies]

        def is_trusted(ip: str) -> bool:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                return False
            return any(a.version == n.version and a in n for n in trusted)

        if not is_trusted(peer):
            return peer
        real = (headers.get("X-Real-IP") or "").strip()
        if real:
            return real
        hops = [h.strip() for h in (headers.get("X-Forwarded-For") or "").split(",") if h.strip()]
        for hop in reversed(hops):
            if not is_trusted(hop):
                return hop
        return hops[0] if hops else peer

    @staticmethod
    def original(method: str, path: str, headers) -> Tuple[str, str]:
        m = headers.get("X-Original-Method") or headers.get("X-Forwarded-Method") or method
        uri = headers.get("X-Original-URI") or headers.get("X-Forwarded-Uri")
        if not uri:
            uri = path[len("/v1/check"):] if path.startswith("/v1/check") else path
            uri = uri or "/"
        return m.upper()[:10], uri

    def request_text(self, method: str, uri: str, headers, body: bytes) -> str:
        lines = [f"{method} {uri} HTTP/1.1"]
        host = headers.get("X-Forwarded-Host") or headers.get("Host")
        if host and not headers.get("X-Forwarded-Host") and host.rsplit(":", 1)[0] in ("127.0.0.1", "localhost", "[::1]"):
            host = None  # the proxy addressed us, not the site: the original Host was not forwarded
        if host:
            lines.append(f"Host: {host}")
        for k, v in headers.items():
            kl = k.lower()
            if kl in _HOP or kl.startswith(_OURS):
                continue
            lines.append(f"{k}: {v}")
        text = "\n".join(lines) + "\n\n"
        if body:
            text += body[: self.cfg.max_body_bytes].decode("utf-8", "replace")
        return text

    # ------------------------------------------------------------------ verdict
    def _rate_exceeded(self, ip: str, now: float) -> int:
        """Requests in the last minute from this client (for IPv6: from the prefix a ban would cover)."""
        ip = self.lists.source_key(ip)
        with self._lock:
            q = self._rate.setdefault(ip, deque())
            self._rate.move_to_end(ip)
            q.append(now)
            while q and q[0] < now - 60:
                q.popleft()
            while len(self._rate) > 100_000:
                self._rate.popitem(last=False)
            return len(q)

    def _waiting_room(self, now: float) -> bool:
        limit = self.cfg.waiting_room_rps
        if not limit:
            return False
        with self._lock:
            while self._admits and self._admits[0] < now - 1:
                self._admits.popleft()
            if len(self._admits) >= limit:
                return True
            self._admits.append(now)
            return False

    def decide(self, ip: str, method: str, uri: str, headers, body: bytes = b"",
               cookies: Optional[Dict[str, str]] = None) -> Tuple[str, str, int, list]:
        """('allow'|'block'|'challenge'|'password'|'wait', reason, score, reasons)."""
        cfg = self.cfg
        now = self.clock()
        self.stats["checked"] += 1
        cookies = cookies or {}
        ua = headers.get("User-Agent", "")
        mode = self.mode_getter()
        enforce = mode == "enforce"
        listed = mode in ("enforce", "selective")  # the deny list is the admin's own decision
        path = urlparse(uri).path

        if self.lists.is_allowed(ip):
            return "allow", "allowlisted", 0, []
        if self.lists.is_denied(ip) or self.lists.is_banned(ip):
            return ("block" if listed else "allow"), "denylisted or banned", 100, []
        if self.intel is not None and self.intel.lookup(ip, "in"):
            return ("block" if enforce else "allow"), f"threat intel: {self.intel.lookup(ip, 'in')}", 95, []
        country = self.geo.lookup(ip) if self.geo is not None else None
        if country and country.lower() in [c.lower() for c in cfg.block_countries]:
            return ("block" if enforce else "allow"), f"country {country.upper()} blocked", 90, []

        text = self.request_text(method, uri, headers, body)
        obs = Observation(sensor="proxy", src_ip=ip, dst_port=cfg.public_port, proto="tcp", text=text)
        decision = self.pipeline_getter().evaluate(obs)
        reasons = list(decision.reasons)
        score = decision.score
        if self.api_guard is not None:
            a_score, a_reasons = self.api_guard.check(method, uri, headers, body)
            if a_score > score:
                # the pipeline logged/enforced its own (lower) score; record the API violation too
                api_decision = self.pipeline_getter().report(obs, a_score, a_reasons + reasons, excerpt=text[:2000],
                                                             alert_kind="api")
                score = a_score
                reasons = a_reasons + reasons
                if api_decision.would_block and (enforce or api_decision.enforced):
                    return "block", a_reasons[0], a_score, reasons
        if decision.action == "drop" or (decision.would_block and (enforce or decision.enforced)):
            return "block", (reasons or ["blocked"])[0], score, reasons

        has_pass = self.challenger.check_pass(cookies.get("pa_pass"), ip, ua)
        if any(path.startswith(p) for p in cfg.password_paths) and \
                not self.challenger.check_pass(cookies.get("pa_pw"), ip, ua, kind="password"):
            self.stats["password"] += 1
            return "password", "password-protected path", score, reasons
        if has_pass:
            self.stats["allowed"] += 1
            return "allow", "pass cookie", score, reasons
        if self._waiting_room(now):
            self.stats["waiting"] += 1
            return "wait", "waiting room (traffic surge)", score, reasons
        per_min = self._rate_exceeded(ip, now)
        if cfg.rate_limit_per_minute and per_min > cfg.rate_limit_per_minute * 5 and enforce:
            return "block", f"{per_min} requests/min", 80, reasons
        reason = None
        if cfg.challenge_threshold and score >= cfg.challenge_threshold:
            reason = f"suspicious request (score {score})"
        elif cfg.rate_limit_per_minute and per_min > cfg.rate_limit_per_minute:
            reason = f"{per_min} requests in the last minute"
        elif any(path.startswith(p) for p in cfg.challenge_paths):
            reason = "challenge required for this path"
        elif country and country.lower() in [c.lower() for c in cfg.challenge_countries]:
            reason = f"challenge required for {country.upper()}"
        if reason and self.api_guard is not None and self.api_guard.is_api(path):
            # API clients can't run a browser challenge: allow (the event is logged) unless it scores a block
            self.stats["allowed"] += 1
            return "allow", f"API request not challenged ({reason})", score, reasons
        if reason and cfg.challenges:
            self.stats["challenged"] += 1
            return "challenge", reason, score, reasons
        self.stats["allowed"] += 1
        return "allow", "ok", score, reasons

    # ------------------------------------------------------------------ pages
    def challenge_page(self, ip: str, back: str) -> bytes:
        token = self.challenger.issue_pow(ip, self.cfg.pow_difficulty)
        script = f"""<script>{_JS_SHA256}
(function(){{var t={_js(token)},d={self.cfg.pow_difficulty},c=t.split('.')[0],n=0,s=Date.now();
var nonce=JSON.parse(atob(c.replace(/-/g,'+').replace(/_/g,'/'))).c;
function step(){{for(var i=0;i<20000;i++,n++){{if(lz(sha256(nonce+':'+n))>=d){{
document.getElementById('s').value=String(n);document.getElementById('f').submit();return}}}}setTimeout(step,0)}}step()}})();
</script>"""
        body = f"""<h1>Checking your browser</h1><p class=m>This takes a moment and happens once.</p>
<form id=f method=post action="{PUBLIC_PREFIX}verify"><input type=hidden name=token value="{html.escape(token)}">
<input type=hidden name=solution id=s><input type=hidden name=back value="{html.escape(back)}">
<noscript><p>Please enable JavaScript to continue.</p></noscript></form>"""
        return _page("One moment...", body, script)

    def password_page(self, back: str, failed: bool = False) -> bytes:
        body = f"""<h1>Password required</h1>{'<p style="color:#c62828">Wrong password.</p>' if failed else ''}
<form method=post action="{PUBLIC_PREFIX}password"><input type=password name=password autofocus required>
<input type=hidden name=back value="{html.escape(back)}"><button>Continue</button></form>"""
        return _page("Password required", body)

    @staticmethod
    def wait_page(back: str) -> bytes:
        return _page("Waiting room", f"""<h1>You're in line</h1><p class=m>We're getting a lot of visitors.
This page will continue automatically.</p><script>setTimeout(function(){{location.href={_js(safe_back(back))}}},5000)</script>""")

    @staticmethod
    def block_page() -> bytes:
        return _page("Request blocked", "<h1>Request blocked</h1><p class=m>This request was blocked by the "
                                        "site's security policy.</p>")

    # ------------------------------------------------------------------ HTTP server
    def _handler(self):
        hook = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "port-authority-proxyhook"
            sys_version = ""
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args) -> None:
                return

            def _send(self, code: int, body: bytes = b"", extra: Optional[dict] = None,
                      ctype: str = "text/html; charset=utf-8") -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                for k, v in (extra or {}).items():
                    # a header value never carries a line break or a character outside latin-1, whoever built it
                    self.send_header(k, "".join(c for c in str(v) if " " <= c <= "\xff" and c != "\x7f"))
                self.end_headers()
                self.wfile.write(body)

            def _cookies(self) -> Dict[str, str]:
                out = {}
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k:
                        out[k] = v
                return out

            def _authorized(self) -> bool:
                try:
                    key = hook.key_getter()
                except ValueError:  # the secrets file is unreadable: a key may be set, so nobody gets in without it
                    return False
                return not key or hmac.compare_digest(self.headers.get("X-PA-Key", ""), key)

            def _body(self) -> bytes:
                try:
                    return read_body(self, 4 * 1024 * 1024)
                except BadRequest:
                    return b""  # judged without a body; the web server itself answers the malformed request

            def _check(self) -> None:
                if not self._authorized():
                    return self._send(403, b"bad key", ctype="text/plain")
                body = self._body()
                peer = self.client_address[0]
                ip = hook.client_ip(peer, self.headers)
                method, uri = hook.original(self.command, self.path, self.headers)
                action, reason, score, _ = hook.decide(ip, method, uri, self.headers, body, self._cookies())
                hdr = {"X-PA-Action": action, "X-PA-Score": str(score), "X-PA-Reason": reason[:200].encode(
                    "ascii", "replace").decode()}
                if action == "allow":
                    return self._send(200, b"", hdr, "text/plain")
                if action == "block":
                    hook.stats["blocked"] += 1
                    return self._send(403, hook.block_page(), hdr)
                if action == "password":
                    return self._send(401, hook.password_page(uri), hdr)
                if action == "wait":
                    return self._send(401, hook.wait_page(uri), {**hdr, "Retry-After": "5"})
                return self._send(401, hook.challenge_page(ip, uri), hdr)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path.startswith("/v1/check"):
                    return self._check()
                if parsed.path == "/healthz":
                    return self._send(200, b"ok", ctype="text/plain")
                if parsed.path.startswith(PUBLIC_PREFIX + "challenge"):
                    ip = hook.client_ip(self.client_address[0], self.headers)
                    back = safe_back(self.headers.get("X-Original-URI") or (parse_qs(parsed.query).get("back") or ["/"])[0])
                    action = self.headers.get("X-PA-Action") or (parse_qs(parsed.query).get("type") or [""])[0]
                    if action == "password":
                        return self._send(401, hook.password_page(back))
                    if action == "wait":
                        return self._send(401, hook.wait_page(back), {"Retry-After": "5"})
                    return self._send(401, hook.challenge_page(ip, back))
                if parsed.path == PUBLIC_PREFIX + "blocked":
                    return self._send(403, hook.block_page())
                self._send(404, b"not found", ctype="text/plain")

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path.startswith("/v1/check"):
                    return self._check()
                ip = hook.client_ip(self.client_address[0], self.headers)
                ua = self.headers.get("User-Agent", "")
                form = {k: v[0] for k, v in parse_qs(self._body().decode("utf-8", "replace")).items()}
                back = safe_back(form.get("back", "/"))  # a path on this site, fit for a header: never off-site
                secure = "; Secure" if hook.cfg.secure_cookies else ""
                if parsed.path == PUBLIC_PREFIX + "verify":
                    if hook.challenger.check_pow(form.get("token", ""), form.get("solution", ""), ip):
                        hook.stats["passed"] += 1
                        cookie = hook.challenger.issue_pass(ip, ua, hook.cfg.pass_ttl)
                        return self._send(303, b"", {"Location": back, "Set-Cookie":
                                                     f"pa_pass={cookie}; Path=/; HttpOnly; SameSite=Lax{secure}"})
                    return self._send(401, hook.challenge_page(ip, back))
                if parsed.path == PUBLIC_PREFIX + "password":
                    expected = hook.password_getter()
                    if expected and hmac.compare_digest(form.get("password", "").encode(), expected.encode()):
                        cookie = hook.challenger.issue_pass(ip, ua, hook.cfg.pass_ttl, kind="password")
                        return self._send(303, b"", {"Location": back, "Set-Cookie":
                                                     f"pa_pw={cookie}; Path=/; HttpOnly; SameSite=Lax{secure}"})
                    time.sleep(1)
                    return self._send(401, hook.password_page(back, failed=True))
                self._send(404, b"not found", ctype="text/plain")

        return Handler

    def start(self) -> None:
        host, _, port = self.cfg.listen.rpartition(":")
        # The web server keeps connections to the hook open between requests: a longer idle time, more of them.
        self.httpd = GuardedHTTPServer((host.strip("[]") or "127.0.0.1", int(port)), self._handler(),
                                       timeout=75.0, max_connections=1024, max_per_client=1024)
        threading.Thread(target=self.httpd.serve_forever, daemon=True, name="pa-proxyhook").start()
        log.info("proxy decision hook listening on %s", self.cfg.listen)

    @property
    def port(self) -> int:
        return self.httpd.server_address[1] if self.httpd else 0

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "listen": self.cfg.listen, **self.stats}


def nginx_snippet(listen: str = "127.0.0.1:9878") -> str:
    return f"""# inside the server {{ }} block of your site
location = /.pa-auth {{
    internal;
    proxy_pass http://{listen}/v1/check;
    proxy_pass_request_body off;               # nginx auth_request cannot forward bodies
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}}
location /.pa/ {{                             # challenge/password pages and their form posts
    auth_request off;
    proxy_pass http://{listen};
    proxy_set_header X-Real-IP $remote_addr;
}}
location @pa_challenge {{                     # 401 from the hook: challenge / password / waiting page
    auth_request off;
    rewrite ^ /.pa/challenge break;           # (a named location's proxy_pass cannot carry a URI)
    proxy_pass http://{listen};
    proxy_set_header X-PA-Action $pa_action;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Real-IP $remote_addr;
}}
location @pa_blocked {{                       # 403 from the hook: port.authority's block page
    auth_request off;
    rewrite ^ /.pa/blocked break;
    proxy_pass http://{listen};
    proxy_set_header X-Real-IP $remote_addr;
}}
auth_request /.pa-auth;
auth_request_set $pa_action $upstream_http_x_pa_action;
error_page 401 = @pa_challenge;
error_page 403 = @pa_blocked;
"""


__all__ = ["ProxyHook", "Challenger", "nginx_snippet", "PUBLIC_PREFIX"]
