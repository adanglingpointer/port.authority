"""Hub: a self-hosted central console for many port.authority nodes, plus opt-in community sharing.

There is no public port.authority service. You run the hub yourself (``port-authority hub serve``,
or the ``port-authority-hub`` systemd unit) on one machine, and enroll your nodes.

**Enrollment.** ``port-authority hub token create`` on the hub prints a one-time token (valid 24h,
stored only as a hash). On a node, ``port-authority hub enroll https://hub:9880 TOKEN`` exchanges it
for a per-node HMAC key, which is saved in the node's secrets.toml (0600). Every later request is
signed (``X-PA-Node``/``X-PA-Timestamp``/``X-PA-Nonce``/``X-PA-Signature``, HMAC-SHA256 as in fleet
mode, with a random nonce). The hub rejects requests older than 5 minutes and replayed signatures.
``hub nodes revoke NAME`` cuts a node off.

**What nodes send** (every ``heartbeat`` seconds): a status summary and their new events at or above
``report_min_score``. Excerpts are optional (``send_excerpts``, default off) because they can contain
user data.

**Policy.** The hub keeps one policy (``hub policy deny|allow add|remove CIDR``). Nodes poll it and
apply the entries to their own lists, tagged ``source = hub``. Entries removed from the policy are
removed from the nodes. A node's local allow list always wins over a hub deny.

**Community sharing** (opt-in per node with ``hub_client.community_share``). A node reports sources it
banned with high confidence (score >= ``community_min_score``) from strong sensors (honeypot, exploit
signatures, deception, runtime-linked). The hub publishes an address only when at least
``community_min_reporters`` *different* nodes reported it within ``community_ttl``. Private, reserved
and hub-allowlisted addresses are never published, and each node's reports are rate-limited, so one
compromised or misconfigured node cannot poison the feed. Nodes with ``community_feed`` consume it as
the ``hub-community`` intel feed. The hub can also publish it to anyone (``community_public``).

The read-only web console (``/``) needs the hub's ``ui_token`` (``Authorization: Bearer``, or the
login form, which sets a cookie).
"""
from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler

from .httpserver import GuardedHTTPServer, read_body, tls_context
from typing import Any, Callable, Deque, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from . import __version__
from .fleet import sign
from .fsutil import atomic_write_json, load_state, need_all
from .lists import _V6_LOCAL, normalize_ip

log = logging.getLogger(__name__)

MAX_BODY = 4 * 1024 * 1024
CLOCK_SKEW = 300
STRONG_SENSORS = {"honeypot", "nfqueue", "weblog", "deception", "runtime", "memory", "ebpf", "correlator"}
MAX_COMMUNITY_ENTRIES = 200_000  # sources the hub keeps reports about


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _public_ip(value: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(normalize_ip(value))  # "::ffff:203.0.113.5" is the IPv4 client 203.0.113.5
    except ValueError:
        return None
    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_link_local or ip.is_unspecified:
        return None
    return str(ip)


def _clean_status(status: dict) -> dict:
    """A node's status as the hub keeps and shows it: short strings where names belong, whole numbers where
    counters belong, nothing else. (A node chooses what it sends; the hub's page and state file must not
    depend on its good manners.)"""
    out: Dict[str, Any] = {}
    for key in ("version", "mode", "hostname"):
        value = status.get(key)
        out[key] = "".join(c for c in value if c.isprintable())[:64] if isinstance(value, str) else None
    for key in ("uptime", "events_24h", "blocked_24h", "bans"):
        value = status.get(key)
        out[key] = int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) \
            and abs(value) < 2 ** 53 else None
    sensors = status.get("sensors")
    out["sensors"] = sensors if isinstance(sensors, (dict, list)) and len(json.dumps(sensors, default=str)) <= 4000 else None
    return out


def _community_key(ip: str, allowed: List) -> Optional[str]:
    """What a community report is about: the address, or for IPv6 the /64 it lies in, as a ban would be.
    Counting per address would never see three nodes agree on an attacker who uses each address once.
    None: the address (or, for a /64, something inside it) is on the hub's allow list."""
    addr = ipaddress.ip_address(ip)
    if any(addr.version == a.version and addr in a for a in allowed):
        return None
    if addr.version == 4 or any(addr in n for n in _V6_LOCAL):  # translated IPv4 clients share a /64
        return ip
    net = ipaddress.ip_network(f"{addr}/64", strict=False)
    if any(a.version == 6 and a.overlaps(net) for a in allowed):
        return ip  # somebody in that /64 is trusted: only the address itself
    return str(net)


# =========================================================================== hub side
def _clean_event(raw: dict) -> dict:
    """An event as a node reported it, cut down to the kinds and sizes the console expects. A node is
    authenticated, but a broken or taken-over one must not be able to break the console for the others."""
    def num(value, kind, default=None):
        try:
            return kind(value) if value is not None and not isinstance(value, bool) else default
        except (TypeError, ValueError, OverflowError):
            return default

    def text(value, limit):
        return str(value)[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else None
    ts = num(raw.get("ts"), float)
    if ts is not None and (ts != ts or ts in (float("inf"), float("-inf"))):
        ts = None
    reasons = raw.get("reasons")
    return {"ts": ts, "sensor": text(raw.get("sensor"), 40), "src_ip": text(raw.get("src_ip"), 64),
            "dst_port": num(raw.get("dst_port"), int), "score": num(raw.get("score"), int),
            "action": text(raw.get("action"), 40),
            "reasons": [str(r)[:200] for r in reasons[:10]] if isinstance(reasons, list) else [],
            "direction": raw.get("direction") if raw.get("direction") in ("in", "out", "local") else "in",
            "excerpt": text(raw.get("excerpt"), 500)}


def _json_object(body: bytes) -> dict:
    obj = json.loads(body or b"{}")
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj


class HubState:
    """Everything the hub knows, persisted as JSON files in ``state_dir`` (0700/0600)."""

    def __init__(self, state_dir: str, *, community_min_reporters: int = 3, community_min_score: int = 90,
                 community_ttl: int = 7 * 86400, max_reports_per_hour: int = 1000) -> None:
        self.dir = state_dir
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        os.chmod(state_dir, 0o700)
        self.community_min_reporters = community_min_reporters
        self.community_min_score = community_min_score
        self.community_ttl = community_ttl
        self.max_reports_per_hour = max_reports_per_hour
        self._lock = threading.RLock()
        self.nodes: Dict[str, dict] = self._load("nodes.json", {})
        self.tokens: Dict[str, dict] = self._load("tokens.json", {})
        self.policy: dict = self._load("policy.json", {"version": 0, "deny": [], "allow": []})
        self.reports: Dict[str, Dict[str, float]] = self._load("community.json", {})
        self.events: Deque[dict] = deque(self._load("events.json", []), maxlen=20_000)
        self._seen_sigs: Dict[str, float] = {}
        self._report_counts: Dict[str, Deque[float]] = {}

    def _load(self, name: str, default):
        path = os.path.join(self.dir, name)

        def parse(data):
            if isinstance(default, dict):
                need_all(data, (dict, list, int, float, str), name)
            return data
        loaded = load_state(path, f"hub {name}", parse, kind=type(default), backup=True)
        return default if loaded is None else loaded

    def _save(self, name: str, obj) -> None:
        path = os.path.join(self.dir, name)
        atomic_write_json(path, obj, backup=True, what=f"hub {name}")

    # ------------------------------------------------------------------ admin (local CLI on the hub)
    def create_token(self, ttl: int = 86400, note: str = "") -> str:
        token = "pat_" + secrets.token_urlsafe(24)
        with self._lock:
            self.tokens[_hash(token)] = {"expires": time.time() + ttl, "note": note[:80]}
            self._save("tokens.json", self.tokens)
        return token

    def revoke(self, name: str) -> bool:
        with self._lock:
            found = self.nodes.pop(name, None) is not None
            self._save("nodes.json", self.nodes)
        return found

    def set_policy(self, kind: str, action: str, cidr: str) -> dict:
        if kind not in ("deny", "allow") or action not in ("add", "remove"):
            raise ValueError("usage: policy deny|allow add|remove CIDR")
        net = str(ipaddress.ip_network(cidr, strict=False))
        with self._lock:
            entries = set(self.policy[kind])
            (entries.add if action == "add" else entries.discard)(net)
            self.policy[kind] = sorted(entries)
            self.policy["version"] = int(self.policy.get("version", 0)) + 1
            self._save("policy.json", self.policy)
            return dict(self.policy)

    # ------------------------------------------------------------------ node requests
    def enroll(self, token: str, name: str) -> dict:
        name = "".join(c for c in name if c.isalnum() or c in "-_.")[:64]
        if not name:
            raise PermissionError("invalid node name")
        with self._lock:
            t = self.tokens.pop(_hash(token), None)
            self._save("tokens.json", self.tokens)
            if t is None or t["expires"] < time.time():
                raise PermissionError("invalid or expired enrollment token")
            if name in self.nodes:
                raise PermissionError(f"node {name} is already enrolled (revoke it first)")
            key = secrets.token_hex(32)
            self.nodes[name] = {"key": key, "enrolled": time.time(), "last_seen": None, "status": {}, "events": 0}
            self._save("nodes.json", self.nodes)
        return {"node": name, "key": key}

    def verify(self, method: str, path: str, headers, body: bytes) -> str:
        node = headers.get("X-PA-Node", "")
        ts = headers.get("X-PA-Timestamp", "")
        nonce = headers.get("X-PA-Nonce", "")
        sig = headers.get("X-PA-Signature", "")
        if not (8 <= len(nonce) <= 64 and nonce.isalnum()):
            raise PermissionError("missing nonce")
        info = self.nodes.get(node)
        if info is None:
            raise PermissionError("unknown node")
        try:
            skew = abs(time.time() - float(ts))
        except ValueError:
            raise PermissionError("bad timestamp") from None
        if skew > CLOCK_SKEW:
            raise PermissionError("timestamp outside the allowed window")
        expected = sign(bytes.fromhex(info["key"]), method, path, f"{ts}.{nonce}", body)
        if not hmac.compare_digest(expected, sig):
            raise PermissionError("bad signature")
        now = time.time()
        with self._lock:
            if sig in self._seen_sigs:
                raise PermissionError("replayed request")
            self._seen_sigs[sig] = now
            if len(self._seen_sigs) > 50_000:
                self._seen_sigs = {s: t for s, t in self._seen_sigs.items() if t > now - CLOCK_SKEW * 2}
        return node

    def heartbeat(self, node: str, payload: dict) -> dict:
        now = time.time()
        # Checked before anything is changed: a node sending nonsense gets a 400 and leaves no half update.
        status = payload.get("status") or {}
        events = payload.get("events") or []
        reports = payload.get("reports") or []
        if not isinstance(status, dict) or not isinstance(events, list) or not isinstance(reports, list) \
                or not all(isinstance(e, dict) for e in events) or not all(isinstance(r, dict) for r in reports):
            raise ValueError("malformed heartbeat")
        with self._lock:
            n = self.nodes[node]
            n["last_seen"] = now
            n["status"] = _clean_status(status)
            for raw in events[:500]:
                ev = _clean_event(raw)
                ev["node"] = node
                self.events.append(ev)
                n["events"] = n.get("events", 0) + 1
            accepted = self._community(node, reports, now)
            self._save("nodes.json", self.nodes)
            self._save("events.json", list(self.events))
        return {"policy_version": self.policy.get("version", 0), "community_accepted": accepted}

    def _community(self, node: str, reports: List[dict], now: float) -> int:
        window = self._report_counts.setdefault(node, deque())
        while window and window[0] < now - 3600:
            window.popleft()
        allowed = [ipaddress.ip_network(a) for a in self.policy.get("allow", [])]
        accepted = 0
        for r in reports[:500]:
            if len(window) >= self.max_reports_per_hour:
                break
            ip = _public_ip(str(r.get("ip", "")))
            if ip is None or int(r.get("score") or 0) < self.community_min_score:
                continue
            if r.get("sensor") not in STRONG_SENSORS:
                continue
            key = _community_key(ip, allowed)
            if key is None:
                continue
            self.reports.setdefault(key, {})[node] = now
            window.append(now)
            accepted += 1
        if accepted:
            self._expire_reports(now)
            if len(self.reports) > MAX_COMMUNITY_ENTRIES:  # the oldest reports go first
                newest = {k: max(v.values()) for k, v in self.reports.items()}
                for key in sorted(newest, key=newest.__getitem__)[:len(self.reports) - MAX_COMMUNITY_ENTRIES]:
                    del self.reports[key]
            self._save("community.json", self.reports)
        return accepted

    def _expire_reports(self, now: float) -> None:
        for ip in list(self.reports):
            fresh = {n: t for n, t in self.reports[ip].items() if t > now - self.community_ttl and n in self.nodes}
            if fresh:
                self.reports[ip] = fresh
            else:
                del self.reports[ip]

    def community_feed(self) -> List[str]:
        with self._lock:
            self._expire_reports(time.time())
            return sorted(ip for ip, nodes in self.reports.items() if len(nodes) >= self.community_min_reporters)

    def overview(self) -> dict:
        now = time.time()
        with self._lock:
            nodes = [{"node": k, "last_seen": v.get("last_seen"), "online": bool(v.get("last_seen")) and
                      now - v["last_seen"] < 300, "events": v.get("events", 0), **(v.get("status") or {})}
                     for k, v in sorted(self.nodes.items())]
            recent = [e for e in self.events if e.get("ts") and e["ts"] > now - 86400]
            attackers = Counter(e["src_ip"] for e in recent if e.get("direction", "in") == "in" and e.get("src_ip"))
            multi: Counter = Counter()
            seen: Dict[str, set] = {}
            for e in recent:
                seen.setdefault(str(e.get("src_ip") or ""), set()).add(e["node"])
            for ip, ns in seen.items():
                if ip and len(ns) > 1:
                    multi[ip] = len(ns)
        return {"nodes": nodes, "events_24h": len(recent), "top_attackers": attackers.most_common(15),
                "seen_by_several_nodes": multi.most_common(15), "policy": self.policy,
                "community_feed_size": len(self.community_feed()), "community_reporters": len(self.reports)}


def _page(ov: dict) -> str:
    def t(ts):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "never"

    e = html.escape
    rows = "".join(
        f"<tr><td>{e(n['node'])}</td><td class={'ok' if n['online'] else 'bad'}>{'online' if n['online'] else 'offline'}"
        f"</td><td>{e(str(n.get('version') or ''))}</td><td>{e(str(n.get('mode') or ''))}</td>"
        f"<td>{e(t(n['last_seen']))}</td><td>{e(str(n.get('events_24h') or 0))}</td><td>{e(str(n.get('bans') or 0))}</td></tr>"
        for n in ov["nodes"])
    attackers = "".join(f"<tr><td>{e(str(ip))}</td><td>{e(str(n))}</td></tr>" for ip, n in ov["top_attackers"])
    multi = "".join(f"<tr><td>{e(str(ip))}</td><td>{e(str(n))} nodes</td></tr>" for ip, n in ov["seen_by_several_nodes"])
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>port.authority hub</title><style>
body{{font:14px system-ui,sans-serif;margin:1.5rem;color:#1d2433;background:#f6f7f9}}h1{{font-size:1.3rem}}
section{{background:#fff;border:1px solid #e2e5ea;border-radius:8px;padding:1rem;margin:0 0 1rem}}
table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #eef0f3}}
.ok{{color:#1a7f37}}.bad{{color:#c62828}}.k{{display:inline-block;margin-right:2rem}}.k b{{font-size:1.4rem;display:block}}
</style></head><body><h1>port.authority hub</h1>
<section><span class=k><b>{len(ov['nodes'])}</b>nodes</span><span class=k><b>{e(str(ov['events_24h']))}</b>events (24h)</span>
<span class=k><b>{e(str(ov['community_feed_size']))}</b>community-listed IPs</span>
<span class=k><b>v{e(str(ov['policy'].get('version', 0)))}</b>policy ({len(ov['policy'].get('deny', []))} deny,
{len(ov['policy'].get('allow', []))} allow)</span></section>
<section><h2>Nodes</h2><table><tr><th>Node</th><th>State</th><th>Version</th><th>Mode</th><th>Last seen</th>
<th>Events 24h</th><th>Bans</th></tr>{rows}</table></section>
<section><h2>Top attackers (24h, all nodes)</h2><table>{attackers or '<tr><td>none</td></tr>'}</table></section>
<section><h2>Seen by several nodes</h2><table>{multi or '<tr><td>none</td></tr>'}</table></section>
<p style="color:#667">Read-only. Manage the hub with <code>port-authority hub …</code> on this machine.</p></body></html>"""


_LOGIN = """<!doctype html><html><head><meta charset="utf-8"><title>port.authority hub</title></head>
<body style="font:14px system-ui;margin:3rem"><form method=post action="/login"><h1>port.authority hub</h1>
<input type=password name=token placeholder="UI token" autofocus> <button>Sign in</button></form></body></html>"""


class HubServer:
    def __init__(self, state: HubState, listen: str, *, ui_token: Optional[str], tls_cert: str = "", tls_key: str = "",
                 community_public: bool = False) -> None:
        self.state = state
        host, _, port = listen.rpartition(":")
        self.addr = (host.strip("[]") or "0.0.0.0", int(port))  # noqa: S104 - nodes must reach the hub
        self.ui_token = ui_token
        self.tls = (tls_cert, tls_key) if tls_cert and tls_key else None
        self.community_public = community_public
        self.httpd: Optional[GuardedHTTPServer] = None

    def _handler(self):
        hub = self

        class Handler(BaseHTTPRequestHandler):
            server_version = f"port-authority-hub/{__version__}"
            sys_version = ""

            def log_message(self, fmt, *args) -> None:
                log.debug("hub %s %s", self.client_address[0], fmt % args)

            def _send(self, code: int, body: bytes, ctype: str = "application/json", extra: Optional[dict] = None):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                if ctype.startswith("text/html"):
                    self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                                                                "form-action 'self'")
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _json(self, code: int, obj) -> None:
                self._send(code, json.dumps(obj).encode())

            def _body(self) -> bytes:
                return read_body(self, MAX_BODY)  # BadRequest is a ValueError: answered with 400 below

            def _ui_ok(self) -> bool:
                if not hub.ui_token:
                    return False
                auth = self.headers.get("Authorization", "")
                cookie = self.headers.get("Cookie", "")
                supplied = auth[7:] if auth.startswith("Bearer ") else ""
                for part in cookie.split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "pa_hub":
                        supplied = v
                return bool(supplied) and hmac.compare_digest(_hash(supplied), _hash(hub.ui_token))

            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                try:
                    if path == "/healthz":
                        return self._json(200, {"ok": True})
                    if path == "/v1/community/feed":
                        if not hub.community_public:
                            hub.state.verify("GET", path, self.headers, b"")
                        return self._send(200, ("\n".join(hub.state.community_feed()) + "\n").encode(), "text/plain")
                    if path == "/v1/policy":
                        hub.state.verify("GET", path, self.headers, b"")
                        return self._json(200, hub.state.policy)
                    if path in ("/", "/api/overview"):
                        if not self._ui_ok():
                            if path == "/":
                                return self._send(200, _LOGIN.encode(), "text/html; charset=utf-8")
                            return self._json(401, {"error": "unauthorized"})
                        ov = hub.state.overview()
                        if path == "/":
                            return self._send(200, _page(ov).encode(), "text/html; charset=utf-8")
                        return self._json(200, ov)
                    self._json(404, {"error": "not found"})
                except PermissionError as exc:
                    self._json(403, {"error": str(exc)})

            def do_POST(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                try:
                    body = self._body()
                    if path == "/login":
                        token = (parse_qs(body.decode(errors="replace")).get("token") or [""])[0]
                        if hub.ui_token and hmac.compare_digest(_hash(token), _hash(hub.ui_token)):
                            cookie = f"pa_hub={token}; HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if hub.tls else "")
                            return self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie": cookie})
                        time.sleep(1)
                        return self._send(403, _LOGIN.encode(), "text/html; charset=utf-8")
                    if path == "/v1/enroll":
                        req = _json_object(body)
                        return self._json(200, hub.state.enroll(str(req.get("token", "")), str(req.get("node", ""))))
                    if path == "/v1/heartbeat":
                        node = hub.state.verify("POST", path, self.headers, body)
                        return self._json(200, hub.state.heartbeat(node, _json_object(body)))
                    self._json(404, {"error": "not found"})
                except PermissionError as exc:
                    log.warning("hub: rejected %s from %s: %s", path, self.client_address[0], exc)
                    self._json(403, {"error": str(exc)})
                except (ValueError, KeyError, TypeError, AttributeError) as exc:
                    self._json(400, {"error": str(exc)[:200]})

        return Handler

    def start(self, background: bool = True) -> None:
        self.httpd = GuardedHTTPServer(self.addr, self._handler(), tls=tls_context(*self.tls) if self.tls else None)
        log.info("hub listening on %s:%d (%s)", *self.addr, "TLS" if self.tls else "plain HTTP")
        if background:
            threading.Thread(target=self.httpd.serve_forever, daemon=True, name="pa-hub").start()
        else:
            self.httpd.serve_forever()

    @property
    def port(self) -> int:
        return self.httpd.server_address[1] if self.httpd else self.addr[1]

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()


# =========================================================================== node side
class HubClient:
    def __init__(self, cfg_getter: Callable, *, credentials: Callable[[], tuple], lists, store=None,
                 status_fn: Callable[[], dict] = dict, intel=None, opener=None) -> None:
        self._cfg = cfg_getter
        self.credentials = credentials  # () -> (node_name, key_hex) or (None, None)
        self.lists = lists
        self.store = store
        self.status_fn = status_fn
        self.intel = intel
        self.opener = opener
        self.last_event_id = 0
        self._primed = False
        self.policy_version = -1
        self.last_ok: Optional[float] = None
        self.error: Optional[str] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def cfg(self):
        return self._cfg()

    def _ctx(self) -> Optional[ssl.SSLContext]:
        if not self.cfg.url.startswith("https://"):
            return None
        return ssl.create_default_context(cafile=self.cfg.ca_file or None)

    def _request(self, method: str, path: str, obj=None, signed: bool = True, raw: bool = False):
        body = json.dumps(obj).encode() if obj is not None else b""
        headers = {"Content-Type": "application/json", "User-Agent": f"port-authority/{__version__}"}
        if signed:
            node, key = self.credentials()
            if not node or not key:
                raise PermissionError("not enrolled: run `port-authority hub enroll URL TOKEN`")
            ts, nonce = str(int(time.time())), secrets.token_hex(8)
            headers.update({"X-PA-Node": node, "X-PA-Timestamp": ts, "X-PA-Nonce": nonce,
                            "X-PA-Signature": sign(bytes.fromhex(key), method, path, f"{ts}.{nonce}", body)})
        req = urllib.request.Request(self.cfg.url.rstrip("/") + path, data=body if method == "POST" else None,  # noqa: S310
                                     headers=headers, method=method)
        opener = self.opener or (lambda r: urllib.request.urlopen(r, timeout=30, context=self._ctx()))  # noqa: S310
        try:
            with opener(req) as resp:
                data = resp.read(MAX_BODY)
        except urllib.error.HTTPError as exc:
            detail = exc.read(500).decode(errors="replace")
            raise ConnectionError(f"hub returned HTTP {exc.code}: {detail}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise ConnectionError(f"hub unreachable: {exc}") from None
        return data.decode() if raw else json.loads(data or b"{}")

    def enroll(self, url: str, token: str, node: str) -> dict:
        if not url.startswith(("https://", "http://")):
            raise ValueError("hub URL must be http(s)://")
        self.cfg.url = url
        return self._request("POST", "/v1/enroll", {"token": token, "node": node}, signed=False)

    # ------------------------------------------------------------------ periodic sync
    def _new_events(self) -> List[dict]:
        if self.store is None:
            return []
        rows = self.store.list_events(limit=500, min_score=self.cfg.report_min_score)
        rows = [r for r in rows if r["id"] > self.last_event_id]
        if rows:
            self.last_event_id = max(r["id"] for r in rows)
        out = []
        for r in reversed(rows):
            ev = {k: r.get(k) for k in ("ts", "sensor", "src_ip", "dst_port", "score", "action", "reasons", "direction")}
            if self.cfg.send_excerpts:
                ev["excerpt"] = (r.get("excerpt") or "")[:500]
            out.append(ev)
        return out

    def _reports(self, events: List[dict]) -> List[dict]:
        if not self.cfg.community_share:
            return []
        seen, out = set(), []
        for e in events:
            ip = e.get("src_ip")
            if e.get("direction", "in") == "in" and ip and ip not in seen and int(e.get("score") or 0) >= 90 \
                    and not self.lists.is_allowed(ip) and _public_ip(ip):
                seen.add(ip)
                out.append({"ip": ip, "score": e["score"], "sensor": e["sensor"]})
        return out

    def sync_once(self) -> dict:
        if self.store is not None and not self._primed:
            latest = self.store.list_events(limit=1)
            self.last_event_id = latest[0]["id"] if latest else 0  # don't upload history on first start
            self._primed = True
        events = self._new_events()
        res = self._request("POST", "/v1/heartbeat", {"status": self.status_fn(), "events": events,
                                                       "reports": self._reports(events)})
        if res.get("policy_version") != self.policy_version:
            self.apply_policy(self._request("GET", "/v1/policy"))
        if self.cfg.community_feed and self.intel is not None:
            feed = self._request("GET", "/v1/community/feed", raw=True)
            self.intel.set_external("hub-community", [x.strip() for x in feed.splitlines() if x.strip()], "in")
        self.last_ok = time.time()
        self.error = None
        return res

    def apply_policy(self, policy: dict) -> dict:
        changes = {"added": 0, "removed": 0}
        for kind in ("deny", "allow"):
            want = set(policy.get(kind, []))
            have = {e.network for e in self.lists.entries(kind) if getattr(e, "source", "") == "hub"}
            for net in want - have:
                if kind == "deny" and self.lists.is_allowed(net.split("/")[0]):
                    continue  # the node's own allow list wins
                try:
                    self.lists.add(kind, net, comment=f"hub policy v{policy.get('version')}", added_by="hub",
                                   source="hub", force=True)
                    changes["added"] += 1
                except ValueError as exc:
                    log.warning("hub policy entry %s %s not applied: %s", kind, net, exc)
            for net in have - want:
                try:
                    self.lists.remove(kind, net)
                    changes["removed"] += 1
                except (KeyError, ValueError):
                    pass
        self.policy_version = policy.get("version", 0)
        return changes

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.sync_once()
            except (ConnectionError, PermissionError, ValueError) as exc:
                self.error = str(exc)
                log.warning("hub sync failed: %s", exc)
            self._stop.wait(self.cfg.heartbeat)

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="pa-hub-client")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        node, key = self.credentials()
        return {"enabled": self.cfg.enabled, "url": self.cfg.url, "node": node, "enrolled": bool(key),
                "last_ok": self.last_ok, "error": self.error, "policy_version": self.policy_version,
                "community_share": self.cfg.community_share, "community_feed": self.cfg.community_feed}
