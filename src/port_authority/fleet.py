"""Fleet mode: share bans between servers.

When one node bans an attacker, every peer bans it too, before the attacker gets to them.

Protocol (HTTP or HTTPS, JSON):

    POST /fleet/v1/bans   {"node": "web-1", "bans": [{"ip", "ttl", "reason", "score"}]}
    GET  /fleet/v1/bans   -> {"node": "web-2", "bans": [...]}   (this node's own active bans; startup sync)

Every request carries ``X-PA-Node``, ``X-PA-Timestamp`` and ``X-PA-Signature`` =
HMAC-SHA256(fleet key, "METHOD\\nPATH\\nTIMESTAMP\\nsha256(body)"). Requests older than 5 minutes
or replayed signatures are rejected, as are clients outside ``fleet.allowed_sources``.

Safety:

* peer bans still go through the receiving node's own allow list and ``never_ban``;
* they are capped at ``max_ban_duration`` and ``max_bans_per_minute`` per peer;
* they are never re-broadcast (no loops) and never escalate to permanent denies;
* the key never leaves the secrets file. Generate one with ``port-authority fleet set-key --generate``
  and store the same key on every node.

Use TLS (``tls_cert``/``tls_key`` + ``ca_file``) or a private network (WireGuard, VPC) between nodes.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import queue
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler

from .httpserver import BadRequest, GuardedHTTPServer, read_body, tls_context
from typing import Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from . import __version__
from .config import FleetConfig
from .lists import Ban, ListManager

log = logging.getLogger(__name__)

PATH = "/fleet/v1/bans"
MAX_SKEW = 300
MAX_BODY = 1_000_000


def sign(key: bytes, method: str, path: str, ts: str, body: bytes) -> str:
    msg = f"{method}\n{path}\n{ts}\n{hashlib.sha256(body).hexdigest()}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


class FleetNode:
    def __init__(self, cfg: FleetConfig, key_getter: Callable[[], Optional[str]], lists: ListManager, bus=None,
                 *, urlopen: Callable = urllib.request.urlopen) -> None:
        self.cfg = cfg
        self.key_getter = key_getter
        self.lists = lists
        self.bus = bus
        self.urlopen = urlopen
        self._allowed = [ipaddress.ip_network(n) for n in cfg.allowed_sources]
        self._seen_sigs: Dict[str, float] = {}
        self._peer_rate: Dict[str, Deque[float]] = {}
        self._out: queue.Queue[Optional[dict]] = queue.Queue(maxsize=5000)
        self._lock = threading.Lock()
        self.httpd: Optional[GuardedHTTPServer] = None
        self._threads: List[threading.Thread] = []
        self._stop = threading.Event()
        self.peer_state: Dict[str, dict] = {p: {"last_ok": None, "last_error": None, "sent": 0} for p in cfg.peers}
        self.stats = {"received": 0, "applied": 0, "rejected": 0, "sent": 0, "send_errors": 0}

    # ------------------------------------------------------------------ key
    def _key(self) -> bytes:
        key = self.key_getter()
        if not key or len(key) < 32:
            raise PermissionError("fleet key missing or too short; run: sudo port-authority fleet set-key --generate")
        return key.encode()

    # ------------------------------------------------------------------ verification (server side)
    def verify(self, client_ip: str, method: str, path: str, headers: Dict[str, str], body: bytes) -> Tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(client_ip.split("%")[0])
            if getattr(addr, "ipv4_mapped", None):
                addr = addr.ipv4_mapped  # type: ignore[union-attr,assignment]
        except ValueError:
            return False, "bad client address"
        if not any(addr in n for n in self._allowed if n.version == addr.version):
            return False, f"{addr} not in fleet.allowed_sources"
        ts = headers.get("x-pa-timestamp", "")
        sig = headers.get("x-pa-signature", "")
        try:
            if abs(time.time() - int(ts)) > MAX_SKEW:
                return False, "stale or future timestamp (check clocks / NTP)"
        except ValueError:
            return False, "missing timestamp"
        try:
            expected = sign(self._key(), method, path, ts, body)
        except PermissionError as exc:
            return False, str(exc)
        if not hmac.compare_digest(expected, sig):
            return False, "bad signature (different fleet keys?)"
        now = time.time()
        with self._lock:
            if sig in self._seen_sigs:
                return False, "replayed request"
            self._seen_sigs[sig] = now
            if len(self._seen_sigs) > 50_000:
                self._seen_sigs = {s: t for s, t in self._seen_sigs.items() if now - t < MAX_SKEW * 2}
        return True, ""

    def _peer_allowed(self, node: str) -> bool:
        now = time.time()
        with self._lock:
            dq = self._peer_rate.setdefault(node, deque())
            while dq and dq[0] < now - 60:
                dq.popleft()
            if len(dq) >= self.cfg.max_bans_per_minute:
                return False
            dq.append(now)
            return True

    def apply_remote(self, node: str, bans: List[dict]) -> int:
        if not self.cfg.accept_bans or node == self.cfg.node_name:
            return 0
        applied = 0
        for b in bans[:1000]:
            self.stats["received"] += 1
            try:
                ip = str(ipaddress.ip_address(str(b["ip"])))
                ttl = max(60, min(int(b.get("ttl", 3600)), self.cfg.max_ban_duration))
                score = max(0, min(int(b.get("score", 0) or 0), 100))
            except (KeyError, ValueError, TypeError, OverflowError, AttributeError):
                self.stats["rejected"] += 1
                continue
            if not self._peer_allowed(node):
                self.stats["rejected"] += 1
                continue
            ban = self.lists.ban(ip, ttl=ttl, reason=f"fleet:{node}: {str(b.get('reason', ''))[:150]}",
                                 added_by=f"fleet:{node}", score=score)
            if ban is not None:
                applied += 1
        self.stats["applied"] += applied
        return applied

    @staticmethod
    def _shared(b: Ban) -> dict:
        """A ban as it goes to the other nodes. For a ban on an IPv6 prefix that is the address that was seen
        misbehaving, not the prefix's first address: every node then covers it the way its own
        ``firewall.ipv6_ban_prefix`` says (a node that bans single addresses would otherwise ban
        "2001:db8:1:2::", which is nobody)."""
        return {"ip": getattr(b, "seen", "") or b.ip, "prefix": getattr(b, "prefix", 0), "ttl": b.remaining(),
                "reason": b.reason.split(" (seen from ")[0], "score": b.score}

    def local_bans(self) -> List[dict]:
        return [self._shared(b) for b in self.lists.bans() if not b.added_by.startswith("fleet:") and b.remaining() > 60]

    # ------------------------------------------------------------------ server
    def start_server(self) -> None:
        outer = self
        host, _, port = self.cfg.listen.rpartition(":")
        host = host.strip("[]")

        class Handler(BaseHTTPRequestHandler):
            server_version = "port.authority-fleet"
            sys_version = ""

            def log_message(self, *args) -> None:
                pass

            def _reply(self, code: int, obj: dict) -> None:
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _check(self, body: bytes) -> bool:
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                ok, why = outer.verify(self.client_address[0], self.command, urlparse(self.path).path, hdrs, body)
                if not ok:
                    outer.stats["rejected"] += 1
                    log.warning("fleet request from %s rejected: %s", self.client_address[0], why)
                    self._reply(403, {"ok": False, "error": why})
                return ok

            def do_GET(self) -> None:  # noqa: N802
                if urlparse(self.path).path != PATH:
                    self._reply(404, {"ok": False})
                    return
                if self._check(b""):
                    self._reply(200, {"ok": True, "node": outer.cfg.node_name, "bans": outer.local_bans()})

            def do_POST(self) -> None:  # noqa: N802
                if urlparse(self.path).path != PATH:
                    self._reply(404, {"ok": False})
                    return
                try:
                    body = read_body(self, MAX_BODY)
                except BadRequest as exc:
                    self._reply(exc.status, {"ok": False, "error": str(exc)})
                    return
                if not self._check(body):
                    return
                try:
                    data = json.loads(body)
                    node, bans = str(data["node"])[:64], list(data["bans"])
                except (ValueError, KeyError, TypeError):
                    self._reply(400, {"ok": False, "error": "bad payload"})
                    return
                self._reply(200, {"ok": True, "applied": outer.apply_remote(node, bans)})

        tls = tls_context(self.cfg.tls_cert, self.cfg.tls_key) if self.cfg.tls_cert else None
        self.httpd = GuardedHTTPServer((host, int(port)), Handler, tls=tls)
        t = threading.Thread(target=self.httpd.serve_forever, name="fleet-server", daemon=True)
        t.start()
        self._threads.append(t)
        log.info("fleet listening on %s as node %s", self.cfg.listen, self.cfg.node_name)

    @property
    def port(self) -> int:
        return self.httpd.server_address[1] if self.httpd else 0

    # ------------------------------------------------------------------ client
    def _request(self, peer: str, method: str, body: bytes = b"") -> dict:
        url = peer.rstrip("/") + PATH
        ts = str(int(time.time()))
        headers = {"Content-Type": "application/json", "User-Agent": f"port-authority/{__version__}",
                   "X-PA-Node": self.cfg.node_name, "X-PA-Timestamp": ts,
                   "X-PA-Signature": sign(self._key(), method, PATH, ts, body)}
        req = urllib.request.Request(url, data=body if method == "POST" else None, method=method,  # noqa: S310
                                     headers=headers)
        ctx = None
        if url.startswith("https://"):
            ctx = ssl.create_default_context(cafile=self.cfg.ca_file or None)
        try:
            with self.urlopen(req, timeout=10, context=ctx) as resp:
                return json.loads(resp.read(MAX_BODY))
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode("utf-8", "replace")
            raise ConnectionError(f"HTTP {exc.code}: {detail}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ConnectionError(str(exc)) from None

    def on_list_change(self, event: str, kind: str, obj: object) -> None:
        if (event == "ban" and isinstance(obj, Ban) and self.cfg.share_bans
                and not obj.added_by.startswith("fleet:")):
            try:
                self._out.put_nowait(self._shared(obj))
            except queue.Full:
                pass

    def push(self, bans: List[dict]) -> Dict[str, str]:
        body = json.dumps({"node": self.cfg.node_name, "bans": bans}).encode()
        results = {}
        for peer in self.cfg.peers:
            st = self.peer_state.setdefault(peer, {"last_ok": None, "last_error": None, "sent": 0})
            try:
                self._request(peer, "POST", body)
                st["last_ok"], st["last_error"] = time.time(), None
                st["sent"] += len(bans)
                self.stats["sent"] += len(bans)
                results[peer] = "ok"
            except (ConnectionError, PermissionError) as exc:
                st["last_error"] = str(exc)
                self.stats["send_errors"] += 1
                results[peer] = f"error: {exc}"
                if self.bus is not None:
                    self.bus.publish("alert", {"kind": "fleet_error", "title": f"fleet peer {peer} unreachable",
                                               "body": str(exc), "score": 0, "ip": None})
        return results

    def sync(self) -> Dict[str, str]:
        """Pull active bans from every peer."""
        results = {}
        for peer in self.cfg.peers:
            st = self.peer_state.setdefault(peer, {"last_ok": None, "last_error": None, "sent": 0})
            try:
                data = self._request(peer, "GET")
                n = self.apply_remote(str(data.get("node", peer))[:64], list(data.get("bans", [])))
                st["last_ok"], st["last_error"] = time.time(), None
                results[peer] = f"{n} bans applied"
            except (ConnectionError, PermissionError) as exc:
                st["last_error"] = str(exc)
                results[peer] = f"error: {exc}"
        return results

    def _sender(self) -> None:
        while not self._stop.is_set():
            try:
                first = self._out.get(timeout=1)
            except queue.Empty:
                continue
            if first is None:
                return
            batch = [first]
            while len(batch) < 200:  # coalesce bursts
                try:
                    item = self._out.get_nowait()
                except queue.Empty:
                    break
                if item is None:
                    return
                batch.append(item)
            self.push(batch)

    def _syncer(self) -> None:
        while not self._stop.is_set():
            try:
                self.sync()
            except Exception:
                log.exception("fleet sync failed")
            self._stop.wait(self.cfg.sync_interval)

    def start(self) -> None:
        self.start_server()
        for target, name in ((self._sender, "fleet-send"), (self._syncer, "fleet-sync")):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        try:
            self._out.put_nowait(None)
        except queue.Full:
            pass
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()

    def status(self) -> dict:
        return {"enabled": True, "node": self.cfg.node_name, "listen": self.cfg.listen,
                "peers": [{"url": p, **s} for p, s in self.peer_state.items()], **self.stats}
