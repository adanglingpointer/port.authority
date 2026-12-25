"""Behavioral detection (tier 2b): port scans, connection floods, HTTP error storms, payload anomalies.

This is the part of the engine that can notice *novel* attacks: it has no signatures, it only
knows what "normal" looks like (per source and per destination port) and flags deviations.
Anomaly scores are deliberately kept below the block threshold so they route to review
(LLM or human) rather than blocking on their own.
"""
from __future__ import annotations

import math
import re
from urllib.parse import unquote
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional, Tuple

from ..config import BehaviorConfig
from .normalize import is_probably_binary, is_tls_client_hello, shannon_entropy

# Ports where a binary payload is unusual (plaintext protocols)
TEXT_PORTS = {21, 23, 25, 80, 110, 143, 587, 6379, 8000, 8008, 8080, 8888, 11211}
# Plaintext protocols that switch to TLS in-band (STARTTLS, STLS, AUTH TLS). After the switch every payload on the
# connection is encrypted: a mail server receiving STARTTLS mail saw each TLS record flagged as "binary payload".
STARTTLS_PORTS = {21, 25, 110, 143, 587}
H2C_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_STARTTLS_CMD = re.compile(rb"^(?:[a-z0-9]{1,10} )?(?:starttls|stls|auth tls)\s*$", re.I)


def is_tls_record(payload: bytes) -> bool:
    """A TLS record header: content type 20-23 (change cipher spec, alert, handshake, application data), version
    3.0-3.4 and a plausible length."""
    return (len(payload) >= 5 and payload[0] in (20, 21, 22, 23) and payload[1] == 3 and payload[2] <= 4
            and 0 < (payload[3] << 8 | payload[4]) <= 18432)

def is_ssh_binary_packet(payload: bytes) -> bool:
    """An SSH binary packet carrying KEXINIT (RFC 4253 7.1): packet length, padding length, message 20, a 16-byte
    cookie, then name-lists ("curve25519-sha256,..."). The name-lists are plain text, so without this the packet
    reads as text and gets scored by the payload model (0.41-0.42 on the live decoy, 23 Dec 2026)."""
    n = len(payload)
    return (n >= 26 and payload[5] == 20 and 4 <= payload[4] <= 255
            and int.from_bytes(payload[:4], "big") == n - 4 and payload[22:24] == b"\0\0")


# Inside a TLS ClientHello: the x25519 key_share entry (group 0x001d, 32-byte key) and psk_key_exchange_modes
# (0x002d, one mode, psk_dhe_ke). Post-quantum key shares make ClientHellos larger than one TCP segment, so a
# scanner speaking TLS to port 80 shows up as the first segment (a TLS record) plus continuation segments that start
# mid-message. Six of the "unidentified binary" events on the decoys, 23 Dec 2026, were such continuations.
_TLS_HELLO_MARKERS = (b"\x00\x1d\x00\x20", b"\x00\x2d\x00\x02\x01\x01")


Result = Tuple[int, List[str]]

# What a binary payload on a plaintext port is. Most are scanners that send one protocol's opening message to every
# port (DNS, RDP or SMB to port 80, a TLS record to port 25): noise, not an attack on the service. A few are malware
# speaking its own protocol. Live decoy, 23 Dec 2026: all 14 "binary payload" events were one of those or random
# bytes, and every one scored the same 45.
PROTOCOL_CONFUSION_SCORE = 30
UNIDENTIFIED_BINARY_SCORE = 40
MALWARE_PROTOCOL_SCORE = 70
_ZLIB = (b"x\x9c", b"x\x01", b"x\xda", b"x^")


def _u16(p: bytes, i: int) -> int:
    return p[i] << 8 | p[i + 1]


def identify_protocol(p: bytes) -> Optional[Tuple[str, bool]]:
    """(name, malicious) for the opening message of a known binary protocol, or None."""
    n = len(p)
    if n < 2:
        return None
    # Gh0st RAT and its forks: 5-byte magic ("Gh0st", "LURK0", ...), total length and plain length (little-endian),
    # then a zlib stream.
    if p.startswith(b"Gh0st") or (n >= 15 and p[13:15] in _ZLIB and p[:5].isalnum()
                                   and int.from_bytes(p[5:9], "little") in range(n - 8, n + 1)):
        return f"Gh0st RAT handshake (magic {p[:5].decode('ascii', 'replace')})", True
    if p.startswith(b"\xac\xed\x00\x05"):
        return "Java serialized object (deserialization exploit)", True
    if is_tls_record(p) or (n >= 5 and p[0] & 0x80 and p[2] == 1 and p[3] in (2, 3)):
        return "TLS record", False
    if not p.strip(b"\x00"):
        return "null-byte probe", False
    if any(m in p[:4096] for m in _TLS_HELLO_MARKERS):
        return "TLS ClientHello (continued segment)", False
    if is_ssh_binary_packet(p):
        return "SSH key exchange", False
    if n >= 14 and _u16(p, 0) == n - 2 and not p[4] & 0x80 and _u16(p, 6) in (1, 2) and p[10:12] == b"\0\0":
        return "DNS query over TCP", False
    if n >= 17 and not p[2] & 0x80 and _u16(p, 4) in (1, 2) and p[6:10] == b"\0\0\0\0" and 0 < p[12] < 64:
        return "DNS query", False
    if n >= 11 and p[0] == 3 and p[1] == 0 and _u16(p, 2) == n and p[5] in (0xE0, 0xF0):
        return "RDP connection request", False
    if n >= 8 and p[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "SMB negotiate", False
    if p[0] == 0x81 and n >= 4 and _u16(p, 2) == n - 4:
        return "NetBIOS session request", False
    if n >= 8 and p[0] == 0x12 and p[1] == 1 and _u16(p, 2) == n:
        return "MSSQL (TDS) pre-login", False
    if n >= 8 and int.from_bytes(p[:4], "big") == n and p[4:8] in (b"\0\x03\0\0", b"\x04\xd2\x16\x2f", b"\x04\xd2\x16\x30"):
        return "PostgreSQL startup", False
    if n >= 16 and int.from_bytes(p[:4], "little") == n and int.from_bytes(p[12:16], "little") in (2004, 2013):
        return "MongoDB query", False
    if n >= 7 and p[0] == 0x30 and p[1] == n - 2 and p[2] == 2:
        return "LDAP/SNMP (BER) request", False
    if p[0] == 5 and 1 <= p[1] <= 10 and n == 2 + p[1]:
        return "SOCKS5 greeting", False
    if p[0] == 4 and p[1] in (1, 2) and n >= 9 and p[-1] == 0:
        return "SOCKS4 request", False
    if p[0] == 0x10 and b"MQ" in p[2:10]:
        return "MQTT connect", False
    if p.startswith(b"JRMI"):
        return "Java RMI handshake", False
    if p[0] == 0xFF and p[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return "Telnet negotiation", False
    if n >= 12 and p[:2] in (b"l\0", b"B\0") and p[2:4] in (b"\x0b\0", b"\0\x0b"):
        return "X11 connection setup", False
    if n >= 20 and p[4:8] == b"\x21\x12\xa4\x42":
        return "STUN binding request", False
    if n >= 4 and p[0] in (0x17, 0x16, 0x1F) and p[3] == 0x2A:
        return "NTP mode-7 (monlist) query", False
    return None

# Files that hold secrets or configuration. Real visitors and front-ends fetch one or two of these at most; a
# harvester asks for a dozen in a second (.env, then config.json, firebase-config.json, env.json, ...).
SECRET_PATH = re.compile(
    r"/(?:\.git|\.svn|\.hg|\.aws|\.ssh|\.docker|\.vite|@fs|\.claude|\.cursor|\.continue|\.codeium|\.windsurf|\.amazonq)/"
    r"|/(?:\.?mcp(?:_config)?\.json|claude_desktop_config\.json)(?=$|[?#;&\s])"
    r"|/(?:\.env(?:[._-][\w.-]*)?|\.docker[\w.-]*|\.npmrc|\.pypirc|\.netrc|\.htpasswd"
    r"|\.ds_store|\.bash_history|\.vscode/sftp\.json|sftp-config\.json|wp-config\.php[\w.~-]*"
    r"|[\w-]*config(?:uration)?\.(?:json|js|ya?ml|php|ini|bak|old|txt)|env\.(?:json|js)|appsettings[\w.-]*\.json"
    r"|secrets?\.(?:json|ya?ml|txt|env)|credentials(?:\.json)?|settings\.py|database\.yml|docker-compose[\w.-]*\.ya?ml"
    r"|(?:php)?info\.php|phpinfo|actuator/(?:env|heapdump|configprops)|server-status|id_[rd]sa|id_ed25519"
    r"|[\w-]*(?:backup|dump)\.(?:sql|zip|tar\.gz|tgz)|web\.config|@vite/env)(?=$|[?#;&\s])",
    re.I)
_REQUEST_TARGET = re.compile(r"^[A-Z]{3,10} (\S+) HTTP/")


def request_target(text: str) -> Optional[str]:
    m = _REQUEST_TARGET.match(text or "")
    return m.group(1) if m else None


@dataclass
class _Source:
    ports: Deque[Tuple[float, int]] = field(default_factory=deque)
    conns: Deque[float] = field(default_factory=deque)
    sweeps: Deque[float] = field(default_factory=deque)  # new connections made while sweeping many ports
    http_errors: Deque[float] = field(default_factory=deque)
    secret_probes: Deque[Tuple[float, str]] = field(default_factory=deque)
    # requests that matched a signature: (time, path, User-Agent)
    exploit_probes: Deque[Tuple[float, str, str]] = field(default_factory=deque)
    flood_reported: float = 0.0  # when this source's connection flood was last reported


@dataclass
class _PortBaseline:
    n: int = 0
    mean: float = 0.0
    var: float = 0.0

    def update(self, x: float, alpha: float = 0.02) -> None:
        if self.n == 0:
            self.mean = x
        else:
            delta = x - self.mean
            self.mean += alpha * delta
            self.var = (1 - alpha) * (self.var + alpha * delta * delta)
        self.n += 1

    def zscore(self, x: float) -> float:
        std = math.sqrt(self.var) if self.var > 0 else 0.0
        return abs(x - self.mean) / std if std > 1e-6 else 0.0


def _trim(dq: deque, cutoff: float, key=lambda item: item) -> None:
    while dq and key(dq[0]) < cutoff:
        dq.popleft()


class BehaviorTracker:
    WARMUP = 200  # samples per port before payload-size anomalies are scored
    FLOOD_REPORT_INTERVAL = 60.0  # seconds between two "connection flood" reports for one source

    def __init__(self, cfg: BehaviorConfig) -> None:
        self.cfg = cfg
        self._lock = threading.Lock()
        self._sources: OrderedDict[str, _Source] = OrderedDict()
        self._ports: Dict[int, _PortBaseline] = {}
        self._tls_flows: OrderedDict[tuple, bool] = OrderedDict()  # connections that switched to TLS (STARTTLS)
        # What counts as one source. The pipeline sets this to ListManager.source_key, so that an IPv6
        # customer spreading a scan over the addresses of their /64 is still one scanner.
        self.group: Callable[[str], str] = lambda ip: ip

    def _source(self, ip: str) -> _Source:
        ip = self.group(ip)
        src = self._sources.get(ip)
        if src is None:
            src = _Source()
            self._sources[ip] = src
            if len(self._sources) > self.cfg.max_tracked_sources:
                self._sources.popitem(last=False)
        else:
            self._sources.move_to_end(ip)
        return src

    def observe_connection(self, ip: str, dst_port: int, is_new: bool, now: Optional[float] = None) -> Result:
        if not self.cfg.enabled:
            return 0, []
        now = now or time.time()
        score, reasons = 0, []
        with self._lock:
            src = self._source(ip)
            if is_new:
                src.conns.append(now)
                src.ports.append((now, dst_port))
            _trim(src.ports, now - self.cfg.portscan_window, key=lambda t: t[0])
            _trim(src.conns, now - self.cfg.conn_rate_window)
            distinct = len({p for _, p in src.ports})
            conn_count = len(src.conns)
            limit = self.cfg.portscan_ports
            possible = max(3, int(limit * 0.6))
            if is_new and distinct >= possible:
                src.sweeps.append(now)
            _trim(src.sweeps, now - self.cfg.portscan_sweep_window)
            sweeps = len(src.sweeps)
        if distinct >= limit:
            score, reasons = 85, [f"port scan: {distinct} ports in {self.cfg.portscan_window}s"]
        elif distinct >= possible:
            score, reasons = 50, [f"possible port scan: {distinct} ports in {self.cfg.portscan_window}s"]
        sweep_limit = self.cfg.portscan_sweep_conns
        if sweep_limit and sweeps >= sweep_limit and distinct >= possible:
            score = max(score, self.cfg.portscan_sweep_score)
            reasons.append(f"port sweep: {sweeps} connections across {distinct}+ ports, over and over, in "
                           f"{self.cfg.portscan_sweep_window}s")
        if conn_count >= self.cfg.conn_rate_limit:
            # Reported once per source per FLOOD_REPORT_INTERVAL, not for every connection past the limit: one
            # source opening 306 connections to :8443 in 10s logged 29 identical events in the same second
            # (live decoy, 25 Dec 2026). A flood still scores below the block threshold, so nothing is lost.
            with self._lock:
                due = now - src.flood_reported >= max(self.FLOOD_REPORT_INTERVAL, self.cfg.conn_rate_window)
                if due:
                    src.flood_reported = now
            if due:
                score = max(score, 80)
                reasons.append(f"connection flood: {conn_count} new connections in {self.cfg.conn_rate_window}s")
        return score, reasons

    def observe_http(self, ip: str, status: Optional[int], now: Optional[float] = None) -> Result:
        if not self.cfg.enabled or status is None:
            return 0, []
        now = now or time.time()
        with self._lock:
            src = self._source(ip)
            if 400 <= status < 500:
                src.http_errors.append(now)
            _trim(src.http_errors, now - self.cfg.http_error_window)
            errors = len(src.http_errors)
        if errors >= self.cfg.http_error_limit:
            return 70, [f"HTTP error storm: {errors} 4xx responses in {self.cfg.http_error_window}s (content discovery?)"]
        return 0, []

    def secret_probe(self, ip: str, target: Optional[str], now: Optional[float] = None) -> Result:
        """Count the different secret/config files one source asks for; *secret_probe_limit* of them in the window
        is harvesting. *target* is the request target (path and query)."""
        limit = self.cfg.secret_probe_limit
        if not self.cfg.enabled or not limit or not target:
            return 0, []
        path = target.split("?", 1)[0].split("#", 1)[0]
        if "%" in path:
            # /%2eenv, /config%2ejs: harvesters encode the dots to slip past exact-path filters (live, 23 Dec 2026)
            path = unquote(unquote(path))
        if not SECRET_PATH.search(path):
            return 0, []
        now = now or time.time()
        with self._lock:
            src = self._source(ip)
            src.secret_probes.append((now, path.lower()[:200]))
            _trim(src.secret_probes, now - self.cfg.secret_probe_window, key=lambda t: t[0])
            while len(src.secret_probes) > 4 * limit + 20:
                src.secret_probes.popleft()
            distinct = sorted({p for _, p in src.secret_probes})
        if len(distinct) >= limit:
            shown = ", ".join(distinct[:4]) + (", ..." if len(distinct) > 4 else "")
            return self.cfg.secret_probe_score, [
                f"secret-file harvesting: {len(distinct)} different secret/config files in "
                f"{self.cfg.secret_probe_window}s ({shown})"]
        return 0, []

    def exploit_probe(self, ip: str, target: Optional[str], user_agent: str = "",
                      now: Optional[float] = None) -> Result:
        """Count the different paths of one source's requests that matched a signature. Each probe alone scores in
        the review band (a sensitive file, a webshell name, an appliance exploit path: 65-85), so a scanner that
        tries a dozen of them is never banned for any one. *exploit_probe_limit* different paths in the window is
        a scanner. A source that also changes its User-Agent from request to request (Googlebot, then Firefox,
        then ChatGPT-User: live decoy, 25 Dec 2026) is a bot hiding what it is, and the limit drops to
        *exploit_probe_ua_limit*."""
        limit = self.cfg.exploit_probe_limit
        if not self.cfg.enabled or not limit or not target:
            return 0, []
        path = target.split("?", 1)[0].split("#", 1)[0]
        if "%" in path:
            path = unquote(unquote(path))
        now = now or time.time()
        with self._lock:
            src = self._source(ip)
            src.exploit_probes.append((now, path.lower()[:200], (user_agent or "").strip().lower()[:200]))
            _trim(src.exploit_probes, now - self.cfg.exploit_probe_window, key=lambda t: t[0])
            while len(src.exploit_probes) > 4 * limit + 20:
                src.exploit_probes.popleft()
            paths = sorted({p for _, p, _ in src.exploit_probes})
            agents = {a for _, _, a in src.exploit_probes if a}
        rotating = self.cfg.exploit_probe_ua_limit and len(agents) >= self.cfg.exploit_probe_ua_limit
        needed = min(limit, self.cfg.exploit_probe_ua_limit) if rotating else limit
        if len(paths) < needed:
            return 0, []
        shown = ", ".join(paths[:4]) + (", ..." if len(paths) > 4 else "")
        why = (f"exploit scanning: {len(paths)} different attack paths in {self.cfg.exploit_probe_window}s ({shown})")
        if rotating:
            why += f", with {len(agents)} different User-Agents"
        return self.cfg.exploit_probe_score, [why]

    def _tls_flow(self, flow: Optional[tuple], dst_port: int, payload: bytes, hello: bool) -> bool:
        """True when this payload belongs to a connection that has switched to TLS in-band."""
        if flow is None or dst_port not in STARTTLS_PORTS:
            return dst_port in STARTTLS_PORTS and is_tls_record(payload)
        with self._lock:
            known = flow in self._tls_flows
            if hello or _STARTTLS_CMD.match(payload.strip()[:40]) or (not known and is_tls_record(payload)):
                self._tls_flows[flow] = True
                self._tls_flows.move_to_end(flow)
                while len(self._tls_flows) > 20_000:
                    self._tls_flows.popitem(last=False)
                return True
            return known

    def _h2c_flow(self, flow: Optional[tuple], payload: bytes) -> bool:
        """HTTP/2 with prior knowledge (h2c) opens with the client preface; every later payload is binary frames."""
        if payload.startswith(H2C_PREFACE):
            if flow is not None:
                with self._lock:
                    self._tls_flows[flow] = True
                    while len(self._tls_flows) > 20_000:
                        self._tls_flows.popitem(last=False)
            return True
        if flow is None:
            return False
        with self._lock:
            return flow in self._tls_flows

    def payload_anomaly(self, dst_port: int, payload: bytes, flow: Optional[tuple] = None) -> Result:
        """*flow* is (source address, source port, destination port), to follow STARTTLS connections."""
        if not self.cfg.enabled or not self.cfg.payload_anomaly or not payload:
            return 0, []
        score, reasons = 0, []
        tls = is_tls_client_hello(payload)
        if tls and flow is not None and dst_port in TEXT_PORTS:
            # TLS to a plaintext port: the ClientHello itself is not an anomaly, and neither are the rest of its
            # segments (post-quantum key shares split it across packets) or the encrypted records that follow
            with self._lock:
                self._tls_flows[flow] = True
                while len(self._tls_flows) > 20_000:
                    self._tls_flows.popitem(last=False)
        if dst_port in STARTTLS_PORTS and self._tls_flow(flow, dst_port, payload, tls):
            tls = True
        elif dst_port in TEXT_PORTS and self._h2c_flow(flow, payload):
            tls = True  # HTTP/2 over cleartext: binary frames are the protocol, not an anomaly
        if dst_port in TEXT_PORTS and not tls and is_probably_binary(payload):
            known = identify_protocol(payload)
            if known and known[1]:
                score = MALWARE_PROTOCOL_SCORE
                reasons.append(f"malware protocol: {known[0]} sent to port {dst_port}")
            elif known:
                score = PROTOCOL_CONFUSION_SCORE
                reasons.append(f"protocol-confusion scan: {known[0]} sent to plaintext port {dst_port}")
                if known[0].startswith("TLS") and flow is not None:
                    # the rest of this connection is TLS too (handshake tail, encrypted records): report it once
                    with self._lock:
                        self._tls_flows[flow] = True
                        while len(self._tls_flows) > 20_000:
                            self._tls_flows.popitem(last=False)
            else:
                entropy = shannon_entropy(payload[:2048])
                score = UNIDENTIFIED_BINARY_SCORE
                reasons.append(f"binary payload on plaintext port {dst_port} (unidentified, entropy {entropy:.1f} bits/byte)")
        size = math.log1p(len(payload))
        with self._lock:
            base = self._ports.setdefault(dst_port, _PortBaseline())
            z = base.zscore(size) if base.n >= self.WARMUP else 0.0
            base.update(size)
        if z >= 6:
            score = max(score, 40)
            reasons.append(f"unusual payload size for port {dst_port} ({len(payload)} bytes, z={z:.1f})")
        return score, reasons

    def tracked_sources(self) -> int:
        with self._lock:
            return len(self._sources)
