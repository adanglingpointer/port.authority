"""Web server log sensor (nginx / Apache).

Packet inspection cannot see inside HTTPS. Your web server, however, has already decrypted
every request and written it to its access log. This sensor tails those logs and runs each
request line + user agent through the same engine. Because the request has already been
served, enforcement here means *banning the source* so its next connection is dropped
in-kernel.

Supported formats:

* ``combined`` - the default for both nginx (``log_format combined``) and Apache (``LogFormat ... combined``)
* ``json``     - one JSON object per line; map field names with ``json_fields``
  (defaults: ip=remote_addr, request=request, status=status, ua=http_user_agent, referer=http_referer)

Behind Cloudflare or another reverse proxy, every request arrives from the proxy. Either have the web server
replace the address (nginx ``real_ip`` module / Apache ``mod_remoteip``), or log the forwarded address as an extra
quoted field after the user agent (``"$http_cf_connecting_ip"`` or ``"$http_x_forwarded_for"``; JSON:
``json_fields.forwarded``). Requests from ``trusted_proxies`` (Cloudflare by default) are then judged, and
banned, by the visitor's address. Without a forwarded address the proxy is never banned (see ``proxies.py``).

Kubernetes and Docker: ``path`` may be a glob over container log files, for example
``/var/log/containers/ingress-nginx-controller-*_ingress-nginx_controller-*.log``. Each line is
unwrapped from the container runtime's format (CRI ``<time> stdout F <line>``, with partial ``P`` lines
joined, or Docker's ``{"log": ...}``), and events name the pod from the file name
(``<pod>_<namespace>_<container>-<id>.log``). New files are picked up every ``rescan`` and read from
their start, so a new ingress pod is covered from its first request; files that disappear are dropped.
"""
from __future__ import annotations

import glob
import ipaddress
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from ..config import WeblogConfig
from ..engine.pipeline import Observation, Pipeline
from ..proxies import TrustedProxies
from .tail import FileTailer

log = logging.getLogger(__name__)

# The third field is the user name from a Basic "Authorization" header, which any client may send and which may
# hold spaces (web servers escape quotes in it, not spaces). Read as one word it made the whole line
# unreadable: a request sent with the user name "a b" was never inspected.
# An optional "vhost:port " in front is Apache's vhost_combined format (Debian's other_vhosts_access.log).
COMBINED_RE = re.compile(
    r'^(?:[\w.-]+:\d+ )?(?P<ip>[0-9A-Fa-f:.]+) \S+ .{0,1024}? \[(?P<time>[^\]]*)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
    r'(?P<extra>(?: "(?:[^"\\]|\\.)*")*)'
)
EXTRA_FIELD_RE = re.compile(r' "((?:[^"\\]|\\.)*)"')
DEFAULT_JSON_FIELDS = {
    "ip": "remote_addr", "request": "request", "status": "status",
    "ua": "http_user_agent", "referer": "http_referer", "forwarded": "http_cf_connecting_ip",
}
FALLBACK_FORWARDED_JSON = ("http_cf_connecting_ip", "http_x_forwarded_for")


@dataclass
class LogLine:
    ip: str
    request: str
    status: Optional[int]
    ua: str = ""
    referer: str = ""
    ts: Optional[float] = None
    extra: Tuple[str, ...] = ()       # quoted fields after the user agent (combined format)
    forwarded: Optional[str] = None   # forwarded client address field (JSON format)


def _parse_time(value: str) -> Optional[float]:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except (ValueError, TypeError):
        return None


def _valid_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


_LOG_ESCAPE = re.compile(rb'\\x([0-9A-Fa-f]{2})|\\(["\\tnrvfb])')
_LOG_ESCAPED = {b'"': b'"', b"\\": b"\\", b"t": b"\t", b"n": b"\n", b"r": b"\r", b"v": b"\v", b"f": b"\f", b"b": b"\b"}


def unescape_log(value: str) -> str:
    """What the client sent, from what the web server wrote. nginx writes a quote as \\x22 and a backslash
    as \\x5C, Apache as \\" and \\\\; both write other bytes as \\xHH. Left as they were, a request with a raw
    quote in it (``?id=1" or "1"="1``) reached the rules as ``1\\x22 or \\x221...`` and the rules that look for the
    quote did not match."""
    if "\\" not in value:
        return value
    raw = _LOG_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]) if m.group(1) else _LOG_ESCAPED[m.group(2)],
                          value.encode("utf-8", "replace"))
    return raw.decode("utf-8", "replace")


def parse_combined(line: str) -> Optional[LogLine]:
    m = COMBINED_RE.match(line)
    if not m:
        return None
    ip = _valid_ip(m.group("ip"))
    if ip is None:
        return None
    extra = tuple(unescape_log(x) for x in EXTRA_FIELD_RE.findall(m.group("extra") or ""))
    return LogLine(ip=ip, request=unescape_log(m.group("request")), status=int(m.group("status")),
                   ua=unescape_log(m.group("ua") or ""), referer=unescape_log(m.group("referer") or ""),
                   ts=_parse_time(m.group("time")), extra=extra)


def parse_json(line: str, fields: Optional[Dict[str, str]] = None) -> Optional[LogLine]:
    f = {**DEFAULT_JSON_FIELDS, **(fields or {})}
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    ip = _valid_ip(str(obj.get(f["ip"], "")))
    if ip is None:
        return None
    try:
        status = int(obj.get(f["status"])) if obj.get(f["status"]) is not None else None  # type: ignore[arg-type]
    except (TypeError, ValueError):
        status = None
    names = [f["forwarded"]] + [n for n in FALLBACK_FORWARDED_JSON if n != f["forwarded"]]
    fwd = next((str(obj[n]) for n in names if obj.get(n) not in (None, "")), None)
    return LogLine(ip=ip, request=str(obj.get(f["request"], "")), status=status,
                   ua=str(obj.get(f["ua"], "") or ""), referer=str(obj.get(f["referer"], "") or ""), forwarded=fwd)


def forwarded_of(line: LogLine, field_no: int = 1) -> Optional[str]:
    if line.forwarded is not None:
        return line.forwarded
    return line.extra[field_no - 1] if len(line.extra) >= field_no else None


CRI_RE = re.compile(r"^(?P<time>\d{4}-\d\d-\d\dT\S+) (?P<stream>stdout|stderr) (?P<tag>[FP])(?:\S*) ?(?P<msg>.*)$")
# /var/log/containers/<pod>_<namespace>_<container>-<64 hex>.log
K8S_FILE_RE = re.compile(r"^(?P<pod>[a-z0-9][a-z0-9.-]*)_(?P<ns>[a-z0-9][a-z0-9-]*)_(?P<container>[a-z0-9][a-z0-9-]*)-"
                         r"(?P<id>[0-9a-f]{64})\.log$")


def pod_of(path: str) -> str:
    """'pod <namespace>/<pod> (container <name>)' for a Kubernetes container log file, else ''."""
    m = K8S_FILE_RE.match(os.path.basename(path))
    return f"pod {m['ns']}/{m['pod']} (container {m['container']})" if m else ""


def is_glob(path: str) -> bool:
    return any(c in path for c in "*?[")


class Unwrapper:
    """Turns container runtime log lines back into the application's lines (one instance per file)."""

    MAX_PARTIAL = 64 * 1024

    def __init__(self, mode: str = "auto") -> None:
        self.mode = mode
        self._partial = ""

    def __call__(self, line: str) -> Optional[str]:
        mode = self.mode
        if mode in ("auto", "docker") and line.startswith('{"log":'):
            try:
                doc = json.loads(line)
            except ValueError:
                return None if mode == "docker" else line
            if isinstance(doc, dict) and isinstance(doc.get("log"), str):
                msg = doc["log"]
                if not msg.endswith("\n"):  # docker splits lines over 16 KB without the trailing newline
                    self._partial = (self._partial + msg)[: self.MAX_PARTIAL]
                    return None
                out, self._partial = self._partial + msg.rstrip("\n"), ""
                return out
            return None if mode == "docker" else line
        if mode in ("auto", "cri"):
            m = CRI_RE.match(line)
            if m:
                if m["tag"] == "P":
                    self._partial = (self._partial + m["msg"])[: self.MAX_PARTIAL]
                    return None
                out, self._partial = self._partial + m["msg"], ""
                return out
            if mode == "cri":
                return None
        return line


def to_observation(line: LogLine, port: int, proxies: Optional[TrustedProxies] = None,
                   forwarded_field: int = 1) -> Observation:
    client = proxies.resolve(line.ip, forwarded_of(line, forwarded_field)) if proxies else None
    text = line.request
    if line.ua:
        text += f"\nuser-agent: {line.ua}"
    if line.referer and line.referer != "-":
        text += f"\nreferer: {line.referer}"
    obs = Observation(sensor="weblog", src_ip=client.ip if client else line.ip, dst_port=port, proto="tcp", text=text,
                      http_status=line.status)
    if client is not None and client.via:
        obs.via_proxy = f"{client.proxy} {client.via}"
        obs.shared_address = client.shared
    if line.ts is not None:
        obs.ts = line.ts
    return obs


class WeblogSensor:
    def __init__(self, cfg: WeblogConfig, pipeline: Pipeline, poll_interval: float = 0.5,
                 clock=time.monotonic) -> None:
        self.cfg = cfg
        self.pipeline = pipeline
        self.poll_interval = poll_interval
        self.clock = clock
        self.glob = is_glob(cfg.path)
        self.proxies = TrustedProxies(cfg.trusted_proxies)
        # path -> (tailer, unwrapper, pod label)
        self._files: Dict[str, Tuple[FileTailer, Unwrapper, str]] = {}
        self._first_scan = True
        self._next_scan = 0.0
        if not self.glob:
            self._add(cfg.path, cfg.from_start)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.stats = {"lines": 0, "parsed": 0, "unparsed": 0, "files": len(self._files)}

    def _add(self, path: str, from_start: bool) -> None:
        unwrap = Unwrapper(self.cfg.wrapper)
        target = pod_of(path)
        tailer = FileTailer(path, lambda line, u=unwrap, t=target: self._raw_line(line, u, t),  # type: ignore[misc]
                                from_start=from_start)
        self._files[path] = (tailer, unwrap, target)

    @property
    def error(self) -> Optional[str]:
        if self.glob:
            return None if self._files or self._first_scan else f"no files match {self.cfg.path}"
        return self._files[self.cfg.path][0].error

    def files(self) -> List[str]:
        return sorted(self._files)

    def _scan(self) -> None:
        current = set(glob.glob(self.cfg.path))
        for path in sorted(current - set(self._files)):
            # files present at start: from the end (as for a single file); files that appear later belong to
            # containers that just started, so they are read from their beginning
            self._add(path, self.cfg.from_start if self._first_scan else True)
            log.info("weblog: following %s", path)
        for path in set(self._files) - current:
            self._files.pop(path)[0].close()
        self._first_scan = False
        self.stats["files"] = len(self._files)

    def poll_once(self) -> int:
        if self.glob and self.clock() >= self._next_scan:
            self._scan()
            self._next_scan = self.clock() + self.cfg.rescan
        return sum(t.poll_once() for t, _, _ in list(self._files.values()))

    def _raw_line(self, line: str, unwrap: Unwrapper, target: str) -> None:
        inner = unwrap(line) if self.cfg.wrapper != "none" else line
        if inner is not None:
            self.handle_line(inner, target)

    def handle_line(self, line: str, target: str = "") -> None:
        self.stats["lines"] += 1
        parsed = parse_json(line, self.cfg.json_fields) if self.cfg.format == "json" else parse_combined(line)
        if parsed is None:
            self.stats["unparsed"] += 1
            return
        self.stats["parsed"] += 1
        obs = to_observation(parsed, self.cfg.port, self.proxies, self.cfg.forwarded_field)
        obs.target = target
        self.pipeline.evaluate(obs)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name=f"weblog:{self.cfg.path}", daemon=True)
        self._thread.start()
        log.info("weblog sensor tailing %s (%s)", self.cfg.path, self.cfg.format)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                log.exception("weblog sensor error on %s", self.cfg.path)
            self._stop.wait(self.poll_interval)

    def stop(self) -> None:
        self._stop.set()
        for tailer, _, _ in self._files.values():
            tailer.close()
