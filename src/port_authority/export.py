"""SIEM export: JSON lines files and syslog (JSON or ArcSight CEF).

Configure one or more ``[[export]]`` blocks::

    [[export]]
    type = "jsonl"                                   # Filebeat / Vector / Fluent Bit tail this
    path = "/var/log/port-authority/events.jsonl"

    [[export]]
    type = "syslog"
    address = "udp://siem.internal:514"              # or tcp://..., or /dev/log
    format = "cef"                                   # Splunk, QRadar, ArcSight, Sentinel (via AMA)

``format = "ecs"`` writes Elastic Common Schema documents (with ``threat.technique`` from the MITRE
ATT&CK tags) for Elastic/OpenSearch; ban and audit records stay plain JSON.

Each exporter receives ``event`` (detections), ``ban`` and ``audit`` (admin actions) records,
filtered by ``include``. Writing happens on a background thread.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import queue
import socket
import threading
import time
from typing import Any, List, Optional, Tuple

from . import __version__
from .config import ExportConfig

log = logging.getLogger(__name__)


def _cef_header(value) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_ext(value) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", "\\n"))[:1000]


def to_cef(topic: str, rec: dict) -> str:
    if topic == "event":
        reasons = rec.get("reasons") or []
        first = reasons[0] if reasons else rec.get("sensor", "event")
        sig = first.split()[1] if first.startswith("rule ") else rec.get("sensor", "event")
        name = first[:120]
        sev = min(10, int(rec.get("score", 0)) // 10)
        ext = {"rt": int(rec.get("ts", time.time()) * 1000), "src": rec.get("src_ip"), "spt": rec.get("src_port"),
               "dst": rec.get("dst_ip"), "dpt": rec.get("dst_port"), "proto": rec.get("proto"),
               "act": rec.get("action"), "msg": "; ".join(reasons[:5]), "cs1Label": "sensor", "cs1": rec.get("sensor"),
               "cs2Label": "ja4", "cs2": rec.get("ja4"), "cs3Label": "direction", "cs3": rec.get("direction"),
               "cs4Label": "process", "cs4": rec.get("process"), "cn1Label": "score", "cn1": rec.get("score"),
               "cs5Label": "mitreTechniques", "cs5": ",".join(rec.get("techniques") or []) or None,
               "externalId": rec.get("id")}
    elif topic == "ban":
        sig, name, sev = "ban", "Source banned", 7
        ext = {"rt": int(time.time() * 1000), "src": rec.get("ip"), "act": "ban", "msg": rec.get("reason"),
               "suser": rec.get("added_by"), "cn1Label": "score", "cn1": rec.get("score"),
               "cn2Label": "escalationLevel", "cn2": rec.get("level")}
    else:
        sig, name, sev = "audit", "Administrative action", 3 if rec.get("ok") else 6
        ext = {"rt": int(rec.get("ts", time.time()) * 1000), "suser": rec.get("user"), "suid": rec.get("uid"),
               "act": rec.get("command"), "outcome": "success" if rec.get("ok") else "failure",
               "msg": rec.get("detail")}
    extension = " ".join(f"{k}={_cef_ext(v)}" for k, v in ext.items() if v not in (None, ""))
    return (f"CEF:0|port.authority|port.authority|{__version__}|{_cef_header(sig)}|{_cef_header(name)}|{sev}|"
            f"{extension}")


def render(fmt: str, topic: str, rec: dict) -> str:
    if fmt == "cef":
        return to_cef(topic, rec)
    if fmt == "ecs" and topic == "event":
        from .attack import to_ecs
        doc = to_ecs(rec)
        doc["host"] = {"hostname": socket.gethostname()}
        return json.dumps(doc, default=str, separators=(",", ":"))
    return to_json(topic, rec)


def to_json(topic: str, rec: dict) -> str:
    return json.dumps({"type": topic, "product": "port.authority",
                       "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "host": socket.gethostname(), **rec}, default=str, separators=(",", ":"))


class JsonlExporter:
    def __init__(self, cfg: ExportConfig) -> None:
        self.cfg = cfg
        self._broken_tail = False
        os.makedirs(os.path.dirname(cfg.path) or ".", mode=0o750, exist_ok=True)

    def _rotate(self) -> None:
        for i in range(self.cfg.backups - 1, 0, -1):
            src = f"{self.cfg.path}.{i}"
            if os.path.exists(src):
                os.replace(src, f"{self.cfg.path}.{i + 1}")
        if self.cfg.backups:
            os.replace(self.cfg.path, f"{self.cfg.path}.1")
        else:
            os.unlink(self.cfg.path)

    def write(self, topic: str, rec: dict) -> None:
        line = render(self.cfg.format, topic, rec) + "\n"
        if os.path.exists(self.cfg.path) and os.path.getsize(self.cfg.path) + len(line) > self.cfg.max_bytes:
            self._rotate()
        fd = os.open(self.cfg.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                # After a failed write (full disk) half a line may be at the end: start on a fresh one.
                fh.write(("\n" if self._broken_tail else "") + line)
            self._broken_tail = False
        except OSError:
            self._broken_tail = True
            raise

    def close(self) -> None:
        pass


class SyslogExporter:
    def __init__(self, cfg: ExportConfig) -> None:
        self.cfg = cfg
        address: Any
        if cfg.address.startswith("/"):
            address, socktype = cfg.address, None
        else:
            scheme, rest = cfg.address.split("://", 1)
            host, _, port = rest.rpartition(":")
            address = (host.strip("[]"), int(port or 514))
            socktype = socket.SOCK_DGRAM if scheme == "udp" else socket.SOCK_STREAM
        self.handler = logging.handlers.SysLogHandler(address=address, facility=logging.handlers.SysLogHandler.LOG_AUTH,
                                                      socktype=socktype)
        self.handler.ident = "port-authority: "

    def write(self, topic: str, rec: dict) -> None:
        msg = render(self.cfg.format, topic, rec)
        level = logging.WARNING if topic == "ban" or rec.get("score", 0) >= 90 else logging.INFO
        self.handler.emit(logging.LogRecord("port_authority.export", level, "", 0, msg, None, None))

    def close(self) -> None:
        self.handler.close()


class ExportManager:
    def __init__(self, cfgs: List[ExportConfig], bus=None) -> None:
        self.exporters: List[Tuple[ExportConfig, Any]] = []
        self.errors: List[str] = []
        for cfg in cfgs:
            try:
                exp = JsonlExporter(cfg) if cfg.type == "jsonl" else SyslogExporter(cfg)
                self.exporters.append((cfg, exp))
            except (OSError, ValueError) as exc:
                self.errors.append(f"{cfg.type} {cfg.path if cfg.type == 'jsonl' else cfg.address}: {exc}")
                log.error("export disabled: %s", self.errors[-1])
        self._q: queue.Queue[Optional[Tuple[str, dict]]] = queue.Queue(maxsize=10_000)
        self._thread: Optional[threading.Thread] = None
        self.stats = {"written": 0, "dropped": 0, "errors": 0}
        self._last_warning = 0.0
        if bus is not None and self.exporters:
            bus.subscribe_all(["event", "ban", "audit"], self._enqueue)

    def _enqueue(self, topic: str, rec: dict) -> None:
        try:
            self._q.put_nowait((topic, rec))
        except queue.Full:
            self.stats["dropped"] += 1

    def start(self) -> None:
        if self.exporters:
            self._thread = threading.Thread(target=self._run, name="export", daemon=True)
            self._thread.start()

    def write_now(self, topic: str, rec: dict) -> None:
        for cfg, exp in self.exporters:
            if topic not in cfg.include:
                continue
            try:
                exp.write(topic, rec)
                self.stats["written"] += 1
            except (OSError, ValueError) as exc:
                self.stats["errors"] += 1
                now = time.time()
                if now - self._last_warning >= 60:  # one line a minute, not one per event
                    self._last_warning = now
                    log.warning("export to %s failed: %s (%d records lost so far)", cfg.type, exc, self.stats["errors"])

    def _run(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            self.write_now(*item)

    def stop(self) -> None:
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        for _, exp in self.exporters:
            exp.close()
