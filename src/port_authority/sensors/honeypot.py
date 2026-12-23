"""Honeypot ports: listen on ports nothing legitimate uses and ban whoever connects.

No real client ever connects to, say, telnet or RDP on a Linux web server, so a completed
connection to one of these ports is a near-certain sign of scanning. Detection requires a
**completed TCP handshake** (``accept()``), which an attacker cannot fake with a spoofed source
address, so this can't be abused to get innocent addresses banned.

Ports already in use by a real service are skipped automatically. If you run another host
firewall (ufw, firewalld), it must allow these ports for the honeypot to see anything.
"""
from __future__ import annotations

import ipaddress
import logging
import selectors
import socket
import threading
from typing import Dict, List, Optional

from ..config import HoneypotConfig
from ..engine.normalize import bytes_to_text, escape_for_display
from ..engine.pipeline import Observation, Pipeline

log = logging.getLogger(__name__)

SERVICE_NAMES = {21: "ftp", 23: "telnet", 135: "msrpc", 139: "netbios", 445: "smb", 1433: "mssql", 1521: "oracle",
                 2323: "telnet-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 5985: "winrm",
                 6379: "redis", 8291: "mikrotik-winbox", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"}
MAX_CONCURRENT = 32


def _canonical(ip: str) -> str:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


class HoneypotSensor:
    def __init__(self, cfg: HoneypotConfig, pipeline: Pipeline) -> None:
        self.cfg = cfg
        self.pipeline = pipeline
        self._sel = selectors.DefaultSelector()
        self._sockets: Dict[int, socket.socket] = {}
        self.listening: List[int] = []
        self.skipped: Dict[int, str] = {}
        self._stop = threading.Event()
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        self._thread: Optional[threading.Thread] = None
        self.stats = {"connections": 0, "ignored_allowlisted": 0}

    def _listen(self, port: int) -> Optional[socket.socket]:
        family = socket.AF_INET6 if ":" in self.cfg.bind else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)  # dual-stack
            sock.bind((self.cfg.bind, port))
            sock.listen(64)
            sock.setblocking(False)
            return sock
        except OSError as exc:
            sock.close()
            self.skipped[port] = exc.strerror or str(exc)
            return None

    def start(self) -> None:
        for port in self.cfg.ports:
            sock = self._listen(port)
            if sock is None:
                log.info("honeypot: skipping port %d (%s)", port, self.skipped[port])
                continue
            self._sockets[port] = sock
            self._sel.register(sock, selectors.EVENT_READ, port)
            self.listening.append(port)
        if self.listening:
            self._thread = threading.Thread(target=self._run, name="honeypot", daemon=True)
            self._thread.start()
            log.info("honeypot listening on ports %s", ", ".join(map(str, self.listening)))

    def _run(self) -> None:
        while not self._stop.is_set():
            for key, _ in self._sel.select(timeout=0.5):
                try:
                    conn, addr = key.fileobj.accept()  # type: ignore[union-attr]
                except (BlockingIOError, OSError):
                    continue
                if not self._slots.acquire(blocking=False):
                    conn.close()  # under a flood, just drop; the first hits already banned the sources
                    continue
                threading.Thread(target=self._handle, args=(conn, addr, key.data), daemon=True).start()

    def _handle(self, conn: socket.socket, addr, port: int) -> None:
        try:
            ip = _canonical(addr[0])
            data = b""
            if self.cfg.capture_bytes:
                conn.settimeout(self.cfg.read_timeout)
                try:
                    data = conn.recv(self.cfg.capture_bytes)
                except OSError:
                    pass
            conn.close()
            self.handle_hit(ip, addr[1], port, data)
        finally:
            self._slots.release()

    def handle_hit(self, ip: str, src_port: int, port: int, data: bytes = b"") -> None:
        self.stats["connections"] += 1
        if self.pipeline.lists.is_allowed(ip):
            self.stats["ignored_allowlisted"] += 1
            return
        service = SERVICE_NAMES.get(port, "unused")
        reasons = [f"honeypot: connection to {service} port {port} (nothing legitimate listens there)"]
        content = None
        if data:
            content = self.pipeline.analyze_content(payload=data, dst_port=port)
            reasons += content.reasons[:3]
        excerpt = escape_for_display(bytes_to_text(data, 512), 512) if data else ""
        self.pipeline.report(
            Observation(sensor="honeypot", src_ip=ip, src_port=src_port, dst_port=port, proto="tcp", payload=data),
            self.cfg.score, reasons, content=content, excerpt=excerpt, ban_ttl=self.cfg.ban_duration,
            alert_kind="honeypot",
        )

    def stop(self) -> None:
        self._stop.set()
        for sock in self._sockets.values():
            try:
                self._sel.unregister(sock)
            except (KeyError, ValueError):
                pass
            sock.close()
        self._sockets.clear()

    def status(self) -> dict:
        return {"listening": self.listening, "skipped": self.skipped, **self.stats}
