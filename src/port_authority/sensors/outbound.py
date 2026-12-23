"""Outbound connection monitoring: notice a compromised machine calling home.

Every new outbound connection's first packet (TCP SYN, and optionally the first UDP packet of a
flow) is queued to userspace via ``outbound.queue_num``. Signals:

==========================================  =====  ===========================================
signal                                      score  why
==========================================  =====  ===========================================
destination on an outbound threat feed      95     botnet C2 (e.g. abuse.ch Feodo Tracker)
web-server user connects to unusual port    75     classic webshell / reverse shell behaviour
one user connects to many distinct hosts     70     worm propagation or outbound scanning
destination port is a known backdoor port   55     4444, 31337, IRC 6667, Tor 9001/9050 ...
==========================================  =====  ===========================================

Flagged connections are attributed to a process (pid, name, user) by matching the socket in
``/proc/net/tcp`` to an inode and scanning ``/proc/*/fd``. That scan only runs for flagged
connections, so normal traffic costs almost nothing.

In ``outbound.mode = "block"`` (and global enforce mode), connections scoring at or above the
block threshold are dropped and the destination is blocked for ``outbound.block_duration``.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import pwd
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Optional, Tuple

from ..config import OutboundConfig
from ..engine.pipeline import TCP_ACK, TCP_SYN, Observation, Pipeline
from .packet import Packet

log = logging.getLogger(__name__)

TCP_STATES_ACTIVE = {"01", "02"}  # ESTABLISHED, SYN_SENT


def _decode_proc_addr(hexaddr: str) -> Tuple[str, int]:
    """Decode '0100007F:1F90' (or the IPv6 form) from /proc/net/tcp."""
    addr_hex, port_hex = hexaddr.split(":")
    raw = bytes.fromhex(addr_hex)
    if len(raw) == 4:
        ip = str(ipaddress.IPv4Address(raw[::-1]))
    else:
        words = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
        addr = ipaddress.IPv6Address(words)
        ip = str(addr.ipv4_mapped) if addr.ipv4_mapped else str(addr)
    return ip, int(port_hex, 16)


class ProcessResolver:
    def __init__(self, proc_root: str = "/proc") -> None:
        self.root = proc_root
        self._inode_pid: Dict[str, int] = {}
        self._last_scan = 0.0
        self._lock = threading.Lock()

    def socket_owner(self, proto: str, local_ip: str, local_port: int) -> Optional[Tuple[int, str]]:
        """(uid, inode) of the local socket, from /proc/net/{tcp,tcp6,udp,udp6}."""
        for table in (proto, proto + "6"):
            path = os.path.join(self.root, "net", table)
            try:
                with open(path) as fh:
                    next(fh, None)
                    for line in fh:
                        parts = line.split()
                        if len(parts) < 10:
                            continue
                        ip, port = _decode_proc_addr(parts[1])
                        if port == local_port and ip in (local_ip, "0.0.0.0", "::"):  # noqa: S104 - matching, not binding
                            return int(parts[7]), parts[9]
            except OSError:
                continue
        return None

    def pid_for_inode(self, inode: str) -> Optional[int]:
        with self._lock:
            pid = self._inode_pid.get(inode)
            if pid is not None or time.monotonic() - self._last_scan < 1.0:
                return pid
            self._last_scan = time.monotonic()
            mapping: Dict[str, int] = {}
            try:
                pids = [p for p in os.listdir(self.root) if p.isdigit()]
            except OSError:
                return None
            for p in pids:
                fd_dir = os.path.join(self.root, p, "fd")
                try:
                    for fd in os.listdir(fd_dir):
                        try:
                            target = os.readlink(os.path.join(fd_dir, fd))
                        except OSError:
                            continue
                        if target.startswith("socket:["):
                            mapping[target[8:-1]] = int(p)
                except OSError:
                    continue
            self._inode_pid = mapping
            return mapping.get(inode)

    def describe(self, proto: str, local_ip: str, local_port: int) -> Dict[str, object]:
        info: Dict[str, object] = {}
        owner = self.socket_owner(proto, local_ip, local_port)
        if owner is None:
            return info
        uid, inode = owner
        info["uid"] = uid
        try:
            info["user"] = pwd.getpwuid(uid).pw_name
        except KeyError:
            info["user"] = str(uid)
        pid = self.pid_for_inode(inode)
        if pid is not None:
            info["pid"] = pid
            try:
                with open(os.path.join(self.root, str(pid), "comm")) as fh:
                    info["comm"] = fh.read().strip()
                info["exe"] = os.readlink(os.path.join(self.root, str(pid), "exe"))
            except OSError:
                pass
        return info

    def uid_only(self, proto: str, local_ip: str, local_port: int) -> Optional[int]:
        owner = self.socket_owner(proto, local_ip, local_port)
        return owner[0] if owner else None


class OutboundMonitor:
    def __init__(self, cfg: OutboundConfig, pipeline: Pipeline, intel=None, firewall=None,
                 resolver: Optional[ProcessResolver] = None) -> None:
        self.cfg = cfg
        self.pipeline = pipeline
        self.intel = intel
        self.firewall = firewall
        self.resolver = resolver or ProcessResolver()
        self._service_uids = set()
        for name in cfg.service_users:
            try:
                self._service_uids.add(pwd.getpwnam(name).pw_uid)
            except KeyError:
                continue
        self._fanout: Dict[int, Deque[Tuple[float, str]]] = defaultdict(deque)
        self._lock = threading.Lock()
        self.stats = {"connections": 0, "flagged": 0, "blocked": 0}

    def handle(self, pkt: Packet, now: Optional[float] = None) -> str:
        """NFQUEUE handler for outbound packets. Returns 'accept' or 'drop'."""
        now = now or time.time()
        if pkt.proto == "tcp" and not (pkt.tcp_flags & TCP_SYN and not pkt.tcp_flags & TCP_ACK):
            return "accept"
        self.stats["connections"] += 1
        if self.pipeline.lists.is_allowed(pkt.dst):
            return "accept"
        score, reasons = 0, []
        feed = self.intel.lookup(pkt.dst, "outbound") if self.intel is not None else None
        if feed:
            score, reasons = 95, [f"connection to {pkt.dst} listed by threat feed {feed} (botnet C2)"]
        if pkt.dport in self.cfg.suspicious_ports and score < 55:
            score = 55
            reasons.append(f"connection to known backdoor/IRC/Tor port {pkt.dport}")
        uid = self.resolver.uid_only(pkt.proto, pkt.src, pkt.sport)
        if uid is not None and uid in self._service_uids and pkt.dport not in self.cfg.service_allowed_ports:
            score = max(score, 75)
            reasons.append(f"web/service account (uid {uid}) opened a connection to port {pkt.dport} "
                           f"(possible webshell or reverse shell)")
        if uid is not None:
            with self._lock:
                dq = self._fanout[uid]
                dq.append((now, pkt.dst))
                while dq and dq[0][0] < now - 60:
                    dq.popleft()
                distinct = len({d for _, d in dq})
            if distinct >= self.cfg.fanout_limit:
                score = max(score, 70)
                reasons.append(f"uid {uid} connected to {distinct} different hosts in 60s (scanning or worm?)")
        if not score:
            return "accept"
        self.stats["flagged"] += 1
        info = self.resolver.describe(pkt.proto, pkt.src, pkt.sport)
        process = None
        if info:
            process = f"{info.get('comm', '?')}[{info.get('pid', '?')}] user={info.get('user', '?')}"
            if info.get("exe"):
                process += f" exe={info['exe']}"
        decision = self.pipeline.report(
            Observation(sensor="outbound", src_ip=pkt.src, src_port=pkt.sport, dst_ip=pkt.dst, dst_port=pkt.dport,
                        proto=pkt.proto, direction="out", process=process, ts=now),
            score, reasons, excerpt=f"{pkt.proto} {pkt.src}:{pkt.sport} -> {pkt.dst}:{pkt.dport} {process or ''}",
            alert_kind="outbound", escalate=False,
        )
        if decision.action == "drop":
            self.stats["blocked"] += 1
            if self.firewall is not None:
                try:
                    self.firewall.add_timeout_element("outblock", pkt.dst, self.cfg.block_duration)
                except Exception as exc:
                    log.warning("could not add outbound block for %s: %s", pkt.dst, exc)
        return decision.action

    def status(self) -> dict:
        return {"mode": self.cfg.mode, "service_uids": sorted(self._service_uids), **self.stats}
