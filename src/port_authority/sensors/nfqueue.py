"""NFQUEUE sensor: receives the first packets of inbound connections from the kernel.

Requires the optional ``NetfilterQueue`` package (``pip install 'port-authority[nfqueue]'``),
which in turn needs libnetfilter_queue. Without it, port.authority still enforces the
allow/deny/ban lists in-kernel and the web-log sensor still works.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Optional

from ..engine.pipeline import Observation, Pipeline
from .packet import Packet, parse_packet

log = logging.getLogger(__name__)


class NfqueueSensor:
    def __init__(self, queue_num: int, pipeline: Pipeline, *, fail_open: bool = True, max_len: int = 8192,
                 handler: Optional[Callable[[Packet], str]] = None, name: str = "nfqueue") -> None:
        self.queue_num = queue_num
        self.pipeline = pipeline
        self.handler = handler or self._inbound
        self.name = name
        self.fail_open = fail_open
        self.max_len = max_len
        self.available: Optional[bool] = None
        self.error: Optional[str] = None
        self._nfq: Any = None
        self._thread: Optional[threading.Thread] = None
        self._last_error_log = 0.0
        self.stats = {"packets": 0, "dropped": 0, "errors": 0}

    def start(self) -> None:
        try:
            from netfilterqueue import NetfilterQueue
        except ImportError:
            self.available = False
            self.error = "NetfilterQueue is not installed"
            log.error(
                "packet inspection disabled: python package NetfilterQueue is missing. "
                "Install libnetfilter_queue and run: pip install 'port-authority[nfqueue]'"
            )
            return
        self._nfq = NetfilterQueue()
        try:
            self._nfq.bind(self.queue_num, self._callback, max_len=self.max_len)
        except OSError as exc:
            self.available = False
            self.error = f"cannot bind NFQUEUE {self.queue_num}: {exc}"
            log.error("%s (is the nfnetlink_queue module loaded, and are we root?)", self.error)
            return
        self.available = True
        self._thread = threading.Thread(target=self._run, name=self.name, daemon=True)
        self._thread.start()
        log.info("NFQUEUE sensor %s listening on queue %d", self.name, self.queue_num)

    def _run(self) -> None:
        try:
            self._nfq.run(block=True)
        except Exception as exc:  # pragma: no cover - depends on kernel
            self.error = str(exc)
            log.exception("NFQUEUE loop stopped")

    def _callback(self, pkt) -> None:
        self.stats["packets"] += 1
        try:
            parsed = parse_packet(pkt.get_payload())
            if parsed is None or parsed.proto not in ("tcp", "udp"):
                pkt.accept()
                return
            if self.handler(parsed) == "drop":
                self.stats["dropped"] += 1
                pkt.drop()
            else:
                pkt.accept()
        except Exception:
            self.stats["errors"] += 1
            now = time.monotonic()
            if now - self._last_error_log > 10:
                self._last_error_log = now
                log.exception("error while inspecting packet (fail_open=%s)", self.fail_open)
            if self.fail_open:
                pkt.accept()
            else:
                pkt.drop()

    def _inbound(self, parsed: Packet) -> str:
        return self.pipeline.evaluate(
            Observation(sensor="nfqueue", src_ip=parsed.src, dst_ip=parsed.dst, src_port=parsed.sport,
                        dst_port=parsed.dport, proto=parsed.proto, payload=parsed.payload, tcp_flags=parsed.tcp_flags,
                        ttl=parsed.ttl, tcp_window=parsed.tcp_window, tcp_options=parsed.tcp_options)
        ).action

    def stop(self) -> None:
        if self._nfq is not None:
            try:
                self._nfq.unbind()
            except Exception:  # pragma: no cover
                log.debug("unbind failed", exc_info=True)
            self._nfq = None
