# SPDX-License-Identifier: Apache-2.0
"""The HTTP server class behind every listener (dashboard, metrics, fleet, hub, proxy hook).

Python's ThreadingHTTPServer on its own has three weak spots for anything reachable by other machines:

* no timeout: a client that connects and then says nothing keeps its thread for ever (Slowloris);
* no limit: every connection gets a thread, as many as a client cares to open;
* with TLS wrapped around the listening socket, the handshake happens inside ``accept()``, in the one
  thread that accepts connections. A single client that connects and never starts the handshake stops
  the whole listener for as long as it stays connected.

GuardedHTTPServer sets a per-connection timeout, caps the number of connections handled at once (extra
ones are closed at once, and the cap is counted per client address too), and does the TLS handshake in the
connection's own thread, under the same timeout.
"""

from __future__ import annotations

import logging
import socket
import ssl
import sys
import threading
from collections import Counter
from http.server import ThreadingHTTPServer
from typing import Any, Optional, Tuple

log = logging.getLogger(__name__)


class BadRequest(ValueError):
    """The request cannot be read as sent (answer 400 or 413)."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def body_length(headers: Any, limit: int) -> int:
    """Content-Length as a number between 0 and ``limit``. ``int()`` alone accepts "-1" (read until the
    client hangs up) and raises for "abc"."""
    raw = (headers.get("Content-Length") or "0").strip()
    if not raw.isascii() or not raw.isdigit() or len(raw) > 12:
        raise BadRequest("bad Content-Length")
    n = int(raw)
    if n > limit:
        raise BadRequest("request body too large", 413)
    return n


def read_body(handler: Any, limit: int) -> bytes:
    n = body_length(handler.headers, limit)
    return handler.rfile.read(n) if n else b""


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


class GuardedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: Tuple[str, int], handler: Any, *, tls: Optional[ssl.SSLContext] = None,
                 timeout: float = 20.0, max_connections: int = 200, max_per_client: int = 40) -> None:
        host = address[0].strip("[]")
        if ":" in host:
            self.address_family = socket.AF_INET6
        self.tls = tls
        self.request_timeout = timeout
        self.max_connections = max_connections
        self.max_per_client = max_per_client
        self._count_lock = threading.Lock()
        self._active = 0
        self._per_client: Counter = Counter()
        self.refused = 0
        super().__init__((host, address[1]), handler)

    # -- accept: never anything slow in this thread
    def get_request(self):
        sock, addr = self.socket.accept()
        sock.settimeout(self.request_timeout)
        if self.tls is not None:
            # The handshake runs at the first read, in the connection's own thread, under the timeout.
            sock = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def verify_request(self, request, client_address) -> bool:
        client = client_address[0]
        with self._count_lock:
            if self._active >= self.max_connections or self._per_client[client] >= self.max_per_client:
                self.refused += 1
                return False  # the base class closes the connection
            self._active += 1
            self._per_client[client] += 1
        return True

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._count_lock:
                self._active -= 1
                self._per_client[client_address[0]] -= 1
                if self._per_client[client_address[0]] <= 0:
                    del self._per_client[client_address[0]]

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (OSError, ssl.SSLError)):  # timeouts, resets, failed handshakes: the client's doing
            log.debug("connection from %s ended: %s", client_address[0], exc)
            return
        log.error("request from %s failed", client_address[0], exc_info=True)

    def status(self) -> dict:
        with self._count_lock:
            return {"connections": self._active, "refused": self.refused}
