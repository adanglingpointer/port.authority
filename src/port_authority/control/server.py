"""Unix-socket control server. Protocol: one JSON object per line in each direction.

Request:  {"cmd": "allow.add", "args": {"network": "10.0.0.0/8"}}
Response: {"ok": true, "result": ...}  or  {"ok": false, "error": "..."}
"""
from __future__ import annotations

import grp
import json
import logging
import os
import socketserver
import threading
from typing import Callable, Dict, Optional

from ..auth import Authorizer, Identity, peer_credentials

log = logging.getLogger(__name__)

MAX_REQUEST_BYTES = 64 * 1024
Dispatcher = Callable[[Identity, str, dict], dict]


class _Handler(socketserver.StreamRequestHandler):
    timeout = 30

    def handle(self) -> None:
        server: ControlServer = self.server  # type: ignore[assignment]
        try:
            pid, uid, gid = peer_credentials(self.request)
        except OSError:
            return
        identity = server.identify(uid, gid, pid)
        while True:
            try:
                line = self.rfile.readline(MAX_REQUEST_BYTES + 1)
            except OSError:
                return
            if not line:
                return
            if len(line) > MAX_REQUEST_BYTES:
                self._send({"ok": False, "error": "request too large"})
                return
            try:
                req = json.loads(line)
                cmd = str(req["cmd"])
                args = req.get("args") or {}
                if not isinstance(args, dict):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                self._send({"ok": False, "error": "malformed request"})
                continue
            self._send(server.dispatcher(identity, cmd, args))

    def _send(self, obj: dict) -> None:
        try:
            self.wfile.write(json.dumps(obj, default=str).encode("utf-8") + b"\n")
            self.wfile.flush()
        except OSError:
            pass


class ControlServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Every connection gets a thread, so connections are counted. A member of the viewer group could
    otherwise open thousands of idle ones and leave no room for an admin's command (``panic`` included).
    Each user gets a share; root always has room of its own."""

    daemon_threads = True
    allow_reuse_address = False
    max_connections = 96      # all users other than root together
    max_per_user = 24
    max_root = 64

    def __init__(self, path: str, dispatcher: Dispatcher, authorizer: Authorizer,
                 socket_group: Optional[str] = None, mode: int = 0o660) -> None:
        self.path = path
        self.dispatcher = dispatcher
        self.authorizer = authorizer
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, mode=0o750, exist_ok=True)
        if os.path.exists(path):
            os.unlink(path)  # stale socket from a previous run
        self._count_lock = threading.Lock()
        self._by_uid: Dict[int, int] = {}
        self._uid_of: Dict[int, int] = {}
        self.refused = 0
        old_umask = os.umask(0o117)
        try:
            super().__init__(path, _Handler)
        finally:
            os.umask(old_umask)
        os.chmod(path, mode)
        if socket_group:
            try:
                gid = grp.getgrnam(socket_group).gr_gid
                os.chown(path, -1, gid)
                if directory:
                    os.chown(directory, -1, gid)
                    os.chmod(directory, 0o750)  # noqa: S103 - group needs traverse access
            except KeyError:
                log.warning("group %r does not exist; only root can use the control socket", socket_group)
            except PermissionError:
                log.warning("could not set group on %s", path)

    def verify_request(self, request, client_address) -> bool:
        try:
            _, uid, _ = peer_credentials(request)
        except OSError:
            return False
        with self._count_lock:
            mine = self._by_uid.get(uid, 0)
            others = sum(n for u, n in self._by_uid.items() if u != 0)
            if (uid == 0 and mine >= self.max_root) or \
                    (uid != 0 and (mine >= self.max_per_user or others >= self.max_connections)):
                self.refused += 1
                return False  # the base class closes the connection
            self._by_uid[uid] = mine + 1
            self._uid_of[id(request)] = uid
        return True

    def process_request_thread(self, request, client_address) -> None:
        key = id(request)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._count_lock:
                uid = self._uid_of.pop(key, None)
                if uid is not None:
                    left = self._by_uid.get(uid, 1) - 1
                    if left > 0:
                        self._by_uid[uid] = left
                    else:
                        self._by_uid.pop(uid, None)

    def identify(self, uid: int, gid: int, pid: int) -> Identity:
        return self.authorizer.identify(uid, gid, pid)

    def close(self) -> None:
        self.shutdown()
        self.server_close()
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
