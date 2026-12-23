"""Client for the daemon's control socket (used by the CLI)."""
from __future__ import annotations

import json
import socket
import sys
from typing import Any

from ..config import DEFAULT_SOCKET_PATH


class ControlError(RuntimeError):
    pass


class DaemonUnavailable(ControlError):
    pass


class ControlClient:
    def __init__(self, path: str = DEFAULT_SOCKET_PATH, timeout: float = 30.0) -> None:
        self.path = path
        self.timeout = timeout

    def call(self, cmd: str, **args: Any) -> Any:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            try:
                sock.connect(self.path)
            except (FileNotFoundError, ConnectionRefusedError):
                raise DaemonUnavailable(
                    f"port.authority daemon is not running (no socket at {self.path}). "
                    "Start it with: sudo systemctl start port-authority"
                ) from None
            except PermissionError:
                raise ControlError(
                    f"permission denied on {self.path}: join the 'port-authority' group "
                    "(then log out and back in) or use sudo"
                ) from None
            sock.sendall(json.dumps({"cmd": cmd, "args": args}).encode("utf-8") + b"\n")
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            raise ControlError("timed out waiting for the daemon") from None
        finally:
            sock.close()
        if not buf:
            raise ControlError("daemon closed the connection without a reply")
        try:
            resp = json.loads(buf)
        except ValueError:
            raise ControlError("the daemon's reply could not be read") from None
        if not isinstance(resp, dict):
            raise ControlError("the daemon's reply could not be read")
        if resp.get("warning"):
            print(f"warning: {resp['warning']}", file=sys.stderr)
        if not resp.get("ok"):
            raise ControlError(resp.get("error", "unknown error"))
        return resp.get("result")
