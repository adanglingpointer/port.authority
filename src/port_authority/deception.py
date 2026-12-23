"""Deception: decoys that no legitimate user ever touches.

* **Decoy URLs** (``deception.decoy_paths``): any request for them, seen by packet inspection or
  the web-log sensor, scores ``deception.score`` (95). Pick paths your site does not use;
  serve them a 404 or a fake page.
* **Canary credentials**: ``port-authority deception generate`` creates realistic-looking but
  fake secrets: a service-account login, an API key, a database URL. Plant them where an
  intruder would look (``deception plant``). If anyone *uses* one (in a login attempt, an HTTP
  request, a packet), it scores ``deception.credential_score`` (98): that is someone who already
  read files on your server, or a leaked backup.
* **Decoy files** (``deception.decoy_files``): watched with inotify. Opening one raises an alert.
  inotify can't tell *who* opened the file, and backup or indexing tools read files too, so
  exclude decoys from backups/updatedb, or treat these alerts as "investigate".
"""
from __future__ import annotations

import ctypes
import ctypes.util
import logging
import os
import secrets
import string
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from .config import DeceptionConfig
from .fsutil import atomic_write_json, load_state, need, need_all

log = logging.getLogger(__name__)

IN_ACCESS = 0x001
IN_OPEN = 0x020
_EVENT = struct.Struct("iIII")


def _rand(n: int, alphabet: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def generate_tokens() -> Dict[str, str]:
    """Realistic-looking but fake credentials (never valid anywhere)."""
    user = f"svc_backup_{_rand(4)}"
    password = _rand(6, string.ascii_letters) + "!" + _rand(6, string.ascii_letters + string.digits)
    return {
        "username": user,
        "password": password,
        "api_key": "pak_live_" + _rand(32, string.ascii_letters + string.digits),
        "db_url": f"postgres://{user}:{password}@db-internal-{_rand(3)}:5432/billing",
    }


def decoy_file_content(tokens: Dict[str, str]) -> str:
    return (
        "# production backup credentials - DO NOT COMMIT\n"
        f"BACKUP_USER={tokens['username']}\n"
        f"BACKUP_PASSWORD={tokens['password']}\n"
        f"BILLING_API_KEY={tokens['api_key']}\n"
        f"DATABASE_URL={tokens['db_url']}\n"
    )


class Inotify:
    def __init__(self) -> None:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
        self._add = libc.inotify_add_watch
        self._add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self.watches: Dict[int, str] = {}

    def add(self, path: str, mask: int = IN_OPEN | IN_ACCESS) -> None:
        wd = self._add(self.fd, path.encode(), mask)
        if wd < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()), path)
        self.watches[wd] = path

    def read(self) -> List[Tuple[str, int]]:
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out, offset = [], 0
        while offset + _EVENT.size <= len(data):
            wd, mask, _cookie, length = _EVENT.unpack_from(data, offset)
            offset += _EVENT.size + length
            if wd in self.watches:
                out.append((self.watches[wd], mask))
        return out

    def read_named(self) -> List[Tuple[str, int, str]]:
        """(watched directory, mask, file name) for watches on directories."""
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out, offset = [], 0
        while offset + _EVENT.size <= len(data):
            wd, mask, _cookie, length = _EVENT.unpack_from(data, offset)
            name = data[offset + _EVENT.size: offset + _EVENT.size + length].split(b"\0", 1)[0]
            offset += _EVENT.size + length
            if wd in self.watches or mask & 0x4000:
                out.append((self.watches.get(wd, ""), mask, os.fsdecode(name)))
        return out

    def close(self) -> None:
        os.close(self.fd)


class Deception:
    def __init__(self, cfg: DeceptionConfig, state_dir: Optional[str]) -> None:
        self.cfg = cfg
        self.path = os.path.join(state_dir, "deception.json") if state_dir else None
        self.tokens: List[Dict[str, str]] = []
        self.planted: List[str] = []
        self._lock = threading.Lock()
        self._inotify: Optional[Inotify] = None
        self._stop = threading.Event()
        self.stats = {"decoy_url_hits": 0, "credential_hits": 0, "file_opens": 0}
        self.error: Optional[str] = None
        self._load()

    def _load(self) -> None:
        def parse(data: dict):
            return (need_all(need(data.get("tokens", []), list, "tokens"), dict, "tokens"),
                    need_all(need(data.get("planted", []), list, "planted"), str, "planted"))
        # The canary tokens are what the detectors look for: losing them silently would blind the decoys.
        loaded = load_state(self.path, "decoy tokens", parse, backup=True)
        if loaded:
            self.tokens, self.planted = loaded

    def _save(self) -> None:
        if not self.path:
            return
        atomic_write_json(self.path, {"tokens": self.tokens, "planted": self.planted}, backup=True,
                          what="decoy tokens")

    # ------------------------------------------------------------------ management
    def generate(self) -> Dict[str, str]:
        tokens = generate_tokens()
        with self._lock:
            self.tokens.append({**tokens, "created": str(int(time.time()))})
            self._save()
        return tokens

    def plant(self, path: str) -> str:
        """Write a decoy credentials file (refuses to overwrite) and watch it."""
        if not os.path.isabs(path):
            raise ValueError("decoy file path must be absolute")
        if os.path.exists(path):
            raise ValueError(f"{path} already exists; refusing to overwrite it")
        tokens = self.tokens[-1] if self.tokens else self.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(decoy_file_content(tokens))
        with self._lock:
            self.planted.append(path)
            self._save()
        if self._inotify is not None:
            self._inotify.add(path)
        return path

    def status(self) -> dict:
        return {"decoy_paths": self.cfg.decoy_paths, "canary_tokens": len(self.tokens),
                "decoy_files": sorted(set(self.cfg.decoy_files) | set(self.planted)), "error": self.error,
                **self.stats}

    # ------------------------------------------------------------------ detection
    def canary_values(self) -> List[str]:
        with self._lock:
            return [t[k] for t in self.tokens for k in ("password", "api_key") if t.get(k)]

    def is_canary_user(self, user: str) -> bool:
        with self._lock:
            return bool(user) and any(t.get("username") == user for t in self.tokens)

    def score(self, normalized: str, raw: str, dst_port: Optional[int]) -> Tuple[int, List[str]]:
        """Pipeline scorer: decoy URLs and canary values in traffic."""
        if not normalized:
            return 0, []
        for value in self.canary_values():
            if value.lower() in normalized or value in raw:
                self.stats["credential_hits"] += 1
                return self.cfg.credential_score, ["canary credential used: someone read a decoy secret"]
        head = normalized.split("\n", 1)[0]
        parts = head.split(" ")
        target = parts[1] if len(parts) > 1 else head
        for decoy in self.cfg.decoy_paths:
            if target.startswith(decoy.lower()):
                self.stats["decoy_url_hits"] += 1
                return self.cfg.score, [f"decoy URL requested: {decoy} (no legitimate link points there)"]
        return 0, []

    # ------------------------------------------------------------------ decoy files
    def start(self, on_open: Callable[[str], None]) -> None:
        files = sorted(set(self.cfg.decoy_files) | set(self.planted))
        try:
            self._inotify = Inotify()
        except OSError as exc:
            self.error = f"inotify unavailable: {exc}"
            return
        for f in files:
            try:
                self._inotify.add(f)
            except OSError as exc:
                log.warning("cannot watch decoy file %s: %s", f, exc)
        threading.Thread(target=self._run, args=(on_open,), name="deception", daemon=True).start()

    def _run(self, on_open: Callable[[str], None]) -> None:
        last: Dict[str, float] = {}
        while not self._stop.is_set():
            if self._inotify is None:
                return
            for path, _mask in self._inotify.read():
                now = time.time()
                if now - last.get(path, 0) < 60:  # one alert per file per minute
                    continue
                last[path] = now
                self.stats["file_opens"] += 1
                on_open(path)
            self._stop.wait(0.5)

    def stop(self) -> None:
        self._stop.set()
        if self._inotify is not None:
            self._inotify.close()
