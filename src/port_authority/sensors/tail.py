"""Rotation-aware file follower shared by the web-log and auth-log sensors."""
from __future__ import annotations

import logging
import os
from typing import Callable, Optional, TextIO

log = logging.getLogger(__name__)


class FileTailer:
    """Follow a file like ``tail -F``: survives rotation (rename + recreate) and truncation."""

    def __init__(self, path: str, on_line: Callable[[str], None], from_start: bool = False) -> None:
        self.path = path
        self.on_line = on_line
        self.from_start = from_start
        self._fh: Optional[TextIO] = None
        self._inode: Optional[int] = None
        self._buffer = ""
        self.error: Optional[str] = None

    def _open(self, seek_end: bool) -> bool:
        try:
            fh = open(self.path, encoding="utf-8", errors="replace")  # noqa: SIM115
        except OSError as exc:
            if self.error != str(exc):
                log.warning("cannot read %s: %s (will keep retrying)", self.path, exc)
            self.error = str(exc)
            return False
        if seek_end:
            fh.seek(0, os.SEEK_END)
        self._fh = fh
        self._inode = os.fstat(fh.fileno()).st_ino
        self.error = None
        return True

    def _rotated(self) -> bool:
        try:
            st = os.stat(self.path)
        except OSError:
            return False
        return self._fh is not None and (st.st_ino != self._inode or st.st_size < self._fh.tell())

    def poll_once(self) -> int:
        """Read whatever is new. Returns the number of complete lines processed."""
        if self._fh is None and not self._open(seek_end=not self.from_start):
            return 0
        processed = 0
        fh = self._fh
        assert fh is not None
        while True:
            chunk = fh.readline()
            if not chunk:
                break
            self._buffer += chunk
            if not self._buffer.endswith("\n"):
                break  # partial line; wait for the rest
            line, self._buffer = self._buffer.rstrip("\n"), ""
            self.on_line(line)
            processed += 1
        if self._rotated():
            log.info("%s rotated; reopening", self.path)
            fh.close()
            self._fh = None
            self._buffer = ""
            self._open(seek_end=False)
            processed += self.poll_once()
        return processed

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None
