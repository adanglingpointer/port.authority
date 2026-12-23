"""Reading the journal as records instead of as text.

``journalctl -o cat`` and ``-o short-iso`` print a message that contains a line break as several lines,
and the short form prints the program name the sender claimed (SYSLOG_IDENTIFIER: ``logger -t sshd``
is enough). A reader of that text cannot tell a second line of somebody's message from a message of its
own. In ``-o json`` every record is one line, the message is one string whatever it contains, and the
program name can be taken from ``_COMM``, which the kernel supplies with the sender's credentials.
(Checked against systemd 255: tests/fixtures/live_logs/journald-255.json.)
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, List, Optional


@dataclass
class Entry:
    message: str
    comm: str = ""       # _COMM: the sending process as the kernel knows it (at most 15 characters)
    ident: str = ""      # SYSLOG_IDENTIFIER: what the sender called itself
    pid: str = ""
    unit: str = ""       # _SYSTEMD_UNIT
    host: str = ""
    ts: float = 0.0

    @property
    def multiline(self) -> bool:
        return "\n" in self.message or "\r" in self.message

    def as_line(self) -> str:
        """The record as one syslog-style line, with the kernel's name for the program:
        ``2026-12-10T10:00:00+0000 host program[pid]: message``."""
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime(self.ts or time.time()))
        return f"{stamp} {self.host or 'localhost'} {self.comm or self.ident or 'unknown'}[{self.pid or 0}]: {self.message}"


def follow_command(matches: List[str]) -> List[str]:
    return ["journalctl", "--follow", "--lines=0", "--output=json", "--no-pager", *matches]


def _text(value: Any) -> str:
    """A field's value: a string, a list of byte values (not valid UTF-8), a list of strings (the field was
    given more than once: the first counts), or null (too large for journalctl to print)."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value:
        if all(isinstance(x, int) and 0 <= x <= 255 for x in value):
            return bytes(value).decode("utf-8", "replace")
        return _text(value[0])
    return ""


def parse_entry(raw: str) -> Optional[Entry]:
    """One line of ``journalctl -o json``; None when it is not a record with a message."""
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("MESSAGE") is None:
        return None
    try:
        ts = int(_text(data.get("__REALTIME_TIMESTAMP")) or 0) / 1_000_000
    except ValueError:
        ts = 0.0
    host = _text(data.get("_HOSTNAME"))
    return Entry(message=_text(data.get("MESSAGE")), comm=_text(data.get("_COMM")), ident=_text(data.get("SYSLOG_IDENTIFIER")),
                 pid=_text(data.get("_PID")) if _text(data.get("_PID")).isdigit() else "",
                 unit=_text(data.get("_SYSTEMD_UNIT")), host=host if host and " " not in host else "", ts=ts)
