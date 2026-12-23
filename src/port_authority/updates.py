"""Update check: tells you when a newer port.authority release exists. It never downloads or installs.

Opt-in (``[updates] enabled = true`` with ``repo = "owner/name"``): once per ``interval`` the daemon asks
GitHub for the latest release of that repository, compares it with the running version, and raises one
alert (kind ``update``) per new version. Nothing about this host is sent; it is a plain GET.
See docs/updates.md for why installing is left to your package manager.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Callable, Optional, Tuple

from . import __version__

log = logging.getLogger(__name__)


def parse_version(v: str) -> Tuple[int, ...]:
    m = re.match(r"v?(\d+(?:\.\d+)*)", (v or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else ()


class UpdateChecker:
    def __init__(self, cfg_getter: Callable, fetch: Optional[Callable] = None,
                 publish: Optional[Callable[[str, dict], None]] = None, current: str = __version__,
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self.fetch = fetch
        self.publish = publish
        self.current = current
        self.clock = clock
        self.latest: Optional[str] = None
        self.url: Optional[str] = None
        self.checked: Optional[float] = None
        self.error: Optional[str] = None
        self._alerted: Optional[str] = None
        self._stop = threading.Event()

    @property
    def cfg(self):
        return self._cfg()

    def check(self) -> dict:
        cfg = self.cfg
        if not cfg.repo:
            self.error = "updates.repo is not set"
            return self.status()
        from .netfetch import FetchError, fetch
        get = self.fetch or fetch
        self.checked = self.clock()
        try:
            res = get(f"https://api.github.com/repos/{cfg.repo}/releases/latest",
                      {"Accept": "application/vnd.github+json"}, 20)
            doc = json.loads(res.body)
            tag = str(doc["tag_name"])
        except (FetchError, ValueError, KeyError, TypeError) as exc:
            self.error = f"could not check for updates: {exc}"[:300]
            return self.status()
        if not parse_version(tag):
            self.error = f"latest release has an unexpected version: {tag[:40]!r}"
            return self.status()
        self.error = None
        self.latest = tag
        self.url = str(doc.get("html_url") or f"https://github.com/{cfg.repo}/releases")[:300]
        if self.available() and self._alerted != tag:
            self._alerted = tag
            log.warning("port.authority %s is available (running %s): %s", tag, self.current, self.url)
            if self.publish is not None:
                self.publish("alert", {"kind": "update", "ip": None, "score": 40,
                                       "title": f"port.authority {tag} is available (running {self.current})",
                                       "body": f"{self.url}\nInstall it with your package manager or the installer; "
                                               "port.authority does not update itself. See docs/updates.md"})
        return self.status()

    def available(self) -> bool:
        return self.latest is not None and bool(self.latest) and parse_version(self.latest) > parse_version(self.current)

    def _loop(self) -> None:
        self._stop.wait(300)  # not during start-up
        while not self._stop.is_set():
            if self.cfg.enabled:
                try:
                    self.check()
                except Exception:  # noqa: BLE001
                    log.exception("update check failed")
            self._stop.wait(self.cfg.interval)

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-updates").start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "repo": self.cfg.repo, "running": self.current, "latest": self.latest,
                "update_available": self.available(), "url": self.url, "checked": self.checked, "error": self.error}
