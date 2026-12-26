"""Update check: tells you when a newer port.authority release exists, and what the last automatic install did.

Once per ``[updates] interval`` the daemon asks GitHub for the latest release of ``[updates] repo``, compares it
with the running version, and raises one alert (kind ``update``) per new version. Nothing about this host is
sent; it is a plain GET. The daemon itself never installs anything: hosts installed with scripts/install.sh are
updated by ``port-authority-update.timer`` (selfupdate.py), whose result this module reads and announces.
See docs/updates.md.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from pathlib import Path
from typing import Callable, Optional, Tuple

from . import __version__

log = logging.getLogger(__name__)


def parse_version(v: str) -> Tuple[int, ...]:
    m = re.match(r"v?(\d+(?:\.\d+)*)", (v or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else ()


class UpdateChecker:
    def __init__(self, cfg_getter: Callable, fetch: Optional[Callable] = None,
                 publish: Optional[Callable[[str, dict], None]] = None, current: str = __version__,
                 clock: Callable[[], float] = time.time, result_path: Optional[Callable[[], Path]] = None) -> None:
        self._cfg = cfg_getter
        self._result_path = result_path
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
        if not cfg.enabled or not cfg.repo:
            self.error = "update checks are off ([updates] enabled = false)"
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
                                       "body": f"{self.url}\n" + self._how_to_install()})
        return self.status()

    def _how_to_install(self) -> str:
        from .selfupdate import install_method
        if install_method() == "installer":
            if self.cfg.auto_install:
                return ("It installs itself once it has been out for a while (port-authority-update.timer); "
                        "to install now: sudo port-authority update --install. See docs/updates.md")
            return "Automatic installs are off; install it with: sudo port-authority update --install"
        return "Install it with your package manager, a new image or the installer. See docs/updates.md"

    def last_install(self) -> Optional[dict]:
        if self._result_path is None:
            return None
        try:
            doc = json.loads(self._result_path().read_text())
        except (OSError, ValueError):
            return None
        return doc if isinstance(doc, dict) else None

    def announce_install(self) -> Optional[dict]:
        """Raise one alert for the last automatic install (installed, rolled back, refused or failed)."""
        doc = self.last_install()
        if not doc or doc.get("announced") or doc.get("outcome") not in ("installed", "rolled_back", "refused", "failed"):
            return None
        doc["announced"] = True
        try:
            path = self._result_path() if self._result_path else None
            if path is not None:
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(doc, indent=1))
                tmp.replace(path)
        except OSError:
            log.warning("could not mark the update result as announced")
        outcome = doc["outcome"]
        alert = {"kind": "update", "ip": None,
                 "score": 40 if outcome == "installed" else 80,
                 "title": {"installed": "port.authority updated itself",
                           "rolled_back": "port.authority update rolled back",
                           "refused": "port.authority refused an unsigned or wrongly signed release",
                           "failed": "port.authority could not install an update"}[outcome],
                 "body": str(doc.get("message") or "")[:500] + "\nSee: port-authority update; docs/updates.md"}
        log.warning("%s: %s", alert["title"], doc.get("message"))
        if self.publish is not None:
            self.publish("alert", alert)
        return alert

    def available(self) -> bool:
        return self.latest is not None and bool(self.latest) and parse_version(self.latest) > parse_version(self.current)

    def _loop(self) -> None:
        self._stop.wait(30)  # let the alert channels start
        try:
            self.announce_install()
        except Exception:  # noqa: BLE001
            log.exception("could not read the last update result")
        self._stop.wait(270)  # not during start-up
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
        from .selfupdate import install_method
        last = self.last_install() or {}
        return {"enabled": self.cfg.enabled, "repo": self.cfg.repo, "running": self.current, "latest": self.latest,
                "update_available": self.available(), "url": self.url, "checked": self.checked, "error": self.error,
                "auto_install": bool(self.cfg.auto_install), "install_method": install_method(),
                "last_install": ({k: last.get(k) for k in ("outcome", "message", "version", "at")}
                                 if last.get("outcome") else None),
                "last_run": last.get("last_run")}
