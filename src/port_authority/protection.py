"""Protection: the one setting most people need.

``[general] protection`` (or ``sudo port-authority protection <setting>``):

==================  =======================================================================================
``monitor-then-on`` The default. Watches and learns for ``monitor_first`` (24 hours), then turns itself On and
                    sends an alert with the command that undoes it. If you marked any of the would-be blocks as
                    false positives in that time it waits, and says so, until you have looked at them.
``on``              Blocks what is over the thresholds: enforce mode, so runtime and kernel blocking too
                    (each after its own learning period), and the AI helpers at ``assisted`` autonomy (short
                    bans that a signature or the model confirms, shadow-tested rules of its own).
``monitor``         Blocks nothing. Watches, learns and reports (``port-authority readiness``, the digest).
``off``             Removes its firewall rules and sends no alerts. Events are still logged on this host, so
                    ``port-authority events`` shows what it saw; one command turns it back on.
``custom``          ``[general] mode`` and ``[autonomy] level`` exactly as set (what a config.toml that sets
                    ``mode`` and not ``protection`` gets, so an existing setup does not change).
==================  =======================================================================================

The switch from monitor to On is by the clock, never by traffic: an attacker cannot trigger it. An explicit
``port-authority mode ...`` still wins over this setting until ``port-authority mode default``.
"""
from __future__ import annotations

import logging
import time
from typing import Callable, Dict, Optional

log = logging.getLogger(__name__)

SETTINGS = ("monitor-then-on", "on", "monitor", "off", "custom")
ALIASES = {"auto": "monitor-then-on", "monitor_then_on": "monitor-then-on", "monitor then on": "monitor-then-on"}
LABELS = {"monitor-then-on": "Monitor then On", "on": "On", "monitor": "Monitor", "off": "Off",
          "custom": "Custom ([general] mode)"}


def normalize(value: str) -> str:
    v = str(value or "").strip().lower()
    v = ALIASES.get(v, v)
    if v not in SETTINGS:
        raise ValueError(f"protection must be one of on, monitor, monitor-then-on (or auto), off, custom; got {value!r}")
    return v


class Protection:
    def __init__(self, cfg_getter: Callable, runtime: dict, save_runtime: Callable[[], None],
                 on_change: Callable[[], None], publish: Optional[Callable[[str, dict], None]] = None,
                 false_positives: Optional[Callable[[float], int]] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter            # the whole Config
        self.runtime = runtime            # the daemon's persisted runtime state
        self.save_runtime = save_runtime
        self.on_change = on_change
        self.publish = publish
        self.false_positives = false_positives or (lambda since: 0)
        self.clock = clock

    # ------------------------------------------------------------------ state
    def setting(self) -> str:
        chosen = self.runtime.get("protection")
        return chosen if chosen in SETTINGS else self._cfg().general.protection

    def source(self) -> str:
        return "runtime (port-authority protection)" if self.runtime.get("protection") in SETTINGS else "config.toml"

    def is_on(self) -> bool:
        s = self.setting()
        return s == "on" or (s == "monitor-then-on" and bool(self.runtime.get("protection_on_at")))

    def mode(self) -> Optional[str]:
        """The mode this setting asks for, or None for ``custom`` (then [general] mode applies)."""
        s = self.setting()
        if s == "custom":
            return None
        return "enforce" if self.is_on() else "monitor"

    def autonomy_level(self, configured: str) -> str:
        """While On, the AI helpers run at "assisted" unless [autonomy] level asks for more (or less: an
        explicit level other than the default "manual" is kept)."""
        if self.setting() == "custom" or configured != "manual":
            return configured
        return "assisted" if self.is_on() else "manual"

    def switches_at(self) -> Optional[float]:
        if self.setting() != "monitor-then-on" or self.runtime.get("protection_on_at"):
            return None
        since = self.runtime.get("protection_since")
        return float(since) + self._cfg().general.monitor_first if since else None

    # ------------------------------------------------------------------ changes
    def set(self, value: str, user: str = "admin") -> dict:
        """Choose a setting at run time ("default" goes back to config.toml). Clears a `mode` override."""
        now = self.clock()
        if str(value).strip().lower() == "default":
            self.runtime.pop("protection", None)
        else:
            self.runtime["protection"] = normalize(value)
        self.runtime.pop("mode", None)
        for key in ("protection_on_at", "protection_held"):
            self.runtime.pop(key, None)
        self.runtime["protection_since"] = now  # Monitor then On counts its 24 hours from here
        self.save_runtime()
        log.warning("protection set to %s by %s", self.setting(), user)
        self.on_change()
        return self.status()

    def tick(self) -> None:
        if self.setting() != "monitor-then-on" or self.runtime.get("protection_on_at"):
            return
        if self.runtime.get("mode"):
            return  # an admin chose a mode by hand: leave it alone
        now = self.clock()
        since = self.runtime.get("protection_since")
        if not since:
            self.runtime["protection_since"] = now
            self.save_runtime()
            return
        if now - float(since) < self._cfg().general.monitor_first:
            return
        fps = self.false_positives(float(since))
        if fps:
            if self.runtime.get("protection_held") != fps:
                self.runtime["protection_held"] = fps
                self.save_runtime()
                self._alert("Protection is staying in Monitor for now",
                            f"{fps} of the detections from the first monitoring period were marked as false positives, "
                            "so port.authority did not switch itself On. Look at them with `port-authority readiness`. "
                            "Turn it On when ready: sudo port-authority protection on", 60)
            return
        self.runtime["protection_on_at"] = now
        self.runtime.pop("protection_held", None)
        self.save_runtime()
        hours = round(self._cfg().general.monitor_first / 3600)
        log.warning("protection: monitoring period over, now On (enforce mode)")
        self._alert("Protection is now On",
                    f"After {hours} hours of monitoring, port.authority now blocks what is over its thresholds "
                    "(enforce mode). See what it does: port-authority events. "
                    "Back to monitoring only: sudo port-authority protection monitor", 70)
        self.on_change()

    def _alert(self, title: str, body: str, score: int) -> None:
        if self.publish is not None:
            self.publish("alert", {"kind": "mode", "ip": None, "score": score, "title": title, "body": body})

    def status(self) -> Dict[str, object]:
        s = self.setting()
        at = self.switches_at()
        return {"setting": s, "label": LABELS[s], "source": self.source(), "on": self.is_on(),
                "mode": self.mode(), "on_since": self.runtime.get("protection_on_at"),
                "switches_on_at": at, "held_false_positives": self.runtime.get("protection_held"),
                "mode_override": self.runtime.get("mode")}
