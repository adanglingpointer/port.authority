"""Moving from monitor to enforce mode with less risk.

port.authority never switches itself into blocking because something looked suspicious: monitor mode
is a promise that nothing is blocked, a single false positive must not start blocking customers, and
an attacker must not be able to flip the mode by sending bad traffic. Three aids instead:

1. **Readiness prompt** (on). After ``readiness_after`` in monitor or selective mode the daemon reports
   what it would have blocked, how much of that you marked as false alarms, and whether switching
   looks safe. It suggests; a person runs ``port-authority mode enforce``.
   ``port-authority readiness`` shows the same report at any time.
2. **Selective mode** (``port-authority mode selective``). Blocks only the near-certain: signature
   rules with their own score at or above ``selective_min_score`` (the named-exploit signatures), the
   CVE shields, and your deny list. Everything else stays monitored.
3. **Emergency enforce** (off; ``emergency = true``). When the correlator confirms an incident of a
   configured severity (by default *critical*: an attack followed by post-exploitation activity, or a
   decoy credential being used), the daemon runs in enforce mode for ``emergency_duration``, alerts,
   and then returns to the mode it had. At most ``emergency_max_per_day`` times a day. A single
   suspicious request never triggers it. ``port-authority mode <anything>`` ends it at once.
"""
from __future__ import annotations

import logging
import threading
import time
from collections import Counter
from typing import Callable, Dict, List, Optional

from .store import would_block_rows

log = logging.getLogger(__name__)

LOOKBACK = 90 * 86400


def _clean_reason(reason: str) -> str:
    """'rule PA-1001 SQL injection: UNION SELECT (90)' -> 'PA-1001 SQL injection: UNION SELECT'."""
    r = reason[5:] if reason.startswith("rule ") else reason
    return r.rsplit(" (", 1)[0][:80] if r.endswith(")") else r[:80]


class ModeGovernor:
    def __init__(self, cfg_getter: Callable, store, runtime: dict, save_runtime: Callable[[], None],
                 base_mode: Callable[[], str], on_change: Callable[[], None],
                 publish: Optional[Callable[[str, dict], None]] = None,
                 selective_match: Optional[Callable[[List[str]], bool]] = None,
                 explain: Optional[Callable[[dict], Optional[str]]] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter           # the whole Config
        self.store = store
        self.runtime = runtime           # the daemon's persisted runtime state (runtime.json)
        self.save_runtime = save_runtime
        self.base_mode = base_mode       # the mode without an emergency override
        self.on_change = on_change
        self.publish = publish
        self.selective_match = selective_match or (lambda reasons: False)
        self.explain = explain           # LLM summary of the report (None when no LLM is configured)
        self.extra_emergency: Optional[Callable[[], bool]] = None  # autonomy level "autonomous" allows it too
        self.on_emergency: Optional[Callable[[dict], None]] = None  # told when autonomy (not the config) allowed it
        self.clock = clock
        self._lock = threading.Lock()
        self._stop = threading.Event()
        if "mode_since" not in runtime:
            runtime["mode_since"] = clock()
            self._save()

    @property
    def cfg(self):
        return self._cfg().automode

    def _save(self) -> None:
        try:
            self.save_runtime()
        except OSError as exc:
            log.warning("could not save the runtime state: %s", exc)

    def _alert(self, title: str, body: str, score: int) -> None:
        if self.publish is not None:
            self.publish("alert", {"kind": "mode", "ip": None, "score": score, "title": title, "body": body})

    def _audit(self, command: str, args: dict) -> None:
        try:
            self.store.add_audit(uid=None, user="port.authority", role=None, command=command, args=args, ok=True)
        except Exception:  # noqa: BLE001 - the audit trail must not stop a mode change
            log.debug("audit failed", exc_info=True)

    # ------------------------------------------------------------------ admin mode changes
    def mode_set_by_admin(self) -> Optional[dict]:
        """An explicit mode command: restart the readiness clock and end any emergency. Returns the ended one."""
        with self._lock:
            ended = self.runtime.pop("emergency", None)
            self.runtime["mode_since"] = self.clock()
            self.runtime.pop("readiness_notified", None)
        return ended

    # ------------------------------------------------------------------ 3. emergency enforce
    def emergency(self) -> Optional[dict]:
        em = self.runtime.get("emergency")
        return em if em and em.get("until", 0) > self.clock() else None

    def on_incident(self, _topic: str, inc: dict) -> None:
        cfg = self.cfg
        now = self.clock()
        allowed = cfg.emergency or (self.extra_emergency is not None and self.extra_emergency())
        if not allowed or inc.get("severity") not in cfg.emergency_severities:
            return
        with self._lock:
            if self.base_mode() == "enforce" or self.emergency() is not None:
                return
            recent = [t for t in self.runtime.get("emergency_log", []) if t > now - 86400]
            if len(recent) >= cfg.emergency_max_per_day:
                limit_hit = True
            else:
                limit_hit = False
                reason = f"{inc.get('severity')} incident #{inc.get('id')} ({inc.get('key')}): {inc.get('chain', '')}"[:300]
                self.runtime["emergency"] = {"started": now, "until": now + cfg.emergency_duration, "reason": reason,
                                             "incident": inc.get("id"), "previous": self.base_mode()}
                self.runtime["emergency_log"] = recent + [now]
        if limit_hit:
            log.warning("emergency enforce not started for incident #%s: already used %d times in 24h",
                        inc.get("id"), cfg.emergency_max_per_day)
            return
        self._save()
        minutes = int(cfg.emergency_duration // 60)
        log.warning("EMERGENCY: enforce mode for %d min after %s", minutes, reason)
        self._audit("mode.emergency", {"incident": inc.get("id"), "minutes": minutes})
        self.on_change()
        self._alert(f"EMERGENCY enforce mode for {minutes} min: incident #{inc.get('id')}",
                    f"{reason}\nport.authority is blocking as in enforce mode until the time is up, then returns to "
                    f"{self.base_mode()} mode. End it now with: port-authority mode {self.base_mode()}", 100)
        if self.on_emergency is not None and not cfg.emergency:
            self.on_emergency({"reason": reason, "until": now + cfg.emergency_duration})

    def end_emergency(self, by: str = "") -> bool:
        """End a running emergency now (returns False if there was none)."""
        with self._lock:
            em = self.runtime.pop("emergency", None)
        if em is None:
            return False
        self._save()
        log.warning("emergency enforce ended by %s; back to %s mode", by or "?", self.base_mode())
        self._audit("mode.emergency_end", {"by": by})
        self.on_change()
        return True

    def _expire_emergency(self) -> None:
        with self._lock:
            em = self.runtime.get("emergency")
            if not em or em.get("until", 0) > self.clock():
                return
            self.runtime.pop("emergency", None)
        self._save()
        log.warning("emergency enforce ended; back to %s mode", self.base_mode())
        self._audit("mode.emergency_end", {"incident": em.get("incident")})
        self.on_change()
        self._alert(f"Emergency enforce ended: back to {self.base_mode()} mode",
                    f"Started for: {em.get('reason')}\nBans made meanwhile stay until they expire "
                    "(port-authority ban ls). To keep blocking: port-authority mode enforce", 60)

    # ------------------------------------------------------------------ 1. readiness
    def readiness_report(self, explain: bool = False) -> dict:
        report = self._readiness()
        if explain:
            if self.explain is None:
                report["summary_error"] = "no LLM is configured ([llm] enabled = false)"
            else:
                # counts and rule names only: no payloads, no addresses
                facts = {k: report[k] for k in ("mode", "days", "required_days", "verdict", "why", "would_block",
                                                "sources", "false_positives", "confirmed", "unreviewed",
                                                "selective_would_block", "top_reasons", "false_positive_reasons")}
                try:
                    report["summary"] = self.explain(facts)
                except Exception as exc:  # noqa: BLE001 - budget, provider or network: the report still stands
                    report["summary_error"] = str(exc)[:200]
        return report

    def _readiness(self) -> dict:
        cfg = self.cfg
        now = self.clock()
        mode = self.base_mode()
        mode_since = float(self.runtime.get("mode_since") or now)
        since = max(mode_since, now - LOOKBACK)
        days = (now - mode_since) / 86400
        rows = would_block_rows(self.store, since) if mode != "enforce" else []
        fp = [r for r in rows if r[2] == "fp"]
        tp = sum(1 for r in rows if r[2] == "tp")
        reasons: Counter = Counter(_clean_reason(r[1][0]) if r[1] else "(no reason)" for r in rows)
        fp_reasons: Counter = Counter(_clean_reason(r[1][0]) if r[1] else "(no reason)" for r in fp)
        sources: Counter = Counter(r[0] for r in rows if r[0])
        selective = sum(1 for r in rows if self.selective_match(r[1]))
        need_days = cfg.readiness_after / 86400
        steps: List[str] = []
        if mode == "enforce":
            verdict, why = "enforcing", "already in enforce mode"
        elif len(fp) > cfg.readiness_max_false_positives:
            verdict = "not ready"
            why = (f"{len(fp)} of the {len(rows)} would-be blocks were marked as false positives; enforce mode would "
                   "have blocked those")
            steps = ["suppress or fix the rules behind them (port-authority suppress ..., or mark and retrain), then "
                     "look again: port-authority readiness"]
        elif days < need_days:
            verdict, why = "too early", f"{days:.1f} of {need_days:g} days in {mode} mode"
            steps = ["keep watching; mark what you review: port-authority mark <event id> fp|tp"]
        else:
            verdict = "ready"
            why = (f"{days:.0f} days in {mode} mode, {len(rows)} would-be blocks from {len(sources)} sources, "
                   + ("none" if not fp else str(len(fp))) + " marked as false positives")
            if rows and not (fp or tp):
                why += "; none of them has been reviewed yet"
                steps.append("look at a few first: port-authority events --min-score 90, then mark them fp or tp")
            if mode == "monitor":
                steps.append("cautious step: port-authority mode selective (blocks only exact exploit signatures, "
                             f"the CVE shields and your deny list: {selective} of these {len(rows)})")
            steps.append("full protection: port-authority mode enforce")
        return {"mode": mode, "mode_since": mode_since, "days": round(days, 1), "required_days": need_days,
                "verdict": verdict, "why": why, "next_steps": steps, "would_block": len(rows),
                "sources": len(sources), "false_positives": len(fp), "confirmed": tp,
                "unreviewed": len(rows) - len(fp) - tp, "selective_would_block": selective,
                "top_reasons": reasons.most_common(8), "false_positive_reasons": fp_reasons.most_common(8),
                "top_sources": sources.most_common(8), "emergency": self.emergency(),
                "emergency_enabled": cfg.emergency}

    def _readiness_prompt(self) -> None:
        cfg = self.cfg
        now = self.clock()
        if not cfg.readiness or self.base_mode() == "enforce":
            return
        since = float(self.runtime.get("mode_since") or now)
        if now - since < cfg.readiness_after or now - float(self.runtime.get("readiness_notified") or 0) < cfg.readiness_repeat:
            return
        rep = self.readiness_report()
        self.runtime["readiness_notified"] = now
        self._save()
        top = "; ".join(f"{n}x {r}" for r, n in rep["top_reasons"][:3]) or "nothing"
        body = (f"{rep['why']}.\nWould have blocked: {rep['would_block']} requests from {rep['sources']} sources "
                f"(top: {top}).\n" + "\n".join(f"- {s}" for s in rep["next_steps"])
                + "\nFull report: port-authority readiness")
        log.info("readiness: %s (%s)", rep["verdict"], rep["why"])
        self._alert(f"Enforce-mode readiness: {rep['verdict']}", body, 50)

    # ------------------------------------------------------------------ loop
    def tick(self) -> None:
        self._expire_emergency()
        self._readiness_prompt()

    def _loop(self) -> None:
        while not self._stop.wait(15):
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                log.exception("mode governor failed")

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-automode").start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> Dict[str, object]:
        em = self.emergency()
        return {"mode_since": self.runtime.get("mode_since"), "emergency": em, "emergency_enabled": self.cfg.emergency,
                "readiness_prompt": self.cfg.readiness}
