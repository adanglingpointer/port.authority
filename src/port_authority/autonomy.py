"""Graduated autonomy: what port.authority may do on its own, with a record and an undo for each action.

``[autonomy] level``:

* ``manual`` (default): nothing below happens; the AI proposes and you decide (the behaviour before
  this feature). Settings you turned on yourself, such as ``llm.auto_block``, still apply.
* ``assisted``: actions that are temporary or easy to reverse happen without waiting for you:
  1. **Corroborated short bans.** When the LLM calls an event malicious with at least
     ``llm.auto_block_confidence`` *and* a signature or the built-in model also flagged it, the source is
     banned for ``llm_ban_duration`` (1h), only in enforce or selective mode. The LLM alone never bans.
  2. **Shadow, then promote, virtual patches.** A patch the LLM wrote and the validator passed runs in
     shadow (it counts matches, blocks nothing) for ``patch_soak``. It is promoted only if it does not get
     in the way of ordinary traffic: it still passes validation against a fresh benign corpus, matched at
     most ``patch_max_shadow_hits`` requests, matched no request that nothing else found suspicious and
     that the web server answered normally, matched such otherwise-clean requests from at most
     ``patch_max_clean_sources`` sources, and the LLM calls each of those an attack. Otherwise it waits for
     you. For ``patch_watch`` after promotion the same counts go on; when they say the rule matches ordinary
     traffic and the LLM calls one of those requests harmless, the rule is taken out of service again and
     reported. (The counts alone do not do that: an attacker can produce them.)
  3. **Guarded retraining.** With ``[active_learning] enabled``, the model retrains on its schedule; a new
     model is only promoted if it is not worse on every hold-out set, and the old one is kept for undo.
* ``autonomous``: ``assisted`` plus
  4. **Monitor to selective.** When the readiness report says "ready", monitor mode switches to
     *selective* (exact exploit signatures, CVE shields and the deny list only). Never to full enforce.
  5. **Emergency enforce** on critical incidents, as ``[automode] emergency``.
* ``full``: ``autonomous`` plus
  6. **Selective to enforce.** After ``enforce_after`` in selective mode, when the readiness report says
     "ready" and none of its actions were reversed within ``breaker_window``, it switches to full enforce.
     A probation of ``enforce_probation`` follows: if you mark any event it blocked in that time as a false
     positive, it goes back to selective at once, counts that towards the breaker, and does not try enforce
     again until ``port-authority autonomy resume``.
  7. **Hot patches of its own** (``apply_hotpatches``; needs ``[hotpatch] enabled``). A hot patch switches
     one method of a running Java or Python program off, so the question before applying one is whether
     the program uses that method. For a draft the LLM wrote with at least ``hotpatch_min_confidence``:
     a. the method gets a call counter and is otherwise left exactly as it is (``observe``) for
        ``hotpatch_soak``;
     b. if the program called it even once, nothing is applied and you are told why (you can still
        approve it yourself);
     c. if it was never called, the patch goes into each process that has itself been watched, counter
        in place, for at least ``hotpatch_restart_soak`` without a call. That holds for programs started
        later too: they are watched first. A process that cannot be watched never gets the patch; one that
        calls the method while it is watched takes the patch out of all the others and back to a draft;
     d. for ``hotpatch_watch`` after that, a patched program that ends shortly after the patch (having run
        much longer before it) takes the patch out again everywhere and stops further hot patches until
        you look.
     With ``draft_hotpatches`` it also asks the LLM for a draft when the CVE scan finds a known-exploited
     vulnerability in an installed package (at most ``max_drafts_per_day``); most such advisories get the
     answer "no method patch fits", and that is remembered.

Guardrails at every level:

* every action goes into a ledger (``port-authority autonomy``) and can be undone (``... undo <id>``);
* at most ``max_actions_per_hour``; beyond that it stops and alerts once;
* if you reverse ``breaker_reverts`` of its actions within ``breaker_window`` (undo, unban, rejecting a
  promoted patch, changing the mode back) it drops itself to manual and tells you why;
  ``port-authority autonomy resume`` re-arms it, ``port-authority autonomy off`` stops it at once;
* allowlisted and ``never_ban`` addresses are never touched (the ban list itself refuses them);
* below ``full``, hot patches (including LLM drafts) are never observed, applied or approved by it;
* it never writes kernel rules, and the LLM never does either.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import threading
import time
from typing import Callable, List, Optional
from .fsutil import atomic_write_json, load_state, need, need_all

log = logging.getLogger(__name__)

LEVELS = ("manual", "assisted", "autonomous", "full")
MAX_LEDGER = 1000
MODE_RANK = {"monitor": 0, "selective": 1, "enforce": 2}


def corroborated(reasons: List[str]) -> Optional[str]:
    """The non-LLM detection that backs an LLM verdict, if any."""
    for r in reasons or []:
        if r.startswith("rule "):
            return r
        if r.startswith("model p="):
            try:
                if float(r.split("=", 1)[1].split()[0]) >= 0.5:
                    return r
            except ValueError:
                continue
    return None


class AutonomyManager:
    def __init__(self, cfg_getter: Callable, state_dir: Optional[str], *, runtime: dict,
                 save_runtime: Callable[[], None], lists=None, patches=None, publish=None,
                 base_mode: Callable[[], str] = lambda: "monitor", mode: Callable[[], str] = lambda: "monitor",
                 set_mode: Optional[Callable[[str, str], None]] = None,
                 readiness: Optional[Callable[[], dict]] = None,
                 restore_model: Optional[Callable[[Optional[str]], None]] = None,
                 emergency: Optional[Callable[[], Optional[dict]]] = None,
                 end_emergency: Optional[Callable[[str], bool]] = None,
                 store=None, clock: Callable[[], float] = time.time, hotpatch=None,
                 advisories: Optional[Callable[[], List[dict]]] = None) -> None:
        self._cfg = cfg_getter
        self.path = os.path.join(state_dir, "autonomy.json") if state_dir else None
        self.runtime = runtime
        self.save_runtime = save_runtime
        self.lists = lists
        self.patches = patches
        self.publish = publish
        self.base_mode = base_mode
        self.mode = mode
        self.set_mode = set_mode
        self.readiness = readiness
        self.restore_model = restore_model
        self.emergency = emergency
        self.end_emergency = end_emergency
        self.store = store
        self.clock = clock
        self.hotpatch = hotpatch          # HotpatchManager, or None
        self.advisories = advisories      # -> [{"cve": "CVE-...", "package": "...", "name": "..."}] known exploited
        self._lock = threading.RLock()
        self.ledger: List[dict] = []
        self._next = 1
        self._cap_alerted = 0.0
        self._stop = threading.Event()
        self._load()

    # ------------------------------------------------------------------ state
    @property
    def cfg(self):
        return self._cfg()

    def _load(self) -> None:
        def parse(data: dict):
            ledger = need_all(need(data.get("ledger", []), list, "ledger"), dict, "ledger")[-MAX_LEDGER:]
            for e in ledger:
                need(e["ts"], (int, float), "ts")
                need(e["id"], str, "id")
                need(e["kind"], str, "kind")
            return ledger, int(data.get("next", len(ledger) + 1))
        loaded = load_state(self.path, "autonomy ledger", parse, backup=True)
        if loaded:
            self.ledger, self._next = loaded

    def _save(self) -> None:
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path), mode=0o750, exist_ok=True)
        atomic_write_json(self.path, {"ledger": self.ledger[-MAX_LEDGER:], "next": self._next}, backup=True,
                          what="autonomy ledger", indent=1)

    def level(self) -> str:
        """Effective level: the configured one, unless stopped by the breaker or ``autonomy off``."""
        if self.runtime.get("autonomy_off") or self.runtime.get("autonomy_tripped"):
            return "manual"
        hook = getattr(self, "level_hook", None)  # the protection setting: "assisted" while On
        return hook(self.cfg.level) if hook is not None else self.cfg.level

    def allows(self, needed: str) -> bool:
        return LEVELS.index(self.level()) >= LEVELS.index(needed)

    def _alert(self, title: str, body: str, score: int = 60) -> None:
        if self.publish is not None:
            self.publish("alert", {"kind": "autonomy", "ip": None, "score": score, "title": title, "body": body})

    def _within_cap(self) -> bool:
        now = self.clock()
        recent = sum(1 for e in self.ledger if e["ts"] > now - 3600)
        if recent < self.cfg.max_actions_per_hour:
            return True
        if now - self._cap_alerted > 3600:
            self._cap_alerted = now
            self._alert("autonomy paused: hourly action limit reached",
                        f"{recent} autonomous actions in the last hour (max_actions_per_hour = "
                        f"{self.cfg.max_actions_per_hour}). Nothing more happens on its own until the hour rolls over. "
                        "Review them: port-authority autonomy")
        return False

    def _record(self, kind: str, target: str, reason: str, undo: dict, **extra) -> dict:
        with self._lock:
            if kind == "mode":  # the previous mode step is superseded, not reversed
                for e in self.ledger:
                    if e["kind"] == "mode" and e["state"] == "active":
                        e["state"] = "done"
            entry = {"id": f"A{self._next}", "ts": self.clock(), "kind": kind, "target": target, "reason": reason[:300],
                     "undo": undo, "state": "active", **extra}
            self._next += 1
            self.ledger.append(entry)
            self.ledger = self.ledger[-MAX_LEDGER:]
            self._save()
        log.warning("autonomy %s: %s %s (%s)", entry["id"], kind, target, reason)
        if self.publish is not None:
            self.publish("audit", {"command": f"autonomy.{kind}", "user": "autonomy", "target": target,
                                   "id": entry["id"], "reason": reason[:300]})
        return entry

    # ------------------------------------------------------------------ 1. corroborated short bans
    def consider_llm_ban(self, ip: str, verdict, reasons: List[str], score: int, event_id: Optional[int]) -> bool:
        if not self.allows("assisted") or self.lists is None:
            return False
        if verdict.verdict != "malicious" or verdict.confidence < self._llm_confidence():
            return False
        if self.mode() not in ("enforce", "selective"):
            return False
        backing = corroborated(reasons)
        if backing is None:
            return False
        if self.lists.is_banned(ip) or not self._within_cap():
            return False
        ttl = self.cfg.llm_ban_duration
        ban = self.lists.ban(ip, ttl=ttl, reason=f"autonomy: llm {verdict.attack_type} + {backing}"[:200],
                             added_by="autonomy", score=score)
        if ban is None:
            return False  # allowlisted / never_ban
        self._record("ban", ip, f"LLM: {verdict.attack_type} ({verdict.confidence:.0%}); backed by {backing}",
                     {"unban": ip}, expires=self.clock() + ttl, event_id=event_id)
        return True

    def _llm_confidence(self) -> float:
        return float(getattr(self, "llm_confidence", 0.9))

    # ------------------------------------------------------------------ 2. shadow patches
    def shadow_patches(self) -> bool:
        return self.allows("assisted")

    def on_patch_shadowed(self, patch: dict) -> None:
        self._record("patch_shadow", patch["id"], f"LLM-written rule '{patch['name']}' runs in shadow for "
                     f"{int(self.cfg.patch_soak // 3600)}h", {"reject_patch": patch["id"]})

    def _promote_patches(self) -> None:
        if self.patches is None:
            return
        self.patches.save_counters()
        if not self.allows("assisted"):
            return
        now = self.clock()
        for p in self.patches.list("shadow"):
            if now - float(p.get("shadow_since") or now) < self.cfg.patch_soak:
                continue
            hits = int(p.get("shadow_hits") or 0)
            if hits > self.cfg.patch_max_shadow_hits:
                problem = f"matched {hits} requests in shadow (limit {self.cfg.patch_max_shadow_hits}); too broad?"
            else:
                # would it get in the way of ordinary traffic? counts first, then a fresh benign corpus, and
                # last the LLM's opinion of whatever it matched that nothing else found suspicious
                problem = (self.patches.breaks_traffic(p["id"], self.cfg.patch_max_clean_sources)
                           or self.patches.revalidate(p["id"]) or self.patches.second_look(p["id"]))
            if problem:
                self.patches.hold(p["id"], problem)
                self._alert(f"virtual patch {p['id']} needs you", f"{p['name']}: {problem}\n"
                            f"Approve or reject: port-authority patch approve|reject {p['id']}", 50)
                continue
            if not self._within_cap():
                return
            self.patches.approve(p["id"], by="autonomy")
            self.patches.watch(p["id"], self.cfg.patch_watch)
            self._record("patch_promote", p["id"], f"'{p['name']}' passed {int(self.cfg.patch_soak // 3600)}h in shadow "
                         f"({hits} matches, none on ordinary traffic) and revalidation", {"reject_patch": p["id"]})

    def _watch_patches(self) -> None:
        """A promoted rule that turns out to match ordinary traffic is taken out of service again.

        The counts start the question; they do not answer it, because whoever the rule is aimed at can produce
        them. The LLM looks at what was matched: only if it calls one of those requests harmless does the rule
        go. If it calls them attacks the rule stays (it is doing its job); if it cannot be asked the rule
        stays too, and you are told to look."""
        if self.patches is None:
            return
        now = self.clock()
        for e in list(self.ledger):
            if e["kind"] != "patch_promote" or e["state"] != "active":
                continue
            p = next((x for x in self.patches.list("approved") if x["id"] == e["target"]), None)
            if p is None or float(p.get("watch_until") or 0) < now or p.get("watch_asked"):
                continue
            problem = self.patches.breaks_traffic(p["id"], self.cfg.patch_max_clean_sources)
            if not problem:
                continue
            harmless = self.patches.looks_benign(p["id"])
            if harmless is None or (harmless == "" and int(p.get("recounts") or 0) >= 3):
                self.patches.mark(p["id"], watch_asked=now)   # once: it stays in force, and a human looks
                self._alert(f"virtual patch {p['id']}: please look", f"'{p['name']}' was promoted by autonomy and has "
                            f"since {problem}. " + ("The LLM could not be asked whether those are attacks."
                                                    if harmless is None else "The LLM calls them attacks, again and again.")
                            + f" The rule stays in force. Look at what it matched: port-authority patch show {p['id']}; "
                            f"take it out: port-authority patch reject {p['id']}", 60)
                continue
            if harmless == "":
                self.patches.recount(p["id"])   # attacks, says the LLM: the rule is doing its job
                continue
            problem += f"; the LLM calls this one harmless: {harmless}"
            self.patches.hold(p["id"], "taken out of service: " + problem)
            e["state"], e["undone_by"], e["undone_at"] = "rolled back", problem[:200], now
            with self._lock:
                self._save()
            self._alert(f"virtual patch {p['id']} taken out of service",
                        f"'{p['name']}' was promoted by autonomy and has since {problem}. It no longer blocks. "
                        f"Look at it: port-authority patch show {p['id']}; put it back: port-authority patch approve "
                        f"{p['id']}", 70)
            self._count_revert(e, "its own rule matched ordinary traffic")

    # ------------------------------------------------------------------ 7. hot patches of its own (full)
    def _hotpatching(self) -> bool:
        return self.hotpatch is not None and self.allows("full") and bool(self.cfg.apply_hotpatches) \
            and not self.runtime.get("autonomy_hotpatch_blocked")

    def _draft_hotpatches(self) -> None:
        """Ask the LLM for a draft for each known-exploited CVE the scan found, a few a day, each once."""
        if not self._hotpatching() or not self.cfg.draft_hotpatches or self.advisories is None:
            return
        now = self.clock()
        tried = dict(self.runtime.get("autonomy_drafted") or {})
        today = sum(1 for t in tried.values() if t > now - 86400)
        # a CVE somebody already has a draft for (whatever became of it, a rejection included) is left alone
        known = {str(p.get("cve") or "").upper() for p in list(self.hotpatch.proposals.values())}
        for adv in self.advisories():
            cve = str(adv.get("cve") or "").upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve) or cve in tried or cve in known:   # (it goes into a URL)
                continue
            if today >= self.cfg.max_drafts_per_day or not self._within_cap():
                break
            tried[cve] = now
            today += 1
            try:
                prop = self.hotpatch.draft(url=self.cfg.advisory_url.replace("{id}", cve), by="autonomy")
            except Exception as exc:  # noqa: BLE001 - "no method patch fits", no LLM, fetch failed, budget
                log.info("autonomy: no hot patch draft for %s: %s", cve, str(exc)[:200])
                continue
            self._record("hotpatch_draft", prop["id"], f"draft for {cve} in {adv.get('package') or 'an installed package'}"
                         f" (known to be exploited): {prop.get('rationale', '')[:160]}", {"reject_hotpatch": prop["id"]})
        if tried != (self.runtime.get("autonomy_drafted") or {}):
            self.runtime["autonomy_drafted"] = dict(sorted(tried.items(), key=lambda kv: kv[1])[-500:])
            self.save_runtime()

    def _advance_hotpatches(self) -> None:
        """Draft -> observed -> applied, each step only when the one before showed it is safe."""
        if not self._hotpatching():
            return
        cfg = self.cfg
        now = self.clock()
        for prop in list(self.hotpatch.proposals.values()):
            pid_, state = prop["id"], prop["state"]
            if prop.get("by") != "autonomy":
                continue                          # a draft an admin asked for is the admin's to decide
            if state == "proposed" and not prop.get("held_because"):
                if float(prop.get("confidence") or 0) < cfg.hotpatch_min_confidence:
                    continue                      # the LLM is not sure of its own draft: a human decides
                if not self._within_cap():
                    return
                self.hotpatch.observe(pid_, by="autonomy")
                self._record("hotpatch_observe", pid_, f"counting calls of the method for {int(cfg.hotpatch_soak // 3600)}h; "
                             "nothing about it changes", {"reject_hotpatch": pid_})
            elif state == "observing" and prop.get("observe_by") == "autonomy":
                seen = self.hotpatch.observation(pid_)
                why = None
                if seen["calls"]:
                    why = (f"the running program called this method {seen['calls']} times while it was watched: "
                           "switching it off would break something that works")
                elif not seen["seconds"] and seen["problem"] and \
                        now - float(prop.get("observe_since") or now) >= cfg.hotpatch_soak:
                    why = (f"the method could not be watched properly in any process ({seen['problem']}), so it is not "
                           "known to be unused")
                waited = now - float(prop.get("observe_since") or now)
                if not why and not seen["processes"] and waited >= max(3 * cfg.hotpatch_soak, 3 * 86400):
                    # (an LLM can name a class or method that does not exist; such a draft can never be applied,
                    # and this is where it stops being looked for)
                    why = (f"no running program has had this method loaded in {int(waited // 86400)} days: the draft fits "
                           "nothing on this host")
                if why:
                    self.hotpatch.hold(pid_, why)
                    self._close("hotpatch_observe", pid_, "done")
                    self._alert(f"hot patch draft {pid_} was NOT applied", f"{why}.\nIf you want it anyway: "
                                f"sudo port-authority hotpatch approve {pid_}", 50)
                    continue
                if seen["seconds"] < cfg.hotpatch_soak or not seen["processes"] or not self._within_cap():
                    continue   # (no process has the method loaded: nothing to patch, and nothing learned yet)
                self.hotpatch.approve(pid_, by="autonomy", force=True, guard=cfg.hotpatch_restart_soak)
                prop["watch_until"] = now + cfg.hotpatch_watch
                self.hotpatch._save_proposals()
                self.hotpatch.ended.pop(pid_, None)
                self._close("hotpatch_observe", pid_, "done")
                self._record("hotpatch_apply", pid_, f"the method was watched for {int(seen['seconds'] // 3600)}h "
                             f"({seen['processes']} process(es)) and never called; it is switched off in each process "
                             f"that has itself been watched for {int(cfg.hotpatch_restart_soak // 60)} minutes"
                             + (f" (not watchable in some: {seen['problem'][:80]})" if seen["problem"] else ""),
                             {"reject_hotpatch": pid_})
            elif state == "approved" and prop.get("approved_by") == "autonomy" and now < float(prop.get("watch_until") or 0):
                # a program that had run for a good while and ends within minutes of the patch: take it out
                bad = [(before, after) for when, before, after in self.hotpatch.ended.get(pid_, [])
                       if before >= 600 and after <= 600]
                if not bad:
                    continue
                before, after = bad[0]
                self.hotpatch.reject(pid_, by="autonomy-rollback")
                self.hotpatch.remove(pid_)
                self.runtime["autonomy_hotpatch_blocked"] = {"ts": now, "patch": pid_}
                self.save_runtime()
                entry = self._close("hotpatch_apply", pid_, "rolled back")
                self._alert(f"hot patch {pid_} rolled back", f"A program that had been running for {int(before // 60)} "
                            f"minutes ended {int(after)} seconds after the patch was applied. The patch has been taken "
                            "out of every process, and autonomy applies no more hot patches until: port-authority "
                            "autonomy resume", 85)
                if entry is not None:
                    self._count_revert(entry, "a patched program ended right after its hot patch")

    def _close(self, kind: str, target: str, state: str) -> Optional[dict]:
        """Mark the latest active ledger entry of this kind and target as finished."""
        with self._lock:
            for e in reversed(self.ledger):
                if e["kind"] == kind and e["target"] == target and e["state"] == "active":
                    e["state"] = state
                    if state == "rolled back":
                        e["undone_by"], e["undone_at"] = "autonomy", self.clock()
                    self._save()
                    return e
        return None

    # ------------------------------------------------------------------ 3. retraining
    def allows_retrain(self) -> bool:
        return self.allows("assisted")

    def on_model_promoted(self, report: dict) -> None:
        self._record("retrain", "model", "retrained model promoted (not worse on any hold-out set)",
                     {"restore_model": report.get("previous_model")})

    # ------------------------------------------------------------------ 4. monitor -> selective
    def _maybe_selective(self) -> None:
        if not self.allows("autonomous") or self.set_mode is None or self.readiness is None:
            return
        if self.base_mode() != "monitor":
            return
        rep = self.readiness()
        if rep.get("verdict") != "ready" or not self._within_cap():
            return
        self.set_mode("selective", "autonomy")
        self._record("mode", "selective", f"readiness: {rep.get('why', '')}", {"mode": "monitor"})
        self._alert("autonomy switched monitor -> selective",
                    f"{rep.get('why', '')}\nSelective mode blocks only exact exploit signatures, the CVE shields and "
                    "your deny list. Undo: port-authority autonomy undo (or port-authority mode monitor)", 60)

    # ------------------------------------------------------------------ 6. selective -> enforce ("full")
    def _maybe_enforce(self) -> None:
        if not self.allows("full") or self.set_mode is None or self.readiness is None:
            return
        if self.base_mode() != "selective" or self.runtime.get("autonomy_enforce_blocked"):
            return
        cfg = self.cfg
        now = self.clock()
        since = float(self.runtime.get("mode_since") or now)
        if now - since < cfg.enforce_after:
            return
        reverts = [t for t in self.runtime.get("autonomy_reverts", []) if t > now - cfg.breaker_window]
        if reverts:
            return  # it was overruled recently: not the moment to widen its powers
        rep = self.readiness()
        if rep.get("verdict") != "ready" or not self._within_cap():
            return
        self.set_mode("enforce", "autonomy")
        self.runtime["autonomy_probation"] = {"since": now, "until": now + cfg.enforce_probation}
        self.save_runtime()
        self._record("mode", "enforce", f"{(now - since) / 86400:.0f} days in selective; readiness: {rep.get('why', '')}",
                     {"mode": "selective"})
        hours = int(cfg.enforce_probation // 3600)
        self._alert("autonomy switched selective -> ENFORCE",
                    f"{rep.get('why', '')}\nport.authority now blocks everything at or above the block threshold. "
                    f"For the next {hours}h, marking any blocked event as a false positive (port-authority mark <id> fp) "
                    "puts it back to selective at once. Undo now: port-authority autonomy undo, or "
                    "port-authority mode selective", 80)

    def _watch_probation(self) -> None:
        prob = self.runtime.get("autonomy_probation")
        if not prob:
            return
        now = self.clock()
        if now > prob["until"] or self.base_mode() != "enforce":
            self.runtime.pop("autonomy_probation", None)
            self.save_runtime()
            return
        if self.store is None:
            return
        blocked_fp = [e for e in self.store.list_events(limit=50, label="fp", since=prob["since"])
                      if any(k in (e.get("action") or "") for k in ("dropped", "banned", "limited", "throttled"))]
        if not blocked_fp:
            return
        ev = blocked_fp[0]
        self.runtime.pop("autonomy_probation", None)
        # it will not try enforce again by itself until an admin says so (port-authority autonomy resume)
        self.runtime["autonomy_enforce_blocked"] = {"ts": now, "event": ev["id"]}
        if self.set_mode is not None:
            self.set_mode("selective", "autonomy-probation")
        entry = next((e for e in reversed(self.ledger) if e["kind"] == "mode" and e["target"] == "enforce"), None)
        if entry is not None:
            entry["state"], entry["undone_by"], entry["undone_at"] = "rolled back", f"false positive #{ev['id']}", now
            with self._lock:
                self._save()
            self._count_revert(entry, f"enforce blocked event #{ev['id']}, marked as a false positive")
        self._alert("autonomy rolled ENFORCE back to selective",
                    f"Event #{ev['id']} from {ev.get('src_ip')} was blocked in enforce mode and you marked it as a "
                    "false positive during the probation period. Selective mode is back on, and it will not switch "
                    "to enforce by itself again until: port-authority autonomy resume", 80)

    # ------------------------------------------------------------------ 5. emergency enforce
    def allows_emergency(self) -> bool:
        return self.allows("autonomous")

    def on_emergency(self, em: dict) -> None:
        """The mode governor started an emergency that only this level allowed: put it in the ledger."""
        self._record("emergency", "enforce", em.get("reason", ""), {"end_emergency": True}, expires=em.get("until"))

    # ------------------------------------------------------------------ undo and the breaker
    def _reverse(self, entry: dict) -> None:
        undo = entry.get("undo") or {}
        if "unban" in undo and self.lists is not None:
            if self.lists.is_banned(undo["unban"]):
                self.lists.unban(undo["unban"])
        if "reject_patch" in undo and self.patches is not None:
            try:
                self.patches.reject(undo["reject_patch"], by="autonomy-undo")
            except KeyError:
                pass
        if "mode" in undo and self.set_mode is not None:
            self.set_mode(undo["mode"], "autonomy-undo")
        if "restore_model" in undo and self.restore_model is not None:
            self.restore_model(undo["restore_model"])
        if "end_emergency" in undo and self.end_emergency is not None:
            self.end_emergency("autonomy-undo")
        if "reject_hotpatch" in undo and self.hotpatch is not None:
            try:
                self.hotpatch.reject(undo["reject_hotpatch"], by="autonomy-undo")
                self.hotpatch.remove(undo["reject_hotpatch"])   # out of the processes now, not at the next pass
            except KeyError:
                pass

    def undo(self, entry_id: str, by: str = "") -> dict:
        with self._lock:
            entry = next((e for e in self.ledger if e["id"] == entry_id), None)
            if entry is None:
                raise KeyError(entry_id)
            if entry["state"] != "active":
                return entry
            entry["state"], entry["undone_by"], entry["undone_at"] = "undone", by, self.clock()
            self._save()
        self._reverse(entry)
        self._count_revert(entry, f"undone by {by or 'an admin'}")
        return entry

    def _count_revert(self, entry: dict, how: str) -> None:
        cfg = self.cfg
        now = self.clock()
        with self._lock:
            log_ = [t for t in self.runtime.get("autonomy_reverts", []) if t > now - cfg.breaker_window] + [now]
            self.runtime["autonomy_reverts"] = log_
            tripped = len(log_) >= cfg.breaker_reverts and not self.runtime.get("autonomy_tripped")
            if tripped:
                self.runtime["autonomy_tripped"] = {"ts": now, "reason": f"{len(log_)} actions reversed within "
                                                    f"{int(cfg.breaker_window // 3600)}h (last: {entry['id']} {how})"}
        self.save_runtime()
        if tripped:
            log.warning("autonomy stopped itself: %s", self.runtime["autonomy_tripped"]["reason"])
            self._alert("autonomy stopped itself (back to manual)",
                        f"{self.runtime['autonomy_tripped']['reason']}. Its judgement disagreed with yours too often. "
                        "Nothing happens on its own until: port-authority autonomy resume", 80)

    def _watch_reversals(self) -> None:
        """Notice when an admin reversed an action by hand (unban, reject, mode change)."""
        now = self.clock()
        changed = False
        for e in list(self.ledger):
            if e["state"] != "active":
                continue
            how = None
            if e["kind"] == "ban":
                if now >= float(e.get("expires") or 0):
                    e["state"] = "expired"
                    changed = True
                elif self.lists is not None and not self.lists.is_banned(e["target"]):
                    how = "unbanned by hand"
            elif e["kind"] in ("patch_shadow", "patch_promote") and self.patches is not None:
                st = self.patches.status_of(e["target"])
                if e["kind"] == "patch_shadow" and st in ("approved", "held"):
                    e["state"] = "done"
                    changed = True
                elif st in ("rejected", None):
                    how = "patch rejected or removed by hand"
            elif e["kind"] == "mode" and self.base_mode() != e["target"]:
                if MODE_RANK.get(self.base_mode(), 0) > MODE_RANK.get(e["target"], 0):
                    e["state"] = "done"   # you went further than it did: agreement, not a reversal
                    changed = True
                else:
                    how = f"mode changed back to {self.base_mode()} by hand"
            elif e["kind"] in ("hotpatch_draft", "hotpatch_observe", "hotpatch_apply") and self.hotpatch is not None:
                prop = self.hotpatch.proposals.get(e["target"])
                st = prop["state"] if prop else None
                if st in ("rejected", None) and (prop or {}).get("rejected_by") not in ("autonomy-rollback", "autonomy-undo"):
                    how = "hot patch rejected or removed by hand"
                elif e["kind"] == "hotpatch_apply" and st == "proposed" and (prop or {}).get("guard_tripped"):
                    # the hot patch manager took it back itself: a process it was still watching called the method
                    e["state"], e["undone_by"], e["undone_at"] = "rolled back", "a program uses the method", now
                    changed = True
                    self._count_revert(e, "a program turned out to use the method")
                elif e["kind"] == "hotpatch_draft" and st in ("observing", "approved"):
                    e["state"] = "done"
                    changed = True
                elif e["kind"] == "hotpatch_apply" and now >= float((prop or {}).get("watch_until") or 0):
                    e["state"] = "done"   # the watch period passed without trouble
                    changed = True
            elif e["kind"] == "emergency":
                if now >= float(e.get("expires") or 0):
                    e["state"] = "expired"
                    changed = True
                elif self.emergency is not None and self.emergency() is None:
                    how = "emergency ended by hand"
            if how:
                e["state"], e["undone_by"], e["undone_at"] = "reverted", how, now
                changed = True
                self._count_revert(e, how)
        if changed:
            with self._lock:
                self._save()

    def off(self, by: str = "") -> dict:
        self.runtime["autonomy_off"] = {"ts": self.clock(), "by": by}
        self.save_runtime()
        return self.status()

    def resume(self, by: str = "") -> dict:
        self.runtime.pop("autonomy_off", None)
        self.runtime.pop("autonomy_tripped", None)
        self.runtime.pop("autonomy_enforce_blocked", None)
        self.runtime.pop("autonomy_hotpatch_blocked", None)
        self.runtime["autonomy_reverts"] = []
        self.save_runtime()
        log.warning("autonomy re-armed by %s", by)
        return self.status()

    # ------------------------------------------------------------------ loop
    def tick(self) -> None:
        # each step on its own: one that fails (a damaged state file, a bug) must not keep the others from
        # running, least of all the ones that take something back
        for step in (self._watch_probation, self._watch_reversals, self._promote_patches, self._watch_patches,
                     self._draft_hotpatches, self._advance_hotpatches, self._maybe_selective, self._maybe_enforce):
            try:
                step()
            except Exception:  # noqa: BLE001
                log.exception("autonomy: %s failed", step.__name__)

    def _loop(self) -> None:
        while not self._stop.wait(30):
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                log.exception("autonomy tick failed")

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-autonomy").start()

    def stop(self) -> None:
        self._stop.set()

    def status(self, limit: int = 20) -> dict:
        cfg = self.cfg
        now = self.clock()
        return {"configured": cfg.level, "level": self.level(), "off": self.runtime.get("autonomy_off"),
                "tripped": self.runtime.get("autonomy_tripped"),
                "reverts_in_window": len([t for t in self.runtime.get("autonomy_reverts", [])
                                          if t > now - cfg.breaker_window]),
                "breaker_reverts": cfg.breaker_reverts, "actions_last_hour": sum(1 for e in self.ledger
                                                                                 if e["ts"] > now - 3600),
                "max_actions_per_hour": cfg.max_actions_per_hour, "probation": self.runtime.get("autonomy_probation"),
                "enforce_blocked": self.runtime.get("autonomy_enforce_blocked"),
                "hotpatch_blocked": self.runtime.get("autonomy_hotpatch_blocked"),
                "recent": list(reversed(self.ledger))[:limit]}


def backup_model(model_path: str) -> Optional[str]:
    """Keep the model that is about to be replaced; returns its backup path (None if there was none)."""
    if not os.path.exists(model_path):
        return None
    backup = model_path + ".previous.gz"
    shutil.copy2(model_path, backup)
    return backup
