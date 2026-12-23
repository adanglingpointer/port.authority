"""Attack-chain correlation and campaign clustering.

**Incidents.** Individual events are tagged with a kill-chain stage:

    recon         honeypot hits, port scans, scanners, probes for sensitive files, decoy URLs
    credential    brute-force attempts
    exploit       high-confidence exploit signatures (SQLi, RCE, Log4Shell, imported/virtual-patch rules)
    access        a login succeeding after failures, a canary credential being used
    post_exploit  runtime alerts (a service spawning a shell), suspicious outbound connections,
                  decoy files being opened

Events from the same source within ``correlation.window`` form one incident. Severity rises
with the stages seen (``critical`` = exploit/access followed by post-exploitation). Local
post-exploitation events carry no attacker address, so they are linked to the most recent
exploit or access event in the preceding ``post_exploit_window``. That source is then banned
(``ban_on_post_exploit``, enforce mode) because the attack evidently worked.

**Campaigns.** When the same payload *shape* (digits, hex, IPs normalised away) arrives from
``campaigns.min_sources`` different addresses within ``campaigns.window``, it becomes a campaign.
New sources sending that shape score ``campaigns.score`` immediately, so the 6th, 50th and 500th
bot are blocked on their first request.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .config import CampaignConfig, CorrelationConfig
from .engine.normalize import escape_for_display, normalize
from .fsutil import atomic_write_json, load_state, need, need_all

log = logging.getLogger(__name__)

SEVERITY_ORDER = ["low", "medium", "high", "critical"]
_RULE = re.compile(r"^rule (PA-(\d)\d{3}|ET-\d+|VP-\d+|LOCAL-\S+|\S+)")


def stage_of(ev: dict) -> Optional[str]:
    sensor = ev.get("sensor", "")
    reasons = ev.get("reasons") or []
    text = " ".join(reasons).lower()
    score = int(ev.get("score", 0))
    if sensor in ("runtime", "memory", "ebpf", "outbound") or "decoy file" in text:
        return "post_exploit"
    if "canary credential" in text or "after" in text and "failed attempts" in text:
        return "access"
    if sensor == "authlog":
        return "credential"
    exploit = False
    for r in reasons:
        m = _RULE.match(r)
        if not m:
            continue
        family = m.group(2)
        if family == "8":
            continue  # recon rules
        if score >= 80:
            exploit = True
    if exploit or "campaign" in text:
        return "exploit"
    if sensor == "honeypot" or any(k in text for k in ("port scan", "error storm", "scanner", "probe", "decoy url")):
        return "recon"
    if score >= 90:
        return "exploit"
    return None


def severity_of(stages: List[str]) -> str:
    s = set(stages)
    if "post_exploit" in s and ({"exploit", "access"} & s):
        return "critical"
    if "access" in s and "canary" in "".join(stages):
        return "critical"
    if ("exploit" in s and "recon" in s) or ("credential" in s and "access" in s) or "access" in s:
        return "high"
    if len(s) >= 2:
        return "medium"
    return "low"


class Correlator:
    def __init__(self, cfg: CorrelationConfig, store, lists, bus=None, mode_getter: Callable[[], str] = lambda: "monitor",
                 ban_ttl: int = 7 * 86400) -> None:
        self.cfg = cfg
        self.store = store
        self.lists = lists
        self.bus = bus
        self.mode_getter = mode_getter
        self.ban_ttl = ban_ttl
        self._open: OrderedDict[str, dict] = OrderedDict()
        self._recent_attacks: Deque[Tuple[float, str, int, int, str]] = deque(maxlen=20_000)  # ts, ip, port, score, summary
        self._lock = threading.Lock()
        self.stats = {"incidents": 0, "linked_post_exploit": 0, "bans": 0}
        if bus is not None:
            bus.subscribe("event", lambda t, ev: self.on_event(ev))

    def _summary(self, ev: dict, stage: str) -> str:
        reason = (ev.get("reasons") or [""])[0]
        where = f"{ev.get('proto', '')}/{ev.get('dst_port')}" if ev.get("dst_port") else ev.get("sensor", "")
        return f"{stage}: {reason[:120]} ({where})"

    def on_event(self, ev: dict) -> Optional[dict]:
        if not self.cfg.enabled:
            return None
        stage = stage_of(ev)
        if stage is None:
            return None
        now = float(ev.get("ts") or time.time())
        direction = ev.get("direction", "in")
        attacker = ev.get("src_ip") if direction == "in" else None
        with self._lock:
            while self._recent_attacks and self._recent_attacks[0][0] < now - self.cfg.post_exploit_window:
                self._recent_attacks.popleft()
            if attacker and stage in ("exploit", "access"):
                self._recent_attacks.append((now, attacker, int(ev.get("dst_port") or 0), int(ev.get("score", 0)),
                                             self._summary(ev, stage)))
            linked = None
            if attacker is None and stage == "post_exploit" and self._recent_attacks:
                linked = max(self._recent_attacks, key=lambda a: (a[3], a[0]))
                attacker = linked[1]
                self.stats["linked_post_exploit"] += 1
        if attacker is None:
            attacker = f"host:{ev.get('process') or ev.get('src_ip') or 'local'}"[:120]
        inc = self._update(attacker, stage, ev, now, linked)
        if linked is not None and self.cfg.ban_on_post_exploit and self.mode_getter() == "enforce":
            ban = self.lists.ban(linked[1], ttl=self.ban_ttl, reason=f"post-exploitation linked to {linked[4][:100]}",
                                 added_by="correlator", score=100, escalate=True)
            if ban is not None:
                self.stats["bans"] += 1
        return inc

    def _update(self, key: str, stage: str, ev: dict, now: float, linked) -> dict:
        with self._lock:
            found = self._open.get(key)
            if found is not None and now - found["last_ts"] > self.cfg.window:
                found = None
            created = found is None
            inc: Dict[str, Any] = found if found is not None else {}
            if created:
                inc = {"id": None, "key": key, "first_ts": now, "last_ts": now, "severity": "low", "stages": [],
                       "timeline": [], "status": "open"}
                self.stats["incidents"] += 1
            before = inc["severity"]
            if stage not in inc["stages"]:
                inc["stages"].append(stage)
            inc["last_ts"] = max(inc["last_ts"], now)
            entry = {"ts": now, "stage": stage, "event_id": ev.get("id"), "summary": self._summary(ev, stage)}
            if linked is not None:
                entry["linked_to"] = linked[4]
            inc["timeline"].append(entry)
            inc["severity"] = severity_of(inc["stages"])
            self._open[key] = inc
            self._open.move_to_end(key)
            while len(self._open) > 20_000:
                self._open.popitem(last=False)
        if self.store is not None:
            inc["id"] = self.store.save_incident(inc)
        if (SEVERITY_ORDER.index(inc["severity"]) > SEVERITY_ORDER.index(before) or created) \
                and inc["severity"] in ("high", "critical") and self.bus is not None:
            chain = " → ".join(e["summary"].split(":")[0] for e in inc["timeline"][-6:])
            self.bus.publish("incident", {"id": inc["id"], "severity": inc["severity"], "key": key,
                                          "stages": list(inc["stages"]), "chain": chain})
            self.bus.publish("alert", {
                "kind": "incident", "ip": None if key.startswith("host:") else key, "score": 100,
                "title": f"{inc['severity'].upper()} incident #{inc['id']}: {key}",
                "body": f"chain: {chain}\n" + "\n".join(e["summary"] for e in inc["timeline"][-4:]),
            })
        return inc


# --------------------------------------------------------------------------- campaigns
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HEX = re.compile(r"\b[0-9a-f]{8,}\b")
_DIGITS = re.compile(r"\d+")
_SPACE = re.compile(r"\s+")


def payload_shape(text: str) -> Optional[str]:
    """Canonical 'shape' of a request: first line, normalised, variable parts masked."""
    if not text:
        return None
    first = normalize(text).split("\n", 1)[0][:400]
    first = _IPV4.sub("I", first)
    first = _HEX.sub("H", first)
    first = _DIGITS.sub("0", first)
    first = _SPACE.sub(" ", first).strip()
    if len(first) < 12:
        return None
    return first


# Signals that describe the client, not an attack in the request: on their own they must not turn a request shape
# into a campaign. Five scanners loading "/" with a model score of 0.6 made "GET / HTTP/1.1" a campaign, and every
# later visitor to the home page scored 92.
WEAK_REASON_PREFIXES = ("model p=", "user-agent claims", "fingerprint ", "binary payload", "protocol-confusion scan",
                        "source address", "headless/automation")
# A bare page load: the home page or one plain file in the site root (favicon, robots.txt, index.html), with at most
# one plain query parameter. Thousands of unrelated clients send these; they are never a payload.
_TRIVIAL_SHAPE = re.compile(r"^[a-z]{3,7} /(?:[a-z0-9_-]{1,40}\.(?:html?|ico|txt|xml|css|js|png|jpe?g|gif|svg|webp))?"
                            r"(?:\?[a-z0-9_]{1,20}=[a-z0-9_]{0,20})? http/[0-9.]+$")


def is_trivial_shape(shape: str) -> bool:
    return bool(_TRIVIAL_SHAPE.match(shape.lower()))


def has_attack_evidence(reasons) -> bool:
    """True unless every reason is a weak client-profile signal (no reasons at all counts as evidence: the caller
    decided the score)."""
    if not reasons:
        return True
    return any(not str(r).lower().startswith(WEAK_REASON_PREFIXES) for r in reasons)


def shape_id(shape: str) -> str:
    return hashlib.sha256(shape.encode("utf-8", "replace")).hexdigest()[:16]


class CampaignTracker:
    def __init__(self, cfg: CampaignConfig, state_dir: Optional[str], bus=None) -> None:
        self.cfg = cfg
        self.path = os.path.join(state_dir, "campaigns.json") if state_dir else None
        self.bus = bus
        self._candidates: OrderedDict[str, dict] = OrderedDict()
        self.active: Dict[str, dict] = {}
        self._lock = threading.Lock()
        self._next = 1
        self._load()
        if bus is not None:
            bus.subscribe("event", lambda t, ev: self.on_event(ev))

    def _load(self) -> None:
        def parse(data: dict):
            active = need_all(need(data.get("active", {}), dict, "active"), dict, "campaign")
            return active, int(data.get("next", len(active) + 1))
        loaded = load_state(self.path, "campaigns", parse)
        if loaded:
            self.active, self._next = loaded
            # campaigns saved by versions that let a bare page request become one
            for sid in [k for k, c in self.active.items() if is_trivial_shape(str(c.get("shape", "")))]:
                log.warning("dropping campaign %s: its shape %r is an ordinary page request",
                            self.active[sid].get("id"), self.active[sid].get("shape"))
                del self.active[sid]
                self._save()

    def _save(self) -> None:
        if self.path:
            atomic_write_json(self.path, {"active": self.active, "next": self._next}, what="campaigns")

    def on_event(self, ev: dict) -> Optional[dict]:
        if not self.cfg.enabled or ev.get("direction", "in") != "in" or int(ev.get("score", 0)) < self.cfg.min_score:
            return None
        shape = payload_shape(ev.get("excerpt") or "")
        if shape is None:
            return None
        if is_trivial_shape(shape) or not has_attack_evidence(ev.get("reasons")):
            return None  # nothing in the request itself is hostile: not a campaign signature
        sid = shape_id(shape)
        now = float(ev.get("ts") or time.time())
        with self._lock:
            if sid in self.active:
                camp = self.active[sid]
                camp["last_ts"] = now
                camp["hits"] = camp.get("hits", 0) + 1
                src = ev.get("src_ip")
                if src and src not in camp["sample_sources"] and len(camp["sample_sources"]) < 50:
                    camp["sample_sources"].append(src)
                    camp["sources"] += 1
                return None
            cand = self._candidates.setdefault(sid, {"sources": {}, "first_ts": now, "max_score": 0, "sample": shape})
            self._candidates.move_to_end(sid)
            cand["sources"][ev.get("src_ip")] = now
            cand["max_score"] = max(cand["max_score"], int(ev.get("score", 0)))
            cand["sources"] = {ip: t for ip, t in cand["sources"].items() if t >= now - self.cfg.window}
            while len(self._candidates) > 50_000:
                self._candidates.popitem(last=False)
            if len(cand["sources"]) < self.cfg.min_sources:
                return None
            camp = {"id": f"C-{self._next}", "shape_id": sid, "shape": shape[:300], "first_ts": cand["first_ts"],
                    "last_ts": now, "sources": len(cand["sources"]), "sample_sources": list(cand["sources"])[:50],
                    "max_score": cand["max_score"], "hits": len(cand["sources"])}
            self._next += 1
            self.active[sid] = camp
            del self._candidates[sid]
            self._save()
        log.warning("campaign %s detected: %d sources sending %s", camp["id"], camp["sources"], camp["shape"][:80])
        if self.bus is not None:
            self.bus.publish("alert", {"kind": "campaign", "ip": None, "score": camp["max_score"],
                                       "title": f"campaign {camp['id']}: {camp['sources']} sources, same payload",
                                       "body": f"shape: {camp['shape'][:200]}\nnew sources sending it are now blocked "
                                               f"on sight (score {self.cfg.score})"})
        return camp

    def score(self, normalized: str, raw: str, dst_port: Optional[int]) -> Tuple[int, List[str]]:
        if not self.active or not raw:
            return 0, []
        shape = payload_shape(escape_for_display(raw, 2000))
        if shape is None:
            return 0, []
        camp = self.active.get(shape_id(shape))
        if camp is None or time.time() - camp["last_ts"] > self.cfg.ttl or is_trivial_shape(shape):
            return 0, []
        return self.cfg.score, [f"matches active campaign {camp['id']} ({camp['sources']}+ sources)"]

    def expire(self) -> int:
        now = time.time()
        with self._lock:
            old = [sid for sid, c in self.active.items() if now - c["last_ts"] > self.cfg.ttl]
            for sid in old:
                del self.active[sid]
            if old:
                self._save()
        return len(old)

    def list(self) -> List[dict]:
        with self._lock:
            return sorted(self.active.values(), key=lambda c: -c["last_ts"])
