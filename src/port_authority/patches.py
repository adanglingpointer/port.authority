"""LLM-written virtual patches.

When something is judged malicious but no signature caught it (the model, the LLM, a
honeypot or a campaign did), port.authority can ask the LLM to write a narrow regex
signature for it. A proposal becomes a *virtual patch* only after it passes validation:

1. it compiles, is short, and avoids nested quantifiers;
2. it runs inside a separate, time-limited Python process against pathological inputs, so a
   catastrophic-backtracking (ReDoS) pattern is rejected instead of freezing the daemon;
3. it matches every request that triggered it;
4. it matches at most ``patches.max_false_positives`` of the benign corpus. That corpus is the
   bundled benign seed traffic, every event an admin labelled a false positive, and up to
   ``max_validation_lines`` lines from your own access logs (``patches.validation_logs``).

Validated proposals stay ``pending`` until an admin runs ``port-authority patch approve ID``,
unless ``auto_approve`` is set. Approved patches score like signatures (rule id ``VP-N``),
appear in the event reasons, and expire after ``patches.ttl`` unless re-approved.
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .fsutil import STATE_ERRORS, atomic_write_json, load_state, need, need_all, set_aside
from .config import PatchConfig
from .engine.normalize import normalize
from .llm.budget import BudgetExceeded
from .llm.prompting import extract_json, fenced_prompt

log = logging.getLogger(__name__)

MAX_PATTERN_LEN = 300
VALIDATE_TIMEOUT = 8.0
_NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)[+*{]")

SYSTEM_PROMPT = """You write narrow detection signatures for a web/network intrusion prevention system.
Given one or more malicious requests, write ONE Python regular expression that matches the attack
technique they share, but would not match ordinary traffic to the same application.

The regex is applied (case-insensitively) to the request after normalisation: URL-decoded (repeatedly),
HTML entities decoded, lower-cased, whitespace collapsed. Rules:
- target the exploit technique (the dangerous token sequence), not incidental parts such as the host,
  random values, IP addresses or the user agent;
- at most 200 characters; no nested quantifiers such as (a+)+ ; prefer bounded repeats like .{0,40};
- do not anchor with ^ or $.

Respond with ONLY this JSON object:
{"pattern": "...", "name": "short description (max 60 chars)", "category": "<one of sqli, xss, rce, traversal, ...>",
 "score": <integer from 80 to 100>, "explanation": "one sentence"}
Every value is a JSON string in double quotes, except score, which is a number."""

# Runs in a separate interpreter (python -I) so a catastrophic regex can be killed by timeout.
_VALIDATOR = r"""
import json, re, sys, time
req = json.load(sys.stdin)
pat = re.compile(req["pattern"], re.I)
evil = []
alphabet = sorted(set(c for c in req["pattern"] if c.isprintable() and c not in "\\^$()[]{}|?*+.")) or ["a"]
for c in alphabet[:40] + ["a", " ", "/", "%", "'", "0"]:
    evil += [c * 4000 + "\x00", (c + " ") * 2000 + "\x00"]
for i in range(0, len(alphabet), 2):
    evil.append(("".join(alphabet[i:i + 2]) or "a") * 2500 + "\x00")
t0 = time.monotonic()
for s in evil:
    pat.search(s)
slow = time.monotonic() - t0
matched = [bool(pat.search(t)) for t in req["triggers"]]
fps = []
for i, t in enumerate(req["benign"]):
    if pat.search(t):
        fps.append(i)
        if len(fps) > 20:
            break
print(json.dumps({"evil_seconds": slow, "matched": matched, "false_positives": fps}))
"""


class ValidationError(ValueError):
    pass


def static_check(pattern: str) -> re.Pattern:
    if not pattern or len(pattern) > MAX_PATTERN_LEN:
        raise ValidationError(f"pattern must be 1-{MAX_PATTERN_LEN} characters")
    if _NESTED_QUANT.search(pattern):
        raise ValidationError("nested quantifier (ReDoS risk)")
    if re.search(r"\\[1-9]|\(\?P=", pattern):
        raise ValidationError("back-references are not allowed")
    try:
        compiled = re.compile(pattern, re.I)
    except re.error as exc:
        raise ValidationError(f"invalid regex: {exc}") from None
    if compiled.search(""):
        raise ValidationError("pattern matches the empty string")
    if compiled.search("get / http/1.1\nhost: example.com"):
        raise ValidationError("pattern matches a trivial request")
    return compiled


def sandbox_check(pattern: str, triggers: List[str], benign: List[str], timeout: float = VALIDATE_TIMEOUT) -> dict:
    payload = json.dumps({"pattern": pattern, "triggers": triggers, "benign": benign})
    try:
        proc = subprocess.run([sys.executable, "-I", "-c", _VALIDATOR], input=payload, capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValidationError(f"pattern took longer than {timeout:.0f}s on test inputs (catastrophic backtracking)") from None
    if proc.returncode != 0:
        raise ValidationError(f"validator failed: {proc.stderr.strip().splitlines()[-1:]}")
    out = json.loads(proc.stdout)
    if out["evil_seconds"] > 1.0:
        raise ValidationError(f"pattern is slow on adversarial input ({out['evil_seconds']:.2f}s)")
    return out


class PatchManager:
    def __init__(self, cfg_getter: Callable[[], PatchConfig], state_dir: Optional[str], *, gateway=None,
                 store=None, bus=None, benign_corpus: Optional[Callable[[], List[str]]] = None) -> None:
        self._cfg = cfg_getter
        self.path = os.path.join(state_dir, "virtual_patches.json") if state_dir else None
        self.gateway = gateway
        self.store = store
        self.bus = bus
        self._benign_source = benign_corpus
        self._benign_cache: Optional[Tuple[float, List[str]]] = None
        self.patches: Dict[str, dict] = {}
        self._compiled: List[Tuple[str, re.Pattern, dict]] = []
        self._lock = threading.Lock()
        self._seen = threading.local()        # what score() matched, for observe() later in the same evaluation
        self._next = 1
        self._proposed_today: Tuple[str, int] = ("", 0)
        self.stats = {"proposed": 0, "rejected_validation": 0, "hits": 0}
        self._shadow: List[Tuple[str, re.Pattern, dict]] = []
        self.autonomy: Optional[Any] = None  # AutonomyManager: LLM patches start in shadow when it allows
        self._load()

    @property
    def cfg(self) -> PatchConfig:
        return self._cfg()

    # ------------------------------------------------------------------ persistence
    def _load(self) -> None:
        def parse(data: dict):
            patches = need_all(need(data.get("patches", {}), dict, "patches"), dict, "patch")
            for patch in patches.values():
                need(patch["pattern"], str, "pattern")
                need(patch.get("status", ""), str, "status")
            return patches, int(data.get("next", len(patches) + 1))
        loaded = load_state(self.path, "virtual patches", parse, backup=True)
        if loaded:
            self.patches, self._next = loaded
        try:
            self._rebuild()
        except STATE_ERRORS as exc:  # a stored patch this version cannot compile: none is better than no start
            if self.path:
                set_aside(self.path, "virtual patches", exc)
            self.patches, self._next = {}, 1
            self._rebuild()

    def _save(self) -> None:
        if not self.path:
            return
        atomic_write_json(self.path, {"patches": self.patches, "next": self._next}, backup=True,
                          what="virtual patches", indent=1)

    def _rebuild(self) -> None:
        now = time.time()
        compiled: list = []
        shadow: list = []
        for pid, p in self.patches.items():
            if p["status"] in ("approved", "shadow") and p.get("expires", now + 1) > now:
                try:
                    (compiled if p["status"] == "approved" else shadow).append((pid, re.compile(p["pattern"], re.I), p))
                except re.error:
                    continue
        self._compiled = compiled
        self._shadow = shadow

    # ------------------------------------------------------------------ scoring
    def score(self, normalized: str, raw: str, dst_port: Optional[int]) -> Tuple[int, List[str]]:
        self._seen.matched = matched = []     # for observe(), which runs later in the same evaluation
        if not normalized:
            return 0, []
        for _pid, pat, p in self._shadow:  # shadow patches count, they never score
            if pat.search(normalized):
                p["shadow_hits"] = p.get("shadow_hits", 0) + 1
                if len(p.setdefault("shadow_samples", [])) < 10:
                    p["shadow_samples"].append(normalized[:300])
                matched.append((p, normalized[:300]))
        if not self._compiled:
            return 0, []
        best, reasons = 0, []
        for pid, pat, p in self._compiled:
            if pat.search(normalized):
                best = max(best, p["score"])
                reasons.append(f"rule {pid} {p['name']} ({p['score']}, virtual patch)")
                p["hits"] = p.get("hits", 0) + 1
                self.stats["hits"] += 1
                if p.get("watch_until", 0) > time.time():
                    matched.append((p, normalized[:300]))
        return best, reasons[:3]

    # ------------------------------------------------------------------ validation
    def observe(self, obs, content) -> Tuple[int, List[str]]:
        """Pipeline observer: was a request that one of our rules matched suspicious to anything else?

        A rule written for an attack should match requests that look like attacks. One that (also) matches
        requests which no signature and not the model found odd, from several sources, or which the web
        server answered normally, is matching the application's ordinary traffic - and blocking that is how
        a patch breaks a working application. Counted for rules in shadow, and for a while after promotion."""
        matched = getattr(self._seen, "matched", None)
        if not matched:
            return 0, []
        self._seen.matched = []
        if not (obs.payload or obs.text):
            return 0, []      # nothing was scored for this observation: what is left over belongs to another
        # anything else that had something to say about it: a signature, a CVE shield, a CRS rule, the model
        others = [r for r in content.reasons if "virtual patch)" not in r and not r.startswith("model p=")]
        if others or (content.model_probability or 0.0) >= 0.5:
            return 0, []
        served = obs.http_status is not None and 200 <= obs.http_status < 400
        with self._lock:
            for p, sample in matched:
                p["clean_hits"] = p.get("clean_hits", 0) + 1
                sources = p.setdefault("clean_sources", [])
                if obs.src_ip not in sources and len(sources) < 50:
                    sources.append(obs.src_ip)
                if served:
                    p["served_hits"] = p.get("served_hits", 0) + 1
                samples = p.setdefault("clean_samples", [])
                if sample not in samples and len(samples) < 5:
                    samples.append(sample)
        return 0, []

    def breaks_traffic(self, pid: str, max_sources: int) -> Optional[str]:
        """Why this rule would get in the way of ordinary traffic, going by what it matched so far; or None."""
        p = self.patches.get(pid)
        if p is None:
            return "patch no longer exists"
        if p.get("served_hits"):
            return (f"matched {p['served_hits']} requests that nothing else found suspicious and that the web server "
                    "answered normally")
        if len(p.get("clean_sources") or []) > max_sources:
            return (f"matched requests from {len(p['clean_sources'])} sources that nothing else found suspicious "
                    f"(limit {max_sources}): this looks like ordinary traffic")
        return None

    def _verdicts(self, pid: str) -> List[Tuple[str, str]]:
        """(sample, the LLM's verdict) for the requests the rule matched that nothing else found suspicious.
        Raises when the LLM cannot be asked."""
        p = self.patches.get(pid)
        samples = list((p or {}).get("clean_samples") or [])
        if not samples:
            return []
        if self.gateway is None:
            raise RuntimeError("no LLM is available")
        import secrets as pysecrets
        from .llm.reviewer import SYSTEM_PROMPT, ReviewRequest, build_user_prompt, parse_verdict, redact
        out = []
        for sample in samples:
            req = ReviewRequest(event_id=None, src_ip="", dst_port=0, proto="tcp", sensor="weblog", score=0,
                                reasons=[], excerpt=redact(sample))   # other people's credentials stay here
            user = build_user_prompt(req, send_payload=True, send_source_ip=False, nonce=pysecrets.token_hex(8))
            verdict = parse_verdict(self.gateway.complete("review", SYSTEM_PROMPT, user).text)
            out.append((sample, "uncertain" if verdict.error else verdict.verdict))
        return out

    def second_look(self, pid: str) -> Optional[str]:
        """Before promotion: ask the LLM about the requests the rule matched that nothing else found
        suspicious. Returns the problem if it does not call every one of them an attack (or cannot be
        asked), None if there were none or all are attacks."""
        try:
            verdicts = self._verdicts(pid)
        except Exception as exc:  # noqa: BLE001 - budget, network, provider
            return ("matched requests that nothing else found suspicious, and the LLM could not look at them "
                    f"({str(exc)[:120]})")
        for sample, verdict in verdicts:
            if verdict != "malicious":
                return f"the LLM judged a request this rule matched as {verdict}: {sample[:120]}"
        return None

    def looks_benign(self, pid: str) -> Optional[str]:
        """After promotion, when the counts say the rule matches ordinary traffic: does the LLM agree?
        Returns the request it calls harmless; "" if it calls none of them harmless; None if it cannot be asked.

        Only a clear "benign" takes a rule that is in force out again. Counts alone must not: whoever the rule
        is aimed at can produce them (the same attack from a handful of addresses), and so could switch the
        rule off."""
        try:
            verdicts = self._verdicts(pid)
        except Exception as exc:  # noqa: BLE001
            log.info("patch %s: the LLM could not look at what it matched: %s", pid, str(exc)[:200])
            return None
        for sample, verdict in verdicts:
            if verdict == "benign":
                return sample[:120]
        return ""

    def mark(self, pid: str, **fields) -> None:
        with self._lock:
            p = self.patches.get(pid)
            if p is not None:
                p.update(fields)
                self._save()

    def recount(self, pid: str) -> int:
        """Start counting matches on otherwise clean requests afresh; returns how often that has happened."""
        with self._lock:
            p = self.patches.get(pid)
            if p is None:
                return 0
            for key in ("clean_hits", "served_hits", "clean_sources", "clean_samples"):
                p.pop(key, None)
            p["recounts"] = int(p.get("recounts") or 0) + 1
            self._save()
            return p["recounts"]

    def watch(self, pid: str, seconds: float) -> None:
        """After promotion: keep counting matches on otherwise clean requests for this long."""
        with self._lock:
            p = self.patches.get(pid)
            if p is None:
                return
            for key in ("clean_hits", "served_hits", "clean_sources", "clean_samples", "recounts", "watch_asked"):
                p.pop(key, None)
            p["watch_until"] = time.time() + seconds
            self._save()

    def _benign(self) -> List[str]:
        now = time.time()
        if self._benign_cache and now - self._benign_cache[0] < 3600:
            return self._benign_cache[1]
        corpus: List[str] = []
        if self._benign_source is not None:
            corpus += self._benign_source()
        else:
            from .engine.seed_data import samples
            train, test = samples()
            corpus += [normalize(text) for text, label in train + test if label == 0]
        if self.store is not None:
            corpus += [normalize(e.get("excerpt") or "") for e in self.store.list_events(limit=500, label="fp")]
        budget = self.cfg.max_validation_lines
        for path in self.cfg.validation_logs:
            try:
                with open(path, errors="replace") as fh:
                    for line in fh:
                        if budget <= 0:
                            break
                        m = re.search(r'"([A-Z]{3,7} [^"]{1,2000} HTTP/[0-9.]+)"', line)
                        if m:
                            corpus.append(normalize(m.group(1)))
                            budget -= 1
            except OSError as exc:
                log.warning("cannot read validation log %s: %s", path, exc)
        corpus = [c for c in corpus if c]
        self._benign_cache = (now, corpus)
        return corpus

    def validate(self, pattern: str, triggers: List[str]) -> dict:
        static_check(pattern)
        norm_triggers = [normalize(t) for t in triggers if t]
        if not norm_triggers:
            raise ValidationError("no trigger samples")
        benign = self._benign()
        out = sandbox_check(pattern, norm_triggers, benign)
        if not all(out["matched"]):
            raise ValidationError(f"does not match {out['matched'].count(False)} of {len(norm_triggers)} trigger samples")
        if len(out["false_positives"]) > self.cfg.max_false_positives:
            sample = benign[out["false_positives"][0]][:120]
            raise ValidationError(f"matches {len(out['false_positives'])}+ benign samples, e.g. {sample!r}")
        return {"benign_tested": len(benign), "false_positives": len(out["false_positives"]),
                "adversarial_seconds": round(out["evil_seconds"], 3)}

    # ------------------------------------------------------------------ lifecycle
    def add(self, pattern: str, triggers: List[str], *, name: str, category: str = "custom", score: int = 90,
            source: str = "manual", explanation: str = "", event_ids: Optional[List[int]] = None,
            added_by: str = "") -> dict:
        score = max(50, min(100, int(score)))
        report = self.validate(pattern, triggers)
        with self._lock:
            for p in self.patches.values():
                if p["pattern"] == pattern and p["status"] in ("pending", "approved"):
                    return p
            pid = f"VP-{self._next}"
            self._next += 1
            patch = {"id": pid, "pattern": pattern, "name": re.sub(r"[\x00-\x1f]", " ", name)[:60],
                     "category": category[:30], "score": score, "source": source, "explanation": explanation[:300],
                     "event_ids": (event_ids or [])[:20], "triggers": [t[:500] for t in triggers[:5]],
                     "validation": report, "status": "pending", "created": time.time(), "added_by": added_by,
                     "hits": 0}
            auto = source == "llm" and self.cfg.auto_approve
            shadow = source == "llm" and not auto and self.autonomy is not None and self.autonomy.shadow_patches()
            if auto:
                self._approve_locked(patch, "auto")
            elif shadow:
                patch["status"], patch["shadow_since"], patch["shadow_hits"] = "shadow", time.time(), 0
                patch["expires"] = time.time() + self.cfg.ttl
            self.patches[pid] = patch
            self._save()
            self._rebuild()
        if shadow and self.autonomy is not None:
            self.autonomy.on_patch_shadowed(patch)
        if self.bus is not None:
            state = "activated" if auto else ("running in shadow (counts, does not block)" if shadow
                                              else "awaiting approval")
            self.bus.publish("alert", {"kind": "patch_proposed", "ip": None, "score": score,
                                       "title": f"virtual patch {pid} {state}: {patch['name']}",
                                       "body": f"pattern: {pattern}\n{explanation}\nvalidated against {report['benign_tested']} "
                                               f"benign samples. Approve with: port-authority patch approve {pid}"})
        return patch

    def _approve_locked(self, patch: dict, by: str) -> None:
        patch["status"] = "approved"
        patch["approved_by"] = by
        patch["approved_at"] = time.time()
        patch["expires"] = time.time() + self.cfg.ttl

    def approve(self, pid: str, by: str = "") -> dict:
        with self._lock:
            p = self.patches.get(pid)
            if p is None:
                raise KeyError(pid)
            self._approve_locked(p, by)
            p.pop("held_because", None)
            self._save()
            self._rebuild()
            return p

    def reject(self, pid: str, by: str = "") -> dict:
        with self._lock:
            p = self.patches.get(pid)
            if p is None:
                raise KeyError(pid)
            p["status"] = "rejected"
            p["rejected_by"] = by
            self._save()
            self._rebuild()
            return p

    def status_of(self, pid: str) -> Optional[str]:
        p = self.patches.get(pid)
        return p["status"] if p else None

    def hold(self, pid: str, problem: str) -> None:
        """Leave a shadow patch for a human: it stops counting and shows as 'held'."""
        with self._lock:
            p = self.patches.get(pid)
            if p is None:
                return
            p["status"], p["held_because"] = "held", problem[:300]
            self._save()
            self._rebuild()

    def revalidate(self, pid: str) -> Optional[str]:
        """Validate again against a freshly built benign corpus; returns the problem or None."""
        p = self.patches.get(pid)
        if p is None:
            return "patch no longer exists"
        self._benign_cache = None
        try:
            self.validate(p["pattern"], p.get("triggers") or [])
        except (ValidationError, re.error) as exc:
            return f"revalidation failed: {exc}"
        return None

    def save_counters(self) -> None:
        with self._lock:
            self._save()

    def remove(self, pid: str) -> bool:
        with self._lock:
            found = self.patches.pop(pid, None) is not None
            self._save()
            self._rebuild()
            return found

    def expire(self) -> int:
        now = time.time()
        n = 0
        with self._lock:
            for p in self.patches.values():
                if p["status"] in ("approved", "shadow") and p.get("expires", now + 1) <= now:
                    p["status"] = "expired"
                    n += 1
            if n:
                self._save()
                self._rebuild()
        return n

    def list(self, status: Optional[str] = None) -> List[dict]:
        with self._lock:
            rows = [dict(p) for p in self.patches.values() if status is None or p["status"] == status]
        return sorted(rows, key=lambda p: -p["created"])

    # ------------------------------------------------------------------ LLM proposals
    def _quota_ok(self) -> bool:
        day = time.strftime("%Y-%m-%d")
        d, n = self._proposed_today
        if d != day:
            self._proposed_today = (day, 0)
            n = 0
        return n < self.cfg.max_proposals_per_day

    def propose(self, triggers: List[str], *, context: str = "", event_ids: Optional[List[int]] = None,
                src_ip: Optional[str] = None, by: str = "llm") -> dict:
        """Ask the LLM for a signature. Raises ValidationError / BudgetExceeded / LLMError."""
        if self.gateway is None:
            raise ValidationError("LLM is not configured")
        if not self._quota_ok():
            raise BudgetExceeded("patch_quota", f"virtual patch proposal limit reached "
                                                f"({self.cfg.max_proposals_per_day}/day)")
        from .llm.reviewer import redact
        data = "\n\n---\n\n".join(redact(t)[:1500] for t in triggers[:5])
        header = "Malicious requests to write a signature for" + (f" (context: {context[:200]})" if context else "") + ":"
        user, _ = fenced_prompt(header, data)
        d, n = self._proposed_today
        self._proposed_today = (d, n + 1)
        self.stats["proposed"] += 1
        result = self.gateway.complete("patch", SYSTEM_PROMPT, user, max_tokens=300, src_ip=src_ip)
        obj = extract_json(result.text)
        if not isinstance(obj, dict) or not isinstance(obj.get("pattern"), str):
            self.stats["rejected_validation"] += 1
            raise ValidationError("LLM reply was not a JSON object with a pattern")
        try:
            return self.add(obj["pattern"], triggers, name=str(obj.get("name") or "LLM signature"),
                            category=str(obj.get("category") or "llm"), score=int(obj.get("score") or 90),
                            source="llm", explanation=str(obj.get("explanation") or ""), event_ids=event_ids,
                            added_by=by)
        except (ValidationError, ValueError, TypeError) as exc:
            self.stats["rejected_validation"] += 1
            log.info("rejected LLM signature %r: %s", obj.get("pattern"), exc)
            raise ValidationError(f"LLM proposal {obj.get('pattern')!r} rejected: {exc}") from None

    def on_verdict(self, payload: dict) -> None:
        """Bus hook: LLM said malicious with high confidence, but no signature fired."""
        cfg = self.cfg
        if not (cfg.enabled and cfg.auto_propose) or self.store is None:
            return
        if payload.get("verdict") != "malicious" or float(payload.get("confidence") or 0) < 0.85:
            return
        ev = self.store.get_event(payload.get("event_id") or -1)
        if not ev or not ev.get("excerpt") or any(r.startswith("rule ") for r in ev.get("reasons") or []):
            return
        threading.Thread(target=self._auto, args=(ev,), daemon=True, name="pa-patch").start()

    def _auto(self, ev: dict) -> None:
        try:
            self.propose([ev["excerpt"]], context=str(ev.get("llm_attack_type") or ""), event_ids=[ev["id"]],
                         src_ip=ev.get("src_ip"))
        except Exception as exc:  # noqa: BLE001 - background best-effort
            log.info("automatic virtual patch for event %s not created: %s", ev.get("id"), exc)
