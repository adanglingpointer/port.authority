"""Active learning: let the LLM label the requests the inline model is unsure about.

Events whose model probability falls inside ``[uncertainty_low, uncertainty_high]`` and that no
signature explained are the most informative samples. A "benign" label is refused when a built-in
signature flags the text, so a payload that talks the LLM round cannot teach the model to ignore it.
Each is sent once to the LLM (purpose
``active_learning``, so it counts against the background share of the token budget and stops when
that is used up), capped at ``max_per_day``. Confident answers (confidence >= 0.8) are saved as
labelled samples, next to the false-positive and true-positive labels from admins.

**Guarded retraining.** ``retrain()`` trains a candidate model from the seed data and every labelled
sample, then scores the candidate and the current model on the same held-out sets: the seed test
split (unseen attack families), a "known attacks" split from the training families (which a poisoned
set of labels would degrade), and the admin-labelled samples. The candidate is only
promoted when recall does not fall by more than 1 point **and** the false-positive rate does not rise
by more than 0.2 points. Otherwise the current model stays and the report says why. With
``auto_retrain`` this runs every ``retrain_interval`` once ``min_new_samples`` new labels exist.
"""
from __future__ import annotations

import collections
import json
import logging
import os
import re
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional

from .config import ActiveLearningConfig
from .llm.budget import BudgetExceeded
from .fsutil import atomic_write_json, load_state, need

log = logging.getLogger(__name__)

_MODEL_P = re.compile(r"^model p=([0-9.]+)$")
MAX_RECALL_DROP = 0.01
MAX_FPR_RISE = 0.002


def model_probability(reasons: List[str]) -> Optional[float]:
    for r in reasons or []:
        m = _MODEL_P.match(r)
        if m:
            return float(m.group(1))
    return None


class ActiveLearner:
    def __init__(self, cfg_getter: Callable[[], ActiveLearningConfig], *, reviewer, feedback, pipeline_getter,
                 state_dir: Optional[str], bus=None) -> None:
        self._cfg = cfg_getter
        self.reviewer = reviewer
        self.autonomy: Optional[Any] = None  # AutonomyManager, set by the daemon
        self.feedback = feedback
        self.pipeline_getter = pipeline_getter
        self.state_dir = state_dir
        self.bus = bus
        self.model_path = os.path.join(state_dir, "model.json.gz") if state_dir else None
        self.state_path = os.path.join(state_dir, "active_learning.json") if state_dir else None
        self._queue: Deque[dict] = collections.deque(maxlen=500)
        self._seen: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._cv = threading.Condition()
        self._stop = False
        self._thread: Optional[threading.Thread] = None
        self.state: Dict[str, Any] = {"day": "", "queried_today": 0, "labelled": 0, "labelled_since_train": 0,
                      "last_train": 0.0, "last_report": None}
        self._load()
        if bus is not None:
            bus.subscribe("event", lambda t, ev: self.on_event(ev))

    @property
    def cfg(self) -> ActiveLearningConfig:
        return self._cfg()

    def _load(self) -> None:
        def parse(data: dict) -> dict:
            for key in ("queried_today", "labelled", "labelled_since_train", "last_train"):
                if key in data and (isinstance(data[key], bool) or not isinstance(data[key], (int, float))):
                    raise TypeError(f"{key}: not a number")
            need(data.get("day", ""), str, "day")
            need(data.get("last_report"), (dict, type(None)), "last_report")
            return data
        data = load_state(self.state_path, "active-learning state", parse)
        if data:
            self.state.update(data)

    def _save(self) -> None:
        if self.state_path:
            atomic_write_json(self.state_path, self.state, what="active-learning state")

    # ------------------------------------------------------------------ sampling
    def on_event(self, ev: dict) -> bool:
        cfg = self.cfg
        if not cfg.enabled or ev.get("direction", "in") != "in" or ev.get("llm_verdict"):
            return False
        reasons = ev.get("reasons") or []
        p = model_probability(reasons)
        if p is None or not cfg.uncertainty_low <= p <= cfg.uncertainty_high:
            return False
        if any(r.startswith("rule ") for r in reasons) or not ev.get("excerpt"):
            return False
        key = re.sub(r"\d+", "0", ev["excerpt"][:300])
        with self._cv:
            if key in self._seen:
                return False
            self._seen[key] = None
            while len(self._seen) > 20_000:
                self._seen.popitem(last=False)
            self._queue.append(ev)
            self._cv.notify()
        return True

    def start(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._stop = False
            self._thread = threading.Thread(target=self._run, daemon=True, name="pa-active-learning")
            self._thread.start()

    def stop(self) -> None:
        with self._cv:
            self._stop = True
            self._cv.notify()

    def _quota_left(self) -> int:
        day = time.strftime("%Y-%m-%d")
        if self.state["day"] != day:
            self.state["day"] = day
            self.state["queried_today"] = 0
        return self.cfg.max_per_day - self.state["queried_today"]

    def _run(self) -> None:
        while True:
            with self._cv:
                while not self._queue and not self._stop:
                    self._cv.wait(timeout=60)
                    if not self._queue:
                        self._maybe_retrain_quietly()
                if self._stop:
                    return
                ev = self._queue.popleft()
            if self._quota_left() <= 0:
                continue
            try:
                self.label(ev)
            except BudgetExceeded as exc:
                log.info("active learning paused: %s", exc)
                with self._cv:
                    self._queue.clear()
            except Exception:  # noqa: BLE001
                log.exception("active learning query failed")

    def label(self, ev: dict) -> Optional[int]:
        from .llm.reviewer import ReviewRequest
        self.state["queried_today"] += 1
        req = ReviewRequest(event_id=ev.get("id"), src_ip=ev.get("src_ip") or "", dst_port=int(ev.get("dst_port") or 0),
                            proto=ev.get("proto") or "tcp", sensor=ev.get("sensor") or "", score=int(ev.get("score", 0)),
                            reasons=list(ev.get("reasons") or []), excerpt=ev.get("excerpt") or "")
        verdict = self.reviewer.review_now(req, purpose="active_learning")
        label = None
        if verdict.error is None and verdict.confidence >= 0.8 and verdict.verdict in ("malicious", "benign"):
            label = 1 if verdict.verdict == "malicious" else 0
            if label == 0 and self._signature_hit(ev["excerpt"]):
                # The LLM may have been talked out of it by text inside the payload: never let it
                # teach the model that something a signature flags is benign.
                self.state["rejected_conflicts"] = self.state.get("rejected_conflicts", 0) + 1
                self._save()
                return None
            self.feedback.add_sample(ev["excerpt"], label, source="llm", event_id=ev.get("id"),
                                     note=f"active learning: {verdict.attack_type}")
            self.state["labelled"] += 1
            self.state["labelled_since_train"] += 1
        self._save()
        return label

    def _signature_hit(self, text: str) -> bool:
        from .engine.normalize import normalize
        from .engine.rules import RuleEngine
        pipeline = self.pipeline_getter()
        rules = pipeline.rules if pipeline is not None and pipeline.rules is not None else RuleEngine()
        return any(m.score >= 70 for m in rules.scan(normalize(text)))

    def _sanitized_feedback(self):
        """Copy of the labelled samples without LLM 'benign' labels that contradict a signature."""
        src = self.feedback.samples_path
        if not src or not os.path.exists(src):
            return None, 0
        dropped = 0
        out = src + ".train"
        with open(src, encoding="utf-8") as fin, open(out, "w", encoding="utf-8") as fout:
            for line in fin:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("pending"):
                    continue  # waits for an admin (port-authority feedback pending)
                if row.get("source") == "llm" and row.get("label") == 0 and self._signature_hit(row.get("text", "")):
                    dropped += 1
                    continue
                fout.write(line if line.endswith("\n") else line + "\n")
        if dropped:
            log.warning("active learning: ignored %d LLM 'benign' labels that contradict signatures", dropped)
        return out, dropped

    # ------------------------------------------------------------------ retraining
    def _holdout(self):
        from .engine.seed_data import samples
        seed_train, seed_test = samples()
        # Known attack families (from training data) must stay detected: guards against poisoned labels.
        known = [s for s in seed_train if s[1] == 1][::3] + [s for s in seed_train if s[1] == 0][::6]
        admin: list = []
        path = self.feedback.samples_path
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if row.get("source") != "llm" and not row.get("pending"):
                        admin.append((row["text"], int(row["label"])))
        return seed_test, known, admin

    def retrain(self, promote: bool = True) -> dict:
        from .engine.model import PayloadModel
        from .engine.train import evaluate, train_combined
        if not self.model_path:
            raise RuntimeError("no state directory for the retrained model")
        pipeline = self.pipeline_getter()
        current = pipeline.model if pipeline is not None and pipeline.model is not None else PayloadModel.load()
        candidate_path = self.model_path + ".candidate.gz"
        clean_path, dropped = self._sanitized_feedback()
        try:
            train_combined(candidate_path, with_seed=True, feedback=[clean_path] if clean_path else None)
        finally:
            if clean_path:
                os.unlink(clean_path)
        candidate = PayloadModel.load(candidate_path)
        seed_test, known, admin = self._holdout()
        report = {"ts": time.time(), "labelled_samples": self.feedback.sample_counts(), "dropped_conflicting": dropped,
                  "current": {"seed_test": evaluate(current, seed_test), "known_attacks": evaluate(current, known)},
                  "candidate": {"seed_test": evaluate(candidate, seed_test), "known_attacks": evaluate(candidate, known)}}
        if admin:
            report["current"]["admin_labels"] = evaluate(current, admin)
            report["candidate"]["admin_labels"] = evaluate(candidate, admin)
        problems = []
        for split in report["current"]:
            cur, new = report["current"][split], report["candidate"][split]
            if new["recall"] < cur["recall"] - MAX_RECALL_DROP:
                problems.append(f"{split}: recall {cur['recall']:.3f} -> {new['recall']:.3f}")
            if new["false_positive_rate"] > cur["false_positive_rate"] + MAX_FPR_RISE:
                problems.append(f"{split}: false-positive rate {cur['false_positive_rate']:.4f} -> "
                                f"{new['false_positive_rate']:.4f}")
        report["problems"] = problems
        report["promoted"] = bool(promote and not problems)
        if report["promoted"]:
            from .autonomy import backup_model
            report["previous_model"] = backup_model(self.model_path)
            os.replace(candidate_path, self.model_path)
            os.chmod(self.model_path, 0o644)
            if pipeline is not None:
                pipeline.model = PayloadModel.load(self.model_path)
            log.warning("active learning: promoted retrained model (%s)", self.model_path)
        else:
            try:
                os.unlink(candidate_path)
            except OSError:
                pass
        self.state["last_train"] = time.time()
        self.state["labelled_since_train"] = 0
        self.state["last_report"] = {k: report[k] for k in ("ts", "promoted", "problems")}
        self._save()
        if self.bus is not None:
            self.bus.publish("audit", {"command": "model.retrain", "user": "port-authority", "promoted": report["promoted"],
                                       "problems": problems})
        return report

    def _maybe_retrain_quietly(self) -> None:
        cfg = self.cfg
        autonomy = getattr(self, "autonomy", None)
        by_autonomy = not cfg.auto_retrain and autonomy is not None and autonomy.allows_retrain()
        if not (cfg.enabled and (cfg.auto_retrain or by_autonomy)):
            return
        if self.state["labelled_since_train"] < cfg.min_new_samples:
            return
        if time.time() - self.state["last_train"] < cfg.retrain_interval:
            return
        try:
            report = self.retrain(promote=True)
            if autonomy is not None and report.get("promoted"):
                autonomy.on_model_promoted(report)
        except Exception:  # noqa: BLE001
            log.exception("automatic retraining failed")
            self.state["last_train"] = time.time()

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "queue": len(self._queue), "quota_left_today": max(0, self._quota_left()),
                **{k: v for k, v in self.state.items() if k != "day"},
                "model_path": self.model_path if self.model_path and os.path.exists(self.model_path) else None}
