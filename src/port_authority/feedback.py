"""False-positive / true-positive feedback: rule suppressions and labeled training data.

* ``port-authority events mark-fp <id>`` labels an event benign, saves its excerpt to
  ``feedback.jsonl`` as training data (label 0), and can optionally suppress the rules that
  fired (globally or for that destination port) and/or allowlist the source.
* ``port-authority events mark-tp <id>`` labels it malicious (label 1).
* Confident LLM verdicts are recorded the same way (``source: "llm"``) when
  ``[feedback] collect_llm_labels = true``.
* ``port-authority train --with-seed --feedback`` retrains the inline model on the seed data
  plus everything collected here, so the model adapts to *your* traffic.
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import List, Optional
from .fsutil import atomic_write, atomic_write_json, load_state, note_save_failure, note_save_ok


@dataclass
class Suppression:
    rule_id: str
    dst_port: Optional[int] = None
    comment: str = ""
    added_by: str = ""
    added_at: float = field(default_factory=time.time)
    event_id: Optional[int] = None

    def matches(self, rule_id: str, dst_port: Optional[int]) -> bool:
        return self.rule_id == rule_id and (self.dst_port is None or self.dst_port == dst_port)


class FeedbackStore:
    def __init__(self, state_dir: Optional[str]) -> None:
        self.state_dir = state_dir
        self.llm_benign_pending = True  # feedback.llm_benign_needs_review (set by the daemon)
        self._lock = threading.Lock()
        self.suppressions: List[Suppression] = []
        if state_dir:
            self._load()

    @property
    def samples_path(self) -> Optional[str]:
        return os.path.join(self.state_dir, "feedback.jsonl") if self.state_dir else None

    @property
    def _supp_path(self) -> Optional[str]:
        return os.path.join(self.state_dir, "suppressions.json") if self.state_dir else None

    def _load(self) -> None:
        path = self._supp_path
        loaded = load_state(path, "suppressions", lambda raw: [Suppression(**s) for s in raw if isinstance(s, dict)],
                            kind=list, backup=True)
        if loaded is not None:
            self.suppressions = loaded

    def _save(self) -> None:
        path = self._supp_path
        if not path:
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        atomic_write_json(path, [asdict(s) for s in self.suppressions], backup=True, what="suppressions", indent=2)

    # ------------------------------------------------------------------ suppressions
    def is_suppressed(self, rule_id: str, dst_port: Optional[int]) -> bool:
        with self._lock:
            return any(s.matches(rule_id, dst_port) for s in self.suppressions)

    def suppress(self, rule_id: str, dst_port: Optional[int] = None, *, comment: str = "", added_by: str = "",
                 event_id: Optional[int] = None) -> Suppression:
        rule_id = rule_id.strip()
        if not rule_id or len(rule_id) > 40:
            raise ValueError("invalid rule id")
        with self._lock:
            for s in self.suppressions:
                if s.rule_id == rule_id and s.dst_port == dst_port:
                    return s
            sup = Suppression(rule_id=rule_id, dst_port=dst_port, comment=comment[:200], added_by=added_by,
                              event_id=event_id)
            self.suppressions.append(sup)
            self._save()
            return sup

    def unsuppress(self, rule_id: str, dst_port: Optional[int] = None) -> bool:
        with self._lock:
            before = len(self.suppressions)
            self.suppressions = [s for s in self.suppressions if not (s.rule_id == rule_id and s.dst_port == dst_port)]
            changed = len(self.suppressions) != before
            if changed:
                self._save()
            return changed

    def list_suppressions(self) -> List[dict]:
        with self._lock:
            return [asdict(s) for s in self.suppressions]

    # ------------------------------------------------------------------ labeled samples
    def add_sample(self, text: str, label: int, *, source: str, event_id: Optional[int] = None,
                   note: str = "") -> bool:
        if not text or label not in (0, 1) or not self.samples_path:
            return False
        row = {"text": text[:4000], "label": label, "source": source, "event_id": event_id, "ts": time.time(),
               "note": note[:200]}
        if source == "llm" and label == 0 and self.llm_benign_pending:
            # An LLM can be talked into "benign" by the payload it is judging. Such a label must not teach the
            # model anything until a person has looked at it (port-authority feedback pending).
            row["pending"] = True
            row["id"] = os.urandom(5).hex()
        with self._lock:
            try:
                os.makedirs(os.path.dirname(self.samples_path), exist_ok=True)
                with open(self.samples_path, "a+b") as fh:
                    # If a crash cut the last line short, start a new one: the new row must not be glued to it.
                    if fh.tell() > 0:
                        fh.seek(-1, os.SEEK_END)
                        if fh.read(1) != b"\n":
                            fh.write(b"\n")
                    fh.write((json.dumps(row) + "\n").encode("utf-8"))
            except OSError as exc:  # full or read-only disk: this sample is lost, the caller carries on
                note_save_failure("training samples", self.samples_path, exc)
                return False
            note_save_ok(self.samples_path)
        return True

    def _rows(self) -> List[dict]:
        path = self.samples_path
        rows: List[dict] = []
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue  # half a line left by a crash while appending
                    if isinstance(row, dict):
                        rows.append(row)
        return rows

    def pending_samples(self, limit: int = 50) -> List[dict]:
        with self._lock:
            rows = [r for r in self._rows() if r.get("pending")]
        return [{"id": r.get("id"), "ts": r.get("ts"), "event_id": r.get("event_id"), "note": r.get("note", ""),
                 "text": r.get("text", "")[:300]} for r in rows[-limit:]]

    def review_samples(self, ids: List[str], approve: bool, by: str = "") -> dict:
        """Approve (they become normal training samples) or reject (deleted) pending samples; ["all"] = every one."""
        everything = ids == ["all"]
        wanted = set(ids)
        done = 0
        with self._lock:
            rows = self._rows()
            keep = []
            for r in rows:
                if r.get("pending") and (everything or r.get("id") in wanted):
                    done += 1
                    if not approve:
                        continue
                    r.pop("pending", None)
                    r["approved_by"] = by[:60]
                keep.append(r)
            if done and self.samples_path:
                atomic_write(self.samples_path, "".join(json.dumps(r) + "\n" for r in keep), what="training samples")
        return {"approved" if approve else "rejected": done,
                "still_pending": sum(1 for r in keep if r.get("pending"))}

    def sample_counts(self) -> dict:
        counts = {"benign": 0, "malicious": 0, "from_llm": 0, "from_admins": 0, "pending_review": 0}
        path = self.samples_path
        if not path or not os.path.exists(path):
            return counts
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict):
                    continue
                if row.get("pending"):
                    counts["pending_review"] += 1
                    continue
                counts["malicious" if row.get("label") == 1 else "benign"] += 1
                counts["from_llm" if row.get("source") == "llm" else "from_admins"] += 1
        return counts
