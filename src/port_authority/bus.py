"""In-process event bus.

Producers (pipeline, list manager, reviewer, sensors) publish; consumers (alerts, SIEM export,
metrics, fleet sync, dashboard) subscribe. A slow or broken consumer never blocks or breaks
a producer: handlers run on the publishing thread but exceptions are contained, and heavy
consumers (alerts, export, fleet) hand work to their own worker threads.

Topics and payloads (all plain dicts):

    event        a stored security event (same fields as the events table)
    ban          {"ip", "reason", "added_by", "expires_at", "score", "escalation_level", "permanent"}
    unban        {"ip", "added_by"}
    alert        {"kind", "title", "body", "score", "ip"}  -> delivered by the alert dispatcher
    audit        {"user", "uid", "role", "command", "ok", "detail"}
    llm_verdict  {"event_id", "verdict", "confidence", "attack_type", ...}
    intel        {"feed", "ok", "entries", "error"}
"""
from __future__ import annotations

import logging
import threading
from collections import defaultdict
from typing import Callable, DefaultDict, Dict, List

log = logging.getLogger(__name__)

Handler = Callable[[str, dict], None]


class EventBus:
    def __init__(self) -> None:
        self._subs: DefaultDict[str, List[Handler]] = defaultdict(list)
        self._lock = threading.Lock()
        self.counts: Dict[str, int] = defaultdict(int)

    def subscribe(self, topic: str, handler: Handler) -> None:
        with self._lock:
            self._subs[topic].append(handler)

    def subscribe_all(self, topics: List[str], handler: Handler) -> None:
        for t in topics:
            self.subscribe(t, handler)

    def publish(self, topic: str, payload: dict) -> None:
        with self._lock:
            handlers = list(self._subs.get(topic, ()))
            self.counts[topic] += 1
        for h in handlers:
            try:
                h(topic, payload)
            except Exception:
                log.exception("bus handler failed for topic %s", topic)


NULL_BUS = EventBus()
