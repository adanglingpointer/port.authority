"""Outbound DNS monitoring.

Every DNS query this host sends upstream (UDP port 53) is passed to userspace through its own
NFQUEUE. The question name is checked for:

* **blocklisted domains**: any domain or parent domain on a configured list (hosts-file or plain
  format). In enforce mode with ``block_blocklisted``, the query is dropped, so the name never
  resolves and the malware never reaches its server.
* **DGA-looking names**: long, high-entropy, vowel-poor or digit-heavy registered labels such as
  ``xkqjzvbrtwpl.com``, typical of malware that generates thousands of rendezvous domains.
* **DNS tunnelling**: very long names, long high-entropy labels, or hundreds of distinct
  subdomains of one domain in ten minutes (data smuggled out inside the names).

Detections are reported as outbound events (sensor ``dns``). They never ban the resolver's
address; the domain is the indicator. Names under ``allow_domains`` are ignored.

Queries to a local stub (127.0.0.53, dnsmasq) are not seen directly. The stub's upstream
queries are, but cached answers are not.
"""
from __future__ import annotations

import logging
import math
import re
import struct
import threading
import time
from collections import Counter, OrderedDict, deque
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

from .config import DnsConfig

log = logging.getLogger(__name__)

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
          33: "SRV", 65: "HTTPS", 255: "ANY"}
_SECOND_LEVEL = {"co", "com", "net", "org", "ac", "gov", "edu", "or", "ne", "go", "gob", "nic", "mil"}
_VOWELS = set("aeiouy")
_HOSTS_LINE = re.compile(r"^\s*(?:(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+)?([a-z0-9][a-z0-9.-]*[a-z0-9])\s*(?:#.*)?$", re.I)


def parse_query(payload: bytes) -> Optional[Tuple[str, str]]:
    """(qname, qtype) of the first question in a DNS query, or None."""
    if len(payload) < 17:
        return None
    flags = struct.unpack_from("!H", payload, 2)[0]
    if flags & 0x8000:  # response
        return None
    qdcount = struct.unpack_from("!H", payload, 4)[0]
    if qdcount < 1:
        return None
    labels: List[str] = []
    pos = 12
    while pos < len(payload):
        n = payload[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 or pos + 1 + n > len(payload):
            return None
        labels.append(payload[pos + 1:pos + 1 + n].decode("ascii", "replace").lower())
        pos += 1 + n
        if len(labels) > 127:
            return None
    if pos + 4 > len(payload) or not labels:
        return None
    qtype = struct.unpack_from("!H", payload, pos)[0]
    return ".".join(labels), QTYPES.get(qtype, str(qtype))


def registered_domain(name: str) -> str:
    parts = name.rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def dga_score(label: str) -> Tuple[float, str]:
    """0..1 likelihood the label was machine-generated, with a short explanation."""
    label = label.replace("-", "")
    if len(label) < 10:
        return 0.0, ""
    letters = [c for c in label if c.isalpha()]
    digits = sum(c.isdigit() for c in label)
    vowel_ratio = sum(c in _VOWELS for c in letters) / max(1, len(letters))
    run = longest = 0
    for c in label:
        run = run + 1 if c.isalpha() and c not in _VOWELS else 0
        longest = max(longest, run)
    ent = entropy(label)
    points = 0.0
    why = []
    if ent >= 3.5:
        points += 0.35
        why.append(f"entropy {ent:.1f}")
    if vowel_ratio < 0.22:
        points += 0.3
        why.append(f"{vowel_ratio:.0%} vowels")
    if longest >= 5:
        points += 0.25
        why.append(f"{longest} consonants in a row")
    if 0.15 < digits / len(label) < 0.7:
        points += 0.2
        why.append("mixed digits")
    if len(label) >= 16:
        points += 0.1
    return min(1.0, points), ", ".join(why)


def load_domain_list(lines: Iterable[str]) -> Set[str]:
    out: Set[str] = set()
    for line in lines:
        m = _HOSTS_LINE.match(line)
        if m and "." in m.group(1) and m.group(1) not in ("localhost", "localhost.localdomain"):
            out.add(m.group(1).lower().rstrip("."))
    return out


def suffix_match(name: str, domains: Set[str]) -> Optional[str]:
    parts = name.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in domains:
            return cand
    return None


class DnsMonitor:
    def __init__(self, cfg_getter: Callable[[], DnsConfig], report: Callable[..., Any],
                 mode_getter: Callable[[], str] = lambda: "monitor") -> None:
        self._cfg = cfg_getter
        self._report = report
        self.mode_getter = mode_getter
        self.blocklist: Set[str] = set()
        self.blocklist_sources: Dict[str, int] = {}
        self._subdomains: Dict[str, OrderedDict[str, float]] = {}
        self._recent: Deque[float] = deque()
        self._reported: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()
        self.stats: Counter = Counter()
        self.top: Counter = Counter()

    @property
    def cfg(self) -> DnsConfig:
        return self._cfg()

    def set_blocklist(self, domains: Set[str], sources: Dict[str, Any]) -> None:
        self.blocklist = domains
        self.blocklist_sources = sources

    def analyze(self, qname: str, qtype: str = "A", now: Optional[float] = None) -> Tuple[int, List[str], bool]:
        """(score, reasons, block?) for one query name."""
        cfg = self.cfg
        now = now or time.time()
        name = qname.rstrip(".").lower()
        if not name or "." not in name:
            return 0, [], False
        allow = set(cfg.allow_domains)
        if suffix_match(name, allow) or name in allow:
            return 0, [], False
        hit = suffix_match(name, self.blocklist)
        if hit:
            return cfg.blocklist_score, [f"DNS query for blocklisted domain {hit}"], cfg.block_blocklisted
        score, reasons = 0, []
        reg = registered_domain(name)
        reg_label = reg.split(".")[0]
        p, why = dga_score(reg_label)
        if p >= 0.6:
            score = max(score, cfg.dga_score)
            reasons.append(f"DNS query for algorithmically generated-looking domain {reg} ({why})")
        sub = name[: -len(reg)].rstrip(".") if name != reg else ""
        longest_label = max((len(x) for x in sub.split(".")), default=0) if sub else 0
        if len(name) > 120 or (longest_label > 45 and entropy(sub.replace(".", "")) > 3.8):
            score = max(score, cfg.tunnel_score)
            reasons.append(f"DNS tunnelling pattern: {len(name)}-character name, {longest_label}-character label "
                           f"under {reg}")
        if sub:
            with self._lock:
                seen = self._subdomains.setdefault(reg, OrderedDict())
                seen[sub] = now
                seen.move_to_end(sub)
                while seen and next(iter(seen.values())) < now - 600:
                    seen.popitem(last=False)
                while len(seen) > 2000:
                    seen.popitem(last=False)
                distinct = len(seen)
                if len(self._subdomains) > 20_000:
                    self._subdomains.pop(next(iter(self._subdomains)))
            if distinct >= 200:
                score = max(score, cfg.tunnel_score)
                reasons.append(f"DNS tunnelling pattern: {distinct} distinct subdomains of {reg} in 10 minutes")
        if qtype in ("TXT", "NULL") and score:
            score = min(100, score + 5)
        return score, reasons, False

    def handle(self, packet) -> str:
        """NFQUEUE handler for an outbound UDP/53 packet."""
        self.stats["packets"] += 1
        if packet.proto != "udp" or packet.dport != 53:
            return "accept"
        q = parse_query(packet.payload)
        if q is None:
            return "accept"
        qname, qtype = q
        now = time.time()
        self.stats["queries"] += 1
        with self._lock:
            self.top[registered_domain(qname)] += 1
            if len(self.top) > 50_000:
                self.top = Counter(dict(self.top.most_common(10_000)))
            self._recent.append(now)
            while self._recent and self._recent[0] < now - 60:
                self._recent.popleft()
            rate = len(self._recent)
        score, reasons, block = self.analyze(qname, qtype, now)
        if rate >= self.cfg.queries_per_minute_alert and self.stats.get("rate_alerted_at", 0) < now - 600:
            self.stats["rate_alerted_at"] = int(now)
            score = max(score, 60)
            reasons.append(f"unusual DNS volume: {rate} queries in the last minute")
        if not score:
            return "accept"
        self.stats["flagged"] += 1
        drop = block and self.mode_getter() == "enforce"
        key = f"{qname}|{reasons[0]}"
        with self._lock:
            fresh = self._reported.get(key, 0) < now - 300
            self._reported[key] = now
            self._reported.move_to_end(key)
            while len(self._reported) > 10_000:
                self._reported.popitem(last=False)
        if fresh:
            self._report(packet, qname, qtype, score, reasons, drop)
        if drop:
            self.stats["blocked"] += 1
            return "drop"
        return "accept"

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "blocklist_domains": len(self.blocklist),
                "blocklist_sources": self.blocklist_sources,
                **{k: v for k, v in self.stats.items() if k != "rate_alerted_at"},
                "top_domains": [{"domain": d, "queries": n} for d, n in self.top.most_common(10)]}
