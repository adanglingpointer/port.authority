"""The decision pipeline that every observation flows through.

    allowlisted?            -> accept, no inspection
    behavior tracker        -> scan / flood / error-storm / anomaly scores
    content inspection      -> rules (tier 1, minus suppressions) + inline model (tier 2) + JA4
    combine                 -> risk score 0-100
    report():
      score >= block          -> drop packet + (escalating) ban, in enforce mode
      review <= score < block -> optional throttle; queue for asynchronous LLM review (tier 3)
      store event, publish alerts on the bus

Sensors that score on their own (honeypot, auth log, outbound monitor) call :meth:`Pipeline.report`
directly so every detection gets identical enforcement, logging, alerting and review.
"""
from __future__ import annotations

import logging
import re
import ipaddress
import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from ..config import Config
from ..lists import ListManager
from .behavior import BehaviorTracker, is_ssh_binary_packet, request_target
from .ja4 import fingerprint as ja4_fingerprint
from .model import PayloadModel
from .normalize import bytes_to_text, escape_for_display, is_probably_binary, is_tls_client_hello, normalize
from .rules import RuleEngine, RuleMatch

log = logging.getLogger(__name__)
_RULE_REASON = re.compile(r"^rule (\S+) .*\((\d+)\)$")  # "rule PA-5001 Log4Shell JNDI lookup (98)"

TCP_SYN = 0x02
TCP_ACK = 0x10
MAX_JA4_TRACKED = 5000


# Reasons that say an address was reported but deliberately not banned (replay leaves these out of "would ban").
SHARED_PROXY_NOTE = ("source address is a shared proxy ({proxy}) and the log has no forwarded visitor address: "
                     "reported, address not banned")
NOT_BANNED_PREFIXES = ("source address not proven", "source address is a shared proxy")
# A packet that reached us straight from a CDN edge (Cloudflare proxying a site to this server): the edge carries
# every visitor of every proxied site, so the request can be dropped but the edge address must never be banned.
PROXY_PACKET_NOTE = ("source address is a shared proxy ({proxy}) relaying visitor {client}: request dropped, "
                     "proxy address not banned")
# How long a visitor caught harvesting through a trusted proxy has their proxied requests dropped.
PROXIED_VISITOR_HOLD = 3600.0
PROXY_VISITOR_NOTE = "via shared proxy ({proxy}) for visitor {client}"
# Let's Encrypt (and other ACME) validation fetches: a random token, nothing else. The model has nothing to judge
# there and once scored one 0.47 (live, 23 Dec 2026); a false block here would break certificate renewal.
_ACME_CHALLENGE = re.compile(r"^/\.well-known/acme-challenge/[A-Za-z0-9_-]{16,128}$")
_FORWARDED_HDR = re.compile(r"^(cf-connecting-ip|true-client-ip|x-forwarded-for)[ \t]*:[ \t]*([^\r\n]{1,200})",
                            re.I | re.M)


def forwarded_client(payload: bytes, text: Optional[str] = None) -> str:
    """The visitor address a CDN put in the request headers, for the record only (anyone can write a header, but
    a packet that comes from a trusted proxy's own address carries that proxy's word)."""
    head = text if text is not None else payload[:4096].decode("latin-1", "replace")
    found = {m.group(1).lower(): m.group(2).strip() for m in _FORWARDED_HDR.finditer(head.split("\r\n\r\n", 1)[0])}
    value = found.get("cf-connecting-ip") or found.get("true-client-ip") or found.get("x-forwarded-for") or ""
    value = value.split(",")[-1].strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return "unknown"


_USER_AGENT_HDR = re.compile(r"(?im)^user-agent:[ \t]*([^\r\n]*)")


def user_agent_of(payload: bytes, text: Optional[str] = None) -> str:
    """The User-Agent header of an HTTP request (raw packet or web-log line), or ""."""
    head = text if text is not None else payload[:4096].decode("latin-1", "replace")
    m = _USER_AGENT_HDR.search(head.split("\r\n\r\n", 1)[0])
    return m.group(1).strip() if m else ""


@dataclass
class Observation:
    sensor: str  # nfqueue | weblog | honeypot | authlog | outbound | analyze | replay
    src_ip: str
    dst_port: int = 0
    proto: str = "tcp"
    src_port: int = 0
    dst_ip: str = ""
    payload: bytes = b""
    text: Optional[str] = None
    tcp_flags: int = 0
    http_status: Optional[int] = None
    direction: str = "in"  # in | out
    process: Optional[str] = None
    ts: float = field(default_factory=time.time)
    ttl: int = 0
    tcp_window: int = 0
    tcp_options: bytes = b""
    target: str = ""  # what was attacked when the sensor knows it, e.g. "pod shop/web-7d9f (container nginx)"
    # The sensor's own word that src_ip is only what a packet claimed (a UDP service's log line about a
    # handshake that never completed): reported and alerted, never banned or throttled.
    forgeable: bool = False
    # The request reached the web server through a trusted reverse proxy / CDN ("cloudflare 162.158.1.2").
    via_proxy: str = ""
    # src_ip is that proxy's own address (the log had no forwarded visitor address). It carries many visitors at
    # once: reported, never banned or throttled.
    shared_address: bool = False
    # (points, reasons) from a weak signal that only breaks ties: added to an event already in the review band,
    # never enough to cross the block threshold (set by the fingerprinter).
    tiebreak: Optional[Tuple[int, List[str]]] = None


@dataclass
class Decision:
    action: str  # "accept" | "drop"
    score: int
    reasons: List[str] = field(default_factory=list)
    would_block: bool = False
    enforced: bool = False  # the block was acted on (enforce mode, or selective mode and certain enough)
    review: bool = False
    banned: bool = False
    throttled: bool = False
    unverified: bool = False  # the evidence came from a packet whose source address can be forged
    event_id: Optional[int] = None
    sni: Optional[str] = None
    ja4: Optional[str] = None
    model_probability: Optional[float] = None


ACCEPT_CLEAN = Decision(action="accept", score=0)


def _unmap(obs: Observation) -> None:
    """An IPv4 client logged by a dual-stack program as ::ffff:203.0.113.5 is 203.0.113.5 everywhere from here
    on: lists, threat feeds, country lookups, events and bans all mean the IPv4 address."""
    for field_name in ("src_ip", "dst_ip"):
        value = getattr(obs, field_name)
        if value[:7].lower() == "::ffff:":
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                continue
            mapped = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) else None
            if mapped is not None:
                setattr(obs, field_name, str(mapped))


@dataclass
class ContentResult:
    score: int = 0
    reasons: List[str] = field(default_factory=list)
    matches: List[RuleMatch] = field(default_factory=list)
    suppressed: List[str] = field(default_factory=list)
    model_probability: Optional[float] = None
    sni: Optional[str] = None
    ja4: Optional[str] = None
    excerpt: str = ""
    target: Optional[str] = None  # HTTP request target, when the content is an HTTP request


class Pipeline:
    def __init__(
        self,
        cfg: Config,
        lists: ListManager,
        *,
        rules: Optional[RuleEngine] = None,
        model: Optional[PayloadModel] = None,
        behavior: Optional[BehaviorTracker] = None,
        store=None,
        reviewer=None,
        mode_getter: Optional[Callable[[], str]] = None,
        bus=None,
        feedback=None,
        geo_lookup: Optional[Callable[[str], Optional[str]]] = None,
    ) -> None:
        self.cfg = cfg
        self.lists = lists
        self.rules = rules
        self.model = model
        self.behavior = behavior or BehaviorTracker(cfg.engine.behavior)
        self.behavior.group = lists.source_key
        self.store = store
        self.reviewer = reviewer
        self.mode_getter = mode_getter or (lambda: cfg.general.mode)
        self._unproven: OrderedDict[str, float] = OrderedDict()
        self._unproven_lock = threading.Lock()
        # visitors behind a trusted proxy caught harvesting: source key -> until (see _proxied_visitor)
        self._proxied_caught: OrderedDict[str, Tuple[float, str]] = OrderedDict()
        self.bus = bus
        self.feedback = feedback
        self.geo_lookup = geo_lookup
        self._stats_lock = threading.Lock()
        self.stats: dict = {"evaluated": 0, "dropped": 0, "would_block": 0, "reviewed": 0, "banned": 0,
                            "throttled": 0, "errors": 0, "unverified_not_banned": 0}
        self.ja4_counts: Counter = Counter()
        self.rule_counts: Counter = Counter()
        # Pluggable content scorers: fn(normalized_text, raw_text, dst_port) -> (score, [reasons]).
        # Used by deception, campaigns, imported Suricata rules, client fingerprints, CVE tightening.
        self.scorers: List[Callable[[str, str, Optional[int]], Tuple[int, List[str]]]] = []
        # Observers see every observation (with the source address): fn(obs, content) -> (score, reasons)
        self.observers: List[Callable[[Observation, ContentResult], Tuple[int, List[str]]]] = []
        # Annotators add context lines (e.g. which Kubernetes pod was targeted) to reported events
        self.annotators: List[Callable[[Observation], Optional[str]]] = []
        # Per-port score adjustments (e.g. +10 on ports of services with actively exploited CVEs)
        self.port_boost: dict = {}

    @classmethod
    def build(cls, cfg: Config, lists: ListManager, **kwargs) -> Pipeline:
        rules = RuleEngine.with_custom(cfg.engine.custom_rules_dir) if cfg.engine.rules_enabled else None
        model = PayloadModel.load(cfg.engine.model_path or None) if cfg.engine.model_enabled else None
        return cls(cfg, lists, rules=rules, model=model, **kwargs)

    def _note_source(self, ip: str, spoofable: bool, would_block: bool) -> None:
        """Remember sources against which there is only forgeable evidence, so that the slower judges (LLM
        review, incident linking, playbooks, autonomy) do not ban on it either. Proof clears the mark."""
        with self._unproven_lock:
            if not spoofable:
                self._unproven.pop(ip, None)
            elif would_block:
                self._unproven[ip] = time.time()
                self._unproven.move_to_end(ip)
                while len(self._unproven) > 100_000:
                    self._unproven.popitem(last=False)

    def source_unproven(self, ip: str) -> bool:
        """True when everything held against this address came from packets whose source can be forged."""
        if self.cfg.engine.ban_unverified_sources:
            return False
        with self._unproven_lock:
            seen = self._unproven.get(ip)
            if seen is not None and seen < time.time() - 6 * 3600:
                del self._unproven[ip]
                return False
            return seen is not None

    def _bump(self, key: str) -> None:
        with self._stats_lock:
            self.stats[key] = self.stats.get(key, 0) + 1

    # ------------------------------------------------------------------ content
    def analyze_content(self, payload: bytes = b"", text: Optional[str] = None,
                        dst_port: Optional[int] = None) -> ContentResult:
        res = ContentResult()
        ecfg = self.cfg.engine
        raw = payload[: ecfg.max_payload_bytes] if payload else b""
        content: Optional[str] = text
        if content is None and raw:
            if is_tls_client_hello(raw):
                hello = ja4_fingerprint(raw)
                if hello is not None:
                    res.sni = hello.sni
                    if self.cfg.ja4.enabled:
                        res.ja4 = hello.ja4  # type: ignore[attr-defined]
                        self._score_ja4(res)
            elif not is_probably_binary(raw) and not is_ssh_binary_packet(raw):
                content = bytes_to_text(raw, ecfg.max_payload_bytes)
        if content is not None:
            content = content[: ecfg.max_payload_bytes]
            res.excerpt = escape_for_display(content, 2000)
        elif raw and res.sni is None and res.ja4 is None:
            res.excerpt = escape_for_display(bytes_to_text(raw, 512), 2000)

        if content:
            res.target = request_target(content.lstrip()[:2100])
        norm = normalize(content) if content else ""
        if self.rules is not None and (norm or (raw and content is None)):
            matches = self.rules.scan(norm, raw if content is None else b"")
            if self.feedback is not None:
                kept = []
                for m in matches:
                    if self.feedback.is_suppressed(m.rule_id, dst_port):
                        res.suppressed.append(m.rule_id)
                    else:
                        kept.append(m)
                matches = kept
            res.matches = matches
            if matches:
                rule_score = RuleEngine.combine(matches)
                res.score = max(res.score, rule_score)
                res.reasons += [f"rule {m.describe()} ({m.score})" for m in matches[:5]]
                with self._stats_lock:
                    for m in matches:
                        self.rule_counts[m.rule_id] += 1
        for scorer in list(self.scorers):
            try:
                extra, why = scorer(norm, content or "", dst_port)
            except Exception:
                log.exception("content scorer failed")
                continue
            if extra:
                res.score = max(res.score, extra)
                res.reasons += why
        if self.model is not None and norm and not (res.target and _ACME_CHALLENGE.match(res.target)):
            p = self.model.predict_proba(norm[: ecfg.model_max_chars])
            res.model_probability = round(p, 4)
            model_score = min(int(round(p * 100)), ecfg.model_max_score)
            if model_score >= min(ecfg.review_threshold, self.cfg.general.log_threshold):
                res.reasons.append(f"model p={p:.2f}")
            if res.matches and p >= 0.5:
                # Agreement confirms the rule (+10) but never lets the model escalate a weak rule to a block.
                res.score = min(100, max(res.score + 10, model_score))
            else:
                res.score = max(res.score, model_score)
        return res

    def _score_ja4(self, res: ContentResult) -> None:
        jcfg = self.cfg.ja4
        with self._stats_lock:
            if res.ja4 in self.ja4_counts or len(self.ja4_counts) < MAX_JA4_TRACKED:
                self.ja4_counts[res.ja4] += 1
        if res.ja4 in jcfg.block:
            res.score = max(res.score, 95)
            res.reasons.append(f"JA4 {res.ja4} is on the block list")
        elif res.ja4 in jcfg.flag:
            res.score = max(res.score, jcfg.flag_score)
            res.reasons.append(f"JA4 {res.ja4} is on the flag list")

    # ------------------------------------------------------------------ main entry
    def _trusted_proxies(self):
        from ..proxies import TrustedProxies
        web = self.cfg.sensors.weblog
        entries = tuple(web[0].trusted_proxies) if web else ("cloudflare",)
        cached = getattr(self, "_proxy_cache", None)
        if cached is None or cached[0] != entries:
            cached = (entries, TrustedProxies(entries))
            self._proxy_cache = cached
        return cached[1]

    def _proxied_visitor(self, obs: Observation, content: ContentResult) -> Tuple[int, List[str]]:
        """Judge the visitor behind a trusted proxy (Cloudflare) by the address the proxy forwarded. A packet from
        the proxy's own address carries the proxy's word for who the visitor is. A harvester behind Cloudflare
        arrives through dozens of edge addresses, so counting per edge never adds up (live, 23 Dec 2026: 160
        secret-file requests from one visitor through 60 edges, none blocked). Once a visitor is caught, their
        later requests through any edge are dropped too; the edges themselves are never banned."""
        client = forwarded_client(obs.payload, obs.text)
        try:
            addr = ipaddress.ip_address(client)
        except ValueError:
            return 0, []
        if not addr.is_global or self.lists.is_allowed(client):
            return 0, []
        now = obs.ts or time.time()
        key = self.lists.source_key(client)
        with self._unproven_lock:
            caught = self._proxied_caught.get(key)
        if caught is not None and caught[0] > now:
            return self.cfg.engine.block_threshold + 2, [
                f"visitor {client} (via {obs.via_proxy}) was caught {caught[1]} earlier: request dropped"]
        if self.lists.is_banned(client):
            # Banned on other evidence (the web log names the visitor, the ban is on its address): the kernel ban
            # never sees this visitor, whose packets come from the proxy's addresses, so drop them here.
            return self.cfg.engine.block_threshold + 2, [
                f"visitor {client} (via {obs.via_proxy}) is banned: request dropped"]
        if not content.target:
            return 0, []
        visitor = "proxied-" + key.replace(":", "_")
        found = [(self.behavior.secret_probe(visitor, content.target, now), "secret-file harvesting",
                  "harvesting secret files")]
        if content.matches:
            found.append((self.behavior.exploit_probe(visitor, content.target, user_agent_of(obs.payload, obs.text),
                                                      now), "exploit scanning", "scanning for exploits"))
        (s, r), label, what = max(found, key=lambda f: f[0][0])
        if s >= self.cfg.engine.block_threshold:
            with self._unproven_lock:
                self._proxied_caught[key] = (now + PROXIED_VISITOR_HOLD, what)
                self._proxied_caught.move_to_end(key)
                while len(self._proxied_caught) > 10000:
                    self._proxied_caught.popitem(last=False)
            r = [x.replace(f"{label}:", f"{label} by visitor {client} (via {obs.via_proxy}):", 1) for x in r]
        return s, r

    def evaluate(self, obs: Observation) -> Decision:
        self._bump("evaluated")
        _unmap(obs)
        if self.lists.is_allowed(obs.src_ip):
            return ACCEPT_CLEAN
        if obs.sensor == "nfqueue" and obs.direction == "in" and not obs.via_proxy:
            proxy = self._trusted_proxies().name_of(obs.src_ip)
            if proxy:
                obs.via_proxy, obs.shared_address = proxy, True
        scores: List[int] = []
        reasons: List[str] = []

        if obs.sensor in ("nfqueue", "replay") and obs.direction == "in" and not obs.via_proxy:
            # (a proxy edge's connection rate is the sum of all its visitors': not one client's behaviour)
            is_new = obs.proto == "udp" or bool(obs.tcp_flags & TCP_SYN and not obs.tcp_flags & TCP_ACK)
            s, r = self.behavior.observe_connection(obs.src_ip, obs.dst_port, is_new, obs.ts)
            scores.append(s)
            reasons += r
        if obs.http_status is not None:
            s, r = self.behavior.observe_http(obs.src_ip, obs.http_status, obs.ts)
            scores.append(s)
            reasons += r

        content = ContentResult()
        if obs.payload or obs.text:
            content = self.analyze_content(obs.payload, obs.text, obs.dst_port)
            scores.append(content.score)
            reasons += content.reasons
            if content.target and obs.direction == "in" and not obs.shared_address:
                s, r = self.behavior.secret_probe(obs.src_ip, content.target, obs.ts)
                scores.append(s)
                reasons += r
                if content.matches:
                    s, r = self.behavior.exploit_probe(obs.src_ip, content.target,
                                                       user_agent_of(obs.payload, obs.text), obs.ts)
                    scores.append(s)
                    reasons += r
            elif obs.direction == "in" and obs.shared_address and obs.sensor == "nfqueue":
                s, r = self._proxied_visitor(obs, content)
                scores.append(s)
                reasons += r
            if obs.payload:
                s, r = self.behavior.payload_anomaly(obs.dst_port, obs.payload,
                                                     (obs.src_ip, obs.src_port, obs.dst_port) if obs.src_port else None)
                scores.append(s)
                reasons += r

        for observer in list(self.observers):
            try:
                s, r = observer(obs, content)
            except Exception:
                log.exception("observer failed")
                continue
            if s:
                scores.append(s)
                reasons += r

        score = max(scores) if scores else 0
        boost = self.port_boost.get(obs.dst_port)
        if score and boost:
            score = min(100, score + boost[0])
            reasons = reasons + [boost[1]]
        ecfg = self.cfg.engine
        if obs.tiebreak and ecfg.review_threshold <= score < ecfg.block_threshold:
            score = min(ecfg.block_threshold - 1, score + obs.tiebreak[0])
            reasons = reasons + list(obs.tiebreak[1])
        if score == 0:
            if content.ja4 or content.sni:
                return Decision(action="accept", score=0, sni=content.sni, ja4=content.ja4)
            return ACCEPT_CLEAN
        return self.report(obs, score, reasons, content=content)

    def report(
        self,
        obs: Observation,
        score: int,
        reasons: List[str],
        *,
        content: Optional[ContentResult] = None,
        excerpt: Optional[str] = None,
        ban_ttl: Optional[int] = None,
        alert_kind: Optional[str] = None,
        escalate: bool = True,
        enforce_actions: bool = True,
    ) -> Decision:
        """Apply enforcement, logging, review and alerting for a scored observation."""
        _unmap(obs)
        content = content or ContentResult()
        if obs.target:
            reasons = reasons + [f"target {obs.target}"]
        for annotate in self.annotators:
            try:
                note = annotate(obs)
            except Exception:
                log.exception("annotator failed")
                continue
            if note:
                reasons = reasons + [note]
        ecfg = self.cfg.engine
        mode = self.mode_getter()
        enforce = mode == "enforce"
        # selective mode acts only on exact signatures that are certain enough; everything else is monitored
        act = (enforce or (mode == "selective" and self.selective_match(reasons))) and enforce_actions
        # (enforce_actions is False for informational reports, e.g. a successful login: those never ban)
        inbound = obs.direction == "in"
        would_block = score >= ecfg.block_threshold
        decision = Decision(action="accept", score=score, reasons=reasons, would_block=would_block, sni=content.sni,
                            ja4=content.ja4, model_probability=content.model_probability)
        # Whose address is this? Only a completed TCP handshake proves it. A UDP packet, or a TCP SYN (with or
        # without data in it), can carry any source address the sender likes.
        spoofable = inbound and (obs.forgeable or (obs.sensor == "nfqueue" and (
            obs.proto == "udp" or bool(obs.tcp_flags & TCP_SYN and not obs.tcp_flags & TCP_ACK))))
        # forgeable evidence from a log is remembered whatever its score: these scenarios score below the
        # blocking threshold, and it is the later judges (LLM review, autonomy) that must not ban on them
        self._note_source(obs.src_ip, spoofable or obs.shared_address,
                          would_block or obs.forgeable or obs.shared_address) if inbound else None
        may_punish = (not spoofable or ecfg.ban_unverified_sources) and not (inbound and obs.shared_address)
        if inbound and obs.shared_address and would_block:
            decision.unverified = True
            reasons = reasons + [
                PROXY_PACKET_NOTE.format(proxy=obs.via_proxy, client=forwarded_client(obs.payload, obs.text))
                if obs.sensor == "nfqueue" else SHARED_PROXY_NOTE.format(proxy=obs.via_proxy or "a trusted proxy")]
            decision.reasons = reasons
        elif inbound and obs.shared_address and obs.sensor == "nfqueue":
            # below the blocking score the record would otherwise name only the proxy's edge (live decoy, 26 Dec
            # 2026: a Cloudflare edge was flagged for a visitor's request and the visitor appeared nowhere)
            visitor = forwarded_client(obs.payload, obs.text)
            if visitor != "unknown":
                reasons = reasons + [PROXY_VISITOR_NOTE.format(proxy=obs.via_proxy, client=visitor)]
                decision.reasons = reasons
        elif spoofable and not may_punish and (would_block or obs.forgeable):
            decision.unverified = True
            reasons = reasons + [
                "source address not proven (the service logged a packet's claim): reported, address not banned"
                if obs.forgeable else
                "source address not proven (UDP or TCP SYN): packet dropped, address not banned"]
            decision.reasons = reasons
        if would_block:
            self._bump("would_block")
            decision.enforced = act
            if act:
                outbound_block = not inbound and self.cfg.outbound.mode == "block"
                if obs.sensor in ("nfqueue", "outbound") and (inbound or outbound_block):
                    decision.action = "drop"
                    self._bump("dropped")
                if inbound and ecfg.auto_ban and not may_punish:
                    self._bump("unverified_not_banned")
                if inbound and ecfg.auto_ban and may_punish:
                    ban = self.lists.ban(
                        obs.src_ip, ttl=ban_ttl or self.cfg.firewall.ban_duration,
                        reason=(reasons[0] if reasons else "high risk score"), added_by=f"engine:{obs.sensor}",
                        score=score, escalate=escalate,
                    )
                    if ban is not None:
                        decision.banned = True
                        self._bump("banned")
        elif (inbound and act and may_punish and ecfg.review_action == "throttle" and score >= ecfg.review_threshold
              and self.lists.throttle(obs.src_ip, ecfg.throttle_duration)):
            decision.throttled = True
            self._bump("throttled")

        llm = self.cfg.llm
        if self.reviewer is not None and llm.enabled:
            if ecfg.review_threshold <= score < ecfg.block_threshold or (would_block and llm.review_blocked):
                decision.review = True

        text_excerpt = excerpt if excerpt is not None else content.excerpt
        country_ip = obs.src_ip if inbound else obs.dst_ip
        if inbound and obs.shared_address and obs.sensor == "nfqueue":
            visitor = forwarded_client(obs.payload, obs.text)  # the edge's country says where the CDN is, not who
            country_ip = visitor if visitor != "unknown" else country_ip
        country = self._country(country_ip)
        if self.store is not None and score >= self.cfg.general.log_threshold:
            decision.event_id = self.store.add_event(
                ts=obs.ts, sensor=obs.sensor, src_ip=obs.src_ip, src_port=obs.src_port, dst_ip=obs.dst_ip,
                dst_port=obs.dst_port, proto=obs.proto, score=score, action=self._action_label(decision, enforce),
                reasons=reasons, excerpt=text_excerpt, sni=content.sni, direction=obs.direction,
                process=obs.process, ja4=content.ja4, country=country,
            )
        if decision.review:
            submitted = self.reviewer.submit(event_id=decision.event_id, obs=obs, score=score, reasons=reasons,
                                             excerpt=text_excerpt, sni=content.sni)
            if submitted:
                self._bump("reviewed")

        if self.bus is not None:
            kind = alert_kind
            if kind is None and score >= self.cfg.alerts.min_score and not decision.banned:
                kind = "high_score"
            if kind is not None:
                local = obs.direction == "local"
                peer = obs.src_ip if inbound else (None if local else obs.dst_ip)
                label = peer or obs.process or "this host"
                self.bus.publish("alert", {
                    "kind": kind, "score": score, "ip": peer, "event_id": decision.event_id,
                    # event context, so playbooks can act on alerts (e.g. the process of a runtime alert)
                    "sensor": obs.sensor, "direction": obs.direction, "process": obs.process, "reasons": reasons[:6],
                    "title": f"{kind.replace('_', ' ')}: {label}" + (f" ({country.upper()})" if country else ""),
                    "body": "; ".join(reasons[:4]) + (f"\nprocess: {obs.process}" if obs.process else "")
                            + f"\naction: {self._action_label(decision, enforce)}",
                })
        return decision

    def selective_match(self, reasons: List[str]) -> bool:
        """Did a signature rule that selective mode trusts (id prefix and the rule's own score) fire?"""
        am = self.cfg.automode
        prefixes = tuple(am.selective_rules)
        for reason in reasons:
            m = _RULE_REASON.match(reason)
            if m and m.group(1).startswith(prefixes) and int(m.group(2)) >= am.selective_min_score:
                return True
        return False

    def _country(self, ip: str) -> Optional[str]:
        if self.geo_lookup is None or not ip:
            return None
        try:
            return self.geo_lookup(ip)
        except Exception:  # enrichment must never break detection
            return None

    @staticmethod
    def _action_label(d: Decision, enforce: bool) -> str:
        if d.action == "drop":
            return "dropped" + ("+banned" if d.banned else "")
        if d.banned:
            return "banned"
        if d.throttled:
            return "throttled"
        if d.would_block and not enforce:
            return "would-block"
        return "flagged"

    def analyze_text(self, text: str) -> Tuple[int, List[str], Optional[float]]:
        """Score a string offline (used by ``port-authority analyze``)."""
        res = self.analyze_content(text=text)
        return res.score, res.reasons, res.model_probability
