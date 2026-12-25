"""Allow list, deny list and temporary bans.

* **allow**  - CIDRs that bypass inspection entirely (always wins over deny/ban).
* **deny**   - CIDRs that are always dropped; optional TTL.
* **bans**   - single addresses banned for a limited time, usually by the engine or the LLM reviewer.

The in-kernel copy of these lists lives in nftables sets (see :mod:`port_authority.firewall`).
This module is the source of truth; it persists manual entries and bans to ``lists.json``.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time
from dataclasses import asdict, dataclass, field, fields
from typing import Callable, Dict, List, Optional, Tuple

from .fsutil import atomic_write, load_state, need
from .proxies import is_shared_egress

log = logging.getLogger(__name__)

KINDS = ("allow", "deny")


class ListError(ValueError):
    pass


def normalize_network(value: str) -> str:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError:
        raise ListError(f"not a valid IP address or CIDR: {value!r}") from None


def normalize_ip(value: str) -> str:
    """The address in its one canonical spelling. An IPv4 client that a dual-stack program logged as
    ``::ffff:203.0.113.5`` is the IPv4 address 203.0.113.5: on the wire it is IPv4, and that is what the
    allow list, the bans and the kernel sets must see."""
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        raise ListError(f"not a valid IP address: {value!r}") from None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _known(cls: type, raw: dict) -> dict:
    """Only the fields this version has: a file written by a newer version (a downgrade) still loads."""
    names = {f.name for f in fields(cls)}
    return {k: v for k, v in raw.items() if k in names}


def _canon(value: str) -> str:
    """normalize_ip for lookups: something that is not an address is returned as it came (and matches nothing)."""
    try:
        return normalize_ip(value)
    except ListError:
        return str(value)


@dataclass
class ListEntry:
    network: str
    comment: str = ""
    added_by: str = "unknown"
    added_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    source: str = "manual"  # manual | config

    def expired(self, now: Optional[float] = None) -> bool:
        return self.expires_at is not None and (now or time.time()) >= self.expires_at


@dataclass
class Ban:
    ip: str
    reason: str = ""
    added_by: str = "engine"
    added_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    score: int = 0
    level: int = 1  # escalation level (1 = first offense)
    prefix: int = 0  # 0: this one address. 64 (IPv6): the whole /64 whose first address is `ip`
    seen: str = ""   # for a prefix ban: the address that was seen misbehaving (used if the prefix setting changes)

    @property
    def key(self) -> str:
        """What the ban is stored under and shown as: the address, or network/prefix for a prefix ban."""
        return f"{self.ip}/{self.prefix}" if self.prefix else self.ip

    def expired(self, now: Optional[float] = None) -> bool:
        return (now or time.time()) >= self.expires_at

    def remaining(self, now: Optional[float] = None) -> int:
        return max(0, int(self.expires_at - (now or time.time())))


# Who bans from stored events rather than from the packet in hand (the engine checks its own packet itself).
_SECOND_JUDGES = ("llm:", "autonomy", "playbook:", "correlator")


def ban_dict(ban: Ban) -> dict:
    """A ban for people and other programs: ``target`` is what is banned (an address, or network/prefix)."""
    return {**asdict(ban), "target": ban.key}


# IPv6 addresses that are not handed out per customer: a prefix ban on them would take out a whole local network.
# Nor are translated IPv4 clients: behind NAT64 (64:ff9b::/96, 64:ff9b:1::/48) every IPv4 host is one address in the
# same /64, and so is every client of one Teredo server (2001::/32); ::/96 holds old IPv4-compatible addresses.
_V6_LOCAL = [ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8", "::/96",
                                               "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32")]

Listener = Callable[[str, str, object], None]


class ListManager:
    """Thread-safe store of allow/deny entries and bans.

    Listeners are called as ``listener(event, kind, obj)`` where event is one of
    ``add``, ``remove``, ``expire``, ``ban``, ``unban``.
    """

    def __init__(
        self,
        state_path: Optional[str] = None,
        never_ban: Optional[List[str]] = None,
        min_deny_prefix_v4: int = 8,
        min_deny_prefix_v6: int = 16,
    ) -> None:
        self._lock = threading.RLock()
        self._entries: Dict[str, Dict[str, ListEntry]] = {k: {} for k in KINDS}
        self._bans: Dict[str, Ban] = {}
        self._nets: Dict[str, list] = {k: [] for k in KINDS}
        self.state_path = state_path
        self.never_ban = [ipaddress.ip_network(n, strict=False) for n in (never_ban or [])]
        self.min_prefix = {4: min_deny_prefix_v4, 6: min_deny_prefix_v6}
        self.listeners: List[Listener] = []
        self.dirty = False
        # escalation: ip -> timestamps of previous automatic bans
        self._offenses: Dict[str, List[float]] = {}
        # firewall.ipv6_ban_prefix (set by the daemon; 64 there). 128 = one address at a time, as for IPv4.
        self.ipv6_ban_prefix = 128
        # Set by the daemon to Pipeline.source_unproven: automatic bans that are decided later, from stored
        # events, are refused for an address against which there is only forgeable evidence.
        self.unproven: Optional[Callable[[str], bool]] = None
        self.refused_unproven = 0
        self.max_bans = 100_000   # firewall.max_bans (set by the daemon)
        self.evicted = 0          # bans dropped early because the table was full
        self.last_eviction = 0.0
        self.escalation = None  # EscalationConfig or None
        self._throttles: Dict[str, float] = {}
        self._key_cache: Dict[str, str] = {}  # address -> source_key (emptied when what decides it changes)

    # ------------------------------------------------------------------ helpers
    def _notify(self, event: str, kind: str, obj: object) -> None:
        for listener in list(self.listeners):
            try:
                listener(event, kind, obj)
            except Exception:  # a broken listener must never break list management
                log.exception("list listener failed for %s %s", event, kind)

    def _rebuild(self, kind: str) -> None:
        self._nets[kind] = [ipaddress.ip_network(n) for n in self._entries[kind]]
        self._key_cache = {}

    @staticmethod
    def _contains(nets: list, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(_canon(ip))
        except ValueError:
            return False
        return any(addr in n for n in nets)

    # ------------------------------------------------------------------ queries
    def is_allowed(self, ip: str) -> bool:
        with self._lock:
            return self._contains(self._nets["allow"], ip)

    def is_denied(self, ip: str) -> bool:
        with self._lock:
            return self._contains(self._nets["deny"], ip)

    def ban_key(self, ip: str) -> Tuple[str, int]:
        """(address to store, prefix length) for a ban on ``ip``.

        An IPv6 customer usually has a whole /64 (often more) and can use any address in it, so banning one
        address at a time bans nothing: the next request comes from the next address. With
        ``firewall.ipv6_ban_prefix = 64`` the ban covers the /64. It stays a single-address ban when the
        address is local (ULA, link-local: one /64 there is a whole office network), and when the prefix
        would cover an address that is allowlisted or in never_ban."""
        prefix = self.ipv6_ban_prefix
        try:
            addr = ipaddress.ip_address(_canon(ip))
        except ValueError:
            return ip, 0
        if addr.version != 6 or not 0 < prefix < 128 or any(addr in n for n in _V6_LOCAL):
            return str(addr), 0
        net = ipaddress.ip_network((addr, prefix), strict=False)
        with self._lock:
            protected = [n for n in self._nets["allow"] + self.never_ban if n.version == 6]
        if any(net.overlaps(n) for n in protected):
            return str(addr), 0
        return str(net.network_address), prefix

    def source_key(self, ip: str) -> str:
        """What "one source" means for everything that counts per source (behaviour, login failures, rate
        limits, budgets): the address, or for IPv6 the prefix that a ban on it would cover. Counting per
        address would let one IPv6 customer stay under every threshold by using each address a few times."""
        if ":" not in ip:
            return ip
        key = self._key_cache.get(ip)
        if key is None:
            addr, prefix = self.ban_key(ip)
            key = f"{addr}/{prefix}" if prefix else addr
            if len(self._key_cache) >= 20_000:
                self._key_cache = {}
            self._key_cache[ip] = key
        return key

    def _find_ban(self, ip: str) -> Optional[Ban]:
        """The ban that covers this address: its own, or its prefix's. Called with the lock held."""
        ip = _canon(ip)
        ban = self._bans.get(ip)
        if ban is None and ":" in ip and 0 < self.ipv6_ban_prefix < 128:
            try:
                net = ipaddress.ip_network((ip, self.ipv6_ban_prefix), strict=False)
            except ValueError:
                return None
            ban = self._bans.get(f"{net.network_address}/{self.ipv6_ban_prefix}")
        return ban

    def get_ban(self, ip: str) -> Optional[Ban]:
        with self._lock:
            ban = self._find_ban(ip)
            return ban if ban is not None and not ban.expired() else None

    def is_banned(self, ip: str) -> bool:
        ban = self.get_ban(ip)
        if ban is None:
            return False
        # A prefix ban never applies to an address the admin protected afterwards (the kernel accepts
        # allowlisted addresses before it looks at bans).
        return not (ban.prefix and self.is_protected(ip))

    def is_protected(self, ip: str) -> bool:
        """True if an address may never be banned automatically (allowlisted or never_ban)."""
        return self.is_allowed(ip) or self._contains(self.never_ban, ip)

    def entries(self, kind: str) -> List[ListEntry]:
        self._check_kind(kind)
        with self._lock:
            return sorted(self._entries[kind].values(), key=lambda e: e.added_at)

    def ban_count(self) -> int:
        with self._lock:
            return len(self._bans)

    def bans(self) -> List[Ban]:
        now = time.time()
        with self._lock:
            return sorted((b for b in self._bans.values() if not b.expired(now)), key=lambda b: b.added_at)

    @staticmethod
    def _check_kind(kind: str) -> None:
        if kind not in KINDS:
            raise ListError(f"unknown list {kind!r}")

    # ------------------------------------------------------------------ mutation
    def add(
        self,
        kind: str,
        value: str,
        *,
        comment: str = "",
        added_by: str = "unknown",
        ttl: Optional[int] = None,
        force: bool = False,
        source: str = "manual",
    ) -> Tuple[ListEntry, List[str]]:
        self._check_kind(kind)
        net_s = normalize_network(value)
        net = ipaddress.ip_network(net_s)
        warnings: List[str] = []
        if kind == "deny":
            min_prefix = self.min_prefix[net.version]
            if net.prefixlen < min_prefix and not force:
                raise ListError(
                    f"refusing to deny {net_s}: broader than /{min_prefix} (use --force if you really mean it)"
                )
            with self._lock:
                if any(net.overlaps(a) for a in self._nets["allow"] if a.version == net.version):
                    warnings.append(f"{net_s} overlaps the allow list; allow entries take precedence")
            if any(net.overlaps(n) for n in self.never_ban if n.version == net.version):
                warnings.append(f"{net_s} overlaps never_ban ranges")
        if ttl is not None and ttl <= 0:
            raise ListError("ttl must be positive")
        entry = ListEntry(
            network=net_s,
            comment=(comment or "")[:200],
            added_by=added_by,
            expires_at=(time.time() + ttl) if ttl else None,
            source=source,
        )
        with self._lock:
            existing = self._entries[kind].get(net_s)
            if existing is not None and existing.source == "config" and source != "config":
                raise ListError(f"{net_s} is defined in config.toml; edit the config file instead")
            self._entries[kind][net_s] = entry
            self._rebuild(kind)
            self.dirty = True
        self._notify("add", kind, entry)
        if kind == "allow" and net.version == 6:
            self._lift_prefix_bans_over([net])
        return entry, warnings

    def remove(self, kind: str, value: str) -> ListEntry:
        self._check_kind(kind)
        net_s = normalize_network(value)
        with self._lock:
            entry = self._entries[kind].get(net_s)
            if entry is None:
                raise ListError(f"{net_s} is not in the {kind} list")
            if entry.source == "config":
                raise ListError(f"{net_s} is defined in config.toml; edit the config file and reload")
            del self._entries[kind][net_s]
            self._rebuild(kind)
            self.dirty = True
        self._notify("remove", kind, entry)
        return entry

    def load_config_entries(self, allow: List[str], deny: List[str]) -> None:
        """Replace config-sourced entries (used at startup and on reload)."""
        for kind, values in (("allow", allow), ("deny", deny)):
            wanted = {normalize_network(v) for v in values}
            with self._lock:
                stale = [n for n, e in self._entries[kind].items() if e.source == "config" and n not in wanted]
            for n in stale:
                with self._lock:
                    entry = self._entries[kind].pop(n)
                    self._rebuild(kind)
                self._notify("remove", kind, entry)
            for v in sorted(wanted):
                with self._lock:
                    current = self._entries[kind].get(v)
                if current is not None and current.source == "config":
                    continue
                self.add(kind, v, comment="from config.toml", added_by="config", source="config", force=True)

    def set_never_ban(self, never_ban: List[str]) -> None:
        with self._lock:
            self.never_ban = [ipaddress.ip_network(n, strict=False) for n in never_ban]
            self._key_cache = {}
            nets = list(self.never_ban)
        self._lift_prefix_bans_over(nets)

    def offense_count(self, ip: str, now: Optional[float] = None) -> int:
        now = now or time.time()
        with self._lock:
            window = self.escalation.window if self.escalation else 0
            key = self._offense_key(ip)
            return len([t for t in self._offenses.get(key, []) if not window or t >= now - window])

    def _offense_key(self, ip: str) -> str:
        """Repeat offences are counted for what gets banned: the /64, not each address in it."""
        base, prefix = self.ban_key(ip)
        return f"{base}/{prefix}" if prefix else base

    def ban(
        self,
        ip: str,
        *,
        ttl: int,
        reason: str = "",
        added_by: str = "engine",
        score: int = 0,
        force: bool = False,
        escalate: bool = False,
    ) -> Optional[Ban]:
        """Ban a single address. Returns None if the address is protected (allowlisted/never_ban).

        With ``escalate=True`` (automatic bans) and escalation enabled, repeat offenders within
        ``escalation.window`` get progressively longer bans, and after ``permanent_after``
        offenses the address is moved to the deny list permanently. Shared egress addresses (Cloudflare WARP) are
        never escalated: many unrelated people browse from each.
        """
        ip = normalize_ip(ip)
        if escalate and is_shared_egress(ip):
            escalate = False
        if ttl <= 0:
            raise ListError("ban ttl must be positive")
        if self.is_allowed(ip):
            return None
        if not force and self._contains(self.never_ban, ip):
            return None
        if not force and self.unproven is not None and added_by.startswith(_SECOND_JUDGES) and self.unproven(ip):
            self.refused_unproven += 1
            return None  # nothing but forgeable packets against it: see engine.ban_unverified_sources
        base, prefix = self.ban_key(ip)
        key = f"{base}/{prefix}" if prefix else base
        now = time.time()
        level = 1
        permanent = False
        esc = self.escalation
        if escalate and esc is not None and esc.enabled:
            with self._lock:
                current = self._bans.get(key)
                if current is not None and not current.expired(now):
                    return current  # already banned; don't count the same incident twice
                history = [t for t in self._offenses.get(key, []) if t >= now - esc.window]
                history.append(now)
                self._offenses[key] = history[-100:]
            level = len(history)
            ttl = max(ttl, esc.durations[min(level - 1, len(esc.durations) - 1)])
            permanent = bool(esc.permanent_after) and level >= esc.permanent_after
        with self._lock:
            current = self._bans.get(key)
            if current is not None and not current.expired(now) and current.expires_at >= now + ttl:
                return current  # already banned at least this long
            evicted: List[Ban] = []
            if current is None and len(self._bans) >= self.max_bans:
                evicted = self._make_room(now)
            if prefix:
                reason = f"{reason[:150]} (seen from {ip})"
            ban = Ban(ip=base, reason=reason[:200], added_by=added_by, added_at=now, expires_at=now + ttl, score=score,
                      level=level, prefix=prefix, seen=ip if prefix else "")
            self._bans[key] = ban
            self.dirty = True
        for old in evicted:
            self._notify("evict", "ban", old)
        self._notify("ban", "ban", ban)
        if permanent and not self.is_denied(ip):
            self.add("deny", key, comment=f"escalated: {level} offenses ({reason[:80]})", added_by="escalation",
                     force=True)
        return ban

    def throttle(self, ip: str, ttl: int) -> bool:
        """Mark a source for rate limiting (review-band scores with engine.review_action = throttle)."""
        ip = normalize_ip(ip)
        if self.is_protected(ip):
            return False
        key = self.source_key(ip)  # an IPv6 source is throttled as the prefix a ban would cover
        with self._lock:
            self._throttles[key] = time.time() + ttl
            if len(self._throttles) > max(1000, self.max_bans):  # never more entries than bans may have
                now = time.time()
                self._throttles = {k: exp for k, exp in self._throttles.items() if exp > now}
                for k in sorted(self._throttles, key=self._throttles.__getitem__)[:len(self._throttles) // 20]:
                    del self._throttles[k]
        self._notify("throttle", "throttle", {"ip": key, "ttl": ttl})
        return True

    def throttled(self) -> Dict[str, float]:
        now = time.time()
        with self._lock:
            return {ip: exp for ip, exp in self._throttles.items() if exp > now}

    def unban(self, ip: str) -> Ban:
        """Lift the ban that covers this address. ``ip`` may be any address inside a banned prefix, or the
        prefix as `ban list` shows it (2001:db8:1:2::/64)."""
        text = str(ip).strip()
        with self._lock:
            ban = self._bans.get(text) if "/" in text else None
            if ban is None:
                ip = normalize_ip(text.split("/")[0])
                ban = self._find_ban(ip)
            if ban is None:
                raise ListError(f"{ip} is not banned")
            del self._bans[ban.key]
            self.dirty = True
        self._notify("unban", "ban", ban)
        return ban

    def set_ipv6_ban_prefix(self, prefix: int) -> None:
        """Change the prefix length; bans already held are re-keyed so that lookups and the kernel rules agree."""
        with self._lock:
            if prefix == self.ipv6_ban_prefix:
                return
            self.ipv6_ban_prefix = prefix
            self._key_cache = {}
            # throttles are short-lived: those keyed for the old prefix length simply end here
            self._throttles = {k: exp for k, exp in self._throttles.items() if "/" not in k}
            bans = list(self._bans.values())
            self._bans = {}
            for b in bans:
                origin = b.seen or b.ip
                b.ip, b.prefix = self.ban_key(origin)
                b.seen = origin if b.prefix else ""
                kept = self._bans.get(b.key)
                if kept is None or kept.expires_at < b.expires_at:
                    self._bans[b.key] = b
            self._offenses = {}
            self.dirty = True

    def _lift_prefix_bans_over(self, nets: list) -> None:
        """An address inside a banned prefix was allowlisted or put in never_ban: the prefix ban goes (the
        admin's word counts for more than a ban that was widened automatically)."""
        with self._lock:
            hit = [b for b in self._bans.values() if b.prefix
                   and any(n.version == 6 and n.overlaps(ipaddress.ip_network(b.key)) for n in nets)]
            for b in hit:
                del self._bans[b.key]
            if hit:
                self.dirty = True
        for b in hit:
            self._notify("unban", "ban", b)

    def _make_room(self, now: float) -> List[Ban]:
        """The ban table is full (``firewall.max_bans``). An attacker with many addresses decides how many
        bans there are, so the table has a ceiling: the twentieth of the bans that would expire soonest goes
        early (expired ones first). Called with the lock held."""
        count = max(1, self.max_bans // 20)
        victims = sorted(self._bans.values(), key=lambda b: b.expires_at)[:count]
        for b in victims:
            del self._bans[b.key]
        self.evicted += len(victims)
        self.last_eviction = now
        return victims

    def sweep(self, now: Optional[float] = None) -> List[Tuple[str, object]]:
        """Drop expired entries and bans. Returns what was removed."""
        now = now or time.time()
        removed: List[Tuple[str, object]] = []
        with self._lock:
            for kind in KINDS:
                expired = [n for n, e in self._entries[kind].items() if e.expired(now)]
                for n in expired:
                    removed.append((kind, self._entries[kind].pop(n)))
                if expired:
                    self._rebuild(kind)
            for ip in [ip for ip, b in self._bans.items() if b.expired(now)]:
                removed.append(("ban", self._bans.pop(ip)))
            for ip in [ip for ip, exp in self._throttles.items() if exp <= now]:
                del self._throttles[ip]
            if self.escalation is not None:
                cutoff = now - self.escalation.window
                for ip in list(self._offenses):
                    kept = [t for t in self._offenses[ip] if t >= cutoff]
                    if kept:
                        self._offenses[ip] = kept
                    else:
                        del self._offenses[ip]
            if len(self._offenses) > 4 * self.max_bans:  # offence history has a ceiling too: keep the most recent
                keep = sorted(self._offenses, key=lambda ip: self._offenses[ip][-1])[-2 * self.max_bans:]
                self._offenses = {ip: self._offenses[ip] for ip in keep}
            if removed:
                self.dirty = True
        for kind, obj in removed:
            self._notify("expire", kind, obj)
        return removed

    # ------------------------------------------------------------------ persistence
    def to_dict(self) -> dict:
        with self._lock:
            return {
                "version": 1,
                "allow": [asdict(e) for e in self._entries["allow"].values() if e.source != "config"],
                "deny": [asdict(e) for e in self._entries["deny"].values() if e.source != "config"],
                "bans": [asdict(b) for b in self._bans.values()],
                "offenses": {ip: ts for ip, ts in self._offenses.items()},
            }

    def save_state(self) -> None:
        if not self.state_path:
            return
        data = json.dumps(self.to_dict(), indent=2, sort_keys=True)
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        # The version being replaced stays as lists.json.bak: load_state() falls back to it.
        atomic_write(self.state_path, data, mode=0o640, backup=True, what="allow/deny/ban lists")
        with self._lock:
            self.dirty = False

    def load_state(self) -> None:
        def parse(data: dict) -> dict:
            for key in (*KINDS, "bans"):
                need(data.get(key, []), list, key)
            return data
        # Allow, deny and ban lists are the admin's own decisions: if the file is damaged, the previous
        # version is used, and only if that fails too does the daemon start with the lists from config.toml.
        data = load_state(self.state_path, "allow/deny/ban lists", parse, backup=True)
        if data is None:
            return
        now = time.time()
        with self._lock:
            for kind in KINDS:
                for raw in data.get(kind, []):
                    try:
                        entry = ListEntry(**_known(ListEntry, raw))
                        entry.network = normalize_network(entry.network)
                        gone = entry.expired(now)
                    except (TypeError, ListError, ValueError, AttributeError):
                        log.warning("ignoring malformed %s entry in state: %r", kind, raw)
                        continue
                    if not gone:
                        self._entries[kind][entry.network] = entry
                self._rebuild(kind)
            for raw in data.get("bans", []):
                try:
                    ban = Ban(**_known(Ban, raw))
                    # keyed by today's firewall.ipv6_ban_prefix, whatever it was when the ban was saved
                    origin = normalize_ip(ban.seen or ban.ip)
                    ban.ip, ban.prefix = self.ban_key(origin)
                    ban.seen = origin if ban.prefix else ""
                    ban.expired(now)
                except (TypeError, ListError, ValueError, AttributeError):
                    log.warning("ignoring malformed ban in state: %r", raw)
                    continue
                if not ban.expired(now):
                    self._bans[ban.key] = ban
            offenses = data.get("offenses", {})
            if isinstance(offenses, dict):
                for ip, ts in offenses.items():
                    try:
                        self._offenses[self._offense_key(normalize_ip(str(ip).split("/")[0]))] = \
                            [float(t) for t in ts][-100:]
                    except (ListError, TypeError, ValueError):
                        continue
