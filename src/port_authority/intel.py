"""Threat-intelligence blocklists, loaded into nftables sets.

Presets (enable with ``[intel] feeds = [...]``):

=================  ==============================================================  =========
preset             source                                                          direction
=================  ==============================================================  =========
spamhaus_drop      Spamhaus DROP (IPv4 + IPv6, JSON) - "drop all traffic" networks  both
firehol_level1     FireHOL level 1 (aggregated, very low false positives)           inbound
feodo_c2           abuse.ch Feodo Tracker botnet C2 servers (recommended list)      both
=================  ==============================================================  =========

Every entry is sanitized before it reaches the kernel: private, loopback, link-local,
multicast and reserved ranges are removed (FireHOL level 1 deliberately includes bogons),
as is anything overlapping your allow list or ``never_ban``, and anything broader than /8
(IPv4) or /16 (IPv6). Lists are cached in ``/var/lib/port-authority/intel`` so a restart
never depends on the network, and downloads use conditional requests (ETag/Last-Modified).
"""
from __future__ import annotations

import bisect
import base64
import ipaddress
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .config import IntelConfig, IntelFeedConfig
from .netfetch import FetchError, fetch
from .fsutil import atomic_write, atomic_write_json, load_state

log = logging.getLogger(__name__)

PRESETS: Dict[str, List[IntelFeedConfig]] = {
    "spamhaus_drop": [
        IntelFeedConfig(name="spamhaus_drop_v4", url="https://www.spamhaus.org/drop/drop_v4.json", format="json",
                        direction="both"),
        IntelFeedConfig(name="spamhaus_drop_v6", url="https://www.spamhaus.org/drop/drop_v6.json", format="json",
                        direction="both"),
    ],
    "firehol_level1": [
        IntelFeedConfig(name="firehol_level1",
                        url="https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
                        format="plain", direction="inbound"),
    ],
    "feodo_c2": [
        IntelFeedConfig(name="feodo_c2", url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
                        format="plain", direction="both"),
    ],
}
_TOKEN = re.compile(r"^[0-9A-Fa-f:.]+(?:/\d{1,3})?")
MIN_PREFIX = {4: 8, 6: 16}


def parse_feed(body: bytes, fmt: str = "auto") -> List[str]:
    """Extract networks from a feed body. Unparseable lines are skipped."""
    text = body.decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith(("#", ";", "//"))]
    if fmt == "auto":
        fmt = "json" if lines and lines[0].startswith("{") else "plain"
    out: List[str] = []
    for ln in lines:
        if fmt == "json":
            try:
                obj = json.loads(ln)
            except ValueError:
                continue
            if not isinstance(obj, dict) or obj.get("type"):
                continue  # metadata record
            value = obj.get("cidr") or obj.get("ip") or obj.get("ip_address") or obj.get("network")
            if value:
                out.append(str(value))
        elif fmt == "dshield":
            parts = ln.split()
            if len(parts) >= 3 and parts[2].isdigit():
                out.append(f"{parts[0]}/{parts[2]}")
        else:
            m = _TOKEN.match(ln)
            if m:
                out.append(m.group(0))
    return out


def sanitize(networks: List[str], protected: List[ipaddress._BaseNetwork]) -> Tuple[List[str], int]:
    """Remove dangerous or useless entries. Returns (kept, dropped_count)."""
    kept, dropped = [], 0
    for raw in networks:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            dropped += 1
            continue
        addr = net.network_address
        if (net.prefixlen < MIN_PREFIX[net.version] or addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified
                or any(net.version == p.version and net.overlaps(p) for p in protected)):
            dropped += 1
            continue
        kept.append(str(net))
    return kept, dropped


class RangeIndex:
    """Fast 'is this address inside any of these networks?' lookups (bisect over merged ranges)."""

    def __init__(self, networks: List[str]) -> None:
        self._idx: Dict[int, Tuple[List[int], List[int]]] = {}
        by_family: Dict[int, list] = {4: [], 6: []}
        for n in networks:
            try:
                net = ipaddress.ip_network(n, strict=False)
            except ValueError:
                continue
            by_family[net.version].append(net)
        for v, nets in by_family.items():
            merged = list(ipaddress.collapse_addresses(nets))
            starts = [int(n.network_address) for n in merged]
            ends = [int(n.broadcast_address) for n in merged]
            self._idx[v] = (starts, ends)
        self.size = sum(len(v[0]) for v in self._idx.values())

    def __contains__(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        starts, ends = self._idx.get(addr.version, ([], []))
        i = bisect.bisect_right(starts, int(addr)) - 1
        return i >= 0 and int(addr) <= ends[i]


@dataclass
class FeedState:
    entries: int = 0
    dropped: int = 0
    last_attempt: float = 0.0
    last_success: float = 0.0
    last_error: Optional[str] = None
    etag: str = ""
    last_modified: str = ""


class IntelManager:
    def __init__(self, cfg: IntelConfig, state_dir: Optional[str], lists=None, bus=None,
                 fetcher: Callable = fetch, on_change: Optional[Callable[[], None]] = None,
                 secret_getter: Optional[Callable[[str], Optional[str]]] = None) -> None:
        self.cfg = cfg
        self.secret_getter = secret_getter
        self.dir = os.path.join(state_dir, "intel") if state_dir else None
        self.lists = lists
        self.bus = bus
        self.fetcher = fetcher
        self.on_change = on_change
        self._lock = threading.Lock()
        self._nets: Dict[str, List[str]] = {}
        self.state: Dict[str, FeedState] = {}
        self._index: Dict[str, RangeIndex] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def feeds(self) -> List[IntelFeedConfig]:
        out: List[IntelFeedConfig] = []
        for preset in self.cfg.feeds:
            out += PRESETS[preset]
        out += [c for c in self.cfg.custom if c.enabled]
        return out

    # ------------------------------------------------------------------ cache
    def _paths(self, name: str) -> Tuple[str, str]:
        base = self.dir or ""
        return os.path.join(base, f"{name}.txt"), os.path.join(base, f"{name}.meta.json")

    def load_cache(self) -> None:
        if not self.dir:
            return
        for feed in self.feeds():
            data_path, meta_path = self._paths(feed.name)
            if not os.path.exists(data_path):
                continue
            with open(data_path) as fh:
                nets = [ln.strip() for ln in fh if ln.strip()]
            meta = load_state(meta_path, f"threat feed {feed.name} status") or {}
            with self._lock:
                self._nets[feed.name] = nets
                self.state[feed.name] = FeedState(**{k: v for k, v in meta.items() if k in FeedState.__annotations__})
        self._rebuild_index()

    def _save(self, name: str, nets: List[str], st: FeedState) -> None:
        if not self.dir:
            return
        os.makedirs(self.dir, mode=0o750, exist_ok=True)
        data_path, meta_path = self._paths(name)
        atomic_write(data_path, "\n".join(nets) + "\n", what=f"threat feed {name}")
        atomic_write_json(meta_path, st.__dict__, what=f"threat feed {name} status")

    # ------------------------------------------------------------------ update
    def _protected(self) -> List[ipaddress._BaseNetwork]:
        if self.lists is None:
            return []
        nets = [ipaddress.ip_network(e.network) for e in self.lists.entries("allow")]
        return nets + list(self.lists.never_ban)

    def update(self, force: bool = False, only: Optional[str] = None) -> Dict[str, str]:
        """Refresh due feeds. Returns {feed: 'updated'|'unchanged'|'skipped'|'error: ...'}."""
        results: Dict[str, str] = {}
        changed = False
        now = time.time()
        for feed in self.feeds():
            if only and feed.name != only:
                continue
            st = self.state.setdefault(feed.name, FeedState())
            if not force and st.last_success and now - st.last_success < (feed.refresh or self.cfg.refresh):
                results[feed.name] = "skipped"
                continue
            if not force and st.last_attempt and now - st.last_attempt < 600 and st.last_error:
                results[feed.name] = "skipped (retry backoff)"
                continue
            st.last_attempt = now
            headers = {}
            if st.etag:
                headers["If-None-Match"] = st.etag
            if st.last_modified:
                headers["If-Modified-Since"] = st.last_modified
            try:
                if feed.auth_secret:
                    cred = self.secret_getter(feed.auth_secret) if self.secret_getter else None
                    if not cred or ":" not in cred:
                        raise FetchError(f"secret integrations.{feed.auth_secret} is missing or not 'user:password'")
                    headers["Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
                    headers["Accept-Encoding"] = "gzip"
                res = self.fetcher(feed.url, headers, self.cfg.timeout)
                if res.status == 304:
                    st.last_success, st.last_error = now, None
                    results[feed.name] = "unchanged"
                    self._save(feed.name, self._nets.get(feed.name, []), st)
                    continue
                raw = parse_feed(res.body, feed.format)
                if not raw:
                    raise FetchError("feed parsed to zero entries (format changed?)")
                kept, dropped = sanitize(raw, self._protected())
                kept = kept[: self.cfg.max_entries]
            except FetchError as exc:
                st.last_error = str(exc)
                results[feed.name] = f"error: {exc}"
                log.warning("intel feed %s: %s (keeping %d cached entries)", feed.name, exc,
                            len(self._nets.get(feed.name, [])))
                if self.bus is not None:
                    self.bus.publish("alert", {"kind": "intel_error", "title": f"threat feed {feed.name} failed",
                                               "body": str(exc), "score": 0, "ip": None})
                continue
            st.entries, st.dropped, st.last_success, st.last_error = len(kept), dropped, now, None
            st.etag = res.headers.get("etag", "")
            st.last_modified = res.headers.get("last-modified", "")
            with self._lock:
                old = self._nets.get(feed.name)
                self._nets[feed.name] = kept
            self._save(feed.name, kept, st)
            changed = changed or old != kept
            results[feed.name] = "updated"
            log.info("intel feed %s: %d entries (%d dropped by sanitizer)", feed.name, len(kept), dropped)
        if changed:
            self._rebuild_index()
            if self.on_change:
                self.on_change()
        return results

    def _rebuild_index(self) -> None:
        with self._lock:
            self._index = {name: RangeIndex(nets) for name, nets in self._nets.items()}

    # ------------------------------------------------------------------ queries
    def set_external(self, name: str, networks: List[str], direction: str = "in") -> None:
        """Feed supplied by another subsystem (e.g. the hub's community list) instead of a URL."""
        protected = self._protected()
        clean = []
        for n in networks:
            try:
                net = ipaddress.ip_network(n, strict=False)
            except ValueError:
                continue
            if net.is_private or net.is_loopback or net.is_reserved or net.is_multicast or net.is_link_local:
                continue
            if any(net.version == p.version and net.overlaps(p) for p in protected):
                continue
            clean.append(str(net))
        with self._lock:
            if not hasattr(self, "_external"):
                self._external = {}
            self._external[name] = direction
            self._nets[name] = clean
        self._rebuild_index()
        if self.on_change is not None:
            self.on_change()

    def _names(self, direction: str) -> set:
        names = {f.name for f in self.feeds() if direction == "both" or f.direction in (direction, "both")}
        names |= {n for n, d in getattr(self, "_external", {}).items() if direction == "both" or d in (direction, "both")}
        return names

    def networks(self, direction: str) -> List[str]:
        names = self._names(direction)
        with self._lock:
            out: List[str] = []
            for name in names:
                out += self._nets.get(name, [])
        return out

    def lookup(self, ip: str, direction: str = "both") -> Optional[str]:
        """Name of the first feed (matching direction) that lists ``ip``."""
        names = self._names(direction)
        with self._lock:
            for name, idx in self._index.items():
                if name in names and ip in idx:
                    return name
        return None

    def status(self) -> List[dict]:
        out = []
        for feed in self.feeds():
            st = self.state.get(feed.name, FeedState())
            out.append({"name": feed.name, "url": feed.url, "direction": feed.direction, "entries": st.entries
                        or len(self._nets.get(feed.name, [])), "dropped": st.dropped,
                        "last_success": st.last_success or None, "last_error": st.last_error})
        return out

    # ------------------------------------------------------------------ background refresh
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="intel", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.update()
            except Exception:
                log.exception("intel update failed")
            self._stop.wait(300)

    def stop(self) -> None:
        self._stop.set()
