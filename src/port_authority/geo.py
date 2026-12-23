"""Country and network-operator (ASN) rules, plus country enrichment for events.

* ``block_countries`` / ``block_asns``: drop every source in those countries / networks.
* ``allow_only_countries`` + ``allow_only_ports``: e.g. "SSH only from PH and SG". Sources from
  anywhere else are dropped *on those ports only*. Allowlisted addresses always get through.

Data sources (both free, no API key):

* countries: ipverse country-ip-blocks (CC0, aggregated daily from the five RIRs), IPv4 + IPv6
* ASNs: RIPEstat ``announced-prefixes``

Rules are compiled into nftables interval sets, so there is no per-packet lookup cost.
Event enrichment (the country column) uses a MaxMind/DB-IP ``.mmdb`` file if ``mmdb_path`` is
set and the optional ``maxminddb`` package is installed; otherwise it falls back to the
countries you configured.

Safety: allow-only rules are installed **only** after every allowed country downloaded
successfully, so a network failure can never turn into "drop everyone".
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time
from typing import Callable, Dict, List, Optional

from .config import GeoConfig
from .intel import RangeIndex, parse_feed
from .netfetch import FetchError, fetch
from .fsutil import atomic_write

log = logging.getLogger(__name__)


def _public(nets: List[str]) -> List[str]:
    out = []
    for n in nets:
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if not (net.network_address.is_private or net.network_address.is_loopback or net.prefixlen == 0):
            out.append(str(net))
    return out


class GeoManager:
    def __init__(self, cfg: GeoConfig, state_dir: Optional[str], bus=None, fetcher: Callable = fetch,
                 on_change: Optional[Callable[[], None]] = None) -> None:
        self.cfg = cfg
        self.dir = os.path.join(state_dir, "geo") if state_dir else None
        self.bus = bus
        self.fetcher = fetcher
        self.on_change = on_change
        self._lock = threading.Lock()
        self.countries: Dict[str, List[str]] = {}
        self.asns: Dict[int, List[str]] = {}
        self.errors: Dict[str, str] = {}
        self.last_update = 0.0
        self._index: Dict[str, RangeIndex] = {}
        self._mmdb = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        if cfg.mmdb_path:
            try:
                import maxminddb

                self._mmdb = maxminddb.open_database(cfg.mmdb_path)
            except ImportError:
                log.warning("geo.mmdb_path set but the 'maxminddb' package is not installed")
            except (OSError, ValueError) as exc:
                log.warning("cannot open %s: %s", cfg.mmdb_path, exc)

    # ------------------------------------------------------------------ data
    def _wanted_countries(self) -> List[str]:
        return sorted(set(self.cfg.block_countries) | set(self.cfg.allow_only_countries))

    def _cache_path(self, key: str) -> Optional[str]:
        return os.path.join(self.dir, f"{key}.txt") if self.dir else None

    def _cache(self, key: str, nets: Optional[List[str]] = None) -> Optional[List[str]]:
        path = self._cache_path(key)
        if path is None:
            return None
        if nets is not None:
            os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
            atomic_write(path, "\n".join(nets) + "\n", what="country and network lists")
            return nets
        if os.path.exists(path):
            with open(path) as fh:
                return [ln.strip() for ln in fh if ln.strip()]
        return None

    def load_cache(self) -> None:
        for cc in self._wanted_countries():
            nets = self._cache(f"cc_{cc}")
            if nets:
                self.countries[cc] = nets
        for asn in self.cfg.block_asns:
            nets = self._cache(f"as_{asn}")
            if nets:
                self.asns[asn] = nets
        self._rebuild()

    def _fetch_country(self, cc: str) -> List[str]:
        nets: List[str] = []
        for family in ("ipv4", "ipv6"):
            url = self.cfg.country_url.format(cc=cc, family=family)
            res = self.fetcher(url, {}, 30)
            nets += parse_feed(res.body, "plain")
        if not any(":" not in n for n in nets):
            raise FetchError(f"no IPv4 prefixes for country {cc.upper()} (unknown code?)")
        return _public(nets)

    def _fetch_asn(self, asn: int) -> List[str]:
        res = self.fetcher(self.cfg.asn_url.format(asn=asn), {}, 30)
        try:
            data = json.loads(res.body.decode("utf-8"))
            prefixes = [p["prefix"] for p in data["data"]["prefixes"]]
        except (ValueError, KeyError, TypeError):
            raise FetchError(f"unexpected RIPEstat response for AS{asn}") from None
        return _public(prefixes)

    def update(self, force: bool = False) -> Dict[str, str]:
        if not force and self.last_update and time.time() - self.last_update < self.cfg.refresh:
            return {}
        results: Dict[str, str] = {}
        changed = False
        for cc in self._wanted_countries():
            try:
                nets = self._fetch_country(cc)
                changed = changed or self.countries.get(cc) != nets
                self._cache(f"cc_{cc}", nets)
                self.countries[cc] = nets
                self.errors.pop(cc, None)
                results[cc] = f"{len(nets)} prefixes"
            except FetchError as exc:
                self.errors[cc] = str(exc)
                results[cc] = f"error: {exc}"
        for asn in self.cfg.block_asns:
            key = f"AS{asn}"
            try:
                nets = self._fetch_asn(asn)
                changed = changed or self.asns.get(asn) != nets
                self._cache(f"as_{asn}", nets)
                self.asns[asn] = nets
                self.errors.pop(key, None)
                results[key] = f"{len(nets)} prefixes"
            except FetchError as exc:
                self.errors[key] = str(exc)
                results[key] = f"error: {exc}"
        self.last_update = time.time()
        if self.errors and self.bus is not None:
            self.bus.publish("alert", {"kind": "intel_error", "title": "geo/ASN data update failed",
                                       "body": "; ".join(f"{k}: {v}" for k, v in self.errors.items()),
                                       "score": 0, "ip": None})
        if changed:
            self._rebuild()
            if self.on_change:
                self.on_change()
        return results

    def _rebuild(self) -> None:
        with self._lock:
            self._index = {cc: RangeIndex(nets) for cc, nets in self.countries.items()}

    # ------------------------------------------------------------------ firewall inputs
    def block_networks(self) -> List[str]:
        out: List[str] = []
        for cc in self.cfg.block_countries:
            out += self.countries.get(cc, [])
        for asn in self.cfg.block_asns:
            out += self.asns.get(asn, [])
        return out

    def allow_networks(self) -> List[str]:
        out: List[str] = []
        for cc in self.cfg.allow_only_countries:
            out += self.countries.get(cc, [])
        return out

    @property
    def allow_active(self) -> bool:
        """True only if *every* allowed country has data, so a failed download never locks everyone out."""
        return bool(self.cfg.allow_only_countries) and all(self.countries.get(cc) for cc in self.cfg.allow_only_countries)

    # ------------------------------------------------------------------ enrichment
    def lookup(self, ip: str) -> Optional[str]:
        if self._mmdb is not None:
            try:
                rec = self._mmdb.get(ip) or {}
                code = (rec.get("country") or rec.get("registered_country") or {}).get("iso_code")
                return code.lower() if code else None
            except ValueError:
                return None
        with self._lock:
            for cc, idx in self._index.items():
                if ip in idx:
                    return cc
        return None

    def status(self) -> dict:
        return {
            "block_countries": {cc: len(self.countries.get(cc, [])) for cc in self.cfg.block_countries},
            "block_asns": {f"AS{a}": len(self.asns.get(a, [])) for a in self.cfg.block_asns},
            "allow_only_countries": {cc: len(self.countries.get(cc, [])) for cc in self.cfg.allow_only_countries},
            "allow_only_ports": self.cfg.allow_only_ports,
            "allow_only_active": self.allow_active,
            "errors": self.errors,
            "last_update": self.last_update or None,
            "enrichment": "mmdb" if self._mmdb is not None else "configured countries only",
        }

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="geo", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.update()
            except Exception:
                log.exception("geo update failed")
            self._stop.wait(600)

    def stop(self) -> None:
        self._stop.set()
