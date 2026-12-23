"""CrowdSec: use the decisions of a CrowdSec Security Engine you run, as a remediation component ("bouncer").

port.authority asks the engine's Local API (LAPI) for its ban decisions every ``interval`` and drops those
sources in the kernel, the same way as a threat feed. That covers everything your engine has decided:
its own scenarios, ``cscli decisions add``, and the blocklists your CrowdSec account is entitled to
(the community blocklist arrives with origin ``CAPI``, Console blocklists with ``lists``).

Set-up::

    sudo cscli bouncers add port-authority          # prints an API key, shown once
    sudo port-authority secret set integrations crowdsec_bouncer_key
    # [crowdsec] enabled = true, then: sudo port-authority reload

The key can only *read* decisions. port.authority never writes to CrowdSec.

Rules:

* only ``ban`` decisions with scope ``Ip`` or ``Range`` are used (captcha and other types are ignored);
* addresses on your allow list, ``never_ban``, private/loopback/link-local ranges and anything wider than
  a /8 (IPv4) or /16 (IPv6) are never dropped;
* HTTP is only allowed to a loopback LAPI; anything else must be HTTPS;
* if the LAPI cannot be reached, the last good set stays in force and an alert is raised once.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

from . import __version__
from .netfetch import open_url

log = logging.getLogger(__name__)

MAX_BYTES = 64 * 1024 * 1024
SECRET_NAME = "crowdsec_bouncer_key"  # noqa: S105 - the name of a secret, not a secret


_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "fc00::/7", "fe80::/10",
                                                "::1/128", "::/128")]


class CrowdSecError(RuntimeError):
    pass


def check_url(url: str) -> str:
    """HTTPS anywhere; plain HTTP only to a loopback address or localhost."""
    p = urllib.parse.urlparse(url)
    if p.scheme == "https" and p.hostname:
        return url.rstrip("/")
    if p.scheme == "http" and p.hostname:
        host = p.hostname
        if host == "localhost":
            return url.rstrip("/")
        try:
            if ipaddress.ip_address(host).is_loopback:
                return url.rstrip("/")
        except ValueError:
            pass
        raise CrowdSecError("crowdsec.lapi_url: plain http:// is only allowed to a loopback address; use https://")
    raise CrowdSecError("crowdsec.lapi_url must be http://127.0.0.1:<port> or https://...")


def http_get(url: str, headers: Dict[str, str], timeout: int) -> bytes:
    check_url(url.split("/v1/", 1)[0])
    req = urllib.request.Request(  # noqa: S310 - scheme checked by check_url
        url, headers={"User-Agent": f"port-authority/{__version__}", **headers})
    try:
        with open_url(req, timeout=timeout) as resp:
            body = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise CrowdSecError(f"LAPI refused the bouncer key (HTTP {exc.code}): "
                                f"sudo cscli bouncers add port-authority, then store the new key") from None
        raise CrowdSecError(f"LAPI answered HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CrowdSecError(f"cannot reach the CrowdSec LAPI: {getattr(exc, 'reason', exc)}") from None
    if len(body) > MAX_BYTES:
        raise CrowdSecError("LAPI answer larger than 64 MB")
    return body


def _key(decision: dict) -> Optional[Tuple[str, str]]:
    """(network, origin) for a usable ban decision, else None."""
    if str(decision.get("type", "")).lower() != "ban":
        return None
    scope = str(decision.get("scope", "")).lower()
    value = str(decision.get("value", "")).strip()
    if scope not in ("ip", "range") or not value:
        return None
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    return str(net), str(decision.get("origin") or "?")


class CrowdSecBouncer:
    def __init__(self, cfg_getter: Callable, key_getter: Callable[[], Optional[str]], *,
                 protected: Callable[[], List[ipaddress._BaseNetwork]] = list,
                 on_change: Optional[Callable[[], None]] = None,
                 publish: Optional[Callable[[str, dict], None]] = None,
                 get: Callable[[str, Dict[str, str], int], bytes] = http_get,
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self.key_getter = key_getter
        self.protected = protected
        self.on_change = on_change
        self.publish = publish
        self.get = get
        self.clock = clock
        self._lock = threading.Lock()
        self._decisions: Dict[int, Tuple[str, str]] = {}  # decision id -> (network, origin)
        self._started = False                              # first pull done (startup=true)
        self._networks: List[str] = []
        self.last_success: Optional[float] = None
        self.last_error: Optional[str] = None
        self._alerted_error = False
        self.skipped_protected = 0
        self._stop = threading.Event()

    @property
    def cfg(self):
        return self._cfg()

    def _params(self, startup: bool) -> str:
        cfg = self.cfg
        q = {"startup": "true" if startup else "false", "scopes": "ip,range"}
        if cfg.origins:
            q["origins"] = ",".join(cfg.origins)
        return urllib.parse.urlencode(q)

    def pull(self) -> dict:
        """One poll of /v1/decisions/stream. Returns status()."""
        cfg = self.cfg
        key = self.key_getter()
        if not key:
            self._fail(f"no bouncer key: sudo cscli bouncers add port-authority, then "
                       f"sudo port-authority secret set integrations {SECRET_NAME}")
            return self.status()
        startup = not self._started
        try:
            url = f"{check_url(cfg.lapi_url)}/v1/decisions/stream?{self._params(startup)}"
            doc = json.loads(self.get(url, {"X-Api-Key": key, "Accept": "application/json"}, cfg.timeout) or b"{}")
            if not isinstance(doc, dict):
                raise CrowdSecError("unexpected LAPI answer")
        except (CrowdSecError, ValueError) as exc:
            self._fail(str(exc))
            return self.status()
        changed = False
        with self._lock:
            if startup:
                self._decisions.clear()
                changed = True
            for d in doc.get("deleted") or []:
                if isinstance(d, dict) and self._decisions.pop(d.get("id"), None) is not None:  # type: ignore[arg-type]
                    changed = True
            for d in doc.get("new") or []:
                if not isinstance(d, dict):
                    continue
                k = _key(d)
                if k is not None and d.get("id") is not None:
                    self._decisions[d["id"]] = k
                    changed = True
            self._started = True
        self.last_success, self.last_error, self._alerted_error = self.clock(), None, False
        if changed:
            self._rebuild()
        return self.status()

    def _fail(self, message: str) -> None:
        self.last_error = message
        log.warning("crowdsec: %s (keeping %d networks)", message, len(self._networks))
        if not self._alerted_error and self.publish is not None:
            self._alerted_error = True
            self.publish("alert", {"kind": "intel_error", "ip": None, "score": 0, "title": "CrowdSec LAPI unavailable",
                                   "body": f"{message}\nThe last {len(self._networks)} decisions stay in force."})

    def _rebuild(self) -> None:
        protected = self.protected()
        kept, skipped = set(), 0
        with self._lock:
            nets = {n for n, _ in self._decisions.values()}
        for n in nets:
            net = ipaddress.ip_network(n)
            # internal ranges, and anything so wide it covers one (0.0.0.0/0 would cut the host off)
            if (net.is_multicast or net.prefixlen < (8 if net.version == 4 else 16)
                    or any(net.version == i.version and net.overlaps(i) for i in _INTERNAL)
                    or any(net.version == p.version and net.overlaps(p) for p in protected)):
                skipped += 1
                continue
            kept.add(n)
        cap = self.cfg.max_entries
        networks = sorted(kept)[:cap]
        with self._lock:
            old, self._networks, self.skipped_protected = self._networks, networks, skipped
        if old != networks and self.on_change is not None:
            self.on_change()

    def refilter(self) -> None:
        """The allow list changed: drop newly protected networks."""
        if self._started:
            self._rebuild()

    def networks(self) -> List[str]:
        if not self.cfg.enabled:
            return []
        with self._lock:
            return list(self._networks)

    def origin_counts(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        with self._lock:
            for _, origin in self._decisions.values():
                out[origin] = out.get(origin, 0) + 1
        return out

    def _loop(self) -> None:
        while not self._stop.is_set():
            if self.cfg.enabled:
                try:
                    self.pull()
                except Exception:  # noqa: BLE001
                    log.exception("crowdsec pull failed")
            self._stop.wait(self.cfg.interval)

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-crowdsec").start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        cfg = self.cfg
        with self._lock:
            decisions = len(self._decisions)
            enforced = len(self._networks)
        return {"enabled": cfg.enabled, "lapi_url": cfg.lapi_url, "origins": cfg.origins or ["all"],
                "decisions": decisions, "enforced": enforced, "skipped_protected": self.skipped_protected,
                "by_origin": self.origin_counts(), "last_success": self.last_success, "last_error": self.last_error,
                "key_present": bool(self.key_getter())}
