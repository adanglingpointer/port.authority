"""Push bans to the edge (CDN/WAF), so attackers are stopped before they reach this host.

Providers (``edge.providers``):

* **cloudflare**: items of an account-level IP list (``edge.cloudflare_account_id``/``cloudflare_list_id``).
  Reference the list from a WAF custom rule, e.g. ``(ip.src in $port_authority)`` → Block. API token
  (``integrations.cloudflare_api_token``) needs *Account Filter Lists: Edit*. IPv6 addresses are pushed
  as their /64 (one host usually controls the whole /64).
* **aws_waf**: AWS WAFv2 IP sets (``edge.aws_ipset_v4``/``aws_ipset_v6`` as ``NAME/ID``). Credentials:
  ``integrations.aws_access_key_id`` / ``aws_secret_access_key`` (/ ``aws_session_token``), or the
  ``AWS_*`` environment variables. Needs ``wafv2:GetIPSet`` and ``wafv2:UpdateIPSet``. Addresses added
  to the set by people or other tools are kept: only addresses port.authority pushed are removed.
* **webhook**: ``POST`` of ``{"add": [...], "remove": [...], "bans": [...]}`` to ``edge.webhook_url``,
  signed with ``X-PA-Signature: sha256=HMAC(integrations.edge_webhook_secret, body)``.

Pushed: active bans scoring at least ``edge.min_score`` plus manual bans and the deny list, newest
first up to ``edge.max_items``. Sync is a reconcile every ``edge.sync_interval`` (and soon after each
ban), so a missed call or a restart heals itself.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple
from .netfetch import open_url
from .fsutil import atomic_write_json, load_state, need_all

log = logging.getLogger(__name__)


class EdgeError(RuntimeError):
    pass


def http(method: str, url: str, headers: Dict[str, str], body: Optional[bytes] = None, timeout: int = 30
         ) -> Tuple[int, bytes]:
    if not url.startswith("https://"):
        raise EdgeError("refusing non-HTTPS URL")
    from . import __version__
    req = urllib.request.Request(url, data=body, method=method,  # noqa: S310 - https enforced above
                                 headers={"User-Agent": f"port-authority/{__version__}", **headers})
    try:
        with open_url(req, timeout=timeout) as resp:
            return resp.status, resp.read(16 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(65536)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise EdgeError(f"{urllib.parse.urlparse(url).netloc}: {exc}") from None


# ----------------------------------------------------------------------------- AWS SigV4
def sigv4_headers(method: str, url: str, body: bytes, headers: Dict[str, str], *, access_key: str, secret_key: str,
                  region: str, service: str, session_token: Optional[str] = None,
                  now: Optional[datetime.datetime] = None) -> Dict[str, str]:
    """AWS Signature Version 4 headers (``Authorization``, ``X-Amz-Date``, ...) for one request."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    u = urllib.parse.urlparse(url)
    hdrs = {k.lower(): " ".join(str(v).strip().split()) for k, v in headers.items()}
    hdrs["host"] = u.netloc
    hdrs["x-amz-date"] = amz_date
    if session_token:
        hdrs["x-amz-security-token"] = session_token
    signed = ";".join(sorted(hdrs))
    canon_headers = "".join(f"{k}:{hdrs[k]}\n" for k in sorted(hdrs))
    q = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    canon_query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                           for k, v in sorted(q))
    path = urllib.parse.quote(u.path or "/", safe="/-_.~")
    payload_hash = hashlib.sha256(body).hexdigest()
    canonical = "\n".join([method, path, canon_query, canon_headers, signed, payload_hash])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])

    def h(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()
    k = h(h(h(h(("AWS4" + secret_key).encode(), date), region), service), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    out = {"X-Amz-Date": amz_date,
           "Authorization": f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"}
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    return out


# ----------------------------------------------------------------------------- providers
class Provider:
    name = "?"

    def sync(self, desired: Dict[str, str]) -> dict:  # ip -> comment
        raise NotImplementedError


class Cloudflare(Provider):
    name = "cloudflare"
    API = "https://api.cloudflare.com/client/v4"

    def __init__(self, account: str, list_id: str, token: str, request=http) -> None:
        if not (account and list_id and token):
            raise EdgeError("cloudflare needs edge.cloudflare_account_id, edge.cloudflare_list_id and "
                            "integrations.cloudflare_api_token")
        self.base = f"{self.API}/accounts/{account}/rules/lists/{list_id}/items"
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        self.request = request

    @staticmethod
    def normalize(ip: str) -> str:
        addr = ipaddress.ip_network(ip, strict=False)
        if addr.version == 6:
            net = ipaddress.ip_network(f"{addr.network_address}/{min(64, addr.prefixlen)}", strict=False)
            return str(net)
        return str(addr.network_address) if addr.prefixlen == 32 else str(addr)

    def _call(self, method: str, url: str, body=None) -> dict:
        status, data = self.request(method, url, self.headers, json.dumps(body).encode() if body is not None else None)
        try:
            doc = json.loads(data or b"{}")
        except ValueError:
            doc = {}
        if status >= 300 or not doc.get("success", False):
            errs = "; ".join(str(e.get("message")) for e in doc.get("errors") or []) or f"HTTP {status}"
            raise EdgeError(f"cloudflare: {errs}")
        return doc

    def current(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        cursor = None
        for _ in range(200):
            url = self.base + "?per_page=500" + (f"&cursor={urllib.parse.quote(cursor)}" if cursor else "")
            doc = self._call("GET", url)
            for item in doc.get("result") or []:
                if "ip" in item:
                    out[item["ip"]] = item["id"]
            cursor = ((doc.get("result_info") or {}).get("cursors") or {}).get("after")
            if not cursor:
                break
        return out

    def sync(self, desired: Dict[str, str]) -> dict:
        want: Dict[str, str] = {}
        for ip, comment in desired.items():
            want.setdefault(self.normalize(ip), comment)
        have = self.current()
        add = [{"ip": ip, "comment": want[ip][:500]} for ip in want if ip not in have]
        remove = [{"id": have[ip]} for ip in have if ip not in want]
        for i in range(0, len(add), 1000):
            self._call("POST", self.base, add[i:i + 1000])
        for i in range(0, len(remove), 1000):
            self._call("DELETE", self.base, {"items": remove[i:i + 1000]})
        return {"added": len(add), "removed": len(remove), "total": len(want)}


class AwsWaf(Provider):
    name = "aws_waf"

    def __init__(self, region: str, scope: str, v4: str, v6: str, creds: Tuple[str, str, Optional[str]],
                 state: dict, request=http, clock=None) -> None:
        if not (v4 or v6):
            raise EdgeError("aws_waf needs edge.aws_ipset_v4 and/or edge.aws_ipset_v6 (NAME/ID)")
        if not (creds[0] and creds[1]):
            raise EdgeError("aws_waf needs integrations.aws_access_key_id/aws_secret_access_key or AWS_* environment "
                            "variables")
        self.url = f"https://wafv2.{region}.amazonaws.com/"
        self.region, self.scope, self.creds = region, scope, creds
        self.sets = {4: v4, 6: v6}
        self.state = state  # {"4": [ours...], "6": [...]}
        self.request = request
        self.clock = clock

    def _call(self, action: str, body: dict) -> dict:
        data = json.dumps(body).encode()
        headers = {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": f"AWSWAF_20190729.{action}"}
        headers.update(sigv4_headers("POST", self.url, data, headers, access_key=self.creds[0], secret_key=self.creds[1],
                                     session_token=self.creds[2], region=self.region, service="wafv2",
                                     now=self.clock() if self.clock else None))
        status, resp = self.request("POST", self.url, headers, data)
        try:
            doc = json.loads(resp or b"{}")
        except ValueError:
            doc = {}
        if status >= 300:
            raise EdgeError(f"aws wafv2 {action}: {doc.get('__type', '')} {doc.get('message') or doc.get('Message') or status}")
        return doc

    def sync(self, desired: Dict[str, str]) -> dict:
        res = {"added": 0, "removed": 0, "total": 0}
        for ver, ref in self.sets.items():
            if not ref:
                continue
            name, set_id = ref.split("/", 1)
            want = {str(ipaddress.ip_network(ip, strict=False)) for ip in desired
                    if ipaddress.ip_network(ip, strict=False).version == ver}
            got = self._call("GetIPSet", {"Name": name, "Scope": self.scope, "Id": set_id})
            current = set((got.get("IPSet") or {}).get("Addresses") or [])
            ours = set(self.state.get(str(ver), []))
            new = (current - (ours - want)) | want
            if len(new) > 10_000:
                raise EdgeError(f"aws wafv2: IP set {name} would exceed 10,000 addresses")
            if new != current:
                self._call("UpdateIPSet", {"Name": name, "Scope": self.scope, "Id": set_id, "Addresses": sorted(new),
                                           "LockToken": got.get("LockToken")})
            res["added"] += len(want - current)
            res["removed"] += len((ours - want) & current)
            res["total"] += len(want)
            self.state[str(ver)] = sorted(want)
        return res


class Webhook(Provider):
    name = "webhook"

    def __init__(self, url: str, secret: Optional[str], state: dict, request=http) -> None:
        if not url:
            raise EdgeError("webhook needs edge.webhook_url")
        self.url, self.secret, self.state, self.request = url, secret, state, request

    def sync(self, desired: Dict[str, str]) -> dict:
        prev = set(self.state.get("ips", []))
        want = set(desired)
        add, remove = sorted(want - prev), sorted(prev - want)
        if not add and not remove and self.state.get("ok"):
            return {"added": 0, "removed": 0, "total": len(want)}
        body = json.dumps({"source": "port.authority", "host": os.uname().nodename, "ts": int(time.time()),
                           "add": [{"ip": ip, "reason": desired[ip]} for ip in add], "remove": remove,
                           "bans": sorted(want)}).encode()
        headers = {"Content-Type": "application/json"}
        if self.secret:
            headers["X-PA-Signature"] = "sha256=" + hmac.new(self.secret.encode(), body, hashlib.sha256).hexdigest()
        status, _ = self.request("POST", self.url, headers, body)
        if status >= 300:
            self.state["ok"] = False
            raise EdgeError(f"webhook: HTTP {status}")
        self.state.update(ips=sorted(want), ok=True)
        return {"added": len(add), "removed": len(remove), "total": len(want)}


# ----------------------------------------------------------------------------- manager
_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "fc00::/7", "fe80::/10",
                                                "::1/128", "::/128")]


def _internal(net) -> bool:
    return any(net.version == n.version and (net.subnet_of(n) or n.subnet_of(net)) for n in _INTERNAL)

class EdgePusher:
    def __init__(self, cfg_getter: Callable, lists, secret_getter: Callable[[str], Optional[str]],
                 state_dir: Optional[str] = None, request=http, clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self.lists = lists
        self.secret = secret_getter
        self.state_dir = state_dir
        self.request = request
        self.clock = clock
        self.state: Dict[str, dict] = {}
        self.results: Dict[str, dict] = {}
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._load()

    @property
    def cfg(self):
        return self._cfg()

    def _path(self) -> Optional[str]:
        return os.path.join(self.state_dir, "edge_state.json") if self.state_dir else None

    def _load(self) -> None:
        p = self._path()
        self.state = load_state(p, "edge push state", lambda d: need_all(d, dict, "provider")) or {}

    def _save(self) -> None:
        p = self._path()
        if p:
            atomic_write_json(p, self.state, what="edge push state")

    def desired(self) -> Dict[str, str]:
        cfg = self.cfg
        items: List[Tuple[float, str, str]] = []
        for b in self.lists.bans():
            manual = not str(b.added_by).startswith(("engine", "scenario", "correlat", "escalation", "proxy"))
            if b.score >= cfg.min_score or manual:
                items.append((b.added_at, getattr(b, "key", b.ip), f"port.authority: {b.reason}"[:200]))
        for e in self.lists.entries("deny"):
            items.append((e.added_at, e.network, f"port.authority deny list: {e.comment}"[:200]))
        items.sort(reverse=True)
        out: Dict[str, str] = {}
        for _, ip, comment in items:
            if len(out) >= cfg.max_items:
                break
            try:
                net = ipaddress.ip_network(ip, strict=False)
            except ValueError:
                continue
            if _internal(net) or self.lists.is_allowed(str(net.network_address)):
                continue  # never push internal ranges or allowlisted sources to a public edge
            out.setdefault(ip, comment)
        return out

    def providers(self) -> List[Provider]:
        cfg = self.cfg
        out: List[Provider] = []
        for name in cfg.providers:
            st = self.state.setdefault(name, {})
            if name == "cloudflare":
                out.append(Cloudflare(cfg.cloudflare_account_id, cfg.cloudflare_list_id,
                                      self.secret("cloudflare_api_token") or "", self.request))
            elif name == "aws_waf":
                creds = (self.secret("aws_access_key_id") or os.environ.get("AWS_ACCESS_KEY_ID", ""),
                         self.secret("aws_secret_access_key") or os.environ.get("AWS_SECRET_ACCESS_KEY", ""),
                         self.secret("aws_session_token") or os.environ.get("AWS_SESSION_TOKEN"))
                out.append(AwsWaf(cfg.aws_region, cfg.aws_scope, cfg.aws_ipset_v4, cfg.aws_ipset_v6, creds, st,
                                  self.request))
            elif name == "webhook":
                out.append(Webhook(cfg.webhook_url, self.secret("edge_webhook_secret"), st, self.request))
        return out

    def sync(self) -> dict:
        desired = self.desired()
        try:
            providers = self.providers()
        except EdgeError as exc:
            self.results["config"] = {"ok": False, "error": str(exc), "ts": self.clock()}
            return self.status()
        for p in providers:
            try:
                r = p.sync(desired)
                self.results[p.name] = {"ok": True, "ts": self.clock(), **r}
            except (EdgeError, ValueError, KeyError) as exc:
                msg = str(exc)
                for k in ("cloudflare_api_token", "aws_secret_access_key", "edge_webhook_secret"):
                    v = self.secret(k)
                    if v:
                        msg = msg.replace(v, "***")
                self.results[p.name] = {"ok": False, "ts": self.clock(), "error": msg}
                log.warning("edge push to %s failed: %s", p.name, msg)
        self.results.pop("config", None)
        try:
            self._save()
        except OSError:
            pass
        return self.status()

    def on_ban(self, topic: str, payload: dict) -> None:
        self._wake.set()

    def _loop(self) -> None:
        last = 0.0
        while not self._stop.is_set():
            woke = self._wake.wait(self.cfg.sync_interval)
            self._wake.clear()
            if self._stop.is_set():
                break
            if woke and time.time() - last < 10:
                self._stop.wait(10 - (time.time() - last))  # batch bursts of bans
            self.sync()
            last = time.time()

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-edge").start()
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "providers": self.cfg.providers, "results": self.results,
                "pending": len(self.desired())}
