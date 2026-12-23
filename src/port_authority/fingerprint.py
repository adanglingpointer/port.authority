"""Client fingerprints: what a client *is*, as opposed to what it *says* it is.

**HTTP header fingerprint (``pah1``).** Our own format, deliberately not JA4H (the JA4+ family
beyond JA4 is under the FoxIO licence). It is a hash of the request's method, HTTP version and the
*order* of its header names, plus flags for cookie, referer and Accept-Language::

    pah1_ge11_n09_crl_3f9a0c1d2b4e
         |    |   |   `- sha256 of the ordered header names (12 hex)
         |    |   `----- flags: c=cookie r=referer l=accept-language (- when absent)
         |    `--------- number of headers
         `-------------- method (2 letters) + version

Tools such as curl, python-requests, Go and scanners keep a fixed header order whatever User-Agent
they claim, so one pah1 value identifies a tool across thousands of source IPs.
``fingerprints.block`` / ``fingerprints.trust`` act on them; ``port-authority fingerprints`` lists
the ones seen.

**TCP SYN fingerprint.** For connections inspected through NFQUEUE, the SYN packet's initial TTL,
window size and TCP option order (p0f style, e.g. ``64:64240:M1460,S,T,N,W7``) give a rough guess of
the operating system. When a later request on *the same connection* has a User-Agent claiming a
different OS (Windows UA, Linux TCP stack), that is a classic sign of a script faking a browser.

These mismatch signals are tie-breakers (``mismatch_score = 0``, the default): they add ``mismatch_boost`` to
an event that something else already put in the review band, and never lift an event to a block.
**Turn ``tcp_syn`` off behind a CDN or load balancer**: the SYN then
comes from the proxy, not from the client.
"""
from __future__ import annotations

import hashlib
import re
import threading
from collections import Counter, OrderedDict
from typing import Callable, Dict, List, Optional, Tuple

from .config import FingerprintConfig
from .engine.normalize import bytes_to_text

TCP_SYN, TCP_ACK = 0x02, 0x10
_HEADLESS = re.compile(r"headlesschrome|phantomjs|selenium|puppeteer|playwright|slimerjs|htmlunit|nightmarejs", re.I)
_BROWSER = re.compile(r"mozilla/5\.0 .*(?:chrome|firefox|safari|edg)/", re.I)
_BOTLIKE = re.compile(r"bot|crawl|spider|slurp|preview|monitor|curl|wget|python|go-http|java/|okhttp|axios", re.I)


# --------------------------------------------------------------------------- HTTP
def parse_headers(text: str) -> Optional[Tuple[str, str, List[Tuple[str, str]]]]:
    lines = text.replace("\r\n", "\n").split("\n")
    m = re.match(r"^([A-Za-z]{3,10}) .+ HTTP/(\d(?:\.\d)?)\s*$", lines[0]) if lines else None
    if not m:
        return None
    headers = []
    for line in lines[1:]:
        if not line:
            break
        name, colon, value = line.partition(":")
        if colon and name and " " not in name:
            headers.append((name.strip().lower(), value.strip()))
    return m.group(1).upper(), m.group(2), headers


def http_fingerprint(method: str, version: str, headers: List[Tuple[str, str]]) -> str:
    names = [n for n, _ in headers]
    flags = ("c" if "cookie" in names else "-") + ("r" if "referer" in names else "-") \
        + ("l" if "accept-language" in names else "-")
    digest = hashlib.sha256(",".join(names).encode()).hexdigest()[:12]
    return f"pah1_{method[:2].lower()}{version.replace('.', '')[:2]}_n{min(len(names), 99):02d}_{flags}_{digest}"


def ua_os(ua: str) -> Optional[str]:
    u = ua.lower()
    if "windows nt" in u:
        return "windows"
    if "iphone" in u or "ipad" in u or "mac os x" in u:
        return "apple"
    if "android" in u or "linux" in u or "x11" in u or "cros" in u:
        return "linux"
    return None


# --------------------------------------------------------------------------- TCP SYN
def tcp_options_signature(opts: bytes) -> Tuple[str, Optional[int]]:
    out, mss, i = [], None, 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            out.append("E")
            i += 1
            continue
        if kind == 1:
            out.append("N")
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        length = opts[i + 1]
        if length < 2:
            break
        if kind == 2 and length == 4:
            mss = int.from_bytes(opts[i + 2:i + 4], "big")
            out.append(f"M{mss}")
        elif kind == 3 and length == 3:
            out.append(f"W{opts[i + 2]}")
        elif kind == 4:
            out.append("S")
        elif kind == 8:
            out.append("T")
        else:
            out.append(f"?{kind}")
        i += length
    return ",".join(out), mss


def initial_ttl(ttl: int) -> int:
    for base in (32, 64, 128, 255):
        if ttl <= base:
            return base
    return 255


def syn_os_guess(ttl: int, window: int, opts_sig: str) -> Optional[str]:
    base = initial_ttl(ttl)
    kinds = re.sub(r"\d+", "", opts_sig)
    if base == 128:
        return "windows"
    if base == 64:
        if kinds.startswith("M,N,W,N,N,T,S"):
            return "apple"
        if kinds.startswith("M,S,T,N,W") or kinds.startswith("M,N,N,S,N,W"):
            return "linux"
        return "unix"
    if base == 255:
        return "network-device"
    return None


def os_mismatch(claimed: Optional[str], seen: Optional[str]) -> bool:
    if claimed is None or seen is None or seen in ("unix", "network-device"):
        return False
    if claimed == seen:
        return False
    return {claimed, seen} != {"linux", "apple"} or claimed == "apple"


class Fingerprinter:
    def __init__(self, cfg_getter: Callable[[], FingerprintConfig]) -> None:
        self._cfg = cfg_getter
        self._syn: OrderedDict[Tuple[str, int], Tuple[str, Optional[str]]] = OrderedDict()
        self.seen: Counter = Counter()
        self.samples: Dict[str, str] = {}  # fingerprint -> example user agent
        self._lock = threading.Lock()
        self.stats: Counter = Counter()

    @property
    def cfg(self) -> FingerprintConfig:
        return self._cfg()

    def observe(self, obs, content) -> Tuple[int, List[str]]:
        cfg = self.cfg
        if not cfg.enabled or obs.direction != "in":
            return 0, []
        if obs.proto == "tcp" and obs.tcp_flags & TCP_SYN and not obs.tcp_flags & TCP_ACK:
            if cfg.tcp_syn and obs.ttl:
                sig, _ = tcp_options_signature(obs.tcp_options)
                fp = f"{initial_ttl(obs.ttl)}:{obs.tcp_window}:{sig}"
                with self._lock:
                    self._syn[(obs.src_ip, obs.src_port)] = (fp, syn_os_guess(obs.ttl, obs.tcp_window, sig))
                    while len(self._syn) > 50_000:
                        self._syn.popitem(last=False)
                self.stats["syn"] += 1
            return 0, []
        text = obs.text if obs.text is not None else (bytes_to_text(obs.payload, 4096) if obs.payload else "")
        if not text:
            return 0, []
        parsed = parse_headers(text)
        if parsed is None:
            return 0, []
        method, version, headers = parsed
        hdr = dict(headers)
        ua = hdr.get("user-agent", "")
        if obs.sensor == "weblog":
            # A web server log line carries the user agent and referer, not the client's headers or their order:
            # a header fingerprint of it is the same for nearly every visitor, and "no Accept-Language" is always
            # true. Only what the user agent itself says can be judged.
            if _HEADLESS.search(ua):
                self.stats["flagged"] += 1
                return cfg.headless_score, ["headless/automation browser in User-Agent"]
            return 0, []
        fp = http_fingerprint(method, version, headers)
        with self._lock:
            self.seen[fp] += 1
            if fp not in self.samples and len(self.samples) < 5000:
                self.samples[fp] = ua[:160]
            if len(self.seen) > 20_000:
                self.seen = Counter(dict(self.seen.most_common(10_000)))
            syn = self._syn.pop((obs.src_ip, obs.src_port), None)
        if fp in cfg.trust:
            return 0, []
        score, reasons, mismatch = 0, [], []
        if fp in cfg.block:
            score, reasons = cfg.block_score, [f"client fingerprint {fp} is blocklisted"]
        if _HEADLESS.search(ua):
            score = max(score, cfg.headless_score)
            reasons.append("headless/automation browser in User-Agent")
        browser = bool(_BROWSER.search(ua)) and not _BOTLIKE.search(ua)
        if browser and "accept-language" not in hdr and "accept-encoding" not in hdr and version != "1.0":
            mismatch.append("User-Agent claims a browser but sends no Accept-Language/Accept-Encoding")
        if syn is not None and browser and not getattr(obs, "via_proxy", ""):  # behind a CDN the SYN is the edge's
            claimed = ua_os(ua)
            if os_mismatch(claimed, syn[1]):
                mismatch.append(f"User-Agent claims {claimed} but TCP stack looks like {syn[1]} ({syn[0]})")
        if mismatch:
            if cfg.mismatch_score > 0:
                score = max(score, cfg.mismatch_score)
                reasons += mismatch
            elif cfg.mismatch_boost > 0:
                obs.tiebreak = (cfg.mismatch_boost, mismatch + [f"fingerprint {fp}"])
                self.stats["tiebreak"] += 1
        if reasons:
            reasons.append(f"fingerprint {fp}")
            self.stats["flagged"] += 1
        return score, reasons

    def top(self, n: int = 30) -> List[dict]:
        with self._lock:
            cfg = self.cfg
            return [{"fingerprint": fp, "requests": c, "example_user_agent": self.samples.get(fp, ""),
                     "status": "blocked" if fp in cfg.block else "trusted" if fp in cfg.trust else ""}
                    for fp, c in self.seen.most_common(n)]
