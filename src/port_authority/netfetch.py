"""Small, safe HTTP(S) downloader for threat-intel and geo data (standard library only)."""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional
from urllib.parse import urlparse

from . import __version__

MAX_BYTES = 50 * 1024 * 1024


class FetchError(RuntimeError):
    pass


@dataclass
class FetchResult:
    status: int
    body: bytes = b""
    headers: Dict[str, str] = field(default_factory=dict)


Fetcher = Callable[[str, Dict[str, str], int], FetchResult]


def fetch(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 30,
          data: Optional[bytes] = None) -> FetchResult:
    """GET (or POST when ``data`` is given) over HTTPS only; file:// for local testing."""
    scheme = urlparse(url).scheme
    if scheme == "file":
        try:
            with open(urlparse(url).path, "rb") as fh:
                return FetchResult(200, fh.read(MAX_BYTES + 1)[:MAX_BYTES])
        except OSError as exc:
            raise FetchError(str(exc)) from None
    if scheme != "https":
        raise FetchError(f"refusing non-HTTPS URL {url}")
    req = urllib.request.Request(  # noqa: S310 - scheme checked above
        url, data=data, headers={"User-Agent": f"port-authority/{__version__}", **(headers or {})},
        method="POST" if data is not None else "GET")
    try:
        with open_url(req, timeout=timeout) as resp:
            body = resp.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise FetchError(f"{urlparse(url).netloc}: response larger than {MAX_BYTES} bytes")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            if hdrs.get("content-encoding", "").lower() == "gzip":
                body = _gunzip(body)
            return FetchResult(resp.status, body, hdrs)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return FetchResult(304)
        raise FetchError(f"HTTP {exc.code} from {urlparse(url).netloc}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FetchError(f"{urlparse(url).netloc}: {exc}") from None


# Headers that may follow a redirect to a different host. Everything else (Authorization, X-Api-Key,
# Cookie ...) is dropped there, as browsers and curl do.
_PORTABLE_HEADERS = frozenset(("user-agent", "accept", "accept-encoding", "accept-language", "if-modified-since",
                               "if-none-match"))


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Redirect rules for every request that may carry a credential:

    * never from https to anything else, never to a scheme other than http/https;
    * a request with a body (POST) is not redirected at all: API endpoints do not move, and following
      would re-send it as a GET with the credential headers;
    * when the host, port or scheme changes, only harmless headers are kept.
    """
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urlparse(req.full_url), urlparse(newurl)
        if new.scheme not in ("http", "https") or (old.scheme == "https" and new.scheme != "https"):
            raise urllib.error.HTTPError(req.full_url, code, f"refusing redirect to {new.scheme}://{new.netloc}",
                                         headers, fp)
        if req.data is not None or req.get_method() not in ("GET", "HEAD"):
            raise urllib.error.HTTPError(req.full_url, code, f"refusing to follow a redirect of a "
                                         f"{req.get_method()} request (to {new.netloc})", headers, fp)
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and (old.scheme, old.hostname, old.port) != (new.scheme, new.hostname, new.port):
            for store in (new_req.headers, new_req.unredirected_hdrs):
                for name in [h for h in store if h.lower() not in _PORTABLE_HEADERS]:
                    del store[name]
        return new_req


_OPENER = urllib.request.build_opener(_SafeRedirect)


def open_url(req: urllib.request.Request, timeout: float = 30):
    """urlopen with the redirect rules above. Use it wherever a request carries a key, token or password."""
    return _OPENER.open(req, timeout=timeout)


def _gunzip(body: bytes) -> bytes:
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(body, MAX_BYTES + 1)
    except zlib.error as exc:
        raise FetchError(f"bad gzip data: {exc}") from None
    if len(out) > MAX_BYTES:
        raise FetchError(f"response larger than {MAX_BYTES} bytes when decompressed")
    return out


def post_json(url: str, obj, timeout: int = 60):
    import json
    res = fetch(url, {"Content-Type": "application/json"}, timeout, data=json.dumps(obj).encode())
    return json.loads(res.body.decode("utf-8"))
