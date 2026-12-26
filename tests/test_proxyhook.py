"""Reverse-proxy decision hook and challenges."""
import hashlib
import json
import urllib.error
import urllib.request

import pytest

from port_authority.config import Config, ProxyConfig
from port_authority.engine.pipeline import Pipeline
from port_authority.lists import ListManager
from port_authority.proxyhook import Challenger, ProxyHook, _unb64, leading_zero_bits, nginx_snippet


def solve(token: str) -> str:
    data = json.loads(_unb64(token.split(".")[0]))
    n = 0
    while leading_zero_bits(hashlib.sha256(f"{data['c']}:{n}".encode()).digest()) < data["d"]:
        n += 1
    return str(n)


def wrong(token: str) -> str:
    """An answer that does not meet the difficulty. A fixed guess like "x" meets a 10-bit target once in 1024
    random challenges (CI, 26 Dec 2026), so look for one that provably fails."""
    data = json.loads(_unb64(token.split(".")[0]))
    n = 0
    while leading_zero_bits(hashlib.sha256(f"{data['c']}:x{n}".encode()).digest()) >= data["d"]:
        n += 1
    return f"x{n}"


def test_challenger_tokens():
    now = [1000.0]
    c = Challenger(b"k" * 32, clock=lambda: now[0])
    p = c.issue_pass("198.51.100.5", "UA", 60)
    assert c.check_pass(p, "198.51.100.77", "UA")                 # same /24
    assert not c.check_pass(p, "198.51.101.5", "UA") and not c.check_pass(p, "198.51.100.5", "other UA")
    assert not c.check_pass(p[:-2] + "xx", "198.51.100.5", "UA")   # tampered
    assert not c.check_pass(p, "198.51.100.5", "UA", kind="password")
    t = c.issue_pow("198.51.100.5", 10)
    assert c.check_pow(t, solve(t), "198.51.100.5") and not c.check_pow(t, wrong(t), "198.51.100.5")
    now[0] += 61
    assert not c.check_pass(p, "198.51.100.5", "UA")               # expired
    assert leading_zero_bits(b"\x00\x0f") == 12


@pytest.fixture
def hook(tmp_path):
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    lists = ListManager()
    pipe = Pipeline.build(cfg, lists)
    pc = ProxyConfig(enabled=True, listen="127.0.0.1:0", challenge_paths=["/login"], password_paths=["/admin"],
                     secure_cookies=False, pow_difficulty=10, rate_limit_per_minute=5, block_countries=[])
    h = ProxyHook(lambda: pc, pipeline_getter=lambda: pipe, lists=lists, mode_getter=lambda: "enforce",
                  password_getter=lambda: "s3cret", state_dir=str(tmp_path))
    h.start()
    yield h, f"http://127.0.0.1:{h.port}", lists
    h.stop()


HDRS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36", "Accept": "text/html",
        "Accept-Language": "en-US,en", "Accept-Encoding": "gzip, br", "X-Forwarded-Host": "shop.example"}


def call(base, uri, ip="198.51.100.5", cookie="", method="GET", path="/v1/check", body=None, extra=None):
    h = {**HDRS, "X-Original-URI": uri, "X-Original-Method": method, "X-Real-IP": ip, **(extra or {})}
    if cookie:
        h["Cookie"] = cookie
    req = urllib.request.Request(base + path, headers=h, data=body, method="POST" if body is not None else "GET")
    try:
        r = urllib.request.urlopen(req)
        return r.status, r.headers.get("X-PA-Action"), r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("X-PA-Action"), e.read().decode(), e.headers


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def test_allow_block_challenge_and_pass(hook):
    h, base, lists = hook
    assert call(base, "/index.html")[:2] == (200, "allow")
    code, action, body, _ = call(base, "/login")
    assert (code, action) == (401, "challenge") and "/.pa/verify" in body
    token = body.split('name=token value="')[1].split('"')[0]
    opener = urllib.request.build_opener(NoRedirect)
    form = f"token={token}&solution={solve(token)}&back=/login".encode()
    req = urllib.request.Request(base + "/.pa/verify", data=form, headers={**HDRS, "X-Real-IP": "198.51.100.5"})
    try:
        opener.open(req)
    except urllib.error.HTTPError as e:
        assert e.code == 303 and e.headers["Location"] == "/login"
        cookie = e.headers["Set-Cookie"].split(";")[0]
    assert call(base, "/login", cookie=cookie)[:2] == (200, "allow")
    # a pass never excuses an attack
    assert call(base, "/?q=1 union select password from users--", cookie=cookie)[:2] == (403, "block")


def test_password_path_and_open_redirect_guard(hook):
    h, base, _ = hook
    assert call(base, "/admin/")[1] == "password"
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(base + "/.pa/password", data=b"password=s3cret&back=//evil.example/",
                                 headers={**HDRS, "X-Real-IP": "198.51.100.9"})
    try:
        opener.open(req)
    except urllib.error.HTTPError as e:
        assert e.code == 303 and e.headers["Location"] == "/"
        cookie = e.headers["Set-Cookie"].split(";")[0]
    assert call(base, "/admin/", ip="198.51.100.9", cookie=cookie)[:2] == (200, "allow")


def test_lists_rate_limit_and_client_ip(hook):
    h, base, lists = hook
    lists.ban("203.0.113.50", ttl=60)
    assert call(base, "/", ip="203.0.113.50")[:2] == (403, "block")
    actions = [call(base, f"/p{i}", ip="198.51.100.30")[1] for i in range(8)]
    assert actions[:5] == ["allow"] * 5 and actions[5] == "challenge"
    hdr = {"X-Forwarded-For": "203.0.113.9, 10.0.0.1"}
    assert h.client_ip("127.0.0.1", hdr) == "10.0.0.1"           # not trusted -> last untrusted hop
    assert h.client_ip("198.51.100.1", {"X-Real-IP": "1.2.3.4"}) == "198.51.100.1"  # untrusted peer can't spoof


def test_body_inspection_envoy_style(hook):
    h, base, _ = hook
    # Envoy ext_authz: original path appended to the prefix, original method, body included
    code, action, _, _ = call(base, "/api/search", method="POST", path="/v1/check/api/search",
                              body=b"q=1' union select password from users--",
                              extra={"X-Original-URI": "", "X-Original-Method": ""})
    assert (code, action) == (403, "block")


def test_waiting_room(tmp_path):
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    pipe = Pipeline.build(cfg, ListManager())
    h = ProxyHook(lambda: ProxyConfig(waiting_room_rps=2), pipeline_getter=lambda: pipe, lists=ListManager(),
                  mode_getter=lambda: "enforce", clock=lambda: 1000.0)
    acts = [h.decide(f"198.51.100.{i}", "GET", "/", HDRS)[0] for i in range(4)]
    assert acts == ["allow", "allow", "wait", "wait"]


def test_nginx_snippet():
    s = nginx_snippet()
    assert "auth_request /.pa-auth;" in s and "error_page 401 = @pa_challenge;" in s and "X-Forwarded-Host" in s


def test_api_paths_are_never_challenged(tmp_path):
    from port_authority.apiguard import ApiGuard
    from port_authority.config import ApiConfig

    from .test_protect_features import SPEC
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    lists = ListManager()
    pipe = Pipeline.build(cfg, lists)
    api = ApiGuard(lambda: ApiConfig(enabled=True, specs=[str(spec)]))
    pc = ProxyConfig(enabled=True, listen="127.0.0.1:0", challenge_paths=["/api/", "/login"])
    h = ProxyHook(lambda: pc, pipeline_getter=lambda: pipe, lists=lists, mode_getter=lambda: "enforce",
                  api_guard=api, state_dir=str(tmp_path))
    hdrs = {**HDRS, "Host": "shop.example"}
    action, reason, score, reasons = h.decide("198.51.100.5", "GET", "/api/nope", hdrs, b"", {})
    assert action == "allow" and "API request not challenged" in reason and score == 60
    assert h.decide("198.51.100.5", "GET", "/login", hdrs, b"", {})[0] == "challenge"


@pytest.mark.skipif(not __import__("shutil").which("nginx"), reason="nginx not installed")
def test_nginx_snippet_passes_nginx_t(tmp_path):
    import subprocess
    t = str(tmp_path)
    conf = tmp_path / "nginx.conf"
    conf.write_text(f"""pid {t}/nginx.pid; error_log {t}/error.log; events {{}}
http {{ access_log off; client_body_temp_path {t}; proxy_temp_path {t}; fastcgi_temp_path {t};
  uwsgi_temp_path {t}; scgi_temp_path {t};
  server {{ listen 127.0.0.1:8088;
{nginx_snippet("127.0.0.1:9878")}
    location / {{ proxy_pass http://127.0.0.1:8089; }}
  }}
}}""")
    res = subprocess.run(["nginx", "-t", "-e", f"{t}/error.log", "-p", t, "-c", str(conf)], capture_output=True,
                         text=True)
    if 'invalid option: "e"' in res.stderr:  # nginx < 1.19.5 (Ubuntu 22.04): no -e
        res = subprocess.run(["nginx", "-t", "-p", t, "-c", str(conf)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_the_return_address_cannot_carry_script_headers_or_another_site(hook):
    """These pages are served under the protected site's own name, so what they echo is that site's problem.
    The `back` address was written into a script (</script> and javascript: both ran), into the Location
    header (line breaks added headers, "/\\evil.example" left the site), and a character outside latin-1
    crashed the handler."""
    import socket
    from urllib.parse import quote
    from port_authority.proxyhook import PUBLIC_PREFIX, safe_back
    h, base, lists = hook

    def raw(request: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", h.port), timeout=5) as s:
            s.sendall(request)
            out = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return out
                out += chunk

    def get(back: str, kind: str = "wait") -> bytes:
        return raw(f"GET {PUBLIC_PREFIX}challenge?type={kind}&back={quote(back, safe='')} HTTP/1.0\r\n\r\n".encode())

    def post(back: str) -> str:
        body = f"password=s3cret&back={quote(back, safe='')}".encode()
        resp = raw(f"POST {PUBLIC_PREFIX}password HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                   f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        return resp.split(b"\r\n\r\n")[0].decode("latin-1")

    page = get("</script><script>alert(document.domain)</script>")
    assert b"alert(document.domain)" not in page and b'location.href="/"' in page
    assert b"javascript:" not in get("javascript:alert(document.domain)")
    assert b'location.href="/shop/cart?a=1\\u0026b=2"' in get("/shop/cart?a=1&b=2")          # an honest address survives
    for kind in ("password", ""):
        assert b"<script>alert" not in get('"><script>alert(1)</script>', kind)

    head = post("/x\r\nSet-Cookie: session=attacker\r\nX-Injected: 1")
    assert "session=attacker" not in head and "X-Injected" not in head and "Location: /\r\n" in head + "\r\n"
    assert "Location: /\r\n" in post("/\\evil.example/x") + "\r\n" and "Location: /\r\n" in post("//evil.example") + "\r\n"
    assert post("/café中").startswith("HTTP/1.1 303") or post("/café中").startswith("HTTP/1.0 303")
    assert "Location: /account?next=%2Fa\r\n" in post("/account?next=%2Fa") + "\r\n"

    assert safe_back("/ok/path?x=1") == "/ok/path?x=1"
    for bad in (None, "", "http://evil.example/", "//evil.example", "/\\evil.example", "/a b", "/a\tb", "/a\x00",
                "/" + "a" * 3000,
                "javascript:alert(1)", "/café"):
        assert safe_back(bad) == "/", bad
