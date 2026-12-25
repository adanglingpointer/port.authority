"""Tuning from the live decoys, 25 Dec 2026: connection-flood event storms, the hourly FreePBX "xfa1" bot,
scanners that try many exploit paths each below the block threshold, bots that rotate User-Agents, visitors
banned on web-log evidence but still reaching the site through Cloudflare, and shared WARP egress addresses."""
from port_authority.config import BehaviorConfig, Config
from port_authority.engine.behavior import BehaviorTracker
from port_authority.engine.pipeline import Observation, Pipeline, user_agent_of
from port_authority.lists import ListManager
from port_authority.proxies import is_shared_egress


def _pipeline():
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    cfg.general.mode = "enforce"
    lists = ListManager()
    return Pipeline.build(cfg, lists, mode_getter=lambda: "enforce"), lists


def http(path, ua="curl/8.7.1", extra=""):
    return f"GET {path} HTTP/1.1\r\nHost: example.org\r\nUser-Agent: {ua}\r\n{extra}\r\n".encode()


def pkt(src, payload, port=80):
    return Observation(sensor="nfqueue", src_ip=src, dst_ip="192.0.2.1", src_port=40000, dst_port=port, proto="tcp",
                       payload=payload, tcp_flags=0x18)


# --- connection flood: one report per source per minute, not one per connection
def test_connection_flood_is_reported_once_per_interval():
    b = BehaviorTracker(BehaviorConfig())
    reports = []
    for i in range(400):  # 400 SYNs in 4 seconds to one port
        s, r = b.observe_connection("44.220.185.67", 8443, True, 1000.0 + i / 100)
        if any("connection flood" in x for x in r):
            reports.append((s, r))
    assert len(reports) == 1 and reports[0][0] == 80, reports
    # still flooding a minute later: reported again
    for i in range(300):
        s, r = b.observe_connection("44.220.185.67", 8443, True, 1061.0 + i / 100)
        if any("connection flood" in x for x in r):
            reports.append((s, r))
    assert len(reports) == 2
    # another source is counted on its own
    hits = [b.observe_connection("198.51.100.7", 443, True, 1001.0 + i / 100)[1] for i in range(300)]
    assert sum(any("connection flood" in x for x in r) for r in hits) == 1


# --- the FreePBX recon bot
XFA1 = b"GET /admin/config.php HTTP/1.0\r\nUser-Agent: xfa1\r\nAccept: */*\r\nHost: 74.208.244.148\r\n\r\n"


def test_xfa1_freepbx_probe_is_banned():
    pipeline, lists = _pipeline()
    d = pipeline.evaluate(pkt("187.17.228.241", XFA1))
    assert d.would_block and d.banned, d.reasons
    assert any("PA-8011" in r for r in d.reasons)


def test_freepbx_admin_page_from_a_browser_is_not_banned():
    pipeline, _ = _pipeline()
    browser = http("/admin/config.php?display=extensions",
                   ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
    d = pipeline.evaluate(pkt("81.2.69.160", browser))
    assert not any("PA-8011" in r for r in d.reasons), d.reasons
    # the same bot asking for any other page is not this rule either
    d = pipeline.evaluate(pkt("81.2.69.161", http("/", ua="xfa1")))
    assert not any("PA-8011" in r for r in d.reasons)


# --- exploit scanning: many different signature hits, each in the review band
PROBES = ["/cgi-bin/luci/;stok=/locale", "/boaform/admin/formLogin", "/hnap1/", "/wp-content/plugins/hellopress/x",
          "/alfa.php", "/wso.php", "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php"]


def test_exploit_probe_counts_different_paths():
    b = BehaviorTracker(BehaviorConfig())
    for i, p in enumerate(PROBES[:5]):
        assert b.exploit_probe("203.0.113.5", p, "curl/8", 1000.0 + i)[0] == 0
    assert b.exploit_probe("203.0.113.5", PROBES[0] + "?x=1", "curl/8", 1005.0)[0] == 0  # same path again
    score, why = b.exploit_probe("203.0.113.5", PROBES[5], "curl/8", 1006.0)
    assert score == 92 and "6 different attack paths" in why[0], why
    # too slow for the window: not a scan
    for i, p in enumerate(PROBES):
        assert b.exploit_probe("203.0.113.6", p, "curl/8", 2000.0 + i * 30)[0] == 0


def test_rotating_user_agents_lower_the_limit():
    b = BehaviorTracker(BehaviorConfig())
    agents = ["Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
              "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0)",
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0"]
    assert b.exploit_probe("104.28.194.248", "/.env.production", agents[0], 1000.0)[0] == 0
    assert b.exploit_probe("104.28.194.248", "/.git/HEAD", agents[1], 1001.0)[0] == 0
    score, why = b.exploit_probe("104.28.194.248", "/.env.local", agents[2], 1002.0)
    assert score == 92 and "3 different User-Agents" in why[0], why
    # one User-Agent: three paths are not enough
    for i, p in enumerate(["/.env.production", "/.git/HEAD", "/.env.local"]):
        assert b.exploit_probe("198.51.100.9", p, agents[0], 1000.0 + i)[0] == 0


def test_exploit_scanner_is_banned_through_the_pipeline():
    pipeline, lists = _pipeline()
    # a scanner User-Agent on six ordinary pages: each request alone is review band (PA-8002, 70)
    pages = ["/", "/about", "/login", "/admin/", "/api/", "/search"]
    decisions = [pipeline.evaluate(pkt("20.119.216.55", http(p, ua="Mozilla/5.0 (Nikto/2.5.0)"))) for p in pages]
    assert not any(d.banned for d in decisions[:5]), [(d.score, d.reasons) for d in decisions]
    assert decisions[5].banned and any("exploit scanning" in r for r in decisions[5].reasons), decisions[5].reasons


def test_ordinary_browsing_never_counts():
    pipeline, lists = _pipeline()
    for i, p in enumerate(["/", "/about", "/blog/", "/css/site.css", "/js/app.js", "/contact/", "/shop/", "/faq/"]):
        d = pipeline.evaluate(pkt("81.2.69.170", http(p, ua=f"Mozilla/5.0 test/{i}")))
        assert not any("exploit scanning" in r for r in d.reasons)
    assert not lists.is_banned("81.2.69.170")


def test_user_agent_of():
    assert user_agent_of(b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent:  xfa1 \r\n\r\n") == "xfa1"
    assert user_agent_of(b"", "GET /x HTTP/1.1\nuser-agent: Googlebot/2.1\nreferer: -") == "Googlebot/2.1"
    assert user_agent_of(b"GET / HTTP/1.1\r\n\r\nUser-Agent: in-body") == ""


# --- behind Cloudflare
EDGE = "172.71.127.129"


def proxied(path, visitor, ua="curl/8.7.1"):
    return http(path, ua=ua, extra=f"CF-Connecting-IP: {visitor}\r\nX-Forwarded-For: {visitor}\r\n")


def test_banned_visitor_is_dropped_through_cloudflare():
    pipeline, lists = _pipeline()
    lists.ban("104.28.226.247", ttl=3600, reason="secret-file harvesting (web log)", added_by="engine:weblog")
    d = pipeline.evaluate(pkt(EDGE, proxied("/", "104.28.226.247")))
    assert d.would_block and not d.banned and any("is banned: request dropped" in r for r in d.reasons), d.reasons
    assert not lists.is_banned(EDGE)
    d = pipeline.evaluate(pkt(EDGE, proxied("/", "81.2.69.180")))
    assert not d.would_block


def test_exploit_scanner_behind_cloudflare_is_caught_by_visitor():
    pipeline, lists = _pipeline()
    edges = ["172.71.127.129", "104.23.225.139", "141.101.96.19", "172.68.151.8", "104.23.227.40", "172.69.223.64"]
    for e, p in zip(edges, PROBES[:6]):
        d = pipeline.evaluate(pkt(e, proxied(p, "45.138.12.15")))
    assert any("exploit scanning by visitor 45.138.12.15" in r for r in d.reasons), d.reasons
    d = pipeline.evaluate(pkt("162.158.1.2", proxied("/", "45.138.12.15")))
    assert d.would_block and any("caught scanning for exploits" in r for r in d.reasons), d.reasons
    assert not any(lists.is_banned(e) for e in edges)


# --- shared egress: banned, never escalated
def test_shared_egress_ranges():
    assert is_shared_egress("104.28.219.137") and is_shared_egress("::ffff:104.28.0.1")
    assert not is_shared_egress("104.27.0.1") and not is_shared_egress("202.165.25.8")
    assert not is_shared_egress("not an address")


def test_warp_addresses_are_not_escalated_but_others_are():
    cfg = Config()
    lists = ListManager()
    lists.escalation = cfg.escalation
    for ip in ("104.28.219.140", "202.165.25.8"):
        first = lists.ban(ip, ttl=3600, reason="probe", escalate=True)
        assert first is not None and first.level == 1
    import time as _t
    now = _t.time()
    for ip in ("104.28.219.140", "202.165.25.8"):  # first ban expires, the source comes back
        lists._bans[lists._offense_key(ip)].expires_at = now - 1
    warp = lists.ban("104.28.219.140", ttl=3600, reason="probe", escalate=True)
    other = lists.ban("202.165.25.8", ttl=3600, reason="probe", escalate=True)
    assert warp.level == 1 and warp.expires_at - warp.added_at <= 3601
    assert other.level == 2 and other.expires_at - other.added_at >= 24 * 3600 - 1
