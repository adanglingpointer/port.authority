"""Suricata/ET import, client fingerprints, DNS monitoring, CVE awareness."""
import io
import json
import struct
import subprocess
import tarfile
from types import SimpleNamespace

import pytest

from port_authority.config import Config, CveConfig, DnsConfig, FingerprintConfig, FirewallConfig
from port_authority.cve import CveMonitor, _is_loopback, ecosystem
from port_authority.dns import DnsMonitor, dga_score, load_domain_list, parse_query, registered_domain
from port_authority.engine.normalize import normalize
from port_authority.engine.pipeline import Observation, Pipeline
from port_authority.fingerprint import (Fingerprinter, http_fingerprint, os_mismatch, parse_headers, syn_os_guess,
                                        tcp_options_signature)
from port_authority.firewall.nftables import NftablesFirewall
from port_authority.lists import ListManager
from port_authority.netfetch import FetchResult
from port_authority.suricata import SuricataRuleSet, Unsupported, iter_rule_lines, parse_rule, request_buffers

from .conftest import FakeRunner

# ---------------------------------------------------------------- Suricata / ET
RULES = r'''
alert http $EXTERNAL_NET any -> $HTTP_SERVERS any (msg:"ET WEB_SPECIFIC_APPS Acme RCE"; flow:established,to_server; http.uri; content:"/acme/run.php?"; nocase; content:"cmd="; distance:0; classtype:web-application-attack; sid:9000001; rev:1; metadata:signature_severity Major;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET SCAN Evil UA"; flow:established,to_server; http.user_agent; content:"evilscan/"; startswith; classtype:attempted-recon; sid:9000002; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER CRLF in URI"; flow:to_server; http.uri; content:"|0d 0a|"; pcre:"/[\n\r](?:content-(?:type|length)|set-cookie|location)\x3a/i"; classtype:web-application-attack; sid:9000003; rev:1;)
alert tcp $EXTERNAL_NET any -> $HOME_NET 6379 (msg:"ET EXPLOIT Redis CONFIG SET dir"; flow:to_server; content:"config set dir"; nocase; classtype:attempted-admin; sid:9000004; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER legacy uri pcre"; content:"/vuln.cgi"; http_uri; pcre:"/id=\d+\s*;\s*(?:cat|id)\b/U"; classtype:web-application-attack; sid:9000005; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER needs flowbits"; flowbits:isset,x; content:"abcdef"; sid:9000006; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE outbound beacon"; content:"/gate.php"; sid:9000007; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET INFO not in categories"; content:"/whatever-long"; sid:9000008; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER response"; flow:to_client; content:"root:x:0:0"; sid:9000009; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER negated"; http.uri; content:"/admin/export"; content:!"token="; sid:9000010; rev:1; classtype:web-application-attack;)
'''


@pytest.fixture
def ruleset(tmp_path):
    rules, skipped = SuricataRuleSet.translate(RULES.splitlines())
    rs = SuricataRuleSet(str(tmp_path / "et.json"))
    rs.replace(rules, "test", skipped)
    return rs, skipped


def score(rs, req, port=80):
    return rs.score(normalize(req), req, port)


def test_translation_counts_and_skips(ruleset):
    rs, skipped = ruleset
    assert sorted(r.sid for r in rs.rules) == [9000001, 9000002, 9000003, 9000004, 9000005, 9000010]
    assert skipped["flowbits"] == 1 and skipped["not inbound"] == 1 and skipped["other categories"] == 1
    assert skipped["server-to-client"] == 1


def test_uri_rule_with_relative_content(ruleset):
    rs, _ = ruleset
    s, why = score(rs, "GET /acme/run.php?x=1&cmd=id HTTP/1.1\nHost: a")
    assert s == 90 and why[0].startswith("rule ET-9000001 ET WEB_SPECIFIC_APPS Acme RCE")
    assert score(rs, "GET /acme/other.php?cmd=id HTTP/1.1\nHost: a")[0] == 0
    # percent-encoded evasion is decoded in the uri buffer
    assert score(rs, "GET /acme/run%2Ephp?cmd%3Did HTTP/1.1\nHost: a")[0] == 90


def test_buffers_are_respected(ruleset):
    rs, _ = ruleset
    assert score(rs, "GET / HTTP/1.1\nHost: a\nUser-Agent: evilscan/1.0")[0] > 0
    # same text in the URI, or not at the start of the UA, does not match
    assert score(rs, "GET /evilscan/ HTTP/1.1\nHost: a\nUser-Agent: Mozilla")[0] == 0
    assert score(rs, "GET / HTTP/1.1\nHost: a\nUser-Agent: Mozilla evilscan/1")[0] == 0
    # header line breaks are not "CRLF in URI"; an encoded CRLF in the URI is
    assert score(rs, "GET /ok HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n")[0] == 0
    assert score(rs, "GET /x%0d%0aSet-Cookie:%20a=b HTTP/1.1\nHost: a")[0] > 0


def test_tcp_rule_ports_legacy_modifiers_pcre_and_negation(ruleset):
    rs, _ = ruleset
    assert score(rs, "CONFIG SET dir /var/www\r\n", 6379)[0] == 85  # attempted-admin = priority 1
    assert score(rs, "CONFIG SET dir /var/www\r\n", 6380)[0] == 0
    assert score(rs, "GET /vuln.cgi?id=5; cat /etc/passwd HTTP/1.1\nHost: a")[0] > 0
    assert score(rs, "GET /vuln.cgi?id=5 HTTP/1.1\nHost: a")[0] == 0
    assert score(rs, "GET /admin/export?all=1 HTTP/1.1\nHost: a")[0] > 0
    assert score(rs, "GET /admin/export?token=abc HTTP/1.1\nHost: a")[0] == 0


def test_disable_persist_and_tarball(ruleset, tmp_path):
    rs, _ = ruleset
    rs.set_disabled(9000004)
    again = SuricataRuleSet(rs.path)
    assert len(again.rules) == 6 and score(again, "CONFIG SET dir /x\r\n", 6379)[0] == 0
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = RULES.encode()
        info = tarfile.TarInfo("rules/emerging-test.rules")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    assert sum(1 for _ in iter_rule_lines(buf.getvalue(), "x.tar.gz")) == len(RULES.splitlines())


def test_unsupported_constructs():
    for rule in ['alert tls any any -> $HOME_NET any (msg:"ET EXPLOIT x"; tls.sni; content:"abcd"; sid:1;)',
                 'alert http any any -> $HOME_NET any (msg:"ET EXPLOIT x"; content:"|00 01 02 03|"; sid:2;)',
                 'alert http any any -> $HOME_NET any (msg:"ET EXPLOIT x"; byte_test:1,>,2,0; content:"abcd"; sid:3;)',
                 'alert http any any -> $HOME_NET any (msg:"ET EXPLOIT x"; content:"ab"; sid:4;)']:
        with pytest.raises(Unsupported):
            parse_rule(rule)


def test_request_buffers():
    b = request_buffers("POST /a%2Fb//c?q=1 HTTP/1.1\nHost: Example.com:8080\nCookie: s=1\n\nx=%41")
    assert b["uri"] == "/a/b/c?q=1" and b["raw_uri"] == "/a%2fb//c?q=1" and b["host"] == "example.com"
    assert b["cookie"] == "s=1" and b["body"] == "x=%41" and b["body_dec"] == "x=a" and b["method"] == "post"


def test_et_scorer_in_pipeline(ruleset):
    rs, _ = ruleset
    p = Pipeline.build(Config(), ListManager())
    p.scorers.append(rs.score)
    res = p.analyze_content(text="GET /acme/run.php?cmd=ls HTTP/1.1\nHost: a", dst_port=80)
    assert res.score >= 90 and any("ET-9000001" in r for r in res.reasons)


# ---------------------------------------------------------------- fingerprints
CURL = "GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537\r\nAccept: */*\r\n\r\n"
BROWSER = ("GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537\r\n"
           "Accept: text/html\r\nAccept-Encoding: gzip, br\r\nAccept-Language: en-US\r\n\r\n")
LINUX_SYN = bytes.fromhex("020405b40402080a00000000000000000103030a")  # M1460,S,T,N,W10


def test_http_fingerprint_is_stable_and_order_sensitive():
    m, v, h = parse_headers(BROWSER)
    fp = http_fingerprint(m, v, h)
    assert fp.startswith("pah1_ge11_n05_--l_") and fp == http_fingerprint(m, v, h)
    assert http_fingerprint(m, v, list(reversed(h))) != fp


def test_tcp_option_signature_and_os():
    sig, mss = tcp_options_signature(LINUX_SYN)
    assert sig == "M1460,S,T,N,W10" and mss == 1460
    assert syn_os_guess(57, 64240, sig) == "linux" and syn_os_guess(116, 64240, "M1460,N,W8,N,N,S") == "windows"
    assert os_mismatch("windows", "linux") and not os_mismatch("linux", "linux") and not os_mismatch("windows", "unix")


def obs(**kw):
    base = dict(sensor="nfqueue", src_ip="203.0.113.5", src_port=40000, dst_port=80, proto="tcp")
    base.update(kw)
    return Observation(**base)


def test_fake_browser_detected():
    fp = Fingerprinter(lambda: FingerprintConfig())
    assert fp.observe(obs(tcp_flags=0x02, ttl=57, tcp_window=64240, tcp_options=LINUX_SYN), None) == (0, [])
    o = obs(payload=CURL.encode(), tcp_flags=0x18)
    # a tie-breaker by default: no score of its own, a small boost for an event that is already suspicious
    assert fp.observe(o, None) == (0, [])
    boost, why = o.tiebreak
    assert boost == 5
    assert any("claims windows but TCP stack looks like linux" in r for r in why)
    assert any("no Accept-Language" in r for r in why)
    # the old standalone score is still available
    fp_old = Fingerprinter(lambda: FingerprintConfig(mismatch_score=45))
    fp_old.observe(obs(tcp_flags=0x02, ttl=57, tcp_window=64240, tcp_options=LINUX_SYN), None)
    score, why = fp_old.observe(obs(payload=CURL.encode(), tcp_flags=0x18), None)
    assert score == 45 and any("no Accept-Language" in r for r in why)
    # a real browser on a matching OS stack is not flagged
    fp.observe(obs(src_port=40001, tcp_flags=0x02, ttl=116, tcp_window=64240,
                   tcp_options=bytes.fromhex("020405b40103030801010402")), None)
    assert fp.observe(obs(src_port=40001, payload=BROWSER.encode(), tcp_flags=0x18), None) == (0, [])


def test_fingerprint_block_trust_and_headless():
    m, v, h = parse_headers(CURL)
    bad = http_fingerprint(m, v, h)
    fp = Fingerprinter(lambda: FingerprintConfig(block=[bad]))
    s, why = fp.observe(obs(payload=CURL.encode(), tcp_flags=0x18), None)
    assert s == 90 and "blocklisted" in why[0]
    assert fp.top()[0]["status"] == "blocked"
    fp2 = Fingerprinter(lambda: FingerprintConfig(trust=[bad]))
    assert fp2.observe(obs(payload=CURL.encode(), tcp_flags=0x18), None) == (0, [])
    head = BROWSER.replace("Chrome/120.0", "HeadlessChrome/120.0")
    assert fp.observe(obs(payload=head.encode(), tcp_flags=0x18), None)[0] == 55


# ---------------------------------------------------------------- DNS
def dns_query(name, qtype=1):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def test_parse_query_and_helpers():
    assert parse_query(dns_query("WWW.Example.COM", 16)) == ("www.example.com", "TXT")
    assert parse_query(b"\x12\x34\x81\x80" + b"\0" * 20) is None  # response
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert dga_score("xkqjzvbrtwplmn")[0] >= 0.6 and dga_score("stackoverflow")[0] < 0.6
    assert load_domain_list(["# c", "0.0.0.0 bad.example", "evil.test", "localhost", "127.0.0.1 x.y"]) == {
        "bad.example", "evil.test", "x.y"}


def make_dns(mode="enforce", **cfg):
    reports = []
    mon = DnsMonitor(lambda: DnsConfig(enabled=True, **cfg), lambda *a: reports.append(a), lambda: mode)
    return mon, reports


def pkt(name, qtype=1):
    return SimpleNamespace(proto="udp", dport=53, src="10.0.0.5", dst="9.9.9.9", sport=5353,
                           payload=dns_query(name, qtype))


def test_dns_blocklist_drops_in_enforce_only():
    mon, reports = make_dns()
    mon.set_blocklist({"evil.test"}, {"x": 1})
    assert mon.handle(pkt("c2.evil.test")) == "drop" and reports[0][3] == 95
    assert mon.handle(pkt("example.org")) == "accept"
    mon2, _ = make_dns(mode="monitor")
    mon2.set_blocklist({"evil.test"}, {})
    assert mon2.handle(pkt("evil.test")) == "accept"


def test_dns_dga_and_tunnel_and_allowlist():
    mon, reports = make_dns()
    assert mon.handle(pkt("xkqjzvbrtwplmn.com")) == "accept" and reports[-1][3] == 70
    long_label = "a9f3k2m9x7q1z4b8c6d0e5f2g7h1j3k5l7m9n0p2q4r6s8t"
    mon.handle(pkt(f"{long_label}.{long_label}.t.example.net", 16))
    assert reports[-1][3] == 85 and "tunnelling" in reports[-1][4][0]
    for i in range(200):
        mon.analyze(f"x{i}q.data.example.org")
    s, why, _ = mon.analyze("x999q.data.example.org")
    assert s == 80 and "distinct subdomains" in why[-1]
    before = len(reports)
    mon.handle(pkt("xkqjzvbrtwplmn.amazonaws.com"))
    assert len(reports) == before  # allowlisted suffix


def test_nft_dns_queue_rule():
    fw = NftablesFirewall(FirewallConfig(), FakeRunner())
    fw.dns_queue = 7
    out = fw.render(ListManager())
    assert 'udp dport 53 counter queue num 7 bypass comment "pa-dns"' in out
    assert "chain output" in out and "pa-dns" not in fw.render(ListManager(), inspect=False)
    import re
    # the sandbox/CI kernel may lack nfnetlink_queue: check everything else, queue verdicts swapped for accept
    proc = subprocess.run(["nft", "-c", "-f", "-"], input=re.sub(r"queue num \d+ bypass", "accept", out), text=True,
                          capture_output=True)
    if proc.returncode and ("Operation not permitted" in proc.stderr or "Permission denied" in proc.stderr):
        pytest.skip("nft -c needs CAP_NET_ADMIN here")
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------- CVE
def test_ecosystem_mapping():
    assert ecosystem({"ID": "ubuntu", "VERSION_ID": "24.04", "VERSION": "24.04.1 LTS"}) == "Ubuntu:24.04:LTS"
    assert ecosystem({"ID": "debian", "VERSION_ID": "12"}) == "Debian:12"
    assert ecosystem({"ID": "alpine", "VERSION_ID": "3.20.3"}) == "Alpine:v3.20"
    assert ecosystem({"ID": "rocky", "VERSION_ID": "9.4"}) == "Rocky Linux:9"
    assert ecosystem({"ID": "arch"}) is None
    assert _is_loopback("0100007F") and not _is_loopback("00000000")
    assert _is_loopback("00000000000000000000000001000000") and not _is_loopback("0" * 32)


def test_cve_scan_maps_kev_to_exposed_port(tmp_path):
    kev = {"vulnerabilities": [{"cveID": "CVE-2024-1111", "vulnerabilityName": "nginx RCE", "dateAdded": "2024-05-01"}]}
    posted = []

    def poster(url, body):
        posted.append(body)
        return {"results": [{"vulns": [{"id": "UBUNTU-CVE-2024-1111"}, {"id": "UBUNTU-CVE-2023-2222"}]}
                            if q["package"]["name"] == "nginx" else {} for q in body["queries"]]}

    bus_events = []
    bus = SimpleNamespace(publish=lambda t, p: bus_events.append(p))
    pipeline = Pipeline.build(Config(), ListManager())
    mon = CveMonitor(lambda: CveConfig(enabled=True), str(tmp_path), bus=bus, pipeline_getter=lambda: pipeline,
                     fetcher=lambda url: FetchResult(200, json.dumps(kev).encode()), poster=poster,
                     inventory_fn=lambda: ("dpkg", {"nginx": "1.24.0-2ubuntu7", "zlib": "1:1.3"}),
                     exposure_fn=lambda: {443: ("/usr/sbin/nginx", "nginx"), 22: ("/usr/sbin/sshd", "sshd")},
                     owner_fn=lambda exe, m: {"/usr/sbin/nginx": "nginx", "/usr/sbin/sshd": "openssh"}[exe],
                     release={"ID": "ubuntu", "VERSION_ID": "24.04", "VERSION": "24.04 LTS"})
    r = mon.scan()
    assert posted[0]["queries"][0]["package"]["ecosystem"] == "Ubuntu:24.04:LTS"
    assert r["summary"] == {"vulnerable_packages": 1, "kev_packages": 1, "exposed_kev_ports": [443]}
    assert pipeline.port_boost[443][0] == 10 and 22 not in pipeline.port_boost
    assert bus_events and bus_events[0]["kind"] == "cve" and "CVE-2024-1111" in bus_events[0]["body"]
    mon.scan()
    assert len(bus_events) == 1  # only new findings alert
    assert CveMonitor(lambda: CveConfig(enabled=True), str(tmp_path)).status()["exposed_kev_ports"] == [443]


def test_cve_unsupported_distro(tmp_path):
    mon = CveMonitor(lambda: CveConfig(enabled=True), str(tmp_path), inventory_fn=lambda: ("pacman", {}),
                     release={"ID": "arch", "PRETTY_NAME": "Arch Linux"})
    assert "not covered by OSV" in mon.scan()["error"]
