"""Threat intel, geo/ASN, rate limits, throttling, outbound rules, fast paths."""
import json
import shutil
import subprocess

import pytest

from port_authority.config import (
    FastpathConfig,
    FirewallConfig,
    GeoConfig,
    IntelConfig,
    IntelFeedConfig,
    OutboundConfig,
    RateLimitConfig,
)
from port_authority.fastpath import XdpFastpath, lpm_key_hex
from port_authority.firewall.nftables import NftablesFirewall, collapse
from port_authority.geo import GeoManager
from port_authority.intel import IntelManager, RangeIndex, parse_feed, sanitize
from port_authority.lists import ListManager
from port_authority.netfetch import FetchError, FetchResult

from .conftest import FakeRunner
from ._nft import cannot_use_nft


class FakeFetcher:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        r = self.responses.get(url)
        if isinstance(r, Exception):
            raise r
        if r is None:
            raise FetchError("404")
        return r


SPAMHAUS = b'{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}\n{"cidr":"10.0.0.0/8"}\n' \
           b'{"type":"metadata","timestamp":1,"records":2}\n'
FIREHOL = b"# firehol\n0.0.0.0/8\n10.0.0.0/8\n5.188.10.0/23\n192.0.2.0/24\n203.0.113.7\n"


# ---------------------------------------------------------------- intel
def test_parse_formats():
    assert parse_feed(SPAMHAUS) == ["1.10.16.0/20", "10.0.0.0/8"]
    assert parse_feed(b"1.2.3.0/24 ; SBL123\n# c\n2001:db8::/32\n") == ["1.2.3.0/24", "2001:db8::/32"]
    assert parse_feed(b"1.2.3.0\t1.2.3.255\t24\tx\n", "dshield") == ["1.2.3.0/24"]


def test_sanitizer_removes_bogons_broad_and_protected():
    import ipaddress
    kept, dropped = sanitize(["0.0.0.0/8", "10.0.0.0/8", "5.188.10.0/23", "198.51.100.0/24", "1.0.0.0/4", "junk",
                              "fe80::/10", "2a00:1::/8"], [ipaddress.ip_network("198.51.100.0/24")])
    assert kept == ["5.188.10.0/23"] and dropped == 7


def test_intel_update_cache_conditional_and_lookup(tmp_path):
    lists = ListManager(never_ban=["127.0.0.0/8"])
    lists.add("allow", "203.0.113.7")
    fetcher = FakeFetcher({
        "https://www.spamhaus.org/drop/drop_v4.json": FetchResult(200, SPAMHAUS, {"etag": '"abc"'}),
        "https://www.spamhaus.org/drop/drop_v6.json": FetchResult(200, b'{"cidr":"2a0a:1::/32"}\n'),
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset":
            FetchResult(200, FIREHOL),
    })
    changes = []
    cfg = IntelConfig(enabled=True, feeds=["spamhaus_drop", "firehol_level1"])
    m = IntelManager(cfg, str(tmp_path), lists, fetcher=fetcher, on_change=lambda: changes.append(1))
    res = m.update(force=True)
    assert set(res.values()) == {"updated"} and changes == [1]
    assert m.lookup("1.10.20.1") == "spamhaus_drop_v4"
    assert m.lookup("203.0.113.7") is None  # allowlisted entry removed by sanitizer
    assert "5.188.10.0/23" in m.networks("inbound") and "5.188.10.0/23" not in m.networks("outbound")
    assert m.update() == {k: "skipped" for k in res}
    # conditional request + 304
    fetcher.responses["https://www.spamhaus.org/drop/drop_v4.json"] = FetchResult(304)
    assert m.update(force=True, only="spamhaus_drop_v4") == {"spamhaus_drop_v4": "unchanged"}
    assert fetcher.calls[-1][1]["If-None-Match"] == '"abc"'
    # restart: cache loads without network
    m2 = IntelManager(cfg, str(tmp_path), lists, fetcher=FakeFetcher({}))
    m2.load_cache()
    assert m2.lookup("1.10.20.1") == "spamhaus_drop_v4"


def test_intel_failure_keeps_cache_and_alerts(tmp_path):
    from port_authority.bus import EventBus
    bus = EventBus()
    alerts = []
    bus.subscribe("alert", lambda t, p: alerts.append(p))
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
    cfg = IntelConfig(enabled=True, feeds=["feodo_c2"])
    m = IntelManager(cfg, str(tmp_path), bus=bus,
                     fetcher=FakeFetcher({url: FetchResult(200, b"198.18.0.1\n45.9.148.3\n")}))
    m.update(force=True)
    m.fetcher = FakeFetcher({url: FetchError("timeout")})
    assert m.update(force=True)["feodo_c2"].startswith("error")
    assert m.lookup("45.9.148.3") == "feodo_c2" and alerts[0]["kind"] == "intel_error"


def test_custom_feed_validation():
    with pytest.raises(ValueError):
        IntelFeedConfig(name="x", url="http://insecure.example/list.txt")
    IntelFeedConfig(name="local_list", url="file:///etc/port-authority/mylist.txt")


def test_range_index():
    idx = RangeIndex(["10.0.0.0/8", "10.1.0.0/16", "2001:db8::/32"])
    assert "10.200.1.1" in idx and "11.0.0.1" not in idx and "2001:db8::5" in idx and "nope" not in idx
    assert idx.size == 2


# ---------------------------------------------------------------- geo
def test_geo_block_allow_and_lookup(tmp_path):
    tpl = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/{family}-aggregated.txt"
    fetcher = FakeFetcher({
        tpl.format(cc="ph", family="ipv4"): FetchResult(200, b"# PH\n1.37.0.0/16\n"),
        tpl.format(cc="ph", family="ipv6"): FetchResult(200, b"2001:4450::/32\n"),
        tpl.format(cc="xx", family="ipv4"): FetchResult(200, b"5.5.0.0/16\n"),
        tpl.format(cc="xx", family="ipv6"): FetchResult(200, b""),
        "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS64500":
            FetchResult(200, json.dumps({"data": {"prefixes": [{"prefix": "198.18.0.0/15"}, {"prefix": "10.0.0.0/8"},
                                                               {"prefix": "6.6.6.0/24"}]}}).encode()),
    })
    g = GeoManager(GeoConfig(block_countries=["xx"], block_asns=[64500], allow_only_countries=["ph"]), str(tmp_path),
                   fetcher=fetcher)
    assert not g.allow_active  # nothing downloaded yet -> never install allow-only rules
    g.update(force=True)
    assert g.allow_active and g.allow_networks() == ["1.37.0.0/16", "2001:4450::/32"]
    assert "5.5.0.0/16" in g.block_networks() and "6.6.6.0/24" in g.block_networks()
    assert "10.0.0.0/8" not in g.block_networks()  # private ranges never blocked
    assert g.lookup("1.37.5.5") == "ph" and g.lookup("8.8.8.8") is None


def test_geo_failed_country_disables_allow_only(tmp_path):
    g = GeoManager(GeoConfig(allow_only_countries=["ph"]), str(tmp_path), fetcher=FakeFetcher({}))
    g.update(force=True)
    assert not g.allow_active and "ph" in g.errors


# ---------------------------------------------------------------- firewall rendering
def full_firewall():
    fw = NftablesFirewall(FirewallConfig(ports=[22, 80, 443]), FakeRunner())
    fw.set_extra("intel_in", ["5.188.10.0/23", "5.188.11.0/24", "2a0a:1::/32"])
    fw.set_extra("intel_out", ["45.9.148.3"])
    fw.set_extra("geo_block", ["5.5.0.0/16"])
    fw.set_extra("geo_allow", ["1.37.0.0/16", "2001:4450::/32"])
    fw.geo_allow_ports, fw.geo_allow_active = [22], True
    fw.ratelimits = [RateLimitConfig(ports=[22], rate="10/minute", burst=5),
                     RateLimitConfig(ports=[53], protocol="udp", rate="200/second", per_source=False)]
    fw.throttle_rate = "6/minute"
    fw.outbound = OutboundConfig(enabled=True, mode="block")
    fw.outbound_inspect = True
    fw.fastpath = FastpathConfig(mode="nft-ingress", interfaces=["lo"])
    lists = ListManager()
    lists.add("allow", "192.0.2.0/24")
    lists.add("deny", "203.0.113.0/24")
    lists.ban("198.51.100.9", ttl=600)
    lists.throttle("198.51.100.10", 600)
    return fw, lists


def test_render_all_features():
    fw, lists = full_firewall()
    script = fw.render(lists)
    assert "5.188.11.0/24" not in script  # collapsed
    assert "set intel_in_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 5.188.10.0/23 } }" in script
    # nft 0.9.x (RHEL 8, Ubuntu 20.04) cannot add elements to a set made in the same "delete table" transaction
    assert not [line for line in script.splitlines() if line.startswith(("add element", "flush set"))]
    assert 'tcp dport { 22 } ip saddr != @geo_allow_v4 counter drop' in script
    assert "update @rl0_v4 { ip saddr limit rate over 10/minute burst 5 packets }" in script
    assert "udp dport { 53 } ct state new limit rate over 200/second burst 10 packets" in script
    assert "ip saddr @throttle_v4 ct state new update @throttle_meter_v4" in script
    assert "198.51.100.10 timeout" in script
    assert "chain output {" in script and "queue num 1 bypass" in script
    assert 'ip daddr @intel_out_v4 ct state new counter queue num 1 comment "pa-intel-out"' in script
    assert 'type filter hook ingress device "lo" priority -500' in script
    assert ("set block_v4 { type ipv4_addr; flags interval; auto-merge; "
            "elements = { 5.5.0.0/16, 5.188.10.0/23, 203.0.113.0/24 } }") in script


def test_geo_allow_rules_absent_until_active():
    fw, lists = full_firewall()
    fw.geo_allow_active = False
    assert "pa-geo-allow" not in fw.render(lists)


def test_fastpath_off_removes_netdev_table():
    fw, lists = full_firewall()
    fw.fastpath = None
    script = fw.render(lists)
    assert "table netdev port_authority_fast\ndelete table netdev port_authority_fast" in script
    assert "hook ingress" not in script


def test_ban_mirrored_to_fast_table():
    fw, lists = full_firewall()
    lists.listeners.append(fw.on_list_change)
    fw.applied = True
    lists.ban("198.51.100.77", ttl=60)
    added = [s for s in fw.runner.scripts if s.startswith("add element")]
    assert any("inet port_authority ban_v4" in s for s in added)
    assert any("netdev port_authority_fast ban_v4" in s for s in added)


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_full_ruleset_passes_nft_check():
    fw, lists = full_firewall()
    fw.outbound_inspect = False  # queue statements need nfnetlink_queue, absent in CI containers
    fw.cfg.ports = [22]
    script = fw.render(lists, inspect=False)
    proc = subprocess.run(["nft", "-c", "-f", "-"], input=script, text=True, capture_output=True)
    if cannot_use_nft(proc):
        pytest.skip("nft -c needs CAP_NET_ADMIN here")
    assert proc.returncode == 0, proc.stderr


def test_collapse():
    out = collapse(["10.0.0.0/24", "10.0.1.0/24", "10.0.0.5", "2001:db8::1", "bad"])
    assert out == {4: ["10.0.0.0/23"], 6: ["2001:db8::1"]}


# ---------------------------------------------------------------- XDP
def test_lpm_key_encoding():
    import sys
    key = lpm_key_hex("192.168.1.0/24")
    expected_len = "18 00 00 00" if sys.byteorder == "little" else "00 00 00 18"
    assert key == f"{expected_len} c0 a8 01 00"
    assert lpm_key_hex("2001:db8::1").split()[4:6] == ["20", "01"]


def test_xdp_full_sync_and_incremental():
    calls = []

    def runner(argv):
        calls.append(argv)
        if argv[1:3] == ["batch", "file"]:
            calls.append(["BATCH", open(argv[3]).read()])
        return ""

    xdp = XdpFastpath(FastpathConfig(mode="xdp", interfaces=["eth0"], xdp_mode="generic"), runner=runner,
                      pin_dir="/tmp/pa-test-pins")
    lists = ListManager()
    ban = lists.ban("203.0.113.5", ttl=60)
    n = xdp.full_sync(["192.0.2.0/24"], {"deny": ["198.51.100.0/24"], "intel": ["2a0a:1::/32"]}, [ban])
    assert n == 4
    assert calls[0][1:3] == ["prog", "load"]
    batch = [c for c in calls if c[0] == "BATCH"][0][1]
    assert "pa_allow_v4 key hex" in batch and "pa_block_v6 key hex" in batch
    assert calls[-1][1:4] == ["net", "attach", "xdpgeneric"] and calls[-1][-1] == "overwrite"
    calls.clear()
    xdp.on_list_change("unban", "ban", ban)
    assert calls[0][1:3] == ["map", "delete"]


def test_xdp_program_compiles(tmp_path):
    import os
    if not shutil.which("clang") or not os.path.exists("/usr/include/bpf/bpf_helpers.h"):
        pytest.skip("clang/libbpf headers not available")
    src = os.path.join(os.path.dirname(__file__), "..", "packaging", "xdp", "pa_xdp.c")
    arch = subprocess.run(["uname", "-m"], capture_output=True, text=True).stdout.strip()
    proc = subprocess.run(["clang", "-O2", "-Wall", "-Werror", "-target", "bpf", f"-I/usr/include/{arch}-linux-gnu",
                           "-c", src, "-o", str(tmp_path / "pa_xdp.o")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
