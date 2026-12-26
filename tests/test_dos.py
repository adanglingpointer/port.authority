"""DoS guard: per-source connection cap, SYN-rate limit, SYN-flood watch."""
import os
import shutil
import subprocess
import sys
from dataclasses import replace

import pytest

from port_authority.config import Config, ConfigError, DosConfig, FirewallConfig
from port_authority.dos import DosGuard, effective_mode, make_plan, read_netstat, render_refresh, render_table
from port_authority.firewall.nftables import FirewallError, NftablesFirewall
from port_authority.lists import ListManager

from .conftest import FakeRunner
from .test_automode import USERS

EXEMPT = {4: ["10.0.0.0/8"], 6: []}


# ---------------------------------------------------------------- configuration
def test_defaults_and_validation():
    d = DosConfig()
    assert d.enabled and d.mode == "auto" and d.max_connections == 100 and d.syn_rate == "100/second"
    assert "10.0.0.0/8" in d.exempt_networks and d.ipv6_prefix == 64 and d.ports == "all"
    assert DosConfig(ports=[80, "8000-8100"], exclude_ports=[22]).exclude_ports == ["22"]
    assert DosConfig(max_connections=0, syn_rate="").syn_rate == ""
    for bad in ({"mode": "drop"}, {"max_connections": 2}, {"syn_rate": "fast"}, {"syn_rate": "10/hour"},
                {"exempt_networks": ["not-a-net"]}, {"ipv6_prefix": 8}, {"poll_interval": "1s"},
                {"exclude_ports": "all"}, {"syn_burst": 0}):
        with pytest.raises(ConfigError):
            DosConfig(**bad)


def test_auto_mode_drops_only_in_enforce():
    d = DosConfig()
    assert [effective_mode(d, m) for m in ("monitor", "selective", "enforce")] == ["count", "count", "block"]
    assert effective_mode(DosConfig(mode="block"), "monitor") == "block"
    assert effective_mode(DosConfig(mode="count"), "enforce") == "count"
    assert effective_mode(DosConfig(enabled=False), "enforce") == "off"
    assert effective_mode(DosConfig(max_connections=0, syn_rate=""), "enforce") == "off"


def test_plan_exempts_proxies_and_runs_before_the_main_chain():
    cfg = Config(proxy={"trusted_proxies": ["127.0.0.1/32", "198.51.100.7/32"]})
    plan = make_plan(cfg, "enforce")
    assert plan.block and "198.51.100.7/32" in plan.exempt and "10.0.0.0/8" in plan.exempt
    assert plan.priority == cfg.firewall.priority - 5
    cfg.dos.exempt_trusted_proxies = False
    assert "198.51.100.7/32" not in make_plan(cfg, "enforce").exempt
    cfg.dos.enabled = False
    assert make_plan(cfg, "enforce") is None


# ---------------------------------------------------------------- rendering
def test_table_rules():
    plan = make_plan(Config(), "enforce")
    s = render_table("pa_dos", plan, EXEMPT)
    assert s.startswith("table inet pa_dos\ndelete table inet pa_dos\ntable inet pa_dos {")
    assert "add @conn_v4 { ip saddr ct count over 100 } update @connhit_v4 { ip saddr } jump over_conn" in s
    assert "ip6 saddr & ffff:ffff:ffff:ffff:: ct count over 100" in s          # IPv6 counted per /64
    assert "update @syn_v4 { ip saddr limit rate over 100/second burst 200 packets }" in s
    assert 'counter name "dos_conn" drop comment "pa-dos-conn"' in s
    assert 'counter name "dos_syn" drop comment "pa-dos-syn"' in s
    assert "set conn_v4 { type ipv4_addr; size 65535; flags dynamic; }" in s   # no timeout on the counts
    assert 'iifname "lo" accept' in s and "meta l4proto != tcp accept" in s
    assert "tcp flags & (fin | syn | rst | ack) != syn accept" in s            # only new connections are looked at
    assert "set exempt_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.0.0/8 } }" in s
    assert "add element" not in s and "flush set" not in s  # nft 0.9.x: see render_table
    assert f"hook input priority {plan.priority}" in s and "hook forward" not in s and "dport" not in s


def test_count_mode_never_drops():
    s = render_table("pa_dos", make_plan(Config(), "monitor"), EXEMPT)
    assert "drop" not in s and 'counter name "dos_conn" comment "pa-dos-conn"' in s
    assert "drop" not in render_refresh("pa_dos", make_plan(Config(), "monitor"), EXEMPT)


def test_options_shape_the_rules():
    plan = replace(make_plan(Config(), "enforce"), ports=("80", "443"), exclude_ports=("22",), forwarded=True,
                   ipv6_prefix=128, max_connections=0)
    s = render_table("pa_dos", plan, EXEMPT)
    assert "tcp dport != { 80, 443 } accept" in s and "tcp dport { 22 } accept" in s
    assert "hook forward" in s and "ct count" not in s and "conn_v4" not in s
    assert "update @syn_v6 { ip6 saddr limit rate" in s
    s = render_table("pa_dos", replace(plan, max_connections=50, syn_rate=""), EXEMPT)
    assert "limit rate" not in s and "ct count over 50" in s
    assert "ffff:ffff:ffff::" in render_table("pa_dos", replace(plan, max_connections=50, ipv6_prefix=48), EXEMPT)


# ---------------------------------------------------------------- firewall backend
def firewall(runner=None):
    fw = NftablesFirewall(FirewallConfig(), runner or FakeRunner())
    fw.dos = make_plan(Config(), "enforce")
    return fw


def dos_scripts(fw):
    return [s for s in fw.runner.scripts if "port_authority_dos" in s]


def test_counts_survive_list_and_mode_changes():
    fw, lists = firewall(), ListManager()
    fw.apply(lists, inspect=False)
    assert len(dos_scripts(fw)) == 1 and "delete table inet port_authority_dos" in dos_scripts(fw)[0]
    assert "port_authority_dos" not in fw.runner.scripts[-1]          # the main table is still applied last
    fw.apply(lists, inspect=False)
    assert len(dos_scripts(fw)) == 1                                  # nothing changed: the table is left alone

    lists.add("allow", "203.0.113.0/24")
    fw.apply(lists, inspect=False)
    refresh = dos_scripts(fw)[-1]
    assert "delete table" not in refresh and "203.0.113.0/24" in refresh and "flush set" in refresh

    fw.dos = make_plan(Config(), "monitor")                           # mode change: only the verdict chains change
    fw.apply(lists, inspect=False)
    refresh = dos_scripts(fw)[-1]
    assert "delete table" not in refresh and "flush chain inet port_authority_dos over_conn" in refresh
    assert "drop" not in refresh

    fw.dos = replace(fw.dos, max_connections=30)                      # a new limit needs a rebuild
    fw.apply(lists, inspect=False)
    assert "delete table" in dos_scripts(fw)[-1] and "ct count over 30" in dos_scripts(fw)[-1]

    fw.dos = None
    fw.apply(lists, inspect=False)
    assert dos_scripts(fw)[-1] == "table inet port_authority_dos\ndelete table inet port_authority_dos\n"
    assert not fw.dos_active
    n = len(dos_scripts(fw))
    fw.apply(lists, inspect=False)
    assert len(dos_scripts(fw)) == n


def test_stale_table_is_removed_when_the_guard_is_off():
    fw = firewall()
    fw.dos = None
    fw.apply(ListManager(), inspect=False)
    assert dos_scripts(fw) == ["table inet port_authority_dos\ndelete table inet port_authority_dos\n"]


def test_old_nft_falls_back_to_per_address_ipv6():
    fw = firewall(FakeRunner(fail_on="ffff:ffff:ffff:ffff::"))
    fw.apply(ListManager(), inspect=False)
    assert fw.dos_active and fw.dos_error is None and "per address" in fw.dos_note
    assert "ip6 saddr ct count over 100" in dos_scripts(fw)[-1]


def test_main_firewall_loads_when_the_kernel_refuses_the_dos_table():
    class Runner(FakeRunner):
        def run(self, script):
            if "ct count" in script:
                raise FirewallError("Error: Could not process rule: No such file or directory")
            return super().run(script)
    fw, lists = firewall(Runner()), ListManager()
    fw.apply(lists, inspect=False)
    assert fw.applied and not fw.dos_active and "refused" in fw.dos_error
    assert "table inet port_authority {" in fw.runner.scripts[-1]
    n = len(fw.runner.scripts)
    fw.apply(lists, inspect=False)
    assert len(fw.runner.scripts) == n + 1      # only the main table again: the failed table is not retried
    fw.teardown()
    assert "delete table inet port_authority_dos" in fw.runner.scripts[-1]


def test_reading_counters_and_sources():
    class Runner(FakeRunner):
        def query(self, command):
            if "counters" in command:
                return {"nftables": [{"metainfo": {}}, {"counter": {"name": "dos_conn", "packets": 7}},
                                     {"counter": {"name": "dos_syn", "packets": 3}}]}
            if "connhit_v4" in command:
                return {"nftables": [{"set": {"elem": [{"elem": {"val": "198.51.100.9", "expires": 50}}, "203.0.113.4",
                                                       {"elem": {"val": {"bad": 1}}}]}}]}
            if "connhit_v6" in command:
                return {"nftables": [{"set": {"elem": [{"elem": {"val": "2001:db8:1:2::"}}]}}]}
            raise FirewallError("no such set")
    fw = firewall(Runner())
    assert fw.dos_counters() == {"conn": 7, "syn": 3}
    assert fw.dos_sources("conn") == ["198.51.100.9", "203.0.113.4", "2001:db8:1:2::/64"]
    assert fw.dos_sources("syn") == []
    assert firewall().dos_counters() == {"conn": 0, "syn": 0}     # a runner without query support


# ---------------------------------------------------------------- daemon side
class FakeFirewall:
    applied = dos_active = True
    dos_error = dos_note = None

    def __init__(self):
        self.counters = {"conn": 0, "syn": 0}
        self.sources = {"conn": [], "syn": []}
        self.listed = 0

    def dos_counters(self):
        return dict(self.counters)

    def dos_sources(self, kind):
        self.listed += 1
        return list(self.sources[kind])


def guard(tmp_path, mode="enforce", **cfg):
    fw, reports, alerts, now = FakeFirewall(), [], [], [1000.0]
    netstat = tmp_path / "netstat"
    netstat.write_text(NETSTAT.format(sent=0, drop=0))
    cookies = tmp_path / "syncookies"
    cookies.write_text("1\n")
    dcfg = DosConfig(**cfg)
    g = DosGuard(lambda: dcfg, lambda: mode, firewall=fw, report=lambda *a: reports.append(a),
                 publish=lambda t, p: alerts.append(p), skip_source=lambda s: s == "192.0.2.66",
                 netstat_path=str(netstat), syncookies_path=str(cookies), clock=lambda: now[0])
    g._netstat = read_netstat(str(netstat))
    return g, fw, reports, alerts, now, netstat


NETSTAT = ("TcpExt: SyncookiesSent SyncookiesRecv SyncookiesFailed ListenOverflows ListenDrops TCPReqQFullDrop\n"
           "TcpExt: {sent} 0 0 0 0 {drop}\nIpExt: InOctets\nIpExt: 5\n")


def test_sources_are_reported_once(tmp_path):
    g, fw, reports, _, now, _ = guard(tmp_path)
    g.tick()
    assert reports == [] and fw.listed == 0                         # quiet: the sets are not even listed
    fw.counters["conn"], fw.sources["conn"] = 12, ["198.51.100.9", "192.0.2.66"]
    g.tick()
    assert reports == [("conn", "198.51.100.9", True,
                        "connection cap: over 100 concurrent connections from one source")]   # banned one skipped
    fw.counters["conn"] = 40
    g.tick()
    assert len(reports) == 1                                        # still the same source: no repeat
    now[0] += 700
    fw.counters["conn"], fw.counters["syn"], fw.sources["syn"] = 90, 5, ["2001:db8::/64"]
    g.tick()
    assert [r[:2] for r in reports[1:]] == [("conn", "198.51.100.9"), ("syn", "2001:db8::/64")]
    st = g.status()
    assert st["over_connection_cap"] == 90 and st["over_syn_rate"] == 5 and st["mode"] == "block"
    assert st["recent"][0]["source"] == "2001:db8::/64" and st["syn_cookies"] is True


def test_count_mode_reports_as_not_blocked(tmp_path):
    g, fw, reports, _, _, _ = guard(tmp_path, mode="monitor")
    fw.counters["syn"], fw.sources["syn"] = 9, ["198.51.100.9"]
    g.tick()
    assert reports[0][2] is False and "100/second" in reports[0][3] and g.status()["mode"] == "count"


def test_syn_flood_alert(tmp_path):
    g, _, _, alerts, now, netstat = guard(tmp_path)
    netstat.write_text(NETSTAT.format(sent=120, drop=0))
    g.tick()
    assert alerts == [] and g.flood is None                         # under the threshold
    netstat.write_text(NETSTAT.format(sent=5000, drop=0))
    now[0] += 15
    g.tick()
    assert len(alerts) == 1 and alerts[0]["kind"] == "dos" and "SYN cookies" in alerts[0]["body"]
    assert g.status()["syn_flood"]["syn_cookies"] == 4880
    netstat.write_text(NETSTAT.format(sent=11000, drop=0))
    now[0] += 15
    g.tick()
    assert len(alerts) == 1                                         # one alert per flood, not one per poll
    now[0] += 300
    g.tick()
    assert g.flood is None                                          # it stopped


def test_syn_flood_with_cookies_off_says_so(tmp_path):
    g, _, _, alerts, now, netstat = guard(tmp_path)
    netstat.write_text(NETSTAT.format(sent=0, drop=900))
    now[0] += 15
    g.tick()
    assert "tcp_syncookies=1" in alerts[0]["body"]
    g2, *_ = guard(tmp_path, syn_flood_alert=False)
    assert g2.flood is None


# ---------------------------------------------------------------- through the daemon
@pytest.fixture
def daemon(tmp_path):
    from port_authority.daemon import Daemon
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[general]\nstate_dir = "{tmp_path / "state"}"\nmode = "monitor"\n[engine]\ncustom_rules_dir = ""\n')
    d = Daemon(str(cfg), str(tmp_path / "secrets.toml"), socket_path=str(tmp_path / "pa.sock"), runner=FakeRunner(),
               require_root=False, enable_sensors=False, enable_network=False,
               group_lookup=lambda u, g: USERS.get(u, ("x", [])))
    d.setup()
    d.cfg_path = cfg
    yield d
    d.shutdown()


def call(d, uid, cmd, **args):
    return d.dispatch(d.authorizer.identify(uid, uid), cmd, args)


def test_daemon_follows_the_mode(daemon):
    scripts = [s for s in daemon.runner.scripts if "port_authority_dos" in s]
    assert len(scripts) == 1 and "ct count over 100" in scripts[0] and "drop" not in scripts[0]   # monitor: count only
    st = call(daemon, 1001, "dos.status")["result"]
    assert st["mode"] == "count" and st["state"] == "count" and st["setting"] == "auto"
    assert call(daemon, 1001, "status")["result"]["protect"]["dos"]["max_connections"] == 100

    assert call(daemon, 1000, "mode.set", mode="enforce")["ok"]
    last = [s for s in daemon.runner.scripts if "port_authority_dos" in s][-1]
    assert "delete table" not in last and 'counter name "dos_conn" drop' in last              # in place
    assert call(daemon, 1001, "dos.status")["result"]["mode"] == "block"

    daemon.cfg_path.write_text(daemon.cfg_path.read_text() + "[dos]\nenabled = false\n")
    assert call(daemon, 1000, "config.reload")["ok"]
    last = [s for s in daemon.runner.scripts if "port_authority_dos" in s][-1]
    assert last == "table inet port_authority_dos\ndelete table inet port_authority_dos\n"
    from port_authority.cli_protect import render_dos
    assert "is off" in render_dos(call(daemon, 1001, "dos.status")["result"])


def test_hits_become_events_and_show_in_readiness(daemon):
    alerts = []
    daemon.bus.subscribe("alert", lambda t, p: alerts.append(p))
    daemon._report_dos("conn", "198.51.100.9", False, "connection cap: over 100 concurrent connections from one source")
    daemon._report_dos("syn", "2001:db8:1:2::/64", False, "connection flood: over 100/second new connections")
    events = call(daemon, 1001, "events.list")["result"]
    assert [e["action"] for e in events] == ["would-block", "would-block"] and events[0]["src_ip"] == "2001:db8:1:2::"
    assert "T1499" in (events[1].get("techniques") or "")
    assert alerts[0]["kind"] == "dos" and "exempt_networks" in alerts[0]["body"]
    r = call(daemon, 1001, "mode.readiness")["result"]
    assert r["would_block"] == 2
    daemon._report_dos("conn", "198.51.100.9", True, "connection cap: over 100 concurrent connections from one source")
    assert call(daemon, 1001, "events.list")["result"][0]["action"] == "limited"
    from port_authority.cli_protect import render_dos
    out = render_dos(call(daemon, 1001, "dos.status")["result"])
    assert "COUNTING only" in out and "100 open connections per source" in out and "10.0.0.0/8" in out


# ---------------------------------------------------------------- against the real kernel
def test_live_in_a_private_network_namespace():
    script = os.path.join(os.path.dirname(__file__), "live", "dos_live.py")
    if os.geteuid() != 0 or not shutil.which("unshare") or not shutil.which("nft"):
        pytest.skip("needs root, unshare and nft")
    proc = subprocess.run(["unshare", "-n", sys.executable, script], capture_output=True, text=True, timeout=120)
    if proc.returncode == 77 or "Operation not permitted" in proc.stderr:
        pytest.skip(f"cannot run here: {(proc.stdout + proc.stderr).strip()[-200:]}")
    assert proc.returncode == 0, proc.stdout + proc.stderr
