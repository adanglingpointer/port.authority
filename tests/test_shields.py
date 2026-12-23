"""CVE shields: configuration and opt-outs, the firewall rule, the module block, agent protocol and reporting."""
import json
import os
import shutil
import subprocess
import sys

import pytest

from port_authority import attack
from port_authority.config import (SHIELD_IDS, Config, ConfigError, EbpfConfig, FirewallConfig, MemoryConfig,
                                   RuntimeConfig, ShieldsConfig)
from port_authority.daemon import Daemon
from port_authority.firewall.nftables import NftablesFirewall
from port_authority.lists import ListManager
from port_authority.sensors.ebpf import EbpfSensor
from port_authority.shields import (HEADER, SHIELDS, ShieldManager, effective_mode, fragment_rule, kernel_hint,
                                    resolve_cgroups, resolve_users)

from .conftest import FakeRunner

FRAG, EBT, KTLS, CHARSET, ESP, REUSE = ("CVE-2026-139281", "CVE-2026-53266", "CVE-2025-39682", "CVE-2026-136270",
                                        "CVE-2026-46300", "CVE-2026-52910")


class FakeAgent:
    def __init__(self, hooks=None, error=None):
        self.sent = []
        self.on_ready = []
        self.on_shield = None
        self.error = error
        self.ready = {"hooks": hooks if hooks is not None else {"shield_sockopt": "cgroup:/sys/fs/cgroup",
                                                                 "shield_exec": "tp_btf"}}

    def send(self, obj):
        self.sent.append(obj)


def manager(tmp_path, mode="enforce", agent=None, fw=None, **cfg):
    (tmp_path / "proc" / "self").mkdir(parents=True, exist_ok=True)
    (tmp_path / "proc" / "self" / "mounts").write_text(f"cgroup2 {tmp_path / 'cg'} cgroup2 rw 0 0\n")
    cfg.setdefault("modprobe_file", str(tmp_path / "shields.conf"))
    conf = ShieldsConfig(**cfg)
    reports = []
    daemon_mode = [mode]
    m = ShieldManager(lambda: conf, lambda: daemon_mode[0], lambda *a: reports.append(a), agent=agent,
                      firewall_stats=fw, proc_root=str(tmp_path / "proc"), modules_dir=str(tmp_path / "mods"),
                      release="6.8.0-124-generic", clock=lambda: m_now[0])
    m_now = [1000.0]
    m.now, m.daemon_mode, m.conf = m_now, daemon_mode, conf
    return m, reports


# ----------------------------------------------------------------------------- configuration and opt-outs
def test_config_defaults_and_validation():
    c = ShieldsConfig()
    assert c.enabled and c.mode == "auto" and not c.disabled and set(SHIELDS) == set(SHIELD_IDS) and len(SHIELDS) == 8
    assert ShieldsConfig(disabled=["cve-2026-139281"]).disabled == [FRAG]  # case-insensitive
    assert ShieldsConfig(fragment_exempt_networks=["2001:DB8::1/32"]).fragment_exempt_networks == ["2001:db8::/32"]
    for bad in ({"mode": "kill"}, {"disabled": ["CVE-2020-0001"]}, {"count_only": ["nonsense"]},
                {"exempt_users": [-1]}, {"exempt_users": [1.5]}, {"exempt_cgroups": ["system.slice"]},
                {"exempt_cgroups": ["/a/../b"]}, {"fragment_exempt_networks": ["10.0.0.0/8"]},
                {"fragment_exempt_networks": ["not-a-net"]}, {"modprobe_file": "relative.conf"}):
        with pytest.raises(ConfigError):
            ShieldsConfig(**bad)
    with pytest.raises(ConfigError):
        Config(shields={"unknown_key": 1})


def test_effective_mode_matrix():
    auto = ShieldsConfig()
    assert effective_mode(auto, ESP, "enforce") == "block" and effective_mode(auto, ESP, "monitor") == "count"
    assert effective_mode(ShieldsConfig(mode="count"), ESP, "enforce") == "count"
    assert effective_mode(ShieldsConfig(mode="block"), ESP, "monitor") == "block"
    assert effective_mode(ShieldsConfig(enabled=False, mode="block"), ESP, "enforce") == "off"
    opt = ShieldsConfig(mode="block", disabled=[ESP], count_only=[KTLS])
    assert [effective_mode(opt, s, "enforce") for s in (ESP, KTLS, REUSE)] == ["off", "count", "block"]


def test_kernel_hint():
    assert kernel_hint(FRAG, "6.18.44-fc-v1478") == "looks vulnerable (6.18.44 < 6.18.65)"
    assert kernel_hint(REUSE, "6.18.44") == "looks fixed (6.18.44 >= 6.18.36)"
    assert kernel_hint(REUSE, "7.2.3-arch1-1").startswith("looks fixed (7.2 already")
    assert kernel_hint(REUSE, "6.8.0-124-generic").startswith("unknown (distribution kernel")
    assert kernel_hint(REUSE, "6.9.5").startswith("unknown (no upstream fix listed")
    assert kernel_hint(ESP, "6.18.44") == "unknown" and kernel_hint(FRAG, "garbage") == "unknown"


def test_resolve_users_and_cgroups(tmp_path):
    uids, errors = resolve_users(["root", 1001, "1002", "no-such-user-xyz", 1001])
    assert uids == [0, 1001, 1002] and errors == ["exempt_users: no such user 'no-such-user-xyz'"]
    cg = tmp_path / "cg"
    (cg / "system.slice" / "vpn.service" / "child").mkdir(parents=True)
    (cg / "user.slice").mkdir()
    ids, errors = resolve_cgroups(["/system.slice/vpn.service", "/missing.slice"], str(cg))
    want = sorted({os.stat(cg / "system.slice" / "vpn.service").st_ino,
                   os.stat(cg / "system.slice" / "vpn.service" / "child").st_ino})
    assert ids == want and errors == ["exempt_cgroups: /missing.slice does not exist (yet)"]
    assert os.stat(cg / "user.slice").st_ino not in ids
    assert resolve_cgroups(["/x"], None) == ([], ["exempt_cgroups needs the unified (v2) cgroup hierarchy"])
    assert resolve_cgroups([], None) == ([], [])


# ----------------------------------------------------------------------------- firewall shield (CVE-2026-139281)
RULE = 'ip6 nexthdr != ipv6-frag exthdr frag exists counter'


def test_fragment_rule_follows_mode_and_opt_outs():
    assert fragment_rule(ShieldsConfig(), "enforce") == ("drop", [])
    assert fragment_rule(ShieldsConfig(), "monitor") == ("count", [])
    assert fragment_rule(ShieldsConfig(disabled=[FRAG]), "enforce") == (None, [])
    assert fragment_rule(ShieldsConfig(count_only=[FRAG]), "enforce")[0] == "count"
    assert fragment_rule(ShieldsConfig(enabled=False), "enforce")[0] is None
    assert fragment_rule(ShieldsConfig(fragment_exempt_networks=["2001:db8::/32"]), "enforce")[1] == ["2001:db8::/32"]


def test_firewall_renders_shield_chains():
    fw = NftablesFirewall(FirewallConfig(), FakeRunner())
    lists = ListManager()
    assert "shield" not in fw.render(lists)  # nothing unless the daemon asks for it
    fw.shield_frag = "drop"
    script = fw.render(lists)
    assert script.count(f'{RULE} drop comment "pa-shield-frag"') == 2
    assert "type filter hook prerouting priority -450; policy accept;" in script
    assert "type filter hook output priority -450; policy accept;" in script
    fw.shield_frag, fw.shield_frag_exempt = "count", ["2001:db8::/32", "fd00::/8"]
    script = fw.render(lists)
    assert script.count(f'{RULE} comment "pa-shield-frag"') == 2 and "counter drop comment \"pa-shield" not in script
    assert "ip6 saddr { 2001:db8::/32, fd00::/8 } accept" in script and "ip6 daddr { 2001:db8::/32, fd00::/8 } accept" in script
    assert script.index("ip6 saddr { 2001:db8::/32") < script.index(RULE)  # exemption comes first


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_shield_chains_pass_nft_check():
    fw = NftablesFirewall(FirewallConfig(), FakeRunner())
    fw.shield_frag, fw.shield_frag_exempt = "drop", ["2001:db8::/32"]
    proc = subprocess.run(["nft", "-c", "-f", "-"], input=fw.render(ListManager(), inspect=False), text=True,
                          capture_output=True)
    if proc.returncode and ("Operation not permitted" in proc.stderr or "Permission denied" in proc.stderr):
        pytest.skip("nft -c needs CAP_NET_ADMIN here")
    assert proc.returncode == 0, proc.stderr


def test_fragment_counter_is_reported_once_per_increase(tmp_path):
    count = [0]
    m, reports = manager(tmp_path, fw=lambda: {"shield_fragment_packets": count[0]})
    m.poll_firewall()
    count[0] = 4
    m.poll_firewall()
    m.poll_firewall()
    assert len(reports) == 1 and reports[0][0] == 60
    assert reports[0][1][0].startswith("firewall-bypass shield CVE-2026-139281") and "DROPPED 4 IPv6" in reports[0][1][0]
    assert m.hits[FRAG] == {"blocked": 4, "counted": 0}
    m.daemon_mode[0] = "monitor"
    count[0] = 6
    m.poll_firewall()
    assert "seen, not dropped (count mode) 2" in reports[1][1][0] and m.hits[FRAG]["counted"] == 2
    m.conf.disabled.append(FRAG)
    count[0] = 60
    m.poll_firewall()
    assert len(reports) == 2


# ----------------------------------------------------------------------------- module shield (CVE-2026-53266)
def _modules(tmp_path, line=None, builtin=False):
    (tmp_path / "proc").mkdir(exist_ok=True)
    (tmp_path / "proc" / "modules").write_text((line + "\n") if line else "bridge 400000 1 br_netfilter, Live 0x0\n")
    d = tmp_path / "mods" / "6.8.0-124-generic"
    d.mkdir(parents=True, exist_ok=True)
    (d / "modules.builtin").write_text("kernel/net/bridge/bridge.ko\n" + ("kernel/net/bridge/netfilter/ebt_snat.ko\n"
                                                                         if builtin else ""))


def test_module_block_written_only_when_safe(tmp_path):
    m, _ = manager(tmp_path)
    conf = tmp_path / "shields.conf"
    _modules(tmp_path)
    assert m.apply_module()["state"] == "active"
    assert conf.read_text() == HEADER + "install ebt_snat /bin/false\n"
    # in use on this host: never blocked, and an earlier block is lifted
    _modules(tmp_path, "ebt_snat 16384 2 - Live 0x0")
    st = m.apply_module()
    assert st["state"] == "not applied" and "in use by 2 rule(s)" in st["detail"] and conf.read_text() == HEADER
    # loaded but unused: block written, takes effect after unload
    _modules(tmp_path, "ebt_snat 16384 0 - Live 0x0")
    st = m.apply_module()
    assert st["state"] == "pending" and "modprobe -r ebt_snat" in st["detail"] and "install ebt_snat" in conf.read_text()
    _modules(tmp_path, builtin=True)
    assert m.apply_module()["state"] == "not applicable" and conf.read_text() == HEADER
    # monitor mode (auto): never blocks
    _modules(tmp_path)
    m.daemon_mode[0] = "monitor"
    assert m.apply_module()["state"] == "would block" and conf.read_text() == HEADER
    # opt out
    m.daemon_mode[0] = "enforce"
    assert m.apply_module()["state"] == "active"
    m.conf.disabled.append(EBT)
    assert m.apply_module()["state"] == "off" and conf.read_text() == HEADER


def test_module_block_reports_unwritable_file_and_creates_nothing_when_off(tmp_path):
    m, _ = manager(tmp_path, modprobe_file=str(tmp_path / "no-such-dir" / "x.conf"))
    _modules(tmp_path)
    st = m.apply_module()
    assert st["state"] == "unavailable" and "cannot write" in st["detail"]
    m2, _ = manager(tmp_path, enabled=False)
    m2.apply_module()
    assert not (tmp_path / "shields.conf").exists()  # nothing is created for a shield that is off


# ----------------------------------------------------------------------------- agent shields
def test_agent_payload_modes_exemptions_and_push_dedup(tmp_path):
    (tmp_path / "cg" / "system.slice" / "vpn.service").mkdir(parents=True)
    agent = FakeAgent()
    m, _ = manager(tmp_path, agent=agent, disabled=[KTLS], count_only=[REUSE], exempt_users=["root", 1001],
                   exempt_cgroups=["/system.slice/vpn.service"])
    assert agent.on_shield == m.on_event and len(agent.on_ready) == 1
    m.push()
    m.push()  # unchanged: not re-sent
    assert len(agent.sent) == 1
    p = agent.sent[0]
    assert p["op"] == "shields"
    assert p["modes"] == {"reuseport": 1, "espintcp": 2, "ktls_rx": 0, "charset": 2, "addrform": 2, "tcp_role": 2}
    assert p["uids"] == [0, 1001] and p["cgroups"] == [os.stat(tmp_path / "cg/system.slice/vpn.service").st_ino]
    m.daemon_mode[0] = "monitor"  # auto mode follows the daemon: everything counts, nothing blocks
    m.push()
    assert agent.sent[-1]["modes"] == {"reuseport": 1, "espintcp": 1, "ktls_rx": 0, "charset": 1, "addrform": 1, "tcp_role": 1}
    agent.on_ready[0]()  # agent restarted: configuration is sent again even though it did not change
    assert len(agent.sent) == 3
    m.conf.enabled = False
    m.push()
    assert set(agent.sent[-1]["modes"].values()) == {0}


def test_shield_events_are_reported_counted_and_rate_limited(tmp_path):
    m, reports = manager(tmp_path, agent=FakeAgent())
    ev = {"type": "shield", "shield": "espintcp", "blocked": True, "unchecked": False, "userns_level": 1, "pid": 4242,
          "uid": 1000, "comm": "poc", "exe": "/tmp/poc"}
    m.on_event(ev)
    m.on_event(ev)
    assert len(reports) == 1 and m.hits[ESP] == {"blocked": 2, "counted": 0}
    score, reasons, excerpt, process = reports[0]
    assert score == 90 and process == "poc" and excerpt == "CVE-2026-46300 /tmp/poc"
    assert reasons[0] == ("privilege-escalation shield CVE-2026-46300 (Fragnesia (ESP-in-TCP)): BLOCKED switching a TCP "
                          "socket to ESP-in-TCP from inside a user namespace by poc (uid 1000, pid 4242)")
    assert attack.tag("shield", reasons) == ["T1068"]
    m.now[0] += 61
    m.on_event({**ev, "blocked": False})
    assert "seen, not blocked (count mode)" in reports[1][1][0] and m.hits[ESP]["counted"] == 1
    # kernel-TLS users retry on every connection: one report per hour, low score
    for _ in range(50):
        m.on_event({"shield": "ktls_rx", "blocked": True, "pid": 7, "uid": 33, "comm": "nginx"})
    assert len(reports) == 3 and reports[2][0] == 35 and m.hits[KTLS]["blocked"] == 50
    m.on_event({"shield": "charset", "blocked": False, "unchecked": True, "pid": 9, "uid": 1000, "comm": "sudo"})
    assert reports[3][0] == 30 and "could not be checked" in reports[3][1][0]
    m.on_event({"shield": "from-a-newer-agent"})
    assert len(reports) == 4
    assert attack.tag("shield", ["firewall-bypass shield CVE-2026-139281 (x): DROPPED 4"]) == []


def test_status_lists_every_shield_with_state_and_opt_out_info(tmp_path):
    _modules(tmp_path)
    agent = FakeAgent(hooks={"shield_sockopt": "unavailable: no cgroup2 hierarchy mounted", "shield_exec": "tp_btf"})
    m, _ = manager(tmp_path, agent=agent, disabled=[FRAG], exempt_users=["no-such-user-xyz"])
    m.apply()
    st = m.status()
    rows = {r["id"]: r for r in st["shields"]}
    assert list(rows) == list(SHIELDS) and st["errors"] == ["exempt_users: no such user 'no-such-user-xyz'"]
    assert rows[CHARSET]["state"] == "active" and rows[CHARSET]["mode"] == "block"
    assert rows[ESP]["state"] == "unavailable" and "no cgroup2" in rows[ESP]["detail"]
    assert rows[FRAG]["state"] == "off" and rows[FRAG]["mode"] == "off" and "disabled in [shields]" in rows[FRAG]["detail"]
    assert rows[EBT]["state"] == "active" and rows[EBT]["kernel"].startswith("unknown (distribution kernel")
    assert all(r["refuses"] and r["can_break"] for r in rows.values())
    none, _ = manager(tmp_path)
    assert "pa-ebpf agent not installed" in none.status()["shields"][0]["detail"]
    broken, _ = manager(tmp_path, agent=FakeAgent(error="pa-ebpf could not start: operation not permitted"))
    assert "operation not permitted" in broken.status()["shields"][0]["detail"]


# ----------------------------------------------------------------------------- the sensor in shields-only mode
FAKE_AGENT = r'''#!{python}
import json, sys
open({log!r}, "a").write("ARGS " + " ".join(sys.argv[1:]) + "\n")
print(json.dumps({{"type": "ready", "version": "t", "shields_only": True,
                  "hooks": {{"shield_sockopt": "cgroup:/sys/fs/cgroup", "shield_exec": "tp_btf"}}}}), flush=True)
for line in sys.stdin:
    open({log!r}, "a").write(line)
    print(json.dumps({{"type": "shield", "shield": "charset", "blocked": True, "pid": 5, "uid": 1000, "comm": "su"}}), flush=True)
'''


def test_sensor_runs_agent_for_shields_only(tmp_path):
    log = tmp_path / "agent.log"
    binary = tmp_path / "pa-ebpf"
    binary.write_text(FAKE_AGENT.format(python=sys.executable, log=str(log)))
    binary.chmod(0o755)
    s = EbpfSensor(lambda: EbpfConfig(enabled=False, binary=str(binary), block=True), lambda: RuntimeConfig(),
                   lambda: MemoryConfig(), lambda *a: None, shields_only=True)
    m, reports = manager(tmp_path, agent=s)
    s.start()
    try:
        for _ in range(100):
            if reports:
                break
            __import__("time").sleep(0.05)
    finally:
        s.stop()
    lines = log.read_text().splitlines()
    assert lines[0] == "ARGS --shields-only"  # never --block, no detection hooks
    sent = [json.loads(x) for x in lines[1:]]
    assert [c["op"] for c in sent] == ["shields"] and sent[0]["modes"]["charset"] == 2  # no prefixes/debuggers/watch
    assert reports and "CVE-2026-136270" in reports[0][1][0] and m.agent_state("charset") == "active"
    assert s.stats["events"] == 0  # shield events are not detection events


# ----------------------------------------------------------------------------- daemon integration
USERS = {0: ("root", []), 1000: ("alice", ["port-authority-admin"]), 1001: ("bob", ["port-authority"])}


@pytest.fixture
def daemon(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(f"""
[general]
state_dir = "{tmp_path / 'state'}"
mode = "monitor"
[engine]
custom_rules_dir = ""
[ebpf]
binary = "{tmp_path / 'no-agent-here'}"
[shields]
modprobe_file = "{tmp_path / 'shields.conf'}"
""")
    d = Daemon(str(cfg), str(tmp_path / "secrets.toml"), socket_path=str(tmp_path / "pa.sock"), runner=FakeRunner(),
               require_root=False, enable_sensors=False, enable_network=False,
               group_lookup=lambda u, g: USERS.get(u, ("x", [])))
    d.setup()
    d.cfg_file = cfg
    yield d
    d.shutdown()


def call(d, uid, cmd, **args):
    return d.dispatch(d.authorizer.identify(uid, uid), cmd, args)


def test_daemon_mode_change_and_reload_drive_the_firewall_shield(daemon):
    assert f'{RULE} comment "pa-shield-frag"' in daemon.runner.scripts[-1]            # monitor: count only
    assert call(daemon, 1000, "mode.set", mode="enforce")["ok"]
    assert f'{RULE} drop comment "pa-shield-frag"' in daemon.runner.scripts[-1]       # enforce: drop
    daemon.cfg_file.write_text(daemon.cfg_file.read_text()
                               + 'disabled = ["CVE-2026-139281"]\nfragment_exempt_networks = ["2001:db8::/32"]\n')
    res = call(daemon, 1000, "config.reload")
    assert res["ok"], res
    assert "pa-shield-frag" not in daemon.runner.scripts[-1]                          # opted out
    daemon.cfg_file.write_text(daemon.cfg_file.read_text().replace('disabled = ["CVE-2026-139281"]', "disabled = []"))
    assert call(daemon, 1000, "config.reload")["ok"]
    assert "ip6 saddr { 2001:db8::/32 } accept" in daemon.runner.scripts[-1]


def test_daemon_shields_status_and_manager_lifecycle(daemon, tmp_path):
    st = call(daemon, 1001, "shields.status")["result"]
    assert [r["id"] for r in st["shields"]] == list(SHIELDS) and {r["state"] for r in st["shields"]} == {"not running"}
    assert call(daemon, 1001, "status")["result"]["protect"]["shields"] == {"enabled": False}
    daemon.enable_sensors = True
    daemon._ensure_shields()  # no agent binary here: the firewall and module shields still work
    assert daemon.shields is not None and daemon.shields.agent is None
    daemon.shields.apply()
    rows = {r["id"]: r for r in call(daemon, 1001, "shields.status")["result"]["shields"]}
    assert rows[FRAG]["state"] == "active" and rows[FRAG]["mode"] == "count"
    assert rows[ESP]["state"] == "unavailable" and "pa-ebpf" in rows[ESP]["detail"]
    assert rows[EBT]["state"] in ("would block", "not applicable", "not applied")     # monitor mode never blocks
    assert not (tmp_path / "shields.conf").exists()
    daemon.shields.on_event({"shield": "reuseport", "blocked": False, "pid": 1, "uid": 1000, "comm": "x"})
    ev = [e for e in call(daemon, 1001, "events.list")["result"] if e["sensor"] == "shield"]
    assert ev and ev[0]["techniques"] == ["T1068"] and "CVE-2026-52910" in ev[0]["reasons"][0]
    summary = call(daemon, 1001, "status")["result"]["protect"]["shields"]
    assert summary["enabled"] and summary["counted"] == 1 and FRAG in summary["active"]
    assert any(g[0] == "pa_shield_hits" and g[2] == {"shield": REUSE, "outcome": "counted"} and g[3] == 1
               for g in daemon._gauges())


def test_cli_shields_renderers_and_parser(tmp_path):
    from port_authority import cli_protect as c
    from port_authority.cli import build_parser
    _modules(tmp_path)
    m, _ = manager(tmp_path, agent=FakeAgent(), exempt_users=["root"], count_only=[KTLS])
    m.apply()
    m.on_event({"shield": "reuseport", "blocked": True, "pid": 1, "uid": 1000, "comm": "x"})
    out = c.render_shields(m.status())
    assert "CVE-2026-52910" in out and "1 blocked" in out and "exempt: users root" in out and "--explain" in out
    explain = c.render_shields_explain(m.status())
    assert explain.count("can break:") == 8 and 'disabled = ["CVE-2026-136270"]' in explain
    assert c.render_shields({"enabled": False}).startswith("shields are off")
    assert any("shields     5 of 6 active" in line for line in c.render_protect_status(
        {"shields": {"enabled": True, "active": list(SHIELDS)[:5], "blocking": 4, "blocked": 1, "counted": 0,
                     "unavailable": [EBT]}}))
    assert build_parser().parse_args(["shields", "--explain"]).explain


def test_addrform_shield_cve_2026_143466():
    from port_authority.shields import SHIELDS, kernel_hint
    s = SHIELDS["CVE-2026-143466"]
    assert s["key"] == "addrform" and s["where"] == "agent"
    assert kernel_hint("CVE-2026-143466", "6.12.120") == "looks vulnerable (6.12.120 < 6.12.121)"
    assert kernel_hint("CVE-2026-143466", "6.18.67").startswith("looks fixed")
    assert kernel_hint("CVE-2026-143466", "7.4.1").startswith("looks fixed")
    assert kernel_hint("CVE-2026-143466", "5.15.190").startswith("unknown")
    assert kernel_hint("CVE-2026-143466", "7.0.0").startswith("unknown (distribution kernel")


def test_tcp_role_shield_cve_2026_143204(tmp_path):
    from port_authority.shields import SHIELDS, kernel_hint
    assert SHIELDS["CVE-2026-143204"]["key"] == "tcp_role"
    assert kernel_hint("CVE-2026-143204", "6.18.65") == "looks vulnerable (6.18.65 < 6.18.66)"
    assert kernel_hint("CVE-2026-143204", "6.12.120").startswith("looks fixed")
    hooks = {"shield_sockopt": "cgroup:/c", "shield_exec": "tp_btf"}

    def row(extra):
        m = manager(tmp_path, agent=FakeAgent(hooks={**hooks, **extra}))[0]
        return next(r for r in m.status()["shields"] if r["id"] == "CVE-2026-143204")
    r = row({"shield_role": "tp_btf+cgroup:/c", "shield_role_ingress": "cgroup:/c"})
    assert r["state"] == "active" and r["detail"] == ""
    r = row({"shield_role": "tp_btf+cgroup:/c", "shield_role_ingress": "unavailable: EPERM"})
    assert r["state"] == "active" and "not silenced" in r["detail"]
    r = row({"shield_role": "not needed: this kernel refuses socket role changes itself (it has the upstream fix)"})
    assert r["state"] == "not needed" and "upstream fix" in r["detail"]
    r = row({"shield_role": "unavailable: no socket-local storage on this kernel"})
    assert r["state"] == "unavailable" and "socket-local storage" in r["detail"]
    assert row({})["state"] == "unavailable"          # an agent from before this shield
    r = row({"shield_role": "tp_btf+cgroup:/c", "shield_role_ingress": "cgroup:/c", "shield_role_listen": "lsm"})
    assert r["state"] == "active" and "nobody is killed" in r["detail"]

    m, reports = manager(tmp_path, agent=FakeAgent(hooks=hooks))
    m.on_event({"shield": "tcp_role", "blocked": True, "userns_level": 1, "uid": 1000, "pid": 5, "comm": "x"})
    m.on_event({"shield": "tcp_role", "blocked": False, "userns_level": 0, "uid": 1001, "pid": 6, "comm": "y"})
    assert "listen() on a TCP socket that has connected before (process killed)" in reports[0][1][0]
    assert "connect() on a TCP socket that has listened" in reports[1][1][0] and "count mode" in reports[1][1][0]
    m.clock = lambda: 10_000.0
    m.on_event({"shield": "tcp_role", "blocked": True, "userns_level": 2, "uid": 1002, "pid": 7, "comm": "z"})
    assert "connected before (refused)" in reports[2][1][0]
