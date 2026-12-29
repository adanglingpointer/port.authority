"""Attack-class shields: configuration and opt-outs, the firewall rule, the module block, agent protocol and reporting."""
import json
import os
import shutil
import subprocess
import sys

import pytest

from port_authority import attack
from port_authority.config import (SHIELD_ALIASES, SHIELD_IDS, Config, ConfigError, EbpfConfig, FirewallConfig, MemoryConfig,
                                   RuntimeConfig, ShieldsConfig)
from port_authority.daemon import Daemon
from port_authority.firewall.nftables import NftablesFirewall
from port_authority.lists import ListManager
from port_authority.sensors.ebpf import EbpfSensor
from port_authority.shields import (HEADER, SHIELDS, ShieldManager, effective_mode, fnv1a, fragment_rule,
                                    kernel_hint, ktls_in_use, resolve_cgroups, resolve_users)

from ._nft import cannot_use_nft

from .conftest import FakeRunner

FRAG, EBT, ULP, ENV, REUSE, ADDR, ROLE, PAGE = ("ipv6-header-chains", "kernel-modules", "kernel-socket-protocols",
                                                "setuid-environment", "socket-programs", "socket-conversion",
                                                "socket-roles", "page-cache-integrity")
KTLS = ESP = ULP
CHARSET = ENV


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


def manager(tmp_path, mode="enforce", agent=None, fw=None, page_cache=False, **cfg):
    (tmp_path / "proc" / "self").mkdir(parents=True, exist_ok=True)
    (tmp_path / "proc" / "self" / "mounts").write_text(f"cgroup2 {tmp_path / 'cg'} cgroup2 rw 0 0\n")
    cfg.setdefault("modprobe_file", str(tmp_path / "shields.conf"))
    conf = ShieldsConfig(**cfg)
    reports = []
    daemon_mode = [mode]
    (tmp_path / "root").mkdir(exist_ok=True)
    m = ShieldManager(lambda: conf, lambda: daemon_mode[0], lambda *a: reports.append(a), agent=agent,
                      firewall_stats=fw, proc_root=str(tmp_path / "proc"), modules_dir=str(tmp_path / "mods"),
                      release="6.8.0-124-generic", clock=lambda: m_now[0], host_root=str(tmp_path / "root"),
                      page_cache=page_cache)
    m_now = [1000.0]
    m.now, m.daemon_mode, m.conf = m_now, daemon_mode, conf
    return m, reports


# ----------------------------------------------------------------------------- configuration and opt-outs
def test_config_defaults_and_validation():
    c = ShieldsConfig()
    assert c.enabled and c.mode == "auto" and not c.disabled and set(SHIELDS) == set(SHIELD_IDS) and len(SHIELDS) == 8
    assert ShieldsConfig(disabled=["cve-2026-139281"]).disabled == [FRAG]  # old CVE ids name their class now
    assert ShieldsConfig(count_only=["CVE-2025-39682", "CVE-2026-46300", "Kernel-Socket-Protocols"]).count_only == [ULP]
    assert set(SHIELD_ALIASES.values()) <= set(SHIELD_IDS)
    assert ShieldsConfig(modules=["ebt-snat"]).modules == ["ebt_snat"]
    assert ShieldsConfig(page_cache_interval="5m").page_cache_interval == 300
    assert ShieldsConfig(fragment_exempt_networks=["2001:DB8::1/32"]).fragment_exempt_networks == ["2001:db8::/32"]
    for bad in ({"mode": "kill"}, {"disabled": ["CVE-2020-0001"]}, {"count_only": ["nonsense"]},
                {"exempt_users": [-1]}, {"exempt_users": [1.5]}, {"exempt_cgroups": ["system.slice"]},
                {"exempt_cgroups": ["/a/../b"]}, {"fragment_exempt_networks": ["10.0.0.0/8"]},
                {"fragment_exempt_networks": ["not-a-net"]}, {"modprobe_file": "relative.conf"},
                {"setuid_env": ["BAD=NAME"]}, {"setuid_env": ["X" * 41]}, {"modules": ["../evil"]},
                {"page_cache_interval": "2s"}):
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
    opt = ShieldsConfig(mode="block", disabled=["CVE-2026-46300"], count_only=[ENV])
    assert [effective_mode(opt, s, "enforce") for s in (ULP, ENV, REUSE)] == ["off", "count", "block"]


def test_kernel_hint():
    assert kernel_hint(FRAG, "6.18.44-fc-v1478") == "looks vulnerable (6.18.44 < 6.18.65)"
    assert kernel_hint(REUSE, "6.18.44") == "looks fixed (6.18.44 >= 6.18.36)"
    assert kernel_hint(REUSE, "7.2.3-arch1-1").startswith("looks fixed (7.2 already")
    assert kernel_hint(REUSE, "6.8.0-124-generic").startswith("unknown (distribution kernel")
    assert kernel_hint(REUSE, "6.9.5").startswith("unknown (no upstream fix listed")
    assert kernel_hint("CVE-2026-46300", "6.18.44") == "unknown" and kernel_hint(FRAG, "garbage") == "unknown"
    assert kernel_hint(ULP, "6.18.67") == "looks vulnerable (6.18.67 < 6.18.68)"   # Dirty Wrap fix
    assert kernel_hint(ULP, "7.4.0").startswith("looks fixed")
    assert kernel_hint(ENV, "6.18.44") == "unknown"                                # glibc, not the kernel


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
    assert script.count('rt type 0 counter drop comment "pa-shield-rh0"') == 2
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
    if cannot_use_nft(proc):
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
    assert reports[0][1][0].startswith("firewall-bypass shield ipv6-header-chains") and "DROPPED 4 packets" in reports[0][1][0]
    assert m.hits[FRAG] == {"blocked": 4, "counted": 0}
    m.daemon_mode[0] = "monitor"
    count[0] = 6
    m.poll_firewall()
    assert "seen, not dropped (count mode) 2" in reports[1][1][0] and m.hits[FRAG]["counted"] == 2
    m.conf.disabled.append(FRAG)
    count[0] = 60
    m.poll_firewall()
    assert len(reports) == 2


# ----------------------------------------------------------------------------- kernel-modules shield
def _modules(tmp_path, line=None, builtin=False, dep=""):
    (tmp_path / "proc").mkdir(exist_ok=True)
    (tmp_path / "proc" / "modules").write_text((line + "\n") if line else "bridge 400000 1 br_netfilter, Live 0x0\n")
    d = tmp_path / "mods" / "6.8.0-124-generic"
    d.mkdir(parents=True, exist_ok=True)
    (d / "modules.builtin").write_text("kernel/net/bridge/bridge.ko\n" + ("kernel/net/bridge/netfilter/ebt_snat.ko\n"
                                                                         if builtin else ""))
    (d / "modules.dep").write_text(dep)


def _blocked(conf):
    return [line.split()[1] for line in conf.read_text().splitlines() if line.startswith("install ")]


def test_module_block_written_only_when_safe(tmp_path):
    m, _ = manager(tmp_path, modules=["ebt_snat"])
    conf = tmp_path / "shields.conf"
    _modules(tmp_path)
    assert m.apply_module()["state"] == "active"
    assert conf.read_text() == HEADER + "install ebt_snat /bin/false\n"
    # in use on this host: never blocked, and an earlier block is lifted
    _modules(tmp_path, "ebt_snat 16384 2 - Live 0x0")
    st = m.apply_module()
    assert st["state"] == "not applied" and "in use (2 users)" in st["modules"][0]["detail"] and conf.read_text() == HEADER
    # loaded but unused: block written, takes effect after unload
    _modules(tmp_path, "ebt_snat 16384 0 - Live 0x0")
    st = m.apply_module()
    assert st["modules"][0]["state"] == "pending" and "modprobe -r ebt_snat" in st["modules"][0]["detail"]
    assert "install ebt_snat" in conf.read_text()
    _modules(tmp_path, builtin=True)
    assert m.apply_module()["modules"][0]["state"] == "not applicable" and conf.read_text() == HEADER
    # monitor mode (auto): never blocks
    _modules(tmp_path)
    m.daemon_mode[0] = "monitor"
    assert m.apply_module()["state"] == "would block" and conf.read_text() == HEADER
    # opt out (the old CVE id still works)
    m.daemon_mode[0] = "enforce"
    assert m.apply_module()["state"] == "active"
    m.conf.disabled.append(EBT)
    assert m.apply_module()["state"] == "off" and conf.read_text() == HEADER


def test_module_class_blocks_the_list_but_never_a_module_others_need(tmp_path):
    m, _ = manager(tmp_path)
    conf = tmp_path / "shields.conf"
    # Ubuntu: bonding and mlx5_core need tls; sctp is in use; tipc is built in
    _modules(tmp_path, "sctp 400000 3 - Live 0x0", dep="kernel/drivers/net/bonding/bonding.ko.zst: "
             "kernel/net/tls/tls.ko.zst\nkernel/drivers/net/ethernet/mellanox/mlx5/core/mlx5_core.ko.zst: "
             "kernel/net/tls/tls.ko.zst kernel/net/devlink.ko\nkernel/net/tls/tls.ko.zst:\n")
    (tmp_path / "mods" / "6.8.0-124-generic" / "modules.builtin").write_text("kernel/net/tipc/tipc.ko\n")
    st = m.apply_module()
    rows = {r["module"]: r for r in st["modules"]}
    assert _blocked(conf) == ["ebt_snat", "dccp", "rds", "n_hdlc"]
    assert rows["tls"]["state"] == "not applied" and "needed by bonding, mlx5_core" in rows["tls"]["detail"]
    assert rows["sctp"]["state"] == "not applied" and rows["tipc"]["state"] == "not applicable"
    assert st["state"] == "active" and st["detail"] == "4 of 7 modules blocked"
    # no dependents: tls is blocked too, unless a web server is configured for kernel TLS
    _modules(tmp_path)
    m.apply_module()
    assert "tls" in _blocked(conf)
    nginx = tmp_path / "root" / "etc" / "nginx"
    nginx.mkdir(parents=True)
    (nginx / "nginx.conf").write_text("http {\n  ssl_conf_command Options KTLS;\n}\n")
    st = m.apply_module()
    assert "tls" not in _blocked(conf) and "kernel TLS is configured in nginx" in \
        {r["module"]: r for r in st["modules"]}["tls"]["detail"]


def test_ktls_detection(tmp_path):
    root = tmp_path / "r"
    (root / "etc" / "nginx" / "conf.d").mkdir(parents=True)
    (root / "etc" / "haproxy").mkdir(parents=True)
    (root / "etc" / "nginx" / "nginx.conf").write_text("# ssl_conf_command Options KTLS;\nhttp {}\n")
    (root / "etc" / "haproxy" / "haproxy.cfg").write_text("global\n  # ktls on\n")
    assert ktls_in_use(str(root)) == []                       # commented out
    (root / "etc" / "nginx" / "conf.d" / "tls.conf").write_text("ssl_conf_command Options PrioritizeChaCha,KTLS;\n")
    (root / "etc" / "haproxy" / "haproxy.cfg").write_text("frontend f\n  bind :443 ssl crt x.pem ktls on\n")
    assert ktls_in_use(str(root)) == [("nginx", "/system.slice/nginx.service"),
                                      ("haproxy", "/system.slice/haproxy.service")]


def test_module_block_reports_unwritable_file_and_creates_nothing_when_off(tmp_path):
    m, _ = manager(tmp_path, modprobe_file=str(tmp_path / "no-such-dir" / "x.conf"))
    _modules(tmp_path)
    st = m.apply_module()
    assert st["state"] == "unavailable" and "cannot write" in st["detail"]
    m2, _ = manager(tmp_path, enabled=False)
    m2.apply_module()
    assert not (tmp_path / "shields.conf").exists()  # nothing is created for a shield that is off


# ----------------------------------------------------------------------------- agent shields
AGENT_KEYS = ("kernel_ulp", "setuid_env", "socket_programs", "socket_conversion", "socket_roles")


def test_agent_payload_modes_exemptions_and_push_dedup(tmp_path):
    (tmp_path / "cg" / "system.slice" / "vpn.service").mkdir(parents=True)
    agent = FakeAgent()
    m, _ = manager(tmp_path, agent=agent, disabled=["CVE-2026-143466"], count_only=[REUSE],
                   exempt_users=["root", 1001], exempt_cgroups=["/system.slice/vpn.service"])
    assert agent.on_shield == m.on_event and len(agent.on_ready) == 1
    m.push()
    m.push()  # unchanged: not re-sent
    assert len(agent.sent) == 1
    p = agent.sent[0]
    assert p["op"] == "shields"
    assert p["modes"] == {"kernel_ulp": 2, "setuid_env": 2, "socket_programs": 1, "socket_conversion": 0,
                          "socket_roles": 2}
    assert p["uids"] == [0, 1001] and p["cgroups"] == [os.stat(tmp_path / "cg/system.slice/vpn.service").st_ino]
    assert p["env"] == sorted(fnv1a(n) for n in ShieldsConfig().setuid_env)
    assert fnv1a("a") == 0xE40C292C and fnv1a("") == 0x811C9DC5  # the published FNV-1a test vectors
    m.daemon_mode[0] = "monitor"  # auto mode follows the daemon: everything counts, nothing blocks
    m.push()
    assert set(agent.sent[-1]["modes"].values()) == {0, 1}
    agent.on_ready[0]()  # agent restarted: configuration is sent again even though it did not change
    assert len(agent.sent) == 3
    m.conf.enabled = False
    m.push()
    assert set(agent.sent[-1]["modes"].values()) == {0}


def test_ktls_web_servers_are_exempted_by_their_own_cgroup(tmp_path):
    (tmp_path / "cg" / "system.slice" / "nginx.service").mkdir(parents=True)
    (tmp_path / "cg" / "system.slice" / "php8.3-fpm.service").mkdir(parents=True)
    agent = FakeAgent()
    m, _ = manager(tmp_path, agent=agent)
    nginx = tmp_path / "root" / "etc" / "nginx"
    nginx.mkdir(parents=True)
    (nginx / "nginx.conf").write_text("ssl_conf_command Options KTLS;\n")
    m.push()
    assert agent.sent[-1]["cgroups"] == [os.stat(tmp_path / "cg/system.slice/nginx.service").st_ino]  # not php-fpm
    rows = {r["id"]: r for r in m.status()["shields"]}
    assert rows[ULP]["state"] == "active" and "kernel TLS allowed for nginx" in rows[ULP]["detail"]
    m2, _ = manager(tmp_path, agent=FakeAgent(), ktls_auto_exempt=False)
    m2.push()
    assert m2.agent.sent[-1]["cgroups"] == []


def test_shield_events_are_reported_counted_and_rate_limited(tmp_path):
    m, reports = manager(tmp_path, agent=FakeAgent())
    ev = {"type": "shield", "shield": "kernel_ulp", "blocked": True, "unchecked": False, "userns_level": 1, "pid": 4242,
          "uid": 1000, "comm": "poc", "exe": "/tmp/poc"}
    m.on_event(ev)
    m.on_event(ev)
    assert len(reports) == 1 and m.hits[ULP] == {"blocked": 2, "counted": 0}
    score, reasons, excerpt, process = reports[0]
    assert score == 90 and process == "poc" and excerpt.startswith("kernel-socket-protocols /tmp/poc (this class covers")
    assert reasons[0].startswith("privilege-escalation shield kernel-socket-protocols (kernel socket protocols "
                                 "(kernel TLS, ESP-in-TCP)): BLOCKED a kernel socket protocol (TCP_ULP) or kernel-TLS "
                                 "option from inside a user namespace (level 1) by poc (uid 1000, pid 4242)")
    assert "CVE-2026-145930 (Dirty Wrap)" in excerpt
    assert attack.tag("shield", reasons) == ["T1068"]
    m.now[0] += 3601
    m.on_event({**ev, "blocked": False})
    assert "seen, not blocked (count mode)" in reports[1][1][0] and m.hits[ULP]["counted"] == 1
    # kernel-TLS users retry on every connection: one report per hour
    for _ in range(50):
        m.on_event({"shield": "kernel_ulp", "blocked": True, "pid": 7, "uid": 33, "comm": "nginx"})
    assert len(reports) == 3 and m.hits[ULP]["blocked"] == 52
    m.on_event({"shield": "setuid_env", "blocked": False, "unchecked": True, "pid": 9, "uid": 1000, "comm": "sudo"})
    assert reports[3][0] == 30 and "could not be checked" in reports[3][1][0]
    m.on_event({"shield": "from-a-newer-agent"})
    assert len(reports) == 4
    assert attack.tag("shield", ["firewall-bypass shield ipv6-header-chains (x): DROPPED 4"]) == []


def test_status_lists_every_shield_with_state_and_opt_out_info(tmp_path):
    _modules(tmp_path)
    agent = FakeAgent(hooks={"shield_sockopt": "unavailable: no cgroup2 hierarchy mounted", "shield_exec": "tp_btf"})
    m, _ = manager(tmp_path, agent=agent, disabled=[FRAG], exempt_users=["no-such-user-xyz"], page_cache=True)
    m.apply()
    st = m.status()
    rows = {r["id"]: r for r in st["shields"]}
    assert list(rows) == list(SHIELDS) and st["errors"] == ["exempt_users: no such user 'no-such-user-xyz'"]
    assert rows[ENV]["state"] == "active" and rows[ENV]["mode"] == "block"
    assert rows[ULP]["state"] == "unavailable" and "no cgroup2" in rows[ULP]["detail"]
    assert rows[FRAG]["state"] == "off" and rows[FRAG]["mode"] == "off" and "disabled in [shields]" in rows[FRAG]["detail"]
    assert rows[EBT]["state"] == "active" and rows[EBT]["modules"]
    assert rows[PAGE]["state"] == "active" and "checked at every setuid start" in rows[PAGE]["detail"]
    assert all(r["refuses"] and r["can_break"] and r["covers"] and r["future"] for r in rows.values())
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
    print(json.dumps({{"type": "shield", "shield": "setuid_env", "blocked": True, "pid": 5, "uid": 1000,
                      "comm": "su"}}), flush=True)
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
    assert [c["op"] for c in sent] == ["shields"] and sent[0]["modes"]["setuid_env"] == 2  # no prefixes/debuggers/watch
    assert reports and "CVE-2026-136270" in reports[0][2] and m.agent_state("setuid_env") == "active"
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
    daemon.shields.on_event({"shield": "socket_programs", "blocked": False, "pid": 1, "uid": 1000, "comm": "x"})
    ev = [e for e in call(daemon, 1001, "events.list")["result"] if e["sensor"] == "shield"]
    assert ev and ev[0]["techniques"] == ["T1068"] and "socket-programs" in ev[0]["reasons"][0]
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
    m.on_event({"shield": "socket_programs", "blocked": True, "pid": 1, "uid": 1000, "comm": "x"})
    out = c.render_shields(m.status())
    assert "socket-programs" in out and "1 blocked" in out and "exempt: users root" in out and "--explain" in out
    assert "ATTACK CLASS" in out
    explain = c.render_shields_explain(m.status())
    assert explain.count("can break:") == 8 and 'disabled = ["setuid-environment"]' in explain
    assert "CVE-2023-4911 (Looney Tunables)" in explain and explain.count("why:") == 8
    assert c.render_shields({"enabled": False}).startswith("shields are off")
    assert any("shields     5 of 6 active" in line for line in c.render_protect_status(
        {"shields": {"enabled": True, "active": list(SHIELDS)[:5], "blocking": 4, "blocked": 1, "counted": 0,
                     "unavailable": [EBT]}}))
    assert build_parser().parse_args(["shields", "--explain"]).explain


def test_socket_conversion_shield_cve_2026_143466():
    s = SHIELDS[ADDR]
    assert s["key"] == "socket_conversion" and s["where"] == "agent"
    assert kernel_hint(ADDR, "6.12.120") == "looks vulnerable (6.12.120 < 6.12.121)"
    assert kernel_hint("CVE-2026-143466", "6.18.67").startswith("looks fixed")
    assert kernel_hint(ADDR, "7.4.1").startswith("looks fixed")
    assert kernel_hint(ADDR, "5.15.190").startswith("unknown")
    assert kernel_hint(ADDR, "7.0.0").startswith("unknown (distribution kernel")


def test_socket_roles_shield_cve_2026_143204(tmp_path):
    assert SHIELDS[ROLE]["key"] == "socket_roles"
    assert kernel_hint(ROLE, "6.18.65") == "looks vulnerable (6.18.65 < 6.18.66)"
    assert kernel_hint(ROLE, "6.12.120").startswith("looks fixed")
    hooks = {"shield_sockopt": "cgroup:/c", "shield_exec": "tp_btf"}

    def row(extra):
        m = manager(tmp_path, agent=FakeAgent(hooks={**hooks, **extra}))[0]
        return next(r for r in m.status()["shields"] if r["id"] == ROLE)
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
    m.on_event({"shield": "socket_roles", "blocked": True, "userns_level": 1, "uid": 1000, "pid": 5, "comm": "x"})
    m.on_event({"shield": "socket_roles", "blocked": False, "userns_level": 0, "uid": 1001, "pid": 6, "comm": "y"})
    assert "listen() on a TCP socket that has connected before (process killed)" in reports[0][1][0]
    assert "connect() on a TCP socket that has listened" in reports[1][1][0] and "count mode" in reports[1][1][0]
    m.clock = lambda: 10_000.0
    m.on_event({"shield": "socket_roles", "blocked": True, "userns_level": 2, "uid": 1002, "pid": 7, "comm": "z"})
    assert "connected before (refused)" in reports[2][1][0]
