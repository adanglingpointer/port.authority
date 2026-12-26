"""Daemon integration tests: real config file, real control socket, fake nft runner."""

import pytest

from port_authority.control.client import ControlClient, ControlError
from port_authority.daemon import Daemon

from .conftest import FakeRunner

USERS = {0: ("root", []), 1000: ("alice", ["port-authority-admin"]), 1001: ("bob", ["port-authority"])}


@pytest.fixture
def daemon(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(f"""
[general]
state_dir = "{tmp_path / 'state'}"
[lists]
allow = ["192.0.2.0/24"]
[engine]
custom_rules_dir = ""
""")
    runner = FakeRunner()
    d = Daemon(str(cfg), str(tmp_path / "secrets.toml"), socket_path=str(tmp_path / "pa.sock"), runner=runner,
               require_root=False, enable_sensors=False, group_lookup=lambda u, g: USERS.get(u, ("x", [])))
    d.setup()
    d.runner_ref = runner
    d.cfg_path = cfg
    yield d
    d.shutdown()


def as_user(d, uid):
    return d.authorizer.identify(uid, uid)


def call(d, uid, cmd, **args):
    return d.dispatch(as_user(d, uid), cmd, args)


def test_startup_applies_firewall_without_inspection(daemon):
    script = next(s for s in daemon.runner_ref.scripts if "table inet port_authority {" in s)
    assert "192.0.2.0/24" in script
    assert "queue" not in script  # no NFQUEUE listener -> no queue rules (never blackhole traffic)


def test_viewer_can_read_but_not_write(daemon):
    assert call(daemon, 1001, "status")["ok"]
    res = call(daemon, 1001, "deny.add", network="203.0.113.0/24")
    assert not res["ok"] and "admin" in res["error"]
    audit = daemon.store.list_audit()
    assert audit[0]["command"] == "deny.add" and not audit[0]["ok"] and audit[0]["user"] == "bob"


def test_admin_manages_lists_and_bans(daemon):
    res = call(daemon, 1000, "deny.add", network="203.0.113.0/24", comment="botnet", ttl=3600)
    assert res["ok"], res
    assert daemon.lists.is_denied("203.0.113.9")
    assert any("203.0.113.0/24" in s for s in daemon.runner_ref.scripts)  # re-applied to nft
    assert call(daemon, 1000, "ban.add", ip="198.51.100.4", ttl=60)["ok"]
    assert call(daemon, 1001, "ban.list")["result"][0]["ip"] == "198.51.100.4"
    res = call(daemon, 1000, "ban.add", ip="192.0.2.5")
    assert not res["ok"] and "allowlisted" in res["error"]
    res = call(daemon, 1000, "allow.remove", network="192.0.2.0/24")
    assert not res["ok"] and "config" in res["error"]
    assert call(daemon, 1000, "deny.remove", network="203.0.113.0/24")["ok"]
    assert daemon.store.list_audit()[0]["user"] == "alice"


def test_mode_switch_persists(daemon, tmp_path):
    assert call(daemon, 1000, "mode.set", mode="enforce")["result"]["mode"] == "enforce"
    assert daemon.mode() == "enforce"
    assert '"enforce"' in (tmp_path / "state" / "runtime.json").read_text()
    assert call(daemon, 1000, "mode.set", mode="default")["result"]["mode"] == "monitor"
    assert not call(daemon, 1000, "mode.set", mode="chaos")["ok"]


def test_api_keys_root_only_and_never_audited(daemon):
    res = call(daemon, 1000, "llm.set_key", provider="anthropic", key="sk-ant-supersecret-123456")
    assert not res["ok"] and "root" in res["error"]
    res = call(daemon, 0, "llm.set_key", provider="anthropic", key="sk-ant-supersecret-123456")
    assert res["ok"] and "supersecret" not in str(res)
    status = call(daemon, 1001, "llm.status")["result"]
    assert status["keys"]["anthropic"]["masked"] == "sk-a…3456"
    assert "supersecret" not in str(daemon.store.list_audit())


def test_reload_picks_up_config_changes(daemon):
    daemon.cfg_path.write_text(daemon.cfg_path.read_text().replace('allow = ["192.0.2.0/24"]',
                                                                   'allow = ["198.51.100.0/24"]'))
    assert call(daemon, 1000, "config.reload")["ok"]
    assert daemon.lists.is_allowed("198.51.100.1") and not daemon.lists.is_allowed("192.0.2.1")
    daemon.cfg_path.write_text("[general]\nmode = 'broken'\n")
    res = call(daemon, 1000, "config.reload")
    assert not res["ok"] and daemon.lists.is_allowed("198.51.100.1")  # old config kept


def test_analyze_and_events(daemon):
    res = call(daemon, 1001, "analyze", text="GET /?q=${jndi:ldap://x/a} HTTP/1.1")["result"]
    assert res["would_block"] and res["score"] >= 90
    assert call(daemon, 1001, "events.list")["result"] == []
    assert not call(daemon, 1001, "nope")["ok"]


def test_over_the_socket(daemon):
    import os
    client = ControlClient(daemon.socket_path)
    expected = daemon.authorizer.identify(os.getuid(), os.getgid()).role
    if expected:
        assert client.call("whoami")["role"] == expected
    else:
        with pytest.raises(ControlError, match="not authorized"):
            client.call("whoami")


def test_kernel_without_queue_support_falls_back_to_lists_only(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[general]\nstate_dir = "{tmp_path / "s"}"\n[engine]\ncustom_rules_dir = ""\n')
    runner = FakeRunner(fail_on="queue num")
    d = Daemon(str(cfg), str(tmp_path / "secrets.toml"), socket_path=str(tmp_path / "pa.sock"), runner=runner,
               require_root=False, enable_sensors=False, enable_socket=False)
    d.inspect_enabled = True  # pretend NFQUEUE bound successfully

    class Bound:
        error = None
        available = True

        def stop(self):
            pass

    original = d.setup

    def setup_with_bound_queue():
        d.enable_sensors = False
        d.nfqueue = Bound()
        # emulate the post-bind state: setup() recomputes inspect_enabled from self.nfqueue
        original()

    d.setup = setup_with_bound_queue
    d.setup()
    try:
        assert not d.inspect_enabled
        assert any("no packet queue support" in w and "optional" in w for w in d.warnings)
        assert "queue" not in runner.scripts[-1] and "table inet port_authority {" in runner.scripts[-1]
    finally:
        d.shutdown()


def test_xdp_that_cannot_load_falls_back_to_nft_ingress(tmp_path):
    """Docker on the live server: no bpftool, no pa_xdp.o, kernel 5.4 memlock limits. The fast path must still work."""
    cfg = tmp_path / "config.toml"
    cfg.write_text(f"""
[general]
state_dir = "{tmp_path / 'state'}"
[engine]
custom_rules_dir = ""
[fastpath]
mode = "xdp"
interfaces = ["lo"]
xdp_object = "{tmp_path / 'missing.o'}"
""")
    runner = FakeRunner()
    d = Daemon(str(cfg), str(tmp_path / "secrets.toml"), socket_path=str(tmp_path / "pa.sock"), runner=runner,
               require_root=False, enable_sensors=False, group_lookup=lambda u, g: USERS.get(u, ("x", [])))
    d.setup()
    try:
        assert d.xdp is None and d.xdp_fallback
        assert any("using the nftables ingress fast path" in w for w in d.warnings)
        assert "table netdev port_authority_fast" in runner.scripts[-1]
        st = call(d, 0, "status")["result"]
        assert st["fastpath"]["mode"] == "nft-ingress (XDP unavailable)"
        d._configure_firewall(d.cfg)  # a reload keeps the fallback
        assert d.firewall.fastpath is not None
    finally:
        d.shutdown()
