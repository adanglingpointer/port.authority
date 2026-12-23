"""Playbooks, tarpits, hub + community sharing, Kubernetes."""
import ipaddress
import json
import os
import signal
import socket
import subprocess
import time

import pytest

from port_authority.bus import EventBus
from port_authority.config import (ConfigError, HubClientConfig, KubernetesConfig, PlaybooksConfig, TarpitConfig)
from port_authority.engine.pipeline import Observation
from port_authority.hub import HubClient, HubServer, HubState
from port_authority.intel import IntelManager
from port_authority.config import IntelConfig
from port_authority.k8s import PodIndex, workload_of
from port_authority.lists import ListManager
from port_authority.playbooks import PlaybookRunner, parse_process
from port_authority.store import EventStore
from port_authority.tarpit import Tarpit, nft_redirect_lines


# ---------------------------------------------------------------- playbooks
def runner(rules, tmp_path, killer=None, **kw):
    cfg = PlaybooksConfig(enabled=True, rules=rules, snapshot_dir=str(tmp_path / "snap"), **kw)
    bus = EventBus()
    lists = ListManager()
    calls = []
    r = PlaybookRunner(lambda: cfg, lists=lists, bus=bus, store=EventStore(":memory:"), state_dir=str(tmp_path),
                       killer=killer or (lambda pid, sig: calls.append((pid, sig))))
    return r, bus, lists, calls


def test_playbook_config_validation():
    with pytest.raises(ConfigError):
        PlaybooksConfig(rules=[{"name": "x", "actions": ["format_disk"]}])
    with pytest.raises(ConfigError):
        PlaybooksConfig(rules=[{"name": "x", "actions": ["run_script"], "script": "relative.sh"}])
    with pytest.raises(ConfigError):
        PlaybooksConfig(rules=[{"name": "x", "on": ["whenever"], "actions": ["notify"]}])


def test_auto_playbook_bans_on_matching_event(tmp_path):
    r, bus, lists, _ = runner([{"name": "ban exploiters", "on": ["event"], "min_score": 95, "contains": "log4shell",
                                "actions": ["ban_ip", "notify"], "approval": "auto"}], tmp_path)
    alerts = []
    bus.subscribe("alert", lambda t, p: alerts.append(p))
    bus.publish("event", {"id": 1, "src_ip": "203.0.113.7", "score": 98, "sensor": "weblog",
                          "reasons": ["rule PA-5001 Log4Shell JNDI lookup (98)"]})
    assert lists.is_banned("203.0.113.7")
    assert alerts and alerts[0]["kind"] == "playbook"
    bus.publish("event", {"id": 2, "src_ip": "203.0.113.8", "score": 80, "sensor": "weblog", "reasons": ["log4shell"]})
    assert not lists.is_banned("203.0.113.8")  # below min_score


def test_kill_requires_approval_and_checks_comm(tmp_path):
    victim = subprocess.Popen(["sleep", "60"])
    try:
        r, bus, _, calls = runner([{"name": "contain", "on": ["alert:runtime"], "actions": ["kill", "snapshot"]}],
                                  tmp_path)
        bus.publish("alert", {"kind": "runtime", "score": 95, "title": "post-exploitation",
                              "process": f"sleep[{victim.pid}]"})
        assert calls == []  # waiting for approval
        pending = r.list_pending()
        assert len(pending) == 1 and pending[0]["actions"] == ["kill", "snapshot"]
        record = r.approve(pending[0]["id"], by="root")
        assert calls == [(victim.pid, signal.SIGKILL)] and record["results"]["kill"].startswith("killed sleep")
        snap = record["results"]["snapshot"].split(" to ")[1]
        assert os.stat(snap).st_mode & 0o777 == 0o700 and os.path.exists(os.path.join(snap, "proc-status.txt"))
        assert not os.path.exists(os.path.join(snap, "proc-environ.txt"))
        # PID reuse / wrong process name is refused
        r2, bus2, _, calls2 = runner([{"name": "k", "on": ["alert:runtime"], "actions": ["kill"], "approval": "auto"}],
                                     tmp_path / "b")
        bus2.publish("alert", {"kind": "runtime", "score": 95, "process": f"nginx[{victim.pid}]"})
        assert calls2 == [] and "PID reused" in r2.history[-1]["results"]["kill"]
    finally:
        victim.kill()


def test_protected_and_pid1_never_signalled(tmp_path):
    r, bus, _, calls = runner([{"name": "k", "on": ["event"], "actions": ["kill"], "approval": "auto"}], tmp_path)
    bus.publish("event", {"score": 99, "process": "systemd[1]"})
    bus.publish("event", {"score": 99, "process": f"python3[{os.getpid()}]"})
    assert calls == [] and all("failed" in h["results"]["kill"] for h in r.history)
    assert parse_process("started /usr/bin/curl as curl[4242]") == ("curl", 4242)


def test_cooldown_and_deny(tmp_path):
    r, bus, _, _ = runner([{"name": "n", "on": ["event"], "actions": ["notify"], "cooldown": "10m"}], tmp_path)
    for _ in range(3):
        bus.publish("event", {"score": 99, "src_ip": "203.0.113.9"})
    assert len(r.list_pending()) == 1
    assert r.deny(r.list_pending()[0]["id"], by="root") and r.list_pending() == []


# ---------------------------------------------------------------- tarpit
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_ssh_tarpit_drips_and_caps():
    port = free_port()
    cfg = TarpitConfig(enabled=True, bind="127.0.0.1", ssh_port=port, delay="1s", max_per_ip=1)
    t = Tarpit(lambda: cfg)
    t.start()
    try:
        a = socket.create_connection(("127.0.0.1", port), timeout=5)
        data = a.recv(200)
        assert data.endswith(b"\r\n") and not data.startswith(b"SSH-")
        b = socket.create_connection(("127.0.0.1", port), timeout=5)
        assert b.recv(10) == b""  # over max_per_ip: closed immediately
        assert t.status()["active"] == 1
        a.close()
        b.close()
    finally:
        t.stop()


def test_tarpit_config_and_nft_lines():
    with pytest.raises(ConfigError):
        TarpitConfig(redirect_banned_http=[80])  # needs http_port
    accept, nat = nft_redirect_lines(TarpitConfig(enabled=True, redirect_banned_ssh=[22]))
    assert "tcp dport { 2222 } ct status dnat accept" in accept[0]
    assert any("tcp dport 22 redirect to :2222" in x for x in nat)
    assert nft_redirect_lines(TarpitConfig(enabled=False, redirect_banned_ssh=[22])) == ([], [])


# ---------------------------------------------------------------- hub
@pytest.fixture
def hub(tmp_path):
    state = HubState(str(tmp_path / "hub"), community_min_reporters=2)
    server = HubServer(state, "127.0.0.1:0", ui_token="ui-secret-token")
    server.start()
    yield state, f"http://127.0.0.1:{server.port}"
    server.stop()


def node(url, name, creds, lists=None, store=None, intel=None, **cfg):
    c = HubClientConfig(enabled=True, url=url, heartbeat="10s", **cfg)
    return HubClient(lambda: c, credentials=lambda: creds.get(name, (None, None)), lists=lists or ListManager(),
                     store=store, intel=intel, status_fn=lambda: {"version": "0.1.0", "mode": "enforce"})


def test_enroll_sign_policy_and_events(hub, tmp_path):
    state, url = hub
    creds = {}
    token = state.create_token()
    lists = ListManager()
    lists.add("allow", "198.51.100.0/24")
    store = EventStore(":memory:")
    n = node(url, "web-1", creds, lists=lists, store=store)
    res = n.enroll(url, token, "web-1")
    creds["web-1"] = (res["node"], res["key"])
    with pytest.raises(ConnectionError, match="403"):
        node(url, "web-2", {}).enroll(url, token, "web-2")  # token is single-use
    state.set_policy("deny", "add", "192.0.2.0/24")
    state.set_policy("deny", "add", "198.51.100.0/25")  # node's own allow wins
    n.sync_once()
    hub_denies = [e.network for e in lists.entries("deny") if e.source == "hub"]
    assert hub_denies == ["192.0.2.0/24"]
    state.set_policy("deny", "remove", "192.0.2.0/24")
    n.sync_once()
    assert [e for e in lists.entries("deny") if e.source == "hub"] == []
    store.add_event(ts=time.time(), sensor="weblog", src_ip="203.0.113.50", score=95, action="banned",
                    reasons=["x"], excerpt="GET /secret", direction="in")
    n.sync_once()
    ov = state.overview()
    assert ov["nodes"][0]["node"] == "web-1" and ov["nodes"][0]["online"] and ov["events_24h"] == 1
    assert "excerpt" not in state.events[-1] or not state.events[-1]["excerpt"]  # excerpts off by default


def test_hub_rejects_forged_replayed_and_revoked(hub):
    state, url = hub
    creds = {}
    n = node(url, "a", creds)
    creds["a"] = tuple(n.enroll(url, state.create_token(), "a").values())
    good = n._request("POST", "/v1/heartbeat", {"status": {}})
    assert "policy_version" in good
    creds["a"] = ("a", "00" * 32)
    with pytest.raises(ConnectionError, match="bad signature"):
        n.sync_once()
    import urllib.request
    from port_authority.fleet import sign
    key = state.nodes["a"]["key"]
    ts, nonce = str(int(time.time())), "abcdef0123456789"
    hdr = {"X-PA-Node": "a", "X-PA-Timestamp": ts, "X-PA-Nonce": nonce,
           "X-PA-Signature": sign(bytes.fromhex(key), "GET", "/v1/policy", f"{ts}.{nonce}", b"")}
    urllib.request.urlopen(urllib.request.Request(url + "/v1/policy", headers=hdr)).read()
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(urllib.request.Request(url + "/v1/policy", headers=hdr))
    assert exc.value.code == 403  # replay
    state.revoke("a")
    creds["a"] = ("a", key)
    with pytest.raises(ConnectionError, match="unknown node"):
        n.sync_once()


def test_community_needs_distinct_reporters_and_filters_poison(hub, tmp_path):
    state, url = hub
    creds, stores, nodes = {}, {}, {}
    intel = IntelManager(IntelConfig(), None)
    for name in ("n1", "n2"):
        stores[name] = EventStore(":memory:")
        nodes[name] = node(url, name, creds, store=stores[name], intel=intel, community_share=True, community_feed=True)
        creds[name] = tuple(nodes[name].enroll(url, state.create_token(), name).values())
        nodes[name].sync_once()  # skip history

    def report(name, ip, score=97, sensor="honeypot"):
        stores[name].add_event(ts=time.time(), sensor=sensor, src_ip=ip, score=score, action="banned", reasons=["x"],
                               direction="in")
        nodes[name].sync_once()

    report("n1", "93.184.216.66")
    assert state.community_feed() == []  # one reporter is not enough
    report("n1", "93.184.216.66")
    assert state.community_feed() == []  # the same node twice still counts once
    report("n2", "93.184.216.66")
    report("n1", "10.1.2.3")  # private: never published
    report("n2", "10.1.2.3")
    report("n1", "93.184.216.77", score=60)  # weak: not reported
    report("n2", "93.184.216.77", score=60)
    assert state.community_feed() == ["93.184.216.66"]
    nodes["n1"].sync_once()
    assert intel.lookup("93.184.216.66", "in") == "hub-community"


def test_hub_ui_requires_token(hub):
    import urllib.error
    import urllib.request
    _, url = hub
    assert b"UI token" in urllib.request.urlopen(url + "/").read()
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(url + "/api/overview")
    req = urllib.request.Request(url + "/api/overview", headers={"Authorization": "Bearer ui-secret-token"})
    assert "nodes" in json.loads(urllib.request.urlopen(req).read())
    page = urllib.request.urlopen(urllib.request.Request(url + "/", headers={"Cookie": "pa_hub=ui-secret-token"})).read()
    assert b"port.authority hub" in page and b"Top attackers" in page


# ---------------------------------------------------------------- kubernetes
PODS = {"items": [
    {"metadata": {"namespace": "shop", "name": "checkout-7d9f8c6b5-x2x9z",
                  "ownerReferences": [{"kind": "ReplicaSet", "name": "checkout-7d9f8c6b5"}]},
     "spec": {}, "status": {"podIP": "10.42.0.15", "podIPs": [{"ip": "10.42.0.15"}, {"ip": "fd00::15"}]}},
    {"metadata": {"namespace": "kube-system", "name": "kube-proxy-abc"}, "spec": {"hostNetwork": True},
     "status": {"podIP": "10.0.0.5"}},
    {"metadata": {"namespace": "db", "name": "pg-0", "ownerReferences": [{"kind": "StatefulSet", "name": "pg"}]},
     "spec": {}, "status": {"podIP": "10.42.0.20"}},
]}


def test_pod_index_and_annotation(monkeypatch):
    monkeypatch.setenv("NODE_NAME", "node-a")
    seen = []
    idx = PodIndex(lambda: KubernetesConfig(enabled=True), fetch_json=lambda path: seen.append(path) or PODS)
    assert idx.refresh() == 3 and "spec.nodeName%3Dnode-a" in seen[0]
    assert idx.lookup("10.42.0.15") == "shop/checkout-7d9f8c6b5-x2x9z (Deployment checkout)"
    assert idx.lookup("fd00::15").startswith("shop/") and idx.lookup("10.0.0.5") is None
    obs = Observation(sensor="nfqueue", src_ip="203.0.113.1", dst_ip="10.42.0.20", dst_port=5432)
    assert idx.annotate(obs) == "target pod db/pg-0 (StatefulSet pg)"
    assert workload_of({"metadata": {"ownerReferences": [{"kind": "Job", "name": "backup-28912345"}]}}) == "CronJob backup"


def test_tarpit_also_listens_on_ipv6_and_counts_a_prefix_as_one_source(monkeypatch):
    """Banned IPv6 sources are redirected to the tarpit too; with the default bind ("0.0.0.0") nobody was
    listening there. And max_per_ip is per source: for IPv6 the prefix, not each of its addresses."""
    import asyncio
    from port_authority.config import TarpitConfig
    hosts = []
    real = asyncio.start_server

    async def fake(cb, host=None, port=None, **kw):
        hosts.append(host)
        if host == "::":
            raise OSError(97, "Address family not supported by protocol")   # a host without IPv6: not an error
        return await real(cb, host="127.0.0.1", port=0, **kw)

    monkeypatch.setattr(asyncio, "start_server", fake)
    cfg = TarpitConfig(enabled=True, ssh_port=2222)
    tp = Tarpit(lambda: cfg, group=lambda ip: ip.rsplit(":", 1)[0] if ":" in ip else ip)
    tp.start()
    try:
        assert hosts == ["0.0.0.0", "::"] and tp.errors == [] and len(tp._servers) == 1
    finally:
        tp.stop()
    assert tp.group("2001:db8::1") == tp.group("2001:db8::2")


def test_community_counts_an_ipv6_attacker_per_prefix(tmp_path):
    """Three nodes that each met another address of the same /64 agree on one attacker. Counted per address
    they never would. Translated IPv4 clients, IPv4-mapped addresses and a /64 with a trusted member stay
    per address."""
    from port_authority.hub import MAX_COMMUNITY_ENTRIES, _community_key
    state = HubState(str(tmp_path / "hub"), community_min_reporters=2)
    for n in ("n1", "n2", "n3"):
        state.nodes[n] = {"name": n}

    def reports(*ips):
        return [{"ip": ip, "score": 97, "sensor": "honeypot"} for ip in ips]

    now = time.time()
    assert state._community("n1", reports("2a00:1450:4001:81b::1"), now) == 1
    assert state.community_feed() == []
    state._community("n2", reports("2a00:1450:4001:81b::beef"), now)
    assert state.community_feed() == ["2a00:1450:4001:81b::/64"]
    state._community("n1", reports("::ffff:93.184.216.66", "64:ff9b::5db8:d842"), now)     # IPv4 clients, two ways
    state._community("n2", reports("93.184.216.66", "64:ff9b::5db8:d843"), now)
    assert state.community_feed() == ["2a00:1450:4001:81b::/64", "93.184.216.66"]
    intel = IntelManager(IntelConfig(), None)                                              # a node can use the feed
    intel.set_external("hub-community", state.community_feed(), "in")
    assert intel.lookup("2a00:1450:4001:81b::77", "in") == "hub-community"
    allowed = [ipaddress.ip_network("2a00:1450:4001:81c::10/128")]
    assert _community_key("2a00:1450:4001:81c::10", allowed) is None
    assert _community_key("2a00:1450:4001:81c::99", allowed) == "2a00:1450:4001:81c::99"   # trusted neighbour: one address
    assert MAX_COMMUNITY_ENTRIES >= 100_000


def test_hub_page_escapes_everything_a_node_reports(tmp_path):
    """A node's heartbeat is JSON the node chose. Its counters went into the hub's page as they came: a
    string where a number belongs ran as script in the hub operator's browser."""
    from port_authority.hub import _page
    state = HubState(str(tmp_path / "hub"))
    state.nodes["n1"] = {"name": "n1"}
    evil = "<img src=x onerror=alert(document.domain)>"
    state.heartbeat("n1", {"status": {"version": evil, "mode": evil, "events_24h": evil, "bans": [evil], "hostname": evil,
                                      "uptime": float("inf"), "sensors": {"x": "y" * 10_000}}})
    kept = state.nodes["n1"]["status"]
    assert kept["events_24h"] is None and kept["bans"] is None and kept["uptime"] is None and kept["sensors"] is None
    page = _page(state.overview())
    assert "<img" not in page and page.count("&lt;img src=x onerror=alert(document.domain)&gt;") == 2    # version, mode
    state.heartbeat("n1", {"status": {"version": "0.1.0", "mode": "enforce", "events_24h": 12, "bans": 3}})
    assert state.nodes["n1"]["status"]["events_24h"] == 12 and "<td>12</td><td>3</td>" in _page(state.overview())
