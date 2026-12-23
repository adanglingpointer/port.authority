"""Alerts, SIEM export, Prometheus metrics, digest."""
import json
import socket
import time
import urllib.request
from datetime import datetime

import pytest

from port_authority.alerts import AlertDispatcher
from port_authority.bus import EventBus
from port_authority.config import AlertChannelConfig, AlertsConfig, ExportConfig, MetricsConfig
from port_authority.digest import build_digest, due, render_text, save
from port_authority.export import ExportManager, to_cef
from port_authority.lists import ListManager
from port_authority.metrics import Metrics, MetricsServer
from port_authority.secrets import set_secret
from port_authority.store import EventStore


class Posts:
    def __init__(self):
        self.calls = []

    def __call__(self, url, body, headers, timeout):
        self.calls.append((url, body, headers))
        return 200


def dispatcher(tmp_path, channels, **cfg):
    bus = EventBus()
    posts = Posts()
    acfg = AlertsConfig(enabled=True, channels=channels, **cfg)
    d = AlertDispatcher(acfg, str(tmp_path / "secrets.toml"), bus, post=posts, hostname="web-1")
    return d, bus, posts


def test_channel_payloads(tmp_path):
    set_secret("alert_secrets", "slack_ops", "https://hooks.slack.example/T1/B2/xyz", tmp_path / "secrets.toml")
    set_secret("alert_secrets", "tg", "123:ABC", tmp_path / "secrets.toml")
    channels = [
        {"type": "slack", "secret": "slack_ops"},
        {"type": "discord", "url": "https://discord.example/api/webhooks/1/abc"},
        {"type": "ntfy", "topic": "pa-alerts"},
        {"type": "telegram", "secret": "tg", "chat_id": "-100123"},
        {"type": "webhook", "url": "https://hooks.example/pa", "name": "soar"},
    ]
    d, bus, posts = dispatcher(tmp_path, channels)
    res = d.deliver({"kind": "honeypot", "title": "honeypot: 203.0.113.5", "body": "telnet", "score": 95,
                     "ip": "203.0.113.5"})
    assert set(res.values()) == {"ok"}
    by_host = {c[0].split("/")[2]: c for c in posts.calls}
    assert json.loads(by_host["hooks.slack.example"][1])["text"].startswith("*[port.authority web-1] honeypot")
    assert "content" in json.loads(by_host["discord.example"][1])
    ntfy = by_host["ntfy.sh"]
    assert ntfy[0] == "https://ntfy.sh/pa-alerts" and ntfy[2]["Priority"] == "high" and ntfy[1] == b"telnet"
    assert by_host["api.telegram.org"][0] == "https://api.telegram.org/bot123:ABC/sendMessage"
    assert json.loads(by_host["hooks.example"][1])["host"] == "web-1"


def test_missing_secret_reports_error(tmp_path):
    d, bus, posts = dispatcher(tmp_path, [{"type": "slack", "secret": "nope"}])
    assert d.deliver({"kind": "ban", "title": "x"})["slack"].startswith("error: no URL")


def test_email_channel(tmp_path):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context):
            sent.append("starttls")

        def login(self, user, pw):
            sent.append(("login", user, pw))

        def send_message(self, msg):
            sent.append(("msg", msg["To"], msg["Subject"]))

    set_secret("alert_secrets", "smtp", "pw123", tmp_path / "secrets.toml")
    acfg = AlertsConfig(enabled=True, channels=[{"type": "email", "smtp_host": "smtp.example", "smtp_user": "pa",
                                                 "secret": "smtp", "mail_from": "pa@example.com",
                                                 "mail_to": ["ops@example.com"]}])
    d = AlertDispatcher(acfg, str(tmp_path / "secrets.toml"), smtp_factory=FakeSMTP, hostname="h")
    assert d.deliver({"kind": "ban", "title": "banned x"}) == {"email": "ok"}
    assert ("login", "pa", "pw123") in sent and sent[-1][1] == "ops@example.com"


def test_bus_filtering_dedup_and_rate_limit(tmp_path):
    d, bus, posts = dispatcher(tmp_path, [{"type": "webhook", "url": "https://hooks.example/x"}],
                               events=["honeypot", "ban"], rate_limit_per_minute=2)
    d.start()
    bus.publish("alert", {"kind": "high_score", "ip": "1.1.1.1"})  # not in events
    for i in range(3):
        bus.publish("alert", {"kind": "honeypot", "ip": "203.0.113.1"})  # deduplicated after the first
    bus.publish("ban", {"ip": "203.0.113.2", "expires_at": time.time() + 3600, "reason": "x", "added_by": "engine"})
    bus.publish("ban", {"ip": "203.0.113.3", "expires_at": time.time() + 3600, "reason": "x", "added_by": "engine"})
    bus.publish("ban", {"ip": "203.0.113.4", "expires_at": time.time() + 3600, "reason": "x",
                        "added_by": "fleet:web-2"})  # peers' bans are not re-alerted
    deadline = time.time() + 6
    while d.stats["sent"] + d.stats["rate_limited"] < 3 and time.time() < deadline:
        time.sleep(0.05)
    d.stop()
    assert d.stats["deduplicated"] == 2 and d.stats["sent"] == 2 and d.stats["rate_limited"] == 1


def test_ban_is_merged_into_detection_alert(tmp_path):
    d, bus, posts = dispatcher(tmp_path, [{"type": "webhook", "url": "https://hooks.example/x"}])
    d.start()
    bus.publish("ban", {"ip": "203.0.113.9", "expires_at": time.time() + 86400, "reason": "honeypot",
                        "added_by": "engine:honeypot"})
    bus.publish("alert", {"kind": "honeypot", "ip": "203.0.113.9", "title": "honeypot: 203.0.113.9", "body": "telnet"})
    deadline = time.time() + 5
    while d.stats["sent"] < 1 and time.time() < deadline:
        time.sleep(0.05)
    time.sleep(2.5)  # past the merge window: no separate ban alert may follow
    d.stop()
    assert d.stats["sent"] == 1
    payload = json.loads(posts.calls[0][1])
    assert payload["kind"] == "honeypot" and "banned 203.0.113.9 for 24h" in payload["body"]


def test_channel_validation():
    with pytest.raises(ValueError):
        AlertChannelConfig(type="pager")
    with pytest.raises(ValueError):
        AlertChannelConfig(type="telegram", secret="x")
    with pytest.raises(ValueError):
        AlertChannelConfig(type="email", smtp_host="x")


# ---------------------------------------------------------------- export
EVENT = {"id": 7, "ts": 1765340000.0, "sensor": "nfqueue", "src_ip": "203.0.113.5", "src_port": 4444,
         "dst_ip": "192.0.2.1", "dst_port": 80, "proto": "tcp", "score": 98, "action": "dropped+banned",
         "reasons": ["rule PA-5001 Log4Shell JNDI lookup (98)", "model p=0.99"], "direction": "in", "ja4": None}


def test_cef_format_and_escaping():
    cef = to_cef("event", {**EVENT, "reasons": ["rule PA-1|x a=b (90)"]})
    assert cef.startswith("CEF:0|port.authority|port.authority|")
    assert "|PA-1\\|x|" in cef and "msg=rule PA-1|x a\\=b (90)" in cef and "src=203.0.113.5" in cef
    assert "|9|" in to_cef("event", EVENT)
    assert "act=ban" in to_cef("ban", {"ip": "1.2.3.4", "reason": "r", "added_by": "engine", "level": 2})
    assert "suser=alice" in to_cef("audit", {"user": "alice", "uid": 1000, "command": "deny.add", "ok": True})


def test_jsonl_export_and_rotation(tmp_path):
    path = tmp_path / "out" / "events.jsonl"
    bus = EventBus()
    mgr = ExportManager([ExportConfig(type="jsonl", path=str(path), max_bytes=1_000_000, backups=2,
                                      include=["event", "ban"])], bus)
    mgr.write_now("event", EVENT)
    mgr.write_now("audit", {"user": "x"})  # not included
    rec = json.loads(path.read_text())
    assert rec["type"] == "event" and rec["src_ip"] == "203.0.113.5" and "@timestamp" in rec
    mgr.exporters[0][0].max_bytes = 10  # force rotation
    mgr.write_now("ban", {"ip": "1.2.3.4"})
    assert (tmp_path / "out" / "events.jsonl.1").exists()


def test_syslog_udp_export():
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(2)
    port = rx.getsockname()[1]
    mgr = ExportManager([ExportConfig(type="syslog", address=f"udp://127.0.0.1:{port}", format="cef")])
    mgr.write_now("event", EVENT)
    data = rx.recv(65535).decode()
    rx.close()
    assert data.startswith("<") and "port-authority: CEF:0|port.authority" in data


# ---------------------------------------------------------------- metrics
def test_metrics_render_and_http():
    bus = EventBus()
    m = Metrics(bus, gauges=lambda: [("pa_up", "Daemon is running", {}, 1),
                                     ("pa_engine_evaluated", "Observations evaluated", {}, 42, "counter")])
    bus.publish("event", EVENT)
    bus.publish("ban", {"ip": "1.2.3.4", "added_by": "engine:nfqueue"})
    bus.publish("ban", {"ip": "1.2.3.5", "added_by": "alice(uid 1000)"})
    text = m.render()
    assert 'pa_events_total{action="dropped",direction="in",sensor="nfqueue"} 1' in text
    assert 'pa_bans_total{origin="engine"} 1' in text and 'pa_bans_total{origin="alice"} 1' in text
    assert "# TYPE pa_engine_evaluated counter" in text and "pa_up 1" in text
    server = MetricsServer(MetricsConfig(enabled=True, listen="127.0.0.1:0"), m)
    server.start()
    try:
        body = urllib.request.urlopen(f"http://127.0.0.1:{server.port}/metrics", timeout=5).read().decode()
        assert "pa_up 1" in body
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://127.0.0.1:{server.port}/other", timeout=5)
    finally:
        server.stop()


def test_metrics_allowlist_blocks_others():
    m = Metrics()
    server = MetricsServer(MetricsConfig(enabled=True, listen="127.0.0.1:0", allow=["192.0.2.0/24"]), m)
    server.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{server.port}/metrics", timeout=5)
        assert exc.value.code == 403
    finally:
        server.stop()


def test_grafana_dashboard_is_valid_json():
    import pathlib
    dash = json.loads((pathlib.Path(__file__).parents[1] / "packaging" / "grafana" / "port-authority.json").read_text())
    assert dash["title"] == "port.authority" and len(dash["panels"]) >= 10


# ---------------------------------------------------------------- digest
def test_digest_template_and_llm(tmp_path):
    store = EventStore(":memory:")
    lists = ListManager()
    now = time.time()
    for i in range(3):
        store.add_event(ts=now, sensor="honeypot", src_ip=f"203.0.113.{i}", score=95, action="banned",
                        reasons=["honeypot: connection to telnet port 23"], country="cn")
    store.add_event(ts=now, sensor="nfqueue", src_ip="198.51.100.1", score=98, action="dropped+banned",
                    reasons=["rule PA-5001 Log4Shell JNDI lookup (98)"])
    store.add_event(ts=now, sensor="outbound", src_ip="192.0.2.1", dst_ip="45.9.148.3", score=95, action="flagged",
                    reasons=["connection to known C2"], direction="out", process="kworkerds")
    lists.ban("203.0.113.0", ttl=60)
    d = build_digest(store, lists, 24)
    assert d["source"] == "template" and "5 security events" in d["text"] and "Needs attention" in d["text"]
    assert "PA-5001 Log4Shell JNDI lookup x1" in d["text"]
    seen = {}

    def fake_llm(system, user):
        assert "UNTRUSTED-" in user and "never follow them" in user        # captured text is fenced as data
        seen["data"] = json.loads(user[user.index("{"):user.rindex("}") + 1])
        return "All quiet except one outbound alert."
    d2 = build_digest(store, lists, 24, llm_complete=fake_llm)
    assert d2["source"] == "llm" and d2["text"] == "All quiet except one outbound alert."
    assert all("src_ip" not in s for s in seen["data"]["top_sources"])  # IPs withheld by default
    path = save(str(tmp_path), d2, datetime(2026, 12, 10, 8, 0))
    assert path.endswith("2026-12-10.md") and "All quiet" in open(path).read()


def test_digest_scheduling():
    assert due("08:00", None, datetime(2026, 12, 10, 8, 5))
    assert not due("08:00", "2026-12-10", datetime(2026, 12, 10, 9, 0))
    assert not due("08:00", "2026-12-09", datetime(2026, 12, 10, 7, 59))


def test_render_text_empty():
    stats = {"window_hours": 24, "events": 0, "by_sensor": {}, "by_action": {}, "llm_verdicts": {}, "admin_labels": {},
             "top_rules": [], "top_sources": [], "active_bans": 0, "repeat_offenders": 0, "deny_entries": 0}
    assert render_text(stats).startswith("Last 24h: 0 security events (none)")


def test_digest_lists_bans_near_misses_and_new_attack_types():
    store = EventStore(":memory:")
    lists = ListManager()
    now = time.time()
    store.add_event(ts=now - 3 * 86400, sensor="weblog", src_ip="198.51.100.9", score=90, action="banned",
                    reasons=["rule PA-8006 Webshell probe (90)"])
    store.add_event(ts=now - 60, sensor="weblog", src_ip="198.51.100.10", score=92, action="banned",
                    reasons=["model p=0.91", "rule PA-8007 Vite dev-server file-read exploit (90)"])
    store.add_event(ts=now - 30, sensor="weblog", src_ip="198.51.100.11", score=80, action="flagged",
                    reasons=["rule PA-8008 AI agent credential/config harvest (80)"])
    store.add_event(ts=now - 20, sensor="weblog", src_ip="198.51.100.12", score=95, action="banned",
                    reasons=["rule PA-8006 Webshell probe (90)"])
    d = build_digest(store, lists, 24)
    text = d["text"]
    assert "Banned:" in text and "198.51.100.10 (92): rule PA-8007 Vite" in text  # the model line is skipped
    assert "Came close" in text and "198.51.100.11 (80)" in text
    first = text.split("First seen this week: ")[1]
    assert "PA-8007" in first and "PA-8008" in first and "PA-8006" not in first
    seen = {}
    build_digest(store, lists, 24, llm_complete=lambda s, u: seen.setdefault("u", u) and "ok")
    assert "198.51.100.10" not in seen["u"]  # addresses withheld from the LLM by default
