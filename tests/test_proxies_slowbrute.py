"""Cloudflare / trusted proxy addresses, and slow ("low and slow") brute force."""
import json

import pytest

from port_authority.bus import EventBus
from port_authority.config import AuthlogConfig, Config, ConfigError, WeblogConfig
from port_authority.engine.pipeline import Pipeline
from port_authority.lists import ListManager
from port_authority.proxies import TrustedProxies
from port_authority.replay import replay
from port_authority.sensors.authlog import AuthlogSensor
from port_authority.sensors.weblog import WeblogSensor, parse_combined, parse_json, to_observation
from port_authority.store import EventStore

CF_EDGE = "162.158.1.2"         # inside Cloudflare's 162.158.0.0/15
VISITOR = "203.0.113.77"
ATTACK = '"GET /index.php?page=../../../../etc/passwd HTTP/1.1" 404 10 "-" "curl/8.0"'


@pytest.fixture
def env():
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    cfg.general.mode = "enforce"
    lists = ListManager(never_ban=["10.0.0.0/8"])
    lists.escalation = cfg.escalation
    bus = EventBus()
    alerts = []
    bus.subscribe("alert", lambda t, p: alerts.append(p))
    store = EventStore(":memory:", bus=bus)
    return cfg, lists, Pipeline.build(cfg, lists, store=store, bus=bus), store, alerts


# ---------------------------------------------------------------- resolver
def test_forwarded_address_is_believed_only_from_a_trusted_proxy():
    p = TrustedProxies(["cloudflare"])
    assert p.resolve(CF_EDGE, VISITOR).ip == VISITOR
    assert p.resolve(CF_EDGE, VISITOR).via == CF_EDGE
    # anyone else can put any address in the header
    assert p.resolve("198.51.100.5", VISITOR).ip == "198.51.100.5"


def test_x_forwarded_for_takes_the_rightmost_untrusted_address():
    p = TrustedProxies(["cloudflare", "10.0.0.0/8"])
    # client claims 1.2.3.4; Cloudflare appended the real visitor; an internal proxy is the peer
    assert p.resolve("10.1.1.1", f"1.2.3.4, {VISITOR}, {CF_EDGE}").ip == VISITOR
    assert p.resolve("10.1.1.1", f"{VISITOR}:51234").ip == VISITOR
    assert p.resolve(CF_EDGE, "[2001:db8::5]:443").ip == "2001:db8::5"


def test_trusted_proxy_without_forwarded_address_is_shared():
    p = TrustedProxies()
    for fwd in (None, "", "-", "not-an-ip"):
        c = p.resolve(CF_EDGE, fwd)
        assert c.ip == CF_EDGE and c.shared
    assert p.resolve("2606:4700::1", None).shared  # Cloudflare IPv6


def test_bad_trusted_proxy_entry_is_a_config_error():
    with pytest.raises(ConfigError):
        WeblogConfig(path="/x", trusted_proxies=["cloudflair"])


# ---------------------------------------------------------------- weblog
def test_combined_extra_field_carries_the_visitor(tmp_path, env):
    cfg, lists, pipeline, store, _ = env
    log = tmp_path / "access.log"
    log.write_text(f'{CF_EDGE} - - [10/Dec/2026:10:00:00 +0000] {ATTACK} "{VISITOR}"\n')
    WeblogSensor(WeblogConfig(path=str(log), from_start=True), pipeline).poll_once()
    assert lists.is_banned(VISITOR)
    assert not lists.is_banned(CF_EDGE)


def test_cloudflare_edge_is_never_banned_without_a_forwarded_address(tmp_path, env):
    cfg, lists, pipeline, store, _ = env
    log = tmp_path / "access.log"
    log.write_text(f'{CF_EDGE} - - [10/Dec/2026:10:00:00 +0000] {ATTACK}\n')
    WeblogSensor(WeblogConfig(path=str(log), from_start=True), pipeline).poll_once()
    assert not lists.is_banned(CF_EDGE)
    event = store.list_events()[0]
    assert event["score"] >= cfg.engine.block_threshold  # still detected and reported
    assert any("shared proxy (cloudflare 162.158.1.2)" in r for r in event["reasons"])


def test_trusted_proxies_can_be_turned_off(tmp_path, env):
    cfg, lists, pipeline, store, _ = env
    log = tmp_path / "access.log"
    log.write_text(f'{CF_EDGE} - - [10/Dec/2026:10:00:00 +0000] {ATTACK} "{VISITOR}"\n')
    WeblogSensor(WeblogConfig(path=str(log), from_start=True, trusted_proxies=[]), pipeline).poll_once()
    assert lists.is_banned(CF_EDGE) and not lists.is_banned(VISITOR)


def test_json_forwarded_field():
    line = parse_json(json.dumps({"remote_addr": CF_EDGE, "request": "GET / HTTP/1.1", "status": 200,
                                  "http_x_forwarded_for": f"{VISITOR}, {CF_EDGE}"}))
    assert to_observation(line, 443, TrustedProxies()).src_ip == VISITOR


def test_plain_combined_lines_are_unchanged():
    line = parse_combined('198.51.100.1 - - [10/Dec/2026:10:00:00 +0800] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"')
    assert line.extra == () and line.ua == "Mozilla/5.0"
    assert to_observation(line, 443, TrustedProxies()).src_ip == "198.51.100.1"


def test_replay_reports_cloudflare_edges_separately(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(f'{CF_EDGE} - - [10/Dec/2026:10:00:00 +0000] {ATTACK}\n'
                   f'{CF_EDGE} - - [10/Dec/2026:10:00:01 +0000] {ATTACK} "{VISITOR}"\n')
    report = replay(Config(), str(log))
    assert [s["ip"] for s in report["would_ban_sources"]] == [VISITOR]
    assert report["not_banned_sources"] == [CF_EDGE]


# ---------------------------------------------------------------- slow brute force
SASL = "Nov 16 {t} love postfix/smtpd[1365314]: warning: unknown[62.60.134.148]: SASL LOGIN authentication failed: x"


def test_slow_mail_brute_force_is_caught(env):
    # the real pattern from the Plesk logs: one guess every ~40 minutes, never 5 in 10 minutes
    cfg, lists, pipeline, store, alerts = env
    sensor = AuthlogSensor(AuthlogConfig(enabled=True, source="file", services=["postfix"]), pipeline)
    for i in range(9):
        sensor.handle_line(SASL.format(t="06:47:23"), now=1000.0 + i * 2400)
    assert not lists.is_banned("62.60.134.148")
    sensor.handle_line(SASL.format(t="12:47:23"), now=1000.0 + 9 * 2400)
    assert lists.is_banned("62.60.134.148")
    assert "slow brute force: 10 failed logins in 24h" in store.list_events()[0]["reasons"][0]
    assert alerts[-1]["kind"] == "auth_bruteforce"


def test_slow_window_forgets_old_failures(env):
    cfg, lists, pipeline, *_ = env
    sensor = AuthlogSensor(AuthlogConfig(source="file", services=["postfix"]), pipeline)
    for i in range(20):  # one a day
        sensor.handle_line(SASL.format(t="06:47:23"), now=1000.0 + i * 90000)
    assert not lists.is_banned("62.60.134.148")


def test_slow_window_can_be_turned_off(env):
    cfg, lists, pipeline, *_ = env
    sensor = AuthlogSensor(AuthlogConfig(source="file", services=["postfix"], slow_max_failures=0), pipeline)
    for i in range(30):
        sensor.handle_line(SASL.format(t="06:47:23"), now=1000.0 + i * 2400)
    assert not lists.is_banned("62.60.134.148")


def test_slow_window_must_be_longer_than_window():
    with pytest.raises(ConfigError):
        AuthlogConfig(window="1h", slow_window="30m")
