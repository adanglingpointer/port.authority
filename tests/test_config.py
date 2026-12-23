from pathlib import Path

import pytest

from port_authority.config import ConfigError, load_config, parse_duration, parse_ports

ROOT = Path(__file__).resolve().parents[1]


def test_durations():
    assert parse_duration("30s") == 30
    assert parse_duration("10m") == 600
    assert parse_duration("1h") == 3600
    assert parse_duration("7d") == 604800
    assert parse_duration(45) == 45
    for bad in ("1y", "-5", "abc", True):
        with pytest.raises(ConfigError):
            parse_duration(bad)


def test_ports():
    assert parse_ports("all") == "all"
    assert parse_ports([22, "80", "8000-8100"]) == ["22", "80", "8000-8100"]
    assert parse_ports("22, 443") == ["22", "443"]
    for bad in ([0], [70000], ["90-80"], [], "x"):
        with pytest.raises(ConfigError):
            parse_ports(bad)


def test_shipped_example_config_is_valid():
    cfg = load_config(ROOT / "config" / "port-authority.toml")
    assert cfg.general.mode == "monitor"
    assert cfg.firewall.ban_duration == 3600
    assert cfg.engine.behavior.portscan_window == 10
    assert cfg.llm.model == "claude-haiku-5-5"  # provider default filled in


def test_example_sections_match_defaults():
    """The shipped example documents the defaults: every key it sets equals the built-in default."""
    from port_authority.config import Config, tomllib
    with open(ROOT / "config" / "port-authority.toml", "rb") as fh:
        raw = tomllib.load(fh)
    example, defaults = load_config(ROOT / "config" / "port-authority.toml"), Config()
    for section in ("proxy", "crs", "api", "fim", "malware", "scenarios", "edge", "compliance", "shields", "automode", "updates",
                    "dos", "crowdsec", "autonomy", "hotpatch"):
        assert section in raw, section
        for key in raw[section]:
            assert getattr(getattr(example, section), key) == getattr(getattr(defaults, section), key), (section, key)


def test_unknown_keys_rejected(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('[general]\nmood = "happy"\n')
    with pytest.raises(ConfigError, match="mood"):
        load_config(p)
    p.write_text("[nope]\n")
    with pytest.raises(ConfigError, match="nope"):
        load_config(p)


def test_validation_errors(tmp_path):
    p = tmp_path / "c.toml"
    for body, match in [
        ('[general]\nmode = "yolo"\n', "mode"),
        ("[engine]\nreview_threshold = 95\nblock_threshold = 90\n", "review_threshold"),
        ('[lists]\nallow = ["not-an-ip"]\n', "lists.allow"),
        ('[llm]\nenabled = true\nprovider = "openai"\n', "llm.model"),
        ('[llm]\nenabled = true\nprovider = "openai_compatible"\nmodel = "m"\n', "base_url"),
        ('[firewall]\ntable = "bad table"\n', "table"),
        ('[[sensors.weblog]]\nformat = "combined"\n', "path"),
    ]:
        p.write_text(body)
        with pytest.raises(ConfigError, match=match):
            load_config(p)


def test_missing_explicit_config_errors(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.toml")


def test_cli_global_options_work_after_subcommand():
    from port_authority.cli import build_parser

    parser = build_parser()
    a = parser.parse_args(["daemon", "--config", "/x.toml", "--secrets", "/s.toml"])
    assert (a.config, a.secrets) == ("/x.toml", "/s.toml")
    b = parser.parse_args(["--config", "/y.toml", "allow", "add", "10.0.0.0/8", "--json"])
    assert b.config == "/y.toml" and b.json is True and b.network == "10.0.0.0/8"
    c = parser.parse_args(["status"])
    assert c.config is None and c.json is False


FULL = """
[general]
mode = "enforce"
[engine]
review_action = "throttle"
[sensors.honeypot]
enabled = true
[sensors.authlog]
enabled = true
services = ["sshd", "postfix", "dovecot"]
[[sensors.weblog]]
path = "/var/log/nginx/access.log"
[intel]
enabled = true
feeds = ["spamhaus_drop", "firehol_level1", "feodo_c2"]
[[intel.custom]]
name = "mine"
url = "file:///etc/port-authority/mine.txt"
[geo]
enabled = true
block_countries = ["XX"]
allow_only_countries = ["ph"]
[[ratelimit]]
ports = [22]
rate = "10/minute"
[fastpath]
mode = "nft-ingress"
interfaces = ["eth0"]
[alerts]
enabled = true
[[alerts.channels]]
type = "ntfy"
topic = "t"
[[alerts.channels]]
type = "email"
smtp_host = "smtp.example.com"
mail_from = "a@example.com"
mail_to = ["b@example.com"]
[[export]]
type = "syslog"
address = "udp://siem:514"
format = "cef"
[metrics]
enabled = true
[digest]
enabled = true
time = "07:30"
[ja4]
block = ["t13d1516h2_8daaf6152771_e5627efa2ab1"]
[outbound]
enabled = true
mode = "block"
[dashboard]
enabled = true
[fleet]
enabled = true
peers = ["https://web-2.internal:9879"]
allowed_sources = ["10.0.0.0/24"]
"""


def test_full_featured_config(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text(FULL)
    cfg = load_config(p)
    assert cfg.geo.block_countries == ["xx"] and cfg.ratelimit[0].ports == ["22"]
    assert cfg.alerts.channels[1].type == "email" and cfg.export[0].format == "cef"
    assert cfg.fleet.node_name and cfg.escalation.durations == [3600, 86400, 604800]


def test_new_section_validation(tmp_path):
    p = tmp_path / "c.toml"
    for body, match in [
        ('[[ratelimit]]\nports = "all"\n', "explicit"),
        ('[[ratelimit]]\nports = [22]\nrate = "fast"\n', "10/minute"),
        ('[geo]\nblock_countries = ["Philippines"]\n', "two-letter"),
        ('[fastpath]\nmode = "xdp"\n', "interfaces"),
        ('[intel]\nrefresh = "5m"\n', "at least 1h"),
        ('[intel]\nfeeds = ["nope"]\n', "unknown preset"),
        ('[fleet]\nenabled = true\n', "allowed_sources"),
        ('[ja4]\nblock = ["not-a-fingerprint"]\n', "JA4"),
        ('[digest]\ntime = "25:00"\n', "HH:MM"),
        ('[outbound]\nenabled = true\nqueue_num = 0\n', "differ"),
        ('[[alerts.channels]]\ntype = "slack"\n', "url or secret"),
        ('[sensors.authlog]\ncustom_patterns = ["no ip group"]\n', "ip"),
    ]:
        p.write_text(body)
        with pytest.raises(ConfigError, match=match):
            load_config(p)


def test_values_of_the_wrong_kind_are_refused_with_a_readable_message(tmp_path):
    """A quoted "false" is text, and text counts as true: without the check this switched features ON."""
    p = tmp_path / "c.toml"
    for body, match in [
        ('[llm]\nenabled = "false"\n', r"\[llm\] enabled must be true or false \(without quotes\), got 'false'"),
        ('[llm]\nsend_payload = "no"\n', "send_payload must be true or false"),
        ('[firewall]\nfail_open = 0\n', "fail_open must be true or false"),
        ('[runtime]\nservice_users = "www-data"\n', r"service_users must be a list"),
        ('[runtime]\nservice_users = ["www-data", 33]\n', "every item must be text in quotes, got 33"),
        ('[engine]\nblock_threshold = "90"\n', "must be a whole number"),
        ('[engine]\nblock_threshold = 90.5\n', "must be a whole number"),
        ('[engine]\nbehavior = 5\n', "behavior must be a table"),
        ('[sensors]\nnfqueue = "on"\n', "nfqueue must be a table"),
        ('[general]\nlog_level = 3\n', "log_level must be text in quotes"),
        ('[general]\nevent_retention = inf\n', "event_retention"),
        ('[general]\nevent_retention = 1e30\n', "duration must be between 0 and 100 years"),
        ('firewall = 5\n', r"\[firewall\] must be a table"),
        ('[metrics]\nlisten = 9877\n', "listen must be text in quotes"),
    ]:
        p.write_text(body)
        with pytest.raises(ConfigError, match=match):
            load_config(p)
    # the right kinds still load, including the two ways to write a duration and a whole number for a decimal
    p.write_text('[general]\nevent_retention = "30d"\n[firewall]\nban_duration = 3600\nfail_open = false\n'
                 '[engine]\nblock_threshold = 95\nbehavior = {}\n[fim]\nrehash_interval = 0\n')
    cfg = load_config(p)
    assert cfg.firewall.ban_duration == 3600 and cfg.firewall.fail_open is False and cfg.general.event_retention == 30 * 86400
