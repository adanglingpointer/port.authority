"""First-run setup wizard: detection on any stack, answers -> config, CLI and dashboard paths."""
import json
import os

import pytest

from port_authority import firstrun
from port_authority.cli_setup import Prompter, interview
from port_authority.config import load_config, merge_config
from port_authority.secrets import get_secret


def touch(root, *paths):
    for p in paths:
        full = os.path.join(root, p.lstrip("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write("x\n")


def test_detect_finds_each_stack_on_its_own(tmp_path):
    root = str(tmp_path)
    touch(root, "/etc/nginx/nginx.conf", "/var/log/nginx/access.log", "/etc/my.cnf", "/etc/postfix/main.cf",
          "/usr/local/lsws/bin/lswsctrl", "/usr/local/lsws/logs/access.log", "/usr/lib/plexmediaserver/x")
    found = firstrun.detect(root, probe_mail=False)
    names = {s["name"] for s in found["stack"]}
    assert {"nginx", "LiteSpeed / OpenLiteSpeed", "MariaDB / MySQL", "Postfix", "Plex Media Server"} <= names
    assert "Plesk" not in names and "Apache" not in names
    paths = [w["path"] for w in found["web_logs"]]
    assert "/var/log/nginx/*access*.log" in paths and "/usr/local/lsws/logs/access.log" in paths
    assert found["stack"][0]["evidence"].startswith("/etc/")  # shown without the test root


def test_detect_nothing_installed(tmp_path):
    found = firstrun.detect(str(tmp_path), probe_mail=False)
    assert found["stack"] == [] and found["web_logs"] == [] and found["local_mail"] is None


def test_plesk_prefers_the_front_proxy_log_and_falls_back(tmp_path):
    root = str(tmp_path)
    touch(root, "/usr/local/psa/version", "/var/www/vhosts/system/a.example/logs/access_ssl_log")
    assert [w["path"] for w in firstrun.detect(root, probe_mail=False)["web_logs"]] == [
        "/var/www/vhosts/system/*/logs/access_ssl_log"]
    touch(root, "/var/www/vhosts/system/a.example/logs/proxy_access_ssl_log")
    assert [w["path"] for w in firstrun.detect(root, probe_mail=False)["web_logs"]] == [
        "/var/www/vhosts/system/*/logs/proxy_access_ssl_log"]


def test_already_configured_logs_are_not_offered_again(tmp_path):
    root = str(tmp_path)
    touch(root, "/etc/nginx/nginx.conf", "/var/log/nginx/access.log")
    found = firstrun.detect(root, configured_logs=["/var/log/nginx/*access*.log"], probe_mail=False)
    assert found["web_logs"] == []


def test_smtp_guess_by_domain():
    assert firstrun.smtp_for("someone@gmail.com") == ("smtp.gmail.com", 587)
    assert firstrun.smtp_for("someone@example.org") is None


@pytest.mark.parametrize("answers, message", [
    ({"email": "not-an-address", "email_via": "local"}, "does not look like"),
    ({"email": "a@b.example", "email_via": "smtp", "smtp": {"host": ""}}, "SMTP server"),
    ({"email": "a@b.example", "email_via": "smtp", "smtp": {"host": "smtp.b.example", "user": "a"}}, "password"),
    ({"channels": [{"type": "slack", "url": "http://hooks.slack.com/x"}]}, "https://"),
    ({"channels": [{"type": "ntfy", "topic": "ab"}]}, "ntfy topic"),
    ({"channels": [{"type": "telegram", "token": "nope", "chat_id": "1"}]}, "bot token"),
    ({"channels": [{"type": "sms"}]}, "unknown channel"),
])
def test_bad_answers_say_what_is_wrong(answers, message):
    with pytest.raises(firstrun.SetupError, match=message):
        firstrun.build_plan(answers, hostname="web1.example")


def test_answers_round_trip_into_a_loadable_config(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('[general]\nmode = "monitor"\n\n[[sensors.weblog]]\npath = "/var/log/app/access.log"\n')
    secrets = tmp_path / "secrets.toml"
    plan = firstrun.build_plan({
        "email": "ops@example.com", "email_via": "smtp",
        "smtp": {"host": "smtp.example.com", "port": "587", "user": "ops@example.com", "password": "pw-1"},
        "channels": [{"type": "slack", "url": "https://hooks.slack.com/services/T/B/x"},
                     {"type": "ntfy", "topic": "pa-web1-abcdef", "url": "https://ntfy.sh"},
                     {"type": "telegram", "token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ", "chat_id": "-100123"}],
        "web_logs": ["/var/log/nginx/*access*.log"], "dashboard": True}, hostname="web1.example")
    path = firstrun.apply(plan, cfg, secrets)
    assert path == tmp_path / "conf.d" / "50-setup.toml" and firstrun.is_done(cfg)
    text = path.read_text()
    assert "pw-1" not in text and "hooks.slack.com" not in text and "ABCDEFGHIJ" not in text  # secrets file only
    c = load_config(cfg)
    assert c.alerts.enabled and [ch.type for ch in c.alerts.channels] == ["email", "slack", "ntfy", "telegram"]
    email = c.alerts.channels[0]
    assert (email.smtp_host, email.smtp_port, email.starttls, email.mail_to) == (
        "smtp.example.com", 587, True, ["ops@example.com"])
    # the main file's web log stays, the wizard's is added
    assert [w.path for w in c.sensors.weblog] == ["/var/log/app/access.log", "/var/log/nginx/*access*.log"]
    assert c.dashboard.enabled and c.general.mode == "monitor"
    assert get_secret("alert_secrets", "setup_smtp", secrets) == "pw-1"
    assert get_secret("alert_secrets", "setup_slack", secrets).startswith("https://hooks.slack.com/")


def test_local_mail_server_needs_no_password(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text("")
    plan = firstrun.build_plan({"email": "me@example.com", "email_via": "local"}, hostname="web1.example")
    assert plan["secrets"] == []
    firstrun.apply(plan, cfg, tmp_path / "secrets.toml")
    ch = load_config(cfg).alerts.channels[0]
    assert (ch.smtp_host, ch.smtp_port, ch.starttls, ch.mail_from) == ("127.0.0.1", 25, False,
                                                                      "port-authority@web1.example")


def test_a_second_run_replaces_the_first(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text("")
    firstrun.apply(firstrun.build_plan({"email": "a@example.com", "email_via": "local"}), cfg, tmp_path / "s.toml")
    firstrun.apply(firstrun.build_plan({"email": "b@example.com", "email_via": "local"}), cfg, tmp_path / "s.toml")
    assert [c.mail_to for c in load_config(cfg).alerts.channels] == [["b@example.com"]]


def test_a_setup_that_breaks_the_config_is_rolled_back(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text("[[alerts.channels]]\ntype = \"ntfy\"\n")  # broken already: ntfy without a topic
    with pytest.raises(firstrun.SetupError, match="would not load"):
        firstrun.apply(firstrun.build_plan({"email": "a@example.com", "email_via": "local"}), cfg, tmp_path / "s.toml")
    assert not firstrun.is_done(cfg)


def test_merge_config_rules():
    base = {"alerts": {"enabled": False, "channels": [{"type": "slack"}]}, "general": {"mode": "monitor"}}
    out = merge_config(base, {"alerts": {"enabled": True, "channels": [{"type": "ntfy"}], "events": ["ban"]}})
    assert out["alerts"]["enabled"] and [c["type"] for c in out["alerts"]["channels"]] == ["slack", "ntfy"]
    assert out["alerts"]["events"] == ["ban"] and out["general"] == {"mode": "monitor"}


def test_terminal_interview_asks_only_what_it_cannot_find(tmp_path):
    root = str(tmp_path)
    touch(root, "/etc/apache2/apache2.conf", "/var/log/apache2/access.log")
    found = firstrun.detect(root, probe_mail=False)
    found["local_mail"] = {"banner": "220 web1 ESMTP Postfix"}
    replies = iter(["2",                # protection: On
                    "",                 # watch the apache logs: yes
                    "me@example.com",   # email
                    "",                 # use the local mail server: yes
                    "3", "", "",        # ntfy, default topic and server
                    "0",                # nothing else
                    "n"])               # no dashboard
    out = []
    answers = interview(found, Prompter(ask=lambda q: next(replies), secret=lambda q: "", out=out.append))
    assert answers["web_logs"] == ["/var/log/apache2/*access*.log"] and answers["protection"] == "on"
    assert answers["email_via"] == "local" and answers["channels"][0]["type"] == "ntfy"
    assert answers["channels"][0]["topic"].startswith("pa-") and answers["dashboard"] is False
    plan = firstrun.build_plan(answers, hostname="web1.example")
    assert [c["type"] for c in plan["settings"]["alerts"]["channels"]] == ["email", "ntfy"]


def test_cli_setup_with_an_answers_file(tmp_path, monkeypatch, capsys):
    from port_authority.cli import main
    cfg = tmp_path / "config.toml"
    cfg.write_text("")
    answers = tmp_path / "answers.json"
    answers.write_text(json.dumps({"channels": [{"type": "webhook", "url": "https://example.com/hook"}]}))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    sent = []
    monkeypatch.setattr(firstrun, "send_test", lambda *a: sent.append(a) or {"webhook": "ok"})
    rc = main(["setup", "-c", str(cfg), "--secrets", str(tmp_path / "s.toml"), "--socket", str(tmp_path / "none.sock"),
               "--answers", str(answers)])
    out = capsys.readouterr().out
    assert rc == 0 and "test alert to webhook: ok" in out and "daemon is not running" in out and sent
    assert [c.type for c in load_config(cfg).alerts.channels] == ["webhook"]
    rc = main(["setup", "-c", str(cfg), "--socket", str(tmp_path / "none.sock"), "--if-needed"])
    assert rc == 0 and "already done" in capsys.readouterr().out


def test_audit_log_never_stores_wizard_secrets(tmp_path):
    from port_authority.store import EventStore
    store = EventStore(str(tmp_path / "events.db"))
    store.add_audit(uid=0, user="web:root", role="admin", command="setup.apply", ok=True, args={"answers": {
        "email": "me@example.com", "smtp": {"host": "smtp.example.com", "password": "pw-1"},
        "channels": [{"type": "slack", "url": "https://hooks.slack.com/services/SECRET"},
                     {"type": "telegram", "token": "123:SECRET"}]}})
    row = json.dumps(store.list_audit(1))
    assert "SECRET" not in row and "pw-1" not in row and "me@example.com" in row and "smtp.example.com" in row
