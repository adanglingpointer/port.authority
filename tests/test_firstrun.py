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
                    "",                 # CVE check: yes
                    "",                 # AI helper: no
                    "n"])               # no dashboard
    out = []
    answers = interview(found, Prompter(ask=lambda q: next(replies), secret=lambda q: "", out=out.append))
    assert answers["web_logs"] == ["/var/log/apache2/*access*.log"] and answers["protection"] == "on"
    assert answers["email_via"] == "local" and answers["channels"][0]["type"] == "ntfy"
    assert answers["channels"][0]["topic"].startswith("pa-") and answers["dashboard"] is False
    assert answers["cve"] is True and "ai" not in answers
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
    assert rc == 0 and "test alert to webhook: sent" in out and "daemon is not running" in out and sent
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


def test_terminal_interview_sets_up_the_ai_helper(tmp_path):
    found = firstrun.detect(str(tmp_path), probe_mail=False)
    replies = iter(["", "", "0",      # protection, no email, no other channels
                    "n",              # no CVE check
                    "y", "2",         # AI helper: OpenAI
                    "",               # no default model: asked again
                    "gpt-test-1",
                    "",               # patches: yes
                    "n"])             # no dashboard
    keys = iter(["", "sk-test-123"])  # an empty key is asked again
    out = []
    answers = interview(found, Prompter(ask=lambda q: next(replies), secret=lambda q: next(keys), out=out.append))
    assert answers["cve"] is False
    assert answers["ai"] == {"provider": "openai", "model": "gpt-test-1", "key": "sk-test-123", "patches": True}
    plan = firstrun.build_plan(answers)
    assert plan["settings"]["llm"] == {"enabled": True, "provider": "openai", "model": "gpt-test-1"}
    assert plan["settings"]["patches"] == {"enabled": True} and plan["settings"]["hotpatch"] == {"enabled": True}
    assert plan["api_keys"] == [("openai", "sk-test-123")] and "cve" not in plan["settings"]
    assert "sk-test-123" not in firstrun.render_toml(plan["settings"])


def test_ai_plan_checks_and_stores_the_key(tmp_path):
    from port_authority.secrets import get_api_key
    with pytest.raises(firstrun.SetupError, match="needs an API key"):
        firstrun.build_plan({"ai": {"provider": "anthropic"}})
    with pytest.raises(firstrun.SetupError, match="model name"):
        firstrun.build_plan({"ai": {"provider": "gemini", "key": "k"}})
    with pytest.raises(firstrun.SetupError, match="base URL"):
        firstrun.build_plan({"ai": {"provider": "openai_compatible", "model": "m"}})
    with pytest.raises(firstrun.SetupError, match="provider must be"):
        firstrun.build_plan({"ai": {"provider": "skynet", "key": "k"}})
    assert firstrun.build_plan({"ai": {"provider": "anthropic", "keep_key": True}})["api_keys"] == []
    local = firstrun.build_plan({"ai": {"provider": "ollama", "base_url": "http://10.0.0.5:11434"}, "cve": True})
    assert local["settings"]["llm"]["base_url"] == "http://10.0.0.5:11434" and local["api_keys"] == []
    assert local["settings"]["cve"] == {"enabled": True} and "patches" not in local["settings"]
    cfg, secrets = tmp_path / "config.toml", tmp_path / "s.toml"
    cfg.write_text("")
    firstrun.apply(firstrun.build_plan({"ai": {"provider": "anthropic", "key": "sk-ant-x"}}), cfg, secrets)
    loaded = load_config(cfg)
    assert loaded.llm.enabled and loaded.llm.provider == "anthropic" and loaded.llm.model == "claude-haiku-5-5"
    assert get_api_key("anthropic", secrets) == "sk-ant-x"


def test_hotpatch_permissions_are_added_only_where_the_service_is(tmp_path):
    root = str(tmp_path)
    assert "they need" in firstrun.enable_hotpatch_service(root)          # no systemd unit: says how
    touch(root, "/etc/systemd/system/port-authority.service",
          "/usr/share/port-authority/systemd/port-authority.service.d/hotpatch.conf")
    assert "added" in firstrun.enable_hotpatch_service(root)
    assert (tmp_path / "etc/systemd/system/port-authority.service.d/hotpatch.conf").exists()
    assert "already" in firstrun.enable_hotpatch_service(root)


def test_detects_more_servers_and_says_when_a_log_is_missing(tmp_path):
    root = str(tmp_path)
    touch(root, "/etc/lighttpd/lighttpd.conf", "/usr/sbin/varnishd", "/etc/tomcat10/server.xml",
          "/var/log/tomcat10/localhost_access_log.2026-12-26.txt", "/etc/haproxy/haproxy.cfg",
          "/usr/bin/mongod", "/etc/memcached.conf", "/etc/php/8.3/fpm/php-fpm.conf")
    found = firstrun.detect(root, probe_mail=False)
    by_name = {s["name"]: s for s in found["stack"]}
    assert {"lighttpd", "Varnish", "Apache Tomcat", "HAProxy", "MongoDB", "Memcached", "PHP-FPM"} <= set(by_name)
    assert "lighty-enable-mod accesslog" in by_name["lighttpd"]["note"]
    assert "varnishncsa" in by_name["Varnish"]["note"] and "syslog" in by_name["HAProxy"]["note"]
    assert "note" not in by_name["Apache Tomcat"]   # its log was found, so nothing to say
    assert [w["app"] for w in found["web_logs"]] == ["Apache Tomcat"]
    assert found["security_tools"] == []           # only looked for on the real host
    again = firstrun.detect(root, configured_logs=["/var/log/lighttpd/*access*.log"], probe_mail=False)
    assert "note" not in {s["name"]: s for s in again["stack"]}["lighttpd"]


def test_a_second_run_starts_from_the_first_and_keeps_stored_secrets(tmp_path):
    cfg, secrets = tmp_path / "config.toml", tmp_path / "s.toml"
    cfg.write_text("")
    first = {"protection": "on", "web_logs": ["/var/log/nginx/*access*.log"], "dashboard": True, "cve": True,
             "email": "me@example.com", "email_via": "smtp",
             "smtp": {"host": "smtp.example.com", "port": 587, "user": "me@example.com", "password": "pw"},
             "channels": [{"type": "slack", "url": "https://hooks.slack.com/services/x"},
                          {"type": "ntfy", "topic": "pa-web1-abcdef"},
                          {"type": "telegram", "token": "123456:" + "A" * 30, "chat_id": "42"}],
             "ai": {"provider": "anthropic", "key": "sk-ant-1", "patches": True}}
    firstrun.apply(firstrun.build_plan(first), cfg, secrets)
    prev = firstrun.previous_answers(cfg)
    assert prev["protection"] == "on" and prev["web_logs"] == ["/var/log/nginx/*access*.log"]
    assert prev["dashboard"] and prev["cve"] and prev["smtp"]["keep"] and prev["ai"]["keep_key"]
    assert [c["type"] for c in prev["channels"]] == ["slack", "ntfy", "telegram"]
    assert "pw" not in json.dumps(prev) and "hooks.slack.com" not in json.dumps(prev)
    # the logs setup added are offered again (saving replaces its file); others are not
    assert firstrun.offered_logs(["/var/log/nginx/*access*.log", "/srv/app.log"], cfg) == ["/srv/app.log"]
    # saved again unchanged: nothing is lost and the stored secrets stay
    firstrun.apply(firstrun.build_plan(prev), cfg, secrets)
    loaded = load_config(cfg)
    assert [c.type for c in loaded.alerts.channels] == ["email", "slack", "ntfy", "telegram"]
    assert [w.path for w in loaded.sensors.weblog] == ["/var/log/nginx/*access*.log"]
    assert loaded.dashboard.enabled and loaded.llm.enabled and loaded.cve.enabled
    assert get_secret("alert_secrets", "setup_slack", secrets) == "https://hooks.slack.com/services/x"
    assert get_secret("alert_secrets", "setup_smtp", secrets) == "pw"
