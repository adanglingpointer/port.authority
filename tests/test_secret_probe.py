"""Secret-file harvesting: bots ask for .env, config.json, .git/config, ... one after another. Each one alone is a
recon hit (review band); five different ones from one address in a minute is a ban (approved rule, 23 Dec 2026)."""
import pytest

from port_authority.config import BehaviorConfig, Config, ConfigError
from port_authority.engine.behavior import SECRET_PATH, BehaviorTracker, request_target
from port_authority.engine.pipeline import Observation, Pipeline
from port_authority.lists import ListManager

SECRETS = ["/.env", "/config.json", "/.git/config", "/firebase-config.json", "/.aws/credentials", "/env.js",
           "/appsettings.Production.json", "/.claude/settings.json", "/.cursor/mcp.json", "/phpinfo.php"]
ORDINARY = ["/", "/about", "/css/site.css", "/environment/", "/blog/config-tips", "/configure", "/js/app.js",
            "/envelope.png", "/.well-known/security.txt", "/docs/credentials-guide"]


def test_pattern():
    assert all(SECRET_PATH.search(p) for p in SECRETS)
    assert not any(SECRET_PATH.search(p) for p in ORDINARY)
    assert request_target("GET /.env?x=1 HTTP/1.1\r\nHost: a\r\n") == "/.env?x=1"
    assert request_target("hello") is None


def test_five_different_files_in_a_minute():
    b = BehaviorTracker(BehaviorConfig())
    for i, p in enumerate(SECRETS[:4]):
        assert b.secret_probe("203.0.113.1", p, 1000 + i) == (0, [])
    assert b.secret_probe("203.0.113.1", SECRETS[0], 1004) == (0, [])  # the same file again does not count
    score, why = b.secret_probe("203.0.113.1", SECRETS[4] + "?v=2", 1005)
    assert score == 92 and "5 different secret/config files" in why[0]
    # another address is counted on its own
    assert b.secret_probe("203.0.113.2", SECRETS[5], 1006) == (0, [])


def test_slower_than_the_window_is_not_harvesting():
    b = BehaviorTracker(BehaviorConfig())
    for i, p in enumerate(SECRETS[:6]):
        assert b.secret_probe("203.0.113.3", p, 1000 + i * 20)[0] == 0
    assert all(b.secret_probe("203.0.113.4", p, 1000)[0] == 0 for p in ORDINARY)


def test_limit_and_config():
    b = BehaviorTracker(BehaviorConfig(secret_probe_limit=0))
    assert all(b.secret_probe("203.0.113.5", p, 1000)[0] == 0 for p in SECRETS)
    with pytest.raises(ConfigError):
        BehaviorConfig(secret_probe_score=150)


@pytest.fixture
def pipeline():
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    cfg.general.mode = "enforce"
    lists = ListManager()
    lists.escalation = cfg.escalation
    return Pipeline.build(cfg, lists, mode_getter=lambda: "enforce"), lists


def req(ip, path, ts, **kw):
    return Observation(sensor="weblog", src_ip=ip, dst_port=443, proto="tcp", direction="in", ts=ts,
                       text=f"GET {path} HTTP/1.1\nuser-agent: Mozilla/5.0", http_status=404, **kw)


def test_harvester_is_banned_and_shared_proxy_is_not(pipeline):
    pl, lists = pipeline
    for i, p in enumerate(["/env.js", "/config.json", "/firebase-config.json", "/settings.py", "/appsettings.json"]):
        d = pl.evaluate(req("198.51.100.50", p, 1000 + i))
    assert d.score >= 90 and lists.is_banned("198.51.100.50")
    assert any("secret-file harvesting" in r for r in d.reasons)
    for i, p in enumerate(SECRETS[:6]):
        pl.evaluate(req("162.158.1.2", p, 1000 + i, shared_address=True))
    assert not lists.is_banned("162.158.1.2")
