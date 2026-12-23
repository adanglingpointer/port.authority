"""The daemon with the protection add-ons configured (fake nft runner, no listeners or sensors)."""
import json

import pytest

from port_authority.daemon import Daemon

from .conftest import FakeRunner
from .test_protect_features import CRS_CONF, SHELLS, SPEC

USERS = {0: ("root", []), 1000: ("alice", ["port-authority-admin"]), 1001: ("bob", ["port-authority"])}


@pytest.fixture
def daemon(tmp_path):
    rules = tmp_path / "crs"
    rules.mkdir()
    (rules / "REQUEST-942-APPLICATION-ATTACK-SQLI.conf").write_text(CRS_CONF)
    (rules / "scanners-user-agents.data").write_text("sqlmap\n")
    spec = tmp_path / "shop.json"
    spec.write_text(json.dumps(SPEC))
    cfg = tmp_path / "config.toml"
    cfg.write_text(f"""
[general]
state_dir = "{tmp_path / 'state'}"
mode = "enforce"
[engine]
custom_rules_dir = ""
[crs]
enabled = true
[api]
enabled = true
specs = ["{spec}"]
[malware]
web_roots = ["{tmp_path / 'www'}"]
scan_paths = []
clamd_socket = ""
[compliance]
organization = "Acme"
""")
    d = Daemon(str(cfg), str(tmp_path / "secrets.toml"), socket_path=str(tmp_path / "pa.sock"), runner=FakeRunner(),
               require_root=False, enable_sensors=False, enable_network=False,
               group_lookup=lambda u, g: USERS.get(u, ("x", [])))
    d.setup()
    d.crs_dir = rules
    d.www = tmp_path / "www"
    yield d
    d.shutdown()


def call(d, uid, cmd, **args):
    return d.dispatch(d.authorizer.identify(uid, uid), cmd, args)


def test_crs_import_detection_and_toggle(daemon):
    assert not call(daemon, 1001, "crs.import", source=str(daemon.crs_dir))["ok"]  # viewers cannot
    res = call(daemon, 1000, "crs.import", source=str(daemon.crs_dir))
    assert res["ok"] and res["result"]["loaded"] == 3, res
    text = "GET /p?id=1%20union%20select%20pw HTTP/1.1\nHost: x"
    r = call(daemon, 1001, "analyze", text=text)["result"]
    assert any("CRS-942999" in x for x in r["reasons"]), r
    assert call(daemon, 1000, "crs.disable", id="CRS-942999")["result"]["disabled"]
    r = call(daemon, 1001, "analyze", text=text)["result"]
    assert not any("CRS-942999" in x for x in r["reasons"])
    assert call(daemon, 1001, "crs.status")["result"]["loaded"] == 3
    # the scorer survives a pipeline rebuild (config reload)
    daemon._attach_pipeline(daemon.pipeline)
    daemon._attach_protect(daemon.pipeline)
    assert daemon.crs.score in daemon.pipeline.scorers


def test_status_gauges_and_disabled_components(daemon):
    st = call(daemon, 1001, "status")["result"]["protect"]
    assert st["crs"]["enabled"] and st["api"]["enabled"] and st["fim"] == {"enabled": False}
    assert "pa_crs_rules" in {g[0] for g in daemon._gauges()}
    res = call(daemon, 1000, "fim.scan")
    assert not res["ok"] and "disabled" in res["error"]
    assert call(daemon, 1001, "edge.status")["result"] == {"enabled": False}
    disc = call(daemon, 1001, "api.discovered")["result"]
    assert disc == []
    from port_authority.cli_protect import render_protect_status
    assert any("CRS" in line for line in render_protect_status(st))


def test_on_demand_malware_scan_and_attack_summary(daemon):
    daemon.www.mkdir()
    (daemon.www / "up.php").write_text(SHELLS["c.php"])
    res = call(daemon, 1000, "malware.scan", path=str(daemon.www))["result"]
    assert res["findings"][0]["score"] >= 90 and res["findings"][0]["quarantined"] is None  # quarantine off
    events = call(daemon, 1001, "events.list")["result"]
    assert any(e["sensor"] == "malware" and "T1505.003" in e["techniques"] for e in events)
    summary = call(daemon, 1001, "attack.summary", days=1)["result"]
    assert any(t["id"] == "T1505.003" and t["name"].startswith("Server Software Component") for t in summary["techniques"])
    assert not call(daemon, 1001, "malware.scan", path=str(daemon.www))["ok"]  # admin only


def test_compliance_report_command(daemon):
    a = call(daemon, 1001, "compliance.assess")["result"]
    assert 0 <= a["score"] <= 100 and any(c["id"] == "PA-SCA-050" and c["status"] == "pass" for c in a["checks"])
    rep = call(daemon, 1001, "compliance.report", format="json", days=7, frameworks="pci-dss-4")["result"]
    doc = json.loads(rep["content"])
    assert doc["organization"] == "Acme" and [f["key"] for f in doc["frameworks"]] == ["pci-dss-4"]
    assert doc["areas"]["waf"]["evidence"][1].startswith("OWASP CRS")
    html = call(daemon, 1001, "compliance.report", format="html")["result"]["content"]
    assert "<h2>PCI DSS v4.0</h2>" in html and "<h2>HIPAA Security Rule (45 CFR 164)</h2>" in html


def test_a_requested_assessment_does_not_hide_a_new_failure_from_the_scheduled_one(daemon, tmp_path, monkeypatch):
    """A run somebody asked for used to become the baseline: the scheduled run then found "nothing new" and
    a check that had started failing in between never alerted. A viewer could also rewrite the file."""
    import os
    from port_authority import sca
    state = os.path.join(daemon.cfg.general.state_dir, "assessment.json")
    failing = []
    real = sca.assess

    def assess(host, skip=()):
        res = real(host, skip=skip)
        for c in res["checks"]:
            c["status"] = "fail" if c["id"] in failing else "pass" if c["status"] == "fail" else c["status"]
        return res

    monkeypatch.setattr(sca, "assess", assess)
    alerts = []
    daemon.bus.subscribe("alert", lambda topic, payload: alerts.append(payload))
    daemon.run_assessment(alert=True)                                   # the scheduled run: everything passes
    assert os.path.exists(state) and not [a for a in alerts if a.get("kind") == "compliance"]
    before = os.stat(state).st_mtime_ns
    failing.append("PA-SCA-050")                                        # something breaks
    first = call(daemon, 1001, "compliance.assess")["result"]           # a viewer looks: the scheduled result
    assert not any(c["status"] == "fail" for c in first["checks"])
    fresh = call(daemon, 1000, "compliance.assess")["result"]           # an admin looks: a new run, which sees it
    assert any(c["id"] == "PA-SCA-050" and c["status"] == "fail" for c in fresh["checks"])
    assert call(daemon, 1001, "compliance.assess")["result"] is fresh   # viewers now get that one, without a run
    call(daemon, 1001, "compliance.report", format="json")
    assert os.stat(state).st_mtime_ns == before                         # none of this touched the baseline
    daemon.run_assessment(alert=True)                                   # so the scheduled run still alerts
    assert [a for a in alerts if a.get("kind") == "compliance" and "PA-SCA-050" in str(a)]
