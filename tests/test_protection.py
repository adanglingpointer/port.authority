"""The four protection settings: On, Monitor, Monitor then On (default), Off."""
from types import SimpleNamespace

import pytest

from port_authority.config import ConfigError, load_config
from port_authority.protection import Protection, normalize

from .test_daemon import call
from .test_daemon import daemon  # noqa: F401 - pytest fixture


def make(setting="monitor-then-on", fps=0, start=1000.0):
    clock = {"t": start}
    cfg = SimpleNamespace(general=SimpleNamespace(protection=setting, monitor_first=24 * 3600))
    runtime: dict = {}
    events = {"saves": 0, "changes": 0, "alerts": []}

    def save():
        events["saves"] += 1

    def changed():
        events["changes"] += 1

    p = Protection(lambda: cfg, runtime, save, changed,
                   publish=lambda topic, a: events["alerts"].append(a),
                   false_positives=lambda since: fps, clock=lambda: clock["t"])
    return p, runtime, events, clock


def test_names_and_aliases():
    assert normalize("auto") == "monitor-then-on" and normalize(" ON ") == "on"
    with pytest.raises(ValueError):
        normalize("maybe")


def test_monitor_then_on_switches_after_the_period_and_says_how_to_undo():
    p, runtime, ev, clock = make()
    p.tick()  # first tick starts the clock
    assert runtime["protection_since"] == 1000.0 and p.mode() == "monitor"
    clock["t"] += 23 * 3600
    p.tick()
    assert p.mode() == "monitor" and ev["changes"] == 0
    clock["t"] += 3600
    p.tick()
    assert p.mode() == "enforce" and p.is_on() and ev["changes"] == 1
    assert ev["alerts"][-1]["title"] == "Protection is now On"
    assert "protection monitor" in ev["alerts"][-1]["body"]
    p.tick()
    assert ev["changes"] == 1 and len(ev["alerts"]) == 1  # once


def test_monitor_then_on_waits_when_false_positives_were_marked():
    p, runtime, ev, clock = make(fps=2)
    p.tick()
    clock["t"] += 25 * 3600
    p.tick()
    p.tick()
    assert p.mode() == "monitor" and runtime["protection_held"] == 2
    assert len(ev["alerts"]) == 1 and "false positives" in ev["alerts"][0]["body"]


def test_a_hand_set_mode_is_left_alone():
    p, runtime, ev, clock = make()
    p.tick()
    runtime["mode"] = "selective"
    clock["t"] += 48 * 3600
    p.tick()
    assert not p.is_on()


def test_set_and_default():
    p, runtime, ev, clock = make()
    runtime["mode"] = "enforce"
    st = p.set("on", "alice")
    assert st["setting"] == "on" and st["mode"] == "enforce" and "mode" not in runtime
    assert p.source().startswith("runtime")
    assert p.set("default")["setting"] == "monitor-then-on"
    assert p.source() == "config.toml" and ev["changes"] == 2
    assert p.set("off")["mode"] == "monitor"


def test_autonomy_follows_on_unless_a_level_was_chosen():
    p, *_ = make("on")
    assert p.autonomy_level("manual") == "assisted" and p.autonomy_level("autonomous") == "autonomous"
    p, *_ = make("monitor")
    assert p.autonomy_level("manual") == "manual"
    p, *_ = make("custom")
    assert p.mode() is None and p.autonomy_level("manual") == "manual"


def write(tmp_path, text):
    path = tmp_path / "c.toml"
    path.write_text(text)
    return str(path)


def test_config_defaults_keep_existing_setups(tmp_path):
    assert load_config(write(tmp_path, "")).general.protection == "monitor-then-on"
    assert load_config(write(tmp_path, '[general]\nmode = "enforce"\n')).general.protection == "custom"
    assert load_config(write(tmp_path, '[general]\nprotection = "auto"\n')).general.protection == "monitor-then-on"
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, '[general]\nmonitor_first = "10s"\n'))


def test_off_removes_rules_and_pauses_alerts_on_returns(daemon):  # noqa: F811
    runner = daemon.runner_ref
    res = call(daemon, 1000, "protection.set", value="off")
    assert res["ok"] and res["result"]["setting"] == "off"
    assert daemon.alerts.paused and daemon.firewall.suspended
    assert any("delete table inet port_authority" in s for s in runner.scripts)
    n = len(runner.scripts)
    daemon.firewall.apply(daemon.lists)  # nothing is put back while Off
    assert len(runner.scripts) == n
    res = call(daemon, 1000, "protection.set", value="on")
    assert res["ok"] and daemon.mode() == "enforce" and not daemon.alerts.paused
    assert any("table inet port_authority {" in s for s in runner.scripts[n:])
    assert not call(daemon, 1001, "protection.set", value="off")["ok"]  # viewers cannot
    assert call(daemon, 1001, "protection.get")["result"]["setting"] == "on"
    assert call(daemon, 1001, "status")["result"]["protection"]["label"] == "On"
