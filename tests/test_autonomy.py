"""Graduated autonomy: corroborated bans, shadow patches, retraining, auto-selective, ledger, undo, breaker."""
import os
import time

import pytest

from port_authority.autonomy import AutonomyManager, backup_model, corroborated
from port_authority.config import AutonomyConfig, ConfigError, PatchConfig
from port_authority.lists import ListManager
from port_authority.llm.reviewer import LLMVerdict
from port_authority.patches import PatchManager

from .conftest import FakeRunner
from .test_automode import USERS
from .test_llm import MALICIOUS, drain, make_reviewer

SIG = "rule PA-5001 Log4Shell JNDI lookup (98)"


def verdict(confidence=0.97, kind="malicious", action="block_ip"):
    return LLMVerdict(verdict=kind, confidence=confidence, attack_type="rce", reasoning="x",
                      recommended_action=action)


class Env:
    def __init__(self, tmp_path, level="assisted", mode="enforce", **cfg):
        self.cfg = AutonomyConfig(level=level, **cfg)
        self.runtime = {}
        self.lists = ListManager(never_ban=["10.0.0.0/8"])
        self.alerts = []
        self.now = [1_000_000.0]
        self.daemon_mode = [mode]
        self.ready = {"verdict": "too early", "why": "1 of 7 days"}
        self.restored = []
        from port_authority.store import EventStore
        self.store = EventStore(":memory:")
        self.pm = PatchManager(lambda: PatchConfig(enabled=True), str(tmp_path), benign_corpus=lambda: [
            "get /index.html", "get /shop/cart?add=1", "post /login"])
        self.a = AutonomyManager(lambda: self.cfg, str(tmp_path), runtime=self.runtime, save_runtime=lambda: None,
                                 lists=self.lists, patches=self.pm, publish=lambda t, p: self.alerts.append((t, p)),
                                 base_mode=lambda: self.daemon_mode[0], mode=lambda: self.daemon_mode[0],
                                 set_mode=self.set_mode, readiness=lambda: self.ready,
                                 restore_model=self.restored.append, store=self.store, clock=lambda: self.now[0])
        self.pm.autonomy = self.a

    def set_mode(self, mode, by):
        self.daemon_mode[0] = mode
        self.runtime["mode_since"] = self.now[0]

    def ban(self, ip="203.0.113.5", reasons=(SIG,), **kw):
        return self.a.consider_llm_ban(ip, verdict(**kw), list(reasons), 75, 1)

    def alerts_of(self, kind="autonomy"):
        return [p for t, p in self.alerts if t == "alert" and p.get("kind") == kind]


def test_levels_and_config():
    assert AutonomyConfig().level == "manual"
    for bad in ({"level": "yolo"}, {"llm_ban_duration": "10s"}, {"patch_soak": "5m"}, {"breaker_reverts": 0}):
        with pytest.raises(ConfigError):
            AutonomyConfig(**bad)
    assert corroborated([SIG, "x"]) == SIG and corroborated(["model p=0.71"]) == "model p=0.71"
    assert corroborated(["model p=0.31", "port scan"]) is None and corroborated([]) is None


# ---------------------------------------------------------------- 1. corroborated short bans
def test_manual_does_nothing(tmp_path):
    e = Env(tmp_path, level="manual")
    assert not e.ban() and not e.lists.is_banned("203.0.113.5") and e.a.ledger == []


def test_llm_alone_never_bans(tmp_path):
    e = Env(tmp_path)
    assert not e.ban(reasons=["model p=0.20", "unusual header"])
    assert not e.ban(confidence=0.6)
    assert not e.ban(kind="benign")
    e.daemon_mode[0] = "monitor"
    assert not e.ban()
    assert e.a.ledger == []


def test_corroborated_ban_is_short_and_recorded(tmp_path):
    e = Env(tmp_path)
    assert e.ban()
    ban = e.lists.get_ban("203.0.113.5") if hasattr(e.lists, "get_ban") else None
    entry = e.a.ledger[-1]
    assert entry["kind"] == "ban" and entry["target"] == "203.0.113.5" and "PA-5001" in entry["reason"]
    assert entry["expires"] - e.now[0] == 3600 and e.lists.is_banned("203.0.113.5")
    assert ban is None or ban.added_by == "autonomy"
    assert not e.ban(ip="10.1.2.3")  # never_ban is refused by the list itself
    e.daemon_mode[0] = "selective"
    assert e.ban(ip="203.0.113.6", reasons=["model p=0.93"])


def test_hourly_cap(tmp_path):
    e = Env(tmp_path, max_actions_per_hour=3)
    assert [e.ban(ip=f"203.0.113.{i}") for i in range(1, 6)] == [True, True, True, False, False]
    assert len(e.alerts_of()) == 1 and "hourly action limit" in e.alerts_of()[0]["title"]
    e.now[0] += 3601
    assert e.ban(ip="203.0.113.9")


def test_through_the_llm_reviewer():
    reviewer, provider, lists, store = make_reviewer(MALICIOUS, auto_block=False)
    cfg = AutonomyConfig(level="assisted")
    a = AutonomyManager(lambda: cfg, None, runtime={}, save_runtime=lambda: None, lists=lists,
                        mode=lambda: "enforce")
    reviewer.autonomy = a
    from port_authority.engine.pipeline import Observation
    eid = store.add_event(ts=time.time(), sensor="nfqueue", src_ip="203.0.113.77", score=70, action="flagged",
                          reasons=[SIG])
    reviewer.submit(event_id=eid, obs=Observation(sensor="nfqueue", src_ip="203.0.113.77", dst_port=80), score=70,
                    reasons=[SIG], excerpt="GET /?x=${jndi:ldap://e/a} HTTP/1.1")
    eid2 = store.add_event(ts=time.time(), sensor="nfqueue", src_ip="203.0.113.78", score=60, action="flagged",
                           reasons=["odd"])
    reviewer.submit(event_id=eid2, obs=Observation(sensor="nfqueue", src_ip="203.0.113.78", dst_port=81), score=60,
                    reasons=["odd"], excerpt="GET /weird HTTP/1.1")
    drain(reviewer)
    assert lists.is_banned("203.0.113.77") and not lists.is_banned("203.0.113.78")
    assert store.get_event(eid)["action"].endswith("+llm-banned") and reviewer.stats["auto_banned"] == 1


# ---------------------------------------------------------------- undo and the breaker
def test_undo_and_breaker(tmp_path):
    e = Env(tmp_path, breaker_reverts=2)
    e.ban(ip="203.0.113.1")
    e.ban(ip="203.0.113.2")
    first, second = e.a.ledger[0]["id"], e.a.ledger[1]["id"]
    e.a.undo(first, by="alice")
    assert not e.lists.is_banned("203.0.113.1") and e.a.ledger[0]["state"] == "undone"
    assert e.a.level() == "assisted"
    e.lists.unban("203.0.113.2")          # reversed by hand: noticed on the next tick
    e.a.tick()
    assert e.a.ledger[1]["state"] == "reverted" and e.a.level() == "manual"
    assert e.runtime["autonomy_tripped"] and "stopped itself" in e.alerts_of()[-1]["title"]
    assert not e.ban(ip="203.0.113.3")    # tripped: nothing on its own
    assert e.a.undo(second)["state"] == "reverted"  # already reversed: unchanged
    e.a.resume(by="alice")
    assert e.a.level() == "assisted" and e.ban(ip="203.0.113.3")
    with pytest.raises(KeyError):
        e.a.undo("A999")


def test_expired_bans_do_not_count_as_reverts(tmp_path):
    e = Env(tmp_path, breaker_reverts=1)
    e.ban()
    e.now[0] += 3601
    e.lists.unban("203.0.113.5")  # what expiry does
    e.a.tick()
    assert e.a.ledger[0]["state"] == "expired" and e.a.level() == "assisted"


def test_off_switch_and_persistence(tmp_path):
    e = Env(tmp_path)
    e.a.off(by="bob")
    assert e.a.level() == "manual" and not e.ban()
    e.a.resume()
    e.ban()
    again = AutonomyManager(lambda: e.cfg, str(tmp_path), runtime={}, save_runtime=lambda: None)
    assert again.ledger[-1]["target"] == "203.0.113.5" and again._next == e.a._next


# ---------------------------------------------------------------- 2. shadow patches
def add_llm_patch(e, pattern=r"\$\{jndi:", trigger="get /?x=${jndi:ldap://e/a}"):
    return e.pm.add(pattern, [trigger], name="jndi lookup", source="llm")


def test_patch_shadow_then_promote(tmp_path):
    e = Env(tmp_path)
    p = add_llm_patch(e)
    assert p["status"] == "shadow" and e.a.ledger[-1]["kind"] == "patch_shadow"
    assert e.pm.score("get /?x=${jndi:ldap://e/b}", "", 80) == (0, [])  # counts, never scores
    assert e.pm.patches[p["id"]]["shadow_hits"] == 1
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "shadow"  # soak not over
    e.now[0] += 24 * 3600 + 1
    e.pm.patches[p["id"]]["shadow_since"] = e.now[0] - 24 * 3600 - 1
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "approved" and e.pm.patches[p["id"]]["approved_by"] == "autonomy"
    assert e.a.ledger[-1]["kind"] == "patch_promote" and e.pm.score("get /?x=${jndi:x}", "", 80)[0] == 90
    e.a.tick()
    assert [x["state"] for x in e.a.ledger] == ["done", "active"]
    e.a.undo(e.a.ledger[-1]["id"])
    assert e.pm.status_of(p["id"]) == "rejected"


def test_too_broad_or_failing_patches_wait_for_a_human(tmp_path):
    e = Env(tmp_path, patch_max_shadow_hits=2)
    p = add_llm_patch(e)
    for _ in range(3):
        e.pm.score("get /?x=${jndi:x}", "", 80)
    e.pm.patches[p["id"]]["shadow_since"] = e.now[0] - 25 * 3600
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "held" and "too broad" in e.pm.patches[p["id"]]["held_because"]
    assert "needs you" in e.alerts_of()[-1]["title"]
    q = add_llm_patch(e, pattern=r"admin\.php\?debug=", trigger="get /admin.php?debug=1")
    e.pm._benign_source = lambda: ["get /admin.php?debug=0"]  # real traffic seen during the soak
    e.pm.patches[q["id"]]["shadow_since"] = e.now[0] - 25 * 3600
    e.a.tick()
    assert e.pm.status_of(q["id"]) == "held" and "revalidation failed" in e.pm.patches[q["id"]]["held_because"]


def test_manual_level_leaves_patches_pending(tmp_path):
    e = Env(tmp_path, level="manual")
    assert add_llm_patch(e)["status"] == "pending"
    assert e.pm.add(r"evil\d+", ["get /evil1"], name="x", source="manual")["status"] == "pending"


def test_rejecting_a_promoted_patch_counts_as_a_revert(tmp_path):
    e = Env(tmp_path, breaker_reverts=1)
    p = add_llm_patch(e)
    e.pm.patches[p["id"]]["shadow_since"] = e.now[0] - 25 * 3600
    e.a.tick()
    e.pm.reject(p["id"], by="alice")
    e.a.tick()
    assert e.a.level() == "manual"


# ---------------------------------------------------------------- 3. retraining
def test_model_backup_and_restore(tmp_path):
    path = tmp_path / "model.json.gz"
    assert backup_model(str(path)) is None
    path.write_bytes(b"old")
    backup = backup_model(str(path))
    assert open(backup, "rb").read() == b"old"
    e = Env(tmp_path)
    assert e.a.allows_retrain()
    e.a.on_model_promoted({"previous_model": backup})
    e.a.undo(e.a.ledger[-1]["id"])
    assert e.restored == [backup]
    assert not Env(tmp_path, level="manual").a.allows_retrain()


# ---------------------------------------------------------------- 4/5. autonomous level
def test_selective_when_ready_but_never_enforce(tmp_path):
    e = Env(tmp_path, level="assisted", mode="monitor")
    e.ready = {"verdict": "ready", "why": "8 days, 40 would-be blocks, none false"}
    e.a.tick()
    assert e.daemon_mode[0] == "monitor"  # assisted does not change modes
    e.cfg.level = "autonomous"
    e.a.tick()
    assert e.daemon_mode[0] == "selective" and e.a.ledger[-1]["kind"] == "mode"
    e.a.tick()
    assert e.daemon_mode[0] == "selective"  # and never further
    e.a.undo(e.a.ledger[-1]["id"], by="alice")
    assert e.daemon_mode[0] == "monitor"
    assert e.a.allows_emergency() and not Env(tmp_path).a.allows_emergency()


def test_mode_changed_back_by_hand_trips_the_breaker(tmp_path):
    e = Env(tmp_path, level="autonomous", mode="monitor", breaker_reverts=1)
    e.ready = {"verdict": "ready", "why": "ok"}
    e.a.tick()
    e.daemon_mode[0] = "monitor"
    e.a.tick()
    assert e.a.level() == "manual" and e.daemon_mode[0] == "monitor"


# ---------------------------------------------------------------- through the daemon
@pytest.fixture
def daemon(tmp_path):
    from port_authority.daemon import Daemon
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[general]\nstate_dir = "{tmp_path / "state"}"\nmode = "enforce"\n[engine]\ncustom_rules_dir = ""\n'
                   '[autonomy]\nlevel = "autonomous"\n')
    d = Daemon(str(cfg), str(tmp_path / "secrets.toml"), socket_path=str(tmp_path / "pa.sock"), runner=FakeRunner(),
               require_root=False, enable_sensors=False, enable_network=False,
               group_lookup=lambda u, g: USERS.get(u, ("x", [])))
    d.setup()
    yield d
    d.shutdown()


def call(d, uid, cmd, **args):
    return d.dispatch(d.authorizer.identify(uid, uid), cmd, args)


def test_daemon_commands(daemon):
    a = daemon.autonomy
    assert daemon.reviewer.autonomy is a and daemon.governor.extra_emergency() is True
    assert a.consider_llm_ban("203.0.113.40", verdict(), [SIG], 80, None)
    st = call(daemon, 1001, "autonomy.status")["result"]
    assert st["level"] == "autonomous" and st["recent"][0]["target"] == "203.0.113.40"
    assert not call(daemon, 1001, "autonomy.undo", id=st["recent"][0]["id"])["ok"]  # viewers cannot
    assert call(daemon, 1000, "autonomy.undo", id=st["recent"][0]["id"])["result"]["state"] == "undone"
    assert not daemon.lists.is_banned("203.0.113.40")
    assert call(daemon, 1000, "autonomy.off")["result"]["level"] == "manual"
    assert daemon.governor.extra_emergency() is False
    from port_authority.cli_protect import render_autonomy, render_protect_status
    out = render_autonomy(call(daemon, 1001, "autonomy.status")["result"])
    assert "MANUAL" in out and "turned off" in out and "undo" in out
    assert any("autonomy" in line for line in render_protect_status(call(daemon, 1001, "status")["result"]["protect"]))
    assert call(daemon, 1000, "autonomy.resume")["result"]["level"] == "autonomous"
    # the mode switch goes through the real daemon path
    daemon.runtime["mode"] = "monitor"
    daemon._autonomy_set_mode("selective", "autonomy")
    assert daemon.mode() == "selective" and daemon.base_mode() == "selective"
    assert os.path.exists(os.path.join(daemon.cfg.general.state_dir, "autonomy.json"))


# ---------------------------------------------------------------- 6. full: selective -> enforce
def test_full_goes_monitor_selective_enforce(tmp_path):
    e = Env(tmp_path, level="full", mode="monitor")
    e.ready = {"verdict": "ready", "why": "ok"}
    e.a.tick()
    assert e.daemon_mode[0] == "selective"
    e.a.tick()
    assert e.daemon_mode[0] == "selective"          # enforce_after (7d) not over
    e.now[0] += 7 * 86400 + 1
    e.a.tick()
    assert e.daemon_mode[0] == "enforce" and e.runtime["autonomy_probation"]["until"] == e.now[0] + 48 * 3600
    assert [(x["target"], x["state"]) for x in e.a.ledger] == [("selective", "done"), ("enforce", "active")]
    assert "ENFORCE" in e.alerts_of()[-1]["title"]
    e.a.tick()
    assert e.a.level() == "full"                    # its own steps are not counted as reversals
    e.a.undo(e.a.ledger[-1]["id"])
    assert e.daemon_mode[0] == "selective"


def test_full_needs_ready_and_no_recent_reverts(tmp_path):
    e = Env(tmp_path, level="full", mode="selective", breaker_reverts=5)
    e.runtime["mode_since"] = e.now[0] - 30 * 86400
    e.ready = {"verdict": "not ready", "why": "3 false positives"}
    e.a.tick()
    assert e.daemon_mode[0] == "selective"
    e.ready = {"verdict": "ready", "why": "ok"}
    e.runtime["autonomy_reverts"] = [e.now[0] - 3600]
    e.a.tick()
    assert e.daemon_mode[0] == "selective"
    e.runtime["autonomy_reverts"] = []
    e.cfg.level = "autonomous"
    e.a.tick()
    assert e.daemon_mode[0] == "selective"          # only "full" goes to enforce
    e.cfg.level = "full"
    e.a.tick()
    assert e.daemon_mode[0] == "enforce"


def test_probation_rolls_back_on_a_false_positive(tmp_path):
    e = Env(tmp_path, level="full", mode="selective", breaker_reverts=2)
    e.runtime["mode_since"] = e.now[0] - 8 * 86400
    e.ready = {"verdict": "ready", "why": "ok"}
    e.a.tick()
    assert e.daemon_mode[0] == "enforce"
    e.now[0] += 3600
    flagged = e.store.add_event(ts=e.now[0], sensor="weblog", src_ip="198.51.100.4", score=95, action="flagged",
                                reasons=["x"])
    e.store.set_label(flagged, "fp")                # not blocked: no rollback
    e.a.tick()
    assert e.daemon_mode[0] == "enforce"
    blocked = e.store.add_event(ts=e.now[0], sensor="weblog", src_ip="198.51.100.5", score=95, action="banned",
                                reasons=["x"])
    e.store.set_label(blocked, "fp")
    e.a.tick()
    assert e.daemon_mode[0] == "selective" and e.a.ledger[-1]["state"] == "rolled back"
    assert "rolled ENFORCE back" in e.alerts_of()[-1]["title"] and "autonomy_probation" not in e.runtime
    assert len(e.runtime["autonomy_reverts"]) == 1
    e.now[0] += 8 * 86400
    e.a.tick()
    assert e.daemon_mode[0] == "selective"          # no second try on its own ...
    e.a.resume()
    e.a.tick()
    assert e.daemon_mode[0] == "enforce"            # ... until an admin re-arms it


def test_probation_ends(tmp_path):
    e = Env(tmp_path, level="full", mode="selective")
    e.runtime["mode_since"] = e.now[0] - 8 * 86400
    e.ready = {"verdict": "ready", "why": "ok"}
    e.a.tick()
    e.now[0] += 49 * 3600
    e.a.tick()
    assert "autonomy_probation" not in e.runtime and e.daemon_mode[0] == "enforce"
    assert AutonomyConfig(level="full").enforce_after == 7 * 86400
    with pytest.raises(ConfigError):
        AutonomyConfig(enforce_after="1h")


# ---------------------------------------------------------------- review fixes
def test_going_further_than_autonomy_is_not_a_reversal(tmp_path):
    e = Env(tmp_path, level="autonomous", mode="monitor", breaker_reverts=1)
    e.ready = {"verdict": "ready", "why": "ok"}
    e.a.tick()
    assert e.daemon_mode[0] == "selective"
    e.daemon_mode[0] = "enforce"          # the admin goes on to enforce: that is agreement
    e.a.tick()
    assert e.a.ledger[-1]["state"] == "done" and e.a.level() == "autonomous"
    assert not e.runtime.get("autonomy_reverts")


def test_emergency_enforce_is_in_the_ledger_and_undoable(tmp_path):
    e = Env(tmp_path, level="autonomous", mode="monitor", breaker_reverts=1)
    state = {"em": {"until": e.now[0] + 3600}}
    ended = []
    e.a.emergency = lambda: state["em"]
    e.a.end_emergency = lambda by: (ended.append(by), state.update(em=None))[0] is None
    e.a.on_emergency({"reason": "critical incident #7", "until": e.now[0] + 3600})
    entry = e.a.ledger[-1]
    assert entry["kind"] == "emergency" and entry["state"] == "active" and "incident #7" in entry["reason"]
    e.a.tick()
    assert entry["state"] == "active"
    e.a.undo(entry["id"], by="alice")
    assert ended == ["autonomy-undo"] and entry["state"] == "undone" and e.a.level() == "manual"   # breaker (1)
    e2 = Env(tmp_path / "b", level="autonomous", mode="monitor")
    e2.a.emergency = lambda: None
    e2.a.on_emergency({"reason": "x", "until": e2.now[0] + 60})
    e2.now[0] += 61
    e2.a.tick()
    assert e2.a.ledger[-1]["state"] == "expired" and not e2.runtime.get("autonomy_reverts")


def test_governor_tells_autonomy_only_when_autonomy_allowed_it(tmp_path):
    from port_authority.automode import ModeGovernor
    from port_authority.config import AutomodeConfig
    from port_authority.store import EventStore
    for by_config in (False, True):
        cfg = AutomodeConfig(emergency=by_config)
        runtime, told = {"mode": "monitor"}, []
        import types
        g = ModeGovernor(lambda: types.SimpleNamespace(automode=cfg), EventStore(":memory:"), runtime, lambda: None,
                         lambda: runtime["mode"], lambda: None, publish=lambda t, p: None)
        g.extra_emergency = lambda: True
        g.on_emergency = told.append
        g.on_incident("incident", {"id": 7, "severity": "critical", "key": "k", "chain": "a -> b"})
        assert g.emergency() is not None and (told == [] if by_config else len(told) == 1)
        assert g.end_emergency("alice") is True and g.emergency() is None and g.end_emergency() is False
