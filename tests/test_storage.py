"""The event database and the disk under the state directory may fail while the daemon runs.
Detection, blocking and commands must carry on; what could not be written is counted, said, and (for state)
written as soon as the disk allows it. docs/resilience.md describes the behaviour tested here."""

import errno
import json
import os
import sqlite3
import time

import pytest

from port_authority import fsutil, repair
from port_authority.bus import EventBus
from port_authority.cli import _render_status as render_status
from port_authority.cli import main as cli_main
from port_authority.fsutil import atomic_write_json, retry_pending, save_problems
from port_authority.store import MAX_RECOVERIES_PER_HOUR, EventStore, StoreUnavailable, quick_check

from . import test_automode
from .test_automode import call

daemon = test_automode.daemon
pytestmark = pytest.mark.damaged_state


def _add(store, i, **kw):
    return store.add_event(ts=1000.0 + i, sensor="weblog", src_ip=f"203.0.113.{i % 250}", proto="tcp", score=90,
                           action="flagged", reasons=["rule PA-1001 x (90)"], excerpt=f"GET /{i}", **kw)


def _salvage_done():
    import threading
    for t in threading.enumerate():
        if t.name == "pa-db-salvage":
            t.join(15)


class _Failing:
    """Stands in for the SQLite connection: every statement fails the way a full disk makes it fail."""

    def __init__(self, real, message="database or disk is full", kind=sqlite3.OperationalError, times=10 ** 9):
        self.real, self.message, self.kind, self.times = real, message, kind, times

    def _maybe(self):
        if self.times > 0:
            self.times -= 1
            raise self.kind(self.message)

    def execute(self, *a):
        self._maybe()
        return self.real.execute(*a)

    def executemany(self, *a):
        self._maybe()
        return self.real.executemany(*a)

    def close(self):
        self.real.close()


# ----------------------------------------------------------------------------- event database
def test_writes_wait_in_memory_while_the_disk_is_full_and_land_afterwards(tmp_path):
    now = [1_000_000.0]
    bus, seen, alerts = EventBus(), [], []
    bus.subscribe("event", lambda t, ev: seen.append(ev))
    bus.subscribe("alert", lambda t, a: alerts.append(a))
    store = EventStore(str(tmp_path / "events.db"), per_source_limit_per_min=1000, bus=bus, clock=lambda: now[0])
    assert _add(store, 1) == 1
    real, store._db = store._db, _Failing(store._db)
    assert _add(store, 2) == 2                                     # not on disk, not raised, and it has its id
    assert _add(store, 3) == 3
    assert [e["id"] for e in seen] == [1, 2, 3]                    # published: alerts and exports see them now
    store.set_label(2, "fp")                                       # a label for an event that is still waiting
    store.add_audit(uid=0, user="root", role="admin", command="mode.set", args={}, ok=True)
    inc = {"key": "k", "first_ts": 1, "last_ts": 2, "severity": "low", "stages": [], "timeline": []}
    assert store.save_incident(inc) == 1                           # an incident gets its id the same way
    assert store.purge(10) == 0                                    # clean-up does not wait: it runs again later
    st = store.status()
    assert st["waiting"] == 5 and st["lost"] == 2 and st["last_error"]["error"] == "database or disk is full"
    assert [a["kind"] for a in alerts] == ["storage"]              # one alert, not one per event
    with pytest.raises(StoreUnavailable, match="cannot be read right now"):
        store.list_events()
    assert store.summary()["events_24h"] == 0 and "unavailable" in store.summary()   # status keeps answering
    assert store.aggregates(0)["total"] == 0
    store._db = real                                               # space is back: no restart needed
    now[0] += 5
    assert _add(store, 4) == 4                                     # the next write first stores what waited, in order
    assert store.status()["waiting"] == 0 and store.status()["stored_later"] == 5
    assert store.get_incident(1)["key"] == "k"
    events = {e["id"]: e for e in store.list_events()}
    assert sorted(events) == [1, 2, 3, 4] and events[2]["label"] == "fp" and events[3]["excerpt"] == "GET /3"
    assert store.list_audit()[0]["command"] == "mode.set"
    store.close()


def test_the_backlog_is_bounded_and_the_oldest_go_first(tmp_path, monkeypatch):
    from port_authority import store as store_mod
    monkeypatch.setattr(store_mod, "MAX_BACKLOG", 50)
    now = [1000.0]
    store = EventStore(str(tmp_path / "events.db"), per_source_limit_per_min=10 ** 6, clock=lambda: now[0])
    real, store._db = store._db, _Failing(store._db)
    ids = [_add(store, i) for i in range(1, 201)]
    assert ids == list(range(1, 201))
    assert store.status()["waiting"] == 50 and store.status()["lost"] == 150
    assert store.flush() == 50                                     # still failing: nothing is thrown away
    store._db = real
    assert store.flush() == 0
    assert [e["id"] for e in store.list_events(limit=1000)] == list(range(200, 150, -1))   # the newest 50 survived
    assert _add(store, 201) == 201
    # at shutdown what still waits is tried once more
    store._db = _Failing(store._db)
    _add(store, 202)
    store._db = store._db.real
    store.close()
    again = EventStore(str(tmp_path / "events.db"))
    assert again.get_event(202) is not None and _add(again, 203) == 203
    again.close()


def test_damage_noticed_while_running_is_repaired_without_a_restart(tmp_path):
    path = str(tmp_path / "events.db")
    store = EventStore(path, per_source_limit_per_min=10 ** 6)
    for i in range(1, 301):
        _add(store, i)
    store.set_label(7, "fp")
    store.add_audit(uid=0, user="root", role="admin", command="allow.add", args={"network": "192.0.2.1"}, ok=True)
    store._db = _Failing(store._db, "database disk image is malformed", sqlite3.DatabaseError, times=1)
    new_id = _add(store, 301)                                      # the write that hits the damage still lands
    assert new_id == 301                                           # ids go on where they were
    assert os.path.exists(path + ".damaged") and quick_check(path) == []
    deadline = time.time() + 10
    while not store.salvaged and time.time() < deadline:
        time.sleep(0.05)
    assert store.salvaged == {"audit": 1, "incidents": 0, "events": 300}     # the old file was readable: all copied
    assert store.get_event(7)["label"] == "fp" and store.get_event(301)["excerpt"] == "GET /301"
    assert len(store.list_events(limit=1000)) == 301 and store.list_audit()[0]["command"] == "allow.add"
    assert [p["what"] for p in fsutil.state_problems()] == ["event database"]
    assert store.status()["recoveries"] == 1 and store.degraded is None
    store.close()


def test_scheduled_check_finds_real_damage_on_disk_and_salvages_what_it_can(tmp_path):
    path = str(tmp_path / "events.db")
    store = EventStore(path, per_source_limit_per_min=10 ** 6)
    for i in range(1, 4001):
        _add(store, i)
    assert store.check()["ok"] is True
    store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    size = os.path.getsize(path)
    with open(path, "r+b") as fh:                                  # what a failing disk does: a stretch of nonsense
        fh.seek(size // 2)
        fh.write(os.urandom(16384))
    assert quick_check(path) != []
    res = store.check()
    assert res["ok"] is False and res["replaced"] is True and res["problems"]
    assert _add(store, 5000) == 4001                               # usable at once, ids continue
    deadline = time.time() + 15
    while not store.salvaged and time.time() < deadline:
        time.sleep(0.05)
    assert 0 < store.salvaged["events"] <= 4000                    # the readable part came across
    assert len(store.list_events(limit=1000)) >= 1 and quick_check(path) == []
    assert store.check()["ok"] is True
    store.close()


def test_a_disk_that_keeps_corrupting_ends_in_memory_mode_not_in_a_loop(tmp_path):
    now = [1000.0]
    bus, alerts = EventBus(), []
    bus.subscribe("alert", lambda t, a: alerts.append(a))
    store = EventStore(str(tmp_path / "events.db"), per_source_limit_per_min=10 ** 6, bus=bus, clock=lambda: now[0])
    for n in range(MAX_RECOVERIES_PER_HOUR):
        store._db = _Failing(store._db, "database disk image is malformed", sqlite3.DatabaseError, times=1)
        assert _add(store, n) is not None and store.degraded is None
        _salvage_done()
        now[0] += 60
    store._db = _Failing(store._db, "database disk image is malformed", sqlite3.DatabaseError, times=1)
    assert _add(store, 99) is not None                             # still works ...
    assert store.degraded == "memory"                              # ... from memory, and says so
    assert "history is kept in memory only" in alerts[-1]["title"]
    assert store.check().get("skipped") and len(store.list_events()) >= 1
    store.close()


def test_rows_copied_from_a_damaged_file_cannot_break_reads(tmp_path):
    store = EventStore(str(tmp_path / "events.db"))
    _add(store, 1)
    store._db.execute("UPDATE events SET reasons = '{not json', techniques = NULL WHERE id = 1")
    store._db.execute("INSERT INTO incidents (key, first_ts, last_ts, severity, stages, timeline) VALUES ('k',1,2,'low','x','7')")
    assert store.list_events()[0]["reasons"] == [] and store.aggregates(0)["total"] == 1
    assert store.list_incidents()[0]["stages"] == [] and store.list_incidents()[0]["timeline"] == []
    store.close()


# ----------------------------------------------------------------------------- state saves on a full disk
@pytest.fixture
def full_disk(monkeypatch):
    """Every flush-to-disk fails with "No space left on device" while state["full"] is true."""
    state = {"full": True}
    real = os.fsync

    def fsync(fd):
        if state["full"]:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return real(fd)
    monkeypatch.setattr(fsutil.os, "fsync", fsync)
    return state


def test_failed_state_save_is_remembered_and_written_when_the_disk_allows(tmp_path, full_disk):
    path = str(tmp_path / "lists.json")
    full_disk["full"] = False
    assert atomic_write_json(path, {"v": 1}, what="lists") is True
    full_disk["full"] = True
    assert atomic_write_json(path, {"v": 2}, what="lists") is False          # no exception
    assert atomic_write_json(path, {"v": 3}, what="lists") is False
    assert json.load(open(path)) == {"v": 1}                                 # the old file is whole
    assert os.listdir(tmp_path) == ["lists.json"]                            # no litter
    (prob,) = save_problems()
    assert prob["what"] == "lists" and prob["error"] == "No space left on device" and prob["failures"] == 2
    assert retry_pending() == 1 and json.load(open(path)) == {"v": 1}        # still full
    full_disk["full"] = False
    assert retry_pending() == 0 and json.load(open(path)) == {"v": 3}        # the newest version, not {"v": 2}
    assert save_problems() == []
    with pytest.raises(OSError):                                             # without `what` the caller decides
        full_disk["full"] = True
        atomic_write_json(path, {"v": 4})


def test_daemon_keeps_working_on_a_full_disk_and_saves_afterwards(daemon, full_disk, monkeypatch):
    state = daemon.cfg.general.state_dir
    r = call(daemon, 0, "allow.add", network="192.0.2.50")
    assert r["ok"] and "not written to disk (No space left on device)" in r["warning"]
    assert call(daemon, 0, "mode.set", mode="selective")["ok"] and daemon.mode() == "selective"
    assert call(daemon, 0, "ban.add", ip="203.0.113.77")["ok"] and daemon.lists.is_banned("203.0.113.77")
    r = call(daemon, 0, "llm.set_key", provider="anthropic", key="sk-ant-" + "x" * 40)
    assert not r["ok"] and "internal error" not in r["error"]                # a key that is not stored says so
    now = time.time()
    for step in (10, 20, 30):                                                # the main loop's jobs: none may raise
        daemon._housekeeping(now + step)
    st = call(daemon, 0, "status")["result"]
    assert {"allow/deny/ban lists", "runtime settings (mode)"} <= {p["what"] for p in st["save_problems"]}
    text = render_status(st)
    assert "!! DISK     not saved (No space left on device): allow/deny/ban lists" in text
    assert not os.path.exists(os.path.join(state, "runtime.json")) or \
        json.load(open(os.path.join(state, "runtime.json"))).get("mode") != "selective"
    full_disk["full"] = False
    daemon._housekeeping(now + 60)                                           # "retry saves" runs
    assert call(daemon, 0, "status")["result"]["save_problems"] == []
    assert json.load(open(os.path.join(state, "runtime.json")))["mode"] == "selective"
    assert "192.0.2.50/32" in {e["network"] for e in json.load(open(os.path.join(state, "lists.json")))["allow"]}
    r = call(daemon, 0, "allow.add", network="192.0.2.51")
    assert r["ok"] and "warning" not in r
    daemon.shutdown()
    again = daemon.remake()
    try:
        assert again.mode() == "selective" and again.lists.is_banned("203.0.113.77")
    finally:
        again.shutdown()


def test_one_failing_job_does_not_stop_the_others_or_the_loop(daemon, monkeypatch):
    ran = []
    monkeypatch.setattr(daemon, "tick", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(daemon, "_retry_saves", lambda: ran.append("retry"))
    monkeypatch.setattr(daemon, "_purge_events", lambda: ran.append("purge"))
    daemon._housekeeping(time.time())                                        # does not raise
    assert ran == ["retry", "purge"]
    daemon._housekeeping(time.time() + 6)                                    # the failing job is tried again later
    assert ran == ["retry", "purge"]


def test_low_disk_space_is_alerted_once_and_shown(daemon, monkeypatch):
    import shutil
    from collections import namedtuple
    usage = namedtuple("usage", "total used free")
    alerts = []
    daemon.bus.subscribe("alert", lambda t, a: alerts.append(a))
    monkeypatch.setattr(shutil, "disk_usage", lambda p: usage(10 * 2 ** 30, 10 * 2 ** 30 - 40 * 2 ** 20, 40 * 2 ** 20))
    daemon._check_disk()
    daemon._check_disk()
    assert [a["kind"] for a in alerts] == ["storage"] and "only 40 MB free" in alerts[0]["title"]
    st = call(daemon, 0, "status")["result"]
    assert st["disk"]["low"] is True and "!! DISK     only 40 MB free" in render_status(st)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: usage(10 * 2 ** 30, 2 ** 30, 9 * 2 ** 30))
    daemon._check_disk()
    assert call(daemon, 0, "status")["result"]["disk"]["low"] is False


def test_store_check_command_and_status_lines(daemon):
    res = call(daemon, 0, "store.check")
    assert res["ok"] and res["result"]["ok"] is True and res["result"]["status"]["degraded"] is None
    assert not call(daemon, 1001, "store.check")["ok"]                       # viewers cannot
    daemon.store._db = _Failing(daemon.store._db, times=1)
    daemon.store.set_label(1, "fp")
    assert "!! STORAGE  the event database refused a write" in render_status(call(daemon, 0, "status")["result"])


# ----------------------------------------------------------------------------- doctor --repair
def _state(tmp_path):
    d = tmp_path / "state"
    d.mkdir()
    atomic_write_json(str(d / "lists.json"), {"allow": [{"network": "192.0.2.1/32"}], "deny": [], "bans": []}, backup=True)
    atomic_write_json(str(d / "lists.json"), {"allow": [{"network": "192.0.2.1/32"}, {"network": "192.0.2.2/32"}],
                                              "deny": [], "bans": []}, backup=True)
    return d


def test_repair_scan_restore_and_clean(tmp_path):
    d = _state(tmp_path)
    rows = repair.scan(str(d))
    assert [r["name"] for r in rows] == ["lists.json"] and rows[0]["suggestion"] == ""
    assert "No state file" in repair.render(rows, str(d))
    # what the daemon leaves after finding lists.json damaged with no usable backup
    os.replace(d / "lists.json", d / "lists.json.damaged")
    (d / "lists.json.damaged").write_bytes(b'{"allow": [')
    (d / "runtime.json.damaged").write_text('{"mode": "enforce"}')        # readable after all (a shape check was too strict)
    rows = {r["name"]: r for r in repair.scan(str(d))}
    assert rows["lists.json"]["damaged"]["readable"] is False and rows["lists.json"]["bak"]["readable"] is True
    assert rows["lists.json"]["suggestion"] == "--restore lists.json"
    assert rows["runtime.json"]["suggestion"] == "--restore runtime.json --from damaged"
    text = repair.render(list(rows.values()), str(d))
    assert "set aside  BAD not readable" in text and "-> port-authority doctor --repair --restore lists.json" in text

    with pytest.raises(repair.RepairError, match="stop the daemon first"):
        repair.restore(str(d), "lists.json", daemon_running=True)
    with pytest.raises(repair.RepairError, match="it is not put in place"):
        repair.restore(str(d), "lists.json", "damaged")
    for bad in ("../lists.json", "lists.json.bak", ".hidden", "sub/lists.json"):
        with pytest.raises(repair.RepairError):
            repair.restore(str(d), bad)
    res = repair.restore(str(d), "lists.json", now=0)
    assert json.load(open(d / "lists.json"))["allow"] == [{"network": "192.0.2.1/32"}] and res["previous_kept_as"] is None
    (d / "runtime.json").write_text('{"mode": "monitor"}')
    res = repair.restore(str(d), "runtime.json", "damaged", now=0)
    assert json.load(open(d / "runtime.json")) == {"mode": "enforce"}
    assert json.load(open(res["previous_kept_as"])) == {"mode": "monitor"}  # a restore can be undone
    removed = repair.clean(str(d))
    assert sorted(removed) == sorted(["lists.json.damaged", "runtime.json.damaged", os.path.basename(res["previous_kept_as"])])
    assert sorted(os.listdir(d)) == ["lists.json", "lists.json.bak", "runtime.json"]   # the .bak safety net stays


def test_repair_knows_a_sound_database_from_a_damaged_one(tmp_path):
    d = tmp_path / "state"
    d.mkdir()
    store = EventStore(str(d / "events.db.damaged"))
    _add(store, 1)
    store.close()
    for suffix in ("-wal", "-shm"):
        if os.path.exists(str(d / "events.db.damaged") + suffix):
            os.unlink(str(d / "events.db.damaged") + suffix)
    (row,) = repair.scan(str(d))
    assert row["damaged"]["readable"] and row["damaged"]["what"] == "sound database, 1 events"
    repair.restore(str(d), "events.db", "damaged")
    again = EventStore(str(d / "events.db"))
    assert len(again.list_events()) == 1
    again.close()
    (d / "events.db.damaged").write_bytes(b"\x00garbage" * 400)
    assert repair.inspect_file(str(d / "events.db.damaged"))[0] is False


def test_doctor_repair_and_check_db_from_the_command_line(tmp_path, capsys):
    d = _state(tmp_path)
    (d / "lists.json.damaged").write_bytes(b"")
    cfg = tmp_path / "c.toml"
    cfg.write_text(f'[general]\nstate_dir = "{d}"\n')
    base = ["--config", str(cfg), "--socket", str(tmp_path / "none.sock")]
    assert cli_main(["doctor", "--repair", *base]) == 0
    out = capsys.readouterr().out
    assert "lists.json" in out and "set aside  BAD empty" in out
    os.unlink(d / "lists.json")
    assert cli_main(["doctor", "--repair", "--restore", "lists.json", *base]) == 0
    assert "restored" in capsys.readouterr().out and os.path.exists(d / "lists.json")
    assert cli_main(["doctor", "--repair", "--restore", "nothing.json", *base]) == 1
    assert "there is no nothing.json.bak" in capsys.readouterr().err
    assert cli_main(["doctor", "--repair", "--clean", *base]) == 0
    assert "deleted: lists.json.damaged" in capsys.readouterr().out
    assert cli_main(["doctor", "--check-db", *base]) == 0                    # no database yet
    store = EventStore(str(d / "events.db"))
    _add(store, 1)
    store.close()
    assert cli_main(["doctor", "--check-db", *base]) == 0
    assert "sound" in capsys.readouterr().out
    with open(d / "events.db", "r+b") as fh:
        fh.seek(100)
        fh.write(os.urandom(3000))
    assert cli_main(["doctor", "--check-db", *base]) == 1
    assert "DAMAGED" in capsys.readouterr().out


def test_housekeeping_keeps_running_when_the_clock_is_set_back(daemon, monkeypatch):
    """A hardware clock that was a day ahead and is then corrected: the jobs must not wait a day."""
    ran = []
    monkeypatch.setattr(daemon, "tick", lambda: ran.append("sweep"))
    now = time.time()
    daemon._housekeeping(now + 86400)
    assert ran == ["sweep"]
    daemon._housekeeping(now)                                                # the clock went back a day
    assert ran == ["sweep", "sweep"]
    daemon._housekeeping(now + 1)                                            # and the usual interval applies again
    assert ran == ["sweep", "sweep"]


def test_the_daemon_counts_per_source_everywhere(daemon):
    """Every per-source counter uses the list manager's idea of a source (for IPv6 the banned prefix)."""
    key = daemon.lists.source_key
    assert daemon.lists.ipv6_ban_prefix == 64 and key("2001:db8:1:1::5") == "2001:db8:1:1::/64"
    assert daemon.store.group == key and daemon.pipeline.behavior.group == key and daemon.llm_budget.group == key


def test_read_only_accounts_get_a_share_of_the_daemon_not_all_of_it(daemon, monkeypatch):
    """A viewer's commands run in the process that judges packets: each uid may use so many seconds a minute
    and so many commands at once. Admins are not limited, and other viewers are not affected."""
    import threading
    from port_authority.auth import ROLE_ADMIN, ROLE_VIEWER, Identity
    viewer = Identity(uid=1001, user="vera", role=ROLE_VIEWER, is_root=False)
    other = Identity(uid=1002, user="otto", role=ROLE_VIEWER, is_root=False)
    admin = Identity(uid=1000, user="alice", role=ROLE_ADMIN, is_root=False)
    monkeypatch.setattr(daemon.authorizer, "check", lambda ident, cmd, role: None)
    daemon.cfg.general.viewer_seconds_per_minute = 2
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])

    def slow(args, ident):
        clock[0] += 1.5
        return "done"

    daemon.commands["test.slow"] = (ROLE_VIEWER, slow)
    assert daemon.dispatch(viewer, "test.slow", {})["ok"]
    assert daemon.dispatch(viewer, "test.slow", {})["ok"]                    # 3.0s used: over the 2s share now
    busy = daemon.dispatch(viewer, "test.slow", {})
    assert not busy["ok"] and "busy" in busy["error"] and "try again in" in busy["error"]
    assert not daemon.dispatch(viewer, "status", {})["ok"]                   # every command of that account waits
    assert daemon.dispatch(other, "test.slow", {})["ok"]                     # another account has its own share
    assert daemon.dispatch(admin, "test.slow", {})["ok"] and daemon.dispatch(admin, "test.slow", {})["ok"] \
        and daemon.dispatch(admin, "test.slow", {})["ok"]                    # admins are not limited
    clock[0] += 61
    assert daemon.dispatch(viewer, "test.slow", {})["ok"]                    # a minute later the share is back

    # at most viewer_parallel commands of one account at a time
    monkeypatch.undo()
    monkeypatch.setattr(daemon.authorizer, "check", lambda ident, cmd, role: None)
    daemon.cfg.general.viewer_seconds_per_minute, daemon.cfg.general.viewer_parallel = 0, 2
    gate, inside = threading.Event(), threading.Semaphore(0)

    def blocked(args, ident):
        inside.release()
        gate.wait(10)
        return "done"

    daemon.commands["test.blocked"] = (ROLE_VIEWER, blocked)
    results = []
    threads = [threading.Thread(target=lambda: results.append(daemon.dispatch(viewer, "test.blocked", {}))) for _ in range(2)]
    for t in threads:
        t.start()
    assert inside.acquire(timeout=5) and inside.acquire(timeout=5)
    third = daemon.dispatch(viewer, "test.blocked", {})
    assert not third["ok"] and "already has 2 commands running" in third["error"]
    gate.set()
    for t in threads:
        t.join(5)
    assert [r["ok"] for r in results] == [True, True] and daemon.dispatch(viewer, "status", {})["ok"]

    def broken(args, ident):
        raise RuntimeError("boom")

    daemon.commands["test.broken"] = (ROLE_VIEWER, broken)                    # a failing command gives its slot back
    for _ in range(5):
        assert daemon.dispatch(viewer, "test.broken", {})["error"].startswith("internal error")
    assert daemon.dispatch(viewer, "status", {})["ok"]
