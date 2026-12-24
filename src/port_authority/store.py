"""SQLite event log and audit trail (``/var/lib/port-authority/events.db``)."""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
import urllib.parse
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .textsafe import redact_credentials

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    sensor TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    proto TEXT,
    score INTEGER NOT NULL,
    action TEXT NOT NULL,
    reasons TEXT NOT NULL,
    excerpt TEXT,
    sni TEXT,
    llm_verdict TEXT,
    llm_confidence REAL,
    llm_attack_type TEXT,
    llm_reasoning TEXT,
    llm_provider TEXT,
    direction TEXT DEFAULT 'in',
    process TEXT,
    ja4 TEXT,
    country TEXT,
    label TEXT,
    techniques TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    uid INTEGER,
    user TEXT,
    role TEXT,
    command TEXT NOT NULL,
    args TEXT,
    ok INTEGER NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL,
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    severity TEXT NOT NULL,
    stages TEXT NOT NULL,
    timeline TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
);
CREATE INDEX IF NOT EXISTS idx_incidents_key ON incidents(key);
"""

# Columns added after the first schema; ensured on open so older databases upgrade in place.
_MIGRATIONS = {"direction": "TEXT DEFAULT 'in'", "process": "TEXT", "ja4": "TEXT", "country": "TEXT", "label": "TEXT",
               "techniques": "TEXT"}

log = logging.getLogger(__name__)


def _json(raw: Any, default: Any) -> Any:
    """A stored JSON column; a row copied from a damaged file may hold anything."""
    try:
        value = json.loads(raw) if raw else default
    except (TypeError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


# Never store secrets in the audit log
_SENSITIVE_ARGS = {"key", "api_key", "secret", "password", "token", "value"}
# Inside nested arguments (the setup wizard's answers) a URL is a webhook address, which is a secret too.
_SENSITIVE_NESTED = _SENSITIVE_ARGS | {"url"}


def _redact(value: Any, keys: set = _SENSITIVE_ARGS) -> Any:
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if k in keys else _redact(v, _SENSITIVE_NESTED)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v, _SENSITIVE_NESTED) for v in value]
    return value


class StoreUnavailable(ValueError):
    """The event database cannot answer right now (a clean error for commands; never raised by writes)."""


_CORRUPT_WORDS = ("malformed", "not a database", "disk image", "corrupt")
_SALVAGE_LIMITS = (("audit", 20_000), ("incidents", 2_000), ("events", 100_000))
MAX_RECOVERIES_PER_HOUR = 3
MAX_RATE_SOURCES = 100_000
MAX_BACKLOG = 10_000  # writes held in memory while the database cannot take them


def _is_corruption(exc: BaseException) -> bool:
    return isinstance(exc, sqlite3.DatabaseError) and any(w in str(exc).lower() for w in _CORRUPT_WORDS)


def quick_check(path: str, rows: int = 3) -> List[str]:
    """SQLite's own structure check on a separate read-only connection (so the daemon's writes are not held
    up while it runs). Returns the problems found; an empty list means the file is sound."""
    try:
        con = sqlite3.connect(f"file:{urllib.parse.quote(path)}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error as exc:
        return [f"cannot open: {exc}"]
    try:
        found = [str(r[0]) for r in con.execute(f"PRAGMA quick_check({int(rows)})").fetchall()]
        return [] if found == ["ok"] else found or ["no answer from the check"]
    except sqlite3.Error as exc:
        return [str(exc)]
    finally:
        con.close()


class EventStore:
    """Writes never raise: an event, a label or an audit line that cannot be stored (damaged file, full disk)
    is counted and reported, and the detection or command that produced it carries on. A damaged database is
    replaced while running: the file is set aside, a new one takes over at the next id, and what can still be
    read from the old one is copied across in the background."""

    def __init__(self, path: str, per_source_limit_per_min: int = 30, bus=None,
                 clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.bus = bus
        self.clock = clock
        self._lock = threading.RLock()
        self.per_source_limit = per_source_limit_per_min
        self._recent: Dict[str, List[int]] = {}
        self.group: Callable[[str], str] = lambda ip: ip  # what counts as one source (ListManager.source_key)
        self._recent_new = 0
        self.suppressed = 0
        self.redact = True  # general.redact_events
        self.write_errors = 0
        self.read_errors = 0
        self.last_error: Optional[Dict[str, Any]] = None
        self.degraded: Optional[str] = None          # "memory": history is not being kept on disk
        self.salvaged: Dict[str, int] = {}
        self.last_check: Optional[Dict[str, Any]] = None
        self._recoveries: Deque[float] = deque(maxlen=20)
        self._generation = 0
        self._last_id = 0
        self._last_log = 0.0
        self._last_alert = 0.0
        self._backlog: Deque[Tuple[str, tuple]] = deque()
        self._last_flush_try = 0.0
        self.lost = 0       # writes that are gone for good
        self.flushed = 0    # writes that waited in memory and were stored later
        try:
            self._open(path)
        except (sqlite3.Error, OSError) as exc:
            if path == ":memory:" or not self._recover(exc):
                raise

    def _open(self, path: str) -> None:
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(SCHEMA)
        existing = {r["name"] for r in self._db.execute("PRAGMA table_info(events)").fetchall()}
        for column, decl in _MIGRATIONS.items():
            if column not in existing:
                self._db.execute(f"ALTER TABLE events ADD COLUMN {column} {decl}")
        row = self._db.execute("SELECT max(id) FROM events").fetchone()  # also reads a page of the table itself
        self._last_id = max(self._last_id, int(row[0] or 0))
        row = self._db.execute("SELECT max(id) FROM incidents").fetchone()
        self._last_incident = max(getattr(self, "_last_incident", 0), int(row[0] or 0))

    def close(self) -> None:
        with self._lock:
            self._generation += 1  # stops a salvage that is still copying
            if self._backlog and not self._flush_backlog(force=True):
                self.lost += len(self._backlog)
                log.error("event database: %d records that were waiting for the disk are lost at shutdown",
                          len(self._backlog))
                self._backlog.clear()
            self._db.close()

    # ------------------------------------------------------------------ guarded access
    def _note(self, exc: BaseException, write: bool) -> None:
        if write:
            self.write_errors += 1
        else:
            self.read_errors += 1
        now = self.clock()
        self.last_error = {"ts": now, "error": str(exc)[:200], "write": write}
        if now - self._last_log >= 60:
            self._last_log = now
            log.warning("event database: %s failed (%s); %d records are waiting in memory, %d are lost",
                        "a write" if write else "a read", exc, len(self._backlog), self.lost)
        if write and self.bus is not None and now - self._last_alert >= 3600:
            self._last_alert = now
            self.bus.publish("alert", {
                "kind": "storage", "ip": None, "score": 70,
                "title": "port.authority cannot write to its event database",
                "body": f"{exc}. Detection and blocking continue. Up to {MAX_BACKLOG} events, labels and audit lines "
                        f"wait in memory and are stored when this is fixed; beyond that the oldest are lost "
                        f"(check free disk space: df -h {os.path.dirname(self.path) or '.'})."})

    def _run(self, sql: str, params: Any = (), write: bool = False, many: bool = False, keep: bool = False) -> Any:
        """Execute one statement. Reads return the rows and raise StoreUnavailable when they cannot be had.
        Writes return the cursor, or None when the write could not be done now. With ``keep`` such a write
        waits in memory (in order, with the ones before it) and is done as soon as the database takes writes
        again: a disk that is full for ten minutes then costs no events, labels or audit lines."""
        with self._lock:
            if write and self._backlog and not self._flush_backlog():
                if keep:
                    self._hold(sql, params)
                else:
                    self.lost += 1
                return None
            for attempt in (1, 2):
                try:
                    cur = self._db.executemany(sql, params) if many else self._db.execute(sql, params)
                    return cur if write else cur.fetchall()
                except sqlite3.Error as exc:
                    if attempt == 1 and _is_corruption(exc) and self._recover(exc):
                        continue
                    self._note(exc, write)
                    if write:
                        if keep and isinstance(exc, sqlite3.OperationalError):
                            self._hold(sql, params)
                        else:
                            self.lost += 1
                        return None
                    raise StoreUnavailable(f"the event database cannot be read right now ({exc})") from None
        return None

    # ------------------------------------------------------------------ writes that wait for the disk
    def _hold(self, sql: str, params: Any) -> None:
        if len(self._backlog) >= MAX_BACKLOG:
            self._backlog.popleft()  # the oldest goes: recent history is worth more
            self.lost += 1
        self._backlog.append((sql, tuple(params)))

    def _flush_backlog(self, force: bool = False) -> bool:
        """Do the waiting writes, oldest first. True when none are left. Called with the lock held."""
        now = self.clock()
        if not force and now - self._last_flush_try < 1.0:
            return False  # one attempt a second, not one per event
        self._last_flush_try = now
        done = 0
        while self._backlog:
            sql, params = self._backlog[0]
            try:
                self._db.execute(sql, params)
            except sqlite3.OperationalError:
                break  # still full, read-only or failing: keep everything, in order
            except sqlite3.Error:
                self.lost += 1  # this one statement can never succeed (e.g. the id exists): do not block the rest
            self._backlog.popleft()
            done += 1
        if done:
            self.flushed += done
            if not self._backlog:
                log.warning("event database: writing works again; %d waiting records were stored", done)
        return not self._backlog

    def flush(self) -> int:
        """Try the waiting writes now (the daemon does this with its other retries, and at shutdown).
        Returns how many are still waiting."""
        with self._lock:
            if self._backlog:
                self._flush_backlog(force=True)
            return len(self._backlog)

    # ------------------------------------------------------------------ recovery
    def _recover(self, exc: BaseException) -> bool:
        """Put a working database in place of a damaged one. True when the caller can try again."""
        if self.path == ":memory:" or self.degraded == "memory":
            return False
        from .fsutil import DAMAGED_SUFFIX, set_aside
        with self._lock:
            now = self.clock()
            self._generation += 1
            try:
                self._db.close()
            except (AttributeError, sqlite3.Error):
                pass
            recent = [t for t in self._recoveries if t > now - 3600]
            self._recoveries.append(now)
            damaged = self.path + DAMAGED_SUFFIX
            if len(recent) < MAX_RECOVERIES_PER_HOUR:
                for suffix in ("-wal", "-shm"):
                    try:
                        os.replace(self.path + suffix, damaged + suffix)
                    except OSError:
                        pass
                set_aside(self.path, "event database", exc)
                try:
                    self._open(self.path)
                    self._continue_ids(damaged)
                    threading.Thread(target=self._salvage, args=(damaged, self._generation), daemon=True,
                                     name="pa-db-salvage").start()
                    return True
                except (sqlite3.Error, OSError) as again:
                    log.error("event database: a new file could not be started either (%s)", again)
            # The disk itself is failing, or this keeps happening: keep working from memory. Nothing of the
            # event history is written to disk until the daemon is restarted on a healthy disk.
            self.degraded = "memory"
            self._db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
            self._db.row_factory = sqlite3.Row
            self._db.executescript(SCHEMA)
            self._continue_ids(None)
            log.error("event database: unusable (%s); events are kept in memory only until the next restart", exc)
            if self.bus is not None:
                self.bus.publish("alert", {
                    "kind": "storage", "ip": None, "score": 85,
                    "title": "port.authority's event database is unusable; history is kept in memory only",
                    "body": f"{exc}. Detection and blocking continue. Check the disk under "
                            f"{os.path.dirname(self.path) or '.'} and restart port-authority."})
            return True

    def _continue_ids(self, damaged: Optional[str]) -> None:
        """New events get ids above the old ones, so labels, incidents and alerts keep pointing at the right
        event and salvaged rows keep their ids."""
        last = self._last_id
        if damaged:
            try:
                old = sqlite3.connect(f"file:{urllib.parse.quote(damaged)}?mode=ro", uri=True, timeout=2)
                try:
                    for sql in ("SELECT seq FROM sqlite_sequence WHERE name='events'", "SELECT max(id) FROM events"):
                        try:
                            row = old.execute(sql).fetchone()
                            last = max(last, int(row[0] or 0) if row else 0)
                        except (sqlite3.Error, TypeError, ValueError):
                            continue
                finally:
                    old.close()
            except sqlite3.Error:
                pass
        if last > 0:
            self._db.execute("INSERT INTO events (id, ts, sensor, src_ip, score, action, reasons) VALUES (?,0,'','',0,'','[]')",
                             (last,))
            self._db.execute("DELETE FROM events WHERE id = ?", (last,))  # AUTOINCREMENT remembers the highest id used
        self._last_id = last

    def _salvage(self, damaged: str, generation: int) -> None:
        """Copy what can still be read from the damaged file, newest first, in small batches."""
        counts: Dict[str, int] = {}
        try:
            old = sqlite3.connect(f"file:{urllib.parse.quote(damaged)}?mode=ro", uri=True, timeout=2)
        except sqlite3.Error:
            return
        try:
            for table, limit in _SALVAGE_LIMITS:
                copied = 0
                try:
                    have = [r[1] for r in old.execute(f"PRAGMA table_info({table})").fetchall()]
                    with self._lock:
                        want = [r[1] for r in self._db.execute(f"PRAGMA table_info({table})").fetchall()]
                    cols = [c for c in want if c in have]
                    if "id" not in cols:
                        continue
                    insert = (f"INSERT OR IGNORE INTO {table} ({','.join(cols)}) "  # noqa: S608 - our own column names
                              f"VALUES ({','.join('?' * len(cols))})")
                    cur = old.execute(f"SELECT {','.join(cols)} FROM {table} ORDER BY id DESC LIMIT ?", (limit,))  # noqa: S608
                    while True:
                        rows = cur.fetchmany(500)
                        if not rows:
                            break
                        with self._lock:
                            if self._generation != generation:
                                return
                            for row in rows:
                                try:
                                    copied += self._db.execute(insert, tuple(row)).rowcount
                                except sqlite3.Error:
                                    continue  # a row that came back as nonsense
                except sqlite3.Error:
                    pass  # the damaged part of this table was reached: keep what was copied
                finally:
                    counts[table] = copied
        finally:
            old.close()
            if self._generation == generation:
                self.salvaged = counts
                log.warning("event database: copied from the damaged file: %s", counts)

    def check(self) -> Dict[str, Any]:
        """SQLite's structure check on the file on disk; a damaged file is replaced as in _recover()."""
        started = self.clock()
        if self.path == ":memory:" or self.degraded:
            self.last_check = {"ts": started, "ok": self.degraded is None, "problems": [], "skipped": True}
            return self.last_check
        problems = quick_check(self.path)
        replaced = False
        busy = any(w in p.lower() for p in problems for w in ("locked", "busy", "cannot open"))
        if problems and not busy:  # anything else quick_check reports is damage to the file's structure
            replaced = self._recover(sqlite3.DatabaseError("database disk image is malformed: " + "; ".join(problems)[:160]))
        self.last_check = {"ts": started, "ok": not problems, "problems": problems[:5], "replaced": replaced,
                           "seconds": round(self.clock() - started, 2)}
        return self.last_check

    def status(self) -> Dict[str, Any]:
        return {"path": self.path, "degraded": self.degraded, "write_errors": self.write_errors,
                "read_errors": self.read_errors, "last_error": self.last_error, "waiting": len(self._backlog),
                "lost": self.lost, "stored_later": self.flushed,
                "recoveries": len(self._recoveries), "salvaged": self.salvaged, "last_check": self.last_check}

    def _rate_ok(self, src_ip: str, now: float) -> bool:
        """At most ``per_source_limit`` stored events per source and minute (the rest is counted, not stored).
        Kept small on purpose: an attacker chooses how many source addresses there are (IPv6, spoofed UDP).
        The table used to grow by one queue per address for ever, and once it was large its clean-up scanned
        all of it on every single event."""
        minute = int(now // 60)
        src_ip = self.group(src_ip)
        entry = self._recent.get(src_ip)
        if entry is None or entry[0] != minute:
            entry = self._recent[src_ip] = [minute, 0]
            self._recent_new += 1
            if self._recent_new >= 5000 or len(self._recent) > MAX_RATE_SOURCES:
                self._recent_new = 0
                self._recent = {ip: e for ip, e in self._recent.items() if e[0] >= minute - 1}
                if len(self._recent) > MAX_RATE_SOURCES:  # that many sources inside two minutes: start over
                    self._recent = {src_ip: entry}
        if entry[1] >= self.per_source_limit:
            return False
        entry[1] += 1
        return True

    def add_event(self, *, ts: float, sensor: str, src_ip: str, score: int, action: str, reasons: List[str],
                  src_port: int = 0, dst_ip: str = "", dst_port: int = 0, proto: str = "", excerpt: str = "",
                  sni: Optional[str] = None, direction: str = "in", process: Optional[str] = None,
                  ja4: Optional[str] = None, country: Optional[str] = None,
                  techniques: Optional[List[str]] = None) -> Optional[int]:
        if techniques is None:
            from .attack import tag
            techniques = tag(sensor, reasons)
        tech = ",".join(techniques)
        if self.redact and excerpt:
            # other people's credentials (cookies, bearer tokens, passwords) do not belong in the history, in
            # exports or in alerts; what looks like an attack is left readable (textsafe.redact_credentials)
            excerpt = redact_credentials(excerpt)
        rate_key = dst_ip if direction == "out" else src_ip
        with self._lock:
            if not self._rate_ok(rate_key, ts):
                self.suppressed += 1
                return None
            # The id is chosen here, not by the database: an event that has to wait in memory for the disk
            # already has the id that labels, LLM verdicts and alerts will refer to.
            event_id: Optional[int] = self._last_id + 1
            self._last_id += 1
            before = self.lost
            self._run(
                "INSERT INTO events (id, ts, sensor, src_ip, src_port, dst_ip, dst_port, proto, score, action, reasons,"
                " excerpt, sni, direction, process, ja4, country, techniques)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (event_id, ts, sensor, src_ip, src_port, dst_ip, dst_port, proto, score, action, json.dumps(reasons),
                 (excerpt or "")[:2000], sni, direction, process, ja4, country, tech), write=True, keep=True)
            if self.lost > before and not self._backlog:
                event_id = None  # neither stored nor waiting; it is still published below for alerts and exports
        if self.bus is not None:
            self.bus.publish("event", {
                "id": event_id, "ts": ts, "sensor": sensor, "src_ip": src_ip, "src_port": src_port, "dst_ip": dst_ip,
                "dst_port": dst_port, "proto": proto, "score": score, "action": action, "reasons": reasons,
                "excerpt": (excerpt or "")[:2000], "sni": sni, "direction": direction, "process": process, "ja4": ja4,
                "country": country, "techniques": techniques,
            })
        return event_id

    def set_label(self, event_id: int, label: Optional[str]) -> None:
        self._run("UPDATE events SET label=? WHERE id=?", (label, event_id), write=True, keep=True)

    def update_llm(self, event_id: int, verdict, banned: bool = False) -> None:
        if event_id is None:
            return
        self._run(
            "UPDATE events SET llm_verdict=?, llm_confidence=?, llm_attack_type=?, llm_reasoning=?,"
            " llm_provider=?, action=CASE WHEN ? THEN action || '+llm-banned' ELSE action END WHERE id=?",
            (verdict.verdict, verdict.confidence, verdict.attack_type, verdict.reasoning,
             f"{verdict.provider}/{verdict.model}" if verdict.provider else None, 1 if banned else 0, event_id),
            write=True, keep=True)

    @staticmethod
    def _row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        if "reasons" in d:
            d["reasons"] = _json(d["reasons"], [])
        if "args" in d and d["args"]:
            d["args"] = _json(d["args"], {})
        if "techniques" in d:
            d["techniques"] = [t for t in (d["techniques"] or "").split(",") if t]
        return d

    def list_events(self, limit: int = 50, min_score: int = 0, src_ip: Optional[str] = None,
                    since: Optional[float] = None, sensor: Optional[str] = None,
                    until: Optional[float] = None, contains: Optional[str] = None,
                    direction: Optional[str] = None, label: Optional[str] = None,
                    technique: Optional[str] = None) -> List[Dict[str, Any]]:
        q = "SELECT * FROM events WHERE score >= ?"
        params: List[Any] = [min_score]
        if technique:
            q += " AND (',' || techniques || ',') LIKE ?"
            params.append(f"%,{technique.upper().replace('%', '').replace(',', '')}%")
        if src_ip:
            q += " AND (src_ip = ? OR dst_ip = ?)"
            params += [src_ip, src_ip]
        if sensor:
            q += " AND sensor = ?"
            params.append(sensor)
        if until:
            q += " AND ts < ?"
            params.append(until)
        if contains:
            q += " AND (excerpt LIKE ? ESCAPE '\\' OR reasons LIKE ? ESCAPE '\\' OR process LIKE ? ESCAPE '\\')"
            like = "%" + contains.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")[:100] + "%"
            params += [like, like, like]
        if direction:
            q += " AND direction = ?"
            params.append(direction)
        if label:
            q += " AND label = ?"
            params.append(label)
        if since:
            q += " AND ts >= ?"
            params.append(since)
        q += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        return [self._row(r) for r in self._run(q, params)]

    def iter_all_events(self, min_score: int = 0) -> List[Dict[str, Any]]:
        """Every stored event with score >= min_score, oldest first, with no row cap.

        For offline use (replay) on a private in-memory store; the control API keeps using list_events,
        which is capped at 1000 rows."""
        return [self._row(r) for r in self._run("SELECT * FROM events WHERE score >= ? ORDER BY id", (min_score,))]

    def get_event(self, event_id: int) -> Optional[Dict[str, Any]]:
        rows = self._run("SELECT * FROM events WHERE id = ?", (event_id,))
        return self._row(rows[0]) if rows else None

    def add_audit(self, *, uid: Optional[int], user: str, role: Optional[str], command: str, args: dict,
                  ok: bool, detail: str = "") -> None:
        safe_args = _redact(args or {})
        self._run("INSERT INTO audit (ts, uid, user, role, command, args, ok, detail) VALUES (?,?,?,?,?,?,?,?)",
                  (time.time(), uid, user, role, command, json.dumps(safe_args, default=str), 1 if ok else 0,
                   detail[:500]), write=True, keep=True)
        if self.bus is not None:
            self.bus.publish("audit", {"ts": time.time(), "uid": uid, "user": user, "role": role, "command": command,
                                       "args": safe_args, "ok": ok, "detail": detail[:500]})

    def list_audit(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self._run("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 1000)),))
        return [self._row(r) for r in rows]

    def count_audit(self, since: float) -> int:
        return int(self._run("SELECT COUNT(*) FROM audit WHERE ts >= ?", (since,))[0][0])

    def purge(self, older_than_seconds: int) -> int:
        cutoff = time.time() - older_than_seconds
        cur = self._run("DELETE FROM events WHERE ts < ?", (cutoff,), write=True)
        self._run("DELETE FROM audit WHERE ts < ?", (cutoff - 90 * 86400,), write=True)  # keep audit 90d longer
        return cur.rowcount if cur is not None else 0

    def summary(self, window: int = 86400) -> Dict[str, Any]:
        since = time.time() - window
        try:
            row = self._run(
                "SELECT COUNT(*) AS events, SUM(CASE WHEN action LIKE 'dropped%' OR action LIKE '%banned%' THEN 1"
                " ELSE 0 END) AS blocked, SUM(CASE WHEN llm_verdict='malicious' THEN 1 ELSE 0 END) AS llm_malicious,"
                " COUNT(DISTINCT src_ip) AS sources FROM events WHERE ts >= ?", (since,))[0]
            top = self._run("SELECT src_ip, COUNT(*) AS n, MAX(score) AS max_score FROM events WHERE ts >= ?"
                            " GROUP BY src_ip ORDER BY n DESC LIMIT 5", (since,))
        except StoreUnavailable as exc:  # `status` must answer whatever the database does
            return {"events_24h": 0, "blocked_24h": 0, "llm_malicious_24h": 0, "sources_24h": 0, "top_sources": [],
                    "suppressed": self.suppressed, "unavailable": str(exc)}
        return {
            "events_24h": row["events"] or 0,
            "blocked_24h": row["blocked"] or 0,
            "llm_malicious_24h": row["llm_malicious"] or 0,
            "sources_24h": row["sources"] or 0,
            "top_sources": [dict(r) for r in top],
            "suppressed": self.suppressed,
        }

    def aggregates(self, since: float) -> Dict[str, Any]:
        """Counts used by the digest, metrics and dashboard."""
        try:
            by_sensor = {r[0]: r[1] for r in self._run(
                "SELECT sensor, COUNT(*) FROM events WHERE ts >= ? GROUP BY sensor", (since,))}
            by_action = {r[0]: r[1] for r in self._run(
                "SELECT action, COUNT(*) FROM events WHERE ts >= ? GROUP BY action", (since,))}
            llm = {r[0]: r[1] for r in self._run(
                "SELECT llm_verdict, COUNT(*) FROM events WHERE ts >= ? AND llm_verdict IS NOT NULL"
                " GROUP BY llm_verdict", (since,))}
            labels = {r[0]: r[1] for r in self._run(
                "SELECT label, COUNT(*) FROM events WHERE ts >= ? AND label IS NOT NULL GROUP BY label", (since,))}
            top_sources = [dict(r) for r in self._run(
                "SELECT src_ip, COUNT(*) AS n, MAX(score) AS max_score, MAX(country) AS country FROM events"
                " WHERE ts >= ? AND direction = 'in' GROUP BY src_ip ORDER BY n DESC LIMIT 10", (since,))]
            reasons = [r[0] for r in self._run("SELECT reasons FROM events WHERE ts >= ?", (since,))]
            hourly = [dict(r) for r in self._run(
                "SELECT CAST(ts / 3600 AS INTEGER) * 3600 AS hour, COUNT(*) AS n FROM events WHERE ts >= ?"
                " GROUP BY hour ORDER BY hour", (since,))]
        except StoreUnavailable:  # status, metrics and the dashboard must answer whatever the database does
            return {"by_sensor": {}, "by_action": {}, "llm": {}, "labels": {}, "top_sources": [], "top_rules": [],
                    "hourly": [], "total": 0}
        rules: Dict[str, int] = {}
        for raw in reasons:
            for reason in _json(raw, []):
                if isinstance(reason, str) and reason.startswith("rule "):
                    key = " ".join(reason.split()[1:]).rsplit(" (", 1)[0]
                    rules[key] = rules.get(key, 0) + 1
        top_rules = sorted(rules.items(), key=lambda kv: -kv[1])[:10]
        return {"by_sensor": by_sensor, "by_action": by_action, "llm": llm, "labels": labels,
                "top_sources": top_sources, "top_rules": [{"rule": k, "n": v} for k, v in top_rules],
                "hourly": hourly, "total": sum(by_sensor.values())}

    # ------------------------------------------------------------------ incidents
    def save_incident(self, inc: dict) -> int:
        row = (inc["key"], inc["first_ts"], inc["last_ts"], inc["severity"], json.dumps(inc["stages"]),
               json.dumps(inc["timeline"][-200:]), inc.get("status", "open"))
        if inc.get("id"):
            self._run("UPDATE incidents SET key=?, first_ts=?, last_ts=?, severity=?, stages=?, timeline=?,"
                      " status=? WHERE id=?", row + (inc["id"],), write=True, keep=True)
            return inc["id"]
        with self._lock:  # the id is chosen here for the same reason as an event's: the write may have to wait
            self._last_incident += 1
            new_id = self._last_incident
            self._run("INSERT INTO incidents (id, key, first_ts, last_ts, severity, stages, timeline, status)"
                      " VALUES (?,?,?,?,?,?,?,?)", (new_id,) + row, write=True, keep=True)
        return new_id

    def list_incidents(self, limit: int = 50, min_severity: str = "low", status: Optional[str] = None) -> List[dict]:
        order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        allowed = [k for k, v in order.items() if v >= order.get(min_severity, 0)]
        q = f"SELECT * FROM incidents WHERE severity IN ({','.join('?' * len(allowed))})"  # noqa: S608 - placeholders only
        params: List[Any] = list(allowed)
        if status:
            q += " AND status = ?"
            params.append(status)
        q += " ORDER BY last_ts DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        return [{**dict(r), "stages": _json(r["stages"], []), "timeline": _json(r["timeline"], [])}
                for r in self._run(q, params)]

    def get_incident(self, incident_id: int) -> Optional[dict]:
        rows = self._run("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        if not rows:
            return None
        r = rows[0]
        return {**dict(r), "stages": _json(r["stages"], []), "timeline": _json(r["timeline"], [])}


def would_block_rows(store: EventStore, since: float, limit: int = 100_000) -> List[tuple]:
    """(src_ip, reasons list, label) of events that monitor mode logged as "would-block" since ``since``."""
    try:
        rows = store._run("SELECT src_ip, reasons, label FROM events WHERE ts >= ? AND action = 'would-block' "
                          "ORDER BY id DESC LIMIT ?", (since, limit))
    except StoreUnavailable:
        return []
    out = []
    for r in rows:
        try:
            reasons = json.loads(r[1]) if r[1] else []
        except ValueError:
            reasons = []
        out.append((r[0], reasons, r[2]))
    return out


def technique_counts(store: EventStore, since: float) -> Dict[str, int]:
    """ATT&CK technique -> number of stored events since ``since``."""
    counts: Dict[str, int] = {}
    with store._lock:
        rows = store._db.execute("SELECT techniques FROM events WHERE ts >= ? AND techniques != ''",
                                 (since,)).fetchall()
    for r in rows:
        for t in (r[0] or "").split(","):
            if t:
                counts[t] = counts.get(t, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))
