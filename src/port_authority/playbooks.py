"""Response playbooks: when X happens, do Y, optionally after a human approves.

A playbook matches events or alerts (``on = ["event", "alert:incident"]``), filtered by minimum
score, sensor and a text the reasons/title must contain, then runs its actions:

``ban_ip``      ban the attacker's address for ``ban_ttl``
``kill``        SIGKILL the offending local process (runtime/outbound/deception events)
``suspend``     SIGSTOP it, which keeps it in memory for analysis (resume with ``kill -CONT``)
``snapshot``    save a forensic snapshot: process details, open files, sockets, the process tree
                and recent events, in a root-only directory
``run_script``  run an admin-installed script (absolute path, root-owned, not group/world-writable)
                with the event as JSON on stdin and ``PA_*`` environment variables. No shell.
``notify``      send a ``playbook`` alert through the configured channels

Destructive actions need approval by default (``approval = "required"``): the run waits in a
pending list (``port-authority playbook pending``) until an admin approves or denies it, and
expires after ``pending_ttl``. Every run, approval and denial is audited. Safety rails: never PID
1 or the daemon itself, never processes named in ``protect_processes``, and before signalling,
``/proc/<pid>/comm`` must still match, so a recycled PID is never hit.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import signal
import stat
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional

from .config import PlaybookRule, PlaybooksConfig
from .fsutil import atomic_write_json, load_state, need, need_all

log = logging.getLogger(__name__)

_PROC = re.compile(r"(?P<comm>[^\s\[\]]{1,64})\[(?P<pid>\d{1,10})\]")


def parse_process(text: Optional[str]) -> Optional[tuple]:
    """('comm', pid) from strings like 'curl[1234]' (the format runtime/outbound events use)."""
    if not text:
        return None
    m = _PROC.search(text)
    return (m.group("comm"), int(m.group("pid"))) if m else None


def _comm(pid: int) -> Optional[str]:
    try:
        with open(f"/proc/{pid}/comm") as fh:
            return fh.read().strip()
    except OSError:
        return None


class PlaybookRunner:
    def __init__(self, cfg_getter: Callable[[], PlaybooksConfig], *, lists=None, bus=None, store=None,
                 state_dir: Optional[str] = None, killer: Callable[[int, int], None] = os.kill) -> None:
        self._cfg = cfg_getter
        self.lists = lists
        self.bus = bus
        self.store = store
        self.killer = killer
        self.path = os.path.join(state_dir, "playbook_pending.json") if state_dir else None
        self.pending: Dict[str, dict] = {}
        self.history: List[dict] = []
        self._last_run: Dict[tuple, float] = {}
        self._lock = threading.Lock()
        self._load()
        if bus is not None:
            bus.subscribe("event", lambda t, p: self.on("event", p))
            bus.subscribe("alert", lambda t, p: self.on(f"alert:{p.get('kind', '')}", p))

    @property
    def cfg(self) -> PlaybooksConfig:
        return self._cfg()

    def _load(self) -> None:
        def parse(data: dict) -> dict:
            for item in need_all(data, dict, "pending action").values():
                need(item["ts"], (int, float), "ts")
                need(item["actions"], list, "actions")
            return data
        self.pending = load_state(self.path, "pending playbook approvals", parse) or {}

    def _save(self) -> None:
        if self.path:
            atomic_write_json(self.path, self.pending, what="pending playbook approvals")

    # ------------------------------------------------------------------ matching
    @staticmethod
    def _text(payload: dict) -> str:
        return " ".join([*(payload.get("reasons") or []), payload.get("title") or "", payload.get("body") or ""])

    def matches(self, rule: PlaybookRule, source: str, payload: dict) -> bool:
        if source not in rule.on:
            return False
        if int(payload.get("score") or 0) < rule.min_score:
            return False
        if rule.sensors and payload.get("sensor") not in rule.sensors:
            return False
        if rule.contains and rule.contains.lower() not in self._text(payload).lower():
            return False
        return True

    def on(self, source: str, payload: dict) -> List[str]:
        cfg = self.cfg
        if not cfg.enabled or payload.get("kind") == "playbook":
            return []
        started = []
        for rule in cfg.rules:
            if not self.matches(rule, source, payload):
                continue
            key = (rule.name, payload.get("src_ip") or payload.get("ip"), payload.get("process"))
            now = time.time()
            with self._lock:
                if now - self._last_run.get(key, 0) < rule.cooldown:
                    continue
                self._last_run[key] = now
                if len(self._last_run) > 10_000:
                    self._last_run = dict(sorted(self._last_run.items(), key=lambda kv: kv[1])[-5000:])
            ctx = {"playbook": rule.name, "source": source, "ts": now,
                   "ip": payload.get("src_ip") if payload.get("direction", "in") == "in" else payload.get("ip"),
                   "process": payload.get("process"), "score": payload.get("score"),
                   "summary": (payload.get("reasons") or [payload.get("title") or ""])[0][:300],
                   "event_id": payload.get("id"), "payload": {k: payload.get(k) for k in (
                       "id", "ts", "sensor", "src_ip", "dst_port", "score", "reasons", "direction", "process",
                       "kind", "title", "ip")}}
            if ctx["ip"] is None:
                ctx["ip"] = payload.get("ip")
            if rule.approval == "auto":
                self.execute(rule, ctx, approved_by="auto")
            else:
                pid = "PB-" + secrets.token_hex(3)
                with self._lock:
                    self.pending[pid] = {"id": pid, "rule": rule.name, "actions": rule.actions, **ctx}
                    self._save()
                self._publish("playbook", f"playbook {rule.name!r} awaiting approval ({pid})",
                              f"{ctx['summary']}\nactions: {', '.join(rule.actions)}\n"
                              f"approve: port-authority playbook approve {pid}", ctx)
            started.append(rule.name)
        return started

    # ------------------------------------------------------------------ approvals
    def list_pending(self) -> List[dict]:
        now = time.time()
        with self._lock:
            expired = [k for k, v in self.pending.items() if now - v["ts"] > self.cfg.pending_ttl]
            for k in expired:
                self.pending.pop(k)
            if expired:
                self._save()
            return sorted(self.pending.values(), key=lambda p: p["ts"])

    def approve(self, pending_id: str, by: str) -> dict:
        self.list_pending()
        with self._lock:
            item = self.pending.pop(pending_id, None)
            self._save()
        if item is None:
            raise KeyError(pending_id)
        rule = next((r for r in self.cfg.rules if r.name == item["rule"]), None)
        if rule is None:
            raise KeyError(f"playbook {item['rule']} no longer exists")
        return self.execute(rule, item, approved_by=by)

    def deny(self, pending_id: str, by: str) -> bool:
        with self._lock:
            item = self.pending.pop(pending_id, None)
            self._save()
        if item is not None:
            self._audit("playbook.deny", {"id": pending_id, "rule": item["rule"], "by": by})
        return item is not None

    # ------------------------------------------------------------------ actions
    def execute(self, rule: PlaybookRule, ctx: dict, approved_by: str) -> dict:
        results = {}
        for action in rule.actions:
            try:
                results[action] = getattr(self, f"_do_{action}")(rule, ctx)
            except Exception as exc:  # noqa: BLE001 - one failing action must not stop the others
                results[action] = f"failed: {exc}"
                log.warning("playbook %s action %s failed: %s", rule.name, action, exc)
        record = {"ts": time.time(), "rule": rule.name, "approved_by": approved_by, "ip": ctx.get("ip"),
                  "process": ctx.get("process"), "results": results}
        with self._lock:
            self.history.append(record)
            self.history = self.history[-200:]
        self._audit("playbook.run", record)
        return record

    def _do_ban_ip(self, rule: PlaybookRule, ctx: dict) -> str:
        ip = ctx.get("ip")
        if not ip or ip in ("local", "") or self.lists is None:
            return "skipped: no remote address"
        ban = self.lists.ban(ip, ttl=rule.ban_ttl, reason=f"playbook {rule.name}: {ctx['summary'][:120]}",
                             added_by=f"playbook:{rule.name}", score=int(ctx.get("score") or 0))
        return f"banned {ip}" if ban is not None else f"not banned ({ip} is allowlisted?)"

    def _target(self, ctx: dict) -> tuple:
        proc = parse_process(ctx.get("process"))
        if proc is None:
            raise ValueError("event has no process")
        comm, pid = proc
        if pid <= 1 or pid == os.getpid():
            raise ValueError(f"refusing to signal pid {pid}")
        if comm in self.cfg.protect_processes:
            raise ValueError(f"{comm} is in protect_processes")
        current = _comm(pid)
        if current is None:
            raise ValueError(f"pid {pid} has exited")
        if current[:15] != comm[:15]:
            raise ValueError(f"pid {pid} is now {current!r}, not {comm!r} (PID reused)")
        return comm, pid

    def _do_kill(self, rule: PlaybookRule, ctx: dict) -> str:
        comm, pid = self._target(ctx)
        self.killer(pid, signal.SIGKILL)
        return f"killed {comm}[{pid}]"

    def _do_suspend(self, rule: PlaybookRule, ctx: dict) -> str:
        comm, pid = self._target(ctx)
        self.killer(pid, signal.SIGSTOP)
        return f"suspended {comm}[{pid}] (resume: kill -CONT {pid})"

    def _do_snapshot(self, rule: PlaybookRule, ctx: dict) -> str:
        base = self.cfg.snapshot_dir
        os.makedirs(base, mode=0o700, exist_ok=True)
        d = os.path.join(base, time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2))
        os.mkdir(d, 0o700)

        def write(name: str, data: str) -> None:
            fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(data)

        write("context.json", json.dumps(ctx, indent=1, default=str))
        proc = parse_process(ctx.get("process"))
        if proc is not None:
            pid = proc[1]
            info = {}
            # environ is deliberately not copied: it often holds secrets
            for name in ("status", "cmdline", "maps", "limits", "cgroup", "mountinfo"):
                try:
                    with open(f"/proc/{pid}/{name}", "rb") as fh:
                        info[name] = fh.read(1_000_000).replace(b"\0", b" ").decode("utf-8", "replace")
                except OSError as exc:
                    info[name] = f"unavailable: {exc}"
            for link in ("exe", "cwd"):
                try:
                    info[link] = os.readlink(f"/proc/{pid}/{link}")
                except OSError as exc:
                    info[link] = f"unavailable: {exc}"
            fds = []
            try:
                for fd in sorted(os.listdir(f"/proc/{pid}/fd"), key=int)[:2000]:
                    try:
                        fds.append(f"{fd} -> {os.readlink(f'/proc/{pid}/fd/{fd}')}")
                    except OSError:
                        continue
            except OSError:
                pass
            info["fds"] = "\n".join(fds)
            for k, v in info.items():
                write(f"proc-{k}.txt", v)
        for name in ("tcp", "tcp6", "udp", "udp6"):
            try:
                with open(f"/proc/net/{name}") as net:
                    write(f"net-{name}.txt", net.read())
            except OSError:
                pass
        write("ps.txt", _process_list())
        if self.store is not None:
            recent = self.store.list_events(limit=200, since=time.time() - 3600)
            write("recent-events.json", json.dumps(recent, indent=1, default=str))
        return f"snapshot saved to {d}"

    def _do_run_script(self, rule: PlaybookRule, ctx: dict) -> str:
        path = rule.script
        st = os.stat(path)
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{path} must be a root-owned regular file, not group/world-writable")
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "PA_PLAYBOOK": rule.name, "PA_IP": str(ctx.get("ip") or ""),
               "PA_PROCESS": str(ctx.get("process") or ""), "PA_SCORE": str(ctx.get("score") or ""),
               "PA_SUMMARY": ctx.get("summary", "")[:500]}
        proc = subprocess.run([path], input=json.dumps(ctx, default=str), capture_output=True, text=True, env=env,
                              timeout=30, check=False)
        return f"exit {proc.returncode}: {(proc.stdout or proc.stderr).strip()[:200]}"

    def _do_notify(self, rule: PlaybookRule, ctx: dict) -> str:
        self._publish("playbook", f"playbook {rule.name!r} ran", ctx["summary"], ctx)
        return "sent"

    def _publish(self, kind: str, title: str, body: str, ctx: dict) -> None:
        if self.bus is not None:
            self.bus.publish("alert", {"kind": kind, "ip": ctx.get("ip"), "score": ctx.get("score") or 0,
                                       "title": title, "body": body})

    def _audit(self, command: str, args: dict) -> None:
        if self.store is not None:
            self.store.add_audit(uid=0, user="port-authority", role="system", command=command,
                                 args={k: v for k, v in args.items() if k != "payload"}, ok=True)
        log.warning("%s: %s", command, json.dumps(args, default=str)[:300])

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "playbooks": [r.name for r in self.cfg.rules],
                "pending": len(self.list_pending()), "recent": self.history[-10:]}


def _process_list() -> str:
    """The process tree for a snapshot: ``ps --forest`` where procps is installed, else read from /proc
    (minimal containers and some distro base images have no ps)."""
    try:
        ps = subprocess.run(["ps", "-eo", "pid,ppid,user,lstart,args", "--forest"], capture_output=True, text=True,
                            timeout=20, check=False)
        if ps.returncode == 0 and ps.stdout:
            return ps.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    rows = ["PID PPID UID ARGS (ps is not installed: read from /proc)"]
    for entry in sorted((e for e in os.listdir("/proc") if e.isdigit()), key=int):
        try:
            with open(f"/proc/{entry}/status") as fh:
                fields = dict(line.split(":", 1) for line in fh if ":" in line)
            with open(f"/proc/{entry}/cmdline", "rb") as fh:
                args = fh.read(4096).replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            continue
        uid = fields.get("Uid", "").split()[:1] or ["?"]
        rows.append(f"{entry} {fields.get('PPid', '?').strip()} {uid[0]} {args or '[' + fields.get('Name', '?').strip() + ']'}")
    return "\n".join(rows) + "\n"
