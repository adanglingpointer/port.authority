"""Runtime blocking: stop the processes the runtime monitor is sure about.

The runtime monitor sees a process right after it starts (or changes credentials or name). A
detection at or above ``runtime.block_score`` is blocked in enforce mode:

1. the process and everything it started are frozen (SIGSTOP) at once;
2. if someone is at the desktop, they are asked: Allow / Block once / Block permanently, and the
   processes stay frozen until they answer (``prompt_timeout``, then it counts as Block once);
3. otherwise they are killed (SIGKILL) straight away, and the block is reported through the alert
   channels, the journal and the SSH login message, with the commands that undo it.

What a detection is "about" is its key: for a service starting a program, the service, the program
and the first command a shell was asked to run (``php-fpm>dash:convert``), so allowing an app's
ImageMagick call does not allow ``curl | sh`` from the same app. Other detections key on their kind
and program (``privesc>/usr/bin/python3.11``).

Learning: for ``learn_period`` after the first start nothing is blocked (everything is still alerted), and
the programs services start are recorded as normal for this machine, whatever its stack (web servers,
panels, app servers, databases). Root without exec, memory execution, injection and disguise are never
recorded as normal. Keys learned then, allowed by an admin or
answered "Allow" are never blocked; keys answered "Block permanently" are killed without asking.

Safety rails: never PID 1, the daemon, its parents, or processes named in ``protect_processes``,
and a process is only signalled while its start time still matches, so a recycled PID is never hit.
Monitor mode reports what would have been blocked and touches nothing.
"""
from __future__ import annotations

import logging
import os
import re
import secrets
import shlex
import signal
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from .fsutil import atomic_write, atomic_write_json, load_state

log = logging.getLogger(__name__)

STATE_FILE = "runtime_guard.json"
MOTD_PATH = "/run/motd.d/port-authority"
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "fish"}
_KINDS = (("post-exploitation", "exec"), ("privilege escalation", "privesc"), ("program executed from memory", "memory"),
          ("user process disguised", "masquerade"), ("process renamed itself", "masquerade"),
          ("process injection", "injection"), ("program executed from a temporary", "temp"),
          ("supply-chain", "supply"))


# keys of these kinds are never learned as normal (see RuntimeGuard.handle)
_NEVER_LEARNED = {"privesc", "memory", "injection", "masquerade", "temp", "supply", "other"}


def kind_of(reason: str) -> str:
    low = reason.lower()
    for prefix, kind in _KINDS:
        if low.startswith(prefix):
            return kind
    return "other"


def first_command(cmdline: str) -> str:
    """The program a shell is asked to run: 'sh -c "convert a.png b.jpg"' -> 'convert'."""
    try:
        argv = shlex.split(cmdline)
    except ValueError:
        argv = cmdline.split()
    for i, arg in enumerate(argv):
        if arg == "-c" and i + 1 < len(argv):
            try:
                words = shlex.split(argv[i + 1])
            except ValueError:
                words = argv[i + 1].split()
            for w in words:
                if "=" in w and not w.startswith(("/", ".")):
                    continue  # FOO=bar cmd
                return os.path.basename(w)[:40]
            return ""
    return ""


def key_for(child, parent, reason: str) -> str:
    kind = kind_of(reason)
    exe = getattr(child, "exe", "") or getattr(child, "comm", "") or "?"
    if kind == "exec" and parent is not None:
        pname = re.sub(r"[\d.]+$", "", parent.comm or os.path.basename(parent.exe) or "?") or "?"
        prog = os.path.basename(exe)
        sub = first_command(child.cmdline) if prog in _SHELLS else ""
        return f"{pname}>{prog}" + (f":{sub}" if sub else "")
    return f"{kind}>{exe}"


def _starttime(pid: int, proc_root: str) -> Optional[int]:
    try:
        with open(os.path.join(proc_root, str(pid), "stat")) as fh:
            return int(fh.read().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def _comm(pid: int, proc_root: str) -> str:
    try:
        with open(os.path.join(proc_root, str(pid), "comm")) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _children(proc_root: str) -> Dict[int, List[int]]:
    kids: Dict[int, List[int]] = {}
    try:
        names = os.listdir(proc_root)
    except OSError:
        return kids
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc_root, name, "stat")) as fh:
                ppid = int(fh.read().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        kids.setdefault(ppid, []).append(int(name))
    return kids


ANSWERS = ("allow", "once", "always")
AGENT_FRESH = 45.0   # a desktop agent that polled this recently is listening


class DesktopBroker:
    """Hands prompts to the desktop agents (``port-authority desktop-agent``, one per logged-in admin) that
    long-poll the control socket, and waits for the first answer."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self._cond = threading.Condition()
        self._agents: Dict[int, float] = {}       # uid -> last poll
        self._pending: Dict[str, dict] = {}       # id -> prompt
        self._answers: Dict[str, Tuple[str, str]] = {}
        self._shown: Dict[str, set] = {}          # id -> uids that were given it

    def available(self) -> bool:
        now = self.clock()
        with self._cond:
            return any(now - t < AGENT_FRESH for t in self._agents.values())

    def agents(self) -> List[int]:
        now = self.clock()
        with self._cond:
            return sorted(u for u, t in self._agents.items() if now - t < AGENT_FRESH)

    def poll(self, uid: int, wait: float = 20.0) -> Optional[dict]:
        deadline = time.monotonic() + max(0.0, min(wait, 25.0))
        with self._cond:
            while True:
                self._agents[uid] = self.clock()
                for pid_, prompt in self._pending.items():
                    if uid not in self._shown.setdefault(pid_, set()):
                        self._shown[pid_].add(uid)
                        return prompt
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self._cond.wait(left)

    def answer(self, rid: str, answer: str, user: str) -> bool:
        if answer not in ANSWERS:
            raise ValueError(f"answer must be one of {', '.join(ANSWERS)}")
        with self._cond:
            if rid not in self._pending:
                return False
            self._answers[rid] = (answer, user)
            self._cond.notify_all()
            return True

    def ask(self, rec: dict, timeout: float) -> Tuple[Optional[str], str]:
        prompt = {"id": rec["id"], "title": f"port.authority stopped {rec['process']}",
                  "body": f"Started by {rec['parent'] or 'unknown'}.\n{rec['reason']}", "key": rec["key"],
                  "timeout": int(timeout)}
        deadline = time.monotonic() + timeout
        with self._cond:
            self._pending[rec["id"]] = prompt
            self._cond.notify_all()
            try:
                while rec["id"] not in self._answers:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        return None, ""
                    self._cond.wait(left)
                return self._answers.pop(rec["id"])
            finally:
                self._pending.pop(rec["id"], None)
                self._shown.pop(rec["id"], None)
                self._answers.pop(rec["id"], None)


class RuntimeGuard:
    def __init__(self, cfg_getter: Callable, mode_getter: Callable[[], str], *, bus=None, state_dir: str = "",
                 killer: Callable[[int, int], None] = os.kill, proc_root: str = "/proc",
                 desktop: Optional[DesktopBroker] = None, clock: Callable[[], float] = time.time,
                 motd_path: Optional[str] = MOTD_PATH) -> None:
        self.cfg_getter = cfg_getter
        self.mode_getter = mode_getter
        self.bus = bus
        self.killer = killer
        self.proc_root = proc_root
        self.desktop = desktop if desktop is not None else DesktopBroker(clock)
        self.clock = clock
        self.motd_path = motd_path
        self._path = os.path.join(state_dir, STATE_FILE) if state_dir else ""
        self._lock = threading.Lock()
        st = load_state(self._path, "runtime guard decisions") or {}
        self.learn_started: float = float(st.get("learn_started") or clock())
        self.learned: Dict[str, float] = dict(st.get("learned") or {})
        self.allowed: Dict[str, float] = dict(st.get("allowed") or {})
        self.blocked: Dict[str, float] = dict(st.get("blocked") or {})  # block permanently
        self.recent: List[dict] = list(st.get("recent") or [])[-200:]
        self.stats = {"blocked": 0, "would_block": 0, "learned": 0, "allowed": 0, "prompts": 0, "skipped": 0}
        self._save()

    # ------------------------------------------------------------------ state
    def _save(self) -> None:
        if not self._path:
            return
        try:
            atomic_write_json(self._path, {"learn_started": self.learn_started, "learned": self.learned,
                                           "allowed": self.allowed, "blocked": self.blocked,
                                           "recent": self.recent[-200:]}, mode=0o600)
        except OSError as exc:
            log.warning("runtime guard: could not save state: %s", exc)

    def learning(self) -> bool:
        period = self.cfg_getter().learn_period
        return bool(period) and self.clock() < self.learn_started + period

    # ------------------------------------------------------------------ the decision
    def handle(self, child, parent, score: int, reason: str) -> dict:
        """Called for every runtime detection. Returns what was done (also stored in ``recent``)."""
        cfg = self.cfg_getter()
        key = key_for(child, parent, reason)
        rec = {"id": secrets.token_hex(4), "ts": self.clock(), "key": key, "score": score, "reason": reason[:300],
               "pid": child.pid, "process": f"{child.comm or os.path.basename(child.exe)}[{child.pid}]",
               "parent": f"{parent.comm}[{parent.pid}]" if parent is not None else "", "action": "alert"}
        with self._lock:
            if cfg.action != "block" or score < cfg.block_score and key not in self.blocked:
                return rec
            if key in self.allowed or key in self.learned:
                self.stats["allowed"] += 1
                rec["action"] = "allowed"
                return rec
            if key not in self.blocked and self.learning():
                # Only what services start is learned: becoming root without exec, running from memory,
                # injecting into a process or disguising one are not normal anywhere, so they are only
                # held back (and alerted) while learning, never remembered as normal.
                if key.split(">", 1)[0] in _NEVER_LEARNED:
                    rec["action"] = "not_blocked_while_learning"
                else:
                    self.learned[key] = rec["ts"]
                    self.stats["learned"] += 1
                    rec["action"] = "learned"
                self._remember(rec)
                return rec
            always = key in self.blocked
        if self.mode_getter() != "enforce":
            self.stats["would_block"] += 1
            rec["action"] = "would_block"
            with self._lock:
                self._remember(rec)
            return rec
        targets = self._freeze(child.pid, cfg, rec["key"])
        if not targets:
            self.stats["skipped"] += 1
            rec["action"] = "gone" if _starttime(child.pid, self.proc_root) is None else "protected"
            with self._lock:
                self._remember(rec)
            return rec
        rec["frozen"] = [p for p, _ in targets]
        if not always and cfg.prompt and self.desktop.available():
            rec["action"] = "asking"
            with self._lock:
                self._remember(rec)
            threading.Thread(target=self._ask, args=(rec, targets), name="runtime-prompt", daemon=True).start()
            return rec
        self._kill(targets)
        rec["action"] = "blocked_always" if always else "blocked"
        self._finish(rec)
        return rec

    def _ask(self, rec: dict, targets: List[Tuple[int, int]]) -> None:
        self.stats["prompts"] += 1
        try:
            answer, rec["answered_by"] = self.desktop.ask(rec, self.cfg_getter().prompt_timeout)
        except Exception:  # noqa: BLE001 - a broken desktop must not leave processes frozen
            log.exception("runtime guard: prompt failed")
            answer = None
        if answer == "allow":
            self._signal(targets, signal.SIGCONT)
            with self._lock:
                self.allowed[rec["key"]] = self.clock()
            rec["action"] = "allowed_by_user"
            self.stats["allowed"] += 1
        else:
            self._kill(targets)
            if answer == "always":
                with self._lock:
                    self.blocked[rec["key"]] = self.clock()
                rec["action"] = "blocked_permanently"
            else:
                rec["action"] = "blocked" if answer == "once" else "blocked_no_answer"
        self._finish(rec)

    def _finish(self, rec: dict) -> None:
        if rec["action"].startswith("blocked"):
            self.stats["blocked"] += 1
        with self._lock:
            self._remember(rec)
            self._save()
        log.warning("runtime guard: %s %s (%s) id=%s: %s", rec["action"], rec["process"], rec["key"], rec["id"],
                    rec["reason"])
        if rec["action"].startswith("blocked"):
            self._publish(rec)
            self._write_motd()

    def _remember(self, rec: dict) -> None:
        for i, old in enumerate(self.recent):
            if old["id"] == rec["id"]:
                self.recent[i] = rec
                break
        else:
            self.recent.append(rec)
        del self.recent[:-200]

    # ------------------------------------------------------------------ signals
    def _protected(self, pid: int, cfg, trust_comm: bool = True) -> bool:
        """PID 1, this daemon and its parent, and protect_processes. A process that disguised itself
        (masquerade) is judged by its program file, not by the name it gave itself."""
        if pid <= 1 or pid == os.getpid() or pid == os.getppid():
            return True
        names = set()
        try:
            names.add(os.path.basename(os.readlink(os.path.join(self.proc_root, str(pid), "exe"))))
        except OSError:
            pass
        if trust_comm or not names:
            names.add(_comm(pid, self.proc_root))
        names.discard("")
        return not names or any(re.fullmatch(p.replace("*", ".*"), n) for p in cfg.protect_processes for n in names)

    def _freeze(self, pid: int, cfg, key: str = "") -> List[Tuple[int, int]]:
        """SIGSTOP pid and its descendants; returns [(pid, starttime)] actually frozen, the root first."""
        if self._protected(pid, cfg, trust_comm=not key.startswith("masquerade>")):
            return []
        kids = _children(self.proc_root)
        order: List[int] = []
        todo, seen = [pid], set()
        while todo and len(order) < 512:
            p = todo.pop(0)
            if p in seen:
                continue
            seen.add(p)
            order.append(p)
            todo.extend(kids.get(p, []))
        frozen = []
        for p in order:
            if p != pid and self._protected(p, cfg):
                continue
            start = _starttime(p, self.proc_root)
            if start is None:
                continue
            try:
                self.killer(p, signal.SIGSTOP)
                frozen.append((p, start))
            except (ProcessLookupError, PermissionError) as exc:
                if p == pid:
                    log.warning("runtime guard: cannot stop %s: %s", p, exc)
                    return []
        return frozen

    def _signal(self, targets: List[Tuple[int, int]], sig: int) -> None:
        for p, start in targets:
            if _starttime(p, self.proc_root) != start:
                continue  # exited, maybe recycled: never signal someone else
            try:
                self.killer(p, sig)
            except (ProcessLookupError, PermissionError):
                pass

    def _kill(self, targets: List[Tuple[int, int]]) -> None:
        self._signal(targets, signal.SIGKILL)

    # ------------------------------------------------------------------ telling people
    def _publish(self, rec: dict) -> None:
        if self.bus is None:
            return
        undo = (f"Undo / allow from now on: port-authority runtime allow {rec['id']}\n"
                f"Always kill without asking: port-authority runtime block {rec['id']} --always")
        if rec["action"] == "blocked_permanently":
            undo = f"Allow it again: port-authority runtime allow {rec['id']}"
        self.bus.publish("alert", {"kind": "runtime_block", "ip": None, "score": rec["score"], "dedup": rec["id"],
                                   "title": f"Blocked {rec['process']} (started by {rec['parent'] or '?'})",
                                   "body": f"{rec['reason']}\nKey: {rec['key']}\n{undo}"})

    def _write_motd(self) -> None:
        if not self.motd_path:
            return
        day = self.clock() - 86400
        rows = [r for r in self.recent if r["ts"] >= day and r["action"].startswith("blocked")]
        if not rows:
            return
        lines = [f"port.authority blocked {len(rows)} suspicious process(es) in the last 24 hours:"]
        for r in rows[-5:]:
            when = time.strftime("%H:%M", time.localtime(r["ts"]))
            lines.append(f"  {when}  {r['process']} from {r['parent'] or '?'}  [{r['id']}]  {r['key']}")
        lines.append("Details: port-authority runtime list   Undo: port-authority runtime allow <id>")
        try:
            os.makedirs(os.path.dirname(self.motd_path), exist_ok=True)
            atomic_write(self.motd_path, "\n".join(lines) + "\n", mode=0o644)
        except OSError:
            pass  # no /run/motd.d (or not writable): the journal and the alert channels still have it

    # ------------------------------------------------------------------ admin
    def _find(self, rid: str) -> dict:
        for r in reversed(self.recent):
            if r["id"] == rid or r["key"] == rid:
                return r
        raise ValueError(f"no runtime decision {rid!r} (see: port-authority runtime list)")

    def allow(self, rid: str, by: str = "") -> dict:
        with self._lock:
            rec = self._find(rid)
            self.allowed[rec["key"]] = self.clock()
            self.blocked.pop(rec["key"], None)
            self._save()
        log.warning("runtime guard: %s allowed %s", by or "admin", rec["key"])
        return {"allowed": rec["key"]}

    def block(self, rid: str, always: bool = True, by: str = "") -> dict:
        with self._lock:
            rec = self._find(rid)
            self.allowed.pop(rec["key"], None)
            self.learned.pop(rec["key"], None)
            if always:
                self.blocked[rec["key"]] = self.clock()
            self._save()
        log.warning("runtime guard: %s set %s to %s", by or "admin", rec["key"], "always block" if always else "block")
        return {"blocked": rec["key"], "always": always}

    def forget(self, key: str) -> dict:
        with self._lock:
            found = [d for d in (self.allowed, self.learned, self.blocked) if d.pop(key, None) is not None]
            self._save()
        return {"forgotten": key, "found": bool(found)}

    def relearn(self) -> dict:
        with self._lock:
            self.learned.clear()
            self.learn_started = self.clock()
            self._save()
        return {"learning_until": self.learn_started + self.cfg_getter().learn_period}

    def list(self, limit: int = 50) -> List[dict]:
        return list(reversed(self.recent[-limit:]))

    def status(self) -> dict:
        cfg = self.cfg_getter()
        return {"action": cfg.action, "block_score": cfg.block_score, "mode": self.mode_getter(),
                "learning": self.learning(), "learning_until": self.learn_started + cfg.learn_period,
                "learned": len(self.learned), "allowed": sorted(self.allowed), "always_blocked": sorted(self.blocked),
                "desktop_prompt": cfg.prompt, "desktop_agents": self.desktop.agents(), **self.stats}
