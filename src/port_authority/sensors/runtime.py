"""Runtime exploit detection: notice when an attack has already *succeeded*.

Inline inspection judges what a service *receives*. This sensor watches what services *do*.
When a web server, PHP worker, Java app or database suddenly starts ``/bin/sh``, ``curl``,
``nc`` or ``python``, it has almost certainly been exploited, whether the payload was a known
CVE or a 0-day nobody has a signature for.

Process events come from the kernel's process-events connector (``NETLINK_CONNECTOR`` /
``CN_IDX_PROC``, available since Linux 2.6.15): fork and exec notifications straight from the
kernel, with no compiled eBPF program and no extra dependencies. It needs ``CAP_NET_ADMIN``
(which the daemon already has). Reading other users' ``/proc/<pid>/exe`` needs
``CAP_SYS_PTRACE`` (the optional ``outbound-attribution.conf`` systemd drop-in); without it,
the command line and process name are used instead.

Signals:

====================================================  ========================================
service process (nginx, php-fpm, java, ...) or a       ``runtime.score`` (95): post-exploitation
service account spawns a shell/interpreter/download
tool
a program executed from /tmp, /var/tmp or /dev/shm     ``runtime.temp_exec_score`` (80)
a program executed from memory (memfd) or a deleted    90: fileless malware
file
a non-root process becomes root *without* starting a   ``runtime.privesc_score`` (95): in-process
new program (and is not a setuid-root binary)          or kernel privilege escalation
a process attaches to a service as a debugger would    ``runtime.injection_score`` (90): code
(ptrace), and it is not a known debugger               injection into a running process
a user process renames itself to look like a kernel    ``runtime.masquerade_score`` (90)
thread (``kworker``...) or a daemon it is not
====================================================  ========================================

The last three need no new program at all: they are how in-memory attacks show up in kernel
process events (``PROC_EVENT_UID``, ``PROC_EVENT_PTRACE``, ``PROC_EVENT_COMM``). Memory contents
are covered by the periodic scanner in ``sensors/memwatch.py``.

Expected combinations (e.g. ``php-fpm`` -> ``/usr/sbin/sendmail``) are listed in ``runtime.allowed``.
Events are attributed to an attacker by the correlator (recent exploit attempts on that service).
"""
from __future__ import annotations

import errno
import fnmatch
import logging
import os
import pwd
import re
import socket
import stat
import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Iterator, Optional, Tuple

from ..config import RuntimeConfig

log = logging.getLogger(__name__)

NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
PROC_CN_MCAST_IGNORE = 2
PROC_EVENT_FORK = 0x00000001
PROC_EVENT_EXEC = 0x00000002
PROC_EVENT_UID = 0x00000004
PROC_EVENT_PTRACE = 0x00000100
PROC_EVENT_COMM = 0x00000200
PROC_EVENT_EXIT = 0x80000000
PF_KTHREAD = 0x00200000
_KTHREAD_NAMES = ("kworker", "ksoftirqd", "kthreadd", "migration", "rcu_", "kswapd", "watchdog", "jbd2",
                  "kauditd", "khugepaged", "kcompactd", "irq/", "kblockd", "writeback", "cpuhp", "idle_inject",
                  "scsi_", "ext4-", "xfs", "kdevtmpfs", "oom_reaper", "kintegrityd", "md", "edac-poller")
_SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/opt/", "/snap/", "/nix/store/")
NLMSG_DONE = 3
_NLHDR = struct.Struct("=IHHII")
_CNHDR = struct.Struct("=IIIIHH")
_EVHDR = struct.Struct("=IIQ")


@dataclass
class ProcInfo:
    pid: int
    ppid: int = 0
    uid: int = -1
    comm: str = ""
    exe: str = ""
    cmdline: str = ""

    @property
    def user(self) -> str:
        try:
            return pwd.getpwuid(self.uid).pw_name
        except (KeyError, OverflowError):
            return str(self.uid)

    def describe(self) -> str:
        return f"{self.comm or os.path.basename(self.exe) or '?'}[{self.pid}] user={self.user}"


def read_proc(pid: int, root: str = "/proc") -> Optional[ProcInfo]:
    base = os.path.join(root, str(pid))
    info = ProcInfo(pid=pid)
    try:
        with open(os.path.join(base, "status")) as fh:
            for line in fh:
                if line.startswith("Name:"):
                    info.comm = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ""
                elif line.startswith("PPid:"):
                    info.ppid = int(line.split()[1])
                elif line.startswith("Uid:"):
                    info.uid = int(line.split()[1])
        with open(os.path.join(base, "cmdline"), "rb") as fh:
            info.cmdline = fh.read(2048).replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except (OSError, ValueError, IndexError):
        return None
    try:
        info.exe = os.readlink(os.path.join(base, "exe"))
    except OSError:
        first = info.cmdline.split(" ", 1)[0] if info.cmdline else ""
        info.exe = first if first.startswith("/") else ""
    return info


def parse_events(data: bytes) -> Iterator[Tuple[str, Tuple[int, ...]]]:
    """Parse netlink messages from the proc connector into ('fork'|'exec'|'exit', fields)."""
    offset = 0
    while offset + _NLHDR.size <= len(data):
        length, _type, _flags, _seq, _pid = _NLHDR.unpack_from(data, offset)
        if length < _NLHDR.size:
            return
        body = offset + _NLHDR.size
        if body + _CNHDR.size + _EVHDR.size <= len(data):
            ev = body + _CNHDR.size
            what, _cpu, _ts = _EVHDR.unpack_from(data, ev)
            payload = ev + _EVHDR.size
            if what == PROC_EVENT_FORK:
                yield "fork", struct.unpack_from("=IIII", data, payload)  # parent pid/tgid, child pid/tgid
            elif what == PROC_EVENT_EXEC:
                yield "exec", struct.unpack_from("=II", data, payload)  # pid, tgid
            elif what == PROC_EVENT_EXIT:
                yield "exit", struct.unpack_from("=II", data, payload)
            elif what == PROC_EVENT_UID:
                yield "uid", struct.unpack_from("=IIII", data, payload)  # pid, tgid, ruid, euid
            elif what == PROC_EVENT_PTRACE:
                yield "ptrace", struct.unpack_from("=IIII", data, payload)  # pid, tgid, tracer pid, tracer tgid
            elif what == PROC_EVENT_COMM:
                pid, tgid, raw = struct.unpack_from("=II16s", data, payload)
                yield "comm", (pid, tgid, raw.split(b"\0", 1)[0].decode("utf-8", "replace"))
        offset += (length + 3) & ~3


class ProcConnector:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
        self.sock.bind((os.getpid(), CN_IDX_PROC))
        self._send(PROC_CN_MCAST_LISTEN)

    def _send(self, op: int) -> None:
        cn = _CNHDR.pack(CN_IDX_PROC, CN_VAL_PROC, 0, 0, 4, 0) + struct.pack("=I", op)
        self.sock.send(_NLHDR.pack(_NLHDR.size + len(cn), NLMSG_DONE, 0, 0, os.getpid()) + cn)

    def recv(self, timeout: float = 1.0) -> bytes:
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(65536)
        except socket.timeout:
            return b""

    def close(self) -> None:
        try:
            self._send(PROC_CN_MCAST_IGNORE)
        except OSError:
            pass
        self.sock.close()


_SHELL_NAMES = {"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox"}


class RuntimeMonitor:
    def __init__(self, cfg: RuntimeConfig, report: Callable[[ProcInfo, ProcInfo, int, str], None],
                 proc_root: str = "/proc") -> None:
        self.cfg = cfg
        self.report = report  # report(child, parent, score, reason)
        self.proc_root = proc_root
        self._cache: OrderedDict[int, ProcInfo] = OrderedDict()
        self._service_uids = set()
        for name in cfg.service_users:
            try:
                self._service_uids.add(pwd.getpwnam(name).pw_uid)
            except KeyError:
                continue
        self._conn: Optional[ProcConnector] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.error: Optional[str] = None
        self.stats = {"execs": 0, "alerts": 0, "uid_changes": 0, "ptrace_attaches": 0, "renames": 0,
                      "setuid_execs": 0, "root_ruid_moves": 0}
        # uid -> root changes waiting to see whether an exec of the same process follows (see uid_event)
        self._pending_uid: OrderedDict[int, Tuple[float, int, int, Optional[ProcInfo]]] = OrderedDict()
        self.exec_hooks: list = []  # fn(child: ProcInfo, parent: Optional[ProcInfo]), e.g. Kubernetes policies
        self._kthread: OrderedDict[int, bool] = OrderedDict()
        # set by the daemon when the eBPF agent's commit_creds hook covers privilege changes
        self.uid_superseded: Callable[[], bool] = lambda: False

    # ------------------------------------------------------------------ classification
    @staticmethod
    def _match(name: str, patterns) -> bool:
        return any(fnmatch.fnmatch(name, p) for p in patterns)

    def memfd_allowed(self, path: str) -> bool:
        name = path[len("/memfd:"):].replace(" (deleted)", "")
        return self._match(name, self.cfg.allowed_memfd)

    def is_service(self, proc: ProcInfo) -> bool:
        if self.is_agent(proc) or self.package_manager(proc):
            return False  # a coding agent or `npm install` running as node is not a network service
        names = {proc.comm, os.path.basename(proc.exe)} - {""}
        return any(self._match(n, self.cfg.service_processes) for n in names) or proc.uid in self._service_uids

    @staticmethod
    def _arg_names(proc: ProcInfo) -> set:
        """Process name, program, and the names and path parts of its first arguments."""
        names = {proc.comm.split(" ", 1)[0] if proc.comm else "", os.path.basename(proc.exe)}
        argv = proc.cmdline.split()[:4]
        if len(argv) > 2 and argv[1] == "-m":  # python3 -m pip install
            names.add(argv[2])
        for a in argv[:3]:
            if a.startswith("-"):
                continue
            parts = a.split("/")
            names.update(parts[-4:])
        return names - {""}

    def is_agent(self, proc: ProcInfo) -> bool:
        pats = getattr(self.cfg, "agent_processes", None) or []
        return bool(pats) and any(self._match(n, pats) for n in self._arg_names(proc))

    def package_manager(self, proc: ProcInfo) -> Optional[str]:
        pats = getattr(self.cfg, "package_managers", None) or []
        for n in sorted(self._arg_names(proc)):
            if pats and self._match(n, pats):
                return n
        return None

    def _install_ancestor(self, parent: Optional[ProcInfo]) -> Optional[ProcInfo]:
        """The package manager this process descends from (its install script), if any."""
        seen: set = set()
        proc = parent
        for _ in range(10):
            if proc is None or proc.pid in seen:
                return None
            seen.add(proc.pid)
            if self.package_manager(proc):
                return proc
            if proc.ppid <= 1:
                return None
            proc = self._cache.get(proc.ppid) or read_proc(proc.ppid, self.proc_root)
        return None

    _PIPE_EXEC = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|da|z|k|a)?sh\b|/dev/(?:tcp|udp)/|base64\s+(?:-d|--decode)|"
                            r"\b(?:curl|wget)\b[^;&]*\|\s*(?:python\d*|perl|node|ruby)\b")

    def _install_script(self, child: ProcInfo, parent: Optional[ProcInfo]) -> Optional[Tuple[int, str]]:
        cfg = self.cfg
        name = os.path.basename(child.exe) or child.comm
        downloader = self._match(name, getattr(cfg, "install_downloaders", []))
        shell_pipe = name in _SHELL_NAMES and bool(self._PIPE_EXEC.search(child.cmdline))
        if not (downloader or shell_pipe):
            return None
        pm = self._install_ancestor(parent)
        if pm is None:
            return None
        what = self.package_manager(pm) or pm.comm
        if shell_pipe and cfg.install_exec_score:
            return cfg.install_exec_score, (f"supply-chain: an install script run by {what} ({pm.describe()}) runs "
                                            f"downloaded or encoded code: {child.cmdline[:200]}")
        if downloader and cfg.install_score:
            return cfg.install_score, (f"supply-chain: an install script run by {what} ({pm.describe()}) started "
                                       f"{child.exe or name} ({child.cmdline[:200]})")
        return None

    def classify(self, child: ProcInfo, parent: Optional[ProcInfo]) -> Optional[Tuple[int, str]]:
        child_name = os.path.basename(child.exe) or child.comm
        if child.exe.startswith("/memfd:") and self.memfd_allowed(child.exe):
            return None
        if child.exe.startswith("/memfd:") or child.exe.endswith(" (deleted)"):
            return 90, f"program executed from memory or a deleted file ({child.exe})"
        verdict = self._install_script(child, parent)
        if verdict is not None:
            return verdict
        if parent is not None and self.is_service(parent) and self._match(child_name, self.cfg.suspicious_children) \
                and not self._launched_job(parent):
            for rule in self.cfg.allowed:
                pglob, cglob = rule.split(":", 1)
                if (self._match(parent.comm, [pglob]) or self._match(os.path.basename(parent.exe), [pglob])) and \
                        fnmatch.fnmatch(child.exe or child_name, cglob):
                    return None
            how = "replaced itself with" if parent.pid == child.pid else "started"
            return self.cfg.score, (f"post-exploitation: service {parent.describe()} {how} {child.exe or child_name}"
                                    f" ({child.cmdline[:200]})")
        if self.cfg.temp_exec_score and child.exe and any(child.exe.startswith(d) for d in self.cfg.temp_dirs):
            return self.cfg.temp_exec_score, f"program executed from a temporary directory: {child.exe}"
        return None

    def _launched_job(self, parent: ProcInfo) -> bool:
        """A service user's shell started by cron, su, sudo or ssh (and by no network service on the way)."""
        if self._match_names(parent, self.cfg.service_processes):
            return False  # nginx, php-fpm... themselves: always judged
        seen = {parent.pid}
        launched = False
        proc: Optional[ProcInfo] = parent
        for _ in range(12):  # the whole chain up to init: a launcher under a service does not excuse it
            if proc is None or proc.ppid <= 1 or proc.ppid in seen:
                break
            seen.add(proc.ppid)
            proc = self._cache.get(proc.ppid) or read_proc(proc.ppid, self.proc_root)
            if proc is None:
                break
            if self._match_names(proc, self.cfg.service_processes):
                return False  # the shell descends from a network service: keep reporting it
            launched = launched or self._match_names(proc, self.cfg.launchers)
        return launched

    def _match_names(self, proc: ProcInfo, patterns) -> bool:
        return any(self._match(n, patterns) for n in {proc.comm, os.path.basename(proc.exe)} - {""})

    # ------------------------------------------------------------------ in-memory signals
    def _flag(self, proc: ProcInfo, other: Optional[ProcInfo], score: int, reason: str) -> None:
        if not score:
            return
        self.stats["alerts"] += 1
        self.report(proc, other or ProcInfo(pid=proc.ppid), score, reason)

    def _setuid_root(self, exe: str, pid: Optional[int] = None) -> bool:
        """A setuid-root program; /proc/<pid>/exe first, so it also works from a container (see ebpf.setuid_root)."""
        candidates = ([f"{self.proc_root}/{pid}/exe"] if pid else []) + ([exe.replace(" (deleted)", "")] if exe else [])
        for path in candidates:
            try:
                st = os.stat(path)
            except OSError:
                continue
            return st.st_uid == 0 and bool(st.st_mode & stat.S_ISUID)
        return False

    def on_uid(self, tgid: int, ruid: int, euid: int, snapshot: Optional[ProcInfo] = None) -> None:
        """Credentials changed without exec. ruid != 0 -> euid 0 is how a kernel or in-process exploit looks."""
        self.stats["uid_changes"] += 1
        before = self._cache.get(tgid)
        if self.uid_superseded():
            if before is not None:
                before.uid = ruid
            return
        if euid != 0 or ruid == 0:
            if before is not None:
                before.uid = ruid
            return
        if before is not None and before.uid == 0:
            # Already root, and it stays root: a root process that moves its real uid to a user while keeping
            # euid 0 (su and PAM's pam_keyinit do setreuid(user, -1) and back) gains nothing. An escalation
            # needs a process that was not root. Its uid stays 0 here; dropping euid later updates it.
            self.stats["root_ruid_moves"] += 1
            return
        proc = snapshot or read_proc(tgid, self.proc_root) or before or ProcInfo(pid=tgid, uid=ruid)
        if self._setuid_root(proc.exe, tgid):
            return  # setuid-root programs (sudo, su, passwd...) legitimately switch back to root
        identity = before or proc
        service = self.is_service(identity) or ruid in self._service_uids
        score = self.cfg.privesc_score if service else max(0, self.cfg.privesc_score - 10)
        who = identity.describe() if before else proc.describe()
        what = proc.exe or proc.comm
        if not what:
            # gone before it could be read: most often a short-lived setuid program. Kept for the record, not alarming;
            # an exploit that keeps root shows up again (a shell it starts, files it opens).
            score, what = min(score, 40), "the process had already exited, so its program could not be checked"
        self._flag(proc, None, score, f"privilege escalation without exec: {who} (real uid {ruid}) became root "
                                      f"in memory - a kernel or in-process exploit ({what})")
        proc.uid = ruid
        self._remember(proc)

    # An exec of a setuid-root program raises euid inside execve, and the kernel reports that uid change just
    # before the exec event. Judged on its own it looks exactly like an in-process escalation, and by the time
    # /proc is read the program may already have exec'd something else (Plesk's setuid wrapper does this many
    # times a minute), so the setuid check races. So a non-root -> root change is held for a moment: an exec of
    # the same process right after it marks it as an exec-time change, which only setuid/file-capability
    # programs can cause. Anything else (no exec, or the process exits first) is judged as before.
    UID_EXEC_WINDOW = 0.5

    def uid_event(self, tgid: int, ruid: int, euid: int, now: Optional[float] = None) -> None:
        if euid == 0 and ruid != 0 and not self.uid_superseded():
            # read /proc now, while the process is still what made the change
            snap = read_proc(tgid, self.proc_root)
            self._pending_uid[tgid] = (time.monotonic() if now is None else now, ruid, euid, snap)
            while len(self._pending_uid) > 4096:
                old, (_, r, e, sn) = self._pending_uid.popitem(last=False)
                self.on_uid(old, r, e, sn)  # never drop one unjudged
            return
        self.on_uid(tgid, ruid, euid)

    def exec_event(self, tgid: int) -> None:
        if self._pending_uid.pop(tgid, None) is not None:
            self.stats["setuid_execs"] += 1
            self.stats["uid_changes"] += 1
            before = self._cache.get(tgid)
            if before is not None:
                before.uid = 0
        self.on_exec(tgid)

    def exit_event(self, tgid: int) -> None:
        pending = self._pending_uid.pop(tgid, None)
        if pending is not None:
            self.on_uid(tgid, pending[1], pending[2], pending[3])
        self._cache.pop(tgid, None)
        self._kthread.pop(tgid, None)

    def flush_uid(self, now: Optional[float] = None) -> None:
        now = time.monotonic() if now is None else now
        while self._pending_uid:
            tgid, (seen, ruid, euid, snap) = next(iter(self._pending_uid.items()))
            if now - seen < self.UID_EXEC_WINDOW:
                break
            del self._pending_uid[tgid]
            self.on_uid(tgid, ruid, euid, snap)

    def on_ptrace(self, target_tgid: int, tracer_tgid: int) -> None:
        if tracer_tgid == 0:
            return  # detach
        self.stats["ptrace_attaches"] += 1
        target = self._cache.get(target_tgid) or read_proc(target_tgid, self.proc_root)
        tracer = read_proc(tracer_tgid, self.proc_root) or self._cache.get(tracer_tgid)
        if target is None or tracer is None:
            return
        tracer_name = os.path.basename(tracer.exe) or tracer.comm
        debugger = self._match(tracer_name, self.cfg.debuggers) or self._match(tracer.comm, self.cfg.debuggers)
        sensitive = self.is_service(target) or self._match(target.comm, self.cfg.masquerade_names)
        if self.is_service(tracer) and tracer.pid != target.ppid:
            score = self.cfg.injection_score + 5
        elif sensitive and not debugger:
            score = self.cfg.injection_score
        elif sensitive and debugger:
            score = 45  # an admin debugging a service: logged for the audit trail, not alarming
        else:
            return
        self._flag(target, tracer, min(100, score),
                   f"process injection: {tracer.describe()} ({tracer.exe or tracer_name}) attached to "
                   f"{target.describe()} with ptrace")

    def _is_kthread(self, tgid: int) -> bool:
        known = self._kthread.get(tgid)
        if known is not None:
            return known
        try:
            with open(os.path.join(self.proc_root, str(tgid), "stat")) as fh:
                fields = fh.read().rsplit(")", 1)[1].split()
            result = bool(int(fields[6]) & PF_KTHREAD)  # field 9 of stat: flags
        except (OSError, IndexError, ValueError):
            result = False
        self._kthread[tgid] = result
        while len(self._kthread) > 4096:
            self._kthread.popitem(last=False)
        return result

    def on_comm(self, pid: int, tgid: int, name: str) -> None:
        self.stats["renames"] += 1
        bare = name.strip("[]")
        looks_kernel = name.startswith("[") or bare.startswith(_KTHREAD_NAMES)
        looks_daemon = self._match(name, self.cfg.masquerade_names)
        if not (looks_kernel or looks_daemon):
            return  # cheap exit: most renames are threads naming themselves
        if self._is_kthread(tgid):
            return
        proc = read_proc(tgid, self.proc_root)
        if proc is None:
            return
        exe = proc.exe
        if looks_kernel:
            reason = f"user process disguised as a kernel thread: renamed itself to {name!r} ({exe or 'unknown binary'})"
        else:
            exe_name = os.path.basename(exe.replace(" (deleted)", ""))
            if not exe or self._match(exe_name, [name, name + "*", "*" + name]) or (
                    exe.startswith(_SYSTEM_DIRS) and not exe.endswith(" (deleted)")):
                return  # a real daemon naming itself, or a system program renaming a worker
            reason = f"process renamed itself to {name!r} but runs {exe} (masquerading as a system daemon)"
        self._flag(proc, None, self.cfg.masquerade_score, reason)

    # ------------------------------------------------------------------ event handling
    def _remember(self, info: ProcInfo) -> None:
        self._cache[info.pid] = info
        self._cache.move_to_end(info.pid)
        while len(self._cache) > 20_000:
            self._cache.popitem(last=False)

    def on_fork(self, parent_tgid: int, child_tgid: int) -> None:
        if parent_tgid not in self._cache:
            info = read_proc(parent_tgid, self.proc_root)
            if info is not None:
                self._remember(info)

    def on_exec(self, tgid: int) -> None:
        self.stats["execs"] += 1
        child = read_proc(tgid, self.proc_root)
        if child is None:
            return  # exited already
        parent = self._cache.get(child.ppid) or read_proc(child.ppid, self.proc_root)
        prev_self = self._cache.get(tgid)
        if prev_self is not None and parent is not None and prev_self.comm != parent.comm and self.is_service(prev_self):
            parent = prev_self  # a service forked and the child exec'd: judge against what it was before exec
        verdict = self.classify(child, parent)
        self._remember(child)
        for hook in list(self.exec_hooks):
            try:
                hook(child, parent)
            except Exception:  # noqa: BLE001 - a policy hook must not break the monitor
                log.exception("exec hook failed")
        if verdict is not None:
            self.stats["alerts"] += 1
            self.report(child, parent or ProcInfo(pid=child.ppid), verdict[0], verdict[1])

    # ------------------------------------------------------------------ thread
    def start(self) -> None:
        try:
            self._conn = ProcConnector()
        except OSError as exc:
            hint = ""
            if exc.errno in (errno.ECONNREFUSED, errno.EPERM, errno.EACCES):
                # the kernel only sends process events to root in the host's network and PID namespaces
                hint = " (run as root on the host; in a container use pid: host and network_mode: host)"
            self.error = f"process events unavailable: {exc}{hint}"
            log.warning("runtime monitor off: %s", self.error)
            return
        # seed the cache with what is already running, so parents of the first execs are known
        try:
            for pid in os.listdir(self.proc_root):
                if pid.isdigit():
                    info = read_proc(int(pid), self.proc_root)
                    if info is not None:
                        self._remember(info)
        except OSError:
            pass
        self._thread = threading.Thread(target=self._run, name="runtime", daemon=True)
        self._thread.start()
        log.info("runtime monitor watching process executions")

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data = self._conn.recv()  # type: ignore[union-attr]
            except OSError as exc:
                self.error = str(exc)
                time.sleep(1)
                continue
            for kind, fields in parse_events(data):
                self.dispatch(kind, fields)
            try:
                self.flush_uid()
            except Exception:
                log.exception("runtime event handling failed")

    def dispatch(self, kind: str, fields: tuple) -> None:
        try:
            if kind == "fork":
                self.on_fork(fields[1], fields[3])
            elif kind == "exec":
                self.exec_event(fields[1])
            elif kind == "exit":
                self.exit_event(fields[1])
            elif kind == "uid":
                self.uid_event(fields[1], fields[2], fields[3])
            elif kind == "ptrace":
                self.on_ptrace(fields[1], fields[3])
            elif kind == "comm":
                self.on_comm(fields[0], fields[1], str(fields[2]))
        except Exception:
            log.exception("runtime event handling failed")

    def stop(self) -> None:
        self._stop.set()
        if self._conn is not None:
            self._conn.close()

    def status(self) -> dict:
        return {"active": self._thread is not None and self.error is None, "error": self.error, **self.stats}
