"""In-memory (fileless) attack detection by scanning the memory maps of service processes.

An exploit that never starts a new program still has to put its code *somewhere executable*.
Every ``memory.interval`` the scanner reads ``/proc/<pid>/maps`` of the service processes
(``runtime.service_processes`` and ``runtime.service_users``) and looks for:

====================================================  ===========================================
executable code mapped from an in-memory file          ``memfd_score`` (90): reflective loaders,
(``/memfd:...``)                                        fileless malware
executable code mapped from a *deleted* file           ``deleted_score`` (90): dropped, loaded,
outside system directories                              then deleted
a library loaded from /tmp, /dev/shm, home dirs ...    ``untrusted_lib_score`` (85): injected .so
writable+executable or anonymous executable memory     ``anon_exec_score`` (80): shellcode, but only
the program never had during ``learn_period``           if the program is not a JIT runtime
``LD_PRELOAD`` pointing outside system directories     ``preload_score`` (90)
``/etc/ld.so.preload`` created or changed               ``preload_score`` + 5: classic rootkit
a service listening on a port it never used while      ``listen_score`` (80): bind shell running
learning                                                inside the service
====================================================  ===========================================

Libraries replaced by a package upgrade also show as ``(deleted)``: those are under system
directories and a new file exists at the same path, so they are not alerts. They are listed as
"restart needed" in the status instead: the process is still running the old, possibly
vulnerable code.

Limits: this is a periodic snapshot, not a syscall hook. Code that is injected, runs and is
unmapped between two scans is missed, and memory *contents* are not inspected. Reading other
users' ``/proc/<pid>/maps`` needs ``CAP_SYS_PTRACE`` (the ``host-defense.conf`` systemd drop-in).
"""
from __future__ import annotations

import fnmatch
import hashlib
import logging
import os
import threading
import time
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from ..config import MemoryConfig, RuntimeConfig
from .runtime import ProcInfo, read_proc
from ..fsutil import atomic_write_json, load_state, need

log = logging.getLogger(__name__)

SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/opt/", "/snap/", "/nix/store/",
               "/var/lib/flatpak/", "/app/")
UNTRUSTED_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/home/", "/root/", "/var/www/", "/srv/")  # noqa: S108
_PSEUDO = ("[vdso]", "[vsyscall]", "[vvar]", "[uprobes]")
WEAK = ("anon_exec", "rwx")


def parse_maps(text: str) -> List[Tuple[str, str, str]]:
    """[(address range, perms, path)] for each mapping."""
    out = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        out.append((parts[0], parts[1], parts[5].strip() if len(parts) > 5 else ""))
    return out


def classify_mapping(perms: str, path: str, path_exists: Optional[Callable[[str], bool]] = None) -> Optional[str]:
    """Return a finding class for one mapping, 'stale' for upgraded libraries, or None."""
    if len(perms) < 3 or perms[2] != "x" or path in _PSEUDO:
        return None
    if path.startswith("/memfd:"):
        return "memfd"
    if os.path.basename(path.replace(" (deleted)", "")).startswith("ffi") and path.startswith(UNTRUSTED_DIRS):
        return "rwx"  # libffi closure trampolines (Python ctypes, Ruby FFI ...): legitimate, learned per program
    if path in ("/dev/zero (deleted)", "/dev/zero") or path.startswith("/SYSV"):
        path = ""  # anonymous shared memory (MAP_SHARED|MAP_ANONYMOUS, System V shm): not a file
    if path.endswith(" (deleted)"):
        real = path[: -len(" (deleted)")]
        if real.startswith(SYSTEM_DIRS) and (path_exists or os.path.exists)(real):
            return "stale"
        return "deleted"
    if path.startswith(UNTRUSTED_DIRS):
        return "untrusted_lib"
    if perms[1] == "w":
        return "rwx"
    if not path or path.startswith("[anon") or path in ("[heap]", "[stack]"):
        return "anon_exec"
    return None


class MemoryWatcher:
    def __init__(self, cfg_getter: Callable[[], MemoryConfig], runtime_cfg_getter: Callable[[], RuntimeConfig],
                 report: Callable[[ProcInfo, int, str], None], state_dir: Optional[str] = None,
                 proc_root: str = "/proc", preload_path: str = "/etc/ld.so.preload",
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self._rcfg = runtime_cfg_getter
        self.report = report
        self.proc_root = proc_root
        self.preload_path = preload_path
        self.clock = clock
        self.path = os.path.join(state_dir, "memwatch_baseline.json") if state_dir else None
        self.baseline: Dict[str, Set[str]] = {}     # program -> weak classes seen while learning
        self.ports: Dict[str, Set[int]] = {}        # program -> listening ports seen while learning
        self.learn_until: Optional[float] = None
        self._reported: Set[tuple] = set()
        self._preload_hash: Optional[str] = None
        self.restart_needed: Dict[str, List[str]] = {}
        self.stats = {"scans": 0, "processes": 0, "alerts": 0, "permission_denied": 0}
        self.error: Optional[str] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._load()

    @property
    def cfg(self) -> MemoryConfig:
        return self._cfg()

    # ------------------------------------------------------------------ baseline persistence
    def _load(self) -> None:
        def parse(data: dict):
            return ({k: set(need(v, list, "classes")) for k, v in need(data.get("classes", {}), dict, "classes").items()},
                    {k: set(need(v, list, "ports")) for k, v in need(data.get("ports", {}), dict, "ports").items()},
                    need(data.get("learn_until"), (int, float, type(None)), "learn_until"),
                    need(data.get("preload_hash"), (str, type(None)), "preload_hash"))
        loaded = load_state(self.path, "memory baseline", parse)
        if loaded:
            self.baseline, self.ports, self.learn_until, self._preload_hash = loaded

    def _save(self) -> None:
        if not self.path:
            return
        data = {"classes": {k: sorted(v) for k, v in self.baseline.items()},
                "ports": {k: sorted(v) for k, v in self.ports.items()}, "learn_until": self.learn_until,
                "preload_hash": self._preload_hash}
        atomic_write_json(self.path, data, what="memory baseline")

    @property
    def learning(self) -> bool:
        return self.learn_until is not None and self.clock() < self.learn_until

    # ------------------------------------------------------------------ targets
    @staticmethod
    def _match(name: str, patterns: Iterable[str]) -> bool:
        return any(fnmatch.fnmatch(name, p) for p in patterns)

    def _service_uids(self) -> Set[int]:
        import pwd
        uids = set()
        for name in self._rcfg().service_users:
            try:
                uids.add(pwd.getpwnam(name).pw_uid)
            except KeyError:
                continue
        return uids

    def targets(self) -> List[ProcInfo]:
        rcfg = self._rcfg()
        uids = self._service_uids()
        out: list = []
        try:
            pids = [int(p) for p in os.listdir(self.proc_root) if p.isdigit()]
        except OSError:
            return out
        for pid in pids:
            if pid == os.getpid():
                continue
            info = read_proc(pid, self.proc_root)
            if info is None or not info.exe and not info.cmdline:
                continue  # kernel threads
            names = {info.comm, os.path.basename(info.exe.replace(" (deleted)", ""))} - {""}
            if any(self._match(n, rcfg.service_processes) for n in names) or info.uid in uids:
                out.append(info)
                if len(out) >= self.cfg.max_processes:
                    break
        return out

    def program(self, info: ProcInfo) -> str:
        return os.path.basename(info.exe.replace(" (deleted)", "")) or info.comm

    # ------------------------------------------------------------------ scanning
    def _flag(self, info: ProcInfo, key: tuple, score: int, reason: str) -> None:
        if not score or key in self._reported:
            return
        self._reported.add(key)
        if len(self._reported) > 50_000:
            self._reported.clear()
        self.stats["alerts"] += 1
        self.report(info, score, reason)

    def scan_process(self, info: ProcInfo) -> None:
        cfg = self.cfg
        prog = self.program(info)
        jit = self._match(prog, cfg.jit_processes) or self._match(info.comm, cfg.jit_processes)
        base = os.path.join(self.proc_root, str(info.pid))
        try:
            with open(os.path.join(base, "maps")) as fh:
                maps = parse_maps(fh.read())
        except PermissionError:
            self.stats["permission_denied"] += 1
            return
        except OSError:
            return
        stale = []
        for rng, perms, path in maps:
            cls = classify_mapping(perms, path)
            if cls is None:
                continue
            if cls == "stale":
                stale.append(path[: -len(" (deleted)")])
            elif cls == "memfd":
                name = path[len("/memfd:"):].replace(" (deleted)", "")
                if jit or self._match(name, self._rcfg().allowed_memfd):
                    continue  # container runtimes, .NET / JIT double-mapping use memfd legitimately
                self._flag(info, (info.pid, cls, path), cfg.memfd_score,
                           f"fileless code: {info.describe()} has executable memory mapped from an in-memory "
                           f"file ({path} at {rng})")
            elif cls == "deleted":
                self._flag(info, (info.pid, cls, path), cfg.deleted_score,
                           f"fileless code: {info.describe()} runs code from a deleted file {path}")
            elif cls == "untrusted_lib":
                self._flag(info, (info.pid, cls, path), cfg.untrusted_lib_score,
                           f"injected library: {info.describe()} has {path} mapped as executable code")
            elif cls in WEAK:
                if jit:
                    continue
                if self.learning or self.learn_until is None:
                    self.baseline.setdefault(prog, set()).add(cls)
                elif cls not in self.baseline.get(prog, set()):
                    what = "writable and executable" if cls == "rwx" else "anonymous executable"
                    self._flag(info, (info.pid, cls), cfg.anon_exec_score,
                               f"possible injected code: {info.describe()} has {what} memory at {rng}, which "
                               f"{prog} never had while learning")
        if stale:
            self.restart_needed[f"{prog}[{info.pid}]"] = sorted(set(stale))[:10]
        self._check_preload_env(info, base)

    def _check_preload_env(self, info: ProcInfo, base: str) -> None:
        try:
            with open(os.path.join(base, "environ"), "rb") as fh:
                env = fh.read(256 * 1024)
        except OSError:
            return
        for item in env.split(b"\0"):
            if item.startswith(b"LD_PRELOAD="):
                # only the variable's value is read (a library path), never the rest of the environment
                libs = [x for x in item[11:].decode("utf-8", "replace").replace(":", " ").split() if x]
                bad = [x for x in libs if not x.startswith(SYSTEM_DIRS)]
                if bad:
                    self._flag(info, (info.pid, "ld_preload", tuple(bad)), self.cfg.preload_score,
                               f"library injection: {info.describe()} runs with LD_PRELOAD={':'.join(bad)}")

    def check_preload_file(self) -> None:
        try:
            with open(self.preload_path, "rb") as fh:
                content = fh.read(65536)
        except FileNotFoundError:
            content = b""
        except OSError:
            return
        digest = hashlib.sha256(content).hexdigest()
        if self._preload_hash is None:
            self._preload_hash = digest
            libs = content.decode("utf-8", "replace").split()
            bad = [x for x in libs if not x.startswith(SYSTEM_DIRS) and not x.startswith("#")]
            if bad:
                self._flag(ProcInfo(pid=0, comm="ld.so"), ("preload_file", digest), self.cfg.preload_score,
                           f"system-wide library preload: {self.preload_path} loads {' '.join(bad)} into every program")
            return
        if digest != self._preload_hash:
            self._preload_hash = digest
            listed = content.decode("utf-8", "replace").split()
            self._flag(ProcInfo(pid=0, comm="ld.so"), ("preload_file", digest), min(100, self.cfg.preload_score + 5),
                       f"{self.preload_path} changed (rootkit technique): now loads "
                       f"{' '.join(listed) if listed else '(nothing)'} into every program")
            self._save()

    def _listening(self, targets: List[ProcInfo]) -> Dict[int, Set[int]]:
        """{pid: {listening tcp ports}} for the targets."""
        inodes: Dict[int, int] = {}
        for name in ("tcp", "tcp6"):
            try:
                with open(os.path.join(self.proc_root, "net", name)) as fh:
                    next(fh, None)
                    for line in fh:
                        f = line.split()
                        if len(f) > 9 and f[3] == "0A":
                            inodes[int(f[9])] = int(f[1].rsplit(":", 1)[1], 16)
            except OSError:
                continue
        out: Dict[int, Set[int]] = {}
        for info in targets:
            fd_dir = os.path.join(self.proc_root, str(info.pid), "fd")
            try:
                fds = os.listdir(fd_dir)
            except OSError:
                continue
            for fd in fds:
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if target.startswith("socket:["):
                    port = inodes.get(int(target[8:-1]))
                    if port is not None:
                        out.setdefault(info.pid, set()).add(port)
        return out

    def scan(self) -> dict:
        if self.learn_until is None:
            self.learn_until = self.clock() + self.cfg.learn_period
        targets = self.targets()
        self.restart_needed = {}
        for info in targets:
            self.scan_process(info)
        if self.cfg.check_listening:
            for pid, ports in self._listening(targets).items():
                owner = next((t for t in targets if t.pid == pid), None)
                if owner is None:
                    continue
                info = owner
                prog = self.program(info)
                if self.learning:
                    self.ports.setdefault(prog, set()).update(ports)
                    continue
                for port in sorted(ports - self.ports.get(prog, set())):
                    self._flag(info, (prog, "listen", port), self.cfg.listen_score,
                               f"possible bind shell: {info.describe()} is listening on port {port}, which {prog} "
                               "never used while learning")
        self.check_preload_file()
        self.stats["scans"] += 1
        self.stats["processes"] = len(targets)
        self._save()
        return self.status()

    # ------------------------------------------------------------------ thread
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan()
                self.error = None
            except Exception as exc:  # noqa: BLE001
                self.error = str(exc)
                log.exception("memory scan failed")
            self._stop.wait(self.cfg.interval)

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="pa-memwatch")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def relearn(self) -> dict:
        self.baseline, self.ports = {}, {}
        self.learn_until = self.clock() + self.cfg.learn_period
        self._reported.clear()
        self._save()
        return self.status()

    def status(self) -> dict:
        st = {"enabled": self.cfg.enabled, "learning": self.learning,
              "learning_until": self.learn_until if self.learning else None, **self.stats,
              "programs_learned": len(self.baseline), "restart_needed": self.restart_needed, "error": self.error}
        if self.stats["permission_denied"]:
            st["note"] = ("some processes could not be read: install the host-defense systemd drop-in "
                          "(CAP_SYS_PTRACE) for full coverage")
        return st
