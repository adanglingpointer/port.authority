"""Real-time in-memory attack detection through the pa-ebpf agent (agent/ in the repository).

The daemon starts ``pa-ebpf`` as a child process and talks to it in JSON lines. The agent's
kernel programs report, as they happen:

===========================================  ====================================================
code in *anonymous* memory asks for          ``shellcode_score`` (95): shellcode / a reflective
executable memory (mprotect/mmap PROT_EXEC)   loader running from injected memory; works even
                                              inside JIT runtimes, because JITs ask from their
                                              own library, not from anonymous code
executable memory from an in-memory file     ``memfd_score`` (90)
new executable anonymous memory in a         ``execmem_score`` (80), after ``learn_period``
non-JIT service
another process reads/writes a service's     ``inject_score`` (95): ptrace, process_vm_writev,
memory                                        /proc/<pid>/mem (credential dumping, injection)
a non-root task made root by                 ``creds_score`` (95): kernel exploits call
``commit_creds`` without a setuid program     commit_creds directly
a service opens a sensitive file it never    ``file_score`` (85); ``persistence_score`` (90)
opened while learning                         when opened for writing
a service connects somewhere new             ``connect_score`` (70)
a site's process opens a file in another     ``site_score`` (90): one hacked site reading or
site's folders                                planting files in its neighbours (sites.py)
===========================================  ====================================================

With kernel blocking on and the BPF LSM active, the kernel *denies* executable anonymous/memfd
memory to services that never needed it while learning (never JIT runtimes), and attach-mode memory
access to services from anything but root-run debuggers. Blocking is attached to the agent process:
if the daemon or agent stops, the kernel removes it.

``ebpf.block = "auto"`` (the default) turns this on by itself where the BPF LSM is loaded, once
``learn_period`` is over, while the daemon is in selective or enforce mode; in monitor mode it only reports.
``true`` blocks wherever the BPF LSM is loaded (memory access at once, executable memory after learning);
``false`` never blocks. Switching to ``false`` and reloading lifts every block within ``sync_interval``.

Every finding goes through ``pipeline.report`` (sensor ``ebpf``), so correlation links it to the
exploit that caused it, and playbooks can suspend or kill the process.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import threading
import time
from typing import TYPE_CHECKING, Callable, Dict, List, Optional, Set, Tuple

from ..config import EbpfConfig, MemoryConfig, RuntimeConfig
from .runtime import ProcInfo, read_proc
from ..fsutil import atomic_write_json, load_state, need, need_all

if TYPE_CHECKING:  # pragma: no cover
    from ..sites import SiteTable

log = logging.getLogger(__name__)

F_WATCH, F_PROTECT, F_BLOCK_EXECMEM, F_BLOCK_INJECT = 1, 2, 4, 8
LSM_LIST = "/sys/kernel/security/lsm"  # the kernel's active security modules (securityfs)
SEARCH_PATHS = ("/usr/lib/port-authority/pa-ebpf", "/usr/libexec/port-authority/pa-ebpf",
                "/opt/port-authority/bin/pa-ebpf")
PERSISTENCE = ("/etc/cron", "/var/spool/cron", "/etc/systemd/", "/lib/systemd/", "/etc/profile.d/", "/root/.ssh/",
               "/etc/ld.so.preload", "/etc/pam.d/", "/etc/sudoers", "/root/.bashrc", "/root/.profile")
_HOME_SSH = re.compile(r"^/home/[^/]+/\.ssh/")
_PROC_PID = re.compile(r"^/proc/\d+/")


def find_binary(configured: str = "") -> Optional[str]:
    if configured:
        return configured if os.access(configured, os.X_OK) else None
    for p in SEARCH_PATHS:
        if os.access(p, os.X_OK):
            return p
    return shutil.which("pa-ebpf")


RUNTIME_SOCKETS = ("docker.sock", "containerd.sock", "podman.sock", "crio.sock", "kubelet.sock")


def path_class(path: str) -> str:
    """Generalise a path for learning: per-user and per-pid parts are masked."""
    path = _HOME_SSH.sub("/home/*/.ssh/", path)
    return _PROC_PID.sub("/proc/*/", path)


def dest_class(addr: str, port: int) -> Optional[str]:
    """The /24 (/48) and port a connection went to, or None when there is nothing to judge. Port 0 is never a
    connection: glibc's getaddrinfo() connects a UDP socket to port 0 to choose the source address it would use
    (RFC 6724 sorting) and sends nothing (live, 26 Dec 2026: Postfix smtpd "connected to" Cloudflare :0 twice
    while resolving a client's name)."""
    if port == 0:
        return None
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified:
        return None
    net = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False)
    return f"{net}:{port}"


def setuid_root(exe: str, pid: Optional[int] = None, proc_root: str = "/proc") -> bool:
    """Is the program a setuid-root file? /proc/<pid>/exe is tried first: it reaches the file in the process's
    own mount namespace, so this also works when port.authority runs in a container (pid: host) and the
    program's path does not exist there (Plesk's /opt/psa/admin/bin/* seen from the port.authority image)."""
    candidates = ([f"{proc_root}/{pid}/exe"] if pid else []) + ([exe.replace(" (deleted)", "")] if exe else [])
    for path in candidates:
        try:
            st = os.stat(path)
        except OSError:
            continue
        return st.st_uid == 0 and bool(st.st_mode & stat.S_ISUID)
    return False


def _not_permitted(error: Optional[str]) -> bool:
    e = (error or "").lower()
    return "operation not permitted" in e or "permission denied" in e


def kernel_too_old(release: str) -> Optional[str]:
    """Why the agent cannot run on this kernel at all, or None. Its event map is a BPF ring buffer, which
    arrived in Linux 5.8 (the BPF LSM, for blocking, in 5.7)."""
    m = re.match(r"(\d+)\.(\d+)", release or "")
    if m and (int(m.group(1)), int(m.group(2))) < (5, 8):
        return f"the eBPF agent needs Linux 5.8 or newer (kernel {release})"
    return None


class EbpfSensor:
    def __init__(self, cfg_getter: Callable[[], EbpfConfig], runtime_cfg_getter: Callable[[], RuntimeConfig],
                 memory_cfg_getter: Callable[[], MemoryConfig], report: Callable[[ProcInfo, int, str], None],
                 state_dir: Optional[str] = None, popen: Callable = subprocess.Popen,
                 clock: Callable[[], float] = time.time, proc_root: str = "/proc",
                 shields_only: bool = False, mode_getter: Callable[[], str] = lambda: "enforce",
                 host_root: str = "/", daemon_cfg_getter: Optional[Callable[[], object]] = None) -> None:
        self._cfg = cfg_getter
        self._mode = mode_getter  # the daemon mode: block = "auto" only blocks in selective/enforce
        self.kernel_release = os.uname().release
        self.shields_only = shields_only  # run the agent for the CVE shields only (no detection hooks)
        self.on_shield: Optional[Callable[[dict], None]] = None
        self.on_ready: List[Callable[[], None]] = []
        self._rcfg = runtime_cfg_getter
        self._mcfg = memory_cfg_getter
        self.report = report
        self.popen = popen
        self.clock = clock
        self.proc_root = proc_root
        self.path = os.path.join(state_dir, "ebpf_baseline.json") if state_dir else None
        self.proc: Optional[subprocess.Popen] = None
        self.ready: Optional[dict] = None
        self.error: Optional[str] = None
        self.watched: Dict[int, int] = {}
        self.learn_until: Optional[float] = None
        self.baseline: Dict[str, Dict[str, Set[str]]] = {}  # program -> {"execmem"|"files"|"dests": set}
        self.stats = {"events": 0, "findings": 0, "blocked": 0, "restarts": 0}
        self.extra_flags: Optional[Callable[[int], int]] = None  # pid -> F_* flags to add (Kubernetes policies)
        self._reported: Set[tuple] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._dirty = False
        self.host_root = host_root
        self._daemon_cfg = daemon_cfg_getter
        self.sites: Optional[SiteTable] = None  # looked up every site_refresh
        self._sites_at = 0.0
        self._sites_sent: Optional[dict] = None
        self._load()

    @property
    def cfg(self) -> EbpfConfig:
        return self._cfg()

    def _root(self, daemon_cfg: object = None) -> str:
        """Where the host's / is for site discovery: given explicitly, else [compliance] host_root, which a
        container sets to where it mounts the host's / read-only (the image itself has no site folders)."""
        if self.host_root != "/":
            return self.host_root
        root = getattr(getattr(daemon_cfg, "compliance", None), "host_root", "/")
        return root if isinstance(root, str) and root.startswith("/") else "/"

    # ------------------------------------------------------------------ baseline
    def _load(self) -> None:
        def parse(data: dict):
            until = need(data.get("learn_until"), (int, float, type(None)), "learn_until")
            return until, {p: {k: set(need_all(need(v, list, k), (str, int), k)) for k, v in need(d, dict, p).items()}
                           for p, d in need(data.get("programs", {}), dict, "programs").items()}
        loaded = load_state(self.path, "eBPF behaviour baseline", parse)
        if loaded:
            self.learn_until, self.baseline = loaded

    def save(self) -> None:
        if not self.path or not self._dirty:
            return
        data = {"learn_until": self.learn_until,
                "programs": {p: {k: sorted(v) for k, v in d.items()} for p, d in self.baseline.items()}}
        atomic_write_json(self.path, data, what="eBPF behaviour baseline")
        self._dirty = False

    @property
    def learning(self) -> bool:
        return self.learn_until is None or self.clock() < self.learn_until

    def _learned(self, prog: str, kind: str, value: str) -> bool:
        """During learning, remember value and return True; afterwards, True only if it was seen."""
        if self.learn_until is None:
            self.learn_until = self.clock() + self.cfg.learn_period
            self._dirty = True
        seen = self.baseline.setdefault(prog, {}).setdefault(kind, set())
        if self.learning:
            if value not in seen and len(seen) < 5000:
                seen.add(value)
                self._dirty = True
            return True
        return value in seen

    def relearn(self) -> dict:
        self.baseline = {}
        self.learn_until = self.clock() + self.cfg.learn_period
        self._dirty = True
        self._reported.clear()
        self.save()
        return self.status()

    # ------------------------------------------------------------------ process selection
    @staticmethod
    def _match(name: str, patterns) -> bool:
        return any(fnmatch.fnmatch(name, p) for p in patterns)

    @staticmethod
    def program(info: ProcInfo) -> str:
        return os.path.basename(info.exe.replace(" (deleted)", "")) or info.comm

    def _jit(self, info: ProcInfo) -> bool:
        jit = self._mcfg().jit_processes
        return self._match(self.program(info), jit) or self._match(info.comm, jit)

    def block_state(self) -> Tuple[bool, str]:
        """(blocking now, why). Blocking needs the agent's BPF LSM programs loaded (``ready.blocking``)."""
        cfg = self.cfg
        if cfg.block is False:
            return False, "off ([ebpf] block = false)"
        too_old = kernel_too_old(self.kernel_release)
        if too_old:
            return False, too_old
        if self.ready is None and self.error:
            return False, f"agent not running: {self.error}"
        if not (self.ready and self.ready.get("blocking")):
            if self.ready is not None and not self.ready.get("bpf_lsm", True):
                if not os.path.exists(LSM_LIST):
                    # securityfs is not mounted here (a container without /sys/kernel/security):
                    # the host may well have the BPF LSM, the agent just cannot see it
                    return False, (f"cannot read {LSM_LIST}: mount /sys/kernel/security into the container "
                                   "(read-only) so the agent can see whether the BPF LSM is loaded")
                return False, "BPF LSM not loaded (add bpf to lsm= on the kernel command line)"
            return False, "unavailable (BPF LSM inactive or not permitted)"
        if cfg.block is True:
            return True, "on ([ebpf] block = true)"
        if self.learning:
            return False, "waiting for learning to finish (block = \"auto\")"
        mode = self._mode()
        if mode not in ("selective", "enforce"):
            return False, f"{mode} mode: reporting only (block = \"auto\" blocks in selective and enforce mode)"
        return True, "on (block = \"auto\": BPF LSM loaded, learning done)"

    def desired(self) -> Dict[int, int]:
        """pid -> flags for every process that should be watched/protected/blocked right now."""
        import pwd
        rcfg = self._rcfg()
        uids = set()
        for name in rcfg.service_users:
            try:
                uids.add(pwd.getpwnam(name).pw_uid)
            except KeyError:
                continue
        out: Dict[int, int] = {}
        try:
            pids = [int(p) for p in os.listdir(self.proc_root) if p.isdigit()]
        except OSError:
            return out
        blocking = self.block_state()[0]
        for pid in pids:
            if pid == os.getpid() or (self.proc is not None and pid == self.proc.pid):
                continue
            info = read_proc(pid, self.proc_root)
            if info is None or (not info.exe and not info.cmdline):
                continue
            names = {info.comm, self.program(info)} - {""}
            flags = 0
            if any(self._match(n, rcfg.service_processes) for n in names) or info.uid in uids:
                flags = F_WATCH | F_PROTECT
            elif any(self._match(n, rcfg.masquerade_names) for n in names):
                flags = F_PROTECT  # sshd, systemd, ...: guard their memory, don't watch their activity
            extra = self.extra_flags(pid) if self.extra_flags is not None else 0  # e.g. Kubernetes policies
            flags |= extra & (F_WATCH | F_PROTECT)
            if not flags:
                continue
            if blocking:
                flags |= F_BLOCK_INJECT | (extra & F_BLOCK_EXECMEM)
                prog = self.program(info)
                if flags & F_WATCH and not self._jit(info) and not self.learning \
                        and not self.baseline.get(prog, {}).get("execmem"):
                    flags |= F_BLOCK_EXECMEM  # it never needed executable anonymous memory
            out[pid] = flags
        return out

    def sync(self) -> int:
        want = self.desired()
        changes = 0
        for pid, flags in want.items():
            if self.watched.get(pid) != flags:
                self.send({"op": "watch", "pid": pid, "flags": flags})
                changes += 1
        for pid in set(self.watched) - set(want):
            self.send({"op": "unwatch", "pid": pid})
            changes += 1
        self.watched = want
        return changes

    # ------------------------------------------------------------------ site boundaries
    def site_mode(self) -> Tuple[int, str]:
        """(0 off / 1 report / 2 block, why)."""
        cfg = self.cfg
        if not cfg.site_boundaries:
            return 0, "off ([ebpf] site_boundaries = false)"
        if not cfg.site_block:
            return 1, "reporting (set [ebpf] site_block = true to refuse crossings)"
        hook = ((self.ready or {}).get("hooks") or {}).get("pa_lsm_file_open", "")
        if hook != "lsm":
            return 1, "reporting: site blocking needs the BPF LSM (" + (hook or "pa_lsm_file_open not loaded") + ")"
        blocking, why = self.block_state()
        if not blocking:
            return 1, f"reporting: kernel blocking is not active ({why})"
        return 2, "blocking"

    def sync_sites(self, force: bool = False) -> bool:
        """Look the sites up again when due and send the table to the agent if it changed."""
        if self.shields_only or self.proc is None:
            return False
        cfg = self.cfg
        now = self.clock()
        table = self.sites
        if force or table is None or now - self._sites_at >= cfg.site_refresh:
            from ..sca import Host
            from ..sites import discover
            daemon_cfg = self._daemon_cfg() if self._daemon_cfg is not None else None
            table = self.sites = discover(Host(self._root(daemon_cfg), daemon_cfg=daemon_cfg), cfg.sites,
                                          cfg.site_shared)
            self._sites_at = now
        mode = self.site_mode()[0]
        cmd = table.agent_command(mode, cfg.site_allow)
        if not force and cmd == self._sites_sent:
            return False
        self.send(cmd)
        self._sites_sent = cmd
        return True

    # ------------------------------------------------------------------ agent process
    def send(self, obj: dict) -> None:
        if self.proc is None or self.proc.stdin is None:
            return
        try:
            self.proc.stdin.write(json.dumps(obj) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass

    def _spawn(self) -> bool:
        binary = find_binary(self.cfg.binary)
        if binary is None:
            self.error = ("pa-ebpf agent not found (install a package that includes it, or build agent/ and set "
                          "ebpf.binary)")
            return False
        args = [binary] + (["--shields-only"] if self.shields_only else ["--block"] if self.cfg.block else [])
        self.proc = self.popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               text=True, bufsize=1)
        line = self.proc.stdout.readline() if self.proc.stdout is not None else ""
        try:
            msg = json.loads(line) if line else {"type": "fatal", "error": "agent exited during start-up"}
        except ValueError:
            msg = {"type": "fatal", "error": f"unexpected agent output: {line[:200]!r}"}
        if msg.get("type") != "ready":
            self.error = f"pa-ebpf could not start: {msg.get('error', msg)}"
            self.proc.kill()
            self.proc = None
            return False
        self.ready = msg
        self.error = None
        self.watched = {}
        if self.learn_until is None and not self.shields_only:
            # learning starts when the agent first runs, not at the first event (a quiet host would never finish)
            self.learn_until = self.clock() + self.cfg.learn_period
            self._dirty = True
            self.save()
        if not self.shields_only:
            self.send({"op": "prefixes", "list": list(self.cfg.sensitive_paths)})
            self.send({"op": "debuggers", "list": [d[:15] for d in self._rcfg().debuggers if "*" not in d]})
            try:
                self.sync_sites(force=True)
            except Exception:  # noqa: BLE001 - a site lookup problem must not stop the agent
                log.exception("pa-ebpf: site lookup failed")
        for callback in list(self.on_ready):
            callback()
        found = msg.get("hooks")
        hooks: Dict[str, str] = found if isinstance(found, dict) else {}
        missing = [k for k, v in hooks.items() if v.startswith("unavailable")
                   and not k.startswith("pa_lsm")]
        if missing:
            log.warning("pa-ebpf: hooks unavailable on this kernel: %s", ", ".join(missing))
        if self.cfg.block is True and not msg.get("blocking") and not self.shields_only:
            log.warning("pa-ebpf: blocking requested but not available (BPF LSM inactive or not permitted)")
        elif self.cfg.block == "auto" and msg.get("blocking") and not self.shields_only:
            log.info("pa-ebpf: BPF LSM loaded; kernel blocking turns on after learning, in selective/enforce mode")
        log.info("pa-ebpf agent %s running (%s)", msg.get("version"),
                 ", ".join(f"{k}={v}" for k, v in sorted(hooks.items()) if not v.startswith("unav")))
        return True

    def _reader(self) -> None:
        proc = self.proc
        if proc is None or proc.stdout is None:
            return
        for line in proc.stdout:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            try:
                self.handle(ev)
            except Exception:  # noqa: BLE001
                log.exception("pa-ebpf event handling failed")
        if not self._stop.is_set():
            self.error = "pa-ebpf agent stopped unexpectedly"

    def _run(self) -> None:
        backoff = 5
        while not self._stop.is_set():
            if self.proc is None or self.proc.poll() is not None:
                if self.proc is not None:
                    self.stats["restarts"] += 1
                if not self._spawn():
                    if _not_permitted(self.error):
                        # Will not fix itself: typical in a container (kernel < 5.8 needs CAP_SYS_ADMIN for BPF,
                        # < 5.11 a raised memlock limit). Say so once instead of an ERROR every few minutes.
                        self.error = (self.error or "") + (
                            " -- eBPF is not permitted here; running without it (in Docker on kernels "
                            "before 5.11 add cap_add SYS_ADMIN and ulimits memlock -1, or leave it off)")
                        log.warning("%s", self.error)
                        return
                    log.error("%s", self.error)
                    if self._stop.wait(min(backoff, 300)):
                        return
                    backoff *= 2
                    continue
                backoff = 5
                threading.Thread(target=self._reader, daemon=True, name="pa-ebpf-reader").start()
            try:
                if not self.shields_only:
                    self.sync()
                    self.sync_sites()
                    self.save()
            except Exception:  # noqa: BLE001
                log.exception("pa-ebpf sync failed")
            self._stop.wait(self.cfg.sync_interval)

    def start(self) -> None:
        self._stop.clear()
        threading.Thread(target=self._run, daemon=True, name="pa-ebpf").start()

    def stop(self) -> None:
        self._stop.set()
        if self.proc is not None:
            try:
                self.proc.stdin.close()  # type: ignore[union-attr]  # the agent exits and the kernel detaches every program
                self.proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                self.proc.kill()
        if not self.shields_only:
            self.save()

    def check(self) -> dict:
        binary = find_binary(self.cfg.binary)
        if binary is None:
            return {"error": "pa-ebpf agent not found"}
        out = subprocess.run([binary, "--check"], capture_output=True, text=True, timeout=60, check=False)
        try:
            return json.loads(out.stdout.splitlines()[-1])
        except (ValueError, IndexError):
            return {"error": (out.stderr or out.stdout)[:500]}

    # ------------------------------------------------------------------ scoring
    def _flag(self, info: ProcInfo, key: tuple, score: int, reason: str) -> None:
        if not score or key in self._reported:
            return
        self._reported.add(key)
        if len(self._reported) > 50_000:
            self._reported.clear()
        self.stats["findings"] += 1
        self.report(info, score, reason)

    def _info(self, ev: dict, pid_key: str = "pid", comm_key: str = "comm", exe_key: str = "exe") -> ProcInfo:
        pid = int(ev.get(pid_key) or 0)
        info = read_proc(pid, self.proc_root) if pid else None
        if info is None:
            info = ProcInfo(pid=pid, uid=int(ev.get("uid", -1)) if pid_key == "pid" else -1,
                            comm=ev.get(comm_key) or "", exe=ev.get(exe_key) or "")
        return info

    def handle(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind in ("ready", "stats", "check"):
            return
        if kind in ("error", "fatal"):
            log.warning("pa-ebpf: %s", ev.get("error"))
            return
        if kind == "shield":
            if self.on_shield is not None:
                self.on_shield(ev)
            return
        self.stats["events"] += 1
        cfg = self.cfg
        info = self._info(ev)
        prog = self.program(info)
        if kind == "execmem":
            allowed_memfd = self._rcfg().allowed_memfd
            if ev.get("caller_anon"):
                self._flag(info, (info.pid, "shellcode"), cfg.shellcode_score,
                           f"shellcode: code running from anonymous memory in {info.describe()} asked for executable "
                           f"memory (caller {ev.get('caller') or ev.get('ip_region') or ev.get('ret')})")
            elif ev.get("kind") == "memfd":
                name = (ev.get("memfd") or "").replace("memfd:", "")
                if not self._match(name, allowed_memfd) and not self._jit(info):
                    self._flag(info, (info.pid, "memfd", name), cfg.memfd_score,
                               f"fileless code: {info.describe()} mapped in-memory file memfd:{name} as executable")
            elif not self._jit(info) and not self._learned(prog, "execmem", "anon"):
                self._flag(info, (info.pid, "execmem"), cfg.execmem_score,
                           f"possible injected code: {info.describe()} created executable anonymous memory, which "
                           f"{prog} never did while learning")
        elif kind == "memaccess":
            target = self._info(ev, "target", "target_comm", "target_exe")
            debugger = self._match(ev.get("comm") or "", self._rcfg().debuggers)
            score = 45 if debugger and int(ev.get("uid", -1)) == 0 else cfg.inject_score
            self._flag(info, (info.pid, "memaccess", target.pid), score,
                       f"process memory access: {info.describe()} ({info.exe or ev.get('comm')}) opened the memory of "
                       f"{target.describe()} for reading/writing (ptrace, process_vm_* or /proc/<pid>/mem)")
        elif kind == "creds":
            # the agent judges the program file in the kernel (setuid_exe); the path check is for older agents
            if ev.get("setuid_exe") or setuid_root(info.exe, info.pid, self.proc_root):
                return
            self._flag(info, (info.pid, "creds"), cfg.creds_score,
                       f"kernel-level privilege escalation: {info.describe()} (uid {ev.get('old_uid')}) was made root "
                       f"by commit_creds without running a setuid program ({info.exe or info.comm})")
        elif kind == "file":
            path = ev.get("path") or ""
            cls = path_class(path)
            write = bool(ev.get("write"))
            if self._learned(prog, "files", f"{'w' if write else 'r'}:{cls}"):
                return
            persistent = write and (cls.startswith(PERSISTENCE) or cls.startswith("/home/*/.ssh/"))
            score = cfg.persistence_score if persistent else cfg.file_score
            what = "wrote to" if write else "opened"
            self._flag(info, (prog, "file", cls, write), score,
                       f"{'persistence' if persistent else 'sensitive file access'}: {info.describe()} {what} {path}, "
                       f"which {prog} never did while learning")
        elif kind == "connect" and ev.get("unix"):
            # only sockets under sensitive_paths reach here (the agent filters): container runtime APIs
            path = str(ev.get("unix"))
            if self._learned(prog, "dests", f"unix:{path}"):
                return
            runtime = path.endswith(RUNTIME_SOCKETS)
            self._flag(info, (prog, "unix", path), max(cfg.persistence_score, 90) if runtime else cfg.file_score,
                       f"privilege escalation: {info.describe()} connected to {path}"
                       + (", the container runtime's API: whoever uses it can start a container with the host's "
                          "root filesystem" if runtime else "") + f", which {prog} never did while learning")
        elif kind == "connect":
            dest = dest_class(ev.get("addr") or "", int(ev.get("port") or 0))
            if dest is None or self._learned(prog, "dests", dest):
                return
            self._flag(info, (prog, "connect", dest), cfg.connect_score,
                       f"unusual connection: {info.describe()} connected to {ev.get('addr')}:{ev.get('port')}, a "
                       f"destination {prog} never used while learning")
        elif kind in ("site", "blocked_site"):
            table = self.sites
            own = table.name_of(int(ev.get("site") or 0)) if table else f"site {ev.get('site')}"
            other = table.name_of(int(ev.get("other_site") or 0)) if table else f"site {ev.get('other_site')}"
            blocked = kind == "blocked_site"
            if blocked:
                self.stats["blocked"] += 1
            what = "write to" if ev.get("write") else "read"
            verb = f"was refused a {what}" if blocked else ("wrote to" if ev.get("write") else "opened")
            self._flag(info, (info.pid, kind, ev.get("other_site"), ev.get("write")), cfg.site_score,
                       f"{'BLOCKED ' if blocked else ''}cross-site file access: {info.describe()} of site {own} "
                       f"{verb} {ev.get('path')}, which belongs to site {other}")
        elif kind in ("blocked_execmem", "blocked_inject"):
            self.stats["blocked"] += 1
            if kind == "blocked_execmem":
                reason = (f"BLOCKED executable memory in {info.describe()}"
                          + (" requested by code in anonymous memory (shellcode)" if ev.get("caller_anon") else ""))
            else:
                target = self._info(ev, "target", "target_comm", "target_exe")
                reason = f"BLOCKED {info.describe()} from accessing the memory of {target.describe()}"
            self._flag(info, (info.pid, kind, ev.get("target")), max(cfg.shellcode_score, cfg.inject_score), reason)

    def status(self) -> dict:
        hooks = (self.ready or {}).get("hooks", {})
        blocking, why = self.block_state()
        return {"enabled": self.cfg.enabled, "running": self.proc is not None and self.proc.poll() is None,
                "error": self.error, "blocking": blocking, "blocking_possible": bool((self.ready or {}).get("blocking")),
                "block_setting": self.cfg.block, "block_state": why,
                "block_requested": self.cfg.block is not False, "learning": self.learning,
                "learning_until": self.learn_until if self.learning else None,
                "hooks": hooks, "watched": sum(1 for f in self.watched.values() if f & F_WATCH),
                "protected": len(self.watched),
                "blocking_execmem": sum(1 for f in self.watched.values() if f & F_BLOCK_EXECMEM),
                "sites": len(self.sites.sites) if self.sites else 0, "site_state": self.site_mode()[1], **self.stats}

    def sites_report(self) -> dict:
        table = self.sites
        if table is None:
            from ..sca import Host
            from ..sites import discover
            daemon_cfg = self._daemon_cfg() if self._daemon_cfg is not None else None
            table = discover(Host(self._root(daemon_cfg), daemon_cfg=daemon_cfg), self.cfg.sites,
                             self.cfg.site_shared)
        return {"state": self.site_mode()[1], "sites": table.summary(), "shared": table.shared,
                "skipped": table.skipped, "allow": list(self.cfg.site_allow)}

    def skip_kernel_uid_events(self) -> bool:
        """The commit_creds hook supersedes the proc-connector uid check (no double alerts)."""
        return bool(self.ready) and not str((self.ready or {}).get("hooks", {}).get("creds", "u")).startswith("unav")


__all__ = ["EbpfSensor", "find_binary", "kernel_too_old", "F_WATCH", "F_PROTECT", "F_BLOCK_EXECMEM", "F_BLOCK_INJECT"]
