"""Page-cache integrity: catch (and undo) writes into the kernel's cached copy of a file.

A whole family of Linux privilege escalations works the same way: an unprivileged user finds a kernel path
that writes into the page cache of a file they may only read, and changes the cached copy of a setuid
program or of /etc/passwd. The file on disk, its size and its timestamps never change, so nothing that
watches the filesystem notices, and the next ``su`` runs the attacker's code as root. Dirty COW
(CVE-2016-5195), Dirty Pipe (CVE-2022-0847) and Dirty Wrap (CVE-2026-145930) are three different bugs with
this one shape, and the next one will very likely have it too.

What this module checks does not depend on the bug, only on the shape:

* when a setuid/setgid program starts, its content as the kernel now serves it is hashed and compared
  with the content recorded for that file (the FIM baseline, or what was seen the first time here);
* at the same moment, and every ``shields.page_cache_interval``, the account, sudo, PAM, cron and SSH
  files are compared in the same way;
* a difference while size, mode, owner, timestamps and inode are all unchanged is the signature. In block
  mode the poisoned copy is dropped from the page cache (``posix_fadvise(DONTNEED)``: the kernel then reads
  the file from disk again, because such pages were never marked dirty), the result is checked, and the
  setuid program that was just started is killed with everything it started.

It cannot stop the write itself (only the kernel fix can), and an attacker who never starts a setuid program
and never touches these files is not seen.
"""
from __future__ import annotations

import glob
import hashlib
import logging
import os
import signal
import stat
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

# small files that decide who may become root, read by su/sudo/login/sshd/cron
CRITICAL_GLOBS = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*",
                  "/etc/ld.so.preload", "/etc/pam.d/*", "/etc/security/*.conf", "/etc/crontab", "/etc/cron.d/*",
                  "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys")
SETUID_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec",
               "/usr/lib/openssh", "/usr/lib/dbus-1.0", "/usr/lib/polkit-1", "/usr/lib/policykit-1")
MAX_SIZE = 16 * 1024 * 1024
MAX_HASHES_PER_SECOND = 200  # exec storms (build servers) must not turn this into a CPU sink
CRITICAL_EVERY = 1.0         # the critical files are checked at most this often on setuid execs

Meta = Tuple[int, int, int, int, int, int, int]  # size, mode, uid, gid, mtime_ns, ctime_ns, ino


def _meta(st: os.stat_result) -> Meta:
    return (st.st_size, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def drop_cache(path: str) -> bool:
    """Ask the kernel to forget its cached pages of a file (clean pages are simply dropped)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        return True
    except (OSError, AttributeError):
        return False
    finally:
        os.close(fd)


def is_setid(st: os.stat_result) -> bool:
    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & (stat.S_ISUID | stat.S_ISGID))


class PageCacheGuard:
    def __init__(self, mode_getter: Callable[[], str], interval_getter: Callable[[], int],
                 report: Callable[[int, List[str], str, Optional[str]], None],
                 fim_baseline: Optional[Callable[[], Dict[str, list]]] = None,
                 clock: Callable[[], float] = time.time, root: str = "/", proc_root: str = "/proc",
                 hasher: Callable[[str], str] = _sha256, dropper: Callable[[str], bool] = drop_cache,
                 killer: Optional[Callable[[int], List[int]]] = None) -> None:
        self.mode_getter = mode_getter          # off | count | block
        self.interval_getter = interval_getter  # seconds, 0 = only at exec
        self.report = report
        self.fim_baseline = fim_baseline        # FIM's {path: [sha256, size, mode, uid, gid, mtime, ctime, ino]}
        self.clock = clock
        self.root = root
        self.proc_root = proc_root
        self.hash = hasher
        self.drop = dropper
        self.kill = killer or self._kill_tree
        self.known: Dict[str, Tuple[str, Meta]] = {}  # path -> (sha256, meta) first seen here
        self.stats: Dict[str, Any] = {"checks": 0, "tampered": 0, "restored": 0, "killed": 0, "skipped_budget": 0,
                                      "last_scan": None}
        self.recent: List[dict] = []
        self._budget = (0.0, 0)
        self._critical_at = 0.0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------ reference content
    def _path(self, p: str) -> str:
        return os.path.join(self.root, p.lstrip("/")) if self.root != "/" else p

    def reference(self, path: str, meta: Meta) -> Optional[str]:
        """The content hash this file had when it last looked exactly like this on disk, or None if unknown."""
        if self.fim_baseline is not None:
            try:
                entry = (self.fim_baseline() or {}).get(path)
            except Exception:  # noqa: BLE001 - FIM may be rebuilding its baseline
                entry = None
            if entry and isinstance(entry[0], str) and len(entry[0]) == 64 and tuple(entry[1:8]) == meta:
                return entry[0]
        known = self.known.get(path)
        if known is not None and known[1] == meta:
            return known[0]
        return None

    def _take(self) -> bool:
        now = self.clock()
        start, n = self._budget
        if now - start >= 1.0:
            self._budget = (now, 1)
            return True
        if n >= MAX_HASHES_PER_SECOND:
            self.stats["skipped_budget"] += 1
            return False
        self._budget = (start, n + 1)
        return True

    # ------------------------------------------------------------------ checks
    def check(self, path: str, setid_only: bool = False) -> Optional[dict]:
        """Compare one file with its recorded content. Returns a finding, or None when it matches or is unknown."""
        real = self._path(path)
        try:
            st = os.stat(real)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SIZE or (setid_only and not is_setid(st)):
            return None
        if not self._take():
            return None
        meta = _meta(st)
        ref = self.reference(path, meta)
        try:
            now = self.hash(real)
        except OSError:
            return None
        self.stats["checks"] += 1
        if ref is None:
            self.known[path] = (now, meta)  # first sight, or the file really changed on disk (FIM's business)
            if len(self.known) > 20_000:
                self.known.clear()
            return None
        if now == ref:
            return None
        finding = {"path": path, "setid": is_setid(st), "restored": None}
        self.stats["tampered"] += 1
        if self.mode_getter() == "block":
            dropped = self.drop(real)
            try:
                after = self.hash(real)
            except OSError:
                after = None
            finding["restored"] = bool(dropped and after == ref)
            if finding["restored"]:
                self.stats["restored"] += 1
        return finding

    def critical_paths(self) -> List[str]:
        out: List[str] = []
        for g in CRITICAL_GLOBS:
            if any(c in g for c in "*?["):
                base = self._path(g)
                for p in sorted(glob.glob(base))[:200]:
                    out.append("/" + os.path.relpath(p, self.root).lstrip("./") if self.root != "/" else p)
            else:
                out.append(g)
        return out

    def setid_paths(self) -> List[str]:
        out: List[str] = []
        for d in SETUID_DIRS:
            real = self._path(d)
            try:
                names = os.listdir(real)
            except OSError:
                continue
            for name in names:
                try:
                    st = os.lstat(os.path.join(real, name))
                except OSError:
                    continue
                if is_setid(st):
                    out.append(os.path.join(d, name))
        if self.fim_baseline is not None:
            try:
                for p, e in (self.fim_baseline() or {}).items():
                    if len(e) > 2 and isinstance(e[2], int) and is_setid_mode(e[2]) and p not in out:
                        out.append(p)
            except Exception:  # noqa: BLE001 - FIM may be rebuilding its baseline
                log.debug("page cache: FIM baseline unavailable", exc_info=True)
        return out

    def _alert(self, f: dict, why: str, proc=None, killed: Optional[List[int]] = None) -> None:
        path = f["path"]
        if f["restored"] is None:
            action = "seen, not changed (count mode): the cached copy stays until the next reboot or eviction"
        elif f["restored"]:
            action = "BLOCKED: the poisoned copy was dropped and the file now reads as on disk again"
        else:
            action = ("BLOCKED, but the content still differs after dropping the cache: the file itself was "
                      "rewritten with its timestamps restored")
        who = f" ({proc.comm}[{proc.pid}] started it, uid {proc.uid})" if proc is not None else ""
        reasons = [f"privilege escalation: page-cache tampering: {path} reads differently from what was recorded, "
                   f"while its size, mode, owner, timestamps and inode are unchanged{who}. This is what Dirty Pipe, "
                   f"Dirty COW and Dirty Wrap do. {why}", f"page-cache-integrity shield: {action}"]
        if killed:
            reasons.append(f"killed the setuid program and what it started: pids {', '.join(map(str, killed))}")
        rec = {"ts": self.clock(), "path": path, "restored": f["restored"], "killed": killed or [],
               "process": f"{proc.comm}[{proc.pid}]" if proc is not None else None}
        with self._lock:
            self.recent = ([rec] + self.recent)[:50]
        self.report(95, reasons, f"page-cache-integrity {path}", proc.comm if proc is not None else None)

    def on_exec(self, child, parent=None) -> None:
        """Runtime-monitor exec hook: judge a setuid program before (or as soon as) it runs."""
        mode = self.mode_getter()
        if mode == "off" or not child.exe or child.exe.startswith("/memfd:") or child.exe.endswith(" (deleted)"):
            return
        try:
            st = os.stat(self._path(child.exe))
        except OSError:
            return
        if not is_setid(st):
            return
        findings = []
        f = self.check(child.exe, setid_only=True)
        if f is not None:
            findings.append((f, "The setuid program being started is the poisoned file."))
        now = self.clock()
        if now - self._critical_at >= CRITICAL_EVERY:
            self._critical_at = now
            for p in self.critical_paths():
                g = self.check(p)
                if g is not None:
                    findings.append((g, f"A setuid program ({child.exe}) was started while it was poisoned."))
        if not findings:
            return
        killed = self.kill(child.pid) if mode == "block" else []
        if killed:
            self.stats["killed"] += 1
        for g, why in findings:
            self._alert(g, why, child, killed)

    def scan(self) -> int:
        """Check every critical file and setuid program once. Returns the number of findings."""
        if self.mode_getter() == "off":
            return 0
        n = 0
        for p in self.critical_paths() + self.setid_paths():
            f = self.check(p)
            if f is not None:
                n += 1
                self._alert(f, "Found by the periodic check.")
        self.stats["last_scan"] = self.clock()
        return n

    # ------------------------------------------------------------------ killing
    def _children(self) -> Dict[int, List[int]]:
        kids: Dict[int, List[int]] = {}
        try:
            pids = [int(p) for p in os.listdir(self.proc_root) if p.isdigit()]
        except OSError:
            return kids
        for pid in pids:
            try:
                with open(os.path.join(self.proc_root, str(pid), "stat")) as fh:
                    ppid = int(fh.read().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                continue
            kids.setdefault(ppid, []).append(pid)
        return kids

    def _kill_tree(self, pid: int) -> List[int]:
        if pid <= 1 or pid == os.getpid():
            return []
        kids = self._children()
        order: List[int] = []
        todo = [pid]
        while todo and len(order) < 512:
            p = todo.pop()
            order.append(p)
            todo += kids.get(p, [])
        done = []
        for p in order:
            try:
                os.kill(p, signal.SIGKILL)
                done.append(p)
            except OSError:
                continue
        return done

    # ------------------------------------------------------------------ lifecycle
    def _loop(self) -> None:
        next_at = 0.0
        while not self._stop.wait(5):
            interval = self.interval_getter()
            if not interval or self.clock() < next_at:
                continue
            next_at = self.clock() + interval
            try:
                self.scan()
            except Exception:  # noqa: BLE001
                log.exception("page-cache check failed")

    def start(self) -> None:
        if self._thread is None:
            try:
                self.scan()  # records what everything reads as now
            except Exception:  # noqa: BLE001
                log.exception("page-cache baseline failed")
            self._thread = threading.Thread(target=self._loop, daemon=True, name="pa-pagecache")
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        return {**self.stats, "known": len(self.known), "recent": list(self.recent[:10])}


def is_setid_mode(mode: int) -> bool:
    return stat.S_ISREG(mode) and bool(mode & (stat.S_ISUID | stat.S_ISGID))
