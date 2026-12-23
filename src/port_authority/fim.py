"""File integrity monitoring (FIM).

A baseline of SHA-256, size, mode, owner and inode for every file under ``fim.paths`` is kept in
``<state_dir>/fim_baseline.json.gz``. Changes are found by periodic scans and, with
``realtime = true``, within seconds through inotify. Each change is scored by what it means:

* a system binary whose content no longer matches the checksum its package shipped (dpkg, rpm, apk
  and pacman are checked), or a new unpackaged file in a binary directory;
* new setuid/setgid files; files made world-writable;
* persistence and credential files: ``/etc/ld.so.preload``, ``authorized_keys``, ``sudoers``, PAM,
  cron, systemd units, ``passwd``/``shadow``;
* new or changed scripts in web roots are handed to the malware scanner (web shells).

Updates done by the package manager are recognised (the new file matches the package database), so
routine upgrades don't page anyone. After reporting, the baseline is updated, so each change is
reported once.
"""
from __future__ import annotations

import base64
import fnmatch
import gzip
import hashlib
import json
import logging
import os
import stat
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from .fsutil import atomic_write, load_state, need, need_all

log = logging.getLogger(__name__)

BIN_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/lib/", "/lib64/",
            "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/boot/")
# (glob, score for a change, label)
CRITICAL: List[Tuple[str, int, str]] = [
    ("/etc/ld.so.preload", 95, "dynamic linker preload list (library injection into every process)"),
    ("*/.ssh/authorized_keys*", 80, "SSH authorized_keys (persistent login)"),
    ("/etc/sudoers", 80, "sudoers"), ("/etc/sudoers.d/*", 80, "sudoers"),
    ("/etc/pam.d/*", 80, "PAM authentication stack"), ("/etc/security/*", 60, "PAM security config"),
    ("/etc/passwd", 75, "accounts (/etc/passwd)"), ("/etc/shadow", 75, "password hashes (/etc/shadow)"),
    ("/etc/group", 60, "groups"), ("/etc/gshadow", 60, "group passwords"),
    ("/etc/cron*", 70, "cron job"), ("/var/spool/cron/*", 70, "user crontab"),
    ("/etc/systemd/system/*", 65, "systemd unit"), ("/usr/lib/systemd/system/*", 55, "systemd unit"),
    ("/etc/rc.local", 70, "boot script"), ("/etc/init.d/*", 60, "init script"),
    ("/etc/ssh/sshd_config*", 60, "SSH server config"), ("/etc/hosts", 45, "hosts file"),
    ("/etc/resolv.conf", 30, "DNS resolver config"), ("/etc/profile*", 55, "login shell profile"),
    ("/etc/bash.bashrc", 55, "shell rc"), ("*/.bashrc", 45, "shell rc"), ("*/.profile", 45, "shell profile"),
    ("/etc/modules-load.d/*", 70, "kernel modules loaded at boot"), ("/etc/modprobe.d/*", 55, "modprobe config"),
    ("/etc/port-authority/*", 70, "port.authority's own configuration"),
]

IN_ATTRIB, IN_CLOSE_WRITE, IN_MOVED_FROM, IN_MOVED_TO = 0x004, 0x008, 0x040, 0x080
IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_Q_OVERFLOW, IN_ISDIR = 0x100, 0x200, 0x400, 0x4000, 0x40000000
FIM_MASK = IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE


# ----------------------------------------------------------------------------- package databases
class PackageDB:
    """Which package owns a file, and the checksum it shipped with (dpkg, rpm, apk, pacman)."""

    def __init__(self, root: str = "/") -> None:
        self.root = root
        self._dpkg: Optional[Dict[str, Tuple[str, str]]] = None
        self._apk: Optional[Dict[str, Tuple[str, str]]] = None
        self._pacman: Optional[Dict[str, Tuple[str, str]]] = None
        self._loaded_at = 0.0

    def _p(self, *parts: str) -> str:
        return os.path.join(self.root, *[p.lstrip("/") for p in parts])

    def refresh_if_stale(self) -> None:
        stamp = max((os.path.getmtime(p) for p in self.db_files() if os.path.exists(p)), default=0.0)
        if stamp > self._loaded_at:
            self._dpkg = self._apk = self._pacman = None
            self._loaded_at = stamp

    def db_files(self) -> List[str]:
        return [self._p("var/lib/dpkg/status"), self._p("var/lib/rpm"), self._p("usr/lib/sysimage/rpm"),
                self._p("lib/apk/db/installed"), self._p("var/lib/pacman/local")]

    def activity_since(self, ts: float) -> bool:
        return any(os.path.exists(p) and os.path.getmtime(p) >= ts for p in self.db_files())

    def _load_dpkg(self) -> Dict[str, Tuple[str, str]]:
        out: Dict[str, Tuple[str, str]] = {}
        d = self._p("var/lib/dpkg/info")
        if os.path.isdir(d):
            for f in os.listdir(d):
                if not f.endswith(".md5sums"):
                    continue
                pkg = f[:-8].split(":")[0]
                try:
                    with open(os.path.join(d, f), errors="replace") as fh:
                        for line in fh:
                            md5, _, rel = line.rstrip("\n").partition("  ")
                            if rel:
                                out["/" + rel] = ("md5", md5 + "|" + pkg)
                except OSError:
                    continue
        return out

    def _load_apk(self) -> Dict[str, Tuple[str, str]]:
        out: Dict[str, Tuple[str, str]] = {}
        p = self._p("lib/apk/db/installed")
        if os.path.exists(p):
            pkg = folder = name = ""
            with open(p, errors="replace") as fh:
                for line in fh:
                    line = line.rstrip("\n")
                    if line.startswith("P:"):
                        pkg = line[2:]
                    elif line.startswith("F:"):
                        folder = line[2:]
                    elif line.startswith("R:"):
                        name = line[2:]
                    elif line.startswith("Z:Q1") and name:
                        out[f"/{folder}/{name}"] = ("sha1", base64.b64decode(line[4:]).hex() + "|" + pkg)
        return out

    def _load_pacman(self) -> Dict[str, Tuple[str, str]]:
        out: Dict[str, Tuple[str, str]] = {}
        d = self._p("var/lib/pacman/local")
        if os.path.isdir(d):
            for pkg in os.listdir(d):
                mt = os.path.join(d, pkg, "mtree")
                try:
                    with gzip.open(mt, "rt", errors="replace") as fh:
                        for line in fh:
                            if not line.startswith("./") or "sha256digest=" not in line:
                                continue
                            path, *attrs = line.split()
                            digest = next(a.split("=", 1)[1] for a in attrs if a.startswith("sha256digest="))
                            out[path[1:]] = ("sha256", digest + "|" + pkg.rsplit("-", 2)[0])
                except (OSError, StopIteration, EOFError):
                    continue
        return out

    def _candidates(self, path: str) -> List[str]:
        # usr-merge: /bin/ls may be recorded as /usr/bin/ls and vice versa
        c = [path]
        for a, b in (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/"), ("/lib64/", "/usr/lib64/")):
            if path.startswith(a):
                c.append(b + path[len(a):])
            elif path.startswith(b):
                c.append(a + path[len(b):])
        return c

    def lookup(self, path: str) -> Optional[Tuple[str, str, str]]:
        """(algorithm, expected digest, package) or None if no package database knows the file."""
        self.refresh_if_stale()
        for attr, loader in (("_dpkg", self._load_dpkg), ("_apk", self._load_apk), ("_pacman", self._load_pacman)):
            if getattr(self, attr) is None:
                setattr(self, attr, loader())
            db = getattr(self, attr)
            for cand in self._candidates(path):
                if cand in db:
                    algo, val = db[cand]
                    digest, pkg = val.split("|", 1)
                    return algo, digest, pkg
        return None

    def rpm_verify(self, path: str) -> Optional[Tuple[bool, str]]:
        """(content matches, package) from ``rpm -Vf``; None without rpm or for unowned files."""
        if self.root != "/" or not (os.path.isdir("/var/lib/rpm") or os.path.isdir("/usr/lib/sysimage/rpm")):
            return None
        try:
            owner = subprocess.run(["rpm", "-qf", "--qf", "%{NAME}", path], capture_output=True, text=True,  # noqa: S607
                                   timeout=20)
            if owner.returncode != 0:
                return None
            res = subprocess.run(["rpm", "-V", "--nodeps", "--noscripts", owner.stdout.strip()],  # noqa: S607
                                 capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
        for line in res.stdout.splitlines():
            if line.rstrip().endswith(" " + path) and "5" in line.split()[0]:
                return False, owner.stdout.strip()
        return True, owner.stdout.strip()

    def verify(self, path: str, digests: Dict[str, str]) -> Optional[Tuple[bool, str]]:
        """Does the file's content match what its package shipped? (matches, package) or None if unknown."""
        hit = self.lookup(path)
        if hit is not None:
            algo, expected, pkg = hit
            if algo not in digests:
                try:
                    digests[algo] = _digest(path, algo)
                except OSError:
                    return None
            return digests[algo] == expected, pkg
        return self.rpm_verify(path)


def _digest(path: str, algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------------------- monitor
Entry = List  # [sha256, size, mode, uid, gid, mtime_ns, ctime_ns, ino]


class FileIntegrityMonitor:
    def __init__(self, cfg_getter: Callable, report: Callable[[str, int, List[str]], None],
                 state_dir: Optional[str] = None, scanner=None, packages: Optional[PackageDB] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self.report = report
        self.state_dir = state_dir
        self.scanner = scanner
        self.packages = packages or PackageDB()
        self.clock = clock
        self.baseline: Dict[str, Entry] = {}
        self.meta: dict = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._inotify: Any = None  # deception.Inotify when realtime is on
        self._pending: Dict[str, float] = {}
        self.stats: Dict[str, Any] = {"files": 0, "changes": 0, "alerts": 0, "package_updates": 0, "scans": 0, "last_scan": None,
                      "watches": 0}
        self.recent: List[dict] = []
        self._silent: set = set()  # paths whose content changed while size and timestamps did not
        self.error: Optional[str] = None
        self._load()

    @property
    def cfg(self):
        return self._cfg()

    @property
    def path(self) -> Optional[str]:
        return os.path.join(self.state_dir, "fim_baseline.json.gz") if self.state_dir else None

    def _load(self) -> None:
        def parse(data: dict):
            files = need_all(need(data.get("files", {}), dict, "files"), (list, dict), "file record")
            meta = need(data.get("meta", {}), dict, "meta")
            for key in ("created", "last_scan", "last_rehash"):
                need(meta.get(key, 0), (int, float), key)
            return files, meta
        # Without the baseline nothing can be compared: a new one is built, and that is said out loud.
        loaded = load_state(self.path, "file-integrity baseline", parse, gz=True)
        if loaded:
            self.baseline, self.meta = loaded

    def save(self) -> None:
        if not self.path:
            return
        doc = json.dumps({"meta": self.meta, "files": self.baseline}, separators=(",", ":"))
        atomic_write(self.path, gzip.compress(doc.encode("utf-8")), what="file-integrity baseline")

    # ------------------------------------------------------------------ walking
    def excluded(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, g) for g in self.cfg.exclude)

    def iter_paths(self):
        for root in self.cfg.paths:
            if not os.path.lexists(root):
                continue
            if not os.path.isdir(root) or os.path.islink(root):
                yield root
                continue
            dev = os.lstat(root).st_dev
            for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
                dirnames[:] = [d for d in dirnames if not self.excluded(os.path.join(dirpath, d))
                               and _same_dev(os.path.join(dirpath, d), dev)]
                for f in filenames:
                    p = os.path.join(dirpath, f)
                    if not self.excluded(p):
                        yield p

    def entry(self, path: str, old: Optional[Entry] = None, deep: bool = False) -> Optional[Entry]:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(path)
            except OSError:
                return None
            return ["link:" + target, 0, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, st.st_ctime_ns, st.st_ino]
        if not stat.S_ISREG(st.st_mode):
            return None
        meta = [st.st_size, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, st.st_ctime_ns, st.st_ino]
        if old is not None and not deep and old[1:] == meta:
            return old  # unchanged inode metadata (ctime can't be forged without root clock games)
        if st.st_size > self.cfg.max_file_size:
            digest = f"size-only:{st.st_size}"
        else:
            try:
                digest = _digest(path, "sha256")
            except OSError:
                return None
        return [digest, *meta]

    # ------------------------------------------------------------------ change analysis
    def classify(self, path: str, old: Optional[Entry], new: Optional[Entry], pkg_activity: bool
                 ) -> Tuple[int, List[str]]:
        reasons: List[str] = []
        score = 0
        if new is None:
            kind = "removed"
        elif old is None:
            kind = "added"
        elif old[0] != new[0]:
            kind = "modified"
        else:
            kind = "attributes"
        crit = next(((s, label) for g, s, label in CRITICAL if fnmatch.fnmatch(path, g)), None)
        in_bin = path.startswith(BIN_DIRS)
        mode = new[2] if new else 0
        old_mode = old[2] if old else 0

        # setuid / setgid / world-writable
        if new is not None and stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID) \
                and not (old and old_mode & (stat.S_ISUID | stat.S_ISGID)):
            bit = "setuid" if mode & stat.S_ISUID else "setgid"
            owner = "root " if new[3] == 0 else ""
            score, reasons = max(score, 90 if new[3] == 0 else 75), reasons + [
                f"new {owner}{bit} file {path} (mode {stat.filemode(mode)})"]
        if new is not None and stat.S_ISREG(mode) and mode & stat.S_IWOTH and not (old and old_mode & stat.S_IWOTH):
            score, reasons = max(score, 60), reasons + [f"{path} is now world-writable ({stat.filemode(mode)})"]

        if kind in ("added", "modified") and new is not None and not str(new[0]).startswith(("link:", "size-only")):
            verdict = self.packages.verify(path, {"sha256": new[0]}) if (in_bin or crit) and self.cfg.verify_packages \
                else None
            if verdict is not None:
                ok, pkg = verdict
                if ok:
                    self.stats["package_updates"] += 1
                    if not reasons:
                        return 0, [f"{path} {kind} by package {pkg} (matches the package checksum)"]
                else:
                    score = max(score, 92)
                    reasons.append(f"{'modified' if kind == 'modified' else 'replaced'} system file {path} does not "
                                   f"match the checksum shipped in package {pkg}")
            elif in_bin and kind == "added":
                s = 70 if path.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")) else 45
                if not pkg_activity:
                    s += 10
                score = max(score, s)
                reasons.append(f"new file {path} in a system directory, not owned by any package")
            elif in_bin and kind == "modified" and not crit:
                score = max(score, 55 if pkg_activity else 80)
                reasons.append(f"system file {path} modified" + (" during package activity, but no package database "
                                                                 "could confirm it" if pkg_activity else
                                                                 " outside any package update"))
        if crit is not None:
            s, label = crit
            if kind == "attributes" and not reasons:
                s = min(s, 40)
            if kind == "removed":
                s = min(s, 60)
            score = max(score, s)
            reasons.append(f"{label}: {path} {kind}")
        if not reasons:
            if kind == "attributes" and old and new and (old[2], old[3], old[4]) == (new[2], new[3], new[4]):
                return 0, []  # inode-only change (e.g. rewritten in place with the same content)
            score = 20 if kind != "removed" else 15
            reasons.append(f"{path} {kind}")
        return score, reasons

    def _handle(self, path: str, old: Optional[Entry], new: Optional[Entry], pkg_activity: bool) -> None:
        self.stats["changes"] += 1
        score, reasons = self.classify(path, old, new, pkg_activity)
        if path in self._silent:
            self._silent.discard(path)
            if not (score == 0 and reasons):  # a package update that matches its checksum stays quiet
                score = max(score, 90)
                reasons = [f"{path} has different content but the same size and timestamps as before: someone "
                           "changed it and restored the timestamps"] + reasons
        if self.scanner is not None and new is not None and old != new:
            f = self.scanner.scan_file(path, notify=False)
            if f is not None:
                score, reasons = max(score, f.score), reasons + f.reasons
        if score <= 0:
            return
        rec = {"ts": self.clock(), "path": path, "score": score, "reasons": reasons}
        self.recent = ([rec] + self.recent)[:200]
        if score >= self.cfg.min_score:
            self.stats["alerts"] += 1
            self.report(path, score, reasons)

    # ------------------------------------------------------------------ scans
    def must_rehash(self, path: str, old: Optional[Entry]) -> bool:
        """Files worth hashing again even when nothing about them seems to have changed."""
        if old is not None and stat.S_ISREG(old[2]) and old[2] & (stat.S_ISUID | stat.S_ISGID):
            return True
        return any(fnmatch.fnmatch(path, g) for g in self.cfg.rehash_paths)

    def scan(self, deep: bool = False) -> dict:
        start = self.clock()
        first = not self.baseline
        pkg_activity = self.packages.activity_since(float(self.meta.get("last_scan") or 0))
        interval = self.cfg.rehash_interval
        rehash = bool(interval) and not first and start - float(self.meta.get("last_rehash") or 0) >= interval
        rehashed = 0
        seen: Dict[str, Entry] = {}
        changes = 0
        with self._lock:
            for p in self.iter_paths():
                if self._stop.is_set():
                    break
                old = self.baseline.get(p)
                again = rehash and old is not None and self.must_rehash(p, old)
                new = self.entry(p, old, deep or again)
                if new is None:
                    continue
                rehashed += again
                if (again or deep) and old is not None and old[0] != new[0] and old[1:] == new[1:]:
                    self._silent.add(p)  # content differs, size and every timestamp identical
                seen[p] = new
                if not first and new != old and (old is None or old[0] != new[0] or old[2:5] != new[2:5]):
                    changes += 1
                    self._handle(p, old, new, pkg_activity)
            if not first and not self._stop.is_set():
                for p in set(self.baseline) - set(seen):
                    if not os.path.lexists(p):
                        changes += 1
                        self._handle(p, self.baseline[p], None, pkg_activity)
            if self._stop.is_set():
                return {"aborted": True}
            self.baseline = seen
            self.meta = {"last_scan": self.clock(), "created": self.meta.get("created") or self.clock(),
                         "files": len(seen),
                         "last_rehash": start if (rehash or deep or first) else self.meta.get("last_rehash", 0)}
            self.stats["rehashed"] = rehashed
            self.stats.update(files=len(seen), scans=self.stats["scans"] + 1, last_scan=self.clock())
            self.save()
        return {"files": len(seen), "changes": changes, "baseline_created": first, "rehashed": rehashed,
                "seconds": round(self.clock() - start, 2)}

    def check_path(self, path: str) -> None:
        """Re-check one path now (inotify)."""
        if self.excluded(path):
            return
        with self._lock:
            old = self.baseline.get(path)
            new = self.entry(path, old)
            if new == old:
                return
            if new is not None and old is not None and old[0] == new[0] and old[2:5] == new[2:5]:
                self.baseline[path] = new
                return
            pkg_activity = self.packages.activity_since(self.clock() - 300)
            self._handle(path, old, new, pkg_activity)
            if new is None:
                self.baseline.pop(path, None)
            else:
                self.baseline[path] = new

    def rebaseline(self) -> dict:
        with self._lock:
            self.baseline = {}
        return self.scan()

    # ------------------------------------------------------------------ realtime (inotify)
    def _setup_inotify(self) -> None:
        from .deception import Inotify
        try:
            ino = Inotify()
        except OSError as exc:
            self.error = f"inotify unavailable: {exc}"
            return
        n = 0
        for root in self.cfg.paths:
            if not os.path.isdir(root):
                root = os.path.dirname(root)
                if not os.path.isdir(root):
                    continue
            for dirpath, dirnames, _ in os.walk(root, onerror=lambda e: None):
                dirnames[:] = [d for d in dirnames if not self.excluded(os.path.join(dirpath, d))]
                if n >= self.cfg.max_watches:
                    self.error = f"inotify watch limit reached ({self.cfg.max_watches}); the rest is covered by scans"
                    break
                try:
                    ino.add(dirpath, FIM_MASK)
                    n += 1
                except OSError:
                    continue
        self._inotify = ino
        self.stats["watches"] = n

    def _poll_inotify(self) -> None:
        if self._inotify is None:
            return
        for directory, mask, name in self._inotify.read_named():
            if mask & IN_Q_OVERFLOW:
                self.meta["last_scan"] = 0  # force a full scan soon
                continue
            if not name:
                continue
            path = os.path.join(directory, name)
            if mask & IN_ISDIR:
                if mask & (IN_CREATE | IN_MOVED_TO):
                    try:
                        self._inotify.add(path, FIM_MASK)
                    except OSError:
                        pass
                continue
            self._pending[path] = self.clock()
        now = self.clock()
        for path, ts in list(self._pending.items()):
            if now - ts >= 1.0:  # let writers finish
                del self._pending[path]
                try:
                    self.check_path(path)
                except Exception:  # noqa: BLE001
                    log.exception("FIM check of %s failed", path)

    def _loop(self) -> None:
        try:
            self.scan()
        except Exception:  # noqa: BLE001
            log.exception("FIM baseline scan failed")
        if self.cfg.realtime:
            self._setup_inotify()
        while not self._stop.wait(0.5):
            self._poll_inotify()
            if self.clock() - float(self.meta.get("last_scan") or 0) >= self.cfg.scan_interval:
                try:
                    self.scan()
                except Exception:  # noqa: BLE001
                    log.exception("FIM scan failed")

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-fim").start()

    def stop(self) -> None:
        self._stop.set()
        if self._inotify is not None:
            self._inotify.close()

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, **self.stats, "baseline_files": len(self.baseline),
                "baseline_created": self.meta.get("created"), "realtime": self._inotify is not None,
                "error": self.error, "recent": self.recent[:20]}


def _same_dev(path: str, dev: int) -> bool:
    try:
        return os.lstat(path).st_dev == dev
    except OSError:
        return False
