"""Inventory: what is installed and running on this machine, recorded at setup as its normal.

``port-authority setup`` (and the daemon at its first start, if setup did not) records:

* every running program, with the program that started it and the account it runs as;
* every listening TCP/UDP port and the program behind it;
* the enabled systemd services and the cron jobs;
* the installed packages (dpkg, rpm, apk or pacman);
* the accounts that can log in (a real shell in /etc/passwd).

That is the baseline. Once a day the daemon looks again and alerts (kind ``inventory``) on what is new
since: a listening port, an enabled service, a login account, a cron job, a program running as root that
no package installed. Each new item is reported once, then counts as known. ``port-authority inventory``
shows the baseline and what changed; ``port-authority inventory accept`` takes the current state as the
new normal.

It only reads: /proc, /etc/passwd, the systemd and cron directories and the package databases. Nothing
leaves the machine.
"""
from __future__ import annotations

import glob
import json
import os
import pwd
import subprocess
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .fsutil import atomic_write_json

NOLOGIN = ("nologin", "false", "sync", "halt", "shutdown")
SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/")


def _read(path: str) -> str:
    try:
        with open(path, errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _exe(proc: str, pid: str) -> str:
    try:
        return os.readlink(os.path.join(proc, pid, "exe")).replace(" (deleted)", "")
    except OSError:
        return ""


def processes(proc: str = "/proc") -> List[Dict[str, Any]]:
    """One entry per (program, parent program, user), with how many such processes run."""
    info: Dict[str, Tuple[str, str, int, str]] = {}  # pid -> (exe, comm, uid, ppid)
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        status = _read(os.path.join(proc, pid, "status"))
        if not status:
            continue
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        try:
            uid = int(fields.get("Uid", "-1").split()[0])
        except (ValueError, IndexError):
            uid = -1
        exe = _exe(proc, pid)
        if not exe:  # kernel threads
            continue
        info[pid] = (exe, fields.get("Name", "").strip(), uid, fields.get("PPid", "0").strip())
    seen: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    for _pid, (exe, comm, uid, ppid) in info.items():
        parent = info.get(ppid, ("", "", -1, ""))[0]
        key = (exe, parent, uid)
        if key not in seen:
            seen[key] = {"exe": exe, "comm": comm, "parent": parent, "user": _user(uid), "uid": uid, "count": 0}
        seen[key]["count"] += 1
    return sorted(seen.values(), key=lambda p: (p["exe"], p["parent"], p["uid"]))


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


def _socket_owners(proc: str) -> Dict[str, str]:
    owners: Dict[str, str] = {}
    for fd in glob.glob(os.path.join(proc, "[0-9]*", "fd", "*")):
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith("socket:["):
            pid = fd.split(os.sep)[-3]
            owners.setdefault(target[8:-1], _exe(proc, pid))
    return owners


def _hex_addr(text: str) -> Tuple[str, int]:
    addr, port = text.split(":")
    if len(addr) == 8:
        b = bytes.fromhex(addr)[::-1]
        host = ".".join(str(x) for x in b)
    else:
        groups = [bytes.fromhex(addr[i:i + 8])[::-1].hex() for i in range(0, 32, 8)]
        flat = "".join(groups)
        host = ":".join(flat[i:i + 4] for i in range(0, 32, 4))
        if host == "0000:0000:0000:0000:0000:0000:0000:0000":
            host = "::"
    return host, int(port, 16)


def listening(proc: str = "/proc") -> List[Dict[str, Any]]:
    owners = _socket_owners(proc)
    out: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        for line in _read(os.path.join(proc, "net", proto)).splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            state, inode = parts[3], parts[9]
            if proto.startswith("tcp") and state != "0A":  # LISTEN
                continue
            if proto.startswith("udp") and parts[2].split(":")[1] != "0000":  # connected, not bound
                continue
            try:
                host, port = _hex_addr(parts[1])
            except ValueError:
                continue
            kind = proto.rstrip("6")
            key = (kind, port, owners.get(inode, ""))
            entry = out.setdefault(key, {"proto": kind, "port": port, "program": owners.get(inode, ""),
                                         "addresses": []})
            if host not in entry["addresses"]:
                entry["addresses"].append(host)
    return sorted(out.values(), key=lambda e: (e["proto"], e["port"], e["program"]))


def services(root: str = "/") -> List[str]:
    found: Set[str] = set()
    for pattern in ("etc/systemd/system/*.wants/*.service", "etc/systemd/system/*.wants/*.timer",
                    "etc/runlevels/default/*", "etc/rc2.d/S*"):
        for path in glob.glob(os.path.join(root, pattern)):
            name = os.path.basename(path)
            found.add(name[3:] if name.startswith("S") and name[1:3].isdigit() else name)
    return sorted(found)


def cron_jobs(root: str = "/") -> List[str]:
    jobs: List[str] = []
    for pattern in ("etc/crontab", "etc/cron.d/*", "var/spool/cron/crontabs/*", "var/spool/cron/*"):
        for path in sorted(glob.glob(os.path.join(root, pattern))):
            if not os.path.isfile(path):
                continue
            for line in _read(path).splitlines():
                line = line.strip()
                if line and not line.startswith("#") and not line.split("=", 1)[0].isidentifier():
                    jobs.append(f"{'/' + os.path.relpath(path, root)}: {line[:200]}")
    return jobs


def login_accounts(root: str = "/") -> List[str]:
    out = []
    for line in _read(os.path.join(root, "etc/passwd")).splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[6] and not os.path.basename(parts[6]).startswith(NOLOGIN):
            out.append(f"{parts[0]} ({parts[6]})")
    return sorted(out)


def packages(root: str = "/", run=subprocess.run) -> Dict[str, Any]:
    status = _read(os.path.join(root, "var/lib/dpkg/status"))
    if status:
        names = [b.split("\n", 1)[0][9:] for b in status.split("\n\n")
                 if b.startswith("Package: ") and "Status: install ok installed" in b]
        return {"manager": "dpkg", "names": sorted(names)}
    apk = _read(os.path.join(root, "lib/apk/db/installed"))
    if apk:
        return {"manager": "apk", "names": sorted(line[2:] for line in apk.splitlines() if line.startswith("P:"))}
    local = os.path.join(root, "var/lib/pacman/local")
    if os.path.isdir(local):
        return {"manager": "pacman", "names": sorted(d.rsplit("-", 2)[0] for d in os.listdir(local) if "-" in d)}
    if root == "/" and os.path.exists("/var/lib/rpm"):
        try:
            res = run(["rpm", "-qa", "--qf", "%{NAME}\\n"], capture_output=True, text=True, timeout=60)
            return {"manager": "rpm", "names": sorted(set(res.stdout.split()))}
        except (OSError, subprocess.SubprocessError):
            pass
    return {"manager": None, "names": []}


def package_files(pkg: Dict[str, Any], root: str = "/") -> Optional[Set[str]]:
    """Every file a package installed (dpkg's .list files). None when that cannot be told."""
    if pkg.get("manager") != "dpkg":
        return None
    files: Set[str] = set()
    for path in glob.glob(os.path.join(root, "var/lib/dpkg/info/*.list")):
        files.update(_read(path).splitlines())
    return files


def owned(exe: str, files: Optional[Set[str]]) -> Optional[bool]:
    if files is None:
        return None
    # merged /usr: dpkg lists /bin/x while the process runs as /usr/bin/x (and the other way round)
    alt = exe[4:] if exe.startswith("/usr/") else "/usr" + exe
    return exe in files or alt in files


def scan(proc: str = "/proc", root: str = "/") -> Dict[str, Any]:
    procs = processes(proc)
    pkg = packages(root)
    return {
        "taken_at": time.time(),
        "processes": procs,
        "programs": sorted({p["exe"] for p in procs}),
        "listening": listening(proc),
        "services": services(root),
        "cron": cron_jobs(root),
        "accounts": login_accounts(root),
        "packages": pkg,
    }


def summary(inv: Dict[str, Any]) -> str:
    pkg = inv.get("packages") or {}
    return (f"{len(inv['programs'])} programs running ({len(inv['processes'])} kinds of process), "
            f"{len(inv['listening'])} listening ports, {len(inv['services'])} enabled services, "
            f"{len(inv['cron'])} cron jobs, {len(pkg.get('names', []))} packages"
            + (f" ({pkg['manager']})" if pkg.get("manager") else "") + f", {len(inv['accounts'])} login accounts")


def _ports(inv: Dict[str, Any]) -> Set[Tuple[str, int]]:
    return {(e["proto"], e["port"]) for e in inv.get("listening", [])}


def diff(base: Dict[str, Any], now: Dict[str, Any], root: str = "/") -> Dict[str, List[str]]:
    """What is new in ``now`` compared with ``base``. Only additions: something that stopped is not an alert."""
    out: Dict[str, List[str]] = {}
    known_ports = _ports(base)
    new_ports = [e for e in now.get("listening", []) if (e["proto"], e["port"]) not in known_ports]
    if new_ports:
        out["listening"] = [f"{e['proto']}/{e['port']} on {', '.join(e['addresses'])}"
                            + (f" by {e['program']}" if e["program"] else "") for e in new_ports]
    for key, label in (("services", "services"), ("accounts", "accounts"), ("cron", "cron")):
        new = sorted(set(now.get(key, [])) - set(base.get(key, [])))
        if new:
            out[label] = new
    known_pkgs = set((base.get("packages") or {}).get("names", []))
    new_pkgs = sorted(set((now.get("packages") or {}).get("names", [])) - known_pkgs)
    if new_pkgs and known_pkgs:
        out["packages"] = new_pkgs
    known_progs = set(base.get("programs", []))
    strays: List[str] = []
    files: Optional[Set[str]] = None
    looked = False
    for p in now.get("processes", []):
        if p["uid"] != 0 or p["exe"] in known_progs or p["exe"] in strays:
            continue
        if not looked:
            files, looked = package_files(now.get("packages") or {}, root), True
        mine = owned(p["exe"], files)
        if mine is False or (mine is None and not p["exe"].startswith(SYSTEM_DIRS)):
            strays.append(p["exe"])
    if strays:
        out["root_programs"] = [f"{exe} (no package installed it)" for exe in strays]
    return out


DIFF_LABELS = {"listening": "new listening ports", "services": "new enabled services",
               "accounts": "new login accounts", "cron": "new cron jobs", "packages": "new packages",
               "root_programs": "programs running as root that no package installed"}
ALERT_KEYS = ("listening", "services", "accounts", "cron", "root_programs")  # packages: report only


def render_diff(d: Dict[str, List[str]], limit: int = 20) -> str:
    lines = []
    for key, items in d.items():
        lines.append(f"{DIFF_LABELS.get(key, key)}:")
        lines.extend(f"  {i}" for i in items[:limit])
        if len(items) > limit:
            lines.append(f"  ... and {len(items) - limit} more")
    return "\n".join(lines)


class Inventory:
    """Baseline on disk, daily comparison, one alert per new item."""

    def __init__(self, state_dir: str, publish=None, scanner=scan, root: str = "/") -> None:
        self.path = os.path.join(state_dir, "inventory.json")
        self.publish = publish
        self.scanner = scanner
        self.root = root
        self.last_diff: Dict[str, List[str]] = {}

    def baseline(self) -> Optional[Dict[str, Any]]:
        try:
            with open(self.path) as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) and "programs" in data else None
        except (OSError, ValueError):
            return None

    def take_baseline(self) -> Dict[str, Any]:
        inv = self.scanner()
        os.makedirs(os.path.dirname(self.path), mode=0o750, exist_ok=True)
        atomic_write_json(self.path, inv, what="inventory baseline")
        return inv

    def check(self) -> Dict[str, List[str]]:
        """Compare with the baseline; alert on what is new, then add it to the baseline (alerted once)."""
        base = self.baseline()
        if base is None:
            self.take_baseline()
            return {}
        now = self.scanner()
        d = diff(base, now, self.root)
        self.last_diff = d
        alerting = {k: v for k, v in d.items() if k in ALERT_KEYS}
        if alerting and self.publish is not None:
            self.publish("alert", {"kind": "inventory", "ip": None, "score": 60,
                                   "title": "new on this machine since setup: " + ", ".join(
                                       f"{len(v)} {DIFF_LABELS[k]}" for k, v in alerting.items()),
                                   "body": render_diff(alerting) + "\n\nExpected? port-authority inventory accept",
                                   "dedup": json.dumps(sorted(alerting.items()))[:200]})
        if d:
            merged = dict(now)
            merged["taken_at"] = base.get("taken_at")
            merged["updated_at"] = now["taken_at"]
            atomic_write_json(self.path, merged, what="inventory baseline")
        return d

    def status(self) -> Dict[str, Any]:
        base = self.baseline()
        return {"baseline_at": base.get("taken_at") if base else None,
                "summary": summary(base) if base else None, "last_changes": self.last_diff}

