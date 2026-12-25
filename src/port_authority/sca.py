"""Security configuration assessment (SCA): CIS-Benchmark-inspired host checks.

Each check reads files under ``root`` (``/`` in production; a fixture tree in tests) and reports
``pass``, ``fail`` or ``n/a`` with the evidence it saw and how to fix it. The IDs are port.authority's
own (``PA-SCA-nnn``); the ``cis`` field names the closest CIS Distribution Independent Linux
recommendation for orientation, which is not a claim of CIS certification.
"""
from __future__ import annotations

import glob
import os
import re
import stat
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

Result = Tuple[str, str]  # (status, evidence)


@dataclass
class Check:
    id: str
    title: str
    severity: str  # high | medium | low
    cis: str
    remediation: str
    fn: Callable[[Host], Result]
    controls: List[str] = field(default_factory=list)  # compliance control keys (compliance.py)


class Host:
    def __init__(self, root: str = "/", router: bool = False, daemon_cfg=None, secrets_path: Optional[str] = None,
                 owner_uid: int = 0):
        self.root = root
        self.owner_uid = owner_uid  # expected owner of system files (0; tests use their own uid)
        self.router = router
        self.daemon_cfg = daemon_cfg
        self.secrets_path = secrets_path

    def p(self, path: str) -> str:
        return os.path.join(self.root, path.lstrip("/"))

    def read(self, path: str) -> Optional[str]:
        try:
            with open(self.p(path), errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def sysctl(self, name: str) -> Optional[str]:
        v = self.read("/proc/sys/" + name.replace(".", "/"))
        return v.strip() if v is not None else None

    def sshd(self) -> Dict[str, str]:
        """Effective-ish sshd settings: first value wins, includes followed (like sshd)."""
        out: Dict[str, str] = {}
        seen = set()

        def parse(path: str) -> None:
            if path in seen:
                return
            seen.add(path)
            text = self.read(path)
            if text is None:
                return
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                key, _, val = line.partition(" ")
                key = key.lower()
                if key == "match":
                    break  # Match blocks are conditional; global settings come first
                if key == "include":
                    for pat in val.split():
                        pat = pat if pat.startswith("/") else "/etc/ssh/" + pat
                        for f in sorted(glob.glob(self.p(pat))):
                            parse("/" + os.path.relpath(f, self.root))
                    continue
                out.setdefault(key, val.strip().lower())
        parse("/etc/ssh/sshd_config")
        return out

    def mode(self, path: str) -> Optional[os.stat_result]:
        try:
            return os.stat(self.p(path))
        except OSError:
            return None


def _sysctl_check(name: str, want: Callable[[int], bool], expect: str) -> Callable[[Host], Result]:
    def fn(h: Host) -> Result:
        v = h.sysctl(name)
        if v is None:
            return "n/a", f"{name} not present on this kernel"
        try:
            ok = want(int(v.split()[0]))
        except ValueError:
            return "n/a", f"{name} = {v}"
        return ("pass" if ok else "fail"), f"{name} = {v} (expected {expect})"
    return fn


def _sshd_check(key: str, ok_values: Tuple[str, ...], default: str) -> Callable[[Host], Result]:
    def fn(h: Host) -> Result:
        if h.read("/etc/ssh/sshd_config") is None:
            return "n/a", "OpenSSH server not installed"
        val = h.sshd().get(key.lower(), default)
        return ("pass" if val in ok_values else "fail"), f"{key} {val}" + ("" if key.lower() in h.sshd() else
                                                                          " (default)")
    return fn


def _ssh_max_auth(h: Host) -> Result:
    if h.read("/etc/ssh/sshd_config") is None:
        return "n/a", "OpenSSH server not installed"
    v = h.sshd().get("maxauthtries", "6")
    try:
        return ("pass" if int(v) <= 4 else "fail"), f"MaxAuthTries {v}"
    except ValueError:
        return "fail", f"MaxAuthTries {v}"


def _perm_check(path: str, max_mode: int, owner_root: bool = True) -> Callable[[Host], Result]:
    def fn(h: Host) -> Result:
        st = h.mode(path)
        if st is None:
            return "n/a", f"{path} missing"
        m = stat.S_IMODE(st.st_mode)
        bad = m & ~max_mode
        ok = not bad and (not owner_root or st.st_uid == h.owner_uid)
        return ("pass" if ok else "fail"), f"{path} mode {m:o} uid {st.st_uid} (max {max_mode:o}, owner root)"
    return fn


def _empty_passwords(h: Host) -> Result:
    text = h.read("/etc/shadow")
    if text is None:
        return "n/a", "/etc/shadow not readable"
    empty = [ln.split(":")[0] for ln in text.splitlines() if ln.count(":") >= 2 and ln.split(":")[1] == ""]
    return ("fail", "accounts with an empty password: " + ", ".join(empty[:10])) if empty else \
        ("pass", "no account has an empty password field")


def _uid0(h: Host) -> Result:
    text = h.read("/etc/passwd")
    if text is None:
        return "n/a", "/etc/passwd missing"
    users = [ln.split(":")[0] for ln in text.splitlines() if ln.count(":") >= 3 and ln.split(":")[2] == "0"]
    return ("pass" if users == ["root"] else "fail"), "UID 0 accounts: " + ", ".join(users or ["none"])


def _ip_forward(h: Host) -> Result:
    if h.router:
        return "n/a", "host configured as a router (compliance.router = true)"
    return _sysctl_check("net.ipv4.ip_forward", lambda v: v == 0, "0")(h)


def _world_writable_etc(h: Host) -> Result:
    bad = []
    for dirpath, _dirs, files in os.walk(h.p("/etc")):
        for f in files:
            p = os.path.join(dirpath, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_IWOTH:
                bad.append("/" + os.path.relpath(p, h.root))
        if len(bad) > 20:
            break
    return ("fail", "world-writable: " + ", ".join(bad[:10])) if bad else ("pass", "no world-writable files in /etc")


def _auto_updates(h: Host) -> Result:
    apt = h.read("/etc/apt/apt.conf.d/20auto-upgrades") or ""
    if re.search(r'Unattended-Upgrade\s+"1"', apt):
        return "pass", "unattended-upgrades enabled"
    for f in ("/etc/dnf/automatic.conf", "/etc/yum/yum-cron.conf"):
        t = h.read(f)
        if t and re.search(r"^\s*apply_updates\s*=\s*(yes|true|1)", t, re.M):
            return "pass", f"{f}: apply_updates enabled"
    if glob.glob(h.p("/etc/systemd/system/timers.target.wants/dnf-automatic*")):
        return "pass", "dnf-automatic timer enabled"
    if not any(os.path.exists(h.p(x)) for x in ("/etc/apt", "/etc/dnf", "/etc/yum.conf", "/etc/zypp")):
        return "n/a", "no supported package manager configuration found"
    return "fail", "no automatic security updates configured (unattended-upgrades / dnf-automatic)"


def _time_sync(h: Host) -> Result:
    for svc in ("chronyd", "chrony", "systemd-timesyncd", "ntpd", "ntp", "ntpsec"):
        if glob.glob(h.p(f"/etc/systemd/system/*.wants/{svc}.service")):
            return "pass", f"{svc} enabled"
    if os.path.exists(h.p("/run/systemd/timesync/synchronized")):
        return "pass", "systemd-timesyncd synchronized"
    return "fail", "no time synchronisation service enabled (chrony, systemd-timesyncd, ntpd)"


def _auditd(h: Host) -> Result:
    if glob.glob(h.p("/etc/systemd/system/*.wants/auditd.service")) or os.path.exists(h.p("/run/auditd.pid")):
        return "pass", "auditd enabled"
    return "fail", "auditd is not enabled"


def _tmp_noexec(h: Host) -> Result:
    mounts = h.read("/proc/mounts") or ""
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "/tmp":
            return ("pass" if "noexec" in parts[3].split(",") else "fail"), f"/tmp mounted {parts[3]}"
    return "fail", "/tmp is not a separate mount (cannot be noexec)"


def _core_dumps(h: Host) -> Result:
    v = h.sysctl("fs.suid_dumpable")
    limits = h.read("/etc/security/limits.conf") or ""
    hard0 = re.search(r"^\s*\*\s+hard\s+core\s+0", limits, re.M)
    if v == "0" and hard0:
        return "pass", "fs.suid_dumpable = 0 and hard core limit 0"
    return "fail", f"fs.suid_dumpable = {v}, hard core limit {'0' if hard0 else 'not set'}"


def _pa_mode(h: Host) -> Result:
    cfg = h.daemon_cfg
    if cfg is None:
        return "n/a", "daemon configuration not available"
    mode = cfg.general.mode
    return ("pass" if mode == "enforce" else "fail"), f"port.authority mode = {mode}"


def _pa_secrets(h: Host) -> Result:
    p = h.secrets_path
    if not p or not os.path.exists(p):
        return "n/a", "no secrets file"
    st = os.stat(p)
    m = stat.S_IMODE(st.st_mode)
    return ("pass" if m & 0o077 == 0 and st.st_uid == 0 else "fail"), f"{p} mode {m:o} uid {st.st_uid}"


def _pa_retention(h: Host) -> Result:
    cfg = h.daemon_cfg
    if cfg is None:
        return "n/a", "daemon configuration not available"
    days = int(cfg.general.event_retention) // 86400
    if days >= 365:
        return "pass", f"event retention {days} days"
    if any(e.include and "event" in e.include for e in cfg.export):
        return "pass", f"event retention {days} days locally; events exported to a SIEM ([[export]])"
    return "fail", f"event retention {days} days and no [[export]] (PCI DSS 10.5.1 asks for 12 months)"


def _cron_perms(h: Host) -> Result:
    st = h.mode("/etc/crontab")
    if st is None:
        return "n/a", "/etc/crontab missing"
    m = stat.S_IMODE(st.st_mode)
    return ("pass" if m & 0o077 == 0 and st.st_uid == h.owner_uid else "fail"), f"/etc/crontab mode {m:o}"


CHECKS: List[Check] = [
    Check("PA-SCA-001", "SSH: root login disabled", "high", "5.2.10",
          "Set 'PermitRootLogin no' (or prohibit-password) in /etc/ssh/sshd_config",
          _sshd_check("PermitRootLogin", ("no", "prohibit-password", "without-password", "forced-commands-only"),
                      "prohibit-password"), ["access", "config"]),
    Check("PA-SCA-002", "SSH: password authentication disabled", "high", "5.2.x",
          "Set 'PasswordAuthentication no' and use keys", _sshd_check("PasswordAuthentication", ("no",), "yes"),
          ["access", "config"]),
    Check("PA-SCA-003", "SSH: empty passwords refused", "high", "5.2.11", "Set 'PermitEmptyPasswords no'",
          _sshd_check("PermitEmptyPasswords", ("no",), "no"), ["access", "config"]),
    Check("PA-SCA-004", "SSH: MaxAuthTries 4 or less", "medium", "5.2.7", "Set 'MaxAuthTries 4'", _ssh_max_auth,
          ["access", "config"]),
    Check("PA-SCA-005", "SSH: X11 forwarding disabled", "low", "5.2.6", "Set 'X11Forwarding no'",
          _sshd_check("X11Forwarding", ("no",), "no"), ["config"]),
    Check("PA-SCA-010", "/etc/passwd permissions 644 or stricter", "medium", "6.1.2", "chmod 644 /etc/passwd",
          _perm_check("/etc/passwd", 0o644), ["access", "config"]),
    Check("PA-SCA-011", "/etc/shadow permissions 640 or stricter", "high", "6.1.3", "chmod 640 /etc/shadow",
          _perm_check("/etc/shadow", 0o640), ["access", "config"]),
    Check("PA-SCA-012", "No accounts with empty passwords", "high", "6.2.1", "passwd -l USER for each listed account",
          _empty_passwords, ["access"]),
    Check("PA-SCA-013", "root is the only UID 0 account", "high", "6.2.x", "Remove or renumber other UID 0 accounts",
          _uid0, ["access"]),
    Check("PA-SCA-014", "No world-writable files in /etc", "medium", "6.1.x", "chmod o-w on the listed files",
          _world_writable_etc, ["config", "integrity"]),
    Check("PA-SCA-015", "/etc/crontab owned by root, not group/world accessible", "medium", "5.1.2",
          "chown root:root /etc/crontab && chmod 600 /etc/crontab", _cron_perms, ["config"]),
    Check("PA-SCA-020", "IP forwarding disabled", "medium", "3.1.1", "sysctl -w net.ipv4.ip_forward=0 (persist in "
          "/etc/sysctl.d/)", _ip_forward, ["network"]),
    Check("PA-SCA-021", "ICMP redirects not accepted", "medium", "3.2.2", "net.ipv4.conf.all.accept_redirects = 0",
          _sysctl_check("net.ipv4.conf.all.accept_redirects", lambda v: v == 0, "0"), ["network"]),
    Check("PA-SCA-022", "ICMP redirects not sent", "low", "3.1.2", "net.ipv4.conf.all.send_redirects = 0",
          _sysctl_check("net.ipv4.conf.all.send_redirects", lambda v: v == 0, "0"), ["network"]),
    Check("PA-SCA-023", "Reverse-path filtering on", "medium", "3.2.7", "net.ipv4.conf.all.rp_filter = 1",
          _sysctl_check("net.ipv4.conf.all.rp_filter", lambda v: v in (1, 2), "1 or 2"), ["network"]),
    Check("PA-SCA-024", "TCP SYN cookies on", "medium", "3.2.8", "net.ipv4.tcp_syncookies = 1",
          _sysctl_check("net.ipv4.tcp_syncookies", lambda v: v == 1, "1"), ["network"]),
    Check("PA-SCA-030", "Full ASLR", "high", "1.5.3", "kernel.randomize_va_space = 2",
          _sysctl_check("kernel.randomize_va_space", lambda v: v == 2, "2"), ["hardening"]),
    Check("PA-SCA-031", "Kernel pointers hidden", "low", "-", "kernel.kptr_restrict = 1 (or 2)",
          _sysctl_check("kernel.kptr_restrict", lambda v: v >= 1, ">= 1"), ["hardening"]),
    Check("PA-SCA-032", "dmesg restricted", "low", "-", "kernel.dmesg_restrict = 1",
          _sysctl_check("kernel.dmesg_restrict", lambda v: v == 1, "1"), ["hardening"]),
    Check("PA-SCA-033", "ptrace scope restricted", "medium", "1.5.x", "kernel.yama.ptrace_scope = 1 (or higher)",
          _sysctl_check("kernel.yama.ptrace_scope", lambda v: v >= 1, ">= 1"), ["hardening"]),
    Check("PA-SCA-034", "Unprivileged BPF disabled", "medium", "-", "kernel.unprivileged_bpf_disabled = 1 (or 2)",
          _sysctl_check("kernel.unprivileged_bpf_disabled", lambda v: v >= 1, ">= 1"), ["hardening"]),
    Check("PA-SCA-035", "Core dumps of setuid programs off", "low", "1.5.1", "fs.suid_dumpable = 0 and '* hard core 0'",
          _core_dumps, ["hardening"]),
    Check("PA-SCA-036", "/tmp mounted noexec", "low", "1.1.2.x", "Mount /tmp as tmpfs with nodev,nosuid,noexec",
          _tmp_noexec, ["hardening"]),
    Check("PA-SCA-040", "Automatic security updates", "high", "1.9", "Enable unattended-upgrades or dnf-automatic",
          _auto_updates, ["vuln"]),
    Check("PA-SCA-041", "Time synchronisation enabled", "medium", "2.1.1", "Enable chrony or systemd-timesyncd",
          _time_sync, ["logging"]),
    Check("PA-SCA-042", "auditd enabled", "medium", "4.1.1", "Install and enable auditd", _auditd, ["logging"]),
    Check("PA-SCA-050", "port.authority in enforce mode", "medium", "-", "port-authority mode enforce",
          _pa_mode, ["ids", "network"]),
    Check("PA-SCA-051", "port.authority secrets file is private", "high", "-",
          "chown root:root and chmod 600 /etc/port-authority/secrets.toml", _pa_secrets, ["access"]),
    Check("PA-SCA-052", "Event retention 12 months or more", "medium", "-",
          "Set [general] event_retention = \"365d\", or export events to a SIEM that keeps a year", _pa_retention, ["logging"]),
]

from .sca_web import checks as _web_checks  # noqa: E402 - needs Check and Host from above

CHECKS += _web_checks()


def assess(host: Host, skip: Optional[List[str]] = None) -> dict:
    skipped = set(skip or [])
    results = []
    for c in CHECKS:
        if c.id in skipped:
            results.append({"id": c.id, "title": c.title, "status": "skipped", "severity": c.severity, "cis": c.cis,
                            "evidence": "skipped by compliance.skip_checks", "remediation": c.remediation,
                            "controls": c.controls})
            continue
        try:
            status, evidence = c.fn(host)
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the rest
            status, evidence = "error", str(exc)
        results.append({"id": c.id, "title": c.title, "status": status, "severity": c.severity, "cis": c.cis,
                        "evidence": evidence, "remediation": c.remediation, "controls": c.controls})
    counted = [r for r in results if r["status"] in ("pass", "fail")]
    passed = sum(1 for r in counted if r["status"] == "pass")
    return {"ts": time.time(), "score": round(100 * passed / len(counted)) if counted else 0, "passed": passed,
            "failed": len(counted) - passed, "checks": results}
