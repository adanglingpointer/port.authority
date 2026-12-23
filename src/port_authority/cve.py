"""CVE awareness: which installed packages are vulnerable, and which are exposed on a port.

Once per ``cve.interval``:

1. **Inventory** of installed packages with the system package manager: ``dpkg-query`` (by source
   package, as the Debian/Ubuntu advisories use), ``rpm`` or ``apk``. The distribution is read from
   ``/etc/os-release`` and mapped to an OSV ecosystem (``Debian:12``, ``Ubuntu:24.04:LTS``,
   ``Alpine:v3.20``, ``Rocky Linux:9``, ``AlmaLinux:9``). Arch Linux, openSUSE, Fedora and RHEL have no
   matching OSV ecosystem here and are reported as unsupported.
2. **Vulnerabilities** from OSV (``api.osv.dev/v1/querybatch``): only package names and versions are
   sent, nothing about the host.
3. **Known-exploited** cross-reference with the CISA KEV catalogue.
4. **Exposure**: listening TCP sockets are mapped to processes, their executables to packages. A
   package with a KEV CVE that serves an open port is the highest-priority patch. Detections on that
   port get ``cve.kev_port_boost`` added to their score, so probes for it are treated more strictly
   until you update.

New KEV findings on exposed packages raise a ``cve`` alert. ``port-authority cve`` shows the report.
This is triage help, not a vulnerability scanner: distribution backports and unaffected
configurations can make a listed CVE irrelevant.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

from .config import CveConfig
from .netfetch import FetchError, fetch, post_json
from .fsutil import atomic_write_json, load_state, need, need_all

log = logging.getLogger(__name__)

_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def os_release(path: str = "/etc/os-release") -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        with open(path) as fh:
            for line in fh:
                k, sep, v = line.strip().partition("=")
                if sep:
                    out[k] = v.strip().strip('"')
    except OSError:
        pass
    return out


def ecosystem(rel: Dict[str, str]) -> Optional[str]:
    os_id = rel.get("ID", "").lower()
    ver = rel.get("VERSION_ID", "")
    if os_id == "debian" and ver:
        return f"Debian:{ver.split('.')[0]}"
    if os_id == "ubuntu" and ver:
        return f"Ubuntu:{ver}" + (":LTS" if "LTS" in rel.get("VERSION", "") else "")
    if os_id == "alpine" and ver:
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if os_id == "rocky" and ver:
        return f"Rocky Linux:{ver.split('.')[0]}"
    if os_id == "almalinux" and ver:
        return f"AlmaLinux:{ver.split('.')[0]}"
    return None


def _run(cmd: List[str], timeout: int = 120) -> str:
    if not shutil.which(cmd[0]):
        return ""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def inventory() -> Tuple[str, Dict[str, str]]:
    """(manager, {package: version}) using the source-package names OSV expects."""
    out = _run(["dpkg-query", "-W", "-f=${source:Package}\\t${source:Version}\\t${db:Status-Abbrev}\\n"])
    if out:
        pkgs = {}
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[2].startswith("ii"):
                pkgs[parts[0]] = parts[1]
        return "dpkg", pkgs
    out = _run(["rpm", "-qa", "--qf", "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n"])
    if out:
        pkgs = {}
        for line in out.splitlines():
            name, _, ver = line.partition("\t")
            if name and name != "gpg-pubkey":
                pkgs[name] = ver[2:] if ver.startswith("0:") else ver
        return "rpm", pkgs
    out = _run(["apk", "list", "--installed"])
    if out:
        pkgs = {}
        for line in out.splitlines():
            m = re.match(r"^(\S+)-(\d[^-\s]*-r\d+) \S+ \{(\S+)\}", line)
            if m:
                pkgs[m.group(3)] = m.group(2)
        return "apk", pkgs
    if shutil.which("pacman"):
        return "pacman", {}
    return "unknown", {}


def package_of(path: str, manager: str) -> Optional[str]:
    if manager == "dpkg":
        out = _run(["dpkg-query", "-S", path], 20)
        if not out:
            real = os.path.realpath(path)
            out = _run(["dpkg-query", "-S", real], 20) if real != path else ""
        if out:
            binpkg = out.split(":", 1)[0].split(",")[0].strip()
            src = _run(["dpkg-query", "-W", "-f=${source:Package}", binpkg], 20).strip()
            return src or binpkg
    elif manager == "rpm":
        out = _run(["rpm", "-qf", "--qf", "%{NAME}", path], 20).strip()
        return out if out and "not owned" not in out else None
    elif manager == "apk":
        out = _run(["apk", "info", "--who-owns", path], 20)
        m = re.search(r"is owned by (\S+)-\d", out)
        if m:
            origin = _run(["apk", "info", "-o", m.group(1)], 20)
            m2 = re.search(r"origin:\s*\n?(\S+)", origin)
            return m2.group(1) if m2 else m.group(1)
    return None


def _is_loopback(hex_addr: str) -> bool:
    """/proc/net/tcp{,6} addresses are little-endian per 32-bit word."""
    h = hex_addr.upper()
    if len(h) == 8:
        return h[-2:] == "7F"  # 127.0.0.0/8
    return h == "00000000000000000000000001000000" or (h.startswith("0000000000000000FFFF0000") and h[-2:] == "7F")


def listening_ports() -> Dict[int, Set[int]]:
    """{inode: {port}} for listening TCP sockets (v4 and v6)."""
    out: Dict[int, Set[int]] = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as fh:
                next(fh, None)
                for line in fh:
                    f = line.split()
                    if len(f) > 9 and f[3] == "0A":  # LISTEN
                        addr, _, port_hex = f[1].partition(":")
                        if _is_loopback(addr):
                            continue  # reachable from this host only
                        out.setdefault(int(f[9]), set()).add(int(port_hex, 16))
        except OSError:
            continue
    return out


def exposed_executables() -> Dict[int, Tuple[str, str]]:
    """{port: (exe, process name)} for listening sockets bound to all or public addresses."""
    inodes = listening_ports()
    if not inodes:
        return {}
    result: Dict[int, Tuple[str, str]] = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:["):
                inode = int(target[8:-1])
                if inode in inodes:
                    try:
                        exe = os.readlink(f"/proc/{pid}/exe")
                        with open(f"/proc/{pid}/comm") as fh:
                            comm = fh.read().strip()
                    except OSError:
                        continue
                    for port in inodes[inode]:
                        result.setdefault(port, (exe.replace(" (deleted)", ""), comm))
    return result


# ---------------------------------------------------------------------- the kernel
def _vkey(release: str) -> list:
    """Sort key that orders kernel releases the way package managers do, closely enough to pick the newest."""
    return [(0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|[A-Za-z_]+", release)]


def _flavour(release: str) -> str:
    """'generic', 'amd64', 'cloud-amd64', 'aws' ...: only kernels of the running flavour are compared."""
    m = re.search(r"-([A-Za-z][A-Za-z0-9_.-]*)$", release)
    return re.sub(r"\d+", "#", m.group(1)) if m else ""


def kernel_status(root: str = "/", running: Optional[str] = None) -> dict:
    """Is a newer kernel installed than the one that is running? Local files only, no network.

    A kernel update only protects after a reboot (or a live patch), so 'installed' is not 'fixed'.
    """
    running = running or os.uname().release
    installed = set()
    for base in ("lib/modules", "usr/lib/modules"):
        d = os.path.join(root, base)
        try:
            for name in os.listdir(d):
                if os.path.exists(os.path.join(d, name, "modules.dep")) or os.path.isdir(os.path.join(d, name, "kernel")):
                    installed.add(name)
        except OSError:
            pass
    try:
        for name in os.listdir(os.path.join(root, "boot")):
            if name.startswith("vmlinuz-") and name[8:9].isdigit():
                installed.add(name[8:])
    except OSError:
        pass
    same = sorted((r for r in installed if _flavour(r) == _flavour(running)), key=_vkey)
    newest = same[-1] if same and _vkey(same[-1]) > _vkey(running) else running
    flag = any(os.path.exists(os.path.join(root, p)) for p in ("run/reboot-required", "var/run/reboot-required"))
    try:
        live = sorted(os.listdir(os.path.join(root, "sys/kernel/livepatch")))
    except OSError:
        live = []
    return {"running": running, "installed": same, "newest_installed": newest, "reboot_pending": newest != running,
            "reboot_required_flag": flag, "livepatches": live, "known": bool(installed)}


def kernel_package(manager: str, release: Optional[str] = None, run: Optional[Callable] = None) -> Optional[Tuple[str, str]]:
    """(name OSV files kernel advisories under, version) for the *running* kernel, or None.

    The package inventory alone misses it: Debian and Ubuntu ship the image from a 'linux-signed*' source
    package, and with several kernels installed the version listed need not be the one that is running.
    """
    run = run or _run
    release = release or os.uname().release
    if manager == "dpkg":
        for path in (f"/boot/vmlinuz-{release}", f"/lib/modules/{release}/modules.builtin",
                     f"/usr/lib/modules/{release}/modules.builtin"):
            owner = run(["dpkg-query", "-S", path]).split(":")[0].strip()
            if owner and "," not in owner and " " not in owner:
                break
        else:
            return None
        info = run(["dpkg-query", "-W", "-f=${source:Package}\\t${Version}", owner]).strip().split("\t")
        if len(info) != 2 or not info[1]:
            return None
        # linux-signed-amd64 (Debian), linux-signed, linux-signed-hwe-6.8, linux-signed-aws (Ubuntu) -> linux ...
        name = re.sub(r"^linux-signed(-(amd64|arm64|i386|armhf|ppc64el|s390x|riscv64))?(?=-|$)", "linux", info[0])
        return name, info[1]
    if manager == "rpm":
        out = run(["rpm", "-qf", "--qf", "%{SOURCERPM}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n", f"/lib/modules/{release}"])
        line = out.strip().splitlines()[0] if out.strip() else ""
        srpm, _, ver = line.partition("\t")
        m = re.match(r"^(.+)-[^-]+-[^-]+\.src\.rpm$", srpm)
        if not m or not ver:
            return None
        return m.group(1), ver[2:] if ver.startswith("0:") else ver
    return None


class CveMonitor:
    def __init__(self, cfg_getter: Callable[[], CveConfig], state_dir: Optional[str], *, bus=None,
                 pipeline_getter: Callable = lambda: None, fetcher: Callable = fetch, poster: Callable = post_json,
                 inventory_fn: Callable = inventory, exposure_fn: Callable = exposed_executables,
                 owner_fn: Callable = package_of, release: Optional[Dict[str, str]] = None,
                 kernel_fn: Callable = kernel_package, kernel_status_fn: Callable = kernel_status) -> None:
        self.kernel_fn, self.kernel_status_fn = kernel_fn, kernel_status_fn
        self._cfg = cfg_getter
        self.path = os.path.join(state_dir, "cve.json") if state_dir else None
        self.bus = bus
        self.pipeline_getter = pipeline_getter
        self.fetcher, self.poster = fetcher, poster
        self.inventory_fn, self.exposure_fn, self.owner_fn = inventory_fn, exposure_fn, owner_fn
        self.release = release
        self.report: dict = {}
        self.error: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        def parse(data: dict) -> dict:
            for e in need_all(need(data.get("exposed", []), list, "exposed"), dict, "exposed"):
                need(e["port"], int, "port")
                e["package"]  # must be there (may be None when no package owns the program)
                need_all(need(e.get("kev", []), list, "kev"), str, "kev")
            need(data.get("kernel") or {}, dict, "kernel")
            need(data.get("ts", 0), (int, float), "ts")
            return data
        self.report = load_state(self.path, "CVE report", parse) or {}
        self.apply_boost()

    @property
    def cfg(self) -> CveConfig:
        return self._cfg()

    def _kev(self) -> Dict[str, dict]:
        data = json.loads(self.fetcher(self.cfg.kev_url).body.decode("utf-8"))
        return {v["cveID"]: {"name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded", ""),
                             "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known"}
                for v in data.get("vulnerabilities", [])}

    def _osv(self, eco: str, pkgs: Dict[str, str]) -> Dict[str, List[str]]:
        names = sorted(pkgs)[: self.cfg.max_packages]
        found: Dict[str, List[str]] = {}
        for i in range(0, len(names), 500):
            chunk = names[i:i + 500]
            res = self.poster(self.cfg.osv_url, {"queries": [
                {"package": {"name": n, "ecosystem": eco}, "version": pkgs[n]} for n in chunk]})
            for name, r in zip(chunk, res.get("results", [])):
                ids = [v["id"] for v in r.get("vulns", [])]
                if ids:
                    found[name] = ids
        return found

    def scan(self) -> dict:
        rel = self.release if self.release is not None else os_release()
        eco = ecosystem(rel)
        manager, pkgs = self.inventory_fn()
        report = {"ts": time.time(), "os": rel.get("PRETTY_NAME", rel.get("ID", "")), "ecosystem": eco,
                  "manager": manager, "packages": len(pkgs), "vulnerable": [], "exposed": [], "error": None}
        try:
            report["kernel"] = self.kernel_status_fn()
            kpkg = self.kernel_fn(manager)
        except Exception as exc:  # noqa: BLE001 - never lose the package scan over the kernel check
            log.warning("kernel check failed: %s", exc)
            kpkg = None
        if kpkg is not None:
            pkgs = dict(pkgs)
            pkgs[kpkg[0]] = kpkg[1]   # the running kernel's version, under the name advisories use
            report.setdefault("kernel", {}).update(package=kpkg[0], version=kpkg[1])
        if eco is None or not pkgs:
            report["error"] = (f"{report['os'] or 'this distribution'} ({manager}) is not covered by OSV; "
                               "CVE lookup skipped")
            self._finish(report)
            return report
        vulns = self._osv(eco, pkgs)
        try:
            kev = self._kev()
        except (FetchError, ValueError) as exc:
            kev = {}
            report["kev_error"] = str(exc)
        for name, ids in sorted(vulns.items()):
            cves = sorted({c for i in ids for c in _CVE.findall(i)})
            hits = [c for c in cves if c in kev]
            report["vulnerable"].append({"package": name, "version": pkgs[name], "advisories": len(ids),
                                         "cves": cves[:50], "kev": [{"cve": c, **kev[c]} for c in hits]})
            if kpkg is not None and name == kpkg[0]:
                report["kernel"].update(advisories=len(ids), cves=len(cves), kev=hits[:20])
        by_pkg = {v["package"]: v for v in report["vulnerable"]}
        owners: Dict[str, Optional[str]] = {}
        for port, (exe, comm) in sorted(self.exposure_fn().items()):
            if exe not in owners:
                owners[exe] = self.owner_fn(exe, manager)
            pkg = owners[exe]
            v = by_pkg.get(pkg or "")
            report["exposed"].append({"port": port, "process": comm, "exe": exe, "package": pkg,
                                      "cves": len(v["cves"]) if v else 0,
                                      "kev": [k["cve"] for k in v["kev"]] if v else []})
        report["summary"] = {"vulnerable_packages": len(report["vulnerable"]),
                             "kev_packages": sum(1 for v in report["vulnerable"] if v["kev"]),
                             "exposed_kev_ports": sorted({e["port"] for e in report["exposed"] if e["kev"]})}
        self._finish(report)
        return report

    def _finish(self, report: dict) -> None:
        previous = {(e["port"], c) for e in self.report.get("exposed", []) for c in e.get("kev", [])}
        k, before = report.get("kernel") or {}, self.report.get("kernel") or {}
        if k.get("reboot_pending") and k.get("newest_installed") != before.get("newest_installed") \
                and self.bus is not None:
            self.bus.publish("alert", {
                "kind": "cve", "ip": None, "score": 60,
                "title": f"reboot pending: kernel {k['newest_installed']} is installed, {k['running']} is running",
                "body": "The fixes in the newer kernel do not apply until the host reboots"
                        + (f" (live patches loaded: {', '.join(k['livepatches'])})" if k.get("livepatches") else "")
                        + ". CVE shields: port-authority shields"})
        self.report = report
        if self.path:
            atomic_write_json(self.path, report, what="CVE report")
        self.apply_boost()
        new = [(e, c) for e in report.get("exposed", []) for c in e.get("kev", []) if (e["port"], c) not in previous]
        if new and self.bus is not None:
            lines = [f"port {e['port']} ({e['process']}, package {e['package']}): {c}" for e, c in new[:10]]
            self.bus.publish("alert", {"kind": "cve", "ip": None, "score": 90,
                                       "title": f"{len(new)} known-exploited CVE(s) on exposed services",
                                       "body": "\n".join(lines) + "\nUpdate these packages first."})

    def apply_boost(self) -> None:
        pipeline = self.pipeline_getter()
        if pipeline is None:
            return
        boost = {}
        if self.cfg.enabled and self.cfg.kev_port_boost:
            for e in self.report.get("exposed", []):
                if e.get("kev"):
                    boost[e["port"]] = (self.cfg.kev_port_boost,
                                        f"port {e['port']} runs {e['package']} with known-exploited {e['kev'][0]}")
        pipeline.port_boost = boost

    # ------------------------------------------------------------------ background
    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="pa-cve")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        self._stop.wait(60)  # let the daemon settle first
        while not self._stop.is_set():
            if time.time() - self.report.get("ts", 0) >= self.cfg.interval:
                try:
                    self.scan()
                    self.error = None
                except Exception as exc:  # noqa: BLE001
                    self.error = str(exc)
                    log.warning("CVE scan failed: %s", exc)
            self._stop.wait(600)

    def status(self) -> dict:
        r = self.report
        try:
            kernel = {**(r.get("kernel") or {}), **self.kernel_status_fn()}   # the reboot check is always current
        except Exception:  # noqa: BLE001
            kernel = r.get("kernel") or {}
        return {"enabled": self.cfg.enabled, "last_scan": r.get("ts"), "ecosystem": r.get("ecosystem"),
                "packages": r.get("packages"), "error": self.error or r.get("error"), "kernel": kernel,
                **(r.get("summary") or {})}
