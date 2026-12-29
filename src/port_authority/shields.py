"""Shields: blocks for whole classes of attack, for the time until the fixes are installed and after.

A shield used to be written for one CVE: it refused the one operation that one exploit needed. Bugs come in
families, though. The same kernel feature, the same unexpected input, the same kind of write keeps turning up
in new CVEs, so each shield now refuses (or watches) what the whole family needs, chosen so that ordinary
software does not need it. The CVEs are examples of each class, not the reason it exists:

=========================  ========  ===========================================================================
kernel-socket-protocols    agent     TCP upper-layer protocols and kernel-TLS options for non-root processes
setuid-environment         agent     kill a setuid program started with glibc/loader variables it must not read
page-cache-integrity       host      a setuid program or account file that reads differently from disk
socket-programs            agent     replacing or detaching a classic-BPF SO_REUSEPORT program
socket-conversion          agent     converting a live socket to another address family (IPV6_ADDRFORM)
socket-roles               agent     a TCP socket switching between listener and connection
ipv6-header-chains         firewall  IPv6 header chains the reassembly code and firewalls are not built for
kernel-modules             modprobe  rarely needed, often buggy modules that unprivileged users can make load
=========================  ========  ===========================================================================

Opt-outs (``[shields]``): ``enabled = false`` (all off), ``disabled`` (per shield; the old CVE ids still work and
mean the class that covers them), ``count_only`` (report, never block), ``exempt_users`` and ``exempt_cgroups``
(the agent shields skip these processes), ``fragment_exempt_networks``, ``setuid_env``, ``modules`` and
``ktls_auto_exempt``. With ``mode = "auto"`` nothing is blocked while the daemon is in monitor mode (selective
and enforce mode block).

The agent shields run in pa-ebpf (cgroup/setsockopt and exec tracepoint programs; no BPF LSM needed).
"""
from __future__ import annotations

import glob
import logging
import os
import pwd
import re
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from .config import SHIELD_IDS, ShieldsConfig, shield_id

log = logging.getLogger(__name__)

HEADER = "# Managed by port.authority ([shields], kernel-modules). Do not edit: this file is rewritten.\n"
MAX_CGROUPS = 8000

# id -> description. "key" is the name the agent uses; "where" is who enforces it; "covers" are known members
# of the class; "future" is the reasoning about the members not found yet.
SHIELDS: Dict[str, dict] = {
    "kernel-socket-protocols": {
        "key": "kernel_ulp", "where": "agent", "name": "kernel socket protocols (kernel TLS, ESP-in-TCP)",
        "score": 90,
        "covers": ["CVE-2026-145930 (Dirty Wrap)", "CVE-2026-46300 (Fragnesia)", "CVE-2025-39682",
                   "CVE-2023-0461"],
        "what": "switching a TCP socket to a kernel upper-layer protocol (TCP_ULP: kernel TLS, ESP-in-TCP...) or "
                "setting kernel-TLS options, by a process that is not root on the host",
        "breaks": "non-root software that turns on kernel TLS itself: nginx and HAProxy configured for it are "
                  "exempted automatically (their own service only); others need exempt_users / exempt_cgroups. "
                  "TLS libraries fall back to userspace encryption. IPsec with TCP encapsulation in a rootless "
                  "container",
        "future": "upper-layer protocols put large, rarely used kernel code between a socket and the page cache "
                  "or socket buffers, and bugs there keep recurring (use-after-free on listen, receive-path "
                  "overflows, page-cache writes). Ordinary programs never ask for them, so refusing the switch "
                  "itself to unprivileged callers covers the next bug in any of them",
    },
    "setuid-environment": {
        "key": "setuid_env", "where": "agent", "name": "environment of setuid programs", "score": 90,
        "covers": ["CVE-2026-136270 (OUTPUT_CHARSET)", "CVE-2023-4911 (Looney Tunables)", "CVE-2021-4034 (PwnKit)",
                   "CVE-2010-3856 (LD_AUDIT)"],
        "what": "a setuid/setgid program started with a variable from shields.setuid_env in its environment "
                "(it is killed before it runs)",
        "breaks": "users who export one of these variables and then run sudo, su, passwd or similar (they see "
                  "'Killed'); remove the variable from shields.setuid_env, or exempt_users",
        "future": "glibc and the dynamic loader read environment variables before a setuid program's own code runs, "
                  "and each variable that influences loading, locales or tunables has had its own secure-mode "
                  "bug. None of them is needed to run sudo or su, so the whole list is refused, not only the "
                  "variable of the latest bug",
    },
    "page-cache-integrity": {
        "key": "page_cache", "where": "host", "name": "page-cache tampering", "score": 95,
        "covers": ["CVE-2026-145930 (Dirty Wrap)", "CVE-2022-0847 (Dirty Pipe)", "CVE-2016-5195 (Dirty COW)"],
        "what": "a setuid program, or an account, sudo, PAM, cron or SSH file, that reads differently from what was "
                "recorded while nothing about it on disk changed: the poisoned copy is dropped from the page "
                "cache and the setuid program that was just started is killed",
        "breaks": "nothing expected: legitimate changes go through the filesystem and change the timestamps",
        "future": "every page-cache write bug is a different kernel path to the same result, a changed cached "
                  "copy of a file the attacker may only read. Checking the result instead of the path catches "
                  "the ones not found yet, without knowing them",
    },
    "socket-programs": {
        "key": "socket_programs", "where": "agent", "name": "socket program swap", "score": 80,
        "covers": ["CVE-2026-52910"],
        "what": "replacing or detaching a classic-BPF SO_REUSEPORT program while one is attached",
        "breaks": "software that swaps its classic reuseport program at runtime (a first attach still works)",
        "future": "freeing a program while packets may still run it is a lifetime race; refusing the swap of a "
                  "classic program closes that route whatever the next race in the same code is",
    },
    "socket-conversion": {
        "key": "socket_conversion", "where": "agent", "name": "socket family conversion", "score": 85,
        "covers": ["CVE-2026-143466 (Use-After-Rebirth)"],
        "what": "converting a live IPv6 socket to IPv4 with IPV6_ADDRFORM, for every user including root",
        "breaks": "nothing expected: the option has been obsolete since 1999 and the fixed kernels removed it",
        "future": "a socket that changes address family carries state of one family into code written for the "
                  "other; with the only such option refused, the whole class is closed",
    },
    "socket-roles": {
        "key": "socket_roles", "where": "agent", "name": "TCP socket role change", "score": 85,
        "covers": ["CVE-2026-143204 (Use-After-Rebirth)"],
        "what": "a TCP socket changing role between listener and connection",
        "breaks": "software that reuses one socket for both listening and connecting (fixed kernels refuse this "
                  "too). connect() after listen() gets an error; a process calling listen() on a socket that has "
                  "connected is killed where the kernel has no BPF LSM, because that call cannot be refused there",
        "future": "listener and connection sockets live in different kernel tables; any path that moves a socket "
                  "between them can leave stale entries, so the move itself is refused, as the fix does",
    },
    "ipv6-header-chains": {
        "key": "ipv6_headers", "where": "firewall", "name": "unusual IPv6 header chains", "score": 60,
        "covers": ["CVE-2026-139281", "CVE-2007-2242 (Routing Header type 0)"],
        "what": "IPv6 fragments with an extension header before the Fragment header, and packets with a type 0 "
                "Routing Header",
        "breaks": "fragmented IPv6 traffic that uses routing or options headers (SRv6, Mobile IPv6, RPL); RH0 has "
                  "been deprecated since 2007 (RFC 5095)",
        "future": "fragment reassembly and firewall matching assume the usual header order; header chains that "
                  "real traffic never uses are where that assumption breaks, so they are dropped before "
                  "reassembly rather than one bug at a time",
    },
    "kernel-modules": {
        "key": "modules", "where": "modprobe", "name": "rarely needed kernel modules", "score": 0,
        "covers": ["CVE-2026-53266 (ebt_snat)", "CVE-2026-145930 (tls)", "CVE-2017-6074 (dccp)",
                   "CVE-2021-43267 (tipc)", "CVE-2010-3904 (rds)", "CVE-2017-2636 (n_hdlc)"],
        "what": "loading the modules in shields.modules (by default ebt_snat, tls, dccp, sctp, rds, tipc, n_hdlc) "
                "while they are not loaded, not built in and no other module needs them",
        "breaks": "setting up one of these later (an ebtables snat rule, kernel TLS, an SCTP or TIPC service): "
                  "remove the module from shields.modules first. Never applied to a module in use",
        "future": "the kernel loads protocol modules on demand when any user opens such a socket, so old, little "
                  "used code becomes reachable for everyone. Most hosts never use these protocols; refusing the "
                  "load removes their next bug along with the known ones",
    },
}
BY_KEY = {v["key"]: k for k, v in SHIELDS.items()}
assert set(SHIELDS) == set(SHIELD_IDS)

# First fixed upstream release per stable branch; "mainline" is the first fixed x.y series. A hint only:
# distribution kernels backport fixes without changing these numbers.
UPSTREAM_FIXES: Dict[str, dict] = {
    "CVE-2026-52910": {(5, 10): 259, (5, 15): 210, (6, 1): 176, (6, 6): 143, (6, 12): 94, (6, 18): 36, (7, 0): 13,
                       "mainline": (7, 1)},
    "CVE-2026-53266": {(5, 10): 259, (5, 15): 210, (6, 1): 176, (6, 6): 143, (6, 12): 94, (6, 18): 36, (7, 0): 13,
                       "mainline": (7, 1)},
    "CVE-2026-143204": {(6, 1): 194, (6, 6): 164, (6, 12): 120, (6, 18): 66, (7, 3): 8, "mainline": (7, 4)},
    "CVE-2026-143466": {(6, 1): 194, (6, 6): 164, (6, 12): 121, (6, 18): 67, (7, 3): 8, "mainline": (7, 4)},
    "CVE-2026-139281": {(5, 10): 275, (5, 15): 226, (6, 1): 193, (6, 6): 163, (6, 12): 119, (6, 18): 65, (7, 3): 6,
                        "mainline": (7, 4)},
    "CVE-2026-145930": {(6, 1): 195, (6, 6): 165, (6, 12): 122, (6, 18): 68, (7, 3): 9, "mainline": (7, 4)},
}

# kernel TLS turned on in a web server's own configuration: (service, cgroup, config globs, pattern)
KTLS_SERVICES = (
    ("nginx", "/system.slice/nginx.service", ("/etc/nginx/nginx.conf", "/etc/nginx/*.conf", "/etc/nginx/*/*.conf",
                                              "/etc/nginx/sites-enabled/*"),
     re.compile(r"^\s*ssl_conf_command\s+Options\s+[^;#]*\bKTLS\b", re.I | re.M)),
    ("haproxy", "/system.slice/haproxy.service", ("/etc/haproxy/haproxy.cfg", "/etc/haproxy/conf.d/*.cfg"),
     re.compile(r"^\s*[^#\n]*\bktls\s+on\b", re.I | re.M)),
)


def fnv1a(name: str) -> int:
    """The hash the agent compares environment variable names with (FNV-1a, 32 bit)."""
    h = 2166136261
    for b in name.encode():
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def effective_mode(cfg: ShieldsConfig, shield: str, daemon_mode: str) -> str:
    """off | count | block for one shield (a class id, or a CVE id it covers)."""
    shield = shield_id(shield) or shield
    if not cfg.enabled or shield in cfg.disabled:
        return "off"
    if shield in cfg.count_only or cfg.mode == "count":
        return "count"
    if cfg.mode == "block":
        return "block"
    return "block" if daemon_mode in ("enforce", "selective") else "count"


def fragment_rule(cfg: ShieldsConfig, daemon_mode: str) -> Tuple[Optional[str], List[str]]:
    """(None | "count" | "drop", exempt IPv6 networks) for the firewall's ipv6-header-chains rules."""
    mode = effective_mode(cfg, "ipv6-header-chains", daemon_mode)
    return {"off": None, "count": "count", "block": "drop"}[mode], list(cfg.fragment_exempt_networks)


def _hint_one(table: dict, release: str) -> str:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", release)
    if not m:
        return "unknown"
    x, y, z = (int(g) for g in m.groups())
    if (x, y) >= table["mainline"]:
        return f"looks fixed ({x}.{y} already contains the fix)"
    if z == 0:
        return "unknown (distribution kernel: check your vendor's advisory)"
    fixed = table.get((x, y))
    if fixed is None:
        return f"unknown (no upstream fix listed for the {x}.{y} series)"
    return f"looks fixed ({x}.{y}.{z} >= {x}.{y}.{fixed})" if z >= fixed else \
        f"looks vulnerable ({x}.{y}.{z} < {x}.{y}.{fixed})"


def kernel_hints(shield: str, release: str) -> Dict[str, str]:
    """CVE -> hint for the covered CVEs whose upstream fixes are known."""
    out = {}
    for c in SHIELDS.get(shield, {}).get("covers", []):
        cve = c.split()[0]
        if cve in UPSTREAM_FIXES:
            out[cve] = _hint_one(UPSTREAM_FIXES[cve], release)
    return out


def kernel_hint(shield: str, release: str) -> str:
    """One line for a shield (or a single CVE): vulnerable wins over unknown, unknown over fixed."""
    if shield in UPSTREAM_FIXES:
        return _hint_one(UPSTREAM_FIXES[shield], release)
    hints = kernel_hints(shield, release)
    if not hints:
        return "unknown"
    for word in ("looks vulnerable", "unknown", "looks fixed"):
        hit = [f"{c} {h}" for c, h in hints.items() if h.startswith(word)]
        if hit:
            return "; ".join(hit) if len(hints) > 1 else next(iter(hints.values()))
    return "unknown"


def ktls_in_use(root: str = "/") -> List[Tuple[str, str]]:
    """(service, cgroup) of web servers whose configuration turns kernel TLS on."""
    found = []
    for svc, cgroup, globs, pattern in KTLS_SERVICES:
        for g in globs:
            hit = False
            for path in sorted(glob.glob(os.path.join(root, g.lstrip("/"))))[:500]:
                try:
                    with open(path, errors="replace") as fh:
                        if pattern.search(fh.read(1 << 20)):
                            hit = True
                            break
                except OSError:
                    continue
            if hit:
                found.append((svc, cgroup))
                break
    return found


def resolve_users(users: List) -> Tuple[List[int], List[str]]:
    uids, errors = [], []
    for u in users:
        if isinstance(u, int) or str(u).isdigit():
            uids.append(int(u))
            continue
        try:
            uids.append(pwd.getpwnam(str(u)).pw_uid)
        except KeyError:
            errors.append(f"exempt_users: no such user {u!r}")
    return sorted(set(uids)), errors


def cgroup2_mount(mounts: str = "/proc/self/mounts") -> Optional[str]:
    try:
        with open(mounts) as fh:
            for line in fh:
                f = line.split()
                if len(f) >= 3 and f[2] == "cgroup2":
                    return f[1]
    except OSError:
        pass
    return None


def resolve_cgroups(paths: List[str], mount: Optional[str]) -> Tuple[List[int], List[str]]:
    """Kernel ids (the directory inode) of each configured cgroup and everything below it."""
    ids: List[int] = []
    errors: List[str] = []
    if paths and mount is None:
        return [], ["exempt_cgroups needs the unified (v2) cgroup hierarchy"]
    for p in paths:
        root = os.path.join(mount or "", p.lstrip("/"))
        if not os.path.isdir(root):
            errors.append(f"exempt_cgroups: {p} does not exist (yet)")
            continue
        for dirpath, _dirs, _files in os.walk(root):
            try:
                ids.append(os.stat(dirpath).st_ino)
            except OSError:
                continue
            if len(ids) >= MAX_CGROUPS:
                errors.append(f"exempt_cgroups: more than {MAX_CGROUPS} cgroups; the rest are not exempt")
                return sorted(set(ids)), errors
    return sorted(set(ids)), errors


class ShieldManager:
    def __init__(self, cfg_getter: Callable[[], ShieldsConfig], mode_getter: Callable[[], str],
                 report: Callable[[int, List[str], str, Optional[str]], None],
                 agent=None, firewall_stats: Optional[Callable[[], dict]] = None,
                 proc_root: str = "/proc", modules_dir: str = "/lib/modules", release: Optional[str] = None,
                 clock: Callable[[], float] = time.time, host_root: str = "/",
                 fim_baseline: Optional[Callable[[], dict]] = None, page_cache: bool = True) -> None:
        self._cfg = cfg_getter
        self.mode_getter = mode_getter
        self.report = report
        self.agent = agent                  # EbpfSensor (own or shared) or None
        self.firewall_stats = firewall_stats
        self.proc_root = proc_root
        self.modules_dir = modules_dir
        self.release = release or os.uname().release
        self.clock = clock
        self.host_root = host_root
        self.errors: List[str] = []
        self.hits: Dict[str, Dict[str, int]] = {s: {"blocked": 0, "counted": 0} for s in SHIELDS}
        self.last: Dict[str, dict] = {}
        self.module: dict = {"state": "off", "modules": []}
        self.ktls: List[Tuple[str, str]] = []
        self._last_payload: Optional[dict] = None
        self._reported: Dict[tuple, float] = {}
        self._fw_seen: Optional[int] = None
        self._stop = threading.Event()
        self.page_cache = None
        if page_cache:
            from .pagecache import PageCacheGuard
            self.page_cache = PageCacheGuard(lambda: self.mode_of("page-cache-integrity"),
                                             lambda: self.cfg.page_cache_interval, self._report_page_cache,
                                             fim_baseline=fim_baseline, clock=clock, proc_root=proc_root)
        if agent is not None:
            agent.on_shield = self.on_event
            agent.on_ready.append(lambda: self.push(force=True))

    @property
    def cfg(self) -> ShieldsConfig:
        return self._cfg()

    def mode_of(self, shield: str) -> str:
        return effective_mode(self.cfg, shield, self.mode_getter())

    # ------------------------------------------------------------------ agent shields
    def agent_payload(self) -> dict:
        cfg = self.cfg
        level = {"off": 0, "count": 1, "block": 2}
        uids, e1 = resolve_users(cfg.exempt_users)
        cgroup_paths = list(cfg.exempt_cgroups)
        self.ktls = ktls_in_use(self.host_root) if cfg.ktls_auto_exempt else []
        mount = cgroup2_mount(os.path.join(self.proc_root, "self/mounts"))
        for _svc, cg in self.ktls:
            if cg not in cgroup_paths and mount and os.path.isdir(os.path.join(mount, cg.lstrip("/"))):
                cgroup_paths.append(cg)
        cgroups, e2 = resolve_cgroups(cgroup_paths, mount)
        self.errors = e1 + e2
        return {"op": "shields", "modes": {s["key"]: level[self.mode_of(sid)] for sid, s in SHIELDS.items()
                                           if s["where"] == "agent"}, "uids": uids, "cgroups": cgroups,
                "env": sorted({fnv1a(n) for n in cfg.setuid_env})}

    def push(self, force: bool = False) -> None:
        if self.agent is None:
            return
        payload = self.agent_payload()
        if force or payload != self._last_payload:
            self.agent.send(payload)
            self._last_payload = payload

    def agent_state(self, key: str) -> str:
        if self.agent is None:
            return "unavailable: pa-ebpf agent not installed (install.sh --with-ebpf)"
        if self.agent.error:
            return f"unavailable: {self.agent.error}"
        hooks = (self.agent.ready or {}).get("hooks")
        if hooks is None:
            return "starting"
        name = {"setuid_env": "shield_exec", "socket_roles": "shield_role"}.get(key, "shield_sockopt")
        hook = str(hooks.get(name, "unavailable: old pa-ebpf agent"))
        if hook.startswith(("unavailable", "not needed")):
            return hook
        if key == "socket_roles":
            if hooks.get("shield_role_listen") == "lsm":
                return "active (listen() is refused, nobody is killed: BPF LSM)"
            if str(hooks.get("shield_role_ingress", "unavailable")).startswith("unavailable"):
                return "active (partly: a listener kept by a second process is not silenced on this kernel)"
        if key == "kernel_ulp" and self.ktls:
            return "active (kernel TLS allowed for " + ", ".join(svc for svc, _ in self.ktls) + ")"
        return "active"

    def on_event(self, ev: dict) -> None:
        sid = BY_KEY.get(ev.get("shield", ""))
        if sid is None:
            return
        spec = SHIELDS[sid]
        if ev.get("unchecked"):
            outcome, verb = "counted", "could not be checked for (environment unreadable)"
        elif ev.get("blocked"):
            outcome, verb = "blocked", "BLOCKED"
        else:
            outcome, verb = "counted", "seen, not blocked (count mode)"
        self.hits[sid][outcome] += 1
        what = {"kernel_ulp": "a kernel socket protocol (TCP_ULP) or kernel-TLS option",
                "setuid_env": "a setuid program started with a refused environment variable",
                "socket_programs": spec["what"], "socket_conversion": "IPV6_ADDRFORM"}.get(spec["key"], spec["what"])
        if spec["key"] == "kernel_ulp" and ev.get("userns_level"):
            what += f" from inside a user namespace (level {ev.get('userns_level')})"
        if sid == "socket-roles":
            variant = ev.get("userns_level")
            what = "connect() on a TCP socket that has listened"
            if variant in (1, 2):
                what = "listen() on a TCP socket that has connected before"
                if outcome == "blocked":
                    what += " (refused)" if variant == 2 else " (process killed)"
        who = f"{ev.get('comm') or '?'} (uid {ev.get('uid')}, pid {ev.get('pid')})"
        self.last[sid] = {"ts": self.clock(), "process": who, "blocked": outcome == "blocked"}
        key = (sid, ev.get("uid"), ev.get("comm"), outcome)
        now = self.clock()
        quiet = 3600 if sid == "kernel-socket-protocols" else 60  # kernel-TLS users retry on every connection
        if key in self._reported and now - self._reported[key] < quiet:
            return
        self._reported[key] = now
        if len(self._reported) > 10_000:
            self._reported.clear()
        score = spec["score"] if not ev.get("unchecked") else 30
        self.report(score, [f"privilege-escalation shield {sid} ({spec['name']}): {verb} {what} by {who}"],
                    f"{sid} {ev.get('exe') or ''}".strip() + f" (this class covers {', '.join(spec['covers'])})",
                    ev.get("comm"))

    # ------------------------------------------------------------------ page cache
    def _report_page_cache(self, score: int, reasons: List[str], excerpt: str, process: Optional[str]) -> None:
        sid = "page-cache-integrity"
        blocked = any("BLOCKED" in r for r in reasons)
        self.hits[sid]["blocked" if blocked else "counted"] += 1
        self.last[sid] = {"ts": self.clock(), "process": process or excerpt.split(" ", 1)[-1], "blocked": blocked}
        self.report(score, reasons, excerpt, process)

    def on_exec(self, child, parent=None) -> None:
        """Runtime-monitor exec hook."""
        if self.page_cache is not None:
            self.page_cache.on_exec(child, parent)

    # ------------------------------------------------------------------ firewall shield
    def poll_firewall(self) -> None:
        sid = "ipv6-header-chains"
        if self.firewall_stats is None or self.mode_of(sid) == "off":
            self._fw_seen = None
            return
        try:
            st = self.firewall_stats()
            n = int(st.get("shield_fragment_packets", 0)) + int(st.get("shield_rh0_packets", 0))
        except Exception:  # noqa: BLE001 - counters are best effort
            return
        prev, self._fw_seen = self._fw_seen, n
        if prev is None or n <= prev:
            return
        blocked = self.mode_of(sid) == "block"
        self.hits[sid]["blocked" if blocked else "counted"] += n - prev
        self.last[sid] = {"ts": self.clock(), "process": f"{n - prev} packets", "blocked": blocked}
        spec = SHIELDS[sid]
        self.report(spec["score"], [f"firewall-bypass shield {sid} ({spec['name']}): "
                                    f"{'DROPPED' if blocked else 'seen, not dropped (count mode)'} {n - prev} "
                                    f"packets: {spec['what']}"], sid, None)

    # ------------------------------------------------------------------ module shield
    def _loaded(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        try:
            with open(os.path.join(self.proc_root, "modules")) as fh:
                for line in fh:
                    f = line.split()
                    if f:
                        out[f[0]] = int(f[2]) if len(f) > 2 and f[2].isdigit() else 0
        except OSError:
            pass
        return out

    def _modules_file(self, name: str) -> List[str]:
        try:
            with open(os.path.join(self.modules_dir, self.release, name)) as fh:
                return fh.read().splitlines()
        except OSError:
            return []

    @staticmethod
    def _modname(path: str) -> str:
        base = os.path.basename(path.strip())
        return base.split(".ko", 1)[0].replace("-", "_")

    def _module_info(self) -> Tuple[set, Dict[str, set]]:
        builtin = {self._modname(line) for line in self._modules_file("modules.builtin") if line.strip()}
        needed_by: Dict[str, set] = {}
        for line in self._modules_file("modules.dep"):
            if ":" not in line:
                continue
            mod, deps = line.split(":", 1)
            for d in deps.split():
                needed_by.setdefault(self._modname(d), set()).add(self._modname(mod))
        return builtin, needed_by

    def _write_modprobe(self, blocked: List[str]) -> Optional[str]:
        path = self.cfg.modprobe_file
        want = HEADER + "".join(f"install {m} /bin/false\n" for m in blocked)
        try:
            with open(path) as fh:
                have: Optional[str] = fh.read()
        except OSError:
            have = None
        if have == want or (have is None and not blocked):
            return None
        try:
            with open(path, "w") as fh:  # in place: the file may be a bind mount in a sandboxed service
                fh.write(want)
        except OSError as exc:
            return f"cannot write {path}: {exc.strerror or exc}"
        return None

    def apply_module(self) -> dict:
        mode = self.mode_of("kernel-modules")
        cfg = self.cfg
        rows: List[dict] = []
        blocked: List[str] = []
        if mode != "off":
            loaded = self._loaded()
            builtin, needed_by = self._module_info()
            ktls = ktls_in_use(self.host_root) if cfg.ktls_auto_exempt else []
            for m in cfg.modules:
                users = sorted(needed_by.get(m, ()))
                if m in builtin:
                    state, detail = "not applicable", "built into this kernel"
                elif m in loaded and loaded[m]:
                    state, detail = "not applied", f"in use ({loaded[m]} users)"
                elif users:
                    state, detail = "not applied", (f"needed by {', '.join(users[:4])}"
                                                    + (" ..." if len(users) > 4 else "")
                                                    + ": blocking it would stop those from loading")
                elif m == "tls" and ktls:
                    state, detail = "not applied", "kernel TLS is configured in " + ", ".join(s for s, _ in ktls)
                elif mode == "count":
                    state, detail = "would block", "count mode"
                else:
                    blocked.append(m)
                    state, detail = ("pending", f"loaded but unused: blocked from the next 'modprobe -r {m}' or "
                                                "reboot") if m in loaded else ("active", "")
                rows.append({"module": m, "state": state, "detail": detail})
        err = self._write_modprobe(blocked)
        states = {r["state"] for r in rows}
        if mode == "off":
            state, detail = "off", ""
        elif err and blocked:
            state, detail = "unavailable", err
        elif "active" in states or "pending" in states:
            state = "active"
            n = sum(1 for r in rows if r["state"] in ("active", "pending"))
            detail = f"{n} of {len(rows)} modules blocked"
        elif mode == "count":
            state, detail = "would block", "count mode: nothing is blocked (this shield cannot count attempts)"
        else:
            state, detail = "not applied", "every listed module is in use, built in or needed"
        self.module = {"state": state, "detail": detail, "file": cfg.modprobe_file, "modules": rows}
        return self.module

    # ------------------------------------------------------------------ lifecycle
    def apply(self) -> None:
        """Bring everything in line with the current configuration and mode."""
        self.push()
        self.apply_module()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.apply()
                self.poll_firewall()
            except Exception:  # noqa: BLE001
                log.exception("shields update failed")
            self._stop.wait(60)

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-shields").start()
        if self.page_cache is not None and self.mode_of("page-cache-integrity") != "off":
            threading.Thread(target=self.page_cache.start, daemon=True, name="pa-pagecache-start").start()

    def stop(self) -> None:
        self._stop.set()
        if self.page_cache is not None:
            self.page_cache.stop()

    def status(self) -> dict:
        cfg = self.cfg
        rows = []
        for sid, spec in SHIELDS.items():
            mode = self.mode_of(sid)
            extra: dict = {}
            if mode == "off":
                state, detail = "off", "disabled in [shields]" if cfg.enabled else "[shields] enabled = false"
            elif spec["where"] == "agent":
                state, detail = self.agent_state(spec["key"]), ""
                for prefix in ("unavailable", "not needed", "active"):
                    if state.startswith(prefix) and state != prefix:
                        state, detail = prefix, state[len(prefix):].lstrip(": ").strip("()")
            elif spec["where"] == "firewall":
                ok = self.firewall_stats is not None
                state, detail = ("active", "") if ok else ("unavailable", "needs [firewall] enabled = true")
            elif spec["where"] == "host":
                if self.page_cache is None:
                    state, detail = "unavailable", "not running in this process"
                else:
                    st = self.page_cache.status()
                    state = "active"
                    detail = (f"{st['known']} files recorded, checked at every setuid start"
                              + (f" and every {cfg.page_cache_interval}s" if cfg.page_cache_interval else ""))
                    extra = {"page_cache": st}
            else:
                state, detail = self.module.get("state", "off"), self.module.get("detail", "")
                extra = {"modules": self.module.get("modules", [])}
            rows.append({"id": sid, "name": spec["name"], "where": spec["where"], "mode": mode, "state": state,
                         "detail": detail, "refuses": spec["what"], "can_break": spec["breaks"],
                         "covers": list(spec["covers"]), "future": spec["future"],
                         "kernel": kernel_hint(sid, self.release), "blocked": self.hits[sid]["blocked"],
                         "counted": self.hits[sid]["counted"], "last": self.last.get(sid), **extra})
        return {"enabled": cfg.enabled, "mode": cfg.mode, "daemon_mode": self.mode_getter(), "shields": rows,
                "exempt_users": list(cfg.exempt_users), "exempt_cgroups": list(cfg.exempt_cgroups),
                "ktls_exempt": [{"service": s, "cgroup": c} for s, c in self.ktls],
                "fragment_exempt_networks": list(cfg.fragment_exempt_networks), "errors": list(self.errors)}
