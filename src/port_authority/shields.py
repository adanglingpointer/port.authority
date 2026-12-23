"""CVE shields: narrow blocks for specific known vulnerabilities, for the time until the fix is installed.

A shield refuses the one operation an attack on that vulnerability needs and leaves everything next
to it alone. It does not fix the bug: only the kernel or glibc update does. Six are built in:

=================  =========  ==========================================================================
CVE-2026-52910     agent      refuse replacing/detaching a classic-BPF SO_REUSEPORT program
CVE-2026-46300     agent      refuse ESP-in-TCP (TCP_ULP "espintcp") from inside a user namespace
CVE-2025-39682     agent      refuse kernel-TLS receive offload (TLS_RX) to non-root processes
CVE-2026-136270    agent      kill a setuid program started with OUTPUT_CHARSET, before it runs
CVE-2026-139281    firewall   drop IPv6 fragments that carry an extension header before the Fragment header
CVE-2026-53266     modprobe   stop the ebt_snat module from loading, on hosts that do not use it
=================  =========  ==========================================================================

Opt-outs (``[shields]``): ``enabled = false`` (all off), ``disabled`` (per shield), ``count_only`` (report,
never block), ``exempt_users`` and ``exempt_cgroups`` (the agent shields skip these processes), and
``fragment_exempt_networks`` (IPv6 peers whose fragments may carry extension headers). With
``mode = "auto"`` nothing is blocked while the daemon is in monitor mode (selective and enforce mode block).

The agent shields run in pa-ebpf (cgroup/setsockopt and exec tracepoint programs; no BPF LSM needed).
"""
from __future__ import annotations

import logging
import os
import pwd
import re
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from .config import SHIELD_IDS, ShieldsConfig

log = logging.getLogger(__name__)

MODULE = "ebt_snat"
HEADER = "# Managed by port.authority ([shields], CVE-2026-53266). Do not edit: this file is rewritten.\n"
MAX_CGROUPS = 8000

# id -> description. "key" is the name the agent uses; "where" is who enforces it.
SHIELDS: Dict[str, dict] = {
    "CVE-2026-52910": {
        "key": "reuseport", "where": "agent", "name": "reuseport program swap", "score": 80,
        "what": "replacing or detaching a classic-BPF SO_REUSEPORT program",
        "breaks": "software that swaps its classic reuseport program at runtime (a first attach still works)",
    },
    "CVE-2026-46300": {
        "key": "espintcp", "where": "agent", "name": "Fragnesia (ESP-in-TCP)", "score": 90,
        "what": "switching a TCP socket to ESP-in-TCP from inside a user namespace",
        "breaks": "an IPsec daemon using TCP encapsulation inside a rootless container (IPsec on the host is "
                  "untouched)",
    },
    "CVE-2025-39682": {
        "key": "ktls_rx", "where": "agent", "name": "kernel-TLS receive", "score": 35,
        "what": "kernel-TLS receive offload by a non-root process",
        "breaks": "nothing functionally: TLS libraries fall back to their own decryption (slower); transmit "
                  "offload keeps working",
    },
    "CVE-2026-136270": {
        "key": "charset", "where": "agent", "name": "glibc OUTPUT_CHARSET", "score": 90,
        "what": "a setuid program started with OUTPUT_CHARSET in its environment",
        "breaks": "users who export OUTPUT_CHARSET and then run sudo, su, passwd or similar (they see 'Killed')",
    },
    "CVE-2026-143466": {
        "key": "addrform", "where": "agent", "name": "IPV6_ADDRFORM (Use-After-Rebirth)", "score": 85,
        "what": "converting an IPv6 socket to IPv4 with IPV6_ADDRFORM",
        "breaks": "nothing expected: the option has been obsolete since 1999 and the fixed kernels removed it; "
                  "software still using it gets an error, as it will on a patched kernel",
    },
    "CVE-2026-143204": {
        "key": "tcp_role", "where": "agent", "name": "TCP socket role change (Use-After-Rebirth)", "score": 85,
        "what": "a TCP socket changing role between listener and connection",
        "breaks": "software that reuses one socket for both listening and connecting (fixed kernels refuse this "
                  "too). connect() after listen() gets an error; a process calling listen() on a socket that has "
                  "connected is killed, because that call cannot be refused from here",
    },
    "CVE-2026-139281": {
        "key": "ipv6_frag", "where": "firewall", "name": "IPv6 fragment firewall bypass", "score": 60,
        "what": "IPv6 fragments with an extension header before the Fragment header",
        "breaks": "fragmented IPv6 traffic that uses routing or options headers (SRv6, Mobile IPv6, RPL)",
    },
    "CVE-2026-53266": {
        "key": "ebt_snat", "where": "modprobe", "name": "ebtables SNAT", "score": 0,
        "what": "loading the ebt_snat kernel module (bridge MAC-address rewriting)",
        "breaks": "adding an ebtables 'snat' rule later; never applied while such a rule is in use",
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
}


def effective_mode(cfg: ShieldsConfig, shield: str, daemon_mode: str) -> str:
    """off | count | block for one shield."""
    if not cfg.enabled or shield in cfg.disabled:
        return "off"
    if shield in cfg.count_only or cfg.mode == "count":
        return "count"
    if cfg.mode == "block":
        return "block"
    return "block" if daemon_mode in ("enforce", "selective") else "count"


def fragment_rule(cfg: ShieldsConfig, daemon_mode: str) -> Tuple[Optional[str], List[str]]:
    """(None | "count" | "drop", exempt IPv6 networks) for the firewall's CVE-2026-139281 chains."""
    mode = effective_mode(cfg, "CVE-2026-139281", daemon_mode)
    return {"off": None, "count": "count", "block": "drop"}[mode], list(cfg.fragment_exempt_networks)


def kernel_hint(shield: str, release: str) -> str:
    table = UPSTREAM_FIXES.get(shield)
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", release)
    if table is None or not m:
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
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self.mode_getter = mode_getter
        self.report = report
        self.agent = agent                  # EbpfSensor (own or shared) or None
        self.firewall_stats = firewall_stats
        self.proc_root = proc_root
        self.modules_dir = modules_dir
        self.release = release or os.uname().release
        self.clock = clock
        self.errors: List[str] = []
        self.hits: Dict[str, Dict[str, int]] = {s: {"blocked": 0, "counted": 0} for s in SHIELDS}
        self.last: Dict[str, dict] = {}
        self.module: dict = {"state": "off"}
        self._last_payload: Optional[dict] = None
        self._reported: Dict[tuple, float] = {}
        self._frag_seen: Optional[int] = None
        self._stop = threading.Event()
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
        cgroups, e2 = resolve_cgroups(cfg.exempt_cgroups, cgroup2_mount(os.path.join(self.proc_root, "self/mounts")))
        self.errors = e1 + e2
        return {"op": "shields", "modes": {s["key"]: level[self.mode_of(cve)] for cve, s in SHIELDS.items()
                                           if s["where"] == "agent"}, "uids": uids, "cgroups": cgroups}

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
        name = {"charset": "shield_exec", "tcp_role": "shield_role"}.get(key, "shield_sockopt")
        hook = str(hooks.get(name, "unavailable: old pa-ebpf agent"))
        if hook.startswith(("unavailable", "not needed")):
            return hook
        if key == "tcp_role":
            if hooks.get("shield_role_listen") == "lsm":
                return "active (listen() is refused, nobody is killed: BPF LSM)"
            if str(hooks.get("shield_role_ingress", "unavailable")).startswith("unavailable"):
                return "active (partly: a listener kept by a second process is not silenced on this kernel)"
        return "active"

    def on_event(self, ev: dict) -> None:
        cve = BY_KEY.get(ev.get("shield", ""))
        if cve is None:
            return
        spec = SHIELDS[cve]
        if ev.get("unchecked"):
            outcome, verb = "counted", "could not be checked for (environment unreadable)"
        elif ev.get("blocked"):
            outcome, verb = "blocked", "BLOCKED"
        else:
            outcome, verb = "counted", "seen, not blocked (count mode)"
        self.hits[cve][outcome] += 1
        what = spec["what"]
        if cve == "CVE-2026-143204":
            variant = ev.get("userns_level")
            what = "connect() on a TCP socket that has listened"
            if variant in (1, 2):
                what = "listen() on a TCP socket that has connected before"
                if outcome == "blocked":
                    what += " (refused)" if variant == 2 else " (process killed)"
        who = f"{ev.get('comm') or '?'} (uid {ev.get('uid')}, pid {ev.get('pid')})"
        self.last[cve] = {"ts": self.clock(), "process": who, "blocked": outcome == "blocked"}
        key = (cve, ev.get("uid"), ev.get("comm"), outcome)
        now = self.clock()
        quiet = 3600 if cve == "CVE-2025-39682" else 60  # kernel-TLS users retry on every connection
        if key in self._reported and now - self._reported[key] < quiet:
            return
        self._reported[key] = now
        if len(self._reported) > 10_000:
            self._reported.clear()
        kind = "firewall-bypass" if spec["where"] == "firewall" else "privilege-escalation"
        score = spec["score"] if not ev.get("unchecked") else 30
        self.report(score, [f"{kind} shield {cve} ({spec['name']}): {verb} {what} by {who}"],
                    f"{cve} {ev.get('exe') or ''}".strip(), ev.get("comm"))

    # ------------------------------------------------------------------ firewall shield
    def poll_firewall(self) -> None:
        if self.firewall_stats is None or self.mode_of("CVE-2026-139281") == "off":
            self._frag_seen = None
            return
        try:
            n = int(self.firewall_stats().get("shield_fragment_packets", 0))
        except Exception:  # noqa: BLE001 - counters are best effort
            return
        prev, self._frag_seen = self._frag_seen, n
        if prev is None or n <= prev:
            return
        blocked = self.mode_of("CVE-2026-139281") == "block"
        self.hits["CVE-2026-139281"]["blocked" if blocked else "counted"] += n - prev
        self.last["CVE-2026-139281"] = {"ts": self.clock(), "process": f"{n - prev} packets", "blocked": blocked}
        spec = SHIELDS["CVE-2026-139281"]
        self.report(spec["score"], [f"firewall-bypass shield CVE-2026-139281 ({spec['name']}): "
                                    f"{'DROPPED' if blocked else 'seen, not dropped (count mode)'} {n - prev} "
                                    f"{spec['what']}"], "CVE-2026-139281", None)

    # ------------------------------------------------------------------ module shield
    def _module_refcount(self) -> Optional[int]:
        try:
            with open(os.path.join(self.proc_root, "modules")) as fh:
                for line in fh:
                    f = line.split()
                    if f and f[0] == MODULE:
                        return int(f[2]) if len(f) > 2 and f[2].isdigit() else 0
        except OSError:
            pass
        return None

    def _module_builtin(self) -> bool:
        try:
            with open(os.path.join(self.modules_dir, self.release, "modules.builtin")) as fh:
                return any(line.strip().endswith(f"/{MODULE}.ko") for line in fh)
        except OSError:
            return False

    def _write_modprobe(self, block: bool) -> Optional[str]:
        path = self.cfg.modprobe_file
        want = HEADER + (f"install {MODULE} /bin/false\n" if block else "")
        try:
            with open(path) as fh:
                have: Optional[str] = fh.read()
        except OSError:
            have = None
        if have == want or (have is None and not block):
            return None
        try:
            with open(path, "w") as fh:  # in place: the file may be a bind mount in a sandboxed service
                fh.write(want)
        except OSError as exc:
            return f"cannot write {path}: {exc.strerror or exc}"
        return None

    def apply_module(self) -> dict:
        mode = self.mode_of("CVE-2026-53266")
        refs = self._module_refcount()
        block = False
        if mode == "off":
            state, detail = "off", ""
        elif self._module_builtin():
            state, detail = "not applicable", f"{MODULE} is built into this kernel and cannot be blocked"
        elif refs:
            state, detail = "not applied", f"{MODULE} is in use by {refs} rule(s) on this host; not blocked"
        elif mode == "count":
            state, detail = "would block", "count mode: the module is not blocked (this shield cannot count attempts)"
        else:
            block = True
            state, detail = "active", ""
            if refs == 0:
                state, detail = "pending", (f"{MODULE} is loaded but unused: it stays loadable until "
                                            f"'modprobe -r {MODULE}' or a reboot")
        err = self._write_modprobe(block)
        if err:
            state, detail = ("unavailable", err) if block else (state, detail)
        self.module = {"state": state, "detail": detail, "file": self.cfg.modprobe_file}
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

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        cfg = self.cfg
        rows = []
        for cve, spec in SHIELDS.items():
            mode = self.mode_of(cve)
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
            else:
                state, detail = self.module.get("state", "off"), self.module.get("detail", "")
            rows.append({"id": cve, "name": spec["name"], "where": spec["where"], "mode": mode, "state": state,
                         "detail": detail, "refuses": spec["what"], "can_break": spec["breaks"],
                         "kernel": kernel_hint(cve, self.release), "blocked": self.hits[cve]["blocked"],
                         "counted": self.hits[cve]["counted"], "last": self.last.get(cve)})
        return {"enabled": cfg.enabled, "mode": cfg.mode, "daemon_mode": self.mode_getter(), "shields": rows,
                "exempt_users": list(cfg.exempt_users), "exempt_cgroups": list(cfg.exempt_cgroups),
                "fragment_exempt_networks": list(cfg.fragment_exempt_networks), "errors": list(self.errors)}
