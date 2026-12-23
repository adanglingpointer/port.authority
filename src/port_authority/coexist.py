"""Living next to other security tools (docs/coexistence.md).

Two jobs:

* ``detect()`` finds CrowdSec, fail2ban, Suricata, Falco, Wazuh, Tetragon, Shirudo, ClamAV, OSSEC and
  similar tools on the host and says what overlaps and what to do about it (``port-authority doctor``,
  and one warning per tool when the daemon starts).
* ``free_queue()`` keeps port.authority's NFQUEUE numbers away from queues that another program has
  bound or that another table's rules send packets to. Two programs on one queue means one of them
  silently receives the other's traffic: Suricata running in IPS mode on queue 0 would see its packets
  answered by port.authority, uninspected.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from typing import Callable, Dict, Iterable, List, Optional, Set

log = logging.getLogger(__name__)

PROC = "/proc"
NFQ_PROC = "/proc/net/netfilter/nfnetlink_queue"


# (tool, process names, files or dirs that show it is installed, advice)
TOOLS = [
    ("CrowdSec", ("crowdsec",), ("/etc/crowdsec",),
     "Overlap: both detect SSH/web brute force and scanners. Use [crowdsec] to drop CrowdSec's decisions here "
     "(then crowdsec-firewall-bouncer is optional). port.authority's allow list does not override CrowdSec's own "
     "bouncer: put the same addresses in a CrowdSec allowlist (cscli allowlists)."),
    ("CrowdSec firewall bouncer", ("crowdsec-firewal", "crowdsec-firewall-bouncer"),
     ("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml",),
     "Its table (ip crowdsec, priority -10) and port.authority's (inet port_authority, priority -10) both run; a "
     "drop in either wins. Harmless. If [crowdsec] is on, the bouncer is redundant."),
    ("fail2ban", ("fail2ban-server",), ("/etc/fail2ban",),
     "Overlap: both ban SSH brute force, so you get two alerts and two bans. Keep one: turn off the sshd jail, or "
     "remove sshd from [sensors.authlog] services. fail2ban's bans ignore port.authority's allow list."),
    ("Suricata", ("Suricata-Main", "suricata"), ("/etc/suricata",),
     "No conflict in IDS mode. In IPS mode (NFQUEUE) port.authority keeps its queues off Suricata's. "
     "[suricata] rule import is only useful where Suricata itself is not inspecting the traffic."),
    ("Falco", ("falco",), ("/etc/falco",),
     "No conflict: both use eBPF read-only. Falco may report port.authority loading BPF programs or writing "
     "/etc/modprobe.d (CVE shields); those are expected."),
    ("Tetragon", ("tetragon",), ("/etc/tetragon",),
     "No conflict: both can kill processes from eBPF; whichever matches first acts. If a TracingPolicy covers "
     "the same CVE as a port.authority shield, set that shield to count_only."),
    ("Shirudo", ("shirudo",), ("/etc/shirudo",),
     "No conflict expected (not tested): both apply eBPF shields. If both shield the same CVE, keep the one with "
     "the narrower rule and set the other to count only."),
    ("Wazuh agent", ("wazuh-agentd", "wazuh-syscheckd"), ("/var/ossec/etc/ossec.conf",),
     "Overlap: Wazuh FIM (syscheck) and [fim] watch the same files. Keep one, or set [fim] realtime = false. "
     "To see port.authority alerts in Wazuh, install packaging/wazuh/ (decoder, rules, localfile)."),
    ("OSSEC", ("ossec-agentd", "ossec-syscheckd"), ("/var/ossec/etc/ossec.conf",),
     "Same as Wazuh: file integrity overlaps with [fim]."),
    ("ClamAV daemon", ("clamd",), ("/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf"),
     "Used by [malware] when clamd = true. Its own scheduled scans and port.authority's would read the same "
     "files twice; schedule them apart or let one do it."),
    ("auditd", ("auditd",), (),
     "No conflict. Rules that log every execve add CPU next to port.authority's runtime sensor."),
]


def _comms(proc: str = PROC) -> Set[str]:
    out: Set[str] = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, "comm")) as fh:
                out.add(fh.read().strip())
        except OSError:
            continue
    return out


def detect(proc: str = PROC, exists: Callable[[str], bool] = os.path.exists) -> List[dict]:
    """Security tools on this host: [{tool, running, installed, advice}]."""
    comms = _comms(proc)
    found = []
    for tool, names, paths, advice in TOOLS:
        running = any(n in comms for n in names)
        installed = running or any(exists(p) for p in paths)
        if installed:
            found.append({"tool": tool, "running": running, "installed": installed, "advice": advice})
    return found


def bound_queues(path: str = NFQ_PROC) -> Set[int]:
    """NFQUEUE numbers some process is listening on right now."""
    out: Set[int] = set()
    try:
        with open(path) as fh:
            for line in fh:
                parts = line.split()
                if parts and parts[0].isdigit():
                    out.add(int(parts[0]))
    except OSError:
        pass
    return out


_QUEUE_STMT = re.compile(r"(?:^|\s)queue(?:\s|$)")
_QUEUE_NUM = re.compile(r"\b(?:num|to)\s+(\d+)(?:-(\d+))?")
_TABLE = re.compile(r"^table\s+(\S+)\s+(\S+)\s*\{", re.M)


def ruleset_queues(ruleset: str, own_tables: Iterable[str]) -> Set[int]:
    """Queue numbers that rules in *other* nftables tables send packets to.

    Handles both spellings nft prints (``queue num 3 bypass`` and ``queue flags bypass to 3``) and ranges;
    a bare ``queue`` means queue 0.
    """
    own = set(own_tables)
    out: Set[int] = set()
    starts = [(m.start(), m.group(2)) for m in _TABLE.finditer(ruleset)] + [(len(ruleset), "")]
    for (start, name), (end, _) in zip(starts, starts[1:]):
        if name in own:
            continue
        for line in ruleset[start:end].splitlines():
            line = re.sub(r'"[^"]*"', '""', line)  # comments and strings
            stmt = _QUEUE_STMT.search(line)
            if stmt is None or line.strip().startswith(("#", "comment")):
                continue
            tail = line[stmt.start():]
            m = _QUEUE_NUM.search(tail)
            if m is None:
                out.add(0)
                continue
            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
            out.update(range(lo, min(hi, lo + 64) + 1))
    return out


def list_ruleset(nft: Optional[str] = None) -> str:
    nft = nft or shutil.which("nft")
    if not nft:
        return ""
    try:
        return subprocess.run([nft, "list", "ruleset"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def free_queue(wanted: int, taken: Set[int], also_avoid: Iterable[int] = ()) -> int:
    """``wanted`` if nobody else uses it, else the next free number (wrapping within 0-65535)."""
    avoid = set(taken) | set(also_avoid)
    if wanted not in taken:
        return wanted
    n = wanted
    for _ in range(65536):
        n = (n + 1) % 65536
        if n not in avoid:
            return n
    return wanted


def plan_queues(wanted: Dict[str, int], taken: Set[int]) -> Dict[str, int]:
    """{name: queue} for each of our queues, moved off any number in ``taken`` and kept distinct."""
    out: Dict[str, int] = {}
    for name, q in wanted.items():
        others = set(out.values()) | {v for k, v in wanted.items() if k != name and k not in out}
        out[name] = free_queue(q, taken | set(out.values()), others)
    return out
