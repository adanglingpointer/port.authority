"""DoS guard: a per-source cap on concurrent TCP connections and a per-source limit on new connections.

Both run in the kernel (nftables), in their own table ``inet <table>_dos`` so that re-applying the main
table (every allow/deny change does that) never resets the connection counts.

* **Connection cap** (``max_connections``): a source that already holds that many open TCP connections
  gets no new ones until some close. This is what contains Slowloris-style attacks from one address:
  the attacker cannot hold more sockets than the cap.
* **SYN-rate limit** (``syn_rate``): a source that opens new connections faster than this has the excess
  dropped before it reaches the inline inspection queue or the service.
* **SYN-flood watch**: spoofed floods have no single source to limit. The kernel answers those with SYN
  cookies; this module watches the kernel's own counters and raises an alert while a flood is under way.

What this cannot do: stop a distributed attack in which every source stays under the limits, or a
volumetric flood that fills the link. See docs/dos.md.

IPv6 sources are grouped by prefix (/64 by default), because one attacker usually owns a whole /64.
"""
from __future__ import annotations

import ipaddress
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

SYN_ONLY = "tcp flags & (fin | syn | rst | ack) != syn accept"
NETSTAT_FIELDS = ("SyncookiesSent", "SyncookiesFailed", "ListenOverflows", "ListenDrops", "TCPReqQFullDrop",
                  "TCPReqQFullDoCookies")
REPORT_AGAIN = 600  # seconds before the same source is reported again


def effective_mode(cfg, daemon_mode: str) -> str:
    """off | count | block. "auto" drops only in enforce mode; monitor and selective only count."""
    if not cfg.enabled or (not cfg.max_connections and not cfg.syn_rate):
        return "off"
    if cfg.mode == "auto":
        return "block" if daemon_mode == "enforce" else "count"
    return cfg.mode


@dataclass(frozen=True)
class DosPlan:
    """Everything the firewall needs to build the DoS table."""
    block: bool
    max_connections: int
    syn_rate: str
    syn_burst: int
    ports: Tuple[str, ...]            # empty = every TCP port
    exclude_ports: Tuple[str, ...]
    ipv6_prefix: int
    priority: int
    forwarded: bool
    exempt: Tuple[str, ...]           # networks from the configuration (the allow list is added on apply)
    loopback_exempt: bool = True      # False only in the live test, which has nothing but loopback

    def structure(self) -> tuple:
        """Changes here need the table rebuilt (which resets the counts). Verdict and exemptions do not."""
        return (self.max_connections, self.syn_rate, self.syn_burst, self.ports, self.exclude_ports, self.ipv6_prefix,
                self.priority, self.forwarded, self.loopback_exempt)


def make_plan(cfg, daemon_mode: str) -> Optional[DosPlan]:
    """Plan from the whole configuration, or None when the guard is off."""
    d = cfg.dos
    mode = effective_mode(d, daemon_mode)
    if mode == "off":
        return None
    exempt = list(d.exempt_networks)
    if d.exempt_trusted_proxies:
        exempt += list(cfg.proxy.trusted_proxies)
        # and the CDN edges the web logs trust: one Cloudflare edge address carries every visitor it proxies, so a
        # per-source connection cap on it cuts off real visitors of every proxied site
        from .proxies import expand
        web = cfg.sensors.weblog
        exempt += [str(net) for net, _ in expand(web[0].trusted_proxies if web else ["cloudflare"])
                   if str(net) not in exempt]
    ports = () if d.ports == "all" else tuple(d.ports)
    # after conntrack (-200), and just before the main chain so floods are cut before inline inspection
    priority = max(cfg.firewall.priority - 5, -190)
    return DosPlan(block=mode == "block", max_connections=d.max_connections, syn_rate=d.syn_rate,
                   syn_burst=d.syn_burst, ports=ports, exclude_ports=tuple(d.exclude_ports),
                   ipv6_prefix=d.ipv6_prefix, priority=priority, forwarded=cfg.firewall.protect_forwarded,
                   exempt=tuple(exempt))


def _v6_key(prefix: int) -> str:
    if prefix >= 128:
        return "ip6 saddr"
    return f"ip6 saddr & {ipaddress.IPv6Network(f'::/{prefix}').netmask}"


def over_rules(plan: DosPlan) -> Dict[str, str]:
    verdict = " drop" if plan.block else ""
    return {"over_conn": f'counter name "dos_conn"{verdict} comment "pa-dos-conn"',
            "over_syn": f'counter name "dos_syn"{verdict} comment "pa-dos-syn"'}


def _exempt_lines(ft: str, exempt: Dict[int, List[str]]) -> List[str]:
    out = []
    for v in (4, 6):
        out.append(f"flush set {ft} exempt_v{v}")
        for i in range(0, len(exempt[v]), 5000):
            out.append(f"add element {ft} exempt_v{v} {{ {', '.join(exempt[v][i:i + 5000])} }}")
    return out


def render_remove(table: str) -> str:
    return f"table inet {table}\ndelete table inet {table}\n"


def render_table(table: str, plan: DosPlan, exempt: Dict[int, List[str]]) -> str:
    """The whole DoS table. ``exempt`` is {4: [...], 6: [...]} of validated, collapsed networks."""
    ft = f"inet {table}"
    keys = {4: "ip saddr", 6: _v6_key(plan.ipv6_prefix)}
    lines = [f"table {ft}", f"delete table {ft}", f"table {ft} {{",
             "\tcounter dos_conn { }", "\tcounter dos_syn { }"]
    for v, addr in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        # elements inline, not "flush set" / "add element" after the table: nft 0.9.x (RHEL 8, Ubuntu 20.04)
        # cannot refer to a set created in the same transaction as "delete table"
        elements = f" elements = {{ {', '.join(exempt[v])} }}" if exempt[v] else ""
        lines.append(f"\tset exempt_v{v} {{ type {addr}; flags interval; auto-merge;{elements} }}")
        if plan.max_connections:
            # no timeout: an element lives exactly as long as the source holds connections
            lines.append(f"\tset conn_v{v} {{ type {addr}; size 65535; flags dynamic; }}")
            lines.append(f"\tset connhit_v{v} {{ type {addr}; size 4096; flags dynamic,timeout; timeout 1m; }}")
        if plan.syn_rate:
            timeout = "10s" if plan.syn_rate.endswith("/second") else "2m"
            lines.append(f"\tset syn_v{v} {{ type {addr}; size 65535; flags dynamic,timeout; timeout {timeout}; }}")
            lines.append(f"\tset synhit_v{v} {{ type {addr}; size 4096; flags dynamic,timeout; timeout 1m; }}")
    for chain, rule in over_rules(plan).items():
        lines += ["", f"\tchain {chain} {{", f"\t\t{rule}", "\t}"]
    lines += ["", "\tchain guard {",
              "\t\tmeta l4proto != tcp accept",
              f"\t\t{SYN_ONLY}",  # only the first packet of a new connection is looked at
              "\t\tip saddr @exempt_v4 accept",
              "\t\tip6 saddr @exempt_v6 accept"]
    if plan.ports:
        lines.append(f"\t\ttcp dport != {{ {', '.join(plan.ports)} }} accept")
    if plan.exclude_ports:
        lines.append(f"\t\ttcp dport {{ {', '.join(plan.exclude_ports)} }} accept")
    # When a set is full (65535 sources at once: a spoofed flood) the statement fails, the rule does not
    # match and the packet goes on: the guard fails open and SYN cookies take over.
    if plan.syn_rate:
        limit = f"limit rate over {plan.syn_rate} burst {plan.syn_burst} packets"
        for v in (4, 6):
            lines.append(f"\t\tupdate @syn_v{v} {{ {keys[v]} {limit} }} update @synhit_v{v} {{ {keys[v]} }} jump over_syn")
    if plan.max_connections:
        for v in (4, 6):
            lines.append(f"\t\tadd @conn_v{v} {{ {keys[v]} ct count over {plan.max_connections} }} "
                         f"update @connhit_v{v} {{ {keys[v]} }} jump over_conn")
    lines.append("\t}")
    hooks = ["input"] + (["forward"] if plan.forwarded else [])
    for hook in hooks:
        lines += ["", f"\tchain {hook} {{", f"\t\ttype filter hook {hook} priority {plan.priority}; policy accept;"]
        if hook == "input" and plan.loopback_exempt:
            lines.append('\t\tiifname "lo" accept')
        lines += ["\t\tjump guard", "\t}"]
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def render_refresh(table: str, plan: DosPlan, exempt: Dict[int, List[str]]) -> str:
    """Change the exemptions and the verdict in place: connection counts and rate state are kept."""
    ft = f"inet {table}"
    lines = _exempt_lines(ft, exempt)
    for chain, rule in over_rules(plan).items():
        lines += [f"flush chain {ft} {chain}", f"add rule {ft} {chain} {rule}"]
    lines.append("")
    return "\n".join(lines)


def read_netstat(path: str = "/proc/net/netstat") -> Dict[str, int]:
    """The TcpExt counters this module watches ({} if the file cannot be read)."""
    try:
        with open(path) as fh:
            lines = fh.read().splitlines()
    except OSError:
        return {}
    out: Dict[str, int] = {}
    for names, values in zip(lines[::2], lines[1::2]):
        if not names.startswith("TcpExt:"):
            continue
        for name, value in zip(names.split()[1:], values.split()[1:]):
            if name in NETSTAT_FIELDS:
                try:
                    out[name] = int(value)
                except ValueError:
                    pass
    return out


def syncookies_enabled(path: str = "/proc/sys/net/ipv4/tcp_syncookies") -> Optional[bool]:
    try:
        with open(path) as fh:
            return fh.read().strip() != "0"
    except OSError:
        return None


class DosGuard:
    """Daemon side: turns kernel counters into events and alerts. All blocking is done by nftables."""

    def __init__(self, cfg_getter: Callable, mode_getter: Callable[[], str], firewall=None,
                 report: Optional[Callable[[str, str, bool, str], None]] = None,
                 publish: Optional[Callable[[str, dict], None]] = None,
                 skip_source: Optional[Callable[[str], bool]] = None,
                 netstat_path: str = "/proc/net/netstat", syncookies_path: str = "/proc/sys/net/ipv4/tcp_syncookies",
                 clock: Callable[[], float] = time.time) -> None:
        self._cfg = cfg_getter
        self.mode_getter = mode_getter
        # the firewall object, or a callable returning it (the daemon creates its firewall later)
        self._firewall = firewall if callable(firewall) else (lambda: firewall)
        self.report = report            # report(kind, source, blocked, reason)
        self.publish = publish
        self.skip_source = skip_source or (lambda ip: False)
        self.netstat_path = netstat_path
        self.syncookies_path = syncookies_path
        self.clock = clock
        self.totals = {"conn": 0, "syn": 0}          # packets over a limit since the table was built
        self._seen: Dict[Tuple[str, str], float] = {}
        self.recent: List[dict] = []
        self._netstat: Dict[str, int] = {}
        self.flood: Optional[dict] = None
        self._flood_alerted = 0.0
        self._stop = threading.Event()

    @property
    def cfg(self):
        return self._cfg()

    @property
    def firewall(self):
        return self._firewall()

    def mode(self) -> str:
        return effective_mode(self.cfg, self.mode_getter())

    def _reason(self, kind: str) -> str:
        cfg = self.cfg
        if kind == "conn":
            return f"connection cap: over {cfg.max_connections} concurrent connections from one source"
        return f"connection flood: over {cfg.syn_rate} new connections from one source"

    def tick(self) -> None:
        now = self.clock()
        mode = self.mode()
        fw = self.firewall
        if mode != "off" and fw is not None and getattr(fw, "dos_active", False):
            counters = fw.dos_counters()
            for kind in ("conn", "syn"):
                packets = counters.get(kind, 0)
                grew = packets > self.totals[kind]
                self.totals[kind] = packets
                if not grew:
                    continue  # nothing new: do not list the sets
                for source in fw.dos_sources(kind):
                    if self._seen.get((kind, source), -REPORT_AGAIN) + REPORT_AGAIN > now or self.skip_source(source):
                        continue
                    self._seen[(kind, source)] = now
                    reason = self._reason(kind)
                    self.recent = ([{"ts": now, "source": source, "kind": kind, "blocked": mode == "block"}]
                                   + self.recent)[:50]
                    if self.report is not None:
                        self.report(kind, source, mode == "block", reason)
            for key in [k for k, ts in self._seen.items() if ts + REPORT_AGAIN < now]:
                del self._seen[key]
        self._watch_flood(now)

    def _watch_flood(self, now: float) -> None:
        cfg = self.cfg
        if not (cfg.enabled and cfg.syn_flood_alert):
            self.flood = None
            return
        current = read_netstat(self.netstat_path)
        previous, self._netstat = self._netstat, current
        if not previous or not current:
            return
        delta = {k: max(0, current.get(k, 0) - previous.get(k, 0)) for k in NETSTAT_FIELDS}
        cookies, dropped = delta["SyncookiesSent"], delta["TCPReqQFullDrop"]
        if cookies < cfg.syn_flood_threshold and dropped < cfg.syn_flood_threshold:
            if self.flood and now - self.flood["last"] > 4 * cfg.poll_interval:
                self.flood = None
            return
        started = self.flood["since"] if self.flood else now
        self.flood = {"since": started, "last": now, "syn_cookies": cookies, "dropped": dropped,
                      "interval": cfg.poll_interval}
        if now - self._flood_alerted < REPORT_AGAIN:
            return
        self._flood_alerted = now
        if dropped >= cfg.syn_flood_threshold:
            body = (f"The kernel dropped {dropped} connection attempts in {cfg.poll_interval}s because a listen queue "
                    "was full and SYN cookies are off. Turn them on: sysctl -w net.ipv4.tcp_syncookies=1")
        else:
            body = (f"The kernel answered {cookies} connection attempts with SYN cookies in {cfg.poll_interval}s: a "
                    "listen queue is full. Real clients can still connect. If the sources are spoofed or widely "
                    "spread, only your provider or a CDN can filter them (docs/dos.md).")
        log.warning("SYN flood: %s", body)
        if self.publish is not None:
            self.publish("alert", {"kind": "dos", "ip": None, "score": 80, "title": "SYN flood in progress",
                                   "body": body})

    def _loop(self) -> None:
        while not self._stop.wait(self.cfg.poll_interval):
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                log.exception("DoS guard poll failed")

    def start(self) -> None:
        self._netstat = read_netstat(self.netstat_path)
        threading.Thread(target=self._loop, daemon=True, name="pa-dos").start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        cfg = self.cfg
        fw = self.firewall
        mode = self.mode()
        state, detail = mode, ""
        if mode != "off":
            if fw is None or not getattr(fw, "applied", False):
                state, detail = "not loaded", "the firewall is not applied (firewall.enabled = false?)"
            elif getattr(fw, "dos_error", None):
                state, detail = "unavailable", fw.dos_error
            elif getattr(fw, "dos_note", None):
                detail = fw.dos_note
        return {"enabled": cfg.enabled, "mode": mode, "setting": cfg.mode, "state": state, "detail": detail,
                "max_connections": cfg.max_connections, "syn_rate": cfg.syn_rate, "syn_burst": cfg.syn_burst,
                "ports": cfg.ports, "exclude_ports": cfg.exclude_ports, "ipv6_prefix": cfg.ipv6_prefix,
                "exempt_networks": list(cfg.exempt_networks), "exempt_trusted_proxies": cfg.exempt_trusted_proxies,
                "over_connection_cap": self.totals["conn"], "over_syn_rate": self.totals["syn"],
                "recent": self.recent[:20], "syn_flood": self.flood,
                "syn_cookies": syncookies_enabled(self.syncookies_path)}
