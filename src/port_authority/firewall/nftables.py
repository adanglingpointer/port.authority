"""nftables backend.

port.authority owns one ``inet`` table (``port_authority`` by default) and, when the fast path is
``nft-ingress``, one ``netdev`` table. It never touches rules created by ufw, firewalld or your own
nftables config. Input chain at priority -10, i.e. just before the usual filter chains:

    loopback                         -> accept
    allow sets                       -> accept   (skip inspection; other tables still apply)
    deny / ban sets                  -> drop
    threat-intel (inbound) sets      -> drop
    geo block sets                   -> drop
    geo allow-only ports             -> drop sources outside the allowed countries
    throttled sources                -> per-source rate limit on new connections
    [[ratelimit]] rules              -> per-source / global rate limits
    first N packets of each *inbound* connection on monitored ports -> NFQUEUE

Output chain (only when outbound monitoring or outbound intel is configured):

    loopback, allow -> accept;  detected-C2 blocks -> drop;  intel (outbound) -> queue/drop;
    new outbound connections -> NFQUEUE (outbound.queue_num)

Only the first ``inspect_packets_per_conn`` packets of a connection are queued
(``ct original packets``, which needs ``net.netfilter.nf_conntrack_acct=1``), so the
userspace engine never sees bulk transfers. With ``fail_open = true`` the queue uses
``bypass``: if the daemon is not running, traffic flows normally instead of being dropped.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..config import FirewallConfig
from ..lists import Ban, ListEntry, ListManager

log = logging.getLogger(__name__)

CONNTRACK_ACCT = "/proc/sys/net/netfilter/nf_conntrack_acct"
# extra interval sets managed by intel/geo: name -> drop comment
EXTRA_SETS = ("intel_in", "intel_out", "geo_block", "geo_allow")
_METER_TIMEOUT = {"second": "10s", "minute": "2m", "hour": "2h", "day": "2d"}


class FirewallError(RuntimeError):
    pass


class NftRunner:
    """Runs nft scripts via stdin. Never uses a shell."""

    def __init__(self, binary: str = "nft") -> None:
        self.binary = binary

    def run(self, script: str) -> str:
        try:
            proc = subprocess.run(
                [self.binary, "-f", "-"], input=script, text=True, capture_output=True, timeout=120
            )
        except FileNotFoundError:
            raise FirewallError(f"'{self.binary}' not found; install the nftables package") from None
        except subprocess.TimeoutExpired:
            raise FirewallError("nft timed out") from None
        if proc.returncode != 0:
            raise FirewallError((proc.stderr or proc.stdout).strip()[:2000] or f"nft exited {proc.returncode}")
        return proc.stdout

    def list_json(self, family: str, table: str) -> dict:
        try:
            proc = subprocess.run(
                [self.binary, "-j", "list", "table", family, table], text=True, capture_output=True, timeout=30
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(str(exc)) from None
        if proc.returncode != 0:
            raise FirewallError(proc.stderr.strip())
        return json.loads(proc.stdout or "{}")

    def query(self, command: str) -> dict:
        """One read-only nft command (``list ...``) as JSON. One object per call: nft's cache filter makes
        several ``list`` commands in one call unreliable."""
        if not command.startswith("list "):
            raise FirewallError("query only runs list commands")
        try:
            proc = subprocess.run([self.binary, "-j", command], text=True, capture_output=True, timeout=30)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(str(exc)) from None
        if proc.returncode != 0:
            raise FirewallError(proc.stderr.strip()[:500])
        return json.loads(proc.stdout or "{}")


def _elem(value: str, *, single: bool = False) -> str:
    """Validate an address/CIDR before it is interpolated into an nft script."""
    if single:
        return str(ipaddress.ip_address(value))
    net = ipaddress.ip_network(value, strict=False)
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def _family(value: str) -> int:
    return ipaddress.ip_network(value, strict=False).version


def collapse(networks: Iterable[str]) -> Dict[int, List[str]]:
    """Validate, de-duplicate and merge overlapping/adjacent networks, split by family."""
    by_family: Dict[int, list] = {4: [], 6: []}
    for n in networks:
        try:
            net = ipaddress.ip_network(str(n).strip(), strict=False)
        except ValueError:
            continue
        by_family[net.version].append(net)
    return {v: [_elem(str(n)) for n in ipaddress.collapse_addresses(nets)] for v, nets in by_family.items()}


class NftablesFirewall:
    FAMILY = "inet"

    def __init__(self, cfg: FirewallConfig, runner: Optional[NftRunner] = None) -> None:
        self.cfg = cfg
        self.runner = runner or NftRunner(cfg.nft_binary)
        self.applied = False
        self.suspended = False
        self.dirty = False
        # populated by the daemon from other subsystems
        self.extra: Dict[str, Dict[int, List[str]]] = {name: {4: [], 6: []} for name in EXTRA_SETS}
        self.geo_allow_ports: List[int] = []
        self.geo_allow_active = False
        self.shield_frag: Optional[str] = None  # None | "count" | "drop" (shields.fragment_rule)
        self.shield_frag_exempt: List[str] = []
        self.ratelimits: list = []
        self.throttle_rate: Optional[str] = None
        self.outbound = None  # OutboundConfig when enabled
        self.outbound_inspect = False
        self.dns_queue: Optional[int] = None  # NFQUEUE number for outbound DNS queries when DNS monitoring is on
        self.tarpit_accept: List[str] = []  # input-chain rules letting redirected banned sources reach the tarpit
        self.tarpit_nat: List[str] = []  # prerouting nat chain redirecting banned sources
        self.fastpath = None  # FastpathConfig
        self.throttles: Dict[str, float] = {}
        self.prefix_unsupported = False  # nft refused the masked IPv6 lookup: bans are per address
        self.ban_note: Optional[str] = None
        self.dos: Optional[Any] = None  # dos.DosPlan when the DoS guard is on
        self.dos_error: Optional[str] = None  # why the DoS table could not be loaded
        self.dos_note: Optional[str] = None
        self._dos_state: Optional[tuple] = None  # (structure, block, exemptions) of the loaded DoS table
        self._dos_failed: Optional[tuple] = None
        self._dos_checked = False

    @property
    def table(self) -> str:
        return self.cfg.table

    @property
    def fast_table(self) -> str:
        return f"{self.cfg.table}_fast"

    @property
    def dos_table(self) -> str:
        return f"{self.cfg.table}_dos"

    @property
    def dos_active(self) -> bool:
        return self._dos_state is not None

    def set_extra(self, name: str, networks: Iterable[str]) -> None:
        if name not in EXTRA_SETS:
            raise ValueError(name)
        self.extra[name] = collapse(networks)
        self.dirty = True

    # ---------------------------------------------------------------- rendering
    @staticmethod
    def _set_block(name: str, family: int, elements: List[str], kind: str = "interval", size: int = 0) -> str:
        """One set, with its elements inline. Not as "add element" lines after the table: in the same
        transaction as "delete table", nft 0.9.x (RHEL 8 and its rebuilds, Ubuntu 20.04) looks the set up in
        the table being deleted and fails ("No such file or directory", or "interval overlaps" on a reload)."""
        addr_type = "ipv4_addr" if family == 4 else "ipv6_addr"
        flags = {
            "interval": "flags interval; auto-merge;",
            "timeout": "flags timeout;",
        }.get(kind, kind)
        body = f"type {addr_type}; {f'size {int(size)}; ' if size else ''}{flags}"
        if elements:
            body += " elements = { " + ", ".join(elements) + " }"
        return f"\tset {name} {{ {body} }}"

    # ---------------------------------------------------------------- bans
    @property
    def ban_set_size(self) -> int:
        """Room in the kernel's ban sets: twice ``firewall.max_bans``. The list manager keeps to max_bans; the
        slack covers bans that were dropped early there and are still in the kernel until the next rewrite."""
        return 2 * int(getattr(self.cfg, "max_bans", 100_000))

    @property
    def v6_prefix(self) -> int:
        n = int(getattr(self.cfg, "ipv6_ban_prefix", 128))
        return n if 0 < n < 128 and not self.prefix_unsupported else 0

    def _v6_source(self) -> str:
        """The expression that stands for "one IPv6 source": the address, or the address with its host bits
        cleared when sources are handled by prefix (bans, throttles and per-source rate limits alike)."""
        if not self.v6_prefix:
            return "ip6 saddr"
        return f"ip6 saddr & {ipaddress.ip_network(f'::/{self.v6_prefix}').netmask}"

    def _ban_net_rule(self, comment: str) -> str:
        # The source address with its host bits cleared is looked up in a plain hash set of network addresses:
        # one lookup per packet whatever the number of banned prefixes (an interval set would be a tree walk).
        return f'{self._v6_source()} @ban_v6_net counter drop comment "{comment}"'

    def _tarpit_rules(self) -> Tuple[List[str], List[str]]:
        """(input-chain accepts, nat chain) for the tarpit, with the rules for prefix bans added: a source
        banned as a /64 is redirected like one banned by address."""
        accept, nat = list(self.tarpit_accept), list(self.tarpit_nat)
        if not self.v6_prefix:
            return accept, nat
        old, new = "ip6 saddr @ban_v6 ", f"{self._v6_source()} @ban_v6_net "
        accept += [r.replace(old, new) for r in self.tarpit_accept if old in r]
        out: List[str] = []
        for r in nat:
            out.append(r)
            if old in r:
                out.append(r.replace(old, new))
        return accept, out

    @staticmethod
    def _ban_set(ban: Ban) -> str:
        return "ban_v6_net" if ban.prefix else f"ban_v{_family(ban.ip)}"

    def _split_bans(self, lists: ListManager, now: float) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {"ban_v4": [], "ban_v6": [], "ban_v6_net": []}
        for ban in lists.bans():
            remaining = ban.remaining(now)
            if remaining > 0 and (not ban.prefix or ban.prefix == self.v6_prefix):
                out[self._ban_set(ban)].append(f"{_elem(ban.ip, single=True)} timeout {remaining}s")
        return out

    def inspect_rules(self) -> List[str]:
        c = self.cfg
        verdict = f"queue num {c.queue_num}" + (" bypass" if c.fail_open else "")
        match = f"ct direction original ct original packets <= {c.inspect_packets_per_conn}"
        # TCP: the opening SYN (for scan detection and the client's TCP fingerprint), and then only packets of
        # connections whose handshake the kernel saw complete ("assured"). A lone packet that claims to belong
        # to a connection that was never opened is not inspected: its source address could be anybody's, and
        # the payload engine must not ban on it. UDP has no handshake; the engine knows that (see
        # engine.ban_unverified_sources).
        tcp = ("tcp flags & (fin | syn | rst | ack) == syn", "ct status assured")
        rules: List[str] = []
        for proto in c.protocols:
            sel = f"meta l4proto {proto}" if c.ports == "all" else f"{proto} dport {{ {', '.join(c.ports)} }}"
            for extra in (tcp if proto == "tcp" else ("",)):
                parts = [sel, extra, match, "counter", verdict, 'comment "pa-inspect"']
                rules.append(" ".join(x for x in parts if x))
        return rules

    def _ratelimit_rules(self) -> Tuple[List[str], List[str]]:
        sets, rules = [], []
        for i, rl in enumerate(self.ratelimits):
            ports = ", ".join(rl.ports)
            unit = rl.rate.split("/")[1]
            limit = f"limit rate over {rl.rate} burst {rl.burst} packets"
            if rl.per_source:
                for v, saddr in ((4, "ip saddr"), (6, self._v6_source())):
                    name = f"rl{i}_v{v}"
                    addr_type = "ipv4_addr" if v == 4 else "ipv6_addr"
                    sets.append(f"\tset {name} {{ type {addr_type}; size 65535; flags dynamic,timeout; "
                                f"timeout {_METER_TIMEOUT[unit]}; }}")
                    rules.append(f"{rl.protocol} dport {{ {ports} }} ct state new update @{name} "
                                 f'{{ {saddr} {limit} }} counter drop comment "pa-ratelimit"')
            else:
                rules.append(f'{rl.protocol} dport {{ {ports} }} ct state new {limit} counter drop comment "pa-ratelimit"')
        return sets, rules

    def render(self, lists: ListManager, *, inspect: bool = True, now: Optional[float] = None) -> str:
        now = now or time.time()
        allow = collapse(e.network for e in lists.entries("allow"))
        deny = collapse(e.network for e in lists.entries("deny"))
        ban_sets = self._split_bans(lists, now)
        bans: Dict[int, List[str]] = {4: ban_sets["ban_v4"], 6: ban_sets["ban_v6"]}
        throttles: Dict[int, List[str]] = {4: [], 6: []}
        throttle_nets: List[str] = []
        for ip, exp in lists.throttled().items():
            remaining = int(exp - now)
            if remaining <= 0:
                continue
            addr, _, plen = ip.partition("/")
            if not plen:
                throttles[_family(addr)].append(f"{_elem(addr, single=True)} timeout {remaining}s")
            elif int(plen) == self.v6_prefix:
                throttle_nets.append(f"{_elem(addr, single=True)} timeout {remaining}s")

        t = self.table
        ft = f"{self.FAMILY} {t}"
        lines = [f"table {ft}", f"delete table {ft}", f"table {ft} {{"]
        for v in (4, 6):
            lines.append(self._set_block(f"allow_v{v}", v, allow[v]))
            lines.append(self._set_block(f"deny_v{v}", v, deny[v]))
            lines.append(self._set_block(f"ban_v{v}", v, bans[v], kind="timeout", size=self.ban_set_size))
        if self.v6_prefix:
            lines.append(self._set_block("ban_v6_net", 6, ban_sets["ban_v6_net"], kind="timeout", size=self.ban_set_size))
        for name in EXTRA_SETS:
            for v in (4, 6):
                lines.append(self._set_block(f"{name}_v{v}", v, self.extra[name][v]))
        if self.throttle_rate:
            for v in (4, 6):
                lines.append(self._set_block(f"throttle_v{v}", v, throttles[v], kind="timeout", size=self.ban_set_size))
                addr_type = "ipv4_addr" if v == 4 else "ipv6_addr"
                lines.append(f"\tset throttle_meter_v{v} {{ type {addr_type}; size 65535; flags dynamic,timeout; "
                             f"timeout {_METER_TIMEOUT[self.throttle_rate.split('/')[1]]}; }}")
            if self.v6_prefix:
                lines.append(self._set_block("throttle_v6_net", 6, throttle_nets, kind="timeout", size=self.ban_set_size))
        rl_sets, rl_rules = self._ratelimit_rules()
        lines += rl_sets
        if self.outbound is not None:
            for v in (4, 6):
                lines.append(self._set_block(f"outblock_v{v}", v, [], kind="timeout"))

        list_drops = [
            '\t\tip saddr @deny_v4 counter drop comment "pa-deny"',
            '\t\tip6 saddr @deny_v6 counter drop comment "pa-deny"',
            *("\t\t" + r for r in self._tarpit_rules()[0]),
            '\t\tip saddr @ban_v4 counter drop comment "pa-ban"',
            '\t\tip6 saddr @ban_v6 counter drop comment "pa-ban"',
            *(["\t\t" + self._ban_net_rule("pa-ban")] if self.v6_prefix else []),
            '\t\tip saddr @intel_in_v4 counter drop comment "pa-intel"',
            '\t\tip6 saddr @intel_in_v6 counter drop comment "pa-intel"',
            '\t\tip saddr @geo_block_v4 counter drop comment "pa-geo"',
            '\t\tip6 saddr @geo_block_v6 counter drop comment "pa-geo"',
        ]
        if self.cfg.protect_forwarded:
            # Routed traffic (pods, containers, VMs): list-based enforcement only, no payload inspection
            lines += [
                "",
                "\tchain forward {",
                f"\t\ttype filter hook forward priority {self.cfg.priority}; policy accept;",
                "\t\tct state established,related accept",
                "\t\tip saddr @allow_v4 accept",
                "\t\tip6 saddr @allow_v6 accept",
                *[r for r in list_drops if "pa-tarpit" not in r],
                "\t}",
            ]
        lines += [
            "",
            "\tchain input {",
            f"\t\ttype filter hook input priority {self.cfg.priority}; policy accept;",
            '\t\tiifname "lo" accept',
            "\t\tip saddr @allow_v4 accept",
            "\t\tip6 saddr @allow_v6 accept",
            *list_drops,
        ]
        if self.geo_allow_active and self.geo_allow_ports:
            ports = ", ".join(str(p) for p in self.geo_allow_ports)
            lines += [f'\t\ttcp dport {{ {ports} }} ip saddr != @geo_allow_v4 counter drop comment "pa-geo-allow"',
                      f'\t\ttcp dport {{ {ports} }} ip6 saddr != @geo_allow_v6 counter drop comment "pa-geo-allow"']
        if self.throttle_rate:
            for v, saddr in ((4, "ip saddr"), (6, "ip6 saddr")):
                lines.append(f"\t\t{saddr} @throttle_v{v} ct state new update @throttle_meter_v{v} "
                             f'{{ {saddr} limit rate over {self.throttle_rate} }} counter drop comment "pa-throttle"')
            if self.v6_prefix:
                net = self._v6_source()
                lines.append(f"\t\t{net} @throttle_v6_net ct state new update @throttle_meter_v6 "
                             f'{{ {net} limit rate over {self.throttle_rate} }} counter drop comment "pa-throttle"')
        lines += ["\t\t" + r for r in rl_rules]
        if inspect:
            lines += ["\t\t" + r for r in self.inspect_rules()]
        lines.append("\t}")

        ob = self.outbound
        if ob is not None or (self.dns_queue is not None and inspect):
            lines += [
                "",
                "\tchain output {",
                f"\t\ttype filter hook output priority {self.cfg.priority}; policy accept;",
                '\t\toifname "lo" accept',
            ]
            if self.dns_queue is not None and inspect:
                # Every upstream DNS query (from the resolver or apps) goes to userspace; bypass = fail-open
                lines.append(f'\t\tudp dport 53 counter queue num {self.dns_queue} bypass comment "pa-dns"')
        if ob is not None:
            lines += [
                "\t\tip daddr @allow_v4 accept",
                "\t\tip6 daddr @allow_v6 accept",
                '\t\tip daddr @outblock_v4 counter drop comment "pa-outblock"',
                '\t\tip6 daddr @outblock_v6 counter drop comment "pa-outblock"',
            ]
            if ob.mode == "block":
                # Known C2: the first packet goes to userspace for attribution (fail-closed: no bypass),
                # anything else to those addresses is dropped in-kernel.
                for daddr, v in (("ip daddr", 4), ("ip6 daddr", 6)):
                    if self.outbound_inspect:
                        lines.append(f"\t\t{daddr} @intel_out_v{v} ct state new counter queue num {ob.queue_num} "
                                     'comment "pa-intel-out"')
                    lines.append(f'\t\t{daddr} @intel_out_v{v} counter drop comment "pa-intel-out"')
            if self.outbound_inspect:
                protos = ", ".join(ob.protocols)
                lines.append(f"\t\tct state new meta l4proto {{ {protos} }} counter queue num {ob.queue_num} bypass "
                             'comment "pa-outbound"')
        if ob is not None or (self.dns_queue is not None and inspect):
            lines.append("\t}")
        lines += self._tarpit_rules()[1]
        lines += self._render_shield()
        lines.append("}")

        lines += self._render_fastpath(allow, deny, bans, ban_sets["ban_v6_net"])
        lines.append("")
        return "\n".join(lines)

    def _render_shield(self) -> List[str]:
        """ipv6-header-chains shield: header chains that real traffic does not use, matched at priority -450,
        before the kernel reassembles fragments (-400). Fragments with an extension header before the Fragment
        header (the conntrack fragment code goes wrong on those: CVE-2026-139281) and packets with a type 0
        Routing Header (deprecated since RFC 5095). Ordinary fragmentation is not matched."""
        if self.shield_frag not in ("count", "drop"):
            return []
        verdict = " drop" if self.shield_frag == "drop" else ""
        rule = f'\t\tip6 nexthdr != ipv6-frag exthdr frag exists counter{verdict} comment "pa-shield-frag"'
        rh0 = f'\t\trt type 0 counter{verdict} comment "pa-shield-rh0"'
        exempt = ", ".join(self.shield_frag_exempt)
        out: List[str] = []
        for chain, hook, peer in (("shield_pre", "prerouting", "saddr"), ("shield_out", "output", "daddr")):
            out += ["", f"\tchain {chain} {{", f"\t\ttype filter hook {hook} priority -450; policy accept;"]
            if exempt:
                out.append(f"\t\tip6 {peer} {{ {exempt} }} accept")
            out += [rule, rh0, "\t}"]
        return out

    def _render_fastpath(self, allow, deny, bans, ban_net: Iterable[str] = ()) -> List[str]:
        fp = self.fastpath
        ft = f"netdev {self.fast_table}"
        out = [f"table {ft}", f"delete table {ft}"]  # always remove a stale fast-path table
        if fp is None or fp.mode != "nft-ingress":
            return out
        out.append(f"table {ft} {{")
        block = collapse(deny[4] + deny[6] + self.extra["intel_in"][4] + self.extra["intel_in"][6]
                         + self.extra["geo_block"][4] + self.extra["geo_block"][6])
        for v in (4, 6):
            out.append(self._set_block(f"allow_v{v}", v, allow[v]))
            out.append(self._set_block(f"block_v{v}", v, block[v]))
            out.append(self._set_block(f"ban_v{v}", v, bans[v], kind="timeout", size=self.ban_set_size))
        if self.v6_prefix:
            out.append(self._set_block("ban_v6_net", 6, list(ban_net), kind="timeout", size=self.ban_set_size))
        for dev in fp.interfaces:
            chain = "ingress_" + "".join(ch if ch.isalnum() else "_" for ch in dev)
            out += [
                f"\tchain {chain} {{",
                f'\t\ttype filter hook ingress device "{dev}" priority -500; policy accept;',
                "\t\tip saddr @allow_v4 accept",
                "\t\tip6 saddr @allow_v6 accept",
                '\t\tip saddr @block_v4 counter drop comment "pa-fast"',
                '\t\tip6 saddr @block_v6 counter drop comment "pa-fast"',
                '\t\tip saddr @ban_v4 counter drop comment "pa-fast-ban"',
                '\t\tip6 saddr @ban_v6 counter drop comment "pa-fast-ban"',
                *(["\t\t" + self._ban_net_rule("pa-fast-ban")] if self.v6_prefix else []),
                "\t}",
            ]
        out.append("}")
        return out

    # ---------------------------------------------------------------- operations
    def apply(self, lists: ListManager, *, inspect: bool = True) -> None:
        """Atomically replace the tables (lists + rules + sets) in one nft transaction."""
        if self.suspended:  # protection "off": no rules; teardown() removed what was there
            self.dirty = False
            return
        try:
            self.apply_dos(lists)
        except Exception as exc:  # noqa: BLE001 - whatever goes wrong there, the main firewall must still load
            self.dos_error = f"unexpected error: {exc}"[:300]
            log.exception("DoS table not applied")
        if self.prefix_unsupported and lists.ipv6_ban_prefix != 128:
            # e.g. after a config reload set the lists back to /64: a prefix ban would be in no kernel set
            lists.set_ipv6_ban_prefix(128)
        try:
            self.runner.run(self.render(lists, inspect=inspect))
        except FirewallError as exc:
            if not self.v6_prefix:
                raise
            # An nft too old to look up a masked address ("ip6 saddr & mask @set"). Everything else still
            # loads: IPv6 bans go back to one address at a time, and status says so.
            first = str(exc)
            self.prefix_unsupported = True
            lists.set_ipv6_ban_prefix(128)
            try:
                self.runner.run(self.render(lists, inspect=inspect))
            except FirewallError:
                self.prefix_unsupported = False
                lists.set_ipv6_ban_prefix(int(getattr(self.cfg, "ipv6_ban_prefix", 128)))
                raise FirewallError(first) from None
            self.ban_note = "this nft version cannot match IPv6 sources by prefix; IPv6 bans are per address"
            log.warning("nftables: %s (%s)", self.ban_note, first[:200])
        self.applied = True
        self.dirty = False
        log.info("nftables table inet %s applied", self.table)

    # The DoS guard lives in its own table. The main table is rebuilt on every allow/deny change, and a
    # rebuild would forget how many connections each source holds; this table is only rebuilt when its own
    # settings change. It also means a kernel without connlimit support loses only this table.
    def apply_dos(self, lists: ListManager) -> None:
        """Bring the DoS table in line with ``self.dos``. Never raises: the main firewall must still load."""
        from dataclasses import replace

        from ..dos import render_refresh, render_remove, render_table
        plan = self.dos
        if plan is None:
            if self._dos_state is not None or not self._dos_checked:
                try:
                    self.runner.run(render_remove(self.dos_table))
                except FirewallError as exc:
                    log.warning("could not remove the DoS table: %s", exc)
            self._dos_state = self._dos_failed = self.dos_error = self.dos_note = None
            self._dos_checked = True
            return
        self._dos_checked = True
        exempt = collapse([e.network for e in lists.entries("allow")] + list(plan.exempt))
        state = (plan.structure(), plan.block, exempt)
        if state in (self._dos_state, self._dos_failed):
            return
        if self._dos_state is not None and self._dos_state[0] == plan.structure():
            try:  # same limits: change exemptions and verdict in place, keeping every count
                self.runner.run(render_refresh(self.dos_table, plan, exempt))
                self._dos_state = state
                return
            except FirewallError as exc:
                log.warning("in-place update of the DoS table failed (%s); rebuilding it", exc)
        attempts: List[Tuple[Any, Optional[str]]] = [(plan, None)]
        if plan.ipv6_prefix < 128:
            attempts.append((replace(plan, ipv6_prefix=128),
                             "this nft version cannot group IPv6 sources by prefix; they are limited per address"))
        error = ""
        for attempt, note in attempts:
            try:
                self.runner.run(render_table(self.dos_table, attempt, exempt))
            except FirewallError as exc:
                error = str(exc)
                continue
            self._dos_state, self._dos_failed, self.dos_error, self.dos_note = state, None, None, note
            log.info("nftables table inet %s applied (%s)", self.dos_table, "drop" if plan.block else "count only")
            return
        self._dos_state, self._dos_failed = None, state
        self.dos_error = f"nft refused the DoS rules (kernel without connlimit support?): {error[:300]}"
        log.warning("DoS guard not loaded: %s", self.dos_error)
        try:
            self.runner.run(render_remove(self.dos_table))
        except FirewallError:
            pass

    def _query(self, command: str) -> dict:
        query = getattr(self.runner, "query", None)
        if query is None:
            return {}
        try:
            return query(command)
        except (FirewallError, ValueError):
            return {}

    def dos_counters(self) -> Dict[str, int]:
        """Packets over each limit since the DoS table was built: {"conn": n, "syn": n}."""
        out = {"conn": 0, "syn": 0}
        for item in self._query(f"list counters table inet {self.dos_table}").get("nftables", []):
            c = item.get("counter") or {}
            if c.get("name") in ("dos_conn", "dos_syn"):
                out[c["name"][4:]] = int(c.get("packets", 0))
        return out

    def dos_sources(self, kind: str) -> List[str]:
        """Sources that went over a limit in the last minute (IPv6 as prefix/len when grouped)."""
        plan = self.dos
        out: List[str] = []
        for v in (4, 6):
            data = self._query(f"list set inet {self.dos_table} {kind}hit_v{v}")
            for item in data.get("nftables", []):
                for elem in (item.get("set") or {}).get("elem", []) or []:
                    val = elem.get("elem", {}).get("val") if isinstance(elem, dict) else elem
                    try:
                        addr = ipaddress.ip_address(val)
                    except (ValueError, TypeError):
                        continue
                    grouped = v == 6 and plan is not None and plan.ipv6_prefix < 128 and not self.dos_note
                    out.append(f"{addr}/{plan.ipv6_prefix}" if grouped and plan is not None else str(addr))
        return out

    def teardown(self) -> None:
        self.runner.run(f"table {self.FAMILY} {self.table}\ndelete table {self.FAMILY} {self.table}\n"
                        f"table netdev {self.fast_table}\ndelete table netdev {self.fast_table}\n"
                        f"table {self.FAMILY} {self.dos_table}\ndelete table {self.FAMILY} {self.dos_table}\n")
        self._dos_state = self._dos_failed = None
        self.applied = False
        log.info("nftables tables for %s removed", self.table)

    def _element_op(self, op: str, set_name: str, element: str, table: Optional[str] = None) -> None:
        table = table or f"{self.FAMILY} {self.table}"
        self.runner.run(f"{op} element {table} {set_name} {{ {element} }}\n")

    def _fast_tables(self) -> List[Optional[str]]:
        tables: List[Optional[str]] = [None]
        if self.fastpath is not None and self.fastpath.mode == "nft-ingress":
            tables.append(f"netdev {self.fast_table}")
        return tables

    def add_timeout_element(self, set_prefix: str, ip: str, ttl: int, set_name: str = "") -> None:
        """Add an address to a timeout set (ban/throttle/outblock), replacing any existing entry."""
        elem = _elem(ip, single=True)
        set_name = set_name or f"{set_prefix}_v{_family(ip)}"
        try:
            self._element_op("delete", set_name, elem)
        except FirewallError:
            pass  # not present yet
        self._element_op("add", set_name, f"{elem} timeout {max(1, int(ttl))}s")

    def on_list_change(self, event: str, kind: str, obj: object) -> None:
        """ListManager listener: mirror changes into the kernel sets incrementally."""
        if not self.applied:
            return
        try:
            if kind in ("allow", "deny") and isinstance(obj, ListEntry):
                if event == "add":
                    self.dirty = True  # intervals are collapsed; a full apply is always correct
                elif event in ("remove", "expire"):
                    self.dirty = True
            elif kind == "ban" and isinstance(obj, Ban):
                elem = _elem(obj.ip, single=True)
                set_name = self._ban_set(obj)
                if obj.prefix and obj.prefix != self.v6_prefix:
                    self.dirty = True  # keyed for another prefix length than the loaded rules: rewrite
                    return
                for table in self._fast_tables():
                    if event == "ban":
                        try:
                            self._element_op("delete", set_name, elem, table)
                        except FirewallError:
                            pass
                        self._element_op("add", set_name, f"{elem} timeout {max(1, obj.remaining())}s", table)
                    elif event == "unban":
                        self._element_op("delete", set_name, elem, table)
                    elif event == "evict":
                        self.dirty = True  # many at once: one rewrite of the sets at the next sweep, not one call each
                # "expire": the kernel already removed it via its own timeout
            elif kind == "throttle" and event == "throttle" and self.throttle_rate:
                addr, _, plen = str(obj["ip"]).partition("/")  # type: ignore[index]
                if not plen:
                    self.add_timeout_element("throttle", addr, obj["ttl"])  # type: ignore[index]
                elif int(plen) == self.v6_prefix:
                    self.add_timeout_element("throttle", addr, obj["ttl"], "throttle_v6_net")  # type: ignore[index]
                else:
                    self.dirty = True  # keyed for another prefix length than the loaded rules
        except FirewallError as exc:
            log.warning("incremental nft update failed (%s); scheduling full re-apply", exc)
            self.dirty = True

    def stats(self) -> dict:
        """Packet counters per rule comment (best effort)."""
        keys = {"pa-deny": "deny_packets", "pa-ban": "ban_packets", "pa-inspect": "inspected_packets",
                "pa-intel": "intel_packets", "pa-geo": "geo_packets", "pa-geo-allow": "geo_allow_packets",
                "pa-throttle": "throttled_packets", "pa-ratelimit": "ratelimited_packets",
                "pa-outblock": "outbound_blocked_packets", "pa-intel-out": "intel_outbound_packets",
                "pa-outbound": "outbound_inspected_packets", "pa-fast": "fastpath_packets",
                "pa-fast-ban": "fastpath_packets", "pa-shield-frag": "shield_fragment_packets",
                "pa-shield-rh0": "shield_rh0_packets"}
        out = {v: 0 for v in keys.values()}
        for family, table in (("inet", self.table), ("netdev", self.fast_table)):
            try:
                data = self.runner.list_json(family, table)
            except (FirewallError, ValueError, AttributeError):
                continue
            for item in data.get("nftables", []):
                rule = item.get("rule")
                if not rule:
                    continue
                key = keys.get(rule.get("comment", ""))
                if not key:
                    continue
                for expr in rule.get("expr", []):
                    if isinstance(expr, dict) and "counter" in expr:
                        out[key] += int(expr["counter"].get("packets", 0))
        return out


def enable_conntrack_accounting() -> Optional[str]:
    """Turn on conntrack packet accounting (needed for 'first N packets' matching).

    Returns a warning string on failure, None on success.
    """
    try:
        with open(CONNTRACK_ACCT) as fh:
            if fh.read().strip() == "1":
                return None
        with open(CONNTRACK_ACCT, "w") as fh:
            fh.write("1\n")
        return None
    except OSError as exc:
        return (
            f"could not enable {CONNTRACK_ACCT} ({exc}); every packet on monitored ports will be "
            "inspected, which is slow. Set net.netfilter.nf_conntrack_acct=1 via sysctl."
        )
