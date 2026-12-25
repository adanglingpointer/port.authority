"""Trusted reverse proxies and CDNs: who may tell us the real visitor address.

A site behind Cloudflare (or any reverse proxy) sees every request arrive from the proxy's own address. Logged
as is, the web log names a Cloudflare edge server as the client, and banning it would cut off every visitor
that edge serves. The proxy forwards the visitor's address in a header (``CF-Connecting-IP``,
``X-Forwarded-For``) that the web server can write to its log.

Rules:

* The forwarded address is believed only when the connection came from a trusted proxy. Anyone else can send
  the header with any address in it, so from anyone else it is ignored.
* In an ``X-Forwarded-For`` chain the right-most address that is not itself a trusted proxy is the client:
  each proxy appends the address it received the request from, while everything to its left is whatever the
  client chose to send.
* A request that came from a trusted proxy with no usable forwarded address is still inspected, but the proxy's
  address is never banned (``shared`` in :class:`ClientAddress`).

``"cloudflare"`` in a list of networks stands for Cloudflare's published ranges
(https://www.cloudflare.com/ips/), built in below.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple, Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
CLOUDFLARE_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
)
NAMED_RANGES = {"cloudflare": CLOUDFLARE_RANGES}

# Shared egress: addresses that many unrelated people browse from at once (Cloudflare's WARP and Zero Trust
# egress). A bot on one of them is banned like anyone else, but its ban is never escalated: the next person on
# that address is someone else, and escalation would end in a permanent deny for all of them. Live decoy,
# 25 Dec 2026: one secret-file harvester rotated through a dozen 104.28.x addresses in an hour.
SHARED_EGRESS_RANGES = ("104.28.0.0/16",)
_SHARED_EGRESS = tuple(ipaddress.ip_network(n) for n in SHARED_EGRESS_RANGES)


def is_shared_egress(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return any(addr.version == net.version and addr in net for net in _SHARED_EGRESS)

# what a forwarded-address field holds when the header was absent
_EMPTY = {"", "-", "unknown"}


class ProxyConfigError(ValueError):
    pass


def expand(entries: Iterable[str]) -> List[Tuple[Network, str]]:
    """Networks from config entries: CIDRs, single addresses, or a name from NAMED_RANGES."""
    out: List[Tuple[Network, str]] = []
    for entry in entries:
        name = str(entry).strip()
        if name.lower() in NAMED_RANGES:
            out += [(ipaddress.ip_network(n), name.lower()) for n in NAMED_RANGES[name.lower()]]
            continue
        try:
            out.append((ipaddress.ip_network(name, strict=False), "proxy"))
        except ValueError:
            raise ProxyConfigError(f"not a network or a known proxy name ({', '.join(NAMED_RANGES)}): {name!r}") \
                from None
    return out


@dataclass
class ClientAddress:
    ip: str                    # the address to judge, and ban
    via: Optional[str] = None  # the proxy's address when the client came through one
    proxy: str = ""            # its name: "cloudflare", "proxy"
    shared: bool = False       # came from a trusted proxy without a usable client address: never ban it


class TrustedProxies:
    def __init__(self, entries: Iterable[str] = ("cloudflare",)) -> None:
        self.networks = expand(entries)

    def __bool__(self) -> bool:
        return bool(self.networks)

    def name_of(self, ip: str) -> Optional[str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            addr = mapped
        for net, name in self.networks:
            if addr.version == net.version and addr in net:
                return name
        return None

    def resolve(self, peer: str, forwarded: Optional[str]) -> ClientAddress:
        """The client behind *peer* (the address the web server saw), given the forwarded-address field."""
        name = self.name_of(peer)
        if name is None:
            return ClientAddress(ip=peer)  # not a proxy we trust: the header, if any, is the client's own claim
        chain = [] if forwarded is None else [p.strip() for p in str(forwarded).split(",")]
        for candidate in reversed(chain):
            if candidate.lower() in _EMPTY:
                continue
            ip = _clean(candidate)
            if ip is None:
                break  # garbage in the chain: nothing to its left can be trusted either
            if self.name_of(ip) is None:
                return ClientAddress(ip=ip, via=peer, proxy=name)
        return ClientAddress(ip=peer, via=peer, proxy=name, shared=True)


def _clean(value: str) -> Optional[str]:
    v = value.strip().strip('"')
    if v.startswith("[") and "]" in v:  # [2001:db8::1]:443
        v = v[1:v.index("]")]
    elif v.count(":") == 1 and "." in v:  # 203.0.113.7:51234
        v = v.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None
