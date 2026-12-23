"""Minimal, allocation-light IPv4/IPv6 + TCP/UDP parser for NFQUEUE payloads."""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Optional

PROTO_NAMES = {6: "tcp", 17: "udp"}
# IPv6 extension headers we skip over: hop-by-hop, routing, fragment, destination options, AH
_V6_EXT = {0, 43, 44, 60, 51}


@dataclass
class Packet:
    version: int
    src: str
    dst: str
    proto: str
    sport: int = 0
    dport: int = 0
    tcp_flags: int = 0
    payload: bytes = b""
    ttl: int = 0  # IPv4 TTL / IPv6 hop limit
    tcp_window: int = 0
    tcp_options: bytes = b""


def _l4(proto_num: int, data: bytes, pkt: Packet) -> Packet:
    if proto_num == 6 and len(data) >= 20:
        pkt.sport, pkt.dport = struct.unpack_from("!HH", data, 0)
        offset = (data[12] >> 4) * 4
        pkt.tcp_flags = data[13]
        pkt.tcp_window = struct.unpack_from("!H", data, 14)[0]
        if offset > 20:
            pkt.tcp_options = bytes(data[20:offset])
        pkt.payload = data[offset:] if offset >= 20 else b""
    elif proto_num == 17 and len(data) >= 8:
        pkt.sport, pkt.dport = struct.unpack_from("!HH", data, 0)
        pkt.payload = data[8:]
    return pkt


def parse_packet(data: bytes) -> Optional[Packet]:
    if len(data) < 20:
        return None
    version = data[0] >> 4
    try:
        if version == 4:
            ihl = (data[0] & 0x0F) * 4
            if ihl < 20 or len(data) < ihl:
                return None
            (total,) = struct.unpack_from("!H", data, 2)
            frag = struct.unpack_from("!H", data, 6)[0] & 0x1FFF
            proto_num = data[9]
            pkt = Packet(
                4, str(ipaddress.IPv4Address(data[12:16])), str(ipaddress.IPv4Address(data[16:20])),
                PROTO_NAMES.get(proto_num, str(proto_num)), ttl=data[8],
            )
            if frag:
                return pkt  # non-first fragment: no transport header
            return _l4(proto_num, data[ihl : max(ihl, min(total, len(data)))], pkt)
        if version == 6:
            if len(data) < 40:
                return None
            next_hdr = data[6]
            src = str(ipaddress.IPv6Address(data[8:24]))
            dst = str(ipaddress.IPv6Address(data[24:40]))
            pos = 40
            while next_hdr in _V6_EXT:
                if pos + 8 > len(data):
                    return None
                if next_hdr == 44:  # fragment header
                    frag_off = struct.unpack_from("!H", data, pos + 2)[0] >> 3
                    nh = data[pos]
                    pos += 8
                    if frag_off:
                        return Packet(6, src, dst, PROTO_NAMES.get(nh, str(nh)))
                    next_hdr = nh
                    continue
                nh = data[pos]
                length = (data[pos + 1] + 2) * 4 if next_hdr == 51 else (data[pos + 1] + 1) * 8
                pos += length
                next_hdr = nh
            pkt = Packet(6, src, dst, PROTO_NAMES.get(next_hdr, str(next_hdr)), ttl=data[7])
            return _l4(next_hdr, data[pos:], pkt)
    except (IndexError, struct.error, ValueError):
        return None
    return None
