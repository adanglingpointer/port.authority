"""Replay / dry run: feed old logs or packet captures through the current configuration.

    port-authority replay /var/log/nginx/access.log
    port-authority replay /var/log/auth.log --format authlog
    port-authority replay capture.pcap --mode enforce

Nothing touches the firewall or the live daemon: lists, bans and events live in memory, and
LLM review is skipped. The report shows what *would* have been blocked or banned, the top
rules and sources, and borderline events worth checking for false positives before you switch
to enforce mode.

Supported inputs: nginx/Apache ``combined`` and JSON access logs, sshd/Postfix/Dovecot auth logs,
and classic libpcap files (Ethernet, raw IP and Linux cooked captures). For pcapng, convert
first: ``editcap -F pcap in.pcapng out.pcap`` or ``tcpdump -r in.pcapng -w out.pcap``.
"""
from __future__ import annotations

import copy
import os
import re
import struct
import time
from collections import Counter
from datetime import datetime
from typing import Dict, Iterator, Optional, Tuple

from .config import Config
from .engine.pipeline import NOT_BANNED_PREFIXES, TCP_ACK, TCP_SYN, Observation, Pipeline
from .lists import ListManager
from .proxies import TrustedProxies
from .sensors.authlog import AuthlogSensor
from .sensors.packet import parse_packet
from .sensors.weblog import parse_combined, parse_json, to_observation
from .store import EventStore

PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
              b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
_SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)")
_ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:?\d\d|Z)?)")


class ReplayError(ValueError):
    pass


def detect_format(path: str) -> str:
    with open(path, "rb") as fh:
        head = fh.read(4096)
    if head[:4] in PCAP_MAGIC:
        return "pcap"
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        raise ReplayError("pcapng is not supported; convert with: editcap -F pcap in.pcapng out.pcap")
    first = head.decode("utf-8", "replace").splitlines()[0] if head else ""
    if first.lstrip().startswith("{"):
        return "json"
    if parse_combined(first):
        return "combined"
    if re.search(r"\b(sshd|sshd-session|postfix|dovecot)\b", head.decode("utf-8", "replace")):
        return "authlog"
    raise ReplayError("could not detect the format; pass --format combined|json|authlog|pcap")


def _auth_ts(line: str, year: int) -> Optional[float]:
    m = _ISO_TS.match(line)
    if m:
        try:
            return datetime.fromisoformat(m.group("ts").replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    m = _SYSLOG_TS.match(line)
    if m:
        try:
            return datetime.strptime(f"{year} {m.group('ts')}", "%Y %b %d %H:%M:%S").timestamp()
        except ValueError:
            return None
    return None


def read_pcap(path: str) -> Iterator[Tuple[float, bytes]]:
    """Yield (timestamp, ip_packet) from a classic pcap file."""
    with open(path, "rb") as fh:
        header = fh.read(24)
        if len(header) < 24 or header[:4] not in PCAP_MAGIC:
            raise ReplayError("not a pcap file")
        endian, unit = PCAP_MAGIC[header[:4]]
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
            data = fh.read(incl)
            if len(data) < incl:
                return
            ts = sec + frac * unit
            if linktype == 1:  # Ethernet
                off, etype = 14, data[12:14]
                while etype in (b"\x81\x00", b"\x88\xa8") and len(data) >= off + 4:
                    etype, off = data[off + 2 : off + 4], off + 4
                if etype not in (b"\x08\x00", b"\x86\xdd"):
                    continue
                yield ts, data[off:]
            elif linktype in (101, 12, 14):  # raw IP
                yield ts, data
            elif linktype == 113:  # Linux cooked (SLL)
                if data[14:16] in (b"\x08\x00", b"\x86\xdd"):
                    yield ts, data[16:]
            elif linktype == 276:  # Linux cooked v2 (SLL2)
                if data[0:2] in (b"\x08\x00", b"\x86\xdd"):
                    yield ts, data[20:]
            else:
                raise ReplayError(f"unsupported pcap link type {linktype}")


def replay(cfg: Config, path: str, fmt: str = "auto", mode: Optional[str] = None, limit: Optional[int] = None) -> dict:
    if not os.path.isfile(path):
        raise ReplayError(f"{path}: no such file")
    fmt = detect_format(path) if fmt == "auto" else fmt
    cfg = copy.deepcopy(cfg)
    cfg.llm.enabled = False
    cfg.engine.review_action = "none"
    if not os.path.isdir(cfg.engine.custom_rules_dir or "/nonexistent"):
        cfg.engine.custom_rules_dir = ""
    lists = ListManager(never_ban=cfg.lists.never_ban)
    lists.escalation = cfg.escalation
    lists.load_config_entries(cfg.lists.allow, cfg.lists.deny)
    store = EventStore(":memory:", per_source_limit_per_min=10 ** 9)
    pipeline = Pipeline.build(cfg, lists, store=store, mode_getter=lambda: mode or cfg.general.mode)
    started = time.time()
    counts: Counter = Counter()

    if fmt == "pcap":
        flows: Dict[tuple, int] = {}
        initiators: Dict[tuple, str] = {}
        for ts, raw in read_pcap(path):
            counts["packets"] += 1
            if limit and counts["packets"] > limit:
                break
            pkt = parse_packet(raw)
            if pkt is None or pkt.proto not in ("tcp", "udp"):
                continue
            key = tuple(sorted([(pkt.src, pkt.sport), (pkt.dst, pkt.dport)])) + (pkt.proto,)
            if key not in initiators:
                syn_only = pkt.proto == "tcp" and pkt.tcp_flags & TCP_SYN and not pkt.tcp_flags & TCP_ACK
                if pkt.proto == "tcp" and not syn_only:
                    continue  # mid-stream: unknown direction
                initiators[key] = pkt.src
            if pkt.src != initiators[key]:
                continue  # only the client side, like the live sensor
            flows[key] = flows.get(key, 0) + 1
            if flows[key] > cfg.firewall.inspect_packets_per_conn:
                continue
            counts["evaluated"] += 1
            pipeline.evaluate(Observation(sensor="replay", src_ip=pkt.src, dst_ip=pkt.dst, src_port=pkt.sport,
                                          dst_port=pkt.dport, proto=pkt.proto, payload=pkt.payload,
                                          tcp_flags=pkt.tcp_flags, ts=ts))
        counts["flows"] = len(flows)
    elif fmt in ("combined", "json"):
        # the first [[sensors.weblog]] entry's proxy settings, else the defaults (Cloudflare trusted)
        wcfg = cfg.sensors.weblog[0] if cfg.sensors.weblog else None
        proxies = TrustedProxies(wcfg.trusted_proxies if wcfg else ("cloudflare",))
        forwarded_field = wcfg.forwarded_field if wcfg else 1
        wcfg_port = wcfg.port if wcfg else 443
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                counts["lines"] += 1
                if limit and counts["lines"] > limit:
                    break
                parsed = parse_json(line, wcfg.json_fields if wcfg else None) if fmt == "json" else parse_combined(line)
                if parsed is None:
                    counts["unparsed"] += 1
                    continue
                counts["evaluated"] += 1
                pipeline.evaluate(to_observation(parsed, wcfg_port, proxies, forwarded_field))
    elif fmt == "authlog":
        acfg = copy.deepcopy(cfg.sensors.authlog)
        acfg.source = "file"
        acfg.services = ["sshd", "postfix", "dovecot"]
        sensor = AuthlogSensor(acfg, pipeline)
        year = datetime.now().year
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                counts["lines"] += 1
                if limit and counts["lines"] > limit:
                    break
                sensor.handle_line(line.rstrip("\n"), now=_auth_ts(line, year) or time.time())
        counts["evaluated"] = sensor.stats["failures"]
    else:
        raise ReplayError(f"unknown format {fmt!r}")

    events = store.iter_all_events()  # every event: list_events() is capped at the newest 1000
    block_threshold = cfg.engine.block_threshold
    blocked = [e for e in events if e["score"] >= block_threshold]
    # reported but deliberately never banned: forged-source claims, shared proxy addresses
    spared = [e for e in blocked if any(str(r).startswith(NOT_BANNED_PREFIXES) for r in e["reasons"] or [])]
    spared_ids = {e["id"] for e in spared}
    sources: Dict[str, dict] = {}
    for e in blocked:
        if e["id"] in spared_ids:
            continue
        s = sources.setdefault(e["src_ip"], {"ip": e["src_ip"], "events": 0, "max_score": 0, "reason": e["reasons"][0]
                                             if e["reasons"] else ""})
        s["events"] += 1
        s["max_score"] = max(s["max_score"], e["score"])
    review_band = [e for e in events if cfg.engine.review_threshold <= e["score"] < block_threshold]
    agg = store.aggregates(0)
    return {
        "file": path,
        "format": fmt,
        "mode": mode or cfg.general.mode,
        "counts": dict(counts),
        "events": len(events),
        "would_block_events": len(blocked),
        "would_ban_sources": sorted(sources.values(), key=lambda s: -s["events"]),
        "not_banned_sources": sorted({e["src_ip"] for e in spared}),
        "review_band": [{"id": e["id"], "src_ip": e["src_ip"], "score": e["score"], "reason": (e["reasons"] or [""])[0],
                         "excerpt": (e["excerpt"] or "")[:160]}
                        for e in sorted(review_band, key=lambda e: -e["score"])[:25]],
        "top_rules": agg["top_rules"],
        "by_sensor": agg["by_sensor"],
        "seconds": round(time.time() - started, 2),
    }
