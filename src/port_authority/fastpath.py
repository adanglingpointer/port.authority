"""XDP fast path (EXPERIMENTAL): drop blocked sources in the NIC driver.

``[fastpath] mode = "nft-ingress"`` is handled by the nftables renderer (a ``netdev`` table with
ingress hooks, which runs before conntrack and routing). ``mode = "xdp"`` is handled here:

1. ``bpftool prog load pa_xdp.o /sys/fs/bpf/port_authority/prog type xdp pinmaps .../maps``
2. ``bpftool net attach xdp|xdpgeneric pinned .../prog dev <if> overwrite``
3. map contents are written with ``bpftool batch file`` (one process for any number of entries)

A full sync loads a fresh program + maps and atomically swaps it onto the interface
(``overwrite``), so stale entries never linger. Bans/unbans are applied incrementally.
Requirements: kernel 5.x+, ``bpftool``, the compiled ``pa_xdp.o`` (``make -C packaging/xdp``).
"""
from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import struct
import subprocess
import tempfile
from typing import Callable, Dict, Iterable, List, Optional

from .config import FastpathConfig
from .lists import Ban

log = logging.getLogger(__name__)

PIN_DIR = "/sys/fs/bpf/port_authority"
REASONS = {"deny": 1, "ban": 2, "intel": 3, "geo": 4}

Runner = Callable[[List[str]], str]


class FastpathError(RuntimeError):
    pass


def _run(argv: List[str]) -> str:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        raise FastpathError(f"{argv[0]} not found (install bpftool)") from None
    except subprocess.TimeoutExpired:
        raise FastpathError(f"{argv[0]} timed out") from None
    if proc.returncode != 0:
        raise FastpathError((proc.stderr or proc.stdout).strip()[:1000])
    return proc.stdout


def lpm_key_hex(network: str) -> str:
    """bpftool 'key hex' bytes for an LPM trie key {u32 prefixlen (host order); u8 addr[]}."""
    net = ipaddress.ip_network(network, strict=False)
    raw = struct.pack("=I", net.prefixlen) + net.network_address.packed
    return " ".join(f"{b:02x}" for b in raw)


def value_hex(reason: int) -> str:
    return " ".join(f"{b:02x}" for b in struct.pack("=I", reason))


class XdpFastpath:
    def __init__(self, cfg: FastpathConfig, runner: Runner = _run, pin_dir: str = PIN_DIR) -> None:
        self.cfg = cfg
        self.runner = runner
        self.pin_dir = pin_dir
        self.loaded = False
        self.entries = 0

    @property
    def _attach_type(self) -> str:
        return "xdpgeneric" if self.cfg.xdp_mode == "generic" else "xdp"

    def _map(self, name: str) -> str:
        return f"{self.pin_dir}/maps/{name}"

    def _bpftool(self, *args: str) -> str:
        return self.runner([self.cfg.bpftool, *args])

    def check(self) -> Optional[str]:
        if not os.path.exists(self.cfg.xdp_object):
            return f"XDP object {self.cfg.xdp_object} not found (build it: make -C packaging/xdp)"
        if shutil.which(self.cfg.bpftool) is None and self.runner is _run:
            return "bpftool not found (Debian/Ubuntu: apt install bpftool; Fedora/RHEL: dnf install bpftool)"
        return None

    def _remove_pins(self) -> None:
        if self.runner is not _run:
            return  # tests
        maps = os.path.join(self.pin_dir, "maps")
        if os.path.isdir(maps):
            for f in os.listdir(maps):
                os.unlink(os.path.join(maps, f))
            os.rmdir(maps)
        if os.path.exists(os.path.join(self.pin_dir, "prog")):
            os.unlink(os.path.join(self.pin_dir, "prog"))

    def full_sync(self, allow: Iterable[str], blocks: Dict[str, Iterable[str]], bans: Iterable[Ban]) -> int:
        """Load a fresh program with fully populated maps and swap it onto every interface."""
        lines: List[str] = []
        for net in allow:
            v = ipaddress.ip_network(net, strict=False).version
            lines.append(f"map update pinned {self._map(f'pa_allow_v{v}')} key hex {lpm_key_hex(net)} "
                         f"value hex {value_hex(1)}")
        for kind, nets in blocks.items():
            for net in nets:
                v = ipaddress.ip_network(net, strict=False).version
                lines.append(f"map update pinned {self._map(f'pa_block_v{v}')} key hex {lpm_key_hex(net)} "
                             f"value hex {value_hex(REASONS[kind])}")
        for ban in bans:
            v = ipaddress.ip_address(ban.ip).version
            lines.append(f"map update pinned {self._map(f'pa_block_v{v}')} key hex {lpm_key_hex(ban.key)} "
                         f"value hex {value_hex(REASONS['ban'])}")
        self._remove_pins()
        if self.runner is _run:
            os.makedirs(self.pin_dir, exist_ok=True)
        self._bpftool("prog", "load", self.cfg.xdp_object, f"{self.pin_dir}/prog", "type", "xdp",
                      "pinmaps", f"{self.pin_dir}/maps")
        if lines:
            with tempfile.NamedTemporaryFile("w", prefix="pa-xdp-", suffix=".batch", delete=False) as fh:
                fh.write("\n".join(lines) + "\n")
                batch = fh.name
            try:
                self._bpftool("batch", "file", batch)
            finally:
                os.unlink(batch)
        for dev in self.cfg.interfaces:
            self._bpftool("net", "attach", self._attach_type, "pinned", f"{self.pin_dir}/prog", "dev", dev,
                          "overwrite")
        self.loaded = True
        self.entries = len(lines)
        log.info("XDP fast path loaded on %s (%d map entries)", ", ".join(self.cfg.interfaces), len(lines))
        return len(lines)

    def on_list_change(self, event: str, kind: str, obj: object) -> None:
        if not self.loaded or kind != "ban" or not isinstance(obj, Ban):
            return
        v = ipaddress.ip_address(obj.ip).version
        try:
            # the map is a prefix trie: a /64 ban is one entry
            if event == "ban":
                self._bpftool("map", "update", "pinned", self._map(f"pa_block_v{v}"), "key", "hex",
                              *lpm_key_hex(obj.key).split(), "value", "hex", *value_hex(REASONS["ban"]).split())
            elif event in ("unban", "expire"):
                self._bpftool("map", "delete", "pinned", self._map(f"pa_block_v{v}"), "key", "hex",
                              *lpm_key_hex(obj.key).split())
        except FastpathError as exc:
            log.warning("XDP map update failed: %s", exc)

    def unload(self) -> None:
        for dev in self.cfg.interfaces:
            try:
                self._bpftool("net", "detach", self._attach_type, "dev", dev)
            except FastpathError as exc:
                log.warning("XDP detach from %s failed: %s", dev, exc)
        self._remove_pins()
        self.loaded = False

    def stats(self) -> Dict[str, int]:
        if not self.loaded:
            return {}
        try:
            import json
            data = json.loads(self._bpftool("-j", "map", "dump", "pinned", self._map("pa_stats")))
        except (FastpathError, ValueError):
            return {}
        names = {v: k for k, v in REASONS.items()}
        out: Dict[str, int] = {}
        for item in data:
            key = item.get("key")
            idx = int.from_bytes(bytes(int(b, 16) for b in key), "little") if isinstance(key, list) else int(key)
            total = 0
            for per_cpu in item.get("values", []):
                val = per_cpu.get("value")
                total += int.from_bytes(bytes(int(b, 16) for b in val), "little") if isinstance(val, list) else int(val)
            if idx in names:
                out[f"xdp_dropped_{names[idx]}"] = total
        return out
