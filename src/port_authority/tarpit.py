"""Tarpits: waste attackers' time instead of just refusing them.

* **SSH tarpit**, endlessh-style: before the SSH version exchange a server may send any number
  of text lines. We send one short random line every ``delay`` seconds, forever. Scanners and
  brute-forcers hang for hours on a connection that costs us a few hundred bytes.
* **HTTP tarpit**: answers with a valid status line, then drips one header every ``delay``
  seconds without ever finishing the response.

Both run on asyncio with hard caps (``max_clients``, ``max_per_ip``), so the tarpit cannot be turned
into a resource-exhaustion vector against the host. Each trapped connection is counted. A
source's trapped seconds show in ``port-authority tarpit``.

With ``redirect_banned_ssh = [22]`` (and/or ``redirect_banned_http``), nftables redirects *banned*
sources that connect to those ports into the tarpit instead of dropping them. Everyone else still
reaches the real service. This is incompatible with the XDP/ingress fast path for bans, which
drops banned sources before the redirect could happen. The daemon disables fast-path bans when
redirects are on.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
import threading
import time
from collections import Counter
from typing import Callable, Dict, List, Optional

from .config import TarpitConfig

log = logging.getLogger(__name__)


class Tarpit:
    def __init__(self, cfg_getter: Callable[[], TarpitConfig], on_trap: Optional[Callable[[str, str, int], None]] = None,
                 is_allowed: Callable[[str], bool] = lambda ip: False,
                 group: Callable[[str], str] = lambda ip: ip) -> None:
        self.group = group  # what counts as one source for max_per_ip (an IPv6 prefix, not one address)
        self._cfg = cfg_getter
        self.on_trap = on_trap
        self.is_allowed = is_allowed
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._servers: List[asyncio.base_events.Server] = []
        self.active: Counter = Counter()
        self.total: Counter = Counter()
        self.trapped_seconds: Counter = Counter()
        self.errors: List[str] = []
        self.ready = threading.Event()

    @property
    def cfg(self) -> TarpitConfig:
        return self._cfg()

    # ------------------------------------------------------------------ connection handlers
    async def _hold(self, kind: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        ip = peer[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        cfg = self.cfg
        src = self.group(ip)
        if (sum(self.active.values()) >= cfg.max_clients or self.active[src] >= cfg.max_per_ip
                or self.is_allowed(ip)):
            writer.close()
            return
        self.active[src] += 1
        self.total[kind] += 1
        start = time.monotonic()
        if self.on_trap is not None:
            try:
                self.on_trap(ip, kind, writer.get_extra_info("sockname")[1])
            except Exception:  # noqa: BLE001
                log.exception("tarpit callback failed")
        try:
            if kind == "http":
                writer.write(b"HTTP/1.1 200 OK\r\n")
            while True:
                if kind == "ssh":
                    # Lines must not start with "SSH-", or the client would treat them as the banner
                    line = secrets.token_hex(secrets.randbelow(12) + 4).encode() + b"\r\n"
                else:
                    line = b"X-" + secrets.token_hex(3).encode() + b": " + secrets.token_hex(8).encode() + b"\r\n"
                writer.write(line)
                await asyncio.wait_for(writer.drain(), timeout=60)
                await asyncio.sleep(cfg.delay)
        except (ConnectionError, asyncio.TimeoutError, OSError):
            pass
        finally:
            held = int(time.monotonic() - start)
            self.trapped_seconds[src] += held
            self.trapped_seconds["_total"] += held
            if len(self.trapped_seconds) > 10_000:  # the status list needs the top ten, not every source ever held
                total = self.trapped_seconds["_total"]
                self.trapped_seconds = Counter(dict(self.trapped_seconds.most_common(1001)))
                self.trapped_seconds["_total"] = total
            self.active[src] -= 1
            if self.active[src] <= 0:
                del self.active[src]
            writer.close()

    async def _start_servers(self) -> None:
        cfg = self.cfg
        for kind, port in (("ssh", cfg.ssh_port), ("http", cfg.http_port)):
            if not port:
                continue
            try:
                server = await asyncio.start_server(
                    lambda r, w, k=kind: self._hold(k, r, w), host=cfg.bind or None, port=port, limit=1024,  # type: ignore[misc]
                    reuse_address=True)
                self._servers.append(server)
                log.info("%s tarpit listening on %s:%d", kind, cfg.bind, port)
            except OSError as exc:
                self.errors.append(f"{kind} tarpit on port {port}: {exc}")
                log.error("cannot start %s tarpit on port %d: %s", kind, port, exc)
                continue
            if cfg.bind == "0.0.0.0":  # noqa: S104
                # "every address" has to include IPv6: banned IPv6 sources are redirected here too, and with
                # nobody listening they got a connection reset (an answer) where they should get the tarpit.
                # A host without IPv6 cannot open this one, which is fine.
                try:
                    self._servers.append(await asyncio.start_server(
                        lambda r, w, k=kind: self._hold(k, r, w), host="::", port=port, limit=1024,  # type: ignore[misc]
                        reuse_address=True))
                except OSError as exc:
                    log.debug("%s tarpit: no IPv6 listener on port %d (%s)", kind, port, exc)

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        def run() -> None:
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(self._start_servers())
            self.ready.set()
            self.loop.run_forever()

        self._thread = threading.Thread(target=run, daemon=True, name="pa-tarpit")
        self._thread.start()
        self.ready.wait(5)

    def stop(self) -> None:
        if self.loop is None:
            return

        async def shutdown() -> None:
            for s in self._servers:
                s.close()
            for task in [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]:
                task.cancel()

        fut = asyncio.run_coroutine_threadsafe(shutdown(), self.loop)
        try:
            fut.result(5)
        except Exception as exc:  # noqa: BLE001
            log.debug("tarpit shutdown: %s", exc)
        self.loop.call_soon_threadsafe(self.loop.stop)

    def status(self) -> Dict[str, object]:
        top = [{"ip": ip, "seconds": s} for ip, s in self.trapped_seconds.most_common(11) if ip != "_total"][:10]
        return {"enabled": self.cfg.enabled, "active": sum(self.active.values()), "connections": dict(self.total),
                "trapped_seconds_total": self.trapped_seconds["_total"], "top": top, "errors": self.errors}


def nft_redirect_lines(cfg: TarpitConfig) -> tuple:
    """(input-chain accept rules, nat chain) for redirecting banned sources into the tarpit."""
    redirects = [(p, cfg.ssh_port) for p in cfg.redirect_banned_ssh] + [(p, cfg.http_port) for p in cfg.redirect_banned_http]
    if not cfg.enabled or not redirects:
        return [], []
    targets = ", ".join(str(t) for t in sorted({t for _, t in redirects}))
    accept = [f'ip saddr @ban_v4 tcp dport {{ {targets} }} ct status dnat accept comment "pa-tarpit"',
              f'ip6 saddr @ban_v6 tcp dport {{ {targets} }} ct status dnat accept comment "pa-tarpit"']
    nat = ["", "\tchain tarpit_redirect {", "\t\ttype nat hook prerouting priority dstnat; policy accept;"]
    for src, dst in redirects:
        nat.append(f'\t\tip saddr @ban_v4 tcp dport {src} redirect to :{dst} comment "pa-tarpit"')
        nat.append(f'\t\tip6 saddr @ban_v6 tcp dport {src} redirect to :{dst} comment "pa-tarpit"')
    nat.append("\t}")
    return accept, nat
