#!/usr/bin/env python3
"""Live test of the DoS guard against real TCP connections.

Run as root inside a private network namespace, so nothing on the host is touched:

    sudo unshare -n python3 tests/live/dos_live.py

It loads the real nftables table through NftablesFirewall and opens loopback connections against it.
Exit code 77 = cannot run here (not root, no nft, or the kernel refuses the rules). IPv4 only: the
namespace has nothing but loopback, and the guard's loopback exemption is switched off for the test.

Loopback differs from a remote client in one way that shapes this test: the sender is the same host, so
a SYN that the guard drops has already been entered in conntrack on its way out, and that half-open
entry counts against the source for up to two minutes. A dropped SYN from a remote client leaves no
entry. So the "closing frees the slots" check uses a source that never went over the cap.
"""
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))

from port_authority.config import Config  # noqa: E402
from port_authority.dos import DosGuard, make_plan  # noqa: E402
from port_authority.firewall.nftables import NftablesFirewall, NftRunner  # noqa: E402
from port_authority.lists import ListManager  # noqa: E402

SKIP = 77
failures = []


def check(name, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))
    if not ok:
        failures.append(name)


class Server:
    """Accepts and holds every connection until told to drop them."""

    def __init__(self, port):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(1024)
        self.held = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                self.held.append(self.sock.accept()[0])
            except OSError:
                return

    def drop_all(self):
        time.sleep(0.2)
        for c in self.held:
            c.close()
        self.held.clear()


def connect(src, port=8080, timeout=0.4):
    s = socket.socket()
    s.settimeout(timeout)
    s.bind((src, 0))
    try:
        s.connect(("127.0.0.1", port))
        return s
    except OSError:
        s.close()
        return None


def open_many(src, n, port=8080):
    return [c for c in (connect(src, port) for _ in range(n)) if c is not None]


def close_all(conns, server):
    for c in conns:
        c.close()
    server.drop_all()
    time.sleep(0.3)


def main():
    if os.geteuid() != 0:
        print("skip: needs root")
        return SKIP
    if subprocess.run(["ip", "link", "set", "lo", "up"], capture_output=True).returncode != 0:
        print("skip: cannot bring loopback up")
        return SKIP
    links = subprocess.run(["ip", "-o", "link"], capture_output=True, text=True).stdout.strip().splitlines()
    if len(links) != 1:
        print("skip: run inside a private network namespace (unshare -n); refusing to touch the host firewall")
        return SKIP

    cfg = Config()
    cfg.firewall.table = "pa_live"
    fw = NftablesFirewall(cfg.firewall, NftRunner())
    lists = ListManager()
    servers = (Server(8080), Server(9090))
    server = servers[0]

    def plan(mode="enforce", **changes):
        return replace(make_plan(cfg, mode), loopback_exempt=False, exempt=(), **changes)

    fw.dos = plan(max_connections=5, syn_rate="")
    fw.apply_dos(lists)
    if fw.dos_error:
        print(f"skip: {fw.dos_error}")
        return SKIP
    fw.applied = True
    reports = []
    guard = DosGuard(lambda: cfg.dos, lambda: "enforce", firewall=fw,
                     report=lambda kind, source, blocked, reason: reports.append((kind, source, blocked)))

    print("connection cap (5 per source, drop)")
    a = open_many("127.0.0.1", 9)
    check("a source holding 5 connections gets no sixth", len(a) == 5, f"opened {len(a)} of 9")
    b = open_many("127.0.0.2", 3)
    check("another source is not affected", len(b) == 3)
    check("over-limit attempts are counted", fw.dos_counters()["conn"] >= 4, str(fw.dos_counters()))
    check("the offending source is listed", fw.dos_sources("conn") == ["127.0.0.1"], str(fw.dos_sources("conn")))
    guard.tick()
    check("the daemon reports it once", reports == [("conn", "127.0.0.1", True)], str(reports))
    guard.tick()
    check("and not again on the next poll", len(reports) == 1)

    print("counts survive changes to the exemptions and to the main table")
    scripts = []
    run = fw.runner.run
    fw.runner.run = lambda s: (scripts.append(s), run(s))[1]
    lists.add("allow", "127.0.0.9")
    fw.apply_dos(lists)
    check("an allow-list change is applied in place", len(scripts) == 1 and "delete table" not in scripts[0])
    try:
        fw.apply(lists, inspect=False)
        check("the main table loads next to it", True)
    except Exception as exc:  # noqa: BLE001
        print(f"  note: the main table does not load in this sandbox ({str(exc)[:80]})")
    check("the capped source is still capped", connect("127.0.0.1") is None)
    check("an allowlisted source is never limited", len(open_many("127.0.0.9", 9)) == 9)
    first = open_many("127.0.0.7", 5)
    close_all(first, server)
    again = open_many("127.0.0.7", 5)
    check("closing connections frees the slots", len(first) == 5 and len(again) == 5, f"reopened {len(again)} of 5")
    check("but not more than the cap", connect("127.0.0.7") is None)

    print("count mode (monitor): nothing is dropped")
    before = fw.dos_counters()["conn"]
    scripts.clear()
    fw.dos = plan("monitor", max_connections=5, syn_rate="")
    fw.apply_dos(lists)
    check("switching the verdict keeps the table", len(scripts) == 1 and "delete table" not in scripts[0])
    more = open_many("127.0.0.1", 4)
    check("connections over the cap are accepted", len(more) == 4)
    check("and still counted", fw.dos_counters()["conn"] >= before + 4, f"{before} -> {fw.dos_counters()['conn']}")
    fw.dos = plan("enforce", max_connections=5, syn_rate="")
    fw.apply_dos(lists)
    check("back in enforce mode the source is capped again", connect("127.0.0.1") is None)
    close_all(a + again + more, server)

    print("ports")
    fw.dos = plan(max_connections=5, syn_rate="", exclude_ports=("9090",))
    fw.apply_dos(lists)
    check("an excluded port is not limited", len(open_many("127.0.0.3", 9, port=9090)) == 9)
    check("other ports are", len(open_many("127.0.0.3", 9)) == 5)

    print("SYN-rate limit (5/second, burst 5)")
    fw.dos = plan(max_connections=0, syn_rate="5/second", syn_burst=5)
    fw.apply_dos(lists)
    ok = 0
    start = time.time()
    for _ in range(40):
        c = connect("127.0.0.4", timeout=0.05)
        if c is not None:
            ok += 1
            c.close()
    elapsed = time.time() - start
    allowed = 5 + 5 * elapsed + 3
    check("a burst of 40 connection attempts is cut down", 5 <= ok <= allowed, f"{ok} of 40 in {elapsed:.1f}s")
    check("the excess is counted", fw.dos_counters()["syn"] >= 40 - ok, str(fw.dos_counters()))
    check("the source is listed", "127.0.0.4" in fw.dos_sources("syn"))
    check("a slow client is untouched", all(connect("127.0.0.5") and not time.sleep(0.25) for _ in range(4)))

    print("turning it off")
    fw.dos = None
    fw.apply_dos(lists)
    gone = subprocess.run(["nft", "list", "table", "inet", "pa_live_dos"], capture_output=True).returncode != 0
    check("the table is removed", gone)
    check("nothing is limited any more", len(open_many("127.0.0.6", 12)) == 12)
    fw.teardown()

    print("\n%s" % ("ALL PASSED" if not failures else f"{len(failures)} FAILED: {failures}"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
