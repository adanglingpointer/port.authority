"""Setup scan of this machine (baseline) and the daily check for what is new."""
import json
import os

from port_authority import inventory
from port_authority.inventory import Inventory, diff, scan

from .test_daemon import call
from .test_daemon import daemon  # noqa: F401 - pytest fixture


def put(root, path, text="x\n"):
    full = os.path.join(str(root), path.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as fh:
        fh.write(text)


def fake_proc(tmp_path, procs, tcp=""):
    proc = tmp_path / "proc"
    for pid, (name, uid, ppid, exe, sockets) in procs.items():
        put(proc, f"{pid}/status", f"Name:\t{name}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        os.makedirs(proc / str(pid) / "fd", exist_ok=True)
        if exe:
            os.symlink(exe, proc / str(pid) / "exe")
        for n, inode in enumerate(sockets):
            os.symlink(f"socket:[{inode}]", proc / str(pid) / "fd" / str(n + 3))
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    put(proc, "net/tcp", header + tcp)
    for name in ("tcp6", "udp", "udp6"):
        put(proc, f"net/{name}", header)
    return str(proc)


LISTEN_22 = "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n"
LISTEN_4444 = "   1: 0100007F:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1\n"
CONNECTED = "   2: 0100007F:9C40 0100007F:0016 01 00000000:00000000 00:00000000 00000000     0        0 333 1\n"


def machine(tmp_path):
    root = tmp_path / "root"
    put(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n"
                             "www-data:x:33:33::/var/www:/bin/false\n")
    put(root, "/etc/systemd/system/multi-user.target.wants/ssh.service")
    put(root, "/etc/crontab", "SHELL=/bin/sh\n# comment\n17 * * * * root cd / && run-parts /etc/cron.hourly\n")
    put(root, "/var/lib/dpkg/status", "Package: openssh-server\nStatus: install ok installed\n\n"
                                      "Package: gone\nStatus: deinstall ok config-files\n")
    put(root, "/var/lib/dpkg/info/openssh-server.list", "/usr/sbin/sshd\n/bin/bash\n")
    return root


def test_scan_records_programs_ports_services_accounts_packages(tmp_path):
    root = machine(tmp_path)
    proc = fake_proc(tmp_path, {1: ("systemd", 0, 0, "/usr/lib/systemd/systemd", []),
                                 50: ("sshd", 0, 1, "/usr/sbin/sshd", [111]),
                                 51: ("sshd", 0, 1, "/usr/sbin/sshd", []),
                                 2: ("kthreadd", 0, 0, None, [])}, tcp=LISTEN_22 + CONNECTED)
    inv = scan(proc, str(root))
    assert inv["programs"] == ["/usr/lib/systemd/systemd", "/usr/sbin/sshd"]  # kernel threads left out
    sshd = next(p for p in inv["processes"] if p["exe"] == "/usr/sbin/sshd")
    assert sshd["count"] == 2 and sshd["parent"] == "/usr/lib/systemd/systemd"
    assert inv["listening"] == [{"proto": "tcp", "port": 22, "program": "/usr/sbin/sshd", "addresses": ["0.0.0.0"]}]
    assert inv["services"] == ["ssh.service"]
    assert inv["accounts"] == ["root (/bin/bash)"]
    assert len(inv["cron"]) == 1 and "run-parts" in inv["cron"][0]
    assert inv["packages"] == {"manager": "dpkg", "names": ["openssh-server"]}
    assert "2 programs running" in inventory.summary(inv)


def test_diff_flags_only_what_is_new(tmp_path):
    root = machine(tmp_path)
    base = scan(fake_proc(tmp_path / "a", {50: ("sshd", 0, 1, "/usr/sbin/sshd", [111])}, LISTEN_22), str(root))
    assert diff(base, base, str(root)) == {}
    put(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/:/bin/sh\n")
    put(root, "/etc/systemd/system/multi-user.target.wants/miner.service")
    now = scan(fake_proc(tmp_path / "b", {50: ("sshd", 0, 1, "/usr/sbin/sshd", [111]),
                                          60: ("x", 0, 50, "/tmp/.x/x", [222]),
                                          61: ("bash", 0, 50, "/bin/bash", [])}, LISTEN_22 + LISTEN_4444), str(root))
    d = diff(base, now, str(root))
    assert d["listening"] == ["tcp/4444 on 127.0.0.1 by /tmp/.x/x"]
    assert d["services"] == ["miner.service"]
    assert d["accounts"] == ["backdoor (/bin/sh)"]
    assert d["root_programs"] == ["/tmp/.x/x (no package installed it)"]  # /bin/bash: openssh-server's list
    gone = scan(fake_proc(tmp_path / "c", {}, ""), str(root))
    assert "listening" not in diff(base, gone, str(root))  # stopping is not news


def test_check_alerts_once_and_accept_resets(tmp_path):
    states = [{"programs": [], "processes": [], "listening": [], "services": ["a.service"], "cron": [],
               "accounts": [], "packages": {"manager": None, "names": []}, "taken_at": 1.0}]
    alerts = []
    inv = Inventory(str(tmp_path / "state"), publish=lambda t, a: alerts.append(a), scanner=lambda: dict(states[-1]))
    assert inv.check() == {} and inv.baseline()["services"] == ["a.service"]  # no baseline yet: this is it
    states.append({**states[0], "services": ["a.service", "b.service"], "taken_at": 2.0})
    assert inv.check() == {"services": ["b.service"]}
    assert alerts[0]["kind"] == "inventory" and "1 new enabled services" in alerts[0]["title"]
    assert "inventory accept" in alerts[0]["body"]
    assert inv.check() == {} and len(alerts) == 1  # reported once, then known
    assert inv.baseline()["taken_at"] == 1.0 and inv.status()["baseline_at"] == 1.0
    assert json.loads((tmp_path / "state" / "inventory.json").read_text())["updated_at"] == 2.0
    inv.take_baseline()
    assert inv.status()["baseline_at"] == 2.0


def test_daemon_commands_and_viewer_access(daemon):  # noqa: F811
    res = call(daemon, 1000, "inventory.accept")
    assert res["ok"] and "programs running" in res["result"]["summary"]
    assert call(daemon, 1001, "inventory.status")["result"]["baseline_at"]
    assert not call(daemon, 1001, "inventory.accept")["ok"]  # viewers cannot
    assert "changes" in call(daemon, 1000, "inventory.check")["result"]
