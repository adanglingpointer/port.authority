"""The eBPF sensor: scoring, process selection, agent protocol (a fake agent stands in for pa-ebpf)."""
import json
import os
import sys
import time

import pytest

from port_authority.config import EbpfConfig, MemoryConfig, RuntimeConfig
from port_authority.sensors import ebpf as ebpf_mod
from port_authority.sensors.ebpf import (F_BLOCK_EXECMEM, F_BLOCK_INJECT, F_PROTECT, F_WATCH, EbpfSensor, dest_class,
                                         path_class)

from .test_memory import fake_proc

FAKE_AGENT = r'''#!{python}
import json, sys
log = open({log!r}, "a")
blocking = "--block" in sys.argv
print(json.dumps({{"type": "ready", "version": "test", "blocking": blocking, "hooks": {{"creds": "fentry"}}}}), flush=True)
for line in sys.stdin:
    cmd = json.loads(line)
    log.write(line); log.flush()
    if cmd.get("op") == "emit":
        print(json.dumps(cmd["event"]), flush=True)
'''


def sensor(tmp_path, root=None, clock=None, **cfg):
    hits = []
    rcfg = RuntimeConfig(service_processes=["nginx", "java"], service_users=[])
    s = EbpfSensor(lambda: EbpfConfig(enabled=True, learn_period="60s", **cfg), lambda: rcfg, lambda: MemoryConfig(),
                   lambda info, score, reason: hits.append((score, reason)), state_dir=str(tmp_path),
                   proc_root=str(root or tmp_path / "noproc"), clock=clock or (lambda: 1000.0))
    return s, hits


# ---------------------------------------------------------------- scoring
def test_shellcode_and_memfd(tmp_path):
    s, hits = sensor(tmp_path)
    s.handle({"type": "execmem", "pid": 0, "comm": "java", "exe": "/usr/bin/java", "kind": "anon",
              "caller_anon": True, "caller": "[anonymous] (rwxp)"})
    s.handle({"type": "execmem", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "kind": "memfd", "memfd": "memfd:x"})
    s.handle({"type": "execmem", "pid": 0, "comm": "runc", "exe": "/usr/bin/runc", "kind": "memfd",
              "memfd": "memfd:runc_cloned:/proc/self/exe"})
    assert [h[0] for h in hits] == [95, 90]
    assert "shellcode" in hits[0][1] and "java" in hits[0][1]  # works even inside a JIT runtime


def test_execmem_learning(tmp_path):
    now = [1000.0]
    s, hits = sensor(tmp_path, clock=lambda: now[0])
    ev = {"type": "execmem", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "kind": "anon"}
    s.handle(ev)                                    # learning: LuaJIT-style nginx is fine
    s.handle({**ev, "comm": "redis", "exe": "/usr/bin/redis-server"})
    now[0] += 61
    s.handle(ev)
    s.handle({**ev, "comm": "redis", "exe": "/usr/bin/redis-server"})
    s.handle({**ev, "comm": "mysqld", "exe": "/usr/sbin/mysqld"})
    s.handle({**ev, "comm": "java", "exe": "/usr/bin/java"})      # JIT: never flagged
    assert [r for _, r in hits] and all("mysqld" in r for _, r in hits) and len(hits) == 1
    s.save()
    s2, _ = sensor(tmp_path, clock=lambda: now[0])
    assert not s2.learning and "anon" in s2.baseline["nginx"]["execmem"]


def test_memaccess_creds_files_connects(tmp_path, monkeypatch):
    # /bin/su is setuid root on most distros, but not on Alpine (busybox): do not depend on the host
    monkeypatch.setattr("port_authority.sensors.ebpf.setuid_root", lambda exe, *_: exe.endswith("/su"))
    now = [1000.0]
    s, hits = sensor(tmp_path, clock=lambda: now[0])
    s.handle({"type": "memaccess", "pid": 101, "uid": 0, "comm": "gdb", "target": 201, "target_comm": "nginx"})
    s.handle({"type": "memaccess", "pid": 102, "uid": 33, "comm": "python3", "target": 202, "target_comm": "sshd"})
    s.handle({"type": "creds", "pid": 103, "comm": "x", "exe": "/tmp/.x/exp", "old_uid": 1000, "new_uid": 0})
    s.handle({"type": "creds", "pid": 104, "comm": "su", "exe": "/bin/su" if os.path.exists("/bin/su") else "/usr/bin/su",
              "old_uid": 1000, "new_uid": 0})                 # setuid program: ignored
    assert [h[0] for h in hits] == [45, 95, 95]
    hits.clear()
    s.handle({"type": "file", "pid": 0, "comm": "dovecot", "exe": "/usr/sbin/dovecot", "path": "/etc/shadow"})
    s.handle({"type": "connect", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "addr": "10.0.0.5", "port": 5432})
    now[0] += 61
    s.handle({"type": "file", "pid": 0, "comm": "dovecot", "exe": "/usr/sbin/dovecot", "path": "/etc/shadow"})
    s.handle({"type": "file", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "path": "/etc/shadow"})
    s.handle({"type": "file", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "path": "/etc/cron.d/x",
              "write": True})
    s.handle({"type": "file", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx",
              "path": "/home/bob/.ssh/authorized_keys", "write": True})
    s.handle({"type": "connect", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "addr": "10.0.0.7", "port": 5432})
    s.handle({"type": "connect", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "addr": "198.51.100.9",
              "port": 4444})
    s.handle({"type": "connect", "pid": 0, "comm": "nginx", "exe": "/usr/sbin/nginx", "addr": "127.0.0.1", "port": 9})
    assert [h[0] for h in hits] == [85, 90, 90, 70]
    assert "persistence" in hits[1][1] and "198.51.100.9:4444" in hits[3][1]


def test_setuid_program_judged_by_the_kernel_is_not_an_escalation(tmp_path):
    # Plesk's /opt/psa/admin/bin/filemng (a link to the setuid-root sbin/wrapper) seen from a container: the
    # path does not exist there and /proc/<pid>/exe of a setuid (non-dumpable) process cannot be read without
    # CAP_SYS_PTRACE, so only the agent's own look at the file in the kernel can tell
    s, hits = sensor(tmp_path)
    s.handle({"type": "creds", "pid": 8351, "comm": "filemng", "exe": "/opt/psa/admin/bin/filemng",
              "old_uid": 998, "new_uid": 998, "new_euid": 0, "setuid_exe": True})
    assert hits == []
    s.handle({"type": "creds", "pid": 8352, "comm": "exp", "exe": "/opt/psa/admin/bin/not-setuid",
              "old_uid": 998, "new_uid": 0, "new_euid": 0, "setuid_exe": False})
    assert [h[0] for h in hits] == [95] and "without running a setuid program" in hits[0][1]


def test_blocked_events(tmp_path):
    s, hits = sensor(tmp_path)
    s.handle({"type": "blocked_execmem", "pid": 0, "comm": "nginx", "caller_anon": True})
    s.handle({"type": "blocked_inject", "pid": 0, "comm": "python3", "target": 0, "target_comm": "nginx"})
    assert s.stats["blocked"] == 2 and all(r.startswith("BLOCKED") for _, r in hits)


def test_helpers():
    assert path_class("/home/alice/.ssh/id_rsa") == "/home/*/.ssh/id_rsa"
    assert path_class("/proc/1234/mem") == "/proc/*/mem"
    assert dest_class("203.0.113.77", 443) == "203.0.113.0/24:443" and dest_class("127.0.0.1", 80) is None
    assert dest_class("172.66.151.190", 0) is None  # getaddrinfo's address-selection probe: nothing is sent


def test_address_selection_probe_is_not_an_unusual_connection(tmp_path):
    now = [1000.0]
    s, hits = sensor(tmp_path, clock=lambda: now[0])
    s.handle({"type": "connect", "pid": 0, "comm": "smtpd", "exe": "/usr/libexec/postfix/smtpd", "addr": "10.0.0.5",
              "port": 25})
    now[0] += 61  # learning over
    s.handle({"type": "connect", "pid": 0, "comm": "smtpd", "exe": "/usr/libexec/postfix/smtpd",
              "addr": "172.66.151.190", "port": 0})
    assert hits == []
    s.handle({"type": "connect", "pid": 0, "comm": "smtpd", "exe": "/usr/libexec/postfix/smtpd",
              "addr": "172.66.151.190", "port": 4444})
    assert len(hits) == 1 and "unusual connection" in hits[0][1]


# ---------------------------------------------------------------- process selection
def test_desired_flags_and_blocking_policy(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    fake_proc(root, 10, "nginx", "/usr/sbin/nginx")
    fake_proc(root, 11, "java", "/usr/bin/java")
    fake_proc(root, 12, "sshd", "/usr/sbin/sshd", uid=0)
    fake_proc(root, 13, "bash", "/usr/bin/bash", uid=1000)
    now = [1000.0]
    s, _ = sensor(tmp_path, root=root, clock=lambda: now[0], block=True)
    assert s.desired() == {10: F_WATCH | F_PROTECT, 11: F_WATCH | F_PROTECT, 12: F_PROTECT}
    s.ready = {"blocking": True}
    s.learn_until = now[0] + 60
    assert s.desired()[10] == F_WATCH | F_PROTECT | F_BLOCK_INJECT  # no execmem blocking while learning
    now[0] += 61
    d = s.desired()
    assert d[10] & F_BLOCK_EXECMEM and not d[11] & F_BLOCK_EXECMEM  # never for a JIT runtime
    s.baseline["nginx"] = {"execmem": {"anon"}}
    assert not s.desired()[10] & F_BLOCK_EXECMEM                     # nginx needed it while learning



def test_auto_blocking_waits_for_the_lsm_learning_and_mode(tmp_path, monkeypatch):
    lsm = tmp_path / "lsm"
    lsm.write_text("lockdown,capability,yama\n")
    monkeypatch.setattr(ebpf_mod, "LSM_LIST", str(lsm))           # securityfs visible: the LSM really is missing
    root = tmp_path / "proc"
    root.mkdir()
    fake_proc(root, 10, "nginx", "/usr/sbin/nginx")
    now, mode = [1000.0], ["enforce"]
    rcfg = RuntimeConfig(service_processes=["nginx"], service_users=[])
    cfg = [EbpfConfig(learn_period="60s")]
    assert cfg[0].block == "auto"                                     # the default
    s = EbpfSensor(lambda: cfg[0], lambda: rcfg, lambda: MemoryConfig(), lambda *a: None, state_dir=str(tmp_path),
                   proc_root=str(root), clock=lambda: now[0], mode_getter=lambda: mode[0])
    s.kernel_release = "6.8.0-45-generic"
    s.ready = {"blocking": False, "bpf_lsm": False}
    s.learn_until = now[0] + 60
    assert s.block_state() == (False, "BPF LSM not loaded (add bpf to lsm= on the kernel command line)")
    s.ready = {"blocking": True, "bpf_lsm": True}
    assert not s.block_state()[0] and "learning" in s.block_state()[1]
    assert s.desired()[10] == F_WATCH | F_PROTECT                     # not even memory access while learning
    now[0] += 61
    mode[0] = "monitor"
    assert not s.block_state()[0] and "monitor mode" in s.block_state()[1]
    mode[0] = "selective"
    assert s.block_state()[0]
    assert s.desired()[10] == F_WATCH | F_PROTECT | F_BLOCK_INJECT | F_BLOCK_EXECMEM
    st = s.status()
    assert st["blocking"] and st["block_setting"] == "auto" and st["blocking_possible"]
    cfg[0] = EbpfConfig(learn_period="60s", block=False)              # the off switch, read live
    assert s.desired()[10] == F_WATCH | F_PROTECT and s.block_state() == (False, "off ([ebpf] block = false)")


def test_learning_starts_when_the_agent_first_runs(tmp_path, fake_agent):
    s, _ = sensor(tmp_path, binary=str(fake_agent[0]))
    assert s.learn_until is None
    assert s._spawn()
    try:
        assert s.learn_until == 1000.0 + 60
    finally:
        s.stop()


def test_block_setting_is_validated():
    from port_authority.config import ConfigError
    assert EbpfConfig(block=True).block is True and EbpfConfig(block=False).block is False
    with pytest.raises(ConfigError, match="true, false or"):
        EbpfConfig(block="yes")

# ---------------------------------------------------------------- agent protocol
@pytest.fixture
def fake_agent(tmp_path):
    log = tmp_path / "agent.log"
    path = tmp_path / "pa-ebpf"
    path.write_text(FAKE_AGENT.format(python=sys.executable, log=str(log)))
    path.chmod(0o755)
    return path, log


def test_agent_lifecycle(tmp_path, fake_agent):
    path, log = fake_agent
    root = tmp_path / "proc"
    root.mkdir()
    fake_proc(root, 10, "nginx", "/usr/sbin/nginx")
    s, hits = sensor(tmp_path, root=root, binary=str(path), sync_interval="1s")
    s.start()
    deadline = time.time() + 10
    while time.time() < deadline and "watch" not in (log.read_text() if log.exists() else ""):
        time.sleep(0.05)
    cmds = [json.loads(x) for x in log.read_text().splitlines()]
    assert cmds[0]["op"] == "prefixes" and "/etc/shadow" in cmds[0]["list"]
    assert cmds[1]["op"] == "debuggers" and "gdb" in cmds[1]["list"]
    assert {"op": "watch", "pid": 10, "flags": F_WATCH | F_PROTECT} in cmds
    assert s.skip_kernel_uid_events() and s.status()["running"]
    s.send({"op": "emit", "event": {"type": "execmem", "pid": 0, "comm": "nginx", "kind": "anon", "caller_anon": True}})
    while time.time() < deadline and not hits:
        time.sleep(0.05)
    assert hits and hits[0][0] == 95
    proc = s.proc
    s.stop()
    assert proc.wait(timeout=5) == 0  # agent exits when its stdin closes


def test_missing_agent_reports_error(tmp_path):
    s, _ = sensor(tmp_path, binary="/nonexistent/pa-ebpf")
    assert s._spawn() is False and "not found" in s.error


DENIED_AGENT = r'''#!{python}
import json
print(json.dumps({{"type": "fatal", "error": "create maps: map shield_cgroups: map create: operation not permitted "
                  "(MEMLOCK may be too low)"}}), flush=True)
'''


def test_agent_not_permitted_gives_up_quietly(tmp_path, caplog):
    """Live server, 23 Dec 2026: Docker on kernel 5.4 cannot load BPF maps; the agent was retried with an ERROR
    every few minutes forever."""
    agent = tmp_path / "pa-ebpf"
    agent.write_text(DENIED_AGENT.format(python=sys.executable))
    agent.chmod(0o755)
    s, _ = sensor(tmp_path, binary=str(agent))
    s._run()  # returns instead of looping
    assert "not permitted here" in s.error
    assert not [r for r in caplog.records if r.levelname == "ERROR"]


def test_ebpf_on_by_default_reports_a_missing_agent_as_idle():
    from port_authority.cli_advanced import render_ebpf
    assert EbpfConfig().enabled
    out = render_ebpf({"enabled": False, "idle": "pa-ebpf agent not installed"})
    assert "on but not running" in out and "not installed" in out


def test_status_says_whether_kernel_blocking_is_on_and_how_to_stop_it():
    from port_authority.cli_advanced import render_ebpf
    base = {"enabled": True, "running": True, "watched": 3, "protected": 4}
    on = render_ebpf({**base, "blocking": True, "block_state": 'on (block = "auto": BPF LSM loaded, learning done)'})
    assert "kernel blocking: ACTIVE" in on and "block = false" in on
    off = render_ebpf({**base, "blocking": False, "block_state": "monitor mode: reporting only"})
    assert "not active, monitor mode" in off and "turn off" not in off



def test_auto_blocking_says_why_on_an_old_kernel_or_without_the_agent(tmp_path):
    from port_authority.sensors.ebpf import kernel_too_old
    # the agent's ring buffer needs 5.8: below that it cannot load at all (found on a 5.4 server)
    assert kernel_too_old("5.4.0-216-generic") == "the eBPF agent needs Linux 5.8 or newer (kernel 5.4.0-216-generic)"
    assert kernel_too_old("5.7.19") and kernel_too_old("5.8.0") is None and kernel_too_old("6.1.0") is None
    s, _ = sensor(tmp_path)
    s.kernel_release = "5.4.0-216-generic"
    assert s.block_state()[1].startswith("the eBPF agent needs Linux 5.8")
    s.kernel_release = "6.8.0"
    s.error = "pa-ebpf could not start: operation not permitted"
    assert s.block_state() == (False, "agent not running: pa-ebpf could not start: operation not permitted")


def test_unreadable_lsm_list_points_at_the_container_mount(tmp_path, monkeypatch):
    # in Docker without /sys/kernel/security mounted the agent cannot see the host's BPF LSM: say how to fix
    # that instead of telling the admin to change a kernel command line that is already right
    monkeypatch.setattr(ebpf_mod, "LSM_LIST", str(tmp_path / "missing" / "lsm"))
    s, _ = sensor(tmp_path)
    s.kernel_release = "5.15.0-139-generic"
    s.ready = {"blocking": False, "bpf_lsm": False}
    blocking, why = s.block_state()
    assert not blocking and "mount /sys/kernel/security" in why and "lsm=" not in why
