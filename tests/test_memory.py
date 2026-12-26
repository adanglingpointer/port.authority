"""In-memory attack detection: kernel process events (uid/ptrace/comm) and memory-map scanning."""
import os
import struct

import pytest

from port_authority.config import MemoryConfig, RuntimeConfig
from port_authority.sensors.memwatch import MemoryWatcher, classify_mapping, parse_maps
from port_authority.sensors.runtime import RuntimeMonitor, parse_events

LIBC = "7f0000000000-7f0000100000 r-xp 00000000 08:01 1234 /usr/lib/x86_64-linux-gnu/libc.so.6"


def fake_proc(root, pid, comm, exe, uid=33, maps=(), environ=b"PATH=/usr/bin", ppid=1, flags=0, fds=()):
    d = root / str(pid)
    (d / "fd").mkdir(parents=True)
    (d / "status").write_text(f"Name:\t{comm}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (d / "cmdline").write_bytes(exe.encode() + b"\0" if exe else b"")
    (d / "maps").write_text("\n".join([LIBC, *maps]) + "\n")
    (d / "environ").write_bytes(environ)
    (d / "stat").write_text(f"{pid} ({comm}) S {ppid} 1 1 0 -1 {flags} 0 0")
    if exe:
        os.symlink(exe, d / "exe")
    for i, target in enumerate(fds):
        os.symlink(target, d / "fd" / str(i + 3))
    return d


# ---------------------------------------------------------------- classification
@pytest.mark.parametrize("perms,path,expected", [
    ("r-xp", "/usr/lib/libssl.so.3", None),
    ("r--p", "/memfd:x (deleted)", None),                       # not executable
    ("r-xp", "/memfd:payload (deleted)", "memfd"),
    ("r-xp", "/tmp/.x/libevil.so", "untrusted_lib"),
    ("r-xp", "/dev/shm/libevil.so (deleted)", "deleted"),
    ("rwxp", "", "rwx"),
    ("r-xp", "", "anon_exec"),
    ("rwxs", "/dev/zero (deleted)", "rwx"),                    # anonymous shared memory
    ("r-xp", "/dev/shm/ffiAbC123 (deleted)", "rwx"),           # libffi trampolines: learned, not instant
    ("r-xp", "[vdso]", None),
])
def test_classify_mapping(perms, path, expected):
    assert classify_mapping(perms, path) == expected


def test_upgraded_system_library_is_restart_needed_not_attack():
    assert classify_mapping("r-xp", "/usr/lib/libssl.so.3 (deleted)", lambda p: True) == "stale"
    assert classify_mapping("r-xp", "/usr/lib/libssl.so.3 (deleted)", lambda p: False) == "deleted"
    assert parse_maps(LIBC)[0][2].endswith("libc.so.6")


def watcher(root, clock, **mem):
    hits = []
    rcfg = RuntimeConfig(service_processes=["nginx", "java"], service_users=[])
    w = MemoryWatcher(lambda: MemoryConfig(enabled=True, learn_period="60s", **mem), lambda: rcfg,
                      lambda info, s, r: hits.append((s, r)), proc_root=str(root),
                      preload_path=str(root / "ld.so.preload"), clock=lambda: clock[0])
    return w, hits



@pytest.fixture
def own_pid_outside_fake_proc(monkeypatch):
    """The code skips its own pid. The fake /proc trees use small pids (100, 200 ...), which the test process
    itself can have in a fresh container, so it must not look like one of them."""
    monkeypatch.setattr(os, "getpid", lambda: 4_000_000)

@pytest.mark.usefixtures("own_pid_outside_fake_proc")
def test_scanner_findings(tmp_path):
    root = tmp_path / "proc"
    (root / "net").mkdir(parents=True)
    (root / "net" / "tcp").write_text("  sl local rem st tx rx tr tm retr uid to inode\n"
                                      "   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 "
                                      "00000000 0 0 1001\n"
                                      "   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 "
                                      "00000000 0 0 1002\n")
    (root / "net" / "tcp6").write_text("header\n")
    fake_proc(root, 100, "nginx", "/usr/sbin/nginx", fds=["socket:[1001]"])
    fake_proc(root, 200, "java", "/usr/bin/java", maps=["7f1-7f2 rwxp 0 0 0 "])          # JIT: fine
    fake_proc(root, 300, "bash", "/usr/bin/bash", uid=1000, maps=["7f1-7f2 rwxp 0 0 0 "])  # not a service
    clock = [1000.0]
    w, hits = watcher(root, clock)
    w.scan()
    assert hits == [] and w.learning
    clock[0] += 61
    # the attack: shellcode, a reflective loader, an injected library, preload, bind shell
    (root / "100" / "maps").write_text("\n".join([
        LIBC, "7f1-7f2 rwxp 00000000 00:00 0 ", "7f3-7f4 r-xp 00000000 00:01 9 /memfd:pl (deleted)",
        "7f5-7f6 r-xp 00000000 08:01 7 /tmp/.cache/libx.so"]) + "\n")
    (root / "100" / "environ").write_bytes(b"PATH=/bin\0LD_PRELOAD=/dev/shm/hook.so\0SECRET=topsecret")
    os.symlink("socket:[1002]", root / "100" / "fd" / "9")
    (root / "ld.so.preload").write_text("/lib/x86_64-linux-gnu/libjemalloc.so.2\n/tmp/.r/rk.so\n")
    w.scan()
    text = "\n".join(r for _, r in hits)
    assert "writable and executable memory" in text and "/memfd:pl" in text and "/tmp/.cache/libx.so" in text
    assert "LD_PRELOAD=/dev/shm/hook.so" in text and "topsecret" not in text
    assert "listening on port 8080" in text and "port 80," not in text
    assert "ld.so.preload changed" in text and all("java" not in r and "bash" not in r for _, r in hits)
    n = len(hits)
    w.scan()
    assert len(hits) == n  # each finding is reported once


@pytest.mark.usefixtures("own_pid_outside_fake_proc")
def test_baseline_persists_and_relearn(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    fake_proc(root, 100, "nginx", "/usr/sbin/nginx", maps=["7f1-7f2 r-xp 0 00:00 0 "])  # nginx + LuaJIT
    clock = [1000.0]
    hits = []
    rcfg = RuntimeConfig(service_processes=["nginx"], service_users=[])
    make = lambda: MemoryWatcher(lambda: MemoryConfig(enabled=True, learn_period="60s"), lambda: rcfg,  # noqa: E731
                                 lambda i, s, r: hits.append(r), state_dir=str(tmp_path), proc_root=str(root),
                                 preload_path=str(root / "none"), clock=lambda: clock[0])
    w = make()
    w.scan()
    clock[0] += 61
    w2 = make()           # restarted daemon keeps the learned layout
    w2.scan()
    assert hits == [] and w2.baseline == {"nginx": {"anon_exec"}}
    assert w2.relearn()["learning"] and w2.baseline == {}
    assert oct(os.stat(tmp_path / "memwatch_baseline.json").st_mode & 0o777) == "0o600"


@pytest.mark.usefixtures("own_pid_outside_fake_proc")
def test_allowed_memfd_and_restart_needed(tmp_path, monkeypatch):
    # the upgraded library must still exist on disk; its path differs between distros (Alpine has no x86_64-linux-gnu)
    real_exists = os.path.exists
    monkeypatch.setattr(os.path, "exists", lambda p: p.endswith("/libssl.so.3") or real_exists(p))
    root = tmp_path / "proc"
    root.mkdir()
    fake_proc(root, 100, "nginx", "/usr/sbin/nginx", maps=[
        "7f3-7f4 r-xp 0 00:01 9 /memfd:doublemapper (deleted)",
        "7f5-7f6 r-xp 0 08:01 7 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"])
    w, hits = watcher(root, [1000.0])
    w.scan()
    assert hits == [] and "libssl.so.3" in w.status()["restart_needed"]["nginx[100]"][0]


# ---------------------------------------------------------------- kernel process events
def nlmsg(what, payload):
    ev = struct.pack("=IIQ", what, 0, 1) + payload
    cn = struct.pack("=IIIIHH", 1, 1, 0, 0, len(ev), 0) + ev
    msg = struct.pack("=IHHII", 16 + len(cn), 3, 0, 0, 0) + cn
    return msg + b"\0" * ((4 - len(msg) % 4) % 4)


def test_parse_uid_ptrace_comm_events():
    data = (nlmsg(0x4, struct.pack("=IIII", 7, 7, 33, 0)) + nlmsg(0x100, struct.pack("=IIII", 7, 7, 9, 9))
            + nlmsg(0x200, struct.pack("=II16s", 7, 7, b"kworker/0:1")))
    assert list(parse_events(data)) == [("uid", (7, 7, 33, 0)), ("ptrace", (7, 7, 9, 9)),
                                        ("comm", (7, 7, "kworker/0:1"))]


@pytest.fixture
def mon(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    hits = []
    m = RuntimeMonitor(RuntimeConfig(service_processes=["nginx"], service_users=[]),
                       lambda c, p, s, r: hits.append((s, r)), proc_root=str(root))
    return m, root, hits


def test_privilege_escalation_without_exec(mon):
    m, root, hits = mon
    fake_proc(root, 50, "nginx", "/usr/sbin/nginx", uid=33)
    m.on_uid(50, 33, 33)          # dropping privileges: fine
    m.on_uid(50, 0, 0)            # ruid 0 (a root daemon toggling euid): fine
    assert hits == []
    m.on_uid(50, 33, 0)           # a www-data process became root in memory
    assert hits[0][0] == 95 and "privilege escalation without exec" in hits[0][1]


def test_setuid_binary_regaining_root_is_ignored(mon, tmp_path):
    m, root, hits = mon
    fake_proc(root, 60, "sudo", "/usr/bin/sudo", uid=1000)
    m._setuid_root = lambda exe, pid=None: exe == "/usr/bin/sudo"
    m.on_uid(60, 1000, 0)
    assert hits == []


def test_setuid_check_follows_proc_exe(mon, tmp_path):
    """From a container (pid: host) the program's path may not exist there; /proc/<pid>/exe still reaches it."""
    m, root, hits = mon
    calls = []
    real_stat = os.stat

    def fake_stat(path, *a, **k):
        calls.append(str(path))
        if str(path) == f"{root}/70/exe":
            return os.stat_result((0o104755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_stat(path, *a, **k)

    fake_proc(root, 70, "filemng", "/opt/psa/admin/bin/filemng", uid=998)
    import port_authority.sensors.runtime as rt
    orig = rt.os.stat
    rt.os.stat = fake_stat
    try:
        m.on_uid(70, 998, 0)
    finally:
        rt.os.stat = orig
    assert hits == [] and calls[0] == f"{root}/70/exe"


def test_uid_change_of_vanished_process_is_low(mon):
    m, root, hits = mon
    m.on_uid(80, 998, 0)          # gone before /proc could be read: nothing to check
    assert hits and hits[0][0] <= 40 and "already exited" in hits[0][1]


def test_ptrace_injection(mon):
    m, root, hits = mon
    fake_proc(root, 10, "nginx", "/usr/sbin/nginx")
    fake_proc(root, 11, "python3", "/usr/bin/python3", uid=0)
    fake_proc(root, 12, "gdb", "/usr/bin/gdb", uid=0)
    fake_proc(root, 13, "bash", "/usr/bin/bash", uid=1000)
    m.on_ptrace(13, 12)            # gdb on an ordinary process: nothing
    m.on_ptrace(10, 0)             # detach: nothing
    assert hits == []
    m.on_ptrace(10, 12)            # admin debugging nginx: logged low
    m.on_ptrace(10, 11)            # unknown tool injecting into nginx
    assert [h[0] for h in hits] == [45, 90] and "attached to nginx[10]" in hits[1][1]


def test_masquerading(mon):
    m, root, hits = mon
    fake_proc(root, 20, "kworker/1:2", "", flags=0x00200000)          # a real kernel thread
    fake_proc(root, 21, "kworker/0:2", "/tmp/.x/miner")              # malware posing as one
    fake_proc(root, 22, "sshd", "/usr/sbin/sshd")                    # sshd naming its children
    fake_proc(root, 23, "sshd", "/dev/shm/.s/backdoor")              # backdoor posing as sshd
    fake_proc(root, 24, "worker-1", "/usr/bin/python3")
    for pid, name in ((20, "kworker/1:2"), (21, "kworker/0:2"), (22, "sshd"), (23, "sshd"), (24, "worker-1")):
        m.on_comm(pid, pid, name)
    assert len(hits) == 2 and "kernel thread" in hits[0][1] and "/dev/shm/.s/backdoor" in hits[1][1]


def test_runc_memfd_exec_allowed(mon):
    from port_authority.sensors.runtime import ProcInfo
    m, _, _ = mon
    assert m.classify(ProcInfo(pid=5, exe="/memfd:runc_cloned:/proc/self/exe (deleted)"), None) is None
    assert m.classify(ProcInfo(pid=6, exe="/memfd:x (deleted)"), None)[0] == 90


def test_memory_findings_are_post_exploitation_and_link_to_the_exploit():
    from port_authority.config import CorrelationConfig
    from port_authority.correlate import Correlator
    from port_authority.lists import ListManager
    lists = ListManager()
    c = Correlator(CorrelationConfig(), None, lists, mode_getter=lambda: "enforce")
    c.on_event({"ts": 1000, "src_ip": "198.51.100.77", "score": 98, "sensor": "weblog", "direction": "in",
                "reasons": ["rule PA-5001 Log4Shell JNDI lookup (98)"], "dst_port": 443})
    inc = c.on_event({"ts": 1030, "src_ip": "local", "score": 90, "sensor": "memory", "direction": "local",
                      "process": "java[42]", "reasons": ["fileless code: java[42] has executable memory mapped from "
                                                         "an in-memory file"]})
    assert inc["key"] == "198.51.100.77" and inc["severity"] == "critical" and lists.is_banned("198.51.100.77")


def test_setuid_exec_uid_change_is_not_an_escalation(mon):
    """execve of a setuid-root program reports the euid change just before the exec event (Plesk's wrapper)."""
    m, root, hits = mon
    fake_proc(root, 90, "wrapper", "/opt/psa/admin/sbin/wrapper", uid=998)
    m.uid_event(90, 998, 0, now=100.0)
    m.exec_event(90)
    m.flush_uid(now=101.0)
    assert not any("privilege escalation" in r for _, r in hits) and m.stats["setuid_execs"] == 1


def test_uid_change_without_exec_is_still_flagged(mon):
    m, root, hits = mon
    fake_proc(root, 91, "php-fpm", "/usr/sbin/php-fpm", uid=33)
    m.uid_event(91, 33, 0, now=100.0)
    m.flush_uid(now=100.1)
    assert hits == []                 # still inside the window
    m.flush_uid(now=101.0)
    assert hits and "privilege escalation without exec" in hits[0][1] and "php-fpm" in hits[0][1]


def test_uid_change_then_exit_is_judged_with_the_snapshot(mon):
    m, root, hits = mon
    d = fake_proc(root, 92, "php-fpm", "/usr/sbin/php-fpm", uid=33)
    m.uid_event(92, 33, 0, now=100.0)
    import shutil
    shutil.rmtree(d)                  # gone by the time it is judged
    m.exit_event(92)
    assert hits and hits[0][0] >= 85 and "/usr/sbin/php-fpm" in hits[0][1]


def test_root_process_moving_its_real_uid_is_not_an_escalation(mon):
    # Plesk's spam training runs `su - popuser -c sa-learn ...` as root. su's PAM session (pam_keyinit) does
    # setreuid(popuser, -1) while staying euid 0, and /proc/<pid>/exe can't be read from the container then.
    m, root, hits = mon
    d = fake_proc(root, 93, "su", "", uid=0)
    (d / "cmdline").write_bytes(b"su\0-\0popuser\0-c\0/usr/bin/sa-learn --sync\0")
    m.on_exec(93)
    hits.clear()
    (d / "status").write_text("Name:\tsu\nPPid:\t1\nUid:\t30\t0\t0\t0\n")
    m.uid_event(93, 30, 0, now=100.0)
    m.flush_uid(now=101.0)
    assert not any("privilege escalation" in r for _, r in hits) and m.stats["root_ruid_moves"] == 1


def test_dropped_root_then_regained_is_still_flagged(mon):
    m, root, hits = mon
    d = fake_proc(root, 94, "su", "", uid=0)
    (d / "cmdline").write_bytes(b"su\0-\0popuser\0")
    m.on_exec(94)
    hits.clear()
    m.on_uid(94, 30, 30)              # fully became popuser
    m.uid_event(94, 30, 0, now=100.0)  # and then root again, with no exec
    m.flush_uid(now=101.0)
    assert hits and "privilege escalation without exec" in hits[0][1]
