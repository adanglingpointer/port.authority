#!/usr/bin/env python3
"""Live test of the attack-class shields on a real kernel (run as root):  sudo python3 shields_live_test.py ./pa-ebpf

No exploit is run. Each check performs the single, harmless operation a shield refuses (for example
"replace a classic reuseport program") and asserts it is refused in block mode, allowed in count mode,
allowed for exempt users/cgroups, and that everything next to it keeps working.

Exit codes: 0 = all passed, 1 = a check failed, 77 = skipped (shield programs not attachable here).
"""
import ctypes
import errno
import json
import os
import queue
import socket
import struct
import subprocess
import sys
import threading
import time

AGENT = sys.argv[1] if len(sys.argv) > 1 else "./pa-ebpf"
NOBODY = 65534
failures = []


def check(name, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def err_of(fn):
    try:
        fn()
        return "accepted"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))


def tcp_pair():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    c = socket.socket()
    c.connect(srv.getsockname())
    return c, srv


def ulp(name):
    c, srv = tcp_pair()
    try:
        return err_of(lambda: c.setsockopt(socket.IPPROTO_TCP, 31, name))
    finally:
        c.close()
        srv.close()


def tls_rx():
    c, srv = tcp_pair()
    try:
        return err_of(lambda: c.setsockopt(282, 2, b"\0" * 40)), err_of(lambda: c.setsockopt(282, 1, b"\0" * 40))
    finally:
        c.close()
        srv.close()


def fnv1a(name):
    h = 2166136261
    for b in name.encode():
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


SETUID_ENV = ["OUTPUT_CHARSET", "GCONV_PATH", "GLIBC_TUNABLES", "LD_AUDIT", "LD_PRELOAD"]


def addrform():
    """setsockopt(IPPROTO_IPV6, IPV6_ADDRFORM, AF_INET). The hook runs before the protocol code, so where the
    host has no IPv6 an IPv4 socket shows the shield too (the kernel itself answers ENOPROTOOPT there)."""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        fam = "ipv6"
    except OSError:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        fam = "ipv4"
    with s:
        return fam, err_of(lambda: s.setsockopt(41, 1, 2))


def addrform_other():
    """IPV6_V6ONLY (26), a common IPv6 option, must keep working."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            return err_of(lambda: s.setsockopt(41, 26, 1))
    except OSError:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            return err_of(lambda: s.setsockopt(41, 26, 1))


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def role_connect_after_listen():
    """listen() + shutdown() + connect(): the first sequence of CVE-2026-143204."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        s.shutdown(socket.SHUT_RDWR)
        return err_of(lambda: s.connect(("127.0.0.1", closed_port())))


def role_listen_after_connect():
    """connect() + listen() on one socket: the second sequence. A killed child returns nothing."""
    with socket.socket() as s:
        first = err_of(lambda: s.connect(("127.0.0.1", closed_port())))
        return [first, err_of(lambda: s.listen(1))]


def role_same_role():
    """Staying in one role must keep working: listen again after shutdown, connect again after a failure."""
    out = []
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        s.shutdown(socket.SHUT_RDWR)
        out.append(err_of(lambda: s.listen(1)))
    with socket.socket() as s:
        s.connect_ex(("127.0.0.1", closed_port()))
        out.append(err_of(lambda: s.connect(("127.0.0.1", closed_port()))))
    with socket.socket() as srv, socket.socket() as cli:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        cli.settimeout(2)
        out.append(err_of(lambda: cli.connect(srv.getsockname())))
        srv.settimeout(2)
        out.append(err_of(lambda: srv.accept()[0].close()))
    return out


def role_shared_listener():
    """A second process keeps the socket while the one calling listen() is killed: the listener must be deaf."""
    s = socket.socket()
    s.connect_ex(("127.0.0.1", closed_port()))
    pid = os.fork()
    if pid == 0:
        try:
            s.listen(8)
        finally:
            os._exit(0)
    _, status = os.waitpid(pid, 0)
    killed = os.WIFSIGNALED(status) and os.WTERMSIG(status) == 9
    listening = s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
    reach = "not tried"
    if killed and listening:  # only probed when the shield acted: never connect through a role-changed listener
        with socket.socket() as c:
            c.settimeout(1.5)
            reach = err_of(lambda: c.connect(s.getsockname()))
    s.close()
    return [killed, listening, reach]


def reuseport():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("127.0.0.1", 0))
    insn = ctypes.create_string_buffer(struct.pack("HBBI", 0x06, 0, 0, 0))  # classic BPF "return 0"
    fprog = struct.pack("HxxxxxxP", 1, ctypes.addressof(insn))
    out = [err_of(lambda: s.setsockopt(socket.SOL_SOCKET, 51, fprog)),      # first attach
           err_of(lambda: s.setsockopt(socket.SOL_SOCKET, 51, fprog)),      # replace
           err_of(lambda: s.setsockopt(socket.SOL_SOCKET, 68, struct.pack("i", 0)))]  # detach
    s.close()
    return out


def in_child(fn, uid=None, userns=False):
    """Run fn in a forked child (optionally as another uid or inside a new user namespace); return its result."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            if userns and ctypes.CDLL(None, use_errno=True).unshare(0x10000000) != 0:  # CLONE_NEWUSER
                res = "no-userns"
            else:
                if uid is not None:
                    os.setgroups([])
                    os.setgid(uid)
                    os.setuid(uid)
                res = fn()
            os.write(w, json.dumps(res).encode())
        finally:
            os._exit(0)
    os.close(w)
    data = b""
    while True:
        chunk = os.read(r, 65536)
        if not chunk:
            break
        data += chunk
    os.waitpid(pid, 0)
    return json.loads(data or b"null")


def setuid_run(env_extra):
    exe = next((p for p in ("/usr/bin/su", "/bin/su", "/usr/bin/passwd") if os.path.exists(p)
                and os.stat(p).st_mode & 0o4000), None)
    if exe is None:
        return None
    args = [exe, "--help"] if exe.endswith("su") else [exe, "-S"]

    def demote():
        os.setgroups([])
        os.setgid(NOBODY)
        os.setuid(NOBODY)
    env = {"PATH": "/usr/bin:/bin", **env_extra}
    return subprocess.run(args, env=env, capture_output=True, preexec_fn=demote).returncode


def own_cgroup_id():
    mount = next((f[1] for f in (line.split() for line in open("/proc/self/mounts")) if len(f) > 2 and f[2] == "cgroup2"), None)
    path = next((line.strip().split("::", 1)[1] for line in open("/proc/self/cgroup") if line.startswith("0::")), "/")
    return os.stat(os.path.join(mount, path.lstrip("/"))).st_ino if mount else None


def main():
    if os.geteuid() != 0:
        print("needs root")
        return 77
    # This kernel may already refuse socket role changes itself; the shield then stays off unless forced.
    # Forced here so its own decisions can be tested: it acts before the kernel does.
    agent = subprocess.Popen([AGENT, "--shields-only"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
                             env=dict(os.environ, PA_SHIELD_ROLE_FORCE="1"))
    ready = json.loads(agent.stdout.readline() or "{}")
    hooks = ready.get("hooks", {})
    print("agent:", json.dumps(hooks))
    sockopt_ok = str(hooks.get("shield_sockopt", "unavailable")).startswith("cgroup:")
    exec_ok = hooks.get("shield_exec") == "tp_btf"
    # what the kernel itself answers to a role change, measured before any mode is set
    kernel_role = [in_child(role_connect_after_listen, uid=NOBODY), in_child(role_listen_after_connect, uid=NOBODY)]
    kernel_fixed = kernel_role == ["EINVAL", ["ECONNREFUSED", "EINVAL"]]
    print("kernel on a role change:", kernel_role, "(already fixed)" if kernel_fixed else "")
    role_ok = str(hooks.get("shield_role", "unavailable")).startswith("tp_btf")
    ingress_ok = str(hooks.get("shield_role_ingress", "unavailable")).startswith("cgroup:")
    # with the BPF LSM active, lsm/socket_listen refuses the listen() itself (EPERM) instead of killing the caller
    listen_lsm = str(hooks.get("shield_role_listen", "unavailable")).startswith("lsm")
    if not role_ok:
        print("  note: socket-role shield not available here:", hooks.get("shield_role"))
    if ready.get("type") != "ready" or not (sockopt_ok or exec_ok):
        print("SKIP: shield programs cannot be attached here:", ready.get("error") or hooks)
        agent.kill()
        return 77
    events = queue.Queue()

    def reader():
        for line in agent.stdout:
            try:
                events.put(json.loads(line))
            except ValueError:
                pass
    threading.Thread(target=reader, daemon=True).start()

    def configure(mode, uids=(), cgroups=()):
        agent.stdin.write(json.dumps({"op": "shields", "modes": {n: mode for n in (
            "socket_programs", "kernel_ulp", "setuid_env", "socket_conversion", "socket_roles")},
            "uids": list(uids), "cgroups": list(cgroups), "env": [fnv1a(n) for n in SETUID_ENV]}) + "\n")
        agent.stdin.flush()
        time.sleep(0.3)

    def drain():
        time.sleep(0.4)
        out = []
        while not events.empty():
            out.append(events.get())
        return [e for e in out if e.get("type") == "shield"]

    try:
        if sockopt_ok:
            print("socket shields, off:")
            configure(0)
            check("replace/detach allowed when off", in_child(reuseport, uid=NOBODY) == ["accepted"] * 3)
            fam, off_answer = in_child(addrform, uid=NOBODY)
            check(f"IPV6_ADDRFORM reaches the kernel when off ({fam}: {off_answer})", off_answer != "EPERM")
            check("no events when off", drain() == [])

            print("socket shields, block:")
            configure(2)
            r = in_child(reuseport, uid=NOBODY)
            check("first classic reuseport attach still works", r[0] == "accepted", r)
            check("replacing it is refused (CVE-2026-52910)", r[1] == "EPERM", r)
            check("detaching it is refused", r[2] == "EPERM", r)
            ev = drain()
            check("reported as blocked socket_programs events", [e["shield"] for e in ev] == ["socket_programs"] * 2
                  and all(e["blocked"] and e["uid"] == NOBODY for e in ev), ev)
            base = ulp(b"nosuch")
            inside = in_child(lambda: ulp(b"espintcp"), userns=True)
            if inside == "no-userns":
                print("  skip  user namespaces not available: ESP-in-TCP check skipped")
            else:
                check("ESP-in-TCP from a user namespace is refused (kernel socket protocols: CVE-2026-46300)",
                      inside == "EPERM", inside)
                ev = drain()
                check("reported with the namespace level", len(ev) == 1 and ev[0]["shield"] == "kernel_ulp"
                      and ev[0]["userns_level"] >= 1, ev)
            for name in (b"tls", b"espintcp", b"nosuch"):
                r = in_child(lambda: ulp(name), uid=NOBODY)
                check(f"TCP_ULP {name.decode()!r} by a non-root user is refused (Dirty Wrap needs 'tls')", r == "EPERM", r)
            check("root on the host keeps TCP_ULP", ulp(b"espintcp") != "EPERM" and ulp(b"nosuch") == base)
            ev = drain()
            check("reported as blocked kernel_ulp events", [e["shield"] for e in ev] == ["kernel_ulp"] * 3
                  and all(e["blocked"] and e["uid"] == NOBODY for e in ev), ev)
            fam, r = in_child(addrform, uid=NOBODY)
            check(f"IPV6_ADDRFORM is refused (CVE-2026-143466, {fam} socket)", r == "EPERM", r)
            check("for root too, as on a fixed kernel", addrform()[1] == "EPERM")
            ev = drain()
            check("reported as blocked socket_conversion events", [e["shield"] for e in ev] == ["socket_conversion"] * 2
                  and all(e["blocked"] for e in ev), ev)
            check("other IPv6 options are not touched", in_child(lambda: addrform_other(), uid=NOBODY) != "EPERM")
            if role_ok:
                r = in_child(role_connect_after_listen, uid=NOBODY)
                check("connect() on a socket that has listened is refused (CVE-2026-143204)", r == "EPERM", r)
                r = in_child(role_listen_after_connect, uid=NOBODY)
                if listen_lsm:
                    check("listen() on a socket that has connected is refused (BPF LSM)",
                          r is not None and r[1] == "EPERM", r)
                elif kernel_fixed:
                    # the fixed kernel refuses this listen() before the state tracepoint runs
                    check("listen() on a socket that has connected: the fixed kernel refuses it", r == kernel_role[1], r)
                else:
                    check("listen() on a socket that has connected: the caller is killed", r is None, r)
                ev = drain()
                want = 1 if kernel_fixed and not listen_lsm else 2
                check(f"{want} reported as blocked socket_roles events", [(e["shield"], e["blocked"]) for e in ev]
                      == [("socket_roles", True)] * want and ev[0]["userns_level"] == 0, ev)
                r = in_child(role_same_role, uid=NOBODY)
                check("same-role reuse and ordinary connections are untouched", r == ["accepted", "ECONNREFUSED",
                                                                                      "accepted", "accepted"], r)
                check("and not reported", drain() == [])
                if ingress_ok and not kernel_fixed and not listen_lsm:
                    r = in_child(role_shared_listener, uid=NOBODY)
                    check("a role-changed listener kept by another process receives nothing",
                          r[0] and r[1] and r[2] != "accepted", r)
                    drain()
                elif ingress_ok:
                    print("  skip  silencing a role-changed listener: the listen() itself is refused here"
                          + (" (BPF LSM)" if listen_lsm else " (fixed kernel)"))
            rx, tx = in_child(tls_rx, uid=NOBODY)
            check("kernel-TLS receive options by a non-root user are refused (CVE-2025-39682)", rx == "EPERM", rx)
            check("kernel-TLS transmit options too (CVE-2026-145930 Dirty Wrap)", tx == "EPERM", tx)
            rx, tx = tls_rx()
            check("root keeps both", rx != "EPERM" and tx != "EPERM", (rx, tx))
            drain()
            check("ordinary socket options still work", err_of(
                lambda: socket.socket().setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)) == "accepted")
            big = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            check("large option values pass through", err_of(
                lambda: big.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)) == "accepted")

            print("socket shields, count only:")
            configure(1)
            check("nothing is refused in count mode", in_child(reuseport, uid=NOBODY) == ["accepted"] * 3)
            check("IPV6_ADDRFORM passes in count mode", in_child(addrform, uid=NOBODY)[1] == off_answer)
            ev = drain()
            check("but it is reported", len(ev) == 3 and not any(e["blocked"] for e in ev), ev)
            if role_ok:
                r = in_child(role_connect_after_listen, uid=NOBODY)
                check("in count mode the shield does not refuse (the kernel's own answer comes back)", r == kernel_role[0], r)
                r = in_child(role_listen_after_connect, uid=NOBODY)
                check("and nobody is killed", r == kernel_role[1], r)
                ev = drain()
                check("but reported", [(e["shield"], e["blocked"]) for e in ev] == [("socket_roles", False)] * want, ev)

            print("exemptions:")
            configure(2, uids=[NOBODY])
            check("an exempt user is not blocked", in_child(reuseport, uid=NOBODY) == ["accepted"] * 3)
            check("and not reported", drain() == [])
            check("other users still are", in_child(reuseport, uid=NOBODY - 1)[1] == "EPERM")
            check("an exempt user may use IPV6_ADDRFORM", in_child(addrform, uid=NOBODY)[1] == off_answer)
            if role_ok:
                check("an exempt user is not refused or killed by the shield", in_child(role_connect_after_listen, uid=NOBODY)
                      == kernel_role[0] and in_child(role_listen_after_connect, uid=NOBODY) == kernel_role[1])
                check("other users may not", in_child(role_connect_after_listen, uid=NOBODY - 1) == "EPERM")
            cg = own_cgroup_id()
            if cg:
                configure(2, cgroups=[cg])
                check("an exempt cgroup is not blocked", in_child(reuseport, uid=NOBODY)[1] == "accepted")
            drain()

        if exec_ok and setuid_run({}) is not None:
            print("setuid environment shield:")
            configure(2)
            check("setuid program with a clean environment runs", setuid_run({}) == 0)
            for var, val in (("OUTPUT_CHARSET", "ISO-2022-JP"), ("GLIBC_TUNABLES", "glibc.malloc.mxfast=0"),
                             ("GCONV_PATH", "/tmp/x"), ("LD_AUDIT", "/tmp/x.so")):
                check(f"setuid program with {var} is killed before it runs", setuid_run({var: val}) == -9)
            big = {f"V{i}": "x" * 20 for i in range(3000)}
            big["BIG"] = "y" * 100000
            check("found behind 3000 other variables and a 100 KB one", setuid_run({**big, "OUTPUT_CHARSET": "UTF-7"}) == -9)
            check("the same large environment without it runs", setuid_run(big) == 0)
            check("look-alike names are ignored", setuid_run({"FOO": "OUTPUT_CHARSET=x", "XOUTPUT_CHARSET": "y",
                                                              "GCONV_PATHX": "z", "LANG": "C.UTF-8"}) == 0)
            check("ordinary programs with OUTPUT_CHARSET are not touched",
                  subprocess.run(["true"], env={"OUTPUT_CHARSET": "UTF-7", "PATH": "/usr/bin:/bin"}).returncode == 0)
            ev = drain()
            check("reported as blocked setuid_env events", len(ev) == 5 and all(e["shield"] == "setuid_env" and e["blocked"]
                                                                                for e in ev), ev)
            configure(1)
            check("count mode does not kill", setuid_run({"OUTPUT_CHARSET": "UTF-7"}) == 0)
            check("but reports", [e["blocked"] for e in drain()] == [False])
            configure(2, uids=[NOBODY])
            check("an exempt user is not killed", setuid_run({"OUTPUT_CHARSET": "UTF-7"}) == 0)
    finally:
        agent.stdin.close()
        try:
            agent.wait(timeout=5)
        except subprocess.TimeoutExpired:
            agent.kill()
    check("after the agent exits nothing is blocked", in_child(reuseport, uid=NOBODY) == ["accepted"] * 3)
    print("FAILED: " + ", ".join(failures) if failures else "all shield checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
