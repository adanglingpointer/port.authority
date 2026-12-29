#!/usr/bin/env python3
"""Live end-to-end test of pa-ebpf on a real kernel (run as root):  sudo python3 live_test.py ./pa-ebpf

A fake service (a Python process named "nginx") performs real attack techniques; the test asserts the
agent reports each one. With the BPF LSM active it also checks that blocking denies them.

  1. shellcode: machine code in anonymous memory calls mprotect() to make memory executable (x86-64)
  2. memory injection: another process reads the service's memory with process_vm_readv()
  3. secret access: the service opens /etc/shadow
  4. outbound connection from the service
  5. privilege change: a process with real uid 65534 becomes root via commit_creds (setresuid path)
  6. site boundaries: a process of one site's user (uid 64990) opens a file in another site's folder; its own
     folder and shared folders stay quiet; with the BPF LSM the open is refused

Exit codes: 0 = all passed, 1 = a detection failed, 77 = skipped (hooks not attachable here).
"""
import ctypes
import json
import mmap
import os
import platform
import queue
import socket
import subprocess
import sys
import threading
import time

AGENT = sys.argv[1] if len(sys.argv) > 1 else "./pa-ebpf"
F_WATCH, F_PROTECT, F_BLOCK_EXECMEM, F_BLOCK_INJECT = 1, 2, 4, 8
libc = ctypes.CDLL("libc.so.6", use_errno=True)

VICTIM = r'''
import ctypes, mmap, os, socket, sys, time
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.prctl(15, b"nginx", 0, 0, 0)
print("ready", flush=True)
for line in sys.stdin:
    step = line.strip()
    result = "ok"
    try:
        if step == "shellcode":
            libc.mmap.restype = ctypes.c_void_p
            libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
            code = libc.mmap(None, 4096, 7, 0x22, -1, 0)            # RWX anonymous page for the "shellcode"
            target = libc.mmap(None, 4096, 3, 0x22, -1, 0)          # RW page the shellcode makes executable
            if code in (None, ctypes.c_void_p(-1).value):
                result = "mmap-denied"
            else:
                sc = (b"\x48\xbf" + target.to_bytes(8, "little") + b"\xbe\x00\x10\x00\x00"   # mov rdi,target; mov esi,4096
                      + b"\xba\x05\x00\x00\x00\xb8\x0a\x00\x00\x00\x0f\x05\xc3")              # mov edx,5; mov eax,10; syscall; ret
                ctypes.memmove(code, sc, len(sc))
                rc = ctypes.CFUNCTYPE(ctypes.c_long)(code)()
                result = "ok" if rc == 0 else f"mprotect-returned-{rc}"
        elif step == "execmem":
            m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        elif step == "shadow":
            open("/etc/shadow").read(1)
        elif step == "unix":
            for path in ("/tmp/pa-live-docker.sock", "/tmp/pa-live-other.sock"):
                u = socket.socket(socket.AF_UNIX); u.settimeout(0.5)
                try:
                    u.connect(path)
                except OSError:
                    pass
                u.close()
        elif step == "connect":
            s = socket.socket(); s.settimeout(0.5)
            try:
                s.connect(("192.0.2.1", 4444))
            except OSError:
                pass
    except PermissionError:
        result = "denied"
    except OSError as e:
        result = f"error-{e.errno}"
    print(result, flush=True)
'''

INJECTOR = r'''
import ctypes, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
pid, addr = int(sys.argv[1]), int(sys.argv[2], 16)
buf = ctypes.create_string_buffer(64)
local, remote = iovec(ctypes.addressof(buf), 64), iovec(addr, 64)
n = libc.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
print("read" if n > 0 else f"denied-{ctypes.get_errno()}")
'''


def main() -> int:
    if os.geteuid() != 0:
        print("must run as root")
        return 1
    agent = subprocess.Popen([AGENT, "--block"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    ready = json.loads(agent.stdout.readline())
    if ready.get("type") != "ready":
        print("agent failed:", ready)
        return 1
    hooks = ready["hooks"]
    print("hooks:", json.dumps(hooks, indent=1))
    needed = ["execmem_mprotect", "execmem_mmap", "memaccess", "creds", "file_open", "connect"]
    missing = [h for h in needed if hooks.get(h, "unavailable").startswith("unavailable")]
    if missing:
        print("SKIP: hooks not attachable on this kernel:", missing)
        agent.stdin.close()
        return 77
    blocking = ready.get("blocking")
    events: "queue.Queue[dict]" = queue.Queue()
    threading.Thread(target=lambda: [events.put(json.loads(x)) for x in agent.stdout], daemon=True).start()

    def cmd(c):
        agent.stdin.write(json.dumps(c) + "\n")
        agent.stdin.flush()

    cmd({"op": "prefixes", "list": ["/etc/shadow", "/root/", "/tmp/pa-live-docker.sock"]})
    cmd({"op": "debuggers", "list": ["gdb"]})
    victim = subprocess.Popen([sys.executable, "-c", VICTIM], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                              bufsize=1)
    assert victim.stdout.readline().strip() == "ready"
    cmd({"op": "watch", "pid": victim.pid, "flags": F_WATCH | F_PROTECT})
    time.sleep(0.3)

    def step(name):
        victim.stdin.write(name + "\n")
        victim.stdin.flush()
        return victim.stdout.readline().strip()

    def expect(event_type, timeout=3.0, **match):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                ev = events.get(timeout=0.2)
            except queue.Empty:
                continue
            if ev.get("type") == event_type and all(ev.get(k) == v for k, v in match.items()):
                return ev
        return None

    failures = []

    def check(name, ok, detail=""):
        print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""))
        if not ok:
            failures.append(name)

    if platform.machine() in ("x86_64", "AMD64"):
        step("shellcode")
        ev = expect("execmem", caller_anon=True)
        check("shellcode calling mprotect from anonymous memory", ev is not None, json.dumps(ev)[:200] if ev else "")
    step("execmem")
    check("executable anonymous memory", expect("execmem", kind="anon") is not None)
    step("shadow")
    ev = expect("file", path="/etc/shadow")
    check("service reading /etc/shadow", ev is not None)
    step("connect")
    ev = expect("connect", port=4444)
    check("outbound connection", ev is not None and ev.get("addr") == "192.0.2.1")
    step("unix")
    ev = expect("connect", unix="/tmp/pa-live-docker.sock")
    check("service connecting to a listed Unix socket (container runtime API)", ev is not None)
    check("... and not to an unlisted one", expect("connect", timeout=1.0, unix="/tmp/pa-live-other.sock") is None)
    maps = open(f"/proc/{victim.pid}/maps").readline().split("-")[0]
    out = subprocess.run([sys.executable, "-c", INJECTOR, str(victim.pid), maps], capture_output=True, text=True).stdout
    check("process_vm_readv into the service", expect("memaccess", target=victim.pid) is not None, out.strip())
    subprocess.run([sys.executable, "-c", "import os; os.setresuid(65534,65534,0); os.seteuid(0)"])
    ev = expect("creds", old_uid=65534)
    check("non-root task made root (commit_creds)", ev is not None)
    check("... and not mistaken for a setuid program", ev is not None and ev.get("setuid_exe") is False)
    suid = next((p for p in ("/usr/bin/passwd", "/usr/bin/su", "/bin/su") if os.path.exists(p)
                 and os.stat(p).st_uid == 0 and os.stat(p).st_mode & 0o4000), None)
    if suid:
        def demote():
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
        subprocess.run([suid, "-S", "nobody"] if suid.endswith("passwd") else [suid, "--help"],
                       capture_output=True, preexec_fn=demote)
        ev = expect("creds", old_uid=65534)
        check("running a setuid-root program is recognised in the kernel (setuid_exe)",
              ev is not None and ev.get("setuid_exe") is True, json.dumps(ev)[:200] if ev else "")

    if blocking:
        cmd({"op": "watch", "pid": victim.pid, "flags": F_WATCH | F_PROTECT | F_BLOCK_EXECMEM | F_BLOCK_INJECT})
        time.sleep(0.3)
        check("blocking: executable anonymous memory denied", step("execmem") == "denied")
        out = subprocess.run([sys.executable, "-c", INJECTOR, str(victim.pid), maps], capture_output=True,
                             text=True).stdout
        check("blocking: process_vm_readv denied", out.startswith("denied"), out.strip())
        check("blocking events reported", expect("blocked_execmem") is not None and expect("blocked_inject") is not None)
    else:
        print("SKIP blocking tests: BPF LSM not active (boot with lsm=...,bpf)")

    # --- site boundaries: uid 64990 is site 1 (/tmp/pa-site-a/), site 2 owns /tmp/pa-site-b/ and its
    # shared/ subfolder belongs to nobody (0). Files are world-readable, so only the agent can stop the read.
    import shutil
    import tempfile
    base = tempfile.mkdtemp(prefix="pa-sites-")
    os.chmod(base, 0o755)
    a, b = os.path.join(base, "a") + "/", os.path.join(base, "b") + "/"
    for d in (a, b, b + "shared/"):
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o755)
    for f in (a + "own.txt", b + "wp-config.php", b + "shared/lib.php"):
        with open(f, "w") as fh:
            fh.write("x")
        os.chmod(f, 0o644)
    opener = "import os,sys; os.setresuid(64990,64990,64990)\nfor p in sys.argv[1:]:\n" \
             "    try:\n        open(p).read(1); print('read')\n    except PermissionError:\n        print('denied')"

    def as_site_user(*paths):
        return subprocess.run([sys.executable, "-c", opener, *paths], capture_output=True, text=True).stdout.split()

    sites = {"site_uids": {"64990": 1}, "roots": [{"path": a, "site": 1}, {"path": b, "site": 2},
                                                 {"path": b + "shared/", "site": 0}]}
    cmd({"op": "sites", **sites, "mode": 1})
    time.sleep(0.3)
    as_site_user(a + "own.txt", b + "shared/lib.php")
    check("site boundaries: own and shared folders stay quiet",
          expect("site", timeout=1.0) is None)
    as_site_user(b + "wp-config.php")
    ev = expect("site", path=b + "wp-config.php")
    check("site boundaries: reading another site's file reported", ev is not None and ev.get("site") == 1
          and ev.get("other_site") == 2, json.dumps(ev)[:200] if ev else "")
    cmd({"op": "sites", **sites, "pairs": [[1, 2]], "mode": 1})
    time.sleep(0.3)
    as_site_user(b + "wp-config.php")
    check("site boundaries: an allowed pair stays quiet", expect("site", timeout=1.0) is None)
    if os.environ.get("PA_EBPF_BOUNDED_WALK") == "1" and blocking:
        # the point of this run: the bounded program must load and work wherever the BPF LSM is active
        check("site blocking loads with the bounded-loop walk (kernels before 5.17)",
              hooks.get("pa_lsm_file_open") == "lsm" and "bounded" in hooks.get("pa_lsm_file_open_walk", ""),
              hooks.get("pa_lsm_file_open", "")[:400])
    if hooks.get("pa_lsm_file_open") == "lsm":
        cmd({"op": "sites", **sites, "mode": 2})
        time.sleep(0.3)
        out = as_site_user(a + "own.txt", b + "wp-config.php")
        check("site blocking: own file read, other site's file refused", out == ["read", "denied"], str(out))
        check("site blocking reported", expect("blocked_site", path=b + "wp-config.php") is not None)
    else:
        print("SKIP site blocking: pa_lsm_file_open not attached (BPF LSM not active)")
    cmd({"op": "sites", "site_uids": {}, "roots": [], "mode": 0})
    shutil.rmtree(base, ignore_errors=True)

    victim.kill()
    agent.stdin.close()
    agent.wait(timeout=10)
    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
