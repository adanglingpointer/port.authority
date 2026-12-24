"""Runtime exploit detection with default settings against benign and attack-like activity.

Run through run.sh (root, in a privileged container sharing the host's PID and network namespaces).
B* lines must show no alert, M* lines must show one. With --block the default blocking runs too (enforce
mode, no learning period): M* at score 90+ must be killed, the services that started them must live on.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path[:0] = ["/src/src", "/deps"]
from port_authority.config import RuntimeConfig  # noqa: E402
from port_authority.runtime_guard import RuntimeGuard  # noqa: E402
from port_authority.sensors.runtime import RuntimeMonitor  # noqa: E402

PY = sys.executable
NOBODY = 65534
LIVE = 'sh -c "sleep 0.5"; true'  # a shell that lives long enough to be inspected
# fork, become nobody, run a shell: how cron and app launchers start a job as a service user
FORK_AS_NOBODY = (f"import os,sys\npid=os.fork()\nif pid==0:\n os.setgid({NOBODY}); os.setuid({NOBODY})\n"
                  " os.execv('/bin/sh',['sh','-c',sys.argv[1]])\nos.waitpid(pid,0)")


def setup() -> None:
    for name in ("nginx", "cron", "fcgiwrap", "php-fpm"):  # stand-ins: a copy of python under that name
        shutil.copy(PY, f"/usr/local/sbin/{name}")
    if not os.path.exists("/usr/sbin/sendmail"):
        shutil.copy("/bin/true", "/usr/sbin/sendmail")
    os.makedirs("/tmp/x", exist_ok=True)  # noqa: S108 - the point of the test
    shutil.copy(PY, "/tmp/x/evil")  # noqa: S108


def main() -> int:
    setup()
    hits = []
    block = "--block" in sys.argv
    cfg = RuntimeConfig(learn_period="0s")
    guard = RuntimeGuard(lambda: cfg, lambda: "enforce", state_dir=tempfile.mkdtemp(), motd_path=None)

    def report(child, parent, score, reason):
        action = guard.handle(child, parent, score, reason)["action"] if block else "alert"
        hits.append((time.time(), score, f"[{action}] {reason}"))
    mon = RuntimeMonitor(RuntimeConfig(), report)
    mon.start()
    if mon.error:
        print(json.dumps({"error": mon.error}))
        return 1
    time.sleep(1)

    def run(label, cmd):
        start = time.time()
        rc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode
        took = round(time.time() - start, 1)
        time.sleep(1.2)  # past the uid-change hold window
        return label, [(s, r[:150]) for (ts, s, r) in hits if ts >= start], rc, took

    prctl = "import ctypes; ctypes.CDLL(None).prctl(15, b'[kworker/0:1]', 0, 0, 0)"
    results = [
        run("B1 root su to nobody", ["su", "-s", "/bin/sh", "nobody", "-c", "true"]),
        run("B2 nobody runs setuid su", ["su", "-s", "/bin/sh", "nobody", "-c", "su --help"]),
        run("B3 root setreuid round trip", [PY, "-c", "import os; os.setreuid(65534,-1); os.setreuid(0,-1)"]),
        run("B4 cron job as nobody runs a shell", ["/usr/local/sbin/cron", "-c", FORK_AS_NOBODY, LIVE]),
        run("B5 admin su to nobody runs a shell", ["su", "-s", "/bin/sh", "nobody", "-c", LIVE]),
        run("B6 php-fpm sends mail",
            ["/usr/local/sbin/php-fpm", "-c", "import subprocess; subprocess.run(['/usr/sbin/sendmail'])"]),
        run("B7 root shell runs id", ["sh", "-c", "id"]),
        run("M1 nginx spawns a shell",
            ["/usr/local/sbin/nginx", "-c", "import subprocess; subprocess.run(['sh','-c','id'])"]),
        run("M2 app as nobody runs a shell", ["/usr/local/sbin/fcgiwrap", "-c", FORK_AS_NOBODY, LIVE]),
        run("M3 program run from /tmp", ["/tmp/x/evil", "-c", "import time; time.sleep(0.5)"]),  # noqa: S108
        run("M4 non-root regains root without exec",
            [PY, "-c", "import os,time; os.setresuid(65534,65534,0); time.sleep(0.3); os.seteuid(0); time.sleep(3)"]),
        run("M5 user process poses as a kernel thread",
            [PY, "-c", f"import os,time; os.setuid(65534); {prctl}; time.sleep(0.5)"]),
        # a reverse shell would stay: blocked, it is gone at once and nginx carries on (exit 0 after the shell's -9)
        run("M6 nginx spawns a long-lived shell", ["/usr/local/sbin/nginx", "-c",
            "import subprocess,sys; r=subprocess.run(['sh','-c','sleep 8']); sys.exit(0 if r.returncode==-9 else 3)"]),
    ]
    time.sleep(1)
    mon.stop()
    with open("/etc/os-release") as fh:
        osr = dict(line.strip().split("=", 1) for line in fh if "=" in line)
    print(json.dumps({"os": osr.get("PRETTY_NAME", "").strip('"'), "python": sys.version.split()[0],
                      "block": block, "stats": mon.stats, "guard": guard.stats, "results": results}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
