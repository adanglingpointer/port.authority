"""Runtime exploit detection with default settings against benign and attack-like activity.

Run through run.sh (root, in a privileged container sharing the host's PID and network namespaces).
B* lines must show no alert, M* lines must show one.
"""
import json, os, shutil, subprocess, sys, time
sys.path[:0] = ["/src/src", "/deps"]
from port_authority.config import RuntimeConfig
from port_authority.sensors.runtime import RuntimeMonitor

PY = sys.executable
for name in ("nginx", "cron", "fcgiwrap", "php-fpm"):
    shutil.copy(PY, f"/usr/local/sbin/{name}")
shutil.copy("/bin/true", "/usr/sbin/sendmail") if not os.path.exists("/usr/sbin/sendmail") else None
os.makedirs("/tmp/x", exist_ok=True); shutil.copy(PY, "/tmp/x/evil")
NOBODY = 65534
LIVE = 'sh -c "sleep 0.5"; true'  # a shell that lives long enough to be inspected
FORK_AS_NOBODY = ("import os,sys\npid=os.fork()\nif pid==0:\n os.setgid(%d); os.setuid(%d)\n"
                  " os.execv('/bin/sh',['sh','-c',sys.argv[1]])\nos.waitpid(pid,0)") % (NOBODY, NOBODY)

cfg = RuntimeConfig()
print("default enabled:", cfg.enabled)
hits = []
mon = RuntimeMonitor(cfg, lambda c, p, s, r: hits.append((time.time(), s, r)))
mon.start()
if mon.error:
    print(json.dumps({"error": mon.error})); sys.exit(1)
time.sleep(1)

def run(label, cmd, **kw):
    t = time.time(); subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw); time.sleep(1.2)
    found = [(s, r[:150]) for (ts, s, r) in hits if ts >= t]
    return label, found

results = [
    run("B1 root su to nobody", ["su", "-s", "/bin/sh", "nobody", "-c", "true"]),
    run("B2 nobody runs setuid su", ["su", "-s", "/bin/sh", "nobody", "-c", "su --help"]),
    run("B3 root setreuid round trip", [PY, "-c", "import os; os.setreuid(65534,-1); os.setreuid(0,-1)"]),
    run("B4 cron job as nobody runs a shell", ["/usr/local/sbin/cron", "-c", FORK_AS_NOBODY, LIVE]),
    run("B5 admin su to nobody runs a shell", ["su", "-s", "/bin/sh", "nobody", "-c", LIVE]),
    run("B6 php-fpm sends mail", ["/usr/local/sbin/php-fpm", "-c", "import subprocess; subprocess.run(['/usr/sbin/sendmail'])"]),
    run("B7 root shell runs id", ["sh", "-c", "id"]),
    run("M1 nginx spawns a shell", ["/usr/local/sbin/nginx", "-c", "import subprocess; subprocess.run(['sh','-c','id'])"]),
    run("M2 app as nobody runs a shell", ["/usr/local/sbin/fcgiwrap", "-c", FORK_AS_NOBODY, LIVE]),
    run("M3 program run from /tmp", ["/tmp/x/evil", "-c", "import time; time.sleep(0.5)"]),
    run("M4 non-root regains root without exec",
        [PY, "-c", "import os,time; os.setresuid(65534,65534,0); time.sleep(0.3); os.seteuid(0); time.sleep(0.8)"]),
    run("M5 user process poses as a kernel thread",
        [PY, "-c", "import os,time; os.setuid(65534); import ctypes; ctypes.CDLL(None).prctl(15, b'[kworker/0:1]', 0, 0, 0); time.sleep(0.5)"]),
]
time.sleep(1); mon.stop()
osr = dict(l.strip().split("=", 1) for l in open("/etc/os-release") if "=" in l)
print(json.dumps({"os": osr.get("PRETTY_NAME", "").strip('"'), "python": sys.version.split()[0],
                  "stats": mon.stats, "results": results}))
