"""What port.authority finds on this distribution, with its default settings (run by .github/workflows/distros.yml).

Run as root inside a container of the distribution, with port.authority installed. Prints one line per check and
exits 1 when one fails:

* SSH log: the auth-log sensor has a source with the default settings. Where the distribution logs through
  busybox syslogd (Alpine), a real syslogd is started and a failed SSH login written through it must be read back
  and counted, so a log file the sensor does not look in shows up here.
* Packages: the CVE inventory finds the installed packages with the distribution's package manager, and the
  distribution is named (an OSV ecosystem, or "none" where OSV has no matching one).
"""
import os
import shutil
import subprocess
import sys
import time

from port_authority.config import AuthlogConfig, Config
from port_authority.cve import ecosystem, inventory, os_release
from port_authority.engine.pipeline import Pipeline
from port_authority.lists import ListManager
from port_authority.sensors.authlog import AuthlogSensor

failed = 0


def check(ok: bool, what: str) -> None:
    global failed
    failed += not ok
    print(("ok   " if ok else "FAIL ") + what)


def busybox_syslog() -> bool:
    """Start busybox syslogd (Alpine's default) when it is the logging system here."""
    if shutil.which("journalctl") or not shutil.which("syslogd") or not shutil.which("logger"):
        return False
    if "busybox" not in os.path.realpath(shutil.which("syslogd") or ""):
        return False
    subprocess.run(["syslogd"], check=False)
    time.sleep(0.5)
    return True


def main() -> int:
    rel = os_release()
    print(f"{rel.get('PRETTY_NAME', '?')} | python {sys.version.split()[0]}")
    cfg = Config()
    pipeline = Pipeline.build(cfg, ListManager())
    syslog = busybox_syslog()
    if syslog:
        subprocess.run(["logger", "-p", "auth.info", "-t", "sshd[4242]",
                        "Failed password for root from 203.0.113.77 port 50000 ssh2"], check=True)
        time.sleep(0.5)
    sensor = AuthlogSensor(AuthlogConfig(), pipeline)
    files = sensor._files() if sensor.mode == "file" else []
    print(f"     auth log source: {sensor.mode} {files}")
    if syslog:
        check(bool(files), "busybox syslogd: the SSH log file is found with the default settings")
        for path in files:
            with open(path, errors="replace") as fh:
                for line in fh:
                    sensor.handle_line(line.rstrip("\n"))
        check(sensor.stats["failures"] == 1, f"busybox syslogd: a failed SSH login is read back ({sensor.stats})")
    manager, pkgs = inventory()
    print(f"     packages: {manager}, {len(pkgs)} | OSV ecosystem: {ecosystem(rel) or 'none'}")
    check(manager in ("dpkg", "rpm", "apk", "pacman"), f"package manager recognised ({manager})")
    check(manager == "pacman" or len(pkgs) > 20, f"installed packages listed ({len(pkgs)})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
