#!/usr/bin/env python3
"""Live check of the CrowdSec bouncer against a real CrowdSec Local API (not part of the pytest run).

It starts a private LAPI (own config, database and port under a temporary directory: the host's own
CrowdSec, if any, is not touched), registers a bouncer, adds and removes decisions with cscli, and checks
that port.authority's bouncer follows them.

    sudo apt-get install crowdsec      # or the upstream repository
    python3 tests/live/crowdsec_live.py

Exit code 0 = passed, 77 = skipped (crowdsec or cscli is not installed), 1 = failed.
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from port_authority.config import CrowdSecConfig  # noqa: E402
from port_authority.crowdsec import CrowdSecBouncer  # noqa: E402

PORT = int(os.environ.get("PA_CROWDSEC_TEST_PORT", "18089"))


def skip(msg: str) -> None:
    print("SKIP:", msg)
    sys.exit(77)


def check(cond: bool, what: str) -> None:
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        raise SystemExit(1)


def write_config(root: str) -> str:
    etc = os.path.join(root, "etc")
    shutil.copytree("/etc/crowdsec", etc, symlinks=True)
    for name in ("online_api_credentials.yaml", "config.yaml.local", "local_api_credentials.yaml"):
        try:
            os.unlink(os.path.join(etc, name))
        except OSError:
            pass
    data = os.path.join(root, "data")
    os.makedirs(data)
    cfg = os.path.join(etc, "config.yaml")
    with open(cfg, "w") as fh:
        fh.write(f"""common:
  daemonize: false
  log_media: stdout
  log_level: warning
  working_dir: {root}
config_paths:
  config_dir: {etc}/
  data_dir: {data}/
  simulation_path: {etc}/simulation.yaml
  hub_dir: {os.path.join(etc, "hub")}/
  index_path: {os.path.join(etc, "hub", ".index.json")}
  notification_dir: {etc}/notifications/
  plugin_dir: {root}/plugins/
cscli:
  output: human
db_config:
  type: sqlite
  db_path: {data}/crowdsec.db
api:
  client:
    insecure_skip_verify: false
    credentials_path: {etc}/local_api_credentials.yaml
  server:
    log_level: warning
    listen_uri: 127.0.0.1:{PORT}
    profiles_path: {etc}/profiles.yaml
    trusted_ips:
      - 127.0.0.1
prometheus:
  enabled: false
""")
    open(os.path.join(etc, "local_api_credentials.yaml"), "w").close()
    return cfg


def cscli(cfg: str, *args: str) -> str:
    r = subprocess.run(["cscli", "-c", cfg, *args], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"cscli {' '.join(args[:2])} failed: {r.stderr.strip()[-300:]}")
    return r.stdout


def wait_port(port: int, seconds: float) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def main() -> None:
    if not shutil.which("crowdsec") or not shutil.which("cscli") or not os.path.isdir("/etc/crowdsec"):
        skip("crowdsec and cscli are not installed")
    root = tempfile.mkdtemp(prefix="pa-crowdsec-")
    lapi = None
    try:
        cfg = write_config(root)
        # A machine account lets cscli add decisions; the bouncer key is what port.authority uses (read-only).
        cscli(cfg, "machines", "add", "pa-live-test", "--auto", "-f", os.path.join(root, "etc", "local_api_credentials.yaml"),
              "--url", f"http://127.0.0.1:{PORT}")
        key = cscli(cfg, "bouncers", "add", "port-authority-live", "-o", "raw").strip()
        check(len(key) >= 16, "cscli issued a bouncer key (not printed)")
        log = open(os.path.join(root, "lapi.log"), "w")
        lapi = subprocess.Popen(["crowdsec", "-c", cfg, "-no-cs"], stdout=log, stderr=subprocess.STDOUT)
        if not wait_port(PORT, 30):
            log.flush()
            raise SystemExit("the LAPI did not start: " + open(log.name).read()[-400:])
        print(f"ok   LAPI is listening on 127.0.0.1:{PORT}")

        ccfg = CrowdSecConfig(enabled=True, lapi_url=f"http://127.0.0.1:{PORT}")
        changes = []
        bouncer = CrowdSecBouncer(lambda: ccfg, lambda: key, on_change=lambda: changes.append(1))

        st = bouncer.pull()
        check(st.get("last_error") is None, f"first pull (startup=true) is accepted: {st.get('last_error')}")
        check(bouncer.networks() == [], "no decisions yet")

        cscli(cfg, "decisions", "add", "--ip", "203.0.113.77", "--duration", "1h", "--reason", "pa live test")
        cscli(cfg, "decisions", "add", "--range", "198.51.100.0/24", "--duration", "1h", "--reason", "pa live test")
        cscli(cfg, "decisions", "add", "--ip", "2001:db8::77", "--duration", "1h", "--reason", "pa live test")
        cscli(cfg, "decisions", "add", "--ip", "203.0.113.78", "--duration", "1h", "--type", "captcha")
        st = bouncer.pull()
        nets = set(bouncer.networks())
        check({"203.0.113.77/32", "198.51.100.0/24", "2001:db8::77/128"} <= nets, f"new ban decisions arrive: {sorted(nets)}")
        check("203.0.113.78/32" not in nets, "a captcha decision is not turned into a ban")
        check(bouncer.origin_counts().get("cscli", 0) >= 3, f"origin is recorded: {bouncer.origin_counts()}")
        check(bool(changes), "the firewall refresh hook fired")

        cscli(cfg, "decisions", "delete", "--ip", "203.0.113.77")
        bouncer.pull()
        check("203.0.113.77/32" not in bouncer.networks(), "a deleted decision is lifted")
        check("198.51.100.0/24" in bouncer.networks(), "the other decisions stay")

        # A restart of port.authority starts over with startup=true and must get the same picture.
        again = CrowdSecBouncer(lambda: ccfg, lambda: key)
        again.pull()
        check(set(again.networks()) == set(bouncer.networks()), "a fresh bouncer gets the same decisions")

        # Origins filter is honoured by the real LAPI.
        ocfg = CrowdSecConfig(enabled=True, lapi_url=f"http://127.0.0.1:{PORT}", origins=["crowdsec"])
        only = CrowdSecBouncer(lambda: ocfg, lambda: key)
        st = only.pull()
        check(st.get("last_error") is None and only.networks() == [], "origins=[crowdsec] leaves out cscli decisions")

        # A wrong key is a clear error and keeps nothing.
        bad = CrowdSecBouncer(lambda: ccfg, lambda: "x" * 32)
        st = bad.pull()
        check(bool(st.get("last_error")) and bad.networks() == [], f"a wrong key is refused: {st.get('last_error')}")
        check(key not in str(st) and key not in str(bouncer.status()), "the key is not in any status output")
        print("all CrowdSec checks passed")
    finally:
        if lapi is not None:
            lapi.terminate()
            try:
                lapi.wait(10)
            except subprocess.TimeoutExpired:
                lapi.kill()
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
