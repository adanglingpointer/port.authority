#!/usr/bin/env python3
"""Live check on a really full filesystem (not part of the pytest run; needs root to mount a 3 MiB tmpfs).

The daemon's state directory, event database, export file and secrets file all live on the small filesystem.
It is filled to the last byte while the daemon handles events and commands, then space is freed again.

    sudo python3 tests/live/fulldisk_live.py

Exit code 0 = passed, 77 = skipped (not root, or tmpfs cannot be mounted), 1 = failed.
"""

import json
import logging
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, ROOT)

from port_authority.daemon import Daemon  # noqa: E402
from port_authority.engine.pipeline import Observation  # noqa: E402
from tests.conftest import FakeRunner  # noqa: E402


def skip(msg):
    print("SKIP:", msg)
    sys.exit(77)


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        raise SystemExit(1)


def main():
    if os.geteuid() != 0:
        skip("needs root to mount a small tmpfs")
    mnt = tempfile.mkdtemp(prefix="pa-fulldisk-")
    if subprocess.run(["mount", "-t", "tmpfs", "-o", "size=3m", "tmpfs", mnt], capture_output=True).returncode != 0:
        os.rmdir(mnt)
        skip("tmpfs cannot be mounted here")
    work = tempfile.mkdtemp(prefix="pa-fulldisk-cfg-")
    tracebacks = []

    class Catch(logging.Handler):
        def emit(self, record):
            if record.exc_info:
                tracebacks.append(record.getMessage())
    logging.getLogger().addHandler(Catch(logging.WARNING))
    logging.getLogger().setLevel(logging.CRITICAL)
    cfg = os.path.join(work, "config.toml")
    with open(cfg, "w") as fh:
        fh.write(f'[general]\nstate_dir = "{mnt}/state"\n[engine]\ncustom_rules_dir = ""\n'
                 f'[[export]]\ntype = "jsonl"\npath = "{mnt}/events.jsonl"\n')

    def make():
        d = Daemon(cfg, f"{mnt}/secrets.toml", socket_path=os.path.join(work, "pa.sock"), runner=FakeRunner(),
                   require_root=False, enable_sensors=False, enable_network=False, group_lookup=lambda u, g: ("root", []))
        d.setup()
        return d
    d = None
    try:
        d = make()
        root = d.authorizer.identify(0, 0)
        clock = [time.time()]

        def cmd(name, **args):
            return d.dispatch(root, name, args)

        def event(i):
            text = f"GET /?q=' OR 1=1-- HTTP/1.1\nhost: e\nuser-agent: x{i}"
            res = d.pipeline.analyze_content(text=text)
            obs = Observation(sensor="weblog", src_ip=f"203.0.113.{i % 250}", dst_port=443, proto="tcp", direction="in")
            return d.pipeline.report(obs, res.score or 95, res.reasons or ["x"], content=res, excerpt=text)

        def housekeeping():
            clock[0] += 61
            d._housekeeping(clock[0])

        check(cmd("allow.add", network="192.0.2.1")["ok"] and event(1).event_id == 1, "works before the disk is full")
        housekeeping()
        for name, block in (("filler", 65536), ("filler2", 512)):
            try:
                with open(os.path.join(mnt, name), "wb") as fh:
                    while True:
                        fh.write(b"\0" * block)
                        fh.flush()
            except OSError:
                pass
        st = os.statvfs(mnt)
        check(st.f_bavail * st.f_frsize == 0, "the filesystem is full to the last byte")

        ids = [event(i).event_id for i in range(2, 40)]
        check(ids == list(range(2, 40)), "events are still judged and get their ids; they wait in memory (no exception)")
        for name, args in (("ban.add", {"ip": "203.0.113.200"}), ("allow.add", {"network": "192.0.2.2"}),
                           ("mode.set", {"mode": "selective"}),
                           ("patch.add", {"pattern": "evilthing[0-9]+", "sample": "GET /evilthing42 HTTP/1.1", "approve": True}),
                           ("crs.disable", {"id": 942100}), ("events.mark", {"id": 1, "label": "fp"}), ("llm.pause", {})):
            r = cmd(name, **args)
            check(r["ok"] and "not written to disk" in r.get("warning", ""),
                  f"{name}: done, with a warning that it is not on disk")
        r = cmd("llm.set_key", provider="anthropic", key="sk-ant-" + "x" * 40)
        check(not r["ok"] and r["error"].startswith("No space left on device"), "a key that cannot be stored is refused plainly")
        for name in ("status", "events.list", "audit.list", "config.reload", "ban.list"):
            check(cmd(name)["ok"], f"{name} answers")
        check(d.lists.is_banned("203.0.113.200") and d.mode() == "selective", "the ban and the mode are in force")
        housekeeping()
        housekeeping()
        check(True, "the main loop's jobs ran twice without raising")
        status = cmd("status")["result"]
        unsaved = {p["what"] for p in status["save_problems"]}
        check({"allow/deny/ban lists", "runtime settings (mode)", "virtual patches"} <= unsaved,
              f"status lists what is not saved: {sorted(unsaved)}")
        check(status["storage"]["waiting"] >= 38 and status["disk"]["low"],
              f"status shows {status['storage']['waiting']} records waiting in memory "
              f"({status['storage']['lost']} lost) and low space")
        check(tracebacks == [], f"no traceback was logged: {tracebacks[:3]}")

        os.unlink(os.path.join(mnt, "filler"))
        if os.path.exists(os.path.join(mnt, "filler2")):
            os.unlink(os.path.join(mnt, "filler2"))
        housekeeping()
        check(cmd("status")["result"]["save_problems"] == [], "after space is freed, everything pending is saved")
        with open(f"{mnt}/state/runtime.json") as fh:
            check(json.load(fh)["mode"] == "selective", "the mode chosen while the disk was full is on disk now")
        with open(f"{mnt}/state/lists.json") as fh:
            lists = json.load(fh)
        check({"192.0.2.1/32", "192.0.2.2/32"} <= {e["network"] for e in lists["allow"]}
              and "203.0.113.200" in {b["ip"] for b in lists["bans"]}, "so are the allow entries and the ban")
        check(event(100).event_id == 40, "events are stored again, ids continue")
        stored = cmd("events.list", limit=1000)["result"]
        check(len(stored) == 40 and cmd("status")["result"]["storage"]["waiting"] == 0,
              "every event from the time the disk was full is in the database now")
        check(any(e["id"] == 1 and e["label"] == "fp" for e in stored), "so is the label that was set meanwhile")
        check(len(cmd("audit.list", limit=100)["result"]) >= 9, "and the audit lines for the commands run meanwhile")
        with open(f"{mnt}/events.jsonl") as fh:
            lines = [ln for ln in fh.read().split("\n") if ln]
        bad = sum(1 for ln in lines if not ln.startswith("{") or not ln.endswith("}"))
        check(bad <= 1, f"the export file has at most one cut-off line ({bad} of {len(lines)})")
        d.shutdown()
        d = make()
        check(d.mode() == "selective" and d.lists.is_banned("203.0.113.200"), "a restart keeps the mode and the ban")
        print("all full-disk checks passed")
    finally:
        if d is not None:
            try:
                d.shutdown()
            except Exception:  # noqa: BLE001
                pass
        subprocess.run(["umount", mnt], capture_output=True)
        try:
            os.rmdir(mnt)
        except OSError:
            pass


if __name__ == "__main__":
    main()
