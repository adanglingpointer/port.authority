"""``port-authority`` command-line interface."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any, List, Optional

from . import APP_NAME, __version__
from .config import DEFAULT_SECRETS_PATH, PROVIDERS, ConfigError, load_config, parse_duration
from .control.client import ControlClient, ControlError, DaemonUnavailable


# ---------------------------------------------------------------------- output helpers
def _ago(ts: Optional[float]) -> str:
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _dur(seconds: Optional[float]) -> str:
    if seconds is None:
        return "never"
    s = max(0, int(seconds))
    if s >= 86400:
        return f"{s // 86400}d{(s % 86400) // 3600}h"
    if s >= 3600:
        return f"{s // 3600}h{(s % 3600) // 60}m"
    if s >= 60:
        return f"{s // 60}m"
    return f"{s}s"


def _table(rows: List[List[Any]], headers: List[str]) -> str:
    if not rows:
        return "(none)"
    cells = [[str(c) for c in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in cells)) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    out = [line, "  ".join("-" * w for w in widths)]
    out += ["  ".join(c.ljust(w) for c, w in zip(r, widths)) for r in cells]
    return "\n".join(out)


def _print(obj: Any, as_json: bool, render=None) -> None:
    if as_json or render is None:
        print(json.dumps(obj, indent=2, default=str))
    else:
        print(render(obj))


def _client(args) -> ControlClient:
    return ControlClient(args.socket or _socket_from_config(args.config))


def _socket_from_config(config_path: Optional[str]) -> str:
    try:
        return load_config(config_path).general.socket_path
    except (ConfigError, OSError):
        from .config import DEFAULT_SOCKET_PATH
        return DEFAULT_SOCKET_PATH


def _ssh_client_ip() -> Optional[str]:
    conn = os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT")
    return conn.split()[0] if conn else None


def _guard_self_lockout(target: str, force: bool) -> None:
    import ipaddress

    me = _ssh_client_ip()
    if not me or force:
        return
    try:
        if ipaddress.ip_address(me) in ipaddress.ip_network(target, strict=False):
            raise SystemExit(f"refusing: {target} includes your own SSH client address {me} "
                             "(you would lock yourself out). Use --force to override.")
    except ValueError:
        return


# ---------------------------------------------------------------------- renderers
def render_protection(p: dict) -> str:
    out = p["label"].upper() if p["setting"] != "custom" else "CUSTOM ([general] mode)"
    if p["setting"] == "monitor-then-on":
        if p.get("on"):
            out += f": On since {time.strftime('%Y-%m-%d %H:%M', time.localtime(p['on_since']))}"
        elif p.get("held_false_positives"):
            out += f": staying in Monitor, {p['held_false_positives']} false positive(s) to look at (readiness)"
        elif p.get("switches_on_at"):
            out += f": monitoring, turns On in {_dur(max(0, p['switches_on_at'] - time.time()))}"
    if p.get("mode_override"):
        out += f"  (overridden by `port-authority mode {p['mode_override']}`)"
    return out


def cmd_protection(args) -> int:
    if not args.value:
        return _remote(args, "protection.get", render_protection)
    if args.value in ("on", "auto", "monitor-then-on") and not args.yes and sys.stdin.isatty():
        what = "now" if args.value == "on" else "after the monitoring period"
        answer = input(f"port.authority will block suspicious traffic and processes {what}. Continue? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("aborted")
            return 1
    return _remote(args, "protection.set", render_protection, value=args.value)


def render_inventory(st: dict) -> str:
    from .inventory import render_diff
    if not st.get("baseline_at"):
        return "no baseline yet: run `sudo port-authority setup` or `sudo port-authority inventory accept`"
    out = [f"baseline taken {time.strftime('%Y-%m-%d %H:%M', time.localtime(st['baseline_at']))}: {st['summary']}"]
    changes = st.get("last_changes") or st.get("changes")
    out.append(("new since then:\n" + render_diff(changes)) if changes else "nothing new at the last check")
    return "\n".join(out)


def cmd_inventory(args) -> int:
    from . import inventory
    if args.action == "scan":  # local and read-only: what is here now, no daemon needed
        inv = inventory.scan()
        if args.json:
            print(json.dumps(inv, indent=2))
            return 0
        print(inventory.summary(inv))
        for e in inv["listening"]:
            print(f"  {e['proto']}/{e['port']:<6} {', '.join(e['addresses']):<20} {e['program'] or '?'}")
        return 0
    if args.action == "check":
        return _remote(args, "inventory.check", lambda r: render_inventory(
            {**_client(args).call("inventory.status"), "last_changes": r["changes"]}))
    if args.action == "accept":
        return _remote(args, "inventory.accept", lambda r: f"new baseline: {r['summary']}")
    return _remote(args, "inventory.status", render_inventory)


def _render_status(s: dict) -> str:
    fw, sen, ev, llm, eng = s["firewall"], s["sensors"], s["events"], s["llm"], s["engine"]
    ports = fw["ports"] if fw["ports"] == "all" else ",".join(fw["ports"])
    lines = [
        f"{APP_NAME} {s['version']}  up {_dur(s['uptime'])}",
        f"  mode        {s['mode'].upper()}  (from {s['mode_source']})",
        f"  firewall    {'applied' if fw['applied'] else 'NOT applied'}  table {fw['table']}  ports {ports} "
        f"({'/'.join(fw['protocols'])})  fail-{'open' if fw['fail_open'] else 'closed'}",
        f"  inspection  {'active' if sen['nfqueue'].get('active') else 'inactive'}"
        + (f"  ({sen['nfqueue']['error']})" if sen["nfqueue"].get("error") else "")
        + f"  packets {sen['nfqueue'].get('packets', 0)}  dropped {sen['nfqueue'].get('dropped', 0)}",
    ]
    if s.get("protection"):
        lines.insert(1, f"  protection  {render_protection(s['protection'])}")
    stor, disk = s.get("storage") or {}, s.get("disk") or {}
    if fw.get("ban_note"):
        lines.append(f"  !! FIREWALL {fw['ban_note']}")
    if s["lists"].get("bans_dropped_early"):
        lines.append(f"  !! BANS     the ban table was full ({s['lists'].get('max_bans')}): "
                     f"{s['lists']['bans_dropped_early']} bans were dropped early since the start")
    if stor.get("degraded"):
        lines.append("  !! STORAGE  the event database was unusable: events are kept in memory only until a restart "
                     "on a healthy disk")
    elif stor.get("last_error") and time.time() - stor["last_error"]["ts"] < 900:
        lines.append(f"  !! STORAGE  the event database refused a write {_dur(time.time() - stor['last_error']['ts'])} ago "
                     f"({stor['last_error']['error']}); {stor.get('waiting', 0)} records wait in memory, "
                     f"{stor.get('lost', 0)} lost since the start")
    elif stor.get("waiting"):
        lines.append(f"  !! STORAGE  {stor['waiting']} records wait in memory for the event database")
    if stor.get("salvaged"):
        lines.append("  storage     copied from the damaged database: "
                     + ", ".join(f"{v} {k}" for k, v in stor["salvaged"].items()))
    if (stor.get("last_check") or {}).get("problems"):
        lines.append(f"  !! STORAGE  last database check found damage: {stor['last_check']['problems'][0][:90]}")
    if disk.get("low"):
        lines.append(f"  !! DISK     only {disk['free_mb']} MB free under the state directory "
                     f"(alert below {disk['min_free_mb']} MB)")
    unsaved = s.get("save_problems") or []
    if unsaved:
        lines.append(f"  !! DISK     not saved ({unsaved[0]['error']}): " + ", ".join(sorted({u["what"] for u in unsaved}))
                     + ". Active in the running daemon; saved when the disk allows")
    for prob in s.get("state_problems") or []:
        if prob.get("unreadable"):
            lines.append(f"  !! SECRETS  {prob['reason']}")
            continue
        what = "used the previous version" if prob.get("recovered") else "started without it"
        lines.append(f"  !! STATE    {prob['what']}: the saved file was damaged, {what}"
                     + (f" (kept as {prob['kept_as']})" if prob.get("kept_as") else ""))
    for w in sen["weblog"]:
        files = f"  files {w['files']}" if any(c in w["path"] for c in "*?[") else ""
        lines.append(f"  weblog      {w['path']}{files}  lines {w.get('lines', 0)}"
                     + (f"  ({w['error']})" if w.get("error") else ""))
    if sen.get("authlog"):
        a = sen["authlog"]
        lines.append(f"  auth log    {a['source']}  failures {a['failures']}  brute-force bans {a['bruteforce']}  "
                     f"suspicious logins {a['suspicious_success']}" + (f"  ({a['error']})" if a.get("error") else ""))
    if sen.get("honeypot"):
        h = sen["honeypot"]
        lines.append(f"  honeypot    ports {','.join(map(str, h['listening'])) or 'none'}  hits {h['connections']}"
                     + (f"  skipped {','.join(map(str, h['skipped']))}" if h.get("skipped") else ""))
    if sen.get("outbound"):
        o = sen["outbound"]
        lines.append(f"  outbound    {'active' if o['active'] else 'inactive'} ({o['mode']})  connections "
                     f"{o['connections']}  flagged {o['flagged']}  blocked {o['blocked']}")
    if s.get("intel"):
        lines.append("  intel       " + "  ".join(f"{f['name']} {f['entries']}" + ("!" if f.get("last_error") else "")
                                             for f in s["intel"]))
    geo = s.get("geo") or {}
    if geo.get("block_countries") or geo.get("block_asns") or geo.get("allow_only_countries"):
        lines.append(f"  geo         block {','.join(geo['block_countries']) or '-'}  asns "
                     f"{','.join(geo['block_asns']) or '-'}  allow-only {','.join(geo['allow_only_countries']) or '-'}"
                     f" on {geo['allow_only_ports']} ({'active' if geo['allow_only_active'] else 'INACTIVE'})")
    if s.get("fastpath", {}).get("mode", "off") != "off":
        fp = s["fastpath"]
        lines.append(f"  fast path   {fp['mode']} on {','.join(fp['interfaces'])}"
                     + ("" if fp["mode"] != "xdp" else f"  ({'loaded' if fp['xdp_loaded'] else 'NOT loaded'})"))
    lines += [
        f"  lists       allow {s['lists']['allow']}  deny {s['lists']['deny']}  active bans {s['lists']['bans']}"
        f"  (repeat offenders {s['lists'].get('repeat_offenders', 0)})  throttled {s['lists'].get('throttled', 0)}"
        + (f"  IPv6 bans cover /{fw['ipv6_ban_prefix']}" if 0 < fw.get("ipv6_ban_prefix", 128) < 128 else ""),
        f"  engine      block>={eng['block_threshold']} review>={eng['review_threshold']}  rules {eng['rules']}  "
        f"model {'on' if eng['model'] else 'off'}  evaluated {eng['evaluated']}  would-block {eng['would_block']}"
        + (f"  (source not proven, not banned: {eng['unverified_not_banned']})" if eng.get("unverified_not_banned") else ""),
        "  llm         " + (f"{llm['provider']}/{llm['model']}  key {llm['key'] or 'MISSING'}  auto-block "
                             f"{'on' if llm['auto_block'] else 'off'}  reviewed {llm.get('reviewed', 0)}"
                             if llm["enabled"] else "disabled"),
        f"  last 24h    events {ev['events_24h']}  blocked {ev['blocked_24h']}  llm-malicious "
        f"{ev['llm_malicious_24h']}  sources {ev['sources_24h']}",
    ]
    al = s.get("alerts", {})
    if al.get("enabled"):
        lines.append(f"  alerts      {', '.join(al['channels'])}  sent {al['sent']}  failed {al['failed']}"
                     + (f"  last error: {al['last_error']}" if al.get("last_error") else ""))
    fl = s.get("fleet", {})
    if fl.get("enabled"):
        ok = sum(1 for p in fl["peers"] if p.get("last_ok") and not p.get("last_error"))
        lines.append(f"  fleet       node {fl['node']}  peers {ok}/{len(fl['peers'])} healthy  sent {fl['sent']}  "
                     f"received {fl['received']}")
    for name in ("dashboard", "metrics"):
        if s.get(name, {}).get("enabled"):
            lines.append(f"  {name:<11} {s[name]['listen']}")
    from .cli_advanced import render_advanced_status
    lines += render_advanced_status(s.get("advanced") or {})
    from .cli_protect import render_protect_status
    lines += render_protect_status(s.get("protect") or {})
    for w in s.get("warnings", []):
        lines.append(f"  ! {w}")
    return "\n".join(lines)


def _render_entries(entries: list) -> str:
    return _table([[e["network"], e["source"], e["added_by"], _ago(e["added_at"]),
                    _ago(e["expires_at"]) if e["expires_at"] else "never", e["comment"]] for e in entries],
                  ["NETWORK", "SOURCE", "ADDED BY", "ADDED", "EXPIRES", "COMMENT"])


def _render_bans(bans: list) -> str:
    return _table([[b.get("target") or b["ip"], _dur(b["remaining"]), b["score"], b["added_by"], b["reason"]]
                   for b in bans], ["BANNED", "REMAINING", "SCORE", "BY", "REASON"])


def _render_events(events: list) -> str:
    rows = []
    for e in events:
        llm = f"{e['llm_verdict']}({e['llm_confidence']:.2f})" if e.get("llm_verdict") else "-"
        reason = (e["reasons"][0] if e["reasons"] else "")[:60]
        peer = f"-> {e['dst_ip']}" if e.get("direction") == "out" else e["src_ip"]
        if e.get("country"):
            peer += f" ({e['country'].upper()})"
        label = {"fp": " [FP]", "tp": " [TP]"}.get(e.get("label") or "", "")
        port = f"{e['proto']}/{e['dst_port']}" if e.get("dst_port") else "-"
        rows.append([e["id"], _ago(e["ts"]), peer, port, e["score"], e["action"] + label,
                     e["sensor"], ",".join(e.get("techniques") or []) or "-", llm, reason])
    return _table(rows, ["ID", "TIME", "PEER", "PORT", "SCORE", "ACTION", "SENSOR", "ATT&CK", "LLM", "TOP REASON"])


# ---------------------------------------------------------------------- local commands
def cmd_daemon(args) -> int:
    from .daemon import main_daemon
    return main_daemon(args.config, args.secrets, args.socket)


def cmd_analyze(args) -> int:
    from .engine.pipeline import Pipeline
    from .lists import ListManager

    text = sys.stdin.read() if args.text == "-" else args.text
    try:
        cfg = load_config(args.config)
    except ConfigError:
        from .config import Config
        cfg = Config()
    if not os.path.isdir(cfg.engine.custom_rules_dir or "/nonexistent"):
        cfg.engine.custom_rules_dir = ""
    pipe = Pipeline.build(cfg, ListManager())
    score, reasons, p = pipe.analyze_text(text)
    verdict = ("BLOCK" if score >= cfg.engine.block_threshold
               else "REVIEW" if score >= cfg.engine.review_threshold else "allow")
    result = {"score": score, "verdict": verdict, "model_probability": p, "reasons": reasons}
    _print(result, args.json, lambda r: f"score {r['score']}/100 -> {r['verdict']}   (model p={r['model_probability']})\n"
           + "\n".join(f"  - {x}" for x in r["reasons"]))
    return 0


def cmd_check_config(args) -> int:
    try:
        cfg = load_config(args.path or args.config)
    except ConfigError as exc:
        print(f"invalid: {exc}")
        return 1
    print(f"ok: {cfg.path or '(built-in defaults)'}  protection={cfg.general.protection}  mode={cfg.general.mode}  ports={cfg.firewall.ports}  "
          f"llm={'on' if cfg.llm.enabled else 'off'}")
    return 0


def cmd_panic(args) -> int:
    """Emergency: remove port.authority's nftables table without needing the daemon."""
    if os.geteuid() != 0:
        print("panic must be run as root: sudo port-authority panic")
        return 1
    try:
        table = load_config(args.config).firewall.table
    except ConfigError:
        table = "port_authority"
    script = f"table inet {table}\ndelete table inet {table}\n"
    proc = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True)
    if proc.returncode:
        print(proc.stderr.strip())
        return 1
    print(f"removed nftables table 'inet {table}'. All port.authority filtering is OFF until the daemon restarts.\n"
          "To keep it off: sudo systemctl stop port-authority")
    return 0


def cmd_train(args) -> int:
    from .engine.train import train_combined
    feedback = None
    if args.feedback is not None:
        if args.feedback:
            feedback = [args.feedback]
        else:
            try:
                state_dir = load_config(args.config).general.state_dir
            except ConfigError:
                state_dir = "/var/lib/port-authority"
            feedback = [os.path.join(state_dir, "feedback.jsonl")]
    metrics = train_combined(args.out, data=args.data, test=args.test, with_seed=args.with_seed, feedback=feedback,
                             epochs=args.epochs)
    print(json.dumps(metrics, indent=2))
    print(f"model written to {args.out}; set engine.model_path to use it, then: sudo port-authority reload")
    return 0


def _daemon_running(args) -> bool:
    try:
        _client(args).call("ping")
        return True
    except DaemonUnavailable:
        return False
    except ControlError:
        return True  # something answers on the socket: treat as running


def _doctor_repair(args) -> int:
    from . import repair
    try:
        state_dir = load_config(args.config).general.state_dir
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        if args.restore:
            res = repair.restore(state_dir, args.restore, args.source, daemon_running=_daemon_running(args))
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"restored {res['restored']} from {os.path.basename(res['from'])} ({res['content']})")
                if res["previous_kept_as"]:
                    print(f"what was there before is kept as {res['previous_kept_as']}")
                print("start the daemon again: sudo systemctl start port-authority")
            return 0
        if args.clean:
            removed = repair.clean(state_dir)
            print(json.dumps(removed) if args.json else
                  ("deleted: " + ", ".join(removed) if removed else "nothing to delete"))
            return 0
        rows = repair.scan(state_dir)
        print(json.dumps(rows, indent=2) if args.json else repair.render(rows, state_dir))
        return 0
    except repair.RepairError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except PermissionError as exc:
        print(f"error: {exc.strerror}: {exc.filename} (use sudo)", file=sys.stderr)
        return 1


def _doctor_check_db(args) -> int:
    try:
        res = _client(args).call("store.check")
        problems, where = res.get("problems") or [], "asked the running daemon"
        if res.get("skipped"):
            print("the daemon keeps events in memory only right now (its database was unusable): nothing to check")
            return 1
    except DaemonUnavailable:
        from .store import quick_check
        try:
            path = os.path.join(load_config(args.config).general.state_dir, "events.db")
        except ConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not os.path.exists(path):
            print(f"{path} does not exist yet")
            return 0
        problems, where, res = quick_check(path), "read the file directly (daemon not running)", {}
    except ControlError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"ok": not problems, "problems": problems, **{k: res[k] for k in ("replaced", "seconds") if k in res}}))
    elif not problems:
        print(f"event database: sound ({where})")
    else:
        print(f"event database: DAMAGED ({where}): " + "; ".join(problems[:3]))
        print("the daemon replaced it with a new file and is copying what can be read; see `port-authority status`"
              if res.get("replaced") else "start the daemon: it sets the file aside, starts a new one and copies "
              "what can still be read")
    return 1 if problems else 0


def cmd_doctor(args) -> int:
    if getattr(args, "repair", False) or getattr(args, "restore", None) or getattr(args, "clean", False):
        return _doctor_repair(args)
    if getattr(args, "check_db", False):
        return _doctor_check_db(args)
    from .firewall.nftables import CONNTRACK_ACCT
    from .secrets import get_api_key, permission_warnings

    checks: List[tuple] = []

    def check(name: str, ok: Optional[bool], detail: str = "") -> None:
        checks.append((name, ok, detail))

    check("python >= 3.9", sys.version_info >= (3, 9), sys.version.split()[0])
    check("running as root", os.geteuid() == 0, "" if os.geteuid() == 0 else "some checks need sudo")
    nft = shutil.which("nft")
    version = ""
    if nft:
        version = subprocess.run([nft, "--version"], capture_output=True, text=True).stdout.strip()
    check("nft binary", bool(nft), version or "install the 'nftables' package")
    try:
        import netfilterqueue  # noqa: F401
        check("NetfilterQueue python module", True)
    except ImportError:
        check("NetfilterQueue python module", False, "packet inspection unavailable; pip install 'port-authority[nfqueue]'")
    mod = os.path.exists("/sys/module/nfnetlink_queue")
    check("kernel module nfnetlink_queue", mod or None, "" if mod else "not loaded yet (modprobe nfnetlink_queue)")
    try:
        with open(CONNTRACK_ACCT) as fh:
            acct = fh.read().strip() == "1"
        check("nf_conntrack_acct = 1", acct, "" if acct else "sysctl -w net.netfilter.nf_conntrack_acct=1")
    except OSError:
        check("nf_conntrack_acct = 1", None, "conntrack not loaded yet; the daemon enables it at start")
    try:
        cfg = load_config(args.config)
        check("config", True, cfg.path or "built-in defaults")
    except ConfigError as exc:
        check("config", False, str(exc))
        cfg = None
    for svc in ("firewalld", "ufw"):
        if shutil.which(svc):
            check(f"{svc} present", None, "fine: port.authority uses its own table and coexists")
    if cfg is not None:
        import glob
        damaged = sorted(glob.glob(os.path.join(cfg.general.state_dir, "*.damaged")))
        if damaged:
            check("state files", None, f"{len(damaged)} damaged file(s) were set aside and replaced by defaults or by "
                  f"their previous version: {', '.join(os.path.basename(d) for d in damaged[:5])}. Look, then delete them.")
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal") as fh:
            liberal = fh.read().strip() == "1"
    except OSError:
        liberal = False
    if liberal:
        check("conntrack", None, "net.netfilter.nf_conntrack_tcp_be_liberal is 1: the kernel then accepts TCP packets "
              "it cannot place in a connection, so a forged packet can count as coming from a proven source "
              "(docs/threat-model.md, \"Forged source addresses\"). Set it to 0 unless you need it.")
    if cfg is not None and cfg.scenarios.enabled:
        from .scenarios import postgresql_logging
        for conf, problem in postgresql_logging():
            check("postgresql logging", None, f"{conf}: {problem}")
    from .cve import kernel_status
    k = kernel_status()
    if k["reboot_pending"]:
        check(f"kernel {k['running']}", None, f"REBOOT PENDING: {k['newest_installed']} is installed but not running, "
              "so its security fixes are not active")
    elif k["known"]:
        check(f"kernel {k['running']}", True, "the newest installed kernel is the one running")
    from . import coexist
    for t in coexist.detect():
        check(f"{t['tool']} {'running' if t['running'] else 'installed'}", None, t["advice"])
    if cfg is not None and cfg.firewall.enabled and os.geteuid() == 0:
        own = (cfg.firewall.table, f"{cfg.firewall.table}_dos", f"{cfg.firewall.table}_fast")
        others = coexist.ruleset_queues(coexist.list_ruleset(), own)
        mine = {"firewall": cfg.firewall.queue_num}
        if cfg.outbound.enabled:
            mine["outbound"] = cfg.outbound.queue_num
        if cfg.dns.enabled:
            mine["dns"] = cfg.dns.queue_num
        clash = {k: q for k, q in mine.items() if q in others}
        check("NFQUEUE numbers", not clash or None,
              "no other program uses ours" if not clash else
              f"{clash} also used by another table; the daemon will pick free numbers (set them yourself to silence this)")
    if cfg is not None:
        if cfg.llm.enabled:
            provider = cfg.llm.provider
            readable = not os.path.exists(args.secrets) or os.access(args.secrets, os.R_OK)
            key = get_api_key(provider, args.secrets) if readable else None
            if key:
                check(f"LLM key for {provider}", True, "found")
            elif not readable:
                check(f"LLM key for {provider}", None, "run with sudo to check the secrets file")
            elif provider in ("ollama", "openai_compatible"):
                check(f"LLM key for {provider}", None, "not required for this provider")
            else:
                check(f"LLM key for {provider}", False, f"sudo port-authority llm set-key {provider}")
        else:
            check("LLM review", None, "disabled (set [llm] enabled = true)")
        for w in cfg.sensors.weblog:
            if any(c in w.path for c in "*?["):
                import glob as _glob
                matches = _glob.glob(w.path)
                readable = bool(matches) and all(os.access(m, os.R_OK) for m in matches)
                check(f"weblog {w.path}", readable or None,
                      f"{len(matches)} files" if readable else ("no files match yet" if not matches else
                                                                 "not readable by this user"))
                continue
            readable = os.access(w.path, os.R_OK)
            check(f"weblog {w.path}", readable or None, "" if readable else "not readable by this user")
        if cfg.sensors.authlog.enabled:
            jc = shutil.which("journalctl")
            check("auth log source", True if jc or cfg.sensors.authlog.source == "file" else False,
                  f"source={cfg.sensors.authlog.source}" + ("" if jc else " (journalctl not found; using files)"))
        if cfg.sensors.honeypot.enabled:
            import socket as _socket
            busy = []
            for port in cfg.sensors.honeypot.ports:
                probe = _socket.socket()
                try:
                    probe.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
                    probe.bind(("0.0.0.0", port))  # noqa: S104 - availability probe only
                except OSError:
                    busy.append(port)
                finally:
                    probe.close()
            check("honeypot ports", None, f"in use (will be skipped): {busy}" if busy else "all free")
        if cfg.fastpath.mode == "xdp":
            check("bpftool", bool(shutil.which(cfg.fastpath.bpftool)), "needed for fastpath.mode = xdp")
            check("XDP object", os.path.exists(cfg.fastpath.xdp_object), cfg.fastpath.xdp_object
                  + ("" if os.path.exists(cfg.fastpath.xdp_object) else " (build: make -C packaging/xdp)"))
        if cfg.fastpath.mode != "off":
            missing = [i for i in cfg.fastpath.interfaces if not os.path.exists(f"/sys/class/net/{i}")]
            check("fast-path interfaces", not missing, f"missing: {missing}" if missing else ", ".join(
                cfg.fastpath.interfaces))
        if cfg.alerts.enabled and not cfg.alerts.channels:
            check("alert channels", False, "[alerts] enabled but no [[alerts.channels]]")
        if cfg.geo.enabled and cfg.geo.mmdb_path:
            try:
                import maxminddb  # noqa: F401
                check("maxminddb module", True)
            except ImportError:
                check("maxminddb module", False, "pip install maxminddb (for geo.mmdb_path)")
    if os.geteuid() == 0:
        for w in permission_warnings(args.secrets):
            check("secrets permissions", False, w)
        if cfg is not None and cfg.fleet.enabled:
            from .secrets import get_secret
            check("fleet key", bool(get_secret("fleet", "key", args.secrets)),
                  "" if get_secret("fleet", "key", args.secrets) else "sudo port-authority fleet set-key --generate")
    try:
        _client(args).call("ping")
        check("daemon reachable", True)
    except DaemonUnavailable:
        check("daemon reachable", None, "not running")
    except ControlError as exc:
        check("daemon reachable", False, str(exc))

    if args.json:
        print(json.dumps([{"check": c, "ok": o, "detail": d} for c, o, d in checks], indent=2))
    else:
        for name, ok, detail in checks:
            mark = {True: "ok  ", False: "FAIL", None: "info"}[ok]
            print(f"[{mark}] {name}" + (f": {detail}" if detail else ""))
    return 1 if any(ok is False for _, ok, _ in checks) else 0


# ---------------------------------------------------------------------- remote commands
def _remote(args, cmd: str, render=None, **kw) -> int:
    result = _client(args).call(cmd, **kw)
    _print(result, args.json, render)
    return 0


def cmd_list(args) -> int:
    kind = args.kind
    if args.action in ("ls", "list"):
        return _remote(args, f"{kind}.list", _render_entries)
    if args.action == "add":
        if kind == "deny":
            _guard_self_lockout(args.network, args.force)
        ttl = parse_duration(args.ttl) if args.ttl else None
        res = _client(args).call(f"{kind}.add", network=args.network, comment=args.comment, ttl=ttl, force=args.force)
        for w in res.get("warnings", []):
            print(f"warning: {w}", file=sys.stderr)
        _print(res, args.json, lambda r: f"added {r['entry']['network']} to {kind} list")
        return 0
    res = _client(args).call(f"{kind}.remove", network=args.network)
    _print(res, args.json, lambda r: f"removed {r['removed']['network']} from {kind} list")
    return 0


def cmd_ban(args) -> int:
    if args.action in ("ls", "list"):
        return _remote(args, "ban.list", _render_bans)
    if args.action == "add":
        _guard_self_lockout(args.ip, args.force)
        ttl = parse_duration(args.ttl) if args.ttl else None
        return _remote(args, "ban.add",
                       lambda b: f"banned {b.get('target') or b['ip']} for {_dur(b['expires_at'] - time.time())}"
                       + (" (the whole IPv6 network: firewall.ipv6_ban_prefix)" if b.get("prefix") else ""),
                       ip=args.ip, ttl=ttl, reason=args.reason, force=args.force, ssh_client=_ssh_client_ip())
    return _remote(args, "ban.remove", lambda b: f"unbanned {b.get('target') or b['ip']}", ip=args.ip)


def cmd_events(args) -> int:
    since = time.time() - parse_duration(args.since) if args.since else None
    extra = {"technique": args.technique} if args.technique else {}
    return _remote(args, "events.list", _render_events, limit=args.limit, min_score=args.min_score, src_ip=args.ip,
                   since=since, **extra)


def cmd_event(args) -> int:
    return _remote(args, "events.get", None, id=args.id)


def cmd_mode(args) -> int:
    render = lambda r: f"mode: {r['mode']} (from {r['source']})"  # noqa: E731
    if not args.mode:
        return _remote(args, "mode.get", render)
    if args.mode == "enforce" and not args.yes and sys.stdin.isatty():
        answer = input("Enforce mode drops traffic and bans sources automatically. Continue? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("aborted")
            return 1
    return _remote(args, "mode.set", render, mode=args.mode)


def cmd_llm(args) -> int:
    if args.action in ("usage", "pause", "resume", "reset-breaker", "eval"):
        from .cli_advanced import cmd_llm_extra
        return cmd_llm_extra(args)
    if args.action == "status":
        def render(r):
            out = [f"enabled {r['enabled']}  provider {r['provider']}  model {r['model'] or '(unset)'}  "
                   f"base_url {r['base_url']}  auto-block {r['auto_block']}"]
            out += [f"  {p:18} {v['masked']:14} {v['source'] or ''}" for p, v in r["keys"].items()]
            rv = r["reviewer"]
            line = (f"  reviewed {rv.get('reviewed', 0)}  cached {rv.get('cached', 0)}  grouped {rv.get('grouped', 0)}  "
                    f"requests today {rv.get('requests_today', 0)}  tokens today {rv.get('tokens_today', 0):,} "
                    f"({rv.get('token_budget_percent', 0)}% of budget)  errors {rv.get('errors', 0)}")
            if rv.get("last_error"):
                line += f"  last error: {rv['last_error']}"
            out.append(line)
            return "\n".join(out)
        return _remote(args, "llm.status", render)
    if args.action == "test":
        return _remote(args, "llm.test", lambda r: f"{r['verdict']['verdict']} (confidence {r['verdict']['confidence']:.2f}, "
                       f"{r['verdict']['attack_type']}) in {r['latency_ms']} ms\n  {r['verdict']['reasoning']}"
                       + (f"\n  parse error: {r['verdict']['error']}" if r["verdict"].get("error") else ""))
    if args.action == "delete-key":
        return _remote(args, "llm.delete_key", lambda r: f"{'removed' if r['removed'] else 'no'} key for {r['provider']}",
                       provider=args.provider)
    # set-key: never take the key from argv (visible in `ps` and shell history)
    if args.stdin:
        key = sys.stdin.readline().strip()
    else:
        key = getpass.getpass(f"API key for {args.provider} (input hidden): ").strip()
    if not key:
        print("no key entered")
        return 1
    try:
        return _remote(args, "llm.set_key", lambda r: f"stored {r['provider']} key {r['stored']} in {r['path']}",
                       provider=args.provider, key=key)
    except DaemonUnavailable:
        if os.geteuid() != 0:
            raise
        from .secrets import mask, set_api_key
        set_api_key(args.provider, key, args.secrets)
        print(f"daemon not running; stored {args.provider} key {mask(key)} directly in {args.secrets}")
        return 0


def cmd_mark(args) -> int:
    res = _client(args).call("events.mark", id=args.id, label=args.label, suppress=args.suppress,
                             suppress_port_only=args.port_only, allow_source=args.allow_source)
    _print(res, args.json, lambda r: f"event {r['event']}: " + "; ".join(r["done"]))
    return 0


def cmd_suppress(args) -> int:
    if args.action in ("ls", "list"):
        return _remote(args, "suppress.list", lambda rows: _table(
            [[r["rule_id"], r["dst_port"] or "any", r["added_by"], _ago(r["added_at"]), r["comment"]] for r in rows],
            ["RULE", "PORT", "BY", "ADDED", "COMMENT"]))
    return _remote(args, "suppress.remove", lambda r: "suppression removed", rule_id=args.rule_id, dst_port=args.port)


def cmd_intel(args) -> int:
    if args.action == "status":
        return _remote(args, "intel.status", lambda rows: _table(
            [[f["name"], f["direction"], f["entries"], f["dropped"], _ago(f["last_success"]), f["last_error"] or ""]
             for f in rows], ["FEED", "DIRECTION", "ENTRIES", "SANITIZED", "UPDATED", "ERROR"]))
    if args.action == "update":
        return _remote(args, "intel.update", lambda r: "\n".join(f"{k}: {v}" for k, v in r.items()), feed=args.feed)
    return _remote(args, "intel.check", lambda r: "\n".join(f"{k:9} {v}" for k, v in r.items()), ip=args.ip)


def cmd_geo(args) -> int:
    if args.action == "update":
        return _remote(args, "geo.update", lambda r: "\n".join(f"{k}: {v}" for k, v in r.items()) or "up to date")
    return _remote(args, "geo.status", None)


def cmd_ja4(args) -> int:
    return _remote(args, "ja4.top", lambda rows: _table([[r["count"], r["ja4"], r["status"]] for r in rows],
                                                         ["COUNT", "JA4", "LIST"]), limit=args.limit)


def cmd_alerts(args) -> int:
    if args.action == "test":
        return _remote(args, "alerts.test", lambda r: "\n".join(f"{k}: {v}" for k, v in r.items()) or
                       "no channels configured ([[alerts.channels]])")
    return _remote(args, "alerts.status", None)


SECRET_TABLES = ("api_keys", "alert_secrets", "fleet", "integrations")


def _read_secret(prompt: str, from_stdin: bool) -> str:
    value = sys.stdin.readline().strip() if from_stdin else getpass.getpass(prompt).strip()
    if not value:
        raise SystemExit("nothing entered")
    return value


def cmd_secret(args) -> int:
    if args.action in ("ls", "list"):
        return _remote(args, "secret.list", lambda r: "\n".join(
            f"[{t}]\n" + ("\n".join(f"  {n} = {m}" for n, m in v.items()) or "  (empty)") for t, v in r.items()))
    if args.action in ("rm", "delete"):
        return _remote(args, "secret.delete", lambda r: "removed" if r["removed"] else "not found",
                       table=args.table, name=args.name)
    value = _read_secret(f"value for {args.table}.{args.name} (input hidden): ", args.stdin)
    try:
        return _remote(args, "secret.set", lambda r: f"stored {r['table']}.{r['name']}", table=args.table,
                       name=args.name, value=value)
    except DaemonUnavailable:
        if os.geteuid() != 0:
            raise
        from .secrets import set_secret
        set_secret(args.table, args.name, value, args.secrets)
        print(f"daemon not running; stored {args.table}.{args.name} directly in {args.secrets}")
        return 0


def cmd_digest(args) -> int:
    return _remote(args, "digest.run", lambda r: f"{r['title']}\n\n{r['text']}\n\n(saved to {r['path']}, "
                   f"{'LLM' if r['source'] == 'llm' else 'template'} summary)", send=args.send)


def cmd_dashboard(args) -> int:
    return _remote(args, "dashboard.login", lambda r: f"Open within 5 minutes (single use, role: {r['role']}):\n"
                   f"  {r['url']}\nRemote server? First: ssh -L 9878:127.0.0.1:9878 <server>")


def cmd_fleet(args) -> int:
    if args.action == "status":
        return _remote(args, "fleet.status", None)
    if args.action == "sync":
        return _remote(args, "fleet.sync", lambda r: "\n".join(f"{k}: {v}" for k, v in r.items()))
    from .daemon import generate_fleet_key
    if args.generate:
        key = generate_fleet_key()
        print("New fleet key (store the SAME key on every node; it is shown only once):")
        print(f"  {key}")
        print("On the other nodes run: sudo port-authority fleet set-key --stdin   and paste it.")
    else:
        key = _read_secret("fleet key (input hidden): ", args.stdin)
    if len(key) < 32:
        raise SystemExit("the fleet key must be at least 32 characters (use --generate)")
    try:
        return _remote(args, "secret.set", lambda r: "fleet key stored; restart the daemon to apply",
                       table="fleet", name="key", value=key)
    except DaemonUnavailable:
        if os.geteuid() != 0:
            raise
        from .secrets import set_secret
        set_secret("fleet", "key", key, args.secrets)
        print(f"daemon not running; stored the fleet key in {args.secrets}")
        return 0


def cmd_replay(args) -> int:
    from .replay import ReplayError, replay
    try:
        cfg = load_config(args.config)  # a missing default config already yields the built-in defaults
    except ConfigError as exc:
        # Never fall back silently: a dry run against the wrong settings says nothing about your own config.
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        report = replay(cfg, args.file, fmt=args.format, mode=args.mode, limit=args.limit)
    except (ReplayError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    def render(r):
        c = r["counts"]
        out = [f"{r['file']} ({r['format']}, mode {r['mode']}) in {r['seconds']}s",
               "  input       " + "  ".join(f"{k} {v}" for k, v in c.items()),
               f"  events      {r['events']} (would block {r['would_block_events']})"]
        if r["would_ban_sources"]:
            out.append(f"\nWould block/ban {len(r['would_ban_sources'])} source(s):")
            out.append(_table([[s["ip"], s["events"], s["max_score"], s["reason"][:70]]
                               for s in r["would_ban_sources"][:args.show]], ["SOURCE", "EVENTS", "MAX", "REASON"]))
        if r["review_band"]:
            out.append("\nBorderline (review) - check these for false positives before enforcing:")
            out.append(_table([[e["src_ip"], e["score"], e["reason"][:50], e["excerpt"].replace("\n", " | ")[:60]]
                               for e in r["review_band"][:args.show]], ["SOURCE", "SCORE", "REASON", "EXCERPT"]))
        if r["top_rules"]:
            out.append("\nTop rules: " + "; ".join(f"{x['rule']} x{x['n']}" for x in r["top_rules"][:8]))
        return "\n".join(out)
    _print(report, args.json, render)
    return 0



def cmd_simple(cmd: str, render=None):
    def run(args) -> int:
        return _remote(args, cmd, render)
    return run


# ---------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    def add_common(parser: argparse.ArgumentParser, suppress: bool) -> None:
        # Accept global options both before and after the subcommand
        # (e.g. `port-authority daemon --config X`, as used by the systemd unit).
        def d(value):
            return argparse.SUPPRESS if suppress else value
        parser.add_argument("--config", "-c", default=d(os.environ.get("PA_CONFIG")),
                            help="config file (default /etc/port-authority/config.toml)")
        parser.add_argument("--secrets", default=d(os.environ.get("PA_SECRETS", str(DEFAULT_SECRETS_PATH))),
                            help="secrets file")
        parser.add_argument("--socket", default=d(os.environ.get("PA_SOCKET")), help="control socket path")
        parser.add_argument("--json", action="store_true", default=d(False), help="machine-readable output")

    common = argparse.ArgumentParser(add_help=False)
    add_common(common, suppress=True)

    def sp(subparsers, *args, **kwargs):
        return subparsers.add_parser(*args, parents=[common], **kwargs)

    p = argparse.ArgumentParser(prog="port-authority", description=f"{APP_NAME}: AI-assisted intrusion filter")
    add_common(p, suppress=False)
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    sp(sub, "daemon", help="run the daemon (root; normally started by systemd/OpenRC)").set_defaults(func=cmd_daemon)
    sp(sub, "status", help="show daemon status").set_defaults(func=cmd_simple("status", _render_status))
    sp(sub, "whoami", help="show your role").set_defaults(
        func=cmd_simple("whoami", lambda r: f"{r['user']} (uid {r['uid']}): {r['role']}"))

    for kind, desc in (("allow", "trusted sources that skip inspection"), ("deny", "sources that are always dropped")):
        kp = sp(sub, kind, help=f"manage the {kind} list ({desc})")
        ksub = kp.add_subparsers(dest="action", required=True)
        sp(ksub, "ls", aliases=["list"], help="show entries")
        a = sp(ksub, "add", help="add an address or CIDR (admin)")
        a.add_argument("network")
        a.add_argument("--comment", default="")
        a.add_argument("--ttl", help="expire after e.g. 30m, 12h, 7d")
        a.add_argument("--force", action="store_true", help="allow very broad ranges / your own address")
        r = sp(ksub, "rm", aliases=["remove"], help="remove an entry (admin)")
        r.add_argument("network")
        kp.set_defaults(func=cmd_list, kind=kind)

    bp = sp(sub, "ban", help="manage temporary bans")
    bsub = bp.add_subparsers(dest="action", required=True)
    sp(bsub, "ls", aliases=["list"])
    ba = sp(bsub, "add", help="ban an address (admin)")
    ba.add_argument("ip")
    ba.add_argument("--ttl", help="duration (default firewall.ban_duration)")
    ba.add_argument("--reason", default="manual")
    ba.add_argument("--force", action="store_true")
    br = sp(bsub, "rm", aliases=["remove"], help="lift a ban (admin)")
    br.add_argument("ip")
    bp.set_defaults(func=cmd_ban)

    ep = sp(sub, "events", help="recent security events")
    ep.add_argument("-n", "--limit", type=int, default=30)
    ep.add_argument("--min-score", type=int, default=0)
    ep.add_argument("--ip")
    ep.add_argument("--since", help="e.g. 1h, 24h, 7d")
    ep.add_argument("--technique", help="MITRE ATT&CK technique, e.g. T1190")
    ep.set_defaults(func=cmd_events)
    e1 = sp(sub, "event", help="show one event in full")
    e1.add_argument("id", type=int)
    e1.set_defaults(func=cmd_event)

    pp = sp(sub, "protection", help="show or set protection: on | monitor | auto (monitor, then on) | off | default")
    pp.add_argument("value", nargs="?", choices=["on", "monitor", "auto", "monitor-then-on", "off", "custom", "default"])
    pp.add_argument("-y", "--yes", action="store_true")
    pp.set_defaults(func=cmd_protection)

    ip = sp(sub, "inventory", help="what was installed/running/listening at setup, and what is new since")
    ip.add_argument("action", nargs="?", default="show", choices=["show", "check", "accept", "scan"])
    ip.set_defaults(func=cmd_inventory)

    mp = sp(sub, "mode", help="advanced: monitor | selective | enforce | default (admin to set)")
    mp.add_argument("mode", nargs="?", choices=["monitor", "selective", "enforce", "default"])
    mp.add_argument("-y", "--yes", action="store_true")
    mp.set_defaults(func=cmd_mode)

    lp = sp(sub, "llm", help="LLM provider keys and review status")
    lsub = lp.add_subparsers(dest="action", required=True)
    sp(lsub, "status")
    sp(lsub, "test", help="send a sample event to the configured LLM (admin)")
    ev = sp(lsub, "eval", help="measure the configured LLM on requests whose answer is known (admin)")
    ev.add_argument("--limit", type=int, default=0, help="use only this many cases (default: all 60 built-in ones)")
    ev.add_argument("--mine", action="store_true", help="use the events you marked fp / tp instead of the built-in cases")
    ev.add_argument("--file", help="your own cases, one JSON object per line: {\"label\": \"malicious\"|\"benign\", "
                                   "\"text\": \"...\", \"port\": 80}")
    ev.add_argument("--no-wait", action="store_true", help="start it and return; look later with --status")
    ev.add_argument("--status", action="store_true", help="show the running or the last evaluation; start nothing")
    ev.add_argument("--cancel", action="store_true", help="stop the running evaluation")
    ev.add_argument("--details", action="store_true", help="list every case the model got wrong")
    sk = sp(lsub, "set-key", help="store an API key (root): prompts, never pass keys as arguments")
    sk.add_argument("provider", choices=PROVIDERS)
    sk.add_argument("--stdin", action="store_true", help="read the key from stdin (for automation)")
    dk = sp(lsub, "delete-key", help="remove a stored API key (root)")
    dk.add_argument("provider", choices=PROVIDERS)
    lp.set_defaults(func=cmd_llm)

    sp(sub, "reload", help="reload config.toml (admin)").set_defaults(
        func=cmd_simple("config.reload", lambda r: "reloaded" + "".join(f"\nnote: {n}" for n in r["notes"])))
    ap = sp(sub, "audit", help="admin action audit log (admin)")
    ap.add_argument("-n", "--limit", type=int, default=30)
    ap.set_defaults(func=lambda a: _remote(a, "audit.list", lambda rows: _table(
        [[r["id"], _ago(r["ts"]), r["user"], r["role"] or "-", r["command"], "ok" if r["ok"] else "FAILED",
          r["detail"][:50]] for r in rows], ["ID", "TIME", "USER", "ROLE", "COMMAND", "RESULT", "DETAIL"]), limit=a.limit))

    fp = sp(sub, "firewall", help="re-apply or remove the nftables table (admin/root)")
    fsub = fp.add_subparsers(dest="action", required=True)
    sp(fsub, "reapply").set_defaults(func=cmd_simple("firewall.reapply"))
    sp(fsub, "teardown").set_defaults(func=cmd_simple("firewall.teardown"))

    an = sp(sub, "analyze", help="score a payload offline (no daemon needed); '-' reads stdin")
    an.add_argument("text")
    an.set_defaults(func=cmd_analyze)
    cc = sp(sub, "check-config", help="validate a config file")
    cc.add_argument("path", nargs="?")
    cc.set_defaults(func=cmd_check_config)
    dp = sp(sub, "doctor", help="check the environment and installation; --repair restores set-aside state files")
    dp.add_argument("--check-db", action="store_true", help="run SQLite's structure check on the event database")
    dp.add_argument("--repair", action="store_true",
                    help="list state files that were set aside as damaged and what can be restored (changes nothing)")
    dp.add_argument("--restore", metavar="FILE", help="with --repair: put FILE's previous version back (daemon stopped)")
    dp.add_argument("--from", dest="source", choices=["bak", "damaged"], default="bak",
                    help="with --restore: the previous version (.bak, default) or the set-aside file (.damaged)")
    dp.add_argument("--clean", action="store_true", help="with --repair: delete the set-aside and replaced files")
    dp.set_defaults(func=cmd_doctor)
    sp(sub, "panic", help="EMERGENCY: remove all port.authority nftables rules (root)").set_defaults(func=cmd_panic)
    tp = sp(sub, "train", help="train the inline model from seed data, JSONL files and/or collected feedback")
    tp.add_argument("--data", action="append", help="JSONL {text,label} file (repeatable)")
    tp.add_argument("--test", action="append", help="held-out JSONL file for metrics (repeatable)")
    tp.add_argument("--with-seed", action="store_true", help="include the built-in synthetic seed dataset")
    tp.add_argument("--feedback", nargs="?", const="", default=None,
                    help="include labeled feedback (default: <state_dir>/feedback.jsonl)")
    tp.add_argument("--out", required=True, help="output path (.json or .json.gz)")
    tp.add_argument("--epochs", type=int, default=8)
    tp.set_defaults(func=cmd_train)

    mk = sp(sub, "mark", help="label an event: fp (false positive) or tp (true positive) (admin)")
    mk.add_argument("label", choices=["fp", "tp"])
    mk.add_argument("id", type=int)
    mk.add_argument("--suppress", action="store_true", help="fp: stop the rules that fired from firing again")
    mk.add_argument("--port-only", action="store_true", help="with --suppress: only on this event's port")
    mk.add_argument("--allow-source", action="store_true", help="fp: also allowlist the source address")
    mk.set_defaults(func=cmd_mark)

    su = sp(sub, "suppress", help="rule suppressions created from false positives")
    susub = su.add_subparsers(dest="action", required=True)
    sp(susub, "ls", aliases=["list"])
    sr = sp(susub, "rm", aliases=["remove"], help="remove a suppression (admin)")
    sr.add_argument("rule_id")
    sr.add_argument("--port", type=int)
    su.set_defaults(func=cmd_suppress)

    ip_ = sp(sub, "intel", help="threat-intelligence blocklists")
    isub = ip_.add_subparsers(dest="action", required=True)
    sp(isub, "status")
    iu = sp(isub, "update", help="download feeds now (admin)")
    iu.add_argument("feed", nargs="?")
    ic = sp(isub, "check", help="look an address up in feeds, geo data and lists")
    ic.add_argument("ip")
    ip_.set_defaults(func=cmd_intel)

    gp = sp(sub, "geo", help="country / ASN rules")
    gsub = gp.add_subparsers(dest="action", required=True)
    sp(gsub, "status")
    sp(gsub, "update", help="download country/ASN data now (admin)")
    gp.set_defaults(func=cmd_geo)

    jp = sp(sub, "ja4", help="most common TLS client fingerprints (JA4) seen")
    jp.add_argument("-n", "--limit", type=int, default=25)
    jp.set_defaults(func=cmd_ja4)

    ap2 = sp(sub, "alerts", help="alert channels")
    asub = ap2.add_subparsers(dest="action", required=True)
    sp(asub, "status")
    sp(asub, "test", help="send a test alert to every channel (admin)")
    ap2.set_defaults(func=cmd_alerts)

    sc = sp(sub, "secret", aliases=["secrets"], help="webhook URLs, bot tokens, SMTP passwords (root)")
    scsub = sc.add_subparsers(dest="action", required=True)
    sp(scsub, "ls", aliases=["list"])
    ss = sp(scsub, "set", help="store a secret: prompts, never pass secrets as arguments")
    ss.add_argument("table", choices=SECRET_TABLES)
    ss.add_argument("name")
    ss.add_argument("--stdin", action="store_true")
    sd = sp(scsub, "rm", aliases=["delete"])
    sd.add_argument("table", choices=SECRET_TABLES)
    sd.add_argument("name")
    sc.set_defaults(func=cmd_secret)

    dg = sp(sub, "digest", help="produce the security digest now (admin)")
    dg.add_argument("--send", action="store_true", help="also deliver it through the alert channels")
    dg.set_defaults(func=cmd_digest)

    db = sp(sub, "dashboard", help="web dashboard")
    dbsub = db.add_subparsers(dest="action", required=True)
    sp(dbsub, "login", help="print a one-time login link (carries your role)")
    db.set_defaults(func=cmd_dashboard)

    fp_ = sp(sub, "fleet", help="share bans between servers")
    fsub2 = fp_.add_subparsers(dest="action", required=True)
    sp(fsub2, "status")
    sp(fsub2, "sync", help="pull bans from all peers now (admin)")
    fk = sp(fsub2, "set-key", help="store the shared fleet key (root)")
    fk.add_argument("--generate", action="store_true", help="create a new random key and print it once")
    fk.add_argument("--stdin", action="store_true")
    fp_.set_defaults(func=cmd_fleet)

    rp = sp(sub, "replay", help="dry run: feed a log file or pcap through the current config (no daemon needed)")
    rp.add_argument("file")
    rp.add_argument("--format", default="auto", choices=["auto", "combined", "json", "authlog", "pcap"])
    rp.add_argument("--mode", choices=["monitor", "enforce"])
    rp.add_argument("--limit", type=int, help="stop after N lines/packets")
    rp.add_argument("--show", type=int, default=15, help="rows to show per table")
    rp.set_defaults(func=cmd_replay)

    from .cli_advanced import register
    register(sub, sp, lsub)
    from .cli_protect import register as register_protect
    register_protect(sub, sp)
    from .cli_setup import register as register_setup
    register_setup(sub, sp)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    streams = (sys.stdout, sys.stderr)
    if not getattr(args, "json", False):
        # Events hold text chosen by attackers. Printed raw, an escape sequence in a request path could
        # clear the screen or rewrite what is shown; --json output escapes such characters by itself.
        from .textsafe import SafeStream
        sys.stdout, sys.stderr = SafeStream(sys.stdout), SafeStream(sys.stderr)
    try:
        return int(args.func(args) or 0)
    except ControlError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (ConfigError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except EOFError:
        print("error: this command asks a question and got no input; run it in a terminal", file=sys.stderr)
        return 1
    finally:
        sys.stdout, sys.stderr = streams
