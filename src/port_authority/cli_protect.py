"""CLI commands for the protection add-ons (registered by cli.build_parser)."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Callable, List


def _cli():
    from . import cli
    return cli


def _remote(args, cmd: str, render=None, **kwargs) -> int:
    return _cli()._remote(args, cmd, render, **kwargs)


def _table(rows: List[list], headers: List[str]) -> str:
    return _cli()._table(rows, headers)


def _ago(ts) -> str:
    return _cli()._ago(ts) if ts else "never"


def _source(src: str) -> str:
    if src.startswith(("https://", "file://")):
        return src
    p = os.path.abspath(src)
    if not os.path.exists(p):
        raise SystemExit(f"{src}: no such file or directory")
    return p


# ---------------------------------------------------------------------- status line
def render_protect_status(p: dict) -> List[str]:
    out = []
    bits = []
    px = p.get("proxy") or {}
    if px.get("enabled"):
        bits.append(f"proxy hook {px.get('listen')} (allowed {px.get('allowed', 0)}, challenged {px.get('challenged', 0)}, "
                    f"blocked {px.get('blocked', 0)})")
    if (p.get("crs") or {}).get("enabled"):
        bits.append(f"CRS {p['crs']['rules']} rules")
    if (p.get("api") or {}).get("enabled"):
        bits.append(f"API specs {len(p['api'].get('specs') or [])}, {p['api'].get('violations', 0)} violations")
    if bits:
        out.append("  web         " + "; ".join(bits))
    bits = []
    fim = p.get("fim") or {}
    if fim.get("enabled"):
        bits.append(f"FIM {fim.get('baseline_files', 0)} files, {fim.get('alerts', 0)} alerts"
                    + (" (realtime)" if fim.get("realtime") else ""))
    mal = p.get("malware") or {}
    if mal.get("enabled"):
        eng = [k for k, v in (mal.get("engines") or {}).items() if v is True]
        bits.append(f"malware scan [{', '.join(eng)}] {mal.get('findings', 0)} findings, "
                    f"{mal.get('quarantined', 0)} quarantined")
    if bits:
        out.append("  host        " + "; ".join(bits))
    sc = p.get("scenarios") or {}
    if sc.get("enabled"):
        out.append(f"  scenarios   {', '.join(sc.get('packs') or []) or 'none detected'}  ({sc.get('reports', 0)} "
                   f"detections)")
    ed = p.get("edge") or {}
    if ed.get("enabled"):
        res = ed.get("results") or {}
        out.append("  edge        " + ", ".join(f"{k} {'ok' if v.get('ok') else 'ERROR'}" for k, v in res.items())
                   + f"  ({ed.get('pending', 0)} addresses)")
    kp = p.get("k8s_policies") or {}
    if kp.get("policies") is not None and "enabled" not in kp:
        out.append(f"  k8s policy  {len(kp['policies'])} policies, {kp.get('exec_violations', 0)} exec violations, "
                   f"{kp.get('egress_violations', 0)} egress violations")
    sh = p.get("shields") or {}
    if sh.get("enabled"):
        line = (f"  shields     {len(sh.get('active') or [])} of 6 active ({sh.get('blocking', 0)} blocking); "
                f"{sh.get('blocked', 0)} blocked, {sh.get('counted', 0)} counted")
        if sh.get("unavailable"):
            line += f"; unavailable: {', '.join(sh['unavailable'])} (port-authority shields)"
        out.append(line)
    au = p.get("autonomy") or {}
    if au and (au.get("configured") != "manual"):
        state = au["level"] if au["level"] == au["configured"] else f"manual (configured {au['configured']}, stopped)"
        out.append(f"  autonomy    {state}: {au['actions_last_hour']} actions in the last hour (port-authority autonomy)")
    hp = p.get("hotpatch") or {}
    if hp:
        out.append(f"  hotpatch    {hp['applied']} applied" + (f", {hp['errors']} failed" if hp["errors"] else "")
                   + " (port-authority hotpatch)")
    cs = p.get("crowdsec") or {}
    if cs:
        out.append(f"  crowdsec    {cs['enforced']} networks from {cs['decisions']} decisions"
                   + (f"  !! {cs['last_error']}" if cs.get("last_error") else ""))
    for t in p.get("coexisting") or []:
        if t["running"]:
            out.append(f"  also here   {t['tool']} (port-authority doctor says how they fit together)")
    for name, q in (p.get("queue_remap") or {}).items():
        out.append(f"  NFQUEUE     {name} moved to queue {q}: its usual number is used by another program")
    dos = p.get("dos") or {}
    if dos and dos.get("mode") != "off":
        state = dos["state"] if dos["state"] in ("block", "count") else f"!! {dos['state']}"
        out.append(f"  dos guard   {state}: cap {dos['max_connections'] or 'off'} connections/source, "
                   f"{dos['syn_rate'] or 'no'} new; over cap {dos['over_connection_cap']}, over rate {dos['over_syn_rate']}"
                   + ("  SYN FLOOD" if dos.get("syn_flood") else ""))
    prof = p.get("profile") or {}
    if prof.get("profile") == "lite":
        out.append(f"  profile     lite ({prof.get('ram_mb')} MB RAM, {prof.get('cpus')} CPU): {len(prof.get('changes') or [])} "
                   "settings turned down (port-authority profile)")
    up = p.get("update") or {}
    if up.get("update_available"):
        out.append(f"  UPDATE      {up['latest']} is available (running {up['running']}): {up.get('url')}")
    am = p.get("automode") or {}
    if am.get("emergency"):
        em = am["emergency"]
        out.append(f"  EMERGENCY   enforce mode until {time.strftime('%H:%M', time.localtime(em['until']))}: "
                   f"{em.get('reason', '')[:90]}  (end now: port-authority mode {em.get('previous', 'monitor')})")
    a = p.get("assessment")
    if a:
        out.append(f"  hardening   configuration score {a['score']}% ({a['failed']} checks failing; "
                   f"port-authority compliance assess)")
    return out


# ---------------------------------------------------------------------- renderers
def render_crs(r: dict) -> str:
    if not r.get("loaded"):
        return "no OWASP CRS rules imported (port-authority crs import https://github.com/coreruleset/coreruleset/" \
               "archive/refs/tags/vX.Y.Z.tar.gz)"
    out = [f"{r['loaded']} CRS rules (paranoia level {r.get('paranoia_level')}) from {r.get('source')} "
           f"({_ago(r.get('imported_at'))}), {r.get('disabled', 0)} disabled, {r.get('matches', 0)} matches since start"
           + ("" if r.get("enabled") else "  [crs] enabled = false")]
    if r.get("skipped"):
        out.append("  not translated: " + ", ".join(f"{k} {v}" for k, v in list(r["skipped"].items())[:8]))
    return "\n".join(out)


def render_fim(r: dict) -> str:
    if not r.get("enabled", True) and "baseline_files" not in r:
        return "file integrity monitoring is disabled ([fim] enabled = false)"
    if "files" in r and "baseline_files" not in r:  # scan result
        return (f"{'baseline created: ' if r.get('baseline_created') else ''}{r['files']} files, {r.get('changes', 0)} "
                f"changes ({r.get('seconds')}s)")
    out = [f"FIM: {r['baseline_files']} files in the baseline, last scan {_ago(r.get('last_scan'))}, "
           f"realtime {'on (' + str(r.get('watches')) + ' directories)' if r.get('realtime') else 'off'}; "
           f"{r.get('alerts', 0)} alerts, {r.get('package_updates', 0)} package updates recognised"]
    if r.get("error"):
        out.append(f"  ! {r['error']}")
    for c in r.get("recent") or []:
        out.append(f"  {_ago(c['ts']):>8}  {c['score']:>3}  {c['reasons'][0][:110]}")
    return "\n".join(out)


def render_findings(r: dict) -> str:
    if "findings" in r and isinstance(r["findings"], list):
        out = [f"checked {r['files_checked']} files in {r['seconds']}s: {len(r['findings'])} findings"]
        for f in r["findings"]:
            out.append(f"  {f['score']:>3}  {f['path']}  {f['reasons'][0]}" + (f"  [quarantined {f['quarantined']}]"
                                                                              if f.get("quarantined") else ""))
        return "\n".join(out)
    eng = r.get("engines") or {}
    out = [f"malware scanning {'on' if r.get('enabled') else 'off (on-demand scans still work)'}; engines: "
           + ", ".join(f"{k} {'yes' if v is True else 'no'}" for k, v in eng.items() if not k.endswith("error")),
           f"  {r.get('files', 0)} files scanned, {r.get('findings', 0)} findings, {r.get('quarantined_files', 0)} in "
           f"quarantine{'' if r.get('quarantine') else ' (quarantine off)'}; last scan {_ago(r.get('last_scan'))}"]
    if eng.get("yara_error"):
        out.append(f"  ! {eng['yara_error']}")
    for f in r.get("recent") or []:
        out.append(f"  {_ago(f['ts']):>8}  {f['score']:>3}  {f['path']}  {f['reasons'][0][:80]}")
    return "\n".join(out)


def render_assessment(r: dict) -> str:
    out = [f"configuration score {r['score']}%  ({r['passed']} passed, {r['failed']} failed)"]
    icon = {"pass": "ok  ", "fail": "FAIL", "n/a": "n/a ", "skipped": "skip", "error": "ERR "}
    for c in r["checks"]:
        out.append(f"  {icon.get(c['status'], c['status'])}  {c['id']}  {c['title']}  - {c['evidence']}")
        if c["status"] == "fail":
            out.append(f"        fix: {c['remediation']}")
    return "\n".join(out)


def render_attack(r: dict) -> str:
    if not r["techniques"]:
        return f"no ATT&CK-tagged events in the last {r['days']} days"
    return _table([[t["id"], t["name"], t["tactic"], t["events"]] for t in r["techniques"]],
                  ["TECHNIQUE", "NAME", "TACTIC", "EVENTS"])


def render_discovered(rows: list) -> str:
    if not rows:
        return "no API endpoints observed yet (traffic must pass the proxy hook)"
    return _table([[r["method"], r["path"][:60], r["count"], {True: "yes", False: "NO", None: "-"}[r["documented"]],
                    ",".join(r["query_params"])[:30], ",".join(r["status"]) or "-", _ago(r.get("last_seen"))]
                   for r in rows], ["METHOD", "PATH", "SEEN", "IN SPEC", "QUERY", "STATUS", "LAST"])


def render_scenarios(r: dict) -> str:
    if not r.get("enabled", True) and "packs" not in r:
        return "scenarios are disabled ([scenarios] enabled = false)"
    out = [f"{r.get('lines', 0)} log lines, {r.get('matches', 0)} matches, {r.get('reports', 0)} detections"]
    for p in r.get("packs") or []:
        src = ", ".join(p["logs"]) or ("journald: " + ", ".join(p["journal_units"]) if p["journal_units"] else
                                       "NO LOG FOUND (set scenarios.log_overrides)")
        out.append(f"  {p['name']:<12} {p['scenarios']} scenarios  <- {src}")
    for k, v in (r.get("hits") or {}).items():
        out.append(f"  {v:>5}  {k}")
    for e in r.get("errors") or []:
        out.append(f"  ! {e}")
    return "\n".join(out)


def render_edge(r: dict) -> str:
    if not r.get("enabled", True) and "results" not in r:
        return "edge push is disabled ([edge] enabled = false)"
    out = [f"{r.get('pending', 0)} addresses to push to {', '.join(r.get('providers') or [])}"]
    for name, v in (r.get("results") or {}).items():
        out.append(f"  {name:<11} " + (f"ok {_ago(v['ts'])}: +{v.get('added', 0)} -{v.get('removed', 0)} "
                                       f"({v.get('total', 0)} total)" if v.get("ok") else f"ERROR: {v.get('error')}"))
    return "\n".join(out)


def render_readiness(r: dict) -> str:
    out = [f"{r['verdict'].upper()}: {r['why']}"]
    if r.get("emergency"):
        out.append(f"  emergency enforce is active: {r['emergency'].get('reason', '')}")
    if r["mode"] != "enforce":
        out.append(f"  in {r['mode']} mode for {r['days']} days: would have blocked {r['would_block']} requests from "
                   f"{r['sources']} sources")
        out.append(f"  reviewed: {r['false_positives']} false positives, {r['confirmed']} confirmed attacks, "
                   f"{r['unreviewed']} not reviewed")
        if r["mode"] == "monitor":
            out.append(f"  selective mode would block {r['selective_would_block']} of them")
        for title, key in (("most common", "top_reasons"), ("marked false positive", "false_positive_reasons")):
            if r[key]:
                out.append(f"  {title}:")
                out += [f"    {n:>6}  {reason}" for reason, n in r[key]]
        if r["top_sources"]:
            out.append("  top sources: " + ", ".join(f"{ip} ({n})" for ip, n in r["top_sources"][:5]))
    out += [f"  -> {s}" for s in r["next_steps"]]
    if r.get("summary"):
        out += ["", "  LLM summary: " + r["summary"]]
    elif r.get("summary_error"):
        out.append(f"  (no LLM summary: {r['summary_error']})")
    return "\n".join(out)


def render_model_report(r: dict) -> str:
    if not r.get("enabled"):
        return r["why"]
    out = [f"{r['verdict'].upper()}: {r['why']}"]
    tp, fp = r["confirmed_attacks"], r["false_positives"]

    def pct(v):
        return "-" if v is None else f"{v:.0%}"
    out.append(f"  attacks you confirmed ({tp['n']}): the model flagged {tp['model']} ({pct(r['catch_rate'])}); "
               f"{tp['model_only']} of them no signature caught")
    out.append(f"  false positives you marked ({fp['n']}): the model flagged {fp['model']} ({pct(r['false_alarm_rate'])}); "
               f"signatures fired on {fp['rules']}")
    ts = r["training_samples"]
    out.append(f"  training samples collected: {ts['malicious']} malicious, {ts['benign']} benign "
               f"({ts['from_llm']} from the LLM), {ts.get('pending_review', 0)} waiting for review")
    out += [f"  -> {s}" for s in r["next_steps"]]
    out.append(f"  note: {r['caveat']}")
    return "\n".join(out)


def render_profile(s: dict) -> str:
    p = (s.get("protect") or {}).get("profile") or {}
    out = [f"profile: {p.get('profile')} (setting: {p.get('setting')}; {p.get('ram_mb')} MB RAM, {p.get('cpus')} CPU)"]
    out += [f"  - {c}" for c in p.get("changes") or []] or ["  nothing was turned down"]
    out += [f"  ! {n}" for n in p.get("notes") or []]
    if p.get("profile") == "lite":
        out.append("  settings you set yourself in config.toml are never changed; force with [general] profile = \"full\"")
    return "\n".join(out)


def render_update(r: dict) -> str:
    if not r.get("repo") or not r.get("enabled"):
        return "update checks are off: set [updates] enabled = true (docs/updates.md)"
    if r.get("error"):
        out = [f"running {r['running']}; {r['error']}"]
    elif r.get("latest") is None:
        out = [f"running {r['running']}; not checked yet (sudo port-authority update --now)"]
    elif r["update_available"]:
        out = [f"UPDATE AVAILABLE: {r['latest']} (running {r['running']})", f"  {r['url']}"]
    else:
        out = [f"up to date: running {r['running']}, latest release {r['latest']}"]
    method = r.get("install_method")
    if method == "installer":
        out.append("automatic installs: " + ("on (port-authority-update.timer; off: sudo port-authority update --auto off)"
                                             if r.get("auto_install") else
                                             "off (on: sudo port-authority update --auto on; now: --install)"))
    elif method:
        out.append("automatic installs: not on this host (installed as a " + ("distribution package" if method == "package"
                   else "container" if method == "container" else "custom install") + "); update it the way you installed it")
    last = r.get("last_install")
    if last:
        out.append(f"last install: {last['outcome']} {_ago(last.get('at'))}: {last.get('message')}")
    run = r.get("last_run")
    if run:
        out.append(f"last check by the timer: {_ago(run.get('at'))}: {run.get('message')}")
    return "\n".join(out)


def cmd_update(args) -> int:
    """Read-only questions go to the daemon. Installing and the off switch act on this host and need root."""
    if not (args.install or args.run or args.auto):
        return _remote(args, "update.check" if args.now else "update.status", render_update)
    from pathlib import Path

    from .config import DEFAULT_CONFIG_PATH, load_config
    from .selfupdate import UpdateError, Updater, set_auto_install
    if os.geteuid() != 0:
        print("error: run this with sudo", file=sys.stderr)
        return 2
    cfg_path = Path(args.config) if args.config else DEFAULT_CONFIG_PATH
    if args.auto:
        target = set_auto_install(cfg_path, args.auto == "on")
        print(f"automatic installs are {args.auto} (written to {target})")
        return 0
    cfg = load_config(cfg_path)
    up = Updater(cfg.updates, cfg_path, Path(cfg.general.state_dir), socket_path=cfg.general.socket_path)
    try:
        res = up.run_once(force=args.install)
    except UpdateError as exc:
        print(f"update: {exc}", file=sys.stderr)
        return 1
    print(res["message"])
    return 1 if res["outcome"] in ("failed", "rolled_back", "refused") else 0


def render_proposal(p: dict) -> str:
    f = p["fields"]
    what = (f"{f['java_class']}.{f['method']}{f['descriptor']}" if f["runtime"] == "jvm" else f["target"])
    out = [f"{p['id']}  [{p['state']}]  {f['runtime']}  {what}  -> {f['action']}"
           + (f"  ({p['cve']}, confidence {p['confidence']:.0%})" if p.get("cve") else "")]
    if p.get("rationale"):
        out.append(f"  why:    {p['rationale']}")
    out.append(f"  breaks: {p.get('breaks') or 'not stated'}")
    if p["state"] == "observing":
        hours = float(p.get("watched_longest") or 0) / 3600
        out.append(f"  watch:  counting calls since {_ago(p.get('observe_since'))} (by {p.get('observe_by') or 'an admin'}); "
                   f"{int(p.get('observed_calls') or 0)} call(s) seen, longest uninterrupted watch {hours:.1f}h"
                   + (f"; {p['observe_problem']}" if p.get("observe_problem") else ""))
    elif p.get("observed_calls"):
        out.append(f"  watch:  the running program called it {p['observed_calls']} time(s) while it was watched")
    if p.get("held_because"):
        out.append(f"  held:   {p['held_because']}")
    if p["state"] == "approved" and p.get("guard"):
        out.append(f"  guard:  approved by autonomy; each process is watched for {int(p['guard'] // 60)} minutes first and "
                   "only gets it if it never calls the method")
    return "\n".join(out)


def render_proposals(r: dict) -> str:
    props = r.get("proposals") or []
    if not props:
        return "no drafts. Make one: port-authority hotpatch draft --url https://... (or --file advisory.txt)"
    checks: dict = {}
    for x in r.get("processes") or []:
        checks.setdefault(x["patch"], []).append(f"pid {x['pid']}: {x['state']}" + (
            f" ({x['calls']} calls)" if x.get("state") == "observing" and x.get("calls") is not None else ""))
    out = []
    for p in props:
        out.append(render_proposal(p))
        out.append("  check:  " + ("; ".join(checks.get(p["id"], [])) or "no matching process checked yet"))
        if p["state"] == "proposed":
            out.append(f"  -> sudo port-authority hotpatch observe {p['id']} (count its calls first)   |   approve "
                       f"{p['id']}   |   reject {p['id']}")
        elif p["state"] == "observing":
            out.append(f"  -> sudo port-authority hotpatch approve {p['id']}   |   reject {p['id']}")
        out.append("")
    return "\n".join(out).rstrip()


def _read_text(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def cmd_hotpatch(args) -> int:
    a = args.action
    if a in (None, "run"):
        return _remote(args, "hotpatch.status" if a is None else "hotpatch.run", render_hotpatch)
    if a == "proposals":
        return _remote(args, "hotpatch.status", render_proposals)
    if a == "draft":
        text = ""
        if args.file:
            text = sys.stdin.read() if args.file == "-" else _read_text(args.file)
        elif not args.url and not sys.stdin.isatty():
            text = sys.stdin.read()
        if not text and not args.url:
            raise SystemExit("give the advisory: --url https://..., --file advisory.txt, or pipe it in")
        return _remote(args, "hotpatch.draft", lambda p: render_proposal(p) + "\n  runs in check mode only; nothing "
                       "is changed until you approve it", text=text[:30_000], url=args.url or "")
    if not args.id:
        raise SystemExit(f"which one? port-authority hotpatch {a} <id>")
    if a == "remove":
        return _remote(args, "hotpatch.remove", lambda r: f"removed from {r['removed_from']} process(es); it is applied "
                       "again on the next pass unless you also delete it from config.toml", id=args.id)
    if a == "approve":
        return _remote(args, "hotpatch.approve", lambda p: render_proposal(p) + "\n  approved: applied on the next "
                       "pass (sudo port-authority hotpatch run to do it now)", id=args.id, force=args.force)
    if a == "observe":
        return _remote(args, "hotpatch.observe", lambda p: render_proposal(p) + "\n  from the next pass on, calls of the "
                       "method are counted in every matching process; nothing else about it changes. See what it "
                       "shows: port-authority hotpatch proposals", id=args.id)
    return _remote(args, "hotpatch.reject", lambda p: f"{p['id']} rejected; taken out of any process on the next pass",
                   id=args.id)


def cmd_autonomy(args) -> int:
    if args.action is None:
        return _remote(args, "autonomy.status", render_autonomy)
    if args.action == "undo":
        if not args.id:
            raise SystemExit("which one? port-authority autonomy undo <ID> (IDs: port-authority autonomy)")
        return _remote(args, "autonomy.undo", lambda e: f"{e['id']} {e['kind']} {e['target']}: {e['state']}", id=args.id)
    return _remote(args, f"autonomy.{args.action}", render_autonomy)


def cmd_feedback(args) -> int:
    if args.action == "pending":
        return _remote(args, "feedback.pending", lambda rows: _table(
            [[r["id"], _ago(r["ts"]), r.get("event_id") or "-", r["text"].replace("\n", " ")[:90]] for r in rows],
            ["ID", "WHEN", "EVENT", "LLM SAID THIS IS BENIGN"]) if rows else "nothing is waiting for review")
    return _remote(args, "feedback.review", lambda r: ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in r.items()),
                   ids=args.ids, approve=args.action == "approve")


def render_shields(r: dict) -> str:
    if not r.get("enabled"):
        return "shields are off ([shields] enabled = false)"
    out = [f"shields: mode {r['mode']}" + (f" (daemon is in {r['daemon_mode']} mode)" if r["mode"] == "auto" else "")]
    rows = []
    for s in r["shields"]:
        hits = f"{s['blocked']} blocked" if s["mode"] == "block" else f"{s['counted']} counted"
        if s["where"] == "modprobe" or s["state"] in ("off", "unavailable", "not running"):
            hits = "-"
        rows.append([s["id"], s["name"], s["mode"], s["state"], hits, s["kernel"].split(" (")[0]])
    out.append(_table(rows, ["SHIELD", "ATTACK CLASS", "MODE", "STATE", "HITS", "KERNEL"]))
    for s in r["shields"]:
        if s["detail"]:
            out.append(f"  {s['id']}: {s['detail']}")
        for m in s.get("modules") or []:
            if m["state"] not in ("active",):
                out.append(f"    {m['module']}: {m['state']}" + (f" ({m['detail']})" if m["detail"] else ""))
    if r.get("ktls_exempt"):
        out.append("  kernel TLS allowed for: " + ", ".join(f"{k['service']} ({k['cgroup']})" for k in r["ktls_exempt"]))
    exempt = [f"users {', '.join(str(u) for u in r['exempt_users'])}" if r["exempt_users"] else "",
              f"cgroups {', '.join(r['exempt_cgroups'])}" if r["exempt_cgroups"] else "",
              f"IPv6 networks {', '.join(r['fragment_exempt_networks'])}" if r["fragment_exempt_networks"] else ""]
    if any(exempt):
        out.append("  exempt: " + "; ".join(e for e in exempt if e))
    for e in r.get("errors") or []:
        out.append(f"  ! {e}")
    out.append("  details and opt-outs: port-authority shields --explain   (docs/shields.md)")
    return "\n".join(out)


def render_dos(r: dict) -> str:
    if r["mode"] == "off":
        return "the DoS guard is off ([dos] enabled = false, or both limits are 0)"
    verb = {"block": "DROPPING over-limit connections", "count": "COUNTING only (nothing is dropped)"}[r["mode"]]
    why = "  [dos] mode = \"auto\": drops only while the daemon is in enforce mode" if r["setting"] == "auto" else ""
    out = [f"DoS guard: {verb}{why}"]
    if r["state"] not in ("block", "count"):
        out.append(f"  !! {r['state']}: {r['detail']}")
    elif r["detail"]:
        out.append(f"  note: {r['detail']}")
    ports = "all TCP ports" if r["ports"] == "all" else "ports " + ", ".join(r["ports"])
    if r["exclude_ports"]:
        ports += " except " + ", ".join(r["exclude_ports"])
    out.append(f"  applies to     {ports}; IPv6 counted per /{r['ipv6_prefix']}")
    cap = f"{r['max_connections']} open connections per source" if r["max_connections"] else "off"
    out.append(f"  connection cap {cap}  ->  {r['over_connection_cap']} attempts over it")
    rate = f"{r['syn_rate']} (burst {r['syn_burst']}) new connections per source" if r["syn_rate"] else "off"
    out.append(f"  SYN rate       {rate}  ->  {r['over_syn_rate']} attempts over it")
    exempt = list(r["exempt_networks"]) + (["[proxy] trusted_proxies"] if r["exempt_trusted_proxies"] else [])
    out.append("  never limited  the allow list, loopback" + ("".join(f", {n}" for n in exempt)))
    cookies = {True: "on", False: "OFF (sysctl -w net.ipv4.tcp_syncookies=1)", None: "unknown"}[r["syn_cookies"]]
    flood = r.get("syn_flood")
    out.append(f"  SYN cookies    {cookies}" + (f"   SYN FLOOD since {_ago(flood['since'])}: {flood['syn_cookies']} "
                                                 f"cookies in {flood['interval']}s" if flood else ""))
    if r["recent"]:
        out += ["", _table([[_ago(x["ts"]), x["source"], "connection cap" if x["kind"] == "conn" else "SYN rate",
                             "dropped" if x["blocked"] else "counted"] for x in r["recent"]],
                           ["WHEN", "SOURCE", "LIMIT", "ACTION"])]
    return "\n".join(out)


def render_autonomy(r: dict) -> str:
    lvl = r["level"]
    head = f"autonomy: {lvl.upper()}"
    if r["configured"] != lvl:
        why = (f"stopped itself: {r['tripped']['reason']}" if r.get("tripped") else
               f"turned off by {(r.get('off') or {}).get('by') or 'an admin'}")
        head += f" (configured: {r['configured']}; {why}. Re-arm: sudo port-authority autonomy resume)"
    out = [head]
    meaning = {"manual": "nothing happens on its own; the AI proposes, you decide",
               "assisted": "short corroborated bans, shadow-then-promote rules, guarded retraining",
               "autonomous": "assisted + monitor->selective when ready + emergency enforce on critical incidents",
               "full": "autonomous + selective->ENFORCE when ready (probation, rolls back on a false positive) + hot "
                       "patches of its own, only for methods it watched the running programs never call"}
    out.append(f"  {meaning[lvl]}")
    if r.get("enforce_blocked"):
        out.append(f"  will not switch to enforce by itself: event #{r['enforce_blocked']['event']} was a false positive "
                   "(re-arm: sudo port-authority autonomy resume)")
    if r.get("hotpatch_blocked"):
        out.append(f"  applies no more hot patches by itself: a program ended right after {r['hotpatch_blocked']['patch']} "
                   "went in, and it was rolled back (re-arm: sudo port-authority autonomy resume)")
    if r.get("probation"):
        out.append(f"  enforce probation until {time.strftime('%Y-%m-%d %H:%M', time.localtime(r['probation']['until']))}: "
                   "marking a blocked event fp rolls back to selective")
    out.append(f"  actions in the last hour {r['actions_last_hour']}/{r['max_actions_per_hour']}; reversed by you "
               f"{r['reverts_in_window']}/{r['breaker_reverts']} before it stops itself")
    if r.get("recent"):
        out += ["", _table([[e["id"], _ago(e["ts"]), e["kind"], e["target"], e["state"], e["reason"][:70]]
                            for e in r["recent"]], ["ID", "WHEN", "ACTION", "TARGET", "STATE", "WHY"]),
                "", "undo one: sudo port-authority autonomy undo <ID>     stop all: sudo port-authority autonomy off"]
    return "\n".join(out)


def render_hotpatch(r: dict) -> str:
    if not r.get("enabled"):
        out = ["hot patches are off ([hotpatch] enabled = false; docs/hotpatch.md). Presets:"]
        out += [f"  {k}  {', '.join(v['cves'])}: {v['what']}" for k, v in r["presets"].items()]
        return "\n".join(out)
    pending = [p for p in r.get("proposals") or [] if p["state"] == "proposed"]
    watched = [p for p in r.get("proposals") or [] if p["state"] == "observing"]
    out = [f"hot patches: {len(r['patches'])} active or checking"
           + (f", {len(pending)} LLM draft(s) awaiting approval (port-authority hotpatch proposals)" if pending else "")
           + (f", {len(watched)} being watched" if watched else "")
           + (f", last pass {_ago(r['last_run'])}" if r.get("last_run") else "")]
    if r.get("last_error"):
        out.append(f"  !! {r['last_error']}")
    if r.get("blocked_by"):
        out.append(f"  !! cannot patch anything: {r['blocked_by']}")
    for p in r["patches"]:
        what = p["preset"] or p["runtime"]
        out.append(f"  {p['id']:<16} {what:<12} {p['mode']:<6} processes: {p['processes'] or 'all'}")
    if r["processes"]:
        out += ["", _table([[x["patch"], x["pid"], x["runtime"], x["state"], x["detail"][:60], x["cmdline"][:40]]
                            for x in r["processes"]], ["PATCH", "PID", "RUNTIME", "STATE", "DETAIL", "COMMAND"])]
    else:
        out.append("  no matching processes found yet")
    return "\n".join(out)


def render_crowdsec(r: dict) -> str:
    if not r.get("enabled"):
        return "CrowdSec integration is off ([crowdsec] enabled = false; docs/crowdsec.md)"
    out = [f"CrowdSec LAPI {r['lapi_url']}: {r['decisions']} ban decisions, {r['enforced']} networks dropped here"
           + (f", {r['skipped_protected']} skipped (allow list / private)" if r["skipped_protected"] else "")]
    if r["by_origin"]:
        out.append("  by origin: " + ", ".join(f"{k} {v}" for k, v in sorted(r["by_origin"].items())))
    if r.get("last_error"):
        out.append(f"  !! {r['last_error']}")
    if not r.get("key_present"):
        out.append("  no bouncer key: sudo cscli bouncers add port-authority; "
                   "sudo port-authority secret set integrations crowdsec_bouncer_key")
    out.append(f"  last success: {_ago(r['last_success']) if r.get('last_success') else 'never'}")
    return "\n".join(out)


def render_shields_explain(r: dict) -> str:
    out = []
    for s in r["shields"]:
        out += [f"{s['id']}  {s['name']}  [{s['mode']}, {s['state']}]", f"    refuses:   {s['refuses']}",
                f"    covers:    {', '.join(s.get('covers') or [])}",
                f"    why:       {s.get('future') or ''}",
                f"    can break: {s['can_break']}", f"    kernel:    {s['kernel']}",
                f"    opt out:   [shields] disabled = [\"{s['id']}\"]   or   count_only = [\"{s['id']}\"]", ""]
    out.append("Exempt a user or service from the process shields with exempt_users / exempt_cgroups, and IPv6 peers "
               "from the fragment shield with fragment_exempt_networks. Then: sudo port-authority reload")
    return "\n".join(out)


def cmd_shields(args) -> int:
    return _remote(args, "shields.status", render_shields_explain if args.explain else render_shields)


# ---------------------------------------------------------------------- commands
def cmd_proxy(args) -> int:
    if args.action == "snippet":
        return _remote(args, "proxy.snippet", lambda r: r["nginx"] + f"\n# {r['docs']}")
    return _remote(args, "proxy.status", None)


def cmd_crs(args) -> int:
    a = args.action
    if a == "import":
        return _remote(args, "crs.import", lambda r: render_crs({**r, "enabled": True})
                       + (f"\nnote: {r['note']}" if r.get("note") else ""), source=_source(args.source))
    if a in ("disable", "enable"):
        return _remote(args, f"crs.{a}", lambda r: f"CRS-{r['id']} {'disabled' if r['disabled'] else 'enabled'}",
                       id=args.id)
    if a == "clear":
        return _remote(args, "crs.clear", lambda r: "removed all CRS rules")
    return _remote(args, "crs.status", render_crs)


def cmd_fim(args) -> int:
    if args.action == "scan":
        return _remote(args, "fim.scan", render_fim, deep=args.deep)
    if args.action == "rebaseline":
        return _remote(args, "fim.rebaseline", render_fim)
    return _remote(args, "fim.status", render_fim)


def cmd_malware(args) -> int:
    a = args.action
    if a == "scan":
        return _remote(args, "malware.scan", render_findings, path=os.path.abspath(args.path) if args.path else "")
    if a == "quarantine":
        return _remote(args, "malware.quarantined", lambda rows: _table(
            [[q["id"], q["score"], q["path"], q["reasons"][0][:60], _ago(q["ts"])] for q in rows],
            ["ID", "SCORE", "ORIGINAL PATH", "WHY", "WHEN"]) if rows else "quarantine is empty")
    if a == "restore":
        return _remote(args, "malware.restore", lambda r: f"restored {r['restored']}", id=args.id)
    return _remote(args, "malware.status", render_findings)


def cmd_attack(args) -> int:
    return _remote(args, "attack.summary", render_attack, days=args.days)


def cmd_compliance(args) -> int:
    if args.action == "assess":
        return _remote(args, "compliance.assess", render_assessment)
    fmt = args.format or (os.path.splitext(args.output)[1].lstrip(".") if args.output else "md")
    fmt = {"markdown": "md", "htm": "html"}.get(fmt, fmt)
    if fmt not in ("md", "html", "json"):
        raise SystemExit("--format must be md, html or json")
    result = _cli()._client(args).call("compliance.report", format=fmt, days=args.days,
                                       frameworks=",".join(args.framework or []))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(result["content"])
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(result["content"])
    return 0


def cmd_api(args) -> int:
    a = args.action
    if a == "discovered":
        if args.openapi:
            result = _cli()._client(args).call("api.openapi", min_count=args.min_count)
            text = json.dumps(result, indent=2)
            if args.output:
                with open(args.output, "w") as fh:
                    fh.write(text)
                print(f"wrote {args.output}")
            else:
                print(text)
            return 0
        return _remote(args, "api.discovered", render_discovered, shadow=args.shadow, min_count=args.min_count)
    if a == "reload":
        return _remote(args, "api.reload", None)
    return _remote(args, "api.status", None)


def cmd_scenarios(args) -> int:
    if args.action == "detect":
        return _remote(args, "scenarios.detect", lambda r: "installed applications with scenario packs: "
                       + (", ".join(r["detected"]) or "none"))
    return _remote(args, "scenarios.status", render_scenarios)


def cmd_edge(args) -> int:
    return _remote(args, "edge.sync" if args.action == "sync" else "edge.status", render_edge)


# ---------------------------------------------------------------------- parser
def register(sub, sp: Callable) -> None:
    p = sp(sub, "proxy", help="reverse-proxy decision hook (challenges, waiting room, password pages)")
    ps = p.add_subparsers(dest="action")
    sp(ps, "status")
    sp(ps, "snippet", help="print the nginx configuration for this host")
    p.set_defaults(func=cmd_proxy, action="status")

    p = sp(sub, "crs", help="OWASP Core Rule Set (ModSecurity rules)")
    cs = p.add_subparsers(dest="action")
    sp(cs, "status")
    sp(cs, "import", help="import a CRS release (.tar.gz/.zip URL or file) or rules/ directory (admin)") \
        .add_argument("source")
    sp(cs, "disable", help="disable one rule, e.g. CRS-942100 (admin)").add_argument("id")
    sp(cs, "enable").add_argument("id")
    sp(cs, "clear", help="remove all CRS rules (admin)")
    p.set_defaults(func=cmd_crs, action="status")

    p = sp(sub, "fim", help="file integrity monitoring")
    fs = p.add_subparsers(dest="action")
    sp(fs, "status")
    sp(fs, "scan", help="scan now (admin)").add_argument("--deep", action="store_true", help="re-hash every file")
    sp(fs, "rebaseline", help="accept the current state as the new baseline (admin)")
    p.set_defaults(func=cmd_fim, action="status")

    p = sp(sub, "malware", help="web-shell / malware scanning and quarantine")
    ms = p.add_subparsers(dest="action")
    sp(ms, "status")
    sp(ms, "scan", help="scan web roots and drop directories, or one path (admin)").add_argument("path", nargs="?")
    sp(ms, "quarantine", help="list quarantined files")
    sp(ms, "restore", help="put a quarantined file back (admin)").add_argument("id")
    p.set_defaults(func=cmd_malware, action="status")

    p = sp(sub, "attack", help="MITRE ATT&CK techniques seen in your events")
    p.add_argument("--days", type=int, default=7)
    p.set_defaults(func=cmd_attack)

    p = sp(sub, "compliance", help="configuration assessment and compliance evidence reports")
    cs = p.add_subparsers(dest="action", required=True)
    sp(cs, "assess", help="run the host configuration checks now")
    x = sp(cs, "report", help="PCI DSS / HIPAA / NIST / ISO 27001 / SOC 2 evidence report")
    x.add_argument("-o", "--output", help="write to a file (.md, .html or .json)")
    x.add_argument("--format", choices=["md", "html", "json"])
    x.add_argument("--days", type=int, default=30, help="event period to summarise")
    x.add_argument("--framework", action="append", choices=["pci-dss-4", "hipaa", "nist-800-53", "iso-27001", "soc2"],
                   help="repeatable; default: compliance.frameworks")
    p.set_defaults(func=cmd_compliance)

    p = sp(sub, "api", help="OpenAPI enforcement and API discovery")
    as_ = p.add_subparsers(dest="action")
    sp(as_, "status")
    sp(as_, "reload", help="reload the OpenAPI specs (admin)")
    x = sp(as_, "discovered", help="endpoints seen in traffic")
    x.add_argument("--shadow", action="store_true", help="only endpoints missing from the specs")
    x.add_argument("--min-count", type=int, default=1)
    x.add_argument("--openapi", action="store_true", help="print an OpenAPI 3 skeleton of what was seen")
    x.add_argument("-o", "--output")
    p.set_defaults(func=cmd_api, action="status")

    p = sp(sub, "scenarios", help="application scenario packs (WordPress, mail, databases, VPN ...)")
    ss = p.add_subparsers(dest="action")
    sp(ss, "status")
    sp(ss, "detect", help="which supported applications are installed")
    p.set_defaults(func=cmd_scenarios, action="status")

    p = sp(sub, "edge", help="ban push to Cloudflare / AWS WAF / webhook")
    es = p.add_subparsers(dest="action")
    sp(es, "status")
    sp(es, "sync", help="push now (admin)")
    p.set_defaults(func=cmd_edge, action="status")

    p = sp(sub, "readiness", help="is it safe to switch to enforce mode? what monitor mode would have blocked")
    p.add_argument("--explain", action="store_true", help="add a plain-language summary from your LLM (uses its budget)")
    p.set_defaults(func=lambda a: _remote(a, "mode.readiness", render_readiness, explain=a.explain))

    p = sp(sub, "feedback", help="LLM 'benign' labels waiting for your approval before they can train the model")
    fs = p.add_subparsers(dest="action", required=True)
    sp(fs, "pending", help="list them")
    for name, text in (("approve", "use them for training (admin)"), ("reject", "delete them (admin)")):
        sp(fs, name, help=text).add_argument("ids", nargs="+", help="sample ids, or: all")
    p.set_defaults(func=cmd_feedback)

    sp(sub, "profile", help="resource profile (full/lite) and what it turned down").set_defaults(
        func=lambda a: _remote(a, "status", render_profile))

    p = sp(sub, "update", help="new releases: check, install, or turn automatic installs on/off")
    p.add_argument("--now", action="store_true", help="ask GitHub now (admin)")
    p.add_argument("--install", action="store_true",
                   help="install the latest signed release now, health-check it, roll back on failure (root)")
    p.add_argument("--auto", choices=["on", "off"], help="turn automatic installs on or off (root)")
    p.add_argument("--run", action="store_true", help=argparse.SUPPRESS)  # port-authority-update.timer
    p.set_defaults(func=cmd_update)

    p = sp(sub, "shields", help="narrow blocks for specific known vulnerabilities (CVE shields)")
    p.add_argument("--explain", action="store_true", help="what each shield refuses, what it can break, how to opt out")
    p.set_defaults(func=cmd_shields)

    p = sp(sub, "autonomy", help="what port.authority did on its own, undo, off/resume")
    p.add_argument("action", nargs="?", choices=["undo", "off", "resume"])
    p.add_argument("id", nargs="?", help="ledger id for undo (A12)")
    p.set_defaults(func=cmd_autonomy)

    p = sp(sub, "hotpatch", help="hot patches in running Java / Python programs, and LLM drafts")
    p.add_argument("action", nargs="?", choices=["run", "remove", "draft", "proposals", "observe", "approve", "reject"],
                   help="run: patch matching processes now; remove <id>: take a patch out now; draft: ask the LLM "
                        "to propose a patch for an advisory (--file/--url, or text on stdin); observe <id>: count the "
                        "calls of a draft's method without changing it; approve/reject <id>")
    p.add_argument("id", nargs="?")
    p.add_argument("--file", help="draft: advisory text from this file ('-' = stdin)")
    p.add_argument("--url", help="draft: fetch the advisory from this https:// page")
    p.add_argument("--force", action="store_true", help="approve even if no running process has the method yet")
    p.set_defaults(func=cmd_hotpatch)

    p = sp(sub, "crowdsec", help="CrowdSec decisions used as a bouncer")
    p.add_argument("--pull", action="store_true", help="ask the LAPI now (admin)")
    p.set_defaults(func=lambda a: _remote(a, "crowdsec.pull" if a.pull else "crowdsec.status", render_crowdsec))

    sp(sub, "dos", help="DoS guard: per-source connection cap, SYN-rate limit, SYN-flood watch").set_defaults(
        func=lambda a: _remote(a, "dos.status", render_dos))

    sp(sub, "k8s-policies", help="PortAuthorityPolicy status").set_defaults(
        func=lambda a: _remote(a, "k8s.policies", None))


__all__ = ["register", "render_protect_status"]
