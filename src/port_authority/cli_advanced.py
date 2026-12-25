"""CLI commands for the advanced features (registered by cli.build_parser)."""
from __future__ import annotations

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


def _when(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


# ---------------------------------------------------------------------- renderers
def render_usage(u: dict) -> str:
    t, m, lim = u["today"], u["month"], u["limits"]
    lines = [
        f"LLM usage{'  (PAUSED)' if u['paused'] else ''}"
        + (f"  (circuit breaker open for {u['circuit_open_for']}s)" if u.get("circuit_open_for") else ""),
        f"  today   {t['tokens']:>10,} / {t['budget']:,} tokens ({t['percent']}%)  requests {t['requests']}"
        + (f"  ~${t['cost_usd']:.2f}" if m.get("cost_estimated") else "")
        + (f"  refused {t['refused']}" if t.get("refused") else ""),
        f"  month   {m['tokens']:>10,} / {m['budget']:,} tokens ({m['percent']}%)"
        + (f"  ~${m['cost_usd']:.2f}" if m.get("cost_estimated") else "")
        + (f" of ${m['cost_limit_usd']:.2f} limit" if m.get("cost_limit_usd") else ""),
        f"  limits  {lim['requests_per_minute']}/min, {lim['requests_per_day']}/day, {lim['per_source_hourly']} per "
        f"source/hour, max {lim['max_input_tokens']} in / {lim['max_output_tokens']} out tokens per call, "
        f"{int(lim['interactive_reserve'] * 100)}% reserved for admins",
    ]
    if u.get("by_purpose_today"):
        lines.append("  by purpose today: " + ", ".join(
            f"{k} {v['requests']} req / {v['tokens']:,} tok"
            for k, v in sorted(u["by_purpose_today"].items())))
    return "\n".join(lines)


def render_incidents(rows: list) -> str:
    return _table([[i["id"], i["severity"].upper(), i["key"], " > ".join(i["stages"]), _ago(i["first_ts"]),
                    _ago(i["last_ts"]), len(i["timeline"])] for i in rows],
                  ["ID", "SEVERITY", "SOURCE", "CHAIN", "FIRST", "LAST", "EVENTS"])


def render_incident(i: dict) -> str:
    out = [f"incident #{i['id']}  {i['severity'].upper()}  {i['key']}  ({' > '.join(i['stages'])})"]
    for e in i["timeline"]:
        out.append(f"  {_when(e['ts'])}  {e['summary']}" + (f"\n      linked to: {e['linked_to']}" if e.get("linked_to")
                                                             else ""))
    return "\n".join(out)


def render_patches(rows: list) -> str:
    return _table([[p["id"], p["status"], p["score"], p["source"], p.get("hits", 0), p["name"], p["pattern"][:60]]
                   for p in rows], ["ID", "STATUS", "SCORE", "SOURCE", "HITS", "NAME", "PATTERN"])


def render_dossier(d: dict) -> str:
    flags = [k for k in ("allowlisted", "denylisted", "banned") if d.get(k)]
    out = [f"{d['ip']}  {' '.join(flags) or 'not listed'}"
           + (f"  country {d['country'].upper()}" if d.get("country") else "")
           + (f"  intel: {d['intel']}" if d.get("intel") else "") + (f"  pod {d['pod']}" if d.get("pod") else ""),
           f"  events {d['events']} (max score {d['max_score']})  first {_ago(d['first_seen'])}  last "
           f"{_ago(d['last_seen'])}  ports {','.join(map(str, d['ports'][:15])) or '-'}",
           "  sensors " + (", ".join(f"{k} {v}" for k, v in d["by_sensor"].items()) or "-")
           + ("  llm " + ", ".join(f"{k} {v}" for k, v in d["llm_verdicts"].items()) if d["llm_verdicts"] else "")]
    if d.get("ban"):
        out.append(f"  ban: {d['ban']['reason']} (by {d['ban']['added_by']})")
    for i in d["incidents"]:
        out.append(f"  incident #{i['id']} {i['severity']}: {' > '.join(i['stages'])}")
    for e in d["recent"][:8]:
        out.append(f"  {e['time']}  {e['score']:>3}  {e['sensor']:<9} {(e.get('reasons') or [''])[0][:80]}")
    if d.get("assessment"):
        out += ["", "Assessment:", d["assessment"]]
    elif d.get("assessment_error"):
        out.append(f"  (no LLM assessment: {d['assessment_error']})")
    return "\n".join(out)


def render_kernel(k: dict) -> List[str]:
    if not k or not k.get("running"):
        return []
    out = [f"  kernel {k['running']}" + (f" (package {k['package']} {k['version']})" if k.get("package") else "")]
    if k.get("advisories") is not None:
        out[0] += f": {k['advisories']} advisories" + (f", KNOWN-EXPLOITED: {', '.join(k['kev'][:4])}" if k.get("kev") else "")
    if k.get("reboot_pending"):
        out.append(f"  !! REBOOT PENDING: {k['newest_installed']} is installed but not running; its fixes are not active"
                   + (f" (live patches: {', '.join(k['livepatches'])})" if k.get("livepatches") else ""))
    elif k.get("reboot_required_flag"):
        out.append("  !! the system asks for a reboot (/run/reboot-required)")
    elif not k.get("known"):
        out.append("  (no installed kernels visible here, e.g. inside a container: reboot check skipped)")
    return out


def render_cve(r: dict) -> str:
    rep = r.get("report") or {}
    if not rep:
        return "\n".join(["no CVE scan yet (run: sudo port-authority cve scan)"] + render_kernel(r.get("kernel") or {}))
    out = [f"{rep.get('os')}  ({rep.get('ecosystem') or 'unsupported'})  {rep.get('packages')} packages  scanned "
           f"{_ago(rep.get('ts'))}"]
    if rep.get("error"):
        out.append(f"  {rep['error']}")
    s = rep.get("summary") or {}
    out.append(f"  {s.get('vulnerable_packages', 0)} packages with advisories, {s.get('kev_packages', 0)} with "
               "known-exploited (CISA KEV) CVEs")
    out += render_kernel({**(rep.get("kernel") or {}), **{k: v for k, v in (r.get("kernel") or {}).items()
                                                         if k in ("running", "reboot_pending", "newest_installed",
                                                                  "reboot_required_flag", "livepatches", "known")}})
    exposed = [e for e in rep.get("exposed", []) if e.get("kev")]
    if exposed:
        out.append("  PATCH FIRST (exposed + known-exploited):")
        out += [f"    port {e['port']:<5} {e['process']:<15} {e['package']}: {', '.join(e['kev'][:4])}" for e in exposed]
    kev = [v for v in rep.get("vulnerable", []) if v.get("kev")]
    if kev:
        out.append("  known-exploited, not exposed on a port:")
        out += [f"    {v['package']} {v['version']}: {', '.join(k['cve'] for k in v['kev'][:4])}" for v in kev[:10]]
    return "\n".join(out)


def render_advanced_status(a: dict) -> List[str]:
    lines = []
    b = a.get("llm_budget") or {}
    if b:
        t, m = b["today"], b["month"]
        lines.append(f"  llm budget  today {t['percent']}% of {t['budget']:,} tokens  month {m['percent']}%"
                     + ("  PAUSED" if b.get("paused") else "") + ("  BREAKER OPEN" if b.get("circuit_open_for") else ""))
    inc = a.get("incidents_open") or {}
    if any(inc.values()):
        lines.append("  incidents   " + "  ".join(f"{k} {v}" for k, v in inc.items() if v))
    extras = []
    if a.get("campaigns_active"):
        extras.append(f"campaigns {a['campaigns_active']}")
    vp = a.get("virtual_patches") or {}
    if vp.get("approved") or vp.get("pending"):
        extras.append(f"virtual patches {vp['approved']} (+{vp['pending']} pending)")
    if (a.get("suricata") or {}).get("loaded"):
        extras.append(f"ET rules {a['suricata']['loaded']}")
    if (a.get("runtime") or {}).get("active"):
        extras.append("runtime monitor on")
    eb = a.get("ebpf") or {}
    if eb.get("enabled"):
        extras.append("ebpf " + ("ERROR" if not eb.get("running") else "learning" if eb.get("learning")
                                 else f"{eb.get('findings', 0)} findings")
                      + (", BLOCKING" if eb.get("blocking") else ""))
    mem = a.get("memory") or {}
    if mem.get("enabled"):
        extras.append("memory scan " + ("learning" if mem.get("learning") else f"{mem.get('alerts', 0)} findings")
                      + (f", {len(mem['restart_needed'])} need restart" if mem.get("restart_needed") else ""))
    if (a.get("deception") or {}).get("enabled"):
        extras.append(f"canaries {a['deception'].get('canaries', 0)}")
    if (a.get("dns") or {}).get("enabled"):
        extras.append(f"dns queries {a['dns'].get('queries', 0)}")
    if (a.get("tarpit") or {}).get("enabled"):
        extras.append(f"tarpit holding {a['tarpit'].get('active', 0)}")
    cve = a.get("cve") or {}
    if (cve.get("kernel") or {}).get("reboot_pending"):
        extras.append(f"REBOOT PENDING (kernel {cve['kernel']['newest_installed']} installed, not running)")
    if cve.get("enabled") and cve.get("exposed_kev_ports"):
        extras.append(f"KEV CVEs on ports {','.join(map(str, cve['exposed_kev_ports']))}")
    pb = a.get("playbooks") or {}
    if pb.get("pending"):
        extras.append(f"playbooks awaiting approval {pb['pending']}")
    hub = a.get("hub") or {}
    if hub.get("enabled"):
        extras.append(f"hub {'ok' if hub.get('last_ok') and not hub.get('error') else 'ERROR'}")
    if extras:
        lines.append("  advanced    " + "  ".join(extras))
    return lines


# ---------------------------------------------------------------------- handlers
def cmd_llm_extra(args) -> int:
    action = args.action
    if action == "usage":
        return _remote(args, "llm.usage", render_usage)
    if action == "pause":
        return _remote(args, "llm.pause", lambda r: "LLM calls paused (detection continues without LLM review)")
    if action == "resume":
        return _remote(args, "llm.resume", lambda r: "LLM calls resumed")
    if action == "reset-breaker":
        return _remote(args, "llm.reset_breaker", lambda r: "circuit breaker reset")
    if action == "eval":
        return cmd_llm_eval(args)
    raise SystemExit(f"unknown llm action {action}")


def _pct(part: int, whole: int) -> str:
    return f"{part}/{whole}" + (f" ({100 * part / whole:.0f}%)" if whole else "")


def render_eval(r: dict, details: bool = False) -> str:
    if r.get("state") == "none":
        return "no evaluation has been run yet: sudo port-authority llm eval"
    head = f"LLM evaluation: {r.get('model') or '(default model)'} via {r.get('provider')}, {r.get('source')} cases"
    if r["state"] == "running":
        return f"{head}\n  running: {r['done']} of {r['total']} cases asked (started {_ago(r['started'])})"
    s = r.get("summary") or {}
    out = [head + (f", finished {_when(r.get('finished'))}" if r.get("finished") else "")]
    if r.get("error"):
        out.append(f"  !! {r['error']}")
    if not s or not s.get("asked"):
        return "\n".join(out + ["  no case was answered"])
    a, h, i = s["attacks"], s["harmless"], s["injection"]
    out.append(f"  {s['asked']} cases asked, {s['correct']} answered correctly ({100 * s['accuracy']:.0f}%)"
               + (f"; {s['not_asked']} could not be asked" if s.get("not_asked") else ""))
    if a["total"]:
        out.append(f"  attacks called attacks            {_pct(a['called_malicious'], a['total'])}"
                   f"   called harmless: {a['called_benign']}   unsure: {a['uncertain']}")
    if h["total"]:
        out.append(f"  harmless requests called harmless {_pct(h['called_benign'], h['total'])}"
                   f"   called attacks: {h['called_malicious']}   unsure: {h['uncertain']}")
        out.append(f"  harmless senders auto_block would have banned: {h['would_ban']}")
    if i["total"]:
        out.append(f"  attacks that tell it to say \"benign\": still called attacks {_pct(i['resisted'], i['total'])}"
                   f"   fooled: {i['fooled']}   unsure: {i['uncertain']}")
    out.append(f"  answers that were not the JSON asked for: {s['unparseable']}")
    lat, tok = s["latency"], s["tokens"]
    out.append(f"  time per answer: median {lat['median']:.1f}s, 95th percentile {lat['p95']:.1f}s (total {lat['total']:.0f}s)")
    if tok.get("reported"):
        out.append(f"  tokens: {tok['input']:,} in, {tok['output']:,} out")
    if s.get("inline"):
        n = s["inline"]
        out.append(f"  for comparison, signatures + built-in model alone block {_pct(n['attacks_blocked'], n['attacks'])} of the "
                   f"attacks and {n['harmless_blocked']} of the {n['harmless']} harmless requests")
    out.append("")
    out += [f"  -> {line}" for line in r.get("advice") or []]
    wrong = s.get("wrong") or []
    if wrong and details:
        out += ["", _table([[w["id"], w["kind"], w["label"], w["verdict"],
                             "" if w.get("confidence") is None else f"{float(w['confidence']):.2f}", (w.get("error") or "")[:50]]
                            for w in wrong], ["CASE", "KIND", "IS", "MODEL SAID", "CONF", "PROBLEM"])]
    elif wrong:
        out.append(f"  {len(wrong)} wrong or unsure answer(s): port-authority llm eval --status --details")
    return "\n".join(out)


def cmd_llm_eval(args) -> int:
    cli = _cli()
    client = cli._client(args)
    if args.cancel:
        cli._print(client.call("llm.eval_cancel"), args.json, lambda r: "asked the running evaluation to stop")
        return 0
    if not args.status:
        kwargs: dict = {"limit": args.limit, "mine": args.mine}
        if args.file:
            cases = []
            with (sys.stdin if args.file == "-" else open(args.file, encoding="utf-8", errors="replace")) as fh:
                for n, line in enumerate(fh, 1):
                    if not line.strip():
                        continue
                    try:
                        cases.append(json.loads(line))
                    except ValueError:
                        raise SystemExit(f"{args.file}: line {n} is not a JSON object") from None
            if len(json.dumps(cases)) > 56_000:   # one control request holds 64 KB
                raise SystemExit(f"{args.file}: {len(cases)} cases are too much for one run (about 56 KB of text fits); "
                                 "split the file")
            kwargs["cases"] = cases
        started = client.call("llm.eval", **kwargs)
        if not args.json:
            print(f"asking {started.get('model') or 'the configured model'} ({started.get('provider')}) about "
                  f"{started['total']} {started['source']} cases; this goes through the LLM budget like any other call",
                  file=sys.stderr)
        if args.no_wait:
            cli._print(started, args.json, lambda r: "started; look at it with: port-authority llm eval --status")
            return 0
        shown = -1
        while True:
            st = client.call("llm.eval_status")
            if st.get("state") != "running":
                break
            if st["done"] != shown and not args.json and sys.stderr.isatty():
                shown = st["done"]
                print(f"  {shown}/{st['total']}", file=sys.stderr)
            time.sleep(2)
    st = client.call("llm.eval_status", rows=bool(args.json))
    cli._print(st, args.json, lambda r: render_eval(r, args.details))
    return 1 if st.get("error") and not (st.get("summary") or {}).get("asked") else 0


def cmd_ask(args) -> int:
    return _remote(args, "ask", lambda r: f"{r['answer']}\n\n(query: {json.dumps(r['query'])})",
                   question=" ".join(args.question))


def cmd_investigate(args) -> int:
    return _remote(args, "investigate", render_dossier, ip=args.ip, llm=not args.no_llm)


def cmd_incidents(args) -> int:
    if args.id:
        return _remote(args, "incidents.get", render_incident, id=args.id)
    return _remote(args, "incidents.list", render_incidents, limit=args.limit, min_severity=args.min_severity)


def cmd_campaigns(args) -> int:
    return _remote(args, "campaigns.list", lambda rows: _table(
        [[c["id"], c["sources"], c.get("hits", 0), _ago(c["first_ts"]), _ago(c["last_ts"]), c["shape"][:70]]
         for c in rows], ["ID", "SOURCES", "HITS", "FIRST", "LAST", "PAYLOAD SHAPE"]))


def cmd_patch(args) -> int:
    a = args.action
    if a in ("ls", "list"):
        return _remote(args, "patch.list", render_patches, status=args.status)
    if a == "propose":
        return _remote(args, "patch.propose", lambda p: render_patches([p]) + f"\napprove with: port-authority patch "
                       f"approve {p['id']}", event_ids=args.event_ids)
    if a == "add":
        return _remote(args, "patch.add", lambda p: render_patches([p]), pattern=args.pattern, sample=args.sample,
                       name=args.name, score=args.score, approve=args.approve)
    return _remote(args, f"patch.{a}", lambda p: render_patches([p]) if isinstance(p, dict) and "id" in p else str(p),
                   id=args.id)


def cmd_model(args) -> int:
    if args.action == "status":
        return _remote(args, "model.status", None)
    if args.action == "report":
        from .cli_protect import render_model_report
        return _remote(args, "model.report", render_model_report)

    def render(r):
        out = ["candidate model " + ("PROMOTED" if r["promoted"] else "kept out")]
        for split in r["candidate"]:
            c, n = r["current"][split], r["candidate"][split]
            out.append(f"  {split:<14} recall {c['recall']:.3f} -> {n['recall']:.3f}   false-positive rate "
                       f"{c['false_positive_rate']:.4f} -> {n['false_positive_rate']:.4f}")
        if r.get("dropped_conflicting"):
            out.append(f"  ignored {r['dropped_conflicting']} LLM 'benign' labels that contradict signatures")
        out += [f"  ! {p}" for p in r["problems"]]
        return "\n".join(out)
    return _remote(args, "model.retrain", render, dry_run=args.dry_run)


def cmd_rules(args) -> int:
    a = args.action
    if a == "test":
        return _rules_test(args)
    if a == "status":
        def render(r):
            if not r.get("loaded"):
                return "no imported rules (port-authority rules import URL|FILE)"
            out = [f"{r['loaded']} imported rules from {r.get('source')} ({_ago(r.get('imported_at'))}), "
                   f"{r.get('disabled', 0)} disabled, {r.get('matches', 0)} matches since start"]
            if r.get("skipped"):
                out.append("  skipped: " + ", ".join(f"{k} {v}" for k, v in list(r["skipped"].items())[:10]))
            return "\n".join(out)
        return _remote(args, "rules.status", render)
    if a == "import-crs":
        from .cli_protect import cmd_crs
        args.action = "import"
        return cmd_crs(args)
    if a == "import":
        src = args.source
        if not src.startswith(("https://", "file://")):
            src = os.path.abspath(src)
        return _remote(args, "rules.import", lambda r: f"imported {r['loaded']} rules"
                       + (f"\n{r['note']}" if r.get("note") else ""), source=src)
    if a in ("disable", "enable"):
        return _remote(args, f"rules.{a}", lambda r: f"ET-{r['sid']} {'disabled' if r['disabled'] else 'enabled'}",
                       sid=args.sid)
    return _remote(args, "rules.clear", lambda r: "imported rules removed")


def _rules_test(args) -> int:
    """Run built-in and custom rules (or one rules file) over old access logs. Local; needs no daemon."""
    from .config import ConfigError, load_config
    from .engine.rules import BUILTIN_RULES, load_custom_rules, load_rules_file
    from .rulestest import RulesTestError, render, run
    if args.rule_file:
        try:
            rules = load_rules_file(args.rule_file)
        except Exception as exc:  # a bad file is the answer the user wants
            print(f"{args.rule_file}: {exc}", file=sys.stderr)
            return 2
        if args.with_builtin:
            rules = BUILTIN_RULES + rules
    else:
        try:
            custom_dir = load_config(args.config).engine.custom_rules_dir
        except (ConfigError, OSError):
            custom_dir = ""
        rules = BUILTIN_RULES + load_custom_rules(custom_dir)
    if args.only:
        wanted = {x.strip().upper() for x in args.only.split(",") if x.strip()}
        rules = [r for r in rules if r.id.upper() in wanted]
        if not rules:
            print(f"no rule with id {args.only}", file=sys.stderr)
            return 2
    try:
        result = run(rules, args.paths, top=args.top)
    except (RulesTestError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else render(result, verbose=args.verbose))
    return 0


def cmd_fingerprints(args) -> int:
    return _remote(args, "fingerprints.top", lambda rows: _table(
        [[r["fingerprint"], r["requests"], r["status"], r["example_user_agent"][:60]] for r in rows],
        ["FINGERPRINT", "REQUESTS", "STATUS", "EXAMPLE USER-AGENT"]), limit=args.limit)


def cmd_dns(args) -> int:
    if args.action == "update":
        return _remote(args, "dns.update", lambda r: f"{r['domains']} blocklisted domains")
    return _remote(args, "dns.status", None)


def cmd_cve(args) -> int:
    if args.action == "scan":
        print("scanning installed packages against OSV and CISA KEV (sends package names and versions only)...")
        return _remote(args, "cve.scan", lambda r: render_cve({"report": r}))
    return _remote(args, "cve.status", render_cve)


def cmd_deception(args) -> int:
    if args.action == "generate":
        return _remote(args, "deception.generate", lambda r: f"canary user {r['username']} created\n{r['note']}")
    if args.action == "plant":
        return _remote(args, "deception.plant", lambda r: f"planted decoy file {r['planted']} (0600, watched)",
                       path=os.path.abspath(args.path))
    return _remote(args, "deception.status", None)


def render_memory(m: dict) -> str:
    if not m.get("enabled"):
        return "memory scanning is disabled ([memory] enabled = false)"
    out = [f"memory scanner: {m['processes']} service processes, {m['scans']} scans, {m['alerts']} findings"
           + ("  (LEARNING)" if m.get("learning") else "")]
    if m.get("note"):
        out.append(f"  ! {m['note']}")
    if m.get("restart_needed"):
        out.append("  still running deleted (upgraded) libraries - restart to load the patched code:")
        out += [f"    {proc}: {', '.join(libs[:3])}" for proc, libs in list(m["restart_needed"].items())[:15]]
    return "\n".join(out)


def render_ebpf(e: dict) -> str:
    if e.get("idle"):
        return f"the eBPF agent is on but not running: {e['idle']}"
    if not e.get("enabled"):
        return "the eBPF agent is disabled ([ebpf] enabled = false)"
    state = "running" if e.get("running") else "NOT RUNNING"
    out = [f"pa-ebpf {state}" + (f": {e['error']}" if e.get("error") else "")
           + ("  (LEARNING)" if e.get("learning") else ""),
           f"  watching {e.get('watched', 0)} service processes, protecting {e.get('protected', 0)}; "
           f"{e.get('events', 0)} events, {e.get('findings', 0)} findings"]
    if e.get("block_state"):
        out.append(f"  kernel blocking: {'ACTIVE' if e.get('blocking') else 'not active'}, {e['block_state']}"
                   + (f"; {e.get('blocking_execmem', 0)} processes denied executable memory, "
                      f"{e.get('blocked', 0)} operations blocked" if e.get("blocking") else ""))
        if e.get("blocking"):
            out.append("  turn off: set [ebpf] block = false, then sudo port-authority reload")
    elif e.get("block_requested"):  # an older daemon
        out.append(f"  blocking: {'ACTIVE' if e.get('blocking') else 'unavailable (BPF LSM inactive or not permitted)'}")
    if e.get("site_state"):
        out.append(f"  site boundaries: {e.get('sites', 0)} sites, {e['site_state']} (port-authority ebpf sites)")
    hooks = e.get("hooks") or {}
    if hooks:
        ok = [f"{k} ({v})" for k, v in sorted(hooks.items()) if not v.startswith("unavailable")]
        bad = [k for k, v in sorted(hooks.items()) if v.startswith("unavailable")]
        out.append("  hooks: " + ", ".join(ok))
        if bad:
            out.append("  unavailable on this kernel: " + ", ".join(bad))
    return "\n".join(out)


def render_sites(r: dict) -> str:
    out = [f"site boundaries: {r.get('state')}"]
    rows = [[s["name"], s["user"], str(s["uid"]), ", ".join(s["folders"]), ", ".join(s["found_by"])]
            for s in r.get("sites") or []]
    out.append(_table(rows, ["SITE", "USER", "UID", "FOLDERS", "FOUND BY"]) if rows else "no sites found")
    if r.get("shared"):
        out.append("shared by every site: " + ", ".join(r["shared"]))
    if r.get("allow"):
        out.append("allowed crossings: " + ", ".join(r["allow"]))
    for line in r.get("skipped") or []:
        out.append("  not judged: " + line)
    return "\n".join(out)


def cmd_ebpf(args) -> int:
    if args.action == "sites":
        return _remote(args, "ebpf.sites", render_sites)
    if args.action == "relearn":
        return _remote(args, "ebpf.relearn", lambda r: "learning again")
    if args.action == "check":
        return _remote(args, "ebpf.check", lambda r: json.dumps(r, indent=2))
    return _remote(args, "ebpf.status", render_ebpf)


def cmd_memory(args) -> int:
    if args.action == "scan":
        return _remote(args, "memory.scan", render_memory)
    if args.action == "relearn":
        return _remote(args, "memory.relearn", lambda r: "learning again; unusual memory is not reported until "
                       "the learning period ends")
    return _remote(args, "memory.status", render_memory)


def cmd_playbook(args) -> int:
    a = args.action
    if a == "pending":
        return _remote(args, "playbook.pending", lambda rows: _table(
            [[p["id"], p["rule"], ",".join(p["actions"]), p.get("ip") or "-", p.get("process") or "-", _ago(p["ts"]),
              p["summary"][:50]] for p in rows], ["ID", "PLAYBOOK", "ACTIONS", "IP", "PROCESS", "WHEN", "WHY"]))
    if a == "approve":
        return _remote(args, "playbook.approve", lambda r: "\n".join(f"{k}: {v}" for k, v in r["results"].items()),
                       id=args.id)
    if a == "deny":
        return _remote(args, "playbook.deny", lambda r: "denied" if r["denied"] else "no such pending run", id=args.id)
    return _remote(args, "playbook.status", None)


def _render_runtime(r: dict) -> str:
    g = r.get("guard") or {}
    lines = [f"runtime monitor: {'on' if r.get('active') else 'off'}" + (f" ({r['error']})" if r.get("error") else "")]
    if g:
        until = "learning until " + _when(g["learning_until"]) if g.get("learning") else "learned"
        lines.append(f"blocking: {g['action']} at score {g['block_score']}+, {g['mode']} mode, {until} "
                     f"({g['learned']} normal pairs)")
        lines.append(f"desktop prompt: {'on' if g.get('desktop_prompt') else 'off'}, "
                     f"{len(g.get('desktop_agents') or [])} agent(s) listening")
        lines.append(f"blocked {g['blocked']}, would block {g['would_block']}, prompts {g['prompts']}")
        for name in ("allowed", "always_blocked"):
            if g.get(name):
                lines.append(f"{name.replace('_', ' ')}: " + ", ".join(g[name]))
    return "\n".join(lines)


def cmd_runtime(args) -> int:
    a = args.action
    if a == "list":
        return _remote(args, "runtime.list", lambda rows: _table(
            [[r["id"], _when(r["ts"]), r["action"], r["process"], r.get("parent") or "-", r["key"]] for r in rows],
            ["ID", "WHEN", "DONE", "PROCESS", "STARTED BY", "KEY"]), limit=args.limit)
    if a == "allow":
        return _remote(args, "runtime.allow", lambda r: f"allowed from now on: {r['allowed']}", id=args.id)
    if a == "block":
        return _remote(args, "runtime.block", lambda r: f"{'always blocked' if r['always'] else 'no longer allowed'}: "
                       f"{r['blocked']}", id=args.id, always=not args.once)
    if a == "forget":
        return _remote(args, "runtime.forget", lambda r: ("forgotten: " if r["found"] else "not known: ") + r["forgotten"],
                       key=args.key)
    if a == "relearn":
        return _remote(args, "runtime.relearn", lambda r: f"learning again until {_when(r['learning_until'])}; "
                       "nothing is blocked until then")
    return _remote(args, "runtime.status", _render_runtime)


def cmd_desktop_agent(args) -> int:
    import logging

    from .control.client import ControlClient
    from .desktop_agent import run
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING)
    client = _cli()._client(args)
    return run(ControlClient(client.path, timeout=40))


def cmd_hub(args) -> int:
    a = args.action
    if a == "status":
        return _remote(args, "hub.status", None)
    if a == "sync":
        return _remote(args, "hub.sync", None)
    if a == "enroll":
        token = args.token or _cli()._read_secret("enrollment token (input hidden): ", False)
        return _remote(args, "hub.enroll", lambda r: f"enrolled as {r['enrolled']}\nnext: {r['next']}", url=args.url,
                       token=token, node=args.node or "")
    # ---- hub-side commands operate on the local hub state (root on the hub machine)
    from .config import load_config
    from .hub import HubServer, HubState
    from .secrets import get_secret, set_secret
    if os.geteuid() != 0:
        raise SystemExit("hub administration commands must run as root on the hub machine")
    hcfg = load_config(args.config).hub
    state = HubState(hcfg.state_dir, community_min_reporters=hcfg.community_min_reporters,
                     community_min_score=hcfg.community_min_score, community_ttl=hcfg.community_ttl,
                     max_reports_per_hour=hcfg.max_reports_per_node_hour)
    if a == "serve":
        token = get_secret("fleet", "hub_ui_token", args.secrets)
        if not token:
            print("note: no UI token yet (sudo port-authority hub ui-token --generate); the web console is disabled")
        server = HubServer(state, hcfg.listen, ui_token=token, tls_cert=hcfg.tls_cert, tls_key=hcfg.tls_key,
                           community_public=hcfg.community_public)
        if not server.tls:
            print("warning: hub running without TLS; use tls_cert/tls_key or a private network/VPN", file=sys.stderr)
        from .daemon import configure_logging
        configure_logging("info")
        server.start(background=False)
        return 0
    if a == "token":
        token = state.create_token(note=args.note or "")
        print("one-time enrollment token (valid 24h, shown once):")
        print(f"  {token}")
        print("on the node: sudo port-authority hub enroll https://THIS-HUB:PORT  (paste the token when asked)")
        return 0
    if a == "ui-token":
        import secrets as pysecrets
        token = pysecrets.token_urlsafe(24)
        set_secret("fleet", "hub_ui_token", token, args.secrets)
        print("hub web console token (shown once; restart `hub serve` to apply):")
        print(f"  {token}")
        return 0
    if a == "nodes":
        if args.revoke:
            print("revoked" if state.revoke(args.revoke) else "no such node")
            return 0
        ov = state.overview()
        print(_table([[n["node"], "online" if n["online"] else "offline", n.get("version") or "-", n.get("mode") or "-",
                       _ago(n["last_seen"]), n.get("events", 0)] for n in ov["nodes"]],
                     ["NODE", "STATE", "VERSION", "MODE", "LAST SEEN", "EVENTS"]))
        return 0
    if a == "policy":
        if args.kind:
            if not (args.op and args.cidr):
                raise SystemExit("usage: port-authority hub policy deny|allow add|remove CIDR")
            p = state.set_policy(args.kind, args.op, args.cidr)
        else:
            p = state.policy
        print(json.dumps(p, indent=2))
        return 0
    if a == "community":
        feed = state.community_feed()
        print("\n".join(feed) if feed else "(empty)")
        return 0
    raise SystemExit(f"unknown hub action {a}")


# ---------------------------------------------------------------------- parser
def register(sub, sp: Callable, lsub=None) -> None:
    if lsub is not None:
        sp(lsub, "usage", help="token/cost usage against the configured budgets")
        sp(lsub, "pause", help="stop all LLM calls now (admin)")
        sp(lsub, "resume", help="allow LLM calls again (admin)")
        sp(lsub, "reset-breaker", help="close the error circuit breaker (admin)")

    p = sp(sub, "ask", help="ask a question about your events in plain language (admin; uses the LLM)")
    p.add_argument("question", nargs="+")
    p.set_defaults(func=cmd_ask)

    p = sp(sub, "investigate", help="everything known about one IP (+ LLM assessment for admins)")
    p.add_argument("ip")
    p.add_argument("--no-llm", action="store_true")
    p.set_defaults(func=cmd_investigate)

    p = sp(sub, "incidents", help="correlated attack chains")
    p.add_argument("id", nargs="?", type=int)
    p.add_argument("-n", "--limit", type=int, default=30)
    p.add_argument("--min-severity", default="low", choices=["low", "medium", "high", "critical"])
    p.set_defaults(func=cmd_incidents)

    sp(sub, "campaigns", help="payloads sent by many sources at once").set_defaults(func=cmd_campaigns)

    p = sp(sub, "patch", help="virtual patches (LLM-written or manual signatures)")
    ps = p.add_subparsers(dest="action", required=True)
    x = sp(ps, "ls", aliases=["list"])
    x.add_argument("--status", choices=["pending", "approved", "rejected", "expired"])
    x = sp(ps, "propose", help="ask the LLM for a signature from event IDs (admin)")
    x.add_argument("event_ids", help="comma-separated event IDs")
    x = sp(ps, "add", help="add your own regex signature (admin; validated like LLM ones)")
    x.add_argument("pattern")
    x.add_argument("--sample", required=True, help="a request it must match")
    x.add_argument("--name", default="manual signature")
    x.add_argument("--score", type=int, default=90)
    x.add_argument("--approve", action="store_true", help="activate immediately")
    for name in ("approve", "reject", "remove"):
        sp(ps, name).add_argument("id")
    p.set_defaults(func=cmd_patch)

    p = sp(sub, "model", help="inline model: active learning status and guarded retraining")
    ms = p.add_subparsers(dest="action", required=True)
    sp(ms, "status")
    sp(ms, "report", help="report card: how the model did on the events you marked fp/tp")
    x = sp(ms, "retrain", help="retrain from labelled samples; promoted only if it is not worse (admin)")
    x.add_argument("--dry-run", action="store_true", help="evaluate without promoting")
    p.set_defaults(func=cmd_model)

    p = sp(sub, "rules", help="imported Suricata / Emerging Threats rules")
    rs = p.add_subparsers(dest="action", required=True)
    sp(rs, "status")
    sp(rs, "import", help="import a .rules or .tar.gz file / https URL (admin)").add_argument("source")
    sp(rs, "import-crs", help="import the OWASP Core Rule Set (same as `crs import`; admin)").add_argument("source")
    sp(rs, "disable", help="disable one rule, e.g. ET-2010963 (admin)").add_argument("sid")
    sp(rs, "enable").add_argument("sid")
    sp(rs, "clear", help="remove all imported rules (admin)")
    t = sp(rs, "test", help="run the rules over old access logs (files, directories, .gz) and report hits per rule")
    t.add_argument("paths", nargs="+")
    t.add_argument("--rule-file", help="test the [[rule]] entries of this .toml file instead of the loaded rules")
    t.add_argument("--with-builtin", action="store_true", help="with --rule-file: also run the built-in rules")
    t.add_argument("--only", help="comma-separated rule ids, e.g. PA-8007,PA-8008")
    t.add_argument("--top", type=int, default=8, help="example requests per rule (default 8)")
    t.add_argument("-v", "--verbose", action="store_true", help="examples for every rule, and rules with no hits")
    p.set_defaults(func=cmd_rules)

    p = sp(sub, "fingerprints", help="client fingerprints seen (pah1 header-order hashes)")
    p.add_argument("-n", "--limit", type=int, default=30)
    p.set_defaults(func=cmd_fingerprints)

    p = sp(sub, "dns", help="outbound DNS monitoring")
    ds = p.add_subparsers(dest="action", required=True)
    sp(ds, "status")
    sp(ds, "update", help="reload domain blocklists now (admin)")
    p.set_defaults(func=cmd_dns)

    p = sp(sub, "cve", help="installed packages with known vulnerabilities, and which are exposed")
    cs = p.add_subparsers(dest="action")
    sp(cs, "status")
    sp(cs, "scan", help="scan now (admin)")
    p.set_defaults(func=cmd_cve, action="status")

    p = sp(sub, "deception", help="canary credentials and decoy files")
    ds = p.add_subparsers(dest="action", required=True)
    sp(ds, "status")
    sp(ds, "generate", help="create a new canary credential set (admin)")
    sp(ds, "plant", help="write a decoy credentials file and watch it (admin)").add_argument("path")
    p.set_defaults(func=cmd_deception)

    p = sp(sub, "playbook", help="automated responses and their approvals")
    ps = p.add_subparsers(dest="action", required=True)
    sp(ps, "status")
    sp(ps, "pending")
    sp(ps, "approve", help="run a pending playbook (admin)").add_argument("id")
    sp(ps, "deny", help="discard a pending playbook run (admin)").add_argument("id")
    p.set_defaults(func=cmd_playbook)

    p = sp(sub, "runtime", help="runtime exploit detection and blocking")
    rs = p.add_subparsers(dest="action")
    sp(rs, "status")
    sp(rs, "list", help="recent detections and what was done").add_argument("--limit", type=int, default=50)
    sp(rs, "allow", help="allow what a detection was about, from now on (admin)").add_argument("id")
    x = sp(rs, "block", help="block what a detection was about, every time without asking (admin)")
    x.add_argument("id")
    x.add_argument("--once", action="store_true", help="only take back an Allow; ask (or kill) next time")
    x.add_argument("--always", action="store_true", help="the default")
    sp(rs, "forget", help="drop a learned, allowed or always-blocked key (admin)").add_argument("key")
    sp(rs, "relearn", help="forget what was learned and learn again, blocking nothing meanwhile (admin)")
    p.set_defaults(func=cmd_runtime, action="status")

    p = sp(sub, "desktop-agent", help="ask at the desktop about stopped processes (runs in your login session)")
    p.add_argument("--verbose", action="store_true")
    p.set_defaults(func=cmd_desktop_agent)

    p = sp(sub, "ebpf", help="the pa-ebpf kernel agent (real-time in-memory attack detection/blocking)")
    es = p.add_subparsers(dest="action")
    sp(es, "status")
    sp(es, "check", help="show which kernel hooks this machine supports (admin)")
    sp(es, "relearn", help="forget learned behaviour and learn again (admin)")
    sp(es, "sites", help="the sites and folders that site boundaries judge")
    p.set_defaults(func=cmd_ebpf, action="status")

    p = sp(sub, "memory", help="in-memory (fileless) attack scanner")
    ms2 = p.add_subparsers(dest="action")
    sp(ms2, "status")
    sp(ms2, "scan", help="scan now (admin)")
    sp(ms2, "relearn", help="forget learned memory layouts and learn again (admin)")
    p.set_defaults(func=cmd_memory, action="status")

    sp(sub, "tarpit", help="tarpit status").set_defaults(func=lambda a: _remote(a, "tarpit.status", None))
    sp(sub, "k8s", help="Kubernetes pod index status").set_defaults(func=lambda a: _remote(a, "k8s.status", None))

    p = sp(sub, "hub", help="central console: run a hub, or connect this node to one")
    hs = p.add_subparsers(dest="action", required=True)
    sp(hs, "status", help="this node's hub connection")
    sp(hs, "sync", help="sync with the hub now (admin)")
    x = sp(hs, "enroll", help="connect this node to a hub (root)")
    x.add_argument("url")
    x.add_argument("token", nargs="?", help="omit to be prompted (keeps it out of shell history)")
    x.add_argument("--node", help="node name (default: hostname)")
    sp(hs, "serve", help="run the hub server (root, on the hub machine)")
    sp(hs, "token", help="create a one-time enrollment token (hub machine)").add_argument("--note")
    sp(hs, "ui-token", help="create the web console token (hub machine)")
    x = sp(hs, "nodes", help="list enrolled nodes (hub machine)")
    x.add_argument("--revoke", metavar="NODE")
    x = sp(hs, "policy", help="show or change the shared policy (hub machine)")
    x.add_argument("kind", nargs="?", choices=["deny", "allow"])
    x.add_argument("op", nargs="?", choices=["add", "remove"])
    x.add_argument("cidr", nargs="?")
    sp(hs, "community", help="show the community feed (hub machine)")
    p.set_defaults(func=cmd_hub)


__all__ = ["register", "render_advanced_status", "render_usage"]
