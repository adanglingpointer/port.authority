"""Compliance evidence reports (PCI DSS 4.0, HIPAA Security Rule, NIST SP 800-53 r5, ISO/IEC 27001:2022,
SOC 2).

The report maps what port.authority actually does on this host (which protections are on, what
they caught, the configuration assessment from :mod:`port_authority.sca`, MITRE ATT&CK coverage) to
the requirements those protections help meet. It is evidence to hand an assessor, not a
certification: most requirements also need policies, people and processes that no host agent can
show, and every report says so.
"""
from __future__ import annotations

import datetime
import html
import json
from typing import Dict, List, Tuple

DISCLAIMER = ("This report is technical evidence produced automatically by port.authority on one host. It is not "
              "a certification or an attestation of compliance, and covers only the technical controls listed; "
              "the frameworks also require policies, procedures and organisational controls outside its scope.")

# area -> (title, what port.authority contributes)
AREAS: Dict[str, Tuple[str, str]] = {
    "network": ("Network security controls", "nftables filtering of all ports, allow/deny lists, automatic bans"),
    "waf": ("Web application protection", "HTTP inspection inline (NFQUEUE), in logs, or via the reverse-proxy hook, "
            "with port.authority signatures, the ML model and optionally the OWASP CRS"),
    "ids": ("Intrusion detection and prevention", "scoring of every observed connection/request; bans in enforce mode"),
    "integrity": ("Change detection / file integrity", "file integrity monitoring with package checksum verification"),
    "malware": ("Anti-malware", "web-shell/malware scanning (heuristics, YARA, ClamAV, VirusTotal)"),
    "config": ("Secure configuration", "configuration assessment (port.authority PA-SCA checks)"),
    "vuln": ("Vulnerability management", "OSV/KEV checks of installed packages, automatic updates check"),
    "access": ("Access control and authentication", "SSH and account checks; role-based control socket"),
    "login": ("Log-in monitoring", "authentication log monitoring with brute-force detection"),
    "logging": ("Audit logging", "event store, admin audit trail, SIEM export, time synchronisation"),
    "review": ("Log review", "real-time alerts, daily digest, dashboard"),
    "ir": ("Incident response", "incident correlation, approval-gated playbooks, forensic snapshots"),
}

FRAMEWORKS: Dict[str, Tuple[str, List[Tuple[str, str, List[str]]]]] = {
    "pci-dss-4": ("PCI DSS v4.0", [
        ("1.2 / 1.3", "Network security controls are configured and restrict traffic", ["network"]),
        ("2.2", "System components are configured and managed securely", ["config"]),
        ("5.2 / 5.3", "Malicious software is prevented, or detected and addressed", ["malware"]),
        ("6.3.3", "Security patches are installed", ["vuln"]),
        ("6.4.1 / 6.4.2", "Public-facing web applications are protected against attacks", ["waf"]),
        ("8.3", "Strong authentication for users and administrators", ["access"]),
        ("10.2", "Audit logs record user activity and security events", ["logging"]),
        ("10.4.1", "Audit logs are reviewed (automated mechanisms allowed)", ["review"]),
        ("10.5.1", "Audit log history is retained for at least 12 months", ["logging"]),
        ("10.6", "Time-synchronisation mechanisms", ["logging"]),
        ("11.5.1", "Intrusion-detection and/or intrusion-prevention techniques", ["ids"]),
        ("11.5.2", "A change-detection mechanism is deployed", ["integrity"]),
        ("12.10.5", "Incident response covers alerts from security monitoring systems", ["ir"]),
    ]),
    "hipaa": ("HIPAA Security Rule (45 CFR 164)", [
        ("164.308(a)(1)(ii)(D)", "Information system activity review", ["review", "logging"]),
        ("164.308(a)(5)(ii)(B)", "Protection from malicious software", ["malware"]),
        ("164.308(a)(5)(ii)(C)", "Log-in monitoring", ["login"]),
        ("164.308(a)(6)(ii)", "Security incident response and reporting", ["ir"]),
        ("164.312(a)(1)", "Access control", ["access", "network"]),
        ("164.312(b)", "Audit controls", ["logging"]),
        ("164.312(c)(1)", "Integrity", ["integrity"]),
    ]),
    "nist-800-53": ("NIST SP 800-53 Rev. 5", [
        ("AC-7", "Unsuccessful logon attempts", ["login"]),
        ("AC-17", "Remote access", ["access"]),
        ("AU-2 / AU-12", "Event logging and audit record generation", ["logging"]),
        ("AU-6", "Audit record review, analysis and reporting", ["review"]),
        ("AU-8", "Time stamps", ["logging"]),
        ("CM-6", "Configuration settings", ["config"]),
        ("IR-4", "Incident handling", ["ir"]),
        ("RA-5", "Vulnerability monitoring and scanning", ["vuln"]),
        ("SC-7", "Boundary protection", ["network", "waf"]),
        ("SI-2", "Flaw remediation", ["vuln"]),
        ("SI-3", "Malicious code protection", ["malware"]),
        ("SI-4", "System monitoring", ["ids"]),
        ("SI-7", "Software, firmware and information integrity", ["integrity"]),
    ]),
    "iso-27001": ("ISO/IEC 27001:2022 Annex A", [
        ("5.26", "Response to information security incidents", ["ir"]),
        ("8.5", "Secure authentication", ["access", "login"]),
        ("8.7", "Protection against malware", ["malware"]),
        ("8.8", "Management of technical vulnerabilities", ["vuln"]),
        ("8.9", "Configuration management", ["config", "integrity"]),
        ("8.15", "Logging", ["logging"]),
        ("8.16", "Monitoring activities", ["ids", "review"]),
        ("8.17", "Clock synchronisation", ["logging"]),
        ("8.20", "Networks security", ["network", "waf"]),
    ]),
    "soc2": ("SOC 2 Trust Services Criteria (Security)", [
        ("CC6.1", "Logical access security", ["access"]),
        ("CC6.6", "Protection against threats from outside system boundaries", ["network", "waf"]),
        ("CC6.8", "Prevent or detect unauthorised or malicious software", ["malware"]),
        ("CC7.1", "Detect configuration changes and vulnerabilities", ["config", "vuln", "integrity"]),
        ("CC7.2", "Monitor system components for anomalies", ["ids", "logging"]),
        ("CC7.3 / CC7.4", "Evaluate and respond to security events", ["ir", "review"]),
    ]),
}

RANK = {"covered": 2, "partial": 1, "gap": 0}


def _check(sca: dict, cid: str) -> str:
    return next((c["status"] for c in sca.get("checks", []) if c["id"] == cid), "n/a")


def evaluate_areas(ev: dict, sca: dict) -> Dict[str, dict]:
    """area -> {"status": covered|partial|gap, "evidence": [...]} from the collected evidence."""
    enforce = ev.get("mode") == "enforce"
    out: Dict[str, dict] = {}

    def put(area: str, status: str, evidence: List[str]) -> None:
        out[area] = {"status": status, "evidence": evidence}

    events = ev.get("events_by_sensor", {})
    total = sum(events.values())
    put("network", "covered" if ev.get("firewall") and enforce else "partial" if ev.get("firewall") else "gap",
        [f"firewall {'on' if ev.get('firewall') else 'off'}, mode {ev.get('mode')}",
         f"{ev.get('bans', 0)} active bans, {ev.get('allowlist', 0)} allowlist / {ev.get('denylist', 0)} denylist entries"])
    web = [n for n, on in (("inline NFQUEUE inspection", ev.get("nfqueue")), ("reverse-proxy hook", ev.get("proxy")),
                           ("web log monitoring", ev.get("weblog"))) if on]
    put("waf", ("covered" if enforce and (ev.get("proxy") or ev.get("nfqueue")) else "partial") if web else "gap",
        [("web inspection: " + ", ".join(web)) if web else "no HTTP inspection configured",
         f"OWASP CRS {'loaded: ' + str(ev.get('crs_rules')) + ' rules' if ev.get('crs_rules') else 'not loaded'}",
         f"OpenAPI enforcement {'on' if ev.get('api') else 'off'}"])
    put("ids", "covered" if enforce else "partial",
        [f"{total} events logged in the period" + (": " + ", ".join(f"{k} {v}" for k, v in sorted(events.items(),
                                                                                                  key=lambda kv: -kv[1])[:6])
                                                  if events else ""),
         f"mode {ev.get('mode')}" + ("" if enforce else " (detections are not blocked)")])
    fim = ev.get("fim")
    put("integrity", "covered" if fim else "gap",
        [f"FIM watching {fim.get('baseline_files', 0)} files, realtime {'on' if fim.get('realtime') else 'off'}, "
         f"{fim.get('alerts', 0)} alerts" if fim else "file integrity monitoring disabled ([fim] enabled = false)"])
    mal = ev.get("malware")
    if mal:
        engines = [k for k, v in (mal.get("engines") or {}).items() if v is True]
        put("malware", "covered" if len(engines) >= 2 else "partial",
            [f"engines: {', '.join(engines)}", f"{mal.get('findings', 0)} findings, {mal.get('quarantined', 0)} "
             f"quarantined", "" if len(engines) >= 2 else "only built-in heuristics: add ClamAV or YARA rules"])
    else:
        put("malware", "gap", ["malware scanning disabled ([malware] enabled = false)"])
    fails = [c for c in sca.get("checks", []) if c["status"] == "fail"]
    put("config", "covered" if sca and sca.get("score", 0) >= 90 else "partial" if sca else "gap",
        [f"configuration assessment score {sca.get('score', 0)}% ({sca.get('passed', 0)} passed, "
         f"{sca.get('failed', 0)} failed)" if sca else "configuration assessment not run"]
        + [f"FAIL {c['id']} {c['title']}" for c in fails[:8]])
    upd = _check(sca, "PA-SCA-040")
    put("vuln", "covered" if ev.get("cve") and upd == "pass" else "partial" if ev.get("cve") or upd == "pass" else "gap",
        [f"CVE/KEV monitoring {'on' if ev.get('cve') else 'off'}", f"automatic updates: {upd}"])
    acc = [c for c in sca.get("checks", []) if "access" in c["controls"] and c["status"] in ("pass", "fail")]
    acc_fail = [c for c in acc if c["status"] == "fail"]
    put("access", "covered" if acc and not acc_fail else "partial",
        [f"{len(acc) - len(acc_fail)}/{len(acc)} access checks pass"] + [f"FAIL {c['id']} {c['title']}"
                                                                         for c in acc_fail[:5]]
        + ["control socket: role-based (admin/viewer), every admin action audited"])
    put("login", "covered" if ev.get("authlog") else "gap",
        [f"auth log monitoring {'on' if ev.get('authlog') else 'off'}; {events.get('authlog', 0)} events"])
    log_checks = {cid: _check(sca, cid) for cid in ("PA-SCA-041", "PA-SCA-052")}
    put("logging", "covered" if all(v in ("pass", "n/a") for v in log_checks.values()) else "partial",
        [f"event store retention {ev.get('retention_days', 0)} days; SIEM export "
         f"{'on' if ev.get('export') else 'off'}", f"{ev.get('audit_entries', 0)} admin actions in the audit trail",
         f"time sync: {log_checks['PA-SCA-041']}; 12-month retention: {log_checks['PA-SCA-052']}"])
    review = [n for n, on in (("alerts", ev.get("alerts")), ("daily digest", ev.get("digest"))) if on]
    put("review", "covered" if review else "partial",
        [("automated review: " + ", ".join(review)) if review else "dashboard only: enable [alerts] or [digest]"])
    put("ir", "covered" if ev.get("correlation") and ev.get("playbooks") else "partial" if ev.get("correlation") else "gap",
        [f"incident correlation {'on' if ev.get('correlation') else 'off'} ({ev.get('incidents', 0)} incidents)",
         f"response playbooks {'on' if ev.get('playbooks') else 'off'}"])
    for a in out.values():
        a["evidence"] = [e for e in a["evidence"] if e]
    return out


def build_report(ev: dict, sca: dict, frameworks: List[str], organization: str = "") -> dict:
    areas = evaluate_areas(ev, sca)
    fw_out = []
    for key in frameworks:
        if key not in FRAMEWORKS:
            continue
        name, reqs = FRAMEWORKS[key]
        rows = []
        for rid, title, area_keys in reqs:
            st = min((areas[a]["status"] for a in area_keys), key=lambda s: RANK[s])
            rows.append({"id": rid, "title": title, "status": st, "areas": area_keys})
        summary = {s: sum(1 for r in rows if r["status"] == s) for s in ("covered", "partial", "gap")}
        fw_out.append({"key": key, "name": name, "summary": summary, "requirements": rows})
    from .attack import describe
    techniques = [{**describe(t), "events": n} for t, n in (ev.get("techniques") or {}).items()]
    return {
        "title": "port.authority compliance evidence report",
        "organization": organization, "host": ev.get("host"), "version": ev.get("version"),
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "period_days": ev.get("period_days"), "disclaimer": DISCLAIMER,
        "areas": {k: {"title": AREAS[k][0], "contribution": AREAS[k][1], **v} for k, v in areas.items()},
        "frameworks": fw_out, "assessment": sca, "attack_techniques": techniques,
    }


def render(report: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, default=str)
    if fmt == "md":
        return _markdown(report)
    if fmt == "html":
        return _html(report)
    raise ValueError("format must be json, md or html")


_ICON = {"covered": "✅ covered", "partial": "⚠️ partial", "gap": "❌ gap", "pass": "✅ pass", "fail": "❌ fail",
         "n/a": "– n/a", "skipped": "– skipped", "error": "⚠️ error"}


def _markdown(r: dict) -> str:
    out = [f"# {r['title']}", "", f"**Host:** {r['host']}  ", f"**Organization:** {r['organization'] or '—'}  ",
           f"**Generated:** {r['generated']} (events from the last {r['period_days']} days)  ",
           f"**port.authority:** {r['version']}", "", f"> {r['disclaimer']}", "", "## Summary", ""]
    for fw in r["frameworks"]:
        s = fw["summary"]
        out.append(f"- **{fw['name']}**: {s['covered']} covered, {s['partial']} partial, {s['gap']} gaps")
    for fw in r["frameworks"]:
        out += ["", f"## {fw['name']}", "", "| Requirement | | Status | Evidence areas |", "|---|---|---|---|"]
        for q in fw["requirements"]:
            out.append(f"| {q['id']} | {q['title']} | {_ICON[q['status']]} | "
                       f"{', '.join(r['areas'][a]['title'] for a in q['areas'])} |")
    out += ["", "## Evidence by area", ""]
    for a in r["areas"].values():
        out += [f"### {a['title']} — {_ICON[a['status']]}", "", f"_{a['contribution']}_", ""]
        out += [f"- {e}" for e in a["evidence"]] + [""]
    sca = r["assessment"]
    if sca:
        out += ["## Configuration assessment", "", f"Score **{sca['score']}%** ({sca['passed']} passed, "
                f"{sca['failed']} failed).", "", "| Check | | Severity | Result | Evidence | Fix |", "|---|---|---|---|---|---|"]
        for c in sca["checks"]:
            fix = c["remediation"] if c["status"] == "fail" else ""
            out.append(f"| {c['id']} | {c['title']} | {c['severity']} | {_ICON.get(c['status'], c['status'])} | "
                       f"{c['evidence'].replace('|', '/')} | {fix.replace('|', '/')} |")
    if r["attack_techniques"]:
        out += ["", "## MITRE ATT&CK techniques observed", "", "| Technique | Name | Tactic | Events |", "|---|---|---|---|"]
        out += [f"| [{t['id']}]({t['reference']}) | {t['name']} | {t['tactic']} | {t['events']} |"
                for t in r["attack_techniques"]]
    return "\n".join(out) + "\n"


def _html(r: dict) -> str:
    e = html.escape
    color = {"covered": "#1a7f37", "partial": "#9a6700", "gap": "#cf222e", "pass": "#1a7f37", "fail": "#cf222e"}

    def badge(s: str) -> str:
        return f'<span class="b" style="background:{color.get(s, "#6e7781")}">{e(s)}</span>'
    parts = [f"<h1>{e(r['title'])}</h1>",
             f"<p class=meta>Host <b>{e(str(r['host']))}</b> · {e(r['organization'] or '')} · generated "
             f"{e(r['generated'])} · events from the last {r['period_days']} days · port.authority {e(str(r['version']))}</p>",
             f"<p class=disc>{e(r['disclaimer'])}</p>", "<h2>Summary</h2><ul>"]
    for fw in r["frameworks"]:
        s = fw["summary"]
        parts.append(f"<li><b>{e(fw['name'])}</b>: {s['covered']} covered, {s['partial']} partial, {s['gap']} gaps</li>")
    parts.append("</ul>")
    for fw in r["frameworks"]:
        parts.append(f"<h2>{e(fw['name'])}</h2><table><tr><th>Requirement</th><th></th><th>Status</th><th>Areas</th></tr>")
        for q in fw["requirements"]:
            parts.append(f"<tr><td>{e(q['id'])}</td><td>{e(q['title'])}</td><td>{badge(q['status'])}</td><td>"
                         f"{e(', '.join(r['areas'][a]['title'] for a in q['areas']))}</td></tr>")
        parts.append("</table>")
    parts.append("<h2>Evidence by area</h2>")
    for a in r["areas"].values():
        parts.append(f"<h3>{e(a['title'])} {badge(a['status'])}</h3><p class=c>{e(a['contribution'])}</p><ul>"
                     + "".join(f"<li>{e(x)}</li>" for x in a["evidence"]) + "</ul>")
    sca = r["assessment"]
    if sca:
        parts.append(f"<h2>Configuration assessment — {sca['score']}%</h2><table><tr><th>Check</th><th></th>"
                     "<th>Severity</th><th>Result</th><th>Evidence</th><th>Fix</th></tr>")
        for c in sca["checks"]:
            parts.append(f"<tr><td>{e(c['id'])}</td><td>{e(c['title'])}</td><td>{e(c['severity'])}</td><td>"
                         f"{badge(c['status'])}</td><td>{e(c['evidence'])}</td><td>"
                         f"{e(c['remediation'] if c['status'] == 'fail' else '')}</td></tr>")
        parts.append("</table>")
    if r["attack_techniques"]:
        parts.append("<h2>MITRE ATT&amp;CK techniques observed</h2><table><tr><th>Technique</th><th>Name</th>"
                     "<th>Tactic</th><th>Events</th></tr>")
        for t in r["attack_techniques"]:
            parts.append(f"<tr><td><a href=\"{e(t['reference'])}\">{e(t['id'])}</a></td><td>{e(t['name'])}</td>"
                         f"<td>{e(t['tactic'])}</td><td>{t['events']}</td></tr>")
        parts.append("</table>")
    style = ("body{font:14px/1.45 system-ui,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em;color:#1f2328}"
             "table{border-collapse:collapse;width:100%;margin:.5em 0 1.5em}td,th{border:1px solid #d0d7de;padding:4px 8px;"
             "text-align:left;vertical-align:top}th{background:#f6f8fa}.b{color:#fff;border-radius:10px;padding:1px 8px;"
             "font-size:12px}.disc{background:#fff8c5;border:1px solid #d4a72c;padding:8px;border-radius:6px}"
             ".meta,.c{color:#59636e}@media print{.b{-webkit-print-color-adjust:exact;print-color-adjust:exact}}")
    return (f"<!DOCTYPE html><html lang=en><meta charset=utf-8><title>{e(r['title'])}</title><style>{style}</style>"
            f"<body>{''.join(parts)}</body></html>")
