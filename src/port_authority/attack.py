"""MITRE ATT&CK tagging.

Every stored event gets the ATT&CK (Enterprise) technique IDs its sensor and reasons point to, so
SIEMs can pivot on ``threat.technique.id`` and compliance reports can show coverage. Tagging is a
best-effort mapping from port.authority's own detections (keyword rules over the reason text), not
an attribution: a reason that matches nothing gets no tag rather than a guess.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Tuple

# technique id -> (name, tactic)
TECHNIQUES: Dict[str, Tuple[str, str]] = {
    "T1595": ("Active Scanning", "reconnaissance"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "reconnaissance"),
    "T1046": ("Network Service Discovery", "discovery"),
    "T1190": ("Exploit Public-Facing Application", "initial-access"),
    "T1133": ("External Remote Services", "initial-access"),
    "T1078": ("Valid Accounts", "initial-access"),
    "T1110": ("Brute Force", "credential-access"),
    "T1110.003": ("Brute Force: Password Spraying", "credential-access"),
    "T1110.004": ("Brute Force: Credential Stuffing", "credential-access"),
    "T1059": ("Command and Scripting Interpreter", "execution"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "execution"),
    "T1203": ("Exploitation for Client Execution", "execution"),
    "T1505.003": ("Server Software Component: Web Shell", "persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "persistence"),
    "T1053.003": ("Scheduled Task/Job: Cron", "persistence"),
    "T1543.002": ("Create or Modify System Process: Systemd Service", "persistence"),
    "T1574.006": ("Hijack Execution Flow: Dynamic Linker Hijacking", "persistence"),
    "T1136": ("Create Account", "persistence"),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid", "privilege-escalation"),
    "T1068": ("Exploitation for Privilege Escalation", "privilege-escalation"),
    "T1055": ("Process Injection", "defense-evasion"),
    "T1055.008": ("Process Injection: Ptrace System Calls", "defense-evasion"),
    "T1620": ("Reflective Code Loading", "defense-evasion"),
    "T1036": ("Masquerading", "defense-evasion"),
    "T1070": ("Indicator Removal", "defense-evasion"),
    "T1027": ("Obfuscated Files or Information", "defense-evasion"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "defense-evasion"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "credential-access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "credential-access"),
    "T1083": ("File and Directory Discovery", "discovery"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "command-and-control"),
    "T1071.004": ("Application Layer Protocol: DNS", "command-and-control"),
    "T1568.002": ("Dynamic Resolution: Domain Generation Algorithms", "command-and-control"),
    "T1572": ("Protocol Tunneling", "command-and-control"),
    "T1105": ("Ingress Tool Transfer", "command-and-control"),
    "T1048": ("Exfiltration Over Alternative Protocol", "exfiltration"),
    "T1041": ("Exfiltration Over C2 Channel", "exfiltration"),
    "T1496": ("Resource Hijacking", "impact"),
    "T1499": ("Endpoint Denial of Service", "impact"),
    "T1498": ("Network Denial of Service", "impact"),
    "T1565.001": ("Data Manipulation: Stored Data Manipulation", "impact"),
    "T1609": ("Container Administration Command", "execution"),
    "T1611": ("Escape to Host", "privilege-escalation"),
}

# (regex over the lower-cased reasons, techniques). First all matches are collected; order doesn't matter.
_RULES: List[Tuple[re.Pattern, Tuple[str, ...]]] = [(re.compile(p), t) for p, t in [
    (r"sql|xss|cross-site|path traversal|file inclusion|\blfi\b|\brfi\b|command injection|remote command|\brce\b|"
     r"log4|jndi|\bssrf\b|\bxxe\b|deserial|template injection|\bssti\b|php injection|java injection|node\.?js injection|"
     r"spring4shell|shellshock|struts|exploit|virtual patch|(?<!shield )cve-\d", ("T1190",)),
    (r"privilege-escalation shield", ("T1068",)),
    (r"scanner|sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|vulnerability scan|probe for|"
     r"sensitive file|known exploit path|decoy url", ("T1595.002",)),
    (r"port scan|syn scan|portscan|scanned \d+ ports|ports in ", ("T1046",)),
    (r"brute|failed login|failed password|authentication fail|login fail|auth fail|invalid user|too many login",
     ("T1110",)),
    (r"spray", ("T1110.003",)),
    (r"credential stuffing|many usernames", ("T1110.004",)),
    (r"canary credential|decoy credential", ("T1078",)),
    (r"ssh|rdp|vpn|openvpn|wireguard|ipsec", ("T1133",)),
    (r"shell spawn|spawned a shell|reverse shell|/bin/sh|/bin/bash|interactive shell|bash -i", ("T1059.004",)),
    (r"web ?shell|webshell|china chopper|c99|r57|b374k|wso shell", ("T1505.003",)),
    (r"authorized_keys", ("T1098.004",)),
    (r"cron", ("T1053.003",)),
    (r"systemd unit|\.service\b|/etc/systemd", ("T1543.002",)),
    (r"ld\.so\.preload|ld_preload|dynamic linker", ("T1574.006",)),
    (r"new account|useradd|uid 0 account|added user", ("T1136",)),
    (r"setuid|setgid|\bsuid\b", ("T1548.001",)),
    (r"privilege escalation|made root|became root|commit_creds|uid change|uid \d+ -> 0", ("T1068",)),
    (r"ptrace|process_vm|/proc/<pid>/mem|memory of", ("T1055.008",)),
    (r"process injection|injected code|code injection into|shellcode|executable anonymous memory|executable memory",
     ("T1055",)),
    (r"memfd|fileless|reflective|deleted executable|from memory", ("T1620",)),
    (r"masquerad|renamed itself|comm change|pretend", ("T1036",)),
    (r"log (?:file )?(?:deleted|truncated|cleared)|history cleared|wtmp|lastlog", ("T1070",)),
    (r"obfuscat|base64[_ ]decode|high entropy|packed", ("T1027",)),
    (r"port\.authority (?:stopped|disabled)|auditd stopped|disable[sd]? (?:the )?firewall|selinux disabled",
     ("T1562.001",)),
    (r"/etc/shadow|/etc/passwd|/etc/gshadow", ("T1003.008",)),
    (r"\.env\b|wp-config|credentials file|\.aws/credentials|id_rsa|\.git-credentials", ("T1552.001",)),
    (r"decoy file|decoy opened", ("T1083",)),
    (r"\bdga\b|algorithmically generated|random-looking domain", ("T1568.002",)),
    (r"dns tunnel|long dns|txt record flood|dns exfil", ("T1071.004", "T1572")),
    (r"beacon|\bc2\b|command and control|callback", ("T1071.001",)),
    (r"curl .*\| *sh|wget .*\| *sh|downloaded and executed|ingress tool|dropper", ("T1105",)),
    (r"exfil|large upload|unusual outbound|unusual connection", ("T1048",)),
    (r"miner|xmrig|stratum|cryptojack|monero", ("T1496",)),
    (r"rate limit|flood|ddos|syn flood|slowloris|too many requests|waiting room|connection cap", ("T1499",)),
    (r"file integrity|binary (?:was )?modified|modified system binary|checksum mismatch", ("T1565.001",)),
    (r"kubectl exec|container exec|exec into pod|denied exec in pod", ("T1609",)),
    (r"container escape|escape to host|mounted the host", ("T1611",)),
]]

_SENSOR_DEFAULTS = {
    "honeypot": ("T1595",),
    "authlog": ("T1110",),
    "dns": ("T1071.004",),
    "fim": ("T1565.001",),
    "malware": ("T1105",),
}


def tag(sensor: str, reasons: Iterable[str]) -> List[str]:
    text = " | ".join(reasons).lower()
    out: List[str] = []
    for rx, techniques in _RULES:
        if rx.search(text):
            out += [t for t in techniques if t not in out]
    if not out:
        out = list(_SENSOR_DEFAULTS.get(sensor, ()))
    return out[:6]


def describe(tid: str) -> dict:
    name, tactic = TECHNIQUES.get(tid, ("", ""))
    base = tid.split(".")[0]
    url = f"https://attack.mitre.org/techniques/{base}/" + (f"{tid.split('.')[1]}/" if "." in tid else "")
    return {"id": tid, "name": name, "tactic": tactic, "reference": url}


def to_ecs(rec: dict) -> dict:
    """Elastic Common Schema (8.x) document for an event record (as published on the bus/exported)."""
    techniques = [t for t in (rec.get("techniques") or "").split(",") if t] if isinstance(rec.get("techniques"), str) \
        else list(rec.get("techniques") or [])
    desc = [describe(t) for t in techniques]
    inbound = rec.get("direction", "in") == "in"
    reasons = rec.get("reasons") or []
    doc: Dict[str, Any] = {
        "@timestamp": _iso(rec.get("ts")),
        "ecs": {"version": "8.11.0"},
        "event": {"kind": "alert", "category": ["intrusion_detection", "network"], "type": ["denied"]
                  if rec.get("action", "").startswith(("drop", "ban", "block")) else ["info"],
                  "action": rec.get("action"), "module": "port_authority", "dataset": f"port_authority.{rec.get('sensor')}",
                  "risk_score": rec.get("score"), "severity": rec.get("score"), "id": str(rec.get("id", "")),
                  "reason": reasons[0] if reasons else None},
        "rule": {"description": "; ".join(reasons[:5])},
        "source": {"ip": rec.get("src_ip") if _is_ip(rec.get("src_ip")) else None, "port": rec.get("src_port") or None},
        "destination": {"ip": rec.get("dst_ip") or None, "port": rec.get("dst_port") or None},
        "network": {"transport": rec.get("proto") or None, "direction": "ingress" if inbound else "egress"},
        "observer": {"type": "ips", "product": "port.authority", "vendor": "port.authority"},
    }
    if rec.get("process"):
        doc["process"] = {"name": str(rec["process"]).split("[")[0]}
    if rec.get("country"):
        doc["source"]["geo"] = {"country_iso_code": rec["country"]}
    if rec.get("ja4"):
        doc["tls"] = {"client": {"ja4": rec["ja4"]}}
    if rec.get("sni"):
        doc.setdefault("tls", {})["client"] = {**doc.get("tls", {}).get("client", {}), "server_name": rec["sni"]}
    if desc:
        doc["threat"] = {"framework": "MITRE ATT&CK",
                         "technique": [{"id": d["id"].split(".")[0], "name": TECHNIQUES.get(d["id"].split(".")[0],
                                                                                            (d["name"], ""))[0],
                                        "reference": f"https://attack.mitre.org/techniques/{d['id'].split('.')[0]}/"}
                                       for d in desc],
                         "tactic": [{"name": d["tactic"]} for d in desc if d["tactic"]]}
        subs = [d for d in desc if "." in d["id"]]
        if subs:
            doc["threat"]["technique"][0]["subtechnique"] = [{"id": d["id"], "name": d["name"],
                                                              "reference": d["reference"]} for d in subs]
    return _prune(doc)


def _is_ip(v) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(v)
        return True
    except (ValueError, TypeError):
        return False


def _iso(ts) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(float(ts or 0), tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _prune(obj):
    if isinstance(obj, dict):
        out = {k: _prune(v) for k, v in obj.items() if v not in (None, "", [], {})}
        return {k: v for k, v in out.items() if v not in (None, "", [], {})}
    if isinstance(obj, list):
        return [_prune(v) for v in obj]
    return obj
