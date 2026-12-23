"""`port-authority rules test`: rules over old access logs."""
import gzip
import json

from port_authority.cli import main
from port_authority.engine.rules import BUILTIN_RULES
from port_authority.rulestest import render, run

LOG = """203.0.113.1 - - [10/Dec/2026:10:00:00 +0000] "GET /@fs/root/.env?raw?? HTTP/1.1" 404 10 "-" "x"
203.0.113.2 - - [10/Dec/2026:10:00:01 +0000] "GET /@fs/root/.env?raw?? HTTP/1.1" 404 10 "-" "x"
203.0.113.3 - - [10/Dec/2026:10:00:02 +0000] "GET /.cursor/mcp.json HTTP/1.1" 200 900 "-" "x"
203.0.113.4 - - [10/Dec/2026:10:00:03 +0000] "GET /index.html HTTP/1.1" 200 900 "-" "Mozilla/5.0"
garbage line
GET /.claude/settings.json HTTP/1.1
"""


def test_report(tmp_path):
    (tmp_path / "access_log").write_text(LOG)
    with gzip.open(tmp_path / "access_log.1.gz", "wt") as fh:
        fh.write(LOG.splitlines()[0] + "\n")
    res = run(BUILTIN_RULES, [str(tmp_path)])
    assert res["files"] == 2 and res["requests"] == 6
    rules = {r["id"]: r for r in res["rules"]}
    assert rules["PA-8007"]["hits"] == 3 and rules["PA-8007"]["addresses"] == 2
    assert rules["PA-8008"]["hits"] == 2 and rules["PA-8008"]["ok_hits"] == 1
    text = render(res)
    assert "!! 1 answered 2xx" in text and "2xx      1  GET /.cursor/mcp.json" in text


def test_cli_with_rule_file(tmp_path, capsys):
    (tmp_path / "access.log").write_text(LOG)
    rf = tmp_path / "mine.toml"
    rf.write_text('[[rule]]\nid = "LOCAL-1"\nname = "index"\nscore = 50\npattern = "/index\\\\.html"\n')
    assert main(["rules", "test", "--rule-file", str(rf), "--json", str(tmp_path / "access.log")]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [r["id"] for r in out["rules"]] == ["LOCAL-1"] and out["rules"][0]["ok_hits"] == 1
    assert main(["rules", "test", "--only", "PA-0000", str(tmp_path / "access.log")]) == 2
    assert main(["rules", "test", str(tmp_path / "missing")]) == 2
