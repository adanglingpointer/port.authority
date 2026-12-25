"""Signature rules (tier 1).

Rules run on *normalized* text (URL/HTML-decoded, lowercased, SQL comments stripped; see
:func:`port_authority.engine.normalize.normalize`). Scores are 0-100: >= 90 is treated as
near-certain and can block on its own; 50-89 sends the event to review.

Custom rules: drop ``*.toml`` files in ``/etc/port-authority/rules.d``::

    [[rule]]
    id = "LOCAL-0001"
    name = "Legacy admin panel probe"
    category = "recon"
    score = 70
    pattern = '/old-admin/'
"""
from __future__ import annotations

import logging
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Pattern

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    score: int
    pattern: Pattern


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    name: str
    category: str
    score: int

    def describe(self) -> str:
        return f"{self.rule_id} {self.name}"


def _r(id_: str, name: str, category: str, score: int, pattern: str, flags: int = 0) -> Rule:
    return Rule(id_, name, category, score, re.compile(pattern, flags))


BUILTIN_RULES: List[Rule] = [
    # --- SQL injection
    _r("PA-1001", "SQLi UNION SELECT", "sqli", 90, r"\bunion\b[\s(]+(?:all\s+|distinct\s+)?select\b"),
    _r("PA-1002", "SQLi tautology", "sqli", 85,
       r"['\"`)]\s*(?:or|\|\|)\s+['\"`(]?\s*\d+\s*['\"`)]?\s*=\s*['\"`(]?\s*\d+"
       r"|['\"]\s*or\s+['\"][^'\"]{0,20}['\"]\s*=\s*['\"]"),
    _r("PA-1003", "SQLi time-based", "sqli", 88,
       r"\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|waitfor\s+delay\s+'"),
    _r("PA-1004", "SQLi stacked destructive query", "sqli", 90,
       r";\s*(?:drop|truncate|alter)\s+(?:table|database|user)\b|;\s*exec(?:ute)?\s+xp_cmdshell"),
    _r("PA-1005", "SQLi schema enumeration", "sqli", 75,
       r"\binformation_schema\b|\bsysobjects\b|\bpg_catalog\b|\bsqlite_master\b|\bextractvalue\s*\("),
    # --- XSS
    _r("PA-2001", "XSS script tag", "xss", 88, r"<\s*script\b"),
    _r("PA-2002", "XSS event handler", "xss", 82,
       r"<[^>]*[\s/]on(?:error|load|mouseover|focus|click|toggle|begin|animationstart|pointerover)\s*="),
    _r("PA-2003", "XSS javascript: URI", "xss", 70, r"(?:^|[\s=\"'(])javascript\s*:\s*\S"),
    _r("PA-2004", "XSS cookie theft", "xss", 75, r"\bdocument\.cookie\b"),
    # --- Path traversal / LFI
    _r("PA-3001", "Path traversal", "traversal", 80, r"(?:\.\.[/\\]){2,}|(?:\.\.\.\.//){2,}"),
    _r("PA-3002", "Sensitive OS file access", "traversal", 90,
       r"/etc/(?:passwd|shadow)\b|\b(?:win|boot)\.ini\b|/proc/self/(?:environ|cmdline)"),
    # --- Command injection / RCE
    _r("PA-4001", "Command injection", "cmdi", 85,
       r"(?:;|\|\|?|`|\$\(|&&)\s*(?:cat|wget|curl|bash|sh|nc|ncat|netcat|python[23]?|perl|chmod|whoami|uname)\b"),
    _r("PA-4002", "Shell or PowerShell invocation", "cmdi", 85,
       r"/bin/(?:ba|z|da)?sh\b|\bcmd(?:\.exe)?\s+/c\b|powershell(?:\.exe)?\s+-(?:e|enc|nop|w)\b"),
    # (Live decoy, Dec 2026: "/goform/webRead/open/?path=|id" and Mirai's "; busybox" probes slipped past PA-4001.)
    _r("PA-4005", "Command injection probe", "cmdi", 80,
       r"(?:;|\|\|?|`|\$\(|&&)\s*(?:id(?=$|[\s;|&`)'\"])|busybox\b|tftp\b|ifconfig\b|ping\s+-c\b)"),
    _r("PA-4003", "Shellshock", "cmdi", 95, r"\(\)\s*\{\s*:?\s*;\s*\}\s*;"),
    _r("PA-4004", "Reverse shell", "cmdi", 95, r"/dev/tcp/\d|\bmkfifo\b|\bnc\s+-e\b|bash\s+-i\s*>&"),
    # --- Java / JNDI / expression languages
    _r("PA-5001", "Log4Shell JNDI lookup", "jndi", 98, r"\$\{\s*jndi\s*:"),
    _r("PA-5002", "Obfuscated JNDI lookup", "jndi", 88, r"\$\{[^}]{0,60}\$\{\s*(?:lower|upper|env|sys|::-)"),
    _r("PA-5003", "Spring4Shell class loader", "rce", 95, r"class\.module\.classloader"),
    _r("PA-5004", "OGNL injection", "rce", 90, r"#_memberaccess|@java\.lang\.runtime@"),
    _r("PA-5005", "Java serialized object (base64)", "deserialization", 70, r"\bro0ab[a-z0-9+/=]{12,}"),
    # --- PHP
    _r("PA-6001", "PHP wrapper abuse", "lfi", 85,
       r"php://(?:input|filter|expect)|\bexpect://|\bdata://text/plain;base64"),
    _r("PA-6002", "PHP code injection", "rce", 90,
       r"<\?php|\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open)\s*\(\s*(?:\$_(?:get|post|request|cookie)|base64_decode)"),
    _r("PA-6004", "JSP/Java webshell code", "rce", 90,
       r"runtime\.getruntime\(\)\.exec\s*\(|new\s+(?:java\.lang\.)?processbuilder\s*\("
       r"|<%@\s*page\s+import\s*=\s*\"java\.(?:io|lang)"),
    # Node.js code injection: server-side JavaScript reaching for a shell (eval endpoints, template injection,
    # prototype pollution gadgets).
    _r("PA-6005", "Node.js code injection", "rce", 92,
       r"(?:process\.mainmodule\.require|require)\s*\(\s*['\"`]child_process['\"`]\s*\)\s*\.\s*(?:exec|execsync|spawn|spawnsync|execfile)\b"
       r"|constructor\.constructor\s*\(\s*['\"`]return\s+process"),
    # React Server Components "React2Shell" (CVE-2025-55182, Dec 2025): a Next.js server action body that walks the
    # prototype chain to Function(). Live decoy, 23 Dec 2026: scored 84 on the model alone, no rule.
    _r("PA-5007", "React Server Components RCE (React2Shell)", "rce", 95,
       r"\$\d+:(?:__proto__|constructor):(?:then|constructor)\b|\"_response\"\s*:\s*\{\s*\"_prefix\""),
    _r("PA-6003", "PHP-CGI argument injection", "rce", 90, r"allow_url_include\s*=\s*(?:1|on)|auto_prepend_file\s*="),
    # --- SSRF / template / XXE
    _r("PA-7001", "Cloud metadata SSRF", "ssrf", 80,
       r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254"),
    _r("PA-7101", "Server-side template injection", "ssti", 90,
       r"\{\{[^}]{0,120}(?:__class__|__globals__|__builtins__|__subclasses__|__mro__)"),
    _r("PA-7102", "Template injection probe", "ssti", 60, r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}"),
    _r("PA-7201", "XML external entity", "xxe", 90, r"<!entity\s+(?:%\s*)?\S+\s+system\b"),
    # --- Recon / scanners / known exploit paths
    _r("PA-8001", "Sensitive file probe", "recon", 65,
       r"/(?:\.env|\.git/(?:config|head)|\.aws/credentials|\.ssh/id_[a-z0-9]+|wp-config\.php(?:\.bak|~)?"
       r"|\.htpasswd|phpinfo\.php|actuator/(?:env|heapdump)|\.ds_store)(?![a-z0-9_])"),
    _r("PA-8002", "Known scanner user agent", "recon", 70,
       r"\b(?:sqlmap|nikto|nmap scripting engine|masscan|zgrab|nuclei|acunetix|wpscan|dirbuster|gobuster"
       r"|feroxbuster|openvas|w3af|zmeu|jndi-exploit|nerva/\d|zmap|[a-z-]*sipscan)\b"),
    _r("PA-8003", "Known IoT/appliance exploit path", "exploit", 85,
       r"/(?:boaform/|hnap1/?|cgi-bin/luci/;stok=|vendor/phpunit/phpunit/src/util/php/eval-stdin\.php"
       r"|_ignition/execute-solution|wls-wsat/|shell\?cd\+)"),
    # Endpoints of mass-exploited enterprise CVEs that only scanners and exploit kits request; seen in the Plesk
    # logs and on the live decoy scoring 11-79 (SAP CVE-2025-31324, Spring Cloud Gateway CVE-2022-22947, OFBiz
    # CVE-2024-38856, F5 CVE-2022-1388, vCenter CVE-2021-21972, Druid CVE-2021-25646, Citrix CVE-2019-19781,
    # Exchange ProxyShell recon, Docker API).
    _r("PA-8004", "Known enterprise-app exploit endpoint", "exploit", 85,
       r"/(?:developmentserver/metadatauploader|actuator/gateway/(?:routes|refresh)|webtools/control/\S*programexport"
       r"|mgmt/tm/util/bash|ui/vropspluginui/rest/services/upload|druid/indexer/v1/sampler"
       r"|vpns?/(?:\.\./)+vpns/|setupwizard\.aspx/|ecp/current/exporttool/|(?:v1\.\d+/)?containers/(?:json|create)(?![a-z0-9_])"
       # Jira path traversal (CVE-2021-26086): /s/<x>/_/;/META-INF/... and the "..::" color-picker form
       r"|_/;/meta-inf/|download/resources/[\w.:/-]+?(?:\.\.::){2})"),
    _r("PA-8005", "CI/CD secret probe", "recon", 75,
       r"/secrets/(?:hudson\.util\.secret|master\.key|initialadminpassword)(?![a-z0-9_])"),
    # Names of webshells and backdoors that bots look for on already-compromised sites. Over 100,000 of these hit
    # the old Plesk server, none answered 200; generic names (about.php, file.php, radio.php...) are left out.
    _r("PA-8006", "Known webshell/backdoor probe", "recon", 80,
       r"/(?:alfa|wso|c99|r57|classwithtostring|wp_filemanager|xmrlpc|wp-conflg|lock360|marijuana|gecko|xleet"
       r"|this_is_a_new_hello_world|hbypass|wp-filexxzs)\.php(?![a-z0-9_])|/wp-content/plugins/hellopress/"
       r"|/alfa_data/|alfacgiapi/"),
    # Vite dev-server arbitrary file read (CVE-2025-30208, -31125, -31486): /@fs/ plus the "?raw??" style query
    # that slips past the allow-list, or /@fs/ aimed at a secrets file. 7,400 such requests hit the old server.
    _r("PA-8007", "Vite dev-server file-read exploit", "exploit", 90,
       r"/@fs/\S*?(?:\?\S*?(?:raw\?\?|raw&url\?\?|url&raw\?\?|inline=1\.wasm\?init)"
       r"|(?<=/)(?:\.env(?:\.[a-z0-9_]+)*|\.aws/credentials|\.npmrc|\.netrc|\.pypirc|\.yarnrc|\.my\.cnf"
       r"|\.git-credentials|\.claude/settings\.json|rootkey\.csv|serviceaccount/(?:token|ca\.crt)|settings\.py"
       r"|appsettings\.json|sites/default/settings\.php|\.ssh/[a-z0-9_]+|\.git/config|\.docker/config\.json|\.docker\.env"
       r"|\.aws/config|\.(?:google|azure)/credentials\.json|wp-config\.php|config/(?:mail|database|services)\.php"
       r"|config\.php)(?![a-z0-9_]))"),
    # AI coding agents keep API keys and MCP server configs in dotfiles; bots now hunt for them like .env files
    # (2,900 such requests hit the old server: .claude/.credentials.json, .cursor/mcp.json, claude_desktop_config.json).
    # Open-proxy hunting: ask the server to fetch a "proxy judge" page or tunnel to a big site. A web server is not a
    # proxy; one that answers is abused for spam and click fraud (live decoy, 23 Dec 2026: GET http://azenv.net/).
    _r("PA-8010", "Open proxy probe", "recon", 70,
       r"^connect [a-z0-9.-]+:\d+ http/"
       r"|^[a-z]{3,7} https?://(?:[a-z0-9-]+\.)*(?:azenv\.net|proxyjudge\.[a-z.]+|httpbin\.org|ip-api\.com|icanhazip\.com"
       r"|ipinfo\.io|api\.ipify\.org|checkip\.amazonaws\.com|ifconfig\.(?:me|co)|whatismyip[a-z.]*|google\.com"
       r"|bing\.com|baidu\.com|yahoo\.com|wikipedia\.org|example\.com)(?::\d+)?[/\s]"),
    # A bot that has asked both decoy servers for the FreePBX admin page every hour for two days, always as
    # User-Agent "xfa1" (live decoy, 24-25 Dec 2026): 85 every time, never banned. The admin page alone is a
    # real FreePBX's own login, so only that page asked for by that bot is near-certain.
    _r("PA-8011", "FreePBX admin probe by recon bot", "recon", 90,
       r"^[a-z]{3,7} /admin/config\.php[^\r\n]*[\s\S]{0,1500}?^user-agent:[ \t]*xfa1[ \t]*\r?$", re.M),
    _r("PA-8008", "AI agent credential/config harvest", "recon", 80,
       r"/(?:\.claude/|\.cursor/(?:mcp|settings)\.json|\.continue/config\.|\.codeium/|\.windsurf/|\.amazonq/mcp\.json"
       r"|\.junie/mcp\.json|\.vscode/mcp\.json|\.mcp\.json|claude_desktop_config\.json|mcp_config\.json)"),
    # Scanners looking for exposed MCP (Model Context Protocol) servers: the endpoint paths, the discovery document,
    # and the JSON-RPC handshake. Review band only: a server that really hosts MCP sees its own clients here.
    _r("PA-8009", "MCP server probe", "recon", 60,
       r"^[a-z]{3,7} /(?:api/|v1/)?(?:mcp|sse|mcp/sse)/?(?=[?#\s])|^[a-z]{3,7} /\.well-known/mcp\b"
       r"|\"jsonrpc\"\s*:\s*\"2\.0\".{0,200}\"method\"\s*:\s*\"(?:initialize|tools/list|tools/call)\""),
    # --- Non-HTTP protocol abuse
    _r("PA-9001", "Redis abuse command", "protocol", 85,
       r"(?:^|\n)\s*(?:config\s+set\s+(?:dir|dbfilename)|slaveof\s+\S|replicaof\s+\S|module\s+load\s)", re.M),
]

BUILTIN_BYTE_RULES: List[Rule] = [
    Rule("PA-5006", "Java serialized object (raw)", "deserialization", 80, re.compile(rb"\xac\xed\x00\x05")),
]


def load_custom_rules(directory: Optional[str]) -> List[Rule]:
    if not directory:
        return []
    path = Path(directory)
    if not path.is_dir():
        return []
    rules: List[Rule] = []
    for f in sorted(path.glob("*.toml")):
        try:
            rules += load_rules_file(str(f))
        except (OSError, KeyError, ValueError, re.error, tomllib.TOMLDecodeError) as exc:
            log.error("skipping custom rules file %s: %s", f, exc)
    return rules


def load_rules_file(filename: str) -> List[Rule]:
    """The [[rule]] entries of one custom rules file. Raises on any bad entry."""
    with open(filename, "rb") as fh:
        data = tomllib.load(fh)
    rules: List[Rule] = []
    for raw in data.get("rule", []):
        score = int(raw["score"])
        if not 0 <= score <= 100:
            raise ValueError(f"rule {raw.get('id')}: score must be 0-100")
        rules.append(Rule(id=str(raw["id"]), name=str(raw.get("name", raw["id"])),
                          category=str(raw.get("category", "custom")), score=score,
                          pattern=re.compile(str(raw["pattern"]), re.I)))
    return rules


class RuleEngine:
    def __init__(self, rules: Optional[Iterable[Rule]] = None, byte_rules: Optional[Iterable[Rule]] = None) -> None:
        self.rules = list(BUILTIN_RULES if rules is None else rules)
        self.byte_rules = list(BUILTIN_BYTE_RULES if byte_rules is None else byte_rules)

    @classmethod
    def with_custom(cls, directory: Optional[str]) -> RuleEngine:
        return cls(rules=BUILTIN_RULES + load_custom_rules(directory))

    def scan(self, normalized_text: str = "", raw: bytes = b"") -> List[RuleMatch]:
        matches: List[RuleMatch] = []
        if normalized_text:
            for rule in self.rules:
                if rule.pattern.search(normalized_text):
                    matches.append(RuleMatch(rule.id, rule.name, rule.category, rule.score))
        if raw:
            for rule in self.byte_rules:
                if rule.pattern.search(raw):
                    matches.append(RuleMatch(rule.id, rule.name, rule.category, rule.score))
        return matches

    @staticmethod
    def combine(matches: List[RuleMatch]) -> int:
        """Highest score, plus a small bonus when several independent categories fire."""
        if not matches:
            return 0
        best = max(m.score for m in matches)
        categories = {m.category for m in matches}
        return min(100, best + 5 * (len(categories) - 1))
