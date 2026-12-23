"""Application-aware detection scenarios ("parsers and scenarios" packs).

A *scenario* matches log lines of one application and counts them per source IP in a sliding
window (a leaky bucket); when ``threshold`` lines arrive within ``window`` seconds the source is
reported with the scenario's score, so in enforce mode it is banned like any other detection.

Built-in packs (``scenarios.packs``; ``"auto"`` enables those whose application is installed):

=============  ==========================================================================
wordpress      wp-login/XML-RPC brute force, user enumeration (access log)
nextcloud      failed logins, brute-force throttling (nextcloud.log)
mail           Postfix/Exim SASL failures, Dovecot IMAP/POP3 failures
databases      MySQL/MariaDB, PostgreSQL (needs '%m %h [%p] ' in log_line_prefix), MongoDB
ftp            vsftpd, ProFTPD, Pure-FTPd failed logins
vpn            OpenVPN auth failures; unfinished handshakes and strongSwan IKE: reported only
jenkins        login floods, script-console use (access log)
grafana        failed logins (grafana.log)
gitea          failed logins (gitea.log)
phpmyadmin     denied logins (syslog), login floods and probing (access log)
web            content-discovery scans (404 floods), sensitive-file probes (access log)
=============  ==========================================================================

Custom scenarios: JSON or TOML files listed in ``scenarios.custom``::

    logs = ["/var/log/myapp.log"]
    [[scenarios]]
    id = "myapp-login"
    regex = '^\\S+ \\S+ myapp: login failed for .* from (?P<ip>[0-9a-fA-F.:]+)$'
    source_proven = true        # false: the service logs addresses a client can forge (UDP) - never ban
    threshold = 5
    window = 300
    score = 85
    reason = "myapp brute force"
"""
from __future__ import annotations

import glob
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional, Tuple

from .sensors import journal

log = logging.getLogger(__name__)

_H = r"[0-9a-fA-F]{1,4}"
# IPv4, or IPv6 in full (8 groups) or compressed (::) form - strict enough not to match clock times
IP = (r"(?:::ffff:)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|" + _H + r"(?::" + _H + r"){7}|(?:" + _H + r"(?::" + _H + r")*)?::(?:"
      + _H + r"(?::" + _H + r")*)?)")
# combined/common log (optional vhost prefix). The user name field may hold spaces: see sensors/weblog.py.
# Inside the request Apache writes a quote as \" (nginx as \x22), so "the rest of the request" is
# (?:[^"\\]|\\.)* and not [^"]*: with the latter a quote in the URL ended the match early and the line was skipped.
ACCESS = r'^(?:\S+ )?(?P<ip>[0-9a-fA-F.:]+) \S+ .{0,1024}? \[[^\]]+\] "'
ACCESS_LOGS = ["/var/log/nginx/access.log", "/var/log/nginx/*access*.log", "/var/log/apache2/access.log",
               "/var/log/apache2/*access*.log", "/var/log/httpd/access_log", "/var/log/httpd/*access_log"]


@dataclass
class Scenario:
    id: str
    regex: str
    threshold: int
    window: int
    score: int
    reason: str
    hint: str = ""                     # cheap substring pre-filter
    pack: str = ""
    compiled: Optional[re.Pattern] = None
    # False: the logged address is whatever the packet claimed. True for everything over TCP (the service only
    # logs a client after the handshake) and for failures that a UDP service can only reach after the client
    # answered something sent to that address. An unproven source is reported and alerted, never banned.
    proven: bool = True
    # Some services name the client on one line and report the failure on a later one, tied together by a
    # process or session id (PostgreSQL: "[pid] LOG: connection received: host=..." and, with the same pid,
    # "FATAL: password authentication failed"). ``link`` is the pattern of the first kind of line, with the
    # groups ``key`` and ``ip``; ``regex`` then has a ``key`` group and no ``ip``.
    link: str = ""
    link_hint: str = ""
    link_ttl: int = 120                # seconds a remembered address stays usable
    linked: Optional[re.Pattern] = None

    def __post_init__(self) -> None:
        self.compiled = re.compile(self.regex)
        if self.link:
            self.linked = re.compile(self.link)
            if not {"key", "ip"} <= set(self.linked.groupindex) or "key" not in self.compiled.groupindex:
                raise ValueError(f"scenario {self.id}: link needs (?P<key>...) and (?P<ip>...), regex needs (?P<key>...)")
        elif "ip" not in self.compiled.groupindex:
            raise ValueError(f"scenario {self.id}: regex needs a (?P<ip>...) group")


@dataclass
class Pack:
    name: str
    detect: List[str]
    logs: List[str]
    scenarios: List[Scenario]
    units: List[str] = field(default_factory=list)   # journald units when there's no log file


def _s(pack: str, sid: str, regex: str, threshold: int, window: int, score: int, reason: str, hint: str = "",
       proven: bool = True, link: str = "", link_hint: str = "") -> Scenario:
    return Scenario(f"{pack}-{sid}", regex, threshold, window, score, reason, hint, pack, proven=proven, link=link,
                    link_hint=link_hint)


# ---------------------------------------------------------------------------------------------------------
# Who wrote which part of a log line?
#
# A service writes its own words around things the client sent: a user name, a HELO name, a URL. A pattern
# that looks for "... from <address>" anywhere in the line can be answered by the client: log in to sshd as
# the user "x from 8.8.8.8 port 22 ssh2", send exim "EHLO [8.8.8.8]", ask Grafana for the page
# "/Invalid username or password remote_addr=8.8.8.8" - and the line holds an address of the attacker's
# choosing in front of the real one. Five such lines and somebody else is banned. So every pattern here
# - starts at the start of the line, with a line header that only the logging system can write, and
# - reads the address from a place the client cannot reach: before any client text, or behind it with the
#   pattern running to the end of the line (the service appends the real address last).
# Where a format gives no such place, the scenario is marked ``proven=False``: reported, never banned.
_TS = (r"(?:[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d"                                       # Dec 10 10:00:00
       r"|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?: ?(?:Z|UTC|[+-]\d\d:?\d\d))?)")  # 2026-12-10T10:00:00+00:00
_FAC = r"(?:[a-z0-9]+\.[a-z]+ )?"       # busybox syslogd (Alpine) writes "facility.level" between host and program
_TAGGED = r"[\w.-]+ " + _FAC + r"[\w.@/-]+?(?:\[\d+\])?: "    # "host program[pid]: " (syslog files, journalctl)


def _syslog(tag: str) -> str:
    """The start of a line that syslog or the journal wrote for program ``tag``."""
    return rf"^{_TS} [\w.-]+ {_FAC}{tag}(?:\[\d+\])?: "


# One key=value of a logfmt line (Grafana). A value with spaces is quoted and quotes inside are escaped, so
# reading the line as a row of these keeps client text (a URL, a user name) inside its own value.
_KV = r'[\w.]+=(?:"(?:[^"\\]|\\.)*"|[^\s"]*)'
_GRAFANA_FAIL = (r'(?:msg|error|errorMessageID)=(?:"(?:[^"\\]|\\.)*?(?:Invalid username or password|'
                 r'invalid-username-password|Failed to authenticate)(?:[^"\\]|\\.)*"|[^\s"]*invalid-username-password[^\s"]*)')
_PG_HEAD = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? \S+ \[(?P<key>\d+)\][: ]+"   # '%m [%p] ' or '%t [%p]: '
_OVPN = r"^(?:" + _TS + r" (?:" + _TAGGED + r")?|\w{3} \w{3} +\d+ [\d:]{8} \d{4} )"

PACKS: Dict[str, Pack] = {p.name: p for p in [
    Pack("wordpress", ["/var/www/html/wp-config.php", "/var/www/*/wp-config.php", "/var/www/*/*/wp-config.php",
                       "/srv/www/*/wp-config.php", "/usr/share/wordpress/wp-config.php"], ACCESS_LOGS, [
        _s("wordpress", "login-bf", ACCESS + r'POST /wp-login\.php(?:[^"\\]|\\.)*" 200 ', 6, 300, 90,
           "WordPress login brute force", "wp-login"),
        _s("wordpress", "xmlrpc-bf", ACCESS + r'POST /xmlrpc\.php(?:[^"\\]|\\.)*" 200 ', 5, 300, 90,
           "WordPress XML-RPC brute force / multicall abuse", "xmlrpc"),
        _s("wordpress", "user-enum", ACCESS + r'GET /(?:\?author=\d+|wp-json/wp/v2/users)', 4, 120, 75,
           "WordPress user enumeration", "GET /"),
    ]),
    Pack("nextcloud", ["/var/www/nextcloud/config/config.php", "/var/www/*/nextcloud/config/config.php",
                       "/var/www/html/nextcloud/config/config.php", "/var/snap/nextcloud"],
         ["/var/www/nextcloud/data/nextcloud.log", "/var/www/*/data/nextcloud.log", "/var/log/nextcloud/nextcloud.log",
          "/var/snap/nextcloud/current/logs/nextcloud.log"], [
        # The log is JSON: the address is taken from the "remoteAddr" field. (The message repeats it as
        # "Remote IP: ..." behind the user name the client typed, which is no place to read it from. Inside a
        # JSON string every quote is escaped, so the field itself cannot be imitated.)
        _s("nextcloud", "login-bf", r'^\{.{0,300}?"remoteAddr":"' + IP + r'".{0,2000}?"message":"Login failed: ', 5, 600,
           90, "Nextcloud login brute force", "Login failed"),
        _s("nextcloud", "throttled", r'^\{.{0,300}?"remoteAddr":"' + IP + r'".{0,2000}?Bruteforce attempt', 1, 60, 85,
           "Nextcloud brute-force protection triggered", "Bruteforce"),
    ]),
    Pack("mail", ["/etc/postfix/main.cf", "/etc/dovecot/dovecot.conf", "/etc/exim4", "/etc/exim/exim.conf"],
         ["/var/log/mail.log", "/var/log/maillog", "/var/log/exim4/mainlog", "/var/log/exim/main.log"], [
        _s("mail", "smtp-auth", _syslog(r"\S*smtpd") + r'warning: [\w.-]+\[' + IP + r'\]: SASL \S+ authentication failed',
           5, 600, 90, "SMTP AUTH brute force (Postfix)", "SASL"),
        # exim: "... authenticator failed for [H=][rdns ](helo) [address]: 535 ..." (4.99 adds "H="). The HELO
        # name is the client's (and "[8.8.8.8]" is a valid one), so the address is the bracket that the reply code follows.
        _s("mail", "exim-auth", r'^(?:' + _TS + r' ' + _TAGGED + r')?(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?'
           r'(?: [+-]\d{4})? )?(?:\[\d+\] )?[\w-]+ authenticator failed for (?:H=)?(?:[\w.-]+ )?(?:\(\S*\) )?\[' + IP
           + r'\](?::\d+)?(?: I=\[[0-9a-fA-F:.]+\](?::\d+)?)?: \d{3} ', 5, 600, 90,
           "SMTP AUTH brute force (Exim)", "authenticator failed"),
        # dovecot: "user=<what the client sent>, method=..., rip=<address>, lip=...": the last rip= of the line
        _s("mail", "imap-auth", r'^' + _TS + r' (?:' + _TAGGED + r')?(?:imap|pop3|submission|managesieve)-login: '
           r'(?:Info: )?(?:Disconnected|Aborted login|Login aborted)[^(]{0,80}\([^)]{0,80}auth failed[^)]{0,80}\)'
           r'.*\brip=' + IP + r'(?!.*\brip=)', 5, 600, 90, "IMAP/POP3 brute force (Dovecot)", "auth failed"),
        # "auth: passwd-file(<name>,<address>,<session>): unknown user". The name stands first, and Dovecot also
        # writes lines that END with the name ("... disallowed by auth_username_chars: 0x2c (username: <name>)"),
        # so neither "the first" nor "the last" address of the line will do. Only this exact shape counts: a
        # name without commas or brackets, the address, the session id, the reason, and the end of the line.
        # 2.3: "auth: passwd-file(<name>,<address>,<session>): ..."; 2.4 starts with its own prefix and puts the
        # level after it: "auth(<name>,<address>,sasl:plain)<session>: Info: passwd-file: ..." (auth-worker adds
        # "<pid>" and ": request [n]"; through syslog the "Info: " is left out).
        _s("mail", "dovecot-passdb", r'^' + _TS + r' (?:' + _TAGGED + r')?(?:auth(?:-worker)?(?:\(\d+\))?: )?'
           r'(?:Info: |Debug: )?[\w-]+\([^,()<>]*,' + IP + r'(?:(?:,<[\w+/=-]*>)?\)|(?:,sasl:[\w-]+)?(?:,master)?\)(?:<\d+>)?'
           r'(?:<[\w+/=-]*>)?(?:: request \[\d+\])?: (?:Info: |Debug: )?[\w-]+): (?:unknown user|[Pp]assword mismatch|'
           r'pam_authenticate\(\) failed: [\w ]{0,80})(?: \(SHA1 of given password: [0-9a-f]+\))?\s*$',
           8, 600, 85, "IMAP/POP3 password guessing (Dovecot)", "auth"),
    ], ["postfix", "postfix@-", "dovecot", "exim4", "exim"]),
    Pack("databases", ["/etc/mysql", "/etc/my.cnf", "/etc/postgresql", "/var/lib/pgsql", "/etc/mongod.conf"],
         ["/var/log/mysql/error.log", "/var/log/mysqld.log", "/var/log/mariadb/mariadb.log", "/var/log/mysql.err",
          "/var/log/postgresql/postgresql-*.log", "/var/lib/pgsql/data/log/*.log", "/var/lib/pgsql/*/data/log/*.log",
          "/var/log/mongodb/mongod.log"], [
        # "Access denied for user '<name>'@'<address>'[ (using password: YES)]" and nothing behind it: the name
        # is the client's and may hold quotes and an "@", so the address is the one the line ends with.
        # (Checked against MariaDB 10.11: an unknown user gets the line without the "(using password" part.)
        _s("databases", "mysql-auth", r"^(?:" + _TS + r" " + _TAGGED + r")?[\d\-T:. Z+]{10,40}\d+ (?:\[[\w-]+\] ){1,3}"
           r"Access denied for user '.*'@'" + IP + r"'(?: \(using password: (?:YES|NO)\))?\s*$", 5, 300, 90,
           "MySQL/MariaDB password guessing", "Access denied"),
        # PostgreSQL writes the address only if log_line_prefix asks for it, and the default prefixes put the
        # user and database names (the client's, any characters) right behind the process id. A client that
        # logs in as the user "8.8.8.8 x" then has an address standing where a pattern would look for one. So
        # the address is read only in front of the process id, where nothing of the client's can be:
        # log_line_prefix = '%m %h [%p] ' (or %r for %h), followed by whatever else is wanted.
        _s("databases", "pg-auth", r'^(?:' + _TS + r' ' + _TAGGED + r'(?:\[\d+(?:-\d+)?\] )?)?\d{4}-\d\d-\d\d \d\d:\d\d:\d\d'
           r'(?:\.\d+)? \S+ ' + IP + r'(?:\(\d+\))? \[\d+\][: ]+.{0,200}?FATAL:\s+(?:password authentication failed|'
           r'no pg_hba\.conf entry)', 5, 300, 90, "PostgreSQL password guessing", "FATAL"),
        # With the default prefixes the address is on another line: "[pid] LOG:  connection received: host=..."
        # (log_connections = on), written before the client has said anything. The failure that follows from
        # the same process id is counted against that address, once.
        _s("databases", "pg-conn", r'^(?:' + _TS + r' ' + _TAGGED + r'(?:\[\d+(?:-\d+)?\] )?)?' + _PG_HEAD
           + r'.{0,300}?FATAL:\s+(?:password authentication failed for user |no pg_hba\.conf entry for )', 5, 300, 90,
           "PostgreSQL password guessing", "FATAL",
           link=r'^(?:' + _TS + r' ' + _TAGGED + r'(?:\[\d+(?:-\d+)?\] )?)?' + _PG_HEAD
           + r'(?:\[unknown\]|[@:, /-])*LOG:\s+connection received: host=' + IP + r'(?: port=\d+)?\s*$',
           link_hint="connection received"),
        # mongod's log is JSON (4.4+): quotes inside the user name are escaped, the field cannot be imitated
        _s("databases", "mongo-auth", r'^\{.{0,400}?"Authentication failed".{0,600}?"remote":"' + IP + r':\d+"', 5, 300, 90,
           "MongoDB password guessing", "Authentication failed"),
    ], ["mysql", "mariadb", "postgresql", "mongod"]),
    Pack("ftp", ["/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf", "/etc/proftpd", "/etc/pure-ftpd"],
         ["/var/log/vsftpd.log", "/var/log/proftpd/proftpd.log", "/var/log/xferlog"], [
        _s("ftp", "vsftpd", r'^(?:\w{3} \w{3} +\d+ [\d:]{8} \d{4} \[pid \d+\]|' + _TS + r' \S+ vsftpd(?:\[\d+\])?:) \[.*\] '
           r'FAIL LOGIN: Client "' + IP + r'"\s*$', 5, 300, 90, "FTP brute force (vsftpd)", "FAIL LOGIN"),
        _s("ftp", "proftpd", r'^' + _TS + r' \S+ proftpd(?:\[\d+\])?:? \S+ \([\w.-]*\[' + IP + r'\]\)[ :-]+.{0,80}?'
           r'(?:no such user|Login failed|Incorrect password|Maximum login attempts|SECURITY VIOLATION: Root login)', 5, 300, 90,
           "FTP brute force (ProFTPD)", "proftpd"),
        _s("ftp", "pureftpd", _syslog("pure-ftpd") + r'\(\?@' + IP + r'\) \[WARNING\] Authentication failed', 5, 300, 90,
           "FTP brute force (Pure-FTPd)", "Authentication failed"),
    ], ["vsftpd", "proftpd", "pure-ftpd"]),
    Pack("vpn", ["/etc/openvpn", "/etc/strongswan.conf", "/etc/ipsec.conf", "/etc/swanctl"],
         ["/var/log/openvpn/*.log", "/var/log/openvpn.log", "/var/log/charon.log"], [
        # OpenVPN and IKE usually run over UDP, where the first packet can claim any source address. A
        # handshake that never completes and an IKE_SA_INIT nobody has a config for are exactly what a forged
        # first packet produces, so those prove nothing about the address. OpenVPN's authentication failures
        # do: its TLS only starts once the client has echoed the server's session id.
        _s("vpn", "openvpn-handshake", _OVPN + IP + r':\d+ TLS Error: TLS handshake failed', 8, 300, 80,
           "OpenVPN handshakes that never complete", "TLS handshake failed", proven=False),
        _s("vpn", "openvpn-tls", _OVPN + IP + r':\d+ (?:TLS Auth Error|VERIFY ERROR|AUTH_FAILED|'
           r'Auth username/password verification failed)', 8, 300, 80, "OpenVPN authentication failures", ":"),
        _s("vpn", "ike-noconfig", r'^' + _TS + r' (?:' + _TAGGED + r')?\d+\[CFG\] (?:<[^>]*> )?no IKE config found for '
           r'\S+\.\.\.' + IP, 8, 300, 75, "IKE probing (strongSwan: no matching config)", "no IKE config", proven=False),
        # charon's lines about a failed authentication name the peer by its identity, which the peer chooses;
        # the one fixed-form line is used, and reported only (written from strongSwan's documentation, not
        # checked against a running gateway)
        _s("vpn", "ike-auth", r'^' + _TS + r' (?:' + _TAGGED + r')?\d+\[IKE\] (?:<[^>]*> )?received AUTHENTICATION_FAILED '
           r'notify error from ' + IP + r'\[\d+\]', 5, 300, 85, "IKE authentication failures (strongSwan)",
           "AUTHENTICATION", proven=False),
    ], ["openvpn", "openvpn-server@-", "strongswan", "strongswan-starter"]),
    Pack("jenkins", ["/var/lib/jenkins", "/etc/default/jenkins", "/etc/sysconfig/jenkins"],
         ACCESS_LOGS + ["/var/log/jenkins/access.log"], [
        _s("jenkins", "login-flood", ACCESS + r'POST /(?:jenkins/)?j_(?:spring|acegi)_security_check', 10, 300, 80,
           "Jenkins login flood", "security_check"),
        _s("jenkins", "script", ACCESS + r'POST /(?:jenkins/)?(?:script|scriptText|computer/[^/]+/script)\b(?:[^"\\]|\\.)*" 200',
           1, 60, 70, "Jenkins script console used (code execution); verify it was an admin", "script"),
    ]),
    Pack("grafana", ["/etc/grafana/grafana.ini", "/usr/share/grafana"], ["/var/log/grafana/grafana.log"], [
        # logfmt: the line is read as a row of key=value pairs from its start, so a URL or user name that
        # contains "remote_addr=..." stays inside its own (quoted) value
        _s("grafana", "login-bf", r'^(?:' + _TS + r' ' + _TAGGED + r')?(?:' + _KV + r' )*' + _GRAFANA_FAIL + r'(?: ' + _KV
           + r')*? remote_addr=\[?' + IP + r'(?=[\s\]]|$)', 5, 300, 90, "Grafana login brute force", "remote_addr"),
    ], ["grafana-server", "grafana"]),
    Pack("gitea", ["/etc/gitea/app.ini", "/var/lib/gitea", "/etc/forgejo/app.ini"],
         ["/var/lib/gitea/log/gitea.log", "/var/log/gitea/gitea.log", "/var/lib/forgejo/log/forgejo.log"], [
        # "... attempt for <name> from <address>: user does not exist [uid: 0, name: <name>]": the name the
        # client typed stands before and behind the address. Only the unambiguous form counts: a name without
        # spaces that is the same in both places, and nothing else on the line.
        _s("gitea", "login-bf", r'^(?:' + _TS + r' ' + _TAGGED + r')?[\d/]{10} [\d:.]{8,15} \S+ \[\w\] (?:\[[\w-]+\] )?'
           r'Failed authentication attempt for (?P<u>\S+) from \[?' + IP + r'\]?(?::\d+)?: user does not exist '
           r'\[uid: \d+, name: (?P=u)\]\s*$', 5, 300, 90, "Gitea/Forgejo login brute force", "Failed authentication"),
    ], ["gitea", "forgejo"]),
    Pack("phpmyadmin", ["/usr/share/phpmyadmin", "/etc/phpmyadmin", "/var/www/html/phpmyadmin"],
         ACCESS_LOGS + ["/var/log/auth.log", "/var/log/secure"], [
        _s("phpmyadmin", "denied", _syslog("phpMyAdmin") + r'user denied: .* \([\w-]+\) from ' + IP + r'\s*$', 5, 300, 90,
           "phpMyAdmin login brute force", "phpMyAdmin"),
        _s("phpmyadmin", "probe", ACCESS + r'GET /(?:phpmyadmin|phpMyAdmin|pma|PMA|myadmin|mysqladmin|dbadmin)\d*/'
           r'(?:[^"\\]|\\.)*" 404',
           3, 300, 70, "probing for phpMyAdmin", '" 404'),
    ]),
    Pack("web", [], ACCESS_LOGS, [
        _s("web", "404-scan", ACCESS + r'(?:GET|HEAD|POST) (?:[^"\\]|\\.)*" 404 ', 40, 60, 75,
           "content-discovery scan (many 404s)", '" 404 '),
        _s("web", "sensitive", ACCESS + r'(?:GET|HEAD) /(?:\.env(?:\.\w+)?|\.git/(?:config|HEAD)|\.aws/credentials|'
           r'\.ssh/id_\w+|wp-config\.php(?:\.bak|~|\.old|\.save)|config\.php\.bak|\.DS_Store|backup\.(?:sql|zip|tar\.gz)|'
           r'server-status|\.htpasswd|actuator/env)\b', 2, 600, 80, "probing for sensitive files", "GET /"),
    ]),
]}


_PG_CONFS = ["/etc/postgresql/*/*/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf",
             "/var/lib/pgsql/*/data/postgresql.conf", "/var/lib/postgres/data/postgresql.conf"]
_PG_SETTING = re.compile(r"^\s*(log_connections|log_line_prefix)\s*=?\s*(?:'((?:[^']|'')*)'|([^\s#]+))", re.I)


def _pg_settings(path: str, depth: int = 0) -> Dict[str, str]:
    """log_connections and log_line_prefix as a postgresql.conf sets them (the last setting wins; conf.d
    directories, include files and ALTER SYSTEM's postgresql.auto.conf are followed)."""
    found: Dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read(1_000_000).splitlines()
    except OSError:
        return found
    base = os.path.dirname(path)
    for line in lines:
        inc = re.match(r"^\s*include(_dir|_if_exists)?\s*=?\s*'([^']+)'", line)
        if inc and depth < 4:
            target = inc.group(2) if os.path.isabs(inc.group(2)) else os.path.join(base, inc.group(2))
            files = sorted(glob.glob(os.path.join(target, "*.conf"))) if inc.group(1) == "_dir" else [target]
            for extra in files[:50]:
                found.update(_pg_settings(extra, depth + 1))
            continue
        m = _PG_SETTING.match(line)
        if m:
            found[m.group(1).lower()] = m.group(2).replace("''", "'") if m.group(2) is not None else m.group(3)
    return found


def postgresql_logging(root: str = "/") -> List[Tuple[str, str]]:
    """(config file, what is missing) for every PostgreSQL cluster whose log cannot tell port.authority who
    failed to log in. The packs need either ``log_connections = on`` or the client address in front of the
    process id in ``log_line_prefix`` (docs/scenarios.md)."""
    problems = []
    for pattern in _PG_CONFS:
        for conf in sorted(glob.glob(os.path.join(root, pattern.lstrip("/")))):
            settings = _pg_settings(conf)
            data_dirs = [os.path.dirname(conf)] + glob.glob(os.path.join(root, "var/lib/postgresql", *conf.split(os.sep)[-3:-1]))
            for d in data_dirs:  # ALTER SYSTEM writes here, and it is read last
                settings.update(_pg_settings(os.path.join(d, "postgresql.auto.conf")))
            connections = settings.get("log_connections", "off").strip("'\"").lower() in ("on", "true", "yes", "1", "all")
            prefix = settings.get("log_line_prefix", "%m [%p] ")
            before_pid = prefix.split("%p")[0] if "%p" in prefix else prefix
            host_first = ("%h" in before_pid or "%r" in before_pid) and not re.search(r"%[uda]", before_pid)
            paired = bool(re.match(r"^%[mt] \[%p\][: ]", prefix))
            if connections and paired or host_first and re.match(r"^%[mt] %[hr] \[%p\]", prefix):
                continue
            if connections:
                problems.append((conf, f"log_line_prefix = '{prefix}' does not start with '%m [%p] ', so failed logins "
                                 "cannot be tied to the connection line. Use '%m [%p] %q%u@%d ' or '%m %h [%p] '."))
            else:
                problems.append((conf, "failed logins are logged without the client's address, so PostgreSQL password "
                                 "guessing is not seen. Set log_connections = on (or log_line_prefix = '%m %h [%p] ')."))
    return problems


def _proven(raw: dict) -> bool:
    """``source_proven = false`` in a custom scenario: the service logs addresses from packets that can be
    forged (most things over UDP), so matches are reported but never ban."""
    value = raw.get("source_proven", True)
    if not isinstance(value, bool):
        raise ValueError(f"scenario {raw.get('id')}: source_proven must be true or false")
    return value


def load_custom(path: str) -> Pack:
    with open(path, "rb") as fh:
        raw = fh.read()
    if path.endswith(".toml"):
        from .config import tomllib
        data = tomllib.loads(raw.decode())
    else:
        data = json.loads(raw)
    name = "custom:" + os.path.basename(path)
    scs = [Scenario(str(s["id"]), str(s["regex"]), int(s.get("threshold", 5)), int(s.get("window", 300)),
                    min(100, int(s.get("score", 85))), str(s.get("reason", s["id"])), str(s.get("hint", "")), name,
                    proven=_proven(s), link=str(s.get("link", "")), link_hint=str(s.get("link_hint", "")))
           for s in data.get("scenarios", [])]
    return Pack(name, [], list(data.get("logs", [])), scs, list(data.get("units", [])))


def detect_packs(root: str = "/") -> List[str]:
    out = []
    for name, pack in PACKS.items():
        if name == "web":
            hit = any(glob.glob(os.path.join(root, p.lstrip("/"))) for p in pack.logs)
        else:
            hit = any(glob.glob(os.path.join(root, p.lstrip("/"))) for p in pack.detect)
        if hit:
            out.append(name)
    return out


class ScenarioEngine:
    def __init__(self, cfg_getter: Callable, report: Callable[[str, Scenario, str, int], None],
                 is_allowed: Callable[[str], bool] = lambda ip: False, clock: Callable[[], float] = time.time,
                 root: str = "/", group: Callable[[str], str] = lambda ip: ip) -> None:
        self.group = group  # what counts as one source (ListManager.source_key: an IPv6 prefix, not an address)
        self._cfg = cfg_getter
        self.report = report
        self.is_allowed = is_allowed
        self.clock = clock
        self.root = root
        self.packs: List[Pack] = []
        self.errors: List[str] = []
        self._buckets: Dict[Tuple[str, str], Deque[float]] = {}
        self._cooldown: Dict[Tuple[str, str], float] = {}
        self._links: OrderedDict[Tuple[str, str], Tuple[str, float]] = OrderedDict()  # (scenario, key) -> address
        self._tailers: Dict[str, object] = {}
        self._journal: Optional[subprocess.Popen] = None
        self._stop = threading.Event()
        self.stats: Dict[str, int] = {"lines": 0, "matches": 0, "reports": 0}
        self.hits: Dict[str, int] = {}
        self.configure()

    @property
    def cfg(self):
        return self._cfg()

    def configure(self) -> None:
        names = list(self.cfg.packs)
        if "auto" in names:
            names = [n for n in names if n != "auto"] + detect_packs(self.root)
        packs, errors = [], []
        for n in dict.fromkeys(names):
            if n in PACKS:
                packs.append(PACKS[n])
            else:
                errors.append(f"unknown scenario pack {n!r}")
        for path in self.cfg.custom:
            try:
                packs.append(load_custom(path))
            except (OSError, ValueError, KeyError, re.error) as exc:
                errors.append(f"{path}: {exc}")
        self.packs, self.errors = packs, errors

    def scenarios_for(self, source: str) -> List[Scenario]:
        """Scenarios whose pack reads ``source`` (a log path, or 'journal')."""
        out = []
        for pack in self.packs:
            if source == "journal" or source in self.log_files(pack):
                out += pack.scenarios
        return out

    def log_files(self, pack: Pack) -> List[str]:
        globs = self.cfg.log_overrides.get(pack.name) or pack.logs
        files: List[str] = []
        for g in globs:
            files += sorted(glob.glob(g if self.root == "/" or g.startswith(self.root)
                                      else os.path.join(self.root, g.lstrip("/"))))
        return files

    # ------------------------------------------------------------------ matching
    def feed(self, line: str, scenarios: List[Scenario]) -> List[Tuple[str, Scenario]]:
        self.stats["lines"] += 1
        fired = []
        now = self.clock()
        for sc in scenarios:
            if sc.linked is not None and (not sc.link_hint or sc.link_hint in line):
                first = sc.linked.search(line)
                if first:  # the line that names the client: remember it for the failure that may follow
                    self._links[(sc.id, first.group("key"))] = (first.group("ip"), now)
                    self._links.move_to_end((sc.id, first.group("key")))
                    while len(self._links) > 20_000:
                        self._links.popitem(last=False)
                    continue
            if sc.hint and sc.hint not in line:
                continue
            m = sc.compiled.search(line) if sc.compiled is not None else None
            if not m:
                continue
            if sc.linked is not None:
                known = self._links.pop((sc.id, m.group("key")), None)  # one failure per remembered connection
                if known is None or now - known[1] > sc.link_ttl:
                    continue
                ip = known[0]
            else:
                ip = m.group("ip")
            ip = ip.strip("[]")
            if ip.startswith("::ffff:"):
                ip = ip[7:]
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            self.stats["matches"] += 1
            if self.is_allowed(ip):
                continue
            key = (sc.id, self.group(ip))
            if self._cooldown.get(key, 0) > now:
                continue
            dq = self._buckets.setdefault(key, deque())
            dq.append(now)
            while dq and dq[0] < now - sc.window:
                dq.popleft()
            if len(dq) >= sc.threshold:
                count = len(dq)
                dq.clear()
                self._cooldown[key] = now + sc.window
                self.stats["reports"] += 1
                self.hits[sc.id] = self.hits.get(sc.id, 0) + 1
                fired.append((ip, sc))
                self.report(ip, sc, line[:1000], count)
        if len(self._buckets) > 100_000:
            self._gc(now)
            if len(self._buckets) > 100_000:  # that many sources inside the hour: keep the newest half
                for key in sorted(self._buckets, key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0)[:50_000]:
                    del self._buckets[key]
        return fired

    def _gc(self, now: float) -> None:
        for key in [k for k, dq in self._buckets.items() if not dq or dq[-1] < now - 3600]:
            del self._buckets[key]
        for key in [k for k, t in self._cooldown.items() if t < now]:
            del self._cooldown[key]

    # ------------------------------------------------------------------ sources
    def _refresh_tailers(self) -> None:
        from .sensors.tail import FileTailer
        wanted: Dict[str, List[Scenario]] = {}
        for pack in self.packs:
            for f in self.log_files(pack):
                wanted.setdefault(f, []).extend(pack.scenarios)
        for path in set(self._tailers) - set(wanted):
            self._tailers.pop(path).close()  # type: ignore[attr-defined]
        for path, scs in wanted.items():
            if path not in self._tailers:
                self._tailers[path] = FileTailer(path, lambda line, s=scs: self.feed(line, s))  # type: ignore[misc,arg-type]
            else:
                self._tailers[path].on_line = lambda line, s=scs: self.feed(line, s)  # type: ignore[attr-defined]

    def feed_journal(self, raw: str, scenarios: List[Scenario]) -> None:
        """One record of ``journalctl -o json``, as a syslog-style line with the kernel's name for the program.
        A message that holds a line break is not fed: no service reports a failed login that way, and its
        later lines must not be taken for messages of their own."""
        entry = journal.parse_entry(raw)
        if entry is None or entry.multiline:
            return
        self.feed(entry.as_line(), scenarios)

    def _journal_units(self) -> List[str]:
        units = []
        for pack in self.packs:
            if not self.log_files(pack):
                units += pack.units
        return units

    def _start_journal(self) -> None:
        units = self._journal_units()
        if not units or not shutil.which("journalctl") or self._journal is not None:
            return
        # Records, not text: one message is one line whatever it contains, and the program name is the kernel's
        # (see sensors/journal.py). The units select what is read; systemd vouches for those.
        args = journal.follow_command([])
        for u in units:
            args += ["-u", u.replace("@-", "@*") if u.endswith("@-") else u]
        try:
            self._journal = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,  # noqa: S603
                                             errors="replace")
        except OSError as exc:
            self.errors.append(f"journalctl: {exc}")
            return
        scs = [s for p in self.packs if not self.log_files(p) and p.units for s in p.scenarios]

        def reader() -> None:
            assert self._journal is not None and self._journal.stdout is not None
            for line in self._journal.stdout:
                if self._stop.is_set():
                    break
                self.feed_journal(line, scs)
        threading.Thread(target=reader, daemon=True, name="pa-scenarios-journal").start()

    def _loop(self) -> None:
        last_refresh = 0.0
        while not self._stop.is_set():
            if time.time() - last_refresh > 60:
                try:
                    self._refresh_tailers()
                    self._start_journal()
                except Exception:  # noqa: BLE001
                    log.exception("scenario log setup failed")
                last_refresh = time.time()
            busy = 0
            for t in list(self._tailers.values()):
                try:
                    busy += t.poll_once()  # type: ignore[attr-defined]
                except Exception:  # noqa: BLE001
                    log.debug("tail failed", exc_info=True)
            self._stop.wait(0.05 if busy else 0.5)

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-scenarios").start()

    def stop(self) -> None:
        self._stop.set()
        if self._journal is not None:
            self._journal.terminate()
        for t in self._tailers.values():
            t.close()  # type: ignore[attr-defined]

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled,
                "packs": [{"name": p.name, "scenarios": len(p.scenarios), "logs": self.log_files(p),
                           "journal_units": p.units if not self.log_files(p) else []} for p in self.packs],
                "errors": self.errors, **self.stats, "hits": dict(sorted(self.hits.items(), key=lambda kv: -kv[1])),
                "tracked_sources": len(self._buckets)}
