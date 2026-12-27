"""Authentication log sensor: SSH (and optionally Postfix/Dovecot) brute-force detection.

SSH is encrypted, so packet inspection only sees connection rates. sshd itself, however, logs
every failed login. This sensor follows those logs (fail2ban-style) and bans sources that fail
too often, and it raises an alert when an address finally logs in *successfully* after many
failures, which may mean a password was guessed.

Sources:

* ``journald`` (preferred): matches on the *trusted* ``_COMM`` / ``_SYSTEMD_UNIT`` fields that
  journald records itself, so a local user cannot forge sshd messages with ``logger -t sshd``
  to get an innocent address banned.
* ``file``: ``/var/log/auth.log`` (Debian/Ubuntu), ``/var/log/secure`` (RHEL), ``/var/log/mail.log``,
  ``/var/log/mail`` (openSUSE), and ``/var/log/messages`` when none of those exists (Alpine's busybox syslogd).
  Syslog files can be written by any local process, so forged entries are possible; allowlist
  and ``never_ban`` your admin addresses.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional, Pattern, Set, Tuple

from . import journal
from ..config import AuthlogConfig
from ..engine.pipeline import Observation, Pipeline
from .tail import FileTailer

log = logging.getLogger(__name__)

IP = r"(?P<ip>[0-9a-fA-F:.]+)"
USER = r"(?P<user>.*)"

# Who wrote which part of the line? sshd writes "Failed password for invalid user <name> from <address> port
# <n> ssh2", and <name> is whatever the client sent - for instance "x from 8.8.8.8 port 22 ssh2". A pattern
# that takes the first "from <address>" it finds then counts the failure against 8.8.8.8, and a handful of
# such logins get an address of the attacker's choosing banned. So every pattern below has to match the
# WHOLE message, the user name is matched greedily, and the address is the one the service wrote last.
# (pattern, weight, kind) where kind is "fail", "invalid" or "success"
SSHD_PATTERNS: List[Tuple[str, int, str]] = [
    (rf"Failed (?:password|publickey|keyboard-interactive/pam|none) for (?:invalid user )?{USER} from {IP} port \d+"
     r"(?: ssh\d?)?(?:: [\w@.-]+ [\w:+/=-]+)?", 1, "fail"),
    (rf"Invalid user {USER} from {IP}(?: port \d+)?", 1, "invalid"),
    (rf"(?:Connection closed by|Disconnected from|Disconnected by) (?:authenticating|invalid) user {USER} {IP} port \d+ "
     r"\[preauth\]", 1, "fail"),
    (rf"(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?{USER} from {IP} port \d+"
     r"(?: ssh\d?)?(?: \[preauth\])?", 2, "fail"),
    (rf"Did not receive identification string from {IP}(?: port \d+)?", 1, "fail"),
    (rf"banner exchange: Connection from {IP} port \d+: invalid format", 1, "fail"),
    (rf"Unable to negotiate with {IP} port \d+: no matching .*", 1, "fail"),
    # OpenSSH 9.8+ (PerSourcePenalties): sshd itself refused a source that kept failing. No user name in it.
    (rf"drop connection #\d+ from \[{IP}\]:\d+ on \[[0-9a-fA-F:.]+\]:\d+ penalty: "
     r"(?:failed authentication|exceeded LoginGraceTime|connections without attempting authentication|caused crash)",
     1, "fail"),
    (rf"Accepted (?:password|publickey|keyboard-interactive/pam|gssapi-with-mic) for (?P<user>\S+) from {IP} port \d+"
     r"(?: ssh\d?)?(?:: .*)?", 0, "success"),
]
POSTFIX_PATTERNS = [(rf"warning: [-\w.]+\[{IP}\]: SASL \w+ authentication failed.*", 1, "fail")]
# dovecot: "...(auth failed, 3 attempts in 10 secs): user=<name>, method=PLAIN, rip=<address>, lip=..."
_DOVECOT = (r"[\w-]+: (?:Info: )?(?:Disconnected|Aborted login|Login aborted)[^(]{0,80}\([^)]{0,80}auth failed, "
            r"(?P<n>\d+) attempts?")
DOVECOT_PATTERNS = [
    # 2.4 adds the event reason: "... (auth failed, 1 attempts in 0 secs) (auth_failed): user=<...>"
    (_DOVECOT + rf"[^)]{{0,80}}\)(?: \([a-z_]+\))?: user=<{USER}>, .*\brip={IP}(?!.*\brip=).*", 1, "fail"),
    (_DOVECOT + rf"[^)]{{0,80}}\).*\brip={IP}(?!.*\brip=).*", 1, "fail"),
]
SERVICE_PATTERNS = {"sshd": SSHD_PATTERNS, "postfix": POSTFIX_PATTERNS, "dovecot": DOVECOT_PATTERNS}
# The program name a line from a log file must carry for a service's patterns to apply: a mail server's line
# that quotes what a client sent must not be read as a line from sshd or dovecot.
SERVICE_TAGS = {"sshd": re.compile(r"sshd(?:-session|-auth)?"), "postfix": re.compile(r"postfix\S*"),
                "dovecot": re.compile(r"dovecot\S*")}
# "Dec 10 12:00:01 host program[pid]: " or "2026-12-10T12:00:01.123+00:00 host program[pid]: ". Matched once,
# at the start of the line, where only the logging system writes. The journal is read message-only
# (--output=cat, selected by fields the kernel vouches for), so there is nothing to strip there.
# busybox syslogd (Alpine) puts "facility.level" between host and program. A bare "program[pid]: " (some log
# shippers drop time and host) is accepted too; a bare "word: " is not, since
# messages themselves start that way ("error: maximum authentication attempts ...", "warning: ...").
_HEADER = re.compile(r"(?:(?:<\d+>)?(?:[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?"
                     r"(?: ?(?:Z|[+-]\d\d:?\d\d))?) [\w.-]+ (?:[a-z0-9]+\.[a-z]+ )?(?P<tag>[\w.@/-]+?)(?:\[\d+\])?"
                     r"|(?P<bare>[\w.@/-]+)\[\d+\]): ")

JOURNAL_MATCHES = {
    "sshd": ["_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"],
    "postfix": ["_COMM=smtpd"],
    "dovecot": ["_SYSTEMD_UNIT=dovecot.service"],
}


def journal_service(entry: journal.Entry) -> Optional[str]:
    """Which service wrote a journal record, going by the fields the journal itself fills in."""
    if entry.comm in ("sshd", "sshd-session", "sshd-auth"):
        return "sshd"
    if entry.comm == "smtpd":
        return "postfix"
    if entry.unit == "dovecot.service":
        return "dovecot"
    return None


DEFAULT_FILES = {
    "sshd": ["/var/log/auth.log", "/var/log/secure"],
    "postfix": ["/var/log/mail.log", "/var/log/maillog", "/var/log/mail"],  # /var/log/mail: openSUSE/SLES rsyslog
    "dovecot": ["/var/log/mail.log", "/var/log/maillog", "/var/log/mail", "/var/log/dovecot.log"],
}
# Read only when none of a service's own files exists: busybox syslogd (Alpine), and syslog setups without an
# auth/mail split (Gentoo, Void, Slackware), write everything there. Lines from other programs are skipped by
# their program name (SERVICE_TAGS), so the rest of the file does not matter.
FALLBACK_FILES = ["/var/log/messages"]


@dataclass
class _Source:
    events: Deque[Tuple[float, int]] = field(default_factory=deque)
    slow: Deque[Tuple[float, int]] = field(default_factory=deque)  # the same failures over slow_window
    users: Set[str] = field(default_factory=set)
    service: str = "sshd"


class AuthTracker:
    def __init__(self, cfg: AuthlogConfig) -> None:
        self.cfg = cfg
        self.compiled: List[Tuple[Pattern, int, str, str]] = []
        for service in cfg.services:
            for pat, weight, kind in SERVICE_PATTERNS[service]:
                self.compiled.append((re.compile(pat), weight, kind, service))
        for pat in cfg.custom_patterns:
            self.compiled.append((re.compile(pat), 1, "fail", "custom"))
        self._sources: Dict[str, _Source] = {}
        self._lock = threading.Lock()
        self.group: Callable[[str], str] = lambda ip: ip  # what counts as one source (ListManager.source_key)

    def parse(self, line: str, service: Optional[str] = None) -> Optional[Tuple[str, str, int, str, str]]:
        """Return (ip, kind, weight, user, service) for a relevant line, else None.

        ``service``: the line is a bare message and the journal has vouched for the program that wrote it;
        only that service's patterns apply."""
        if service is not None:
            tag, message = "", line
        else:
            head = _HEADER.match(line)
            tag, message = (head.group("tag") or head.group("bare"), line[head.end():]) if head else ("", line)
        message = message.rstrip()
        for regex, weight, kind, owner in self.compiled:
            if owner == "custom":
                m = regex.search(line)  # the admin's own pattern, used the way it was written
            elif service is not None and owner != service:
                continue
            elif tag and not SERVICE_TAGS[owner].fullmatch(tag):
                continue
            else:
                m = regex.fullmatch(message)
            if not m:
                continue
            try:
                ip = str(ipaddress.ip_address(m.group("ip")))
            except ValueError:
                return None
            groups = m.groupdict()
            user = (groups.get("user") or "")[:32]
            if kind == "invalid":
                kind, weight = "fail", max(0, self.cfg.invalid_user_weight - 1)
            if groups.get("n"):
                weight = min(int(groups["n"]), 50)
            return ip, kind, weight, user, owner
        return None

    def record(self, ip: str, kind: str, weight: int, user: str, service: str, now: float):
        """Update state. Returns ('bruteforce', count, users, service) or ('success', count, users, service) or None."""
        window = self.cfg.window
        ip = self.group(ip)  # failures are counted for the source: for IPv6 the prefix a ban would cover
        with self._lock:
            src = self._sources.get(ip)
            if src is None:
                if kind == "success":
                    return None
                src = self._sources[ip] = _Source(service=service)
                if len(self._sources) > 50_000:  # bound memory
                    oldest = sorted(self._sources, key=lambda k: self._last_seen(self._sources[k]))[:10_000]
                    for k in oldest:
                        del self._sources[k]
            while src.events and src.events[0][0] < now - window:
                src.events.popleft()
            slow_window = self.cfg.slow_window
            while src.slow and src.slow[0][0] < now - slow_window:
                src.slow.popleft()
            count = sum(w for _, w in src.events)
            if kind == "success":
                del self._sources[ip]
                if self.cfg.alert_on_success_after_failures and count >= self.cfg.alert_on_success_after_failures:
                    return ("success", count, sorted(src.users | {user}), service)
                return None
            if weight:
                src.events.append((now, weight))
                if self.cfg.slow_max_failures:
                    src.slow.append((now, weight))
                    if len(src.slow) > 10_000:
                        src.slow.popleft()
            if user:
                src.users.add(user)
                if len(src.users) > 20:
                    src.users.pop()
            count += weight
            if count >= self.cfg.max_failures:
                users = sorted(src.users)
                del self._sources[ip]  # report once; the ban stops further attempts
                return ("bruteforce", count, users, service)
            # Low and slow: one guess every half hour never trips the short window, but adds up over a day.
            slow_count = sum(w for _, w in src.slow)
            if self.cfg.slow_max_failures and slow_count >= self.cfg.slow_max_failures:
                users = sorted(src.users)
                del self._sources[ip]
                return ("bruteforce_slow", slow_count, users, service)
        return None

    @staticmethod
    def _last_seen(src: _Source) -> float:
        return max(src.events[-1][0] if src.events else 0.0, src.slow[-1][0] if src.slow else 0.0)


class AuthlogSensor:
    def __init__(self, cfg: AuthlogConfig, pipeline: Pipeline, poll_interval: float = 0.5, deception=None) -> None:
        self.cfg = cfg
        self.pipeline = pipeline
        self.deception = deception
        self.tracker = AuthTracker(cfg)
        if pipeline is not None:  # (tests build the sensor without one)
            self.tracker.group = pipeline.lists.source_key
        self.poll_interval = poll_interval
        self.mode = self._resolve_source()
        self.idle: Optional[str] = None
        self._tailers: List[FileTailer] = []
        self._proc: Optional[subprocess.Popen] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.stats = {"lines": 0, "failures": 0, "bruteforce": 0, "suspicious_success": 0}
        self.error: Optional[str] = None

    def _files(self) -> List[str]:
        if self.cfg.paths:
            return list(self.cfg.paths)
        seen: List[str] = []
        for service in self.cfg.services:
            found = [path for path in DEFAULT_FILES[service] if os.path.exists(path)]
            if not found:
                found = [path for path in FALLBACK_FILES if os.path.exists(path)]
            seen.extend(path for path in found if path not in seen)
        return seen

    def _resolve_source(self) -> str:
        if self.cfg.source != "auto":
            return self.cfg.source
        if shutil.which("journalctl") and (os.path.isdir("/run/log/journal") or os.path.isdir("/var/log/journal")):
            return "journald"
        return "file"

    # ------------------------------------------------------------------ line handling
    def handle_journal(self, raw: str, now: Optional[float] = None) -> None:
        """One record of ``journalctl -o json``. The service is decided by what the journal vouches for (the
        process name from the kernel, the unit from systemd), not by anything the message says."""
        entry = journal.parse_entry(raw)
        if entry is None:
            return
        service = journal_service(entry)
        if service is None or service not in self.cfg.services:
            return
        if entry.multiline:
            # One message, several lines: as text the later lines would each look like a message of their own
            # ("...\nFailed password for root from 8.8.8.8 port 22 ssh2"). No login failure is written this way.
            self.stats["multiline_skipped"] = self.stats.get("multiline_skipped", 0) + 1
            return
        self.handle_line(entry.message, now=now, vouched=service)

    def handle_line(self, line: str, now: Optional[float] = None, vouched: Optional[str] = None) -> None:
        self.stats["lines"] += 1
        parsed = self.tracker.parse(line, service=vouched)
        if parsed is None:
            return
        ip, kind, weight, user, service = parsed  # (from here on: the service whose pattern matched)
        if self.pipeline.lists.is_allowed(ip):
            return
        if self.deception is not None and self.deception.is_canary_user(user):
            self.deception.stats["credential_hits"] += 1
            port = {"sshd": 22, "postfix": 25, "dovecot": 993}.get(service, 0)
            self.pipeline.report(
                Observation(sensor="authlog", src_ip=ip, dst_port=port, proto="tcp"),
                self.deception.cfg.credential_score,
                [f"canary credential used: login attempt as decoy account {user!r} ({service})"],
                excerpt=line[:500], alert_kind="deception",
            )
            return
        if kind == "fail":
            self.stats["failures"] += 1
        result = self.tracker.record(ip, kind, weight, user, service, now or time.time())
        if result is None:
            return
        what, count, users, service = result
        port = {"sshd": 22, "postfix": 25, "dovecot": 993}.get(service, 0)
        user_list = ", ".join(users[:8]) or "?"
        minutes = max(1, self.cfg.window // 60)
        if what in ("bruteforce", "bruteforce_slow"):
            self.stats["bruteforce"] += 1
            if what == "bruteforce":
                why = f"{service} brute force: {count} failed logins in {minutes}m (users: {user_list})"
            else:
                self.stats["bruteforce_slow"] = self.stats.get("bruteforce_slow", 0) + 1
                hours = max(1, round(self.cfg.slow_window / 3600))
                why = f"{service} slow brute force: {count} failed logins in {hours}h (users: {user_list})"
            self.pipeline.report(
                Observation(sensor="authlog", src_ip=ip, dst_port=port, proto="tcp"),
                self.cfg.score, [why], excerpt=line[:500], alert_kind="auth_bruteforce",
            )
        else:
            self.stats["suspicious_success"] += 1
            self.pipeline.report(
                Observation(sensor="authlog", src_ip=ip, dst_port=port, proto="tcp"),
                60, [f"successful {service} login as {users[-1] if users else '?'} after {count} failed attempts "
                     f"- verify this was legitimate"],
                excerpt=line[:500], alert_kind="auth_success_after_failures", enforce_actions=False,
            )

    # ------------------------------------------------------------------ sources
    def start(self) -> None:
        if self.mode == "file":
            files = self._files()
            if not files:
                # On by default: a host without sshd (or without its log) is not a misconfiguration.
                self.idle = ("no auth log on this host (no journald, no default log files); set sensors.authlog.paths "
                             "if it is elsewhere")
                log.info("authlog: %s", self.idle)
                return
            self._tailers = [FileTailer(p, self.handle_line) for p in files]
            target = self._run_files
            desc = ", ".join(files)
        else:
            target = self._run_journal
            desc = "journald"
        self._thread = threading.Thread(target=target, name="authlog", daemon=True)
        self._thread.start()
        log.info("authlog sensor following %s for %s", desc, ", ".join(self.cfg.services))

    def _run_files(self) -> None:
        while not self._stop.is_set():
            for t in self._tailers:
                try:
                    t.poll_once()
                except Exception:
                    log.exception("authlog error on %s", t.path)
            self._stop.wait(self.poll_interval)

    def journal_command(self) -> List[str]:
        cmd = journal.follow_command([])
        groups = [JOURNAL_MATCHES[s] for s in self.cfg.services]
        for i, matches in enumerate(groups):
            if i:
                cmd.append("+")
            cmd += matches
        return cmd

    def _run_journal(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            try:
                self._proc = subprocess.Popen(self.journal_command(), stdout=subprocess.PIPE,
                                              stderr=subprocess.DEVNULL, text=True, bufsize=1)
                self.error = None
                for line in self._proc.stdout or ():
                    if self._stop.is_set():
                        break
                    self.handle_journal(line)
                    backoff = 1.0
            except OSError as exc:
                self.error = f"journalctl failed: {exc}"
                log.error("authlog: %s", self.error)
            if not self._stop.is_set():
                self._stop.wait(backoff)
                backoff = min(backoff * 2, 60)

    def stop(self) -> None:
        self._stop.set()
        if self._proc is not None:
            self._proc.terminate()
        for t in self._tailers:
            t.close()

    def status(self) -> dict:
        return {"source": self.mode, "error": self.error, "idle": self.idle, **self.stats}
