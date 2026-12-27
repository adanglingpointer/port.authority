"""Honeypot, auth-log sensor, escalating bans, JA4."""
import socket
import struct
import time

import pytest

from port_authority.bus import EventBus
from port_authority.config import AuthlogConfig, Config, EscalationConfig, HoneypotConfig
from port_authority.engine.ja4 import ClientHello, is_grease, ja4, parse_client_hello
from port_authority.engine.pipeline import Pipeline
from port_authority.lists import ListManager
from port_authority.sensors.authlog import AuthlogSensor
from port_authority.sensors.honeypot import HoneypotSensor
from port_authority.store import EventStore


@pytest.fixture
def env(tmp_path):
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    cfg.general.mode = "enforce"
    lists = ListManager(never_ban=["10.0.0.0/8"])
    lists.escalation = cfg.escalation
    bus = EventBus()
    alerts = []
    bus.subscribe("alert", lambda t, p: alerts.append(p))
    store = EventStore(":memory:", bus=bus)
    pipeline = Pipeline.build(cfg, lists, store=store, bus=bus)
    return cfg, lists, pipeline, store, alerts


# ---------------------------------------------------------------- escalation
def test_escalating_bans_and_permanent_deny():
    lists = ListManager()
    lists.escalation = EscalationConfig(durations=["1h", "24h", "7d"], permanent_after=4)
    durations = []
    for _ in range(4):
        ban = lists.ban("203.0.113.9", ttl=60, escalate=True)
        durations.append(round(ban.expires_at - ban.added_at))
        lists.unban("203.0.113.9")  # pretend it expired so the next offense counts
    assert durations == [3600, 86400, 604800, 604800]
    assert lists.is_denied("203.0.113.9")
    assert lists.offense_count("203.0.113.9") == 4


def test_escalation_ignores_repeat_while_banned_and_manual_bans():
    lists = ListManager()
    lists.escalation = EscalationConfig()
    lists.ban("203.0.113.10", ttl=60, escalate=True)
    lists.ban("203.0.113.10", ttl=60, escalate=True)  # same incident, still banned
    assert lists.offense_count("203.0.113.10") == 1
    manual = lists.ban("198.51.100.1", ttl=60)
    assert manual.level == 1 and lists.offense_count("198.51.100.1") == 0


def test_offenses_persist(tmp_path):
    path = str(tmp_path / "l.json")
    a = ListManager(path)
    a.escalation = EscalationConfig()
    a.ban("203.0.113.11", ttl=60, escalate=True)
    a.save_state()
    b = ListManager(path)
    b.escalation = EscalationConfig()
    b.load_state()
    assert b.offense_count("203.0.113.11") == 1


# ---------------------------------------------------------------- honeypot
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_honeypot_hit_bans_with_escalated_duration(env):
    cfg, lists, pipeline, store, alerts = env
    hp = HoneypotSensor(HoneypotConfig(ports=[23]), pipeline)
    hp.handle_hit("203.0.113.30", 51515, 23, b"root\r\n")
    ban = lists.bans()[0]
    assert ban.ip == "203.0.113.30" and round(ban.expires_at - ban.added_at) == 86400
    assert alerts[0]["kind"] == "honeypot" and "telnet" in store.list_events()[0]["reasons"][0]


def test_honeypot_ignores_allowlisted(env):
    cfg, lists, pipeline, store, alerts = env
    lists.add("allow", "192.0.2.0/24")
    hp = HoneypotSensor(HoneypotConfig(ports=[23]), pipeline)
    hp.handle_hit("192.0.2.7", 1, 23)
    assert not lists.bans() and hp.stats["ignored_allowlisted"] == 1


def test_honeypot_real_socket_and_busy_port(env):
    cfg, lists, pipeline, store, alerts = env
    port, busy = _free_port(), _free_port()
    blocker = socket.socket()
    blocker.bind(("0.0.0.0", busy))
    blocker.listen()
    try:
        hp = HoneypotSensor(HoneypotConfig(ports=[port, busy], bind="0.0.0.0", read_timeout=0.3), pipeline)
        hp.start()
        assert hp.listening == [port] and busy in hp.skipped
        c = socket.create_connection(("127.0.0.1", port))
        c.sendall(b"GET / HTTP/1.0\r\n\r\n")
        c.close()
        deadline = time.time() + 3
        while hp.stats["connections"] == 0 and time.time() < deadline:
            time.sleep(0.05)
        assert hp.stats["connections"] == 1
        # 127.0.0.1 is not in never_ban in this fixture, so it is banned
        assert lists.is_banned("127.0.0.1")
        hp.stop()
    finally:
        blocker.close()


# ---------------------------------------------------------------- auth log
SSH_LINES = [
    "Dec 10 12:00:01 web sshd[101]: Invalid user admin from 203.0.113.40 port 50001",
    "Dec 10 12:00:02 web sshd[101]: Failed password for invalid user admin from 203.0.113.40 port 50001 ssh2",
    "Dec 10 12:00:03 web sshd[102]: Failed password for root from 203.0.113.40 port 50002 ssh2",
    "Dec 10 12:00:04 web sshd[103]: Connection closed by authenticating user root 203.0.113.40 port 50003 [preauth]",
]


def test_ssh_bruteforce_bans(env):
    cfg, lists, pipeline, store, alerts = env
    sensor = AuthlogSensor(AuthlogConfig(enabled=True, source="file", max_failures=5), pipeline)
    for line in SSH_LINES:
        sensor.handle_line(line, now=1000.0)
    assert not lists.is_banned("203.0.113.40")  # 1+1+1+1 = 4 < 5
    sensor.handle_line("Dec 10 12:00:05 web sshd[104]: Failed password for root from 203.0.113.40 port 50004 ssh2",
                       now=1001.0)
    assert lists.is_banned("203.0.113.40")
    event = store.list_events()[0]
    assert event["sensor"] == "authlog" and "admin, root" in event["reasons"][0]
    assert alerts[-1]["kind"] == "auth_bruteforce"


def test_auth_log_files_by_distribution(env, tmp_path, monkeypatch):
    """Alpine (busybox syslogd) writes sshd to /var/log/messages and has no journal: without the fallback the
    sensor sat idle there. openSUSE writes mail to /var/log/mail. A service's own file wins over the fallback."""
    from port_authority.sensors import authlog
    cfg, lists, pipeline, *_ = env
    auth, mail, messages = tmp_path / "auth.log", tmp_path / "mail", tmp_path / "messages"
    monkeypatch.setattr(authlog, "DEFAULT_FILES", {"sshd": [str(auth)], "postfix": [str(mail)], "dovecot": [str(mail)]})
    monkeypatch.setattr(authlog, "FALLBACK_FILES", [str(messages)])
    sensor = AuthlogSensor(AuthlogConfig(source="file", services=["sshd", "postfix"]), pipeline)
    assert sensor._files() == []
    messages.write_text("")
    assert sensor._files() == [str(messages)]  # Alpine
    mail.write_text("")
    assert sensor._files() == [str(messages), str(mail)]  # sshd falls back, postfix has its own file
    auth.write_text("")
    assert sensor._files() == [str(auth), str(mail)]  # Debian with rsyslog: /var/log/messages is not read


def test_ssh_window_expiry(env):
    cfg, lists, pipeline, *_ = env
    sensor = AuthlogSensor(AuthlogConfig(source="file", max_failures=3, window="1m"), pipeline)
    for t in (0, 100, 200):  # spread out beyond the window
        sensor.handle_line("sshd[1]: Failed password for root from 203.0.113.41 port 1 ssh2", now=1000.0 + t)
    assert not lists.is_banned("203.0.113.41")


def test_success_after_failures_alerts_but_never_bans(env):
    cfg, lists, pipeline, store, alerts = env
    sensor = AuthlogSensor(AuthlogConfig(source="file", max_failures=10, alert_on_success_after_failures=3), pipeline)
    for i in range(4):
        sensor.handle_line(f"sshd[1]: Failed password for deploy from 198.51.100.50 port {i} ssh2", now=1000.0)
    sensor.handle_line("sshd[1]: Accepted password for deploy from 198.51.100.50 port 9 ssh2", now=1001.0)
    assert not lists.is_banned("198.51.100.50")
    assert alerts[-1]["kind"] == "auth_success_after_failures"
    assert "verify" in store.list_events()[0]["reasons"][0]


def test_postfix_dovecot_and_custom_patterns(env):
    cfg, lists, pipeline, *_ = env
    sensor = AuthlogSensor(AuthlogConfig(source="file", services=["postfix", "dovecot"], max_failures=3,
                                         custom_patterns=[r"myapp: bad login from (?P<ip>\S+)"]), pipeline)
    assert sensor.tracker.parse("postfix/smtpd[9]: warning: unknown[203.0.113.60]: SASL LOGIN authentication failed: x")[0] \
        == "203.0.113.60"
    parsed = sensor.tracker.parse("Dec 10 12:00:00 mx dovecot: imap-login: Disconnected: Connection closed (auth failed, "
                                  "3 attempts in 6 secs): user=<bob>, method=PLAIN, rip=203.0.113.61, lip=192.0.2.1")
    assert parsed[0] == "203.0.113.61" and parsed[2] == 3 and parsed[3] == "bob"
    # the journal hands over the message alone
    parsed = sensor.tracker.parse("imap-login: Aborted login (auth failed, 2 attempts in 4 secs): user=<amy>, "
                                  "method=PLAIN, rip=203.0.113.61, lip=192.0.2.1, TLS, session=<abc>")
    assert parsed[0] == "203.0.113.61" and parsed[2] == 2
    assert sensor.tracker.parse("myapp: bad login from 203.0.113.62")[0] == "203.0.113.62"


def test_journal_command_uses_trusted_fields():
    sensor = AuthlogSensor(AuthlogConfig(source="journald", services=["sshd", "postfix"]), pipeline=None)
    cmd = sensor.journal_command()
    assert cmd[:2] == ["journalctl", "--follow"]
    assert "_COMM=sshd" in cmd and "_COMM=sshd-session" in cmd and "+" in cmd and "_COMM=smtpd" in cmd


# ---------------------------------------------------------------- JA4
def build_client_hello(ciphers, exts, sni=b"example.com", alpn=(b"h2", b"http/1.1"), sigs=(0x0403, 0x0804),
                       versions=(0x0304, 0x0303)):
    body_exts = b""
    for e in exts:
        if e == 0x0000:
            name = struct.pack("!BH", 0, len(sni)) + sni
            data = struct.pack("!H", len(name)) + name
        elif e == 0x0010:
            items = b"".join(bytes([len(a)]) + a for a in alpn)
            data = struct.pack("!H", len(items)) + items
        elif e == 0x000D:
            data = struct.pack("!H", 2 * len(sigs)) + b"".join(struct.pack("!H", s) for s in sigs)
        elif e == 0x002B:
            data = bytes([2 * len(versions)]) + b"".join(struct.pack("!H", v) for v in versions)
        else:
            data = b""
        body_exts += struct.pack("!HH", e, len(data)) + data
    cs = b"".join(struct.pack("!H", c) for c in ciphers)
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", len(cs)) + cs + b"\x01\x00"
            + struct.pack("!H", len(body_exts)) + body_exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


SPEC_CIPHERS = [int(x, 16) for x in "1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035".split(",")]
SPEC_EXTS = [int(x, 16) for x in "001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015".split(",")]
SPEC_SIGS = [int(x, 16) for x in "0403,0804,0401,0503,0805,0501,0806,0601".split(",")]


def test_ja4_spec_example():
    h = ClientHello(legacy_version=0x0303, ciphers=[0x0A0A] + SPEC_CIPHERS, extensions=[0x1A1A] + SPEC_EXTS,
                    supported_versions=[0x2A2A, 0x0304, 0x0303], signature_algorithms=SPEC_SIGS, alpn=[b"h2"])
    assert ja4(h) == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    h.signature_algorithms = []
    assert ja4(h).endswith("_6d807ffa2a79")


def test_ja4_from_wire_bytes():
    raw = build_client_hello([0x5A5A] + SPEC_CIPHERS, [0x2A2A] + SPEC_EXTS, sigs=SPEC_SIGS)
    hello = parse_client_hello(raw)
    assert hello.sni == "example.com" and hello.alpn[0] == b"h2"
    assert ja4(hello) == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_ja4_edge_cases():
    assert is_grease(0xDADA) and not is_grease(0x1301)
    h = ClientHello(legacy_version=0x0303, ciphers=[], extensions=[], alpn=[b"\xab\xcd"])
    assert ja4(h) == "t12i0000ad_000000000000_000000000000"
    assert parse_client_hello(b"GET / HTTP/1.1") is None


def test_ja4_block_list_in_pipeline(env):
    cfg, lists, pipeline, store, alerts = env
    raw = build_client_hello(SPEC_CIPHERS, SPEC_EXTS, sigs=SPEC_SIGS)
    cfg.ja4.block = ["t13d1516h2_8daaf6152771_e5627efa2ab1"]
    from port_authority.engine.pipeline import Observation
    d = pipeline.evaluate(Observation(sensor="nfqueue", src_ip="203.0.113.80", dst_port=443, payload=raw))
    assert d.ja4 == "t13d1516h2_8daaf6152771_e5627efa2ab1" and d.action == "drop"
    assert pipeline.ja4_counts[d.ja4] == 1


def test_ssh_password_guessing_spread_over_one_ipv6_prefix_is_one_attacker(env):
    """Each address of the /64 fails once: per address that is never a brute force. Counted for the source
    it is, and the ban covers the /64."""
    cfg, lists, pipeline, store, alerts = env
    lists.ipv6_ban_prefix = 64
    sensor = AuthlogSensor(AuthlogConfig(enabled=True, source="file", max_failures=5), pipeline)
    for i in range(5):
        sensor.handle_line(f"Dec 10 12:00:0{i} web sshd[10{i}]: Failed password for root from 2001:db8:6:6::{i + 1:x} "
                           f"port 5000{i} ssh2", now=1000.0 + i)
    assert lists.is_banned("2001:db8:6:6::1") and lists.is_banned("2001:db8:6:6::ffff")
    assert [b.key for b in lists.bans()] == ["2001:db8:6:6::/64"]
    assert alerts[-1]["kind"] == "auth_bruteforce"


def test_stored_events_and_llm_budget_are_limited_per_ipv6_prefix():
    from port_authority.llm.budget import BudgetExceeded, LLMBudget
    lists = ListManager()
    lists.ipv6_ban_prefix = 64
    store = EventStore(":memory:")
    store.group = lists.source_key
    for i in range(100):
        store.add_event(ts=1000.0, sensor="weblog", src_ip=f"2001:db8:6:6::{i + 1:x}", score=60, action="log", reasons=["x"])
    assert len(store.list_events(limit=1000)) == store.per_source_limit and store.suppressed == 100 - store.per_source_limit
    store.add_event(ts=1000.0, sensor="weblog", src_ip="2001:db8:6:7::1", score=60, action="log", reasons=["x"])
    assert len(store.list_events(limit=1000)) == store.per_source_limit + 1          # the neighbouring /64 is someone else
    llm = Config().llm
    llm.per_source_hourly_requests = 3
    budget = LLMBudget(lambda: llm)
    budget.group = lists.source_key
    for i in range(3):
        budget.commit(budget.acquire("review", 100, 100, src_ip=f"2001:db8:6:6::{i + 1:x}"), 100, 100)
    with pytest.raises(BudgetExceeded) as exc:
        budget.acquire("review", 100, 100, src_ip="2001:db8:6:6::99")
    assert exc.value.reason == "per_source"
    budget.acquire("review", 100, 100, src_ip="2001:db8:6:7::1")


VICTIM = "8.8.8.8"          # an address the attacker wants banned; the attacker connects from 203.0.113.7
AUTH_INJECTIONS = [
    # sshd: the user name is whatever the client sent
    "Dec 10 12:00:02 web sshd[101]: Failed password for invalid user x from 8.8.8.8 port 22 ssh2 from 203.0.113.7 port 50001 ssh2",  # noqa: E501
    "Dec 10 12:00:02 web sshd[101]: Failed password for x from 8.8.8.8 port 22 ssh2: RSA SHA256:abc from 203.0.113.7 port 50001 ssh2",  # noqa: E501
    "Dec 10 12:00:02 web sshd[101]: Invalid user x from 8.8.8.8 from 203.0.113.7 port 50001",
    "Dec 10 12:00:02 web sshd[101]: Invalid user x from 8.8.8.8 port 1 from 203.0.113.7 port 50001",
    "Dec 10 12:00:02 web sshd[101]: Connection closed by invalid user x 8.8.8.8 port 1 [preauth] 203.0.113.7 port 50001 [preauth]",  # noqa: E501
    "Dec 10 12:00:02 web sshd[101]: error: maximum authentication attempts exceeded for invalid user x from 8.8.8.8 port 2 "
    "ssh2 from 203.0.113.7 port 50001 ssh2 [preauth]",
    # the same through the journal (message only)
    "Failed password for invalid user x from 8.8.8.8 port 22 ssh2 from 203.0.113.7 port 50001 ssh2",
    # dovecot: the user name again
    "Dec 10 10:00:00 mx dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<x>, rip=8.8.8.8, >, "
    "method=PLAIN, rip=203.0.113.7, lip=10.0.0.1, TLS",
    "Dec 10 10:00:00 mx dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<x>, method=PLAIN, "
    "rip=8.8.8.8, lip=10.0.0.9>, method=PLAIN, rip=203.0.113.7, lip=10.0.0.1, TLS",
]
AUTH_FOREIGN = [
    # another program's line that quotes what a client sent must not be read as sshd's or dovecot's
    'Dec 10 10:00:00 mx postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[203.0.113.7]: 554 denied; '
    'from=<"auth failed, 50 attempts rip=8.8.8.8"@a.example> to=<b@c.example>',
    'Dec 10 10:00:00 mx postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[203.0.113.7]: 554 denied; '
    'from=<"Invalid user x from 8.8.8.8"@a.example> to=<b@c.example>',
    "Dec 10 12:00:02 web sshd[101]: Received disconnect from 203.0.113.7 port 5000:11: Failed password for root from 8.8.8.8 "
    "port 22 ssh2 [preauth]",
    "Dec 10 12:00:02 web sshd[101]: Received disconnect from 203.0.113.7 port 5000:11: sshd[1]: Invalid user x from 8.8.8.8 "
    "[preauth]",
    "Dec 10 12:00:02 web nginx[7]: Failed password for root from 8.8.8.8 port 22 ssh2",
    "Dec 10 12:00:02 web sshd[101]: warning: x[8.8.8.8]: SASL LOGIN authentication failed",
]


def test_a_client_cannot_name_somebody_else_in_the_auth_log():
    """sshd writes the user name the client sent into the line, in front of the client's address. A name like
    "x from 8.8.8.8 port 22 ssh2" used to be read as a failed login from 8.8.8.8: a few of those and an
    address of the attacker's choosing was banned."""
    from port_authority.sensors.authlog import AuthTracker
    t = AuthTracker(AuthlogConfig(services=["sshd", "postfix", "dovecot"]))
    for line in AUTH_INJECTIONS:
        parsed = t.parse(line)
        assert parsed is not None and parsed[0] == "203.0.113.7", (line, parsed)   # the failure is still counted,
    for line in AUTH_FOREIGN:                                                      # against the one who caused it
        assert t.parse(line) is None, (line, t.parse(line))


def test_real_sshd_lines_are_still_recognised():
    from port_authority.sensors.authlog import AuthTracker
    t = AuthTracker(AuthlogConfig(services=["sshd", "postfix", "dovecot"]))
    real = {
        "Dec 10 12:00:01 web sshd[101]: Invalid user admin from 203.0.113.40 port 50001": ("invalid", "admin"),
        "Dec 10 12:00:01 web sshd[101]: Invalid user  from 203.0.113.40 port 50001": ("invalid", ""),
        "2026-12-10T12:00:02.123456+00:00 web sshd-session[101]: Failed password for invalid user admin from 203.0.113.40 "
        "port 50001 ssh2": ("fail", "admin"),
        "Dec 10 12:00:03 web sshd[102]: Failed publickey for root from 203.0.113.40 port 50002 ssh2: ED25519 "
        "SHA256:AbCdEf0123+/xyz": ("fail", "root"),
        "Dec 10 12:00:04 web sshd[103]: Connection closed by authenticating user root 203.0.113.40 port 50003 [preauth]":
            ("fail", "root"),
        "Dec 10 12:00:04 web sshd[103]: Disconnected from invalid user bob 203.0.113.40 port 50003 [preauth]": ("fail", "bob"),
        "Dec 10 12:00:05 web sshd[104]: error: maximum authentication attempts exceeded for root from 203.0.113.40 port "
        "50004 ssh2 [preauth]": ("fail", "root"),
        "Dec 10 12:00:06 web sshd[105]: Did not receive identification string from 203.0.113.40 port 50005": ("fail", ""),
        "Dec 10 12:00:07 web sshd[106]: Unable to negotiate with 203.0.113.40 port 50006: no matching key exchange method "
        "found. Their offer: diffie-hellman-group1-sha1 [preauth]": ("fail", ""),
        "Dec 10 12:00:07 web sshd[100]: drop connection #0 from [203.0.113.40]:50008 on [192.0.2.1]:22 penalty: failed "
        "authentication": ("fail", ""),                                                               # OpenSSH 9.8+
        "Dec 10 12:00:07 web sshd[100]: drop connection #3 from [203.0.113.40]:50009 on [192.0.2.1]:22 penalty: exceeded "
        "LoginGraceTime": ("fail", ""),
        "Dec 10 12:00:08 web sshd[107]: Accepted publickey for deploy from 203.0.113.40 port 50007 ssh2: RSA SHA256:abc":
            ("success", "deploy"),
        "Failed password for root from 203.0.113.40 port 50002 ssh2": ("fail", "root"),             # journal: message only
        "Dec 10 12:00:03 alpine auth.info sshd[102]: Failed password for root from 203.0.113.40 port 50002 ssh2":
            ("fail", "root"),                                                                        # busybox syslogd
        "Dec 10 12:00:09 mx dovecot: imap-login: Login aborted: Logged out (auth failed, 1 attempts in 0 secs) "
        "(auth_failed): user=<carol>, method=PLAIN, rip=203.0.113.40, lip=192.0.2.1, session=<AbC>": ("fail", "carol"),
        "Dec 10 12:00:09 mx postfix/submission/smtpd[9]: warning: unknown[203.0.113.40]: SASL PLAIN authentication failed: "
        "x, sasl_username=a@b": ("fail", ""),
    }
    for line, (kind, user) in real.items():
        parsed = t.parse(line)
        assert parsed is not None, line
        want = "fail" if kind == "invalid" else kind
        assert (parsed[0], parsed[1], parsed[3]) == ("203.0.113.40", want, user), (line, parsed)


def test_auth_sensor_reads_what_a_real_dovecot_wrote():
    """The login lines of tests/fixtures/live_logs (Dovecot 2.3.21, user names crafted to name 8.8.8.8), as
    syslog and as the journal deliver them."""
    import os
    from port_authority.sensors.authlog import AuthTracker
    t = AuthTracker(AuthlogConfig(services=["sshd", "postfix", "dovecot"]))
    base = os.path.join(os.path.dirname(__file__), "fixtures", "live_logs")
    seen = 0
    for name in ("dovecot-2.3.21.log", "dovecot-2.3.21-any-username.log"):
        for line in open(os.path.join(base, name), encoding="utf-8"):
            message = line.rstrip("\n")[16:]                      # without Dovecot's own "Dec 12 20:26:34 "
            for form in ("Dec 12 20:26:34 mx dovecot: {}", "{}"):
                parsed = t.parse(form.format(message))
                if "imap-login:" in message:
                    assert parsed is not None and parsed[0] == "127.0.0.1", (message, parsed)
                    seen += 1
                else:
                    assert parsed is None, (message, parsed)
    assert seen == 18


def test_a_user_name_with_spaces_does_not_hide_a_request_from_the_web_log_sensors():
    """tests/fixtures/live_logs/nginx-1.24-access.log was written by a real nginx. Any client may send a Basic
    "Authorization" header, and nginx writes its user name, spaces and all, into the third field. Read as one
    word, that made the line unreadable: the SQL injection, the /.env probe and the WordPress login below
    were not seen at all."""
    import os
    from port_authority.scenarios import PACKS
    from port_authority.sensors.weblog import COMBINED_RE
    path = os.path.join(os.path.dirname(__file__), "fixtures", "live_logs", "nginx-1.24-access.log")
    lines = [x.rstrip("\n") for x in open(path, encoding="utf-8")]
    parsed = [COMBINED_RE.match(x) for x in lines]
    assert all(parsed) and {m.group("ip") for m in parsed} == {"127.0.0.1"}
    spaced = [m for m, x in zip(parsed, lines) if " - a b [" in x or "\\x22" in x.split(" [1")[0]]
    assert {m.group("request").split()[1] for m in spaced} >= {
        "/.env", "/?id=1%20union%20select%20password%20from%20users", "/.aws/credentials", "/wp-login.php"}
    by_id = {sc.id: sc for p in PACKS.values() for sc in p.scenarios}
    hits = {sid: [m.group("ip") for m in map(by_id[sid].compiled.search, lines) if m]
            for sid in ("wordpress-login-bf", "web-sensitive", "web-404-scan")}
    assert hits["wordpress-login-bf"] == ["127.0.0.1"] * 2 and hits["web-sensitive"] == ["127.0.0.1"] * 4
    assert len(hits["web-404-scan"]) == 5 and set(hits["web-404-scan"]) == {"127.0.0.1"}


def test_web_server_escapes_are_decoded_before_the_rules_see_a_request(env):
    """nginx writes a raw quote in a request as \\x22 (Apache as \\"). The SQL-injection rule that looks for the
    quote did not match the escaped form; a client only had to send the quote unencoded."""
    from port_authority.engine.pipeline import Observation
    from port_authority.sensors.weblog import parse_combined, unescape_log
    assert unescape_log(r'x\x22 or 1=1--') == 'x" or 1=1--'                    # nginx
    assert unescape_log(r'a\"b\\c') == 'a"b\\c'                                # Apache
    assert unescape_log(r'\x5Cx22') == r'\x22'                                 # a backslash the client really sent
    assert unescape_log(r'caf\xC3\xA9') == "café" and unescape_log("no escapes") == "no escapes"
    assert unescape_log(r'odd \q \x2 end\\'[:-1]) == r'odd \q \x2 end' + "\\"  # what is not an escape stays
    cfg, lists, pipeline, store, alerts = env
    line = (r'203.0.113.9 - - [12/Dec/2026:20:37:46 +0800] "GET /?id=1\x22 or \x221\x22=\x221 HTTP/1.1" 200 12 "-" '
            r'"Mozilla/5.0"')
    parsed = parse_combined(line)
    assert parsed.request == 'GET /?id=1" or "1"="1 HTTP/1.1'
    d = pipeline.evaluate(Observation(sensor="weblog", src_ip=parsed.ip, payload=(parsed.request + "\nHost: x\n").encode(),
                                      dst_port=80))
    assert any("SQLi" in r for r in d.reasons), d.reasons


def test_web_log_parsers_read_what_a_real_apache_wrote():
    """tests/fixtures/live_logs/apache-2.4-access.log: Apache 2.4.58, in the "combined" and in Debian's
    "vhost_combined" format, with a raw quote in a request and a user agent made to look like log text."""
    import os
    from port_authority.scenarios import PACKS
    from port_authority.sensors.weblog import parse_combined
    path = os.path.join(os.path.dirname(__file__), "fixtures", "live_logs", "apache-2.4-access.log")
    lines = [x.rstrip("\n") for x in open(path, encoding="utf-8")]
    parsed = [parse_combined(x) for x in lines]
    assert len(lines) == 10 and all(parsed) and {p.ip for p in parsed} == {"127.0.0.1"}
    assert [p.request for p in parsed].count('GET /?id=1"%20or%20"1"="1 HTTP/1.1') == 2       # \" decoded, both formats
    assert sum(p.ua.startswith('x" 8.8.8.8 - - [x] "GET /.env') for p in parsed) == 2
    sensitive = [m.group("ip") for m in map({sc.id: sc for p in PACKS.values() for sc in p.scenarios}["web-sensitive"]
                                            .compiled.search, lines) if m]
    assert sensitive == ["127.0.0.1"] * 8
    scans = [m.group("ip") for m in map({sc.id: sc for p in PACKS.values() for sc in p.scenarios}["web-404-scan"]
                                        .compiled.search, lines) if m]
    assert scans == ["127.0.0.1"] * 10            # a quote in the URL used to take a request out of the 404 count


def _journal_fixture():
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "fixtures", "live_logs", "journald-255.json")
    return [json.loads(x) for x in open(path, encoding="utf-8")]


def test_the_journal_is_read_as_records_and_the_program_name_comes_from_the_kernel(env):
    """tests/fixtures/live_logs/journald-255.json is what a real journald (systemd 255) stored for: `logger -t
    sshd ...`, a message with a line break in it, a normal message, and one that is not valid UTF-8.

    As text (-o cat) the second line of a message looked like a message of its own, and the short form
    printed the name the sender claimed. Read as records, the message is one string and the program is
    the one the kernel names."""
    import json
    from port_authority.sensors import journal
    from port_authority.sensors.authlog import journal_service
    cfg, lists, pipeline, store, alerts = env
    sensor = AuthlogSensor(AuthlogConfig(enabled=True, source="journald", max_failures=1), pipeline)
    cmd = sensor.journal_command()
    assert "--output=json" in cmd and "_COMM=sshd" in cmd and "--output=cat" not in cmd
    records = _journal_fixture()
    entries = [journal.parse_entry(json.dumps(r)) for r in records]
    assert [e.comm for e in entries] == ["logger", "python3", "python3", "python3"]            # the kernel's names
    assert [e.ident for e in entries][:3] == ["sshd", "sshd", "sshd"]                          # what the senders claimed
    assert entries[1].multiline and "\n" in entries[1].message and not entries[2].multiline
    assert entries[3].message.startswith("bin") and "ary message" in entries[3].message         # bytes, decoded
    assert all(journal_service(e) is None for e in entries)                                    # none of them is sshd
    for r in records:                                                                          # so nothing is counted
        sensor.handle_journal(json.dumps(r), now=1000.0)
    assert sensor.stats["lines"] == 0 and not lists.bans()

    for r in records:                       # the same messages, had the kernel said they came from sshd
        sensor.handle_journal(json.dumps(dict(r, _COMM="sshd")), now=1000.0)
    assert sensor.stats["multiline_skipped"] == 1
    assert lists.is_banned("203.0.113.50") and lists.is_banned("203.0.113.52")
    assert not lists.is_banned("8.8.8.8") and not lists.is_banned("203.0.113.51")              # the two-line message
    # a postfix process cannot speak for sshd: its record is only read with postfix's patterns
    sensor.handle_journal(json.dumps(dict(records[2], _COMM="smtpd", MESSAGE="Failed password for root from 203.0.113.60 "
                                          "port 22 ssh2")), now=1000.0)
    assert not lists.is_banned("203.0.113.60")
    for junk in ("", "not json", "[1, 2]", '{"MESSAGE": null, "_COMM": "sshd"}', '{"_COMM": "sshd"}'):
        sensor.handle_journal(junk)


def test_scenarios_read_journal_records_with_the_kernels_program_name(tmp_path):
    import json
    from port_authority.config import ScenariosConfig
    from port_authority.scenarios import ScenarioEngine
    cfg = ScenariosConfig(enabled=True, packs=["mail"])
    eng = ScenarioEngine(lambda: cfg, lambda ip, sc, line, n: None, root=str(tmp_path))
    scs = eng.packs[0].scenarios
    base = dict(_journal_fixture()[2], _HOSTNAME="mx", _PID="812")
    fail = "warning: unknown[203.0.113.7]: SASL LOGIN authentication failed: x"
    eng.feed_journal(json.dumps(dict(base, _COMM="smtpd", SYSLOG_IDENTIFIER="postfix/smtpd", MESSAGE=fail)), scs)
    assert [k for k in eng._buckets] == [("mail-smtp-auth", "203.0.113.7")]
    # somebody else's process claiming to be postfix, and a message whose second line imitates one
    eng.feed_journal(json.dumps(dict(base, _COMM="python3", SYSLOG_IDENTIFIER="postfix/smtpd",
                                     MESSAGE=fail.replace("203.0.113.7", "8.8.8.8"))), scs)
    eng.feed_journal(json.dumps(dict(base, _COMM="smtpd", MESSAGE="connect from x\n" + fail.replace("203.0.113.7", "8.8.8.8"))),
                     scs)
    assert [k for k in eng._buckets] == [("mail-smtp-auth", "203.0.113.7")]


def test_authlog_on_by_default_is_idle_without_an_auth_log(env, monkeypatch):
    """On by default: a host without sshd's log is not an error and gives no daemon warning."""
    from port_authority.sensors import authlog
    _cfg, _lists, pipeline, _store, _alerts = env
    monkeypatch.setitem(authlog.DEFAULT_FILES, "sshd", ["/nonexistent/auth.log"])
    monkeypatch.setattr(authlog, "FALLBACK_FILES", ["/nonexistent/messages"])  # Alpine has /var/log/messages
    assert AuthlogConfig().enabled
    sensor = AuthlogSensor(AuthlogConfig(source="file"), pipeline)
    sensor.start()
    assert sensor.error is None and "no auth log" in sensor.idle
    assert sensor.status()["idle"] == sensor.idle
