"""Live decoy, 23 Dec 2026: every binary payload on a plaintext port scored 45, whether it was a DNS query sent to
port 80 by a scanner or a Gh0st RAT handshake. Known protocols now score low, known malware high."""
import random

from port_authority.config import BehaviorConfig
from port_authority.engine.behavior import BehaviorTracker, identify_protocol



GH0ST = b"Gh0st\xad\x00\x00\x00\xe0\x00\x00\x00x\x9c" + bytes(range(158))
_Q = bytes.fromhex("39620100000100000000000003777777076578616d706c6503636f6d0000010001")
DNS_TCP = len(_Q).to_bytes(2, "big") + _Q
RDP = bytes.fromhex("0300002621e00000feca00") + b"Cookie: mstshash=\r\n" + bytes.fromhex("0100080001000000")
SMB = b"\x00\x00\x00\x54\xffSMBr" + bytes(80)
JAVA = b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap" + bytes(40)


def test_signatures():
    assert identify_protocol(GH0ST) == ("Gh0st RAT handshake (magic Gh0st)", True)
    assert identify_protocol(JAVA)[1] is True
    assert identify_protocol(DNS_TCP) == ("DNS query over TCP", False)
    assert identify_protocol(RDP) == ("RDP connection request", False)
    assert identify_protocol(SMB) == ("SMB negotiate", False)
    assert identify_protocol(b"\x05\x01\x00") == ("SOCKS5 greeting", False)
    pg = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
    assert identify_protocol(pg) == ("PostgreSQL startup", False)


def test_scores():
    b = BehaviorTracker(BehaviorConfig())
    score, why = b.payload_anomaly(80, GH0ST)
    assert score == 70 and "malware protocol" in why[0]
    score, why = b.payload_anomaly(80, RDP)
    assert score == 30 and why[0].startswith("protocol-confusion scan: RDP")
    score, why = b.payload_anomaly(80, bytes((i * 167 + 13) % 256 for i in range(300)))
    assert score == 40 and "unidentified" in why[0]
    # on a binary port nothing changes
    assert b.payload_anomaly(3389, RDP) == (0, [])


def test_random_bytes_are_rarely_identified():
    r = random.Random(7)
    hits = sum(1 for _ in range(20000) if identify_protocol(bytes(r.getrandbits(8) for _ in range(r.randint(20, 400)))))
    assert hits < 20


def test_ssh_kexinit_is_not_scored_as_text():
    import os
    from port_authority.config import Config
    from port_authority.lists import ListManager
    from port_authority.engine.pipeline import Pipeline
    names = b"curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"
    body = b"\x14" + os.urandom(16) + len(names).to_bytes(4, "big") + names + b"\x00" * 40
    pad = 6
    pkt = (len(body) + 1 + pad).to_bytes(4, "big") + bytes([pad]) + body + b"\x00" * pad
    assert identify_protocol(pkt) == ("SSH key exchange", False)
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    res = Pipeline.build(cfg, ListManager()).analyze_content(payload=pkt, dst_port=22)
    assert res.model_probability is None and res.score < 40


def test_tls_clienthello_continuation_is_identified():
    import os
    seg = os.urandom(37) + b"\x00\x1d\x00\x20" + os.urandom(32) + b"\x00\x2d\x00\x02\x01\x01" + os.urandom(20)
    assert identify_protocol(seg) == ("TLS ClientHello (continued segment)", False)


def test_null_byte_probe_is_identified():
    assert identify_protocol(b"\x00" * 20) == ("null-byte probe", False)


def test_acme_challenge_is_not_scored_by_the_model():
    from port_authority.config import Config
    from port_authority.lists import ListManager
    from port_authority.engine.pipeline import Pipeline
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    pl = Pipeline.build(cfg, ListManager())
    req = ("GET /.well-known/acme-challenge/PsZzXt6mpd8lU8W3mUW9SJVS6YKfapEPJW2XpoQ9DgI HTTP/1.1\r\nHost: example.org\r\n"
           "User-Agent: Mozilla/5.0 (compatible; Let's Encrypt validation server; +https://www.letsencrypt.org)\r\n\r\n")
    res = pl.analyze_content(text=req, dst_port=80)
    assert res.model_probability is None and res.score == 0
    # anything else under that path is still judged
    bad = pl.analyze_content(text="GET /.well-known/acme-challenge/../../etc/passwd HTTP/1.1\r\n\r\n", dst_port=80)
    assert bad.score >= 50


def test_rest_of_a_tls_connection_to_a_plaintext_port_is_not_flagged():
    import os
    b = BehaviorTracker(BehaviorConfig())
    flow = ("192.0.2.7", 51000, 80)
    hello = bytes.fromhex("160301") + (200).to_bytes(2, "big") + b"\x01" + os.urandom(199)
    s1, _ = b.payload_anomaly(80, hello, flow)
    assert s1 < 40
    s2, r2 = b.payload_anomaly(80, os.urandom(300), flow)
    assert s2 < 40, r2
    # a different connection with random bytes is still reported
    s3, _ = b.payload_anomaly(80, os.urandom(300), ("192.0.2.8", 51000, 80))
    assert s3 == 40
