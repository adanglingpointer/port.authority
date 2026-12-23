"""Live decoy, 23 Dec 2026: a mail server delivering over STARTTLS on port 25 had every TLS record after the
switch flagged as "binary payload on plaintext port 25"."""
from port_authority.config import BehaviorConfig
from port_authority.engine.behavior import BehaviorTracker, is_tls_record

HELLO = bytes.fromhex("16030100f4010000f00303") + bytes(range(64)) * 4
KEY_EXCHANGE = b"\x16\x03\x03\x00%\x10\x00\x00! " + bytes(range(37))
ALERT = b"\x15\x03\x03\x00\x1a" + bytes(range(26))
CONTINUATION = bytes((i * 167 + 13) % 256 for i in range(600))  # ciphertext in the middle of a record


def t():
    return BehaviorTracker(BehaviorConfig())


def test_records_after_starttls_are_not_flagged():
    b, flow = t(), ("198.51.100.25", 41000, 25)
    assert b.payload_anomaly(25, b"STARTTLS\r\n", flow)[0] == 0
    for p in (HELLO, KEY_EXCHANGE, CONTINUATION, ALERT):
        assert b.payload_anomaly(25, p, flow) == (0, []), p[:8]


def test_tls_record_without_seeing_the_switch_is_not_flagged():
    b = t()
    assert b.payload_anomaly(25, KEY_EXCHANGE, ("198.51.100.26", 41001, 25)) == (0, [])
    assert b.payload_anomaly(587, ALERT) == (0, [])  # no flow known at all
    assert b.payload_anomaly(143, b"a1 STARTTLS\r\n", ("198.51.100.27", 41002, 143))[0] == 0


def test_binary_on_a_plain_connection_is_still_flagged():
    b = t()
    score, reasons = b.payload_anomaly(25, CONTINUATION, ("198.51.100.28", 41003, 25))
    assert score == 40 and "binary payload" in reasons[0] and "unidentified" in reasons[0]
    # on a port without STARTTLS a TLS record is a protocol-confusion scan: noted, scored low
    score, reasons = b.payload_anomaly(6379, KEY_EXCHANGE, ("198.51.100.29", 41004, 6379))
    assert score == 30 and "TLS record" in reasons[0]


def test_tls_record_shape():
    assert is_tls_record(KEY_EXCHANGE) and is_tls_record(ALERT) and is_tls_record(HELLO)
    assert not is_tls_record(b"EHLO x\r\n") and not is_tls_record(CONTINUATION)


# Live decoy, 23 Dec 2026: an HTTP/2 cleartext client (prior knowledge) on port 80 had its preface and its
# HEADERS frame flagged as "binary payload on plaintext port 80".
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes.fromhex("000018040000000000000200000000000300000064")
H2_HEADERS = bytes.fromhex("0000730105000000014184") + bytes((i * 89 + 7) % 256 for i in range(110))


def test_http2_cleartext_frames_are_not_flagged():
    b, flow = t(), ("198.51.100.80", 42000, 80)
    assert b.payload_anomaly(80, H2_PREFACE, flow) == (0, [])
    assert b.payload_anomaly(80, H2_HEADERS, flow) == (0, [])
    # the same frames on a connection that never sent the preface still are
    assert b.payload_anomaly(80, H2_HEADERS, ("198.51.100.81", 42001, 80))[0] == 40
