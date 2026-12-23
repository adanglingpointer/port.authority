import ipaddress
import json
import os
import struct

from port_authority.config import Config, WeblogConfig
from port_authority.engine.pipeline import Pipeline
from port_authority.lists import ListManager
from port_authority.sensors.packet import parse_packet
from port_authority.sensors.weblog import WeblogSensor, parse_combined, parse_json, to_observation


def ipv4_tcp(src, dst, sport, dport, payload=b"", flags=0x18):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0,
                     ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return ip + tcp


def ipv6_udp(src, dst, sport, dport, payload=b"", hop_by_hop=False):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    next_hdr = 17
    ext = b""
    if hop_by_hop:
        ext = struct.pack("!BB6s", 17, 0, b"\x00" * 6)
        next_hdr = 0
    hdr = struct.pack("!IHBB16s16s", 6 << 28, len(ext) + len(udp), next_hdr, 64,
                      ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed)
    return hdr + ext + udp


def test_parse_ipv4_tcp():
    pkt = parse_packet(ipv4_tcp("203.0.113.5", "192.0.2.10", 40000, 80, b"GET / HTTP/1.1\r\n", flags=0x18))
    assert (pkt.version, pkt.src, pkt.dst, pkt.proto, pkt.sport, pkt.dport) == (4, "203.0.113.5", "192.0.2.10",
                                                                                "tcp", 40000, 80)
    assert pkt.payload == b"GET / HTTP/1.1\r\n" and pkt.tcp_flags == 0x18


def test_parse_ipv6_udp_with_extension_header():
    pkt = parse_packet(ipv6_udp("2001:db8::1", "2001:db8::2", 5353, 53, b"hello", hop_by_hop=True))
    assert (pkt.version, pkt.src, pkt.proto, pkt.dport, pkt.payload) == (6, "2001:db8::1", "udp", 53, b"hello")


def test_parse_garbage():
    assert parse_packet(b"") is None
    assert parse_packet(b"\x45" + b"\x00" * 10) is None
    assert parse_packet(b"\x99" * 40) is None


COMBINED = ('203.0.113.9 - - [10/Dec/2026:11:00:00 +0800] "GET /p?id=1%27%20UNION%20SELECT%201-- HTTP/1.1" '
            '200 512 "-" "Mozilla/5.0 (X11; Linux x86_64)"')


def test_parse_combined_and_json():
    line = parse_combined(COMBINED)
    assert line.ip == "203.0.113.9" and line.status == 200 and "UNION" in line.request and "X11" in line.ua
    assert parse_combined('2001:db8::5 - - [x] "GET / HTTP/1.1" 404 0') .status == 404
    assert parse_combined("garbage") is None
    assert parse_combined('unix: - - [x] "GET / HTTP/1.1" 200 1') is None
    j = parse_json(json.dumps({"remote_addr": "198.51.100.4", "request": "GET /.env HTTP/1.1", "status": "404",
                               "http_user_agent": "curl/8"}))
    assert j.ip == "198.51.100.4" and j.status == 404
    custom = parse_json(json.dumps({"client": "198.51.100.5", "req": "GET /"}), {"ip": "client", "request": "req"})
    assert custom.ip == "198.51.100.5" and custom.status is None
    obs = to_observation(line, 443)
    assert obs.sensor == "weblog" and obs.http_status == 200 and "user-agent:" in obs.text


def test_weblog_tail_and_rotation(tmp_path):
    log_path = tmp_path / "access.log"
    log_path.write_text("")
    seen = []

    class Recorder:
        def evaluate(self, obs):
            seen.append(obs.src_ip)

    sensor = WeblogSensor(WeblogConfig(path=str(log_path)), Recorder())
    assert sensor.poll_once() == 0
    with open(log_path, "a") as fh:
        fh.write(COMBINED + "\n")
        fh.write(COMBINED.replace("203.0.113.9", "203.0.113.10"))  # partial line, no newline yet
    assert sensor.poll_once() == 1
    with open(log_path, "a") as fh:
        fh.write("\n")
    assert sensor.poll_once() == 1
    # logrotate: move the file away and create a new one
    os.rename(log_path, tmp_path / "access.log.1")
    log_path.write_text(COMBINED.replace("203.0.113.9", "203.0.113.11") + "\n")
    assert sensor.poll_once() == 1
    assert seen == ["203.0.113.9", "203.0.113.10", "203.0.113.11"]
    sensor.stop()


def test_weblog_attack_leads_to_ban_in_enforce_mode(tmp_path):
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    cfg.general.mode = "enforce"
    lists = ListManager()
    pipeline = Pipeline.build(cfg, lists)
    log_path = tmp_path / "access.log"
    log_path.write_text(COMBINED + "\n")
    sensor = WeblogSensor(WeblogConfig(path=str(log_path), from_start=True), pipeline)
    sensor.poll_once()
    assert lists.is_banned("203.0.113.9")
