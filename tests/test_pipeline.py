import pytest

from port_authority.engine.pipeline import TCP_SYN, Observation, Pipeline
from port_authority.store import EventStore

from .conftest import http


class FakeReviewer:
    def __init__(self):
        self.calls = []

    def submit(self, **kw):
        self.calls.append(kw)
        return True


@pytest.fixture
def setup(cfg, lists):
    store = EventStore(":memory:")
    reviewer = FakeReviewer()
    mode = {"value": "monitor"}
    pipeline = Pipeline.build(cfg, lists, store=store, reviewer=reviewer, mode_getter=lambda: mode["value"])
    return pipeline, lists, store, reviewer, mode


def sqli_packet(src="203.0.113.20"):
    return Observation(sensor="nfqueue", src_ip=src, dst_port=8080, payload=http("/p?id=1 UNION SELECT pass FROM u").encode())


def test_monitor_mode_never_drops(setup):
    pipeline, lists, store, _, _ = setup
    d = pipeline.evaluate(sqli_packet())
    assert d.action == "accept" and d.would_block and not d.banned
    assert not lists.is_banned("203.0.113.20")
    (event,) = store.list_events()
    assert event["action"] == "would-block" and event["score"] >= 90


def test_enforce_mode_drops_and_bans(setup):
    pipeline, lists, store, _, mode = setup
    mode["value"] = "enforce"
    d = pipeline.evaluate(sqli_packet())
    assert d.action == "drop" and d.banned
    assert lists.is_banned("203.0.113.20")
    assert store.list_events()[0]["action"] == "dropped+banned"


def test_allowlisted_source_skips_inspection(setup):
    pipeline, lists, store, _, mode = setup
    mode["value"] = "enforce"
    lists.add("allow", "203.0.113.0/24")
    d = pipeline.evaluate(sqli_packet())
    assert d.action == "accept" and d.score == 0
    assert store.list_events() == []


def test_never_ban_is_dropped_but_not_banned(setup):
    pipeline, lists, _, _, mode = setup
    mode["value"] = "enforce"
    d = pipeline.evaluate(sqli_packet(src="10.9.9.9"))
    assert d.action == "drop" and not d.banned


def test_borderline_goes_to_review_only_when_llm_enabled(setup, cfg):
    pipeline, _, _, reviewer, _ = setup
    probe = Observation(sensor="nfqueue", src_ip="198.51.100.3", dst_port=80, payload=http("/.git/config").encode())
    d = pipeline.evaluate(probe)
    assert 50 <= d.score < 90 and not d.review and reviewer.calls == []
    cfg.llm.enabled = True
    d = pipeline.evaluate(probe)
    assert d.review and len(reviewer.calls) == 1
    assert reviewer.calls[0]["obs"].src_ip == "198.51.100.3"


def test_benign_traffic_is_quiet(setup):
    pipeline, _, store, reviewer, _ = setup
    for path in ("/", "/products?page=2", "/search?q=union+station", "/static/js/app.js"):
        d = pipeline.evaluate(Observation(sensor="nfqueue", src_ip="198.51.100.50", dst_port=80,
                                          payload=http(path).encode(), tcp_flags=0x18))
        assert d.score < 50, path
    assert store.list_events(min_score=50) == []


def test_tls_is_not_content_scanned_but_sni_recorded(setup):
    from .test_engine import _client_hello
    pipeline, *_ = setup
    res = pipeline.analyze_content(payload=_client_hello(b"api.example.com"))
    assert res.sni == "api.example.com" and res.score == 0


def test_port_scan_detected_from_syns(setup):
    pipeline, lists, _, _, mode = setup
    mode["value"] = "enforce"
    for port in range(20, 40):
        d = pipeline.evaluate(Observation(sensor="nfqueue", src_ip="192.0.2.200", dst_port=port, tcp_flags=TCP_SYN))
    assert d.score == 85 and any("port scan" in r for r in d.reasons)
    assert not lists.is_banned("192.0.2.200")  # 85 < block threshold: reviewed, not banned


def test_event_rate_limit_per_source(setup):
    pipeline, _, store, _, _ = setup
    for _ in range(100):
        pipeline.evaluate(sqli_packet())
    assert len(store.list_events(limit=1000)) == store.per_source_limit
    assert store.suppressed == 100 - store.per_source_limit


# ----------------------------------------------------------------------------- forged source addresses
def _enforcing(**engine):
    from port_authority.config import Config
    from port_authority.engine.pipeline import Pipeline
    from port_authority.lists import ListManager
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    for k, v in engine.items():
        setattr(cfg.engine, k, v)
    lists = ListManager()
    pipe = Pipeline.build(cfg, lists, mode_getter=lambda: "enforce")
    lists.unproven = pipe.source_unproven
    return pipe, lists


ATTACK = b"GET /?id=1' UNION SELECT password FROM users-- HTTP/1.1\r\nHost: x\r\n\r\n"
SYN, ACK, PSH = 0x02, 0x10, 0x08


def test_one_packet_in_somebody_elses_name_cannot_get_them_banned():
    """Anyone can put any source address on a UDP packet or a TCP SYN. Banning on that evidence let an
    attacker ban the server's DNS resolver, a payment provider or the admin with a single packet."""
    from port_authority.engine.pipeline import Observation
    pipe, lists = _enforcing()
    udp = pipe.evaluate(Observation(sensor="nfqueue", src_ip="198.51.100.79", dst_port=53, proto="udp", payload=ATTACK))
    assert udp.action == "drop" and udp.would_block and udp.unverified and not udp.banned       # the packet goes ...
    assert not lists.is_banned("198.51.100.79")                                                 # ... the address stays
    assert "source address not proven" in udp.reasons[-1]
    syn = pipe.evaluate(Observation(sensor="nfqueue", src_ip="198.51.100.78", dst_port=80, proto="tcp", tcp_flags=SYN,
                                    payload=ATTACK))
    assert syn.action == "drop" and syn.unverified and not lists.is_banned("198.51.100.78")
    assert pipe.source_unproven("198.51.100.78") and pipe.source_unproven("198.51.100.79")
    # the slower judges, working from stored events, are held to the same rule; an admin is not
    for judge in ("llm:anthropic", "autonomy", "playbook:contain", "correlator"):
        assert lists.ban("198.51.100.79", ttl=600, added_by=judge) is None
    assert lists.refused_unproven == 4
    assert lists.ban("198.51.100.79", ttl=600, added_by="alice(uid 1000)") is not None
    lists.unban("198.51.100.79")
    # the same attack after a completed handshake (the kernel only queues those packets once the connection
    # is "assured") is proof of the source: banned as before
    real = pipe.evaluate(Observation(sensor="nfqueue", src_ip="198.51.100.78", dst_port=80, proto="tcp",
                                     tcp_flags=ACK | PSH, payload=ATTACK))
    assert real.banned and lists.is_banned("198.51.100.78") and not real.unverified
    assert not pipe.source_unproven("198.51.100.78")                                             # proof clears the mark
    assert lists.ban("198.51.100.78", ttl=7200, added_by="autonomy") is not None
    # application-level sensors sit behind a handshake
    web = pipe.evaluate(Observation(sensor="weblog", src_ip="198.51.100.80", dst_port=443, text=ATTACK.decode()))
    assert web.banned and not web.unverified
    assert pipe.stats["unverified_not_banned"] == 2


def test_banning_on_unverified_evidence_can_be_switched_back_on():
    from port_authority.engine.pipeline import Observation
    pipe, lists = _enforcing(ban_unverified_sources=True)
    d = pipe.evaluate(Observation(sensor="nfqueue", src_ip="198.51.100.79", dst_port=53, proto="udp", payload=ATTACK))
    assert d.banned and not d.unverified and lists.is_banned("198.51.100.79")
    assert not pipe.source_unproven("198.51.100.79")


def test_mapped_ipv4_sources_are_handled_as_ipv4_everywhere():
    from port_authority.engine.pipeline import Observation
    pipe, lists = _enforcing()
    lists.add("allow", "10.0.0.0/8", added_by="t")
    assert pipe.evaluate(Observation(sensor="weblog", src_ip="::ffff:10.1.2.3", dst_port=443, text=ATTACK.decode())).score == 0
    obs = Observation(sensor="weblog", src_ip="::FFFF:203.0.113.5", dst_port=443, text=ATTACK.decode())
    d = pipe.evaluate(obs)
    assert d.banned and obs.src_ip == "203.0.113.5" and [b.ip for b in lists.bans()] == ["203.0.113.5"]


def test_a_log_line_about_an_unproven_udp_source_is_reported_but_never_bans():
    """The VPN scenarios that a forged first packet can trigger: event and alert, no ban, no throttle, and the
    judges that come later (LLM, autonomy, playbooks) are refused as well."""
    from port_authority.engine.pipeline import Observation
    pipe, lists = _enforcing(block_threshold=70, review_action="throttle")
    victim = "198.51.100.77"
    d = pipe.report(Observation(sensor="scenario", src_ip=victim, proto="udp", forgeable=True), 80, ["OpenVPN handshakes"])
    assert d.unverified and not d.banned and not d.throttled and not lists.is_banned(victim)
    assert any("not proven" in r for r in d.reasons)
    assert lists.ban(victim, ttl=60, added_by="llm:review") is None          # second judges are refused
    assert lists.ban(victim, ttl=60, added_by="cli:alice") is not None       # an admin's own ban is not
    lists.unban(victim)
    # below the blocking threshold too: no throttle, and the mark is still set for the later judges
    pipe2, lists2 = _enforcing(review_action="throttle")
    d = pipe2.report(Observation(sensor="scenario", src_ip=victim, proto="udp", forgeable=True), 80, ["x"])
    assert not d.throttled and not lists2.throttled() and pipe2.source_unproven(victim)
    # the same score from a log that does prove the source acts as before
    d = pipe2.report(Observation(sensor="scenario", src_ip=victim, proto="tcp"), 80, ["x"])
    assert d.throttled and not pipe2.source_unproven(victim)


def test_behaviour_is_tracked_per_ipv6_prefix():
    """A port scan spread over the addresses of one /64 is one scan (it used to be many one-port visitors)."""
    from port_authority.engine.pipeline import TCP_SYN, Observation
    pipe, lists = _enforcing()
    lists.ipv6_ban_prefix = 64
    threshold = pipe.cfg.engine.behavior.portscan_ports
    scores = [pipe.evaluate(Observation(sensor="nfqueue", src_ip=f"2001:db8:7:7::{i + 1:x}", dst_port=1000 + i,
                                        tcp_flags=TCP_SYN, ts=1000.0 + i * 0.1)).score for i in range(threshold + 2)]
    assert scores[0] == 0 and scores[-1] > 0, scores
    lists.ipv6_ban_prefix = 128                                  # per address: the same traffic is nobody's scan
    lists._key_cache.clear()
    pipe2, lists2 = _enforcing()
    scores = [pipe2.evaluate(Observation(sensor="nfqueue", src_ip=f"2001:db8:7:7::{i + 1:x}", dst_port=1000 + i,
                                         tcp_flags=TCP_SYN, ts=1000.0 + i * 0.1)).score for i in range(threshold + 2)]
    assert max(scores) == 0, scores
