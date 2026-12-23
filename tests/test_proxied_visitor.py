"""A harvester behind Cloudflare: one visitor, many edge addresses (live decoy, 23 Dec 2026)."""
from port_authority.config import Config
from port_authority.engine.behavior import BehaviorTracker
from port_authority.engine.pipeline import Observation, Pipeline
from port_authority.lists import ListManager

EDGES = ["172.71.127.129", "104.23.225.139", "141.101.96.19", "172.68.151.8", "104.23.227.40", "172.69.223.64"]
VISITOR = "185.177.72.66"


def _pipeline():
    cfg = Config()
    cfg.engine.custom_rules_dir = ""
    cfg.general.mode = "enforce"
    lists = ListManager()
    return Pipeline.build(cfg, lists, mode_getter=lambda: "enforce"), lists


def req(path, visitor=VISITOR):
    return (f"GET {path} HTTP/1.1\r\nHost: example.org\r\nX-Forwarded-For: 127.0.0.1,{visitor}\r\n"
            f"True-Client-IP: 127.0.0.1\r\nCF-Connecting-IP: {visitor}\r\nUser-Agent: curl/8.7.1\r\n\r\n").encode()


def pkt(src, payload):
    return Observation(sensor="nfqueue", src_ip=src, dst_ip="192.0.2.1", src_port=40000, dst_port=80, proto="tcp",
                       payload=payload, tcp_flags=0x18)


PATHS = ["/%2eenv%2ejs", "/config%2ejs", "/backup%2etar%2egz", "/api/phpinfo%2ephp", "/src/main/front-end/%2eenv",
         "/server/config%2ejs"]


def test_harvester_spread_over_edges_is_caught_by_forwarded_address():
    pipeline, lists = _pipeline()
    decisions = [pipeline.evaluate(pkt(EDGES[i], req(p))) for i, p in enumerate(PATHS)]
    caught = [d for d in decisions if d.would_block]
    assert caught, [d.reasons for d in decisions]
    assert any(f"by visitor {VISITOR}" in r for r in caught[0].reasons), caught[0].reasons
    assert not any(lists.is_banned(e) for e in EDGES)
    # later requests from the same visitor, even harmless ones, through yet another edge are dropped
    d = pipeline.evaluate(pkt("162.158.1.2", req("/contact/")))
    assert d.would_block and not d.banned and any("caught harvesting" in r for r in d.reasons), d.reasons
    # other visitors through the same edges are not affected
    d = pipeline.evaluate(pkt(EDGES[0], req("/contact/", visitor="81.2.69.160")))
    assert not d.would_block


def test_forwarded_header_from_a_non_proxy_is_ignored():
    pipeline, lists = _pipeline()
    for p in PATHS[:3]:
        pipeline.evaluate(pkt("198.51.100.66", req(p, visitor="81.2.69.161")))
    d = pipeline.evaluate(pkt("104.23.225.139", req("/contact/", visitor="81.2.69.161")))
    assert not d.would_block


def test_encoded_secret_paths_count():
    from port_authority.config import BehaviorConfig
    b = BehaviorTracker(BehaviorConfig())
    hits = [b.secret_probe("192.0.2.9", p, 1000.0 + i)[0] for i, p in enumerate(PATHS[:5])]
    assert hits[-1] >= 90
