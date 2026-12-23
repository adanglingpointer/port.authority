"""Every state file the code writes must load again unchanged.

The loaders check the shape of what they read (fsutil.load_state) and set a file aside when it looks wrong.
A check that is too strict would throw good state away, so each component is saved with real content here
and read back by a fresh object. tests/conftest.py fails any test in which a file was set aside."""

import json
import os
from types import SimpleNamespace

from port_authority import fsutil
from port_authority.activelearn import ActiveLearner
from port_authority.config import ActiveLearningConfig, EdgeConfig, MalwareConfig
from port_authority.edge import EdgePusher
from port_authority.engine.model import PayloadModel
from port_authority.feedback import FeedbackStore
from port_authority.hub import HubState
from port_authority.malware import MalwareScanner
from port_authority.netfetch import FetchResult

from .test_response_features import runner


def test_suppressions_and_samples(tmp_path):
    fb = FeedbackStore(str(tmp_path))
    fb.suppress("PA-1001", 443, comment="noisy on the shop", added_by="alice")
    fb.suppress("PA-2002", comment="everywhere", added_by="alice")
    again = FeedbackStore(str(tmp_path))
    assert [(s.rule_id, s.dst_port, s.comment) for s in again.suppressions] == \
        [(s.rule_id, s.dst_port, s.comment) for s in fb.suppressions]
    assert again.is_suppressed("PA-1001", 443)


def test_pending_playbook_approvals(tmp_path):
    r, bus, _, _ = runner([{"name": "contain", "on": ["alert:runtime"], "actions": ["kill", "snapshot"]}], tmp_path)
    bus.publish("alert", {"kind": "runtime", "score": 95, "title": "post-exploitation", "process": "sleep[4242]"})
    assert len(r.list_pending()) == 1
    again, _, _, _ = runner([{"name": "contain", "on": ["alert:runtime"], "actions": ["kill", "snapshot"]}], tmp_path)
    assert again.list_pending() == r.list_pending()


def test_hub_nodes_tokens_policy(tmp_path):
    state = HubState(str(tmp_path / "hub"), community_min_reporters=2)
    token = state.create_token(note="edge-1")
    state.enroll(token, "edge-1")
    state.create_token(note="not used yet")
    state.set_policy("deny", "add", "198.51.100.0/24")
    again = HubState(str(tmp_path / "hub"), community_min_reporters=2)
    assert again.nodes == state.nodes and again.tokens == state.tokens and again.policy == state.policy
    assert again.policy["deny"] and list(again.events) == list(state.events)


def test_edge_push_state(tmp_path):
    bans = [SimpleNamespace(ip="203.0.113.4", score=99, added_by="engine:nfqueue", added_at=1, reason="sqli")]
    lists = SimpleNamespace(bans=lambda: bans, entries=lambda k: [], is_allowed=lambda ip: False)
    sent = []

    def request(method, url, headers, body):
        sent.append(json.loads(body))
        return 200, b"{}"
    cfg = EdgeConfig(enabled=True, providers=["webhook"], webhook_url="https://hooks.example/pa")
    ep = EdgePusher(lambda: cfg, lists, lambda name: None, state_dir=str(tmp_path), request=request)
    assert ep.sync()["results"]["webhook"]["ok"] and sent
    again = EdgePusher(lambda: cfg, lists, lambda name: None, state_dir=str(tmp_path), request=request)
    assert again.state == ep.state and again.state


def test_hash_lookup_cache(tmp_path):
    def http(url, headers=None, timeout=10, **kw):
        body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "suspicious": 1},
                                        "popular_threat_classification": {"suggested_threat_label": "trojan.x"}}}}
        return FetchResult(200, json.dumps(body).encode())
    cfg = MalwareConfig(enabled=True, virustotal=True, clamd_socket="")
    sc = MalwareScanner(lambda: cfg, str(tmp_path), vt_key_getter=lambda: "KEY123", http=http)
    hits = sc.virustotal("a" * 64)
    assert hits
    again = MalwareScanner(lambda: cfg, str(tmp_path), vt_key_getter=lambda: "KEY123",
                           http=lambda *a, **k: (_ for _ in ()).throw(AssertionError("must come from the cache")))
    assert again.virustotal("a" * 64) == hits


def test_active_learning_state(tmp_path):
    al = ActiveLearner(lambda: ActiveLearningConfig(enabled=True), reviewer=None, feedback=FeedbackStore(str(tmp_path)),
                       pipeline_getter=lambda: None, state_dir=str(tmp_path))
    al.state.update(day="2026-12-12", queried_today=3, labelled=7, labelled_since_train=2, last_train=1797000000.5,
                    last_report={"ts": 1797000000.5, "promoted": False, "problems": ["too few samples"]})
    al._save()
    again = ActiveLearner(lambda: ActiveLearningConfig(enabled=True), reviewer=None, feedback=FeedbackStore(str(tmp_path)),
                          pipeline_getter=lambda: None, state_dir=str(tmp_path))
    assert again.state == al.state


def test_model_file_round_trip_is_one_complete_file(tmp_path):
    path = str(tmp_path / "model.json.gz")
    model = PayloadModel.load()
    model.save(path)
    assert PayloadModel.load(path).to_dict() == model.to_dict()
    assert os.listdir(tmp_path) == ["model.json.gz"] and fsutil.state_problems() == []
