"""Full autonomy builds and applies its own patches - only where that cannot break a working application.

Virtual patches (LLM-written signatures): promoted only when they do not match ordinary traffic, and taken out
again when they turn out to. Hot patches (one method of a running program switched off): the method is watched
first, in every process, and a process that calls it never gets the patch.
"""
import json
import time
from types import SimpleNamespace

import pytest

from port_authority import hotpatch as hp
from port_authority.config import AutonomyConfig, ConfigError, HotpatchConfig
from port_authority.engine.pipeline import ContentResult, Observation

from .test_autonomy import Env, add_llm_patch
from .test_hotpatch import DRAFT, JVM, CountingJvm

ATTACK = "get /?x=${jndi:ldap://e/a}"


class Llm:
    """A gateway whose verdict the test chooses."""
    def __init__(self, verdict="malicious"):
        self.verdict, self.asked, self.fail = verdict, [], None

    def complete(self, purpose, system, user, **kw):
        self.asked.append((purpose, user))
        if self.fail:
            raise RuntimeError(self.fail)
        return SimpleNamespace(text=json.dumps({"verdict": self.verdict, "confidence": 0.95, "attack_type": "rce",
                                                "reasoning": "x", "recommended_action": "monitor"}))


def see(e, src="198.51.100.1", status=None, text=ATTACK, reasons=(), p_model=0.1):
    """One request through the scorer and the observer, the way the pipeline calls them."""
    e.pm.score(text, text, 80)
    e.pm.observe(Observation(sensor="weblog", src_ip=src, text=text, http_status=status),
                 ContentResult(reasons=list(reasons), model_probability=p_model))


def soaked(e, p):
    e.pm.patches[p["id"]]["shadow_since"] = e.now[0] - 25 * 3600


# ---------------------------------------------------------------- virtual patches: before promotion
def test_a_rule_that_only_matches_attacks_is_promoted(tmp_path):
    e = Env(tmp_path)
    p = add_llm_patch(e)
    see(e, reasons=["rule PA-5001 Log4Shell JNDI lookup (98)"])        # a signature saw it too
    see(e, p_model=0.93)                                               # so did the model
    assert "clean_hits" not in e.pm.patches[p["id"]] and e.pm.patches[p["id"]]["shadow_hits"] == 2
    soaked(e, p)
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "approved" and e.pm.patches[p["id"]]["watch_until"] > time.time()


def test_a_rule_that_matches_requests_the_server_answers_normally_is_not_promoted(tmp_path):
    e = Env(tmp_path)
    p = add_llm_patch(e, pattern=r"/shop/cart\?add=\d+;", trigger="get /shop/cart?add=1;drop")
    see(e, status=200, text="get /shop/cart?add=2;3")                   # nothing else minds it, and it worked
    soaked(e, p)
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "held"
    assert "answered normally" in e.pm.patches[p["id"]]["held_because"]
    assert "needs you" in e.alerts_of()[-1]["title"]


def test_many_clean_sources_or_an_llm_that_disagrees_hold_it(tmp_path):
    e = Env(tmp_path)
    e.pm.gateway = llm = Llm("malicious")
    p = add_llm_patch(e)
    for i in range(4):                                                 # limit is 3
        see(e, src=f"198.51.100.{i}")
    soaked(e, p)
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "held" and "4 sources" in e.pm.patches[p["id"]]["held_because"]
    assert llm.asked == []                                             # the counts settled it; nothing was sent

    q = add_llm_patch(e, pattern=r"\$\{lower:", trigger="get /?x=${lower:j}")
    see(e, text="get /?x=${lower:a}")
    soaked(e, q)
    llm.verdict = "uncertain"
    e.a.tick()
    assert e.pm.status_of(q["id"]) == "held" and "judged a request this rule matched as uncertain" in \
        e.pm.patches[q["id"]]["held_because"]
    assert "<<<" in llm.asked[0][1] or "BEGIN" in llm.asked[0][1].upper()    # the sample went in fenced

    r = add_llm_patch(e, pattern=r"\$\{upper:", trigger="get /?x=${upper:j}")
    see(e, text="get /?x=${upper:a}")
    soaked(e, r)
    llm.verdict = "malicious"
    e.a.tick()
    assert e.pm.status_of(r["id"]) == "approved"                       # one clean source, and the LLM calls it an attack

    s = add_llm_patch(e, pattern=r"\$\{env:", trigger="get /?x=${env:j}")
    see(e, text="get /?x=${env:a}")
    soaked(e, s)
    llm.fail = "daily budget used up"
    e.a.tick()
    assert e.pm.status_of(s["id"]) == "held" and "could not look" in e.pm.patches[s["id"]]["held_because"]


def test_what_one_request_matched_is_not_blamed_on_the_next(tmp_path):
    e = Env(tmp_path)
    p = add_llm_patch(e)
    e.pm.score(ATTACK, ATTACK, 80)                                     # scored outside an evaluation (e.g. "test")
    e.pm.observe(Observation(sensor="nfqueue", src_ip="198.51.100.9"), ContentResult())   # a bare SYN, no payload
    assert "clean_hits" not in e.pm.patches[p["id"]]
    see(e, text="get /index.html", status=200)                         # does not match: nothing to count
    assert "clean_hits" not in e.pm.patches[p["id"]]


# ---------------------------------------------------------------- virtual patches: after promotion
def promoted(e, llm=None):
    e.pm.gateway = llm
    p = add_llm_patch(e)
    soaked(e, p)
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "approved"
    return p


def test_a_promoted_rule_that_blocks_ordinary_traffic_is_taken_out_again(tmp_path):
    llm = Llm("benign")
    e = Env(tmp_path)
    p = promoted(e, llm)
    for i in range(4):
        see(e, src=f"198.51.100.{i}")
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "held" and "taken out of service" in e.pm.patches[p["id"]]["held_because"]
    assert e.pm.score(ATTACK, ATTACK, 80) == (0, [])                   # it no longer blocks
    entry = next(x for x in e.a.ledger if x["kind"] == "patch_promote")
    assert entry["state"] == "rolled back" and e.runtime["autonomy_reverts"]
    assert "taken out of service" in e.alerts_of()[-1]["title"]


def test_counts_alone_do_not_switch_a_rule_off(tmp_path):
    """Whoever the rule is aimed at can send the same attack from a handful of addresses."""
    llm = Llm("malicious")
    e = Env(tmp_path)
    p = promoted(e, llm)
    for round_ in range(3):
        for i in range(4):
            see(e, src=f"198.51.{round_}.{i}")
        e.a.tick()
        assert e.pm.status_of(p["id"]) == "approved" and "clean_sources" not in e.pm.patches[p["id"]]
    assert e.pm.patches[p["id"]]["recounts"] == 3 and not e.runtime.get("autonomy_reverts")
    for i in range(4):
        see(e, src=f"198.51.9.{i}")
    before = len(llm.asked)
    e.a.tick()
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "approved"                       # still in force; a human is asked, once
    assert [a["title"] for a in e.alerts_of() if "please look" in a["title"]] == [f"virtual patch {p['id']}: please look"]
    assert len(llm.asked) - before <= 5                                # and the LLM is not asked every tick


def test_an_llm_that_cannot_be_asked_does_not_switch_a_rule_off_either(tmp_path):
    llm = Llm()
    e = Env(tmp_path)
    p = promoted(e, llm)
    llm.fail = "budget"
    for i in range(4):
        see(e, src=f"198.51.100.{i}")
    e.a.tick()
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "approved"
    assert len([a for a in e.alerts_of() if "please look" in a["title"]]) == 1
    assert "could not be asked" in e.alerts_of()[-1]["body"]


def test_the_watch_ends(tmp_path):
    e = Env(tmp_path)
    p = promoted(e, Llm("benign"))
    e.pm.patches[p["id"]]["watch_until"] = e.now[0] - 1                # the watch period is over
    for i in range(4):
        see(e, src=f"198.51.100.{i}")
    e.a.tick()
    assert e.pm.status_of(p["id"]) == "approved"


# ---------------------------------------------------------------- hot patches
class HEnv(Env):
    def __init__(self, tmp_path, level="full", procs=None, jvm=None, cves=(), **cfg):
        super().__init__(tmp_path, level=level, **cfg)
        self.jvm = jvm or CountingJvm()
        self.procs = procs if procs is not None else [dict(JVM, started=self.now[0] - 86400)]
        self.hcfg = HotpatchConfig(enabled=True)
        self.llm_reply = None
        self.fetched = []
        self.hm = hp.HotpatchManager(lambda: self.hcfg, finder=lambda: list(self.procs), jvm=self.jvm,
                                     clock=lambda: self.now[0], state_dir=str(tmp_path),
                                     publish=lambda t, p: self.alerts.append((t, p)),
                                     llm=lambda system, user: self.llm_reply, fetch_url=self.fetch)
        self.a.hotpatch = self.hm
        self.cves = list(cves)
        self.a.advisories = lambda: self.cves

    def fetch(self, url):
        self.fetched.append(url)
        return ("CVE-2026-990001: remote code execution in Acme Templates 3.x. ExprResolver.resolve evaluates "
                "attacker-controlled expressions. Fixed in 3.2.1.")

    def draft(self, confidence=0.9, by="autonomy"):
        d = json.loads(json.dumps(DRAFT))
        d["confidence"], d["by"] = confidence, by
        self.hm.proposals[d["id"]] = d
        return d["id"]

    def step(self, seconds=0.0):
        self.now[0] += seconds
        self.hm.run_once()
        self.a.tick()

    def ops(self):
        return [spec.split("|")[0] for _pid, spec in self.jvm.calls]

    def kinds(self):
        return [(x["kind"], x["state"]) for x in self.a.ledger]


def test_config():
    cfg = AutonomyConfig()
    assert cfg.apply_hotpatches and cfg.hotpatch_soak == 86400 and cfg.hotpatch_restart_soak == 3600
    for bad in ({"hotpatch_soak": "5m"}, {"hotpatch_restart_soak": "10s"}, {"hotpatch_min_confidence": 1.5},
                {"advisory_url": "http://example.org/{id}"}, {"advisory_url": "https://example.org/x"},
                {"advisory_url": "https://example.org/{id}\nHost: evil"}, {"max_drafts_per_day": -1}):
        with pytest.raises(ConfigError):
            AutonomyConfig(**bad)


def test_below_full_nothing_is_observed_or_applied(tmp_path):
    for level in ("manual", "assisted", "autonomous"):
        e = HEnv(tmp_path / level, level=level, cves=[{"cve": "CVE-2026-990001", "package": "acme"}])
        pid = e.draft()
        e.step()
        e.step(30 * 3600)
        assert e.hm.proposals[pid]["state"] == "proposed" and set(e.ops()) == {"check"} and e.fetched == []
        assert not [k for k, _ in e.kinds() if k.startswith("hotpatch")]


def test_a_method_nobody_calls_is_watched_then_switched_off(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft()
    e.step()                                                           # autonomy starts the watch
    assert e.hm.proposals[pid]["state"] == "observing" and e.kinds() == [("hotpatch_observe", "active")]
    e.step(60)
    assert e.ops()[-1] == "observe"
    e.step(12 * 3600)
    assert e.hm.proposals[pid]["state"] == "observing" and "apply" not in e.ops()     # half way: not yet
    e.step(12 * 3600)
    assert e.hm.proposals[pid]["state"] == "approved" and e.hm.proposals[pid]["approved_by"] == "autonomy"
    assert e.kinds() == [("hotpatch_observe", "done"), ("hotpatch_apply", "active")]
    assert "never called" in e.a.ledger[-1]["reason"]
    e.step(60)
    assert e.ops()[-2:] == ["observe", "apply"]                        # one last reading, then the swap
    assert e.hm.status()["processes"][0]["state"] == "applied"
    e.step(25 * 3600)                                                  # the watch passes without trouble
    assert e.kinds()[-1] == ("hotpatch_apply", "done") and not e.runtime.get("autonomy_reverts")


def test_a_method_the_program_calls_is_never_switched_off(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(3600)
    e.jvm.count = 3                                                    # the shop renders a template
    e.step(3600)
    prop = e.hm.proposals[pid]
    assert prop["state"] == "proposed" and "called this method 3 times" in prop["held_because"]
    assert "was NOT applied" in e.alerts_of()[-1]["title"] and "apply" not in e.ops()
    e.step(60)
    assert e.ops()[-2:] == ["remove", "check"]                         # the counter is gone again
    e.step(48 * 3600)
    assert e.hm.proposals[pid]["state"] == "proposed" and "apply" not in e.ops()      # and it is not tried again
    assert e.kinds() == [("hotpatch_observe", "done")]
    e.hm.approve(pid, by="alice")                                      # a human may still decide otherwise
    e.step(60)
    assert e.ops()[-1] == "apply"


def test_a_low_confidence_draft_waits_for_a_human(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft(confidence=0.5)
    e.step()
    e.step(30 * 3600)
    assert e.hm.proposals[pid]["state"] == "proposed" and set(e.ops()) == {"check"} and e.a.ledger == []


def test_a_draft_an_admin_asked_for_is_left_to_the_admin(tmp_path):
    e = HEnv(tmp_path, cves=[{"cve": "CVE-2026-990001", "package": "shop"}])
    e.llm_reply = GOOD_REPLY
    pid = e.draft(by="alice")
    e.hm.proposals[pid]["cve"] = "CVE-2026-990001"
    e.step()
    e.step(30 * 3600)
    assert e.hm.proposals[pid]["state"] == "proposed" and set(e.ops()) == {"check"}
    assert e.fetched == [] and e.a.ledger == []                        # nor does it draft that CVE a second time
    e.hm.reject(pid, by="alice")
    e.step(60)
    assert e.fetched == [] and e.hm.proposals[pid]["state"] == "rejected"


def test_nothing_is_applied_where_nothing_was_watched(tmp_path):
    e = HEnv(tmp_path, procs=[])
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(30 * 3600)
    assert e.hm.proposals[pid]["state"] == "observing"                 # no process has the method: still waiting
    e.procs.append(dict(JVM, started=e.now[0]))
    e.step(60)
    e.step(3600)
    assert e.hm.proposals[pid]["state"] == "observing"                 # the time without a process does not count
    assert e.hm.observation(pid)["seconds"] == 3600
    e.step(23 * 3600)
    assert e.hm.proposals[pid]["state"] == "approved" and "watched for 24h" in e.a.ledger[-1]["reason"]
    e.step(60)
    assert e.ops()[-2:] == ["observe", "apply"]


def test_a_program_started_later_is_watched_before_it_gets_the_patch(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)
    e.step(60)
    assert e.ops()[-1] == "apply"
    worker = dict(JVM, pid=101, start="9", started=e.now[0])           # a second instance starts
    e.procs.append(worker)
    e.step(60)
    rows = {r["pid"]: r["state"] for r in e.hm.status()["processes"]}
    assert rows == {100: "applied", 101: "observing"}
    e.step(1800)
    assert {r["pid"]: r["state"] for r in e.hm.status()["processes"]}[101] == "observing"
    e.step(1800)
    assert {r["pid"]: r["state"] for r in e.hm.status()["processes"]} == {100: "applied", 101: "applied"}
    assert e.hm.proposals[pid]["state"] == "approved"


class PerPid(CountingJvm):
    """Counters per process."""
    def __init__(self):
        super().__init__()
        self.per = {}

    def __call__(self, info, spec, timeout):
        self.count = self.per.get(info["pid"], 0)
        return super().__call__(info, spec, timeout)


def test_a_later_program_that_uses_the_method_takes_the_patch_out_everywhere(tmp_path):
    e = HEnv(tmp_path, jvm=PerPid())
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)
    e.step(60)
    assert e.hm.status()["processes"][0]["state"] == "applied"
    e.procs.append(dict(JVM, pid=101, start="9", started=e.now[0], cmdline="java -jar shop.jar --reports"))
    e.step(60)
    e.jvm.per[101] = 2                                                 # the reports job does call it
    e.step(60)
    prop = e.hm.proposals[pid]
    assert prop["state"] == "proposed" and "pid 101" in prop["held_because"] and prop["guard_tripped"]
    assert "taken out again" in [p["title"] for t, p in e.alerts if t == "alert"][-1]
    e.step(60)
    specs = [(p, s.split("|")[0]) for p, s in e.jvm.calls]
    assert (100, "remove") in specs and (101, "remove") in specs       # out of the one that had it, counter out of the other
    assert all(r["state"] == "found" for r in e.hm.status()["processes"])
    assert ("hotpatch_apply", "rolled back") in e.kinds() and len(e.runtime["autonomy_reverts"]) == 1
    e.step(48 * 3600)
    assert e.hm.proposals[pid]["state"] == "proposed" and [op for _p, op in specs].count("apply") == 1


def test_a_trip_in_one_process_does_not_patch_the_others_in_the_same_pass(tmp_path):
    e = HEnv(tmp_path, jvm=PerPid(), procs=[])
    e.procs += [dict(JVM, pid=100, started=e.now[0] - 86400), dict(JVM, pid=101, start="2", started=e.now[0] - 86400)]
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)                                                  # both watched for a day, no calls: approved
    assert e.hm.proposals[pid]["state"] == "approved"
    e.jvm.per[100] = 1                                                 # then, right before the swap, one of them calls it
    e.step(60)
    assert "apply" not in e.ops() and e.hm.proposals[pid]["state"] == "proposed"


def test_a_process_that_cannot_be_watched_never_gets_the_patch(tmp_path):
    class Partly(CountingJvm):
        def __call__(self, info, spec, timeout):
            self.skipped = 1 if info["pid"] == 101 else 0              # one copy of the class cannot reach the counter
            return super().__call__(info, spec, timeout)
    e = HEnv(tmp_path, jvm=Partly(), procs=[])
    e.procs += [dict(JVM, pid=100, started=e.now[0] - 86400), dict(JVM, pid=101, start="2", started=e.now[0] - 86400)]
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)
    assert e.hm.proposals[pid]["state"] == "approved" and "not watchable" in e.a.ledger[-1]["reason"]
    e.step(60)
    e.step(48 * 3600)
    assert {r["pid"]: r["state"] for r in e.hm.status()["processes"]} == {100: "applied", 101: "observing"}

    f = HEnv(tmp_path / "b")                                           # nowhere watchable: nothing is applied at all
    f.jvm.observe_error = "cannot observe: com.shop.Template cannot reach the counter from its class loader or module"
    pid = f.draft()
    f.step()
    f.step(60)
    f.step(25 * 3600)
    assert f.hm.proposals[pid]["state"] == "proposed" and "could not be watched" in \
        f.hm.proposals[pid]["held_because"] and "apply" not in f.ops()

    g = HEnv(tmp_path / "c")
    g.jvm.skipped = 1
    pid = g.draft()
    g.step()
    g.step(60)
    g.step(25 * 3600)
    assert g.hm.proposals[pid]["state"] == "proposed" and "could not be watched" in \
        g.hm.proposals[pid]["held_because"] and "apply" not in g.ops()


def test_a_class_that_loads_later_starts_the_clock_again(tmp_path):
    class Lazy(CountingJvm):
        copies = 0

        def __call__(self, info, spec, timeout):
            out = super().__call__(info, spec, timeout)
            for r in out["results"]:
                if r["state"] == "observing":
                    r["classes"] = self.copies
            return out
    e = HEnv(tmp_path, jvm=Lazy())
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(25 * 3600)
    assert e.hm.proposals[pid]["state"] == "observing"                 # not loaded anywhere: nothing learned yet
    e.jvm.copies = 1
    e.step(60)                                                         # it loads: the counter goes in now
    e.step(24 * 3600)
    assert e.hm.proposals[pid]["state"] == "approved"
    e.jvm.copies = 2                                                   # a second copy (a redeployed web app)
    e.step(60)
    e.step(1800)
    assert "apply" not in e.ops()                                      # its counter is new: this process waits again
    e.step(1800)
    assert e.ops()[-2:] == ["observe", "apply"]


def test_a_patched_program_that_dies_rolls_the_patch_back_and_stops_more(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)
    e.step(60)
    assert e.ops()[-1] == "apply"
    other = dict(JVM, pid=101, start="5", started=e.now[0] - 86400, cmdline="java -jar shop.jar --b")
    e.procs.append(other)
    e.step(60)
    e.step(3600)
    e.step(60)
    assert {r["pid"]: r["state"] for r in e.hm.status()["processes"]} == {100: "applied", 101: "applied"}
    e.procs.remove(other)                                              # up for a day, gone 1 minute after the patch
    e.step(60)
    prop = e.hm.proposals[pid]
    assert prop["state"] == "rejected" and prop["rejected_by"] == "autonomy-rollback"
    assert (100, "remove") in [(p, s.split("|")[0]) for p, s in e.jvm.calls]
    assert e.runtime["autonomy_hotpatch_blocked"]["patch"] == pid and "rolled back" in e.alerts_of()[-1]["title"]
    assert ("hotpatch_apply", "rolled back") in e.kinds() and len(e.runtime["autonomy_reverts"]) == 1
    second = json.loads(json.dumps(DRAFT))
    second["id"] = second["fields"]["id"] = "ai-cve-2026-2"
    second["by"] = "autonomy"
    e.hm.proposals["ai-cve-2026-2"] = second
    e.step(60)
    e.step(30 * 3600)
    assert e.hm.proposals["ai-cve-2026-2"]["state"] == "proposed"      # no more hot patches on its own ...
    e.a.resume("alice")
    e.step(60)
    assert e.hm.proposals["ai-cve-2026-2"]["state"] == "observing"     # ... until an admin has looked


def test_a_program_that_ends_much_later_or_was_young_is_not_blamed(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)
    e.step(60)
    e.step(2 * 3600)
    e.procs.clear()                                                    # two hours with the patch: a normal restart
    e.step(60)
    assert e.hm.proposals[pid]["state"] == "approved" and not e.runtime.get("autonomy_hotpatch_blocked")


def test_undo_takes_a_hot_patch_out_at_once(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)
    e.step(60)
    entry = e.a.ledger[-1]
    assert entry["kind"] == "hotpatch_apply"
    e.a.undo(entry["id"], by="alice")
    assert e.ops()[-1] == "remove" and e.hm.proposals[pid]["state"] == "rejected"
    e.step(60)
    assert e.hm.status()["processes"] == [] and len(e.runtime["autonomy_reverts"]) == 1   # counted once, not twice


def test_rejecting_by_hand_counts_as_a_revert(tmp_path):
    e = HEnv(tmp_path)
    pid = e.draft()
    e.step()
    e.step(60)
    e.hm.reject(pid, by="alice")
    e.step(60)
    assert e.kinds() == [("hotpatch_observe", "reverted")] and len(e.runtime["autonomy_reverts"]) == 1
    assert e.ops()[-1] == "remove"


GOOD_REPLY = json.dumps({"patchable": True, "cve": "CVE-2026-990001", "runtime": "jvm",
                         "java_class": "com.acme.templates.ExprResolver", "method": "resolve",
                         "descriptor": "(Ljava/lang/String;)Ljava/lang/String;", "action": "throw",
                         "rationale": "resolve() evaluates attacker-controlled expressions",
                         "breaks": "templates that use expressions", "confidence": 0.85})


def test_it_drafts_for_known_exploited_cves_a_few_a_day_each_once(tmp_path):
    cves = [{"cve": f"CVE-2026-99000{i}", "package": "acme-templates"} for i in range(1, 6)]
    cves += [{"cve": "CVE-2026-1/../../x", "package": "evil"}, {"cve": None, "package": "odd"}]
    e = HEnv(tmp_path, cves=cves)
    e.llm_reply = GOOD_REPLY
    e.a.tick()
    assert e.fetched == [f"https://api.osv.dev/v1/vulns/CVE-2026-99000{i}" for i in (1, 2, 3)]   # 3 a day, ids only
    assert [k for k, _ in e.kinds()].count("hotpatch_draft") >= 1
    drafted = [p for p in e.hm.proposals.values() if p.get("by") == "autonomy"]
    assert drafted and drafted[0]["fields"]["java_class"] == "com.acme.templates.ExprResolver"
    e.a.tick()
    assert len(e.fetched) == 3                                         # not again today
    e.now[0] += 86400 + 1
    e.llm_reply = json.dumps({"no_patch": "memory corruption in native code"})
    e.a.tick()
    assert len(e.fetched) == 5                                         # the other two; "no patch fits" is remembered
    e.now[0] += 86400 + 1
    e.a.tick()
    assert len(e.fetched) == 5
    e.cfg.draft_hotpatches = False
    e.cves.append({"cve": "CVE-2026-990009", "package": "x"})
    e.a.tick()
    assert len(e.fetched) == 5


def test_draft_to_applied_end_to_end(tmp_path):
    e = HEnv(tmp_path, cves=[{"cve": "CVE-2026-990001", "package": "acme-templates"}])
    e.llm_reply = GOOD_REPLY
    e.step()                                                           # drafted and, in the same tick, watched
    (pid, prop), = e.hm.proposals.items()
    assert prop["state"] == "observing" and [k for k, _ in e.kinds()] == ["hotpatch_draft", "hotpatch_observe"]
    e.step(60)
    e.step(24 * 3600)
    e.step(60)
    assert e.ops()[-1] == "apply" and e.hm.status()["processes"][0]["state"] == "applied"
    assert [k for k, s in e.kinds() if s == "active"] == ["hotpatch_apply"]


# ---------------------------------------------------------------- through the daemon and the CLI
def test_observe_command_and_what_the_cli_shows(tmp_path):
    from port_authority.cli_protect import render_hotpatch, render_proposal, render_proposals

    from .test_hotpatch import ADVISORY, GOOD, call
    from .test_hotpatch import daemon as daemon_fixture
    gen = daemon_fixture.__wrapped__(tmp_path)
    d = next(gen)
    try:
        d.hotpatch.finder = lambda: [JVM]
        d.hotpatch.jvm = jvm = CountingJvm()
        d.hotpatch.llm = lambda s, u: json.dumps(GOOD)
        p = call(d, 1000, "hotpatch.draft", text=ADVISORY)["result"]
        assert not call(d, 1001, "hotpatch.observe", id=p["id"])["ok"]             # admin only
        assert call(d, 1000, "hotpatch.observe", id="nope")["error"].startswith("not found")
        assert call(d, 1000, "hotpatch.observe", id=p["id"])["result"]["observe_by"] == "alice"
        jvm.count = 6
        call(d, 1000, "hotpatch.run")
        st = call(d, 1001, "hotpatch.status")["result"]
        out = render_proposals(st)
        assert "[observing]" in out and "6 call(s) seen" in out and "pid 100: observing (6 calls)" in out
        assert "1 being watched" in render_hotpatch(st)
        d.hotpatch.hold(p["id"], "the running program called this method 6 times")
        shown = render_proposal(d.hotpatch.proposals[p["id"]])
        assert "held:   the running program called this method 6 times" in shown
        assert "called it 6 time(s) while it was watched" in shown
        d.hotpatch.approve(p["id"], by="autonomy", force=True, guard=3600)
        assert "each process is watched for 60 minutes first" in render_proposal(d.hotpatch.proposals[p["id"]])
        assert d.autonomy.hotpatch is d.hotpatch and d.autonomy.advisories() == []
    finally:
        next(gen, None)


def test_known_exploited_cves_come_from_the_cve_scan(tmp_path):
    from .test_hotpatch import daemon as daemon_fixture
    gen = daemon_fixture.__wrapped__(tmp_path)
    d = next(gen)
    try:
        d.cve.report = {"vulnerable": [
            {"package": "log4j", "version": "2.14", "kev": [{"cve": "CVE-2021-44228", "name": "Log4Shell"}]},
            {"package": "zlib", "version": "1.2", "kev": []}]}
        assert d.autonomy.advisories() == [{"cve": "CVE-2021-44228", "package": "log4j", "name": "Log4Shell"}]
    finally:
        next(gen, None)


def test_one_unusable_stored_draft_does_not_stop_the_others(tmp_path):
    cfg = HotpatchConfig(enabled=True, patches=[{"id": "log4shell", "preset": "log4shell"}])
    jvm = CountingJvm()
    m = hp.HotpatchManager(lambda: cfg, finder=lambda: [JVM], jvm=jvm, state_dir=str(tmp_path))
    bad = json.loads(json.dumps(DRAFT))
    bad["fields"]["java_class"] = "not a class"
    m.proposals[bad["id"]] = bad
    m.run_once()
    assert m.proposals[bad["id"]]["state"] == "rejected" and "not usable" in m.proposals[bad["id"]]["held_because"]
    assert [r["patch"] for r in m.status()["processes"]] == ["log4shell"]


def test_a_configured_patch_switched_back_to_check_is_taken_out():
    from .test_hotpatch import manager
    m, cfg, alerts, jvm, _ = manager([{"id": "log4shell", "preset": "log4shell"}])
    m.run_once()
    assert m.status()["processes"][0]["state"] == "applied"
    cfg.patches[0].mode = "check"                                      # the admin edits config.toml and reloads
    m.run_once()
    ops = [line.split("|")[0] for _pid, spec in jvm.calls for line in spec.splitlines()]
    assert "remove" in ops and ops[-1] == "check" and m.status()["processes"][0]["state"] == "found"


def test_a_request_a_shield_or_crs_rule_flagged_is_not_ordinary_traffic(tmp_path):
    e = Env(tmp_path)
    p = add_llm_patch(e)
    see(e, reasons=["shield CVE-2021-44228 log4shell (95)"])
    see(e, reasons=["crs 932100 Remote Command Execution (critical)"])
    see(e, reasons=["model p=0.41"])                                   # the model's own low opinion is not a finding
    assert e.pm.patches[p["id"]]["clean_hits"] == 1


def test_after_a_restart_of_port_authority_an_applied_patch_is_recognised_and_can_still_be_taken_out(tmp_path):
    class Remembering(CountingJvm):
        """Like the real agent: a patch that is in the JVM stays there, whoever asks."""
        applied = False

        def __call__(self, info, spec, timeout):
            out = super().__call__(info, spec, timeout)
            op = spec.split("|")[0]
            if op == "apply":
                self.applied = True
            elif op == "remove":
                self.applied = False
            elif op == "observe" and self.applied:
                out["results"][0].update(state="applied", detail="already applied")
            return out
    e = HEnv(tmp_path, jvm=Remembering())
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(24 * 3600)
    e.step(60)
    assert e.hm.status()["processes"][0]["state"] == "applied"
    e.hm = hp.HotpatchManager(lambda: e.hcfg, finder=lambda: list(e.procs), jvm=e.jvm, clock=lambda: e.now[0],
                              state_dir=str(tmp_path))                  # port.authority restarts; the JVM does not
    e.a.hotpatch = e.hm
    assert e.hm.proposals[pid]["state"] == "approved" and e.hm.proposals[pid]["guard"] == 3600
    assert e.hm.proposals[pid]["watch_until"] > e.now[0]               # the watch survives the restart too
    e.step(60)
    assert e.hm.status()["processes"][0]["state"] == "applied" and e.ops().count("apply") == 1
    e.hm.hold(pid, "an admin wants to look")
    e.step(60)
    assert e.ops()[-2:] == ["remove", "check"] and not e.jvm.applied


def test_one_failing_step_does_not_stop_the_rest_of_the_tick(tmp_path):
    e = Env(tmp_path, level="autonomous", mode="monitor")
    e.ready = {"verdict": "ready", "why": "7 quiet days"}
    e.a._promote_patches = lambda: 1 / 0
    e.a.tick()
    assert e.daemon_mode[0] == "selective"                             # the later step still ran


@pytest.mark.damaged_state
def test_a_damaged_proposals_file_is_set_aside(tmp_path):
    (tmp_path / "hotpatch_proposals.json").write_text(json.dumps({"x": {"id": "y", "state": "proposed", "fields": {}}}))
    m = hp.HotpatchManager(lambda: HotpatchConfig(enabled=True), finder=lambda: [], state_dir=str(tmp_path))
    assert m.proposals == {} and m.status()["proposals"] == []


def test_a_draft_for_a_method_that_does_not_exist_is_never_applied_and_is_retired(tmp_path):
    """Seen with a real small model: Log4Shell drafted as org.apache.log4j.core.JndiLookup (no such class), with
    confidence 0.9. Nothing has that class, so there is nothing to watch and nothing to patch."""
    class Absent(CountingJvm):
        def __call__(self, info, spec, timeout):
            out = super().__call__(info, spec, timeout)
            for r in out["results"]:
                if r["state"] == "observing":
                    r.update(classes=0, detail="calls=0 skipped=0 org.apache.log4j.core.JndiLookup is not loaded")
                elif r["state"] == "found":
                    r.update(state="not loaded", classes=0)
            return out
    e = HEnv(tmp_path, jvm=Absent())
    pid = e.draft()
    e.step()
    e.step(60)
    e.step(2 * 86400)
    assert e.hm.proposals[pid]["state"] == "observing" and "apply" not in e.ops()
    e.step(86400)
    prop = e.hm.proposals[pid]
    assert prop["state"] == "proposed" and "fits nothing on this host" in prop["held_because"]
    e.step(10 * 86400)
    assert "apply" not in e.ops() and e.kinds() == [("hotpatch_observe", "done")]
