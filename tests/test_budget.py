"""LLM cost guard: token/cost budgets, per-source limits, breaker, persistence, alerts."""
import json

import pytest

from port_authority.bus import EventBus
from port_authority.config import ConfigError, LLMConfig
from port_authority.llm.budget import BudgetExceeded, LLMBudget, LLMGateway, estimate_tokens
from port_authority.llm.providers import LLMError, LLMResult, build_provider


class Clock:
    def __init__(self, t=1_765_340_000.0):  # some fixed day
        self.t = t

    def __call__(self):
        return self.t


def make(tmp_path=None, clock=None, **llm):
    cfg = LLMConfig(enabled=True, **llm)
    bus = EventBus()
    alerts = []
    bus.subscribe("alert", lambda t, p: alerts.append(p))
    path = str(tmp_path / "usage.json") if tmp_path else None
    budget = LLMBudget(lambda: cfg, path, bus, clock=clock or Clock())
    return budget, cfg, alerts


class Provider:
    name, model = "fake", "fake-1"

    def __init__(self, in_tok=1000, out_tok=100, fail=False):
        self.in_tok, self.out_tok, self.fail, self.calls = in_tok, out_tok, fail, 0

    def complete_usage(self, system, user, max_tokens):
        self.calls += 1
        if self.fail:
            raise LLMError("HTTP 500")
        return LLMResult("{}", self.in_tok, self.out_tok)


def test_daily_token_cap_uses_worst_case(tmp_path):
    budget, cfg, _ = make(daily_token_budget=10_000, monthly_token_budget=100_000, interactive_reserve=0.0)
    r = budget.acquire("review", 5_000, 400)
    budget.commit(r, 5_000, 400)
    with pytest.raises(BudgetExceeded) as exc:
        budget.acquire("review", 4_500, 400)  # 5400 + 4900 > 10000 even though actual might be lower
    assert exc.value.reason == "daily_tokens"
    budget.acquire("review", 4_000, 400)  # 5400 + 4400 fits


def test_interactive_reserve_keeps_admin_queries_working():
    budget, cfg, _ = make(daily_token_budget=10_000, monthly_token_budget=100_000, interactive_reserve=0.2)
    r = budget.acquire("review", 7_000, 400)
    budget.commit(r, 7_000, 400)
    with pytest.raises(BudgetExceeded):
        budget.acquire("review", 500, 400)  # background is capped at 80% = 8000
    budget.acquire("ask", 1_000, 400)  # interactive may use the reserved 20%


def test_actual_usage_overrides_estimate_and_failed_calls():
    budget, cfg, _ = make()
    r = budget.acquire("review", 2_000, 400)
    budget.commit(r, 1_234, 56)
    r2 = budget.acquire("review", 2_000, 400)
    budget.commit(r2, None, None, ok=False)  # failed before the provider counted anything
    st = budget.status()["today"]
    assert (st["input_tokens"], st["output_tokens"], st["requests"], st["errors"]) == (1234, 56, 2, 1)


def test_one_source_cannot_drain_the_budget():
    budget, cfg, _ = make(per_source_hourly_requests=3, max_requests_per_minute=1000)
    for _ in range(3):
        budget.commit(budget.acquire("review", 100, 100, src_ip="203.0.113.66"), 100, 100)
    with pytest.raises(BudgetExceeded) as exc:
        budget.acquire("review", 100, 100, src_ip="203.0.113.66")
    assert exc.value.reason == "per_source"
    budget.acquire("review", 100, 100, src_ip="203.0.113.67")  # other sources unaffected
    budget.acquire("ask", 100, 100, src_ip="203.0.113.66")  # admins can still investigate it


def test_rate_limit_and_daily_requests():
    clock = Clock()
    budget, cfg, _ = make(clock=clock, max_requests_per_minute=2, daily_request_budget=3)
    for _ in range(2):
        budget.commit(budget.acquire("review", 10, 10), 10, 10)
    with pytest.raises(BudgetExceeded, match="per-minute"):
        budget.acquire("review", 10, 10)
    clock.t += 61
    budget.commit(budget.acquire("review", 10, 10), 10, 10)
    with pytest.raises(BudgetExceeded) as exc:
        budget.acquire("review", 10, 10)
    assert exc.value.reason == "daily_requests"


def test_circuit_breaker():
    clock = Clock()
    budget, cfg, alerts = make(clock=clock, breaker_errors=3, breaker_cooldown="10m")
    for _ in range(3):
        budget.commit(budget.acquire("review", 10, 10), None, None, ok=False)
    with pytest.raises(BudgetExceeded) as exc:
        budget.acquire("review", 10, 10)
    assert exc.value.reason == "circuit_open" and any("circuit breaker" in a["title"] for a in alerts)
    clock.t += 601
    budget.acquire("review", 10, 10)


def test_monthly_cost_limit():
    budget, cfg, _ = make(monthly_cost_limit=1.0, price_per_million_input=3.0, price_per_million_output=15.0,
                          daily_token_budget=10_000_000, monthly_token_budget=100_000_000, interactive_reserve=0.0,
                          max_requests_per_minute=10_000, daily_request_budget=10_000)
    # each call: 100k in ($0.30) + 10k out ($0.15) = $0.45
    for _ in range(2):
        budget.commit(budget.acquire("ask", 100_000, 10_000), 100_000, 10_000)
    assert budget.status()["month"]["cost_usd"] == pytest.approx(0.9)
    with pytest.raises(BudgetExceeded) as exc:
        budget.acquire("ask", 100_000, 10_000)
    assert exc.value.reason == "monthly_cost"


def test_cost_limit_requires_prices():
    with pytest.raises(ConfigError, match="price_per_million"):
        LLMConfig(monthly_cost_limit=50)


def test_persistence_and_period_rollover(tmp_path):
    clock = Clock()
    budget, cfg, _ = make(tmp_path, clock=clock)
    budget.commit(budget.acquire("review", 1000, 100), 1000, 100)
    budget.pause(True)
    again, _, _ = make(tmp_path, clock=clock)  # daemon restart
    st = again.status()
    assert st["today"]["tokens"] == 1100 and st["paused"] is True
    with pytest.raises(BudgetExceeded, match="paused"):
        again.acquire("review", 10, 10)
    again.pause(False)
    clock.t += 86400  # next day: daily resets, monthly doesn't (unless the month changed)
    st = again.status()
    assert st["today"]["tokens"] == 0
    assert st["month"]["tokens"] in (1100, 0)


def test_threshold_alerts_fire_once():
    budget, cfg, alerts = make(daily_token_budget=10_000, monthly_token_budget=1_000_000, interactive_reserve=0.0)
    budget.commit(budget.acquire("review", 4_000, 1_000), 4_000, 1_000)  # 50%
    budget.commit(budget.acquire("review", 100, 10), 100, 10)
    budget.commit(budget.acquire("review", 3_000, 100), 3_000, 100)  # 82%
    titles = [a["title"] for a in alerts if a["kind"] == "llm_budget"]
    assert titles == ["LLM daily token budget at 50%", "LLM daily token budget at 80%"]


def test_gateway_truncates_and_counts():
    budget, cfg, _ = make(max_input_tokens=300)
    prov = Provider(in_tok=280, out_tok=20)
    seen = {}

    def factory():
        return prov

    gw = LLMGateway(lambda: cfg, factory, budget)
    orig = prov.complete_usage

    def spy(system, user, max_tokens):
        seen["user"], seen["max"] = user, max_tokens
        return orig(system, user, max_tokens)
    prov.complete_usage = spy
    res = gw.complete("review", "sys", "x" * 10_000, src_ip="203.0.113.1")
    assert res.input_tokens == 280 and "truncated by port.authority cost guard" in seen["user"]
    assert len(seen["user"]) <= 900 and seen["max"] == cfg.max_output_tokens
    assert budget.status()["today"]["tokens"] == 300


def test_gateway_errors_feed_breaker():
    budget, cfg, _ = make(breaker_errors=2)
    gw = LLMGateway(lambda: cfg, lambda: Provider(fail=True), budget)
    for _ in range(2):
        with pytest.raises(LLMError):
            gw.complete("review", "s", "u")
    with pytest.raises(BudgetExceeded):
        gw.complete("review", "s", "u")


@pytest.mark.parametrize("provider,response,expected", [
    ("anthropic", {"content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 11, "output_tokens": 7}},
     (11, 7)),
    ("openai", {"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": 12, "completion_tokens": 8}},
     (12, 8)),
    ("gemini", {"candidates": [{"content": {"parts": [{"text": "ok"}]}}],
                "usageMetadata": {"promptTokenCount": 13, "candidatesTokenCount": 9, "thoughtsTokenCount": 100}},
     (13, 109)),
    ("ollama", {"message": {"content": "ok"}, "prompt_eval_count": 14, "eval_count": 10}, (14, 10)),
    ("openai", {"choices": [{"message": {"content": "ok"}}]}, (None, None)),
])
def test_provider_usage_parsing(provider, response, expected):
    cfg = LLMConfig(provider=provider, model="m")
    p = build_provider(cfg, "k" * 20, transport=lambda u, h, b, t: response)
    r = p.complete_usage("s", "u", 100)
    assert r.text == "ok" and (r.input_tokens, r.output_tokens) == expected


def test_estimate_is_pessimistic():
    assert estimate_tokens("a" * 300) == 100
    assert json.dumps({"x": 1})  # keep json import used
