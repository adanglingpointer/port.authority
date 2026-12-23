"""LLM cost guard: no attacker can turn your LLM API key into a big bill.

Every LLM call made by port.authority (event review, rule synthesis, active learning, the
daily digest, ``ask`` / ``investigate``, ``llm test``) goes through :class:`LLMGateway`, which
asks :class:`LLMBudget` for permission *before* sending anything:

1. **Kill switch.** ``port-authority llm pause`` stops all LLM traffic until ``resume``.
2. **Circuit breaker.** After ``breaker_errors`` consecutive provider errors, calls stop for
   ``breaker_cooldown``, so a broken key or outage can't cause a retry storm.
3. **Rate limits.** ``max_requests_per_minute`` and ``daily_request_budget`` overall, and
   ``per_source_hourly_requests`` per attacking address, so one noisy source can't drain the budget.
4. **Token budgets.** ``daily_token_budget`` and ``monthly_token_budget`` (input + output). A call
   is only allowed if its *worst case* (estimated input + ``max_output_tokens``) still fits.
5. **Cost cap.** Optional ``monthly_cost_limit`` in USD, using the per-million-token prices you
   configure (prices change, so none are built in).
6. **Interactive reserve.** Background work (reviews, rule synthesis, active learning, digest)
   may only use ``1 - interactive_reserve`` of each budget, so an admin can still ask questions
   while an attack is in progress.

Usage is counted from the provider's own usage report when it gives one (otherwise from the
estimate), persisted to ``/var/lib/port-authority/llm_usage.json`` (a restart doesn't reset
anything), exposed via ``port-authority llm usage`` and Prometheus, and alerts are raised at
``budget_alert_percent`` thresholds.
"""
from __future__ import annotations

import logging
import math
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, Optional
from ..fsutil import atomic_write_json, load_state, need, need_all

log = logging.getLogger(__name__)

BACKGROUND_PURPOSES = {"review", "patch", "active_learning", "digest", "campaign"}
INTERACTIVE_PURPOSES = {"ask", "investigate", "test"}
CHARS_PER_TOKEN = 3.0  # deliberately pessimistic: overestimating keeps us under the cap


class BudgetExceeded(RuntimeError):
    """Raised when a call is refused. ``reason`` is a short machine-friendly code."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def estimate_tokens(text: str) -> int:
    return int(math.ceil(len(text) / CHARS_PER_TOKEN))


@dataclass
class Reservation:
    purpose: str
    input_tokens: int
    output_tokens: int
    src_ip: Optional[str] = None
    started: float = field(default_factory=time.time)


def _empty() -> dict:
    return {"input_tokens": 0, "output_tokens": 0, "requests": 0, "refused": 0, "errors": 0, "cost_usd": 0.0}


class LLMBudget:
    def __init__(self, cfg_getter: Callable[[], Any], state_path: Optional[str] = None, bus=None,
                 clock: Callable[[], float] = time.time) -> None:
        self.cfg_getter = cfg_getter  # returns the current LLMConfig (reload-safe)
        self.state_path = state_path
        self.bus = bus
        self.clock = clock
        self._lock = threading.Lock()
        self._minute: Deque[float] = deque()
        self._per_source: Dict[str, Deque[float]] = defaultdict(deque)
        self.group: Callable[[str], str] = lambda ip: ip  # what counts as one source (ListManager.source_key)
        self._reserved_tokens = 0
        self._consecutive_errors = 0
        self._breaker_until = 0.0
        self.state: Dict[str, Any] = {"day": self._day(), "month": self._month(), "today": _empty(), "this_month": _empty(),
                      "by_purpose": {}, "paused": False, "alerted": {"day": [], "month": []}}
        self._load()

    # ------------------------------------------------------------------ periods
    def _day(self) -> str:
        return time.strftime("%Y-%m-%d", time.localtime(self.clock()))

    def _month(self) -> str:
        return time.strftime("%Y-%m", time.localtime(self.clock()))

    def _roll(self) -> None:
        day, month = self._day(), self._month()
        if self.state["day"] != day:
            self.state.update(day=day, today=_empty(), by_purpose={})
            self.state["alerted"]["day"] = []
        if self.state["month"] != month:
            self.state.update(month=month, this_month=_empty())
            self.state["alerted"]["month"] = []

    # ------------------------------------------------------------------ persistence
    def _load(self) -> None:
        def parse(data: dict) -> dict:
            out: dict = {}
            for key in ("day", "month"):
                if key in data:
                    out[key] = need(data[key], str, key)
            if "paused" in data:
                out["paused"] = need(data["paused"], bool, "paused")
            for key in ("today", "this_month"):
                usage = need(data.get(key, {}), dict, key)
                need_all({k: v for k, v in usage.items() if k in _empty()}, (int, float), key)
                out[key] = {**_empty(), **usage}
            out["by_purpose"] = need_all(need(data.get("by_purpose", {}), dict, "by_purpose"), dict, "by_purpose")
            alerted = need(data.get("alerted", {}), dict, "alerted")
            out["alerted"] = {"day": need(alerted.get("day", []), list, "day"),
                              "month": need(alerted.get("month", []), list, "month")}
            return out
        # Losing this file resets the spend counters to zero, so it keeps a backup (a daily or monthly cap
        # would otherwise start again after one bad shutdown).
        data = load_state(self.state_path, "LLM usage", parse, backup=True)
        if data:
            self.state.update(data)
        self._roll()

    def _save(self) -> None:
        if not self.state_path:
            return
        try:
            atomic_write_json(self.state_path, self.state, backup=True, what="LLM usage")
        except OSError as exc:
            log.warning("could not save LLM usage: %s", exc)

    # ------------------------------------------------------------------ limits
    def _cost(self, input_tokens: int, output_tokens: int) -> float:
        cfg = self.cfg_getter()
        return (input_tokens * cfg.price_per_million_input + output_tokens * cfg.price_per_million_output) / 1e6

    def _refuse(self, reason: str, message: str) -> BudgetExceeded:
        self.state["today"]["refused"] += 1
        return BudgetExceeded(reason, message)

    def acquire(self, purpose: str, est_input: int, est_output: int, src_ip: Optional[str] = None) -> Reservation:
        cfg = self.cfg_getter()
        now = self.clock()
        with self._lock:
            self._roll()
            if self.state["paused"]:
                raise self._refuse("paused", "LLM calls are paused (port-authority llm resume)")
            if now < self._breaker_until:
                raise self._refuse("circuit_open", f"LLM circuit breaker open for {int(self._breaker_until - now)}s "
                                                   "after repeated provider errors")
            while self._minute and self._minute[0] < now - 60:
                self._minute.popleft()
            if len(self._minute) >= cfg.max_requests_per_minute:
                raise self._refuse("rate_limited", "LLM requests-per-minute limit reached")
            if self.state["today"]["requests"] >= cfg.daily_request_budget:
                raise self._refuse("daily_requests", "daily LLM request budget reached")
            src_ip = self.group(src_ip) if src_ip else src_ip
            if src_ip and purpose in BACKGROUND_PURPOSES:
                dq = self._per_source[src_ip]
                while dq and dq[0] < now - 3600:
                    dq.popleft()
                if len(dq) >= cfg.per_source_hourly_requests:
                    raise self._refuse("per_source", f"per-source limit reached for {src_ip}")
                if len(self._per_source) > 20_000:
                    # sources last reviewed more than an hour ago (their entries are never emptied otherwise)
                    for ip in [ip for ip, d in self._per_source.items() if not d or d[-1] < now - 3600]:
                        del self._per_source[ip]
                    if len(self._per_source) > 20_000:
                        self._per_source.clear()
            worst = est_input + est_output
            share = 1.0 if purpose in INTERACTIVE_PURPOSES else 1.0 - cfg.interactive_reserve
            day_used = self.state["today"]["input_tokens"] + self.state["today"]["output_tokens"] + self._reserved_tokens
            month_used = (self.state["this_month"]["input_tokens"] + self.state["this_month"]["output_tokens"]
                          + self._reserved_tokens)
            if day_used + worst > cfg.daily_token_budget * share:
                raise self._refuse("daily_tokens", f"daily LLM token budget reached ({day_used}/"
                                                   f"{int(cfg.daily_token_budget * share)} for {purpose})")
            if month_used + worst > cfg.monthly_token_budget * share:
                raise self._refuse("monthly_tokens", f"monthly LLM token budget reached ({month_used}/"
                                                     f"{int(cfg.monthly_token_budget * share)} for {purpose})")
            if cfg.monthly_cost_limit:
                worst_cost = self.state["this_month"]["cost_usd"] + self._cost(est_input, est_output)
                if worst_cost > cfg.monthly_cost_limit * share:
                    raise self._refuse("monthly_cost", f"monthly LLM cost limit reached "
                                                       f"(${self.state['this_month']['cost_usd']:.2f} of "
                                                       f"${cfg.monthly_cost_limit:.2f})")
            self._minute.append(now)
            if src_ip and purpose in BACKGROUND_PURPOSES:
                self._per_source[src_ip].append(now)
            self._reserved_tokens += worst
            return Reservation(purpose, est_input, est_output, src_ip)

    def commit(self, res: Reservation, input_tokens: Optional[int], output_tokens: Optional[int], ok: bool = True) -> None:
        cfg = self.cfg_getter()
        used_in = input_tokens if input_tokens is not None else res.input_tokens
        used_out = output_tokens if output_tokens is not None else (res.output_tokens if ok else 0)
        if not ok and input_tokens is None:
            used_in = 0  # failed before the provider counted anything
        alerts = []
        with self._lock:
            self._roll()
            self._reserved_tokens = max(0, self._reserved_tokens - res.input_tokens - res.output_tokens)
            cost = self._cost(used_in, used_out)
            for bucket in (self.state["today"], self.state["this_month"]):
                bucket["input_tokens"] += used_in
                bucket["output_tokens"] += used_out
                bucket["requests"] += 1
                bucket["cost_usd"] = round(bucket["cost_usd"] + cost, 6)
                if not ok:
                    bucket["errors"] += 1
            p = self.state["by_purpose"].setdefault(res.purpose, {"requests": 0, "tokens": 0})
            p["requests"] += 1
            p["tokens"] += used_in + used_out
            if ok:
                self._consecutive_errors = 0
            else:
                self._consecutive_errors += 1
                if self._consecutive_errors >= cfg.breaker_errors:
                    self._breaker_until = self.clock() + cfg.breaker_cooldown
                    self._consecutive_errors = 0
                    alerts.append(("llm circuit breaker opened",
                                   f"{cfg.breaker_errors} consecutive LLM errors; pausing LLM calls for "
                                   f"{cfg.breaker_cooldown // 60} min"))
            alerts += self._threshold_alerts(cfg)
            self._save()
        for title, body in alerts:
            log.warning("%s: %s", title, body)
            if self.bus is not None:
                self.bus.publish("alert", {"kind": "llm_budget", "title": title, "body": body, "score": 0,
                                           "ip": None})

    def _threshold_alerts(self, cfg) -> list:
        out = []
        checks = [("day", (self.state["today"]["input_tokens"] + self.state["today"]["output_tokens"])
                   / cfg.daily_token_budget, "daily token budget"),
                  ("month", (self.state["this_month"]["input_tokens"] + self.state["this_month"]["output_tokens"])
                   / cfg.monthly_token_budget, "monthly token budget")]
        if cfg.monthly_cost_limit:
            checks.append(("month", self.state["this_month"]["cost_usd"] / cfg.monthly_cost_limit, "monthly cost limit"))
        for period, ratio, label in checks:
            for pct in sorted(cfg.budget_alert_percent):
                key = f"{label}:{pct}"
                if ratio * 100 >= pct and key not in self.state["alerted"][period]:
                    self.state["alerted"][period].append(key)
                    out.append((f"LLM {label} at {pct}%",
                                f"used {ratio:.0%} of the {label}. "
                                + ("Background LLM review has stopped until the period resets."
                                   if pct >= 100 else "Check `port-authority llm usage`.")))
        return out

    # ------------------------------------------------------------------ control / status
    def pause(self, paused: bool = True) -> None:
        with self._lock:
            self.state["paused"] = paused
            self._save()

    def reset_breaker(self) -> None:
        with self._lock:
            self._breaker_until = 0.0
            self._consecutive_errors = 0

    def status(self) -> dict:
        cfg = self.cfg_getter()
        with self._lock:
            self._roll()
            t, m = self.state["today"], self.state["this_month"]
            day_tokens = t["input_tokens"] + t["output_tokens"]
            month_tokens = m["input_tokens"] + m["output_tokens"]
            return {
                "paused": self.state["paused"],
                "circuit_open_for": max(0, int(self._breaker_until - self.clock())),
                "today": {**t, "tokens": day_tokens, "budget": cfg.daily_token_budget,
                          "percent": round(100 * day_tokens / cfg.daily_token_budget, 1)},
                "month": {**m, "tokens": month_tokens, "budget": cfg.monthly_token_budget,
                          "percent": round(100 * month_tokens / cfg.monthly_token_budget, 1),
                          "cost_limit_usd": cfg.monthly_cost_limit or None,
                          "cost_estimated": bool(cfg.price_per_million_input or cfg.price_per_million_output)},
                "by_purpose_today": self.state["by_purpose"],
                "limits": {"requests_per_minute": cfg.max_requests_per_minute,
                           "requests_per_day": cfg.daily_request_budget,
                           "per_source_hourly": cfg.per_source_hourly_requests,
                           "max_input_tokens": cfg.max_input_tokens, "max_output_tokens": cfg.max_output_tokens,
                           "interactive_reserve": cfg.interactive_reserve},
            }


class LLMGateway:
    """The only way port.authority talks to an LLM."""

    def __init__(self, cfg_getter: Callable[[], Any], provider_factory: Callable[[], Any],
                 budget: LLMBudget) -> None:
        self.cfg_getter = cfg_getter
        self.provider_factory = provider_factory
        self.budget = budget
        self._provider = None
        self._lock = threading.Lock()

    def reset_provider(self) -> None:
        with self._lock:
            self._provider = None

    def _get_provider(self):
        with self._lock:
            if self._provider is None:
                self._provider = self.provider_factory()
            return self._provider

    def complete(self, purpose: str, system: str, user: str, *, max_tokens: Optional[int] = None,
                 src_ip: Optional[str] = None):
        from .providers import LLMError, LLMResult

        cfg = self.cfg_getter()
        max_out = min(max_tokens or cfg.max_output_tokens, cfg.max_output_tokens if purpose != "digest" else 1024)
        marker = "\n[... truncated by port.authority cost guard]"
        budget_chars = int(cfg.max_input_tokens * CHARS_PER_TOKEN) - len(system)
        if len(user) > budget_chars:
            user = user[: max(0, budget_chars - len(marker))] + marker
        provider = self._get_provider()
        res = self.budget.acquire(purpose, estimate_tokens(system + user), max_out, src_ip)
        try:
            if hasattr(provider, "complete_usage"):
                result: LLMResult = provider.complete_usage(system, user, max_out)
            else:  # minimal providers (plugins, tests) only implement complete(); usage is then estimated
                result = LLMResult(provider.complete(system, user, max_out))
        except LLMError:
            self.budget.commit(res, None, None, ok=False)
            raise
        except Exception:
            self.budget.commit(res, None, None, ok=False)
            raise
        self.budget.commit(res, result.input_tokens, result.output_tokens, ok=True)
        return result
