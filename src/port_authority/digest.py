"""Daily security digest: what happened, in plain English.

Statistics come from the event store. If LLM review is configured, the LLM turns them into a
short briefing (aggregates only, plus source addresses only when ``llm.send_source_ip = true``);
otherwise a template-based summary is produced. Digests are saved to
``/var/lib/port-authority/digests/YYYY-MM-DD.md`` and delivered through the alert channels.
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime
from typing import Callable, Optional

from .llm.prompting import fenced_prompt

log = logging.getLogger(__name__)

DIGEST_SYSTEM = """You write the daily security briefing for a Linux server protected by port.authority.
You get JSON statistics for the reporting window. Write a short plain-English briefing (at most
180 words) for a busy system administrator: the overall picture first, then anything that needs
a human decision (successful logins after failures, outbound alerts, rising trends, false
positives). Do not invent facts beyond the data. No preamble, no markdown headings."""


# Reasons that only colour an event; the first other reason says what the event was.
_WEAK = ("model p=", "user-agent claims", "fingerprint ", "source address", "known scanner", "country ", "asn ",
         "port ", "target ", "shared proxy", "repeat offender", "via ")


def _headline(reasons) -> str:
    for r in reasons or ():
        if isinstance(r, str) and not r.lower().startswith(_WEAK):
            return r[:110]
    return (reasons[0] if reasons else "")[:110]


def _rule_ids(reasons) -> set:
    return {r.split()[1] for r in reasons or () if isinstance(r, str) and r.startswith("rule ") and len(r.split()) > 1}


def highlights(store, since: float, block: int = 90, near: int = 75, history_days: int = 7) -> dict:
    """What an administrator reads first: who was banned and why, what came close, and attack types (rules) seen
    for the first time compared with the days before."""
    try:
        recent = store.list_events(limit=1000, min_score=near, since=since)
        before = store.list_events(limit=1000, min_score=50, since=since - history_days * 86400, until=since)
    except Exception as exc:  # the digest must still go out
        log.warning("digest highlights unavailable: %s", exc)
        return {}
    bans, near_misses = [], []
    for e in reversed(recent):  # oldest first
        entry = {"src_ip": e["src_ip"], "score": e["score"], "what": _headline(e["reasons"]),
                 "when": datetime.fromtimestamp(e["ts"]).strftime("%H:%M")}
        if e["score"] >= block and ("ban" in e["action"] or e["action"].startswith("dropped")):
            bans.append(entry)
        elif e["score"] < block:
            near_misses.append(entry)
    seen_before = set().union(*(_rule_ids(e["reasons"]) for e in before)) if before else set()
    first_seen: dict = {}
    for e in recent:
        for rid in _rule_ids(e["reasons"]) - seen_before:
            first_seen.setdefault(rid, _headline([r for r in e["reasons"] if r.startswith(f"rule {rid} ")]))
    return {"bans": bans[-20:], "near_misses": near_misses[-10:],
            "new_attack_types": [{"rule": k, "what": v} for k, v in sorted(first_seen.items())] if before else []}


def collect(store, lists, hours: int, extras: Optional[dict] = None, block: int = 90) -> dict:
    since = time.time() - hours * 3600
    agg = store.aggregates(since)
    bans = lists.bans()
    return {
        **highlights(store, since, block=block),
        "window_hours": hours,
        "events": agg["total"],
        "by_sensor": agg["by_sensor"],
        "by_action": agg["by_action"],
        "llm_verdicts": agg["llm"],
        "admin_labels": agg["labels"],
        "top_rules": agg["top_rules"][:5],
        "top_sources": agg["top_sources"][:5],
        "active_bans": len(bans),
        "repeat_offenders": sum(1 for b in bans if b.level > 1),
        "deny_entries": len(lists.entries("deny")),
        **(extras or {}),
    }


def render_text(stats: dict) -> str:
    s = stats
    sensors = ", ".join(f"{k} {v}" for k, v in sorted(s["by_sensor"].items(), key=lambda kv: -kv[1])) or "none"
    blocked = sum(v for k, v in s["by_action"].items() if k.startswith("dropped") or "banned" in k)
    lines = [
        f"Last {s['window_hours']}h: {s['events']} security events ({sensors}); {blocked} blocked or banned.",
        f"Active bans: {s['active_bans']} ({s['repeat_offenders']} repeat offenders); permanent deny entries: "
        f"{s['deny_entries']}.",
    ]
    if s["top_rules"]:
        lines.append("Top detections: " + "; ".join(f"{r['rule']} x{r['n']}" for r in s["top_rules"]) + ".")
    if s["top_sources"]:
        lines.append("Most active sources: " + ", ".join(
            f"{t['src_ip']}{' (' + t['country'].upper() + ')' if t.get('country') else ''} x{t['n']}"
            for t in s["top_sources"]) + ".")
    if s.get("bans"):
        lines.append("Banned:")
        lines += [f"  {b['when']} {b['src_ip']} ({b['score']}): {b['what']}" for b in s["bans"]]
    if s.get("near_misses"):
        lines.append("Came close (reviewed, not banned):")
        lines += [f"  {b['when']} {b['src_ip']} ({b['score']}): {b['what']}" for b in s["near_misses"][-5:]]
    if s.get("new_attack_types"):
        lines.append("First seen this week: " + "; ".join(f"{n['what'] or n['rule']}" for n in s["new_attack_types"]) + ".")
    if s["llm_verdicts"]:
        lines.append("LLM review: " + ", ".join(f"{k} {v}" for k, v in s["llm_verdicts"].items()) + ".")
    attention = []
    if s["by_sensor"].get("outbound"):
        attention.append(f"{s['by_sensor']['outbound']} outbound alerts (possible compromise; check processes)")
    if s.get("auth_success_after_failures"):
        attention.append(f"{s['auth_success_after_failures']} logins succeeded after repeated failures")
    if s["admin_labels"].get("fp"):
        attention.append(f"{s['admin_labels']['fp']} events marked as false positives")
    if attention:
        lines.append("Needs attention: " + "; ".join(attention) + ".")
    return "\n".join(lines)


def build_digest(store, lists, hours: int, *, llm_complete: Optional[Callable[[str, str], str]] = None,
                 include_ips: bool = False, extras: Optional[dict] = None, block: int = 90) -> dict:
    stats = collect(store, lists, hours, extras, block=block)
    text = render_text(stats)
    source = "template"
    if llm_complete is not None:
        data = dict(stats)
        if not include_ips:
            data["top_sources"] = [{k: v for k, v in t.items() if k != "src_ip"} for t in data["top_sources"]]
            for key in ("bans", "near_misses"):
                data[key] = [{k: v for k, v in t.items() if k != "src_ip"} for t in data.get(key, [])]
        try:
            # The statistics quote rule reasons, and some reasons quote what an attacker sent (a user name, a
            # path). Fenced like every other piece of captured text, so that it cannot address the model.
            user, _ = fenced_prompt("Statistics of the period (JSON):", json.dumps(data, default=str))
            text = llm_complete(DIGEST_SYSTEM, user).strip() or text
            source = "llm"
        except Exception as exc:  # fall back to the template, never fail the digest
            log.warning("LLM digest failed, using template: %s", exc)
    return {"stats": stats, "text": text, "source": source,
            "title": f"daily digest: {stats['events']} events, {stats['active_bans']} active bans"}


def save(state_dir: str, digest: dict, when: Optional[datetime] = None) -> str:
    when = when or datetime.now()
    directory = os.path.join(state_dir, "digests")
    os.makedirs(directory, mode=0o750, exist_ok=True)
    path = os.path.join(directory, when.strftime("%Y-%m-%d") + ".md")
    with open(path, "w") as fh:
        fh.write(f"# port.authority digest {when:%Y-%m-%d %H:%M}\n\n{digest['text']}\n\n"
                 f"```json\n{json.dumps(digest['stats'], indent=2, default=str)}\n```\n")
    return path


def due(digest_time: str, last_date: Optional[str], now: Optional[datetime] = None) -> bool:
    now = now or datetime.now()
    hh, mm = (int(x) for x in digest_time.split(":"))
    return now.strftime("%Y-%m-%d") != last_date and (now.hour, now.minute) >= (hh, mm)
