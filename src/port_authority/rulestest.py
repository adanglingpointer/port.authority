"""``port-authority rules test``: run the rules over old web server logs before trusting them.

Reads access logs (combined/common log format, plain or .gz, or one request line per line), runs every request
through the same normalization and rules as the live engine, and reports for each rule how many requests and
addresses it would have hit, which status codes they got and what they looked like. A rule that hits requests the
server answered with 2xx is either catching real attacks that worked or catching real visitors: look at those first.
"""
from __future__ import annotations

import gzip
import os
import re
from collections import Counter, defaultdict
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .engine.normalize import normalize
from .engine.rules import Rule

# '1.2.3.4 - - [date] "GET /x HTTP/1.1" 404 ...' or a bare request line
_LOG = re.compile(r'^(\S+) \S+ \S+ \[[^\]]*\] "([A-Z]{3,10} [^"]{1,4000}?(?: HTTP/[0-9.]+)?)" (\d{3})')
_BARE = re.compile(r"^([A-Z]{3,10} \S{1,4000}(?: HTTP/[0-9.]+)?)\s*$")
MAX_FILES = 10000


class RulesTestError(Exception):
    pass


def log_files(paths: Sequence[str]) -> List[str]:
    out: List[str] = []
    for path in paths:
        if os.path.isfile(path):
            out.append(path)
        elif os.path.isdir(path):
            for root, _, files in os.walk(path):
                for f in sorted(files):
                    if "access" in f or f.endswith((".log", ".log.gz")) or re.search(r"\.log\.\d+(\.gz)?$", f):
                        out.append(os.path.join(root, f))
        else:
            raise RulesTestError(f"{path}: no such file or directory")
    if len(out) > MAX_FILES:
        raise RulesTestError(f"{len(out)} log files: point at fewer (at most {MAX_FILES})")
    return out


def _open(path: str):
    with open(path, "rb") as fh:
        gz = fh.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rt", errors="replace") if gz else open(path, errors="replace")


def requests(files: Iterable[str]) -> Iterator[Tuple[str, str, Optional[int]]]:
    """(source address, request line, status) for each request in the logs."""
    for path in files:
        with _open(path) as fh:
            for line in fh:
                m = _LOG.match(line)
                if m:
                    yield m.group(1), m.group(2), int(m.group(3))
                    continue
                m = _BARE.match(line)
                if m:
                    yield "", m.group(1), None


def run(rules: Sequence[Rule], paths: Sequence[str], top: int = 10) -> dict:
    files = log_files(paths)
    cache: Dict[str, Tuple[str, ...]] = {}
    hits: Dict[str, int] = Counter()
    ips: Dict[str, set] = defaultdict(set)
    statuses: Dict[str, Counter] = defaultdict(Counter)
    examples: Dict[str, Counter] = defaultdict(Counter)
    ok_examples: Dict[str, Counter] = defaultdict(Counter)
    total = matched = 0
    for ip, req, status in requests(files):
        total += 1
        ids = cache.get(req)
        if ids is None:
            norm = normalize(req)
            ids = tuple(r.id for r in rules if r.pattern.search(norm))
            if len(cache) < 500000:
                cache[req] = ids
        if not ids:
            continue
        matched += 1
        for rid in ids:
            hits[rid] += 1
            if ip:
                ips[rid].add(ip)
            statuses[rid][status or 0] += 1
            examples[rid][req[:160]] += 1
            if status and 200 <= status < 300:
                ok_examples[rid][req[:160]] += 1
    by_id = {r.id: r for r in rules}
    report = []
    for rid in sorted(hits, key=lambda k: -hits[k]):
        r = by_id[rid]
        ok = sum(c for s, c in statuses[rid].items() if 200 <= s < 300)
        report.append({
            "id": rid, "name": r.name, "score": r.score, "hits": hits[rid], "addresses": len(ips[rid]),
            "statuses": {str(s or "-"): c for s, c in statuses[rid].most_common()}, "ok_hits": ok,
            "examples": examples[rid].most_common(top), "ok_examples": ok_examples[rid].most_common(top),
        })
    return {"files": len(files), "requests": total, "matched": matched,
            "silent_rules": sorted(r.id for r in rules if r.id not in hits), "rules": report}


def render(result: dict, verbose: bool = False) -> str:
    out = [f"{result['requests']} requests in {result['files']} files; {result['matched']} hit at least one rule"]
    for r in result["rules"]:
        sts = ", ".join(f"{s} {c}" for s, c in list(r["statuses"].items())[:6])
        flag = f"  !! {r['ok_hits']} answered 2xx" if r["ok_hits"] else ""
        out.append(f"\n{r['id']} {r['name']} (score {r['score']}): {r['hits']} hits from "
                   f"{r['addresses']} addresses [{sts}]{flag}")
        for req, c in r["ok_examples"] or ():
            out.append(f"   2xx {c:6d}  {req}")
        if verbose or not r["ok_examples"]:
            for req, c in r["examples"]:
                out.append(f"       {c:6d}  {req}")
    if verbose and result["silent_rules"]:
        out.append("\nno hits: " + ", ".join(result["silent_rules"]))
    return "\n".join(out)
