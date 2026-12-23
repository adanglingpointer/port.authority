"""OWASP Core Rule Set (ModSecurity SecRule) import.

Translates the request-side CRS rules (``REQUEST-9xx-*.conf``) and evaluates them against each
request's arguments, headers, cookies, path and body, including chained rules, paranoia levels and
CRS-style anomaly scoring (critical 5, error 4, warning 3, notice 2 points; ``anomaly_threshold``
points block, as in CRS's default inbound threshold of 5).

Supported: variables ``ARGS ARGS_NAMES ARGS_GET ARGS_POST REQUEST_COOKIES(_NAMES) REQUEST_HEADERS(_NAMES)
REQUEST_FILENAME REQUEST_BASENAME REQUEST_URI(_RAW) REQUEST_LINE REQUEST_METHOD REQUEST_PROTOCOL
QUERY_STRING REQUEST_BODY XML:/* MATCHED_VAR(S)`` with ``:name``, ``:/regex/`` selectors, ``!`` exclusions
and ``&`` counts; operators ``@rx @pm @pmFromFile @streq @contains @containsWord @beginsWith @endsWith
@within @eq @gt @ge @lt @le @validateByteRange @unconditionalMatch`` (and ``!`` negation); the common
transformations (``lowercase urlDecode(Uni) htmlEntityDecode compress/removeWhitespace removeNulls
removeComments(Char) replaceComments normalizePath cmdLine trim length``).

Skipped (and counted): rules that depend on ModSecurity's own variables (``TX`` beyond the paranoia
gate, ``MULTIPART_*``, ``REQBODY_*``), libinjection (``@detectSQLi``/``@detectXSS``: port.authority's
own SQLi/XSS signatures cover that ground), response-side rules, and PCRE syntax Python cannot compile.
"""
from __future__ import annotations

import html
import io
import json
import logging
import os
import re
import tarfile
import threading
import time
import warnings
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, unquote, unquote_plus, urlparse
from .fsutil import STATE_ERRORS, atomic_write_json, need, set_aside
from .fsutil import unlink_quietly as _unlink_quietly

log = logging.getLogger(__name__)

MAX_UNPACKED_FILE = 20 * 1024 * 1024   # one rule or data file of an imported archive
MAX_UNPACKED = 200 * 1024 * 1024       # everything an imported archive may unpack to

# Protocol-shape rules that judge details a reconstructed request (from logs or a proxy hook) cannot
# preserve faithfully: missing Host, POST without Content-Length, request-line formatting, empty Host.
DEFAULT_DISABLED = (920100, 920180, 920280, 920290)
SEVERITY = {"CRITICAL": (90, 5), "ERROR": (75, 4), "WARNING": (60, 3), "NOTICE": (45, 2)}
_SUPPORTED_VARS = {"ARGS", "ARGS_NAMES", "ARGS_GET", "ARGS_GET_NAMES", "ARGS_POST", "ARGS_POST_NAMES",
                   "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES",
                   "REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_LINE",
                   "REQUEST_METHOD", "REQUEST_PROTOCOL", "QUERY_STRING", "REQUEST_BODY", "XML", "MATCHED_VAR",
                   "MATCHED_VARS", "MATCHED_VARS_NAMES", "FILES", "FILES_NAMES", "ARGS_COMBINED_SIZE"}
_SUPPORTED_OPS = {"rx", "pm", "pmFromFile", "pmf", "streq", "contains", "containsWord", "beginsWith", "endsWith",
                  "within", "eq", "gt", "ge", "lt", "le", "validateByteRange", "unconditionalMatch"}


class Unsupported(ValueError):
    pass


# --------------------------------------------------------------------------- parsing
def logical_lines(text: str) -> Iterable[str]:
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if buf:
            line = line.lstrip()
        if line.endswith("\\"):
            buf += line[:-1]
            continue
        buf += line
        if buf.strip() and not buf.lstrip().startswith("#"):
            yield buf.strip()
        buf = ""


def split_tokens(line: str) -> List[str]:
    """Split a directive into whitespace-separated tokens honouring double quotes and escapes."""
    out, cur, in_q, i = [], [], False, 0
    while i < len(line):
        c = line[i]
        if c == "\\" and in_q and i + 1 < len(line) and line[i + 1] == '"':
            cur.append('"')
            i += 2
            continue
        if c == '"':
            in_q = not in_q
        elif c.isspace() and not in_q:
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(c)
        i += 1
    if cur:
        out.append("".join(cur))
    return out


def split_actions(s: str) -> List[Tuple[str, str]]:
    out: List[str] = []
    cur: List[str] = []
    in_q = False
    for c in s:
        if c == "'":
            in_q = not in_q
            continue
        if c == "," and not in_q:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(c)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    res: List[Tuple[str, str]] = []
    for a in out:
        k, _, v = a.partition(":")
        res.append((k.strip(), v.strip()))
    return res


@dataclass
class Cond:
    variables: List[Tuple[str, Optional[str], bool, bool]]  # (name, selector, excluded, count)
    op: str
    arg: str
    negated: bool
    transforms: List[str]
    compiled: Any = None


@dataclass
class CrsRule:
    id: int
    msg: str
    severity: str
    paranoia: int
    conds: List[Cond] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return SEVERITY.get(self.severity, (60, 3))[0]

    @property
    def points(self) -> int:
        return SEVERITY.get(self.severity, (60, 3))[1]

    def to_dict(self) -> dict:
        return {"id": self.id, "msg": self.msg, "severity": self.severity, "paranoia": self.paranoia,
                "tags": self.tags, "conds": [[c.variables, c.op, c.arg, c.negated, c.transforms] for c in self.conds]}

    @classmethod
    def from_dict(cls, d: dict, data_files: Dict[str, List[str]]) -> CrsRule:
        r = cls(id=d["id"], msg=d["msg"], severity=d["severity"], paranoia=d["paranoia"], tags=d.get("tags", []))
        for v, op, arg, neg, tr in d["conds"]:
            c = Cond([tuple(x) for x in v], op, arg, neg, tr)
            compile_cond(c, data_files)
            r.conds.append(c)
        return r


def parse_variables(spec: str) -> List[Tuple[str, Optional[str], bool, bool]]:
    out = []
    for part in spec.split("|"):
        excluded = part.startswith("!")
        count = part.startswith("&")
        part = part.lstrip("!&")
        name, _, sel = part.partition(":")
        out.append((name.upper(), sel or None, excluded, count))
    return out


def parse_rule_parts(tokens: List[str]) -> Tuple[List, str, str, bool, Dict[str, list]]:
    if len(tokens) < 3:
        raise Unsupported("short rule")
    variables = parse_variables(tokens[1])
    op_spec = tokens[2]
    negated = op_spec.startswith("!")
    op_spec = op_spec.lstrip("!")
    if not op_spec.startswith("@"):
        op, arg = "rx", op_spec
    else:
        op, _, arg = op_spec[1:].partition(" ")
    actions: Dict[str, list] = {}
    for k, v in split_actions(tokens[3] if len(tokens) > 3 else ""):
        actions.setdefault(k, []).append(v)
    return variables, op, arg, negated, actions


def compile_cond(c: Cond, data_files: Dict[str, List[str]]) -> None:
    if c.op == "rx":
        try:
            with warnings.catch_warnings():
                # Python < 3.11 only warns about flags in mid-pattern (and applies them globally, unlike
                # PCRE); treat that like newer Pythons do: as a regex we cannot evaluate faithfully
                warnings.simplefilter("error", DeprecationWarning)
                c.compiled = re.compile(c.arg, re.S)
        except (re.error, DeprecationWarning) as exc:
            raise Unsupported(f"regex: {exc}") from None
    elif c.op in ("pm", "pmFromFile", "pmf"):
        if c.op == "pm":
            words = c.arg.split()
        else:
            words = []
            for f in c.arg.split():
                if f not in data_files:
                    raise Unsupported(f"data file {f} missing")
                words += data_files[f]
        c.compiled = [w.lower() for w in words if w]
    elif c.op == "validateByteRange":
        allowed: Set[int] = set()
        for part in c.arg.split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = part.split("-", 1)
                allowed.update(range(int(lo), int(hi) + 1))
            elif part:
                allowed.add(int(part))
        c.compiled = allowed
    elif c.op == "within":
        c.compiled = c.arg.split()


def translate(files: Dict[str, str], data_files: Dict[str, List[str]], max_paranoia: int = 1
              ) -> Tuple[List[CrsRule], Counter]:
    skipped: Counter = Counter()
    rules: List[CrsRule] = []
    for name in sorted(files):
        if not name.startswith("REQUEST-") or "901-" in name or "949-" in name or "905-" in name:
            continue
        current: Optional[CrsRule] = None
        bad_chain = ""
        for line in logical_lines(files[name]):
            tokens = split_tokens(line)
            if not tokens or tokens[0] != "SecRule":
                continue
            try:
                variables, op, arg, negated, actions = parse_rule_parts(tokens)
            except Unsupported as exc:
                skipped[str(exc)] += 1
                if current is not None:
                    # A link of a chain that cannot be read. Without it the rule would match on fewer
                    # conditions than its authors wrote, so the whole rule is dropped; and the chain is taken
                    # to end here, or the next, unrelated rule would be swallowed as one more link.
                    skipped[f"chain link: {exc}"] += 1
                    current, bad_chain = None, ""
                continue
            is_head = current is None
            if is_head:
                tags = [t.strip("'") for t in actions.get("tag", [])]
                try:
                    rid = int((actions.get("id") or ["0"])[0] or 0)
                    pl = next((int(t.split("/")[1]) for t in tags if t.startswith("paranoia-level/")), 1)
                except (ValueError, IndexError):  # one malformed rule must not abort the whole import
                    skipped["malformed id or paranoia level"] += 1
                    continue
                msg = (actions.get("msg") or [""])[0]
                sev = (actions.get("severity") or [""])[0].upper()
                current = CrsRule(id=rid, msg=msg, severity=sev, paranoia=pl, tags=tags)
                bad_chain = ""
                if not msg or not sev:
                    bad_chain = "control rule (no msg/severity)"
                elif pl > max_paranoia:
                    bad_chain = "above paranoia level"
            assert current is not None
            transforms = [t for t in actions.get("t", []) if t != "none"]
            if not bad_chain:
                names = {v[0] for v in variables}
                if names - _SUPPORTED_VARS:
                    bad_chain = f"variable {sorted(names - _SUPPORTED_VARS)[0]}"
                elif op not in _SUPPORTED_OPS:
                    bad_chain = f"operator @{op}"
                else:
                    cond = Cond(variables, op, arg, negated, transforms)
                    try:
                        compile_cond(cond, data_files)
                        current.conds.append(cond)
                    except Unsupported as exc:
                        bad_chain = str(exc)
                    except ValueError as exc:  # e.g. a byte range that is not a number: this rule only
                        bad_chain = f"operator argument: {exc}"[:80]
            if "chain" in actions:
                continue
            if bad_chain:
                skipped[bad_chain.split(":")[0] if bad_chain.startswith("regex") else bad_chain] += 1
            else:
                rules.append(current)
            current = None
    return rules, skipped


# --------------------------------------------------------------------------- request model
_CMD_STRIP = re.compile(r"[\\'\"^]")
_WS = re.compile(r"\s+")
_COMMENT = re.compile(r"/\*.*?\*/", re.S)


def transform(value: str, transforms: List[str]) -> str:
    for t in transforms:
        tl = t.lower()
        if tl == "lowercase":
            value = value.lower()
        elif tl in ("urldecode", "urldecodeuni"):
            value = unquote(value, errors="replace")
        elif tl == "htmlentitydecode":
            value = html.unescape(value)
        elif tl == "compresswhitespace":
            value = _WS.sub(" ", value)
        elif tl == "removewhitespace":
            value = _WS.sub("", value)
        elif tl == "removenulls":
            value = value.replace("\x00", "")
        elif tl in ("removecomments", "replacecomments"):
            value = _COMMENT.sub(" " if tl == "replacecomments" else "", value)
        elif tl == "removecommentschar":
            value = value.replace("/*", "").replace("*/", "").replace("--", "").replace("#", "")
        elif tl in ("normalizepath", "normalisepath", "normalizepathwin"):
            value = os.path.normpath(value.replace("\\", "/")) if value else value
        elif tl == "cmdline":
            value = _WS.sub(" ", _CMD_STRIP.sub("", value.lower())).replace(" ,", ",").replace(", ", ",")
        elif tl == "trim":
            value = value.strip()
        elif tl == "length":
            value = str(len(value))
    return value


@dataclass
class Request:
    method: str = ""
    uri: str = ""
    protocol: str = "HTTP/1.1"
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: str = ""

    @classmethod
    def parse(cls, text: str) -> Optional[Request]:
        head, _, body = text.replace("\r\n", "\n").partition("\n\n")
        lines = head.split("\n")
        m = re.match(r"^([A-Za-z]{3,10}) (.+?)(?: (HTTP/[0-9.]+))?\s*$", lines[0]) if lines else None
        if not m:
            return None
        hdrs = []
        for line in lines[1:]:
            k, sep, v = line.partition(":")
            if sep and k and " " not in k:
                hdrs.append((k.strip(), v.strip()))
        return cls(m.group(1).upper(), m.group(2), m.group(3) or "HTTP/1.1", hdrs, body)

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    def collections(self) -> Dict[str, List[Tuple[str, str]]]:
        parsed = urlparse(self.uri)
        get = parse_qsl(parsed.query, keep_blank_values=True)
        post: List[Tuple[str, str]] = []
        ctype = self.header("Content-Type").lower()
        if self.body:
            if "json" in ctype or self.body.lstrip()[:1] in ("{", "["):
                try:
                    post = list(_flatten(json.loads(self.body), "json"))
                except ValueError:
                    post = []
            elif "multipart" not in ctype:
                post = parse_qsl(self.body, keep_blank_values=True)
        cookies = []
        for part in self.header("Cookie").split(";"):
            k, _, v = part.strip().partition("=")
            if k:
                cookies.append((k, unquote_plus(v)))
        path = unquote(parsed.path)
        return {
            "ARGS_GET": get, "ARGS_POST": post, "ARGS": get + post,
            "ARGS_GET_NAMES": [(k, k) for k, _ in get], "ARGS_POST_NAMES": [(k, k) for k, _ in post],
            "ARGS_NAMES": [(k, k) for k, _ in get + post],
            "REQUEST_COOKIES": cookies, "REQUEST_COOKIES_NAMES": [(k, k) for k, _ in cookies],
            "REQUEST_HEADERS": self.headers, "REQUEST_HEADERS_NAMES": [(k, k) for k, _ in self.headers],
            "REQUEST_FILENAME": [("", path)], "REQUEST_BASENAME": [("", path.rsplit("/", 1)[-1])],
            "REQUEST_URI": [("", unquote(self.uri))], "REQUEST_URI_RAW": [("", self.uri)],
            "REQUEST_LINE": [("", f"{self.method} {self.uri} {self.protocol}")],
            "REQUEST_METHOD": [("", self.method)], "REQUEST_PROTOCOL": [("", self.protocol)],
            "QUERY_STRING": [("", parsed.query)], "REQUEST_BODY": [("", self.body)] if self.body else [],
            "XML": [], "FILES": [], "FILES_NAMES": [],
            "ARGS_COMBINED_SIZE": [("", str(sum(len(k) + len(v) for k, v in get + post)))],
        }


def _flatten(obj, prefix: str):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _flatten(v, f"{prefix}.{i}")
    else:
        yield prefix, "" if obj is None else str(obj)


def _select(coll: List[Tuple[str, str]], selector: Optional[str]) -> List[Tuple[str, str]]:
    if selector is None:
        return coll
    if selector.startswith("/") and selector.endswith("/") and len(selector) > 1:
        rx = re.compile(selector[1:-1], re.I)
        return [(k, v) for k, v in coll if rx.search(k)]
    return [(k, v) for k, v in coll if k.lower() == selector.lower()]


def _op_match(c: Cond, value: str) -> bool:
    op = c.op
    if op == "rx":
        return c.compiled.search(value) is not None
    if op in ("pm", "pmFromFile", "pmf"):
        v = value.lower()
        return any(w in v for w in c.compiled)
    if op == "streq":
        return value == c.arg
    if op == "contains":
        return c.arg in value
    if op == "containsWord":
        return re.search(rf"\b{re.escape(c.arg)}\b", value) is not None
    if op == "beginsWith":
        return value.startswith(c.arg)
    if op == "endsWith":
        return value.endswith(c.arg)
    if op == "within":
        return value in c.compiled or bool(value and value in c.arg)
    if op == "unconditionalMatch":
        return True
    if op == "validateByteRange":
        return any(b not in c.compiled for b in value.encode("utf-8", "replace"))
    try:
        a, b = float(value or 0), float(c.arg)
    except ValueError:
        return False
    return {"eq": a == b, "gt": a > b, "ge": a >= b, "lt": a < b, "le": a <= b}[op]


def eval_cond(c: Cond, colls: Dict[str, List[Tuple[str, str]]], matched: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    values: List[Tuple[str, str]] = []
    excluded: Set[Tuple[str, str]] = set()
    for name, sel, exclude, count in c.variables:
        if name in ("MATCHED_VAR", "MATCHED_VARS"):
            coll = matched[-1:] if name == "MATCHED_VAR" else matched
        elif name == "MATCHED_VARS_NAMES":
            coll = [(k, k) for k, _ in matched]
        else:
            coll = colls.get(name, [])
        picked = _select(coll, sel)
        if exclude:
            excluded |= {(name, k) for k, _ in picked}
            continue
        if count:
            values.append((f"&{name}", str(len(picked))))
            continue
        values += [(f"{name}:{k}" if k else name, v) for k, v in picked if (name, k) not in excluded]
    values = [(k, v) for k, v in values if (k.split(":", 1)[0], k.split(":", 1)[1] if ":" in k else "")
              not in excluded]
    hits = []
    for k, v in values:
        tv = transform(v, c.transforms)
        if _op_match(c, tv) != c.negated:
            hits.append((k, tv))
    return hits  # like ModSecurity: no values to test means no match, negated or not


class CrsRuleSet:
    def __init__(self, path: Optional[str] = None, anomaly_threshold: int = 5,
                 suppressed: Optional[Callable[[str, Optional[int]], bool]] = None) -> None:
        self.path = path
        self.anomaly_threshold = anomaly_threshold
        self.suppressed = suppressed
        self.rules: List[CrsRule] = []
        self.meta: dict = {}
        self.disabled: Set[int] = set(DEFAULT_DISABLED)
        self._lock = threading.Lock()
        self.stats: Counter = Counter()
        if path and os.path.exists(path):
            try:
                self.load()
            except STATE_ERRORS as exc:  # start without the imported rules; `import` brings them back
                set_aside(path, "imported CRS rules", exc)

    # ------------------------------------------------------------------ import
    @staticmethod
    def read_source(data: bytes, name: str) -> Tuple[Dict[str, str], Dict[str, List[str]]]:
        files: Dict[str, str] = {}
        datas: Dict[str, List[str]] = {}

        def add(fname: str, content: bytes) -> None:
            base = os.path.basename(fname)
            text = content.decode("utf-8", "replace")
            if base.endswith(".conf"):
                files[base] = text
            elif base.endswith(".data"):
                datas[base] = [x.strip() for x in text.splitlines() if x.strip() and not x.startswith("#")]

        # An archive is read into memory, so what it unpacks to is limited: a few megabytes of archive can
        # claim to hold gigabytes, and the process reading it is the one that guards the network.
        budget = [MAX_UNPACKED]

        def room(fname: str, size: int) -> bool:
            if size > MAX_UNPACKED_FILE:
                raise ValueError(f"{fname} unpacks to {size} bytes: not a rule file (limit {MAX_UNPACKED_FILE})")
            budget[0] -= size
            if budget[0] < 0:
                raise ValueError(f"the archive unpacks to more than {MAX_UNPACKED} bytes: not a rule set")
            return True

        if data[:2] == b"\x1f\x8b" or name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf:
                    if (m.isfile() and "/rules/" in f"/{m.name}" and m.name.endswith((".conf", ".data"))
                            and room(m.name, m.size)):
                        fh = tf.extractfile(m)
                        if fh is not None:
                            add(m.name, fh.read(MAX_UNPACKED_FILE))
        elif data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    n = info.filename
                    if "/rules/" in f"/{n}" and n.endswith((".conf", ".data")) and room(n, info.file_size):
                        with zf.open(info) as member:
                            add(n, member.read(MAX_UNPACKED_FILE))
        else:
            add(name, data)
        return files, datas

    def import_dir(self, directory: str, max_paranoia: int) -> dict:
        files, datas = {}, {}
        for fname in sorted(os.listdir(directory)):
            p = os.path.join(directory, fname)
            if os.path.isfile(p) and fname.endswith((".conf", ".data")):
                with open(p, "rb") as fh:
                    f, d = self.read_source(fh.read(), fname)
                files.update(f)
                datas.update(d)
        return self.replace_from(files, datas, directory, max_paranoia)

    def replace_from(self, files, datas, source: str, max_paranoia: int) -> dict:
        rules, skipped = translate(files, datas, max_paranoia)
        used = {f for r in rules for c in r.conds if c.op in ("pmFromFile", "pmf") for f in c.arg.split()}
        with self._lock:
            self.rules = rules
            self.data_files = {k: v for k, v in datas.items() if k in used}
            self.meta = {"source": source, "imported_at": time.time(), "rules": len(rules),
                         "paranoia_level": max_paranoia, "skipped": dict(skipped.most_common(20))}
        self.save()
        return self.status()

    def save(self) -> None:
        if not self.path:
            return
        with self._lock:  # a snapshot: another command may enable/disable/import while this one saves
            doc = {"meta": dict(self.meta), "disabled": sorted(self.disabled),
                   "data": dict(getattr(self, "data_files", {})), "rules": list(self.rules)}
        doc["rules"] = [r.to_dict() for r in doc["rules"]]
        atomic_write_json(self.path, doc, what="imported CRS rules")

    def load(self) -> None:
        with open(self.path) as fh:  # type: ignore[arg-type]
            data = need(json.load(fh), dict, "rule file")
        files = need(data.get("data", {}), dict, "data")
        meta = need(data.get("meta", {}), dict, "meta")
        disabled = {int(x) for x in need(data.get("disabled", list(DEFAULT_DISABLED)), list, "disabled")}
        rules = []
        for d in need(data.get("rules", []), list, "rules"):
            try:
                rules.append(CrsRule.from_dict(d, files))
            except (Unsupported, KeyError, TypeError, ValueError, AttributeError):
                continue
        with self._lock:
            self.rules = rules
            self.data_files = files
            self.meta = meta
            self.disabled = disabled

    def clear(self) -> None:
        with self._lock:
            self.rules, self.meta = [], {}
        _unlink_quietly(self.path)

    def set_disabled(self, rid: int, disabled: bool = True) -> None:
        with self._lock:
            (self.disabled.add if disabled else self.disabled.discard)(rid)
        self.save()

    # ------------------------------------------------------------------ evaluation
    def match(self, raw: str, dst_port: Optional[int] = None) -> List[Tuple[CrsRule, str]]:
        req = Request.parse(raw) if raw else None
        if req is None or not self.rules:
            return []
        colls = req.collections()
        hits = []
        for rule in self.rules:
            if rule.id in self.disabled:
                continue
            matched: List[Tuple[str, str]] = []
            ok = True
            for c in rule.conds:
                found = eval_cond(c, colls, matched)
                if not found:
                    ok = False
                    break
                matched = found
            if ok:
                if self.suppressed is not None and self.suppressed(f"CRS-{rule.id}", dst_port):
                    continue
                hits.append((rule, matched[0][0] if matched else ""))
        self.stats["matches"] += len(hits)
        return hits

    def score(self, normalized: str, raw: str, dst_port: Optional[int]) -> Tuple[int, List[str]]:
        hits = self.match(raw or normalized, dst_port)
        if not hits:
            return 0, []
        points = sum(r.points for r, _ in hits)
        best = max(r.score for r, _ in hits)
        reasons = [f"rule CRS-{r.id} {r.msg} ({r.score}, in {where[:60] or 'request'})"
                   for r, where in sorted(hits, key=lambda h: -h[0].score)[:3]]
        if points >= self.anomaly_threshold:
            best = max(best, 90)
            reasons.insert(0, f"CRS anomaly score {points} (threshold {self.anomaly_threshold})")
        return best, reasons

    def status(self) -> dict:
        return {**self.meta, "loaded": len(self.rules), "disabled": len(self.disabled),
                "matches": self.stats["matches"]}
