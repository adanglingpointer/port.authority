"""API schema enforcement (OpenAPI 3) and API discovery.

**Enforcement.** Requests seen by the proxy hook are matched against the loaded OpenAPI documents:
an unknown path, a method the path doesn't allow, a missing required parameter, a parameter or JSON
body that violates its schema (type, enum, pattern, min/max, length, required properties,
``additionalProperties: false``) each add a score. The score feeds the normal decision, so in monitor
mode nothing is blocked and in enforce mode a violation at or above the block threshold is refused.

**Discovery.** Without a spec (or alongside one), the endpoints actually used are learned: path
segments that look like IDs (numbers, UUIDs, hashes) become ``{id}``, and methods, query and body
parameter names and status codes are counted. ``port-authority api discovered`` lists them,
``--openapi`` writes an OpenAPI skeleton, and ``--shadow`` lists endpoints in use that no spec
documents.

Supported subset of JSON Schema: type (incl. arrays of types and ``nullable``), enum, const, pattern,
minLength/maxLength, minimum/maximum/exclusive*, minItems/maxItems, items, properties, required,
additionalProperties, allOf/anyOf/oneOf (as "any must pass"), format (``uuid``, ``email``,
``date``, ``date-time``, ``ipv4``, ``ipv6``, ``uri``), and local ``$ref`` (``#/components/...``).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlparse
from .fsutil import atomic_write, load_state, need, need_all

_ID_SEG = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|"
                     r"[0-9A-Za-z_-]{22,}|\d{4}-\d{2}-\d{2})$", re.I)
_FORMATS = {
    "uuid": re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I),
    "email": re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$"),
    "date": re.compile(r"^\d{4}-\d{2}-\d{2}$"),
    "date-time": re.compile(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})$"),
    "uri": re.compile(r"^[a-z][a-z0-9+.-]*:[^\s]*$", re.I),
}
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def load_spec(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            raise ValueError(f"{path}: YAML specs need PyYAML (pip install pyyaml) - or convert to JSON") from None
        doc = yaml.safe_load(text)
    else:
        doc = json.loads(text)
    if not isinstance(doc, dict) or not str(doc.get("openapi", "")).startswith("3"):
        raise ValueError(f"{path}: not an OpenAPI 3 document")
    return doc


class Operation:
    def __init__(self, path: str, method: str, op: dict, path_params: List[dict], root: dict) -> None:
        self.path, self.method, self.root = path, method.upper(), root
        params = {(p.get("in"), p.get("name")): p for p in (self._deref(x) for x in path_params)}
        params.update({(p.get("in"), p.get("name")): p for p in (self._deref(x) for x in op.get("parameters", []))})
        self.params = list(params.values())
        body = self._deref(op.get("requestBody") or {})
        content = body.get("content") or {}
        self.body_required = bool(body.get("required"))
        self.body_types = list(content)
        js = next((v for k, v in content.items() if "json" in k), None)
        self.body_schema = self._deref((js or {}).get("schema")) if js else None

    def _deref(self, obj):
        seen = 0
        while isinstance(obj, dict) and "$ref" in obj and seen < 20:
            ref = obj["$ref"]
            if not ref.startswith("#/"):
                return {}
            cur: Any = self.root
            for part in ref[2:].split("/"):
                cur = cur.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(cur, dict) else {}
            obj = cur
            seen += 1
        return obj or {}


class Endpoint:
    def __init__(self, template: str, base: str) -> None:
        self.template = template
        full = (base.rstrip("/") + template) if base else template
        names = re.findall(r"\{([^}/]+)\}", full)
        rx = re.escape(full)
        for n in names:
            rx = rx.replace(re.escape("{" + n + "}"), "([^/]+)", 1)
        self.names = names
        self.regex = re.compile("^" + rx + "/?$")
        self.literal_len = len(re.sub(r"\{[^}]+\}", "", full))
        self.ops: Dict[str, Operation] = {}


class ApiSpec:
    def __init__(self, doc: dict, source: str = "") -> None:
        self.doc, self.source = doc, source
        self.title = (doc.get("info") or {}).get("title", source)
        bases = []
        for s in doc.get("servers") or [{"url": "/"}]:
            p = urlparse(str(s.get("url", "/"))).path.rstrip("/")
            bases.append(p)
        self.bases = sorted(set(bases) or {""})
        self.endpoints: List[Endpoint] = []
        for base in self.bases:
            for template, item in (doc.get("paths") or {}).items():
                if not isinstance(item, dict):
                    continue
                ep = Endpoint(template, base)
                for m in METHODS:
                    if isinstance(item.get(m), dict):
                        ep.ops[m.upper()] = Operation(template, m, item[m], item.get("parameters", []), doc)
                self.endpoints.append(ep)
        # literal paths before templated ones ("/users/me" before "/users/{id}")
        self.endpoints.sort(key=lambda e: (-e.literal_len, len(e.names)))

    def covers(self, path: str) -> bool:
        """Is ``path`` under one of the spec's server base paths (i.e. an API request at all)?"""
        return any(not b or path == b or path.startswith(b + "/") for b in self.bases)

    def match(self, path: str) -> Optional[Tuple[Endpoint, Dict[str, str]]]:
        for ep in self.endpoints:
            m = ep.regex.match(path)
            if m:
                return ep, dict(zip(ep.names, m.groups()))
        return None


# ----------------------------------------------------------------------------- schema validation
def _type_ok(value, t: str) -> bool:
    return {"string": isinstance(value, str), "integer": isinstance(value, int) and not isinstance(value, bool),
            "number": isinstance(value, (int, float)) and not isinstance(value, bool), "boolean": isinstance(value, bool),
            "array": isinstance(value, list), "object": isinstance(value, dict), "null": value is None}.get(t, True)


def validate(value, schema: dict, op: Operation, where: str, errors: List[str], depth: int = 0) -> None:
    if depth > 20 or len(errors) > 10 or not isinstance(schema, dict):
        return
    schema = op._deref(schema)
    if value is None and schema.get("nullable"):
        return
    for combo in ("allOf",):
        for sub in schema.get(combo) or []:
            validate(value, sub, op, where, errors, depth + 1)
    for combo in ("anyOf", "oneOf"):
        subs = schema.get(combo)
        if subs:
            trial: List[List[str]] = []
            for sub in subs:
                e: List[str] = []
                validate(value, sub, op, where, e, depth + 1)
                trial.append(e)
                if not e:
                    break
            if all(trial):
                errors.append(f"{where}: matches none of the allowed {combo} schemas")
    t = schema.get("type")
    types = t if isinstance(t, list) else [t] if t else []
    if types and not any(_type_ok(value, x) for x in types):
        errors.append(f"{where}: expected {'/'.join(types)}, got {type(value).__name__}")
        return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: {str(value)[:40]!r} is not one of the allowed values")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{where}: must equal {schema['const']!r}")
    if isinstance(value, str):
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{where}: longer than {schema['maxLength']} characters ({len(value)})")
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{where}: shorter than {schema['minLength']} characters")
        if "pattern" in schema:
            try:
                if not re.search(schema["pattern"], value):
                    errors.append(f"{where}: does not match the required pattern")
            except re.error:
                pass
        fmt = schema.get("format")
        if fmt in _FORMATS and not _FORMATS[fmt].match(value):
            errors.append(f"{where}: not a valid {fmt}")
        elif fmt in ("ipv4", "ipv6"):
            try:
                ip = ipaddress.ip_address(value)
                if ip.version != int(fmt[-1]):
                    raise ValueError
            except ValueError:
                errors.append(f"{where}: not a valid {fmt} address")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        for key, bad in (("minimum", lambda v, b: v < b), ("maximum", lambda v, b: v > b),
                         ("exclusiveMinimum", lambda v, b: v <= b), ("exclusiveMaximum", lambda v, b: v >= b)):
            b = schema.get(key)
            if isinstance(b, (int, float)) and not isinstance(b, bool) and bad(value, b):
                errors.append(f"{where}: {value} violates {key} {b}")
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{where}: more than {schema['maxItems']} items")
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{where}: fewer than {schema['minItems']} items")
        if isinstance(schema.get("items"), dict):
            for i, v in enumerate(value[:200]):
                validate(v, schema["items"], op, f"{where}[{i}]", errors, depth + 1)
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for r in schema.get("required") or []:
            if r not in value:
                errors.append(f"{where}: missing required property {r!r}")
        addl = schema.get("additionalProperties", True)
        for k, v in list(value.items())[:500]:
            if k in props:
                validate(v, props[k], op, f"{where}.{k}", errors, depth + 1)
            elif addl is False:
                errors.append(f"{where}: unexpected property {k!r}")
            elif isinstance(addl, dict):
                validate(v, addl, op, f"{where}.{k}", errors, depth + 1)


def _coerce(raw: str, schema: dict):
    t = schema.get("type")
    try:
        if t == "integer":
            return int(raw)
        if t == "number":
            return float(raw)
        if t == "boolean":
            return {"true": True, "false": False}[raw.lower()]
        if t == "array":
            return raw.split(",")
    except (ValueError, KeyError):
        return raw  # leave it as a string so the type check reports it
    return raw


# ----------------------------------------------------------------------------- guard
def template_of(path: str) -> str:
    segs = [("{id}" if _ID_SEG.match(s) else s) for s in path.split("/")]
    return "/".join(segs) or "/"


class ApiGuard:
    def __init__(self, cfg_getter: Callable, state_dir: Optional[str] = None, clock: Callable[[], float] = time.time):
        self._cfg = cfg_getter
        self.state_dir = state_dir
        self.clock = clock
        self.specs: List[ApiSpec] = []
        self.errors: List[str] = []
        self.discovered: Dict[str, dict] = {}
        self._lock = threading.Lock()
        self._sig: Optional[tuple] = None
        self.stats = {"checked": 0, "violations": 0}
        self._load_discovered()
        self.reload()

    @property
    def cfg(self):
        return self._cfg()

    def reload(self) -> dict:
        specs, errors = [], []
        for p in self.cfg.specs:
            try:
                specs.append(ApiSpec(load_spec(p), p))
            except (OSError, ValueError) as exc:
                errors.append(f"{p}: {exc}")
        self.specs, self.errors = specs, errors
        self._sig = tuple((p, os.path.getmtime(p) if os.path.exists(p) else 0) for p in self.cfg.specs)
        return {"specs": [s.title for s in specs], "errors": errors,
                "endpoints": sum(len(s.endpoints) for s in specs)}

    def _maybe_reload(self) -> None:
        sig = tuple((p, os.path.getmtime(p) if os.path.exists(p) else 0) for p in self.cfg.specs)
        if sig != self._sig:
            self.reload()

    def is_api(self, path: str) -> bool:
        return self.cfg.enabled and any(spec.covers(path) for spec in self.specs)

    def find(self, path: str) -> Optional[Tuple[ApiSpec, Endpoint, Dict[str, str]]]:
        for spec in self.specs:
            m = spec.match(path)
            if m:
                return spec, m[0], m[1]
        return None

    def check(self, method: str, uri: str, headers: Dict[str, str], body: bytes) -> Tuple[int, List[str]]:
        cfg = self.cfg
        if not cfg.enabled:
            return 0, []
        parsed = urlparse(uri)
        path = unquote(parsed.path) or "/"
        query = parse_qsl(parsed.query, keep_blank_values=True)
        method = method.upper()
        ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        if cfg.discovery:
            self.learn(method, path, query, ctype, body)
        self._maybe_reload()
        if not self.specs:
            return 0, []
        if not any(spec.covers(path) for spec in self.specs):
            return 0, []  # not under any API's base path: a website page, not an API call
        self.stats["checked"] += 1
        hit = self.find(path)
        if hit is None:
            self.stats["violations"] += 1
            return cfg.unknown_path_score, [f"API: {method} {path[:80]} is not in the OpenAPI spec"]
        spec, ep, path_params = hit
        op = ep.ops.get(method)
        if op is None:
            if method in ("HEAD", "OPTIONS") and ("GET" in ep.ops or method == "OPTIONS"):
                return 0, []
            self.stats["violations"] += 1
            return cfg.method_score, [f"API: {method} not allowed on {ep.template} (allowed: {', '.join(sorted(ep.ops))})"]
        errors: List[str] = []
        qd: Dict[str, List[str]] = {}
        for k, v in query:
            qd.setdefault(k, []).append(v)
        hdrs = {k.lower(): v for k, v in headers.items()}
        cookies = dict(p.strip().split("=", 1) for p in hdrs.get("cookie", "").split(";") if "=" in p)
        for p in op.params:
            loc, name = p.get("in"), p.get("name", "")
            sch = op._deref(p.get("schema") or {})
            raw = {"path": lambda n: path_params.get(n), "query": lambda n: (qd.get(n) or [None])[0],  # type: ignore[list-item]
                   "header": lambda n: hdrs.get(n.lower()), "cookie": lambda n: cookies.get(n)}.get(loc, lambda n: None)(name)
            if raw is None:
                if p.get("required") or loc == "path":
                    errors.append(f"missing required {loc} parameter {name!r}")
                continue
            if sch.get("type") == "array" and loc == "query" and len(qd.get(name, [])) > 1:
                value = qd[name]
            else:
                value = _coerce(raw, sch)
            validate(value, sch, op, f"{loc} {name}", errors)
        if op.body_schema is not None and body:
            if ctype and "json" not in ctype.lower() and op.body_types and not any(
                    t.split(";")[0] in ctype for t in op.body_types):
                errors.append(f"content type {ctype.split(';')[0]} not accepted (expects {', '.join(op.body_types)})")
            else:
                try:
                    doc = json.loads(body.decode("utf-8", "replace"))
                    validate(doc, op.body_schema, op, "body", errors)
                except ValueError:
                    errors.append("body is not valid JSON")
        elif op.body_required and not body:
            errors.append("request body required")
        if not errors:
            return 0, []
        self.stats["violations"] += 1
        return cfg.schema_score, [f"API schema violation on {method} {ep.template}: " + "; ".join(errors[:3])]

    # ------------------------------------------------------------------ discovery
    def _disc_path(self) -> Optional[str]:
        return os.path.join(self.state_dir, "api_discovered.json") if self.state_dir else None

    def _load_discovered(self) -> None:
        p = self._disc_path()
        def parse(data: dict) -> dict:
            for ent in need_all(data, dict, "endpoint").values():
                need(ent.get("count", 0), int, "count")
                need(ent.get("query", {}), dict, "query")
                need(ent.get("body", {}), dict, "body")
            return data
        self.discovered = load_state(p, "discovered API endpoints", parse) or {}

    def save(self) -> None:
        p = self._disc_path()
        if not p:
            return
        with self._lock:
            data = json.dumps(self.discovered)
        atomic_write(p, data, what="discovered API endpoints")

    def learn(self, method: str, path: str, query: List[Tuple[str, str]], ctype: str, body: bytes,
              status: Optional[int] = None) -> None:
        if not path.startswith("/") or len(path) > 512 or any(c in path for c in "<>\"'\\"):
            return
        key = f"{method} {template_of(path)}"
        with self._lock:
            ent = self.discovered.get(key)
            if ent is None:
                if len(self.discovered) >= self.cfg.max_endpoints:
                    return
                ent = self.discovered[key] = {"count": 0, "first": self.clock(), "query": {}, "body": {},
                                              "status": {}, "types": {}}
            ent["count"] += 1
            ent["last"] = self.clock()
            for k, _ in query[:30]:
                if len(ent["query"]) < 50 and re.fullmatch(r"[\w.\[\]-]{1,64}", k):
                    ent["query"][k] = ent["query"].get(k, 0) + 1
            if body and "json" in ctype.lower():
                try:
                    doc = json.loads(body[:65536])
                    if isinstance(doc, dict):
                        for k, v in list(doc.items())[:50]:
                            if len(ent["body"]) < 50 and re.fullmatch(r"[\w.-]{1,64}", str(k)):
                                ent["body"][k] = type(v).__name__
                except ValueError:
                    pass
            if ctype:
                t = ctype.split(";")[0].strip().lower()[:60]
                ent["types"][t] = ent["types"].get(t, 0) + 1
            if status is not None:
                ent["status"][str(status)] = ent["status"].get(str(status), 0) + 1

    def discovered_list(self, shadow_only: bool = False, min_count: int = 1) -> List[dict]:
        out = []
        with self._lock:
            items = list(self.discovered.items())
        for key, ent in sorted(items, key=lambda kv: -kv[1]["count"]):
            if ent["count"] < min_count:
                continue
            method, tmpl = key.split(" ", 1)
            documented = None
            if self.specs:
                hit = self.find(tmpl.replace("{id}", "1"))
                documented = bool(hit and method in hit[1].ops)
            if shadow_only and documented is not False:
                continue
            out.append({"method": method, "path": tmpl, "count": ent["count"], "documented": documented,
                        "query_params": sorted(ent["query"]), "body_fields": ent["body"],
                        "content_types": sorted(ent["types"]), "status": ent["status"],
                        "first_seen": ent.get("first"), "last_seen": ent.get("last")})
        return out

    def openapi(self, min_count: int = 2, title: str = "Discovered API") -> dict:
        jtype = {"str": "string", "int": "integer", "float": "number", "bool": "boolean", "list": "array",
                 "dict": "object", "NoneType": "string"}
        paths: Dict[str, dict] = {}
        for e in self.discovered_list(min_count=min_count):
            parts, k = [], 0
            for seg in e["path"].split("/"):
                if seg == "{id}":
                    k += 1
                    seg = "{id}" if k == 1 else f"{{id{k}}}"
                parts.append(seg)
            tmpl = "/".join(parts)
            item = paths.setdefault(tmpl, {})
            params = [{"name": p.strip("{}"), "in": "path", "required": True, "schema": {"type": "string"}}
                      for p in re.findall(r"\{[^}]+\}", tmpl)]
            params += [{"name": q, "in": "query", "schema": {"type": "string"}} for q in e["query_params"]]
            op: Dict[str, Any] = {"summary": f"seen {e['count']} times", "responses": {
                s: {"description": "observed"} for s in sorted(e["status"])} or {"default": {"description": "observed"}}}
            if params:
                op["parameters"] = params
            if e["body_fields"]:
                op["requestBody"] = {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {k: {"type": jtype.get(v, "string")} for k, v in e["body_fields"].items()}}}}}
            item[e["method"].lower()] = op
        return {"openapi": "3.0.3", "info": {"title": title, "version": "discovered",
                                             "description": "Generated by port.authority API discovery. Review before "
                                                            "enforcing: only observed traffic is described."},
                "paths": paths}

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "specs": [s.title for s in self.specs], "errors": self.errors,
                "endpoints": sum(len(s.endpoints) for s in self.specs), "discovered": len(self.discovered),
                **self.stats}
