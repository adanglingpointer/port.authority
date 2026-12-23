"""Import Suricata / Emerging Threats rules as port.authority signatures.

This is a *translator*, not a Suricata engine. Rules are converted when they can be evaluated
against what port.authority sees of an inbound request: its text (request line, headers and
the start of the body), both URL-decoded/normalised and raw. Supported:

* ``alert``/``drop``/``reject`` rules with protocol ``http``, ``tcp`` or ``tcp-pkt``/``tcp-stream``,
  flowing towards the protected host (``-> $HOME_NET``/``$HTTP_SERVERS``/``any``), ``to_server``
* ``content`` (text and ``|hex|``, ``!`` negation, ``nocase``), with ``distance``/``within`` turned
  into ordered gaps; ``pcre`` (flags ``i s m x``; Suricata buffer flags are ignored)
* request-side sticky buffers (``http.uri``, ``http.header``, ``http.user_agent``,
  ``http.request_body``, ``http.method``, ``http.cookie``, ``http.host`` …) and their legacy forms

Rules are skipped, and counted by reason, when they need state or anything else this
translator cannot reproduce faithfully: ``flowbits``/``xbits``, ``byte_*``, ``dsize``, ``isdataat``,
``dataset``, Lua, response-side buffers, TLS/DNS/SSH keywords, binary content, outbound rules.

Matching is case-insensitive and ignores ``offset``/``depth``/``bsize``, which makes translated
rules slightly *looser* than in Suricata. That is why imported rules score from their priority
and severity (cap 95) rather than 100, and why ``port-authority rules disable ET-<sid>`` exists.

Speed: each rule is indexed by a 4-character prefix of its longest literal. A request is scanned
once with dict lookups, and only rules whose anchor literal is present run their regexes.
"""
from __future__ import annotations

import io
import json
import logging
import os
import re
import tarfile
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple
from .fsutil import STATE_ERRORS, atomic_write_json, need, set_aside
from .fsutil import unlink_quietly as _unlink_quietly

log = logging.getLogger(__name__)

DEFAULT_CATEGORIES = ["WEB_SERVER", "WEB_SPECIFIC_APPS", "EXPLOIT", "SCAN", "CURRENT_EVENTS", "SHELLCODE",
                      "SQL", "DOS", "WORM", "ATTACK_RESPONSE", "USER_AGENTS"]
HTTP_PORTS = {80, 81, 443, 591, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9443}

_PRIORITY = {
    "attempted-admin": 1, "attempted-user": 1, "shellcode-detect": 1, "successful-admin": 1,
    "successful-user": 1, "trojan-activity": 1, "web-application-attack": 1, "exploit-kit": 1,
    "command-and-control": 1, "targeted-activity": 1, "domain-c2": 1, "credential-theft": 1,
    "attempted-dos": 2, "attempted-recon": 2, "bad-unknown": 2, "denial-of-service": 2, "misc-attack": 2,
    "non-standard-protocol": 2, "rpc-portmap-decode": 2, "successful-dos": 2, "successful-recon-largescale": 2,
    "successful-recon-limited": 2, "suspicious-filename-detect": 2, "suspicious-login": 2,
    "system-call-detect": 2, "unusual-client-port-connection": 2, "web-application-activity": 2,
    "coin-mining": 2, "social-engineering": 2, "policy-violation": 3,
    "icmp-event": 3, "misc-activity": 3, "network-scan": 3, "not-suspicious": 3, "protocol-command-decode": 3,
    "string-detect": 3, "unknown": 3, "tcp-connection": 4,
}
_SCORE_BY_PRIORITY = {1: 85, 2: 70, 3: 50, 4: 40}

# Suricata sticky buffer / legacy content modifier -> our request buffer
BUFFERS = {
    "http.uri": "uri", "http_uri": "uri", "http.uri.raw": "raw_uri", "http.raw_uri": "raw_uri",
    "http_raw_uri": "raw_uri", "http.method": "method", "http_method": "method",
    "http.header": "header", "http_header": "header", "http.request_header": "header",
    "http.header.raw": "header", "http.raw_header": "header", "http_raw_header": "header",
    "http.header_names": "header_names", "http_header_names": "header_names",
    "http.cookie": "cookie", "http_cookie": "cookie", "http.user_agent": "user_agent", "http_user_agent": "user_agent",
    "http.host": "host", "http_host": "host", "http.host.raw": "host", "http.raw_host": "host", "http_raw_host": "host",
    "http.request_body": "body", "http.client_body": "body", "http_client_body": "body",
    "http.request_line": "request_line", "http_request_line": "request_line",
    "http.accept": "accept", "http_accept": "accept", "http.accept_lang": "accept_lang", "http.accept_enc": "accept_enc",
    "http.referer": "referer", "http_referer": "referer", "http.content_type": "content_type",
    "http_content_type": "content_type", "http.content_len": "content_len", "http.protocol": "protocol",
    "http_protocol": "protocol", "http.connection": "connection", "http.start": "start", "http_start": "start",
    "pkt_data": "all",
}
_PCRE_BUFFERS = {"U": "uri", "I": "raw_uri", "H": "header", "D": "header", "P": "body", "Q": "body",
                 "C": "cookie", "K": "cookie", "M": "method", "V": "user_agent", "W": "host", "Z": "host"}
_RESPONSE_BUFFERS = {
    "http.stat_code", "http.stat_msg", "http.response_line", "http.response_body", "http.server",
    "http.location", "http.response_header", "file_data", "file.data", "http_stat_code", "http_stat_msg",
    "http_server_body", "http_response_line",
}
_UNSUPPORTED = {
    "flowbits", "xbits", "byte_test", "byte_jump", "byte_extract", "byte_math", "isdataat", "dsize", "dataset",
    "datarep", "iprep", "lua", "luajit", "base64_decode", "base64_data", "stream_size", "asn1", "ftpbounce",
    "app-layer-event", "urilen", "pcrexform", "transform", "entropy", "flowint", "frame", "decode-event",
    "replace", "tag", "noalert", "to_md5", "to_sha256", "dotprefix", "strip_whitespace", "compress_whitespace",
    "xor", "from_base64", "strip_pseudo_headers", "ip_proto", "ttl", "tos", "ipopts", "fragbits", "fragoffset",
    "id", "flags", "seq", "ack", "window", "itype", "icode", "icmp_id", "icmp_seq", "sameip", "stream_event",
    "filestore", "filemagic", "filename", "fileext", "filesize", "filemd5", "filesha1", "filesha256",
    "luaJIT", "rpc", "ssl_state", "ssl_version", "tcp.mss", "tcp.hdr", "ipv4.hdr", "ipv6.hdr", "udp.hdr",
}
_UNSUPPORTED_PREFIXES = ("tls", "ja3", "ja4", "dns", "ssh", "smb", "krb5", "snmp", "sip", "rfb", "mqtt", "ftp",
                         "smtp", "dcerpc", "dnp3", "modbus", "enip", "ike", "nfs", "tftp", "http2", "quic",
                         "email", "pgsql", "x509", "cert", "ldap")


class Unsupported(ValueError):
    pass


@dataclass
class ImportedRule:
    """A translated rule. Every condition names the request buffer it applies to.

    chains:  [buffer, [piece, ...], [[distance, within|None], ...], startswith, endswith]
    pcres:   [buffer, pattern, flags]
    negated: [buffer, text]
    """
    sid: int
    msg: str
    score: int
    proto: str
    ports: Optional[List[Tuple[int, int]]]  # None = any
    chains: List[list] = field(default_factory=list)
    negated: List[list] = field(default_factory=list)
    pcres: List[list] = field(default_factory=list)
    anchor: str = ""
    category: str = ""
    compiled: list = field(default_factory=list, repr=False)

    def to_dict(self) -> dict:
        return {"sid": self.sid, "msg": self.msg, "score": self.score, "proto": self.proto, "ports": self.ports,
                "chains": self.chains, "negated": self.negated, "pcres": self.pcres, "anchor": self.anchor,
                "category": self.category}

    @classmethod
    def from_dict(cls, d: dict) -> ImportedRule:
        r = cls(sid=d["sid"], msg=d["msg"], score=d["score"], proto=d["proto"],
                ports=[tuple(p) for p in d["ports"]] if d.get("ports") is not None else None,
                chains=d.get("chains", []), negated=d.get("negated", []), pcres=d.get("pcres", []),
                anchor=d.get("anchor", ""), category=d.get("category", ""))
        r.compile()
        return r

    def compile(self) -> None:
        comp = []
        for buf, pieces, gaps, sw, ew in self.chains:
            if len(pieces) == 1 and not sw and not ew:
                comp.append((buf, "lit", pieces[0]))
                continue
            rx = ("\\A" if sw else "") + re.escape(pieces[0])
            for piece, (lo, within) in zip(pieces[1:], gaps):
                if within is not None:
                    rx += f"[\\s\\S]{{{lo},{lo + max(0, within - len(piece))}}}"
                else:
                    rx += f"[\\s\\S]{{{lo},}}?"
                rx += re.escape(piece)
            if ew:
                rx += "\\Z"
            comp.append((buf, "re", re.compile(rx)))
        for buf, pat, flags in self.pcres:
            comp.append((buf, "re", re.compile(pat, flags | re.I)))
        self.compiled = comp

    def port_ok(self, port: Optional[int]) -> bool:
        if self.ports is None or port is None:
            return True
        return any(lo <= port <= hi for lo, hi in self.ports)

    def matches(self, bufs: Dict[str, str]) -> bool:
        for buf, kind, c in self.compiled:
            text = bufs.get(buf)
            if text is None:
                return False
            if kind == "lit":
                if c not in text:
                    return False
            elif not c.search(text):
                return False
        for buf, neg in self.negated:
            text = bufs.get(buf)
            if text is not None and neg in text:
                return False
        return True


def _decode_uri(target: str) -> str:
    from urllib.parse import unquote
    t = target
    for _ in range(3):
        d = unquote(t, encoding="latin-1", errors="replace")
        if d == t:
            break
        t = d
    t = re.sub(r"/{2,}", "/", t.split("#", 1)[0])
    return t.lower()


# Tolerates raw spaces inside the target, which real attack traffic often contains
_REQ_LINE = re.compile(r"^([A-Za-z]{3,10}) (.+?)(?: (HTTP/\d(?:\.\d)?))?\s*$")


def request_buffers(raw: str) -> Dict[str, str]:
    """Split one request into Suricata-like (lower-cased) buffers."""
    raw = raw.replace("\r\n", "\n")
    head, sep, body = raw.partition("\n\n")
    lines = head.split("\n")
    bufs: Dict[str, str] = {"all": raw.lower(), "all_dec": _url_decode(raw).lower()}
    m = _REQ_LINE.match(lines[0]) if lines else None
    if not m:
        return bufs
    method, target, proto = m.group(1), m.group(2), m.group(3) or ""
    bufs.update({"method": method.lower(), "raw_uri": target.lower(), "uri": _decode_uri(target),
                 "request_line": lines[0].lower(), "protocol": proto.lower()})
    header_lines, names = [], []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon:
            continue
        name_l = name.strip().lower()
        value = value.strip()
        header_lines.append(f"{name_l}: {value.lower()}")
        names.append(name_l)
        key = {"user-agent": "user_agent", "host": "host", "cookie": "cookie", "referer": "referer",
               "content-type": "content_type", "accept": "accept", "accept-language": "accept_lang",
               "accept-encoding": "accept_enc", "connection": "connection", "content-length": "content_len"}.get(name_l)
        if key:
            v = value.lower()
            if key == "host":
                v = v.rsplit(":", 1)[0] if v.count(":") == 1 else v
            bufs[key] = v
    if header_lines:
        bufs["header"] = "\r\n".join(header_lines) + "\r\n"
        bufs["header_names"] = "\r\n" + "\r\n".join(names) + "\r\n\r\n"
    bufs["start"] = lines[0].lower() + "\r\n" + bufs.get("header", "") + "\r\n"
    if sep and body:
        bufs["body"] = body.lower()
        bufs["body_dec"] = _url_decode(body).lower()
    return bufs


def _url_decode(t: str) -> str:
    from urllib.parse import unquote_plus
    return unquote_plus(t, encoding="latin-1", errors="replace")


# --------------------------------------------------------------------------- parsing
_HEADER = re.compile(r"^\s*(alert|drop|reject|pass)\s+(\S+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$")


def split_options(body: str) -> List[Tuple[str, Optional[str]]]:
    out: List[Tuple[str, Optional[str]]] = []
    buf, in_q, esc = [], False, False
    for ch in body:
        if esc:
            buf.append(ch)
            esc = False
        elif ch == "\\":
            buf.append(ch)
            esc = True
        elif ch == '"':
            in_q = not in_q
            buf.append(ch)
        elif ch == ";" and not in_q:
            opt = "".join(buf).strip()
            if opt:
                key, _, val = opt.partition(":")
                out.append((key.strip(), val.strip() if _ else None))
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        key, _, val = tail.partition(":")
        out.append((key.strip(), val.strip() if _ else None))
    return out


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1]
    return re.sub(r"\\(.)", r"\1", v)


def decode_content(v: str) -> bytes:
    """Suricata content string ("abc|0d 0a|def") to bytes."""
    out = bytearray()
    in_hex = False
    i = 0
    while i < len(v):
        ch = v[i]
        if ch == "|":
            in_hex = not in_hex
        elif in_hex:
            if ch.isspace():
                pass
            else:
                out.append(int(v[i:i + 2], 16))
                i += 1
        elif ch == "\\" and i + 1 < len(v):
            i += 1
            out.append(ord(v[i]))
        else:
            out += ch.encode("utf-8")
        i += 1
    if in_hex:
        raise Unsupported("unterminated hex in content")
    return bytes(out)


def parse_ports(spec: str, variables: Dict[str, Set[int]]) -> Optional[List[Tuple[int, int]]]:
    spec = spec.strip()
    if spec == "any":
        return None
    if spec.startswith("$"):
        ports = variables.get(spec)
        return None if ports is None else [(p, p) for p in sorted(ports)]
    if spec.startswith("!") or "!" in spec:
        return None  # negated port sets: treat as any (looser)
    items = spec.strip("[]").split(",")
    out = []
    for it in items:
        it = it.strip()
        if not it:
            continue
        if it.startswith("$"):
            ports = variables.get(it)
            if ports is None:
                return None
            out += [(p, p) for p in ports]
        elif ":" in it:
            lo, hi = it.split(":", 1)
            out.append((int(lo or 0), int(hi or 65535)))
        else:
            out.append((int(it), int(it)))
    return out or None


_INBOUND_DST = {"$HOME_NET", "$HTTP_SERVERS", "$SQL_SERVERS", "$SMTP_SERVERS", "$DNS_SERVERS", "$TELNET_SERVERS",
                "$AIM_SERVERS", "$DC_SERVERS", "$MODBUS_SERVER", "any"}


def parse_rule(line: str, *, categories: Optional[Iterable[str]] = None,
               port_vars: Optional[Dict[str, Set[int]]] = None) -> ImportedRule:
    m = _HEADER.match(line)
    if not m:
        raise Unsupported("not a rule")
    action, proto, src, _sport, direction, dst, dport, body = m.groups()
    if action == "pass":
        raise Unsupported("pass rule")
    proto = proto.lower()
    if proto not in ("http", "http1", "tcp", "tcp-pkt", "tcp-stream"):
        raise Unsupported(f"protocol {proto}")
    if direction != "->" or src in ("$HOME_NET", "$HTTP_SERVERS") or dst not in _INBOUND_DST:
        raise Unsupported("not inbound")
    opts = split_options(body)
    msg = ""
    sid = 0
    classtype = ""
    priority: Optional[int] = None
    meta = ""
    for k, v in opts:
        if k == "msg":
            msg = _unquote(v or "")
        elif k == "sid":
            sid = int(v or 0)
        elif k == "classtype":
            classtype = (v or "").strip()
        elif k == "priority":
            priority = int(v or 3)
        elif k == "metadata":
            meta = v or ""
    category = msg.split()[1] if msg.startswith("ET ") and len(msg.split()) > 1 else ""
    if categories is not None and category not in set(categories):
        raise Unsupported(f"category {category or '?'}")
    if not sid:
        raise Unsupported("no sid")

    chains: List[list] = []
    negated: List[list] = []
    pcres: List[list] = []
    last_chain: Optional[list] = None
    last_neg: Optional[list] = None
    cur_buf = "all"
    threshold_penalty = 0
    fast = ""
    current_is_neg = False

    for idx, (k, v) in enumerate(opts):
        kl = k.lower()
        if kl in ("msg", "sid", "rev", "classtype", "priority", "metadata", "reference", "gid", "target",
                  "detection_filter", "nocase", "fast_pattern", "rawbytes", "offset", "depth",
                  "bsize", "prefilter"):
            if kl == "fast_pattern" and last_chain is not None and not current_is_neg:
                fast = last_chain[1][-1]
            continue
        if kl == "threshold":
            if "type limit" not in (v or ""):
                threshold_penalty = 15  # rule is meant to fire only after repeated hits
            continue
        if kl in ("startswith", "endswith"):
            if last_chain is not None and not current_is_neg:
                last_chain[3 if kl == "startswith" else 4] = True
            continue
        if kl in ("to_lowercase", "header_lowercase"):
            continue  # every buffer is already lower-cased
        if kl == "url_decode":
            cur_buf = {"body": "body_dec", "raw_uri": "uri", "all": "all_dec", "uri": "uri"}.get(cur_buf, cur_buf)
            if cur_buf not in ("body_dec", "uri", "all_dec"):
                raise Unsupported("url_decode on this buffer")
            continue
        if kl == "flow":
            flow = (v or "").replace(" ", "").split(",")
            if "to_client" in flow or "from_server" in flow:
                raise Unsupported("server-to-client")
            continue
        if kl in ("distance", "within"):
            if last_chain is None or current_is_neg or len(last_chain[1]) < 2:
                continue  # relative to a pcre/negated content, or negative distance: treated as unordered
            lo, hi = last_chain[2][-1]
            n = int(v or 0)
            if kl == "distance":
                lo = max(0, n)
            else:
                hi = n
            last_chain[2][-1] = [lo, hi]
            continue
        if kl in _RESPONSE_BUFFERS:
            raise Unsupported("response-side buffer")
        if kl in BUFFERS:
            if kl.startswith("http_") and (last_chain or last_neg):
                # legacy modifier: applies to the content right before it
                target = last_neg if current_is_neg else last_chain
                if target is not None and (current_is_neg or len(target[1]) == 1):
                    target[0] = BUFFERS[kl]
            else:
                cur_buf = BUFFERS[kl]
            continue
        if kl in _UNSUPPORTED or kl.split(".")[0] in _UNSUPPORTED_PREFIXES or kl.startswith(_UNSUPPORTED_PREFIXES):
            raise Unsupported(kl)
        if kl in ("content", "uricontent"):
            raw = (v or "").strip()
            neg = raw.startswith("!")
            if neg:
                raw = raw[1:].strip()
            data = decode_content(_unquote(raw))
            try:
                text = data.decode("ascii")
            except UnicodeDecodeError:
                raise Unsupported("binary content") from None
            if any(ord(c) < 32 and c not in "\r\n\t" for c in text) or ord(max(text or " ")) > 126:
                raise Unsupported("binary content")
            text = text.lower()
            current_is_neg = neg
            cbuf = "uri" if kl == "uricontent" else cur_buf
            if not text:
                continue
            if neg:
                last_neg = [cbuf, text]
                negated.append(last_neg)
                continue
            # Look ahead: is this content relative to the previous one (same buffer)?
            if _is_relative(opts, idx) and last_chain is not None and last_chain[0] == cbuf:
                last_chain[1].append(text)
                last_chain[2].append([0, None])
            else:
                last_chain = [cbuf, [text], [], False, False]
                chains.append(last_chain)
            continue
        if kl == "pcre":
            pat, flags, pbuf = _convert_pcre(v or "")
            pcres.append([pbuf or cur_buf, pat, flags])
            continue
        # Unknown keyword: be conservative.
        raise Unsupported(kl)
    if not chains and not pcres:
        raise Unsupported("no content or pcre")
    longest = max((p for c in chains for p in c[1]), key=len, default="")
    anchor = fast if len(fast) >= 4 else longest
    if len(anchor) < 4 and not pcres:
        raise Unsupported("content too short to be specific")
    if len(anchor) < 4:
        anchor = ""
    if proto.startswith("tcp") and any(b not in ("all", "all_dec") for b in [c[0] for c in chains] + [p[0] for p in pcres]):
        proto = "http"
    if priority is None:
        priority = _PRIORITY.get(classtype, 3)
    score = _SCORE_BY_PRIORITY.get(priority, 50)
    if "signature_severity Critical" in meta:
        score += 10
    elif "signature_severity Major" in meta:
        score += 5
    elif "signature_severity Informational" in meta:
        score -= 20
    if "confidence Low" in meta:
        score -= 10
    elif "confidence High" in meta:
        score += 5
    score = max(20, min(95, score - threshold_penalty))
    ports = None
    if proto.startswith("tcp"):
        try:
            ports = parse_ports(dport, port_vars or {"$HTTP_PORTS": HTTP_PORTS})
        except ValueError:
            ports = None
    rule = ImportedRule(sid=sid, msg=msg[:160], score=score, proto=proto, ports=ports, chains=chains,
                        negated=negated, pcres=pcres, anchor=anchor, category=category)
    try:
        rule.compile()
    except re.error as exc:
        raise Unsupported(f"regex: {exc}") from None
    return rule


def _is_relative(opts: List[Tuple[str, Optional[str]]], idx: int) -> bool:
    """True if the content option at ``idx`` is followed by distance/within before the next content."""
    for k, v in opts[idx + 1:]:
        kl = k.lower()
        if kl in ("content", "uricontent", "pcre"):
            return False
        if kl in ("distance", "within"):
            try:
                return int(v or 0) >= 0
            except ValueError:
                return False
    return False


_PCRE = re.compile(r'^"?/(.*)/([A-Za-z]*)"?$', re.S)


def _convert_pcre(v: str) -> Tuple[str, int, Optional[str]]:
    v = v.strip()
    neg = v.startswith("!")
    if neg:
        raise Unsupported("negated pcre")
    m = _PCRE.match(v)
    if not m:
        raise Unsupported("pcre syntax")
    pat, mods = m.group(1), m.group(2)
    flags = 0
    buf: Optional[str] = None
    for c in mods:
        if c in _PCRE_BUFFERS:
            buf = _PCRE_BUFFERS[c]
            continue
        if c in "SY":
            raise Unsupported("response-side buffer")
        if c == "i":
            flags |= re.I
        elif c == "s":
            flags |= re.S
        elif c == "m":
            flags |= re.M
        elif c == "x":
            flags |= re.X
        elif c in "RUIPHDMCKSYBOVWQGEAZ":
            if c in "BOE":
                raise Unsupported(f"pcre modifier {c}")
        else:
            raise Unsupported(f"pcre modifier {c}")
    # PCRE-only syntax Python lacks
    if re.search(r"\(\?[<]?[=!]?\(|\\[QEKRXCGhHvV]|\(\*|\(\?\||\(\?[>+]|\\x\{|\\p\{|\\g\{|\(\?R\)|\(\?\d", pat):
        raise Unsupported("pcre feature")
    # Patterns are matched against lower-cased text, so upper-case literals need re.I
    try:
        re.compile(pat, flags | re.I)
    except re.error as exc:
        raise Unsupported(f"pcre: {exc}") from None
    if re.search(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]", pat):
        raise Unsupported("nested quantifier")
    return pat, flags, buf


# --------------------------------------------------------------------------- rule set
def iter_rule_lines(data: bytes, name: str = "") -> Iterable[str]:
    if data[:2] == b"\x1f\x8b" or name.endswith((".tar.gz", ".tgz")):
        budget = 400 * 1024 * 1024  # what the archive may unpack to in all (it is read into memory)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for member in tf:
                if member.isfile() and member.name.endswith(".rules") and member.size < 200 * 1024 * 1024:
                    budget -= member.size
                    if budget < 0:
                        raise ValueError("the archive unpacks to more than 400 MB of rules: not a rule set")
                    fh = tf.extractfile(member)
                    if fh is not None:
                        yield from fh.read(200 * 1024 * 1024).decode("utf-8", "replace").splitlines()
        return
    yield from data.decode("utf-8", "replace").splitlines()


class SuricataRuleSet:
    def __init__(self, path: Optional[str] = None, suppressed: Optional[Callable[[str, Optional[int]], bool]] = None) -> None:
        self.path = path
        self.suppressed = suppressed
        self.rules: List[ImportedRule] = []
        self._index: Dict[str, List[int]] = {}
        self._unanchored: List[int] = []
        self.meta: dict = {}
        self.disabled: Set[int] = set()
        self._lock = threading.Lock()
        self.stats: Counter = Counter()
        if path and os.path.exists(path):
            try:
                self.load()
            except STATE_ERRORS as exc:  # start without the imported rules; `import` brings them back
                set_aside(path, "imported Suricata rules", exc)

    # ------------------------------------------------------------------ build
    @staticmethod
    def translate(lines: Iterable[str], categories: Optional[Iterable[str]] = DEFAULT_CATEGORIES,
                  min_score: int = 0, max_rules: int = 30_000) -> Tuple[List[ImportedRule], Counter]:
        cats = list(categories) if categories is not None else None
        skipped: Counter = Counter()
        rules: List[ImportedRule] = []
        seen: Set[int] = set()
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                r = parse_rule(line, categories=cats)
            except Unsupported as exc:
                reason = str(exc).split(":")[0]
                skipped[reason if not reason.startswith("category") else "other categories"] += 1
                continue
            except (ValueError, IndexError) as exc:
                skipped[f"parse error ({type(exc).__name__})"] += 1
                continue
            if r.score < min_score:
                skipped["below min score"] += 1
                continue
            if r.sid in seen:
                continue
            seen.add(r.sid)
            rules.append(r)
            if len(rules) >= max_rules:
                skipped["max_rules reached"] += 1
                break
        return rules, skipped

    def replace(self, rules: List[ImportedRule], source: str, skipped: Counter) -> None:
        with self._lock:
            self.rules = rules
            self.meta = {"source": source, "imported_at": time.time(), "rules": len(rules),
                         "skipped": dict(skipped.most_common(25))}
            self._reindex()
        self.save()

    def _reindex(self) -> None:
        index: Dict[str, List[int]] = {}
        unanchored = []
        for i, r in enumerate(self.rules):
            if r.anchor and len(r.anchor) >= 4:
                index.setdefault(r.anchor[:4], []).append(i)
            else:
                unanchored.append(i)
        self._index = index
        self._unanchored = unanchored

    def save(self) -> None:
        if not self.path:
            return
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with self._lock:  # a snapshot: another command may enable/disable/import while this one saves
            doc = {"meta": dict(self.meta), "disabled": sorted(self.disabled), "rules": list(self.rules)}
        doc["rules"] = [r.to_dict() for r in doc["rules"]]
        atomic_write_json(self.path, doc, what="imported Suricata rules")

    def load(self) -> None:
        with open(self.path) as fh:  # type: ignore[arg-type]
            data = need(json.load(fh), dict, "rule file")
        meta = need(data.get("meta", {}), dict, "meta")
        disabled = {int(x) for x in need(data.get("disabled", []), list, "disabled")}
        rules = []
        for d in need(data.get("rules", []), list, "rules"):
            try:
                rules.append(ImportedRule.from_dict(d))
            except (re.error, KeyError, TypeError, ValueError, AttributeError):
                continue  # rule written by another version: skipped until the next import
        with self._lock:
            self.rules = rules
            self.meta = meta
            self.disabled = disabled
            self._reindex()

    def clear(self) -> None:
        with self._lock:
            self.rules = []
            self.meta = {}
            self._reindex()
        _unlink_quietly(self.path)

    def set_disabled(self, sid: int, disabled: bool = True) -> None:
        with self._lock:
            (self.disabled.add if disabled else self.disabled.discard)(sid)
        self.save()

    # ------------------------------------------------------------------ scan
    def match(self, normalized: str, raw: str = "", dst_port: Optional[int] = None) -> List[ImportedRule]:
        if not self.rules:
            return []
        bufs = request_buffers(raw or normalized)
        is_http = "method" in bufs
        text = "\n".join(bufs[k] for k in ("all", "uri", "header") if k in bufs)
        hits: List[ImportedRule] = []
        rules, index = self.rules, self._index
        cand: Set[int] = set(self._unanchored)
        for i in range(len(text) - 3):
            lst = index.get(text[i:i + 4])
            if lst:
                cand.update(lst)
        for i in cand:
            r = rules[i]
            if r.sid in self.disabled or (r.proto == "http" and not is_http):
                continue
            if r.anchor and r.anchor not in text:
                continue
            if not r.port_ok(dst_port) or not r.matches(bufs):
                continue
            if self.suppressed is not None and self.suppressed(f"ET-{r.sid}", dst_port):
                continue
            hits.append(r)
        self.stats["matches"] += len(hits)
        return hits

    def score(self, normalized: str, raw: str, dst_port: Optional[int]) -> Tuple[int, List[str]]:
        hits = self.match(normalized, raw, dst_port)
        if not hits:
            return 0, []
        hits.sort(key=lambda r: -r.score)
        return hits[0].score, [f"rule ET-{r.sid} {r.msg} ({r.score})" for r in hits[:3]]

    def status(self) -> dict:
        return {**self.meta, "loaded": len(self.rules), "disabled": len(self.disabled),
                "unanchored": len(self._unanchored), "matches": self.stats["matches"]}
