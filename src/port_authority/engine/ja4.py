"""TLS ClientHello parsing and JA4 fingerprinting.

JA4 (TLS client) is specified by FoxIO under the BSD 3-Clause license:
https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md

A JA4 fingerprint identifies the *TLS library and configuration* of a client (a browser,
curl, Go's net/http, a Python scanner, a malware family…) even though the traffic itself is
encrypted. port.authority records it for every inspected TLS connection; you can block or
flag specific fingerprints with ``[ja4] block`` / ``[ja4] flag``.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import List, Optional

TLS_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
                0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}


def is_grease(value: int) -> bool:
    """RFC 8701 GREASE values: 0x0a0a, 0x1a1a, ... 0xfafa."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


@dataclass
class ClientHello:
    legacy_version: int = 0
    ciphers: List[int] = field(default_factory=list)
    extensions: List[int] = field(default_factory=list)
    supported_versions: List[int] = field(default_factory=list)
    signature_algorithms: List[int] = field(default_factory=list)
    alpn: List[bytes] = field(default_factory=list)
    sni: Optional[str] = None


def parse_client_hello(data: bytes) -> Optional[ClientHello]:
    """Parse a TLS record containing a ClientHello. Returns None if it isn't one (or is truncated)."""
    try:
        if len(data) < 9 or data[0] != 0x16 or data[1] != 0x03 or data[5] != 0x01:
            return None
        hello = ClientHello()
        pos = 9  # record header (5) + handshake type (1) + length (3)
        (hello.legacy_version,) = struct.unpack_from("!H", data, pos)
        pos += 2 + 32  # version + random
        pos += 1 + data[pos]  # session id
        (cs_len,) = struct.unpack_from("!H", data, pos)
        pos += 2
        hello.ciphers = [struct.unpack_from("!H", data, pos + i)[0] for i in range(0, cs_len, 2)]
        pos += cs_len
        pos += 1 + data[pos]  # compression methods
        if pos + 2 > len(data):
            return hello  # no extensions
        (ext_total,) = struct.unpack_from("!H", data, pos)
        pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack_from("!HH", data, pos)
            pos += 4
            body = data[pos : pos + ext_len]
            hello.extensions.append(ext_type)
            if ext_type == 0x0000 and len(body) >= 5:  # server_name
                name_len = struct.unpack_from("!H", body, 3)[0]
                if body[2] == 0:
                    hello.sni = body[5 : 5 + name_len].decode("ascii", errors="replace") or None
            elif ext_type == 0x0010 and len(body) >= 2:  # ALPN
                list_len = struct.unpack_from("!H", body, 0)[0]
                p = 2
                while p < 2 + list_len and p < len(body):
                    n = body[p]
                    hello.alpn.append(body[p + 1 : p + 1 + n])
                    p += 1 + n
            elif ext_type == 0x000D and len(body) >= 2:  # signature_algorithms
                n = struct.unpack_from("!H", body, 0)[0]
                hello.signature_algorithms = [struct.unpack_from("!H", body, 2 + i)[0]
                                              for i in range(0, min(n, len(body) - 2) - 1, 2)]
            elif ext_type == 0x002B and len(body) >= 1:  # supported_versions
                n = body[0]
                hello.supported_versions = [struct.unpack_from("!H", body, 1 + i)[0]
                                            for i in range(0, min(n, len(body) - 1) - 1, 2)]
            pos += ext_len
        return hello
    except (IndexError, struct.error):
        return None


def _alpn_chars(alpn: List[bytes]) -> str:
    if not alpn or not alpn[0]:
        return "00"
    value = alpn[0]
    first, last = value[0], value[-1]
    if chr(first).isascii() and chr(first).isalnum() and chr(last).isascii() and chr(last).isalnum():
        return chr(first) + chr(last)
    hexed = value.hex()
    return hexed[0] + hexed[-1]


def _hash12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def ja4(hello: ClientHello, transport: str = "t") -> str:
    versions = [v for v in hello.supported_versions if not is_grease(v)]
    version = TLS_VERSIONS.get(max(versions) if versions else hello.legacy_version, "00")
    ciphers = [c for c in hello.ciphers if not is_grease(c)]
    exts = [e for e in hello.extensions if not is_grease(e)]
    a = (f"{transport}{version}{'d' if 0x0000 in exts else 'i'}"
         f"{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{_alpn_chars(hello.alpn)}")
    b = _hash12(",".join(sorted(f"{c:04x}" for c in ciphers))) if ciphers else "000000000000"
    ext_list = sorted(f"{e:04x}" for e in exts if e not in (0x0000, 0x0010))
    sigs = [f"{s:04x}" for s in hello.signature_algorithms if not is_grease(s)]
    if not ext_list:
        c = "000000000000"
    else:
        c_input = ",".join(ext_list) + (("_" + ",".join(sigs)) if sigs else "")
        c = _hash12(c_input)
    return f"{a}_{b}_{c}"


def fingerprint(data: bytes) -> Optional[ClientHello]:
    """Parse and attach the JA4 string as ``hello.ja4``. None if not a ClientHello."""
    hello = parse_client_hello(data)
    if hello is not None:
        hello.ja4 = ja4(hello)  # type: ignore[attr-defined]
    return hello
