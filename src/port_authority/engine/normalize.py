"""Payload decoding helpers shared by the rules engine, the model and the LLM reviewer."""
from __future__ import annotations

import html
import math
import re
import struct
from typing import Optional
from urllib.parse import unquote_plus

_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_WS = re.compile(r"[ \t\x0b\x0c]+")


def bytes_to_text(data: bytes, limit: int = 4096) -> str:
    """Decode bytes losslessly (latin-1 maps every byte to one character)."""
    return data[:limit].decode("latin-1")


def normalize(text: str) -> str:
    """Undo common evasion encodings so rules and the model see a canonical form."""
    t = text
    for _ in range(3):  # handles double/triple URL encoding
        decoded = unquote_plus(t, encoding="latin-1", errors="replace")
        if decoded == t:
            break
        t = decoded
    if "&" in t:
        t = html.unescape(t)
    t = t.replace("\x00", "")
    t = _SQL_COMMENT.sub(" ", t)
    t = _WS.sub(" ", t)
    return t.lower()


def printable_ratio(data: bytes) -> float:
    if not data:
        return 1.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data)


def is_probably_binary(data: bytes) -> bool:
    return printable_ratio(data[:2048]) < 0.70


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    # 0.0 - x, not -x: a payload of one repeated byte sums to 0.0, and -0.0 shows up as "-0.0" in alerts
    return 0.0 - sum((c / n) * math.log2(c / n) for c in counts if c)


def escape_for_display(text: str, limit: int = 2000) -> str:
    """Render arbitrary bytes-as-text safely (non-printables become \\xNN)."""
    out = []
    for ch in text[:limit]:
        if ch in "\r\n\t" or 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02x}")
    return "".join(out)


def is_tls_client_hello(data: bytes) -> bool:
    return len(data) > 5 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01


def extract_sni(data: bytes) -> Optional[str]:
    """Return the SNI hostname from a TLS ClientHello, or None."""
    try:
        if not is_tls_client_hello(data):
            return None
        pos = 5 + 4 + 2 + 32  # record hdr, handshake hdr, client_version, random
        sid_len = data[pos]
        pos += 1 + sid_len
        (cs_len,) = struct.unpack_from("!H", data, pos)
        pos += 2 + cs_len
        comp_len = data[pos]
        pos += 1 + comp_len
        (ext_total,) = struct.unpack_from("!H", data, pos)
        pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack_from("!HH", data, pos)
            pos += 4
            if ext_type == 0:  # server_name
                list_pos = pos + 2
                name_type = data[list_pos]
                (name_len,) = struct.unpack_from("!H", data, list_pos + 1)
                if name_type == 0:
                    name = data[list_pos + 3 : list_pos + 3 + name_len]
                    return name.decode("ascii", errors="replace") if name else None
                return None
            pos += ext_len
    except (IndexError, struct.error, UnicodeError):
        return None
    return None
