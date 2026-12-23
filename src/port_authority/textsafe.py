# SPDX-License-Identifier: Apache-2.0
"""Text that came from an attacker ends up in front of people: in a terminal, a chat channel, a mail subject.

Request paths, user agents, process names, TLS server names and log lines are all chosen by whoever is
attacking. Shown as they are, they can carry terminal escape sequences (clear the screen, retitle the
window, rewrite what the admin thinks they are reading), line breaks that split a mail header, text
direction overrides that make a file name read backwards, or chat markup that pings a whole channel.
The functions here are applied where text leaves the program, whatever it was stored as.
"""

from __future__ import annotations

import re
from typing import Any

# C0 controls except tab and newline, DEL, C1 controls, bidirectional overrides and isolates, line/paragraph
# separators, zero-width characters that hide text.
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏ -‮⁠-⁩﻿]")
_UNSAFE_AND_BREAKS = re.compile("[\x00-\x1f\x7f-\x9f​-‏ -‮⁠-⁩﻿]")


def _show(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def visible(text: Any) -> str:
    """For a terminal: every control character is written out (ESC becomes the four characters \\x1b), so
    nothing in the text can drive the terminal. Tabs and line breaks stay."""
    return _UNSAFE.sub(_show, str(text))


def one_line(text: Any, limit: int = 0) -> str:
    """For a header or a title: control characters and line breaks become spaces."""
    out = _UNSAFE_AND_BREAKS.sub(" ", str(text))
    return out[:limit] if limit else out


def plain(text: Any) -> str:
    """For a message body: control characters become spaces, line breaks and tabs stay."""
    return _UNSAFE.sub(" ", str(text))


def slack(text: str) -> str:
    """Slack reads <...> as links, mentions and channel pings; these three replacements are its own escaping."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ---------------------------------------------------------------------------------- credentials in stored events
# A flagged request is kept as an excerpt: in the event database, in exports, in alerts and on the dashboard,
# where the viewer role can read it. Requests carry other people's credentials (a session cookie, a bearer
# token, a password being typed in). Those are masked before the excerpt is stored. The attack itself must
# stay readable, and attacks do sit in these places (SQL injection in a password field, a JNDI lookup in an
# Authorization header), so only values that look like a plain credential are masked: values containing
# quote, bracket, dollar, semicolon, pipe or space characters are left as they are.
_CRED = r"[A-Za-z0-9._~+/=%-]"
# path traversal and percent-encoded payloads stay readable
_NOT_ATTACK = rf"(?!{_CRED}*?(?:\.\./|\.\.%2f|%2e%2e|/etc/|/proc/|%00|%0a|%0d|%27|%22|%3c))"
_STORED: list = [
    (re.compile(rf"(?i)\b(bearer|basic|digest|token|negotiate)\s+{_NOT_ATTACK}{_CRED}{{8,}}(?![^\s,;])"), r"\1 [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), "[REDACTED-JWT]"),
    (re.compile(r"(?i)\b(?:sk|pk|rk|ghp|gho|xox[abps])[-_][A-Za-z0-9_-]{16,}"), "[REDACTED-KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-KEY]"),
    (re.compile(r"(?<![\d.])(?:\d[ -]?){13,19}(?![\d.])"), "[REDACTED-NUMBER]"),
    (re.compile(r"(?i)((?:^|[?&;\s\"{,])\"?(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth|"
                rf"session(?:id)?|sid|csrf[_-]?token|client[_-]?secret)\"?\s*[=:]\s*\"?){_NOT_ATTACK}({_CRED}{{4,}})"
                r"(?=$|[&\s\",;}])"),
     r"\1[REDACTED]"),
]
_COOKIE_LINE = re.compile(r"(?im)^((?:set-)?cookie\s*:)(.*)$")
_COOKIE_PAIR = re.compile(rf"([^=;\s]+=)({_CRED}{{16,}})(?=;|\s|$)")
_HEADER_SECRET = re.compile(rf"(?im)^((?:x-api-key|x-auth-token|x-amz-security-token|proxy-authorization|x-csrf-token)\s*:\s*)"
                            rf"{_CRED}{{8,}}[ \t\r]*$")


def redact_credentials(text: str) -> str:
    """Mask what looks like somebody's credential in a request excerpt; leave what looks like an attack."""
    if not text:
        return text
    text = _COOKIE_LINE.sub(lambda m: m.group(1) + _COOKIE_PAIR.sub(r"\1[REDACTED]", m.group(2)), text)
    text = _HEADER_SECRET.sub(r"\1[REDACTED]", text)
    for pattern, repl in _STORED:
        text = pattern.sub(repl, text)
    return text


class SafeStream:
    """Wraps stdout/stderr of the command line tool so that every line it prints goes through visible()."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        return self._stream.write(visible(text) if isinstance(text, str) else text)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)
