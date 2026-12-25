"""Alert delivery: Slack, Discord, ntfy, Telegram, email, generic webhook.

Alerts come from the event bus (``alert`` and ``ban`` topics) and are delivered by a background
thread, so a slow webhook never delays packet processing. Safeguards against alert storms:

* identical alerts (same kind + address) within 5 minutes are sent once;
* at most ``rate_limit_per_minute`` alerts per minute; the rest are counted and summarised in
  one "N alerts suppressed" message when the limit frees up.

Webhook URLs and tokens are credentials. Store them with
``sudo port-authority secret set alert_secrets <name>`` and reference them as ``secret = "<name>"``.
"""
from __future__ import annotations

import json
import logging
import queue
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from email.message import EmailMessage
from typing import Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

from . import __version__
from .config import AlertChannelConfig, AlertsConfig
from .secrets import get_secret
from . import textsafe
from .netfetch import open_url

log = logging.getLogger(__name__)

HttpPost = Callable[[str, bytes, Dict[str, str], int], int]
DEDUP_WINDOW = 300
BAN_MERGE_WINDOW = 2.0  # a ban caused by a specific detection is folded into that detection's alert
MERGE_KINDS = ("honeypot", "auth_bruteforce", "high_score", "llm_malicious")


class AlertError(RuntimeError):
    pass


def http_post(url: str, body: bytes, headers: Dict[str, str], timeout: int = 10) -> int:
    if urlparse(url).scheme not in ("http", "https"):
        raise AlertError("alert URLs must be http(s)")
    req = urllib.request.Request(url, data=body, method="POST",  # noqa: S310 - scheme checked above
                                 headers={"User-Agent": f"port-authority/{__version__}", **headers})
    try:
        with open_url(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        raise AlertError(f"HTTP {exc.code} from {urlparse(url).netloc}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AlertError(f"{urlparse(url).netloc}: {exc}") from None


def _latin1(text: str) -> str:
    """HTTP header values must be latin-1."""
    return text.encode("latin-1", "replace").decode("latin-1")


class AlertDispatcher:
    def __init__(self, cfg: AlertsConfig, secrets_path: str, bus=None, *, post: HttpPost = http_post,
                 smtp_factory: Callable = smtplib.SMTP, hostname: Optional[str] = None) -> None:
        self.cfg = cfg
        self.secrets_path = secrets_path
        self.post = post
        self.smtp_factory = smtp_factory
        self.hostname = hostname or socket.gethostname()
        self._q: queue.Queue[Optional[dict]] = queue.Queue(maxsize=1000)
        self._sent: Deque[float] = deque()
        self._recent: Dict[Tuple[str, str], float] = {}
        self._suppressed = 0
        self._pending_bans: Dict[str, Tuple[float, dict]] = {}
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self.stats = {"queued": 0, "sent": 0, "failed": 0, "deduplicated": 0, "rate_limited": 0}
        self.last_error: Optional[str] = None
        self.paused = False  # protection "off": nothing is sent (a test alert still is)
        if bus is not None:
            bus.subscribe("alert", self._on_alert)
            bus.subscribe("ban", self._on_ban)

    # ------------------------------------------------------------------ intake
    def _on_ban(self, topic: str, ban: dict) -> None:
        if str(ban.get("added_by", "")).startswith(("fleet:",)):
            return  # bans received from peers were already alerted on their origin node
        hours = max(1, round((ban["expires_at"] - time.time()) / 3600))
        level = ban.get("level", 1)
        title = f"banned {ban['ip']} for {hours}h" + (f" (offense #{level})" if level > 1 else "")
        if ban.get("permanent"):
            title = f"permanently denied {ban['ip']} after {level} offenses"
        alert = {"kind": "ban", "title": title, "body": ban.get("reason", ""), "score": ban.get("score", 0),
                 "ip": ban["ip"]}
        if ban.get("permanent") or not self.cfg.enabled:
            self._on_alert("alert", alert)
            return
        with self._lock:  # hold briefly: the detection that caused it usually follows immediately
            self._pending_bans[ban["ip"]] = (time.time(), alert)

    def _flush_pending_bans(self, force: bool = False) -> None:
        now = time.time()
        with self._lock:
            due = [ip for ip, (ts, _) in self._pending_bans.items() if force or now - ts >= BAN_MERGE_WINDOW]
            items = [self._pending_bans.pop(ip)[1] for ip in due]
        for alert in items:
            self._on_alert("alert", alert)

    def _on_alert(self, topic: str, alert: dict) -> None:
        if self.paused and alert.get("kind") != "test":
            return  # protection = "off"
        if not self.cfg.enabled or alert.get("kind") not in self.cfg.events and alert.get("kind") != "test":
            return
        if alert.get("kind") in MERGE_KINDS and alert.get("ip"):
            with self._lock:
                pending = self._pending_bans.pop(str(alert["ip"]), None)
            if pending is not None:
                alert = {**alert, "body": (alert.get("body") or "") + f"\n{pending[1]['title']}"}
        key = (alert.get("kind", ""), str(alert.get("dedup") or alert.get("ip")))
        now = time.time()
        with self._lock:
            if alert.get("kind") not in ("digest", "test") and now - self._recent.get(key, 0) < DEDUP_WINDOW:
                self.stats["deduplicated"] += 1
                return
            self._recent[key] = now
            if len(self._recent) > 10_000:
                self._recent = {k: v for k, v in self._recent.items() if now - v < DEDUP_WINDOW}
        try:
            self._q.put_nowait({**alert, "ts": now})
            self.stats["queued"] += 1
        except queue.Full:
            self.stats["rate_limited"] += 1

    # ------------------------------------------------------------------ worker
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="alerts", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._flush_pending_bans(force=True)
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass

    def _allow(self) -> bool:
        now = time.time()
        while self._sent and self._sent[0] < now - 60:
            self._sent.popleft()
        if len(self._sent) >= self.cfg.rate_limit_per_minute:
            return False
        self._sent.append(now)
        return True

    def _run(self) -> None:
        while True:
            try:
                alert = self._q.get(timeout=0.5)
            except queue.Empty:
                alert = {}
            if alert is None:
                return
            try:
                self._handle(alert)
            except Exception:  # noqa: BLE001 - this thread is the only one that sends alerts: it must not end
                log.exception("alert handling failed")

    def _handle(self, alert: dict) -> None:
        self._flush_pending_bans()
        if self._suppressed and self._allow():
            n, self._suppressed = self._suppressed, 0
            self.deliver({"kind": "high_score", "title": f"{n} alerts suppressed (rate limit)",
                          "body": "Too many alerts in a short time. Check `port-authority events`.", "score": 0})
        if not alert:
            return
        if alert.get("kind") == "digest" or self._allow():
            self.deliver(alert)
        else:
            self._suppressed += 1
            self.stats["rate_limited"] += 1

    # ------------------------------------------------------------------ delivery
    def deliver(self, alert: dict) -> Dict[str, str]:
        results: Dict[str, str] = {}
        for ch in self.cfg.channels:
            if ch.events and alert.get("kind") not in ch.events and alert.get("kind") != "test":
                continue
            try:
                self._send(ch, alert)
                results[ch.name] = "ok"
                self.stats["sent"] += 1
            except (AlertError, smtplib.SMTPException, OSError, ssl.SSLError) as exc:
                results[ch.name] = f"error: {exc}"
                self.stats["failed"] += 1
                self.last_error = f"{ch.name}: {exc}"
                log.warning("alert channel %s failed: %s", ch.name, exc)
            except Exception as exc:  # noqa: BLE001 - one alert that cannot be sent must not end alerting
                results[ch.name] = f"error: {type(exc).__name__}: {exc}"
                self.stats["failed"] += 1
                self.last_error = f"{ch.name}: {type(exc).__name__}: {exc}"
                log.exception("alert channel %s failed", ch.name)
        return results

    def _secret(self, ch: AlertChannelConfig) -> Optional[str]:
        return get_secret("alert_secrets", ch.secret, self.secrets_path) if ch.secret else None

    def _url(self, ch: AlertChannelConfig) -> str:
        url = ch.url or self._secret(ch)
        if not url:
            raise AlertError(f"no URL for channel {ch.name}: store it with "
                             f"`sudo port-authority secret set alert_secrets {ch.secret or ch.name}`")
        return url

    def _send(self, ch: AlertChannelConfig, alert: dict) -> None:
        # Titles and bodies carry text an attacker chose (process names, request lines, server names):
        # no control characters, no line break in a title (it becomes a mail subject and an HTTP header).
        title = textsafe.one_line(f"[port.authority {self.hostname}] {alert.get('title', alert.get('kind'))}", 300)
        body = textsafe.plain(alert.get("body", "") or "")
        if ch.type == "slack":
            self.post(self._url(ch), json.dumps({"text": f"*{textsafe.slack(title)}*\n{textsafe.slack(body)}"}).encode(),
                      {"Content-Type": "application/json"}, 10)
        elif ch.type == "discord":
            # allowed_mentions: text in an alert must not be able to ping @everyone or a role
            self.post(self._url(ch), json.dumps({"content": f"**{title}**\n{body}"[:1990],
                                                 "allowed_mentions": {"parse": []}}).encode(),
                      {"Content-Type": "application/json"}, 10)
        elif ch.type == "ntfy":
            base = (ch.url or "https://ntfy.sh").rstrip("/")
            headers = {"Title": _latin1(title[:250]), "Tags": "rotating_light" if alert.get("score", 0) >= 90 else "shield",
                       "Priority": "high" if alert.get("score", 0) >= 90 or alert.get("kind") == "honeypot" else "default"}
            token = self._secret(ch)
            if token:
                headers["Authorization"] = f"Bearer {token}"
            self.post(f"{base}/{quote(ch.topic)}", (body or title).encode("utf-8"), headers, 10)
        elif ch.type == "telegram":
            token = self._secret(ch)
            if not token:
                raise AlertError(f"telegram bot token not found (secret {ch.secret!r})")
            self.post(f"https://api.telegram.org/bot{token}/sendMessage",
                      json.dumps({"chat_id": ch.chat_id, "text": f"{title}\n{body}"[:4000],
                                  "disable_web_page_preview": True}).encode(), {"Content-Type": "application/json"}, 10)
        elif ch.type == "email":
            msg = EmailMessage()
            msg["Subject"] = title[:200]
            msg["From"] = ch.mail_from
            msg["To"] = ", ".join(ch.mail_to)
            msg.set_content(body or title)
            with self.smtp_factory(ch.smtp_host, ch.smtp_port, timeout=15) as smtp:
                if ch.starttls:
                    smtp.starttls(context=ssl.create_default_context())
                if ch.smtp_user:
                    password = self._secret(ch)
                    if not password:
                        raise AlertError(f"SMTP password not found (secret {ch.secret!r})")
                    smtp.login(ch.smtp_user, password)
                smtp.send_message(msg)
        else:  # webhook
            payload = {k: alert.get(k) for k in ("kind", "title", "body", "score", "ip", "event_id", "ts")}
            payload.update({"host": self.hostname, "source": "port.authority", "version": __version__})
            self.post(self._url(ch), json.dumps(payload, default=str).encode(), {"Content-Type": "application/json"}, 10)

    def test(self) -> Dict[str, str]:
        return self.deliver({"kind": "test", "title": "test alert", "score": 0,
                             "body": "If you can read this, port.authority alerts reach this channel."})

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "channels": [f"{c.name} ({c.type})" for c in self.cfg.channels],
                "queue": self._q.qsize(), "last_error": self.last_error, **self.stats}


def channel_names(cfg: AlertsConfig) -> List[str]:
    return [c.name for c in cfg.channels]
