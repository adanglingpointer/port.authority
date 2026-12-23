"""Prometheus metrics endpoint (``/metrics``), standard library only.

Counters are fed from the event bus; gauges are collected at scrape time from the daemon.
Listens on 127.0.0.1:9877 by default and only answers addresses in ``[metrics] allow``.
A ready-made Grafana dashboard is in ``packaging/grafana/port-authority.json``.
"""
from __future__ import annotations

import ipaddress
import logging
import threading
from collections import defaultdict
from http.server import BaseHTTPRequestHandler

from .httpserver import GuardedHTTPServer
from typing import Callable, DefaultDict, Dict, List, Optional, Tuple

from .config import MetricsConfig

log = logging.getLogger(__name__)

Labels = Tuple[Tuple[str, str], ...]
# (name, help, labels, value) or (name, help, labels, value, "counter") for cumulative values
Gauge = Tuple

COUNTERS = {
    "pa_events_total": "Security events recorded, by sensor and action",
    "pa_bans_total": "Bans issued, by origin",
    "pa_alerts_total": "Alerts raised, by kind",
    "pa_llm_verdicts_total": "LLM review verdicts",
    "pa_admin_actions_total": "Control-socket admin actions, by outcome",
}


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _fmt_labels(labels: Dict[str, str]) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{k}="{_esc(v)}"' for k, v in sorted(labels.items())) + "}"


class Metrics:
    def __init__(self, bus=None, gauges: Optional[Callable[[], List[Gauge]]] = None) -> None:
        self._lock = threading.Lock()
        self._counters: DefaultDict[str, DefaultDict[Labels, float]] = defaultdict(lambda: defaultdict(float))
        self.gauges = gauges
        if bus is not None:
            bus.subscribe("event", self._on_event)
            bus.subscribe("ban", lambda t, b: self.inc("pa_bans_total",
                                                       origin=str(b.get("added_by", "")).split(":")[0].split("(")[0]))
            bus.subscribe("alert", lambda t, a: self.inc("pa_alerts_total", kind=a.get("kind", "")))
            bus.subscribe("llm_verdict", lambda t, v: self.inc("pa_llm_verdicts_total", verdict=v.get("verdict", "")))
            bus.subscribe("audit", lambda t, a: self.inc("pa_admin_actions_total", ok=str(bool(a.get("ok"))).lower()))

    def _on_event(self, topic: str, ev: dict) -> None:
        action = str(ev.get("action", "")).split("+")[0]
        self.inc("pa_events_total", sensor=ev.get("sensor", ""), action=action, direction=ev.get("direction", "in"))

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        key = tuple(sorted((k, str(v)) for k, v in labels.items()))
        with self._lock:
            self._counters[name][key] += value

    def render(self) -> str:
        lines: List[str] = []
        with self._lock:
            snapshot = {n: dict(series) for n, series in self._counters.items()}
        for name, help_text in COUNTERS.items():
            lines += [f"# HELP {name} {help_text}", f"# TYPE {name} counter"]
            for labels, value in sorted(snapshot.get(name, {}).items()):
                lines.append(f"{name}{_fmt_labels(dict(labels))} {value:g}")
        if self.gauges is not None:
            seen = set()
            try:
                gauges = self.gauges()
            except Exception:
                log.exception("metrics gauge collection failed")
                gauges = []
            for item in gauges:
                name, help_text, labels, value = item[:4]
                kind = item[4] if len(item) > 4 else "gauge"
                if name not in seen:
                    lines += [f"# HELP {name} {help_text}", f"# TYPE {name} {kind}"]
                    seen.add(name)
                lines.append(f"{name}{_fmt_labels(labels)} {float(value):g}")
        return "\n".join(lines) + "\n"


class MetricsServer:
    def __init__(self, cfg: MetricsConfig, metrics: Metrics) -> None:
        self.cfg = cfg
        self.metrics = metrics
        allow = [ipaddress.ip_network(n) for n in cfg.allow]
        host, _, port = cfg.listen.rpartition(":")
        host = host.strip("[]")
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                try:
                    client = ipaddress.ip_address(self.client_address[0].split("%")[0])
                    if getattr(client, "ipv4_mapped", None):
                        client = client.ipv4_mapped  # type: ignore[union-attr,assignment]
                except ValueError:
                    client = None
                if client is None or not any(client in n for n in allow if n.version == client.version):
                    self.send_error(403)
                    return
                if self.path.split("?")[0] != "/metrics":
                    self.send_error(404)
                    return
                body = outer.metrics.render().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        self.httpd = GuardedHTTPServer((host, int(port)), Handler)
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    def start(self) -> None:
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="metrics", daemon=True)
        self._thread.start()
        log.info("metrics on http://%s/metrics", self.cfg.listen)

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
