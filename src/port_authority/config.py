"""Configuration loading and validation.

All settings live in a single TOML file (default ``/etc/port-authority/config.toml``).
API keys never live in that file: they go in ``secrets.toml`` (mode 0600), environment
variables, or systemd credentials. See :mod:`port_authority.secrets`.
"""
from __future__ import annotations

import ipaddress
import os
import re
import urllib.parse
import sys
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on py3.9/3.10 only
    import tomli as tomllib

DEFAULT_CONFIG_PATH = Path("/etc/port-authority/config.toml")
DEFAULT_SECRETS_PATH = Path("/etc/port-authority/secrets.toml")
DEFAULT_SOCKET_PATH = "/run/port-authority/control.sock"

MODES = ("monitor", "selective", "enforce")
PROVIDERS = ("anthropic", "openai", "gemini", "ollama", "openai_compatible")
# Only providers whose model names we can sensibly default. Everything else must be set.
DEFAULT_MODELS = {"anthropic": "claude-haiku-5-5", "ollama": "llama3.1"}
LOG_LEVELS = ("debug", "info", "warning", "error")


class ConfigError(ValueError):
    """Raised for any invalid configuration value."""


_DURATION_RE = re.compile(r"^(\d+)\s*([smhdw]?)$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


_MAX_DURATION = 100 * 365 * 86400


def parse_duration(value: Any) -> int:
    """Parse ``30s``/``10m``/``1h``/``7d``/``2w`` or a plain number of seconds."""
    if isinstance(value, bool):
        raise ConfigError(f"invalid duration {value!r}")
    if isinstance(value, (int, float)):
        if not 0 <= value <= _MAX_DURATION:  # also refuses inf and nan
            raise ConfigError(f"duration must be between 0 and 100 years in seconds, got {value!r}")
        return int(value)
    m = _DURATION_RE.fullmatch(str(value).strip().lower())
    if not m:
        raise ConfigError(f"invalid duration {value!r} (examples: 30s, 10m, 1h, 7d)")
    return int(m.group(1)) * _UNITS[m.group(2)]


def parse_ports(value: Any) -> Union[str, List[str]]:
    """Return ``"all"`` or a list of normalized port specs such as ``["22", "8000-8100"]``."""
    if isinstance(value, str):
        if value.strip().lower() == "all":
            return "all"
        value = [v.strip() for v in value.split(",") if v.strip()]
    if not isinstance(value, list) or not value:
        raise ConfigError('firewall.ports must be "all" or a non-empty list of ports/ranges')
    out: List[str] = []
    for item in value:
        spec = str(item).strip()
        try:
            if "-" in spec:
                lo_s, hi_s = spec.split("-", 1)
                lo, hi = int(lo_s), int(hi_s)
                if not 1 <= lo <= hi <= 65535:
                    raise ValueError
                out.append(f"{lo}-{hi}")
            else:
                port = int(spec)
                if not 1 <= port <= 65535:
                    raise ValueError
                out.append(str(port))
        except ValueError:
            raise ConfigError(f"invalid port or range {item!r} (use 1-65535 or 'lo-hi')") from None
    return out


def _validate_networks(values: List[str], where: str) -> List[str]:
    if not isinstance(values, list):
        raise ConfigError(f"{where} must be a list")
    out = []
    for v in values:
        try:
            out.append(str(ipaddress.ip_network(str(v).strip(), strict=False)))
        except ValueError:
            raise ConfigError(f"{where}: {v!r} is not a valid IP address or CIDR") from None
    return out


def _range(name: str, value: Any, lo: float, hi: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not lo <= value <= hi:
        raise ConfigError(f"{name} must be between {lo} and {hi}, got {value!r}")


@dataclass
class GeneralConfig:
    # The one setting most people need: monitor-then-on | on | monitor | off | custom (docs/protection.md).
    # A config.toml that sets `mode` but not `protection` reads as "custom", so an existing setup keeps working.
    protection: str = "custom"
    monitor_first: Any = "24h"     # monitor-then-on: how long to watch before turning itself On
    mode: str = "monitor"          # advanced: used as is with protection = "custom"
    log_level: str = "info"
    state_dir: str = "/var/lib/port-authority"
    socket_path: str = DEFAULT_SOCKET_PATH
    event_retention: Any = "14d"
    log_threshold: int = 40
    profile: str = "auto"  # auto: "lite" on small servers (see docs/ai.md) | full | lite
    # Mask what looks like a credential (session cookie, bearer token, password, card number) in the request
    # excerpt of an event before it is stored, exported or sent in an alert. Text that looks like an attack is kept.
    redact_events: bool = True
    db_check_interval: Any = "24h"  # SQLite's structure check on events.db while running; "0" = never
    inventory_interval: Any = "24h"  # compare installed/running/listening with the setup baseline; "0" = never
    min_free_mb: int = 100          # alert when the state directory's filesystem has less free space; 0 = off
    # Read-only accounts (viewer role) share the daemon with the packet path. Each may use this many seconds
    # of command time per minute and run this many commands at once; beyond that it is told to wait. 0 = no limit.
    viewer_seconds_per_minute: int = 20
    viewer_parallel: int = 4

    def __post_init__(self) -> None:
        self.db_check_interval = parse_duration(self.db_check_interval)
        if self.db_check_interval and self.db_check_interval < 600:
            raise ConfigError("general.db_check_interval must be 0 (never) or at least 10m")
        self.inventory_interval = parse_duration(self.inventory_interval)
        if self.inventory_interval and self.inventory_interval < 600:
            raise ConfigError("general.inventory_interval must be 0 (never) or at least 10m")
        _range("general.min_free_mb", self.min_free_mb, 0, 1_000_000)
        _range("general.viewer_seconds_per_minute", self.viewer_seconds_per_minute, 0, 3600)
        _range("general.viewer_parallel", self.viewer_parallel, 0, 1000)
        if self.mode not in MODES:
            raise ConfigError(f"general.mode must be one of {MODES}, got {self.mode!r}")
        from .protection import normalize
        try:
            self.protection = normalize(self.protection)
        except ValueError as exc:
            raise ConfigError(f"general.{exc}") from None
        self.monitor_first = parse_duration(self.monitor_first)
        _range("general.monitor_first", self.monitor_first, 60, 30 * 86400)
        if self.profile not in ("auto", "full", "lite"):
            raise ConfigError("general.profile must be auto, full or lite")
        if self.log_level.lower() not in LOG_LEVELS:
            raise ConfigError(f"general.log_level must be one of {LOG_LEVELS}")
        self.log_level = self.log_level.lower()
        self.event_retention = parse_duration(self.event_retention)
        _range("general.log_threshold", self.log_threshold, 0, 100)


@dataclass
class FirewallConfig:
    enabled: bool = True
    table: str = "port_authority"
    ports: Any = "all"
    protocols: List[str] = field(default_factory=lambda: ["tcp", "udp"])
    inspect_packets_per_conn: int = 8
    queue_num: int = 0
    queue_max_len: int = 8192
    fail_open: bool = True
    ban_duration: Any = "1h"
    max_bans: int = 100_000  # bans held at once; when full, the ones closest to expiring make room
    ipv6_ban_prefix: int = 64  # an IPv6 ban covers the source's whole /64; 128 = one address at a time
    priority: int = -10
    nft_binary: str = "nft"
    # Also apply allow/deny/ban/intel/geo to routed traffic (containers, Kubernetes pods, VMs behind this host)
    protect_forwarded: bool = False

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", self.table):
            raise ConfigError("firewall.table must be a simple identifier")
        _range("firewall.max_bans", self.max_bans, 1000, 2_000_000)
        if self.ipv6_ban_prefix != 128:
            _range("firewall.ipv6_ban_prefix", self.ipv6_ban_prefix, 48, 64)
        self.ports = parse_ports(self.ports)
        bad = [p for p in self.protocols if p not in ("tcp", "udp")]
        if bad or not self.protocols:
            raise ConfigError("firewall.protocols must be a non-empty subset of ['tcp', 'udp']")
        _range("firewall.inspect_packets_per_conn", self.inspect_packets_per_conn, 1, 64)
        _range("firewall.queue_num", self.queue_num, 0, 65535)
        _range("firewall.queue_max_len", self.queue_max_len, 64, 1_000_000)
        _range("firewall.priority", self.priority, -400, 400)
        self.ban_duration = parse_duration(self.ban_duration)
        if self.ban_duration < 1:
            raise ConfigError("firewall.ban_duration must be at least 1s")


@dataclass
class ListsConfig:
    allow: List[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    deny: List[str] = field(default_factory=list)
    never_ban: List[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    min_deny_prefix_v4: int = 8
    min_deny_prefix_v6: int = 16

    def __post_init__(self) -> None:
        self.allow = _validate_networks(self.allow, "lists.allow")
        self.deny = _validate_networks(self.deny, "lists.deny")
        self.never_ban = _validate_networks(self.never_ban, "lists.never_ban")
        _range("lists.min_deny_prefix_v4", self.min_deny_prefix_v4, 0, 32)
        _range("lists.min_deny_prefix_v6", self.min_deny_prefix_v6, 0, 128)


@dataclass
class BehaviorConfig:
    enabled: bool = True
    portscan_ports: int = 15
    portscan_window: Any = "10s"
    # A cloud firewall (security group, provider firewall) often lets through only the ports that are open, so
    # a scan shows up as one source sweeping all of them over and over without ever reaching portscan_ports.
    # A source that keeps sweeping (this many new connections while touching a "possible port scan" number of
    # distinct ports, within the window) is a scanner; an uptime monitor checks each service about once a minute.
    portscan_sweep_conns: int = 40
    portscan_sweep_window: Any = "2m"
    portscan_sweep_score: int = 92
    conn_rate_limit: int = 300
    conn_rate_window: Any = "10s"
    http_error_limit: int = 40
    http_error_window: Any = "60s"
    payload_anomaly: bool = True
    max_tracked_sources: int = 100_000
    # Secret/config-file harvesting: one address asking for this many *different* secret or config files
    # (.env, .git/config, config.json, firebase-config.json, ...) within the window is banned. Each probe alone
    # only reaches review; bots grab a dozen in one second.
    secret_probe_limit: int = 5
    secret_probe_window: Any = "60s"  # noqa: S105 - a time window, not a secret
    secret_probe_score: int = 92
    # Exploit scanning: one address whose requests match a signature on this many *different* paths within the
    # window is banned (each probe alone only reaches review). A source that rotates its User-Agent while probing
    # is banned at exploit_probe_ua_limit paths (and that many User-Agents) instead. 0 turns either off.
    exploit_probe_limit: int = 6
    exploit_probe_window: Any = "60s"
    exploit_probe_ua_limit: int = 3
    exploit_probe_score: int = 92

    def __post_init__(self) -> None:
        self.secret_probe_window = parse_duration(self.secret_probe_window)
        self.exploit_probe_window = parse_duration(self.exploit_probe_window)
        _range("engine.behavior.exploit_probe_limit", self.exploit_probe_limit, 0, 10_000)
        _range("engine.behavior.exploit_probe_ua_limit", self.exploit_probe_ua_limit, 0, 10_000)
        _range("engine.behavior.exploit_probe_score", self.exploit_probe_score, 0, 100)
        _range("engine.behavior.secret_probe_limit", self.secret_probe_limit, 0, 10_000)
        _range("engine.behavior.secret_probe_score", self.secret_probe_score, 0, 100)
        self.portscan_window = parse_duration(self.portscan_window)
        self.portscan_sweep_window = parse_duration(self.portscan_sweep_window)
        _range("engine.behavior.portscan_sweep_score", self.portscan_sweep_score, 0, 100)
        _range("engine.behavior.portscan_sweep_conns", self.portscan_sweep_conns, 0, 1_000_000)
        self.conn_rate_window = parse_duration(self.conn_rate_window)
        self.http_error_window = parse_duration(self.http_error_window)
        _range("engine.behavior.portscan_ports", self.portscan_ports, 2, 65535)
        _range("engine.behavior.conn_rate_limit", self.conn_rate_limit, 1, 10_000_000)
        _range("engine.behavior.http_error_limit", self.http_error_limit, 1, 10_000_000)
        _range("engine.behavior.max_tracked_sources", self.max_tracked_sources, 100, 10_000_000)


@dataclass
class EngineConfig:
    block_threshold: int = 90
    review_threshold: int = 50
    auto_ban: bool = True
    # A source address is proven only after a completed TCP handshake. Evidence from packets whose source can be
    # forged (UDP, a TCP SYN) drops those packets but does not ban the address, or anyone could get any address
    # banned by sending one packet in its name. true = ban on such evidence too.
    ban_unverified_sources: bool = False
    rules_enabled: bool = True
    custom_rules_dir: str = "/etc/port-authority/rules.d"
    model_enabled: bool = True
    model_path: str = ""
    model_max_score: int = 85
    model_max_chars: int = 1024
    max_payload_bytes: int = 4096
    review_action: str = "none"
    throttle_duration: Any = "1h"
    throttle_rate: str = "6/minute"
    behavior: Any = field(default_factory=dict)

    def __post_init__(self) -> None:
        _range("engine.block_threshold", self.block_threshold, 1, 100)
        _range("engine.review_threshold", self.review_threshold, 1, 100)
        if self.review_threshold > self.block_threshold:
            raise ConfigError("engine.review_threshold must be <= engine.block_threshold")
        _range("engine.model_max_score", self.model_max_score, 0, 100)
        _range("engine.model_max_chars", self.model_max_chars, 64, 65536)
        _range("engine.max_payload_bytes", self.max_payload_bytes, 64, 65536)
        if self.review_action not in ("none", "throttle"):
            raise ConfigError("engine.review_action must be 'none' or 'throttle'")
        self.throttle_duration = parse_duration(self.throttle_duration)
        self.throttle_rate = parse_rate(self.throttle_rate, "engine.throttle_rate")
        if isinstance(self.behavior, dict):
            self.behavior = _section(BehaviorConfig, self.behavior, "engine.behavior")


@dataclass
class NfqueueConfig:
    enabled: bool = True


@dataclass
class WeblogConfig:
    # A file, or a glob such as "/var/log/containers/ingress-nginx-controller-*_ingress-nginx_*.log"
    # (Kubernetes: one file per container, new pods are picked up as they start)
    path: str = ""
    format: str = "combined"
    enabled: bool = True
    port: int = 443
    from_start: bool = False
    json_fields: Dict[str, str] = field(default_factory=dict)
    # Container runtime log lines wrap the application's line: "cri" (containerd, CRI-O),
    # "docker" (json-file driver), "none", or "auto" (detected per line)
    wrapper: str = "auto"
    rescan: Any = "10s"  # how often a glob is re-read for new files
    # Reverse proxies / CDNs whose requests carry the real visitor address in a forwarded field. "cloudflare"
    # stands for Cloudflare's published ranges. A request from one of these is judged by the forwarded address;
    # without one, it is still inspected but the proxy's own address is never banned.
    trusted_proxies: List[str] = field(default_factory=lambda: ["cloudflare"])
    # combined format: which extra quoted field after the user agent holds the forwarded address (1 = the first),
    # e.g. nginx: log_format pa '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
    #                           '"$http_referer" "$http_user_agent" "$http_cf_connecting_ip"';
    forwarded_field: int = 1

    def __post_init__(self) -> None:
        if not self.path:
            raise ConfigError("[[sensors.weblog]] entries need a 'path'")
        if self.format not in ("combined", "json"):
            raise ConfigError("sensors.weblog.format must be 'combined' or 'json'")
        _range("sensors.weblog.port", self.port, 1, 65535)
        if self.wrapper not in ("auto", "cri", "docker", "none"):
            raise ConfigError("sensors.weblog.wrapper must be auto, cri, docker or none")
        self.rescan = parse_duration(self.rescan)
        _range("sensors.weblog.rescan", self.rescan, 1, 3600)
        _range("sensors.weblog.forwarded_field", self.forwarded_field, 1, 20)
        from .proxies import ProxyConfigError, expand
        try:
            expand(self.trusted_proxies)
        except ProxyConfigError as exc:
            raise ConfigError(f"sensors.weblog.trusted_proxies: {exc}") from None


@dataclass
class HoneypotConfig:
    enabled: bool = False
    ports: List[int] = field(default_factory=lambda: [23, 2323, 135, 445, 1433, 3389, 5900, 5985])
    bind: str = "::"
    score: int = 95
    ban_duration: Any = "24h"
    capture_bytes: int = 512
    read_timeout: float = 3.0

    def __post_init__(self) -> None:
        if not isinstance(self.ports, list) or not self.ports:
            raise ConfigError("sensors.honeypot.ports must be a non-empty list")
        for p in self.ports:
            _range("sensors.honeypot.ports", p, 1, 65535)
        _range("sensors.honeypot.score", self.score, 1, 100)
        _range("sensors.honeypot.capture_bytes", self.capture_bytes, 0, 65536)
        _range("sensors.honeypot.read_timeout", self.read_timeout, 0.1, 60)
        self.ban_duration = parse_duration(self.ban_duration)


AUTHLOG_SERVICES = ("sshd", "postfix", "dovecot")


@dataclass
class AuthlogConfig:
    enabled: bool = True
    source: str = "auto"  # auto | journald | file
    paths: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=lambda: ["sshd"])
    max_failures: int = 5
    window: Any = "10m"
    # a second, long window for attackers who pace their guesses to stay under max_failures/window
    # (e.g. one SMTP AUTH attempt every 30 minutes). 0 turns it off.
    slow_max_failures: int = 10
    slow_window: Any = "24h"
    invalid_user_weight: int = 2
    score: int = 92
    alert_on_success_after_failures: int = 3
    custom_patterns: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.source not in ("auto", "journald", "file"):
            raise ConfigError("sensors.authlog.source must be auto, journald or file")
        bad = [x for x in self.services if x not in AUTHLOG_SERVICES]
        if bad:
            raise ConfigError(f"sensors.authlog.services: unknown {bad}; choose from {AUTHLOG_SERVICES}")
        _range("sensors.authlog.max_failures", self.max_failures, 1, 10_000)
        _range("sensors.authlog.invalid_user_weight", self.invalid_user_weight, 1, 100)
        _range("sensors.authlog.score", self.score, 1, 100)
        _range("sensors.authlog.alert_on_success_after_failures", self.alert_on_success_after_failures, 0, 10_000)
        self.window = parse_duration(self.window)
        _range("sensors.authlog.slow_max_failures", self.slow_max_failures, 0, 100_000)
        self.slow_window = parse_duration(self.slow_window)
        _range("sensors.authlog.slow_window", self.slow_window, 60, 30 * 86400)
        if self.slow_max_failures and self.slow_window <= self.window:
            raise ConfigError("sensors.authlog.slow_window must be longer than window")
        for pat in self.custom_patterns:
            try:
                compiled = re.compile(pat)
            except re.error as exc:
                raise ConfigError(f"sensors.authlog.custom_patterns: {exc}") from None
            if "ip" not in compiled.groupindex:
                raise ConfigError("sensors.authlog.custom_patterns need a (?P<ip>...) group")


@dataclass
class SensorsConfig:
    nfqueue: Any = field(default_factory=dict)
    weblog: Any = field(default_factory=list)
    honeypot: Any = field(default_factory=dict)
    authlog: Any = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.nfqueue, dict):
            self.nfqueue = _section(NfqueueConfig, self.nfqueue, "sensors.nfqueue")
        if isinstance(self.honeypot, dict):
            self.honeypot = _section(HoneypotConfig, self.honeypot, "sensors.honeypot")
        if isinstance(self.authlog, dict):
            self.authlog = _section(AuthlogConfig, self.authlog, "sensors.authlog")
        if not isinstance(self.weblog, list):
            raise ConfigError("sensors.weblog must be an array of tables ([[sensors.weblog]])")
        self.weblog = [
            w if isinstance(w, WeblogConfig) else _section(WeblogConfig, w, "sensors.weblog")
            for w in self.weblog
        ]


@dataclass
class LLMConfig:
    enabled: bool = False
    provider: str = "anthropic"
    model: str = ""
    base_url: str = ""
    timeout: int = 20
    max_requests_per_minute: int = 20
    daily_request_budget: int = 2000
    auto_block: bool = False
    auto_block_confidence: float = 0.9
    review_blocked: bool = False
    send_payload: bool = True
    send_source_ip: bool = False
    redact: bool = True
    max_payload_chars: int = 2000
    cache_ttl: Any = "1h"
    # ---- cost guard (applies to every LLM feature) ----
    max_output_tokens: int = 400
    max_input_tokens: int = 3000
    daily_token_budget: int = 300_000
    monthly_token_budget: int = 5_000_000
    monthly_cost_limit: float = 0.0  # USD; 0 = off (needs both prices below)
    price_per_million_input: float = 0.0
    price_per_million_output: float = 0.0
    per_source_hourly_requests: int = 3
    interactive_reserve: float = 0.2
    breaker_errors: int = 5
    breaker_cooldown: Any = "10m"
    budget_alert_percent: List[int] = field(default_factory=lambda: [50, 80, 100])

    def __post_init__(self) -> None:
        if self.provider not in PROVIDERS:
            raise ConfigError(f"llm.provider must be one of {PROVIDERS}, got {self.provider!r}")
        if not self.model:
            self.model = DEFAULT_MODELS.get(self.provider, "")
        if self.enabled and not self.model:
            raise ConfigError(f"llm.model must be set for provider {self.provider!r}")
        if self.provider == "openai_compatible" and self.enabled and not self.base_url:
            raise ConfigError("llm.base_url is required for provider 'openai_compatible'")
        _range("llm.timeout", self.timeout, 1, 300)
        _range("llm.max_requests_per_minute", self.max_requests_per_minute, 1, 100_000)
        _range("llm.daily_request_budget", self.daily_request_budget, 1, 10_000_000)
        _range("llm.auto_block_confidence", self.auto_block_confidence, 0.0, 1.0)
        _range("llm.max_payload_chars", self.max_payload_chars, 100, 50_000)
        self.cache_ttl = parse_duration(self.cache_ttl)
        _range("llm.max_output_tokens", self.max_output_tokens, 64, 8192)
        _range("llm.max_input_tokens", self.max_input_tokens, 256, 200_000)
        _range("llm.daily_token_budget", self.daily_token_budget, 1000, 10_000_000_000)
        _range("llm.monthly_token_budget", self.monthly_token_budget, 1000, 100_000_000_000)
        if self.monthly_token_budget < self.daily_token_budget:
            raise ConfigError("llm.monthly_token_budget must be >= llm.daily_token_budget")
        _range("llm.monthly_cost_limit", self.monthly_cost_limit, 0, 1_000_000)
        _range("llm.price_per_million_input", self.price_per_million_input, 0, 100_000)
        _range("llm.price_per_million_output", self.price_per_million_output, 0, 100_000)
        if self.monthly_cost_limit and not (self.price_per_million_input and self.price_per_million_output):
            raise ConfigError("llm.monthly_cost_limit needs llm.price_per_million_input and "
                              "llm.price_per_million_output (check your provider's current pricing)")
        _range("llm.per_source_hourly_requests", self.per_source_hourly_requests, 1, 10_000)
        _range("llm.interactive_reserve", self.interactive_reserve, 0.0, 0.9)
        _range("llm.breaker_errors", self.breaker_errors, 1, 1000)
        self.breaker_cooldown = parse_duration(self.breaker_cooldown)
        for pct in self.budget_alert_percent:
            _range("llm.budget_alert_percent", pct, 1, 100)


@dataclass
class AuthConfig:
    admin_group: str = "port-authority-admin"
    viewer_group: str = "port-authority"
    require_sudo_for_admin: bool = False
    root_only_commands: List[str] = field(
        default_factory=lambda: ["llm.set_key", "llm.delete_key", "firewall.teardown", "secret.set",
                                 "secret.delete", "hub.enroll"]
    )


_RATE_RE = re.compile(r"^(\d+)/(second|minute|hour|day)$")


def parse_rate(value: str, where: str = "rate") -> str:
    """Validate an nftables-style rate such as '10/minute'."""
    if not isinstance(value, str) or not _RATE_RE.fullmatch(value.strip()):
        raise ConfigError(f"{where} must look like '10/minute' (units: second, minute, hour, day)")
    if int(value.split("/")[0]) < 1:
        raise ConfigError(f"{where} must be at least 1")
    return value.strip()


@dataclass
class EscalationConfig:
    enabled: bool = True
    durations: List[Any] = field(default_factory=lambda: ["1h", "24h", "7d"])
    permanent_after: int = 4
    window: Any = "30d"

    def __post_init__(self) -> None:
        if not self.durations:
            raise ConfigError("escalation.durations must not be empty")
        self.durations = [parse_duration(d) for d in self.durations]
        _range("escalation.permanent_after", self.permanent_after, 0, 1000)
        self.window = parse_duration(self.window)


INTEL_PRESETS = ("spamhaus_drop", "firehol_level1", "feodo_c2")


@dataclass
class IntelFeedConfig:
    name: str = ""
    url: str = ""
    format: str = "auto"  # auto | plain | json | dshield
    direction: str = "inbound"  # inbound | outbound | both
    enabled: bool = True
    # HTTP Basic Auth "user:password" kept in secrets.toml [integrations] under this name, e.g. for a
    # CrowdSec Console "Raw IP List" integration (docs/crowdsec.md)
    auth_secret: str = ""
    refresh: Any = ""  # per-feed refresh; default: intel.refresh (24h for CrowdSec Console endpoints)

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z0-9_]{1,40}", self.name or ""):
            raise ConfigError("intel.custom feeds need a name of lowercase letters, digits, underscores")
        if not self.url.startswith(("https://", "file://")):
            raise ConfigError(f"intel feed {self.name}: url must be https:// (or file:// for local lists)")
        if self.format not in ("auto", "plain", "json", "dshield"):
            raise ConfigError(f"intel feed {self.name}: format must be auto, plain, json or dshield")
        if self.direction not in ("inbound", "outbound", "both"):
            raise ConfigError(f"intel feed {self.name}: direction must be inbound, outbound or both")
        if self.auth_secret and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.auth_secret):
            raise ConfigError(f"intel feed {self.name}: auth_secret is the name of a secret, not the secret itself")
        if self.auth_secret and not self.url.startswith("https://"):
            raise ConfigError(f"intel feed {self.name}: credentials are only sent over https://")
        crowdsec_console = urllib.parse.urlparse(self.url).hostname == "admin.api.crowdsec.net"
        if self.refresh in ("", None):
            self.refresh = 86400 if crowdsec_console else 0  # 0 = use intel.refresh
        else:
            self.refresh = parse_duration(self.refresh)
            if self.refresh < 3600:
                raise ConfigError(f"intel feed {self.name}: refresh must be at least 1h")


@dataclass
class IntelConfig:
    enabled: bool = False
    feeds: List[str] = field(default_factory=lambda: ["spamhaus_drop"])
    custom: Any = field(default_factory=list)
    refresh: Any = "12h"
    max_entries: int = 300_000
    timeout: int = 30

    def __post_init__(self) -> None:
        bad = [f for f in self.feeds if f not in INTEL_PRESETS]
        if bad:
            raise ConfigError(f"intel.feeds: unknown preset(s) {bad}; choose from {INTEL_PRESETS} or use [[intel.custom]]")
        self.custom = [c if isinstance(c, IntelFeedConfig) else _section(IntelFeedConfig, c, "intel.custom")
                       for c in self.custom]
        self.refresh = parse_duration(self.refresh)
        if self.refresh < 3600:
            raise ConfigError("intel.refresh must be at least 1h (feed operators rate-limit downloads)")
        _range("intel.max_entries", self.max_entries, 100, 5_000_000)
        _range("intel.timeout", self.timeout, 5, 600)


@dataclass
class CrowdSecConfig:
    """Use the ban decisions of your CrowdSec Security Engine (docs/crowdsec.md). Read-only bouncer key:
    secrets.toml [integrations] crowdsec_bouncer_key."""
    enabled: bool = False
    lapi_url: str = "http://127.0.0.1:8080"
    interval: Any = "30s"
    origins: List[str] = field(default_factory=list)  # empty = all; e.g. ["crowdsec", "cscli", "CAPI", "lists"]
    max_entries: int = 300_000
    timeout: int = 20

    def __post_init__(self) -> None:
        from .crowdsec import CrowdSecError, check_url
        try:
            check_url(self.lapi_url)
        except CrowdSecError as exc:
            raise ConfigError(str(exc)) from None
        self.interval = parse_duration(self.interval)
        _range("crowdsec.interval", self.interval, 10, 3600)
        for o in self.origins:
            if not re.fullmatch(r"[A-Za-z0-9_:.-]{1,40}", o):
                raise ConfigError(f"crowdsec.origins: invalid origin {o!r}")
        _range("crowdsec.max_entries", self.max_entries, 100, 5_000_000)
        _range("crowdsec.timeout", self.timeout, 2, 300)


@dataclass
class GeoConfig:
    enabled: bool = False
    country_url: str = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/{family}-aggregated.txt"
    asn_url: str = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
    block_countries: List[str] = field(default_factory=list)
    block_asns: List[int] = field(default_factory=list)
    allow_only_countries: List[str] = field(default_factory=list)
    allow_only_ports: List[int] = field(default_factory=lambda: [22])
    refresh: Any = "7d"
    mmdb_path: str = ""

    def __post_init__(self) -> None:
        for name in ("block_countries", "allow_only_countries"):
            values = [str(c).strip().lower() for c in getattr(self, name)]
            bad = [c for c in values if not re.fullmatch(r"[a-z]{2}", c)]
            if bad:
                raise ConfigError(f"geo.{name}: use two-letter ISO country codes, got {bad}")
            setattr(self, name, values)
        for asn in self.block_asns:
            _range("geo.block_asns", asn, 1, 4_294_967_295)
        for p in self.allow_only_ports:
            _range("geo.allow_only_ports", p, 1, 65535)
        if self.allow_only_countries and not self.allow_only_ports:
            raise ConfigError("geo.allow_only_ports must list the ports the country restriction applies to")
        self.refresh = parse_duration(self.refresh)


@dataclass
class RateLimitConfig:
    ports: List[Any] = field(default_factory=list)
    protocol: str = "tcp"
    rate: str = "20/minute"
    burst: int = 10
    per_source: bool = True

    def __post_init__(self) -> None:
        self.ports = parse_ports(self.ports)  # type: ignore[assignment]
        if self.ports == "all":
            raise ConfigError("[[ratelimit]] ports must be explicit (rate limiting 'all' ports is too risky)")
        if self.protocol not in ("tcp", "udp"):
            raise ConfigError("[[ratelimit]] protocol must be tcp or udp")
        self.rate = parse_rate(self.rate, "[[ratelimit]] rate")
        _range("[[ratelimit]] burst", self.burst, 1, 100_000)


@dataclass
class FastpathConfig:
    mode: str = "off"  # off | nft-ingress | xdp
    interfaces: List[str] = field(default_factory=list)
    xdp_object: str = "/opt/port-authority/xdp/pa_xdp.o"
    xdp_mode: str = "native"  # native | generic
    bpftool: str = "bpftool"

    def __post_init__(self) -> None:
        if self.mode not in ("off", "nft-ingress", "xdp"):
            raise ConfigError("fastpath.mode must be off, nft-ingress or xdp")
        if self.mode != "off" and not self.interfaces:
            raise ConfigError("fastpath.interfaces must list the network interfaces (e.g. ['eth0'])")
        for i in self.interfaces:
            if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,15}", i):
                raise ConfigError(f"fastpath.interfaces: invalid interface name {i!r}")
        if self.xdp_mode not in ("native", "generic"):
            raise ConfigError("fastpath.xdp_mode must be native or generic")


ALERT_EVENTS = ("ban", "honeypot", "auth_bruteforce", "auth_success_after_failures", "outbound", "llm_malicious",
                "high_score", "intel_error", "digest", "fleet_error", "llm_budget", "runtime", "runtime_block",
                "deception", "incident", "campaign", "patch_proposed", "dns", "cve", "playbook", "fim", "malware", "scenario",
                "k8s_policy", "compliance", "api", "edge", "shield", "mode", "update", "dos", "autonomy", "hotpatch",
                "storage", "inventory")
CHANNEL_TYPES = ("slack", "discord", "ntfy", "telegram", "email", "webhook")


@dataclass
class AlertChannelConfig:
    type: str = ""
    name: str = ""
    url: str = ""
    secret: str = ""
    events: List[str] = field(default_factory=list)
    topic: str = ""
    chat_id: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    starttls: bool = True
    mail_from: str = ""
    mail_to: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.type not in CHANNEL_TYPES:
            raise ConfigError(f"[[alerts.channels]] type must be one of {CHANNEL_TYPES}")
        self.name = self.name or self.type
        bad = [e for e in self.events if e not in ALERT_EVENTS]
        if bad:
            raise ConfigError(f"alerts channel {self.name}: unknown events {bad}")
        if self.type == "email":
            if not (self.smtp_host and self.mail_from and self.mail_to):
                raise ConfigError(f"alerts channel {self.name}: email needs smtp_host, mail_from and mail_to")
        elif self.type == "telegram":
            if not (self.secret and self.chat_id):
                raise ConfigError(f"alerts channel {self.name}: telegram needs secret (bot token) and chat_id")
        elif self.type == "ntfy":
            if not (self.topic or self.url):
                raise ConfigError(f"alerts channel {self.name}: ntfy needs topic (and optionally url)")
        elif not (self.url or self.secret):
            raise ConfigError(f"alerts channel {self.name}: set url or secret (name of a stored webhook URL)")
        if self.url and not self.url.startswith(("https://", "http://")):
            raise ConfigError(f"alerts channel {self.name}: url must be http(s)")


@dataclass
class AlertsConfig:
    enabled: bool = False
    min_score: int = 90
    events: List[str] = field(default_factory=lambda: [
        "ban", "honeypot", "auth_bruteforce", "auth_success_after_failures", "outbound", "llm_malicious",
        "intel_error", "digest", "fleet_error", "llm_budget", "runtime", "runtime_block", "deception", "incident",
        "campaign", "patch_proposed", "dns", "cve", "playbook", "fim", "malware", "scenario", "k8s_policy", "compliance", "api",
        "edge", "shield", "mode", "update", "dos", "autonomy", "hotpatch", "inventory"])
    rate_limit_per_minute: int = 10
    channels: Any = field(default_factory=list)

    def __post_init__(self) -> None:
        bad = [e for e in self.events if e not in ALERT_EVENTS]
        if bad:
            raise ConfigError(f"alerts.events: unknown {bad}; choose from {ALERT_EVENTS}")
        _range("alerts.min_score", self.min_score, 1, 100)
        _range("alerts.rate_limit_per_minute", self.rate_limit_per_minute, 1, 10_000)
        self.channels = [c if isinstance(c, AlertChannelConfig) else _section(AlertChannelConfig, c, "alerts.channels")
                         for c in self.channels]


@dataclass
class ExportConfig:
    type: str = "jsonl"  # jsonl | syslog
    path: str = "/var/log/port-authority/events.jsonl"
    max_bytes: int = 50_000_000
    backups: int = 5
    address: str = "/dev/log"  # syslog: /dev/log, udp://host:514, tcp://host:514
    format: str = "json"  # json | cef | ecs
    include: List[str] = field(default_factory=lambda: ["event", "ban", "audit"])

    def __post_init__(self) -> None:
        if self.type not in ("jsonl", "syslog"):
            raise ConfigError("[[export]] type must be jsonl or syslog")
        if self.format not in ("json", "cef", "ecs"):
            raise ConfigError("[[export]] format must be json, cef or ecs")
        if self.type == "syslog" and not (self.address.startswith(("udp://", "tcp://", "/"))):
            raise ConfigError("[[export]] syslog address must be /dev/log, udp://host:port or tcp://host:port")
        bad = [i for i in self.include if i not in ("event", "ban", "audit")]
        if bad:
            raise ConfigError(f"[[export]] include: unknown {bad}")
        _range("[[export]] max_bytes", self.max_bytes, 1_000_000, 10_000_000_000)
        _range("[[export]] backups", self.backups, 0, 100)


def _listen(value: str, where: str) -> str:
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit() or not 0 <= int(port) <= 65535 or not host:
        raise ConfigError(f"{where} must look like 127.0.0.1:9877 or [::1]:9877")
    return value


@dataclass
class MetricsConfig:
    enabled: bool = False
    listen: str = "127.0.0.1:9877"
    allow: List[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])

    def __post_init__(self) -> None:
        _listen(self.listen, "metrics.listen")
        self.allow = _validate_networks(self.allow, "metrics.allow")


@dataclass
class DigestConfig:
    # On by default: a daily plain-text summary saved under state_dir/digests (and sent to any alert channel).
    enabled: bool = True
    time: str = "08:00"
    hours: int = 24
    use_llm: bool = True

    def __post_init__(self) -> None:
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", self.time):
            raise ConfigError("digest.time must be HH:MM (24h, local time)")
        _range("digest.hours", self.hours, 1, 24 * 31)


@dataclass
class FeedbackConfig:
    collect_llm_labels: bool = True
    llm_label_confidence: float = 0.9
    # LLM "benign" verdicts wait for an admin (port-authority feedback pending) before they can train the model
    llm_benign_needs_review: bool = True

    def __post_init__(self) -> None:
        _range("feedback.llm_label_confidence", self.llm_label_confidence, 0.5, 1.0)


_JA4_RE = re.compile(r"^[tqd][0-9s][0-9a-z][di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")


@dataclass
class JA4Config:
    enabled: bool = True
    block: List[str] = field(default_factory=list)
    flag: List[str] = field(default_factory=list)
    flag_score: int = 60

    def __post_init__(self) -> None:
        for name in ("block", "flag"):
            values = [v.strip().lower() for v in getattr(self, name)]
            bad = [v for v in values if not _JA4_RE.fullmatch(v)]
            if bad:
                raise ConfigError(f"ja4.{name}: not valid JA4 fingerprints: {bad}")
            setattr(self, name, values)
        _range("ja4.flag_score", self.flag_score, 1, 100)


@dataclass
class OutboundConfig:
    enabled: bool = False
    mode: str = "monitor"  # monitor | block
    queue_num: int = 1
    protocols: List[str] = field(default_factory=lambda: ["tcp"])
    service_users: List[str] = field(default_factory=lambda: ["www-data", "nginx", "apache", "http", "nobody"])
    service_allowed_ports: List[int] = field(default_factory=lambda: [53, 80, 443, 123])
    suspicious_ports: List[int] = field(default_factory=lambda: [1337, 4444, 5555, 6666, 6667, 31337, 9001, 9050])
    fanout_limit: int = 50
    block_duration: Any = "24h"

    def __post_init__(self) -> None:
        if self.mode not in ("monitor", "block"):
            raise ConfigError("outbound.mode must be monitor or block")
        _range("outbound.queue_num", self.queue_num, 0, 65535)
        if not self.protocols or any(p not in ("tcp", "udp") for p in self.protocols):
            raise ConfigError("outbound.protocols must be a subset of ['tcp', 'udp']")
        for p in self.service_allowed_ports + self.suspicious_ports:
            _range("outbound ports", p, 1, 65535)
        _range("outbound.fanout_limit", self.fanout_limit, 2, 1_000_000)
        self.block_duration = parse_duration(self.block_duration)


@dataclass
class DashboardConfig:
    enabled: bool = False
    listen: str = "127.0.0.1:9878"
    tls_cert: str = ""
    tls_key: str = ""
    session_ttl: Any = "12h"
    allow: List[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])

    def __post_init__(self) -> None:
        _listen(self.listen, "dashboard.listen")
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ConfigError("dashboard.tls_cert and dashboard.tls_key must be set together")
        self.session_ttl = parse_duration(self.session_ttl)
        self.allow = _validate_networks(self.allow, "dashboard.allow")


@dataclass
class FleetConfig:
    enabled: bool = False
    node_name: str = ""
    listen: str = "0.0.0.0:9879"
    peers: List[str] = field(default_factory=list)
    allowed_sources: List[str] = field(default_factory=list)
    share_bans: bool = True
    accept_bans: bool = True
    max_bans_per_minute: int = 120
    max_ban_duration: Any = "7d"
    tls_cert: str = ""
    tls_key: str = ""
    ca_file: str = ""
    sync_interval: Any = "10m"

    def __post_init__(self) -> None:
        _listen(self.listen, "fleet.listen")
        for peer in self.peers:
            if not peer.startswith(("https://", "http://")):
                raise ConfigError(f"fleet.peers: {peer!r} must be an http(s) URL")
        self.allowed_sources = _validate_networks(self.allowed_sources, "fleet.allowed_sources")
        if self.enabled and not self.allowed_sources:
            raise ConfigError("fleet.allowed_sources must list the peer addresses allowed to connect")
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ConfigError("fleet.tls_cert and fleet.tls_key must be set together")
        _range("fleet.max_bans_per_minute", self.max_bans_per_minute, 1, 100_000)
        self.max_ban_duration = parse_duration(self.max_ban_duration)
        self.sync_interval = parse_duration(self.sync_interval)
        if not self.node_name:
            import socket
            self.node_name = socket.gethostname()[:63]


@dataclass
class RuntimeConfig:
    enabled: bool = True
    # What happens to a detection scoring block_score or more, in enforce mode (monitor mode only reports
    # "would block"): "block" freezes the process and what it started, asks at the desktop when a desktop
    # agent is running (Allow / Block once / Block permanently), and otherwise kills it and alerts.
    # "alert" only reports. See runtime_guard.py.
    action: str = "block"
    block_score: int = 90
    # Nothing is blocked for this long after the first start; programs that services start in that time
    # are learned as normal for this machine (whatever its web server, database, panel or apps).
    learn_period: Any = "24h"
    prompt: bool = True            # ask at the desktop when someone is logged in there
    prompt_timeout: Any = "60s"    # no answer in time counts as "Block once"
    # Never stopped, whatever they do (matched against the program file name and the process name).
    protect_processes: List[str] = field(default_factory=lambda: [
        "systemd", "init", "sshd", "port-authority", "dbus-daemon", "systemd-journald", "containerd", "dockerd",
        "kubelet", "Xorg", "Xwayland", "gnome-shell", "kwin_*", "plasmashell", "login", "agetty"])
    service_processes: List[str] = field(default_factory=lambda: [
        "nginx", "apache2", "httpd", "php-fpm*", "php-cgi*", "lsphp*", "java", "node", "tomcat*", "mysqld",
        "mariadbd", "postgres", "redis-server", "mongod", "memcached", "named", "exim*", "vsftpd", "proftpd",
        "dovecot", "smtpd", "uwsgi", "gunicorn*", "puma*", "unicorn*", "caddy", "traefik", "haproxy"])
    service_users: List[str] = field(default_factory=lambda: ["www-data", "nginx", "apache", "http", "nobody",
                                                               "tomcat", "mysql", "postgres", "redis"])
    suspicious_children: List[str] = field(default_factory=lambda: [
        "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "python*", "perl", "ruby", "nc", "ncat", "netcat",
        "socat", "curl", "wget", "telnet", "base64", "whoami", "id", "uname", "mkfifo", "crontab", "nohup", "openssl"])
    allowed: List[str] = field(default_factory=lambda: ["php-fpm*:/usr/sbin/sendmail", "postgres:/usr/bin/pg_*",
                                                         "exim*:/usr/sbin/exim*"])
    # A shell run as a service user (www-data, nobody...) by one of these is a scheduled job or an admin
    # session (cron, su, sudo, ssh), not an exploited service. Checked only when the parent is a service by
    # its user alone: a shell started under nginx, php-fpm etc. is always reported.
    launchers: List[str] = field(default_factory=lambda: [
        "cron", "crond", "anacron", "atd", "sudo", "su", "runuser", "sshd", "login", "systemd-run"])
    # Coding agents (Claude Code, Codex, Gemini CLI...) run shells for their user all the time; they are not
    # network services even when they run as `node`. Matched against the process name, the program and the
    # path parts of its first arguments (node .../@anthropic-ai/claude-code/cli.js).
    agent_processes: List[str] = field(default_factory=lambda: [
        "claude", "claude-code", "codex", "gemini", "gemini-cli", "cursor-agent", "aider", "opencode", "goose",
        "copilot", "crush", "qwen-code"])
    # Package managers: not services either. What their install scripts run is judged instead (a dependency
    # an attacker controls, by typosquatting, a re-registered abandoned name or a hijacked account, runs here).
    package_managers: List[str] = field(default_factory=lambda: [
        "npm", "npx", "pnpm", "yarn", "bun", "pip", "pip3", "pip3.*", "uv", "pipx", "poetry", "pdm", "cargo", "gem",
        "bundle", "composer"])
    install_downloaders: List[str] = field(default_factory=lambda: [
        "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp"])
    install_score: int = 85        # an install script runs a downloader (reported)
    install_exec_score: int = 92   # ...and pipes it to a shell, or opens /dev/tcp, or decodes and runs base64 (blocked)
    # executing from these (attacker-writable) directories is suspicious; paths are only compared, never used
    temp_dirs: List[str] = field(default_factory=lambda: ["/tmp/", "/var/tmp/", "/dev/shm/"])  # noqa: S108
    temp_exec_score: int = 80
    score: int = 95
    # In-memory attacks seen through kernel process events (no new program needed)
    # Legitimate programs that run from memory (memfd), by memfd name: container runtimes, .NET double-mapping.
    # Add your own monitoring/security agents here if they do the same.
    allowed_memfd: List[str] = field(default_factory=lambda: [
        "runc_cloned*", "crun*", "youki*", "doublemapper*", "containerd-shim*"])
    privesc_score: int = 95       # a non-root process becomes root without exec (kernel/in-process exploit)
    injection_score: int = 90     # a process attaches to a service as a debugger would (code injection)
    masquerade_score: int = 90    # a user process renames itself to look like a kernel thread or a daemon
    debuggers: List[str] = field(default_factory=lambda: [
        "gdb", "strace", "ltrace", "lldb", "perf", "rr", "gcore", "valgrind", "py-spy", "pstack", "eu-stack",
        "systemd-coredump", "apport", "abrt-hook-ccpp", "criu", "bpftrace", "sysdig"])
    masquerade_names: List[str] = field(default_factory=lambda: [
        "sshd", "systemd", "systemd-*", "cron", "crond", "dbus-daemon", "rsyslogd", "nginx", "apache2", "httpd",
        "mysqld", "postgres", "init", "agetty", "udevd", "containerd", "dockerd", "kubelet", "port-authority"])

    def __post_init__(self) -> None:
        for name in ("privesc_score", "injection_score", "masquerade_score", "install_score", "install_exec_score"):
            _range(f"runtime.{name}", getattr(self, name), 0, 100)
        for entry in self.allowed:
            if ":" not in entry:
                raise ConfigError(f"runtime.allowed entries look like 'parent_glob:child_path_glob', got {entry!r}")
        _range("runtime.score", self.score, 1, 100)
        _range("runtime.temp_exec_score", self.temp_exec_score, 0, 100)
        _range("runtime.block_score", self.block_score, 1, 100)
        if self.action not in ("block", "alert"):
            raise ConfigError(f"runtime.action must be 'block' or 'alert', got {self.action!r}")
        self.learn_period = parse_duration(self.learn_period)
        self.prompt_timeout = max(5, min(parse_duration(self.prompt_timeout), 600))


@dataclass
class MemoryConfig:
    """Periodic memory-map scans of service processes (in-memory / fileless attacks)."""
    enabled: bool = True
    interval: Any = "30s"
    learn_period: Any = "1h"       # unusual-but-legitimate memory is learned per program during this time
    max_processes: int = 500
    # Programs with JIT compilers legitimately create executable memory at run time
    jit_processes: List[str] = field(default_factory=lambda: [
        "java", "node", "nodejs", "dotnet", "mono*", "pypy*", "luajit", "ruby", "php-fpm*", "php-cgi*", "lsphp*",
        "chrome*", "chromium*", "firefox*", "electron", "code", "deno", "bun", "qemu*", "beam.smp", "erl*"])
    memfd_score: int = 90          # executable code mapped from an in-memory file
    deleted_score: int = 90        # executable code mapped from a deleted file outside system directories
    untrusted_lib_score: int = 85  # library loaded from /tmp, /dev/shm, home directories ...
    anon_exec_score: int = 80      # writable+executable memory the program never had while learning
    preload_score: int = 90        # LD_PRELOAD in a service, or a changed /etc/ld.so.preload
    listen_score: int = 80         # a service starts listening on a port it never used (bind shell)
    check_listening: bool = True

    def __post_init__(self) -> None:
        self.interval = parse_duration(self.interval)
        if not 5 <= self.interval <= 3600:
            raise ConfigError("memory.interval must be 5s-1h")
        self.learn_period = parse_duration(self.learn_period)
        _range("memory.max_processes", self.max_processes, 1, 100_000)
        for name in ("memfd_score", "deleted_score", "untrusted_lib_score", "anon_exec_score", "preload_score",
                     "listen_score"):
            _range(f"memory.{name}", getattr(self, name), 0, 100)


@dataclass
class EbpfConfig:
    """The pa-ebpf agent: real-time in-memory attack detection and optional kernel-level blocking."""
    enabled: bool = True
    binary: str = ""               # default: search /usr/lib/port-authority, /usr/libexec/port-authority, PATH
    # Kernel-level blocking. "auto": on by itself where the BPF LSM is loaded, once learn_period is over, in
    # selective and enforce mode. true: always where the BPF LSM is loaded. false: never.
    block: Any = "auto"
    learn_period: Any = "1h"
    sync_interval: Any = "10s"     # how often watched processes are refreshed
    sensitive_paths: List[str] = field(default_factory=lambda: [
        "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/ssh_host_", "/root/", "/etc/ld.so.preload",
        "/etc/cron", "/var/spool/cron", "/etc/systemd/system/", "/lib/systemd/system/", "/etc/profile.d/",
        "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock",
        "/run/crio/crio.sock", "/etc/kubernetes/",
        "/var/lib/kubelet/", "/proc/kcore", "/dev/mem", "/boot/", "/etc/pam.d/", "/etc/security/"])
    shellcode_score: int = 95      # code in anonymous memory asked for executable memory
    execmem_score: int = 80        # new executable anonymous memory in a non-JIT service (after learning)
    memfd_score: int = 90
    inject_score: int = 95         # another process read/wrote a service's memory or ptrace-attached
    creds_score: int = 95          # commit_creds made a non-root task root without a setuid program
    file_score: int = 85           # a service opened a sensitive file it never opened while learning
    persistence_score: int = 90    # ...and opened it for writing (cron, systemd, ssh keys, preload)
    connect_score: int = 70        # a service connected somewhere it never did while learning
    # Site boundaries: a process of one site's user opening files in another site's folders (sites.py).
    site_boundaries: bool = True   # report crossings (sites are found by themselves; see port-authority ebpf sites)
    site_block: bool = False       # also refuse them in the kernel (needs block = true/"auto" active and the BPF LSM)
    site_score: int = 90
    sites: List[str] = field(default_factory=list)        # more sites: "user:/path/"
    site_shared: List[str] = field(default_factory=list)  # folders every site may use, even inside a site
    site_allow: List[str] = field(default_factory=list)   # "site>other" pairs (site names or users) that may cross
    site_refresh: Any = "5m"       # how often the sites are looked up again

    def __post_init__(self) -> None:
        if self.block not in (True, False, "auto"):
            raise ConfigError(f"ebpf.block must be true, false or \"auto\", got {self.block!r:.40}")
        self.learn_period = parse_duration(self.learn_period)
        self.sync_interval = parse_duration(self.sync_interval)
        if not 1 <= self.sync_interval <= 600:
            raise ConfigError("ebpf.sync_interval must be 1s-10m")
        if self.binary and not os.path.isabs(self.binary):
            raise ConfigError("ebpf.binary must be an absolute path")
        if len(self.sensitive_paths) > 32 or any(len(p) > 64 or not p.startswith("/") for p in self.sensitive_paths):
            raise ConfigError("ebpf.sensitive_paths: at most 32 absolute path prefixes of up to 64 characters")
        for name in ("shellcode_score", "execmem_score", "memfd_score", "inject_score", "creds_score", "file_score",
                     "persistence_score", "connect_score", "site_score"):
            _range(f"ebpf.{name}", getattr(self, name), 0, 100)
        self.site_refresh = parse_duration(self.site_refresh)
        if not 10 <= self.site_refresh <= 86400:
            raise ConfigError("ebpf.site_refresh must be 10s-24h")
        for item in self.sites:
            user, sep, path = str(item).partition(":")
            if not sep or not user.strip() or not path.strip().startswith("/"):
                raise ConfigError(f"ebpf.sites entries are \"user:/absolute/path/\", got {item!r:.60}")
        for path in self.site_shared:
            if not str(path).startswith("/") or len(str(path)) > 127:
                raise ConfigError(f"ebpf.site_shared: absolute paths of up to 127 characters, got {path!r:.60}")
        for pair in self.site_allow:
            a, sep, b = str(pair).partition(">")
            if not sep or not a.strip() or not b.strip():
                raise ConfigError(f"ebpf.site_allow entries are \"site>other-site\", got {pair!r:.60}")


@dataclass
class ProxyConfig:
    """Decision hook for nginx/Caddy/Traefik/Envoy/HAProxy, with challenges (see docs/proxy.md)."""
    enabled: bool = False
    listen: str = "127.0.0.1:9878"
    trusted_proxies: List[str] = field(default_factory=lambda: ["127.0.0.1/32", "::1/128"])
    public_port: int = 443
    max_body_bytes: int = 65536
    challenges: bool = True
    challenge_threshold: int = 50     # suspicious-but-not-malicious scores get a challenge
    pow_difficulty: int = 16          # leading zero bits of SHA-256 the browser must find
    pass_ttl: Any = "12h"  # noqa: S105 - a duration, not a password
    challenge_paths: List[str] = field(default_factory=list)       # always challenge, e.g. ["/login"]
    password_paths: List[str] = field(default_factory=list)        # password from integrations.proxy_password
    challenge_countries: List[str] = field(default_factory=list)
    block_countries: List[str] = field(default_factory=list)
    rate_limit_per_minute: int = 300  # above: challenge; above 5x: block (enforce mode)
    waiting_room_rps: int = 0         # 0 = off; new visitors beyond this many per second wait
    secure_cookies: bool = True

    def __post_init__(self) -> None:
        _listen(self.listen, "proxy.listen")
        for n in self.trusted_proxies:
            try:
                ipaddress.ip_network(n, strict=False)
            except ValueError:
                raise ConfigError(f"proxy.trusted_proxies: invalid network {n!r}") from None
        _range("proxy.public_port", self.public_port, 1, 65535)
        _range("proxy.max_body_bytes", self.max_body_bytes, 0, 16 * 1024 * 1024)
        _range("proxy.challenge_threshold", self.challenge_threshold, 0, 100)
        _range("proxy.pow_difficulty", self.pow_difficulty, 8, 26)
        _range("proxy.rate_limit_per_minute", self.rate_limit_per_minute, 0, 1_000_000)
        _range("proxy.waiting_room_rps", self.waiting_room_rps, 0, 1_000_000)
        self.pass_ttl = parse_duration(self.pass_ttl)
        for p in self.challenge_paths + self.password_paths:
            if not p.startswith("/"):
                raise ConfigError(f"proxy paths must start with '/': {p!r}")


@dataclass
class DeceptionConfig:
    enabled: bool = True
    decoy_paths: List[str] = field(default_factory=lambda: ["/.env.backup", "/db_backup_2019.sql",
                                                             "/admin-portal-old/", "/phpmyadmin-old/"])
    decoy_files: List[str] = field(default_factory=list)
    score: int = 95
    credential_score: int = 98

    def __post_init__(self) -> None:
        for p in self.decoy_paths:
            if not p.startswith("/") or len(p) < 4:
                raise ConfigError(f"deception.decoy_paths must be absolute URL paths, got {p!r}")
        for f in self.decoy_files:
            if not f.startswith("/"):
                raise ConfigError(f"deception.decoy_files must be absolute paths, got {f!r}")
        _range("deception.score", self.score, 1, 100)
        _range("deception.credential_score", self.credential_score, 1, 100)


@dataclass
class CorrelationConfig:
    enabled: bool = True
    window: Any = "24h"
    post_exploit_window: Any = "120s"
    ban_on_post_exploit: bool = True

    def __post_init__(self) -> None:
        self.window = parse_duration(self.window)
        self.post_exploit_window = parse_duration(self.post_exploit_window)


@dataclass
class CampaignConfig:
    enabled: bool = True
    min_sources: int = 5
    window: Any = "1h"
    ttl: Any = "7d"
    min_score: int = 50
    score: int = 92

    def __post_init__(self) -> None:
        _range("campaigns.min_sources", self.min_sources, 2, 100_000)
        _range("campaigns.min_score", self.min_score, 1, 100)
        _range("campaigns.score", self.score, 1, 100)
        self.window = parse_duration(self.window)
        self.ttl = parse_duration(self.ttl)


@dataclass
class PatchConfig:
    enabled: bool = False
    auto_propose: bool = True
    auto_approve: bool = False
    max_proposals_per_day: int = 10
    validation_logs: List[str] = field(default_factory=list)
    max_validation_lines: int = 50_000
    max_false_positives: int = 0
    ttl: Any = "30d"

    def __post_init__(self) -> None:
        _range("patches.max_proposals_per_day", self.max_proposals_per_day, 1, 1000)
        _range("patches.max_validation_lines", self.max_validation_lines, 100, 10_000_000)
        _range("patches.max_false_positives", self.max_false_positives, 0, 1000)
        self.ttl = parse_duration(self.ttl)


@dataclass
class ActiveLearningConfig:
    enabled: bool = False
    uncertainty_low: float = 0.35
    uncertainty_high: float = 0.65
    max_per_day: int = 50
    auto_retrain: bool = False
    retrain_interval: Any = "7d"
    min_new_samples: int = 50

    def __post_init__(self) -> None:
        _range("active_learning.uncertainty_low", self.uncertainty_low, 0.0, 1.0)
        _range("active_learning.uncertainty_high", self.uncertainty_high, 0.0, 1.0)
        if self.uncertainty_low >= self.uncertainty_high:
            raise ConfigError("active_learning.uncertainty_low must be below uncertainty_high")
        _range("active_learning.max_per_day", self.max_per_day, 1, 100_000)
        _range("active_learning.min_new_samples", self.min_new_samples, 1, 1_000_000)
        self.retrain_interval = parse_duration(self.retrain_interval)


@dataclass
class SuricataConfig:
    enabled: bool = False
    # Rule sources (https://, file:// or a local path; .rules or .tar.gz). Example: Emerging Threats Open
    sources: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=lambda: [
        "WEB_SERVER", "WEB_SPECIFIC_APPS", "EXPLOIT", "SCAN", "CURRENT_EVENTS", "SHELLCODE", "SQL", "DOS",
        "WORM", "ATTACK_RESPONSE", "USER_AGENTS"])
    min_score: int = 0
    max_rules: int = 30_000
    update_interval: Any = "24h"
    disabled_sids: List[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        _range("suricata.min_score", self.min_score, 0, 100)
        _range("suricata.max_rules", self.max_rules, 1, 500_000)
        self.update_interval = parse_duration(self.update_interval)
        if self.update_interval < 3600:
            raise ConfigError("suricata.update_interval must be at least 1h")
        for src in self.sources:
            if not (src.startswith(("https://", "file://", "/"))):
                raise ConfigError(f"suricata source {src!r} must be https://, file:// or an absolute path")


@dataclass
class FingerprintConfig:
    enabled: bool = True
    tcp_syn: bool = True
    # A browser User-Agent that does not match the client (no Accept-Language/Accept-Encoding, or a Windows UA on a
    # Linux TCP stack) is a tie-breaker, not a reason of its own: on a live server it fired on most scanners and never
    # decided a ban. 0 (default) = it only adds mismatch_boost to an event already in the review band, and never
    # lifts one to a block. A positive mismatch_score restores the old behaviour (a standalone score).
    mismatch_score: int = 0
    mismatch_boost: int = 5
    headless_score: int = 55
    # Our own HTTP header-order fingerprints (see `port-authority fingerprints`): block or trust
    block: List[str] = field(default_factory=list)
    trust: List[str] = field(default_factory=list)
    block_score: int = 90

    def __post_init__(self) -> None:
        for name in ("mismatch_score", "mismatch_boost", "headless_score", "block_score"):
            _range(f"fingerprints.{name}", getattr(self, name), 0, 100)


@dataclass
class DnsConfig:
    enabled: bool = False
    queue_num: int = 2
    dga_score: int = 70
    tunnel_score: int = 80
    blocklist_score: int = 95
    block_blocklisted: bool = True
    # Domain lists: one domain per line (hosts-file format also accepted). Subdomains match too.
    blocklists: List[str] = field(default_factory=list)
    allow_domains: List[str] = field(default_factory=lambda: [
        "in-addr.arpa", "ip6.arpa", "local", "localhost", "internal", "lan", "cloudfront.net", "amazonaws.com",
        "akamaiedge.net", "akamai.net", "googleapis.com", "gvt1.com", "azureedge.net", "trafficmanager.net",
        "ubuntu.com", "debian.org", "fedoraproject.org", "centos.org", "rockylinux.org", "archlinux.org",
        "alpinelinux.org", "docker.io", "spamhaus.org", "sorbs.net", "spamcop.net", "barracudacentral.org"])
    queries_per_minute_alert: int = 300
    update_interval: Any = "24h"

    def __post_init__(self) -> None:
        _range("dns.queue_num", self.queue_num, 0, 65535)
        for name in ("dga_score", "tunnel_score", "blocklist_score"):
            _range(f"dns.{name}", getattr(self, name), 0, 100)
        _range("dns.queries_per_minute_alert", self.queries_per_minute_alert, 1, 10_000_000)
        self.update_interval = parse_duration(self.update_interval)


@dataclass
class CveConfig:
    enabled: bool = False
    interval: Any = "24h"
    osv_url: str = "https://api.osv.dev/v1/querybatch"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    # Score added to detections on ports served by a package with a known-exploited (KEV) CVE
    kev_port_boost: int = 10
    max_packages: int = 5000

    def __post_init__(self) -> None:
        self.interval = parse_duration(self.interval)
        if self.interval < 3600:
            raise ConfigError("cve.interval must be at least 1h")
        _range("cve.kev_port_boost", self.kev_port_boost, 0, 50)
        _range("cve.max_packages", self.max_packages, 1, 1_000_000)
        for url in (self.osv_url, self.kev_url):
            if not url.startswith("https://"):
                raise ConfigError("cve URLs must be https://")


PLAYBOOK_ACTIONS = ("ban_ip", "kill", "suspend", "snapshot", "run_script", "notify")


@dataclass
class PlaybookRule:
    name: str
    on: List[str] = field(default_factory=lambda: ["event"])  # "event" and/or "alert:<kind>"
    min_score: int = 0
    sensors: List[str] = field(default_factory=list)
    contains: str = ""
    actions: List[str] = field(default_factory=list)
    approval: str = "required"  # required | auto
    script: str = ""
    ban_ttl: Any = "1d"
    cooldown: Any = "10m"

    def __post_init__(self) -> None:
        if not self.name or len(self.name) > 80:
            raise ConfigError("playbook name must be 1-80 characters")
        bad = [a for a in self.actions if a not in PLAYBOOK_ACTIONS]
        if bad or not self.actions:
            raise ConfigError(f"playbook {self.name!r}: actions must be from {', '.join(PLAYBOOK_ACTIONS)}")
        for o in self.on:
            if o != "event" and not re.fullmatch(r"alert:[a-z_]+", o):
                raise ConfigError(f"playbook {self.name!r}: 'on' entries are 'event' or 'alert:<kind>'")
        if self.approval not in ("required", "auto"):
            raise ConfigError(f"playbook {self.name!r}: approval must be 'required' or 'auto'")
        if "run_script" in self.actions and not os.path.isabs(self.script):
            raise ConfigError(f"playbook {self.name!r}: run_script needs an absolute script path")
        _range(f"playbook {self.name} min_score", self.min_score, 0, 100)
        self.ban_ttl = parse_duration(self.ban_ttl)
        self.cooldown = parse_duration(self.cooldown)


@dataclass
class PlaybooksConfig:
    enabled: bool = False
    rules: List[Any] = field(default_factory=list)
    protect_processes: List[str] = field(default_factory=lambda: [
        "systemd", "init", "sshd", "port-authority", "python3", "dbus-daemon", "journald", "systemd-journal",
        "containerd", "dockerd", "kubelet"])
    pending_ttl: Any = "1h"
    snapshot_dir: str = "/var/lib/port-authority/snapshots"

    def __post_init__(self) -> None:
        self.rules = [r if isinstance(r, PlaybookRule) else PlaybookRule(**r) for r in self.rules]
        names = [r.name for r in self.rules]
        if len(names) != len(set(names)):
            raise ConfigError("playbook names must be unique")
        self.pending_ttl = parse_duration(self.pending_ttl)


@dataclass
class TarpitConfig:
    enabled: bool = False
    bind: str = "0.0.0.0"  # noqa: S104 - a tarpit must be reachable by attackers
    ssh_port: int = 2222
    http_port: int = 0
    delay: Any = "10s"
    max_clients: int = 4096
    max_per_ip: int = 32
    # Send banned sources that connect to these ports into the tarpit instead of dropping them
    redirect_banned_ssh: List[int] = field(default_factory=list)
    redirect_banned_http: List[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        for name in ("ssh_port", "http_port"):
            _range(f"tarpit.{name}", getattr(self, name), 0, 65535)
        self.delay = parse_duration(self.delay)
        if not 1 <= self.delay <= 300:
            raise ConfigError("tarpit.delay must be 1s-5m")
        _range("tarpit.max_clients", self.max_clients, 1, 1_000_000)
        _range("tarpit.max_per_ip", self.max_per_ip, 1, 100_000)
        for p in self.redirect_banned_ssh + self.redirect_banned_http:
            _range("tarpit redirect port", p, 1, 65535)
        if self.redirect_banned_ssh and not self.ssh_port:
            raise ConfigError("tarpit.redirect_banned_ssh needs tarpit.ssh_port")
        if self.redirect_banned_http and not self.http_port:
            raise ConfigError("tarpit.redirect_banned_http needs tarpit.http_port")


@dataclass
class HubConfig:
    """The hub server (``port-authority hub serve``), on the machine that hosts the console."""
    listen: str = "0.0.0.0:9880"
    state_dir: str = "/var/lib/port-authority-hub"
    tls_cert: str = ""
    tls_key: str = ""
    community_min_reporters: int = 3
    community_min_score: int = 90
    community_ttl: Any = "7d"
    community_public: bool = False
    max_reports_per_node_hour: int = 1000

    def __post_init__(self) -> None:
        _listen(self.listen, "hub.listen")
        _range("hub.community_min_reporters", self.community_min_reporters, 2, 1000)
        _range("hub.community_min_score", self.community_min_score, 50, 100)
        _range("hub.max_reports_per_node_hour", self.max_reports_per_node_hour, 1, 1_000_000)
        self.community_ttl = parse_duration(self.community_ttl)
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ConfigError("hub.tls_cert and hub.tls_key must be set together")


@dataclass
class HubClientConfig:
    """This node's connection to a hub."""
    enabled: bool = False
    url: str = ""
    ca_file: str = ""
    heartbeat: Any = "60s"
    report_min_score: int = 70
    send_excerpts: bool = False
    community_share: bool = False
    community_feed: bool = False

    def __post_init__(self) -> None:
        if self.url and not self.url.startswith(("https://", "http://")):
            raise ConfigError("hub_client.url must be an http(s) URL")
        if self.enabled and not self.url:
            raise ConfigError("hub_client.enabled needs hub_client.url")
        self.heartbeat = parse_duration(self.heartbeat)
        if not 10 <= self.heartbeat <= 3600:
            raise ConfigError("hub_client.heartbeat must be 10s-1h")
        _range("hub_client.report_min_score", self.report_min_score, 0, 100)


@dataclass
class KubernetesConfig:
    """Running as a DaemonSet: enrich pod IPs with namespace/pod/workload names from the API server."""
    enabled: bool = False
    api_url: str = "https://kubernetes.default.svc"
    token_file: str = "/var/run/secrets/kubernetes.io/serviceaccount/token"  # noqa: S105 - a path, not a secret
    ca_file: str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
    refresh: Any = "60s"
    node_name_env: str = "NODE_NAME"
    # PortAuthorityPolicy custom resources (deploy/kubernetes/crd.yaml): per-workload exec deny lists,
    # egress allowlists and executable-memory blocking
    policies: bool = False

    def __post_init__(self) -> None:
        if not self.api_url.startswith("https://"):
            raise ConfigError("kubernetes.api_url must be https://")
        self.refresh = parse_duration(self.refresh)


@dataclass
class CrsConfig:
    """OWASP Core Rule Set import (see docs/rules.md). Request-side rules only."""
    enabled: bool = False
    # https://, file:// or an absolute path: a CRS release .tar.gz/.zip, or a rules/ directory
    sources: List[str] = field(default_factory=list)
    paranoia_level: int = 1
    anomaly_threshold: int = 5        # CRS points (critical 5, error 4, warning 3, notice 2) that block
    update_interval: Any = "7d"
    disabled_ids: List[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        _range("crs.paranoia_level", self.paranoia_level, 1, 4)
        _range("crs.anomaly_threshold", self.anomaly_threshold, 1, 1000)
        self.update_interval = parse_duration(self.update_interval)
        for src in self.sources:
            if not src.startswith(("https://", "file://", "/")):
                raise ConfigError(f"crs source {src!r} must be https://, file:// or an absolute path")


@dataclass
class FimConfig:
    """File integrity monitoring (see docs/fim-malware.md)."""
    enabled: bool = True
    paths: List[str] = field(default_factory=lambda: [
        "/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/boot",
        "/root/.ssh", "/var/spool/cron", "/usr/lib/systemd/system"])
    exclude: List[str] = field(default_factory=lambda: [
        "/etc/mtab", "/etc/adjtime", "/etc/ld.so.cache", "/etc/resolv.conf", "*.swp", "*~", "*.dpkg-*", "*.rpmnew",
        "*.rpmsave", "/etc/.pwd.lock", "/etc/machine-id", "/etc/port-authority/secrets.toml"])
    scan_interval: Any = "6h"
    realtime: bool = True             # inotify on the watched directories (changes seen within seconds)
    max_watches: int = 16384
    max_file_size: int = 256 * 1024 * 1024
    verify_packages: bool = True      # compare changed system files with dpkg/rpm/apk/pacman checksums
    min_score: int = 40               # changes scored below this are only listed in `fim status`
    # Scheduled scans trust unchanged size and timestamps. Setuid/setgid files and these paths are hashed
    # again every rehash_interval anyway, which catches tampering that restores the timestamps. "0" = never
    rehash_interval: Any = "24h"
    rehash_paths: List[str] = field(default_factory=lambda: [
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*", "/etc/ld.so.preload",
        "/etc/pam.d/*", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys",
        "/etc/crontab", "/etc/cron.d/*", "/usr/sbin/sshd", "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/login",
        "/usr/bin/passwd", "/usr/bin/ssh", "/bin/su", "/bin/login", "/usr/lib/systemd/systemd", "/boot/vmlinuz*",
        "/boot/initr*"])

    def __post_init__(self) -> None:
        self.scan_interval = parse_duration(self.scan_interval)
        if self.scan_interval < 300:
            raise ConfigError("fim.scan_interval must be at least 5m")
        if isinstance(self.rehash_interval, bool):  # False == 0 in Python: say so instead of reading it as "off"
            raise ConfigError(f'fim.rehash_interval must be a duration like "24h" or 0, got {self.rehash_interval!r}')
        self.rehash_interval = parse_duration(self.rehash_interval) if self.rehash_interval not in (0, "0", "") else 0
        if self.rehash_interval and self.rehash_interval < 3600:
            raise ConfigError("fim.rehash_interval must be at least 1h (or 0 to turn it off)")
        _range("fim.max_watches", self.max_watches, 0, 1_000_000)
        _range("fim.min_score", self.min_score, 0, 100)
        for p in self.paths:
            if not p.startswith("/"):
                raise ConfigError(f"fim.paths must be absolute: {p!r}")


@dataclass
class MalwareConfig:
    """Web-shell/malware scanning: built-in heuristics, YARA, ClamAV, VirusTotal hash lookups."""
    enabled: bool = True
    web_roots: List[str] = field(default_factory=lambda: ["/var/www", "/srv/www", "/usr/share/nginx/html"])
    scan_paths: List[str] = field(default_factory=lambda: ["/tmp", "/var/tmp", "/dev/shm"])  # noqa: S108
    exclude: List[str] = field(default_factory=lambda: ["*/node_modules/*", "*/.git/*", "*/vendor/*/tests/*"])
    scan_interval: Any = "6h"
    max_file_size: int = 32 * 1024 * 1024
    max_content_bytes: int = 4 * 1024 * 1024
    yara_rules: List[str] = field(default_factory=list)      # .yar files or directories (needs yara-python)
    clamd_socket: str = "/run/clamav/clamd.ctl"               # used when clamd is running
    virustotal: bool = False          # hash lookups; key: integrations.virustotal_api_key
    virustotal_per_minute: int = 4    # public API limits
    virustotal_per_day: int = 500
    virustotal_min_detections: int = 3
    quarantine: bool = False          # move files scoring >= quarantine_score away (enforce mode only)
    quarantine_score: int = 90

    def __post_init__(self) -> None:
        self.scan_interval = parse_duration(self.scan_interval)
        if self.scan_interval < 600:
            raise ConfigError("malware.scan_interval must be at least 10m")
        _range("malware.virustotal_per_minute", self.virustotal_per_minute, 1, 1000)
        _range("malware.virustotal_per_day", self.virustotal_per_day, 1, 1_000_000)
        _range("malware.virustotal_min_detections", self.virustotal_min_detections, 1, 100)
        _range("malware.quarantine_score", self.quarantine_score, 50, 100)


@dataclass
class ComplianceConfig:
    """Configuration assessment and compliance evidence reports (see docs/compliance.md)."""
    assessment: bool = True           # run the host checks daily and alert on new failures
    assessment_interval: Any = "24h"
    skip_checks: List[str] = field(default_factory=list)      # check ids, e.g. ["PA-SCA-031"]
    router: bool = False              # this host forwards traffic: don't flag ip_forward
    frameworks: List[str] = field(default_factory=lambda: ["pci-dss-4", "hipaa", "nist-800-53", "iso-27001"])
    organization: str = ""
    host_root: str = "/"              # in a container: where the host's / is mounted (read-only), e.g. "/host"

    def __post_init__(self) -> None:
        self.assessment_interval = parse_duration(self.assessment_interval)
        if not self.host_root.startswith("/"):
            raise ConfigError("compliance.host_root must be an absolute path")
        bad = sorted(set(self.frameworks) - {"pci-dss-4", "hipaa", "nist-800-53", "iso-27001", "soc2"})
        if bad:
            raise ConfigError(f"compliance.frameworks: unknown {', '.join(bad)}")


@dataclass
class ApiConfig:
    """OpenAPI enforcement and API discovery through the proxy hook (see docs/api.md)."""
    enabled: bool = False
    specs: List[str] = field(default_factory=list)            # OpenAPI 3 files (.json; .yaml with PyYAML)
    unknown_path_score: int = 60      # path not in any spec
    method_score: int = 60            # method not allowed for the path
    schema_score: int = 70            # parameter/body violates the schema
    discovery: bool = True            # learn the endpoints actually used (port-authority api discovered)
    max_endpoints: int = 5000

    def __post_init__(self) -> None:
        for name in ("unknown_path_score", "method_score", "schema_score"):
            _range(f"api.{name}", getattr(self, name), 0, 100)
        _range("api.max_endpoints", self.max_endpoints, 10, 1_000_000)


@dataclass
class ScenariosConfig:
    """Application-aware log scenarios (WordPress, mail, databases, VPN ... see docs/scenarios.md)."""
    enabled: bool = True
    packs: List[str] = field(default_factory=lambda: ["auto"])  # "auto" = detect installed applications
    custom: List[str] = field(default_factory=list)             # extra scenario files (.json/.toml)
    log_overrides: Dict[str, List[str]] = field(default_factory=dict)  # pack -> log paths

    def __post_init__(self) -> None:
        if not isinstance(self.log_overrides, dict):
            raise ConfigError("scenarios.log_overrides must be a table")


@dataclass
class EdgeConfig:
    """Push bans to the edge: Cloudflare IP lists, AWS WAF IP sets, webhooks (see docs/edge.md)."""
    enabled: bool = False
    providers: List[str] = field(default_factory=list)          # cloudflare | aws_waf | webhook
    min_score: int = 90               # only bans at/above this score go to the edge
    sync_interval: Any = "60s"
    max_items: int = 10000
    cloudflare_account_id: str = ""
    cloudflare_list_id: str = ""      # an IP list referenced by a WAF custom rule ("ip.src in $list")
    aws_region: str = "us-east-1"
    aws_scope: str = "REGIONAL"       # REGIONAL | CLOUDFRONT (CLOUDFRONT requires us-east-1)
    aws_ipset_v4: str = ""            # "name/id"
    aws_ipset_v6: str = ""
    webhook_url: str = ""             # receives {"action": "sync", "add": [...], "remove": [...]}, HMAC-signed

    def __post_init__(self) -> None:
        bad = sorted(set(self.providers) - {"cloudflare", "aws_waf", "webhook"})
        if bad:
            raise ConfigError(f"edge.providers: unknown {', '.join(bad)}")
        _range("edge.min_score", self.min_score, 0, 100)
        _range("edge.max_items", self.max_items, 1, 1_000_000)
        self.sync_interval = parse_duration(self.sync_interval)
        if self.sync_interval < 10:
            raise ConfigError("edge.sync_interval must be at least 10s")
        if self.aws_scope not in ("REGIONAL", "CLOUDFRONT"):
            raise ConfigError("edge.aws_scope must be REGIONAL or CLOUDFRONT")
        if self.webhook_url and not self.webhook_url.startswith("https://"):
            raise ConfigError("edge.webhook_url must be https://")
        for name in ("aws_ipset_v4", "aws_ipset_v6"):
            v = getattr(self, name)
            if v and v.count("/") != 1:
                raise ConfigError(f"edge.{name} must be NAME/ID")


# Shields close classes of attack, not single CVEs (docs/shields.md). The CVE ids the shields were first written
# for still work as names in disabled / count_only: they mean the class that covers them now.
SHIELD_IDS = ("kernel-socket-protocols", "setuid-environment", "page-cache-integrity", "socket-programs",
              "socket-conversion", "socket-roles", "ipv6-header-chains", "kernel-modules")
SHIELD_ALIASES = {
    "CVE-2026-145930": "kernel-socket-protocols", "CVE-2026-46300": "kernel-socket-protocols",
    "CVE-2025-39682": "kernel-socket-protocols", "CVE-2026-136270": "setuid-environment",
    "CVE-2026-52910": "socket-programs", "CVE-2026-143466": "socket-conversion", "CVE-2026-143204": "socket-roles",
    "CVE-2026-139281": "ipv6-header-chains", "CVE-2026-53266": "kernel-modules",
}
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,39}$")
_MODULE_NAME = re.compile(r"^[a-z0-9_-]{1,56}$")


def shield_id(name: Any) -> Optional[str]:
    """The shield (class) id for a class id or a CVE id it covers, or None."""
    n = str(name).strip()
    if n.lower() in SHIELD_IDS:
        return n.lower()
    return SHIELD_ALIASES.get(n.upper())


@dataclass
class ShieldsConfig:
    """Blocks for whole classes of attack, until (and after) the fixes are installed (see docs/shields.md). Every
    one can be turned off, set to count-only, or bypassed for chosen users, services and networks."""
    enabled: bool = True
    mode: str = "auto"                # auto: block in enforce mode, count in monitor mode | count | block
    disabled: List[str] = field(default_factory=list)        # opt out per shield, e.g. ["ipv6-header-chains"]
    count_only: List[str] = field(default_factory=list)      # report but never block these
    exempt_users: List[Any] = field(default_factory=list)    # user names or numeric ids the process shields skip
    exempt_cgroups: List[str] = field(default_factory=list)  # cgroup (v2) paths, e.g. "/system.slice/strongswan.service"
    fragment_exempt_networks: List[str] = field(default_factory=list)  # IPv6 prefixes (SRv6, Mobile IPv6 peers)
    modprobe_file: str = "/etc/modprobe.d/port-authority-shields.conf"
    # setuid-environment: a setuid/setgid program started with one of these variables is killed before it runs.
    # Each has had (or is the kind of input that had) a bug in glibc or the dynamic loader's secure mode.
    setuid_env: List[str] = field(default_factory=lambda: [
        "OUTPUT_CHARSET", "GCONV_PATH", "GLIBC_TUNABLES", "LD_AUDIT", "LOCPATH", "NLSPATH"])
    # kernel-modules: rarely needed modules that unprivileged users can make the kernel load, and that keep
    # having bugs. Each is blocked only while it is not loaded, not built in, and no other module needs it.
    modules: List[str] = field(default_factory=lambda: ["ebt_snat", "tls", "dccp", "sctp", "rds", "tipc", "n_hdlc"])
    # kernel-socket-protocols: nginx/HAProxy configured for kernel TLS are exempted (their own service cgroup only)
    ktls_auto_exempt: bool = True
    # page-cache-integrity: how often setuid programs and account/sudo/PAM files are compared with their
    # recorded content ("0": only when a setuid program starts)
    page_cache_interval: Any = "1m"

    def __post_init__(self) -> None:
        if self.mode not in ("auto", "count", "block"):
            raise ConfigError("shields.mode must be auto, count or block")
        for name in ("disabled", "count_only"):
            cleaned: List[str] = []
            for x in getattr(self, name):
                sid = shield_id(x)
                if sid is None:
                    raise ConfigError(f"shields.{name}: unknown shield {str(x)[:60]} (known: {', '.join(SHIELD_IDS)}, "
                                      f"or a CVE one of them covers: {', '.join(SHIELD_ALIASES)})")
                if sid not in cleaned:
                    cleaned.append(sid)
            setattr(self, name, cleaned)
        for u in self.exempt_users:
            if not isinstance(u, (int, str)) or isinstance(u, bool) or (isinstance(u, int) and u < 0):
                raise ConfigError(f"shields.exempt_users: {u!r} is not a user name or id")
        for c in self.exempt_cgroups:
            if not c.startswith("/") or ".." in c.split("/"):
                raise ConfigError(f"shields.exempt_cgroups: {c!r} must be an absolute cgroup path")
        nets = []
        for n in self.fragment_exempt_networks:
            try:
                net = ipaddress.ip_network(n, strict=False)
            except ValueError:
                raise ConfigError(f"shields.fragment_exempt_networks: {n!r} is not a network") from None
            if net.version != 6:
                raise ConfigError(f"shields.fragment_exempt_networks: {n!r} is not IPv6")
            nets.append(str(net))
        self.fragment_exempt_networks = nets
        if not self.modprobe_file.startswith("/"):
            raise ConfigError("shields.modprobe_file must be an absolute path")
        if len(self.setuid_env) > 64 or any(not isinstance(v, str) or not _ENV_NAME.match(v) for v in self.setuid_env):
            raise ConfigError("shields.setuid_env: at most 64 environment variable names of up to 40 characters")
        if len(self.modules) > 64 or any(not isinstance(m, str) or not _MODULE_NAME.match(m) for m in self.modules):
            raise ConfigError("shields.modules: at most 64 kernel module names (letters, digits, _ and -)")
        self.modules = [m.replace("-", "_") for m in self.modules]
        self.page_cache_interval = parse_duration(self.page_cache_interval)
        if self.page_cache_interval and not 10 <= self.page_cache_interval <= 86400:
            raise ConfigError("shields.page_cache_interval must be 0 or between 10s and 24h")


@dataclass
class ContainersConfig:
    """Containers started with the power to take over the host (docs/containers.md).

    Whoever can talk to the container runtime's API socket is root on the host: they can start a container
    that is privileged, shares the host's process namespace or mounts the host's root filesystem. CI jobs
    with the Docker socket mounted (GitRoot), web apps with it mounted, and leaked socket access all end there.
    Such containers are learned per image while learning; afterwards an unseen one is reported and, in enforce
    mode, paused (docker unpause undoes it)."""
    enabled: bool = True
    sockets: List[str] = field(default_factory=lambda: ["/var/run/docker.sock", "/run/docker.sock",
                                                        "/run/podman/podman.sock"])
    action: str = "block"          # block: pause the container (enforce mode only) | alert
    block_score: int = 90
    learn_period: Any = "24h"
    # image names (no tag) that may do this, e.g. "portainer/portainer-ce"
    allowed_images: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.action not in ("block", "alert"):
            raise ConfigError("containers.action must be block or alert")
        _range("containers.block_score", self.block_score, 1, 100)
        self.learn_period = parse_duration(self.learn_period)
        if any(not str(p).startswith("/") for p in self.sockets):
            raise ConfigError("containers.sockets must be absolute paths")


@dataclass
class AutomodeConfig:
    """Moving from monitor to enforce mode with less risk (docs/modes.md)."""
    # 1. Readiness prompt: after this long in monitor/selective mode, report what would have been blocked
    readiness: bool = True
    readiness_after: Any = "7d"
    readiness_repeat: Any = "7d"
    readiness_max_false_positives: int = 0     # would-be blocks you marked "fp" that still make it say "not ready"
    # 2. Selective mode (port-authority mode selective): block only signature rules this certain
    selective_min_score: int = 95
    selective_rules: List[str] = field(default_factory=lambda: ["PA-", "VP-", "LOCAL-"])  # rule id prefixes
    # 3. Emergency enforce: a confirmed incident switches to enforce mode for a limited time. Off by default.
    emergency: bool = False
    emergency_severities: List[str] = field(default_factory=lambda: ["critical"])
    emergency_duration: Any = "1h"
    emergency_max_per_day: int = 2

    def __post_init__(self) -> None:
        self.readiness_after = parse_duration(self.readiness_after)
        self.readiness_repeat = parse_duration(self.readiness_repeat)
        self.emergency_duration = parse_duration(self.emergency_duration)
        if self.readiness_after < 3600 or self.readiness_repeat < 3600:
            raise ConfigError("automode.readiness_after and readiness_repeat must be at least 1h")
        if not 60 <= self.emergency_duration <= 7 * 86400:
            raise ConfigError("automode.emergency_duration must be between 1m and 7d")
        _range("automode.selective_min_score", self.selective_min_score, 50, 100)
        _range("automode.emergency_max_per_day", self.emergency_max_per_day, 1, 24)
        _range("automode.readiness_max_false_positives", self.readiness_max_false_positives, 0, 1_000_000)
        bad = sorted(set(self.emergency_severities) - {"high", "critical"})
        if bad or not self.emergency_severities:
            raise ConfigError("automode.emergency_severities must be a non-empty list of: high, critical")
        if not self.selective_rules or any(not isinstance(x, str) or not x for x in self.selective_rules):
            raise ConfigError("automode.selective_rules must be a non-empty list of rule id prefixes")


@dataclass
class DosConfig:
    """Per-source connection cap and SYN-rate limit in the kernel, plus a SYN-flood alert (docs/dos.md)."""
    enabled: bool = True
    mode: str = "auto"                # auto: count in monitor/selective, drop in enforce | count | block
    max_connections: int = 100        # open TCP connections one source may hold; 0 = no cap
    syn_rate: str = "100/second"      # new TCP connections one source may open; "" = no limit
    syn_burst: int = 200
    ports: Any = "all"                # "all" or a list such as [80, 443, "8000-8100"]
    exclude_ports: List[Any] = field(default_factory=list)
    # Sources that are never limited (the allow list is always exempt too). Load balancers, reverse
    # proxies and NAT gateways that carry many clients belong here.
    exempt_networks: List[str] = field(default_factory=lambda: [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"])
    exempt_trusted_proxies: bool = True   # also exempt [proxy] trusted_proxies
    ipv6_prefix: int = 64             # IPv6 sources are counted per prefix of this length
    syn_flood_alert: bool = True      # alert while the kernel is answering a SYN flood with SYN cookies
    syn_flood_threshold: int = 500    # SYN cookies (or queue drops) within one poll_interval
    poll_interval: Any = "15s"

    def __post_init__(self) -> None:
        if self.mode not in ("auto", "count", "block"):
            raise ConfigError("dos.mode must be auto, count or block")
        if self.max_connections != 0:
            _range("dos.max_connections", self.max_connections, 5, 1_000_000)
        if self.syn_rate:
            self.syn_rate = parse_rate(self.syn_rate, "dos.syn_rate")
            if self.syn_rate.split("/")[1] not in ("second", "minute"):
                raise ConfigError("dos.syn_rate must be per second or per minute")
        _range("dos.syn_burst", self.syn_burst, 1, 1_000_000)
        self.ports = parse_ports(self.ports)
        if not self.exclude_ports and self.exclude_ports != []:  # "", 0, false, {}: not a list of ports
            raise ConfigError(f"dos.exclude_ports must be a list of ports, got {self.exclude_ports!r}")
        self.exclude_ports = parse_ports(self.exclude_ports) if self.exclude_ports else []  # type: ignore[assignment]
        if self.exclude_ports == "all":
            raise ConfigError("dos.exclude_ports cannot be 'all' (use enabled = false)")
        nets = []
        for n in self.exempt_networks:
            try:
                nets.append(str(ipaddress.ip_network(n, strict=False)))
            except ValueError:
                raise ConfigError(f"dos.exempt_networks: invalid network {n!r}") from None
        self.exempt_networks = nets
        _range("dos.ipv6_prefix", self.ipv6_prefix, 32, 128)
        _range("dos.syn_flood_threshold", self.syn_flood_threshold, 1, 100_000_000)
        self.poll_interval = parse_duration(self.poll_interval)
        _range("dos.poll_interval", self.poll_interval, 5, 600)


@dataclass
class AutonomyConfig:
    """What port.authority may do without waiting for you (docs/autonomy.md)."""
    level: str = "manual"              # manual | assisted | autonomous | full
    max_actions_per_hour: int = 20
    llm_ban_duration: Any = "1h"       # corroborated LLM bans are short
    patch_soak: Any = "24h"            # shadow time before an LLM-written rule may block
    patch_max_shadow_hits: int = 50    # more matches than this in shadow: too broad, wait for a human
    breaker_reverts: int = 2           # this many of its actions reversed by you ...
    breaker_window: Any = "24h"        # ... within this window: back to manual
    enforce_after: Any = "7d"          # "full": time in selective mode before it may switch to enforce
    enforce_probation: Any = "48h"     # "full": a false positive marked in this time after the switch rolls back
    # A rule the LLM wrote must not match ordinary traffic: requests that nothing else found suspicious may
    # come from at most this many sources while it is in shadow and for patch_watch after it was promoted.
    patch_max_clean_sources: int = 3
    patch_watch: Any = "24h"
    # "full": hot patches (switching one method of a running Java/Python program off) that the LLM drafted
    apply_hotpatches: bool = True      # observe a draft's method, apply it only if the program never calls it
    hotpatch_soak: Any = "24h"         # how long the method is watched (a call counter, nothing else changes)
    hotpatch_restart_soak: Any = "1h"  # each process (also one started later) is watched this long before it gets it
    hotpatch_watch: Any = "24h"        # after applying: a patched program that ends soon afterwards rolls it back
    hotpatch_min_confidence: float = 0.7   # the LLM's own confidence in its draft; below this it waits for you
    draft_hotpatches: bool = True      # ask the LLM for a draft when the CVE scan finds a known-exploited CVE
    max_drafts_per_day: int = 3
    advisory_url: str = "https://api.osv.dev/v1/vulns/{id}"   # where a CVE's advisory text is read from

    def __post_init__(self) -> None:
        from .autonomy import LEVELS
        if self.level not in LEVELS:
            raise ConfigError(f"autonomy.level must be one of {LEVELS}")
        _range("autonomy.max_actions_per_hour", self.max_actions_per_hour, 1, 10_000)
        self.llm_ban_duration = parse_duration(self.llm_ban_duration)
        _range("autonomy.llm_ban_duration", self.llm_ban_duration, 60, 86400)
        self.patch_soak = parse_duration(self.patch_soak)
        _range("autonomy.patch_soak", self.patch_soak, 3600, 30 * 86400)
        _range("autonomy.patch_max_shadow_hits", self.patch_max_shadow_hits, 0, 1_000_000)
        _range("autonomy.breaker_reverts", self.breaker_reverts, 1, 1000)
        self.breaker_window = parse_duration(self.breaker_window)
        _range("autonomy.breaker_window", self.breaker_window, 3600, 30 * 86400)
        self.enforce_after = parse_duration(self.enforce_after)
        _range("autonomy.enforce_after", self.enforce_after, 86400, 365 * 86400)
        self.enforce_probation = parse_duration(self.enforce_probation)
        _range("autonomy.enforce_probation", self.enforce_probation, 3600, 30 * 86400)
        _range("autonomy.patch_max_clean_sources", self.patch_max_clean_sources, 0, 1000)
        self.patch_watch = parse_duration(self.patch_watch)
        _range("autonomy.patch_watch", self.patch_watch, 0, 30 * 86400)
        self.hotpatch_soak = parse_duration(self.hotpatch_soak)
        _range("autonomy.hotpatch_soak", self.hotpatch_soak, 3600, 30 * 86400)
        self.hotpatch_watch = parse_duration(self.hotpatch_watch)
        _range("autonomy.hotpatch_watch", self.hotpatch_watch, 600, 30 * 86400)
        if not 0.0 <= float(self.hotpatch_min_confidence) <= 1.0:
            raise ConfigError("autonomy.hotpatch_min_confidence must be between 0 and 1")
        _range("autonomy.max_drafts_per_day", self.max_drafts_per_day, 0, 100)
        self.hotpatch_restart_soak = parse_duration(self.hotpatch_restart_soak)
        _range("autonomy.hotpatch_restart_soak", self.hotpatch_restart_soak, 300, 30 * 86400)
        url = str(self.advisory_url)
        if not url.startswith("https://") or "{id}" not in url or any(c in url for c in " \t\r\n") or len(url) > 300:
            raise ConfigError("autonomy.advisory_url must be an https:// address with {id} where the CVE id goes")


@dataclass
class HotpatchEntry:
    id: str = ""
    preset: str = ""              # log4shell | text4shell  (or leave empty and describe the method below)
    runtime: str = ""             # jvm | python
    java_class: str = ""          # jvm: com.example.Lookup
    method: str = ""              # jvm: method name
    descriptor: str = ""          # jvm: (Ljava/lang/String;)Ljava/lang/String;
    target: str = ""              # python: package.module:function or module:Class.method
    action: str = "throw"         # throw | return_default (null / 0 / false / None)
    message: str = ""
    processes: str = ""           # regex on the command line; empty = every JVM / Python 3.14 process
    mode: str = "apply"           # apply | check (report whether the method exists, change nothing)

    def __post_init__(self) -> None:
        from .hotpatch import validate_entry
        try:
            validate_entry(self)
        except ValueError as exc:
            raise ConfigError(str(exc)) from None


@dataclass
class HotpatchConfig:
    """Replace one method of a running Java or Python program (docs/hotpatch.md)."""
    enabled: bool = False
    interval: Any = "60s"
    python: str = ""              # host Python 3.14+ for sys.remote_exec, e.g. /usr/bin/python3.14
    timeout: int = 20
    patches: Any = field(default_factory=list)

    def __post_init__(self) -> None:
        self.interval = parse_duration(self.interval)
        _range("hotpatch.interval", self.interval, 10, 86400)
        _range("hotpatch.timeout", self.timeout, 5, 120)
        if self.python and not self.python.startswith("/"):
            raise ConfigError("hotpatch.python must be an absolute path")
        self.patches = [p if isinstance(p, HotpatchEntry) else _section(HotpatchEntry, p, "hotpatch.patches")
                        for p in self.patches]
        ids = [p.id for p in self.patches]
        if len(ids) != len(set(ids)):
            raise ConfigError("hotpatch.patches: ids must be unique")


@dataclass
class UpdatesConfig:
    """New port.authority releases (docs/updates.md): the daemon tells you about them, and hosts installed with
    scripts/install.sh install signed releases on their own (port-authority-update.timer)."""
    enabled: bool = True
    repo: str = "adanglingpointer/port.authority"   # GitHub "owner/name" that publishes the releases
    interval: Any = "24h"             # how often the daemon checks, to tell you
    auto_install: bool = True         # the off switch: false = tell me, never install
    delay: Any = "24h"                # wait this long after a release is published ([security] releases do not wait)
    channel: str = "stable"           # "stable": every release; "security": only releases marked [security]
    allow_major: bool = False         # install a new major version (1.x -> 2.x) without asking

    def __post_init__(self) -> None:
        self.interval = parse_duration(self.interval)
        if self.interval < 3600:
            raise ConfigError("updates.interval must be at least 1h")
        self.delay = parse_duration(self.delay)
        if not 0 <= self.delay <= 30 * 86400:
            raise ConfigError("updates.delay must be between 0 and 30d")
        if self.channel not in ("stable", "security"):
            raise ConfigError('updates.channel must be "stable" or "security"')
        if self.repo and not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", self.repo):
            raise ConfigError("updates.repo must look like owner/name")
        if ".." in self.repo:
            raise ConfigError("updates.repo must look like owner/name")
        if self.enabled and not self.repo:
            raise ConfigError("updates.enabled needs updates.repo (owner/name)")


@dataclass
class Config:
    general: Any = field(default_factory=dict)
    firewall: Any = field(default_factory=dict)
    lists: Any = field(default_factory=dict)
    engine: Any = field(default_factory=dict)
    sensors: Any = field(default_factory=dict)
    llm: Any = field(default_factory=dict)
    auth: Any = field(default_factory=dict)
    escalation: Any = field(default_factory=dict)
    intel: Any = field(default_factory=dict)
    geo: Any = field(default_factory=dict)
    ratelimit: Any = field(default_factory=list)
    fastpath: Any = field(default_factory=dict)
    alerts: Any = field(default_factory=dict)
    export: Any = field(default_factory=list)
    metrics: Any = field(default_factory=dict)
    digest: Any = field(default_factory=dict)
    feedback: Any = field(default_factory=dict)
    ja4: Any = field(default_factory=dict)
    outbound: Any = field(default_factory=dict)
    dashboard: Any = field(default_factory=dict)
    fleet: Any = field(default_factory=dict)
    runtime: Any = field(default_factory=dict)
    deception: Any = field(default_factory=dict)
    correlation: Any = field(default_factory=dict)
    campaigns: Any = field(default_factory=dict)
    patches: Any = field(default_factory=dict)
    active_learning: Any = field(default_factory=dict)
    suricata: Any = field(default_factory=dict)
    fingerprints: Any = field(default_factory=dict)
    dns: Any = field(default_factory=dict)
    cve: Any = field(default_factory=dict)
    playbooks: Any = field(default_factory=dict)
    tarpit: Any = field(default_factory=dict)
    hub: Any = field(default_factory=dict)
    hub_client: Any = field(default_factory=dict)
    memory: Any = field(default_factory=dict)
    ebpf: Any = field(default_factory=dict)
    proxy: Any = field(default_factory=dict)
    crs: Any = field(default_factory=dict)
    fim: Any = field(default_factory=dict)
    malware: Any = field(default_factory=dict)
    compliance: Any = field(default_factory=dict)
    api: Any = field(default_factory=dict)
    scenarios: Any = field(default_factory=dict)
    edge: Any = field(default_factory=dict)
    shields: Any = field(default_factory=dict)
    containers: Any = field(default_factory=dict)
    automode: Any = field(default_factory=dict)
    updates: Any = field(default_factory=dict)
    dos: Any = field(default_factory=dict)
    crowdsec: Any = field(default_factory=dict)
    autonomy: Any = field(default_factory=dict)
    hotpatch: Any = field(default_factory=dict)
    kubernetes: Any = field(default_factory=dict)
    path: Optional[str] = None

    def __post_init__(self) -> None:
        sections = {
            "general": GeneralConfig, "firewall": FirewallConfig, "lists": ListsConfig,
            "engine": EngineConfig, "sensors": SensorsConfig, "llm": LLMConfig, "auth": AuthConfig,
            "escalation": EscalationConfig, "intel": IntelConfig, "geo": GeoConfig, "fastpath": FastpathConfig,
            "alerts": AlertsConfig, "metrics": MetricsConfig, "digest": DigestConfig, "feedback": FeedbackConfig,
            "ja4": JA4Config, "outbound": OutboundConfig, "dashboard": DashboardConfig, "fleet": FleetConfig,
            "runtime": RuntimeConfig, "deception": DeceptionConfig, "correlation": CorrelationConfig,
            "campaigns": CampaignConfig, "patches": PatchConfig, "active_learning": ActiveLearningConfig,
            "suricata": SuricataConfig, "fingerprints": FingerprintConfig, "dns": DnsConfig, "cve": CveConfig,
            "playbooks": PlaybooksConfig, "tarpit": TarpitConfig, "hub": HubConfig, "hub_client": HubClientConfig,
            "kubernetes": KubernetesConfig, "memory": MemoryConfig,
            "ebpf": EbpfConfig, "proxy": ProxyConfig, "crs": CrsConfig, "fim": FimConfig, "malware": MalwareConfig,
            "compliance": ComplianceConfig, "api": ApiConfig, "scenarios": ScenariosConfig, "edge": EdgeConfig,
            "shields": ShieldsConfig, "containers": ContainersConfig, "automode": AutomodeConfig,
            "updates": UpdatesConfig, "dos": DosConfig,
    "crowdsec": CrowdSecConfig, "autonomy": AutonomyConfig, "hotpatch": HotpatchConfig,
        }
        for name, cls in sections.items():
            value = getattr(self, name)
            if isinstance(value, dict):
                setattr(self, name, _section(cls, value, name))
            elif not isinstance(value, cls):
                raise ConfigError(f"[{name}] must be a table, got {value!r:.80}")
        for name, cls in (("ratelimit", RateLimitConfig), ("export", ExportConfig)):
            value = getattr(self, name)
            if not isinstance(value, list):
                raise ConfigError(f"{name} must be an array of tables ([[{name}]])")
            setattr(self, name, [v if isinstance(v, cls) else _section(cls, v, name) for v in value])
        if self.outbound.enabled and self.outbound.queue_num == self.firewall.queue_num:
            raise ConfigError("outbound.queue_num must differ from firewall.queue_num")


_TYPE_WORDS = {"bool": "true or false (without quotes)", "int": "a whole number", "float": "a number",
               "str": "text in quotes", "list": "a list ([...])", "table": "a table"}


# Settings whose own check gives a better message (a port list that explains why "all" is refused).
_OWN_TYPE_CHECK = {("RateLimitConfig", "ports"), ("DosConfig", "exclude_ports")}


def _kind_ok(value: Any, kind: str) -> bool:
    if kind == "bool":
        return isinstance(value, bool)
    if kind == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "float":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value \
            and value not in (float("inf"), float("-inf"))
    if kind == "str":
        return isinstance(value, str)
    return True


def _check_types(cls, data: Dict[str, Any], name: str) -> None:
    """Refuse a value of the wrong kind before anything uses it. Without this, ``enabled = "false"`` (a quoted
    word is text, and text counts as true) would switch a feature ON, and ``service_users = "www-data"``
    would be read letter by letter."""
    defaults: Dict[str, Any] = {}
    for f in fields(cls):
        if f.name not in data or (cls.__name__, f.name) in _OWN_TYPE_CHECK:
            continue
        value, ann = data[f.name], str(f.type).replace("typing.", "")
        if ann.startswith("Optional["):
            if value is None:
                continue
            ann = ann[9:-1]
        if ann == "Any":  # durations ("30s" or 30), nested tables, lists of tables: go by the default value
            if not defaults:
                try:
                    defaults = {g.name: getattr(cls(), g.name) for g in fields(cls)}
                except Exception:  # a section that cannot be built without arguments: its own checks apply
                    defaults = {"": None}
            default = defaults.get(f.name)
            if isinstance(default, bool):
                ann = "bool"
            elif isinstance(default, list):
                ann = "List[Any]"
            elif is_dataclass(default) or isinstance(default, dict):
                ann = "Dict"
            else:
                if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
                    raise ConfigError(f"[{name}] {f.name} must be a finite number, got {value!r}")
                continue
        where = f"[{name}] {f.name}"
        if ann in ("bool", "int", "float", "str"):
            if not _kind_ok(value, ann):
                raise ConfigError(f"{where} must be {_TYPE_WORDS[ann]}, got {value!r:.80}")
        elif ann.startswith("List["):
            inner = ann[5:-1]
            if not isinstance(value, list):
                raise ConfigError(f"{where} must be {_TYPE_WORDS['list']}, got {value!r:.80}")
            if inner in ("int", "str", "float", "bool"):
                for item in value:
                    if not _kind_ok(item, inner):
                        raise ConfigError(f"{where}: every item must be {_TYPE_WORDS[inner]}, got {item!r:.80}")
        elif ann.startswith("Dict"):
            if not (isinstance(value, dict) or is_dataclass(value)):
                raise ConfigError(f"{where} must be {_TYPE_WORDS['table']}, got {value!r:.80}")


def _section(cls, data: Dict[str, Any], name: str):
    if not isinstance(data, dict):
        raise ConfigError(f"[{name}] must be a table")
    known = {f.name for f in fields(cls)}
    unknown = sorted(set(data) - known)
    if unknown:
        raise ConfigError(f"[{name}] unknown setting(s): {', '.join(unknown)}")
    _check_types(cls, data, name)
    try:
        return cls(**data)
    except TypeError as exc:  # wrong types passed into dataclass
        raise ConfigError(f"[{name}] {exc}") from None


def load_config(path: Optional[Union[str, Path]] = None) -> Config:
    """Load and validate configuration. A missing *default* config yields built-in defaults."""
    explicit = path is not None
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    raw: Dict[str, Any] = {}
    if not p.exists():
        if explicit:
            raise ConfigError(f"config file not found: {p}")
        if not config_dropins(p):
            return Config()
    else:
        try:
            with open(p, "rb") as fh:
                raw = tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{p}: {exc}") from None
    top_known = {f.name for f in fields(Config)} - {"path"}
    for extra in config_dropins(p):
        try:
            with open(extra, "rb") as fh:
                more = tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{extra}: {exc}") from None
        except OSError as exc:
            raise ConfigError(f"{extra}: {exc.strerror or exc}") from None
        unknown = sorted(set(more) - top_known)
        if unknown:
            raise ConfigError(f"{extra}: unknown section(s): {', '.join(unknown)}")
        raw = merge_config(raw, more)
    unknown = sorted(set(raw) - top_known)
    if unknown:
        raise ConfigError(f"{p}: unknown section(s): {', '.join(unknown)}")
    general = raw.get("general")
    if isinstance(general, dict) and "protection" not in general:
        # no `protection`: an older config that chose a mode keeps it; one that did not gets the default
        raw["general"] = {**general, "protection": "custom" if "mode" in general else "monitor-then-on"}
    elif general is None:
        raw["general"] = {"protection": "monitor-then-on"}
    cfg = Config(**raw)
    cfg.path = str(p)
    return cfg


def config_dropins(path: Union[str, Path]) -> List[Path]:
    """``conf.d/*.toml`` next to the config file, in name order. ``port-authority setup`` writes its answers to
    ``conf.d/50-setup.toml`` so that the commented main file is never rewritten."""
    d = Path(path).parent / "conf.d"
    try:
        return sorted(f for f in d.iterdir() if f.suffix == ".toml" and f.is_file() and not f.name.startswith("."))
    except OSError:
        return []


def merge_config(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    """Tables merge key by key; a list of tables (``[[sensors.weblog]]``, ``[[alerts.channels]]``) is added to;
    any other value replaces the one before it."""
    out = dict(base)
    for key, value in extra.items():
        old = out.get(key)
        if isinstance(old, dict) and isinstance(value, dict):
            out[key] = merge_config(old, value)
        elif (isinstance(old, list) and isinstance(value, list) and value
              and all(isinstance(v, dict) for v in old + value)):
            out[key] = old + value
        else:
            out[key] = value
    return out
