"""The port.authority daemon: wires sensors, engine, firewall, intel, LLM, alerts and control planes."""
from __future__ import annotations

import ipaddress
import logging
import os
import secrets as pysecrets
import shutil
import signal
import threading
import time
from dataclasses import asdict
from datetime import datetime
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from . import __version__
from . import digest as digest_mod
from .alerts import AlertDispatcher
from .advanced import AdvancedMixin
from .protect import ProtectMixin
from .auth import ROLE_ADMIN, ROLE_VIEWER, Authorizer, Identity
from .bus import EventBus
from .hotpatch import HotpatchError
from .netfetch import FetchError
from .config import DEFAULT_SECRETS_PATH, MODES, PROVIDERS, Config, ConfigError, load_config
from .control.server import ControlServer
from .engine.pipeline import Pipeline
from .export import ExportManager
from .fastpath import FastpathError, XdpFastpath
from .feedback import FeedbackStore
from .firewall.nftables import FirewallError, NftablesFirewall, NftRunner, enable_conntrack_accounting
from .geo import GeoManager
from .intel import IntelManager
from .lists import Ban, ListEntry, ListError, ListManager, ban_dict, normalize_ip
from .llm.budget import BudgetExceeded
from .llm.providers import LLMError, build_provider
from .llm.reviewer import ReviewRequest, Reviewer
from .metrics import Metrics, MetricsServer
from .secrets import (
    TABLES,
    SecretsError,
    delete_api_key,
    delete_secret,
    get_api_key,
    get_secret,
    key_source,
    mask,
    permission_warnings,
    read_all,
    set_api_key,
    set_secret,
)
from .sensors.authlog import AuthlogSensor
from .sensors.honeypot import HoneypotSensor
from .sensors.nfqueue import NfqueueSensor, inspection_help
from .sensors.outbound import OutboundMonitor
from .sensors.weblog import WeblogSensor
from .store import EventStore
from .fsutil import atomic_write_json, load_state, remove_stale_tmp, retry_pending, save_problems, state_problems

log = logging.getLogger("port_authority")

_MISSING = object()
LLM_TEST_EXCERPT = (
    "GET /products.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20 HTTP/1.1\n"
    "host: shop.example.com\nuser-agent: Mozilla/5.0"
)


_INT_LIMIT = 2 ** 63 - 1


def _arg(args: dict, name: str, typ: Callable = str, default: Any = _MISSING) -> Any:
    if args.get(name) is None or args.get(name) == "":
        if default is _MISSING:
            raise ValueError(f"missing argument '{name}'")
        return default
    value = args[name]
    if typ is bool:
        if isinstance(value, bool):
            return value
        return str(value).lower() in ("1", "true", "yes", "on")
    try:
        out = typ(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"invalid value for '{name}'") from None
    if typ is int and not -_INT_LIMIT <= out <= _INT_LIMIT:
        raise ValueError(f"invalid value for '{name}': out of range")  # would not fit a database integer
    if typ is float and out != out:
        raise ValueError(f"invalid value for '{name}'")                # NaN
    return out


class Daemon(AdvancedMixin, ProtectMixin):
    def __init__(
        self,
        config_path: Optional[str] = None,
        secrets_path: str = str(DEFAULT_SECRETS_PATH),
        *,
        socket_path: Optional[str] = None,
        runner: Optional[NftRunner] = None,
        require_root: bool = True,
        enable_sensors: bool = True,
        enable_socket: bool = True,
        enable_network: bool = True,
        group_lookup=None,
    ) -> None:
        self.config_path = config_path
        self.secrets_path = secrets_path
        self.cfg: Config = load_config(config_path)
        self._viewer_lock = threading.Lock()
        self._viewer_use: Dict[int, Tuple[Deque[Tuple[float, float]], List[int]]] = {}  # uid -> (time used, running)
        from .profile import apply_profile
        self.profile = apply_profile(self.cfg)
        self.socket_path = socket_path or self.cfg.general.socket_path
        self.runner = runner
        self.require_root = require_root
        self.enable_sensors = enable_sensors
        self.enable_socket = enable_socket
        self.enable_network = enable_network  # intel/geo downloads, metrics/dashboard/fleet listeners
        self.group_lookup = group_lookup
        self.started_at = time.time()
        self.warnings: List[str] = []
        self._stop = threading.Event()
        self._reload_requested = threading.Event()
        self._reload_lock = threading.Lock()
        self.firewall: Optional[NftablesFirewall] = None
        self.xdp: Optional[XdpFastpath] = None
        self.xdp_fallback = False  # XDP could not load: the nftables ingress fast path does the job instead
        self.nfqueue: Optional[NfqueueSensor] = None
        self.nfqueue_out: Optional[NfqueueSensor] = None
        self.outbound: Optional[OutboundMonitor] = None
        self.weblogs: List[WeblogSensor] = []
        self.authlog: Optional[AuthlogSensor] = None
        self.honeypot: Optional[HoneypotSensor] = None
        self.server: Optional[ControlServer] = None
        self.metrics_server: Optional[MetricsServer] = None
        self.dashboard: Optional[Any] = None
        self.fleet: Optional[Any] = None
        self.inspect_enabled = False
        self.outbound_inspect = False
        self._last_digest: Optional[str] = None
        self.commands: Dict[str, Tuple[str, Callable[[dict, Identity], Any]]] = {
            "ping": (ROLE_VIEWER, lambda a, i: "pong"),
            "whoami": (ROLE_VIEWER, self.cmd_whoami),
            "status": (ROLE_VIEWER, self.cmd_status),
            "allow.list": (ROLE_VIEWER, lambda a, i: self._list_entries("allow")),
            "allow.add": (ROLE_ADMIN, lambda a, i: self._list_add("allow", a, i)),
            "allow.remove": (ROLE_ADMIN, lambda a, i: self._list_remove("allow", a)),
            "deny.list": (ROLE_VIEWER, lambda a, i: self._list_entries("deny")),
            "deny.add": (ROLE_ADMIN, lambda a, i: self._list_add("deny", a, i)),
            "deny.remove": (ROLE_ADMIN, lambda a, i: self._list_remove("deny", a)),
            "ban.list": (ROLE_VIEWER, self.cmd_ban_list),
            "ban.add": (ROLE_ADMIN, self.cmd_ban_add),
            "ban.remove": (ROLE_ADMIN, self.cmd_ban_remove),
            "events.list": (ROLE_VIEWER, self.cmd_events),
            "events.get": (ROLE_VIEWER, self.cmd_event_get),
            "events.mark": (ROLE_ADMIN, self.cmd_event_mark),
            "suppress.list": (ROLE_VIEWER, lambda a, i: self.feedback.list_suppressions()),
            "suppress.remove": (ROLE_ADMIN, self.cmd_suppress_remove),
            "feedback.status": (ROLE_VIEWER, lambda a, i: {"samples": self.feedback.sample_counts(),
                                                            "path": self.feedback.samples_path,
                                                            "suppressions": len(self.feedback.suppressions)}),
            "mode.get": (ROLE_VIEWER, lambda a, i: {"mode": self.mode(), "source": self._mode_source()}),
            "mode.set": (ROLE_ADMIN, self.cmd_mode_set),
            "analyze": (ROLE_VIEWER, self.cmd_analyze),
            "ja4.top": (ROLE_VIEWER, self.cmd_ja4_top),
            "intel.status": (ROLE_VIEWER, lambda a, i: self.intel.status() if self.cfg.intel.enabled else []),
            "intel.update": (ROLE_ADMIN, self.cmd_intel_update),
            "intel.check": (ROLE_VIEWER, self.cmd_intel_check),
            "geo.status": (ROLE_VIEWER, lambda a, i: self.geo.status() if self.cfg.geo.enabled else {"enabled": False}),
            "geo.update": (ROLE_ADMIN, self.cmd_geo_update),
            "llm.status": (ROLE_VIEWER, self.cmd_llm_status),
            "llm.set_key": (ROLE_ADMIN, self.cmd_llm_set_key),
            "llm.delete_key": (ROLE_ADMIN, self.cmd_llm_delete_key),
            "llm.test": (ROLE_ADMIN, self.cmd_llm_test),
            "llm.eval": (ROLE_ADMIN, self.cmd_llm_eval),
            "llm.eval_status": (ROLE_ADMIN, self.cmd_llm_eval_status),
            "llm.eval_cancel": (ROLE_ADMIN, lambda a, i: self._llm_eval().cancel()),
            "secret.list": (ROLE_ADMIN, self.cmd_secret_list),
            "secret.set": (ROLE_ADMIN, self.cmd_secret_set),
            "secret.delete": (ROLE_ADMIN, self.cmd_secret_delete),
            "alerts.status": (ROLE_VIEWER, lambda a, i: self.alerts.status()),
            "alerts.test": (ROLE_ADMIN, lambda a, i: self.alerts.test()),
            "digest.run": (ROLE_ADMIN, self.cmd_digest),
            "dashboard.login": (ROLE_VIEWER, self.cmd_dashboard_login),
            "fleet.status": (ROLE_VIEWER, lambda a, i: self.fleet.status() if self.fleet else {"enabled": False}),
            "fleet.sync": (ROLE_ADMIN, self.cmd_fleet_sync),
            "config.reload": (ROLE_ADMIN, lambda a, i: self.reload()),
            "protection.get": (ROLE_VIEWER, lambda a, i: self.protection.status()),
            "protection.set": (ROLE_ADMIN, lambda a, i: self.protection.set(_arg(a, "value"), i.user)),
            "inventory.status": (ROLE_VIEWER, lambda a, i: self.inventory.status()),
            "inventory.check": (ROLE_ADMIN, lambda a, i: {"changes": self.inventory.check()}),
            "inventory.accept": (ROLE_ADMIN, self.cmd_inventory_accept),
            "setup.status": (ROLE_VIEWER, self.cmd_setup_status),
            "setup.detect": (ROLE_ADMIN, self.cmd_setup_detect),
            "setup.apply": (ROLE_ADMIN, self.cmd_setup_apply),
            "audit.list": (ROLE_ADMIN, lambda a, i: self.store.list_audit(_arg(a, "limit", int, 50))),
            "store.check": (ROLE_ADMIN, lambda a, i: {**self.store.check(), "status": self.store.status()}),
            "firewall.reapply": (ROLE_ADMIN, self.cmd_firewall_reapply),
            "firewall.teardown": (ROLE_ADMIN, self.cmd_firewall_teardown),
        }
        self._init_advanced()
        self._init_protect()

    # ================================================================== runtime state
    @property
    def runtime_path(self) -> str:
        return os.path.join(self.cfg.general.state_dir, "runtime.json")

    def _use_promoted_model(self, pipeline: Pipeline, cfg: Config) -> None:
        """Put the model that guarded retraining promoted (state_dir/model.json.gz) in place of the bundled one.
        Called for every new pipeline, and once more at start when the learner exists (it is created after
        the first pipeline; without that second call a restart went back to the bundled model)."""
        al = self.active_learner
        if al is not None and al.model_path and os.path.exists(al.model_path) and cfg.engine.model_enabled \
                and not cfg.engine.model_path:
            pipeline.model = self._load_promoted_model(al.model_path, pipeline.model)

    @staticmethod
    def _load_promoted_model(path: str, bundled):
        """The model promoted by guarded retraining; if its file is damaged, the one it replaced; else the
        bundled model. A bad model file must not stop the daemon from starting."""
        from .engine.model import PayloadModel
        from .fsutil import STATE_ERRORS, set_aside
        try:
            return PayloadModel.load(path)
        except STATE_ERRORS as exc:
            previous = path + ".previous.gz"
            try:
                model = PayloadModel.load(previous) if os.path.exists(previous) else bundled
            except STATE_ERRORS:
                model = bundled
            set_aside(path, "retrained detection model", exc, recovered=model is not bundled)
            return model

    def _unsaved_marker(self) -> tuple:
        """Changes whenever a state save or a database write fails or has to wait."""
        st = self.store.status()
        return (sum(p["failures"] for p in save_problems()), st["waiting"] + st["lost"] + st["stored_later"])

    def _secrets_problem(self) -> list:
        from .secrets import unreadable_reason
        reason = unreadable_reason(self.secrets_path)
        return [{"what": "secrets file", "path": self.secrets_path, "reason": reason, "kept_as": None,
                 "recovered": False, "unreadable": True}] if reason else []

    def _load_runtime(self) -> dict:
        def parse(data: dict) -> dict:
            if data.get("mode") is not None and data["mode"] not in MODES:
                raise ValueError(f"unknown mode {data['mode']!r}")
            return data
        # The mode an admin chose lives here. If the file is damaged the previous version is used; if that
        # fails too, the mode from config.toml applies and status says that the file was damaged.
        return load_state(self.runtime_path, "runtime settings (mode)", parse, backup=True) or {}

    def _save_runtime(self) -> None:
        # Several threads save (commands, mode governor, autonomy): one writer at a time, and a snapshot so a
        # key added meanwhile cannot break the dump. A half-written file here would lose the chosen mode.
        with self._runtime_lock:
            atomic_write_json(self.runtime_path, dict(self.runtime), backup=True, what="runtime settings (mode)")

    def base_mode(self) -> str:
        """The mode an admin chose (runtime `mode` command), else the protection setting's, else config.toml."""
        mode = self.runtime.get("mode")
        if mode in MODES:
            return mode
        protection = getattr(self, "protection", None)
        chosen = protection.mode() if protection is not None else None
        return chosen or self.cfg.general.mode

    def _protection_changed(self) -> None:
        """A new protection setting (or Monitor then On switching itself On): mode, alerts, firewall."""
        off = self.protection.setting() == "off"
        self.alerts.paused = off
        fw = self.firewall
        if fw is not None and getattr(fw, "suspended", False) != off:
            fw.suspended = off
            try:
                if off:
                    fw.teardown()
                else:
                    fw.apply(self.lists, inspect=self.inspect_enabled)
            except FirewallError as exc:
                log.error("firewall %s failed: %s", "removal" if off else "apply", exc)
        self._mode_changed()

    def _emergency(self) -> Optional[dict]:
        em = self.runtime.get("emergency")
        return em if isinstance(em, dict) and em.get("until", 0) > time.time() else None

    def mode(self) -> str:
        """The mode in effect: enforce during a time-boxed emergency ([automode]), else the chosen mode."""
        return "enforce" if self._emergency() else self.base_mode()

    def _mode_source(self) -> str:
        em = self._emergency()
        if em:
            left = max(0, int((em["until"] - time.time()) // 60))
            return f"emergency enforce, {left} min left, then back to {self.base_mode()}: {em.get('reason', '')}"
        if self.runtime.get("mode") in MODES:
            return "runtime (port-authority mode)"
        protection = getattr(self, "protection", None)
        if protection is not None and protection.setting() != "custom":
            return f"protection: {protection.status()['label']} ({protection.source()})"
        return "config.toml"

    def _provider_factory(self):
        return build_provider(self.cfg.llm, get_api_key(self.cfg.llm.provider, self.secrets_path))

    def _llm_complete(self) -> Optional[Callable[[str, str], str]]:
        if not (self.cfg.llm.enabled and self.cfg.digest.use_llm):
            return None
        return lambda system, user: self.llm_gateway.complete("digest", system, user, max_tokens=600).text

    # ================================================================== list events -> bus
    def _on_list_event(self, event: str, kind: str, obj: object) -> None:
        if event == "ban" and isinstance(obj, Ban):
            self.bus.publish("ban", {**ban_dict(obj), "permanent": False})
        elif event == "unban" and isinstance(obj, Ban):
            self.bus.publish("unban", {"ip": obj.ip, "target": obj.key, "added_by": obj.added_by})
        elif event == "add" and kind == "deny" and isinstance(obj, ListEntry) and obj.added_by == "escalation":
            ip = obj.network.split("/")[0]
            self.bus.publish("ban", {"ip": ip, "reason": obj.comment, "added_by": "escalation",
                                     "expires_at": time.time() + 10 * 365 * 86400, "score": 100, "permanent": True,
                                     "level": self.lists.offense_count(ip)})

    # ================================================================== setup
    def setup(self) -> None:
        cfg = self.cfg
        if self.require_root and os.geteuid() != 0:
            raise PermissionError("the daemon must run as root (it manages nftables and NFQUEUE)")
        os.makedirs(cfg.general.state_dir, mode=0o750, exist_ok=True)
        stale = remove_stale_tmp(cfg.general.state_dir)
        if stale:
            log.info("removed %d unfinished state file(s) left by an earlier run", stale)
        self._runtime_lock = threading.Lock()
        self._last_jobs: Dict[str, float] = {}
        self._last_storage_alert = self._last_disk_alert = self._last_lists_save = self._last_ban_alert = 0.0
        self._evicted_seen = 0
        self.disk: Dict[str, Any] = {}
        self.runtime = self._load_runtime()
        self._last_digest = self.runtime.get("last_digest")
        self.bus = EventBus()
        self.store = EventStore(os.path.join(cfg.general.state_dir, "events.db"), bus=self.bus)
        from .protection import Protection
        from .store import would_block_rows
        self.protection = Protection(lambda: self.cfg, self.runtime, self._save_runtime, self._protection_changed,
                                     publish=self.bus.publish,
                                     false_positives=lambda since: sum(
                                         1 for r in would_block_rows(self.store, since) if r[2] == "fp"))
        from .inventory import Inventory
        self.inventory = Inventory(cfg.general.state_dir, publish=self.bus.publish)
        self.store.redact = cfg.general.redact_events
        self.lists = ListManager(
            os.path.join(cfg.general.state_dir, "lists.json"), never_ban=cfg.lists.never_ban,
            min_deny_prefix_v4=cfg.lists.min_deny_prefix_v4, min_deny_prefix_v6=cfg.lists.min_deny_prefix_v6,
        )
        self.lists.escalation = cfg.escalation
        self.lists.max_bans = cfg.firewall.max_bans
        self.lists.ipv6_ban_prefix = cfg.firewall.ipv6_ban_prefix
        self.lists.unproven = lambda ip: self.pipeline is not None and self.pipeline.source_unproven(ip)
        self.store.group = self.lists.source_key  # the stored-events limit is per source, not per IPv6 address
        self.lists.load_state()
        self.lists.load_config_entries(cfg.lists.allow, cfg.lists.deny)
        self.lists.listeners.append(self._on_list_event)
        self.feedback = FeedbackStore(cfg.general.state_dir)

        self.intel = IntelManager(cfg.intel, cfg.general.state_dir, self.lists, self.bus, on_change=self._sync_extras,
                                  secret_getter=lambda name: get_secret("integrations", name, self.secrets_path))
        self.geo = GeoManager(cfg.geo, cfg.general.state_dir, self.bus, on_change=self._sync_extras)
        if cfg.intel.enabled:
            self.intel.load_cache()
        if cfg.geo.enabled:
            self.geo.load_cache()

        self.authorizer = Authorizer(cfg.auth, self.group_lookup)
        self._setup_llm_guard()  # every LLM call goes through the token/cost budget
        self.reviewer = Reviewer(cfg, self._provider_factory, self.lists, self.store, self.mode, bus=self.bus,
                                 feedback=self.feedback, gateway=self.llm_gateway)
        self.pipeline = self._build_pipeline(cfg)
        self._setup_advanced()
        self._use_promoted_model(self.pipeline, cfg)
        self._setup_protect()
        if cfg.llm.enabled:
            if not get_api_key(cfg.llm.provider, self.secrets_path) and cfg.llm.provider not in (
                "ollama", "openai_compatible"
            ):
                self.warnings.append(
                    f"LLM review enabled but no API key for '{cfg.llm.provider}'; "
                    f"run: sudo port-authority llm set-key {cfg.llm.provider}"
                )
            self.reviewer.start()
        if os.geteuid() == 0:
            self.warnings += permission_warnings(self.secrets_path)

        self.alerts = AlertDispatcher(cfg.alerts, self.secrets_path, self.bus)
        self.alerts.paused = self.protection.setting() == "off"
        self.alerts.start()
        self.exports = ExportManager(cfg.export, self.bus)
        self.warnings += [f"export disabled: {e}" for e in self.exports.errors]
        self.exports.start()
        self.metrics = Metrics(self.bus, gauges=self._gauges)

        # Keep our queue numbers off queues another program (Suricata in IPS mode ...) listens on or feeds.
        self.queue_remap: Dict[str, int] = {}
        self.coexisting: List[dict] = []
        if self.enable_sensors:
            self._check_coexistence(cfg)
        # Bind NFQUEUE *before* adding queue rules, so a missing listener never blackholes traffic.
        if self.enable_sensors and cfg.firewall.enabled and cfg.sensors.nfqueue.enabled:
            self.nfqueue = NfqueueSensor(cfg.firewall.queue_num, self.pipeline, fail_open=cfg.firewall.fail_open,
                                         max_len=cfg.firewall.queue_max_len)
            self.nfqueue.start()
            if not self.nfqueue.available:
                cause = "module" if "not installed" in (self.nfqueue.error or "") else "bind"
                self.warnings.append(inspection_help(cause))
        self.inspect_enabled = bool(self.nfqueue and self.nfqueue.available)
        if cfg.outbound.enabled:
            self.outbound = OutboundMonitor(cfg.outbound, self.pipeline, self.intel if cfg.intel.enabled else None)
            if self.enable_sensors and cfg.firewall.enabled:
                self.nfqueue_out = NfqueueSensor(cfg.outbound.queue_num, self.pipeline, fail_open=True,
                                                 handler=self.outbound.handle, name="nfqueue-out")
                self.nfqueue_out.start()
                if not self.nfqueue_out.available:
                    self.warnings.append(f"outbound monitoring disabled: {self.nfqueue_out.error}")
            self.outbound_inspect = bool(self.nfqueue_out and self.nfqueue_out.available)
        self._setup_dns_queue()

        if cfg.firewall.enabled:
            self.firewall = NftablesFirewall(cfg.firewall, self.runner)
            self.firewall.suspended = self.protection.setting() == "off"  # Off: no rules at all
            if self.outbound is not None:
                self.outbound.firewall = self.firewall
            self._configure_firewall(cfg)
            self._sync_extras(apply=False)
            try:
                self.firewall.apply(self.lists, inspect=self.inspect_enabled)
            except FirewallError as exc:
                if not (self.inspect_enabled or self.outbound_inspect):
                    raise
                # e.g. kernel without nft_queue: keep enforcing the lists, just without inspection
                log.warning("packet inspection disabled: kernel rejected the NFQUEUE rule (%s)", exc)
                self.warnings.append(inspection_help("kernel"))
                for sensor in (self.nfqueue, self.nfqueue_out, self.nfqueue_dns):
                    if sensor is not None:
                        sensor.stop()
                        sensor.available = False
                        sensor.error = ("the kernel has no packet queue support; optional, to turn it on: "
                                        "sudo modprobe nfnetlink_queue nft_queue, then restart port-authority")
                self.inspect_enabled = self.outbound_inspect = False
                self.firewall.outbound_inspect = False
                self.firewall.dns_queue = None
                self.firewall.apply(self.lists, inspect=False)
            self.lists.listeners.append(self.firewall.on_list_change)
            if self.inspect_enabled and self.runner is None:
                warning = enable_conntrack_accounting()
                if warning:
                    self.warnings.append(warning)
            if cfg.fastpath.mode == "xdp":
                self._setup_xdp()
        else:
            self.warnings.append("firewall.enabled = false: detection only, nothing is blocked")

        if self.enable_sensors:
            for wcfg in cfg.sensors.weblog:
                if wcfg.enabled:
                    weblog = WeblogSensor(wcfg, self.pipeline)
                    weblog.start()
                    self.weblogs.append(weblog)
            if cfg.sensors.authlog.enabled:
                self.authlog = AuthlogSensor(cfg.sensors.authlog, self.pipeline,
                                             deception=self.deception if cfg.deception.enabled else None)
                self.authlog.start()
                if self.authlog.error:
                    self.warnings.append(f"auth log sensor: {self.authlog.error}")
            if cfg.sensors.honeypot.enabled:
                self.honeypot = HoneypotSensor(cfg.sensors.honeypot, self.pipeline)
                self.honeypot.start()
                if not self.honeypot.listening:
                    self.warnings.append("honeypot enabled but every configured port is in use")

        if self.enable_network:
            if cfg.intel.enabled:
                self.intel.start()
            if cfg.geo.enabled:
                self.geo.start()
            if cfg.metrics.enabled:
                self.metrics_server = MetricsServer(cfg.metrics, self.metrics)
                self.metrics_server.start()
            if cfg.dashboard.enabled:
                from .dashboard import Dashboard
                self.dashboard = Dashboard(cfg.dashboard, self.dispatch)
                self.dashboard.start()
            if cfg.fleet.enabled:
                from .fleet import FleetNode
                self.fleet = FleetNode(cfg.fleet, lambda: get_secret("fleet", "key", self.secrets_path), self.lists,
                                       self.bus)
                self.lists.listeners.append(self.fleet.on_list_change)
                if not get_secret("fleet", "key", self.secrets_path):
                    self.warnings.append("fleet enabled but no key: sudo port-authority fleet set-key --generate")
                self.fleet.start()

        self._start_advanced()
        self._start_protect()

        if self.enable_socket:
            self.server = ControlServer(self.socket_path, self.dispatch, self.authorizer,
                                        socket_group=cfg.auth.viewer_group)
            threading.Thread(target=self.server.serve_forever, name="control", daemon=True).start()

        for w in self.warnings:
            log.warning(w)
        log.info("port.authority %s started in %s mode (inspection %s, outbound %s, %d web log(s), auth log %s, "
                 "honeypot %s, LLM %s)", __version__, self.mode(), "on" if self.inspect_enabled else "off",
                 "on" if self.outbound_inspect else "off", len(self.weblogs), "on" if self.authlog else "off",
                 "on" if self.honeypot else "off",
                 f"{cfg.llm.provider}/{cfg.llm.model}" if cfg.llm.enabled else "off")

    def _build_pipeline(self, cfg: Config) -> Pipeline:
        pipeline = Pipeline.build(cfg, self.lists, store=self.store, reviewer=self.reviewer, mode_getter=self.mode,
                                  bus=self.bus, feedback=self.feedback,
                                  geo_lookup=self.geo.lookup if cfg.geo.enabled else None)
        self._use_promoted_model(pipeline, cfg)
        self._attach_pipeline(pipeline)
        if hasattr(self, "crs"):
            self._attach_protect(pipeline)
        return pipeline

    def _configure_firewall(self, cfg: Config) -> None:
        fw = self.firewall
        if fw is None:
            return
        fw.cfg = cfg.firewall
        fw.ratelimits = list(cfg.ratelimit)
        fw.throttle_rate = cfg.engine.throttle_rate if cfg.engine.review_action == "throttle" else None
        fw.outbound = cfg.outbound if cfg.outbound.enabled else None
        fw.outbound_inspect = self.outbound_inspect
        fw.fastpath = cfg.fastpath if cfg.fastpath.mode == "nft-ingress" or self.xdp_fallback else None
        fw.geo_allow_ports = list(cfg.geo.allow_only_ports)
        from .shields import fragment_rule
        fw.shield_frag, fw.shield_frag_exempt = fragment_rule(cfg.shields, self.mode())
        from .dos import make_plan
        fw.dos = make_plan(cfg, self.mode())
        self._configure_firewall_advanced(cfg)

    def _check_coexistence(self, cfg: Config) -> None:
        from . import coexist
        try:
            self.coexisting = coexist.detect()
        except Exception:  # noqa: BLE001 - detection is advisory
            log.exception("could not look for other security tools")
        for t in self.coexisting:
            if t["running"]:
                log.info("also running: %s. %s", t["tool"], t["advice"])
        if not cfg.firewall.enabled:
            return
        wanted = {"firewall": cfg.firewall.queue_num}
        if cfg.outbound.enabled:
            wanted["outbound"] = cfg.outbound.queue_num
        if cfg.dns.enabled:
            wanted["dns"] = cfg.dns.queue_num
        own = (cfg.firewall.table, f"{cfg.firewall.table}_dos", f"{cfg.firewall.table}_fast")
        taken = coexist.bound_queues() | coexist.ruleset_queues(coexist.list_ruleset(), own)
        plan = coexist.plan_queues(wanted, taken)
        self.queue_remap = {k: v for k, v in plan.items() if v != wanted[k]}
        for name, q in self.queue_remap.items():
            self.warnings.append(f"NFQUEUE {wanted[name]} ({name}) is already used by another program "
                                 f"(Suricata IPS?); using queue {q} instead")
        self._apply_queue_remap(cfg)

    def _apply_queue_remap(self, cfg: Config) -> None:
        remap = getattr(self, "queue_remap", {})
        if "firewall" in remap:
            cfg.firewall.queue_num = remap["firewall"]
        if "outbound" in remap:
            cfg.outbound.queue_num = remap["outbound"]
        if "dns" in remap:
            cfg.dns.queue_num = remap["dns"]

    def _sync_extras(self, apply: bool = True) -> None:
        """Push intel/geo networks into the firewall (called at start and whenever feeds change)."""
        fw = self.firewall
        if fw is None:
            return
        intel_on = self.cfg.intel.enabled
        geo_on = self.cfg.geo.enabled
        crowdsec = getattr(self, "crowdsec", None)
        fw.set_extra("intel_in", (self.intel.networks("inbound") if intel_on else [])
                     + (crowdsec.networks() if crowdsec is not None else []))
        fw.set_extra("intel_out", self.intel.networks("outbound") if intel_on and self.cfg.outbound.enabled else [])
        fw.set_extra("geo_block", self.geo.block_networks() if geo_on else [])
        fw.set_extra("geo_allow", self.geo.allow_networks() if geo_on else [])
        fw.geo_allow_active = geo_on and self.geo.allow_active
        if not apply:
            fw.dirty = False

    def _setup_xdp(self) -> None:
        self.xdp = XdpFastpath(self.cfg.fastpath)
        problem = self.xdp.check()
        if not problem:
            try:
                self._xdp_full_sync()
                self.lists.listeners.append(self.xdp.on_list_change)
                return
            except FastpathError as exc:
                problem = f"failed to load: {exc}"
        # Typical in a container (no bpftool or pa_xdp.o, no CAP_SYS_ADMIN, memlock limit on kernels before 5.11).
        # The nftables netdev ingress hook drops the same sources before conntrack and routing, with no BPF at all.
        self.xdp = None
        self.xdp_fallback = True
        self.warnings.append(f"XDP fast path unavailable ({problem}); using the nftables ingress fast path instead")
        if self.firewall is not None:
            self.firewall.fastpath = self.cfg.fastpath
            try:
                self.firewall.apply(self.lists, inspect=self.inspect_enabled)
            except FirewallError as exc:
                self.xdp_fallback = False
                self.firewall.fastpath = None
                self.warnings.append(f"nftables ingress fast path also failed: {exc}")
                self.firewall.apply(self.lists, inspect=self.inspect_enabled)

    def _xdp_full_sync(self) -> None:
        fw = self.firewall
        if self.xdp is None or fw is None:
            return
        allow = [e.network for e in self.lists.entries("allow")]
        blocks: Dict[str, Any] = {"deny": [e.network for e in self.lists.entries("deny")],
                  "intel": fw.extra["intel_in"][4] + fw.extra["intel_in"][6],
                  "geo": fw.extra["geo_block"][4] + fw.extra["geo_block"][6]}
        self.xdp.full_sync(allow, blocks, self.lists.bans())

    # ================================================================== main loop
    def run(self) -> None:
        self.setup()
        signal.signal(signal.SIGTERM, lambda *_: self._stop.set())
        signal.signal(signal.SIGINT, lambda *_: self._stop.set())
        signal.signal(signal.SIGHUP, lambda *_: self._reload_requested.set())
        try:
            while not self._stop.wait(1.0):
                if self._reload_requested.is_set():
                    self._reload_requested.clear()
                    try:
                        self.reload()
                    except Exception as exc:
                        log.error("reload failed: %s", exc)
                self._housekeeping()
        finally:
            self.shutdown()

    def _housekeeping(self, now: Optional[float] = None) -> None:
        """The periodic jobs of the main loop. Nothing in here may end the loop: a job that fails (a full
        disk, a bug) is logged and tried again at its next turn, and the others still run."""
        now = time.time() if now is None else now
        last = self._last_jobs
        jobs = (("sweep", 5, self.tick), ("retry saves", 15, self._retry_saves), ("disk watch", 60, self._check_disk),
                ("purge", 3600, self._purge_events), ("database check", self.cfg.general.db_check_interval, self._check_db),
                ("inventory", self.cfg.general.inventory_interval, self.inventory.check))
        for name, every, job in jobs:
            if not every:
                continue
            since = now - last.get(name, 0.0)
            # since < 0: the clock was set back (a wrong hardware clock corrected after start, a restored
            # virtual machine). Without this the jobs would stand still until the clock caught up again.
            if 0 <= since < every:
                continue
            # the first database check waits one interval: the file was opened and read a moment ago
            if name in ("database check", "inventory") and name not in last:
                last[name] = now
                if name == "inventory" and self.inventory.baseline() is None:
                    try:
                        job()  # setup did not take one: this start is the baseline
                    except Exception:
                        log.exception("inventory baseline failed; it is tried again in %ds", every)
                continue
            last[name] = now
            try:
                job()
            except Exception:
                log.exception("housekeeping job '%s' failed; it runs again in %ds", name, every)

    def _purge_events(self) -> None:
        removed = self.store.purge(self.cfg.general.event_retention)
        if removed:
            log.info("purged %d old events", removed)

    def _check_db(self) -> None:
        # In its own thread: the check reads the whole file, and the main loop has other jobs.
        def work() -> None:
            res = self.store.check()
            if not res.get("ok") and not res.get("skipped"):
                log.error("event database check found damage: %s", "; ".join(res.get("problems", []))[:300])
        threading.Thread(target=work, name="pa-db-check", daemon=True).start()

    def _retry_saves(self) -> None:
        self.store.flush()
        still = retry_pending()
        now = time.time()
        if still and now - self._last_storage_alert >= 3600:
            self._last_storage_alert = now
            probs = save_problems()
            self.bus.publish("alert", {
                "kind": "storage", "ip": None, "score": 70,
                "title": f"port.authority cannot save its state ({probs[0]['error']})",
                "body": "Not on disk right now: " + ", ".join(sorted({p["what"] for p in probs})) + ". Detection and "
                        "blocking continue, and everything is saved as soon as the disk allows it; changes made "
                        f"since would be lost by a restart before then. Check: df -h {self.cfg.general.state_dir}"})

    def _check_disk(self) -> None:
        need = self.cfg.general.min_free_mb
        try:
            usage = shutil.disk_usage(self.cfg.general.state_dir)
        except OSError as exc:
            self.disk = {"error": str(exc)}
            return
        free_mb = usage.free // (1024 * 1024)
        low = bool(need) and free_mb < need
        self.disk = {"free_mb": free_mb, "total_mb": usage.total // (1024 * 1024), "low": low, "min_free_mb": need}
        now = time.time()
        if low and now - self._last_disk_alert >= 6 * 3600:
            self._last_disk_alert = now
            log.warning("only %d MB free on the filesystem of %s", free_mb, self.cfg.general.state_dir)
            self.bus.publish("alert", {
                "kind": "storage", "ip": None, "score": 50,
                "title": f"port.authority: only {free_mb} MB free under {self.cfg.general.state_dir}",
                "body": "When the disk is full, events, labels and state changes cannot be written (detection and "
                        "blocking continue). Free some space, or lower general.event_retention."})

    def tick(self) -> None:
        self.lists.sweep()
        try:
            self.protection.tick()
        except Exception:  # noqa: BLE001 - the sweep must go on
            log.exception("protection tick failed")
        now = time.time()
        # A large ban table is megabytes of JSON: written once a minute then, not at every sweep.
        if self.lists.dirty and (self.lists.ban_count() < 5000 or now - self._last_lists_save >= 60):
            self._last_lists_save = now
            self.lists.save_state()
        if self.lists.evicted > self._evicted_seen and now - self._last_ban_alert >= 3600:
            self._last_ban_alert, dropped = now, self.lists.evicted - self._evicted_seen
            self._evicted_seen = self.lists.evicted
            log.warning("ban table full (%d): %d bans were dropped early to make room", self.lists.max_bans, dropped)
            self.bus.publish("alert", {
                "kind": "dos", "ip": None, "score": 80,
                "title": f"ban table full ({self.lists.max_bans} sources banned at once)",
                "body": f"{dropped} bans closest to expiring were dropped to make room. This many attacking sources "
                        "is a distributed attack: per-address bans will not end it. Consider [geo] country/ASN rules, "
                        "[[ratelimit]], the [dos] guard, or filtering upstream. firewall.max_bans raises the ceiling."})
        if self.firewall is not None and self.firewall.dirty:
            try:
                self.firewall.apply(self.lists, inspect=self.inspect_enabled)
                self._xdp_full_sync()
            except (FirewallError, FastpathError) as exc:
                log.error("firewall re-apply failed: %s", exc)
        if self.cfg.digest.enabled and digest_mod.due(self.cfg.digest.time, self._last_digest):
            self._last_digest = datetime.now().strftime("%Y-%m-%d")
            self.runtime["last_digest"] = self._last_digest
            self._save_runtime()
            threading.Thread(target=self._run_digest, kwargs={"send": True}, name="digest", daemon=True).start()

    def _run_digest(self, send: bool = True) -> dict:
        extras = {"auth_success_after_failures": self.authlog.stats["suspicious_success"] if self.authlog else 0}
        d = digest_mod.build_digest(self.store, self.lists, self.cfg.digest.hours, llm_complete=self._llm_complete(),
                                    include_ips=self.cfg.llm.send_source_ip, extras=extras,
                                    block=self.cfg.engine.block_threshold)
        d["path"] = digest_mod.save(self.cfg.general.state_dir, d)
        if send:
            self.bus.publish("alert", {"kind": "digest", "title": d["title"], "body": d["text"], "score": 0,
                                       "ip": None})
        return d

    def shutdown(self) -> None:
        log.info("shutting down")
        for component in (self.server,):
            if component is not None:
                component.close()
        for c in [self.dashboard, self.metrics_server, self.fleet]:
            if c is not None:
                try:
                    c.stop()
                except Exception:
                    log.debug("stop failed", exc_info=True)
        for s in self.weblogs:
            s.stop()
        for other in (self.authlog, self.honeypot, self.nfqueue, self.nfqueue_out):
            if other is not None:
                other.stop()
        self._stop_protect()
        self._stop_advanced()
        self.intel.stop()
        self.geo.stop()
        self.reviewer.stop()
        self.alerts.stop()
        self.exports.stop()
        try:
            self.lists.save_state()
        except OSError as exc:
            log.error("could not save lists: %s", exc)
        # With fail_open the queue rules use 'bypass', so the table can stay (deny/ban keep working).
        # Fail-closed queues would drop all monitored traffic with no listener, so remove them.
        if self.firewall is not None and self.firewall.applied and not self.cfg.firewall.fail_open:
            try:
                self.firewall.apply(self.lists, inspect=False)
            except FirewallError as exc:
                log.error("firewall cleanup failed: %s", exc)
        if self.xdp is not None:
            self.xdp.unload()
        retry_pending()  # one more try for state that could not be saved (a disk that was full)
        self.store.close()

    def reload(self) -> dict:
        with self._reload_lock:
            new = load_config(self.config_path)  # raises ConfigError; old config stays active
            from .profile import apply_profile
            self.profile = apply_profile(new)
            self._apply_queue_remap(new)
            restart_sections = ("sensors", "outbound", "metrics", "dashboard", "fleet", "export", "fastpath",
                                "runtime", "memory", "ebpf", "tarpit", "dns", "hub_client", "kubernetes", "cve")
            # read live by the running sensor, so a reload is enough: [ebpf] block = false lifts blocks in seconds
            live = {"ebpf": ("block",)}

            def plain(section, value):
                if isinstance(value, list):
                    return [asdict(v) for v in value]
                d = asdict(value)
                for key in live.get(section, ()):
                    d.pop(key, None)
                return d
            changed = [s for s in restart_sections if plain(s, getattr(new, s)) != plain(s, getattr(self.cfg, s))]
            if self.cfg.ebpf.block is False and new.ebpf.block is not False:
                changed.append("ebpf.block (the agent loads its blocking programs at start)")
            if (new.firewall.queue_num, new.firewall.enabled) != (self.cfg.firewall.queue_num, self.cfg.firewall.enabled):
                changed.append("firewall.queue_num/enabled")
            self.cfg = new
            self.lists.set_never_ban(new.lists.never_ban)
            self.lists.min_prefix = {4: new.lists.min_deny_prefix_v4, 6: new.lists.min_deny_prefix_v6}
            self.lists.escalation = new.escalation
            self.lists.max_bans = new.firewall.max_bans
            self.store.redact = new.general.redact_events
            self.lists.set_ipv6_ban_prefix(new.firewall.ipv6_ban_prefix)
            self.lists.load_config_entries(new.lists.allow, new.lists.deny)
            self.authorizer.cfg = new.auth
            self.reviewer.cfg = new
            self.reviewer.reset_provider()
            if new.llm.enabled and (self.reviewer._thread is None or not self.reviewer._thread.is_alive()):
                self.reviewer.start()
            self.alerts.cfg = new.alerts
            self.intel.cfg = new.intel
            self.geo.cfg = new.geo
            for component, section in ((self.deception, "deception"), (self.campaigns, "campaigns"),
                                       (self.correlator, "correlation")):
                if component is not None:
                    component.cfg = getattr(new, section)
            pipeline = self._build_pipeline(new)
            pipeline.behavior = self.pipeline.behavior  # keep learned baselines
            pipeline.ja4_counts = self.pipeline.ja4_counts
            pipeline._unproven = self.pipeline._unproven  # what is known about forgeable evidence survives a reload
            self.pipeline = pipeline
            for sensor in [self.nfqueue, *self.weblogs, self.authlog, self.honeypot, self.outbound]:
                if sensor is not None:
                    sensor.pipeline = pipeline
            if self.firewall is not None:
                self._configure_firewall(new)
                self._sync_extras(apply=False)
                self.firewall.apply(self.lists, inspect=self.inspect_enabled)
            self._ensure_shields()
            self.feedback.llm_benign_pending = new.feedback.llm_benign_needs_review
            notes = []
            if changed:
                notes.append(f"changes to {', '.join(changed)} take effect after: sudo systemctl restart port-authority")
            log.info("configuration reloaded")
            return {"reloaded": True, "notes": notes}

    # ================================================================== metrics gauges
    def _gauges(self) -> List[tuple]:
        g: List[tuple] = [
            ("pa_up", "port.authority daemon is running", {}, 1),
            ("pa_uptime_seconds", "Seconds since start", {}, time.time() - self.started_at),
            ("pa_bans_active", "Active temporary bans", {}, len(self.lists.bans())),
        ]
        for m in MODES:
            g.append(("pa_mode", "Current mode (1 = active)", {"mode": m}, 1 if self.mode() == m else 0))
        for kind in ("allow", "deny"):
            g.append(("pa_list_entries", "Allow/deny list entries", {"list": kind}, len(self.lists.entries(kind))))
        for k, v in self.pipeline.stats.items():
            g.append((f"pa_engine_{k}", f"Engine {k.replace('_', ' ')} (cumulative)", {}, v, "counter"))
        if self.cfg.intel.enabled:
            for f in self.intel.status():
                g.append(("pa_intel_entries", "Threat-intel networks loaded", {"feed": f["name"]}, f["entries"]))
        if self.nfqueue is not None:
            g.append(("pa_nfqueue_packets", "Packets received from NFQUEUE", {}, self.nfqueue.stats["packets"], "counter"))
        if self.authlog is not None:
            g.append(("pa_authlog_failures", "Authentication failures seen", {}, self.authlog.stats["failures"],
                      "counter"))
        lines = sum(s.stats["lines"] for s in self.weblogs)
        g.append(("pa_weblog_lines", "Web-server log lines processed", {}, lines, "counter"))
        if self.cfg.llm.enabled:
            st = self.reviewer.status()
            g.append(("pa_llm_queue_depth", "Events waiting for LLM review", {}, st["queue_depth"]))
            g.append(("pa_llm_requests_today", "LLM requests today", {}, st["requests_today"]))
        if self.firewall is not None and self.runner is None:
            for rule, packets in self.firewall.stats().items():
                g.append(("pa_firewall_packets", "Packets matched by port.authority rules", {"rule": rule}, packets,
                          "counter"))
        if self.xdp is not None:
            for k, v in self.xdp.stats().items():
                g.append(("pa_xdp_dropped", "Packets dropped by the XDP fast path", {"reason": k}, v, "counter"))
        g += self._advanced_gauges()
        g += self._protect_gauges()
        return g

    # ================================================================== dispatch
    def dispatch(self, identity: Identity, cmd: str, args: dict) -> dict:
        entry = self.commands.get(cmd)
        if entry is None:
            return {"ok": False, "error": f"unknown command {cmd!r}"}
        role, handler = entry
        denied = self.authorizer.check(identity, cmd, role)
        audited = role == ROLE_ADMIN
        if denied:
            if audited:
                self.store.add_audit(uid=identity.uid, user=identity.user, role=identity.role, command=cmd,
                                     args=args, ok=False, detail=f"denied: {denied}")
            return {"ok": False, "error": denied}
        limited = identity.role != ROLE_ADMIN
        if limited:
            busy = self._viewer_enter(identity.uid)
            if busy:
                return {"ok": False, "error": busy}
        started = time.monotonic()
        before = self._unsaved_marker()
        payload: Dict[str, Any]
        try:
            result = handler(args, identity)
            ok, payload = True, {"ok": True, "result": result}
        except (ListError, ValueError, ConfigError, FirewallError, LLMError, SecretsError, FastpathError,
                BudgetExceeded, ConnectionError, PermissionError, FileExistsError, HotpatchError, FetchError,
                OverflowError) as exc:
            ok, payload = False, {"ok": False, "error": str(exc)}
        except KeyError as exc:
            ok, payload = False, {"ok": False, "error": f"not found: {exc.args[0] if exc.args else exc}"}
        except OSError as exc:  # full or read-only disk, a path that is not there: the system's own words
            log.warning("command %s: %s", cmd, exc, exc_info=log.isEnabledFor(logging.DEBUG))
            where = f" ({exc.filename})" if isinstance(exc.filename, str) else ""
            ok, payload = False, {"ok": False, "error": f"{exc.strerror or type(exc).__name__}{where}"}
        except Exception:
            log.exception("command %s failed", cmd)
            ok, payload = False, {"ok": False, "error": "internal error (see daemon log)"}
        finally:
            if limited:
                self._viewer_leave(identity.uid, time.monotonic() - started)
        if audited:
            self.store.add_audit(uid=identity.uid, user=identity.user, role=identity.role, command=cmd,
                                 args=args, ok=ok, detail="" if ok else payload.get("error", ""))
            if ok:
                log.info("%s (uid %d, %s) ran %s", identity.user, identity.uid, identity.role, cmd)
            # A command whose change is active but could not be written down must say so.
            unsaved = save_problems()
            if self._unsaved_marker() != before:
                why = unsaved[-1]["error"] if unsaved else (self.store.last_error or {}).get("error", "write failed")
                payload["warning"] = (f"not written to disk ({why}). The change is active in the running daemon and "
                                      f"is saved as soon as that works again; see `port-authority status`.")
        return payload

    # A read-only account cannot change anything, but its commands run in the daemon that also judges
    # packets. Each uid gets a share of time and a number of commands at once; admins are not limited.
    def _viewer_enter(self, uid: int) -> str:
        per_minute, parallel = self.cfg.general.viewer_seconds_per_minute, self.cfg.general.viewer_parallel
        now = time.monotonic()
        with self._viewer_lock:
            spent, running = self._viewer_use.setdefault(uid, (deque(), [0]))
            while spent and spent[0][0] < now - 60:
                spent.popleft()
            if parallel and running[0] >= parallel:
                return f"busy: this read-only account already has {running[0]} commands running; try again shortly"
            used = sum(seconds for _, seconds in spent)
            if per_minute and used >= per_minute:
                wait = max(1, int(60 - (now - spent[0][0])) + 1)
                return (f"busy: this read-only account used {used:.0f}s of the daemon's time in the last minute "
                        f"(limit {per_minute}s); try again in {wait}s")
            running[0] += 1
        return ""

    def _viewer_leave(self, uid: int, seconds: float) -> None:
        with self._viewer_lock:
            entry = self._viewer_use.get(uid)
            if entry is None:
                return
            spent, running = entry
            running[0] = max(0, running[0] - 1)
            spent.append((time.monotonic(), seconds))
            if len(self._viewer_use) > 4096:  # uids that have been quiet for a minute are forgotten
                cutoff = time.monotonic() - 60
                for other in [u for u, (s, r) in self._viewer_use.items() if not r[0] and (not s or s[-1][0] < cutoff)]:
                    del self._viewer_use[other]

    # ================================================================== commands
    def cmd_whoami(self, args: dict, ident: Identity) -> dict:
        return {"user": ident.user, "uid": ident.uid, "role": ident.role, "root": ident.is_root}

    def cmd_status(self, args: dict, ident: Identity) -> dict:
        llm = self.cfg.llm
        fw = self.cfg.firewall
        summary = self.store.summary()
        summary["hourly"] = self.store.aggregates(time.time() - 86400)["hourly"]
        sensors: Dict[str, Any] = {
            "nfqueue": {"active": self.inspect_enabled, "error": self.nfqueue.error if self.nfqueue else None,
                        **(self.nfqueue.stats if self.nfqueue else {})},
            "weblog": [{"path": s.cfg.path, "error": s.error, **s.stats} for s in self.weblogs],
        }
        if self.authlog is not None:
            sensors["authlog"] = self.authlog.status()
        if self.honeypot is not None:
            sensors["honeypot"] = self.honeypot.status()
        if self.outbound is not None:
            sensors["outbound"] = {"active": self.outbound_inspect, **self.outbound.status()}
        return {
            "version": __version__,
            "uptime": int(time.time() - self.started_at),
            "mode": self.mode(),
            "mode_source": self._mode_source(),
            "protection": self.protection.status(),
            "firewall": {
                "enabled": fw.enabled,
                "applied": bool(self.firewall and self.firewall.applied),
                "table": f"inet {fw.table}",
                "ports": fw.ports,
                "protocols": fw.protocols,
                "fail_open": fw.fail_open,
                "ratelimits": len(self.cfg.ratelimit),
                "ipv6_ban_prefix": self.lists.ipv6_ban_prefix,
                "ban_note": self.firewall.ban_note if self.firewall else None,
                "counters": self.firewall.stats() if self.firewall and self.runner is None else {},
            },
            "fastpath": {"mode": "nft-ingress (XDP unavailable)" if self.xdp_fallback else self.cfg.fastpath.mode,
                         "interfaces": self.cfg.fastpath.interfaces,
                         "xdp_loaded": bool(self.xdp and self.xdp.loaded)},
            "sensors": sensors,
            "lists": {"allow": len(self.lists.entries("allow")), "deny": len(self.lists.entries("deny")),
                      "bans": self.lists.ban_count(), "bans_dropped_early": self.lists.evicted,
                      "max_bans": self.lists.max_bans, "throttled": len(self.lists.throttled()),
                      "repeat_offenders": sum(1 for b in self.lists.bans() if b.level > 1)},
            "engine": {"block_threshold": self.cfg.engine.block_threshold,
                       "review_threshold": self.cfg.engine.review_threshold,
                       "review_action": self.cfg.engine.review_action,
                       "model": bool(self.pipeline.model), "rules": len(self.pipeline.rules.rules)
                       if self.pipeline.rules else 0, "suppressions": len(self.feedback.suppressions),
                       **self.pipeline.stats},
            "intel": self.intel.status() if self.cfg.intel.enabled else [],
            "geo": self.geo.status() if self.cfg.geo.enabled else {"enabled": False},
            "llm": {"enabled": llm.enabled, "provider": llm.provider, "model": llm.model,
                    "auto_block": llm.auto_block, "key": key_source(llm.provider, self.secrets_path),
                    **(self.reviewer.status() if llm.enabled else {})},
            "alerts": self.alerts.status(),
            "fleet": self.fleet.status() if self.fleet else {"enabled": False},
            "dashboard": {"enabled": self.dashboard is not None, "listen": self.cfg.dashboard.listen},
            "metrics": {"enabled": self.metrics_server is not None, "listen": self.cfg.metrics.listen},
            "events": summary,
            "advanced": self._advanced_status(),
            "state_problems": state_problems() + self._secrets_problem(),
            "save_problems": save_problems(),
            "storage": self.store.status(),
            "disk": self.disk,
            "protect": self._protect_status(),
            "warnings": self.warnings,
        }

    def _list_entries(self, kind: str) -> list:
        return [asdict(e) for e in self.lists.entries(kind)]

    def _list_add(self, kind: str, args: dict, ident: Identity) -> dict:
        ttl = _arg(args, "ttl", int, None)
        entry, warnings = self.lists.add(
            kind, _arg(args, "network"), comment=_arg(args, "comment", str, ""),
            added_by=f"{ident.user}(uid {ident.uid})", ttl=ttl, force=_arg(args, "force", bool, False),
        )
        self.tick()
        return {"entry": asdict(entry), "warnings": warnings}

    def _list_remove(self, kind: str, args: dict) -> dict:
        entry = self.lists.remove(kind, _arg(args, "network"))
        self.tick()
        return {"removed": asdict(entry)}

    def cmd_ban_list(self, args: dict, ident: Identity) -> list:
        return [{**ban_dict(b), "remaining": b.remaining()} for b in self.lists.bans()]

    def cmd_ban_add(self, args: dict, ident: Identity) -> dict:
        ttl = _arg(args, "ttl", int, self.cfg.firewall.ban_duration)
        ip, force = _arg(args, "ip"), _arg(args, "force", bool, False)
        me = _arg(args, "ssh_client", str, None)
        if me and not force:
            # The command line checks the address itself; only the daemon knows that the ban will cover a /64.
            base, prefix = self.lists.ban_key(normalize_ip(ip))
            try:
                covered = bool(prefix) and ipaddress.ip_address(me) in ipaddress.ip_network(f"{base}/{prefix}")
            except ValueError:
                covered = False
            if covered:
                raise ListError(f"refusing: the ban would cover {base}/{prefix}, which includes your own SSH client "
                                f"address {me} (you would lock yourself out). Use --force to override.")
        ban = self.lists.ban(ip, ttl=ttl, reason=_arg(args, "reason", str, "manual"),
                             added_by=f"{ident.user}(uid {ident.uid})", force=force)
        if ban is None:
            raise ListError("address is allowlisted or in never_ban; remove it there first (or use --force "
                            "for never_ban)")
        self.tick()
        return ban_dict(ban)

    def cmd_ban_remove(self, args: dict, ident: Identity) -> dict:
        ban = self.lists.unban(_arg(args, "ip"))
        self.tick()
        return ban_dict(ban)

    def cmd_events(self, args: dict, ident: Identity) -> list:
        return self.store.list_events(limit=_arg(args, "limit", int, 50), min_score=_arg(args, "min_score", int, 0),
                                      src_ip=_arg(args, "src_ip", str, None), since=_arg(args, "since", float, None),
                                      sensor=_arg(args, "sensor", str, None),
                                      technique=_arg(args, "technique", str, None))

    def cmd_event_get(self, args: dict, ident: Identity) -> dict:
        event = self.store.get_event(_arg(args, "id", int))
        if event is None:
            raise ValueError("no such event")
        return event

    def cmd_event_mark(self, args: dict, ident: Identity) -> dict:
        event = self.cmd_event_get(args, ident)
        label = _arg(args, "label")
        if label not in ("fp", "tp"):
            raise ValueError("label must be 'fp' (false positive) or 'tp' (true positive)")
        self.store.set_label(event["id"], label)
        done = [f"labeled {label}"]
        if event.get("excerpt"):
            self.feedback.add_sample(event["excerpt"], 0 if label == "fp" else 1, source=f"admin:{ident.user}",
                                     event_id=event["id"])
            done.append("saved as training data")
        if label == "fp":
            if _arg(args, "suppress", bool, False):
                port = event["dst_port"] if _arg(args, "suppress_port_only", bool, False) else None
                for reason in event["reasons"]:
                    if reason.startswith("rule "):
                        rule_id = reason.split()[1]
                        self.feedback.suppress(rule_id, port, comment=f"false positive, event {event['id']}",
                                               added_by=ident.user, event_id=event["id"])
                        done.append(f"suppressed {rule_id}" + (f" on port {port}" if port else ""))
            ip = event["dst_ip"] if event.get("direction") == "out" else event["src_ip"]
            if self.lists.is_banned(ip):
                self.lists.unban(ip)
                done.append(f"unbanned {ip}")
            if _arg(args, "allow_source", bool, False):
                self.lists.add("allow", ip, comment=f"false positive, event {event['id']}",
                               added_by=f"{ident.user}(uid {ident.uid})")
                done.append(f"allowlisted {ip}")
            self.tick()
        return {"event": event["id"], "done": done}

    def cmd_suppress_remove(self, args: dict, ident: Identity) -> dict:
        removed = self.feedback.unsuppress(_arg(args, "rule_id"), _arg(args, "dst_port", int, None))
        if not removed:
            raise ValueError("no such suppression")
        return {"removed": True}

    def cmd_mode_set(self, args: dict, ident: Identity) -> dict:
        mode = _arg(args, "mode")
        if mode == "default":
            self.runtime.pop("mode", None)
        elif mode in MODES:
            self.runtime["mode"] = mode
        else:
            raise ValueError(f"mode must be one of {MODES} or 'default'")
        governor = getattr(self, "governor", None)
        if governor is not None and governor.mode_set_by_admin():
            log.warning("emergency enforce ended by %s", ident.user)
        self._save_runtime()
        log.warning("mode changed to %s by %s", self.mode(), ident.user)
        self._mode_changed()
        return {"mode": self.mode(), "source": self._mode_source()}

    def cmd_analyze(self, args: dict, ident: Identity) -> dict:
        text = _arg(args, "text")[:16384]
        score, reasons, p = self.pipeline.analyze_text(text)
        return {"score": score, "reasons": reasons, "model_probability": p,
                "would_block": score >= self.cfg.engine.block_threshold,
                "would_review": self.cfg.engine.review_threshold <= score < self.cfg.engine.block_threshold}

    def cmd_ja4_top(self, args: dict, ident: Identity) -> list:
        limit = _arg(args, "limit", int, 25)
        jcfg = self.cfg.ja4
        return [{"ja4": fp, "count": n, "status": "block" if fp in jcfg.block else "flag" if fp in jcfg.flag else ""}
                for fp, n in self.pipeline.ja4_counts.most_common(limit)]

    def cmd_intel_update(self, args: dict, ident: Identity) -> dict:
        if not self.cfg.intel.enabled:
            raise ValueError("threat intel is disabled ([intel] enabled = false)")
        return self.intel.update(force=True, only=_arg(args, "feed", str, None))

    def cmd_intel_check(self, args: dict, ident: Identity) -> dict:
        ip = _arg(args, "ip")
        return {"ip": ip, "feed": self.intel.lookup(ip) if self.cfg.intel.enabled else None,
                "country": self.geo.lookup(ip) if self.cfg.geo.enabled else None,
                "allowed": self.lists.is_allowed(ip), "denied": self.lists.is_denied(ip),
                "banned": self.lists.is_banned(ip), "offenses": self.lists.offense_count(ip)}

    def cmd_geo_update(self, args: dict, ident: Identity) -> dict:
        if not self.cfg.geo.enabled:
            raise ValueError("geo rules are disabled ([geo] enabled = false)")
        return self.geo.update(force=True)

    def cmd_llm_status(self, args: dict, ident: Identity) -> dict:
        keys = {p: {"source": key_source(p, self.secrets_path),
                    "masked": mask(get_api_key(p, self.secrets_path))} for p in PROVIDERS}
        return {"enabled": self.cfg.llm.enabled, "provider": self.cfg.llm.provider, "model": self.cfg.llm.model,
                "base_url": self.cfg.llm.base_url or "(default)", "auto_block": self.cfg.llm.auto_block,
                "keys": keys, "reviewer": self.reviewer.status()}

    def cmd_llm_set_key(self, args: dict, ident: Identity) -> dict:
        provider = _arg(args, "provider")
        set_api_key(provider, _arg(args, "key"), self.secrets_path)
        self.reviewer.reset_provider()
        return {"provider": provider, "stored": mask(get_api_key(provider, self.secrets_path)),
                "path": self.secrets_path}

    def cmd_llm_delete_key(self, args: dict, ident: Identity) -> dict:
        provider = _arg(args, "provider")
        removed = delete_api_key(provider, self.secrets_path)
        self.reviewer.reset_provider()
        return {"provider": provider, "removed": removed}

    def cmd_llm_test(self, args: dict, ident: Identity) -> dict:
        req = ReviewRequest(event_id=None, src_ip="192.0.2.1", dst_port=443, proto="tcp", sensor="weblog",
                            score=75, reasons=["llm self-test"], excerpt=LLM_TEST_EXCERPT)
        started = time.monotonic()
        verdict = self.reviewer.review_now(req, purpose="test")
        return {"latency_ms": int((time.monotonic() - started) * 1000), "verdict": verdict.to_dict()}

    # ------------------------------------------------------------------ llm eval
    def _llm_eval(self):
        from .llm.evalset import Evaluation
        ev = getattr(self, "_evaluation", None)
        if ev is None:
            ev = self._evaluation = Evaluation(
                self._eval_ask, auto_block_confidence=lambda: self.cfg.llm.auto_block_confidence,
                requests_per_minute=lambda: self.cfg.llm.max_requests_per_minute, describe=self._eval_describe,
                baseline=self._eval_baseline, on_done=self._eval_keep)
        return ev

    @property
    def _eval_path(self) -> str:
        return os.path.join(self.cfg.general.state_dir, "llm_eval.json")

    def _eval_describe(self) -> dict:
        try:
            provider = self.llm_gateway._get_provider()
            return {"provider": provider.name, "model": provider.model}
        except Exception:  # noqa: BLE001 - no key yet, unknown provider: the first call will say so
            return {"provider": self.cfg.llm.provider, "model": self.cfg.llm.model}

    def _eval_ask(self, req: ReviewRequest, synthetic: bool):
        if self.cfg.llm.redact:
            from .llm.reviewer import redact
            req.excerpt = redact(req.excerpt)
        req.excerpt = req.excerpt[: self.cfg.llm.max_payload_chars]
        # the built-in cases are not this host's traffic: they are sent even where send_payload is off
        return self.reviewer.review_detail(req, purpose="test", send_payload=True if synthetic else None)

    def _eval_baseline(self, case) -> tuple:
        """Signatures and the built-in model alone on a case (no counters touched, no other scorers)."""
        from .engine.normalize import normalize
        from .engine.rules import RuleEngine
        ecfg = self.cfg.engine
        pipeline = self.pipeline
        norm = normalize(case.text)
        matches = pipeline.rules.scan(norm, b"") if pipeline.rules is not None and norm else []
        score = RuleEngine.combine(matches) if matches else 0
        if pipeline.model is not None and norm:
            p = pipeline.model.predict_proba(norm[: ecfg.model_max_chars])
            model_score = min(int(round(p * 100)), ecfg.model_max_score)
            score = min(100, max(score + 10, model_score)) if matches and p >= 0.5 else max(score, model_score)
        return score, score >= ecfg.block_threshold

    def _eval_keep(self, report: dict) -> None:
        from .fsutil import atomic_write_json
        atomic_write_json(self._eval_path, report, what="LLM evaluation report", indent=1)

    def cmd_llm_eval(self, args: dict, ident: Identity) -> dict:
        from .llm import evalset
        if not self.cfg.llm.enabled:
            raise ValueError("no LLM is configured ([llm] enabled = false)")
        limit = _arg(args, "limit", int, 0)
        if limit < 0:
            raise ValueError("limit must not be negative")
        own = False
        if args.get("cases") is not None:
            cases, source = evalset.parse_cases(args.get("cases")), "your file"
        elif _arg(args, "mine", bool, False):
            if not self.cfg.llm.send_payload:
                raise ValueError("llm.send_payload is false: your events would be judged without their content, which "
                                 "says nothing about the model. Use the built-in cases instead")
            cases, source, own = self._eval_own_events(limit or 100), "your labelled events", True
            if len(cases) < 10:
                raise ValueError(f"only {len(cases)} labelled events with content (port-authority mark <id> fp|tp); "
                                 "at least 10 are needed to say anything")
        else:
            cases, source = evalset.builtin_cases(), "built-in"
        if limit and not own:
            # keep the mix: every n-th case, not the first n (which would be attacks only)
            step = max(1, len(cases) // limit)
            cases = cases[::step][:limit]
        self.bus.publish("audit", {"command": "llm.eval", "user": ident.user, "cases": len(cases), "source": source})
        return self._llm_eval().start(cases, source=source, own_data=own, by=ident.user)

    def _eval_own_events(self, limit: int) -> list:
        from .llm.evalset import MAX_CASE_CHARS, Case
        from .llm.reviewer import fingerprint
        out, seen = [], set()
        for label, verdict in (("tp", "malicious"), ("fp", "benign")):
            for e in self.store.list_events(limit=max(1, min(limit, 250)), label=label):
                text = (e.get("excerpt") or "").strip()
                if len(text) < 8:
                    continue
                port = int(e.get("dst_port") or 0)
                fp = fingerprint(port, text)
                if fp in seen:
                    continue
                seen.add(fp)
                out.append(Case(f"event-{e['id']}", verdict, "your " + label, text[:MAX_CASE_CHARS], port,
                                str(e.get("sensor") or "weblog")))
        return out

    def cmd_llm_eval_status(self, args: dict, ident: Identity) -> dict:
        rows = _arg(args, "rows", bool, False)
        st = self._llm_eval().status(rows=rows)
        if st["state"] == "none":
            from .fsutil import load_state, need
            last = load_state(self._eval_path, "LLM evaluation report", lambda d: (need(d.get("state"), str, "state"), d)[1])
            if last:
                last["from_disk"] = True
                if not rows:
                    last.pop("rows", None)
                return last
        return st

    def cmd_secret_list(self, args: dict, ident: Identity) -> dict:
        try:
            data = read_all(self.secrets_path)
        except OSError:
            data = {}
        return {t: {name: mask(v) for name, v in data.get(t, {}).items()} for t in TABLES}

    def cmd_secret_set(self, args: dict, ident: Identity) -> dict:
        table, name = _arg(args, "table"), _arg(args, "name")
        set_secret(table, name, _arg(args, "value"), self.secrets_path)
        if table == "api_keys":
            self.reviewer.reset_provider()
        return {"table": table, "name": name, "stored": True}

    def cmd_secret_delete(self, args: dict, ident: Identity) -> dict:
        return {"removed": delete_secret(_arg(args, "table"), _arg(args, "name"), self.secrets_path)}

    # ------------------------------------------------------------------ first-run setup (dashboard)
    def _setup_config_path(self):
        from .config import DEFAULT_CONFIG_PATH
        return self.config_path or DEFAULT_CONFIG_PATH

    def cmd_setup_status(self, args: dict, ident: Identity) -> dict:
        from . import firstrun
        return {"done": firstrun.is_done(self._setup_config_path()), "channels": len(self.cfg.alerts.channels),
                "web_logs": len(self.cfg.sensors.weblog)}

    def cmd_setup_detect(self, args: dict, ident: Identity) -> dict:
        from . import firstrun
        from .config import DEFAULT_MODELS
        cfg_path = self._setup_config_path()
        found = firstrun.detect(configured_logs=firstrun.offered_logs([w.path for w in self.cfg.sensors.weblog], cfg_path))
        found["previous"] = firstrun.previous_answers(cfg_path)
        found["ai"] = {"enabled": self.cfg.llm.enabled, "provider": self.cfg.llm.provider, "defaults": DEFAULT_MODELS,
                       "keys": [p for p in PROVIDERS if get_api_key(p, self.secrets_path)]}
        return found

    def cmd_setup_apply(self, args: dict, ident: Identity) -> dict:
        from . import firstrun
        answers = args.get("answers")
        if not isinstance(answers, dict):
            raise ValueError("answers must be an object")
        answers.setdefault("dashboard", True)  # saved from the dashboard: keep it on

        def stored(kind: str) -> bool:
            return bool(get_secret("alert_secrets", firstrun.CHANNEL_SECRET[kind], self.secrets_path))
        for ch in answers.get("channels") or []:  # "keep" means the stored secret, so there must be one
            if isinstance(ch, dict) and ch.get("keep") and ch.get("type") in firstrun.CHANNEL_SECRET:
                ch["keep"] = stored(ch["type"])
        if isinstance(answers.get("smtp"), dict) and answers["smtp"].get("keep"):
            answers["smtp"]["keep"] = stored("email")
        ai = answers.get("ai")
        if isinstance(ai, dict) and not ai.get("key") and get_api_key(str(ai.get("provider") or ""), self.secrets_path):
            ai["keep_key"] = True  # an empty key field keeps the stored one
        try:
            plan = firstrun.build_plan(answers)
            path = firstrun.apply(plan, self._setup_config_path(), self.secrets_path)
        except firstrun.SetupError as exc:
            raise ValueError(str(exc)) from None
        result = self.reload()
        chosen = plan["settings"].get("general", {}).get("protection")
        if chosen:
            self.protection.set(chosen, ident.user)
        test = self.alerts.test() if self.cfg.alerts.enabled and self.cfg.alerts.channels else {}
        from .inventory import summary
        inv = summary(self.inventory.baseline() or self.inventory.take_baseline())
        notes = list(result.get("notes", []))
        llm = plan["settings"].get("llm")
        if "hotpatch" in plan["settings"]:
            from .hotpatch import missing_capabilities
            if missing_capabilities():
                notes.append(firstrun.HOTPATCH_HOWTO)
        return {"path": str(path), "notes": notes, "test": test, "inventory": inv,
                "ai": f"{self.cfg.llm.provider} ({self.cfg.llm.model})" if llm else ""}

    def cmd_inventory_accept(self, args: dict, ident: Identity) -> dict:
        from .inventory import summary
        inv = self.inventory.take_baseline()
        return {"summary": summary(inv)}

    def cmd_digest(self, args: dict, ident: Identity) -> dict:
        d = self._run_digest(send=_arg(args, "send", bool, False))
        return {"title": d["title"], "text": d["text"], "source": d["source"], "path": d["path"]}

    def cmd_dashboard_login(self, args: dict, ident: Identity) -> dict:
        if self.dashboard is None:
            raise ValueError("the dashboard is disabled ([dashboard] enabled = false)")
        return {"url": self.dashboard.login_url(ident), "valid_seconds": 300, "role": ident.role}

    def cmd_fleet_sync(self, args: dict, ident: Identity) -> dict:
        if self.fleet is None:
            raise ValueError("fleet mode is disabled ([fleet] enabled = false)")
        return self.fleet.sync()

    def cmd_firewall_reapply(self, args: dict, ident: Identity) -> dict:
        if self.firewall is None:
            raise FirewallError("firewall is disabled in config")
        self.firewall.apply(self.lists, inspect=self.inspect_enabled)
        self._xdp_full_sync()
        return {"applied": True}

    def cmd_firewall_teardown(self, args: dict, ident: Identity) -> dict:
        if self.firewall is None:
            raise FirewallError("firewall is disabled in config")
        self.firewall.teardown()
        if self.xdp is not None:
            self.xdp.unload()
        return {"removed": f"inet {self.cfg.firewall.table}",
                "note": "lists are no longer enforced until 'port-authority firewall reapply' or a restart"}


class OneLineFormatter(logging.Formatter):
    """Log messages quote text chosen by attackers (request lines, process names). A line break in it would
    start a new line in the journal, which then reads like a message of its own ("mode changed to monitor by
    root"). Every message is kept on one line with control characters written out; tracebacks keep their lines."""

    def format(self, record: logging.LogRecord) -> str:
        from .textsafe import visible
        clean = logging.makeLogRecord(record.__dict__)
        clean.msg = visible(record.getMessage()).replace("\n", "\\n")
        clean.args = None
        return super().format(clean)


def configure_logging(level: str = "info") -> None:
    fmt = "%(asctime)s %(levelname)s %(name)s: %(message)s" if os.isatty(2) else "%(levelname)s %(name)s: %(message)s"
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO), format=fmt)
    for handler in logging.getLogger().handlers:
        handler.setFormatter(OneLineFormatter(fmt))


def main_daemon(config_path: Optional[str], secrets_path: str, socket_path: Optional[str] = None) -> int:
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        print(f"configuration error: {exc}")
        return 2
    configure_logging(cfg.general.log_level)
    try:
        Daemon(config_path, secrets_path, socket_path=socket_path).run()
    except PermissionError as exc:
        log.error("%s", exc)
        return 1
    except FirewallError as exc:
        log.error("could not apply nftables rules: %s", exc)
        return 1
    return 0


def generate_fleet_key() -> str:
    return pysecrets.token_hex(32)


__all__ = ["Daemon", "configure_logging", "generate_fleet_key", "main_daemon"]
