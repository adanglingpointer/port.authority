"""Daemon integration of the advanced subsystems (mixed into :class:`port_authority.daemon.Daemon`).

Kept separate from daemon.py so the core start-up path stays readable. Every component reads its
configuration through a getter (``lambda: self.cfg.x``), so ``config.reload`` takes effect without
rebuilding it. Pipeline hooks (scorers, observers, annotators) are re-attached to every new
pipeline by :meth:`_attach_pipeline`.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .auth import ROLE_ADMIN, ROLE_VIEWER, Identity
from .engine.pipeline import Observation
from .llm.budget import LLMBudget, LLMGateway
from .daemon_types import DaemonBase

log = logging.getLogger(__name__)


def _arg(args: dict, name: str, typ=str, default: Any = ...):
    from .daemon import _arg as core_arg
    return core_arg(args, name, typ, default) if default is not ... else core_arg(args, name, typ)


def _after(action: Callable[[], Any], result: Callable[[], Any]) -> Any:
    """Run ``action`` (which returns nothing), then return ``result()``."""
    action()
    return result()


class AdvancedMixin(DaemonBase):
    # ------------------------------------------------------------------ construction
    def _init_advanced(self) -> None:
        # Created in setup() on every daemon (types in daemon_types.DaemonBase); None only until then.
        self.llm_budget = self.llm_gateway = None  # type: ignore[assignment]
        self.deception = self.campaigns = self.correlator = self.patches = None  # type: ignore[assignment]
        self.investigator = self.active_learner = self.suricata = None  # type: ignore[assignment]
        self.fingerprinter = self.cve = self.playbooks = self.hub_client = None  # type: ignore[assignment]
        # None whenever the feature is off: check before use
        self.dns_monitor = self.nfqueue_dns = self.tarpit = None
        self.pods = self.runtime_monitor = self.memwatch = self.ebpf = None
        self.ebpf_idle: Optional[str] = None  # why [ebpf] is on but not running (agent not installed)
        self.runtime_guard: Any = None
        self._suricata_thread: Optional[threading.Thread] = None
        self.commands.update({
            # LLM cost guard
            "llm.usage": (ROLE_VIEWER, lambda a, i: self.llm_budget.status()),
            "llm.pause": (ROLE_ADMIN, self.cmd_llm_pause),
            "llm.resume": (ROLE_ADMIN, self.cmd_llm_resume),
            "llm.reset_breaker": (ROLE_ADMIN, lambda a, i: _after(self.llm_budget.reset_breaker, self.llm_budget.status)),
            # analysis
            "ask": (ROLE_ADMIN, lambda a, i: self.investigator.ask(_arg(a, "question"))),
            "investigate": (ROLE_VIEWER, self.cmd_investigate),
            "incidents.list": (ROLE_VIEWER, lambda a, i: self.store.list_incidents(
                limit=_arg(a, "limit", int, 50), min_severity=_arg(a, "min_severity", str, "low"))),
            "incidents.get": (ROLE_VIEWER, self.cmd_incident_get),
            "campaigns.list": (ROLE_VIEWER, lambda a, i: self.campaigns.list()),
            # virtual patches and model
            "patch.list": (ROLE_VIEWER, lambda a, i: self.patches.list(_arg(a, "status", str, None))),
            "patch.propose": (ROLE_ADMIN, self.cmd_patch_propose),
            "patch.add": (ROLE_ADMIN, self.cmd_patch_add),
            "patch.approve": (ROLE_ADMIN, lambda a, i: self.patches.approve(_arg(a, "id"), by=i.user)),
            "patch.reject": (ROLE_ADMIN, lambda a, i: self.patches.reject(_arg(a, "id"), by=i.user)),
            "patch.remove": (ROLE_ADMIN, lambda a, i: {"removed": self.patches.remove(_arg(a, "id"))}),
            "model.status": (ROLE_VIEWER, lambda a, i: self.active_learner.status()),
            "model.retrain": (ROLE_ADMIN, lambda a, i: self.active_learner.retrain(
                promote=not _arg(a, "dry_run", bool, False))),
            # Suricata / ET rules
            "rules.status": (ROLE_VIEWER, lambda a, i: self.suricata.status()),
            "rules.import": (ROLE_ADMIN, self.cmd_rules_import),
            "rules.disable": (ROLE_ADMIN, lambda a, i: self._rules_toggle(a, True)),
            "rules.enable": (ROLE_ADMIN, lambda a, i: self._rules_toggle(a, False)),
            "rules.clear": (ROLE_ADMIN, lambda a, i: _after(self.suricata.clear, lambda: {"cleared": True})),
            # fingerprints, DNS, CVE
            "fingerprints.top": (ROLE_VIEWER, lambda a, i: self.fingerprinter.top(_arg(a, "limit", int, 30))),
            "dns.status": (ROLE_VIEWER, lambda a, i: self.dns_monitor.status() if self.dns_monitor else {"enabled": False}),
            "dns.update": (ROLE_ADMIN, lambda a, i: self._update_dns_blocklists()),
            "cve.status": (ROLE_VIEWER, lambda a, i: {**self.cve.status(), "report": self.cve.report}),
            "cve.scan": (ROLE_ADMIN, lambda a, i: self.cve.scan()),
            # host defence
            "runtime.status": (ROLE_VIEWER, lambda a, i: {**(self.runtime_monitor.status() if self.runtime_monitor
                               else {"enabled": False}), **({"guard": self.runtime_guard.status()}
                                                            if self.runtime_guard else {})}),
            "runtime.list": (ROLE_VIEWER, lambda a, i: self._guard().list(_arg(a, "limit", int, 50))),
            "runtime.allow": (ROLE_ADMIN, lambda a, i: self._guard().allow(_arg(a, "id"), by=i.user)),
            "runtime.block": (ROLE_ADMIN, lambda a, i: self._guard().block(_arg(a, "id"), bool(a.get("always", True)),
                                                                            by=i.user)),
            "runtime.forget": (ROLE_ADMIN, lambda a, i: self._guard().forget(_arg(a, "key"))),
            "runtime.relearn": (ROLE_ADMIN, lambda a, i: self._guard().relearn()),
            # the desktop agent: long-poll for a prompt, then answer it
            "runtime.prompt.next": (ROLE_ADMIN, lambda a, i: {"prompt": self._guard().desktop.poll(
                i.uid, _arg(a, "wait", float, 20.0))}),
            "runtime.prompt.answer": (ROLE_ADMIN, lambda a, i: {"accepted": self._guard().desktop.answer(
                _arg(a, "id"), _arg(a, "answer"), i.user)}),
            "ebpf.status": (ROLE_VIEWER, lambda a, i: self.ebpf.status() if self.ebpf else {"enabled": False}),
            "ebpf.relearn": (ROLE_ADMIN, lambda a, i: self._ebpf_required().relearn()),
            "ebpf.check": (ROLE_ADMIN, lambda a, i: self._ebpf_check()),
            "ebpf.sites": (ROLE_VIEWER, lambda a, i: self._ebpf_sites()),
            "memory.status": (ROLE_VIEWER, lambda a, i: self.memwatch.status() if self.memwatch else {"enabled": False}),
            "memory.scan": (ROLE_ADMIN, lambda a, i: self._memwatch_required().scan()),
            "memory.relearn": (ROLE_ADMIN, lambda a, i: self._memwatch_required().relearn()),
            "deception.status": (ROLE_VIEWER, lambda a, i: self.deception.status()),
            "deception.generate": (ROLE_ADMIN, lambda a, i: self._deception_generate()),
            "deception.plant": (ROLE_ADMIN, lambda a, i: {"planted": self.deception.plant(_arg(a, "path"))}),
            "playbook.status": (ROLE_VIEWER, lambda a, i: self.playbooks.status()),
            "playbook.pending": (ROLE_VIEWER, lambda a, i: self.playbooks.list_pending()),
            "playbook.approve": (ROLE_ADMIN, lambda a, i: self.playbooks.approve(_arg(a, "id"), by=i.user)),
            "playbook.deny": (ROLE_ADMIN, lambda a, i: {"denied": self.playbooks.deny(_arg(a, "id"), by=i.user)}),
            "tarpit.status": (ROLE_VIEWER, lambda a, i: self.tarpit.status() if self.tarpit else {"enabled": False}),
            # fleet console
            "hub.status": (ROLE_VIEWER, lambda a, i: self.hub_client.status()),
            "hub.enroll": (ROLE_ADMIN, self.cmd_hub_enroll),
            "hub.sync": (ROLE_ADMIN, lambda a, i: self.hub_client.sync_once()),
            "k8s.status": (ROLE_VIEWER, lambda a, i: self.pods.status() if self.pods else {"enabled": False}),
        })

    # ------------------------------------------------------------------ LLM cost guard (before the reviewer)
    def _setup_llm_guard(self) -> None:
        state = self.cfg.general.state_dir
        self.llm_budget = LLMBudget(lambda: self.cfg.llm, os.path.join(state, "llm_usage.json"), self.bus)
        self.llm_budget.group = self.lists.source_key
        self.llm_gateway = LLMGateway(lambda: self.cfg.llm, self._provider_factory, self.llm_budget)

    # ------------------------------------------------------------------ components
    def _setup_advanced(self) -> None:
        cfg = self.cfg
        state = cfg.general.state_dir
        from .activelearn import ActiveLearner
        from .correlate import CampaignTracker, Correlator
        from .cve import CveMonitor
        from .deception import Deception
        from .dns import DnsMonitor
        from .fingerprint import Fingerprinter
        from .investigate import Investigator
        from .patches import PatchManager
        from .playbooks import PlaybookRunner
        from .suricata import SuricataRuleSet

        self.deception = Deception(cfg.deception, state)
        self.campaigns = CampaignTracker(cfg.campaigns, state, self.bus)
        self.correlator = Correlator(cfg.correlation, self.store, self.lists, self.bus, mode_getter=self.mode,
                                     ban_ttl=cfg.firewall.ban_duration * 24)
        self.patches = PatchManager(lambda: self.cfg.patches, state, gateway=self.llm_gateway, store=self.store,
                                    bus=self.bus)
        self.bus.subscribe("llm_verdict", lambda t, p: self.patches.on_verdict(p))
        self.investigator = Investigator(store=self.store, lists=self.lists, gateway=self.llm_gateway,
                                         intel=self.intel if cfg.intel.enabled else None,
                                         geo=self.geo if cfg.geo.enabled else None, campaigns=self.campaigns,
                                         llm_enabled=lambda: self.cfg.llm.enabled)
        self.active_learner = ActiveLearner(lambda: self.cfg.active_learning, reviewer=self.reviewer,
                                            feedback=self.feedback, pipeline_getter=lambda: self.pipeline,
                                            state_dir=state, bus=self.bus)
        self.suricata = SuricataRuleSet(os.path.join(state, "suricata_rules.json"),
                                        suppressed=self.feedback.is_suppressed)
        for sid in cfg.suricata.disabled_sids:
            self.suricata.disabled.add(int(sid))
        self.fingerprinter = Fingerprinter(lambda: self.cfg.fingerprints)
        self.dns_monitor = DnsMonitor(lambda: self.cfg.dns, self._report_dns, self.mode) if cfg.dns.enabled else None
        self.cve = CveMonitor(lambda: self.cfg.cve, state, bus=self.bus, pipeline_getter=lambda: self.pipeline)
        self.playbooks = PlaybookRunner(lambda: self.cfg.playbooks, lists=self.lists, bus=self.bus, store=self.store,
                                        state_dir=state)
        from .hub import HubClient
        self.hub_client = HubClient(lambda: self.cfg.hub_client, credentials=self._hub_credentials, lists=self.lists,
                                    store=self.store, status_fn=self._hub_status,
                                    intel=self.intel if cfg.intel.enabled else None)
        if cfg.kubernetes.enabled:
            from .k8s import PodIndex
            self.pods = PodIndex(lambda: self.cfg.kubernetes)
        if cfg.tarpit.enabled and cfg.fastpath.mode != "off" and (cfg.tarpit.redirect_banned_ssh
                                                                 or cfg.tarpit.redirect_banned_http):
            self.warnings.append("tarpit redirects need fastpath.mode = 'off': the fast path drops banned sources "
                                 "before they can be redirected")
        self._attach_pipeline(self.pipeline)

    def _attach_pipeline(self, pipeline) -> None:
        cfg = self.cfg
        if self.deception is None:
            return
        pipeline.scorers[:] = []
        pipeline.observers[:] = []
        pipeline.annotators[:] = []
        if cfg.deception.enabled:
            pipeline.scorers.append(self.deception.score)
        if cfg.campaigns.enabled:
            pipeline.scorers.append(self.campaigns.score)
        if cfg.patches.enabled:
            pipeline.scorers.append(self.patches.score)
            pipeline.observers.append(self.patches.observe)
        if cfg.suricata.enabled:
            pipeline.scorers.append(self.suricata.score)
        if cfg.fingerprints.enabled:
            pipeline.observers.append(self.fingerprinter.observe)
        if self.pods is not None:
            pipeline.annotators.append(self.pods.annotate)
        self.cve.apply_boost()

    # ------------------------------------------------------------------ sensors / listeners
    def _setup_dns_queue(self) -> None:
        """Bind the DNS NFQUEUE before the firewall adds the rule that feeds it."""
        if self.dns_monitor is None or not (self.enable_sensors and self.cfg.firewall.enabled):
            return
        from .sensors.nfqueue import NfqueueSensor
        self.nfqueue_dns = NfqueueSensor(self.cfg.dns.queue_num, self.pipeline, fail_open=True,
                                         handler=self.dns_monitor.handle, name="nfqueue-dns")
        self.nfqueue_dns.start()
        if not self.nfqueue_dns.available:
            self.warnings.append(f"DNS monitoring disabled: {self.nfqueue_dns.error}")

    def _configure_firewall_advanced(self, cfg) -> None:
        fw = self.firewall
        if fw is None:
            return
        fw.dns_queue = cfg.dns.queue_num if (self.nfqueue_dns and self.nfqueue_dns.available) else None
        from .tarpit import nft_redirect_lines
        fw.tarpit_accept, fw.tarpit_nat = nft_redirect_lines(cfg.tarpit)

    def _start_advanced(self) -> None:
        cfg = self.cfg
        if self.enable_sensors:
            if cfg.runtime.enabled:
                from .runtime_guard import RuntimeGuard
                from .sensors.runtime import RuntimeMonitor
                self.runtime_guard = RuntimeGuard(lambda: self.cfg.runtime, self.mode, bus=self.bus,
                                                  state_dir=cfg.general.state_dir)
                self.runtime_monitor = RuntimeMonitor(cfg.runtime, self._report_runtime)
                self.runtime_monitor.start()
                if self.runtime_monitor.error:
                    self.warnings.append(f"runtime monitor: {self.runtime_monitor.error}")
            from .sensors.ebpf import find_binary, kernel_too_old
            too_old = kernel_too_old(os.uname().release) if cfg.ebpf.enabled else None
            if too_old:
                # On by default; an old kernel goes without it instead of retrying an agent that cannot load.
                self.ebpf_idle = too_old
                log.info("ebpf: %s; the other sensors are not affected", too_old)
            elif cfg.ebpf.enabled and find_binary(cfg.ebpf.binary) is None:
                # On by default; a host without the agent (a pip or source install) just goes without it.
                self.ebpf_idle = ("pa-ebpf agent not installed (release packages include it; or "
                                  "scripts/install.sh --with-ebpf)")
                log.info("ebpf: %s", self.ebpf_idle)
            elif cfg.ebpf.enabled:
                from .sensors.ebpf import EbpfSensor
                self.ebpf = EbpfSensor(lambda: self.cfg.ebpf, lambda: self.cfg.runtime, lambda: self.cfg.memory,
                                       self._report_ebpf, state_dir=self.cfg.general.state_dir, mode_getter=self.mode,
                                       daemon_cfg_getter=lambda: self.cfg)
                self.ebpf.start()
                if self.runtime_monitor is not None:
                    self.runtime_monitor.uid_superseded = self.ebpf.skip_kernel_uid_events
            if cfg.memory.enabled:
                from .sensors.memwatch import MemoryWatcher
                self.memwatch = MemoryWatcher(lambda: self.cfg.memory, lambda: self.cfg.runtime, self._report_memory,
                                              state_dir=self.cfg.general.state_dir)
                self.memwatch.start()
            if cfg.deception.enabled:
                self.deception.start(self._report_decoy_open)
            if cfg.tarpit.enabled:
                from .tarpit import Tarpit
                self.tarpit = Tarpit(lambda: self.cfg.tarpit, is_allowed=self.lists.is_allowed,
                                     group=self.lists.source_key)
                self.tarpit.start()
                self.warnings += [f"tarpit: {e}" for e in self.tarpit.errors]
        if cfg.active_learning.enabled:
            if cfg.llm.enabled:
                self.active_learner.start()
            else:
                self.warnings.append("active_learning needs [llm] enabled")
        if self.enable_network:
            if cfg.suricata.enabled and cfg.suricata.sources:
                self._suricata_thread = threading.Thread(target=self._suricata_loop, daemon=True, name="pa-suricata")
                self._suricata_thread.start()
            if self.dns_monitor is not None and cfg.dns.blocklists:
                threading.Thread(target=self._dns_blocklist_loop, daemon=True, name="pa-dns-lists").start()
            if cfg.cve.enabled:
                self.cve.start()
            if cfg.hub_client.enabled:
                node, key = self._hub_credentials()
                if not key:
                    self.warnings.append("hub_client enabled but not enrolled: sudo port-authority hub enroll URL TOKEN")
                self.hub_client.start()
            if self.pods is not None:
                self.pods.start()

    def _stop_advanced(self) -> None:
        for c in (self.runtime_monitor, self.memwatch, self.ebpf, self.tarpit, self.cve, self.hub_client, self.pods,
                  self.active_learner,
                  self.nfqueue_dns):
            if c is not None:
                try:
                    c.stop()
                except Exception:  # noqa: BLE001
                    log.debug("stop failed", exc_info=True)
        if self.llm_budget is not None:
            try:
                self.llm_budget._save()
            except OSError:
                log.debug("could not save LLM usage", exc_info=True)

    # ------------------------------------------------------------------ report callbacks
    def _report_runtime(self, child, parent, score: int, reason: str) -> None:
        obs = Observation(sensor="runtime", src_ip="local", direction="local", proto="",
                          process=f"{child.comm}[{child.pid}]")
        excerpt = f"{parent.comm}[{parent.pid}] uid={parent.uid} -> {child.exe} {child.cmdline}"[:1000] if parent \
            else f"{child.exe} {child.cmdline}"[:1000]
        reasons = [reason]
        if self.runtime_guard is not None:
            try:
                rec = self.runtime_guard.handle(child, parent, score, reason)
            except Exception:  # noqa: BLE001 - blocking must never stop the reporting
                log.exception("runtime guard failed")
            else:
                if rec["action"] != "alert":
                    reasons.append(f"runtime guard: {rec['action'].replace('_', ' ')} ({rec['key']}, id {rec['id']})")
        self.pipeline.report(obs, score, reasons, excerpt=excerpt, alert_kind="runtime", escalate=False,
                             enforce_actions=False)

    def _guard(self):
        if self.runtime_guard is None:
            raise ValueError("runtime detection is off ([runtime] enabled = false) or not running here")
        return self.runtime_guard

    def _report_memory(self, proc, score: int, reason: str) -> None:
        obs = Observation(sensor="memory", src_ip="local", direction="local", proto="",
                          process=f"{proc.comm}[{proc.pid}]" if proc.pid else None)
        self.pipeline.report(obs, score, [reason], excerpt=f"{proc.exe} {proc.cmdline}"[:1000] if proc.pid else reason,
                             alert_kind="runtime", escalate=False, enforce_actions=False)

    def _report_ebpf(self, proc, score: int, reason: str) -> None:
        obs = Observation(sensor="ebpf", src_ip="local", direction="local", proto="",
                          process=f"{proc.comm}[{proc.pid}]" if proc.pid else None)
        self.pipeline.report(obs, score, [reason], excerpt=f"{proc.exe} {proc.cmdline}"[:1000],
                             alert_kind="runtime", escalate=False, enforce_actions=False)

    def _ebpf_required(self):
        if self.ebpf is None:
            raise ValueError(f"the eBPF agent is not running: {self.ebpf_idle}" if self.ebpf_idle
                             else "the eBPF agent is disabled ([ebpf] enabled = false)")
        return self.ebpf

    def _ebpf_check(self) -> dict:
        from .sensors.ebpf import EbpfSensor
        sensor = self.ebpf or EbpfSensor(lambda: self.cfg.ebpf, lambda: self.cfg.runtime, lambda: self.cfg.memory,
                                         lambda *a: None)
        return sensor.check()

    def _ebpf_sites(self) -> dict:
        from .sensors.ebpf import EbpfSensor
        sensor = self.ebpf or EbpfSensor(lambda: self.cfg.ebpf, lambda: self.cfg.runtime, lambda: self.cfg.memory,
                                         lambda *a: None, daemon_cfg_getter=lambda: self.cfg)
        out = sensor.sites_report()
        if self.ebpf is None:
            out["state"] = "not judged: " + (self.ebpf_idle or "the eBPF agent is disabled ([ebpf] enabled = false)")
        return out

    def _memwatch_required(self):
        if self.memwatch is None:
            raise ValueError("memory scanning is disabled ([memory] enabled = false)")
        return self.memwatch

    def _report_decoy_open(self, path: str) -> None:
        obs = Observation(sensor="deception", src_ip="local", direction="local", proto="", process=None)
        self.pipeline.report(obs, self.cfg.deception.score, [f"decoy file opened: {path}"], excerpt=path,
                             alert_kind="deception", escalate=False, enforce_actions=False)

    def _report_dns(self, packet, qname: str, qtype: str, score: int, reasons: List[str], dropped: bool) -> None:
        obs = Observation(sensor="dns", src_ip=packet.src, src_port=packet.sport, dst_ip=packet.dst, dst_port=53,
                          proto="udp", direction="out")
        reasons = reasons + (["query dropped"] if dropped else [])
        self.pipeline.report(obs, score, reasons, excerpt=f"{qtype} {qname}", alert_kind="dns", escalate=False,
                             enforce_actions=False)

    # ------------------------------------------------------------------ background refreshers
    def _suricata_loop(self) -> None:
        while not self._stop.is_set():
            age = time.time() - float(self.suricata.meta.get("imported_at") or 0)
            if age >= self.cfg.suricata.update_interval:
                for src in self.cfg.suricata.sources:
                    try:
                        self._import_rules(src)
                    except Exception as exc:  # noqa: BLE001
                        log.warning("rule import from %s failed: %s", src, exc)
            self._stop.wait(3600)

    def _import_rules(self, source: str) -> dict:
        from .netfetch import fetch
        from .suricata import SuricataRuleSet, iter_rule_lines
        url = source if "://" in source else f"file://{os.path.abspath(source)}"
        res = fetch(url, timeout=120)
        sc = self.cfg.suricata
        rules, skipped = SuricataRuleSet.translate(iter_rule_lines(res.body, source), categories=sc.categories,
                                                   min_score=sc.min_score, max_rules=sc.max_rules)
        self.suricata.replace(rules, source, skipped)
        log.info("imported %d Suricata/ET rules from %s", len(rules), source)
        return self.suricata.status()

    def _update_dns_blocklists(self) -> dict:
        from .dns import load_domain_list
        from .netfetch import fetch
        if self.dns_monitor is None:
            raise ValueError("DNS monitoring is disabled ([dns] enabled = false)")
        domains: set = set()
        sources: Dict[str, Any] = {}
        for src in self.cfg.dns.blocklists:
            url = src if "://" in src else f"file://{os.path.abspath(src)}"
            try:
                got = load_domain_list(fetch(url, timeout=120).body.decode("utf-8", "replace").splitlines())
            except Exception as exc:  # noqa: BLE001
                sources[src] = f"error: {exc}"
                continue
            domains |= got
            sources[src] = len(got)
        self.dns_monitor.set_blocklist(domains, sources)
        return {"domains": len(domains), "sources": sources}

    def _dns_blocklist_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._update_dns_blocklists()
            except Exception as exc:  # noqa: BLE001
                log.warning("DNS blocklist update failed: %s", exc)
            self._stop.wait(self.cfg.dns.update_interval)

    # ------------------------------------------------------------------ hub helpers
    def _hub_credentials(self) -> tuple:
        from .secrets import get_secret
        return get_secret("fleet", "hub_node", self.secrets_path), get_secret("fleet", "hub_key", self.secrets_path)

    def _hub_status(self) -> dict:
        s = self.store.summary()
        return {"version": self._version(), "mode": self.mode(), "uptime": int(time.time() - self.started_at),
                "events_24h": s["events_24h"], "blocked_24h": s["blocked_24h"], "bans": len(self.lists.bans()),
                "hostname": os.uname().nodename}

    @staticmethod
    def _version() -> str:
        from . import __version__
        return __version__

    # ------------------------------------------------------------------ commands
    def cmd_llm_pause(self, args: dict, ident: Identity) -> dict:
        self.llm_budget.pause(True)
        log.warning("LLM usage paused by %s", ident.user)
        return self.llm_budget.status()

    def cmd_llm_resume(self, args: dict, ident: Identity) -> dict:
        self.llm_budget.pause(False)
        return self.llm_budget.status()

    def cmd_investigate(self, args: dict, ident: Identity) -> dict:
        # Viewers get the dossier; the LLM assessment costs money, so only admins trigger it
        use_llm = _arg(args, "llm", bool, True) and ident.role == ROLE_ADMIN
        d = self.investigator.investigate(_arg(args, "ip"), use_llm=use_llm)
        if self.pods is not None:
            d["pod"] = self.pods.lookup(d["ip"])
        return d

    def cmd_incident_get(self, args: dict, ident: Identity) -> dict:
        inc = self.store.get_incident(_arg(args, "id", int))
        if inc is None:
            raise ValueError("no such incident")
        return inc

    def cmd_patch_propose(self, args: dict, ident: Identity) -> dict:
        ids = [int(x) for x in str(_arg(args, "event_ids")).split(",") if x.strip()][:5]
        events = [self.store.get_event(i) for i in ids]
        texts = [e["excerpt"] for e in events if e and e.get("excerpt")]
        if not texts:
            raise ValueError("those events have no request text to learn from")
        from .patches import ValidationError
        try:
            return self.patches.propose(texts, event_ids=ids, by=ident.user)
        except ValidationError as exc:
            raise ValueError(str(exc)) from None

    def cmd_patch_add(self, args: dict, ident: Identity) -> dict:
        from .patches import ValidationError
        sample = _arg(args, "sample")
        try:
            p = self.patches.add(_arg(args, "pattern"), [sample], name=_arg(args, "name", str, "manual signature"),
                                 score=_arg(args, "score", int, 90), added_by=ident.user)
        except ValidationError as exc:
            raise ValueError(str(exc)) from None
        return self.patches.approve(p["id"], by=ident.user) if _arg(args, "approve", bool, False) else p

    def cmd_rules_import(self, args: dict, ident: Identity) -> dict:
        source = _arg(args, "source")
        if not source.startswith(("https://", "file://", "/")):
            raise ValueError("source must be https://, file:// or an absolute path")
        status = self._import_rules(source)
        if not self.cfg.suricata.enabled:
            status["note"] = "imported, but [suricata] enabled = false: set it to true and reload to use the rules"
        return status

    def _rules_toggle(self, args: dict, disable: bool) -> dict:
        sid = int(str(_arg(args, "sid")).upper().replace("ET-", ""))
        self.suricata.set_disabled(sid, disable)
        return {"sid": sid, "disabled": disable}

    def _deception_generate(self) -> dict:
        tok = self.deception.generate()
        return {"username": tok["username"], "note": "canary credentials created; plant them with "
                "`port-authority deception plant PATH` or put them where an intruder would look"}

    def cmd_hub_enroll(self, args: dict, ident: Identity) -> dict:
        from .secrets import set_secret
        url, token = _arg(args, "url"), _arg(args, "token")
        node = _arg(args, "node", str, "") or os.uname().nodename
        res = self.hub_client.enroll(url, token, node)
        set_secret("fleet", "hub_node", res["node"], self.secrets_path)
        set_secret("fleet", "hub_key", res["key"], self.secrets_path)
        return {"enrolled": res["node"], "hub": url,
                "next": f'set [hub_client] enabled = true and url = "{url}" in the config, then reload'}

    # ------------------------------------------------------------------ status / metrics
    def _advanced_status(self) -> Dict[str, Any]:
        cfg = self.cfg
        incidents = self.store.list_incidents(limit=200, status="open")
        return {
            "llm_budget": self.llm_budget.status() if self.llm_budget else {},
            "incidents_open": {s: sum(1 for i in incidents if i["severity"] == s) for s in ("critical", "high",
                                                                                             "medium", "low")},
            "campaigns_active": len(self.campaigns.list()) if self.campaigns else 0,
            "virtual_patches": {"approved": len(self.patches.list("approved")), "pending": len(self.patches.list("pending"))}
            if self.patches else {},
            "suricata": self.suricata.status() if cfg.suricata.enabled else {"enabled": False},
            "runtime": self.runtime_monitor.status() if self.runtime_monitor else {"enabled": False},
            "memory": self.memwatch.status() if self.memwatch else {"enabled": False},
            "ebpf": self.ebpf.status() if self.ebpf else {"enabled": False, "idle": self.ebpf_idle},
            "deception": {"enabled": cfg.deception.enabled, **({"canaries": len(self.deception.tokens),
                                                                 "planted": len(self.deception.planted)}
                                                                if self.deception else {})},
            "dns": self.dns_monitor.status() if self.dns_monitor else {"enabled": False},
            "cve": self.cve.status() if self.cve else {"enabled": False},
            "playbooks": self.playbooks.status() if self.playbooks else {"enabled": False},
            "tarpit": self.tarpit.status() if self.tarpit else {"enabled": False},
            "hub": self.hub_client.status() if cfg.hub_client.enabled else {"enabled": False},
            "kubernetes": self.pods.status() if self.pods else {"enabled": False},
            "active_learning": self.active_learner.status() if cfg.active_learning.enabled else {"enabled": False},
        }

    def _advanced_gauges(self) -> List[tuple]:
        g: List[tuple] = []
        if self.llm_budget is not None:
            st = self.llm_budget.status()
            for period in ("today", "month"):
                p = st.get(period) or {}
                g.append(("pa_llm_tokens", "LLM tokens used (input+output)", {"period": period}, int(p.get("tokens", 0))))
                g.append(("pa_llm_cost_usd", "Estimated LLM cost from the configured prices", {"period": period},
                          float(p.get("cost_usd", 0.0) or 0.0)))
                g.append(("pa_llm_budget_percent", "Percent of the token budget used", {"period": period},
                          float(p.get("percent", 0))))
            g.append(("pa_llm_paused", "LLM calls paused or circuit breaker open (1)", {},
                      1 if st.get("paused") or st.get("circuit_open_for") else 0))
        if self.store is not None:
            for sev, n in self._advanced_status()["incidents_open"].items():
                g.append(("pa_incidents_open", "Open incidents", {"severity": sev}, n))
        if self.campaigns is not None:
            g.append(("pa_campaigns_active", "Active attack campaigns", {}, len(self.campaigns.list())))
        if self.dns_monitor is not None:
            g.append(("pa_dns_queries", "DNS queries inspected", {}, self.dns_monitor.stats.get("queries", 0), "counter"))
        if self.ebpf is not None:
            st = self.ebpf.status()
            g.append(("pa_ebpf_running", "pa-ebpf agent running (1)", {}, 1 if st["running"] else 0))
            g.append(("pa_ebpf_blocking", "Kernel-level blocking active (1)", {}, 1 if st["blocking"] else 0))
            g.append(("pa_ebpf_findings", "eBPF findings since start", {}, st["findings"], "counter"))
            g.append(("pa_ebpf_blocked", "Operations blocked in the kernel since start", {}, st["blocked"], "counter"))
        if self.memwatch is not None:
            st = self.memwatch.status()
            g.append(("pa_memory_alerts", "In-memory attack findings since start", {}, st["alerts"], "counter"))
            g.append(("pa_memory_restart_needed", "Processes still running deleted (upgraded) libraries", {},
                      len(st["restart_needed"])))
        if self.tarpit is not None:
            g.append(("pa_tarpit_active", "Connections held in tarpits", {}, self.tarpit.status()["active"]))
        if self.cve is not None and self.cfg.cve.enabled:
            g.append(("pa_cve_exposed_kev_ports", "Open ports served by packages with known-exploited CVEs", {},
                      len(self.cve.status().get("exposed_kev_ports") or [])))
        return g
