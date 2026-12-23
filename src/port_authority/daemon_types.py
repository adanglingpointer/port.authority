"""What the daemon's parts share, written down for the type checker.

``Daemon`` is assembled from mixins (``AdvancedMixin``, ``ProtectMixin``) that use each other's attributes.
Without this class a type checker sees none of them and cannot tell a component that always exists from one
that is ``None`` while its feature is off. That second kind is where "internal error" crashes come from:
a command reaching into a component that was never created.

Rules:

* ``Optional[...]`` here means: ``None`` whenever the feature is disabled. Code must check before use
  (``self._need(self.dns_monitor, "DNS monitoring")`` in a command gives the caller a clear message).
* Not ``Optional``: created during ``setup()`` on every daemon. (They are ``None`` only between
  ``__init__`` and ``setup()``, which no command can observe.)

Nothing here runs: the class holds annotations only.
"""
from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple, TypeVar

if TYPE_CHECKING:
    from .activelearn import ActiveLearner
    from .alerts import AlertDispatcher
    from .apiguard import ApiGuard
    from .auth import Authorizer, Identity
    from .automode import ModeGovernor
    from .autonomy import AutonomyManager
    from .bus import EventBus
    from .config import Config
    from .correlate import CampaignTracker, Correlator
    from .crowdsec import CrowdSecBouncer
    from .crs import CrsRuleSet
    from .cve import CveMonitor
    from .deception import Deception
    from .dns import DnsMonitor
    from .dos import DosGuard
    from .edge import EdgePusher
    from .engine.pipeline import Pipeline
    from .feedback import FeedbackStore
    from .fim import FileIntegrityMonitor
    from .fingerprint import Fingerprinter
    from .firewall.nftables import NftablesFirewall
    from .geo import GeoManager
    from .hotpatch import HotpatchManager
    from .hub import HubClient
    from .intel import IntelManager
    from .investigate import Investigator
    from .k8s import PodIndex
    from .k8spolicy import PolicyController
    from .lists import ListManager
    from .malware import MalwareScanner
    from .llm.budget import LLMBudget, LLMGateway
    from .llm.reviewer import Reviewer
    from .patches import PatchManager
    from .playbooks import PlaybookRunner
    from .proxyhook import ProxyHook
    from .scenarios import ScenarioEngine
    from .sensors.ebpf import EbpfSensor
    from .sensors.memwatch import MemoryWatcher
    from .sensors.nfqueue import NfqueueSensor
    from .sensors.runtime import RuntimeMonitor
    from .shields import ShieldManager
    from .store import EventStore
    from .suricata import SuricataRuleSet
    from .tarpit import Tarpit
    from .updates import UpdateChecker

T = TypeVar("T")


class FeatureOff(ValueError):
    """A command needs a component whose feature is disabled. Reported to the caller as a normal error."""


class DaemonBase:
    # ---- set in Daemon.__init__ / setup(): always present
    cfg: Config
    config_path: Optional[str]
    secrets_path: str
    require_root: bool
    enable_sensors: bool
    enable_network: bool
    started_at: float
    warnings: List[str]
    runtime: Dict[str, Any]
    commands: Dict[str, Tuple[str, Callable[[dict, Identity], Any]]]
    inspect_enabled: bool
    _stop: threading.Event
    bus: EventBus
    store: EventStore
    lists: ListManager
    feedback: FeedbackStore
    intel: IntelManager
    geo: GeoManager
    authorizer: Authorizer
    reviewer: Reviewer
    alerts: AlertDispatcher
    pipeline: Pipeline
    # ---- AdvancedMixin: always present after setup
    llm_budget: LLMBudget
    llm_gateway: LLMGateway
    deception: Deception
    campaigns: CampaignTracker
    correlator: Correlator
    patches: PatchManager
    investigator: Investigator
    active_learner: ActiveLearner
    suricata: SuricataRuleSet
    fingerprinter: Fingerprinter
    cve: CveMonitor
    playbooks: PlaybookRunner
    hub_client: HubClient
    # ---- ProtectMixin: always present after setup
    crs: CrsRuleSet
    governor: ModeGovernor
    hotpatch: HotpatchManager
    autonomy: AutonomyManager
    crowdsec: CrowdSecBouncer
    dos: DosGuard
    updates: UpdateChecker
    shields: ShieldManager
    # ---- None while the feature is off: check before use
    firewall: Optional[NftablesFirewall]
    dns_monitor: Optional[DnsMonitor]
    nfqueue_dns: Optional[NfqueueSensor]
    pods: Optional[PodIndex]
    runtime_monitor: Optional[RuntimeMonitor]
    ebpf: Optional[EbpfSensor]
    memwatch: Optional[MemoryWatcher]
    tarpit: Optional[Tarpit]
    api_guard: Optional[ApiGuard]
    proxy: Optional[ProxyHook]
    fim: Optional[FileIntegrityMonitor]
    scenarios: Optional[ScenarioEngine]
    edge: Optional[EdgePusher]
    malware: Optional[MalwareScanner]
    k8s_policies: Optional[PolicyController]
    _shield_agent: Optional[EbpfSensor]
    last_assessment: Optional[dict]
    _assess_lock: threading.Lock

    # ---- implemented by Daemon
    def mode(self) -> str:
        raise NotImplementedError

    def base_mode(self) -> str:
        raise NotImplementedError

    def _save_runtime(self) -> None:
        raise NotImplementedError

    def _sync_extras(self, apply: bool = True) -> None:
        raise NotImplementedError

    def _configure_firewall(self, cfg: Config) -> None:
        raise NotImplementedError

    def _provider_factory(self) -> Any:
        raise NotImplementedError

    @staticmethod
    def _need(component: Optional[T], feature: str) -> T:
        """The component, or a clear error for the caller when its feature is off."""
        if component is None:
            raise FeatureOff(f"{feature} is not enabled on this host")
        return component
