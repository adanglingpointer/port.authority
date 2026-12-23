"""Per-workload Kubernetes policies: the ``PortAuthorityPolicy`` custom resource.

::

    apiVersion: portauthority.io/v1alpha1
    kind: PortAuthorityPolicy
    metadata: {name: checkout-lockdown, namespace: shop}
    spec:
      podSelector: {matchLabels: {app: checkout}}     # {} = every pod in the namespace
      exec:
        deny: ["*/sh", "*/bash", "*/curl", "*/wget", "*/nc", "*/python*"]   # globs on the executable
        allow: []              # if non-empty, only these may run (container entrypoints are exempt)
        action: kill           # alert | kill (kill needs enforce mode)
      egress:
        allow: ["10.0.0.0/8", "172.16.0.0/12:5432", "0.0.0.0/0:443"]  # CIDR or CIDR:port
        action: block          # alert | block (block needs enforce mode)
      memory:
        blockExecmem: true     # refuse executable anonymous memory (needs pa-ebpf with BPF-LSM blocking)
        blockInject: true      # refuse ptrace/process_vm_writev into these pods' processes

How each part is enforced on the node:

* **exec**: every exec seen by the runtime monitor (``[runtime] enabled = true``) is attributed to a
  pod through ``/proc/<pid>/cgroup`` and checked; a violation is reported (score 90) and, with
  ``action: kill`` in enforce mode, the process is killed with SIGKILL straight away.
* **egress**: rules in a separate nftables table (``inet port_authority_k8s``, forward hook) match new
  connections from the pod's IPs to destinations outside the allowlist. Counters are read every
  refresh and reported; with ``action: block`` in enforce mode the packets are dropped. This needs a
  CNI whose pod traffic crosses the node's forward path (Calico, Flannel, kindnet, Weave, Cilium in
  iptables/legacy host-routing mode); eBPF-only datapaths can bypass it.
* **memory**: the pods' processes get pa-ebpf's per-process blocking flags.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import logging
import os
import re
import signal
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

GROUP, VERSION, PLURAL = "portauthority.io", "v1alpha1", "portauthoritypolicies"
TABLE = "port_authority_k8s"
_POD_UID = re.compile(r"pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})")
_ENTRYPOINT_PARENTS = ("runc", "runc:[2:INIT]", "crun", "containerd-shim", "containerd-shim-runc-v2", "conmon",
                       "youki", "runsc", "runsc-gofer", "pause")


def pod_uid_of(pid: int, proc_root: str = "/proc") -> Optional[str]:
    try:
        with open(os.path.join(proc_root, str(pid), "cgroup")) as fh:
            m = _POD_UID.search(fh.read())
    except OSError:
        return None
    return m.group(1).replace("_", "-") if m else None


def selector_matches(selector: dict, labels: Dict[str, str]) -> bool:
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("matchExpressions") or []:
        key, op, values = expr.get("key"), expr.get("operator"), expr.get("values") or []
        if op == "In" and labels.get(key) not in values:
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


class Policy:
    def __init__(self, obj: dict) -> None:
        meta, spec = obj.get("metadata") or {}, obj.get("spec") or {}
        self.namespace, self.name = meta.get("namespace", ""), meta.get("name", "")
        self.selector = spec.get("podSelector") or {}
        ex = spec.get("exec") or {}
        self.exec_deny = [str(x) for x in ex.get("deny") or []]
        self.exec_allow = [str(x) for x in ex.get("allow") or []]
        self.exec_action = ex.get("action", "alert")
        eg = spec.get("egress") or None
        self.egress: Optional[List[Tuple[ipaddress._BaseNetwork, Optional[int]]]] = None
        self.egress_action = "alert"
        if eg is not None:
            self.egress = []
            for item in eg.get("allow") or []:
                net, _, port = str(item).rpartition(":") if re.search(r":\d+$", str(item)) and "/" in str(item) \
                    else (str(item), "", "")
                try:
                    self.egress.append((ipaddress.ip_network(net, strict=False), int(port) if port else None))
                except ValueError:
                    log.warning("policy %s: bad egress entry %r", self.key, item)
            self.egress_action = eg.get("action", "alert")
        mem = spec.get("memory") or {}
        self.block_execmem = bool(mem.get("blockExecmem"))
        self.block_inject = bool(mem.get("blockInject"))

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.name}"

    def selects(self, pod: dict) -> bool:
        return pod.get("namespace") == self.namespace and selector_matches(self.selector, pod.get("labels") or {})

    def exec_violation(self, exe: str) -> Optional[str]:
        if any(fnmatch.fnmatch(exe, g) for g in self.exec_deny):
            return "denied"
        if self.exec_allow and not any(fnmatch.fnmatch(exe, g) for g in self.exec_allow):
            return "not in the allow list"
        return None


class PolicyController:
    def __init__(self, cfg_getter: Callable, pods, report: Callable[[str, int, List[str], str], None],
                 mode_getter: Callable[[], str], fetch_json: Optional[Callable[[str], dict]] = None,
                 nft: Optional[Callable[[str], str]] = None, proc_root: str = "/proc",
                 kill: Callable[[int, int], None] = os.kill) -> None:
        self._cfg = cfg_getter
        self.pods = pods
        self.report = report
        self.mode_getter = mode_getter
        self.fetch_json = fetch_json or pods.fetch_json
        self._custom_nft = nft is not None
        self.nft = nft or self._nft
        self.proc_root = proc_root
        self.kill = kill
        self.policies: List[Policy] = []
        self.error: Optional[str] = None
        self._counters: Dict[str, int] = {}
        self._uid_cache: Dict[int, Tuple[float, Optional[str]]] = {}
        self._stop = threading.Event()
        self.stats = {"exec_violations": 0, "killed": 0, "egress_violations": 0, "refreshes": 0}
        self.applied_rules = 0

    @property
    def cfg(self):
        return self._cfg()

    # ------------------------------------------------------------------ policies
    def refresh(self) -> int:
        data = self.fetch_json(f"/apis/{GROUP}/{VERSION}/{PLURAL}")
        self.policies = [Policy(o) for o in data.get("items", [])]
        self.stats["refreshes"] += 1
        self.apply_egress()
        self.poll_counters()
        return len(self.policies)

    def pod_for_pid(self, pid: int) -> Optional[dict]:
        now = time.time()
        cached = self._uid_cache.get(pid)
        if cached is None or now - cached[0] > 60:
            cached = (now, pod_uid_of(pid, self.proc_root))
            self._uid_cache[pid] = cached
            if len(self._uid_cache) > 50_000:
                self._uid_cache.clear()
        return self.pods.by_uid.get(cached[1]) if cached[1] else None

    def policies_for(self, pod: dict) -> List[Policy]:
        return [p for p in self.policies if p.selects(pod)]

    # ------------------------------------------------------------------ exec
    def on_exec(self, child, parent) -> None:
        pod = self.pod_for_pid(child.pid)
        if pod is None:
            return
        if parent is not None and (parent.comm in _ENTRYPOINT_PARENTS or parent.comm.startswith("runc")):
            return  # the container's entrypoint
        exe = child.exe or child.comm
        for pol in self.policies_for(pod):
            why = pol.exec_violation(exe)
            if why is None:
                continue
            self.stats["exec_violations"] += 1
            act = pol.exec_action == "kill" and self.mode_getter() == "enforce"
            if act:
                try:
                    self.kill(child.pid, signal.SIGKILL)
                    self.stats["killed"] += 1
                except OSError:
                    act = False
            where = f"pod {pod['namespace']}/{pod['name']} ({pod['workload']})"
            reason = (f"{'KILLED ' if act else ''}denied exec in {where}: {exe} is {why} by PortAuthorityPolicy "
                      f"{pol.key}")
            self.report("local", 90, [reason], f"{exe} {child.cmdline}"[:1000])
            return

    # ------------------------------------------------------------------ memory (pa-ebpf)
    def ebpf_flags(self, pid: int) -> int:
        from .sensors.ebpf import F_BLOCK_EXECMEM, F_BLOCK_INJECT, F_PROTECT, F_WATCH
        pod = self.pod_for_pid(pid)
        if pod is None:
            return 0
        flags = 0
        for pol in self.policies_for(pod):
            if pol.block_execmem:
                flags |= F_WATCH | F_PROTECT | F_BLOCK_EXECMEM
            if pol.block_inject:
                flags |= F_PROTECT | F_BLOCK_INJECT
        return flags

    # ------------------------------------------------------------------ egress (nftables)
    def ruleset(self) -> str:
        enforce = self.mode_getter() == "enforce"
        lines = [f"table inet {TABLE} {{", "  chain forward {",
                 "    type filter hook forward priority -5; policy accept;", "    ct state != new accept"]
        n = 0
        for pod in sorted(self.pods.by_uid.values(), key=lambda p: (p["namespace"], p["name"])):
            for pol in self.policies_for(pod):
                if pol.egress is None:
                    continue
                for ip in pod["ips"]:
                    fam = "ip" if ipaddress.ip_address(ip).version == 4 else "ip6"
                    # into a quoted nft comment: names come from the cluster and from the config, and nothing but
                    # plain name characters may reach the rule text
                    tag = re.sub(r"[^\w./:@-]", "_", f"pa:{pod['namespace']}/{pod['name']}:{pol.name}")[:120]
                    for net, port in pol.egress:
                        if (net.version == 4) != (fam == "ip"):
                            continue
                        dport = f" meta l4proto {{ tcp, udp }} th dport {port}" if port else ""
                        lines.append(f"    {fam} saddr {ip} {fam} daddr {net}{dport} accept")
                    verdict = "drop" if enforce and pol.egress_action == "block" else ""
                    lines.append(f'    {fam} saddr {ip} counter {verdict} comment "{tag}"'.replace("  comment", " comment"))
                    n += 1
        lines += ["  }", "}"]
        self.applied_rules = n
        return "\n".join(lines) + "\n"

    @staticmethod
    def _nft(script: str) -> str:
        res = subprocess.run(["nft", "-j", "-f", "-"] if script.startswith("{") else ["nft", "-f", "-"],  # noqa: S607
                             input=script, capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip()[:500])
        return res.stdout

    def apply_egress(self) -> None:
        if not any(p.egress is not None for p in self.policies):
            if self.applied_rules:
                self._delete_table()
            self.applied_rules = 0
            return
        script = f"table inet {TABLE}\ndelete table inet {TABLE}\n" + self.ruleset()
        try:
            self.nft(script)
            self.error = None
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            self.error = f"egress rules: {exc}"

    def _delete_table(self) -> None:
        try:
            self.nft(f"table inet {TABLE}\ndelete table inet {TABLE}\n")
        except (RuntimeError, OSError, subprocess.SubprocessError):
            pass

    def poll_counters(self) -> None:
        if not self.applied_rules:
            return
        try:
            out = subprocess.run(["nft", "-j", "list", "table", "inet", TABLE], capture_output=True, text=True,  # noqa: S607
                                 timeout=30).stdout if not self._custom_nft else self.nft("list")
            doc = json.loads(out or "{}")
        except (OSError, subprocess.SubprocessError, ValueError):
            return
        for item in doc.get("nftables", []):
            rule = item.get("rule")
            if not rule or not str(rule.get("comment", "")).startswith("pa:"):
                continue
            packets = next((e["counter"]["packets"] for e in rule.get("expr", []) if "counter" in e), 0)
            tag = rule["comment"]
            prev = self._counters.get(tag)
            self._counters[tag] = packets
            if prev is not None and packets > prev:
                _, pod, pol = tag.split(":", 2)
                self.stats["egress_violations"] += packets - prev
                blocked = any("drop" in e for e in rule.get("expr", []))
                self.report("local", 80, [f"{'BLOCKED ' if blocked else ''}egress outside the allowlist of "
                                          f"PortAuthorityPolicy {pod.split('/')[0]}/{pol} from pod {pod}: "
                                          f"{packets - prev} new connection(s)"], tag)

    # ------------------------------------------------------------------ loop
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh()
            except Exception as exc:  # noqa: BLE001
                self.error = str(exc)
                log.warning("PortAuthorityPolicy refresh failed: %s", exc)
            self._stop.wait(self.cfg.refresh)

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-k8s-policy").start()

    def stop(self) -> None:
        self._stop.set()
        if self.applied_rules:
            self._delete_table()

    def status(self) -> dict:
        return {"policies": [{"policy": p.key, "pods": sum(1 for pod in self.pods.by_uid.values() if p.selects(pod)),
                              "exec_deny": len(p.exec_deny), "exec_allow": len(p.exec_allow),
                              "exec_action": p.exec_action,
                              "egress": None if p.egress is None else {"allow": len(p.egress), "action": p.egress_action},
                              "block_execmem": p.block_execmem, "block_inject": p.block_inject} for p in self.policies],
                "egress_rules": self.applied_rules, "error": self.error, **self.stats}
