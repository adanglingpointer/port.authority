"""Kubernetes awareness for the DaemonSet deployment (deploy/kubernetes/).

Pod IPs on this node are mapped to ``namespace/pod`` and their workload (Deployment, StatefulSet,
DaemonSet, Job …) using the in-cluster API, read-only, with the pod's service-account token. The
RBAC in the manifests only grants ``get/list`` on pods. Events whose destination (inbound) or source
(outbound) is a pod are annotated, e.g. ``target pod shop/checkout-7d9f (Deployment checkout)``,
so an alert names the workload under attack rather than a pod IP that will be recycled.
"""
from __future__ import annotations

import json
import logging
import os
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
from typing import Callable, Dict, Optional

from .config import KubernetesConfig

log = logging.getLogger(__name__)
_RS_HASH = re.compile(r"-[a-z0-9]{6,10}$")


def workload_of(pod: dict) -> str:
    owners = (pod.get("metadata") or {}).get("ownerReferences") or []
    if not owners:
        return "bare pod"
    o = owners[0]
    kind, name = o.get("kind", "?"), o.get("name", "?")
    if kind == "ReplicaSet":
        return f"Deployment {_RS_HASH.sub('', name)}"
    if kind == "Job" and re.search(r"-\d{8,}$", name):
        return f"CronJob {re.sub(r'-[0-9]{8,}$', '', name)}"
    return f"{kind} {name}"


class PodIndex:
    def __init__(self, cfg_getter: Callable[[], KubernetesConfig], fetch_json: Optional[Callable[[str], dict]] = None):
        self._cfg = cfg_getter
        self.fetch_json = fetch_json or self._fetch
        self.pods: Dict[str, str] = {}
        self.by_uid: Dict[str, dict] = {}  # pod UID -> {namespace, name, labels, ips, workload}
        self.last_ok: Optional[float] = None
        self.error: Optional[str] = None
        self._stop = threading.Event()

    @property
    def cfg(self) -> KubernetesConfig:
        return self._cfg()

    def _fetch(self, path: str) -> dict:
        cfg = self.cfg
        with open(cfg.token_file) as fh:
            token = fh.read().strip()
        ctx = ssl.create_default_context(cafile=cfg.ca_file if os.path.exists(cfg.ca_file) else None)
        req = urllib.request.Request(cfg.api_url.rstrip("/") + path,  # noqa: S310 - https enforced by config
                                     headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:  # noqa: S310
            return json.loads(resp.read(64 * 1024 * 1024))

    def refresh(self) -> int:
        node = os.environ.get(self.cfg.node_name_env, "")
        query = "?fieldSelector=" + urllib.parse.quote(f"spec.nodeName={node}") if node else ""
        data = self.fetch_json(f"/api/v1/pods{query}")
        pods: Dict[str, str] = {}
        by_uid: Dict[str, dict] = {}
        for pod in data.get("items", []):
            meta, status, spec = pod.get("metadata") or {}, pod.get("status") or {}, pod.get("spec") or {}
            ips = [e["ip"] for e in status.get("podIPs") or ([{"ip": status["podIP"]}] if status.get("podIP") else [])]
            if meta.get("uid"):
                by_uid[meta["uid"]] = {"namespace": meta.get("namespace", ""), "name": meta.get("name", ""),
                                       "labels": meta.get("labels") or {}, "workload": workload_of(pod),
                                       "ips": [] if spec.get("hostNetwork") else ips,
                                       "host_network": bool(spec.get("hostNetwork"))}
            if spec.get("hostNetwork"):
                continue  # shares the node's IP: not attributable to one pod
            label = f"{meta.get('namespace', '?')}/{meta.get('name', '?')} ({workload_of(pod)})"
            for ip in ips:
                pods[ip] = label
        self.pods = pods
        self.by_uid = by_uid
        self.last_ok = time.time()
        self.error = None
        return len(pods)

    def lookup(self, ip: Optional[str]) -> Optional[str]:
        return self.pods.get(ip) if ip else None

    def annotate(self, obs) -> Optional[str]:
        """Reason line for pipeline.annotators."""
        if obs.direction == "in":
            label = self.lookup(obs.dst_ip)
            return f"target pod {label}" if label else None
        label = self.lookup(obs.src_ip)
        return f"from pod {label}" if label else None

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh()
            except Exception as exc:  # noqa: BLE001
                self.error = str(exc)
                log.warning("kubernetes pod refresh failed: %s", exc)
            self._stop.wait(self.cfg.refresh)

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="pa-k8s").start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "pods": len(self.pods), "last_ok": self.last_ok, "error": self.error}
