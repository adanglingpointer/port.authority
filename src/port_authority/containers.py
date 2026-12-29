"""Containers that are started with the power to take over the host.

The container runtime's API socket is root on the host for whoever reaches it: one API call starts a container
that is privileged, shares the host's processes, or has the host's root filesystem mounted. How someone got to the
socket varies (a CI job container with the socket mounted, as in GitRoot; a web app or dashboard with it mounted;
a leaked group membership), but the next step is always the same container launch. That launch is what is judged
here, so it does not matter which route led to it.

Docker and Podman (its Docker-compatible API) are followed through their event stream. Each new container is
inspected; what makes it able to reach the host is scored. While learning (``containers.learn_period``, from the
first start) and for containers already running at start, each image with its set of host-reaching features is
learned as normal. After that, an unseen combination is reported, and at ``block_score`` or more in enforce mode
(``action = "block"``) the container is paused. ``docker unpause <id>`` undoes it, and ``allowed_images`` lets an
image do this always.
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import socket
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from .fsutil import atomic_write, load_state

log = logging.getLogger(__name__)

STATE_FILE = "containers.json"
HOST_PATHS = {"/": 95, "/etc": 95, "/root": 95, "/boot": 90, "/var/lib/docker": 90, "/var/lib/containerd": 90,
              "/proc": 90, "/sys": 70, "/dev": 85, "/home": 80, "/usr": 85, "/lib": 85, "/var/lib/kubelet": 90}
RUNTIME_SOCKETS = ("docker.sock", "containerd.sock", "podman.sock", "crio.sock", "kubelet.sock", "dockershim.sock")
CAPS = {"SYS_ADMIN": 85, "SYS_MODULE": 90, "SYS_PTRACE": 70, "SYS_RAWIO": 85, "DAC_READ_SEARCH": 80, "BPF": 85,
        "PERFMON": 60, "ALL": 90, "SYS_BOOT": 60, "NET_ADMIN": 50, "SYSLOG": 40}


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: Optional[float] = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.unix_path)
        self.sock = s


def assess(info: dict) -> Tuple[int, List[str]]:
    """Score how far a container (docker inspect output) can reach into the host, with the reasons."""
    hc = info.get("HostConfig") or {}
    score, why = 0, []

    def add(s: int, reason: str) -> None:
        nonlocal score
        score = max(score, s)
        why.append(reason)
    if hc.get("Privileged"):
        add(90, "privileged (all capabilities, every device, no seccomp/AppArmor)")
    for ns, s in (("PidMode", 85), ("IpcMode", 50), ("UTSMode", 30), ("UsernsMode", 60), ("CgroupnsMode", 40)):
        if str(hc.get(ns) or "") == "host":
            add(s, f"shares the host's {ns[:-4].lower()} namespace")
    if str(hc.get("NetworkMode") or "") == "host" and score:
        why.append("uses the host's network")
    caps = {str(c).upper().removeprefix("CAP_") for c in hc.get("CapAdd") or []}
    for c in sorted(caps & set(CAPS)):
        add(CAPS[c], f"capability {c}")
    if "PTRACE" in str(caps) and str(hc.get("PidMode")) == "host":
        add(90, "can trace host processes (host PID namespace + SYS_PTRACE)")
    sec = [str(o) for o in hc.get("SecurityOpt") or []]
    if any(o.replace(":", "=").endswith("=unconfined") for o in sec):
        add(60, "seccomp or AppArmor turned off (" + ", ".join(o for o in sec if "unconfined" in o) + ")")
    if hc.get("Devices"):
        add(70, f"host devices: {', '.join(d.get('PathOnHost', '?') for d in hc['Devices'][:4])}")
    for m in info.get("Mounts") or []:
        if m.get("Type") not in (None, "bind"):
            continue
        src = os.path.normpath(str(m.get("Source") or ""))
        rw = bool(m.get("RW", True))
        base = os.path.basename(src)
        if base in RUNTIME_SOCKETS or src.endswith(RUNTIME_SOCKETS):
            add(90, f"the container runtime's API socket {src} is mounted (root on the host for whoever uses it)")
        elif src in HOST_PATHS:
            s = HOST_PATHS[src] if rw or src in ("/", "/etc", "/root") else max(HOST_PATHS[src] - 15, 40)
            add(s, f"host {src} mounted {'read-write' if rw else 'read-only'} at {m.get('Destination')}")
    return score, why


def image_name(info: dict) -> str:
    img = str((info.get("Config") or {}).get("Image") or info.get("Image") or "?")
    img = img.split("@", 1)[0]
    head, _, tail = img.rpartition(":")
    return head if head and "/" not in tail else img


class ContainerWatch:
    def __init__(self, cfg_getter: Callable, mode_getter: Callable[[], str],
                 report: Callable[[int, List[str], str, Optional[str]], None], state_dir: Optional[str] = None,
                 clock: Callable[[], float] = time.time, connect: Optional[Callable[[str], http.client.HTTPConnection]]
                 = None) -> None:
        self._cfg = cfg_getter
        self.mode_getter = mode_getter
        self.report = report
        self.clock = clock
        self.path = os.path.join(state_dir, STATE_FILE) if state_dir else None
        self.connect = connect or (lambda p: UnixHTTPConnection(p))
        self.learned: Dict[str, float] = {}
        self.started: Optional[float] = None
        self.socket: Optional[str] = None
        self.error: Optional[str] = None
        self.recent: List[dict] = []
        self.stats = {"inspected": 0, "flagged": 0, "paused": 0, "learned": 0}
        self._stop = threading.Event()
        self._load()

    @property
    def cfg(self):
        return self._cfg()

    # ------------------------------------------------------------------ state
    def _load(self) -> None:
        if not self.path:
            return
        data = load_state(self.path, "container guard state") or {}
        self.learned = {str(k): float(v) for k, v in (data.get("learned") or {}).items()}
        self.started = data.get("started")

    def save(self) -> None:
        if self.path:
            atomic_write(self.path, json.dumps({"learned": self.learned, "started": self.started}),
                         what="container guard state")

    def learning(self) -> bool:
        if self.started is None:
            self.started = self.clock()
            self.save()
        return self.clock() - self.started < self.cfg.learn_period

    @staticmethod
    def fingerprint(image: str, reasons: List[str]) -> str:
        feats = sorted(r.split(" at ", 1)[0] for r in reasons)
        return image + "|" + ";".join(feats)

    # ------------------------------------------------------------------ API
    def _request(self, method: str, path: str) -> Tuple[int, bytes]:
        conn = self.connect(self.socket or "")
        try:
            conn.request(method, path, headers={"Host": "localhost"})
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def inspect(self, cid: str) -> Optional[dict]:
        status, body = self._request("GET", f"/containers/{cid}/json")
        if status != 200:
            return None
        return json.loads(body)

    def pause(self, cid: str) -> bool:
        status, _ = self._request("POST", f"/containers/{cid}/pause")
        return status in (204, 304)

    # ------------------------------------------------------------------ judging
    def judge(self, info: dict, existing: bool = False) -> Optional[dict]:
        cfg = self.cfg
        self.stats["inspected"] += 1
        score, reasons = assess(info)
        if not score:
            return None
        image = image_name(info)
        cid = str(info.get("Id") or "")[:12]
        name = str(info.get("Name") or "").lstrip("/")
        fp = self.fingerprint(image, reasons)
        learning = self.learning()  # the learning period starts with the first container seen
        if image in cfg.allowed_images or fp in self.learned:
            return None
        if existing or learning:
            self.learned[fp] = self.clock()
            self.stats["learned"] += 1
            self.save()
            return {"action": "learned", "image": image, "id": cid}
        action = "alert"
        if cfg.action == "block" and score >= cfg.block_score:
            if self.mode_getter() == "enforce":
                action = "paused" if self.pause(cid) else "pause failed"
                if action == "paused":
                    self.stats["paused"] += 1
            else:
                action = "would pause"
        self.stats["flagged"] += 1
        rec = {"ts": self.clock(), "id": cid, "name": name, "image": image, "score": score, "reasons": reasons,
               "action": action}
        self.recent = ([rec] + self.recent)[:50]
        undo = f" Undo: docker unpause {cid}; allow it: [containers] allowed_images = [\"{image}\"]" \
            if action == "paused" else ""
        self.report(score, [f"privilege escalation: container escape setup: container {name or cid} ({image}) "
                            f"was started able to reach the host: {'; '.join(reasons)}",
                            f"container guard: {action}.{undo}"], f"container {cid} {image}", name or None)
        return rec

    def on_event(self, ev: dict) -> None:
        if ev.get("Type") != "container" or ev.get("Action") not in ("start",):
            return
        cid = ev.get("id") or (ev.get("Actor") or {}).get("ID")
        if not cid:
            return
        info = self.inspect(cid)
        if info is not None:
            self.judge(info)

    def learn_existing(self) -> None:
        self.learning()
        status, body = self._request("GET", "/containers/json")
        if status != 200:
            return
        for c in json.loads(body):
            info = self.inspect(c.get("Id", ""))
            if info is not None:
                self.judge(info, existing=True)

    # ------------------------------------------------------------------ loop
    def find_socket(self) -> Optional[str]:
        for p in self.cfg.sockets:
            try:
                if os.path.exists(p):
                    return p
            except OSError:
                continue
        return None

    def _stream(self) -> None:
        conn = self.connect(self.socket or "")
        conn.timeout = None
        try:
            conn.request("GET", '/events?filters={"type":["container"],"event":["start"]}',
                         headers={"Host": "localhost"})
            r = conn.getresponse()
            if r.status != 200:
                raise OSError(f"events: HTTP {r.status}")
            self.error = None
            while not self._stop.is_set():
                line = r.readline()
                if not line:
                    raise OSError("event stream ended")
                line = line.strip()
                if not line or not line.startswith(b"{"):
                    continue  # chunk sizes when the stream is chunked by a proxy
                try:
                    self.on_event(json.loads(line))
                except (ValueError, OSError) as exc:
                    log.debug("containers: %s", exc)
        finally:
            conn.close()

    def _run(self) -> None:
        delay = 5
        while not self._stop.is_set():
            self.socket = self.find_socket()
            if self.socket is None:
                self.error = "no container runtime socket found"
                self._stop.wait(300)
                continue
            try:
                self.learn_existing()
                self._stream()
                delay = 5
            except Exception as exc:  # noqa: BLE001 - the runtime restarts, the socket goes away
                self.error = f"{self.socket}: {exc}"
                log.debug("containers: %s", self.error)
            self._stop.wait(delay)
            delay = min(delay * 2, 300)

    def start(self) -> None:
        threading.Thread(target=self._run, daemon=True, name="pa-containers").start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        return {"enabled": self.cfg.enabled, "socket": self.socket, "error": self.error, "learning": self.learning(),
                "learned": len(self.learned), **self.stats, "recent": self.recent[:10]}
