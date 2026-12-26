"""Automatic installs of new port.authority releases (docs/updates.md).

Runs as root from ``port-authority-update.timer`` (every 6 hours, at a random time), never from inside the daemon:
the daemon is sandboxed (``/opt`` is read-only to it) and restarting itself would kill the restart.

One run:

1. Asks GitHub for the latest release of ``[updates] repo``. Waits ``[updates] delay`` (24h) after a release is
   published, unless the release is marked ``[security]``; never crosses a major version on its own.
2. Downloads ``SHA256SUMS`` and ``SHA256SUMS.sig`` and checks the Ed25519 signature against the release keys
   shipped inside the installed program (``data/release-keys.pub``). No valid signature, no install.
3. Downloads the release tarball, checks its SHA-256, unpacks it safely, and checks that the new code loads the
   live configuration (``check-config``) before anything is changed.
4. Copies the virtualenv aside, installs the new version into it, swaps the pa-ebpf agent and systemd units if this
   host has them, restarts the service and waits for it to answer with the new version and its firewall table.
5. If any of that fails, puts the old files back, restarts the old version and remembers not to retry that
   version. Either way the result is written to ``update-last.json`` and the daemon raises an alert about it.

Only hosts installed with ``scripts/install.sh`` (``/opt/port-authority/venv``) update themselves. Distribution
packages and containers are told about new releases and update the way they were installed.
"""
from __future__ import annotations

import base64
import calendar
import contextlib
import fcntl
import hashlib
import io
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import __version__, ed25519
from .updates import parse_version

log = logging.getLogger(__name__)

PREFIX = Path("/opt/port-authority")
SYSTEMD_DIR = Path("/etc/systemd/system")
EBPF_AGENT = Path("/usr/lib/port-authority/pa-ebpf")
RESULT_FILE = "update-last.json"
KEYS_FILE = Path(__file__).parent / "data" / "release-keys.pub"
SECURITY_MARK = re.compile(r"\[security\]", re.I)
MAX_TARBALL = 50 * 1024 * 1024
HEALTH_TIMEOUT = 90.0

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class UpdateError(RuntimeError):
    def __init__(self, message: str, transient: bool = False) -> None:
        super().__init__(message)
        self.transient = transient  # a download or a release still being published: try again next run


# ------------------------------------------------------------------------------------------- signatures
def parse_signify(text: str, size: int) -> Tuple[bytes, bytes]:
    """A signify/minisign-style file: an optional ``untrusted comment:`` line, then base64 of
    ``"Ed" + key id (8 bytes) + payload``. Returns (key id, payload)."""
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if lines and lines[0].startswith("untrusted comment:"):
        lines = lines[1:]
    if len(lines) != 1:
        raise ValueError("expected one base64 line")
    raw = base64.b64decode(lines[0], validate=True)
    if len(raw) != 10 + size or raw[:2] != b"Ed":
        raise ValueError("not an Ed25519 key or signature")
    return raw[2:10], raw[10:]


def format_signify(comment: str, key_id: bytes, payload: bytes) -> str:
    return f"untrusted comment: {comment}\n{base64.b64encode(b'Ed' + key_id + payload).decode()}\n"


def load_release_keys(path: Path = KEYS_FILE) -> Dict[bytes, bytes]:
    """Pinned public keys, by key id. Blocks are separated by blank lines; ``#`` lines are notes."""
    keys: Dict[bytes, bytes] = {}
    try:
        text = path.read_text()
    except OSError:
        return keys
    for block in re.split(r"\n\s*\n", text):
        body = "\n".join(ln for ln in block.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
        if body.strip():
            key_id, pub = parse_signify(body, 32)
            keys[key_id] = pub
    return keys


def verify_signed(data: bytes, sig_text: str, keys: Dict[bytes, bytes]) -> bool:
    try:
        key_id, sig = parse_signify(sig_text, 64)
    except ValueError:
        return False
    pub = keys.get(key_id)
    return pub is not None and ed25519.verify(pub, data, sig)


def parse_sums(text: str) -> Dict[str, str]:
    """``sha256sum`` output -> {file name: hex digest}."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](?:\./)?([A-Za-z0-9._+-]+)", line.strip())
        if m:
            out[m.group(2)] = m.group(1)
    return out


# ---------------------------------------------------------------------------------------------- helpers
def install_method(prefix: Path = PREFIX) -> str:
    """'installer' (scripts/install.sh, can update itself), 'container', 'package' or 'other'."""
    if Path("/.dockerenv").exists() or os.environ.get("container"):
        return "container"
    try:
        here = Path(sys.prefix).resolve()
    except OSError:
        here = Path(sys.prefix)
    if here == (prefix / "venv").resolve():
        return "installer"
    if str(here).startswith(("/usr/lib/port-authority", "/usr/share/port-authority")) or here == Path("/usr"):
        return "package"
    return "other"


def safe_extract(blob: bytes, dest: Path) -> Path:
    """Unpack a release tarball into ``dest`` and return its single top directory. Refuses absolute paths, ``..``,
    links that leave the tree, devices and anything that is not a plain file, directory or relative symlink."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    tops = set()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        members = tar.getmembers()
        for m in members:
            name = m.name
            if name.startswith("/") or ".." in Path(name).parts or "\\" in name:
                raise UpdateError(f"unsafe path in the release tarball: {name[:100]!r}")
            if not (m.isfile() or m.isdir() or m.issym()):
                raise UpdateError(f"unexpected entry in the release tarball: {name[:100]!r}")
            if m.issym():
                target = (root / name).parent / m.linkname
                if m.linkname.startswith("/") or not str(Path(os.path.normpath(target))).startswith(str(root) + os.sep):
                    raise UpdateError(f"link leaving the release tarball: {name[:100]!r}")
            tops.add(Path(name).parts[0] if Path(name).parts else "")
        if len(tops) != 1 or "" in tops:
            raise UpdateError("the release tarball must hold one top directory")
        for m in members:
            m.mode = (m.mode | 0o600) & 0o755 if m.isfile() else 0o755
            m.uid = m.gid = 0
            m.uname = m.gname = "root"
        if hasattr(tarfile, "data_filter"):
            tar.extractall(root, members=members, filter="data")
        else:  # Python without PEP 706; every member was checked above
            tar.extractall(root, members=members)  # noqa: S202
    return root / tops.pop()


def source_version(src: Path) -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', (src / "pyproject.toml").read_text(), re.M)
    if not m:
        raise UpdateError("the release has no version in pyproject.toml")
    return m.group(1)


@dataclass
class Release:
    tag: str
    version: Tuple[int, ...]
    published: float
    security: bool
    assets: Dict[str, str]          # name -> download URL
    url: str = ""


@dataclass
class Updater:
    cfg: Any                                   # UpdatesConfig
    config_path: Path
    state_dir: Path
    socket_path: str = "/run/port-authority/control.sock"
    fetch: Optional[Callable] = None
    run: Runner = subprocess.run
    clock: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    prefix: Path = PREFIX
    systemd_dir: Path = SYSTEMD_DIR
    ebpf_agent: Path = EBPF_AGENT
    keys: Optional[Dict[bytes, bytes]] = None
    current: str = __version__
    method: Optional[str] = None
    health: Optional[Callable[[str], Optional[str]]] = None   # new version -> None when healthy, else why not
    log_lines: List[str] = field(default_factory=list)

    # ------------------------------------------------------------------ state
    @property
    def result_path(self) -> Path:
        return self.state_dir / RESULT_FILE

    def last(self) -> Dict[str, Any]:
        try:
            doc = json.loads(self.result_path.read_text())
            return doc if isinstance(doc, dict) else {}
        except (OSError, ValueError):
            return {}

    def _record(self, outcome: str, message: str, version: Optional[str] = None, retry: bool = False,
                **extra: Any) -> Dict[str, Any]:
        prev = self.last()
        failed = list(prev.get("failed_versions") or [])
        if outcome in ("rolled_back", "failed", "refused") and not retry and version and version not in failed:
            failed = (failed + [version])[-20:]
        doc = {"outcome": outcome, "message": message[:500], "version": version, "from": self.current,
               "at": self.clock(), "failed_versions": failed, "announced": False, **extra}
        if outcome in ("up_to_date", "waiting", "skipped", "off"):  # routine: keep the last real event's alert state
            doc = {**prev, "last_run": {"outcome": outcome, "message": message[:500], "at": self.clock()},
                   "failed_versions": failed}
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.result_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, indent=1))
        os.replace(tmp, self.result_path)
        (log.warning if outcome in ("rolled_back", "failed", "refused") else log.info)("update: %s", message)
        return {"outcome": outcome, "message": message, "version": version}

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with open(self.state_dir / "update.lock", "w") as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise UpdateError("another update is running") from None
            yield

    # ------------------------------------------------------------------ GitHub
    def _get(self, url: str, accept: str = "application/octet-stream", timeout: int = 60) -> bytes:
        from .netfetch import FetchError, fetch
        try:
            res = (self.fetch or fetch)(url, {"Accept": accept}, timeout)
        except FetchError as exc:
            raise UpdateError(f"download failed: {exc}", transient=True) from None
        if res.status != 200:
            raise UpdateError(f"download failed: HTTP {res.status} for {url[:120]}", transient=True)
        return res.body

    def latest_release(self) -> Release:
        repo = self.cfg.repo
        doc = json.loads(self._get(f"https://api.github.com/repos/{repo}/releases/latest", "application/vnd.github+json", 20))
        tag = str(doc.get("tag_name") or "")
        if not parse_version(tag) or not re.fullmatch(r"v?\d+(\.\d+){0,3}", tag):
            raise UpdateError(f"latest release has an unexpected version: {tag[:40]!r}")
        prefix = f"https://github.com/{repo}/releases/download/"
        assets = {}
        for a in doc.get("assets") or []:
            name, url = str(a.get("name") or ""), str(a.get("browser_download_url") or "")
            if re.fullmatch(r"[A-Za-z0-9._+-]{1,120}", name) and url.startswith(prefix):
                assets[name] = url
        try:
            published = float(calendar.timegm(time.strptime(str(doc.get("published_at")), "%Y-%m-%dT%H:%M:%SZ")))
        except (ValueError, OverflowError):
            published = self.clock()
        security = bool(SECURITY_MARK.search(f"{doc.get('name') or ''}\n{doc.get('body') or ''}"))
        return Release(tag, parse_version(tag), published, security, assets, str(doc.get("html_url") or "")[:300])

    # ------------------------------------------------------------------ the run
    def run_once(self, force: bool = False) -> Dict[str, Any]:
        """One timer run. ``force`` (``update --install``) skips the waiting period and the off switch, never the
        signature check."""
        cfg = self.cfg
        if not force and not cfg.enabled:
            return self._record("off", "update checks are off ([updates] enabled = false), so nothing is installed")
        if not force and not cfg.auto_install:
            return self._record("off", "automatic installs are off ([updates] auto_install = false)")
        method = self.method or install_method(self.prefix)
        if method != "installer":
            how = {"package": "your package manager", "container": "pulling the new image"}.get(method, "the installer")
            return self._record("skipped", f"this host was not installed with scripts/install.sh; update it with {how}")
        with self._lock():
            rel = self.latest_release()
            current = parse_version(self.current)
            if rel.version <= current:
                return self._record("up_to_date", f"running {self.current}, the latest release")
            version = ".".join(map(str, rel.version))
            if not force:
                if rel.version[:1] != current[:1] and not cfg.allow_major:
                    return self._record("waiting", f"{rel.tag} is a new major version; install it yourself "
                                                   "(sudo port-authority update --install), or allow it with allow_major = true")
                if cfg.channel == "security" and not rel.security:
                    return self._record("waiting", f"{rel.tag} is not a security release (channel = \"security\")")
                if version in (self.last().get("failed_versions") or []):
                    return self._record("waiting", f"{rel.tag} failed to install here before; not retrying "
                                                   "(sudo port-authority update --install to try again)")
                ready = rel.published + (0 if rel.security else cfg.delay)
                if self.clock() < ready:
                    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(ready))
                    return self._record("waiting", f"{rel.tag} was published recently; installing after {when}")
            try:
                return self._install(rel, version)
            except UpdateError as exc:
                return self._record("failed", f"{rel.tag} was not installed: {exc}", version, retry=exc.transient)

    def _install(self, rel: Release, version: str) -> Dict[str, Any]:
        keys = self.keys if self.keys is not None else load_release_keys()
        if not keys:
            raise UpdateError("no release signing key is pinned in this build")
        for need in ("SHA256SUMS", "SHA256SUMS.sig"):
            if need not in rel.assets:
                raise UpdateError(f"the release has no {need} (not signed, or still being published)", transient=True)
        sums_raw = self._get(rel.assets["SHA256SUMS"])
        if not verify_signed(sums_raw, self._get(rel.assets["SHA256SUMS.sig"]).decode("utf-8", "replace"), keys):
            return self._record("refused", f"{rel.tag}: the signature on SHA256SUMS is not from a pinned release key; "
                                "nothing was installed", version)
        sums = parse_sums(sums_raw.decode("utf-8", "replace"))
        tar_name = f"port-authority-{version}-full.tar.gz"
        if tar_name not in sums or tar_name not in rel.assets:
            raise UpdateError(f"the release has no {tar_name}", transient=True)
        blob = self._get(rel.assets[tar_name], timeout=300)
        if len(blob) > MAX_TARBALL or hashlib.sha256(blob).hexdigest() != sums[tar_name]:
            raise UpdateError(f"{tar_name} does not match its signed checksum")

        stage = self.state_dir / "updates" / version
        shutil.rmtree(stage, ignore_errors=True)
        src = safe_extract(blob, stage)
        if parse_version(source_version(src)) != rel.version:
            raise UpdateError(f"the tarball says version {source_version(src)}, the release says {rel.tag}")
        agent = self._fetch_agent(rel, sums)
        self._preflight(src, version)

        venv = self.prefix / "venv"
        backup = self.prefix / "venv.prev"
        shutil.rmtree(backup, ignore_errors=True)
        self._sh(["cp", "-a", str(venv), str(backup)], "copying the virtualenv aside")
        swapped: List[Tuple[Path, Optional[bytes]]] = []
        try:
            self._pip_install(venv, src)
            if agent is not None:
                swapped.append(self._swap_file(self.ebpf_agent, agent, 0o755))
            swapped += self._sync_units(src)
            why = self._restart_and_check(version)
        except UpdateError as exc:
            why = str(exc)
        if why is None:
            shutil.rmtree(stage, ignore_errors=True)
            return self._record("installed", f"updated from {self.current} to {version}", version, url=rel.url)
        self._rollback(venv, backup, swapped)
        return self._record("rolled_back", f"{rel.tag} was installed but {why}; the previous version "
                            f"{self.current} was put back", version, url=rel.url)

    # ------------------------------------------------------------------ steps
    def _sh(self, cmd: List[str], what: str, timeout: int = 600, env: Optional[Dict[str, str]] = None) -> str:
        try:
            r = self.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError(f"{what} failed: {exc}") from None
        if r.returncode != 0:
            tail = (r.stderr or r.stdout or "").strip().splitlines()[-3:]
            raise UpdateError(f"{what} failed: {' / '.join(tail)[:300]}")
        return r.stdout or ""

    def _python(self) -> str:
        return str(self.prefix / "venv" / "bin" / "python")

    def _preflight(self, src: Path, version: str) -> None:
        """The new code, run from the unpacked tree with the current interpreter, must load the live config."""
        boot = ("import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); sys.argv[0] = 'port-authority'; "
                "runpy.run_module('port_authority', run_name='__main__')")
        out = self._sh([self._python(), "-I", "-c", boot, str(src / "src"), "--version"], "starting the new version", 120)
        if version not in out:
            raise UpdateError(f"the new code reports {out.strip()[:80]!r}, expected {version}")
        self._sh([self._python(), "-I", "-c", boot, str(src / "src"), "check-config", str(self.config_path)],
                 "checking the configuration with the new version", 120)

    def _pip_install(self, venv: Path, src: Path) -> None:
        pip = [str(venv / "bin" / "python"), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
               "--upgrade", "--upgrade-strategy", "only-if-needed"]
        has_nfqueue = self.run([str(venv / "bin" / "python"), "-I", "-c", "import netfilterqueue"],
                               capture_output=True, text=True, timeout=60).returncode == 0
        target = f"{src}[nfqueue]" if has_nfqueue else str(src)
        try:  # the venv already has setuptools and wheel; build isolation would download them again
            self._sh(pip + ["--no-build-isolation", target], "installing the new version")
        except UpdateError:
            self._sh(pip + [target], "installing the new version")

    def _fetch_agent(self, rel: Release, sums: Dict[str, str]) -> Optional[bytes]:
        if not self.ebpf_agent.exists():
            return None
        arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
        name = f"pa-ebpf-linux-{arch}"
        if arch is None or name not in sums or name not in rel.assets:
            return None
        blob = self._get(rel.assets[name], timeout=300)
        if hashlib.sha256(blob).hexdigest() != sums[name]:
            raise UpdateError(f"{name} does not match its signed checksum")
        return blob

    @staticmethod
    def _swap_file(path: Path, content: bytes, mode: int) -> Tuple[Path, Optional[bytes]]:
        old = path.read_bytes() if path.exists() else None
        tmp = path.with_name(f".{path.name}.new")
        tmp.write_bytes(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        return path, old

    def _sync_units(self, src: Path) -> List[Tuple[Path, Optional[bytes]]]:
        """Bring the systemd units that install.sh placed here up to date with the release."""
        if not (self.systemd_dir / "port-authority.service").exists():
            return []
        pkg = src / "packaging" / "systemd"
        pairs = [(pkg / n, self.systemd_dir / n) for n in
                 ("port-authority.service", "port-authority-update.service", "port-authority-update.timer")]
        dropins = self.systemd_dir / "port-authority.service.d"
        if dropins.is_dir():
            pairs += [(pkg / "port-authority.service.d" / f.name, f) for f in dropins.iterdir() if f.suffix == ".conf"]
        changed = []
        for new, dst in pairs:
            if new.is_file() and (not dst.exists() or dst.read_bytes() != new.read_bytes()):
                changed.append(self._swap_file(dst, new.read_bytes(), 0o644))
        if changed:
            self._sh(["systemctl", "daemon-reload"], "reloading systemd", 60)
        return changed

    def _service_active(self) -> bool:
        if shutil.which("systemctl") and Path("/run/systemd/system").is_dir():
            return self.run(["systemctl", "is-active", "--quiet", "port-authority"], capture_output=True,
                            text=True, timeout=30).returncode == 0
        if shutil.which("rc-service"):
            return self.run(["rc-service", "port-authority", "status"], capture_output=True, text=True,
                            timeout=30).returncode == 0
        return False

    def _restart(self) -> None:
        if shutil.which("systemctl") and Path("/run/systemd/system").is_dir():
            self._sh(["systemctl", "restart", "port-authority"], "restarting the service", 120)
        else:
            self._sh(["rc-service", "port-authority", "restart"], "restarting the service", 120)

    def _restart_and_check(self, version: str) -> Optional[str]:
        self._was_running = self._service_active() if self.health is None else True
        if not self._was_running:  # stopped on purpose: just check the installed program runs
            out = self._sh([str(self.prefix / "venv" / "bin" / "port-authority"), "--version"], "running the new version", 60)
            return None if version in out else f"the installed program reports {out.strip()[:60]!r}"
        if self.health is None:
            self._restart()
        return (self.health or self._health)(version)

    def _health(self, version: str) -> Optional[str]:
        from .control.client import ControlClient, ControlError
        deadline = self.clock() + HEALTH_TIMEOUT
        why = "the service did not answer"
        while self.clock() < deadline:
            self.sleep(3)
            try:
                st = ControlClient(self.socket_path, timeout=10).call("status")
            except (ControlError, OSError, ValueError) as exc:
                why = f"the service did not answer ({str(exc)[:80]})"
                continue
            if st.get("version") != version:
                why = f"the service reports version {st.get('version')!r}"
                continue
            fw = st.get("firewall") or {}
            if fw.get("enabled") and not fw.get("applied"):
                why = "the firewall table was not loaded"
                continue
            return None
        return why + f" within {int(HEALTH_TIMEOUT)}s"

    def _rollback(self, venv: Path, backup: Path, swapped: List[Tuple[Path, Optional[bytes]]]) -> None:
        broken = self.prefix / "venv.failed"
        shutil.rmtree(broken, ignore_errors=True)
        with contextlib.suppress(OSError):
            os.replace(venv, broken)
        os.replace(backup, venv)
        shutil.rmtree(broken, ignore_errors=True)
        for path, old in reversed(swapped):
            with contextlib.suppress(OSError):
                if old is None:
                    path.unlink()
                else:
                    self._swap_file(path, old, 0o755 if path == self.ebpf_agent else 0o644)
        with contextlib.suppress(UpdateError):
            if any(p.parent == self.systemd_dir or p.parent.parent == self.systemd_dir for p, _ in swapped):
                self._sh(["systemctl", "daemon-reload"], "reloading systemd", 60)
        if self.health is None and getattr(self, "_was_running", False):
            with contextlib.suppress(UpdateError):
                self._restart()


def set_auto_install(config_path: Path, on: bool) -> Path:
    """The off switch: write conf.d/60-updates.toml (read after config.toml and the setup answers)."""
    from .config import ConfigError, load_config
    from .firstrun import _atomic_write
    target = Path(config_path).parent / "conf.d" / "60-updates.toml"
    before = target.read_text() if target.exists() else None
    _atomic_write(target, "# Written by `port-authority update --auto on|off`.\n"
                          f"[updates]\nauto_install = {'true' if on else 'false'}\n", Path(config_path))
    try:
        load_config(config_path)
    except ConfigError:
        if before is None:
            target.unlink()
        else:
            _atomic_write(target, before, Path(config_path))
        raise
    return target
