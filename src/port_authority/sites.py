"""Which folders belong to which site, so the eBPF agent can keep each site's processes inside its own.

A hacked PHP, Node.js or Python site runs as its site's user. With one user per site (what PA-SCA-060 checks),
that user reaching into another site's folders is almost never legitimate: it is how one compromised site
reads its neighbours' ``wp-config.php`` and ``.env`` files, or plants code in them. This module builds the table
the agent judges against:

* **site users**: a real uid per site. Root and the web server's own accounts (``www-data``, ``apache``...)
  never belong to a site: they serve every site, and nothing could tell their sites apart.
* **site folders**: path prefixes owned by one site. The kernel looks up the longest matching prefix, so a
  shared folder inside a site (``[ebpf] site_shared``) can be carved out of it.

Sites are found without configuration where the layout says who owns what: Plesk (``/var/www/vhosts/<domain>``),
cPanel, DirectAdmin, HestiaCP, Virtualmin, CloudPanel and CyberPanel home folders, PHP-FPM pools (``user`` with
``chdir`` and ``open_basedir`` folders owned by that user), folders under the web roots owned by an ordinary user,
and systemd services for Node.js/Python apps (``User=`` with ``WorkingDirectory=``). ``[ebpf] sites`` adds more
as ``"user:/path/"``.

Everything is read under ``Host.root`` (``/`` in production, a fixture tree in tests).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .sca import Host
from .sca_web import GENERIC_WEB_USERS, _app_units, _web_roots, php_pools

PLESK_SKIP = {"system", "default", "chroot", "fs", "fs-passwd", ".skel"}
# folders inside a home directory that mark it as a hosting account
HOME_MARKERS = ("public_html", "web", "domains", "htdocs", "www")
TOO_BROAD = {"/", "/home/", "/var/", "/var/www/", "/var/www/vhosts/", "/srv/", "/srv/www/", "/opt/", "/usr/",
             "/tmp/", "/var/tmp/", "/etc/", "/root/", "/run/", "/dev/", "/proc/", "/sys/", "/usr/share/nginx/html/"}  # noqa: S108 - refused as site folders, not used
MAX_ROOT_LEN = 128  # SITE_KEY_LEN in agent/bpf/pa.bpf.c
MAX_SITES = 8192


@dataclass
class Site:
    name: str
    uid: int
    user: str
    roots: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)


@dataclass
class SiteTable:
    sites: List[Site] = field(default_factory=list)
    shared: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)  # folders left out, and why

    def ids(self) -> Dict[str, int]:
        return {s.name: i + 1 for i, s in enumerate(self.sites)}

    def name_of(self, site_id: int) -> str:
        if 1 <= site_id <= len(self.sites):
            return self.sites[site_id - 1].name
        return "shared" if site_id == 0 else f"site {site_id}"

    def agent_command(self, mode: int, allow: Sequence[str] = ()) -> dict:
        """The ``sites`` command for pa-ebpf."""
        ids = self.ids()
        by_user = {s.user: ids[s.name] for s in self.sites}
        roots = [{"path": r, "site": ids[s.name]} for s in self.sites for r in s.roots]
        roots += [{"path": r, "site": 0} for r in self.shared]
        pairs: List[List[int]] = []
        for rule in allow:
            a, _, b = rule.partition(">")
            ia, ib = ids.get(a.strip()) or by_user.get(a.strip()), ids.get(b.strip()) or by_user.get(b.strip())
            if ia and ib:
                pairs.append([ia, ib])
        return {"op": "sites", "site_uids": {str(s.uid): ids[s.name] for s in self.sites}, "roots": roots,
                "pairs": pairs, "mode": mode if self.sites else 0}

    def summary(self) -> List[dict]:
        return [{"name": s.name, "user": s.user, "uid": s.uid, "folders": s.roots, "found_by": s.sources}
                for s in self.sites]


def _users(h: Host) -> Tuple[Dict[str, int], Dict[int, str]]:
    by_name: Dict[str, int] = {}
    by_uid: Dict[int, str] = {}
    for line in (h.read("/etc/passwd") or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            by_name.setdefault(parts[0], int(parts[2]))
            by_uid.setdefault(int(parts[2]), parts[0])
    return by_name, by_uid


def _owner(h: Host, path: str) -> Optional[int]:
    try:
        return os.stat(h.p(path)).st_uid
    except OSError:
        return None


def _isdir(h: Host, path: str) -> bool:
    return os.path.isdir(h.p(path))


def _listdir(h: Host, path: str) -> List[str]:
    try:
        return sorted(os.listdir(h.p(path)))
    except OSError:
        return []


def _norm(h: Host, path: str) -> Optional[str]:
    """Absolute folder path with symlinks resolved inside the host, ending in '/'."""
    if not path.startswith("/"):
        return None
    real = os.path.realpath(h.p(path))
    root = os.path.realpath(h.root)
    if real != root and not real.startswith(root.rstrip("/") + "/"):
        return None
    rel = os.path.relpath(real, root)
    rel = "/" if rel == "." else "/" + rel
    return rel.rstrip("/") + "/"


class _Builder:
    def __init__(self, h: Host, users: Dict[str, int], names: Dict[int, str]):
        self.h = h
        self.users = users
        self.names = names
        self.claims: Dict[str, Dict[int, str]] = {}  # root -> uid -> source
        self.labels: Dict[int, str] = {}
        self.skipped: List[str] = []

    def add(self, uid: Optional[int], path: str, source: str, label: str = "") -> None:
        if uid is None or uid == 0:
            return
        user = self.names.get(uid, str(uid))
        if user in GENERIC_WEB_USERS:
            return
        root = _norm(self.h, path)
        if root is None or not _isdir(self.h, root):
            return
        if root in TOO_BROAD or root.count("/") < 3:
            self.skipped.append(f"{root}: too broad to be one site's folder ({source})")
            return
        if len(root) > MAX_ROOT_LEN - 1:
            self.skipped.append(f"{root}: longer than {MAX_ROOT_LEN - 1} characters ({source})")
            return
        self.claims.setdefault(root, {}).setdefault(uid, source)
        if label:
            self.labels.setdefault(uid, label)

    def table(self, shared: Sequence[str]) -> SiteTable:
        by_uid: Dict[int, Site] = {}
        for root in sorted(self.claims):
            owners = self.claims[root]
            if len(owners) > 1:
                who = ", ".join(self.names.get(u, str(u)) for u in sorted(owners))
                self.skipped.append(f"{root}: claimed by several users ({who}); not judged")
                continue
            uid, source = next(iter(owners.items()))
            user = self.names.get(uid, str(uid))
            site = by_uid.setdefault(uid, Site(self.labels.get(uid, user), uid, user))
            site.roots.append(root)
            if source not in site.sources:
                site.sources.append(source)
        sites = sorted(by_uid.values(), key=lambda s: (s.name, s.uid))
        seen: Dict[str, int] = {}
        for s in sites:  # names must be unique: they are how alerts and site_allow refer to a site
            if s.name in seen:
                s.name = f"{s.name} ({s.user})"
            seen[s.name] = s.uid
        if len(sites) > MAX_SITES:
            self.skipped.append(f"{len(sites) - MAX_SITES} sites beyond the first {MAX_SITES} not judged")
            sites = sites[:MAX_SITES]
        shared_roots = []
        for p in shared:
            r = _norm(self.h, p)
            if r:
                shared_roots.append(r)
        return SiteTable(sites, shared_roots, self.skipped)


def discover(h: Host, extra: Sequence[str] = (), shared: Sequence[str] = ()) -> SiteTable:
    users, names = _users(h)
    b = _Builder(h, users, names)

    # Plesk: one folder per subscription's main domain, owned (httpdocs at least) by the subscription user
    vhosts = "/var/www/vhosts"
    for d in _listdir(h, vhosts):
        if d in PLESK_SKIP or d.startswith(".") or not _isdir(h, f"{vhosts}/{d}"):
            continue
        uid = _owner(h, f"{vhosts}/{d}/httpdocs") if _isdir(h, f"{vhosts}/{d}/httpdocs") else _owner(h, f"{vhosts}/{d}")
        b.add(uid, f"{vhosts}/{d}", "plesk", d)
        if _isdir(h, f"{vhosts}/system/{d}"):
            b.add(uid, f"{vhosts}/system/{d}", "plesk", d)

    # hosting accounts in home folders: cPanel/Virtualmin (public_html), HestiaCP (web), DirectAdmin (domains),
    # CloudPanel (htdocs)
    for d in _listdir(h, "/home"):
        home = f"/home/{d}"
        if not _isdir(h, home) or not any(_isdir(h, f"{home}/{m}") for m in HOME_MARKERS):
            continue
        uid = _owner(h, home)
        if uid is not None and names.get(uid) == d:
            b.add(uid, home, "hosting account")

    # PHP-FPM pools: chdir and open_basedir folders that the pool's own user owns
    for pool in php_pools(h):
        uid = users.get(pool.user)
        if uid is None and pool.user.isdigit():
            uid = int(pool.user)
        if uid is None:
            continue
        paths = [pool.chdir] if pool.chdir else []
        paths += [p for p in (pool.setting("open_basedir") or "").split(":") if p]
        for p in paths:
            if "{" not in p and p.startswith("/") and _owner(h, p) == uid:
                b.add(uid, p, "php-fpm pool", pool.name)

    # web roots: a folder directly inside one, owned by an ordinary user, is that user's site
    for root in _web_roots(h):
        for d in _listdir(h, root):
            p = f"{root.rstrip('/')}/{d}"
            if not _isdir(h, p) or os.path.islink(h.p(p)):
                continue
            b.add(_owner(h, p), p, "web root", d)

    # Node.js / Python apps under systemd
    for unit, _kind in _app_units(h):
        user = unit.settings.get("User", "")
        wd = unit.settings.get("WorkingDirectory", "").lstrip("-")
        uid = users.get(user)
        if uid is not None and wd and _owner(h, wd) == uid:
            b.add(uid, wd, "systemd service", unit.name.removesuffix(".service"))

    # configured: "user:/path/"
    for item in extra:
        user, _, path = item.partition(":")
        uid = users.get(user.strip())
        if uid is None and user.strip().isdigit():
            uid = int(user.strip())
        if uid is None:
            b.skipped.append(f"{item}: no such user")
            continue
        b.add(uid, path.strip(), "configured")
    return b.table(shared)
