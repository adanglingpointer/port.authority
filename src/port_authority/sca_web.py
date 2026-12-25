"""Configuration checks for the web applications on a host: PHP, Node.js and Python sites.

A hacked site can only reach what the operating system lets its process reach, so these checks look at
the walls between sites and between a site and the host, not at the application code:

* PHP: one PHP-FPM user per site (not mod_php, not root, not one shared web-server account), the
  shell-execution functions disabled, ``allow_url_include`` off, ``open_basedir`` set.
* Web roots: no world-writable files or folders, and no site secrets (``wp-config.php``, ``.env``...)
  that another local user can read.
* Node.js and Python: app servers not running as root, and their systemd units sandboxed
  (``NoNewPrivileges``, ``ProtectSystem``, ``ProtectHome``, ``PrivateTmp``), Node apps under its
  permission model.

Like the rest of :mod:`port_authority.sca`, every check reads files under ``Host.root`` only, so tests run
against a fixture tree. Nothing here changes the host.
"""
from __future__ import annotations

import glob
import os
import re
import stat
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, Iterator, List, Optional, Tuple

if TYPE_CHECKING:  # pragma: no cover
    from .sca import Host, Result

# Where PHP-FPM pool files live: Debian/Ubuntu, RHEL/Fedora, Remi, Plesk, cPanel EasyApache, the official
# Docker images and source builds. A pool's php.ini sits next to the folder that holds the pool files.
POOL_GLOBS = (
    "/etc/php/*/fpm/pool.d/*.conf",
    "/etc/php-fpm.d/*.conf",
    "/etc/opt/remi/php*/php-fpm.d/*.conf",
    "/opt/plesk/php/*/etc/php-fpm.d/*.conf",
    "/opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf",
    "/usr/local/etc/php-fpm.d/*.conf",
)
# PHP inside Apache (mod_php): every site runs as Apache's own user.
MOD_PHP_GLOBS = ("/etc/apache2/mods-enabled/php*.load", "/etc/httpd/conf.modules.d/*php*.conf")
MOD_PHP_INI_GLOBS = ("/etc/php/*/apache2/php.ini",)
# Accounts that belong to the web server, not to one site. Two pools sharing one of these share everything.
GENERIC_WEB_USERS = {"www-data", "apache", "nginx", "nobody", "http", "wwwrun", "httpd", "lighttpd", "daemon"}
SHELL_FUNCTIONS = ("exec", "system", "shell_exec", "passthru", "proc_open", "popen", "pcntl_exec")
TRUE_WORDS = {"1", "on", "yes", "true"}

SECRET_NAMES = {"wp-config.php", "configuration.php", "settings.php", "env.php", "local.xml", ".env",
                "config.inc.php", "parameters.yml", "database.yml", "secrets.yml"}
SECRET_SKIP_SUFFIXES = (".example", ".sample", ".dist", ".template", ".tpl", ".bak.example")
WALK_LIMIT = 200_000  # entries per web-root walk, so a huge tree can't stall the daily assessment

NODE_NAMES = {"node", "nodejs", "bun", "deno"}
PY_SERVERS = {"gunicorn", "uvicorn", "uwsgi", "hypercorn", "daphne", "waitress-serve", "granian"}
PY_MARKERS = PY_SERVERS | {"manage.py", "flask", "django-admin", "streamlit", "uvicorn.workers"}
LAUNCHERS = {"npm", "npx", "yarn", "pnpm", "pm2", "pm2-runtime", "PM2"}


# ----------------------------------------------------------------------------- PHP-FPM
@dataclass
class Pool:
    name: str
    file: str            # path inside the host, e.g. /etc/php/8.1/fpm/pool.d/www.conf
    user: str = ""
    chdir: str = ""
    values: Dict[str, str] = field(default_factory=dict)  # php_value / php_admin_value / *_flag
    ini: Dict[str, str] = field(default_factory=dict)     # effective php.ini values for this pool

    def setting(self, key: str) -> Optional[str]:
        if key in self.values:
            return self.values[key]
        return self.ini.get(key)

    @property
    def label(self) -> str:
        ver = re.search(r"(\d+\.?\d+)", self.file)
        return f"{self.name}" + (f" (PHP {ver.group(1)})" if ver else "")


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v.strip()


def _parse_ini(text: str, into: Dict[str, str]) -> None:
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in ";#[":
            continue
        key, sep, val = line.partition("=")
        if not sep:
            continue
        val = val.split(";", 1)[0] if not val.strip().startswith(("\"", "'")) else val
        into[key.strip().lower()] = _unquote(val)


def _ini_files(h: Host, conf_dir: str) -> List[str]:
    """php.ini and its scan folder for the PHP that owns a pool folder's parent ``conf_dir``."""
    out: List[str] = []
    for base in (conf_dir, conf_dir + "/php"):
        if os.path.isfile(h.p(base + "/php.ini")):
            out.append(base + "/php.ini")
        for sub in ("conf.d", "php.d"):
            out += ["/" + os.path.relpath(f, h.root) for f in sorted(glob.glob(h.p(f"{base}/{sub}/*.ini")))]
    return out


def _effective_ini(h: Host, files: List[str]) -> Dict[str, str]:
    ini: Dict[str, str] = {}
    for f in files:
        text = h.read(f)
        if text is not None:
            _parse_ini(text, ini)
    return ini


def php_pools(h: Host) -> List[Pool]:
    pools: List[Pool] = []
    for pattern in POOL_GLOBS:
        for f in sorted(glob.glob(h.p(pattern))):
            rel = "/" + os.path.relpath(f, h.root)
            text = h.read(rel)
            if text is None:
                continue
            conf_dir = os.path.dirname(os.path.dirname(rel))
            base_ini = _ini_files(h, conf_dir)
            cur: Optional[Pool] = None
            for line in text.splitlines():
                line = line.strip()
                if not line or line[0] in ";#":
                    continue
                m = re.match(r"^\[([^\]]+)\]$", line)
                if m:
                    if m.group(1).lower() == "global":
                        cur = None
                        continue
                    cur = Pool(m.group(1), rel)
                    pools.append(cur)
                    continue
                if cur is None:
                    continue
                key, sep, val = line.partition("=")
                if not sep:
                    continue
                key = key.strip()
                val = _unquote(val.split(";", 1)[0])
                if key == "user":
                    cur.user = val
                    continue
                if key == "chdir":
                    cur.chdir = val
                    continue
                m = re.match(r"^php(?:_admin)?_(?:value|flag)\[([^\]]+)\]$", key)
                if m:
                    k = m.group(1).strip().lower()
                    # php_admin_value cannot be overridden later; the first admin value wins over plain ones
                    if key.startswith("php_admin") or k not in cur.values:
                        cur.values[k] = val
            for p in pools:
                if p.file == rel and not p.ini:
                    files = list(base_ini)
                    # Plesk keeps a per-domain php.ini beside the domain's system folder (pool name = domain)
                    if rel.startswith("/opt/plesk/"):
                        dom = f"/var/www/vhosts/system/{p.name}/etc/php.ini"
                        if os.path.isfile(h.p(dom)):
                            files.append(dom)
                    p.ini = _effective_ini(h, files)
    return pools


def _mod_php(h: Host) -> List[str]:
    found: List[str] = []
    for pattern in MOD_PHP_GLOBS:
        for f in sorted(glob.glob(h.p(pattern))):
            text = h.read("/" + os.path.relpath(f, h.root)) or ""
            if re.search(r"^\s*LoadModule\s+php\S*_module", text, re.M | re.I):
                found.append("/" + os.path.relpath(f, h.root))
    return found


def _php_targets(h: Host) -> List[Pool]:
    """Every place PHP settings apply to sites: FPM pools, plus Apache's php.ini when mod_php is on."""
    targets = php_pools(h)
    if _mod_php(h):
        for f in sorted(glob.glob(h.p(MOD_PHP_INI_GLOBS[0]))):
            rel = "/" + os.path.relpath(f, h.root)
            conf_dir = os.path.dirname(rel)
            targets.append(Pool("apache2 mod_php", rel, ini=_effective_ini(h, _ini_files(h, conf_dir))))
    return targets


def _fmt(items: List[str], n: int = 8) -> str:
    return "; ".join(items[:n]) + (f"; and {len(items) - n} more" if len(items) > n else "")


def check_php_users(h: Host) -> Result:
    mod = _mod_php(h)
    pools = php_pools(h)
    problems: List[str] = []
    if mod:
        problems.append("mod_php is loaded (" + ", ".join(mod) + "): every PHP site runs as Apache's user")
    if not pools and not mod:
        return "n/a", "no PHP-FPM pools or mod_php found"
    by_user: Dict[str, List[str]] = {}
    for p in pools:
        if p.user in ("root", "0"):
            problems.append(f"pool {p.label} runs as root")
        by_user.setdefault(p.user or "(unset)", []).append(p.label)
    shared_other: List[str] = []
    for user, names in sorted(by_user.items()):
        if len(names) < 2:
            continue
        if user in GENERIC_WEB_USERS or user == "(unset)":
            problems.append(f"{len(names)} pools share the web server account {user}: {', '.join(names[:6])}")
        else:
            shared_other.append(f"{user}: {', '.join(names[:4])}")
    if problems:
        return "fail", _fmt(problems)
    note = f"{len(pools)} PHP-FPM pools, {len(by_user)} users"
    if shared_other:
        # one owner with several domains (a Plesk subscription, a cPanel account) is normal
        note += "; pools sharing a user (fine if one owner runs them): " + _fmt(shared_other, 4)
    return "pass", note


def check_php_shell_functions(h: Host) -> Result:
    targets = _php_targets(h)
    if not targets:
        return "n/a", "no PHP-FPM pools or mod_php found"
    open_: List[str] = []
    for p in targets:
        disabled = {f.strip().lower() for f in (p.setting("disable_functions") or "").split(",") if f.strip()}
        missing = [f for f in SHELL_FUNCTIONS if f not in disabled]
        if missing:
            open_.append(f"{p.label}: {', '.join(missing)} allowed")
    if open_:
        return "fail", _fmt(open_)
    return "pass", f"shell-execution functions disabled in all {len(targets)} PHP configurations"


def check_php_url_include(h: Host) -> Result:
    targets = _php_targets(h)
    if not targets:
        return "n/a", "no PHP-FPM pools or mod_php found"
    on = [p.label for p in targets if (p.setting("allow_url_include") or "off").lower() in TRUE_WORDS]
    if on:
        return "fail", "allow_url_include is on for: " + _fmt(on)
    return "pass", f"allow_url_include off in all {len(targets)} PHP configurations"


def check_php_open_basedir(h: Host) -> Result:
    targets = _php_targets(h)
    if not targets:
        return "n/a", "no PHP-FPM pools or mod_php found"
    unset = [p.label for p in targets if not (p.setting("open_basedir") or "").strip()]
    if unset:
        return "fail", "open_basedir not set for: " + _fmt(unset)
    return "pass", f"open_basedir set in all {len(targets)} PHP configurations"


# ----------------------------------------------------------------------------- web roots
def _web_roots(h: Host) -> List[str]:
    cfg = h.daemon_cfg
    roots = list(getattr(getattr(cfg, "malware", None), "web_roots", None) or
                 ["/var/www", "/srv/www", "/usr/share/nginx/html"])
    out: List[str] = []
    for r in roots:
        r = "/" + r.strip("/")
        if os.path.isdir(h.p(r)) and not any(r == o or r.startswith(o + "/") for o in out):
            out.append(r)
    return out


def _walk(h: Host, root: str) -> Iterator[Tuple[str, os.stat_result]]:
    """(path inside the host, lstat) for every entry under ``root``; never follows symlinks."""
    n = 0
    stack = [h.p(root)]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            n += 1
            if n > WALK_LIMIT:
                return
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            yield "/" + os.path.relpath(e.path, h.root), st
            if stat.S_ISDIR(st.st_mode):
                stack.append(e.path)


def check_world_writable_webroots(h: Host) -> Result:
    roots = _web_roots(h)
    if not roots:
        return "n/a", "no web roots found"
    bad: List[str] = []
    for r in roots:
        for path, st in _walk(h, r):
            if stat.S_ISLNK(st.st_mode):
                continue
            if st.st_mode & stat.S_IWOTH:
                bad.append(path + ("/" if stat.S_ISDIR(st.st_mode) else ""))
    if bad:
        return "fail", f"{len(bad)} world-writable: " + _fmt(bad)
    return "pass", "no world-writable files or folders in " + ", ".join(roots)


def _is_secret(name: str, path: str) -> bool:
    low = name.lower()
    if low.endswith(SECRET_SKIP_SUFFIXES):
        return False
    if low == ".env" or low.startswith(".env."):
        return True
    if low == "settings.php":
        return "/sites/" in path  # Drupal
    if low in ("env.php", "local.xml"):
        return "/app/etc/" in path  # Magento
    return low in SECRET_NAMES


def _others_can_read(h: Host, path: str, st: os.stat_result) -> bool:
    """True when a user who is neither owner nor group can open the file: o+r on it and o+x on every
    folder above it (ACLs are not read)."""
    if not st.st_mode & stat.S_IROTH:
        return False
    d = os.path.dirname(path)
    while True:
        try:
            dst = os.stat(h.p(d))
        except OSError:
            return False
        if not dst.st_mode & stat.S_IXOTH:
            return False
        if d in ("/", ""):
            return True
        d = os.path.dirname(d)


def check_readable_secrets(h: Host) -> Result:
    roots = _web_roots(h)
    if not roots:
        return "n/a", "no web roots found"
    seen = 0
    bad: List[str] = []
    for r in roots:
        for path, st in _walk(h, r):
            if not stat.S_ISREG(st.st_mode) or not _is_secret(os.path.basename(path), path):
                continue
            if "/node_modules/" in path or "/vendor/" in path:
                continue
            seen += 1
            if _others_can_read(h, path, st):
                bad.append(path)
    if not seen:
        return "n/a", "no site configuration files with secrets found in " + ", ".join(roots)
    if bad:
        return "fail", f"{len(bad)} of {seen} readable by every local user: " + _fmt(bad)
    return "pass", f"{seen} site configuration files with secrets, none readable by other users"


# ----------------------------------------------------------------------------- Node.js / Python processes
@dataclass
class Proc:
    pid: int
    ppid: int
    euid: int
    argv: List[str]


def _procs(h: Host) -> Optional[List[Proc]]:
    base = h.p("/proc")
    if not os.path.isdir(base):
        return None
    out: List[Proc] = []
    for d in os.listdir(base):
        if not d.isdigit():
            continue
        status = h.read(f"/proc/{d}/status")
        raw = None
        try:
            with open(os.path.join(base, d, "cmdline"), "rb") as fh:
                raw = fh.read()
        except OSError:
            pass
        if status is None or not raw:
            continue  # kernel threads have no command line
        uid = re.search(r"^Uid:\s+\d+\s+(\d+)", status, re.M)
        ppid = re.search(r"^PPid:\s+(\d+)", status, re.M)
        argv = [a for a in raw.decode("utf-8", "replace").split("\0") if a]
        if not argv:
            continue
        if len(argv) == 1 and " " in argv[0]:
            argv = argv[0].split()  # processes that rewrite their title (PM2, uwsgi)
        out.append(Proc(int(d), int(ppid.group(1)) if ppid else 0, int(uid.group(1)) if uid else -1, argv))
    return out


def _app_kind(argv: List[str]) -> str:
    exe = os.path.basename(argv[0])
    if exe in NODE_NAMES or exe in LAUNCHERS:
        return "node"
    if exe in PY_SERVERS:
        return "python"
    if re.match(r"^python[0-9.]*$", exe):
        for a in argv[1:6]:
            b = os.path.basename(a)
            if b in PY_MARKERS or b.split(":", 1)[0] in PY_MARKERS:
                return "python"
    if exe.startswith(("uwsgi", "gunicorn")):  # "uWSGI master", "gunicorn: master [app]"
        return "python"
    return ""


def check_app_servers_root(h: Host) -> Result:
    procs = _procs(h)
    if procs is None:
        return "n/a", "/proc not available"
    apps = [(p, k) for p in procs for k in [_app_kind(p.argv)] if k]
    if not apps:
        return "n/a", "no Node.js or Python web app processes running"
    children: Dict[int, List[Proc]] = {}
    for p in procs:
        children.setdefault(p.ppid, []).append(p)
    bad: List[str] = []
    for p, kind in apps:
        if p.euid != 0:
            continue
        # a root master whose workers dropped to another user (gunicorn --user, uwsgi uid=) is fine
        kids = [c for c in children.get(p.pid, []) if _app_kind(c.argv) == kind or not _app_kind(c.argv)]
        if kids and all(c.euid != 0 for c in kids):
            continue
        if p.ppid in {q.pid for q, _ in apps if q.euid == 0}:
            continue  # reported through its root parent
        bad.append(f"pid {p.pid} {' '.join(p.argv)[:80]}")
    if bad:
        return "fail", f"{len(bad)} running as root: " + _fmt(bad, 6)
    return "pass", f"{len(apps)} Node.js/Python app processes, none serving as root"


# ----------------------------------------------------------------------------- systemd units
@dataclass
class Unit:
    name: str
    settings: Dict[str, str] = field(default_factory=dict)  # last value wins, like systemd
    exec_start: List[str] = field(default_factory=list)
    env: List[str] = field(default_factory=list)


def _units(h: Host) -> List[Unit]:
    units: List[Unit] = []
    for f in sorted(glob.glob(h.p("/etc/systemd/system/*.service"))):
        if os.path.islink(f) and os.path.realpath(f) == "/dev/null":
            continue  # masked
        name = os.path.basename(f)
        u = Unit(name)
        files = [f] + sorted(glob.glob(h.p(f"/etc/systemd/system/{name}.d/*.conf")))
        for path in files:
            text = h.read("/" + os.path.relpath(path, h.root))
            if text is None:
                continue
            section = ""
            for line in text.splitlines():
                line = line.strip()
                if not line or line[0] in "#;":
                    continue
                if line.startswith("["):
                    section = line
                    continue
                if section != "[Service]":
                    continue
                key, sep, val = line.partition("=")
                if not sep:
                    continue
                key, val = key.strip(), val.strip()
                if key == "ExecStart":
                    if val:
                        u.exec_start.append(val)
                    else:
                        u.exec_start = []  # "ExecStart=" in a drop-in resets the list
                elif key == "Environment":
                    u.env.append(val)
                else:
                    u.settings[key] = val
        units.append(u)
    return units


def _unit_kind(u: Unit) -> str:
    for cmd in u.exec_start:
        argv = cmd.lstrip("-@+!:").split()
        if not argv:
            continue
        if os.path.basename(argv[0]) == "env":
            argv = [a for a in argv[1:] if "=" not in a and not a.startswith("-")] or argv
        kind = _app_kind(argv)
        if kind:
            return kind
    return ""


def _app_units(h: Host) -> List[Tuple[Unit, str]]:
    return [(u, k) for u in _units(h) for k in [_unit_kind(u)] if k]


def check_app_units_sandboxed(h: Host) -> Result:
    units = _app_units(h)
    if not units:
        return "n/a", "no systemd services for Node.js or Python apps in /etc/systemd/system"
    bad: List[str] = []
    for u, _kind in units:
        s = u.settings
        missing: List[str] = []
        dyn = s.get("DynamicUser", "").lower() in TRUE_WORDS
        if not dyn and s.get("User", "root") in ("", "root", "0"):
            missing.append("User= (runs as root)")
        if s.get("NoNewPrivileges", "").lower() not in TRUE_WORDS and not dyn:
            missing.append("NoNewPrivileges=yes")
        if s.get("ProtectSystem", "").lower() not in ("strict", "full") and not dyn:
            missing.append("ProtectSystem=strict")
        if s.get("ProtectHome", "").lower() not in TRUE_WORDS | {"read-only", "tmpfs"} and not dyn:
            missing.append("ProtectHome=yes")
        if s.get("PrivateTmp", "").lower() not in TRUE_WORDS and not dyn:
            missing.append("PrivateTmp=yes")
        if missing:
            bad.append(f"{u.name}: " + ", ".join(missing))
    if bad:
        return "fail", _fmt(bad, 6)
    return "pass", f"{len(units)} app services, all sandboxed"


def check_node_permission_model(h: Host) -> Result:
    units = [u for u, k in _app_units(h) if k == "node"]
    if not units:
        return "n/a", "no systemd services for Node.js apps in /etc/systemd/system"
    flag = re.compile(r"--(?:experimental-)?permission\b")
    without = [u.name for u in units if not any(flag.search(c) for c in u.exec_start + u.env)]
    if without:
        return "fail", "no --permission for: " + _fmt(without)
    return "pass", f"{len(units)} Node.js services run with --permission"


# ----------------------------------------------------------------------------- registration
def checks() -> list:
    from .sca import Check
    return [
        Check("PA-SCA-060", "PHP: each site runs as its own user", "high", "-",
              "Give every site its own PHP-FPM pool with its own user (control panels such as Plesk and cPanel do "
              "this per subscription/account); never run a pool as root; replace mod_php with PHP-FPM",
              check_php_users, ["access", "hardening"]),
        Check("PA-SCA-061", "PHP: shell-execution functions disabled", "medium", "-",
              "Add exec, system, shell_exec, passthru, proc_open, popen and pcntl_exec to disable_functions in "
              "php.ini, or php_admin_value[disable_functions] per pool. Some apps (Composer, queue workers) "
              "need proc_open: allow it only in that site's pool",
              check_php_shell_functions, ["hardening"]),
        Check("PA-SCA-062", "PHP: allow_url_include off", "high", "-",
              "Set allow_url_include = Off (remote code inclusion)", check_php_url_include, ["hardening"]),
        Check("PA-SCA-063", "PHP: open_basedir set for each site", "low", "-",
              "Set php_admin_value[open_basedir] to the site's own folder and its temp folder. It slows an "
              "attacker down but is not a sandbox: rely on separate users for the real wall",
              check_php_open_basedir, ["hardening"]),
        Check("PA-SCA-064", "Web roots: nothing world-writable", "medium", "-",
              "chmod o-w on the listed paths; give the site's own user write access to its upload and cache "
              "folders instead", check_world_writable_webroots, ["access", "integrity"]),
        Check("PA-SCA-065", "Web roots: site secrets not readable by other users", "high", "-",
              "chmod o-r (e.g. 640 or 600) on the listed files, or chmod o-x on the site's home folder so other "
              "local users cannot reach it", check_readable_secrets, ["access"]),
        Check("PA-SCA-066", "Node.js and Python apps don't run as root", "high", "-",
              "Run each app under its own unprivileged user (systemd User=, gunicorn --user, uwsgi uid=, PM2 "
              "under a normal account)", check_app_servers_root, ["access", "hardening"]),
        Check("PA-SCA-067", "Node.js and Python app services are sandboxed", "medium", "-",
              "Add a drop-in (systemctl edit <unit>) with User=<app user>, NoNewPrivileges=yes, "
              "ProtectSystem=strict, ReadWritePaths=<the app's data folders>, ProtectHome=yes, PrivateTmp=yes",
              check_app_units_sandboxed, ["hardening"]),
        Check("PA-SCA-068", "Node.js app services use the permission model", "low", "-",
              "Start node with --permission and --allow-fs-read/--allow-fs-write limited to the app's folders "
              "(Node 22.13+/23.5+). It stops casual file access and child processes, but Node does not call "
              "it a sandbox against malicious code", check_node_permission_model, ["hardening"]),
    ]


__all__ = ["checks", "php_pools", "Pool"]
