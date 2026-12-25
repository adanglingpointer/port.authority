"""First-run setup: find what runs on this host, then ask only what cannot be found.

Used by ``port-authority setup`` (terminal) and by the dashboard's Setup card (``setup.*`` commands). Both build
the same *answers* dict and hand it to :func:`build_plan`, so the two cannot drift apart.

Nothing here assumes one hosting stack. Every web server, control panel, database and mail server in
:data:`STACKS` is looked for the same way (its configuration or install directory), and any combination, or
none, is fine. What is found decides which access logs are offered; alert delivery is asked for.

The answers are written to ``conf.d/50-setup.toml`` next to ``config.toml`` (the commented main file is never
rewritten) and the passwords, webhook URLs and bot tokens to ``secrets.toml``.
"""
from __future__ import annotations

import glob
import json
import os
import re
import socket
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .config import (DEFAULT_CONFIG_PATH, DEFAULT_SECRETS_PATH, AlertChannelConfig, ConfigError, WeblogConfig,
                     load_config)

SETUP_FILE = "50-setup.toml"

# name, kind, any of these paths means it is installed, access logs (globs, combined format), a note for the user.
# Access logs: only ones in the combined format that the web-log sensor reads. Where a front proxy and the server
# behind it both log every request (Plesk's nginx + Apache), only the front one is listed, so a request is not
# counted twice.
STACKS: List[Dict[str, Any]] = [
    {"name": "nginx", "kind": "web server", "detect": ["/etc/nginx/nginx.conf"],
     "logs": ["/var/log/nginx/*access*.log"]},
    {"name": "Apache", "kind": "web server", "detect": ["/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"],
     "logs": ["/var/log/apache2/*access*.log", "/var/log/httpd/*access_log"]},
    {"name": "LiteSpeed / OpenLiteSpeed", "kind": "web server", "detect": ["/usr/local/lsws/bin/lswsctrl"],
     "logs": ["/usr/local/lsws/logs/access.log", "/usr/local/lsws/logs/*.access.log"]},
    {"name": "Caddy", "kind": "web server", "detect": ["/etc/caddy/Caddyfile"], "logs": [],
     "note": "Caddy logs JSON; add it with format = \"json\" (docs/proxy.md), or use the proxy hook"},
    {"name": "Plesk", "kind": "control panel", "detect": ["/usr/local/psa/version", "/opt/psa/version"],
     "logs": ["/var/www/vhosts/system/*/logs/proxy_access_ssl_log", "/var/www/vhosts/system/*/logs/proxy_access_log"],
     "fallback_logs": ["/var/www/vhosts/system/*/logs/access_ssl_log", "/var/www/vhosts/system/*/logs/access_log"]},
    {"name": "cPanel / WHM", "kind": "control panel", "detect": ["/usr/local/cpanel/version"],
     "logs": ["/var/log/apache2/domlogs/*-ssl_log", "/usr/local/apache/domlogs/*-ssl_log"]},
    {"name": "CloudPanel", "kind": "control panel", "detect": ["/home/clp", "/etc/nginx/sites-enabled/clp*"],
     "logs": ["/home/*/logs/nginx/access.log"]},
    {"name": "ISPConfig", "kind": "control panel", "detect": ["/usr/local/ispconfig"],
     "logs": ["/var/log/ispconfig/httpd/*/access.log"]},
    {"name": "DirectAdmin", "kind": "control panel", "detect": ["/usr/local/directadmin/directadmin"],
     "logs": ["/var/log/httpd/domains/*.log"]},
    {"name": "HestiaCP / VestaCP", "kind": "control panel", "detect": ["/usr/local/hestia", "/usr/local/vesta"],
     "logs": ["/var/log/nginx/domains/*.log"]},
    {"name": "CyberPanel", "kind": "control panel", "detect": ["/usr/local/CyberCP"],
     "logs": ["/home/*/logs/*.access_log"]},
    {"name": "Webmin / Virtualmin", "kind": "control panel", "detect": ["/etc/webmin/miniserv.conf"],
     "logs": ["/var/log/virtualmin/*_access_log"]},
    {"name": "MariaDB / MySQL", "kind": "database", "detect": ["/etc/mysql", "/etc/my.cnf", "/etc/my.cnf.d"]},
    {"name": "PostgreSQL", "kind": "database", "detect": ["/etc/postgresql", "/var/lib/pgsql"]},
    {"name": "MongoDB", "kind": "database", "detect": ["/etc/mongod.conf"]},
    {"name": "Redis", "kind": "database", "detect": ["/etc/redis/redis.conf", "/etc/redis.conf"]},
    {"name": "Postfix", "kind": "mail server", "detect": ["/etc/postfix/main.cf"]},
    {"name": "Exim", "kind": "mail server", "detect": ["/etc/exim4", "/etc/exim/exim.conf", "/etc/exim.conf"]},
    {"name": "Sendmail", "kind": "mail server", "detect": ["/etc/mail/sendmail.cf"]},
    {"name": "Dovecot", "kind": "mail server", "detect": ["/etc/dovecot/dovecot.conf"]},
    {"name": "Plex Media Server", "kind": "media server",
     "detect": ["/usr/lib/plexmediaserver", "/var/lib/plexmediaserver"],
     "note": "no access log to read; port 32400 is covered by the packet sensor"},
    {"name": "Docker", "kind": "containers", "detect": ["/var/run/docker.sock", "/run/docker.sock"]},
]

# Address domain -> (SMTP host, port). Only providers that take a normal SMTP login (often an app password).
SMTP_PROVIDERS: Dict[str, Tuple[str, int]] = {
    "gmail.com": ("smtp.gmail.com", 587), "googlemail.com": ("smtp.gmail.com", 587),
    "outlook.com": ("smtp-mail.outlook.com", 587), "hotmail.com": ("smtp-mail.outlook.com", 587),
    "live.com": ("smtp-mail.outlook.com", 587), "yahoo.com": ("smtp.mail.yahoo.com", 587),
    "icloud.com": ("smtp.mail.me.com", 587), "me.com": ("smtp.mail.me.com", 587),
    "fastmail.com": ("smtp.fastmail.com", 587), "zoho.com": ("smtp.zoho.com", 587),
    "gmx.com": ("mail.gmx.com", 587), "gmx.net": ("mail.gmx.net", 587),
}

CHANNEL_SECRET = {"slack": "setup_slack", "discord": "setup_discord", "webhook": "setup_webhook",
                  "telegram": "setup_telegram", "ntfy": "setup_ntfy", "email": "setup_smtp"}
_EMAIL = re.compile(r"^[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+$")


def _hit(root: str, patterns: List[str]) -> List[str]:
    found: List[str] = []
    for pat in patterns:
        for f in sorted(glob.glob(os.path.join(root, pat.lstrip("/")))):
            if f not in found:
                found.append(f)
    return found


def _strip_root(root: str, path: str) -> str:
    if root in ("", "/"):
        return path
    return "/" + os.path.relpath(path, root)


def probe_local_mta(host: str = "127.0.0.1", port: int = 25, timeout: float = 1.5) -> Optional[str]:
    """The banner of a mail server on this host, or None. Only reads the greeting and says QUIT."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = s.recv(512).decode("latin-1", "replace").strip()
            try:
                s.sendall(b"QUIT\r\n")
            except OSError:
                pass
    except OSError:
        return None
    return banner.splitlines()[0][:120] if banner.startswith("220") else None


def desktop_session(root: str = "/") -> bool:
    """Someone is logged in to a graphical desktop on this machine (X11 or Wayland)."""
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return True
    if glob.glob(os.path.join(root, "tmp/.X11-unix/X*")):
        return True
    return bool(glob.glob(os.path.join(root, "run/user/*/wayland-*")))


def detect(root: str = "/", configured_logs: Optional[List[str]] = None, probe_mail: bool = True) -> Dict[str, Any]:
    """What runs here. ``root`` lets tests (and a container with the host mounted) look at another tree."""
    from .scenarios import detect_packs
    configured = set(configured_logs or [])
    stack: List[Dict[str, Any]] = []
    logs: List[Dict[str, Any]] = []
    for item in STACKS:
        evidence = _hit(root, item["detect"])
        if not evidence:
            continue
        entry = {"name": item["name"], "kind": item["kind"], "evidence": _strip_root(root, evidence[0])}
        if item.get("note"):
            entry["note"] = item["note"]
        stack.append(entry)
        patterns = [p for p in item.get("logs", []) if _hit(root, [p])]
        if not patterns:
            patterns = [p for p in item.get("fallback_logs", []) if _hit(root, [p])]
        for pat in patterns:
            if pat in configured or any(x["path"] == pat for x in logs):
                continue
            logs.append({"path": pat, "app": item["name"], "files": len(_hit(root, [pat]))})
    mta = probe_local_mta() if probe_mail else None
    return {
        "stack": stack,
        "web_logs": logs,
        "packs": detect_packs(root),
        "local_mail": {"banner": mta} if mta else None,
        "sendmail": next((_strip_root(root, p) for p in _hit(root, ["/usr/sbin/sendmail"])), None),
        "desktop": desktop_session(root),
        "hostname": socket.gethostname(),
    }


def smtp_for(address: str) -> Optional[Tuple[str, int]]:
    domain = address.rsplit("@", 1)[-1].lower() if "@" in address else ""
    return SMTP_PROVIDERS.get(domain)


# ------------------------------------------------------------------------------------------------ plan
class SetupError(ValueError):
    pass


def _url(value: Any, what: str) -> str:
    v = str(value or "").strip()
    if not v.startswith("https://") and not (v.startswith("http://") and what == "webhook"):
        raise SetupError(f"{what}: the URL must start with https://")
    return v


def build_plan(answers: Dict[str, Any], hostname: Optional[str] = None) -> Dict[str, Any]:
    """Turn the wizard's answers into config settings and secrets. Raises SetupError with a readable message.

    answers::

        {"email": "me@example.com", "email_via": "local" | "smtp" | "none",
         "smtp": {"host": ..., "port": 587, "user": ..., "password": ..., "starttls": true}, "mail_from": ...,
         "channels": [{"type": "slack"|"discord"|"webhook", "url": ...},
                      {"type": "ntfy", "topic": ..., "url": "https://ntfy.sh", "token": ...},
                      {"type": "telegram", "token": ..., "chat_id": ...}],
         "web_logs": ["/var/log/nginx/*access*.log", ...], "dashboard": false,
         "protection": "monitor-then-on" | "on" | "monitor" | "off"}
    """
    host = hostname or socket.gethostname()
    channels: List[Dict[str, Any]] = []
    secrets: List[Tuple[str, str]] = []
    email = str(answers.get("email") or "").strip()
    via = answers.get("email_via") or ("smtp" if answers.get("smtp") else "local" if email else "none")
    if via not in ("local", "smtp", "none"):
        raise SetupError("email_via must be local, smtp or none")
    if email and via != "none":
        if not _EMAIL.match(email):
            raise SetupError(f"{email!r} does not look like an email address")
        mail_from = str(answers.get("mail_from") or "").strip() or f"port-authority@{host}"
        if not _EMAIL.match(mail_from):
            mail_from = f"port-authority@{host}.localdomain" if "." not in host else f"port-authority@{host}"
        ch: Dict[str, Any] = {"type": "email", "name": "email", "mail_to": [email], "mail_from": mail_from}
        if via == "local":
            ch.update(smtp_host="127.0.0.1", smtp_port=25, starttls=False)
        else:
            smtp = answers.get("smtp") or {}
            shost = str(smtp.get("host") or "").strip()
            if not shost or any(c in shost for c in " /:@"):
                raise SetupError("SMTP server: give a host name such as smtp.example.com")
            try:
                port = int(smtp.get("port") or 587)
            except (TypeError, ValueError):
                raise SetupError("SMTP port must be a number") from None
            if not 1 <= port <= 65535:
                raise SetupError("SMTP port must be between 1 and 65535")
            ch.update(smtp_host=shost, smtp_port=port, starttls=bool(smtp.get("starttls", port != 25)))
            user = str(smtp.get("user") or "").strip()
            if user:
                if not smtp.get("password"):
                    raise SetupError("SMTP: a user name needs a password (an app password for Gmail/Outlook)")
                ch.update(smtp_user=user, secret=CHANNEL_SECRET["email"])
                secrets.append((CHANNEL_SECRET["email"], str(smtp["password"])))
        channels.append(ch)
    seen = set()
    for raw in answers.get("channels") or []:
        kind = str(raw.get("type") or "")
        if kind in seen:
            raise SetupError(f"only one {kind} channel can be set up here; add more in config.toml")
        seen.add(kind)
        if kind in ("slack", "discord", "webhook"):
            secrets.append((CHANNEL_SECRET[kind], _url(raw.get("url"), kind)))
            channels.append({"type": kind, "name": kind, "secret": CHANNEL_SECRET[kind]})
        elif kind == "ntfy":
            topic = str(raw.get("topic") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", topic):
                raise SetupError("ntfy topic: 6-64 letters, digits, '-' or '_' (anyone who knows it can read it)")
            ch = {"type": "ntfy", "name": "ntfy", "topic": topic}
            if raw.get("url") and str(raw["url"]).rstrip("/") != "https://ntfy.sh":
                ch["url"] = _url(raw["url"], "ntfy server")
            if raw.get("token"):
                ch["secret"] = CHANNEL_SECRET["ntfy"]
                secrets.append((CHANNEL_SECRET["ntfy"], str(raw["token"])))
            channels.append(ch)
        elif kind == "telegram":
            token, chat = str(raw.get("token") or "").strip(), str(raw.get("chat_id") or "").strip()
            if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,}", token):
                raise SetupError("Telegram: the bot token looks like 123456:ABC... (from @BotFather)")
            if not re.fullmatch(r"-?\d{1,20}|@[A-Za-z0-9_]{5,32}", chat):
                raise SetupError("Telegram: chat_id is a number such as 123456789 or -1001234567890")
            secrets.append((CHANNEL_SECRET["telegram"], token))
            channels.append({"type": "telegram", "name": "telegram", "secret": CHANNEL_SECRET["telegram"],
                             "chat_id": chat})
        else:
            raise SetupError(f"unknown channel type {kind!r} (slack, discord, ntfy, telegram, webhook)")
    for ch in channels:  # the same checks the config loader makes
        try:
            AlertChannelConfig(**ch)
        except ConfigError as exc:
            raise SetupError(str(exc)) from None
    weblogs = []
    for path in answers.get("web_logs") or []:
        try:
            WeblogConfig(path=str(path))
        except ConfigError as exc:
            raise SetupError(str(exc)) from None
        weblogs.append({"path": str(path)})
    settings: Dict[str, Any] = {}
    if answers.get("protection"):
        from .protection import normalize
        try:
            settings["general"] = {"protection": normalize(answers["protection"])}
        except ValueError as exc:
            raise SetupError(str(exc)) from None
    if channels:
        settings["alerts"] = {"enabled": True, "channels": channels}
    if weblogs:
        settings["sensors"] = {"weblog": weblogs}
    if answers.get("dashboard"):
        settings["dashboard"] = {"enabled": True}
    return {"settings": settings, "secrets": secrets}


# ------------------------------------------------------------------------------------------------ write
def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v)  # a JSON string is a valid TOML basic string
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    raise TypeError(f"cannot write {type(v).__name__} to TOML")


def render_toml(settings: Dict[str, Any]) -> str:
    out = ["# Written by `port-authority setup`. Run it again to change these answers, or edit this file.",
           "# It is read after config.toml; secrets (passwords, webhook URLs, tokens) are in secrets.toml.", ""]

    def table(name: str, values: Dict[str, Any]) -> None:
        plain = {k: v for k, v in values.items() if not isinstance(v, dict)
                 and not (isinstance(v, list) and v and isinstance(v[0], dict))}
        if plain:
            out.append(f"[{name}]")
            out.extend(f"{k} = {_toml_value(v)}" for k, v in plain.items())
            out.append("")
        for k, v in values.items():
            if isinstance(v, dict):
                table(f"{name}.{k}", v)
            elif isinstance(v, list) and v and isinstance(v[0], dict):
                for item in v:
                    out.append(f"[[{name}.{k}]]")
                    out.extend(f"{ik} = {_toml_value(iv)}" for ik, iv in item.items())
                    out.append("")

    for section, values in settings.items():
        table(section, values)
    return "\n".join(out)


def setup_path(config_path: Union[str, Path] = DEFAULT_CONFIG_PATH) -> Path:
    return Path(config_path).parent / "conf.d" / SETUP_FILE


def is_done(config_path: Union[str, Path] = DEFAULT_CONFIG_PATH) -> bool:
    return setup_path(config_path).exists()


def _atomic_write(path: Path, content: str, like: Optional[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".setup.", dir=str(path.parent))
    try:
        mode, owner = 0o640, None
        if like is not None and like.exists():
            st = like.stat()
            mode, owner = st.st_mode & 0o777, (st.st_uid, st.st_gid)
        os.fchmod(fd, mode)
        if owner is not None and os.geteuid() == 0:
            os.fchown(fd, *owner)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def apply(plan: Dict[str, Any], config_path: Union[str, Path] = DEFAULT_CONFIG_PATH,
          secrets_path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> Path:
    """Store the secrets, write conf.d/50-setup.toml, and check that the whole configuration still loads.
    On a configuration error the previous setup file is put back and SetupError is raised."""
    from .secrets import set_secret
    cfg_path = Path(config_path)
    target = setup_path(cfg_path)
    before = target.read_text() if target.exists() else None
    for name, value in plan["secrets"]:
        set_secret("alert_secrets", name, value, secrets_path)
    _atomic_write(target, render_toml(plan["settings"]), cfg_path)
    try:
        load_config(cfg_path)
    except ConfigError as exc:
        if before is None:
            target.unlink()
        else:
            _atomic_write(target, before, cfg_path)
        raise SetupError(f"the configuration would not load, nothing changed: {exc}") from None
    return target


def send_test(config_path: Union[str, Path] = DEFAULT_CONFIG_PATH,
              secrets_path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> Dict[str, str]:
    """Send one test alert to every configured channel, without the daemon. Channel name -> "ok" or an error."""
    from .alerts import AlertDispatcher
    cfg = load_config(config_path)
    return AlertDispatcher(cfg.alerts, str(secrets_path)).test()
