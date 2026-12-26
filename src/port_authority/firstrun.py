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

from .config import (DEFAULT_CONFIG_PATH, DEFAULT_MODELS, DEFAULT_SECRETS_PATH, PROVIDERS, AlertChannelConfig,
                     ConfigError, LLMConfig, WeblogConfig, load_config)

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
    {"name": "Caddy", "kind": "web server", "detect": ["/etc/caddy/Caddyfile", "/usr/bin/caddy"], "logs": [],
     "note": "Caddy logs JSON; add it with format = \"json\" (docs/proxy.md), or use the proxy hook"},
    {"name": "lighttpd", "kind": "web server", "detect": ["/etc/lighttpd/lighttpd.conf", "/usr/sbin/lighttpd"],
     "logs": ["/var/log/lighttpd/*access*.log"],
     "no_log_note": "its access log is off by default: sudo lighty-enable-mod accesslog, restart lighttpd, "
                    "then run setup again"},
    {"name": "H2O", "kind": "web server", "detect": ["/etc/h2o/h2o.conf", "/usr/bin/h2o"],
     "logs": ["/var/log/h2o/*access*.log"]},
    {"name": "Apache Tomcat", "kind": "web server",
     "detect": ["/etc/tomcat*/server.xml", "/opt/tomcat*/conf/server.xml", "/usr/share/tomcat*/conf/server.xml"],
     "logs": ["/var/log/tomcat*/localhost_access_log*.txt", "/opt/tomcat*/logs/localhost_access_log*.txt"],
     "no_log_note": "no access log yet: Tomcat starts one (localhost_access_log) once it serves a request"},
    {"name": "Jetty", "kind": "web server", "detect": ["/etc/jetty*/jetty.xml", "/opt/jetty*/etc/jetty.xml"],
     "logs": ["/var/log/jetty*/*request.log"],
     "no_log_note": "no request log yet: turn on Jetty's requestlog module to have its requests read"},
    {"name": "HAProxy", "kind": "load balancer", "detect": ["/etc/haproxy/haproxy.cfg", "/usr/sbin/haproxy"],
     "note": "it logs to syslog in its own format, which is not read; the servers behind it are (give them "
             "the visitor's address with X-Forwarded-For), and its ports are covered by the packet sensor"},
    {"name": "Varnish", "kind": "cache", "detect": ["/etc/varnish/default.vcl", "/usr/sbin/varnishd"],
     "logs": ["/var/log/varnish/varnishncsa*.log"],
     "no_log_note": "turn on varnishncsa (its access log) to have the requests it serves read"},
    {"name": "Apache Traffic Server", "kind": "cache", "detect": ["/etc/trafficserver/records.config",
                                                                   "/etc/trafficserver/records.yaml"],
     "note": "its logs are in its own format and are not read; its ports are covered by the packet sensor"},
    {"name": "Squid", "kind": "proxy", "detect": ["/etc/squid/squid.conf", "/usr/sbin/squid"],
     "note": "a forward proxy: its log is in its own format and is not read; port 3128 is covered by the packet "
             "sensor (keep it closed to the internet)"},
    {"name": "ModSecurity", "kind": "web application firewall",
     "detect": ["/etc/modsecurity", "/etc/nginx/modsec", "/usr/lib/apache2/modules/mod_security2.so"],
     "note": "it runs beside port.authority's own web rules; either can block a request"},
    {"name": "PHP-FPM", "kind": "app server", "detect": ["/etc/php/*/fpm/php-fpm.conf", "/etc/php-fpm.conf"]},
    {"name": "uWSGI", "kind": "app server", "detect": ["/etc/uwsgi", "/usr/bin/uwsgi"]},
    {"name": "Gunicorn", "kind": "app server", "detect": ["/usr/bin/gunicorn", "/usr/local/bin/gunicorn"]},
    {"name": "Node.js", "kind": "app server", "detect": ["/usr/bin/node", "/usr/local/bin/node"]},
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
    {"name": "MongoDB", "kind": "database", "detect": ["/etc/mongod.conf", "/usr/bin/mongod"]},
    {"name": "Redis", "kind": "database", "detect": ["/etc/redis/redis.conf", "/etc/redis.conf"]},
    {"name": "Valkey", "kind": "database", "detect": ["/etc/valkey/valkey.conf"]},
    {"name": "Memcached", "kind": "database", "detect": ["/etc/memcached.conf", "/etc/sysconfig/memcached"],
     "note": "it has no password: keep it on 127.0.0.1"},
    {"name": "Elasticsearch", "kind": "database", "detect": ["/etc/elasticsearch"]},
    {"name": "OpenSearch", "kind": "database", "detect": ["/etc/opensearch"]},
    {"name": "Cassandra", "kind": "database", "detect": ["/etc/cassandra"]},
    {"name": "CouchDB", "kind": "database", "detect": ["/opt/couchdb/etc", "/etc/couchdb"]},
    {"name": "ClickHouse", "kind": "database", "detect": ["/etc/clickhouse-server"]},
    {"name": "InfluxDB", "kind": "database", "detect": ["/etc/influxdb/influxdb.conf", "/etc/influxdb/config.toml"]},
    {"name": "etcd", "kind": "database", "detect": ["/etc/default/etcd", "/etc/etcd"]},
    {"name": "Firebird", "kind": "database", "detect": ["/etc/firebird"]},
    {"name": "Neo4j", "kind": "database", "detect": ["/etc/neo4j"]},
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
        stack.append(entry)
        patterns = [p for p in item.get("logs", []) if _hit(root, [p])]
        if not patterns:
            patterns = [p for p in item.get("fallback_logs", []) if _hit(root, [p])]
        note = item.get("note", "")
        already = any(p in configured for p in item.get("logs", []) + item.get("fallback_logs", []))
        if not note and not patterns and not already:
            note = item.get("no_log_note", "")
        if note:
            entry["note"] = note
        for pat in patterns:
            if pat in configured or any(x["path"] == pat for x in logs):
                continue
            logs.append({"path": pat, "app": item["name"], "files": len(_hit(root, [pat]))})
    mta = probe_local_mta() if probe_mail else None
    from .coexist import detect as other_tools
    try:
        tools = [{"tool": t["tool"], "running": t["running"]} for t in other_tools(
            exists=lambda p: os.path.exists(os.path.join(root, p.lstrip("/"))))] if root in ("", "/") else []
    except OSError:
        tools = []
    return {
        "stack": stack,
        "security_tools": tools,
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
         "protection": "monitor-then-on" | "on" | "monitor" | "off",
         "cve": true,                     # daily check of installed packages against known CVEs (no AI needed)
         "ai": {"provider": "anthropic", "key": "...", "model": "", "base_url": "",
                "patches": true}}         # AI drafts virtual patches and hot patches; each waits for approval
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
                if not smtp.get("password") and not smtp.get("keep"):
                    raise SetupError("SMTP: a user name needs a password (an app password for Gmail/Outlook)")
                ch.update(smtp_user=user, secret=CHANNEL_SECRET["email"])
                if smtp.get("password"):
                    secrets.append((CHANNEL_SECRET["email"], str(smtp["password"])))
        channels.append(ch)
    seen = set()
    for raw in answers.get("channels") or []:
        kind = str(raw.get("type") or "")
        if kind in seen:
            raise SetupError(f"only one {kind} channel can be set up here; add more in config.toml")
        seen.add(kind)
        keep = bool(raw.get("keep")) and not raw.get("url") and not raw.get("token")
        if kind in ("slack", "discord", "webhook"):
            if not keep:  # keep: the stored URL stays (the dashboard never shows it)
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
            elif keep:
                ch["secret"] = CHANNEL_SECRET["ntfy"]
            channels.append(ch)
        elif kind == "telegram":
            token, chat = str(raw.get("token") or "").strip(), str(raw.get("chat_id") or "").strip()
            if not keep and not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,}", token):
                raise SetupError("Telegram: the bot token looks like 123456:ABC... (from @BotFather)")
            if not re.fullmatch(r"-?\d{1,20}|@[A-Za-z0-9_]{5,32}", chat):
                raise SetupError("Telegram: chat_id is a number such as 123456789 or -1001234567890")
            if not keep:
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
    if answers.get("cve"):
        settings["cve"] = {"enabled": True}
    api_keys: List[Tuple[str, str]] = []
    ai = answers.get("ai")
    if ai:
        if not isinstance(ai, dict):
            raise SetupError("ai must be an object with provider and key")
        provider = str(ai.get("provider") or "anthropic").strip().lower()
        if provider not in PROVIDERS:
            raise SetupError(f"AI provider must be one of {', '.join(PROVIDERS)}")
        model = str(ai.get("model") or "").strip()
        base_url = str(ai.get("base_url") or "").strip()
        key = str(ai.get("key") or "").strip()
        if not model and provider not in DEFAULT_MODELS:
            raise SetupError(f"AI: give a model name for {provider} (from your provider's current model list)")
        if provider == "openai_compatible" and not base_url:
            raise SetupError("AI: an OpenAI-compatible provider needs its base URL, such as https://openrouter.ai/api/v1")
        if base_url:
            base_url = _url(base_url, "AI base URL") if not base_url.startswith("http://") else base_url
        if provider in ("anthropic", "openai", "gemini") and not key and not ai.get("keep_key"):
            raise SetupError(f"AI: {provider} needs an API key")
        if any(c.isspace() for c in key):
            raise SetupError("AI: the API key has spaces in it; paste it again")
        llm: Dict[str, Any] = {"enabled": True, "provider": provider}
        if model:
            llm["model"] = model
        if base_url:
            llm["base_url"] = base_url
        try:
            LLMConfig(**llm)
        except ConfigError as exc:
            raise SetupError(str(exc)) from None
        settings["llm"] = llm
        if key:
            api_keys.append((provider, key))
        if ai.get("patches"):
            settings["patches"] = {"enabled": True}
            settings["hotpatch"] = {"enabled": True}
    return {"settings": settings, "secrets": secrets, "api_keys": api_keys}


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


def previous_answers(config_path: Union[str, Path] = DEFAULT_CONFIG_PATH) -> Dict[str, Any]:
    """The answers behind the current setup file, without any secret, so a second run can start from them
    (the dashboard fills its form with these). Secrets stay in secrets.toml: ``keep`` marks where one is used."""
    from .config import tomllib
    path = setup_path(config_path)
    try:
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, ValueError):
        return {}
    out: Dict[str, Any] = {"channels": []}
    if raw.get("general", {}).get("protection"):
        out["protection"] = raw["general"]["protection"]
    out["web_logs"] = [w["path"] for w in raw.get("sensors", {}).get("weblog", []) if w.get("path")]
    for ch in raw.get("alerts", {}).get("channels", []):
        kind = ch.get("type")
        if kind == "email":
            out["email"] = (ch.get("mail_to") or [""])[0]
            local = ch.get("smtp_host") == "127.0.0.1" and int(ch.get("smtp_port", 25)) == 25 and not ch.get("smtp_user")
            out["email_via"] = "local" if local else "smtp"
            if not local:
                out["smtp"] = {"host": ch.get("smtp_host", ""), "port": ch.get("smtp_port", 587),
                               "user": ch.get("smtp_user", ""), "keep": bool(ch.get("secret"))}
            out["mail_from"] = ch.get("mail_from", "")
        elif kind in ("slack", "discord", "webhook"):
            out["channels"].append({"type": kind, "keep": True})
        elif kind == "ntfy":
            out["channels"].append({"type": "ntfy", "topic": ch.get("topic", ""), "url": ch.get("url", "https://ntfy.sh"),
                                    "keep": bool(ch.get("secret"))})
        elif kind == "telegram":
            out["channels"].append({"type": "telegram", "chat_id": ch.get("chat_id", ""), "keep": True})
    out["dashboard"] = bool(raw.get("dashboard", {}).get("enabled"))
    out["cve"] = bool(raw.get("cve", {}).get("enabled"))
    llm = raw.get("llm", {})
    if llm.get("enabled"):
        out["ai"] = {"provider": llm.get("provider", "anthropic"), "model": llm.get("model", ""),
                     "base_url": llm.get("base_url", ""), "patches": bool(raw.get("patches", {}).get("enabled")),
                     "keep_key": True}
    return out


def offered_logs(configured: List[str], config_path: Union[str, Path] = DEFAULT_CONFIG_PATH) -> List[str]:
    """Logs not to offer again: the ones configured outside the setup file. Logs that setup itself added are
    offered (ticked) again, because saving setup again replaces its file."""
    mine = set(previous_answers(config_path).get("web_logs", []))
    return [p for p in configured if p not in mine]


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
    from .secrets import set_api_key, set_secret
    cfg_path = Path(config_path)
    target = setup_path(cfg_path)
    before = target.read_text() if target.exists() else None
    for name, value in plan["secrets"]:
        set_secret("alert_secrets", name, value, secrets_path)
    for provider, key in plan.get("api_keys", []):
        set_api_key(provider, key, secrets_path)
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
    import logging
    from .alerts import AlertDispatcher
    cfg = load_config(config_path)
    quiet = logging.getLogger("port_authority.alerts")
    level = quiet.level
    quiet.setLevel(logging.ERROR)  # each result is shown to the person once, by the caller
    try:
        return AlertDispatcher(cfg.alerts, str(secrets_path)).test()
    finally:
        quiet.setLevel(level)


HOTPATCH_DROPIN = "/etc/systemd/system/port-authority.service.d/hotpatch.conf"
HOTPATCH_SOURCES = ("/usr/share/port-authority/systemd/port-authority.service.d/hotpatch.conf",
                    "/usr/share/port-authority/systemd-dropins/hotpatch.conf")
HOTPATCH_HOWTO = ("hot patches need three extra service permissions: sudo cp "
                  "/usr/share/port-authority/systemd/port-authority.service.d/hotpatch.conf "
                  "/etc/systemd/system/port-authority.service.d/ && sudo systemctl daemon-reload "
                  "&& sudo systemctl restart port-authority (docs/hotpatch.md)")


def enable_hotpatch_service(root: str = "/") -> str:
    """Add the systemd drop-in that hot patches need (CAP_SYS_PTRACE, CAP_SETUID, CAP_SETGID). Only from the
    terminal setup, as root, after the person said yes to AI patches. Returns what happened, in words."""
    import shutil
    import subprocess

    def at(p: str) -> str:
        return os.path.join(root, p.lstrip("/"))

    if os.path.exists(at(HOTPATCH_DROPIN)):
        return "hot patches: the service already has the permissions they need"
    if not os.path.exists(at("/etc/systemd/system/port-authority.service")):
        return "hot patches: " + HOTPATCH_HOWTO.replace("hot patches need", "they need")
    src = next((at(s) for s in HOTPATCH_SOURCES if os.path.exists(at(s))), None)
    if src is None:
        return "hot patches: " + HOTPATCH_HOWTO.replace("hot patches need", "they need")
    os.makedirs(os.path.dirname(at(HOTPATCH_DROPIN)), exist_ok=True)
    shutil.copyfile(src, at(HOTPATCH_DROPIN))
    os.chmod(at(HOTPATCH_DROPIN), 0o644)
    if root in ("", "/") and shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    return ("hot patches: added the service permissions they need (" + HOTPATCH_DROPIN +
            "); they apply at the next restart: sudo systemctl restart port-authority")
