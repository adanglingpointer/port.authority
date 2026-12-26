"""``port-authority setup``: the first-run wizard in a terminal (the dashboard has the same one).

It looks at the host first and asks only what it cannot find out: where alerts should go. The answers go to
``conf.d/50-setup.toml`` and ``secrets.toml``; the daemon picks them up at once if it is running.
"""
from __future__ import annotations

import getpass
import json
import os
import secrets as pysecrets
import sys
from typing import Any, Callable, Dict, List, Optional

from . import firstrun
from .config import DEFAULT_CONFIG_PATH, DEFAULT_MODELS, ConfigError, load_config

CHANNEL_MENU = [("slack", "Slack (incoming webhook URL)"), ("discord", "Discord (webhook URL)"),
                ("ntfy", "ntfy (push notifications to your phone)"), ("telegram", "Telegram (bot token + chat id)"),
                ("webhook", "any other webhook (JSON POST)")]


class Prompter:
    """input()/getpass() behind one object, so tests can answer the questions."""

    def __init__(self, ask: Callable[[str], str] = input, secret: Callable[[str], str] = getpass.getpass,
                 out: Callable[[str], None] = print) -> None:
        self.ask, self.secret, self.out = ask, secret, out

    def text(self, q: str, default: str = "") -> str:
        hint = f" [{default}]" if default else ""
        answer = self.ask(f"{q}{hint}: ").strip()
        return answer or default

    def yes(self, q: str, default: bool = True) -> bool:
        answer = self.ask(f"{q} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        return default if not answer else answer in ("y", "yes")

    def hidden(self, q: str) -> str:
        return self.secret(f"{q} (input hidden): ").strip()


def summary(found: Dict[str, Any]) -> List[str]:
    lines = []
    if found["stack"]:
        lines.append("Found on this host:")
        for s in found["stack"]:
            lines.append(f"  - {s['name']} ({s['kind']})" + (f": {s['note']}" if s.get("note") else ""))
    else:
        lines.append("No web server, control panel, database or mail server found. The packet sensor, SSH log "
                     "and the file checks work without one.")
    tools = found.get("security_tools") or []
    if tools:
        lines.append("Other security tools here: " + ", ".join(
            t["tool"] + ("" if t["running"] else " (not running)") for t in tools)
            + ". They can run side by side; `port-authority doctor` says how they fit together.")
    if found["packs"]:
        lines.append(f"Scenario packs that will be used: {', '.join(found['packs'])}")
    return lines


PROTECTION_MENU = [
    ("monitor-then-on", "Monitor then On (recommended): watch and learn for 24 hours, then block by itself"),
    ("on", "On: block suspicious traffic and processes now"),
    ("monitor", "Monitor: block nothing, watch and report"),
    ("off", "Off: no firewall rules, no alerts"),
]


def ask_protection(p: Prompter) -> str:
    p.out("")
    p.out("Protection:")
    for i, (_, label) in enumerate(PROTECTION_MENU, 1):
        p.out(f"  {i}. {label}")
    pick = p.text("Choose", "1")
    if pick.isdigit() and 1 <= int(pick) <= len(PROTECTION_MENU):
        return PROTECTION_MENU[int(pick) - 1][0]
    return "monitor-then-on"


AI_MENU = [
    ("anthropic", "Anthropic Claude (API key from console.anthropic.com)"),
    ("openai", "OpenAI (API key from platform.openai.com)"),
    ("gemini", "Google Gemini (API key from aistudio.google.com)"),
    ("ollama", "Ollama: a model on your own machine, no key and nothing leaves your network"),
    ("openai_compatible", "another OpenAI-compatible service (OpenRouter, vLLM, LM Studio...)"),
]


def ask_ai(p: Prompter, has_key: Callable[[str], bool] = lambda provider: False) -> Optional[Dict[str, Any]]:
    """The optional AI helper: provider, model, key, and whether it may draft patches. None if skipped."""
    p.out("")
    p.out("AI helper (optional). With your own API key, an AI model gives a second opinion on borderline")
    p.out("events, and drafts temporary patches for new vulnerabilities, which wait for your approval.")
    p.out("Only redacted excerpts of suspicious requests are sent, and a daily budget caps the cost.")
    p.out("Without it, the built-in model and the rules still protect this machine.")
    if not p.yes("Set up the AI helper now?", False):
        return None
    for i, (_, label) in enumerate(AI_MENU, 1):
        p.out(f"  {i}. {label}")
    pick = p.text("Choose", "1")
    provider = AI_MENU[int(pick) - 1][0] if pick.isdigit() and 1 <= int(pick) <= len(AI_MENU) else "anthropic"
    ai: Dict[str, Any] = {"provider": provider}
    default_model = DEFAULT_MODELS.get(provider, "")
    if default_model:
        ai["model"] = p.text("Model", default_model)
    else:
        while not ai.get("model"):
            ai["model"] = p.text("Model name (from your provider's current model list)")
    if provider == "ollama":
        ai["base_url"] = p.text("Ollama server (Enter for this machine)", "")
    elif provider == "openai_compatible":
        while not ai.get("base_url"):
            ai["base_url"] = p.text("Base URL (for example https://openrouter.ai/api/v1)")
    if provider != "ollama":
        if has_key(provider) and not p.yes(f"An API key for {provider} is already stored. Replace it?", False):
            ai["keep_key"] = True
        else:
            optional = " (Enter for none)" if provider == "openai_compatible" else ""
            while True:
                ai["key"] = p.hidden(f"{provider} API key{optional}")
                if ai["key"] or optional:
                    break
                p.out("  The key is needed. Press Ctrl-C to stop, or paste it.")
    ai["patches"] = p.yes("Let it draft virtual patches and hot patches for new vulnerabilities "
                          "(each one waits for your approval)?")
    return ai


def interview(found: Dict[str, Any], p: Prompter,
              has_key: Callable[[str], bool] = lambda provider: False) -> Dict[str, Any]:
    answers: Dict[str, Any] = {"channels": []}
    for line in summary(found):
        p.out(line)
    answers["protection"] = ask_protection(p)
    if found["web_logs"]:
        p.out("")
        p.out("Web access logs to read (HTTPS requests are only visible there):")
        for w in found["web_logs"]:
            p.out(f"  - {w['path']}  ({w['app']}, {w['files']} file{'s' if w['files'] != 1 else ''} now)")
        if p.yes("Watch these logs?"):
            answers["web_logs"] = [w["path"] for w in found["web_logs"]]

    p.out("")
    p.out("Alerts. port.authority tells you when it bans someone or sees an attack get through.")
    email = p.text("Your email address (Enter to skip)")
    if email:
        answers["email"] = email
        local = found.get("local_mail")
        if local and p.yes(f"Send through the mail server on this host ({local['banner'][:60]})?"):
            answers["email_via"] = "local"
        else:
            answers["email_via"] = "smtp"
            guess = firstrun.smtp_for(email)
            host = p.text("Outgoing (SMTP) mail server", guess[0] if guess else "")
            port = p.text("Port (587 = STARTTLS, 465 is not supported, 25 = plain)", str(guess[1] if guess else 587))
            user = p.text("SMTP user name (Enter for none)", email)
            smtp: Dict[str, Any] = {"host": host, "port": port, "user": user, "starttls": port != "25"}
            if user:
                if guess and guess[0] in ("smtp.gmail.com", "smtp-mail.outlook.com", "smtp.mail.yahoo.com",
                                          "smtp.mail.me.com"):
                    p.out("  This provider needs an app password, not your normal one.")
                smtp["password"] = p.hidden("SMTP password")
            answers["smtp"] = smtp
            answers["mail_from"] = p.text("Send as", user if user and "@" in user else "")

    while True:
        options = [c for c in CHANNEL_MENU if c[0] not in {x["type"] for x in answers["channels"]}]
        p.out("")
        p.out("Also send alerts to:" if answers["channels"] or email else "Send alerts to:")
        for i, (_, label) in enumerate(options, 1):
            p.out(f"  {i}. {label}")
        p.out("  0. nothing else")
        pick = p.text("Choose", "0")
        if pick in ("", "0") or not pick.isdigit() or not 1 <= int(pick) <= len(options):
            break
        kind = options[int(pick) - 1][0]
        if kind in ("slack", "discord", "webhook"):
            answers["channels"].append({"type": kind, "url": p.hidden(f"{kind} webhook URL")})
        elif kind == "ntfy":
            topic = p.text("ntfy topic (keep it hard to guess: anyone who knows it can read it)",
                           f"pa-{found.get('hostname', 'host')[:20]}-{pysecrets.token_hex(4)}")
            server = p.text("ntfy server", "https://ntfy.sh")
            entry = {"type": "ntfy", "topic": topic, "url": server}
            if server.rstrip("/") != "https://ntfy.sh" and p.yes("Does the server need an access token?", False):
                entry["token"] = p.hidden("ntfy access token")
            answers["channels"].append(entry)
            p.out(f"  Subscribe to \"{topic}\" in the ntfy app.")
        elif kind == "telegram":
            token = p.hidden("bot token from @BotFather")
            chat = p.text("chat id (message @userinfobot to see yours)")
            answers["channels"].append({"type": "telegram", "token": token, "chat_id": chat})

    p.out("")
    p.out("Known vulnerabilities (CVEs). Once a day, the installed packages are checked against public CVE")
    p.out("lists (only package names and versions are sent, to osv.dev). Ones exposed on an open port are")
    p.out("reported first. No AI is needed for this.")
    answers["cve"] = p.yes("Check for known vulnerabilities daily?")

    ai = ask_ai(p, has_key)
    if ai:
        answers["ai"] = ai

    p.out("")
    if found.get("desktop"):
        answers["dashboard"] = p.yes("This computer has a desktop. Turn on the web dashboard "
                                     "(http://127.0.0.1:9878, only reachable from this computer)?")
    else:
        answers["dashboard"] = p.yes("Turn on the web dashboard (127.0.0.1 only; reach it with an SSH tunnel)?", False)
    return answers


def _reload_daemon(args, protection: Optional[str] = None) -> Optional[str]:
    from .cli import _client
    from .control.client import DaemonUnavailable
    try:
        res = _client(args).call("config.reload")
        if protection:  # a choice made now starts now (Monitor then On counts its 24 hours from here)
            _client(args).call("protection.set", value=protection)
    except DaemonUnavailable:
        return "the daemon is not running; it reads the new settings when it starts"
    except Exception as exc:  # noqa: BLE001 - the settings are written; say what happened
        return f"reload failed: {exc}"
    notes = res.get("notes") or []
    return "daemon reloaded" + "".join(f"\n  note: {n}" for n in notes)


def _baseline(state_dir: str) -> str:
    """Record what is installed, running and listening now: from here on, what is new gets flagged."""
    from .inventory import Inventory, summary
    print("\nscanning this machine (programs, ports, services, packages, accounts)...")
    try:
        inv = Inventory(state_dir).take_baseline()
    except OSError as exc:
        return f"  the scan could not be saved ({exc}); the daemon takes it when it starts"
    return (f"  baseline: {summary(inv)}\n  what appears after this is flagged once a day; "
            "see it with `port-authority inventory`")


def cmd_setup(args) -> int:
    config_path = args.config or str(DEFAULT_CONFIG_PATH)
    try:
        cfg = load_config(args.config)
        configured = firstrun.offered_logs([w.path for w in cfg.sensors.weblog], config_path)
    except ConfigError as exc:
        print(f"error: fix the configuration first: {exc}", file=sys.stderr)
        return 1
    if args.detect:
        found = firstrun.detect(configured_logs=configured)
        print(json.dumps(found, indent=2) if args.json else "\n".join(
            summary(found) + [f"web log: {w['path']} ({w['app']})" for w in found["web_logs"]]
            + [f"mail server on this host: {found['local_mail']['banner']}" if found["local_mail"] else
               "no mail server on this host"] + [f"desktop session: {'yes' if found['desktop'] else 'no'}"]))
        return 0
    if args.if_needed and firstrun.is_done(config_path):
        print(f"setup already done ({firstrun.setup_path(config_path)}); run `port-authority setup` to change it")
        return 0
    if os.geteuid() != 0:
        print("error: run as root: sudo port-authority setup", file=sys.stderr)
        return 1
    from .secrets import get_api_key

    def has_key(provider: str) -> bool:
        try:
            return bool(get_api_key(provider, args.secrets))
        except OSError:
            return False

    if args.answers:
        with (sys.stdin if args.answers == "-" else open(args.answers)) as fh:
            answers = json.load(fh)
    else:
        if not sys.stdin.isatty():
            print("error: no terminal to ask in; use --answers FILE (see docs/setup.md)", file=sys.stderr)
            return 1
        print("port.authority setup. Press Enter to accept the [default]; Ctrl-C stops without changing anything.")
        if firstrun.is_done(config_path):
            print("Setup was done before: your answers now replace the earlier ones (stored keys can be kept).")
        print()
        try:
            answers = interview(firstrun.detect(configured_logs=configured), Prompter(), has_key)
        except (KeyboardInterrupt, EOFError):
            print("\nstopped; nothing changed")
            return 1
    while True:
        try:
            plan = firstrun.build_plan(answers)
            break
        except firstrun.SetupError as exc:
            print(f"error: {exc}", file=sys.stderr)
            if args.answers:
                return 1
            if not Prompter().yes("Start again?"):
                return 1
            answers = interview(firstrun.detect(configured_logs=configured), Prompter(), has_key)
    try:
        path = firstrun.apply(plan, config_path, args.secrets)
    except (firstrun.SetupError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    stored = len(plan["secrets"]) + len(plan.get("api_keys", []))
    print(f"\nsaved {path}" + (f" and {stored} secret(s) in {args.secrets}" if stored else ""))
    if "alerts" in plan["settings"] and not args.no_test:
        for name, result in firstrun.send_test(config_path, args.secrets).items():
            shown = "sent" if result == "ok" else "failed (" + str(result).removeprefix("error: ") + ")"
            print(f"  test alert to {name}: {shown}")
    if "llm" in plan["settings"]:
        llm = plan["settings"]["llm"]
        print(f"  AI helper: {llm['provider']}" + (f" ({llm['model']})" if llm.get("model") else "")
              + "; check it with `sudo port-authority llm test`")
    if "hotpatch" in plan["settings"]:
        print("  " + firstrun.enable_hotpatch_service())
    if not plan["settings"]:
        print("nothing to configure was chosen; the defaults stay as they are")
    print(_baseline(cfg.general.state_dir))
    print(_reload_daemon(args, plan["settings"].get("general", {}).get("protection")))
    if plan["settings"].get("dashboard"):
        print("dashboard: once the daemon runs, `port-authority dashboard login` prints a login link")
    return 0


def register(sub, sp: Callable) -> None:
    p = sp(sub, "setup", help="first-run wizard: find what runs here, set up alerts (root)")
    p.add_argument("--detect", action="store_true", help="only show what was found; change nothing")
    p.add_argument("--answers", metavar="FILE", help="take the answers from a JSON file ('-' = stdin), no questions")
    p.add_argument("--if-needed", action="store_true", help="do nothing when setup was already done (installer)")
    p.add_argument("--no-test", action="store_true", help="do not send a test alert")
    p.set_defaults(func=cmd_setup)
