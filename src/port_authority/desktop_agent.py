"""The desktop agent: asks the person at the screen about a process that port.authority stopped.

``port-authority desktop-agent`` runs in the user's graphical session (started at login by
/etc/xdg/autostart/port-authority-agent.desktop). It long-polls the daemon's control socket, and for each
stopped process shows a dialog with three buttons:

* **Allow**              the process carries on, and this service/program pair is never stopped again;
* **Block once**         the process is killed (also what happens when nobody answers in time);
* **Block permanently**  the process is killed, and so is the same pair from now on, without asking.

The daemon only waits for an answer while an agent is polling, so a server without a desktop is never
held up. Answering needs the admin role (the user is in the port-authority-admin group); the daemon
checks this from the socket's peer credentials, not from anything the agent sends.

Dialogs: zenity (GNOME and most others), kdialog (KDE), then notify-send with action buttons.
"""
from __future__ import annotations

import logging
import shutil
import subprocess
import time
from typing import Callable, List, Optional

log = logging.getLogger(__name__)

ALLOW, ONCE, ALWAYS = "allow", "once", "always"
LABELS = {ALLOW: "Allow", ONCE: "Block once", ALWAYS: "Block permanently"}


def _run(argv: List[str], timeout: float) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout + 5, check=False)
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        return None


def ask_zenity(title: str, text: str, timeout: int) -> Optional[str]:
    # OK = Block once (the safe default for Enter), Cancel = Allow, extra button = Block permanently
    res = _run(["zenity", "--question", "--title", title, "--text", text, "--no-markup", "--width", "460",
                "--ok-label", LABELS[ONCE], "--cancel-label", LABELS[ALLOW], "--extra-button", LABELS[ALWAYS],
                "--icon-name", "security-high", "--timeout", str(timeout)], timeout)
    if res is None:
        return None
    if res.stdout.strip() == LABELS[ALWAYS]:
        return ALWAYS
    if res.returncode == 0:
        return ONCE
    if res.returncode == 1:
        return ALLOW
    return None  # 5 = timed out, others = closed


def ask_kdialog(title: str, text: str, timeout: int) -> Optional[str]:
    res = _run(["kdialog", "--title", title, "--warningyesnocancel", text, "--yes-label", LABELS[ONCE],
                "--no-label", LABELS[ALLOW], "--cancel-label", LABELS[ALWAYS]], timeout)
    if res is None:
        return None
    return {0: ONCE, 1: ALLOW, 2: ALWAYS}.get(res.returncode)


def ask_notify(title: str, text: str, timeout: int) -> Optional[str]:
    res = _run(["notify-send", "--urgency=critical", "--app-name=port.authority", "--icon=security-high", "--wait",
                f"--expire-time={timeout * 1000}", f"--action={ONCE}={LABELS[ONCE]}",
                f"--action={ALLOW}={LABELS[ALLOW]}", f"--action={ALWAYS}={LABELS[ALWAYS]}", title, text], timeout)
    if res is None:
        return None
    answer = res.stdout.strip()
    return answer if answer in LABELS else None


def pick_dialog(which: Callable[[str], Optional[str]] = shutil.which) -> Optional[Callable[[str, str, int], Optional[str]]]:
    for name, fn in (("zenity", ask_zenity), ("kdialog", ask_kdialog), ("notify-send", ask_notify)):
        if which(name):
            return fn
    return None


def prompt_text(prompt: dict) -> str:
    return (f"{prompt.get('body', '')}\n\nIt is paused until you choose. With no answer in "
            f"{prompt.get('timeout', 60)} seconds it is blocked.\n\n"
            "Allow: let it run, and allow this from now on.\n"
            "Block once: stop it now.\n"
            "Block permanently: stop it now and every time from now on.")


def run(client, dialog=None, *, once: bool = False, sleep: Callable[[float], None] = time.sleep) -> int:
    """Poll for prompts until interrupted. ``client`` is a ControlClient."""
    dialog = dialog or pick_dialog()
    if dialog is None:
        raise SystemExit("desktop-agent: no dialog program found (install zenity, kdialog or libnotify's notify-send)")
    failures = 0
    while True:
        try:
            prompt = client.call("runtime.prompt.next", wait=20)["prompt"]
            failures = 0
        except Exception as exc:  # noqa: BLE001 - the daemon may restart; keep trying, slowly
            msg = str(exc)
            if any(t in msg for t in ("admin role", "not authorized", "permission denied", "requires sudo")):
                raise SystemExit(f"desktop-agent: {msg}") from exc
            failures += 1
            log.debug("desktop-agent: %s", msg)
            if once:
                return 1
            sleep(min(60, 2 ** min(failures, 6)))
            continue
        if prompt:
            answer = dialog(prompt.get("title", "port.authority"), prompt_text(prompt), int(prompt.get("timeout", 60)))
            if answer:
                try:
                    client.call("runtime.prompt.answer", id=prompt["id"], answer=answer)
                except Exception as exc:  # noqa: BLE001 - already timed out on the daemon's side
                    log.debug("desktop-agent: answer not taken: %s", exc)
        if once:
            return 0
