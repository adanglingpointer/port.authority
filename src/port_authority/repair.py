# SPDX-License-Identifier: Apache-2.0
"""``port-authority doctor --repair``: look at, and restore by hand, the state files that were set aside.

The daemon never stops for a damaged state file: it renames it to ``<name>.damaged`` and carries on with the
previous version (``<name>.bak``) or with defaults (docs/resilience.md). This module is for afterwards:

* ``scan``    what is there, and which of it can still be read;
* ``restore`` put a ``.bak`` or ``.damaged`` file back in place. The file it replaces is kept as
  ``<name>.replaced-<time>``, so a restore can itself be undone. Only with the daemon stopped: a running
  daemon would overwrite the file at its next save;
* ``clean``   delete the ``.damaged`` and ``.replaced-*`` files once they are no longer wanted.

Nothing here guesses: a file that cannot be read is never put in place.
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from .fsutil import BAK_SUFFIX, DAMAGED_SUFFIX, TMP_SUFFIX

REPLACED = ".replaced-"
DB_NAME = "events.db"
SOURCES = {"bak": BAK_SUFFIX, "damaged": DAMAGED_SUFFIX}


class RepairError(ValueError):
    pass


def _is_db(name: str) -> bool:
    return name == DB_NAME or name.startswith(DB_NAME + ".")


def inspect_file(path: str) -> Tuple[bool, str]:
    """(readable, what it is) without changing anything."""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        return False, f"cannot be read: {exc.strerror or exc}"
    if os.path.isdir(path):
        return False, "a directory"
    if size == 0:
        return False, "empty"
    base = os.path.basename(path)
    if _is_db(base):
        from .store import quick_check
        problems = quick_check(path)
        if problems:
            return False, f"database with damage: {problems[0][:80]}"
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
            try:
                n = con.execute("SELECT count(*) FROM events").fetchone()[0]
            finally:
                con.close()
        except sqlite3.Error as exc:
            return False, f"database that cannot be read: {exc}"
        return True, f"sound database, {n} events"
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        if ".gz" in base:
            raw = gzip.decompress(raw)
        if base.split(".")[1:2] == ["jsonl"]:
            lines = [ln for ln in raw.splitlines() if ln.strip()]
            good = 0
            for ln in lines:
                try:
                    good += isinstance(json.loads(ln), dict)
                except ValueError:
                    pass
            return good > 0, f"{good} of {len(lines)} lines readable"
        data = json.loads(raw)
    except (OSError, EOFError, ValueError) as exc:
        return False, f"not readable ({type(exc).__name__})"
    if isinstance(data, dict):
        return True, f"readable, {len(data)} top-level entries"
    if isinstance(data, list):
        return True, f"readable, {len(data)} items"
    return False, f"readable but not a table or list ({type(data).__name__})"


def scan(state_dir: str) -> List[Dict[str, Any]]:
    """One row per state file that has a .bak, a .damaged or a .replaced-* next to it."""
    try:
        names = sorted(os.listdir(state_dir))
    except OSError as exc:
        raise RepairError(f"cannot read {state_dir}: {exc.strerror or exc}") from None
    rows: Dict[str, Dict[str, Any]] = {}

    def row(name: str) -> Dict[str, Any]:
        return rows.setdefault(name, {"name": name, "current": None, "bak": None, "damaged": None, "replaced": []})

    def describe(full: str) -> Dict[str, Any]:
        ok, what = inspect_file(full)
        st = os.stat(full)
        return {"path": full, "readable": ok, "what": what, "size": st.st_size, "mtime": st.st_mtime}
    for name in names:
        full = os.path.join(state_dir, name)
        if name.endswith(TMP_SUFFIX) or name.endswith(("-wal", "-shm")) or os.path.islink(full):
            continue
        if name.endswith(BAK_SUFFIX):
            row(name[:-len(BAK_SUFFIX)])["bak"] = describe(full)
        elif name.endswith(DAMAGED_SUFFIX):
            row(name[:-len(DAMAGED_SUFFIX)])["damaged"] = describe(full)
        elif REPLACED in name:
            row(name.split(REPLACED)[0])["replaced"].append(describe(full))
    for name, r in rows.items():
        full = os.path.join(state_dir, name)
        r["current"] = describe(full) if os.path.exists(full) else None
        r["suggestion"] = _suggest(r)
    return [rows[k] for k in sorted(rows)]


def _suggest(r: Dict[str, Any]) -> str:
    cur, bak, dam = r["current"], r["bak"], r["damaged"]
    if dam is None:
        return ""  # only the routine previous version is there: nothing happened
    if dam["readable"] and (cur is None or not cur["readable"]):
        return f"--restore {r['name']} --from damaged"
    if (cur is None or not cur["readable"]) and bak and bak["readable"]:
        return f"--restore {r['name']}"
    if dam["readable"]:
        return (f"the set-aside file is readable after all: compare it with the current one, then "
                f"--restore {r['name']} --from damaged, or --clean")
    return "nothing more can be read from the set-aside file: --clean when you have looked"


def restore(state_dir: str, name: str, source: str = "bak", daemon_running: bool = False,
            now: Optional[float] = None) -> Dict[str, Any]:
    if daemon_running:
        raise RepairError("stop the daemon first (sudo systemctl stop port-authority): while it runs it writes its "
                          "own version of this file at the next save")
    if source not in SOURCES:
        raise RepairError("--from must be bak or damaged")
    if os.sep in name or name.startswith(".") or name.endswith((BAK_SUFFIX, DAMAGED_SUFFIX)) or REPLACED in name:
        raise RepairError("give the plain file name, for example lists.json")
    target = os.path.join(state_dir, name)
    src = target + SOURCES[source]
    if not os.path.isfile(src) or os.path.islink(src):
        raise RepairError(f"there is no {os.path.basename(src)} in {state_dir}")
    ok, what = inspect_file(src)
    if not ok:
        raise RepairError(f"{os.path.basename(src)} is {what}: it is not put in place")
    kept = None
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now if now is not None else time.time()))
    if os.path.lexists(target):
        kept = f"{target}{REPLACED}{stamp}"
        os.replace(target, kept)
        for suffix in ("-wal", "-shm"):  # a database's side files belong to the file being replaced
            if _is_db(name) and os.path.exists(target + suffix):
                os.replace(target + suffix, kept + suffix)
    tmp = f"{target}.{os.getpid()}.restore{TMP_SUFFIX}"
    try:
        shutil.copy2(src, tmp)
        with open(tmp, "rb") as fh:
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if kept:
            os.replace(kept, target)  # put back what was there
        raise
    return {"restored": target, "from": src, "content": what, "previous_kept_as": kept}


def clean(state_dir: str) -> List[str]:
    """Delete the set-aside and replaced files (not the .bak files: those are the running safety net)."""
    removed = []
    for name in sorted(os.listdir(state_dir)):
        full = os.path.join(state_dir, name)
        base = name[:-4] if name.endswith(("-wal", "-shm")) else name
        if (base.endswith(DAMAGED_SUFFIX) or REPLACED in base) and not os.path.islink(full):
            if os.path.isdir(full):
                shutil.rmtree(full)
            else:
                os.unlink(full)
            removed.append(name)
    return removed


def render(rows: List[Dict[str, Any]], state_dir: str) -> str:
    def line(label: str, d: Optional[Dict[str, Any]]) -> str:
        if d is None:
            return f"    {label:<10} (none)"
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(d["mtime"]))
        return f"    {label:<10} {'ok ' if d['readable'] else 'BAD'} {d['what']}  ({d['size']} bytes, {when})"
    touched = [r for r in rows if r["damaged"] or r["replaced"]]
    if not touched:
        return (f"No state file in {state_dir} was set aside. {sum(1 for r in rows if r['bak'])} file(s) have a "
                f"previous version (.bak) as a matter of routine.")
    out = [f"State files in {state_dir} that were set aside:"]
    for r in touched:
        out.append(f"  {r['name']}")
        out.append(line("current", r["current"]))
        out.append(line("previous", r["bak"]))
        out.append(line("set aside", r["damaged"]))
        for rep in r["replaced"]:
            out.append(line("replaced", rep))
        if r["suggestion"]:
            out.append(f"    -> port-authority doctor --repair {r['suggestion']}"
                       if r["suggestion"].startswith("--") else f"    -> {r['suggestion']}")
    out.append("Restoring needs the daemon stopped. --clean deletes the set-aside and replaced files.")
    return "\n".join(out)
