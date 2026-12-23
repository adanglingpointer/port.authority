# SPDX-License-Identifier: Apache-2.0
"""Writing state files so that a crash, a power cut or two threads saving at once cannot leave a
half-written or missing file.

Reading is just as careful: ``load_state`` never raises for a missing, empty, truncated or wrongly shaped
file. The damaged file is kept as ``<name>.damaged`` for a look, a warning is logged and shown by
``port-authority status``, and the caller starts from its defaults (or from the previous version, for the
few files that keep a ``.bak``). One bad file must not keep an intrusion-prevention service from starting.

Every save goes to its own temporary file next to the target (unique per process, thread and call), is
flushed to disk, and then replaces the target in one step. Two savers at the same moment both succeed; the
file is always one complete version. A fixed name such as ``state.json.tmp`` is not safe: the second saver
truncates the first one's file, and one of the two renames fails.
"""

from __future__ import annotations

import gzip
import itertools
import json
import logging
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Union

log = logging.getLogger("port_authority.state")

_counter = itertools.count()
_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
TMP_SUFFIX = ".tmp"


def atomic_write(path: str, data: Union[str, bytes], mode: int = 0o600, backup: bool = False,
                 what: Optional[str] = None) -> bool:
    """Replace ``path`` with ``data``. Raises OSError; the old file is untouched when it does.
    ``backup`` keeps the version being replaced as ``<path>.bak`` (see ``load_state(backup=True)``).

    With ``what`` (a name for people, e.g. "allow/deny/ban lists") the write is a *state save*: if the disk is
    full or read-only, nothing is raised. The content is remembered as the version that should be on disk,
    ``save_problems()`` reports it, and ``retry_pending()`` (the daemon calls it every few seconds) writes it
    once that works again. Returns False in that case."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    path = os.fspath(path)
    if what is not None:
        try:
            atomic_write(path, data, mode, backup)
        except OSError as exc:
            _save_failed(what, path, exc, data, mode, backup)
            return False
        _save_worked(path)
        return True
    stem = f"{path}.{os.getpid()}.{threading.get_ident()}.{next(_counter)}"
    tmp = stem + TMP_SUFFIX
    fd = os.open(tmp, _FLAGS, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if backup:
            spare = stem + ".bak" + TMP_SUFFIX
            try:  # a second name for the current file, moved into place in one step
                os.link(path, spare)
                os.replace(spare, path + BAK_SUFFIX)
            except OSError:
                pass  # first save, or a filesystem without hard links: no backup this time
            finally:
                # rename() does nothing when both names already are the same file, and then the first name
                # stays: two threads saving at once each made a name for the same current file
                try:
                    os.unlink(spare)
                except OSError:
                    pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return True


def atomic_write_json(path: str, obj: Any, mode: int = 0o600, backup: bool = False, what: Optional[str] = None,
                      **dump_args: Any) -> bool:
    """Serialise first, then write: a value that cannot be serialised leaves the old file as it was."""
    return atomic_write(path, json.dumps(obj, **dump_args), mode, backup, what)


# ---------------------------------------------------------------------------------------------- saves that failed
# path -> what should be on disk and why it is not. Only the newest version per file is kept.
_pending: Dict[str, Dict[str, Any]] = {}
_pending_lock = threading.Lock()


def _save_failed(what: str, path: str, exc: OSError, data: Optional[bytes] = None, mode: int = 0o600,
                 backup: bool = False) -> None:
    now = time.time()
    with _pending_lock:
        entry = _pending.get(path)
        first = entry is None
        if entry is None:
            entry = _pending[path] = {"what": what, "path": path, "since": now, "failures": 0}
        entry.update(error=exc.strerror or str(exc), errno=exc.errno, last=now, data=data, mode=mode, backup=backup)
        entry["failures"] += 1
    if first and data is None:
        log.error("%s: cannot write to %s (%s); records are being lost until that works again", what, path,
                  exc.strerror or exc)
    elif first:
        log.error("%s: cannot save %s (%s). The running daemon keeps the current state and saves it as soon as "
                  "that works again; a restart before then loses the changes made since.", what, path,
                  exc.strerror or exc)


def _save_worked(path: str) -> None:
    with _pending_lock:
        entry = _pending.pop(path, None)
        if _pending:
            # A record that could not be appended has nothing to retry. Once a save next to it works, the
            # disk is writable again, so it stops being reported.
            folder = os.path.dirname(path)
            for other in [p for p, e in _pending.items() if e.get("data") is None and os.path.dirname(p) == folder]:
                del _pending[other]
    if entry is not None:
        log.warning("%s: saving %s works again (it failed for %d seconds)", entry["what"], path,
                    int(time.time() - entry["since"]))


def note_save_failure(what: str, path: str, exc: OSError) -> None:
    """For writes that cannot be retried later as a whole file (an appended line): report only."""
    _save_failed(what, path, exc)


def note_save_ok(path: str) -> None:
    _save_worked(path)


def retry_pending() -> int:
    """Try the saves that failed again, with the newest content of each. Returns how many are still failing."""
    with _pending_lock:
        stale = [p for p, e in _pending.items() if e.get("data") is None and e["last"] < time.time() - 600]
        for p in stale:  # an append that failed a while ago and has not been tried since: nothing to retry
            del _pending[p]
        todo = [dict(e) for e in _pending.values() if e.get("data") is not None]
    for e in todo:
        with _pending_lock:
            current = _pending.get(e["path"])
            if current is None or current.get("data") is not e["data"]:
                continue  # saved meanwhile, or a newer version is pending and will be tried next round
        atomic_write(e["path"], bytes(e["data"] or b""), e["mode"], e["backup"], what=e["what"])
    with _pending_lock:
        return len(_pending)


def save_problems() -> List[Dict[str, Any]]:
    """State that is not on disk right now (shown by ``status``)."""
    with _pending_lock:
        return [{k: e[k] for k in ("what", "path", "error", "since", "failures")} for e in _pending.values()]


# ---------------------------------------------------------------------------------------------- reading
# What reading and checking a state file can raise. json.JSONDecodeError and UnicodeDecodeError are
# ValueErrors; a bad gzip stream is an OSError or EOFError; a wrong shape shows up as the rest.
STATE_ERRORS = (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, EOFError)
BAK_SUFFIX = ".bak"
DAMAGED_SUFFIX = ".damaged"
_problems: List[Dict[str, Any]] = []
_problems_lock = threading.Lock()


def state_problems() -> List[Dict[str, Any]]:
    """State files found damaged since this process started (shown by ``status`` and ``doctor``)."""
    with _problems_lock:
        return [dict(p) for p in _problems]


def set_aside(path: str, what: str, exc: BaseException, recovered: bool = False) -> None:
    """Keep a damaged state file for a look, and say so once. Never raises."""
    kept = path + DAMAGED_SUFFIX
    try:
        os.replace(path, kept)
    except OSError:
        kept = ""
    reason = f"{type(exc).__name__}: {exc}"[:200]
    how = "the previous version was used instead" if recovered else "starting without it"
    log.warning("%s: %s is damaged (%s); %s.%s", what, path, reason, how,
                f" The damaged file was kept as {kept}." if kept else "")
    with _problems_lock:
        _problems.append({"what": what, "path": path, "reason": reason, "kept_as": kept or None,
                          "recovered": recovered, "ts": time.time()})
        del _problems[:-50]


def _read_json(path: str, gz: bool, kind: type, parse: Optional[Callable[[Any], Any]]) -> Any:
    with open(path, "rb") as fh:
        raw = fh.read()
    if gz:
        raw = gzip.decompress(raw)
    data = json.loads(raw)
    if not isinstance(data, kind):
        raise ValueError(f"expected a JSON {'object' if kind is dict else kind.__name__}, found {type(data).__name__}")
    return parse(data) if parse is not None else data


def load_state(path: Optional[str], what: str, parse: Optional[Callable[[Any], Any]] = None, *,
               kind: type = dict, gz: bool = False, backup: bool = False) -> Any:
    """Read a JSON state file. Returns ``parse(data)`` (or the data), or None when the file is missing or
    damaged. ``parse`` checks the shape and may raise any of STATE_ERRORS. Never raises itself."""
    if not path:
        return None
    try:
        return _read_json(path, gz, kind, parse)
    except FileNotFoundError:
        if not (backup and os.path.isfile(path + BAK_SUFFIX)):
            return None
        first: BaseException = FileNotFoundError("the file is gone but its backup is there")
    except STATE_ERRORS as exc:
        first = exc
    if backup:
        try:
            value = _read_json(path + BAK_SUFFIX, gz, kind, parse)
        except STATE_ERRORS:
            pass
        else:
            set_aside(path, what, first, recovered=True)
            return value
    set_aside(path, what, first)
    return None


def need(value: Any, kind: Any, name: str = "value") -> Any:
    """Shape check for parse functions: ``need(data.get("rules", []), list, "rules")``."""
    if not isinstance(value, kind):
        raise TypeError(f"{name}: unexpected {type(value).__name__}")
    return value


def need_all(values: Any, kind: Any, name: str = "value") -> Any:
    """Every item of a list, or every value of a dict, has the type."""
    for v in (values.values() if isinstance(values, dict) else values):
        if not isinstance(v, kind):
            raise TypeError(f"{name}: unexpected {type(v).__name__} item")
    return values


def unlink_quietly(path: Optional[str]) -> None:
    """Delete a file that may already be gone (two commands clearing the same thing at once)."""
    if path:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def remove_stale_tmp(directory: str) -> int:
    """Delete temporary files a killed process left behind (called once at start, before anything saves)."""
    removed = 0
    try:
        names = os.listdir(directory)
    except OSError:
        return 0
    for name in names:
        if name.endswith(TMP_SUFFIX) and name.count(".") >= 4:  # ours: <file>.<pid>.<thread>.<n>.tmp
            full = os.path.join(directory, name)
            try:
                if os.path.isfile(full) and not os.path.islink(full):
                    os.unlink(full)
                    removed += 1
            except OSError:
                pass
    return removed
