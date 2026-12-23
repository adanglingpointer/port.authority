"""Secret storage: LLM API keys, alert webhook URLs / bot tokens / SMTP passwords, and the fleet key.

The secrets file has one table per kind::

    [api_keys]        anthropic = "sk-ant-..."
    [alert_secrets]   slack_ops = "https://hooks.slack.com/services/..."
    [fleet]           key = "64 hex chars"

Lookup order for a provider's key (first hit wins):

1. ``PA_<PROVIDER>_API_KEY`` environment variable
2. systemd credential ``$CREDENTIALS_DIRECTORY/<provider>_api_key`` (``LoadCredential=``)
3. ``[api_keys]`` table in the secrets file (default ``/etc/port-authority/secrets.toml``, mode 0600)
4. the provider's conventional variable (``ANTHROPIC_API_KEY``, ``OPENAI_API_KEY``, ``GEMINI_API_KEY``)

Keys are never written to logs, never returned over the control socket (only masked),
and never accepted on the command line (where they would be visible in ``ps``).
"""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Union

from .config import DEFAULT_SECRETS_PATH, PROVIDERS

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

CONVENTIONAL_ENV = {
    "anthropic": ["ANTHROPIC_API_KEY"],
    "openai": ["OPENAI_API_KEY"],
    "gemini": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    "openai_compatible": [],
    "ollama": [],
}

_HEADER = (
    "# port.authority secrets. Keep this file owned by root with mode 0600.\n"
    "# Manage with: sudo port-authority llm set-key <provider>\n"
)


class SecretsError(ValueError):
    pass


def _check_provider(provider: str) -> None:
    if provider not in PROVIDERS:
        raise SecretsError(f"unknown provider {provider!r}; expected one of {', '.join(PROVIDERS)}")


TABLES = ("api_keys", "alert_secrets", "fleet", "integrations")  # integrations: proxy, edge, VirusTotal ...


def read_all(path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> Dict[str, Dict[str, str]]:
    p = Path(path)
    if not p.is_file():
        # Missing, or a directory: container runtimes create an empty directory when a file that does not
        # exist is mounted. No secrets then; permission_warnings() and doctor say why.
        return {}
    try:
        with open(p, "rb") as fh:
            data = tomllib.load(fh)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        # The message names a position, never the content of the file.
        raise SecretsError(f"{p} cannot be read as TOML ({type(exc).__name__}: {str(exc)[:80]}). Fix the file, or "
                           f"move it away and set your keys again.") from None
    out: Dict[str, Dict[str, str]] = {}
    for table in TABLES:
        values = data.get(table, {})
        if isinstance(values, dict):
            out[table] = {k: str(v) for k, v in values.items() if isinstance(v, str) and v}
    return out


def read_secrets(path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> Dict[str, str]:
    return read_all(path).get("api_keys", {})


def unreadable_reason(path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> Optional[str]:
    """Why the secrets file cannot be used, or None when it is fine or simply not there."""
    try:
        read_all(path)
    except SecretsError as exc:
        return str(exc)
    except OSError as exc:
        return f"{path} cannot be read: {exc.strerror or exc}"
    return None


def get_secret(table: str, name: str, path: Union[str, Path] = DEFAULT_SECRETS_PATH, strict: bool = False) -> Optional[str]:
    """Look up a non-LLM secret. Env override: PA_SECRET_<TABLE>_<NAME> (upper-case)."""
    env = os.environ.get(f"PA_SECRET_{table.upper()}_{name.upper()}")
    if env:
        return env.strip()
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir:
        cred = Path(cred_dir) / f"{table}_{name}"
        if cred.is_file():
            return cred.read_text().strip() or None
    try:
        return read_all(path).get(table, {}).get(name)
    except (OSError, SecretsError):
        if strict:
            # For secrets that guard a door: "the file is unreadable" must not be taken for "no secret was set".
            raise SecretsError(f"the secrets file cannot be read, so [{table}] {name} is unknown") from None
        return None


def _validate(table: str, name: str, value: str) -> str:
    if table not in TABLES:
        raise SecretsError(f"unknown secrets table {table!r}")
    if table == "api_keys":
        _check_provider(name)
    elif not (name and all(c.isalnum() or c in "_-" for c in name) and len(name) <= 64):
        raise SecretsError("secret names may only contain letters, digits, '-' and '_'")
    value = (value or "").strip()
    if not value:
        raise SecretsError("secret value is empty")
    if any(c in value for c in "\r\n\x00") or len(value) > 4096:
        raise SecretsError("secret contains invalid characters or is too long")
    return value


def set_secret(table: str, name: str, value: str, path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> None:
    value = _validate(table, name, value)
    p = Path(path)
    data = read_all(p)
    data.setdefault(table, {})[name] = value
    _write(p, data)


def delete_secret(table: str, name: str, path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> bool:
    p = Path(path)
    data = read_all(p)
    if name not in data.get(table, {}):
        return False
    del data[table][name]
    _write(p, data)
    return True


def get_api_key(provider: str, path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> Optional[str]:
    _check_provider(provider)
    env = os.environ.get(f"PA_{provider.upper()}_API_KEY")
    if env:
        return env.strip()
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir:
        cred = Path(cred_dir) / f"{provider}_api_key"
        if cred.is_file():
            value = cred.read_text().strip()
            if value:
                return value
    stored: Optional[str]
    try:
        stored = read_secrets(path).get(provider)
    except (OSError, SecretsError):
        stored = None
    if stored:
        return stored.strip()
    for name in CONVENTIONAL_ENV.get(provider, []):
        if os.environ.get(name):
            return os.environ[name].strip()
    return None


def key_source(provider: str, path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> Optional[str]:
    """Describe where a key came from, without revealing it."""
    if os.environ.get(f"PA_{provider.upper()}_API_KEY"):
        return f"env:PA_{provider.upper()}_API_KEY"
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir and (Path(cred_dir) / f"{provider}_api_key").is_file():
        return "systemd-credential"
    try:
        if read_secrets(path).get(provider):
            return f"file:{path}"
    except (OSError, SecretsError):
        pass
    for name in CONVENTIONAL_ENV.get(provider, []):
        if os.environ.get(name):
            return f"env:{name}"
    return None


def _write(path: Path, data: Dict[str, Dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [_HEADER]
    for table in TABLES:
        values = data.get(table, {})
        if not values and table != "api_keys":
            continue
        lines.append(f"[{table}]")
        for name in sorted(values):
            lines.append(f"{name} = {json.dumps(values[name])}")
        lines.append("")
    content = "\n".join(lines)
    fd, tmp = tempfile.mkstemp(prefix=".secrets.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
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


def set_api_key(provider: str, key: str, path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> None:
    _check_provider(provider)
    set_secret("api_keys", provider, key, path)


def delete_api_key(provider: str, path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> bool:
    _check_provider(provider)
    return delete_secret("api_keys", provider, path)


def mask(key: Optional[str]) -> str:
    if not key:
        return "(not set)"
    if len(key) <= 12:
        return "****"
    return f"{key[:4]}…{key[-4:]}"


def permission_warnings(path: Union[str, Path] = DEFAULT_SECRETS_PATH) -> List[str]:
    p = Path(path)
    if not p.exists():
        return []
    if p.is_dir():
        return [f"{p} is a directory, not a file (a container mount of a file that does not exist?): "
                f"no secrets are loaded"]
    try:
        read_all(p)
    except SecretsError as exc:
        return [f"{exc} Until then no secrets are loaded."]
    except OSError:
        pass
    st = p.stat()
    warnings = []
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        warnings.append(f"{p} is accessible by group/others (mode {oct(st.st_mode & 0o777)}); run: chmod 600 {p}")
    if st.st_uid != 0:
        warnings.append(f"{p} is not owned by root (uid {st.st_uid})")
    return warnings
