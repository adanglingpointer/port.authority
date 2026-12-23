"""Resource profile: turn the heavier features down on small servers.

``[general] profile = "auto"`` (default) picks **lite** when the host has about 1 GB of RAM or less, or a
single CPU with about 2 GB or less; otherwise **full**. ``"lite"`` and ``"full"`` force it.

The lite profile only changes settings that are still at their default, so anything you set yourself in
config.toml wins. The detection engine itself (signatures and the built-in model) is small and stays on.
The choices below are conservative defaults, not measurements of each feature on small hardware.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

# (section, field, lite value, what it means)
LITE: List[Tuple[str, str, Any, str]] = [
    ("fim", "realtime", False, "file integrity: periodic scans only, no per-directory watches"),
    ("fim", "scan_interval", 12 * 3600, "file integrity: full scan every 12h instead of 6h"),
    ("malware", "scan_interval", 24 * 3600, "malware scan once a day instead of every 6h"),
    ("malware", "max_content_bytes", 1024 * 1024, "malware scan reads the first 1 MB of each file instead of 4 MB"),
    ("memory", "interval", 120, "memory-map scans every 2 min instead of every 30s"),
    ("memory", "max_processes", 100, "memory-map scans cover at most 100 processes"),
    ("engine", "model_max_chars", 512, "the built-in model reads the first 512 characters of a request instead of 1024"),
]


def detect(meminfo: str = "/proc/meminfo") -> Tuple[Optional[int], int]:
    """(RAM in MB or None if unknown, CPU count)."""
    ram = None
    try:
        with open(meminfo) as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    ram = int(line.split()[1]) // 1024
                    break
    except (OSError, ValueError, IndexError):
        pass
    return ram, os.cpu_count() or 1


def choose(setting: str, ram_mb: Optional[int], cpus: int) -> str:
    if setting in ("full", "lite"):
        return setting
    if ram_mb is None:
        return "full"
    return "lite" if ram_mb <= 1200 or (cpus <= 1 and ram_mb <= 2200) else "full"


def apply_profile(cfg, ram_mb: Optional[int] = None, cpus: Optional[int] = None) -> Dict[str, Any]:
    """Adjust ``cfg`` in place for the chosen profile and say what was changed."""
    from .config import Config
    if ram_mb is None and cpus is None:
        ram_mb, cpus = detect()
    profile = choose(cfg.general.profile, ram_mb, cpus or 1)
    changes: List[str] = []
    notes: List[str] = []
    if profile == "lite":
        defaults = Config()
        for section, name, value, meaning in LITE:
            sec = getattr(cfg, section)
            if getattr(sec, name) == getattr(getattr(defaults, section), name):  # untouched by the admin
                setattr(sec, name, value)
                changes.append(meaning)
        if cfg.crs.enabled:
            notes.append("OWASP CRS is on: it costs a few milliseconds of CPU per request; consider paranoia_level 1 "
                         "or using it only behind the proxy hook")
        if cfg.llm.enabled and cfg.llm.provider == "ollama":
            notes.append("a local LLM (ollama) needs several GB of RAM: point llm.base_url at another machine or "
                         "use a hosted provider")
    return {"profile": profile, "setting": cfg.general.profile, "ram_mb": ram_mb, "cpus": cpus, "changes": changes,
            "notes": notes}
