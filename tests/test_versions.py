"""Every place that states the release version must agree, so a release can't ship a stale one."""

from __future__ import annotations

import re
from pathlib import Path

import port_authority

ROOT = Path(__file__).resolve().parent.parent


def test_ebpf_agent_reports_the_package_version():
    go = (ROOT / "agent" / "main.go").read_text(encoding="utf-8")
    m = re.search(r'^var version = "([^"]+)"', go, re.M)
    assert m, "agent/main.go no longer declares `var version`"
    assert m.group(1) == port_authority.__version__
