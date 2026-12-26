"""Automatic installs (selfupdate.py): signatures, the waiting rules, install, health check and rollback."""
from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

from port_authority import ed25519
from port_authority.config import ConfigError, UpdatesConfig
from port_authority.netfetch import FetchError, FetchResult
from port_authority.selfupdate import (
    UpdateError,
    Updater,
    format_signify,
    load_release_keys,
    parse_sums,
    safe_extract,
    set_auto_install,
    verify_signed,
)
from port_authority.updates import UpdateChecker

SEED, KID = bytes(range(32)), b"testkey1"
KEYS = {KID: ed25519.public_key(SEED)}
REPO = "acme/pa"
DL = f"https://github.com/{REPO}/releases/download/v0.2.0/"
NOW = 1_800_000_000.0


def tarball(version="0.2.0", extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        files = {f"port-authority-{version}/pyproject.toml": f'[project]\nversion = "{version}"\n'.encode(),
                 f"port-authority-{version}/src/port_authority/__init__.py": f'__version__ = "{version}"\n'.encode(),
                 f"port-authority-{version}/packaging/systemd/port-authority.service": b"[Service]\nnew\n"}
        files.update(extra or {})
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class GitHub:
    def __init__(self, tag="v0.2.0", published="2027-01-14T00:00:00Z", body="", sign_with=SEED, blob=None):
        self.blob = blob if blob is not None else tarball(tag.lstrip("v"))
        name = f"port-authority-{tag.lstrip('v')}-full.tar.gz"
        self.sums = f"{hashlib.sha256(self.blob).hexdigest()}  ./{name}\n".encode()
        sig = ed25519.sign(sign_with, self.sums)
        self.files = {f"{DL}{name}": self.blob, f"{DL}SHA256SUMS": self.sums,
                      f"{DL}SHA256SUMS.sig": format_signify("sig", KID, sig).encode()}
        self.release = {"tag_name": tag, "published_at": published, "body": body, "name": tag,
                        "html_url": f"https://github.com/{REPO}/releases/{tag}",
                        "assets": [{"name": u.rsplit("/", 1)[1], "browser_download_url": u} for u in self.files]}
        self.calls = []

    def __call__(self, url, headers, timeout):
        self.calls.append(url)
        if url.endswith("/releases/latest"):
            return FetchResult(200, json.dumps(self.release).encode())
        if url in self.files:
            return FetchResult(200, self.files[url])
        raise FetchError("HTTP 404")


class Runner:
    """Records commands; pretends cp/pip/python work unless told otherwise."""

    def __init__(self, fail=()):
        self.cmds = []
        self.fail = set(fail)

    def __call__(self, cmd, **kw):
        self.cmds.append(cmd)
        text = " ".join(map(str, cmd))
        for f in self.fail:
            if f in text:
                return subprocess.CompletedProcess(cmd, 1, "", f"{f} broke")
        if cmd[0] == "cp":
            import shutil
            shutil.copytree(cmd[2], cmd[3], symlinks=True)
        if "--version" in cmd:
            src = Path(cmd[4]) if len(cmd) > 4 else None
            ver = "0.2.0"
            if src is not None and (src / "port_authority" / "__init__.py").exists():
                ver = (src / "port_authority" / "__init__.py").read_text().split('"')[1]
            return subprocess.CompletedProcess(cmd, 0, f"port.authority {ver}\n", "")
        if "pip" in cmd:
            (Path(cmd[0]).parent.parent / "installed").write_text("0.2.0")
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def env(tmp_path):
    prefix = tmp_path / "opt"
    (prefix / "venv" / "bin").mkdir(parents=True)
    (prefix / "venv" / "installed").write_text("0.1.1")
    units = tmp_path / "systemd"
    units.mkdir()
    (units / "port-authority.service").write_text("[Service]\nold\n")
    cfg = tmp_path / "etc" / "config.toml"
    cfg.parent.mkdir()
    cfg.write_text("")
    return tmp_path, prefix, units, cfg


def make(env, gh, runner=None, health=None, **cfg):
    tmp, prefix, units, cfg_path = env
    return Updater(UpdatesConfig(repo=REPO, **cfg), cfg_path, tmp / "state", fetch=gh, run=runner or Runner(),
                   clock=lambda: NOW, sleep=lambda s: None, prefix=prefix, systemd_dir=units,
                   ebpf_agent=tmp / "no-agent", keys=KEYS, current="0.1.1", method="installer",
                   health=health or (lambda v: None))


# ---------------------------------------------------------------------------------------- signatures
def test_signatures_and_pinned_key():
    data = b"abc  ./x\n"
    good = format_signify("c", KID, ed25519.sign(SEED, data))
    assert verify_signed(data, good, KEYS)
    assert not verify_signed(data + b" ", good, KEYS)
    assert not verify_signed(data, format_signify("c", b"otherkey", ed25519.sign(SEED, data)), KEYS)
    assert not verify_signed(data, format_signify("c", KID, ed25519.sign(bytes(32), data)), KEYS)
    assert not verify_signed(data, "garbage", KEYS)
    keys = load_release_keys()  # the key shipped in the package
    assert len(keys) == 1 and all(len(k) == 8 and len(v) == 32 for k, v in keys.items())


def test_rfc8032_vector():
    sk = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    assert ed25519.public_key(sk) == pk and ed25519.sign(sk, b"\x72") == sig and ed25519.verify(pk, b"\x72", sig)
    s_too_big = sig[:32] + (int.from_bytes(sig[32:], "little") + 2 ** 252 + 27742317777372353535851937790883648493
                            ).to_bytes(32, "little")
    assert not ed25519.verify(pk, b"\x72", s_too_big)


def test_parse_sums():
    h = "a" * 64
    assert parse_sums(f"{h}  ./port-authority-1.0.0-full.tar.gz\n{h} *pa-ebpf-linux-amd64\nnonsense\n{h}  ../x\n") == {
        "port-authority-1.0.0-full.tar.gz": h, "pa-ebpf-linux-amd64": h}


# ------------------------------------------------------------------------------------------ the rules
def test_installs_a_signed_release_after_the_delay(env):
    gh = GitHub(published="2027-01-14T00:00:00Z")  # NOW is 2027-01-15 08:00 UTC
    up = make(env, gh)
    res = up.run_once()
    assert res["outcome"] == "installed", res
    _, prefix, units, _ = env
    assert (prefix / "venv" / "installed").read_text() == "0.2.0"
    assert (prefix / "venv.prev" / "installed").read_text() == "0.1.1"
    assert (units / "port-authority.service").read_text() == "[Service]\nnew\n"
    assert up.last()["outcome"] == "installed" and up.last()["announced"] is False


def test_waits_for_new_releases_but_not_security_ones(env):
    res = make(env, GitHub(published="2027-01-15T07:00:00Z")).run_once()
    assert res["outcome"] == "waiting" and "published recently" in res["message"]
    res = make(env, GitHub(published="2027-01-15T07:00:00Z", body="Fixes a bypass. [security]")).run_once()
    assert res["outcome"] == "installed"


def test_off_switch_major_versions_and_channel(env):
    gh = GitHub()
    assert make(env, gh, auto_install=False).run_once()["outcome"] == "off" and gh.calls == []
    assert "enabled = false" in make(env, GitHub(), enabled=False).run_once()["message"]
    assert make(env, GitHub(), channel="security").run_once()["outcome"] == "waiting"
    big = GitHub(tag="v1.0.0")
    assert "major" in make(env, big).run_once()["message"]
    assert make(env, GitHub(tag="v0.1.1")).run_once()["outcome"] == "up_to_date"


def test_install_now_ignores_the_wait_but_never_the_signature(env):
    assert make(env, GitHub(published="2027-01-15T07:59:00Z"), auto_install=False).run_once(force=True)["outcome"] == "installed"
    res = make(env, GitHub(sign_with=bytes(32))).run_once(force=True)
    assert res["outcome"] == "refused"


def test_packages_and_containers_do_not_update_themselves(env):
    up = make(env, GitHub())
    up.method = "package"
    res = up.run_once()
    assert res["outcome"] == "skipped" and "package manager" in res["message"]


def test_unsigned_or_tampered_release_is_refused(env):
    _, prefix, _, _ = env
    gh = GitHub()
    del gh.files[DL + "SHA256SUMS.sig"]
    gh.release["assets"] = [a for a in gh.release["assets"] if a["name"] != "SHA256SUMS.sig"]
    res = make(env, gh).run_once()
    assert res["outcome"] == "failed" and "not signed" in res["message"]
    assert "0.2.0" not in make(env, gh).last()["failed_versions"]  # may still be being published: retry later

    gh = GitHub()
    gh.files[DL + "port-authority-0.2.0-full.tar.gz"] = tarball(extra={"port-authority-0.2.0/evil": b"x"})
    res = make(env, gh).run_once()
    assert res["outcome"] == "failed" and "checksum" in res["message"]
    assert (prefix / "venv" / "installed").read_text() == "0.1.1"

    gh = GitHub()
    gh.release["assets"][0]["browser_download_url"] = "https://evil.example/x.tar.gz"
    assert make(env, gh).run_once(force=True)["outcome"] == "failed"


def test_preflight_failure_changes_nothing(env):
    _, prefix, _, _ = env
    res = make(env, GitHub(), runner=Runner(fail=["check-config"])).run_once()
    assert res["outcome"] == "failed" and "configuration" in res["message"]
    assert (prefix / "venv" / "installed").read_text() == "0.1.1" and not (prefix / "venv.prev").exists()
    assert make(env, GitHub()).run_once()["outcome"] == "waiting"  # not retried every 6 hours


def test_failed_health_check_rolls_back(env):
    _, prefix, units, _ = env
    up = make(env, GitHub(), health=lambda v: "the service did not answer within 90s")
    res = up.run_once()
    assert res["outcome"] == "rolled_back" and "did not answer" in res["message"]
    assert (prefix / "venv" / "installed").read_text() == "0.1.1"
    assert (units / "port-authority.service").read_text() == "[Service]\nold\n"
    assert "0.2.0" in up.last()["failed_versions"]
    assert make(env, GitHub()).run_once()["outcome"] == "waiting"
    assert make(env, GitHub()).run_once(force=True)["outcome"] == "installed"


def test_failed_pip_install_rolls_back(env):
    _, prefix, _, _ = env
    res = make(env, GitHub(), runner=Runner(fail=["-m pip"])).run_once()
    assert res["outcome"] == "rolled_back"
    assert (prefix / "venv" / "installed").read_text() == "0.1.1"


def test_safe_extract_refuses_escapes(tmp_path):
    for name, kind in (("../evil", tarfile.REGTYPE), ("/etc/passwd", tarfile.REGTYPE),
                       ("p/link", tarfile.SYMTYPE), ("p/dev", tarfile.CHRTYPE)):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            ti = tarfile.TarInfo(name)
            ti.type = kind
            ti.linkname = "../../etc/shadow"
            tar.addfile(ti, io.BytesIO(b""))
        with pytest.raises(UpdateError):
            safe_extract(buf.getvalue(), tmp_path / "x")
    assert safe_extract(tarball(), tmp_path / "ok").name == "port-authority-0.2.0"


# ---------------------------------------------------------------------------------- config and daemon
def test_config_defaults_and_validation():
    c = UpdatesConfig()
    assert c.enabled and c.auto_install and c.repo == "adanglingpointer/port.authority" and c.delay == 86400
    for bad in ({"channel": "nightly"}, {"delay": "60d"}, {"repo": "a/.."}, {"enabled": True, "repo": ""}):
        with pytest.raises(ConfigError):
            UpdatesConfig(**bad)


def test_off_switch_file(tmp_path):
    from port_authority.config import load_config
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[general]\nstate_dir = "{tmp_path}"\n')
    set_auto_install(cfg, False)
    assert load_config(cfg).updates.auto_install is False
    set_auto_install(cfg, True)
    assert load_config(cfg).updates.auto_install is True


def test_daemon_announces_the_last_install_once(env):
    tmp, *_ = env
    up = make(env, GitHub(), health=lambda v: "the firewall table was not loaded")
    up.run_once()
    alerts = []
    checker = UpdateChecker(lambda: UpdatesConfig(repo=REPO), publish=lambda t, a: alerts.append(a),
                            result_path=lambda: tmp / "state" / "update-last.json")
    assert checker.announce_install()["title"] == "port.authority update rolled back"
    assert checker.announce_install() is None and len(alerts) == 1
    st = checker.status()
    assert st["last_install"]["outcome"] == "rolled_back" and st["auto_install"] is True


def test_release_key_script_round_trip(tmp_path):
    import sys
    script = Path(__file__).resolve().parent.parent / "scripts" / "release-key.py"
    pub = tmp_path / "k.pub"
    secret = subprocess.run([sys.executable, str(script), "generate", str(pub)], capture_output=True, text=True,
                            check=True).stdout
    sums = tmp_path / "SHA256SUMS"
    sums.write_text("x\n")
    env = {**os.environ, "RELEASE_SIGNING_KEY": secret}
    # signing with a key that is not pinned in the package is refused (hosts would reject the release)
    r = subprocess.run([sys.executable, str(script), "sign", str(sums)], env=env, capture_output=True, text=True)
    assert r.returncode == 1 and "release-keys.pub" in r.stderr
