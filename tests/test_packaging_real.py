"""Checks of the shipped packaging with the real tools, where they are installed (CI installs them).

* systemd unit files and every drop-in: ``systemd-analyze verify`` against the host's own target files.
* Kubernetes manifests: strict validation against the official API schemas (``pip install kubernetes-validate``),
  the example policy against our own CRD schema, and the ConfigMap's config.toml through our config loader.

The live checks that need a running service are separate scripts: tests/live/crowdsec_live.py (a real
CrowdSec Local API), tests/live/dos_live.py (nftables in a network namespace), agent/test/shields_live_test.py.
"""

import glob
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNITS = os.path.join(ROOT, "packaging", "systemd")
DROPINS = sorted(glob.glob(os.path.join(UNITS, "port-authority.service.d", "*.conf")))
K8S = os.path.join(ROOT, "deploy", "kubernetes")
SYSTEM_UNITS = "/usr/lib/systemd/system"


def _unit_root(tmp_path, dropins):
    root = tmp_path / "root"
    etc = root / "etc" / "systemd" / "system"
    etc.mkdir(parents=True)
    (root / "usr" / "lib" / "systemd").mkdir(parents=True)
    shutil.copytree(SYSTEM_UNITS, root / "usr" / "lib" / "systemd" / "system", symlinks=True)
    exe = root / "opt" / "port-authority" / "venv" / "bin"
    exe.mkdir(parents=True)
    (exe / "port-authority").write_text("#!/bin/sh\n")
    (exe / "port-authority").chmod(0o755)
    (root / "bin").mkdir()
    shutil.copy("/bin/kill", root / "bin" / "kill")
    for unit in glob.glob(os.path.join(UNITS, "*.service")):
        shutil.copy(unit, etc)
    if dropins:
        d = etc / "port-authority.service.d"
        d.mkdir()
        for f in dropins:
            shutil.copy(f, d)
    return str(root)


def _verify(root, *units):
    r = subprocess.run(["systemd-analyze", "verify", f"--root={root}", *units],
                       capture_output=True, text=True, timeout=120)
    # Lines about other units of the host are not ours to fix.
    return [line for line in (r.stdout + r.stderr).splitlines() if "port-authority" in line]


needs_systemd = pytest.mark.skipif(not shutil.which("systemd-analyze") or not os.path.isdir(SYSTEM_UNITS),
                                   reason="systemd-analyze is not installed")


@needs_systemd
def test_units_pass_systemd_verify(tmp_path):
    assert _verify(_unit_root(tmp_path, []), "port-authority.service", "port-authority-hub.service") == []


@needs_systemd
@pytest.mark.parametrize("dropin", DROPINS + ["ALL"], ids=lambda p: os.path.basename(p))
def test_dropins_pass_systemd_verify(tmp_path, dropin):
    chosen = DROPINS if dropin == "ALL" else [dropin]
    assert chosen
    assert _verify(_unit_root(tmp_path, chosen), "port-authority.service") == []


@needs_systemd
def test_unit_sandbox_score_does_not_get_worse(tmp_path):
    """systemd's own exposure score (0 = locked down, 10 = wide open). The base unit must stay in the
    "OK" band; with every optional drop-in (eBPF, XDP, hot patches ...) it may be looser but not "UNSAFE"."""
    def score(dropins):
        r = subprocess.run(["systemd-analyze", "security", f"--root={_unit_root(tmp_path / str(len(dropins)), dropins)}",
                            "--offline=true", "port-authority.service"], capture_output=True, text=True, timeout=120)
        line = [x for x in r.stdout.splitlines() if "Overall exposure level" in x]
        if not line:
            pytest.skip("this systemd cannot score units offline")
        return float(line[0].split(":")[1].split()[0])
    assert score([]) <= 4.0
    assert score(DROPINS) <= 6.0


def _manifests():
    yaml = pytest.importorskip("yaml")
    out = []
    for path in sorted(glob.glob(os.path.join(K8S, "*.yaml"))):
        with open(path) as fh:
            out += [(os.path.basename(path), doc) for doc in yaml.safe_load_all(fh) if doc]
    return out


def test_kubernetes_manifests_match_the_official_schemas():
    kv = pytest.importorskip("kubernetes_validate")
    version = kv.utils.latest_version()
    checked = 0
    for name, doc in _manifests():
        if doc["kind"] in ("Kustomization", "PortAuthorityPolicy"):
            continue  # not part of the Kubernetes API itself; the policy is checked against our CRD below
        kv.validate(doc, version, strict=True)
        checked += 1
    assert checked >= 7


def test_kustomization_lists_existing_files():
    docs = dict(_manifests())
    for res in docs["kustomization.yaml"]["resources"]:
        assert os.path.exists(os.path.join(K8S, res)), res


def test_example_policy_matches_our_crd_schema():
    jsonschema = pytest.importorskip("jsonschema")
    docs = dict(_manifests())
    crd, policy = docs["crd.yaml"], docs["policy.example.yaml"]
    version = crd["spec"]["versions"][0]
    assert policy["apiVersion"] == f"{crd['spec']['group']}/{version['name']}"
    assert policy["kind"] == crd["spec"]["names"]["kind"]
    jsonschema.validate(policy, version["schema"]["openAPIV3Schema"])
    bad = dict(policy, spec=dict(policy["spec"], unknownField=1))
    if version["schema"]["openAPIV3Schema"]["properties"]["spec"].get("additionalProperties") is False:
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, version["schema"]["openAPIV3Schema"])


def test_configmap_config_loads(tmp_path):
    from port_authority.config import load_config
    docs = dict(_manifests())
    data = docs["configmap.yaml"]["data"]
    name = next(k for k in data if k.endswith(".toml"))
    path = tmp_path / "config.toml"
    path.write_text(data[name])
    cfg = load_config(str(path))
    assert cfg.general.mode in ("monitor", "selective", "enforce")


def test_daemonset_command_lines_are_valid_for_the_cli():
    """The DaemonSet once started the container with a command that does not exist ("run")."""
    from port_authority.cli import build_parser
    docs = dict(_manifests())
    container = docs["daemonset.yaml"]["spec"]["template"]["spec"]["containers"][0]
    mounts = {m["mountPath"]: m for m in container["volumeMounts"]}
    parser = build_parser()
    args = parser.parse_args(container["args"])          # exits (SystemExit) on an unknown command or option
    assert args.command == "daemon"
    assert args.config in mounts                         # the ConfigMap file is mounted where --config points
    assert os.path.dirname(args.secrets) in mounts and "subPath" not in mounts[os.path.dirname(args.secrets)]
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert env["PA_CONFIG"] == args.config and env["PA_SECRETS"] == args.secrets   # kubectl exec sees the same files
    probe = container["livenessProbe"]["exec"]["command"]
    assert probe[0] == "port-authority" and parser.parse_args(probe[1:]).command == "status"
    # the Docker image's own default command must be valid too
    dockerfile = open(os.path.join(ROOT, "packaging", "docker", "Dockerfile")).read()
    import json
    cmd = json.loads(next(line for line in dockerfile.splitlines() if line.startswith("CMD "))[4:])
    assert parser.parse_args(cmd).command == "daemon"


def test_secrets_path_that_is_a_directory_is_not_a_crash(tmp_path):
    """Mounting a file that does not exist gives an empty directory in Docker and Kubernetes."""
    from port_authority import secrets
    d = tmp_path / "secrets.toml"
    d.mkdir()
    assert secrets.read_all(d) == {} and secrets.get_api_key("anthropic", d) is None
    assert secrets.get_secret("integrations", "crowdsec_bouncer_key", d) is None
    assert "is a directory" in secrets.permission_warnings(d)[0]
