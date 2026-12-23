import json
import os
import stat
import threading

import pytest

from port_authority.auth import ROLE_ADMIN, ROLE_VIEWER, Authorizer
from port_authority.config import AuthConfig
from port_authority.control.client import ControlClient, ControlError, DaemonUnavailable
from port_authority.control.server import ControlServer
from port_authority.secrets import delete_api_key, get_api_key, mask, set_api_key

USERS = {
    0: ("root", []),
    1000: ("alice", ["port-authority-admin", "port-authority"]),
    1001: ("bob", ["port-authority"]),
    1002: ("mallory", ["users"]),
}


def lookup(uid, gid):
    return USERS[uid]


def test_roles():
    auth = Authorizer(AuthConfig(), lookup)
    assert auth.identify(0, 0).role == ROLE_ADMIN and auth.identify(0, 0).is_root
    assert auth.identify(1000, 1000).role == ROLE_ADMIN
    assert auth.identify(1001, 1001).role == ROLE_VIEWER
    assert auth.identify(1002, 1002).role is None


def test_permission_checks():
    auth = Authorizer(AuthConfig(), lookup)
    alice, bob, mallory, root = (auth.identify(u, u) for u in (1000, 1001, 1002, 0))
    assert auth.check(bob, "status", ROLE_VIEWER) is None
    assert "admin" in auth.check(bob, "deny.add", ROLE_ADMIN)
    assert auth.check(alice, "deny.add", ROLE_ADMIN) is None
    assert "requires root" in auth.check(alice, "llm.set_key", ROLE_ADMIN)
    assert auth.check(root, "llm.set_key", ROLE_ADMIN) is None
    assert "not authorized" in auth.check(mallory, "status", ROLE_VIEWER)


def test_require_sudo_for_admin():
    auth = Authorizer(AuthConfig(require_sudo_for_admin=True), lookup)
    alice = auth.identify(1000, 1000)
    assert alice.role == ROLE_VIEWER
    assert "requires sudo" in auth.check(alice, "deny.add", ROLE_ADMIN)


def test_control_socket_roundtrip(tmp_path):
    path = str(tmp_path / "run" / "control.sock")
    seen = []

    def dispatcher(identity, cmd, args):
        seen.append((identity.uid, cmd, args))
        if cmd == "fail":
            return {"ok": False, "error": "nope"}
        return {"ok": True, "result": {"echo": args, "role": identity.role}}

    me = os.getuid()
    server = ControlServer(path, dispatcher, Authorizer(AuthConfig(), lambda u, g: ("tester", ["port-authority"])))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o660
        client = ControlClient(path)
        result = client.call("echo", a=1)
        assert result["echo"] == {"a": 1}
        assert result["role"] == (ROLE_ADMIN if me == 0 else ROLE_VIEWER)
        assert seen[0][0] == me  # identity comes from SO_PEERCRED, not the request
        with pytest.raises(ControlError, match="nope"):
            client.call("fail")
    finally:
        server.close()
    assert not os.path.exists(path)
    with pytest.raises(DaemonUnavailable):
        ControlClient(path).call("ping")


def test_secrets_roundtrip(tmp_path, monkeypatch):
    for var in ("PA_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(var, raising=False)
    path = tmp_path / "secrets.toml"
    assert get_api_key("anthropic", path) is None
    set_api_key("anthropic", 'sk-ant-"quoted"-key-1234', path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert get_api_key("anthropic", path) == 'sk-ant-"quoted"-key-1234'
    monkeypatch.setenv("PA_ANTHROPIC_API_KEY", "from-env-key-123456")
    assert get_api_key("anthropic", path) == "from-env-key-123456"
    monkeypatch.delenv("PA_ANTHROPIC_API_KEY")
    creds = tmp_path / "creds"
    creds.mkdir()
    (creds / "anthropic_api_key").write_text("from-systemd-credential\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(creds))
    assert get_api_key("anthropic", path) == "from-systemd-credential"
    monkeypatch.delenv("CREDENTIALS_DIRECTORY")
    assert delete_api_key("anthropic", path) and get_api_key("anthropic", path) is None
    assert mask("sk-ant-1234567890abcdef") == "sk-a…cdef"
    with pytest.raises(ValueError):
        set_api_key("anthropic", "bad\nkey", path)
    with pytest.raises(ValueError):
        set_api_key("not-a-provider", "k", path)


def test_idle_connections_cannot_take_every_slot_and_the_socket_survives_garbage(tmp_path):
    import socket as socket_mod
    import time as time_mod
    path = str(tmp_path / "c.sock")
    server = ControlServer(path, lambda identity, cmd, args: {"ok": True, "result": cmd},
                           Authorizer(AuthConfig(), lambda u, g: ("tester", ["port-authority"])))
    server.max_per_user = server.max_root = 5
    threading.Thread(target=server.serve_forever, daemon=True).start()
    idle = []
    try:
        for _ in range(12):                                      # connect and say nothing
            s = socket_mod.socket(socket_mod.AF_UNIX)
            s.connect(path)
            idle.append(s)
        deadline = time_mod.time() + 3
        while server.refused < 7 and time_mod.time() < deadline:
            time_mod.sleep(0.02)
        assert server.refused == 7 and sum(server._by_uid.values()) == 5
        for s in idle:
            s.close()
        deadline = time_mod.time() + 3
        while server._by_uid and time_mod.time() < deadline:
            time_mod.sleep(0.02)
        assert server._by_uid == {}                              # slots come back when the clients go
        # garbage, then a real command on the same connection
        s = socket_mod.socket(socket_mod.AF_UNIX)
        s.settimeout(5)
        s.connect(path)
        for junk in (b"\x00\xff\xfe\n", b"[1,2]\n", b'{"cmd": "x", "args": [1]}\n', b'{"args": {}}\n', b"null\n",
                     b"{" * 5000 + b"\n"):
            s.sendall(junk)
            assert b'"malformed request"' in s.recv(65536)
        s.sendall(b'{"cmd": "ping"}\n')
        assert json.loads(s.recv(65536)) == {"ok": True, "result": "ping"}
        s.sendall(b"x" * 70000 + b"\n")
        assert b"request too large" in s.recv(65536)
        s.close()
        assert ControlClient(path).call("ping") == "ping"
    finally:
        server.close()
