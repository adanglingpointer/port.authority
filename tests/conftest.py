import pytest

from port_authority.config import Config
from port_authority.lists import ListManager


class FakeRunner:
    """Records nft scripts instead of running them."""

    def __init__(self, fail_on=None):
        self.scripts = []
        self.fail_on = fail_on

    def run(self, script):
        from port_authority.firewall.nftables import FirewallError

        if self.fail_on and self.fail_on in script:
            raise FirewallError("simulated failure")
        self.scripts.append(script)
        return ""

    def list_json(self, family, table):
        return {"nftables": []}


@pytest.fixture
def runner():
    return FakeRunner()


@pytest.fixture
def cfg(tmp_path):
    c = Config()
    c.general.state_dir = str(tmp_path / "state")
    c.engine.custom_rules_dir = ""
    return c


@pytest.fixture
def lists(tmp_path):
    return ListManager(str(tmp_path / "lists.json"), never_ban=["127.0.0.0/8", "10.0.0.0/8"])


def http(path, ua="Mozilla/5.0"):
    return f"GET {path} HTTP/1.1\nhost: example.com\nuser-agent: {ua}"


@pytest.fixture(autouse=True)
def _no_state_file_is_set_aside_by_accident(request):
    """Every test doubles as a check of the shape checks in the state loaders: a file the code itself wrote
    must load again. Tests that damage files on purpose carry ``@pytest.mark.damaged_state``."""
    from port_authority import fsutil
    fsutil._problems.clear()
    fsutil._pending.clear()
    yield
    problems = fsutil.state_problems()
    fsutil._problems.clear()
    fsutil._pending.clear()
    if not request.node.get_closest_marker("damaged_state"):
        assert problems == [], f"a state file was treated as damaged: {problems}"
