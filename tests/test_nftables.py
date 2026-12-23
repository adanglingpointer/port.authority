import re
import shutil
import subprocess

import pytest

from port_authority.config import FirewallConfig
from port_authority.firewall.nftables import NftablesFirewall
from port_authority.lists import ListManager

from .conftest import FakeRunner


def make(lists=None, **kw):
    cfg = FirewallConfig(**kw)
    runner = FakeRunner()
    return NftablesFirewall(cfg, runner), runner, lists or ListManager()


def test_render_structure_and_elements():
    fw, _, lists = make()
    lists.add("allow", "192.0.2.0/24")
    lists.add("allow", "2001:db8::/32")
    lists.add("deny", "203.0.113.7")
    lists.ban("198.51.100.9", ttl=600)
    script = fw.render(lists)
    assert script.startswith("table inet port_authority\ndelete table inet port_authority\n")
    assert "set allow_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.0/24 } }" in script
    assert "elements = { 2001:db8::/32 }" in script
    assert "elements = { 203.0.113.7 }" in script
    assert "198.51.100.9 timeout" in script
    assert "set ban_v6 { type ipv6_addr; size 200000; flags timeout; }" in script  # empty set has no elements clause
    assert script.index("@allow_v4 accept") < script.index("@deny_v4 counter drop") < script.index("queue num 0")


def test_inspect_rule_all_ports_fail_open():
    fw, _, lists = make()
    syn, assured, udp = fw.inspect_rules()
    for rule in (syn, assured, udp):
        assert "ct direction original ct original packets <= 8" in rule
        assert rule.endswith('queue num 0 bypass comment "pa-inspect"')
    # TCP: the opening SYN, then only connections whose handshake the kernel saw complete
    assert syn.startswith("meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn ")
    assert assured.startswith("meta l4proto tcp ct status assured ")
    assert udp.startswith("meta l4proto udp ct direction")


def test_inspect_rule_specific_ports_fail_closed():
    fw, _, _ = make(ports=[22, "8000-8100"], protocols=["tcp"], fail_open=False, queue_num=3)
    syn, assured = fw.inspect_rules()
    assert syn.startswith("tcp dport { 22, 8000-8100 } tcp flags")
    assert assured.startswith("tcp dport { 22, 8000-8100 } ct status assured")
    assert "queue num 3 comment" in syn and "bypass" not in syn + assured


@pytest.mark.skipif(shutil.which("nft") is None or shutil.which("unshare") is None, reason="needs nft and unshare")
def test_inspect_match_expressions_load_in_a_real_kernel(tmp_path):
    """The queue verdict needs a kernel module CI may lack, so the same matches are loaded with a counter in
    its place: the SYN test and "ct status assured" are accepted by the real nft and kernel."""
    fw, _, _ = make(ports=[22, 443])
    rules = [r.split(" queue num")[0] for r in fw.inspect_rules()]
    script = tmp_path / "t.nft"
    script.write_text("table inet pa_t {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n"
                      + "".join(f"\t\t{r}\n" for r in rules) + "\t}\n}\n")
    proc = subprocess.run(["unshare", "-n", "sh", "-c", f"nft -f {script} && nft list table inet pa_t"],
                          capture_output=True, text=True)
    if proc.returncode and ("Operation not permitted" in proc.stderr or "Permission denied" in proc.stderr):
        pytest.skip("needs root and a network namespace")
    assert proc.returncode == 0, proc.stderr
    listed = proc.stdout                                               # the kernel's own wording of the rules
    assert "ct status assured" in listed and "udp dport" in listed
    assert re.search(r"tcp flags (& \(fin \| syn \| rst \| ack\) == syn|syn / fin,syn,rst,ack)", listed), listed


def test_no_inspect_rule_when_disabled():
    fw, _, lists = make()
    assert "queue" not in fw.render(lists, inspect=False)


def test_incremental_ban_and_unban():
    fw, runner, lists = make()
    lists.listeners.append(fw.on_list_change)
    fw.apply(lists)
    lists.ban("203.0.113.50", ttl=120)
    assert any("add element inet port_authority ban_v4 { 203.0.113.50 timeout" in s for s in runner.scripts)
    lists.unban("203.0.113.50")
    assert "delete element inet port_authority ban_v4 { 203.0.113.50 }" in runner.scripts[-1]


def test_failed_incremental_update_marks_dirty():
    fw, runner, lists = make()
    lists.listeners.append(fw.on_list_change)
    fw.apply(lists)
    runner.fail_on = "delete element"
    lists.add("deny", "203.0.113.0/24")
    lists.remove("deny", "203.0.113.0/24")
    assert fw.dirty


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_rendered_ruleset_passes_nft_syntax_check():
    """nft -c parses the ruleset. The queue statement needs the nfnetlink_queue module, which CI
    containers may lack, so we check the version without queue rules plus the queue rule's syntax."""
    fw, _, lists = make(ports=[22, 443, "8000-8100"])
    lists.add("allow", "192.0.2.0/24")
    lists.add("deny", "2001:db8:bad::/48")
    lists.ban("198.51.100.9", ttl=600)
    proc = subprocess.run(["nft", "-c", "-f", "-"], input=fw.render(lists, inspect=False), text=True,
                          capture_output=True)
    if proc.returncode and ("Operation not permitted" in proc.stderr or "Permission denied" in proc.stderr):
        pytest.skip("nft -c needs CAP_NET_ADMIN here")
    assert proc.returncode == 0, proc.stderr
    proc = subprocess.run(["nft", "-c", "-f", "-"], input=fw.render(lists), text=True, capture_output=True)
    assert proc.returncode == 0 or "No such file or directory" in proc.stderr, proc.stderr
    assert "syntax error" not in proc.stderr


# ----------------------------------------------------------------------------- IPv6 prefix bans and set sizes
def _v6(**kw):
    fw, runner, lists = make(**kw)
    lists.ipv6_ban_prefix = fw.cfg.ipv6_ban_prefix
    return fw, runner, lists


def test_prefix_bans_go_to_their_own_set_with_a_masked_lookup():
    fw, runner, lists = _v6(max_bans=5000)
    lists.ban("2001:db8:1:2:aaaa::1", ttl=600)
    lists.ban("fd00::5", ttl=600)                                    # local address: one address only
    lists.ban("198.51.100.9", ttl=600)
    script = fw.render(lists)
    assert "set ban_v6_net { type ipv6_addr; size 10000; flags timeout; elements = { 2001:db8:1:2:: timeout" in script
    assert "set ban_v6 { type ipv6_addr; size 10000; flags timeout; elements = { fd00::5 timeout" in script
    assert "set ban_v4 { type ipv4_addr; size 10000; flags timeout; elements = { 198.51.100.9 timeout" in script
    assert 'ip6 saddr & ffff:ffff:ffff:ffff:: @ban_v6_net counter drop comment "pa-ban"' in script
    assert script.index("@allow_v6") < script.index("@ban_v6_net")   # allowlisted addresses are accepted first
    # changes after the tables are loaded touch only the right set
    lists.listeners.append(fw.on_list_change)
    fw.apply(lists, inspect=False)
    n = len(runner.scripts)
    lists.ban("2001:db8:9:9::beef", ttl=600)
    assert "add element inet port_authority ban_v6_net { 2001:db8:9:9:: timeout" in runner.scripts[-1]
    lists.unban("2001:db8:9:9::1")
    assert runner.scripts[-1] == "delete element inet port_authority ban_v6_net { 2001:db8:9:9:: }\n"
    assert len(runner.scripts) == n + 3                              # delete-if-present, add, delete


def test_per_address_setting_has_no_network_set():
    fw, _, lists = _v6(ipv6_ban_prefix=128)
    assert lists.ban("2001:db8:1:2::1", ttl=600).prefix == 0
    script = fw.render(lists)
    assert "ban_v6_net" not in script and "2001:db8:1:2::1 timeout" in script
    with pytest.raises(Exception, match="ipv6_ban_prefix"):
        FirewallConfig(ipv6_ban_prefix=96)


def test_old_nft_without_masked_lookups_falls_back_to_per_address_bans():
    cfg = FirewallConfig()
    runner = FakeRunner(fail_on="ffff:ffff:ffff:ffff::")
    fw, lists = NftablesFirewall(cfg, runner), ListManager()
    lists.ipv6_ban_prefix = 64
    lists.ban("2001:db8:1:2::1", ttl=600)
    fw.apply(lists, inspect=False)                                   # loads without the network set
    assert fw.applied and "per address" in fw.ban_note and lists.ipv6_ban_prefix == 128
    assert "ban_v6_net" not in runner.scripts[-1] and "2001:db8:1:2::1 timeout" in runner.scripts[-1]
    assert lists.ban("2001:db8:7:7::1", ttl=600).prefix == 0


def test_a_ruleset_nft_refuses_for_another_reason_is_still_an_error():
    from port_authority.firewall.nftables import FirewallError
    fw, lists = NftablesFirewall(FirewallConfig(), FakeRunner(fail_on="table inet port_authority {")), ListManager()
    lists.ipv6_ban_prefix = 64
    with pytest.raises(FirewallError):
        fw.apply(lists, inspect=False)
    assert not fw.prefix_unsupported and lists.ipv6_ban_prefix == 64 and not fw.applied


@pytest.mark.skipif(shutil.which("nft") is None or shutil.which("unshare") is None, reason="needs nft and unshare")
def test_prefix_ban_rules_load_in_a_real_kernel(tmp_path):
    """The real nft and the real kernel, in a private network namespace: the masked lookup loads, an element
    can be added and removed, and the set refuses more elements than its size."""
    fw, _, lists = _v6(max_bans=1000)
    lists.ban("2001:db8:1:2::1", ttl=600)
    lists.ban("198.51.100.9", ttl=600)
    script = tmp_path / "rules.nft"
    script.write_text(fw.render(lists, inspect=False))
    more = ", ".join(f"2001:db8:{i:x}:1:: timeout 60s" for i in range(16, 2100))
    cmds = (f"nft -f {script} && nft add element inet port_authority ban_v6_net '{{ 2001:db8:9:9:: timeout 60s }}' && "
            "nft list set inet port_authority ban_v6_net && "
            "nft delete element inet port_authority ban_v6_net '{ 2001:db8:9:9:: }' && "
            "nft list chain inet port_authority input | grep ban_v6_net && "
            f"(nft add element inet port_authority ban_v6_net '{{ {more} }}' 2>&1; echo overfill-rc=$?)")
    proc = subprocess.run(["unshare", "-n", "sh", "-c", cmds], capture_output=True, text=True)
    if proc.returncode and ("Operation not permitted" in proc.stderr or "Permission denied" in proc.stderr
                            or "unshare" in proc.stderr):
        pytest.skip("needs root and a network namespace")
    assert proc.returncode == 0, proc.stderr
    assert "2001:db8:1:2::" in proc.stdout and "2001:db8:9:9::" in proc.stdout and "size 2000" in proc.stdout
    assert "ip6 saddr & ffff:ffff:ffff:ffff:: == @ban_v6_net" in proc.stdout       # as the kernel lists it back
    assert "overfill-rc=1" in proc.stdout                             # 2,084 more elements do not fit into 2,000


def test_prefix_bans_are_never_left_out_of_the_kernel_after_the_fallback():
    """After the fallback to per-address bans a config reload sets the list manager back to /64; the next
    apply must bring both sides in line again, or a prefix ban would be in no kernel set at all."""
    runner = FakeRunner(fail_on="ffff:ffff:ffff:ffff::")
    fw, lists = NftablesFirewall(FirewallConfig(), runner), ListManager()
    lists.ipv6_ban_prefix = 64
    fw.apply(lists, inspect=False)
    assert fw.prefix_unsupported
    lists.set_ipv6_ban_prefix(64)                                    # what a reload does
    lists.ban("2001:db8:5:5::1", ttl=600)
    fw.apply(lists, inspect=False)
    assert lists.ipv6_ban_prefix == 128 and [b.key for b in lists.bans()] == ["2001:db8:5:5::1"]   # the address seen
    assert "2001:db8:5:5::1 timeout" in runner.scripts[-1] and "ban_v6_net" not in runner.scripts[-1]


def _full_v6(**kw):
    """A firewall with everything that counts per source switched on: throttling, a per-source rate limit
    and tarpit redirects."""
    from port_authority.config import RateLimitConfig, TarpitConfig
    from port_authority.tarpit import nft_redirect_lines
    fw, runner, lists = _v6(**kw)
    fw.throttle_rate = "10/minute"
    fw.ratelimits = [RateLimitConfig(ports=[22], rate="5/minute")]
    fw.tarpit_accept, fw.tarpit_nat = nft_redirect_lines(TarpitConfig(enabled=True, redirect_banned_ssh=[22]))
    return fw, runner, lists


def test_throttles_rate_limits_and_tarpit_work_per_ipv6_prefix():
    fw, runner, lists = _full_v6()
    lists.listeners.append(fw.on_list_change)
    lists.throttle("2001:db8:4:4::1", 600)
    lists.throttle("198.51.100.4", 600)
    lists.throttle("fd00::4", 600)                                             # local: stays one address
    script = fw.render(lists, inspect=False)
    mask = "ip6 saddr & ffff:ffff:ffff:ffff::"
    assert re.search(r"set throttle_v6_net \{[^}]*2001:db8:4:4:: timeout", script, re.S)
    assert re.search(r"set throttle_v6 \{[^}]*fd00::4 timeout", script, re.S)
    assert f"{mask} @throttle_v6_net ct state new update @throttle_meter_v6 {{ {mask} limit rate over 10/minute }}" in script
    assert f"update @rl0_v6 {{ {mask} limit rate over 5/minute" in script        # one bucket per /64, not per address
    assert "update @rl0_v4 { ip saddr limit rate over 5/minute" in script
    # a source banned as a /64 goes to the tarpit like one banned by address
    assert f"{mask} @ban_v6_net tcp dport 22 redirect to :2222" in script
    assert f"{mask} @ban_v6_net tcp dport {{ 2222 }} ct status dnat accept" in script
    assert script.index("@ban_v6_net tcp dport { 2222 }") < script.index('@ban_v6_net counter drop comment "pa-ban"')
    fw.apply(lists, inspect=False)
    lists.throttle("2001:db8:5:5::9", 300)                                     # incremental: into the network set
    assert "add element inet port_authority throttle_v6_net { 2001:db8:5:5:: timeout 300s }" in runner.scripts[-1]


def test_per_address_setting_keeps_per_address_throttles_and_tarpit():
    fw, _, lists = _full_v6(ipv6_ban_prefix=128)
    lists.throttle("2001:db8:4:4::1", 600)
    script = fw.render(lists, inspect=False)
    assert "_net" not in script and "ip6 saddr &" not in script
    assert "2001:db8:4:4::1 timeout" in script and "ip6 saddr @ban_v6 tcp dport 22 redirect to :2222" in script


@pytest.mark.skipif(shutil.which("nft") is None or shutil.which("unshare") is None, reason="needs nft and unshare")
def test_per_prefix_throttles_meters_and_tarpit_load_in_a_real_kernel(tmp_path):
    fw, _, lists = _full_v6()
    lists.throttle("2001:db8:4:4::1", 600)
    lists.ban("2001:db8:1:2::1", ttl=600)
    script = tmp_path / "rules.nft"
    script.write_text(fw.render(lists, inspect=False))
    cmds = (f"nft -f {script} && nft list table inet port_authority && "
            "nft add element inet port_authority throttle_v6_net '{ 2001:db8:9:9:: timeout 60s }'")
    proc = subprocess.run(["unshare", "-n", "sh", "-c", cmds], capture_output=True, text=True)
    if proc.returncode and ("Operation not permitted" in proc.stderr or "Permission denied" in proc.stderr
                            or "unshare" in proc.stderr):
        pytest.skip("needs root and a network namespace")
    assert proc.returncode == 0, proc.stderr
    listed = proc.stdout
    assert "@throttle_v6_net" in listed and "2001:db8:4:4::" in listed
    assert re.search(r"update @rl0_v6 \{ ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 5/minute", listed), listed
    assert re.search(r"ip6 saddr & ffff:ffff:ffff:ffff:: (== )?@ban_v6_net tcp dport 22 redirect to :2222", listed), listed
