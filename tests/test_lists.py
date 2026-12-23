import time

import pytest

from port_authority.lists import ListError, ListManager, normalize_ip


def test_add_remove_and_lookup(lists):
    entry, warnings = lists.add("deny", "203.0.113.0/24", comment="bad net", added_by="alice")
    assert entry.network == "203.0.113.0/24" and not warnings
    assert lists.is_denied("203.0.113.77")
    assert not lists.is_denied("198.51.100.1")
    lists.remove("deny", "203.0.113.0/24")
    assert not lists.is_denied("203.0.113.77")
    with pytest.raises(ListError):
        lists.remove("deny", "203.0.113.0/24")


def test_host_normalization_and_ipv6(lists):
    entry, _ = lists.add("allow", "2001:db8::1")
    assert entry.network == "2001:db8::1/128"
    assert lists.is_allowed("2001:db8::1")
    assert not lists.is_allowed("192.0.2.1")


def test_invalid_input(lists):
    with pytest.raises(ListError):
        lists.add("deny", "999.1.1.1")
    with pytest.raises(ListError):
        lists.add("nope", "1.2.3.4")


def test_broad_deny_needs_force(lists):
    with pytest.raises(ListError, match="--force"):
        lists.add("deny", "0.0.0.0/0")
    lists.add("deny", "0.0.0.0/0", force=True)


def test_deny_overlapping_allow_warns(lists):
    lists.add("allow", "198.51.100.0/24")
    _, warnings = lists.add("deny", "198.51.100.0/25")
    assert any("allow list" in w for w in warnings)


def test_ban_respects_allow_and_never_ban(lists):
    lists.add("allow", "192.0.2.10")
    assert lists.ban("192.0.2.10", ttl=60) is None
    assert lists.ban("10.1.2.3", ttl=60) is None  # never_ban
    assert lists.ban("10.1.2.3", ttl=60, force=True) is not None
    ban = lists.ban("203.0.113.5", ttl=60, reason="sqli", score=99)
    assert ban and lists.is_banned("203.0.113.5")
    lists.unban("203.0.113.5")
    assert not lists.is_banned("203.0.113.5")


def test_ban_does_not_shorten_existing(lists):
    first = lists.ban("203.0.113.6", ttl=3600)
    second = lists.ban("203.0.113.6", ttl=60)
    assert second.expires_at == first.expires_at


def test_sweep_expires_entries(lists):
    lists.add("deny", "203.0.113.0/24", ttl=1)
    lists.ban("203.0.113.9", ttl=1)
    events = []
    lists.listeners.append(lambda e, k, o: events.append((e, k)))
    removed = lists.sweep(now=time.time() + 5)
    assert {k for k, _ in removed} == {"deny", "ban"}
    assert ("expire", "deny") in events and ("expire", "ban") in events
    assert not lists.is_denied("203.0.113.1")


def test_persistence_roundtrip(tmp_path):
    path = str(tmp_path / "lists.json")
    a = ListManager(path)
    a.add("allow", "192.0.2.0/24", comment="office")
    a.add("deny", "203.0.113.0/24")
    a.ban("198.51.100.7", ttl=600, reason="scan")
    a.load_config_entries(["10.0.0.0/8"], [])
    a.save_state()
    b = ListManager(path)
    b.load_state()
    assert b.is_allowed("192.0.2.5") and b.is_denied("203.0.113.5") and b.is_banned("198.51.100.7")
    assert not b.is_allowed("10.1.1.1")  # config entries are not persisted, they come from config


def test_config_entries_protected_and_replaced(lists):
    lists.load_config_entries(["192.0.2.0/24"], ["203.0.113.0/24"])
    with pytest.raises(ListError, match="config"):
        lists.remove("allow", "192.0.2.0/24")
    lists.load_config_entries(["198.51.100.0/24"], [])
    assert not lists.is_allowed("192.0.2.1") and lists.is_allowed("198.51.100.1")
    assert not lists.is_denied("203.0.113.1")


def test_broken_listener_does_not_break_lists(lists):
    def boom(*a):
        raise RuntimeError("x")
    lists.listeners.append(boom)
    lists.add("deny", "203.0.113.0/24")
    assert lists.is_denied("203.0.113.1")


def test_ban_table_has_a_ceiling_and_drops_the_bans_closest_to_expiring():
    """An attacker with many source addresses decides how many bans there are: without a ceiling the table
    (and lists.json, and the kernel set) grew until memory ran out."""
    lm = ListManager()
    lm.max_bans = 1000
    events = []
    lm.listeners.append(lambda event, kind, obj: events.append((event, obj.ip)))
    for i in range(1000):
        assert lm.ban(f"203.0.{i // 250}.{i % 250 + 1}", ttl=60 + i, reason="x")
    assert lm.ban_count() == 1000 and lm.evicted == 0
    lm.ban("198.51.100.1", ttl=3600, reason="one more")
    assert lm.ban_count() == 951 and lm.evicted == 50                     # a twentieth went, in one go
    assert not lm.is_banned("203.0.0.1") and not lm.is_banned("203.0.0.50")   # the ones with the least time left
    assert lm.is_banned("203.0.0.51") and lm.is_banned("198.51.100.1")
    assert [e for e, _ in events].count("evict") == 50
    lm.ban("203.0.0.60", ttl=7200, reason="again")                        # already banned: no room needed
    assert lm.evicted == 50
    # offence history is bounded as well
    lm._offenses = {f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}": [float(i)] for i in range(4 * lm.max_bans + 10)}
    lm.escalation = None
    lm.sweep(now=1.0)
    assert len(lm._offenses) == 2 * lm.max_bans and "10.0.15.169" in lm._offenses   # the most recent are kept


def test_event_rate_table_stays_small_with_many_sources(tmp_path):
    from port_authority import store as store_mod
    from port_authority.store import EventStore
    s = EventStore(":memory:", per_source_limit_per_min=3)
    for i in range(6):
        s.add_event(ts=1000.0 + i, sensor="weblog", src_ip="203.0.113.5", proto="tcp", score=90, action="flagged", reasons=["x"])
    assert s.suppressed == 3 and len(s.list_events()) == 3                # the per-source limit still works
    s.add_event(ts=1065.0, sensor="weblog", src_ip="203.0.113.5", proto="tcp", score=90, action="flagged", reasons=["x"])
    assert len(s.list_events()) == 4                                      # a new minute
    old = store_mod.MAX_RATE_SOURCES
    store_mod.MAX_RATE_SOURCES = 2000
    try:
        for i in range(30_000):                                           # 30,000 sources over ten minutes
            s._rate_ok(f"2001:db8::{i:x}", 2000.0 + i * 0.02)
        assert len(s._recent) <= 5000 + 2000                              # used to be one entry per source, for ever
    finally:
        store_mod.MAX_RATE_SOURCES = old
    s.close()


# ----------------------------------------------------------------------------- IPv6 bans cover the /64
def _v6_lists(**kw):
    lm = ListManager(**kw)
    lm.ipv6_ban_prefix = 64
    return lm


def test_an_ipv6_ban_covers_the_whole_64():
    """One customer has a whole /64 and may use any address in it: a ban on one address bans nothing."""
    lm = _v6_lists()
    events = []
    lm.listeners.append(lambda event, kind, obj: events.append((event, obj.key)))
    ban = lm.ban("2001:db8:1:2:aaaa:bbbb:cccc:dddd", ttl=600, reason="sqli", score=95)
    assert (ban.ip, ban.prefix, ban.key) == ("2001:db8:1:2::", 64, "2001:db8:1:2::/64")
    assert "seen from 2001:db8:1:2:aaaa:bbbb:cccc:dddd" in ban.reason
    for other in ("2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2:aaaa:bbbb:cccc:dddd"):
        assert lm.is_banned(other)
    assert not lm.is_banned("2001:db8:1:3::1") and not lm.is_banned("203.0.113.5")
    again = lm.ban("2001:db8:1:2::7777", ttl=60, reason="another address, same customer")
    assert again is ban and lm.ban_count() == 1                      # not a second ban
    assert lm.get_ban("2001:db8:1:2::9").key == "2001:db8:1:2::/64"
    # unban by any address inside, or by the prefix as `ban list` shows it
    assert lm.unban("2001:db8:1:2::42").key == "2001:db8:1:2::/64" and not lm.is_banned("2001:db8:1:2::1")
    lm.ban("2001:db8:1:2::1", ttl=600)
    assert lm.unban("2001:db8:1:2::/64").prefix == 64
    with pytest.raises(ListError, match="is not banned"):
        lm.unban("2001:db8:1:2::1")
    assert [e for e in events] == [("ban", "2001:db8:1:2::/64"), ("unban", "2001:db8:1:2::/64"),
                                   ("ban", "2001:db8:1:2::/64"), ("unban", "2001:db8:1:2::/64")]
    # IPv4 is untouched
    v4 = lm.ban("203.0.113.5", ttl=600)
    assert (v4.ip, v4.prefix, v4.key) == ("203.0.113.5", 0, "203.0.113.5") and not lm.is_banned("203.0.113.6")


def test_prefix_bans_stay_narrow_where_a_64_is_a_whole_local_network_or_holds_a_protected_address():
    lm = _v6_lists(never_ban=["2001:db8:5:5::10/128"])
    lm.add("allow", "2001:db8:6:6::20", added_by="t")
    for local in ("fd00:1:2:3::5", "fe80::1234", "fec0::1"):                     # ULA, link-local, site-local
        assert lm.ban(local, ttl=600).prefix == 0
        assert not lm.is_banned(local[:-1] + "9")
    near_admin = lm.ban("2001:db8:5:5::bad", ttl=600)                            # same /64 as a never_ban address
    assert near_admin.prefix == 0 and lm.is_banned("2001:db8:5:5::bad") and not lm.is_banned("2001:db8:5:5::10")
    assert lm.ban("2001:db8:6:6::bad", ttl=600).prefix == 0                      # same /64 as an allowlisted address
    assert lm.ban("2001:db8:5:5::10", ttl=600) is None and lm.ban("2001:db8:6:6::20", ttl=600) is None
    # protecting an address later lifts a prefix ban that covers it
    wide = lm.ban("2001:db8:7:7::bad", ttl=600)
    assert wide.prefix == 64 and lm.is_banned("2001:db8:7:7::1")
    lm.add("allow", "2001:db8:7:7::1", added_by="t")
    assert not lm.is_banned("2001:db8:7:7::bad") and lm.get_ban("2001:db8:7:7::bad") is None
    lm.ban("2001:db8:8:8::bad", ttl=600)
    lm.set_never_ban(["2001:db8:8:8::/64"])
    assert lm.get_ban("2001:db8:8:8::bad") is None


def test_repeat_offences_are_counted_for_the_prefix(tmp_path):
    from port_authority.config import EscalationConfig
    lm = _v6_lists(state_path=str(tmp_path / "lists.json"))
    lm.escalation = EscalationConfig(durations=["10m", "1h", "1d"], permanent_after=3)
    first = lm.ban("2001:db8:1:2::a", ttl=60, escalate=True)
    assert first.level == 1 and first.remaining() > 500
    lm.unban("2001:db8:1:2::a")
    second = lm.ban("2001:db8:1:2::b", ttl=60, escalate=True)                    # another address, same /64
    assert second.level == 2 and second.remaining() > 3000
    assert lm.offense_count("2001:db8:1:2::c") == 2 and lm.offense_count("2001:db8:9:9::c") == 0
    lm.unban("2001:db8:1:2::b")
    lm.ban("2001:db8:1:2::c", ttl=60, escalate=True)
    assert lm.is_denied("2001:db8:1:2::ffff")                                    # third time: the /64 is denied for good
    # saved and loaded again; then the prefix setting is changed
    lm.save_state()
    again = _v6_lists(state_path=str(tmp_path / "lists.json"))
    again.load_state()
    assert again.is_banned("2001:db8:1:2::1234") and again.offense_count("2001:db8:1:2::1") == 3
    again.set_ipv6_ban_prefix(56)
    assert again.get_ban("2001:db8:1:2::1").key == "2001:db8:1::/56" and again.is_banned("2001:db8:1:ff::1")
    again.set_ipv6_ban_prefix(128)                                               # narrowed: the address that was seen
    assert again.get_ban("2001:db8:1:2::c").prefix == 0 and not again.is_banned("2001:db8:1:2::1")
    old = ListManager(state_path=str(tmp_path / "lists.json"))                   # a file written with /64, read with 128
    old.load_state()
    assert [b.key for b in old.bans()] == ["2001:db8:1:2::c"]


def test_ipv4_clients_written_as_ipv6_are_ipv4():
    """A program on a dual-stack socket logs an IPv4 client as ::ffff:a.b.c.d. That used to miss the allow list,
    and its ban went into the IPv6 set, where no packet of that client ever matches."""
    lm = _v6_lists(never_ban=["192.0.2.0/24"])
    lm.add("allow", "10.0.0.0/8", added_by="t")
    assert lm.is_allowed("::ffff:10.1.2.3") and lm.is_protected("::ffff:192.0.2.7")
    assert lm.ban("::ffff:10.1.2.3", ttl=600) is None and lm.ban("::ffff:192.0.2.7", ttl=600) is None
    ban = lm.ban("::ffff:203.0.113.5", ttl=600)
    assert (ban.ip, ban.prefix) == ("203.0.113.5", 0)
    assert lm.is_banned("203.0.113.5") and lm.is_banned("::ffff:203.0.113.5") and lm.is_banned("::FFFF:CB00:7105")
    assert not lm.is_banned("::ffff:198.51.100.1")                    # not "every mapped client"
    assert lm.unban("::ffff:203.0.113.5").ip == "203.0.113.5"
    assert not lm.is_banned("not an address") and lm.get_ban("") is None


def test_translated_ipv4_clients_are_banned_one_at_a_time():
    """Behind NAT64 every IPv4 host on the internet is one address in the same /64; so is every client of one
    Teredo server. A /64 ban there would ban them all."""
    lm = _v6_lists()
    for ip in ("64:ff9b::cb00:7105", "64:ff9b:1::cb00:7105", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::203.0.113.5"):
        ban = lm.ban(ip, ttl=600)
        assert ban.prefix == 0 and ban.ip == normalize_ip(ip), ip
    assert not lm.is_banned("64:ff9b::c633:6401")
    assert lm.ban("2002:cb00:7105::1", ttl=600).key == "2002:cb00:7105::/64"   # 6to4: the /48 is one IPv4 host


def test_source_key_is_the_unit_a_ban_would_cover():
    lists = ListManager()
    lists.ipv6_ban_prefix = 64
    assert lists.source_key("203.0.113.9") == "203.0.113.9"
    assert lists.source_key("2001:db8:1:2::abcd") == lists.source_key("2001:db8:1:2::1") == "2001:db8:1:2::/64"
    assert lists.source_key("fd00::5") == "fd00::5"                            # local: per address, like its ban
    assert lists.source_key("64:ff9b::c000:201") == "64:ff9b::c000:201"        # NAT64: one IPv4 client each
    lists.add("allow", "2001:db8:1:2::99")                                     # a protected neighbour: per address now
    assert lists.source_key("2001:db8:1:2::abcd") == "2001:db8:1:2::abcd"
    lists.remove("allow", "2001:db8:1:2::99")
    assert lists.source_key("2001:db8:1:2::abcd") == "2001:db8:1:2::/64"
    lists.set_never_ban(["2001:db8:1:2::/80"])
    assert lists.source_key("2001:db8:1:2:1::1") == "2001:db8:1:2:1::1"
    lists.set_never_ban([])
    lists.set_ipv6_ban_prefix(128)
    assert lists.source_key("2001:db8:1:2::abcd") == "2001:db8:1:2::abcd"


def test_throttles_are_per_prefix_and_bounded():
    lists = ListManager()
    lists.ipv6_ban_prefix = 64
    assert lists.throttle("2001:db8:1:2::1", 600) and lists.throttle("2001:db8:1:2::2", 600)
    assert list(lists.throttled()) == ["2001:db8:1:2::/64"]
    lists.set_ipv6_ban_prefix(128)                                             # keyed for /64: they end here
    assert lists.throttled() == {}
    lists.max_bans = 1000
    for i in range(1500):
        lists.throttle(f"198.51.{i // 250}.{i % 250 + 1}", 600 + i)
    assert len(lists.throttled()) <= 1001
