"""Site boundaries: finding each site's user and folders, the agent command, and the sensor's handling."""
import os

import pytest

from port_authority.config import ConfigError, EbpfConfig, MemoryConfig, RuntimeConfig
from port_authority.sca import Host
from port_authority.sensors.ebpf import EbpfSensor
from port_authority.sites import discover

# Folders get this owner: the test's own uid, or (as root, which never belongs to a site) a made-up one.
ROOT = os.getuid() == 0
ME = 5001 if ROOT else os.getuid()


def _mk(root, path):
    p = root / path.lstrip("/")
    p.mkdir(parents=True, exist_ok=True)
    if ROOT:
        q = p
        while q != root:
            os.chown(q, ME, ME)
            q = q.parent
    return p


def _w(root, path, text=""):
    p = root / path.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _passwd(root, *entries):
    """Fixture folders all have one owner (ME); /etc/passwd says which name it has, so each case has its own tree."""
    _w(root, "/etc/passwd", "root:x:0:0::/root:/bin/sh\n" + "".join(f"{n}:x:{u}:{u}::/home/{n}:/bin/sh\n"
                                                                     for n, u in entries))


def test_plesk_subscriptions_become_sites(tmp_path):
    r = tmp_path / "plesk"
    _passwd(r, ("exuser", ME))
    _mk(r, "/var/www/vhosts/example.com/httpdocs")
    _mk(r, "/var/www/vhosts/system/example.com/logs")
    for skip in ("system", "default", "chroot", ".skel"):
        _mk(r, f"/var/www/vhosts/{skip}")
    t = discover(Host(str(r)))
    assert [s.name for s in t.sites] == ["example.com"]
    site = t.sites[0]
    assert site.uid == ME and site.user == "exuser" and site.sources == ["plesk"]
    assert site.roots == ["/var/www/vhosts/example.com/", "/var/www/vhosts/system/example.com/"]


def test_hosting_homes_pools_webroots_units_and_extra(tmp_path):
    r = tmp_path / "mixed"
    _passwd(r, ("alice", ME))
    _mk(r, "/home/alice/public_html")
    _mk(r, "/home/bob")  # no hosting folder inside: not a site
    _mk(r, "/srv/shop/releases")
    _w(r, "/etc/php/8.2/fpm/pool.d/alice.conf", "[alice]\nuser = alice\nchdir = /home/alice/public_html\n"
       "php_admin_value[open_basedir] = /home/alice/:/tmp/:{WEBSPACEROOT}\n")
    _mk(r, "/var/www/blog")
    _w(r, "/etc/systemd/system/shop.service", "[Service]\nUser=alice\nWorkingDirectory=/srv/shop\n"
       "ExecStart=/usr/bin/node server.js\n")
    _mk(r, "/data/alice-extra")
    t = discover(Host(str(r)), extra=["alice:/data/alice-extra/", "nobody-here:/x/"])
    assert len(t.sites) == 1  # one uid, one site, whatever found it
    s = t.sites[0]
    assert set(s.roots) == {"/home/alice/", "/home/alice/public_html/", "/var/www/blog/", "/srv/shop/",
                            "/data/alice-extra/"}
    assert set(s.sources) == {"hosting account", "php-fpm pool", "web root", "systemd service", "configured"}
    assert any("nobody-here" in x for x in t.skipped)
    assert "/tmp/" not in s.roots  # open_basedir's /tmp is owned by someone else (and too broad anyway)


def test_root_and_web_server_accounts_never_become_sites(tmp_path):
    r = tmp_path / "generic"
    _passwd(r, ("www-data", ME))
    _mk(r, "/var/www/html")
    _mk(r, "/var/www/vhosts/example.com/httpdocs")
    assert discover(Host(str(r))).sites == []


def test_too_broad_and_too_long_folders_are_refused(tmp_path):
    r = tmp_path / "broad"
    _passwd(r, ("carol", ME))
    _mk(r, "/srv")
    long_dir = "/srv/" + "x" * 130
    _mk(r, long_dir)
    t = discover(Host(str(r)), extra=["carol:/srv/", f"carol:{long_dir}"])
    assert t.sites == []
    assert any("too broad" in x for x in t.skipped) and any("longer than" in x for x in t.skipped)


def test_agent_command_ids_shared_folders_and_allowed_pairs(tmp_path):
    r = tmp_path / "cmd"
    _passwd(r, ("a_user", ME))
    _mk(r, "/var/www/vhosts/a.com/httpdocs")
    _mk(r, "/var/www/vhosts/a.com/shared")
    t = discover(Host(str(r)), shared=["/var/www/vhosts/a.com/shared"])
    # a second site, added by hand (fixture folders all have one owner)
    from port_authority.sites import Site
    t.sites.append(Site("b.com", ME + 1, "b_user", ["/var/www/vhosts/b.com/"]))
    cmd = t.agent_command(1, ["a.com>b.com", "a_user>nobody", "b_user>a.com"])
    assert cmd["op"] == "sites" and cmd["mode"] == 1
    assert cmd["site_uids"] == {str(ME): 1, str(ME + 1): 2}
    assert {"path": "/var/www/vhosts/a.com/", "site": 1} in cmd["roots"]
    assert {"path": "/var/www/vhosts/a.com/shared/", "site": 0} in cmd["roots"]
    assert cmd["pairs"] == [[1, 2], [2, 1]]
    assert t.name_of(2) == "b.com" and t.name_of(0) == "shared" and t.name_of(9) == "site 9"
    from port_authority.sites import SiteTable
    assert SiteTable().agent_command(2)["mode"] == 0  # no sites: nothing to judge


def test_config_validation():
    assert EbpfConfig().site_boundaries is True and EbpfConfig().site_block is False
    for bad in ({"sites": ["no-path"]}, {"sites": ["u:relative"]}, {"site_shared": ["x/"]},
                {"site_allow": ["a.com"]}, {"site_refresh": "1s"}, {"site_score": 101}):
        with pytest.raises(ConfigError):
            EbpfConfig(**bad)


def _sensor(tmp_path, host_root, **cfg):
    hits = []
    s = EbpfSensor(lambda: EbpfConfig(enabled=True, **cfg), lambda: RuntimeConfig(), lambda: MemoryConfig(),
                   lambda info, score, reason: hits.append((score, reason)), state_dir=str(tmp_path),
                   proc_root=str(tmp_path / "noproc"), clock=lambda: 1000.0, host_root=str(host_root))
    return s, hits


def test_sensor_sends_the_table_and_reports_crossings(tmp_path):
    r = tmp_path / "sensor"
    _passwd(r, ("exuser", ME))
    _mk(r, "/var/www/vhosts/example.com/httpdocs")
    s, hits = _sensor(tmp_path, r, site_allow=["example.com>example.com"])
    sent = []
    s.send = sent.append  # type: ignore[method-assign]
    class Running:
        def poll(self):
            return None
    s.proc = Running()  # type: ignore[assignment]
    assert s.sync_sites() and sent[-1]["site_uids"] == {str(ME): 1} and sent[-1]["mode"] == 1
    assert not s.sync_sites()  # unchanged: not sent again
    s.handle({"type": "site", "pid": 0, "uid": ME, "comm": "php-fpm", "site": 1, "other_site": 2,
              "path": "/var/www/vhosts/b.com/httpdocs/wp-config.php", "write": False})
    s.handle({"type": "blocked_site", "pid": 0, "uid": ME, "comm": "php-fpm", "site": 1, "other_site": 0,
              "path": "/var/www/vhosts/b.com/httpdocs/x.php", "write": True})
    assert hits[0][0] == 90 and "of site example.com opened /var/www/vhosts/b.com/httpdocs/wp-config.php" in hits[0][1]
    assert hits[1][1].startswith("BLOCKED cross-site") and "refused a write" in hits[1][1]
    assert s.stats["blocked"] == 1
    rep = s.sites_report()
    assert rep["sites"][0]["name"] == "example.com" and rep["allow"] == ["example.com>example.com"]
    assert s.status()["sites"] == 1


def test_site_mode_needs_the_setting_the_lsm_and_active_blocking(tmp_path):
    s, _ = _sensor(tmp_path, tmp_path, site_boundaries=False)
    assert s.site_mode()[0] == 0
    s, _ = _sensor(tmp_path, tmp_path)
    assert s.site_mode()[0] == 1
    s, _ = _sensor(tmp_path, tmp_path, site_block=True, block=True)
    s.kernel_release = "6.8.0"
    s.ready = {"blocking": True, "hooks": {}}
    mode, why = s.site_mode()
    assert mode == 1 and "BPF LSM" in why
    s.ready = {"blocking": True, "hooks": {"pa_lsm_file_open": "lsm"}}
    assert s.site_mode() == (2, "blocking")
    s, _ = _sensor(tmp_path, tmp_path, site_block=True, block=False)
    s.ready = {"blocking": False, "hooks": {"pa_lsm_file_open": "lsm"}}
    assert s.site_mode()[0] == 1


def test_sensor_discovers_sites_under_the_containers_host_root(tmp_path):
    # In Docker the image has no /var/www: the host's / is mounted read-only (e.g. /host) and named in
    # [compliance] host_root. Site discovery must look there, and the roots it hands the kernel stay host paths.
    r = tmp_path / "host"
    _passwd(r, ("exuser", ME))
    _mk(r, "/var/www/vhosts/example.com/httpdocs")

    class Compliance:
        host_root = str(r)

    class DaemonCfg:
        compliance = Compliance()

    s = EbpfSensor(lambda: EbpfConfig(), lambda: RuntimeConfig(), lambda: MemoryConfig(), lambda *a: None,
                   state_dir=str(tmp_path), daemon_cfg_getter=lambda: DaemonCfg())
    rep = s.sites_report()
    assert [x["name"] for x in rep["sites"]] == ["example.com"]
    assert rep["sites"][0]["folders"][0] == "/var/www/vhosts/example.com/"
    s.host_root = "/nonexistent-explicit-root"                     # an explicit root still wins
    assert s.sites_report()["sites"] == []
