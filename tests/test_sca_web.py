"""Web-app configuration checks (PA-SCA-060..068): PHP-FPM, web roots, Node.js and Python apps."""
import os

from port_authority.sca import Host, assess
from port_authority.sca_web import php_pools


def _w(root, path, text="", mode=None):
    p = root / path.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    if mode is not None:
        os.chmod(p, mode)
    return p


def _proc(root, pid, ppid, uid, argv):
    _w(root, f"/proc/{pid}/status", f"Name:\tx\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (root / f"proc/{pid}/cmdline").write_bytes("\0".join(argv).encode() + b"\0")


def _by(root):
    return {c["id"]: c for c in assess(Host(str(root)))["checks"]}


def _good(tmp_path):
    r = tmp_path / "good"
    # Debian PHP 8.2: two sites, own users, hardened ini; a pool override for one site
    _w(r, "/etc/php/8.2/fpm/php.ini", "[PHP]\ndisable_functions = exec,system,shell_exec,passthru,proc_open,"
       "popen,pcntl_exec\nallow_url_include = Off\n")
    _w(r, "/etc/php/8.2/fpm/pool.d/a.conf", "[a]\nuser = site_a\ngroup = site_a\n"
       "php_admin_value[open_basedir] = /var/www/a/:/tmp/\n")
    _w(r, "/etc/php/8.2/fpm/pool.d/b.conf", "; comment\n[b]\nuser = site_b\n"
       "php_admin_value[open_basedir] = \"/var/www/b/:/tmp/\"\n")
    # web roots: secrets private, site home not traversable for others
    os.makedirs(r / "var/www/a", exist_ok=True)
    _w(r, "/var/www/a/wp-config.php", "<?php define('DB_PASSWORD','x');", 0o640)
    _w(r, "/var/www/b/.env", "SECRET=1", 0o644)
    os.chmod(r / "var/www/b", 0o750)
    _w(r, "/var/www/b/.env.example", "SECRET=", 0o644)  # templates are not secrets
    # Node behind systemd, sandboxed, with the permission model; a gunicorn master whose workers dropped root
    _w(r, "/etc/systemd/system/shop.service", "[Unit]\nDescription=shop\n[Service]\nUser=shop\n"
       "ExecStart=/usr/bin/node --permission --allow-fs-read=/srv/shop /srv/shop/server.js\n"
       "NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n")
    _w(r, "/etc/systemd/system/api.service", "[Service]\nDynamicUser=yes\n"
       "ExecStart=/srv/api/venv/bin/gunicorn app:app\n")
    _w(r, "/etc/systemd/system/cron-ish.service", "[Service]\nExecStart=/usr/bin/backup.sh\n")  # not an app
    _proc(r, 100, 1, 0, ["/srv/api/venv/bin/python3", "/srv/api/venv/bin/gunicorn", "app:app"])
    _proc(r, 101, 100, 999, ["/srv/api/venv/bin/python3", "/srv/api/venv/bin/gunicorn", "app:app"])
    _proc(r, 200, 1, 1001, ["/usr/bin/node", "/srv/shop/server.js"])
    _proc(r, 300, 1, 0, ["/usr/bin/python3", "/usr/bin/unattended-upgrade"])  # system python as root: ignored
    return r


def test_web_checks_pass_on_a_hardened_host(tmp_path):
    by = _by(_good(tmp_path))
    for cid in ("060", "061", "062", "063", "064", "065", "066", "067", "068"):
        assert by[f"PA-SCA-{cid}"]["status"] == "pass", (cid, by[f"PA-SCA-{cid}"]["evidence"])
    assert "2 PHP-FPM pools, 2 users" in by["PA-SCA-060"]["evidence"]
    assert "2 site configuration files" in by["PA-SCA-065"]["evidence"]


def test_web_checks_fail_on_a_weak_host(tmp_path):
    r = tmp_path / "bad"
    # RHEL-style: two pools under apache, one as root, nothing disabled, url include on
    _w(r, "/etc/php.ini", "allow_url_include = On\ndisable_functions =\n")
    _w(r, "/etc/php.d/90-local.ini", "disable_functions = exec,system\n")
    _w(r, "/etc/php-fpm.d/www.conf", "[www]\nuser = apache\n[shop]\nuser = apache\n[admin]\nuser = root\n")
    _w(r, "/etc/apache2/mods-enabled/php8.1.load", "LoadModule php_module /usr/lib/apache2/modules/libphp8.1.so\n")
    _w(r, "/var/www/html/uploads/x.txt", "", 0o666)
    os.chmod(r / "var/www/html/uploads", 0o777)
    _w(r, "/var/www/html/wp-config.php", "secret", 0o644)
    _w(r, "/var/www/html/sites/default/settings.php", "secret", 0o644)
    for d in ("var", "var/www", "var/www/html", "var/www/html/sites", "var/www/html/sites/default"):
        os.chmod(r / d, 0o755)
    os.chmod(r / "var/www/html/uploads", 0o777)
    _w(r, "/etc/systemd/system/app.service", "[Service]\nExecStart=/usr/bin/npm start\nWorkingDirectory=/srv\n")
    _w(r, "/etc/systemd/system/app.service.d/override.conf", "[Service]\nNoNewPrivileges=yes\n")
    _proc(r, 10, 1, 0, ["PM2 v5.3.0: God Daemon (/root/.pm2)"])
    _proc(r, 11, 10, 0, ["node", "/srv/app/index.js"])
    _proc(r, 20, 1, 0, ["/usr/bin/python3", "manage.py", "runserver", "0.0.0.0:80"])
    by = _by(r)
    st = {k: v["status"] for k, v in by.items()}
    ev = {k: v["evidence"] for k, v in by.items()}
    assert st["PA-SCA-060"] == "fail"
    assert "runs as root" in ev["PA-SCA-060"] and "share the web server account apache" in ev["PA-SCA-060"]
    assert "mod_php" in ev["PA-SCA-060"]
    # conf.d ini is read after php.ini: exec/system are disabled, the rest are not
    assert st["PA-SCA-061"] == "fail" and "shell_exec" in ev["PA-SCA-061"] and ": exec" not in ev["PA-SCA-061"]
    assert st["PA-SCA-062"] == "fail" and st["PA-SCA-063"] == "fail"
    assert st["PA-SCA-064"] == "fail" and "/var/www/html/uploads/" in ev["PA-SCA-064"]
    assert st["PA-SCA-065"] == "fail" and "settings.php" in ev["PA-SCA-065"] and "2 of 2" in ev["PA-SCA-065"]
    assert st["PA-SCA-066"] == "fail" and "pid 10" in ev["PA-SCA-066"] and "pid 20" in ev["PA-SCA-066"]
    assert "pid 11" not in ev["PA-SCA-066"]  # reported through its root parent
    assert st["PA-SCA-067"] == "fail" and "User=" in ev["PA-SCA-067"] and "NoNewPrivileges" not in ev["PA-SCA-067"]
    assert st["PA-SCA-068"] == "fail" and "app.service" in ev["PA-SCA-068"]


def test_web_checks_not_applicable_without_web_apps(tmp_path):
    r = tmp_path / "empty"
    r.mkdir()
    by = _by(r)
    for cid in ("060", "061", "062", "063", "064", "065", "066", "067", "068"):
        assert by[f"PA-SCA-{cid}"]["status"] == "n/a", cid


def test_plesk_pools_and_per_domain_ini(tmp_path):
    r = tmp_path / "plesk"
    _w(r, "/opt/plesk/php/8.3/etc/php.ini", "disable_functions =\n")
    _w(r, "/var/www/vhosts/system/example.com/etc/php.ini",
       "disable_functions = exec,system,shell_exec,passthru,proc_open,popen,pcntl_exec\n")
    _w(r, "/opt/plesk/php/8.3/etc/php-fpm.d/example.com.conf", "[example.com]\nuser = exuser\n"
       "php_admin_value[open_basedir] = /var/www/vhosts/example.com/:/tmp/\n")
    _w(r, "/opt/plesk/php/8.3/etc/php-fpm.d/shop.example.com.conf", "[shop.example.com]\nuser = exuser\n"
       "php_value[allow_url_include] = on\n")
    pools = php_pools(Host(str(r)))
    assert [p.name for p in pools] == ["example.com", "shop.example.com"]
    by = _by(r)
    # one subscription user for two domains: normal on Plesk, mentioned but passing
    assert by["PA-SCA-060"]["status"] == "pass" and "exuser" in by["PA-SCA-060"]["evidence"]
    assert by["PA-SCA-061"]["status"] == "fail" and "shop.example.com" in by["PA-SCA-061"]["evidence"]
    assert "example.com (PHP 8.3):" not in by["PA-SCA-061"]["evidence"].replace("shop.example.com", "")
    assert by["PA-SCA-062"]["status"] == "fail" and by["PA-SCA-063"]["status"] == "fail"
