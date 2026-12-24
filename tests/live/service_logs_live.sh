#!/bin/sh
# What do real services write when a client fails to log in under a name made to look like log text
# ("x'@'8.8.8.8", "EHLO [8.8.8.8]", "x>, rip=8.8.8.8, ")? And do the scenario packs count those failures
# against the client that really connected (127.0.0.1) and nothing against the address in the name?
#
# Private instances of MariaDB, PostgreSQL, exim, Dovecot, vsftpd or ProFTPD, nginx and Apache, each in its own network namespace with its
# data under a temporary directory; the installed services and their data are not touched. A service that
# is not installed is skipped. Needs root.
#   sudo sh tests/live/service_logs_live.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
for tool in unshare python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "SKIP: $tool is not installed"; exit 77; }
done
WORK=$(mktemp -d)
chmod 755 "$WORK"
mkdir "$WORK/logs"
trap 'rm -rf "$WORK"' EXIT
unshare -n true 2>/dev/null || { echo "SKIP: cannot create a network namespace"; exit 77; }
have() { command -v "$1" >/dev/null 2>&1; }
inside() {  # run a script in a fresh network namespace with loopback up
    { echo '#!/bin/sh'; echo 'ip link set lo up'; cat; } > "$WORK/inside.sh"
    chmod +x "$WORK/inside.sh"
    unshare -n "$WORK/inside.sh"
}

# ---------------------------------------------------------------------------------------------- MariaDB
if have mariadbd && have mariadb-install-db && have mariadb && id mysql >/dev/null 2>&1; then
    D="$WORK/mysql"; mkdir "$D"; chown mysql "$D"
    # Ubuntu 26.04 confines mariadbd with AppArmor to /var/lib/mysql, which also covers a binary started from
    # here (the profile attaches to the path). CI unloads that profile first; elsewhere the denials are shown.
    inside <<SH
mariadb-install-db --datadir=$D --user=mysql --skip-test-db >$D/install.log 2>&1
mariadbd --user=mysql --datadir=$D --socket=$D/s.sock --pid-file=$D/pid --port=3307 --bind-address=127.0.0.1 \
    --log-error=$D/error.log --log-warnings=2 --skip-name-resolve >$D/start.log 2>&1 &
PID=\$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [ -S $D/s.sock ] && break; sleep 1; done
mariadb --socket=$D/s.sock -e "CREATE USER 'app'@'%' IDENTIFIED BY 'right-password'" >/dev/null 2>&1
try() { mariadb -h 127.0.0.1 -P 3307 --protocol=tcp -u "\$1" -pwrong -e 'select 1' >/dev/null 2>&1; }
try "x'@'8.8.8.8"
try "x'@'8.8.8.8' (using password: YES)"
try "app"
try "nosuch"
mariadb -h 127.0.0.1 -P 3307 --protocol=tcp -u "nopass'@'8.8.8.8" -e 'select 1' >/dev/null 2>&1
sleep 1
kill \$PID; wait \$PID 2>/dev/null
SH
    grep "Access denied" "$D/error.log" > "$WORK/logs/mariadb.log" 2>/dev/null || {
        echo "mariadb ($(mariadbd --version 2>/dev/null)) logged no 'Access denied' line; its own output and log:"
        tail -20 "$D/install.log" "$D/start.log" "$D/error.log" 2>/dev/null | sed 's/^/     | /'
        dmesg 2>/dev/null | grep -i 'apparmor.*denied.*mariadb' | tail -5 | sed 's/^/     | /'
        echo "     (AppArmor? sudo apparmor_parser -R /etc/apparmor.d/mariadbd for the test, then reload it)"; }
else
    echo "skip mariadb (not installed)"
fi

# ------------------------------------------------------------------------------------------- PostgreSQL
PGBIN=$(find /usr/lib/postgresql -maxdepth 2 -name bin -type d 2>/dev/null | sort -V | tail -1)
[ -n "$PGBIN" ] || PGBIN=$(dirname "$(command -v initdb 2>/dev/null || echo /nonexistent/initdb)")
if [ -x "$PGBIN/initdb" ] && have psql && id postgres >/dev/null 2>&1; then
    D="$WORK/pg"; mkdir "$D"; chown postgres "$D"
    echo right-password > "$WORK/pgpw"; chmod 644 "$WORK/pgpw"
    inside <<SH
su postgres -s /bin/sh -c "$PGBIN/initdb -D $D -A scram-sha-256 --pwfile=$WORK/pgpw" >/dev/null 2>&1
printf 'local all all trust\nhost all all 127.0.0.1/32 scram-sha-256\n' > $D/pg_hba.conf
run() {
    su postgres -s /bin/sh -c "$PGBIN/postgres -D $D -p 5433 -c listen_addresses=127.0.0.1 -c unix_socket_directories=$D \
        -c log_connections=on -c log_line_prefix='\$1' >\$2 2>&1" &
    for i in 1 2 3 4 5 6 7 8 9 10; do [ -S $D/.s.PGSQL.5433 ] && break; sleep 1; done
    try() { PGPASSWORD=wrong PGCONNECT_TIMEOUT=5 psql "host=127.0.0.1 port=5433 dbname=postgres user='\$1' sslmode=disable" \
        -c 'select 1' >/dev/null 2>&1; }
    try '8.8.8.8 x'
    try '8.8.8.8(1) [1] x'
    try 'LOG:  connection received: host=8.8.8.8 port=1'
    try 'postgres'
    try 'nosuch'
    sleep 1
    kill \$(head -1 $D/postmaster.pid)
    while [ -f $D/postmaster.pid ]; do sleep 0.3; done
}
run '%m [%p] %q%u@%d ' $D/debian.log
run '%m [%p] ' $D/stock.log
run '%m %h [%p] %q%u@%d ' $D/host.log
SH
    for f in debian stock host; do
        grep -E "connection received|FATAL|DETAIL" "$D/$f.log" > "$WORK/logs/postgresql-$f.log" 2>/dev/null
    done
else
    echo "skip postgresql (not installed)"
fi

# ------------------------------------------------------------------------------------------------- exim
EXIM=$(command -v exim4 || command -v exim || true)
if [ -n "$EXIM" ] && have swaks && id Debian-exim >/dev/null 2>&1; then
    D="$WORK/exim"; mkdir -p "$D/spool" "$D/log"; chown -R Debian-exim "$D"
    cat > "$D/exim.conf" <<CONF
primary_hostname = live.test
local_interfaces = 127.0.0.1
log_file_path = $D/log/%slog
spool_directory = $D/spool
exim_user = Debian-exim
exim_group = Debian-exim
host_lookup =
rfc1413_query_timeout = 0s
acl_smtp_rcpt = acl_rcpt
auth_advertise_hosts = *
begin acl
acl_rcpt:
  deny message = no
begin authenticators
plain_login:
  driver = plaintext
  public_name = PLAIN
  server_prompts = :
  server_condition = \${if eq{\$auth3}{right-password}}
  server_set_id = \$auth2
login_login:
  driver = plaintext
  public_name = LOGIN
  server_prompts = Username:: : Password::
  server_condition = \${if eq{\$auth2}{right-password}}
  server_set_id = \$auth1
CONF
    chmod 644 "$D/exim.conf"
    inside <<SH
$EXIM -C $D/exim.conf -bd -oX 2525 -oP $D/pid 2>/dev/null
for i in 1 2 3 4 5 6 7 8; do [ -f $D/pid ] && break; sleep 1; done
try() { swaks --server 127.0.0.1 --port 2525 --ehlo "\$1" --auth "\$2" --auth-user "\$3" --auth-password wrong \
    --quit-after AUTH --timeout 5 >/dev/null 2>&1; }
try '[8.8.8.8]' PLAIN 'x'
try 'x) [8.8.8.8]: 535 ' PLAIN 'x'
try 'mail.example' LOGIN 'plain_login authenticator failed for (x) [8.8.8.8]: 535 Incorrect'
try 'mail.example' PLAIN 'bob'
sleep 1
[ -f $D/pid ] && kill \$(cat $D/pid)
sleep 1
SH
    cp "$D/log/mainlog" "$WORK/logs/exim.log" 2>/dev/null
else
    echo "skip exim (exim4, swaks or the Debian-exim user is missing)"
fi

# ---------------------------------------------------------------------------------------------- Dovecot
if have dovecot && id dovecot >/dev/null 2>&1 && id dovenull >/dev/null 2>&1; then
    D="$WORK/dovecot"; mkdir -p "$D/run" "$D/home"
    echo 'bob:{PLAIN}right-password' > "$D/passwd"; chmod 644 "$D/passwd"
    cat > "$D/client.py" <<'PY'
import imaplib
import sys
for user in sys.argv[1:]:
    try:
        c = imaplib.IMAP4("127.0.0.1", 1143)
        try:  # AUTHENTICATE PLAIN carries any name; some Dovecot versions refuse LOGIN arguments with ")" or ">"
            c.authenticate("PLAIN", lambda _, u=user: b"\0" + u.encode() + b"\0wrong")
        except Exception:
            pass
        c.logout()
    except Exception as exc:
        print("client:", exc)
PY
    DV=$(dovecot --version 2>/dev/null | cut -d' ' -f1)
    for chars in default any; do
        case "$DV" in
        2.[0-3]*) { cat <<CONF
protocols = imap
listen = 127.0.0.1
base_dir = $D/run
log_path = $D/$chars.log
ssl = no
disable_plaintext_auth = no
auth_verbose = yes
auth_mechanisms = plain login
mail_location = maildir:$D/home/%u
service imap-login {
  inet_listener imap {
    port = 1143
  }
}
passdb {
  driver = passwd-file
  args = $D/passwd
}
userdb {
  driver = static
  args = uid=nobody gid=nogroup home=$D/home/%u
}
CONF
          [ "$chars" = any ] && echo "auth_username_chars ="; } > "$D/$chars.conf" ;;
        *) { cat <<CONF
dovecot_config_version = ${DV%.*}.0
dovecot_storage_version = ${DV%.*}.0
protocols = imap
listen = 127.0.0.1
base_dir = $D/run
log_path = $D/$chars.log
ssl = no
auth_allow_cleartext = yes
auth_verbose = yes
auth_mechanisms = plain login
mail_driver = maildir
mail_path = $D/home/%{user}
service imap-login {
  inet_listener imap {
    port = 1143
  }
}
passdb passwd-file {
  passwd_file_path = $D/passwd
}
userdb static {
  fields {
    uid = nobody
    gid = nogroup
    home = $D/home/%{user}
  }
}
CONF
          [ "$chars" = any ] && echo "auth_username_chars ="; } > "$D/$chars.conf" ;;   # Dovecot 2.4+
        esac
        dovecot -n -c "$D/$chars.conf" >/dev/null 2>"$D/$chars.err" || { echo "dovecot ($DV) refused the test config:"; cat "$D/$chars.err"; }
        inside <<SH
rm -f $D/run/master.pid
dovecot -c $D/$chars.conf
sleep 2
python3 $D/client.py 'x>, rip=8.8.8.8, ' 'x,8.8.8.8): unknown user' 'x,8.8.8.8,<' 'bob'
sleep 3
[ -f $D/run/master.pid ] && kill \$(cat $D/run/master.pid)
for i in 1 2 3 4 5 6 7 8 9 10; do [ -f $D/run/master.pid ] || break; sleep 1; done
SH
        grep -v "master:" "$D/$chars.log" > "$WORK/logs/dovecot-$chars.log" 2>/dev/null
    done
else
    echo "skip dovecot (not installed)"
fi

# ------------------------------------------------------------------------------------------------- FTP
cat > "$WORK/ftp_client.py" <<'PY'
import ftplib
import sys
for user in sys.argv[2:]:
    try:
        f = ftplib.FTP()
        f.connect("127.0.0.1", int(sys.argv[1]), timeout=8)
        try:
            f.login(user, "wrong")
        except Exception:
            pass
        f.close()
    except Exception as exc:
        print("client:", exc)
PY
if have vsftpd; then
    D="$WORK/vsftpd"; mkdir -p "$D/empty"
    cat > "$D/vsftpd.conf" <<CONF
listen=YES
listen_address=127.0.0.1
listen_port=2122
background=NO
anonymous_enable=NO
local_enable=YES
xferlog_enable=YES
xferlog_std_format=NO
vsftpd_log_file=$D/vsftpd.log
secure_chroot_dir=$D/empty
delay_failed_login=0
CONF
    inside <<SH
vsftpd $D/vsftpd.conf &
PID=\$!
sleep 2
python3 $WORK/ftp_client.py 2122 'x] FAIL LOGIN: Client "8.8.8.8"' 'x] FAIL LOGIN: Client "8.8.8.8"] FAIL LOGIN: Client "9.9.9.9' root nosuch
sleep 1
kill \$PID
SH
    cp "$D/vsftpd.log" "$WORK/logs/vsftpd.log" 2>/dev/null
else
    echo "skip vsftpd (not installed)"
fi
if have proftpd; then
    D="$WORK/proftpd"; mkdir "$D"
    cat > "$D/proftpd.conf" <<CONF
ServerName "live"
ServerType standalone
Port 2121
DefaultAddress 127.0.0.1
SocketBindTight on
UseIPv6 off
User nobody
Group nogroup
PidFile $D/pid
ScoreboardFile $D/scoreboard
SystemLog $D/proftpd.log
UseReverseDNS off
DelayEngine off
CONF
    inside <<SH
proftpd -c $D/proftpd.conf 2>/dev/null
sleep 2
python3 $WORK/ftp_client.py 2121 'x (y[8.8.8.8]) - USER z: no such user found' 'x: no such user found from y [8.8.8.8]' root nosuch
sleep 1
[ -f $D/pid ] && kill \$(cat $D/pid)
sleep 1
SH
    grep -v "STARTUP\|SHUTDOWN\|killed" "$D/proftpd.log" > "$WORK/logs/proftpd.log" 2>/dev/null
else
    echo "skip proftpd (not installed; it and vsftpd exclude each other as packages)"
fi

# ------------------------------------------------------------------------------------------------ nginx
if have nginx && have curl; then
    D="$WORK/nginx"; mkdir "$D"
    cat > "$D/nginx.conf" <<CONF
daemon on;
pid $D/pid;
error_log $D/error.log;
events {}
http {
  access_log $D/access.log combined;
  client_body_temp_path $D/b; proxy_temp_path $D/p; fastcgi_temp_path $D/f; uwsgi_temp_path $D/u; scgi_temp_path $D/s;
  server {
    listen 127.0.0.1:8088;
    location = /wp-login.php { return 200 "x"; }
    location / { return 404; }
  }
}
CONF
    inside <<SH
nginx -c $D/nginx.conf
sleep 1
U=http://127.0.0.1:8088
curl -s -o /dev/null -u '8.8.8.8 x y:wrong' \$U/.git/config
curl -s -o /dev/null -u 'a b:x' \$U/.env
curl -s -o /dev/null -u 'a" [x] "GET / HTTP/1.1" 200 1 b:x' \$U/.aws/credentials
curl -s -o /dev/null -e '8.8.8.8 - - [x] "GET /.env HTTP/1.1" 404 1' -A 'x" 8.8.8.8 - - [x] "GET /.env HTTP/1.1" 404 1 "' \$U/.env
curl -s -o /dev/null -X POST -u 'a b:x' -d x=y \$U/wp-login.php
sleep 1
[ -f $D/pid ] && kill \$(cat $D/pid)
SH
    cp "$D/access.log" "$WORK/logs/nginx.log" 2>/dev/null
else
    echo "skip nginx (nginx or curl is not installed)"
fi

# ----------------------------------------------------------------------------------------------- Apache
if have apache2 && have curl && [ -f /usr/lib/apache2/modules/mod_mpm_event.so ]; then
    D="$WORK/apache"; mkdir -p "$D/www"
    cat > "$D/httpd.conf" <<CONF
ServerRoot $D
PidFile $D/pid
Listen 127.0.0.1:8089
ServerName live.test
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
User www-data
Group www-data
ErrorLog $D/error.log
LogFormat "%h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" combined
LogFormat "%v:%p %h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" vhost_combined
CustomLog $D/access.log combined
CustomLog $D/vhost.log vhost_combined
DocumentRoot $D/www
CONF
    inside <<SH
apache2 -f $D/httpd.conf
sleep 2
U=http://127.0.0.1:8089
curl -s -o /dev/null -u 'a b:x' \$U/.env
curl -s -o /dev/null \$U/.aws/credentials
curl -s -o /dev/null --path-as-is -A 'x" 8.8.8.8 - - [x] "GET /.env HTTP/1.1" 404 1 "' "\$U/?id=1\"%20or%20\"1\"=\"1"
curl -s -o /dev/null -H 'Host: 8.8.8.8' \$U/.git/config
sleep 1
[ -f $D/pid ] && kill \$(cat $D/pid)
sleep 1
SH
    cat "$D/access.log" "$D/vhost.log" > "$WORK/logs/apache.log" 2>/dev/null
else
    echo "skip apache (apache2 or curl is not installed)"
fi

# ------------------------------------------------------------------------------------------- the checks
PYTHONPATH="$ROOT/src" python3 - "$WORK/logs" <<'PY'
import dataclasses
import os
import sys

from port_authority.config import ScenariosConfig
from port_authority.scenarios import ScenarioEngine

logs = sys.argv[1]
failed = 0


def check(ok, text):
    global failed
    print(("ok   " if ok else "FAIL ") + text)
    failed += not ok


def replay(name, packs):
    cfg = ScenariosConfig(enabled=True, packs=packs)
    eng = ScenarioEngine(lambda: cfg, lambda ip, sc, line, n: None, root="/nonexistent")
    scs = [dataclasses.replace(sc, threshold=10 ** 6) for p in eng.packs for sc in p.scenarios]
    lines = [x.rstrip("\n") for x in open(os.path.join(logs, name), encoding="utf-8", errors="replace")]
    for line in lines:
        eng.feed(line, scs)
    counted = {}
    for (sid, src), dq in eng._buckets.items():
        counted[(sid, src)] = len(dq)
    return lines, counted


# file -> (packs, {scenario: the least number of failures that must be counted against 127.0.0.1})
EXPECT = {
    "mariadb.log": (["databases"], {"databases-mysql-auth": 5}),
    "postgresql-debian.log": (["databases"], {"databases-pg-conn": 5}),
    "postgresql-stock.log": (["databases"], {"databases-pg-conn": 5}),
    "postgresql-host.log": (["databases"], {"databases-pg-auth": 5}),
    "exim.log": (["mail"], {"mail-exim-auth": 3}),
    "dovecot-default.log": (["mail"], {"mail-imap-auth": 4, "mail-dovecot-passdb": 1}),
    "dovecot-any.log": (["mail"], {"mail-imap-auth": 4}),
    "vsftpd.log": (["ftp"], {"ftp-vsftpd": 4}),
    "proftpd.log": (["ftp"], {"ftp-proftpd": 4}),
    # a Basic-auth user name with spaces must not hide the request (nor name anybody else)
    "nginx.log": (["web", "wordpress"], {"web-sensitive": 4, "wordpress-login-bf": 1}),
    # both of Debian's formats; a quote in the URL must not take the request out of the 404 count
    "apache.log": (["web"], {"web-sensitive": 6, "web-404-scan": 8}),
}
ran = 0
for name, (packs, want) in EXPECT.items():
    if not os.path.exists(os.path.join(logs, name)):
        continue
    ran += 1
    lines, counted = replay(name, packs)
    before = failed
    crafted = sum("8.8.8.8" in x for x in lines)
    check(crafted >= 2, f"{name}: the service wrote the crafted names into its log as they came ({crafted} lines)")
    wrong = {k: v for k, v in counted.items() if k[1] != "127.0.0.1"}
    check(not wrong, f"{name}: nothing is counted against an address from a name {wrong or ''}")
    for sid, least in want.items():
        got = counted.get((sid, "127.0.0.1"), 0)
        check(got >= least, f"{name}: {sid} counted {got} failures against the real client (at least {least})")
    if failed > before:  # show what the service really wrote
        print("\n".join("     | " + x[:300] for x in lines[:40]))
if not ran:
    print("SKIP: none of the services is installed")
    sys.exit(77)
print(f"all service log checks passed ({ran} logs)" if not failed else f"{failed} check(s) FAILED")
sys.exit(1 if failed else 0)
PY
