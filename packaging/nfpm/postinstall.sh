#!/bin/sh
# port.authority post-install (deb, rpm, apk, archlinux). POSIX sh.
set -e

PREFIX=/opt/port-authority
WHEELS=/usr/share/port-authority/wheels

find_python() {
  for c in python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
      command -v "$c"
      return 0
    fi
  done
  return 1
}

add_group() {
  getent group "$1" >/dev/null 2>&1 && return 0
  if command -v groupadd >/dev/null 2>&1; then groupadd --system "$1"; else addgroup -S "$1"; fi
}

PY="$(find_python)" || { echo "port-authority: Python >= 3.9 is required" >&2; exit 1; }

# (Re)create the virtualenv from the bundled wheels. --system-site-packages lets a distro
# package such as python3-netfilterqueue provide packet inspection; --ignore-installed makes sure
# the venv gets its own copy even if another port-authority is installed system-wide.
rm -rf "$PREFIX/venv"
mkdir -p "$PREFIX"
"$PY" -m venv --system-site-packages "$PREFIX/venv"
"$PREFIX/venv/bin/python" -m pip install --quiet --no-index --ignore-installed --find-links "$WHEELS" port-authority
ln -sf "$PREFIX/venv/bin/port-authority" /usr/bin/port-authority

add_group port-authority
add_group port-authority-admin
install -d -m 0750 -o root -g port-authority /etc/port-authority /etc/port-authority/rules.d
chgrp port-authority /etc/port-authority/config.toml 2>/dev/null || true
chmod 0640 /etc/port-authority/config.toml 2>/dev/null || true
if [ ! -f /etc/port-authority/secrets.toml ]; then
  install -m 0600 -o root -g root /usr/share/port-authority/secrets.toml.example /etc/port-authority/secrets.toml
fi
install -d -m 0750 /var/lib/port-authority

modprobe nfnetlink_queue 2>/dev/null || true
sysctl -q -p /usr/lib/sysctl.d/90-port-authority.conf 2>/dev/null || true

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  # restart only if it was already running (upgrade); never auto-start on first install
  if systemctl is-active --quiet port-authority; then systemctl restart port-authority || true; fi
fi

if ! "$PREFIX/venv/bin/python" -c 'import netfilterqueue' 2>/dev/null; then
  echo "port-authority: packet inspection needs NetfilterQueue (Debian/Ubuntu: apt install python3-netfilterqueue)."
fi
cat <<'MSG'
port.authority installed in MONITOR mode (nothing is blocked yet).
  1. sudo port-authority setup      (alerts by email, Slack, ntfy, Telegram...; finds your web logs)
  2. Add your admin/VPN IPs to [lists] allow in /etc/port-authority/config.toml
  3. sudo port-authority doctor
  4. sudo systemctl enable --now port-authority      (Alpine: rc-update add port-authority; rc-service port-authority start)
  5. Admins: sudo usermod -aG port-authority,port-authority-admin <user>
Emergency off switch: sudo port-authority panic
MSG
exit 0
