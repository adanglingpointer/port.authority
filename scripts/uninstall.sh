#!/usr/bin/env bash
# Remove port.authority. Keeps /etc/port-authority and /var/lib/port-authority unless --purge.
set -euo pipefail

PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0 $*" >&2; exit 1; }

echo "==> stopping service"
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl disable --now port-authority port-authority-update.timer 2>/dev/null || true
  rm -f /etc/systemd/system/port-authority.service /etc/systemd/system/port-authority-update.service \
    /etc/systemd/system/port-authority-update.timer
  rm -rf /etc/systemd/system/port-authority.service.d
  systemctl daemon-reload
elif command -v rc-service >/dev/null 2>&1; then
  rc-service port-authority stop 2>/dev/null || true
  rc-update del port-authority default 2>/dev/null || true
  rm -f /etc/init.d/port-authority
fi
rm -f /etc/periodic/daily/port-authority-update
rm -rf /opt/port-authority/venv.prev

echo "==> removing nftables tables and XDP program"
if command -v nft >/dev/null 2>&1; then
  printf 'table inet port_authority\ndelete table inet port_authority\ntable netdev port_authority_fast\ndelete table netdev port_authority_fast\ntable inet port_authority_dos\ndelete table inet port_authority_dos\n' \
    | nft -f - 2>/dev/null || true
fi
if command -v bpftool >/dev/null 2>&1 && [[ -d /sys/fs/bpf/port_authority ]]; then
  for dev in /sys/class/net/*; do
    bpftool net detach xdp dev "$(basename "$dev")" 2>/dev/null || true
    bpftool net detach xdpgeneric dev "$(basename "$dev")" 2>/dev/null || true
  done
  rm -rf /sys/fs/bpf/port_authority
fi

echo "==> removing files"
rm -rf /opt/port-authority /usr/share/port-authority
rm -f /usr/local/bin/port-authority /etc/sudoers.d/port-authority \
      /etc/modules-load.d/port-authority.conf /etc/sysctl.d/90-port-authority.conf /etc/xdg/autostart/port-authority-agent.desktop /run/motd.d/port-authority \
      /etc/modprobe.d/port-authority-shields.conf
if [[ -L /usr/bin/port-authority ]]; then rm -f /usr/bin/port-authority; fi

if [[ $PURGE -eq 1 ]]; then
  echo "==> purging config, state and groups"
  rm -rf /etc/port-authority /var/lib/port-authority /run/port-authority /var/log/port-authority.log
  for g in port-authority-admin port-authority; do
    if getent group "$g" >/dev/null; then
      if command -v groupdel >/dev/null 2>&1; then groupdel "$g"; else delgroup "$g"; fi
    fi
  done
else
  echo "kept /etc/port-authority and /var/lib/port-authority (use --purge to delete them)"
fi
echo "port.authority removed."
