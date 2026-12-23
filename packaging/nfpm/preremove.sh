#!/bin/sh
# Stop the service before files disappear. On upgrade (deb: "upgrade", rpm: $1 >= 1) do nothing.
case "$1" in
  upgrade|1) exit 0 ;;
esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now port-authority 2>/dev/null || true
  systemctl disable --now port-authority-hub 2>/dev/null || true
elif command -v rc-service >/dev/null 2>&1; then
  rc-service port-authority stop 2>/dev/null || true
  rc-update del port-authority 2>/dev/null || true
fi
if command -v nft >/dev/null 2>&1; then
  printf 'table inet port_authority\ndelete table inet port_authority\ntable netdev port_authority_fast\ndelete table netdev port_authority_fast\ntable inet port_authority_dos\ndelete table inet port_authority_dos\n' \
    | nft -f - 2>/dev/null || true
fi
exit 0
