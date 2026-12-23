#!/bin/sh
# Remove the generated virtualenv. Config, secrets and state are kept (deb "purge" removes them).
case "$1" in
  upgrade|1) exit 0 ;;
esac
rm -rf /opt/port-authority
[ -L /usr/bin/port-authority ] && rm -f /usr/bin/port-authority
if [ "$1" = "purge" ]; then
  rm -rf /etc/port-authority /var/lib/port-authority /var/log/port-authority
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload 2>/dev/null || true
fi
exit 0
