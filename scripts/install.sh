#!/usr/bin/env bash
# port.authority installer for Debian/Ubuntu, Fedora, RHEL/Rocky/Alma/Oracle (8+),
# openSUSE/SLES, Arch/Manjaro and Alpine.
#
#   sudo ./scripts/install.sh                     # install, leave the service stopped
#   sudo ./scripts/install.sh --admin alice --start
#   sudo ./scripts/install.sh --help
#
# Installs into /opt/port-authority (a Python virtualenv), config in /etc/port-authority,
# state in /var/lib/port-authority. Never overwrites an existing config or secrets file.
# Setup asks for the protection setting (default: Monitor then On, which blocks nothing for the first 24 hours).
set -euo pipefail

PREFIX="/opt/port-authority"
ETC="/etc/port-authority"
STATE="/var/lib/port-authority"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADMINS=()
VIEWERS=()
START=0
SETUP=1
DEPS_ONLY=0
NO_SERVICE=0
NO_KERNEL=0
WITH_SUDOERS=0
NO_NFQUEUE=0
WITH_XDP=0
WITH_EBPF=0
WITH_OUTBOUND=0
WITH_HOST_DEFENSE=0
WITH_INTEGRITY=0
WITH_HOTPATCH=0
WITH_HUB=0
INSPECT_NOTE=0
PKG_LOG="/var/log/port-authority-install.log"
NO_AUTO_UPDATE=0

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: sudo scripts/install.sh [options]

  --admin USER       add USER to port-authority-admin and port-authority (repeatable)
  --viewer USER      add USER to port-authority (read-only) (repeatable)
  --start            enable and start the service after installing
  --no-setup         skip the first-run questions (alerts, web logs); run 'port-authority setup' later
  --no-auto-update   do not install new signed releases on their own (still tells you about them);
                     change later with: sudo port-authority update --auto on|off
  --with-sudoers     install /etc/sudoers.d/port-authority (service control + panic for admins)
  --no-nfqueue       skip the NetfilterQueue build (web-log sensor + lists only)
  --with-xdp         install clang/libbpf/bpftool, build the XDP fast-path object, add the systemd drop-in
  --with-ebpf        build the pa-ebpf agent (installs Go, clang, libbpf headers) and add the systemd
                     drop-in; [ebpf] detection is on by default (release packages already include the agent)
  --with-outbound-attribution
                     add CAP_SYS_PTRACE (systemd drop-in) so outbound alerts can name the process
  --with-host-defense
                     add CAP_SYS_PTRACE + CAP_KILL and read-only /home (systemd drop-in) for the
                     runtime monitor, playbook kill/suspend/snapshot and decoy files in home dirs
  --with-integrity   read-only /home and /root for [fim], writable web roots for [malware] quarantine,
                     CAP_KILL for Kubernetes policy kills (systemd drop-in)
  --with-hotpatch    add CAP_SYS_PTRACE, CAP_SETUID and CAP_SETGID (systemd drop-in) for [hotpatch]:
                     patching one method inside running Java or Python programs
  --with-hub         also install the port-authority-hub service (central console; not started)
  --deps-only        only install OS packages
  --no-service       do not install systemd/OpenRC service files (containers, CI)
  --no-kernel        do not load kernel modules or write sysctl/modules-load files (containers, CI)
  -y, --yes          accepted for compatibility (the installer never prompts)
  -h, --help         show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --admin) [[ $# -ge 2 ]] || die "--admin needs a user"; ADMINS+=("$2"); shift 2 ;;
    --viewer) [[ $# -ge 2 ]] || die "--viewer needs a user"; VIEWERS+=("$2"); shift 2 ;;
    --start) START=1; shift ;;
    --no-setup) SETUP=0; shift ;;
    --with-sudoers) WITH_SUDOERS=1; shift ;;
    --no-auto-update) NO_AUTO_UPDATE=1; shift ;;
    --no-nfqueue) NO_NFQUEUE=1; shift ;;
    --with-xdp) WITH_XDP=1; shift ;;
    --with-ebpf) WITH_EBPF=1; shift ;;
    --with-outbound-attribution) WITH_OUTBOUND=1; shift ;;
    --with-host-defense) WITH_HOST_DEFENSE=1; shift ;;
    --with-integrity) WITH_INTEGRITY=1; shift ;;
    --with-hotpatch) WITH_HOTPATCH=1; shift ;;
    --with-hub) WITH_HUB=1; shift ;;
    --deps-only) DEPS_ONLY=1; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --no-kernel) NO_KERNEL=1; shift ;;
    -y|--yes) shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run as root: sudo $0 $*"
[[ -f "$SRC/pyproject.toml" ]] || die "run this from a port.authority source checkout"
export DEBIAN_FRONTEND=noninteractive

# --------------------------------------------------------------------- distro detection
[[ -r /etc/os-release ]] || die "/etc/os-release not found; unsupported system"
# shellcheck disable=SC1091
. /etc/os-release
OS_ID="${ID:-unknown}"
OS_LIKE="${ID_LIKE:-}"
OS_VER="${VERSION_ID:-0}"
OS_MAJOR="${OS_VER%%.*}"

family() {
  case " $OS_ID $OS_LIKE " in
    *" alpine "*) echo alpine ;;
    *" arch "*|*" archlinux "*|*" manjaro "*|*" endeavouros "*) echo arch ;;
    *" opensuse"*|*" suse "*|*" sles "*) echo suse ;;
    *" fedora "*)
      if [[ "$OS_ID" == "fedora" ]]; then echo fedora; else echo rhel; fi ;;
    *" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*) echo rhel ;;
    *" debian "*|*" ubuntu "*) echo debian ;;
    *) echo unknown ;;
  esac
}
FAMILY="$(family)"
log "detected ${PRETTY_NAME:-$OS_ID} (family: $FAMILY)"

install_packages() {
  case "$FAMILY" in
    debian)
      apt-get update -qq
      apt-get install -y -qq python3 python3-venv python3-pip python3-dev nftables gcc \
        libnetfilter-queue-dev libnfnetlink-dev ca-certificates
      # Ubuntu 20.04 ships Python 3.8 as python3; its archive has 3.9 alongside
      if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
        apt-get install -y -qq python3.9 python3.9-venv python3.9-dev
      fi
      ;;
    fedora)
      dnf install -y -q python3 python3-pip python3-devel nftables gcc libnetfilter_queue-devel \
        libnfnetlink-devel ca-certificates shadow-utils
      ;;
    rhel)
      dnf install -y -q dnf-plugins-core || true
      # libnetfilter_queue-devel lives in CRB (EL9+) / PowerTools (EL8); Oracle Linux names it per release
      dnf config-manager --set-enabled crb >/dev/null 2>&1 \
        || dnf config-manager --set-enabled powertools >/dev/null 2>&1 \
        || dnf config-manager --set-enabled "ol${OS_MAJOR}_codeready_builder" >/dev/null 2>&1 || true
      local py="python3 python3-devel python3-pip"
      if [[ "$OS_MAJOR" -le 8 ]]; then py="python3.11 python3.11-devel python3.11-pip"; fi
      # shellcheck disable=SC2086
      dnf install -y -q $py nftables gcc ca-certificates shadow-utils
      dnf install -y -q libnetfilter_queue-devel libnfnetlink-devel \
        || warn "libnetfilter_queue-devel unavailable (enable CRB/EPEL); packet inspection will be skipped"
      ;;
    suse)
      zypper --non-interactive refresh
      local py="python3 python3-devel python3-pip"
      # Leap/SLES 15 ship Python 3.6 as python3 and 3.11 as python311; Leap 16 and Tumbleweed have no python311.
      # Decided by the release, not by the python3 already there: minimal images have none.
      if [[ "$OS_ID" != *tumbleweed* && "$OS_MAJOR" =~ ^[0-9]+$ && "$OS_MAJOR" -le 15 ]]; then
        py="python311 python311-devel python311-pip"
      fi
      # shellcheck disable=SC2086
      zypper --non-interactive install -y $py nftables gcc libnetfilter_queue-devel libnfnetlink-devel ca-certificates shadow
      ;;
    arch)
      # No -y: refreshing the package lists without upgrading (-Sy) is a partial upgrade, which Arch does not
      # support and which can leave the new packages linked against libraries the system does not have yet
      pacman -S --noconfirm --needed python python-pip nftables gcc libnetfilter_queue libnfnetlink ca-certificates \
        || { echo "warning: pacman could not install the packages; bring the system up to date first: sudo pacman -Syu" >&2; exit 1; }
      ;;
    alpine)
      apk add --no-cache python3 py3-pip python3-dev nftables gcc musl-dev linux-headers \
        libnetfilter_queue-dev libnfnetlink-dev bash shadow ca-certificates
      ;;
    *)
      die "unsupported distribution '$OS_ID'. Install python3 (>=3.9), nftables, gcc and libnetfilter_queue headers manually, then open an issue so we can add it."
      ;;
  esac
}

install_xdp_toolchain() {
  case "$FAMILY" in
    debian)
      apt-get install -y -qq clang llvm libbpf-dev linux-libc-dev make
      apt-get install -y -qq bpftool 2>/dev/null \
        || apt-get install -y -qq linux-tools-common "linux-tools-$(uname -r)" \
        || warn "bpftool package not found; install it manually"
      ;;
    fedora|rhel) dnf install -y -q clang llvm libbpf-devel kernel-headers bpftool make ;;
    suse) zypper --non-interactive install -y clang llvm libbpf-devel linux-glibc-devel bpftool make ;;
    arch) pacman -S --noconfirm --needed clang llvm libbpf linux-api-headers bpf make ;;
    alpine) apk add --no-cache clang llvm libbpf-dev linux-headers bpftool make ;;
  esac
}

find_python() {
  local c
  for c in python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
      command -v "$c"
      return 0
    fi
  done
  return 1
}

add_group() {
  local g="$1"
  getent group "$g" >/dev/null 2>&1 && return 0
  if command -v groupadd >/dev/null 2>&1; then groupadd --system "$g"; else addgroup -S "$g"; fi
  log "created group $g"
}

add_user_to_group() {
  local u="$1" g="$2"
  id "$u" >/dev/null 2>&1 || die "user '$u' does not exist"
  if command -v usermod >/dev/null 2>&1; then usermod -aG "$g" "$u"; else addgroup "$u" "$g"; fi
}

# --------------------------------------------------------------------- 1. packages
log "installing OS packages (details in $PKG_LOG)"
export DEBIAN_FRONTEND=noninteractive
# The package manager's own progress goes to a log file; it is shown only if something fails.
# In a subshell with errexit on, so a failing step stops it as before (an `if` would switch errexit off inside).
set +e
( set -e; install_packages ) >"$PKG_LOG" 2>&1
PKG_RC=$?
set -e
if [[ $PKG_RC -ne 0 ]]; then
  tail -n 30 "$PKG_LOG" >&2
  die "installing OS packages failed with exit code $PKG_RC (full output: $PKG_LOG)"
fi
# (not shown: update-alternatives' "skip creation of <man page>" on images without man pages, pacman's "up to date")
grep -a 'warning:' "$PKG_LOG" | grep -v -e 'skip creation of /usr/share/man/' -e 'is up to date -- skipping' | sed 's/\x1b\[[0-9;]*m//g; s/^.*warning: //' | while IFS= read -r line; do warn "$line"; done || true
[[ $DEPS_ONLY -eq 1 ]] && { log "dependencies installed (--deps-only)"; exit 0; }

PY="$(find_python)" || die "no Python >= 3.9 found after installing packages"
log "using $PY ($("$PY" --version 2>&1))"

# --------------------------------------------------------------------- 2. virtualenv
log "creating virtualenv in $PREFIX/venv"
mkdir -p "$PREFIX"
"$PY" -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip setuptools wheel
if [[ $NO_NFQUEUE -eq 0 ]] && "$PREFIX/venv/bin/pip" install -q "${SRC}[nfqueue]"; then
  log "installed port.authority with NFQUEUE packet inspection"
else
  [[ $NO_NFQUEUE -eq 0 ]] && warn "NetfilterQueue failed to build; installing without packet inspection (web-log sensor and lists still work)"
  "$PREFIX/venv/bin/pip" install -q "$SRC"
fi
ln -sf "$PREFIX/venv/bin/port-authority" /usr/local/bin/port-authority
# sudo's secure_path on RHEL-family systems does not include /usr/local/bin
if [[ "$FAMILY" == "rhel" || "$FAMILY" == "fedora" || "$FAMILY" == "suse" ]]; then
  ln -sf "$PREFIX/venv/bin/port-authority" /usr/bin/port-authority
fi
PA_BIN="$(command -v port-authority)"

# --------------------------------------------------------------------- 3. groups, dirs, config
add_group port-authority
add_group port-authority-admin
for u in "${ADMINS[@]}"; do
  add_user_to_group "$u" port-authority-admin
  add_user_to_group "$u" port-authority
  log "added $u as admin (log out and back in for group membership to apply)"
done
for u in "${VIEWERS[@]}"; do
  add_user_to_group "$u" port-authority
  log "added $u as viewer"
done

install -d -m 0750 -o root -g port-authority "$ETC" "$ETC/rules.d"
install -d -m 0750 -o root -g root "$STATE"
if [[ -f "$ETC/config.toml" ]]; then
  log "keeping existing $ETC/config.toml (new example: $ETC/config.toml.example)"
  # Configs from 0.1.1 and earlier carry the old template's [updates] enabled = false / repo = "" (checks were
  # opt-in then). Bring an unedited block up to the new defaults; a repo you set yourself is left alone.
  if awk '/^\[updates\]/{u=1;next} /^\[/{u=0} u && /^repo *= *""/{f=1} END{exit !f}' "$ETC/config.toml"; then
    sed -i -e '/^\[updates\]/,/^\[/{s/^enabled *= *false/enabled = true/;s|^repo *= *""|repo = "adanglingpointer/port.authority"|}' \
      "$ETC/config.toml"
    log "turned on update checks and automatic installs in $ETC/config.toml (off: port-authority update --auto off)"
  fi
  install -m 0640 -o root -g port-authority "$SRC/config/port-authority.toml" "$ETC/config.toml.example"
else
  install -m 0640 -o root -g port-authority "$SRC/config/port-authority.toml" "$ETC/config.toml"
  log "installed $ETC/config.toml"
fi
install -m 0640 -o root -g port-authority "$SRC/config/rules.d/example.toml.disabled" "$ETC/rules.d/example.toml.disabled"
if [[ ! -f "$ETC/secrets.toml" ]]; then
  install -m 0600 -o root -g root "$SRC/config/secrets.toml.example" "$ETC/secrets.toml"
fi
chmod 0600 "$ETC/secrets.toml"

install -d -m 0755 /usr/share/port-authority
cp -R "$SRC/packaging/grafana" "$SRC/packaging/systemd" /usr/share/port-authority/ 2>/dev/null || true

if [[ $WITH_XDP -eq 1 ]]; then
  log "building the XDP fast-path object"
  install_xdp_toolchain
  make -C "$SRC/packaging/xdp" >/dev/null
  install -D -m 0644 "$SRC/packaging/xdp/pa_xdp.o" "$PREFIX/xdp/pa_xdp.o"
  log "installed $PREFIX/xdp/pa_xdp.o (enable with [fastpath] mode = \"xdp\")"
fi

if [[ $WITH_EBPF -eq 1 ]]; then
  log "building the pa-ebpf agent"
  install_xdp_toolchain
  case "$FAMILY" in
    debian) apt-get install -y -qq golang-go ;;
    fedora|rhel) dnf install -y -q golang ;;
    suse) zypper --non-interactive install -y go ;;
    arch) pacman -S --noconfirm --needed go ;;
    alpine) apk add --no-cache go ;;
  esac
  # Go 1.21+ fetches the required toolchain (1.22) by itself when the distribution's Go is older
  (cd "$SRC/agent" && go generate ./... >/dev/null && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o pa-ebpf .) \
    || die "building pa-ebpf failed (needs Go 1.21+, clang and the libbpf headers)"
  install -D -m 0755 "$SRC/agent/pa-ebpf" /usr/lib/port-authority/pa-ebpf
  "/usr/lib/port-authority/pa-ebpf" --check >/dev/null 2>&1 || warn "pa-ebpf --check failed: see 'sudo /usr/lib/port-authority/pa-ebpf --check'"
  log "installed /usr/lib/port-authority/pa-ebpf (detection and the CVE shields use it after a restart)"
fi

# desktop prompt for [runtime] blocks; it starts only in graphical sessions, and only answers for admins
if [[ -d /etc/xdg ]]; then
  install -D -m 0644 "$SRC/packaging/xdg/port-authority-agent.desktop" /etc/xdg/autostart/port-authority-agent.desktop
fi

# --------------------------------------------------------------------- 4. kernel
if [[ $NO_KERNEL -eq 0 ]]; then
  install -D -m 0644 "$SRC/packaging/modules-load.d/port-authority.conf" /etc/modules-load.d/port-authority.conf
  install -D -m 0644 "$SRC/packaging/sysctl.d/90-port-authority.conf" /etc/sysctl.d/90-port-authority.conf
  # [shields]: the daemon may write this one file (it must exist before the sandboxed service starts)
  [[ -e /etc/modprobe.d/port-authority-shields.conf ]] || \
    install -D -m 0644 "$SRC/packaging/modprobe.d/port-authority-shields.conf" /etc/modprobe.d/port-authority-shields.conf
  if ! modprobe nfnetlink_queue 2>/dev/null || ! modprobe nft_queue 2>/dev/null; then
    INSPECT_NOTE=1
    warn "packet inspection will be off: this kernel could not load nfnetlink_queue / nft_queue."
    printf '         It is optional. Blocking, ban lists, web and SSH logs and the program checks all work\n' >&2
    printf '         without it. To turn it on later: sudo modprobe nfnetlink_queue nft_queue, then restart\n' >&2
    printf '         port-authority. (In a container or on an LXC/OpenVZ VPS, the host must provide them.)\n' >&2
  fi
  modprobe nf_conntrack 2>/dev/null || true
  sysctl -q -p /etc/sysctl.d/90-port-authority.conf 2>/dev/null || warn "could not set nf_conntrack_acct now; the daemon will retry"
fi

# --------------------------------------------------------------------- 5. service
if [[ $NO_SERVICE -eq 0 ]]; then
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    install -D -m 0644 "$SRC/packaging/systemd/port-authority.service" /etc/systemd/system/port-authority.service
    if [[ $WITH_XDP -eq 1 ]]; then
      install -D -m 0644 "$SRC/packaging/systemd/port-authority.service.d/xdp.conf" \
        /etc/systemd/system/port-authority.service.d/xdp.conf
    fi
    if [[ $WITH_EBPF -eq 1 ]]; then
      install -D -m 0644 "$SRC/packaging/systemd/port-authority.service.d/ebpf.conf" \
        /etc/systemd/system/port-authority.service.d/ebpf.conf
    fi
    if [[ $WITH_OUTBOUND -eq 1 ]]; then
      install -D -m 0644 "$SRC/packaging/systemd/port-authority.service.d/outbound-attribution.conf" \
        /etc/systemd/system/port-authority.service.d/outbound-attribution.conf
    fi
    if [[ $WITH_HOST_DEFENSE -eq 1 ]]; then
      install -D -m 0644 "$SRC/packaging/systemd/port-authority.service.d/host-defense.conf" \
        /etc/systemd/system/port-authority.service.d/host-defense.conf
    fi
    if [[ $WITH_HOTPATCH -eq 1 ]]; then
      install -D -m 0644 "$SRC/packaging/systemd/port-authority.service.d/hotpatch.conf" \
        /etc/systemd/system/port-authority.service.d/hotpatch.conf
    fi
    if [[ $WITH_INTEGRITY -eq 1 ]]; then
      install -D -m 0644 "$SRC/packaging/systemd/port-authority.service.d/integrity.conf" \
        /etc/systemd/system/port-authority.service.d/integrity.conf
    fi
    if [[ $WITH_HUB -eq 1 ]]; then
      install -D -m 0644 "$SRC/packaging/systemd/port-authority-hub.service" /etc/systemd/system/port-authority-hub.service
      log "installed port-authority-hub.service (configure [hub], then: systemctl enable --now port-authority-hub)"
    fi
    # automatic installs of signed releases (docs/updates.md); off: --no-auto-update or `port-authority update --auto off`
    install -D -m 0644 "$SRC/packaging/systemd/port-authority-update.service" /etc/systemd/system/port-authority-update.service
    install -D -m 0644 "$SRC/packaging/systemd/port-authority-update.timer" /etc/systemd/system/port-authority-update.timer
    systemctl daemon-reload
    systemctl enable --now port-authority-update.timer >/dev/null 2>&1 || warn "could not enable port-authority-update.timer"
    log "installed systemd unit port-authority.service and port-authority-update.timer"
    if [[ $START -eq 1 ]]; then
      systemctl enable --now port-authority
      log "service started"
    fi
  elif command -v openrc-run >/dev/null 2>&1 || [[ -d /etc/init.d && "$FAMILY" == "alpine" ]]; then
    install -D -m 0755 "$SRC/packaging/openrc/port-authority" /etc/init.d/port-authority
    install -D -m 0755 "$SRC/packaging/openrc/port-authority-update" /etc/periodic/daily/port-authority-update
    log "installed OpenRC service /etc/init.d/port-authority and /etc/periodic/daily/port-authority-update"
    if [[ $START -eq 1 ]]; then
      rc-update add port-authority default
      rc-service port-authority start
    fi
  else
    warn "no systemd or OpenRC detected; run 'port-authority daemon' under your init system"
  fi
fi

if [[ $NO_AUTO_UPDATE -eq 1 ]]; then
  "$PREFIX/venv/bin/port-authority" update --auto off --config "$ETC/config.toml" \
    || warn "could not turn automatic installs off; run: sudo port-authority update --auto off"
fi

if [[ $WITH_SUDOERS -eq 1 ]]; then
  SYSTEMCTL="$(command -v systemctl || echo /usr/bin/systemctl)"
  tmp="$(mktemp)"
  sed -e "s#__SYSTEMCTL__#$SYSTEMCTL#g" -e "s#__PA_BIN__#$PA_BIN#g" "$SRC/packaging/sudoers.d/port-authority" > "$tmp"
  if visudo -cf "$tmp" >/dev/null; then
    install -m 0440 -o root -g root "$tmp" /etc/sudoers.d/port-authority
    log "installed /etc/sudoers.d/port-authority"
  else
    warn "sudoers file failed validation; not installed"
  fi
  rm -f "$tmp"
fi

# --------------------------------------------------------------------- first-run setup
# Asks where alerts should go and which web logs to read; everything else is found on its own. Needs a
# terminal: through `curl ... | sudo bash` the questions are read from /dev/tty.
SETUP_DONE=0
if [[ $SETUP -eq 1 ]]; then
  if [[ -t 0 ]]; then
    if "$PA_BIN" setup --if-needed; then SETUP_DONE=1; else warn "setup did not finish; run 'sudo port-authority setup' later"; fi
  elif { : </dev/tty; } 2>/dev/null; then
    if "$PA_BIN" setup --if-needed </dev/tty; then SETUP_DONE=1; else warn "setup did not finish; run 'sudo port-authority setup' later"; fi
  else
    log "no terminal: skipping the setup questions (run 'sudo port-authority setup' later)"
  fi
fi
if [[ $SETUP_DONE -eq 1 ]]; then
  STEP2="Alerts and web logs: done (change them with: sudo port-authority setup)"
else
  STEP2="Alerts and web logs:    sudo port-authority setup"
fi

# --------------------------------------------------------------------- done
# Say what the chosen protection setting will actually do, read from the configuration setup just wrote.
read -r PROTECTION LLM_ON MODE < <("$PREFIX/venv/bin/python" - "$ETC/config.toml" 2>/dev/null <<'PY' || echo "monitor-then-on 0 monitor"
import sys
from port_authority.config import load_config
c = load_config(sys.argv[1])
print(c.general.protection, int(c.llm.enabled), c.general.mode)
PY
)
case "$PROTECTION" in
  on)      MODE_LINE="Protection: On (it blocks suspicious traffic and programs as soon as it starts)"
           LAST="Watch without blocking: sudo port-authority protection monitor" ;;
  monitor) MODE_LINE="Protection: Monitor (nothing is blocked; it watches and reports)"
           LAST="Ready to block:         sudo port-authority protection on" ;;
  off)     MODE_LINE="Protection: Off (no firewall rules, no alerts)"
           LAST="Turn it on:             sudo port-authority protection on" ;;
  custom)  MODE_LINE="Protection: custom ([general] mode = $MODE)"
           LAST="Standard setting:       sudo port-authority protection on   (or: monitor, auto, off)" ;;
  *)       MODE_LINE="Protection: Monitor then On (it watches for 24 hours after it starts, then blocks by itself and tells you)"
           LAST="Keep watching only:     sudo port-authority protection monitor" ;;
esac
if [[ "$LLM_ON" == "1" ]]; then
  STEP3="AI helper: done (change it with: sudo port-authority setup)"
else
  STEP3="(Optional) AI helper:   sudo port-authority setup"
fi
if [[ $START -eq 1 ]]; then
  STEP5="Start: done (the service is running)"
else
  STEP5="Start:                  sudo systemctl enable --now port-authority   (Alpine: rc-service port-authority start)"
fi
if [[ $NO_AUTO_UPDATE -eq 1 ]]; then
  UPDATE_LINE="Updates: it tells you about new releases (to install them by itself: sudo port-authority update --auto on)"
else
  UPDATE_LINE="Updates: it installs new signed releases by itself (to turn that off: sudo port-authority update --auto off)"
fi
INSPECT_LINE=""
if [[ $INSPECT_NOTE -eq 1 ]]; then
  INSPECT_LINE=$'\n'"Packet inspection: off for now (optional; the note above says how to turn it on)"
fi

cat <<EOF

$(printf '\033[1;32m')port.authority installed.$(printf '\033[0m')
$MODE_LINE
$UPDATE_LINE$INSPECT_LINE

Next steps:
  1. Add your own admin/VPN addresses to [lists] allow in $ETC/config.toml
  2. $STEP2
  3. $STEP3
  4. Check everything:       sudo port-authority doctor
  5. $STEP5
  6. See what it finds:      port-authority events      (or: port-authority dashboard login)
  7. $LAST

Emergency off switch:        sudo port-authority panic
EOF
