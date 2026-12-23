#!/bin/sh
# Live check (not part of the pytest run; needs root): the daemon as the Kubernetes DaemonSet runs it, without
# a cluster. What is reproduced: the package installed from a wheel, the ConfigMap's config, the container's
# command line and environment, a read-only root filesystem with only the state and run directories writable,
# the capability set of the manifest, and a private network namespace. What is not: the Kubernetes API
# (policies, pod lookups), hostPID, the image's eBPF agent, NFQUEUE. CI job "kubernetes" runs the real thing.
#
#   sudo sh tests/live/pod_emulation.sh
#
# Exit code 0 = passed, 77 = skipped, 1 = failed.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
for tool in unshare setpriv findmnt python3; do
    command -v $tool >/dev/null || { echo "SKIP: $tool is not installed"; exit 77; }
done
python3 -c "import yaml" 2>/dev/null || { echo "SKIP: python3-yaml is not installed"; exit 77; }

if [ "${1:-}" != "--inside" ]; then
    WORK=$(mktemp -d /tmp/pa-pod-XXXXXX)
    made_dirs=""; made_groups=""
    # shellcheck disable=SC2329  # called by the trap below
    cleanup() {
        for d in $made_dirs; do rmdir "$d" 2>/dev/null; done
        for g in $made_groups; do groupdel "$g" 2>/dev/null; done
        rm -rf "$WORK"
    }
    trap cleanup EXIT
    (cd "$ROOT" && python3 -m pip wheel -q --no-deps -w "$WORK/wheels" . >/dev/null 2>&1) || { echo "SKIP: cannot build the wheel"; exit 77; }
    rm -rf "$ROOT/build" "$ROOT"/src/*.egg-info
    if ! python3 -m venv "$WORK/venv" || \
            ! "$WORK/venv/bin/pip" install -q --no-index --find-links "$WORK/wheels" port-authority; then
        echo "SKIP: cannot install the wheel"; exit 77
    fi
    python3 - "$ROOT" "$WORK" <<'PY' || exit 1
import sys, yaml, shlex
root, work = sys.argv[1], sys.argv[2]
cm = yaml.safe_load(open(f"{root}/deploy/kubernetes/configmap.yaml"))["data"]
name = next(k for k in cm if k.endswith(".toml"))
open(f"{work}/config.toml", "w").write(cm[name])
ds = next(d for d in yaml.safe_load_all(open(f"{root}/deploy/kubernetes/daemonset.yaml")) if d and d["kind"] == "DaemonSet")
c = ds["spec"]["template"]["spec"]["containers"][0]
caps = ",".join("+" + x.lower() for x in c["securityContext"]["capabilities"]["add"])
env = {e["name"]: e["value"] for e in c["env"] if "value" in e}
with open(f"{work}/pod.env", "w") as fh:
    fh.write(f"ARGS={shlex.quote(' '.join(c['args']))}\nCAPS=-all,{caps}\nCONFIG_NAME={name}\n")
    fh.write("PROBE=" + shlex.quote(" ".join(c["livenessProbe"]["exec"]["command"][1:])) + "\n")
    for k, v in env.items():
        fh.write(f"export {k}={shlex.quote(v)}\n")
assert c["securityContext"]["readOnlyRootFilesystem"] is True
PY
    for d in /etc/port-authority /var/lib/port-authority /run/port-authority; do
        [ -d "$d" ] || { mkdir -p "$d" && made_dirs="$made_dirs $d"; }
    done
    for g in port-authority port-authority-admin; do      # the image creates these two groups
        getent group "$g" >/dev/null || { groupadd --system "$g" && made_groups="$made_groups $g"; }
    done
    mkdir "$WORK/out"
    unshare -m -n sh "$0" --inside "$WORK"
    exit $?
fi

# ---------------------------------------------------------------- inside the private mount and network namespace
WORK=$2
# shellcheck disable=SC1091
. "$WORK/pod.env"
fail=0
check() { if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; fail=1; fi; }
mount --make-rprivate /
mount -t tmpfs tmpfs /etc/port-authority && cp "$WORK/config.toml" "/etc/port-authority/$CONFIG_NAME" \
    && mkdir /etc/port-authority/secrets && mount -o remount,ro /etc/port-authority
mount -t tmpfs tmpfs /var/lib/port-authority
mount -t tmpfs tmpfs /run/port-authority
mount -t tmpfs -o size=2m tmpfs "$WORK/out"
for m in $(findmnt -rn -o TARGET | grep -v "^/var/lib/port-authority$\|^/run/port-authority$\|^$WORK/out$\|^/proc\|^/sys\|^/dev" | sort); do
    mount -o remount,bind,ro "$m" 2>/dev/null
done
touch /pa-ro-test 2>/dev/null; [ ! -e /pa-ro-test ]; check $? "the root filesystem is read-only"
touch /tmp/pa-ro-test 2>/dev/null; [ ! -e /tmp/pa-ro-test ]; check $? "/tmp is read-only too (the pod has no writable /tmp)"
PA="$WORK/venv/bin/port-authority"
# shellcheck disable=SC2086
setpriv --bounding-set="$CAPS" --inh-caps="$CAPS" "$PA" $ARGS > "$WORK/out/daemon.log" 2>&1 &
PID=$!
i=0; while [ $i -lt 30 ] && ! "$PA" --json status >/dev/null 2>&1; do sleep 1; i=$((i + 1)); done
kill -0 $PID 2>/dev/null; check $? "the daemon started with the manifest's command line and capabilities"
# shellcheck disable=SC2086
setpriv --bounding-set="$CAPS" --inh-caps="$CAPS" "$PA" $PROBE > "$WORK/out/status.json" 2>&1; check $? "the liveness probe command succeeds"
"$PA" status | grep -q "firewall    applied"; check $? "the nftables tables are loaded"
"$PA" doctor 2>&1 | grep -q "config: /etc/port-authority/$CONFIG_NAME"; check $? "commands run in the pod read the ConfigMap's config (PA_CONFIG)"
"$PA" allow add 192.0.2.10 --comment pod >/dev/null 2>&1 && [ -s /var/lib/port-authority/lists.json ]; check $? "a change is saved to the state directory"
"$PA" ban add 2001:db8:1:2::bad --ttl 10m 2>&1 | grep -q "2001:db8:1:2::/64"; check $? "an IPv6 ban covers the /64"
"$PA" doctor --check-db | grep -q "sound"; check $? "the event database check runs"
kill -TERM $PID; sleep 3
! kill -0 $PID 2>/dev/null; check $? "the daemon stops on SIGTERM"
! grep -q "Traceback\|Read-only file system" "$WORK/out/daemon.log"; check $? "no traceback and no write to the read-only filesystem in the log"
if [ $fail = 0 ]; then
    echo "all pod emulation checks passed"
else
    echo "--- daemon log:"; grep -v "^INFO" "$WORK/out/daemon.log" | head -40
fi
exit $fail
