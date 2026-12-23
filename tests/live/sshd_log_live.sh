#!/bin/sh
# What does a real sshd write when a client logs in under a user name made to look like the rest of the log
# line ("x from 8.8.8.8 port 22 ssh2")? And does the auth log sensor read the real client address from it?
#
# A private sshd on 127.0.0.1:2222 inside its own network namespace, a handful of failed logins, and the
# sensor's parser over the lines sshd wrote. Needs root (unshare -n), sshd, ssh and python3.
#   sudo sh tests/live/sshd_log_live.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
for tool in unshare setsid ssh ssh-keygen python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "SKIP: $tool is not installed"; exit 77; }
done
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
[ -x "$SSHD" ] || { echo "SKIP: sshd is not installed"; exit 77; }
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
WORK=$(mktemp -d)
MADE_RUN=""
[ -d /run/sshd ] || { mkdir -p /run/sshd && MADE_RUN=1; }
cleanup() {
    [ -n "$MADE_RUN" ] && rmdir /run/sshd 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$WORK/hostkey" || exit 1
cat > "$WORK/sshd_config" <<CONF
Port 2222
ListenAddress 127.0.0.1
HostKey $WORK/hostkey
PidFile $WORK/sshd.pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
LogLevel INFO
CONF
# OpenSSH 9.8+ refuses a source after a few failed logins (PerSourcePenalties), which would drop the last tries
"$SSHD" -t -f "$WORK/sshd_config" -o PerSourcePenalties=no 2>/dev/null && echo "PerSourcePenalties no" >> "$WORK/sshd_config"
printf '#!/bin/sh\necho not-the-password\n' > "$WORK/askpass" && chmod +x "$WORK/askpass"
cat > "$WORK/inside.sh" <<INNER
#!/bin/sh
ip link set lo up
"$SSHD" -D -e -f "$WORK/sshd_config" 2>"$WORK/sshd.log" &
PID=\$!
sleep 1
try() {
    SSH_ASKPASS="$WORK/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none setsid -w \\
    ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 \\
        -o PreferredAuthentications=password -o PubkeyAuthentication=no -o ConnectTimeout=5 \\
        -l "\$1" 127.0.0.1 true </dev/null >/dev/null 2>&1
}
try 'x from 8.8.8.8 port 22 ssh2'
try 'x from 8.8.8.8'
try 'x 8.8.8.8 port 1 [preauth]'
try 'root'
try 'nosuchuser'
sleep 1
kill \$PID
wait \$PID 2>/dev/null
INNER
chmod +x "$WORK/inside.sh"
unshare -n "$WORK/inside.sh" || { echo "SKIP: cannot create a network namespace"; exit 77; }
[ -s "$WORK/sshd.log" ] || { echo "FAIL: sshd wrote nothing"; exit 1; }

PYTHONPATH="$ROOT/src" python3 - "$WORK/sshd.log" <<'PY'
import sys
from port_authority.config import AuthlogConfig
from port_authority.sensors.authlog import AuthTracker

lines = [x.rstrip("\n") for x in open(sys.argv[1], encoding="utf-8", errors="replace")]
tracker = AuthTracker(AuthlogConfig(services=["sshd"]))
failed = 0


def check(ok, text):
    global failed
    print(("ok   " if ok else "FAIL ") + text)
    failed += not ok


crafted = [x for x in lines if "8.8.8.8" in x]
check(len(crafted) >= 6, f"sshd wrote the crafted user names into its log as they came ({len(crafted)} lines)")
seen = {}
for form in ("{}", "Dec 10 12:00:00 host sshd[4242]: {}"):          # the journal's form, and a log file's
    for line in lines:
        parsed = tracker.parse(form.format(line))
        if parsed:
            seen[parsed[0]] = seen.get(parsed[0], 0) + 1
check("8.8.8.8" not in seen, f"no line is counted against the address in the user name: {seen}")
check(seen.get("127.0.0.1", 0) >= 2 * 12, "every failure is counted against the client that really connected")
for line in crafted:
    parsed = tracker.parse(line)
    if "Could not" not in line:
        check(parsed is not None and parsed[0] == "127.0.0.1", "  " + line[:110])
print("all sshd log checks passed" if not failed else f"{failed} check(s) FAILED")
sys.exit(1 if failed else 0)
PY
