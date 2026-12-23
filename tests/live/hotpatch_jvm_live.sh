#!/bin/sh
# The hot patcher against a real JVM: a small Java program is started as an unprivileged user, and
# port.authority's own attach code observes a method the program calls all the time and one it never
# calls, sees a single real call of the unused one, replaces it, and restores it. Throughout, the program
# must keep running and the busy method must keep giving the same answers.
# Needs root (attaching to another user's process), a JDK and python3.
#   sudo sh tests/live/hotpatch_jvm_live.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 77; }
for tool in java javac python3 setpriv; do
    command -v "$tool" >/dev/null 2>&1 || { echo "SKIP: $tool is not installed"; exit 77; }
done
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS
WORK=$(mktemp -d)
chmod 777 "$WORK"
APP=""
cleanup() {
    [ -n "$APP" ] && kill "$APP" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT
cat > "$WORK/Shop.java" <<'JAVA'
package shop;

public class Shop {
    public static class Template {
        public static String eval(String s) {
            StringBuilder b = new StringBuilder();
            for (char c : s.toCharArray()) { if (c != ' ') b.append(c); }
            return b.toString();
        }
        public static String legacy(String s) { return "legacy:" + s; }   // nothing calls this in normal operation
    }
    public static void main(String[] a) throws Exception {
        java.io.File trigger = new java.io.File(a[0], "call-legacy");
        long n = 0;
        while (true) {
            String r = Template.eval("a b c " + n);
            if (!r.equals("abc" + n)) { System.out.println("WRONG " + r); }
            n++;
            if (trigger.exists()) {
                try { System.out.println("legacy -> " + Template.legacy("x")); }
                catch (Throwable t) { System.out.println("legacy threw " + t.getClass().getSimpleName()); }
                trigger.delete();
            }
            Thread.sleep(100);
        }
    }
}
JAVA
(cd "$WORK" && javac -d . Shop.java) || { echo "FAIL: javac"; exit 1; }
setpriv --reuid nobody --regid nogroup --clear-groups java -Xmx64m -cp "$WORK" shop.Shop "$WORK" > "$WORK/app.out" 2>&1 &
APP=$!
sleep 3
kill -0 "$APP" 2>/dev/null || { echo "FAIL: the test program did not start"; cat "$WORK/app.out"; exit 1; }

PYTHONPATH="$ROOT/src" python3 - "$APP" "$WORK" <<'PY'
import os
import sys
import time

from port_authority import hotpatch as hp

pid, work = int(sys.argv[1]), sys.argv[2]
info = hp.process_info(pid)
D = "(Ljava/lang/String;)Ljava/lang/String;"
failed = 0


def check(ok, text):
    global failed
    print(("ok   " if ok else "FAIL ") + text)
    failed += not ok


def go(op, patch, method):
    spec = hp.jvm_spec(op, patch, [{"java_class": "shop.Shop$Template", "method": method, "descriptor": D, "action": "throw",
                                    "message": "live test"}])
    return hp.jvm_attach(info, spec, 20)["results"]


def legacy():
    open(os.path.join(work, "call-legacy"), "w").close()
    time.sleep(1)
    lines = [x.strip() for x in open(os.path.join(work, "app.out")) if x.startswith("legacy")]
    return lines[-1] if lines else ""


check(info is not None and info["runtime"] == "jvm", "the test program is recognised as a JVM")
check(go("check", "t-eval", "eval")[0]["state"] == "found", "check: the method is found, nothing changes")
first = go("observe", "t-eval", "eval")
check(first[0]["state"] == "observing", f"observe a busy method: {first[0]['detail']}")
check(go("observe", "t-legacy", "legacy")[0]["state"] == "observing", "observe a method nothing calls")
time.sleep(3)
busy, _ = hp.observed_calls(go("observe", "t-eval", "eval"))
idle, skipped = hp.observed_calls(go("observe", "t-legacy", "legacy"))
check(busy >= 15, f"the busy method's calls are counted ({busy} in 3 s)")
check(idle == 0 and skipped == 0, "the unused method stays at zero")
check(legacy() == "legacy -> legacy:x", "an observed method still works when it is called")
check(hp.observed_calls(go("observe", "t-legacy", "legacy"))[0] == 1, "and that one call is seen")
check(go("apply", "t-legacy", "legacy")[0]["state"] == "applied", "apply: the counter is swapped for the patch")
check(legacy() == "legacy threw SecurityException", "the patched method now throws")
check(go("remove", "t-legacy", "legacy")[0]["state"] == "removed", "remove: the original code is back")
check(legacy() == "legacy -> legacy:x", "and the method works again")
check(go("remove", "t-eval", "eval")[0]["state"] == "removed", "the counter is taken out of the busy method")
try:
    os.kill(pid, 0)
    alive = True
except OSError:
    alive = False
out = open(os.path.join(work, "app.out")).read()
check(alive, "the program is still running")
check("WRONG" not in out and "Exception in" not in out and "Error" not in out.replace("SecurityException", ""),
      "the busy method gave the right answer every time, and nothing else went wrong")
print("all hot patch JVM checks passed" if not failed else f"{failed} check(s) FAILED")
sys.exit(1 if failed else 0)
PY
ONE=$?

# Part two: the whole autonomous path against the same JVM. Two LLM-style drafts, one for the method the
# program calls all the time and one for the method it never calls. Only the clock is moved by hand.
PYTHONPATH="$ROOT/src" python3 - "$APP" "$WORK" <<'PY'
import os
import sys
import time

from port_authority import hotpatch as hp
from port_authority.autonomy import AutonomyManager
from port_authority.config import AutonomyConfig, HotpatchConfig

pid, work = int(sys.argv[1]), sys.argv[2]
D = "(Ljava/lang/String;)Ljava/lang/String;"
failed = 0
now = [time.time()]
alerts = []


def check(ok, text):
    global failed
    print(("ok   " if ok else "FAIL ") + text)
    failed += not ok


def legacy():
    open(os.path.join(work, "call-legacy"), "w").close()
    time.sleep(1)
    lines = [x.strip() for x in open(os.path.join(work, "app.out")) if x.startswith("legacy")]
    return lines[-1] if lines else ""


def draft(name, method):
    return {"id": name, "state": "proposed", "created": now[0], "confidence": 0.9, "cve": "CVE-0000-0000", "by": "autonomy",
            "fields": {"id": name, "runtime": "jvm", "java_class": "shop.Shop$Template", "method": method, "descriptor": D,
                       "action": "throw", "message": "live test", "mode": "check", "processes": "Shop"}}


hcfg = HotpatchConfig(enabled=True)
acfg = AutonomyConfig(level="full", draft_hotpatches=False)
runtime = {}
hm = hp.HotpatchManager(lambda: hcfg, finder=lambda: [i for i in [hp.process_info(pid)] if i], clock=lambda: now[0],
                        publish=lambda t, p: alerts.append(p.get("title", "")) if t == "alert" else None)
am = AutonomyManager(lambda: acfg, None, runtime=runtime, save_runtime=lambda: None, hotpatch=hm, clock=lambda: now[0],
                     publish=lambda t, p: alerts.append(p.get("title", "")) if t == "alert" else None)
hm.proposals["ai-busy"] = draft("ai-busy", "eval")
hm.proposals["ai-idle"] = draft("ai-idle", "legacy")


def step(seconds=0.0):
    now[0] += seconds
    hm.run_once()
    am.tick()


def rows():
    return {r["patch"]: r["state"] for r in hm.status()["processes"]}


hm.run_once()
check(rows() == {"ai-busy": "found", "ai-idle": "found"}, "both drafts are found in the running program; nothing changed")
am.tick()
step(60)
check(rows() == {"ai-busy": "observing", "ai-idle": "observing"}, "full autonomy starts by counting calls of both methods")
time.sleep(2)
step(3600)
busy = hm.proposals["ai-busy"]
check(busy["state"] == "proposed" and "called this method" in busy.get("held_because", ""),
      "the method the program uses: " + busy.get("held_because", "?")[:70])
check(any("was NOT applied" in a for a in alerts), "and the admin is told that it was not applied")
step(23 * 3600)
check(hm.proposals["ai-idle"]["state"] == "approved" and hm.proposals["ai-idle"].get("approved_by") == "autonomy",
      "the method nothing called for a day is approved by autonomy")
step(60)
check(rows() == {"ai-busy": "found", "ai-idle": "applied"}, "it is switched off; the busy method was left alone")
check(legacy() == "legacy threw SecurityException", "the switched-off method now throws")
entry = next(e for e in am.ledger if e["kind"] == "hotpatch_apply")
am.undo(entry["id"], by="live-test")
check(legacy() == "legacy -> legacy:x", "undo takes it out at once: the method works again")
step(60)
check(rows() == {"ai-busy": "found"}, "nothing is left in the program")
try:
    os.kill(pid, 0)
    alive = True
except OSError:
    alive = False
out = open(os.path.join(work, "app.out")).read()
check(alive and "WRONG" not in out and "Exception in" not in out, "the program ran through all of it without a wrong answer")
print("all autonomous hot patch checks passed" if not failed else f"{failed} check(s) FAILED")
sys.exit(1 if failed else 0)
PY
TWO=$?
[ "$ONE" = 0 ] && [ "$TWO" = 0 ]
