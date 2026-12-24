#!/bin/sh
# Check runtime exploit detection on several distributions (needs Docker and root).
#   scripts/distro-check/run.sh [image ...]
# Default images: Debian 12, Ubuntu 24.04 and 22.04, Rocky Linux 9, AlmaLinux 9.
set -e
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd)
deps=$(mktemp -d)
python3 -m pip download -q tomli --no-deps --python-version 3.9 --only-binary=:all: --implementation py -d "$deps"
python3 -m zipfile -e "$deps"/tomli-*.whl "$deps"
[ $# -gt 0 ] || set -- python:3.11-slim-bookworm ubuntu:24.04 ubuntu:22.04 rockylinux:9 almalinux:9
fail=0
for img in "$@"; do
  case $img in ubuntu:*) prep="apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3" ;; *) prep=true ;; esac
  out=$(docker run --rm --privileged --pid=host --net=host -v "$repo:/src:ro" -v "$here:/h:ro" -v "$deps:/deps:ro" \
        "$img" sh -c "$prep >/dev/null 2>&1; python3 /h/runtime_check.py" 2>&1 | tail -1)
  echo "$out" | python3 -c '
import json, sys
d = json.loads(sys.stdin.read()); bad = 0
print(d["os"], "| python", d["python"])
for label, found in d["results"]:
    ok = bool(found) == label.startswith("M"); bad += not ok
    print("  ", "ok  " if ok else "FAIL", label, "->", found[0][1][:90] if found else "no alert")
sys.exit(1 if bad else 0)' || fail=1
done
rm -rf "$deps"
exit $fail
