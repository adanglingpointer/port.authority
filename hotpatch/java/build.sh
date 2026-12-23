#!/bin/sh
# Build the hot patch agent (Java 8 bytecode, so it loads into Java 8 to current JVMs).
# Output: src/port_authority/data/pa-hotpatch.jar. Needs a JDK 11 or newer (javac --release 8).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out="$here/../../src/port_authority/data"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
javac --release 8 -Xlint:-options -d "$work/classes" "$here"/src/io/portauthority/hotpatch/*.java
printf 'Manifest-Version: 1.0\nAgent-Class: io.portauthority.hotpatch.Agent\nPremain-Class: io.portauthority.hotpatch.Agent\nCan-Retransform-Classes: true\nCan-Redefine-Classes: false\n' > "$work/MANIFEST.MF"
mkdir -p "$out"
# The call counter (Hits) goes into a jar of its own, carried inside the agent's jar: at run time only that
# small jar is put on the bootstrap class path (see Agent.ensureHits). It must NOT also be in the agent's
# jar, or the application class loader could define a second copy.
mkdir -p "$work/hits/io/portauthority/hotpatch"
mv "$work/classes/io/portauthority/hotpatch/Hits.class" "$work/hits/io/portauthority/hotpatch/"
# reproducible: fixed timestamps (jar --date needs JDK 17; older jars take the files' own times)
date_opt=""
jar --help 2>&1 | grep -q -- '--date' && date_opt="--date 2026-01-01T00:00:00Z"
find "$work/classes" "$work/hits" -exec touch -d '2026-01-01 00:00:00' {} +
# shellcheck disable=SC2086
jar --create --file "$work/classes/pa-hits.jar" $date_opt -C "$work/hits" .
touch -d '2026-01-01 00:00:00' "$work/classes/pa-hits.jar"
# shellcheck disable=SC2086
jar --create --file "$out/pa-hotpatch.jar" --manifest "$work/MANIFEST.MF" $date_opt -C "$work/classes" .
echo "built $out/pa-hotpatch.jar"
