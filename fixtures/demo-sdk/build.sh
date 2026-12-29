#!/usr/bin/env bash
# Builds demo-sdk.aar and demo-sdk.jar from the sources here. Needs only a JDK 21 (javac, jar) on the PATH.
# The same sources and the same JDK give the same bytes. After a run, update the two goldens and review the diff:
#   ./gradlew :cli:test --tests "*GoldenTest" -PupdateGoldens
set -euo pipefail
cd "$(dirname "$0")"
DATE=2026-01-01T00:00:00Z
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

javac --release 17 -g:none -d "$work/util" src/util/com/example/util/*.java
javac --release 17 -g:none -cp "$work/util" -d "$work/main" src/main/com/example/paysdk/*.java
cp -r meta/META-INF "$work/main/"

# pack <zip> <folder>: every file of the folder, in one fixed order.
pack() {
    local out=$1 dir=$2 args=()
    while IFS= read -r f; do args+=(-C "$dir" "$f"); done < <(cd "$dir" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
    rm -f "$out"
    jar --create --no-manifest --date="$DATE" --file="$out" "${args[@]}"
}

mkdir -p "$work/aar/libs"
cp -r aar/. "$work/aar/"
pack "$work/aar/classes.jar" "$work/main"
pack "$work/aar/libs/demo-util.jar" "$work/util"
pack "$PWD/demo-sdk.aar" "$work/aar"

cp -r "$work/util/." "$work/main/"
pack "$PWD/demo-sdk.jar" "$work/main"
