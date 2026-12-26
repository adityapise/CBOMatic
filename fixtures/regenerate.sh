#!/usr/bin/env bash
# Rebuilds every prebuilt fixture (DESIGN A.11) and refreshes fixtures/bin/ and fixtures/fixtures.lock.
# Runs in Git Bash on Windows and in bash on Linux. Needs: ANDROID_HOME (build-tools 36.0.0, platform android-36),
# a JDK 21 on JAVA_HOME or PATH, and network access the first time (Google Maven, Maven Central).
#
#   bash fixtures/regenerate.sh                  # writes fixtures/bin/, fixtures.lock, sha256 lines of expected/*.yaml
#   bash fixtures/regenerate.sh --out DIR        # weekly CI job: writes the artefacts to DIR only (no lock, no yaml)
#
# The Flutter fixture (zoo-flutter.apk) is built by hand (zoo-flutter/README.md); this script keeps it as it is.
set -euo pipefail

export SOURCE_DATE_EPOCH=1767225600   # 2026-01-01T00:00:00Z (A.11)
export TZ=UTC LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
OUT="$HERE/bin"
WRITE_LOCK=1
if [ "${1:-}" = "--out" ]; then
    [ -n "${2:-}" ] || { echo "usage: regenerate.sh [--out DIR]" >&2; exit 2; }
    mkdir -p "$2"; OUT="$(cd "$2" && pwd)"; WRITE_LOCK=0
fi

AGP=9.5.3
BUILD_TOOLS=36.0.0
MAX_FILE=$((6 * 1024 * 1024))          # A.11: each file <= 6 MB
MAX_BIN=$((40 * 1024 * 1024))          # A.11: bin/ <= 40 MB ...
FLUTTER_RESERVE=$((10 * 1024 * 1024))  # ... of which 10 MB are kept for zoo-flutter.apk, the one file that may exceed 6 MB

die() { echo "regenerate.sh: $*" >&2; exit 1; }

[ -n "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}" ] || die "set ANDROID_HOME to the Android SDK"
SDK="${ANDROID_HOME:-$ANDROID_SDK_ROOT}"
BT="$SDK/build-tools/$BUILD_TOOLS"
[ -d "$BT" ] || die "build-tools $BUILD_TOOLS missing under $SDK"

JAVA="java"; [ -n "${JAVA_HOME:-}" ] && JAVA="$JAVA_HOME/bin/java"
JDK_MAJOR="$("$JAVA" -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.specification\.version = //p' | tr -d '\r')"
[ "$JDK_MAJOR" = "21" ] || die "JDK 21 needed (found ${JDK_MAJOR:-none})"

sha256() { sha256sum "$1" | cut -d' ' -f1; }
size() { wc -c < "$1" | tr -d ' '; }

gradle_build() { # <project dir> <tasks...>
    local dir="$1"; shift
    (cd "$dir" && bash ./gradlew --no-daemon --no-build-cache --console=plain -q clean "$@")
}

echo "== crypto zoo"
ZOO="$HERE/crypto-zoo"
gradle_build "$ZOO" :zoo-java:assembleDebug :zoo-java:assembleRelease \
    :zoo-kotlin:assembleDebug :zoo-kotlin:assembleRelease :zoo-kotlin:bundleRelease \
    :zoo-strenc:assembleRelease :zoo-packer:assembleRelease :zoo-media:assembleRelease
STRINGFOG="$(sed -n 's/^stringfog = "\(.*\)"$/\1/p' "$ZOO/gradle/libs.versions.toml")"
[ -n "$STRINGFOG" ] || die "no stringfog version in the zoo catalog"

echo "== demo bank + universal APK (bundletool, via the demo-bank build)"
BANK="$HERE/cbomatic-demo-bank"
export ANDROID_HOME="$SDK"
WORK="$HERE/build/regenerate"
rm -rf "$WORK"; mkdir -p "$WORK"

# Installed split set (FIX05, DESIGN §4.6): bundletool's extract-apks names (base-master.apk, base-xxhdpi.apk,
# <feature>-master.apk, <feature>-<cfg>.apk) renamed to what `adb pull` gives for a Play install. bundletool adds _2, _3
# when it makes one variant per Android version (base-master_3.apk); the suffix is dropped. This build has ABI splits on
# (-PinstalledSet); it runs first, because the normal build below cleans the outputs and must stay as it is.
gradle_build "$BANK" -PinstalledSet :app:installedSplits
installed_name() { # <bundletool split file name>
    local n module cfg
    n="$(printf '%s' "${1%.apk}" | sed -E 's/_[0-9]+$//')"
    module="${n%%-*}"; cfg="${n#*-}"
    if [ "$n" = base-master ]; then echo base.apk
    elif [ "$module" = base ]; then echo "split_config.$cfg.apk"
    elif [ "$cfg" = master ]; then echo "split_$module.apk"
    else echo "split_$module.config.$cfg.apk"; fi
}
INSTALLED="$WORK/demo-bank-installed"
mkdir -p "$INSTALLED"
for f in "$BANK/app/build/outputs/installed/device"/*.apk; do
    cp "$f" "$INSTALLED/$(installed_name "$(basename "$f")")"
done
[ -f "$INSTALLED/base.apk" ] || die "extract-apks gave no base-master.apk"
[ "$(ls "$INSTALLED" | wc -l | tr -d ' ')" -ge 2 ] || die "extract-apks gave no config split for device-spec.json"
gradle_build "$BANK" :app:bundleRelease :app:universalApk
unzip -q -o "$BANK/app/build/outputs/universal/demo-bank.apks" universal.apk -d "$WORK"

echo "== copy to $OUT"
mkdir -p "$OUT"
copy() { cp "$1" "$OUT/$2"; }
copy "$ZOO/zoo-java/build/outputs/apk/debug/zoo-java-debug.apk"               zoo-java-debug.apk
copy "$ZOO/zoo-java/build/outputs/apk/release/zoo-java-release.apk"           zoo-java-r8.apk
copy "$ZOO/zoo-java/build/outputs/mapping/release/mapping.txt"                zoo-java-r8.mapping.txt
copy "$ZOO/zoo-kotlin/build/outputs/apk/debug/zoo-kotlin-debug.apk"           zoo-kotlin-debug.apk
copy "$ZOO/zoo-kotlin/build/outputs/apk/release/zoo-kotlin-release.apk"       zoo-kotlin-r8.apk
copy "$ZOO/zoo-kotlin/build/outputs/bundle/release/zoo-kotlin-release.aab"    zoo-kotlin-r8.aab
copy "$ZOO/zoo-kotlin/build/outputs/mapping/release/mapping.txt"              zoo-kotlin-r8.mapping.txt
copy "$ZOO/zoo-strenc/build/outputs/apk/release/zoo-strenc-release.apk"       zoo-strenc-r8.apk
copy "$ZOO/zoo-strenc/build/outputs/mapping/release/mapping.txt"              zoo-strenc-r8.mapping.txt
copy "$ZOO/zoo-packer/build/outputs/apk/release/zoo-packer-release.apk"       zoo-packer.apk
copy "$ZOO/zoo-media/build/outputs/apk/release/zoo-media-release.apk"         zoo-media.apk
copy "$BANK/app/build/outputs/bundle/release/app-release.aab"                 demo-bank-r8.aab
copy "$WORK/universal.apk"                                                    demo-bank-r8-universal.apk
copy "$BANK/app/build/outputs/mapping/release/mapping.txt"                    demo-bank-r8.mapping.txt
rm -rf "$OUT/demo-bank-installed"; cp -r "$INSTALLED" "$OUT/demo-bank-installed"

echo "== checks"
# grep -c, not grep -q: -q stops reading at the first match, and under pipefail the then broken pipe of unzip can turn a
# match into a failure (seen 23 Dec 2026), or hide one from an "&& die" check.
count_in() { grep -ac "$1" || true; }   # number of matching lines on stdin
# Case kt053: the duplicate of kt001 must sit outside classes.dex in the debug build (A.11; owner decision 2026-12-18).
[ "$(unzip -p "$OUT/zoo-kotlin-debug.apk" classes.dex | count_in 'Lzoo/dup/Kt053AesGcmDup;')" = 0 ] \
    || die "kt053 landed in classes.dex; it must be in a later DEX of the chain"
dup_dex=""
for n in 2 3 4 5 6 7 8 9; do
    hits="$( (unzip -p "$OUT/zoo-kotlin-debug.apk" "classes$n.dex" 2>/dev/null || true) | count_in 'Lzoo/dup/Kt053AesGcmDup;')"
    if [ "$hits" != 0 ]; then dup_dex="classes$n.dex"; break; fi
done
[ -n "$dup_dex" ] || die "kt053 not found in zoo-kotlin-debug.apk"
echo "kt053 is in $dup_dex"
# The AAB must carry the dynamic-feature module (case kt054).
[ "$(unzip -l "$OUT/zoo-kotlin-r8.aab" | count_in ' zoo_feature/dex/classes.dex$')" != 0 ] || die "zoo-kotlin-r8.aab has no zoo_feature module"
# StringFog must have run: the plain algorithm name of case 001 may not be in the DEX file.
[ "$(unzip -p "$OUT/zoo-strenc-r8.apk" classes.dex | grep -ac 'AES/GCM/NoPadding')" = 0 ] || die "zoo-strenc-r8.apk has plain strings"

# Size budget (A.11). The installed split set is one subfolder; its pieces count like any other file.
total=0; count=0
while IFS= read -r f; do
    s=$(size "$f"); total=$((total + s)); count=$((count + 1))
    max=$MAX_FILE; [ "$(basename "$f")" = zoo-flutter.apk ] && max=$FLUTTER_RESERVE
    [ "$s" -le "$max" ] || die "$(basename "$f") is $s bytes (> $max)"
done < <(find "$OUT" -type f | sort)
flutter=0; [ -f "$OUT/zoo-flutter.apk" ] && flutter=$(size "$OUT/zoo-flutter.apk")
[ $((total - flutter)) -le $((MAX_BIN - FLUTTER_RESERVE)) ] || die "bin/ without Flutter is $((total - flutter)) bytes (> 30 MB)"
[ "$total" -le "$MAX_BIN" ] || die "bin/ is $total bytes (> 40 MB)"
echo "size: $total bytes in $count files"

[ "$WRITE_LOCK" = 1 ] || { echo "done (no lock written for --out)"; exit 0; }

echo "== fixtures.lock"
# fixturesCommit = git tree hash of the fixture SOURCES (fixtures/ without bin/, expected/, fixtures.lock), computed
# through a throwaway index so the user's index is not touched. Equals the fixtures/ tree of a commit holding them.
tmp_index="$(mktemp)"; rm -f "$tmp_index"
tree="$(cd "$REPO" && export GIT_INDEX_FILE="$tmp_index" \
    && git read-tree --empty \
    && git add -- fixtures ':(exclude)fixtures/bin' ':(exclude)fixtures/expected' ':(exclude)fixtures/fixtures.lock' \
    && git write-tree --prefix=fixtures/)"
rm -f "$tmp_index"
{
    echo "# agp=$AGP"
    echo "# buildTools=$BUILD_TOOLS"
    echo "# jdk=$JDK_MAJOR"
    echo "# sourceDateEpoch=$SOURCE_DATE_EPOCH"
    echo "# fixturesCommit=$tree"
    echo "# stringfog=$STRINGFOG Apache-2.0"
    (cd "$HERE" && find bin -type f | sort | while IFS= read -r f; do echo "$(sha256 "$f")  $(size "$f")  $f"; done) | sort -k3
} > "$HERE/fixtures.lock"

# expected/<artefact>.expected.yaml carries the artefact's SHA-256 (A.11); keep it in step with the lock.
# The split set pieces (bin/demo-bank-installed/) have no expected yaml: SplitSetFixtureTest checks them.
for y in "$HERE"/expected/*.expected.yaml; do
    [ -f "$y" ] || continue
    art="$(sed -n 's/^artefact: *\([^ #]*\).*/\1/p' "$y")"
    [ -f "$OUT/$art" ] || die "$(basename "$y"): artefact $art is not in bin/"
    sed -i "s/^sha256: .*/sha256: $(sha256 "$OUT/$art")/" "$y"
done
echo "done: fixtures/fixtures.lock written"
