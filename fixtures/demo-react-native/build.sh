#!/usr/bin/env bash
# Builds demo-react-native.apk from the sources here: javac, d8, aapt2 and apksigner of build-tools 36.0.0, no Gradle.
# Needs a JDK 21 on the PATH and ANDROID_HOME (platform android-36). The same inputs and tools give the same bytes.
# The bundle is committed and not rebuilt (README.md). After a run, update the golden and the sample and review the diff.
set -euo pipefail
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}
tools=$sdk/build-tools/36.0.0
android=$sdk/platforms/android-36/android.jar
DATE=2026-01-01T00:00:00Z
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

javac --release 17 -g:none -classpath "$android" -d "$work/classes" src/com/example/demo/reactnative/*.java
mkdir "$work/dex" "$work/apk" "$work/apk/assets"
(cd "$work/classes" && find . -name '*.class' | LC_ALL=C sort > ../classes.txt)
(cd "$work/classes" && java -cp "$tools/lib/d8.jar" com.android.tools.r8.D8 --release --min-api 24 --lib "$android" --output ../dex @../classes.txt)
"$tools/aapt2" link -I "$android" --manifest AndroidManifest.xml --min-sdk-version 24 --target-sdk-version 36 -o "$work/manifest.apk"
(cd "$work/apk" && jar --extract --file ../manifest.apk AndroidManifest.xml)
cp "$work/dex/classes.dex" "$work/apk/"
cp index.android.bundle "$work/apk/assets/"
# One fixed order and one fixed time.
jar --create --no-manifest --date="$DATE" --file="$work/unsigned.apk" \
    -C "$work/apk" AndroidManifest.xml -C "$work/apk" assets/index.android.bundle -C "$work/apk" classes.dex
# The zoo debug key: public, for test files only (fixtures/keys/README.md). RSA signatures are deterministic.
rm -f demo-react-native.apk
java -jar "$tools/lib/apksigner.jar" sign --ks ../keys/zoo-debug.p12 --ks-pass pass:zoo-test-only --ks-key-alias zoo-debug \
    --min-sdk-version 24 --v1-signing-enabled false --v4-signing-enabled false --out demo-react-native.apk "$work/unsigned.apk"
