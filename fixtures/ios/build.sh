#!/bin/bash
# Builds the unsigned CryptoProbe test IPA with its symbols.
# Usage: bash build.sh <deployment target> <out>     for example: bash build.sh 15.0 ~/probe-15
# Needs Xcode only: no administrator rights, no Apple ID, no signing, nothing is installed.
# <out> must be new or empty. Works with the bash 3.2 that macOS ships.
set -u -o pipefail

if [ $# -ne 2 ]; then
    echo "usage: bash build.sh <deployment target> <out>" >&2
    exit 2
fi
target=$1
if ! [[ "$target" =~ ^[0-9]+\.[0-9]+$ ]]; then
    echo "::error::the deployment target must look like 15.0" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd) || exit 2
mkdir -p "$2" || exit 2
out=$(cd "$2" && pwd) || exit 2
if [ -n "$(ls -A "$out")" ]; then
    echo "::error::the output folder is not empty" >&2
    exit 2
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/cryptoprobe.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT

mkdir -p "$out/maps" "$out/text"
failed=0
fail() {
    echo "::error::$1"
    failed=1
}

{
    xcodebuild -version
    echo "iphoneos SDK $(xcrun --sdk iphoneos --show-sdk-version) ($(xcrun --sdk iphoneos --show-sdk-build-version))"
    echo "deployment target $target"
    sw_vers
} 2>&1 | tee "$out/VERSIONS.txt"

# SHA256SUMS is written also after a failure, for what is there.
sums() {
    (cd "$out" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | while IFS= read -r file; do
        shasum -a 256 "$file"
    done > SHA256SUMS)
}

archive="$work/CryptoProbe.xcarchive"
log="$out/xcodebuild.log"
if ! xcodebuild archive \
    -project "$here/CryptoProbe.xcodeproj" \
    -scheme CryptoProbe \
    -configuration Release \
    -destination 'generic/platform=iOS' \
    -derivedDataPath "$work/derived" \
    -archivePath "$archive" \
    IPHONEOS_DEPLOYMENT_TARGET="$target" \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY= \
    LD_GENERATE_MAP_FILE=YES \
    PROBE_MAP_DIR="$out/maps" \
    > "$log" 2>&1; then
    first=$(grep -m1 -E '(^|[[:space:]])(fatal )?error:' "$log")
    fail "xcodebuild failed: ${first:-no error line, see xcodebuild.log}"
    grep -E '(^|[[:space:]])(fatal )?error:' "$log" | head -n 20
    tail -n 30 "$log"
    sums
    exit 1
fi

app="$archive/Products/Applications/CryptoProbe.app"
main="$app/CryptoProbe"
kit="$app/Frameworks/ProbeKit.framework/ProbeKit"
if [ ! -f "$main" ] || [ ! -f "$kit" ]; then
    fail "the archive lacks the app or the framework binary"
    sums
    exit 1
fi

mkdir -p "$work/ipa/Payload"
cp -R "$app" "$work/ipa/Payload/" || fail "cannot copy the app into Payload"
(cd "$work/ipa" && zip -qry "$out/CryptoProbe-$target.ipa" Payload) || fail "cannot zip the IPA"
if [ -d "$archive/dSYMs" ]; then
    cp -R "$archive/dSYMs" "$out/dSYMs" || fail "cannot copy the dSYMs"
else
    fail "the archive has no dSYMs"
fi
cp "$app/Info.plist" "$out/text/Info.plist" || fail "cannot copy Info.plist"

# Text views of both binaries.
run() {
    local file=$1
    shift
    "$@" > "$out/text/$file" 2>&1 || fail "$file: the tool failed"
}
for binary in "$main" "$kit"; do
    name=$(basename "$binary")
    run "$name.otool-l.txt" xcrun otool -l "$binary"
    run "$name.dyld_info.txt" xcrun dyld_info -imports -fixups "$binary"
    run "$name.nm-m.txt" xcrun nm -m "$binary"
    xcrun swift-demangle < "$out/text/$name.nm-m.txt" > "$out/text/$name.swift-demangle.txt" 2>&1 ||
        fail "$name: swift-demangle failed"
    run "$name.strings.txt" xcrun strings -a "$binary"
done

# Proof of stripping: a function that the dSYM names must not be named in the shipped binary.
probe=_CPNeverCalledKept
dwarf="$out/dSYMs/CryptoProbe.app.dSYM/Contents/Resources/DWARF/CryptoProbe"
{
    echo "strip commands in the build log:"
    grep -E '(^Strip |/usr/bin/strip )' "$log" || echo "(none)"
    echo "symbols in the shipped app binary: $(xcrun nm -a "$main" | wc -l | tr -d ' ')"
    echo "symbols in the dSYM: $(xcrun nm -a "$dwarf" | wc -l | tr -d ' ')"
    echo "$probe in the dSYM: $(xcrun nm -a "$dwarf" | grep -c -w -- "$probe")"
    echo "$probe in the shipped app binary: $(xcrun nm -a "$main" | grep -c -w -- "$probe")"
} > "$out/text/stripping.txt" 2>&1
cat "$out/text/stripping.txt"
# grep reads to the end here (no -q): with pipefail an early exit would look like a failed nm.
if ! xcrun nm -a "$dwarf" | grep -w -- "$probe" > /dev/null; then
    fail "stripping is not proven: $probe is not in the dSYM"
elif xcrun nm -a "$main" | grep -w -- "$probe" > /dev/null; then
    fail "the shipped binary is not stripped: $probe is still named"
fi

sums
echo
echo "Output: $out"
echo "The dSYMs, linker maps and log can contain your user name and folder names."
echo "Send them privately. Never upload them to GitHub."
exit "$failed"
