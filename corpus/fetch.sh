#!/bin/sh
# Downloads the F-Droid corpus of corpus/fdroid.csv (DESIGN A.18) and checks every SHA-256. The only network use of
# the corpus. Cache: $CBOMATIC_CORPUS_CACHE, default ~/.cache/cbomatic-corpus. A cached file with the right hash is
# kept. Then: ./gradlew :tools:corpusReport
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
CACHE=${CBOMATIC_CORPUS_CACHE:-$HOME/.cache/cbomatic-corpus}
mkdir -p "$CACHE"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1; else shasum -a 256 < "$1" | cut -d' ' -f1; fi
}

COUNT=0
{
  read -r HEADER
  [ "$HEADER" = "id,packageName,versionCode,url,sha256,licence,flutter,labelled,notes" ] || { echo "fdroid.csv: unexpected header" >&2; exit 1; }
  while IFS=, read -r ID PACKAGE VERSION URL HASH REST; do
    FILE="$CACHE/${PACKAGE}_${VERSION}.apk"
    if [ -f "$FILE" ] && [ "$(sha256 "$FILE")" = "$HASH" ]; then
      echo "$ID: cached"
    else
      # F-Droid moves older versions from repo/ to archive/.
      curl -fL --proto '=https' --output "$FILE.part" "$URL" ||
        curl -fL --proto '=https' --output "$FILE.part" "https://f-droid.org/archive/${PACKAGE}_${VERSION}.apk"
      if [ "$(sha256 "$FILE.part")" != "$HASH" ]; then
        rm -f "$FILE.part"
        echo "$ID: SHA-256 differs from corpus/fdroid.csv" >&2
        exit 1
      fi
      mv "$FILE.part" "$FILE"
      echo "$ID: downloaded"
    fi
    COUNT=$((COUNT + 1))
  done
  echo "$COUNT apps verified"
} < "$HERE/fdroid.csv"
