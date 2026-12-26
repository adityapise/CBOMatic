#!/bin/sh
# Downloads the CCADB reports for the pin-db (DESIGN A.12) into DIR and writes DIR/sources.json.
# Run by hand only; never in CI. Then: ./gradlew :tools:buildPinDb -Pccadb=DIR
# Data licence: CDLA-Permissive-2.0 with CCADB attribution and no endorsement (ccadb.org/rootstores/usage).
set -eu

DIR=${1:?usage: fetch.sh DIR}
BASE=https://ccadb.my.salesforce-sites.com/ccadb
TODAY=$(date -u +%Y-%m-%d)
mkdir -p "$DIR"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# role|name|file|url
LIST="pems|CCADB all certificate PEMs, NotBeforeDecade=1990|AllCertificatePEMsReport.csv|$BASE/AllCertificatePEMsCSVFormat?NotBeforeDecade=1990
pems|CCADB all certificate PEMs, NotBeforeDecade=2000|AllCertificatePEMsReport (1).csv|$BASE/AllCertificatePEMsCSVFormat?NotBeforeDecade=2000
pems|CCADB all certificate PEMs, NotBeforeDecade=2010|AllCertificatePEMsReport (2).csv|$BASE/AllCertificatePEMsCSVFormat?NotBeforeDecade=2010
pems|CCADB all certificate PEMs, NotBeforeDecade=2020|AllCertificatePEMsReport (3).csv|$BASE/AllCertificatePEMsCSVFormat?NotBeforeDecade=2020
records|CCADB all certificate records (V5)|AllCertificateRecordsReport.csv|$BASE/AllCertificateRecordsCSVFormatV5
tls-roots|CCADB TLS server authentication roots|TLSServerAuthenticationCSV.csv|$BASE/Report?Name=TLSServerAuthenticationCSV"

OUT="$DIR/sources.json"
printf '{\n  "snapshotDate": "%s",\n  "sources": [\n' "$TODAY" > "$OUT.tmp"
SEP=""
echo "$LIST" | while IFS='|' read -r ROLE NAME FILE URL; do
  curl --fail --silent --show-error --location --proto '=https' --output "$DIR/$FILE" "$URL"
  HASH=$(sha256 "$DIR/$FILE")
  printf '%s    {"role": "%s", "name": "%s", "file": "%s", "url": "%s", "retrieved": "%s", "sha256": "%s"}' \
    "$SEP" "$ROLE" "$NAME" "$FILE" "$URL" "$TODAY" "$HASH" >> "$OUT.tmp"
  SEP=",
"
done
printf '\n  ]\n}\n' >> "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
echo "wrote $OUT"
