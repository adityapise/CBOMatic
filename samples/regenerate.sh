#!/usr/bin/env bash
# Writes the sample outputs in samples/ again (demo-bank, demo-bank-filled, honest-coverage, react-native). No network.
#
#   bash samples/regenerate.sh [--corpus-cache DIR] [--tool-version 0.1.0]
#
# The Flutter app of honest-coverage comes from the corpus folder: --corpus-cache, else $CBOMATIC_CORPUS_CACHE, else
# ~/.cache/cbomatic-corpus (corpus/fetch.sh fills it). --tool-version is the version printed in the samples of a release.
# Windows twin: samples/regenerate.ps1. Then: ./gradlew :cli:test --tests "*SamplesTest*"
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OPTIONS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --corpus-cache) OPTIONS+=("-PcorpusCache=$(cd "$2" && pwd)"); shift 2 ;;
    --tool-version) OPTIONS+=("-Pversion=$2"); shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
exec "$ROOT/gradlew" -p "$ROOT" :tools:samples --offline ${OPTIONS[@]+"${OPTIONS[@]}"}
