#!/usr/bin/env bash
# NFR-4 bench (DESIGN NFR-4, A.18; prompt T08), Linux twin of bench/run-bench.ps1 with the same output layout.
# Scans every input of bench/reference.lock with the installDist CLI: RUNS times with CBOMATIC_HEAP=2g and once with the
# default heap (CBOMATIC_HEAP unset). Records wall time, peak memory (child JVM heap from scan.log; VmHWM of the java
# processes of the run, sampled every 100 ms), phase times (summary.json durationsMs) and the per-unit work counters of
# scan.log, then scans the zoo (fixtures/bin) once for BUDGET_EXCEEDED. Writes bench/results/<date>[-<label>].md.
#
#   bash bench/run-bench.sh [--runs 5] [--corpus-cache DIR] [--label smoke] [--skip-build] [--skip-zoo] [--as-of 2026-12-22]
#
# Corpus cache: --corpus-cache, else $CBOMATIC_CORPUS_CACHE, else ~/.cache/cbomatic-corpus (as corpus/fetch.sh).
# Needs bash, coreutils, grep, sed, awk, sha256sum. Nothing here uses the network.
set -euo pipefail
LC_ALL=C
export LC_ALL

RUNS=5
CACHE=${CBOMATIC_CORPUS_CACHE:-$HOME/.cache/cbomatic-corpus}
LABEL=""
SKIP_BUILD=0
SKIP_ZOO=0
AS_OF=2026-12-22
while [ $# -gt 0 ]; do
  case "$1" in
    --runs) RUNS=$2; shift 2 ;;
    --corpus-cache) CACHE=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-zoo) SKIP_ZOO=1; shift ;;
    --as-of) AS_OF=$2; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
if [ "$SKIP_BUILD" = 0 ]; then
  (cd "$REPO" && ./gradlew :cli:installDist :tools:synthApk -q)
fi
LAUNCHER="$REPO/cli/build/install/cbomatic/bin/cbomatic"
[ -x "$LAUNCHER" ] || { echo "no installed CLI at $LAUNCHER; run without --skip-build" >&2; exit 2; }
WORK="$REPO/build/bench"
mkdir -p "$WORK"
RUNS_TSV="$WORK/runs.tsv"   # input, heap, tag, seconds, exit, heapPeakMiB, rssMiB, ingest, analyzers, writers, outDir
: > "$RUNS_TSV"

# All descendants of $1 (pids), one per line.
descendants() {
  local kids
  kids=$(ps -o pid= --ppid "$1" 2>/dev/null || true)
  for k in $kids; do echo "$k"; descendants "$k"; done
}

# scan <input> <outDir> <heap|''> -> appends one line to RUNS_TSV
scan() {
  local input=$1 out=$2 heap=$3 name=$4 tag=$5
  rm -rf "$out"
  mkdir -p "$(dirname "$out")"
  local start end pid peak=0 v
  start=$(date +%s%N)
  if [ -n "$heap" ]; then
    CBOMATIC_HEAP=$heap "$LAUNCHER" scan "$input" -o "$out" --as-of "$AS_OF" -q >"$out.stdout.txt" 2>"$out.stderr.txt" &
  else
    env -u CBOMATIC_HEAP "$LAUNCHER" scan "$input" -o "$out" --as-of "$AS_OF" -q >"$out.stdout.txt" 2>"$out.stderr.txt" &
  fi
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    for p in $pid $(descendants "$pid"); do
      v=$(awk '/^VmHWM:/ {print $2}' "/proc/$p/status" 2>/dev/null || true)
      if [ -n "$v" ] && [ "$v" -gt "$peak" ]; then peak=$v; fi
    done
    sleep 0.1
  done
  local code=0
  wait "$pid" || code=$?
  end=$(date +%s%N)
  local secs heapmib ingest analyzers writers
  secs=$(awk -v a="$start" -v b="$end" 'BEGIN { printf "%.1f", (b - a) / 1e9 }')
  heapmib=$(sed -n 's/^memory: heap peak \([0-9]*\) MiB.*/\1/p' "$out/internal/scan.log" 2>/dev/null | tail -1 || true)
  ingest=$(json_duration "$out/internal/summary.json" ingest)
  analyzers=$(json_duration "$out/internal/summary.json" analyzers)
  writers=$(json_duration "$out/internal/summary.json" writers)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "${heap:-default}" "$tag" "$secs" "$code" "${heapmib:-n/a}" \
    "$((peak / 1024))" "${ingest:-n/a}" "${analyzers:-n/a}" "${writers:-n/a}" "$out" >> "$RUNS_TSV"
  echo "  $secs s, exit $code, heap peak ${heapmib:-n/a} MiB"
}

# json_duration <summary.json> <key>: the value of durationsMs.<key> (pretty-printed JSON of SummaryJson).
json_duration() {
  [ -f "$1" ] || return 0
  awk -v k="\"$2\":" '/"durationsMs": \{/ { inside = 1; next } inside && /\}/ { inside = 0 } inside && index($0, k) { gsub(/[^0-9]/, "", $2); print $2 }' "$1"
}

# budget_hits <summary.json>: "analyzer code [files]" for every diagnostic with status BUDGET_EXCEEDED.
budget_hits() {
  [ -f "$1" ] || return 0
  awk '
    /"diagnostics": \[/ { inside = 1; next }
    inside && /^  \]/ { inside = 0 }
    inside && /"analyzer":/ { a = $0; sub(/.*"analyzer": "/, "", a); sub(/".*/, "", a); files = "" }
    inside && /"code":/ { c = $0; sub(/.*"code": "/, "", c); sub(/".*/, "", c) }
    inside && /"status":/ { s = $0; sub(/.*"status": "/, "", s); sub(/".*/, "", s) }
    inside && /^        "/ { f = $0; gsub(/^ *"|",?$/, "", f); files = files (files == "" ? "" : ", ") f }
    inside && /^    \}/ { if (s == "BUDGET_EXCEEDED") print a " " c " [" files "]" }
  ' "$1"
}

# work_table <label> <scan.log>: markdown rows, largest count per analyzer and counter against the budget line.
work_table() {
  awk -v label="$1" '
    /^budgets / { for (i = 2; i <= NF; i++) { split($i, kv, "="); budget[kv[1]] = kv[2]; kinds[++nk] = kv[1] } next }
    /^work / {
      an = $2; units[an]++; if ($3 != "OK") { bad[an] = bad[an] (bad[an] == "" ? "" : "; ") $3 " " substr($0, index($0, " unit=") + 6) }
      for (i = 5; i <= NF; i++) { if ($i ~ /^unit=/) break; split($i, kv, "="); if (kv[2] + 0 > max[an, kv[1]]) { max[an, kv[1]] = kv[2] + 0; top[an, kv[1]] = substr($0, index($0, " unit=") + 6) } }
      if (!(an in seen)) { seen[an] = 1; order[++na] = an }
    }
    END {
      n = asort_names(order, na, sorted)
      for (x = 1; x <= n; x++) { an = sorted[x]
        for (j = 1; j <= nk; j++) { k = kinds[j]; if (max[an, k] > 0) printf "| %s | %s | %d | %s | %d | %d | %.2f %% | %s |\n", label, an, units[an], k, max[an, k], budget[k], 100 * max[an, k] / budget[k], top[an, k] }
        if (bad[an] != "") printf "| %s | %s | %d | (units not OK) | | | | %s |\n", label, an, units[an], bad[an]
      }
    }
    function asort_names(src, n, dst,   i, j, t) { for (i = 1; i <= n; i++) dst[i] = src[i]; for (i = 2; i <= n; i++) { t = dst[i]; j = i - 1; while (j >= 1 && dst[j] > t) { dst[j + 1] = dst[j]; j-- } dst[j + 1] = t } return n }
  ' "$2"
}

# ---------- inputs ----------
declare -a IN_NAME IN_PATH IN_REL IN_SHA IN_SIZE IN_STATE
while read -r sha size rel; do
  case "$sha" in ''|'#'*) continue ;; esac
  if [ "${rel%%/*}" = bench ]; then path="$REPO/$rel"; else path="$CACHE/${rel#*/}"; fi
  if [ ! -f "$path" ]; then state=missing
  elif [ "$(sha256sum "$path" | cut -d' ' -f1)" != "$sha" ]; then state="SHA-256 differs"
  else state=ok; fi
  IN_NAME+=("$(basename "$rel")"); IN_PATH+=("$path"); IN_REL+=("$rel"); IN_SHA+=("$sha"); IN_SIZE+=("$size"); IN_STATE+=("$state")
done < "$HERE/reference.lock"

# ---------- runs ----------
for i in "${!IN_NAME[@]}"; do
  name=${IN_NAME[$i]}
  if [ "${IN_STATE[$i]}" != ok ]; then echo "skip ${IN_REL[$i]}: ${IN_STATE[$i]}"; continue; fi
  base=${name%.*}
  for r in $(seq 1 "$RUNS"); do
    echo "scan $name heap=2g (2g-$r)"
    scan "${IN_PATH[$i]}" "$WORK/$base/2g-$r" 2g "$name" "2g-$r"
  done
  echo "scan $name heap=default (default-1)"
  scan "${IN_PATH[$i]}" "$WORK/$base/default-1" "" "$name" default-1
done
ZOO_TSV="$WORK/zoo.tsv"
: > "$ZOO_TSV"
if [ "$SKIP_ZOO" = 0 ]; then
  for f in $(ls "$REPO/fixtures/bin" | grep -E '\.(apk|aab)$' | sort); do
    echo "zoo $f"
    scan "$REPO/fixtures/bin/$f" "$WORK/zoo/${f%.*}" 2g "$f" zoo
    tail -1 "$RUNS_TSV" >> "$ZOO_TSV"
    sed -i '$ d' "$RUNS_TSV"
  done
fi

# ---------- machine ----------
CPU=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | sed 's/^ *//' || true)
PHYS=$(lscpu 2>/dev/null | awk -F: '/^Core\(s\) per socket/ {c=$2} /^Socket\(s\)/ {s=$2} END {if (c && s) printf "%d physical, ", c * s}' || true)
CORES="$PHYS$(nproc) logical"
RAM=$(awk '/MemTotal/ { printf "%.1f GiB", $2 / 1048576 }' /proc/meminfo)
OSV="$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"), kernel $(uname -r)"
DEV=$(df --output=source "$REPO" 2>/dev/null | tail -1 || true)
PK=$(lsblk -no pkname "$DEV" 2>/dev/null | head -1 || true)
[ -n "$PK" ] || PK=$(basename "$DEV")
ROT=$(cat "/sys/block/$PK/queue/rotational" 2>/dev/null || echo "")
case "$ROT" in 0) DISK="SSD ($PK)" ;; 1) DISK="HDD ($PK)" ;; *) DISK="unknown ($PK)" ;; esac
JAVA=${JAVA_HOME:+$JAVA_HOME/bin/}java
JDK=$("$JAVA" -version 2>&1 | grep -E 'version|Runtime' | paste -sd ';' | sed 's/;/; /g' || true)
JOBS=$(( $(nproc) < 4 ? $(nproc) : 4 ))

# ---------- report ----------
DATE=$(date +%Y-%m-%d)
NAME=$DATE${LABEL:+-$LABEL}
mkdir -p "$HERE/results"
FILE="$HERE/results/$NAME.md"
n=2
while [ -e "$FILE" ]; do FILE="$HERE/results/$NAME-$n.md"; n=$((n + 1)); done

summary_rows() {
  # group by input|heap: runs, median, max, exits, heap max, rss max
  sort -t$'\t' -k1,1 -k2,2 "$RUNS_TSV" | awk -F'\t' '
    function flush() {
      if (key == "") return
      m = cnt % 2 ? s[(cnt + 1) / 2] : (s[cnt / 2] + s[cnt / 2 + 1]) / 2
      printf "| %s | %s | %d | %.1f | %.1f | %s | %s | %d | %s |\n", in_, hp, cnt, m, mx, exits, hmax == "" ? "n/a" : hmax, rmax, mx < 60 ? "yes" : "NO"
    }
    {
      k = $1 "|" $2
      if (k != key) { flush(); key = k; in_ = $1; hp = $2; cnt = 0; mx = 0; exits = ""; hmax = ""; rmax = 0; delete s; delete ex }
      cnt++; v = $4 + 0
      for (i = cnt; i > 1 && s[i - 1] > v; i--) s[i] = s[i - 1]; s[i] = v
      if (v > mx) mx = v
      if (!($5 in ex)) { ex[$5] = 1; exits = exits (exits == "" ? "" : ",") $5 }
      if ($6 != "n/a" && (hmax == "" || $6 + 0 > hmax)) hmax = $6 + 0
      if ($7 + 0 > rmax) rmax = $7 + 0
    }
    END { flush() }'
}

phase_rows() {
  sort -t$'\t' -k1,1 -k2,2 "$RUNS_TSV" | awk -F'\t' '
    function med(a, n,   i, j, t) { for (i = 2; i <= n; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] > t; j--) a[j + 1] = a[j]; a[j + 1] = t } return n == 0 ? "n/a" : (n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2) }
    function flush() { if (key != "") printf "| %s | %s | %s | %s | %s |\n", in_, hp, med(I, ni), med(A, na), med(W, nw) }
    { k = $1 "|" $2; if (k != key) { flush(); key = k; in_ = $1; hp = $2; ni = na = nw = 0; delete I; delete A; delete W }
      if ($8 != "n/a") I[++ni] = $8 + 0; if ($9 != "n/a") A[++na] = $9 + 0; if ($10 != "n/a") W[++nw] = $10 + 0 }
    END { flush() }'
}

{
  echo "# NFR-4 bench $DATE${LABEL:+ ($LABEL)}"
  echo
  echo "Written by \`bench/run-bench.sh\` (runs per input: $RUNS with \`CBOMATIC_HEAP=2g\`, 1 with the default heap; \`--as-of $AS_OF\`; default \`--jobs\`). Target (DESIGN NFR-4): each reference input < 60 s with a 2 GB child heap on the reference machine (4 cores, 16 GB RAM, SSD). Wall time is the whole CLI process (parent JVM start, input hash, child, all outputs)."
  echo
  echo "<!-- nfr4-summary -->"
  echo "Machine: $CPU; $CORES; $RAM RAM; disk $DISK; $OSV; $JDK."
  echo
  echo "| Input | Heap | Runs | Median s | Max s | Exit codes | Child heap peak MiB (max) | Peak RSS MiB (max) | < 60 s |"
  echo "|---|---|---|---|---|---|---|---|---|"
  summary_rows
  echo "<!-- /nfr4-summary -->"
  echo
  echo "## Machine"
  echo
  echo "| Item | Value |"
  echo "|---|---|"
  echo "| CPU | $CPU |"
  echo "| Cores | $CORES |"
  echo "| RAM | $RAM |"
  echo "| OS | $OSV |"
  echo "| Disk | $DISK |"
  echo "| JDK | $JDK |"
  echo "| Child heap default | 2g (CBOMATIC_HEAP unset); parent -Xmx512m |"
  echo "| Jobs | default min(cores, 4) = $JOBS |"
  echo
  echo "## Inputs (bench/reference.lock)"
  echo
  echo "| Input | Bytes | SHA-256 | State |"
  echo "|---|---|---|---|"
  for i in "${!IN_NAME[@]}"; do echo "| ${IN_REL[$i]} | ${IN_SIZE[$i]} | ${IN_SHA[$i]} | ${IN_STATE[$i]} |"; done
  echo
  echo "## Phase times (median ms, from summary.json durationsMs)"
  echo
  echo "| Input | Heap | Ingest | Analyzers | Writers |"
  echo "|---|---|---|---|---|"
  phase_rows
  echo
  echo "## Work counters per unit (scan.log, first 2g run)"
  echo
  echo "Largest count of one unit per analyzer and counter, against the per-unit budget (A.5). Counters that stay 0 are left out."
  echo
  echo "| Input | Analyzer | Units | Counter | Max per unit | Budget | Share of budget | Unit |"
  echo "|---|---|---|---|---|---|---|---|"
  for i in "${!IN_NAME[@]}"; do
    out=$(awk -F'\t' -v n="${IN_NAME[$i]}" '$1 == n && $3 == "2g-1" { print $11 }' "$RUNS_TSV")
    [ -n "$out" ] && work_table "${IN_NAME[$i]}" "$out/internal/scan.log"
  done
  while IFS=$'\t' read -r zn _ _ _ _ _ _ _ _ _ zout; do work_table "zoo: $zn" "$zout/internal/scan.log"; done < "$ZOO_TSV"
  echo
  echo "Same work counters in every run of an input (budgets count work, not time):"
  echo
  for i in "${!IN_NAME[@]}"; do
    outs=$(awk -F'\t' -v n="${IN_NAME[$i]}" '$1 == n { print $11 }' "$RUNS_TSV")
    [ -n "$outs" ] || continue
    sets=$(for o in $outs; do { grep '^work ' "$o/internal/scan.log" || true; } | sha256sum | cut -d' ' -f1; done | sort -u | wc -l)
    if [ "$sets" = 1 ]; then echo "- ${IN_NAME[$i]}: yes"; else echo "- ${IN_NAME[$i]}: NO ($sets different sets)"; fi
  done
  echo
  echo "## BUDGET_EXCEEDED (summary.json diagnostics)"
  echo
  hits=$( { awk -F'\t' '{ print $1 "\t" $11 }' "$RUNS_TSV" | while IFS=$'\t' read -r n o; do budget_hits "$o/internal/summary.json" | sed "s|^|- $n: |"; done | sort -u
            while IFS=$'\t' read -r zn _ _ _ _ _ _ _ _ _ zout; do budget_hits "$zout/internal/summary.json" | sed "s|^|- zoo $zn: |"; done < "$ZOO_TSV"; } )
  if [ -n "$hits" ]; then echo "$hits"; else echo "- none on the reference inputs$([ "$SKIP_ZOO" = 0 ] && echo ' and the zoo' || echo ' (zoo skipped)')"; fi
  echo
  if [ -s "$ZOO_TSV" ]; then
    echo "## Zoo (fixtures/bin, one 2g run each)"
    echo
    echo "| Fixture | Seconds | Exit | Child heap peak MiB |"
    echo "|---|---|---|---|"
    awk -F'\t' '{ printf "| %s | %s | %s | %s |\n", $1, $4, $5, $6 }' "$ZOO_TSV"
    echo
  fi
  echo "## All runs"
  echo
  echo "| Input | Run | Seconds | Exit | Child heap peak MiB | Peak RSS MiB |"
  echo "|---|---|---|---|---|---|"
  awk -F'\t' '{ printf "| %s | %s | %s | %s | %s | %s |\n", $1, $3, $4, $5, $6, $7 }' "$RUNS_TSV"
  echo
  echo "Child heap peak: sum of the peak use of the JVM heap pools, logged by the child after the writers (an upper bound). Peak RSS: the largest VmHWM of the launcher and its descendants, sampled every 100 ms (the last 100 ms before exit can be missed)."
} > "$FILE"
echo "wrote $FILE"
