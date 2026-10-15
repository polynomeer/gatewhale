#!/bin/sh
# Runs the reduced performance matrix of S5-05 (docs/11 section 1, reduced
# by user decision): configurations A to E, JSON bodies of 0, 1 KiB,
# 16 KiB, and 256 KiB at 100 and 500 RPS (256 KiB at 100 RPS only), 15 s
# warm-up and 60 s measurement, 3 repetitions with the configuration order
# rotated each time, then one rate ramp on D with 1 KiB bodies. Results go
# to $OUT/results.jsonl; each line names the configuration, inspector, and
# message timeout, and the load generator records the engine, Envoy, and
# origin CPU and memory from the Docker API at the window's edges.
set -eu
OUT=${OUT:?}
ROOT=$(pwd)
WARMUP=${WARMUP:-15s}
MEASURE=${MEASURE:-60s}
REPS=${REPS:-3}
LOADGEN="$OUT/loadgen"
go build -o "$LOADGEN" ./tests/perf/cmd/loadgen
# The rendered configuration is copied once, so a re-render during the run
# cannot change it.
cp deploy/dev/.generated/envoy.yaml "$OUT/envoy.yaml"
go run ./tests/perf/cmd/envoyvariant "$OUT/envoy.yaml" "$OUT/envoy-a.yaml"
CONTAINERS=gatewhale-dev-engine-1,gatewhale-dev-envoy-1,gatewhale-dev-origin-1
MT=${GW_MESSAGE_TIMEOUT:-0.200s}
COMPOSE="docker compose -f deploy/dev/compose.yaml -f deploy/perf/compose.yaml"

up() {
  cfg=$1
  envoy=$OUT/envoy.yaml; inspector=coraza-crs; policies=$ROOT/tests/perf/policies/pl1
  case $cfg in
    A) envoy=$OUT/envoy-a.yaml; inspector=s0-marker ;;
    B) inspector=s0-marker ;;
    C) inspector=coraza-nocrs ;;
    D) ;;
    E) policies=$ROOT/tests/perf/policies/pl2 ;;
  esac
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  GW_ENVOY_CONFIG=$envoy GW_INSPECTOR=$inspector GW_PERF_POLICIES=$policies GW_MESSAGE_TIMEOUT=$MT GW_POLICY_DIR=$policies \
    $COMPOSE up -d --wait >/dev/null 2>&1
  INSPECTOR=$inspector
}

run() {
  cfg=$1 rep=$2 size=$3 rate=$4 label=$5
  r=$("$LOADGEN" -rps "$rate" -body "$size" -warmup "$WARMUP" -measure "$MEASURE" -label "$label" -containers "$CONTAINERS" || true)
  printf '{"config":"%s","rep":%s,"inspector":"%s","message_timeout":"%s","result":%s}\n' "$cfg" "$rep" "$INSPECTOR" "$MT" "${r:-null}" >> "$OUT/results.jsonl"
}

configs="A B C D E"
rep=1
while [ "$rep" -le "$REPS" ]; do
  order=$(echo $configs | awk -v r=$rep '{n=NF; for(i=0;i<n;i++){printf "%s ", $((i+r-1)%n+1)}}')
  for cfg in $order; do
    up "$cfg"
    for case in "0 100" "0 500" "1024 100" "1024 500" "16384 100" "16384 500" "262144 100"; do
      set -- $case
      run "$cfg" "$rep" "$1" "$2" "$cfg-$1-$2"
    done
  done
  rep=$((rep+1))
done

# Rate ramp on D with 1 KiB bodies: stop once p95 passes 200 ms or errors
# pass 1 percent.
up D
for rate in 200 400 800 1200 1600 2400; do
  r=$("$LOADGEN" -rps "$rate" -body 1024 -warmup 10s -measure 30s -label "ramp-D-1024-$rate" -containers "$CONTAINERS" || true)
  printf '{"config":"D-ramp","rep":0,"inspector":"coraza-crs","message_timeout":"%s","result":%s}\n' "$MT" "${r:-null}" >> "$OUT/results.jsonl"
  echo "$r" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "null") or {}; sys.exit(0 if d and d["p95_ms"]<=200 and d["errors"]<=0.01*max(d["completed"],1) else 1)' || break
done
$COMPOSE down --remove-orphans >/dev/null 2>&1 || true
