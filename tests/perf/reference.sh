#!/bin/sh
# Measures the v0.1 support envelope candidates on the approximated
# reference data node (ADR022, S6-02): deploy/perf/reference.yaml pins
# Envoy and the engine to 4 CPUs and 4 GiB. Configurations A (Envoy without
# ext_proc) and D (CRS PL1) run side by side, so no restart separates them;
# each cell (JSON body size, arrival rate) runs both, in an order that
# alternates by repetition. Within a repetition and body size, D stops
# rising once a rate errs above 1 percent or its p95 passes 1 s, because
# higher rates cannot become supported cells (ADR022); A runs the same rates
# D ran. Results go to $OUT/results.jsonl; tests/perf/cmd/envelope applies
# the ADR022 rule to them.
set -eu
OUT=${OUT:?}
ROOT=$(pwd)
WARMUP=${WARMUP:-15s}
MEASURE=${MEASURE:-60s}
REPS=${REPS:-3}
SIZES=${SIZES:-"0 1024 2048 4096 8192 16384"}
RATES=${RATES:-"50 100 200 400 800"}
MT=${GW_MESSAGE_TIMEOUT:-0.200s}
cp deploy/dev/.generated/envoy.yaml "$OUT/envoy.yaml"
go run ./tests/perf/cmd/envoyvariant "$OUT/envoy.yaml" "$OUT/envoy-a.yaml"
COMPOSE="docker compose -f deploy/dev/compose.yaml -f deploy/perf/compose.yaml -f deploy/perf/reference.yaml"
export GW_ENVOY_CONFIG="$OUT/envoy.yaml" GW_ENVOY_A_CONFIG="$OUT/envoy-a.yaml" GW_INSPECTOR=coraza-crs \
  GW_PERF_POLICIES="$ROOT/tests/perf/policies/pl1" GW_POLICY_DIR="$ROOT/tests/perf/policies/pl1" GW_MESSAGE_TIMEOUT="$MT"
$COMPOSE --profile loadgen down --remove-orphans >/dev/null 2>&1 || true
$COMPOSE --profile loadgen build loadgen >/dev/null
$COMPOSE up -d --wait envoy envoy-a engine origin >/dev/null
docker inspect -f '{{.Name}} cpuset={{.HostConfig.CpusetCpus}} memory={{.HostConfig.Memory}}' \
  gatewhale-dev-envoy-1 gatewhale-dev-envoy-a-1 gatewhale-dev-engine-1 gatewhale-dev-origin-1 > "$OUT/limits.txt"

# run CONFIG REP SIZE RATE prints the result line and appends it.
run() {
  cfg=$1 rep=$2 size=$3 rate=$4
  case $cfg in
    A) url=http://envoy-a:10000 proxy=gatewhale-dev-envoy-a-1 inspector=none ;;
    D) url=http://envoy:10000 proxy=gatewhale-dev-envoy-1 inspector=coraza-crs ;;
  esac
  r=$($COMPOSE --profile loadgen run --rm -T loadgen -url "$url" -rps "$rate" -body "$size" -warmup "$WARMUP" -measure "$MEASURE" \
    -label "$cfg-$size-$rate" -containers "gatewhale-dev-engine-1,$proxy,gatewhale-dev-origin-1" 2>/dev/null || true)
  line=$(printf '{"config":"%s","rep":%s,"inspector":"%s","message_timeout":"%s","result":%s}' "$cfg" "$rep" "$inspector" "$MT" "${r:-null}")
  echo "$line" >> "$OUT/results.jsonl"
  echo "$line"
}

# ok LINE succeeds while D may still rise: errors at most 1 percent and p95
# at most 1 s.
ok() {
  echo "$1" | python3 -I -c 'import json,sys; r=json.loads(sys.stdin.read())["result"]; sys.exit(0 if r and r["completed"] and r["errors"]<=0.01*r["completed"] and 0<=r["p95_ms"]<=1000 else 1)'
}

rep=1
while [ "$rep" -le "$REPS" ]; do
  for size in $SIZES; do
    for rate in $RATES; do
      if [ $((rep % 2)) -eq 1 ]; then
        d=$(run D "$rep" "$size" "$rate"); run A "$rep" "$size" "$rate" >/dev/null
      else
        run A "$rep" "$size" "$rate" >/dev/null; d=$(run D "$rep" "$size" "$rate")
      fi
      ok "$d" || break
    done
  done
  rep=$((rep+1))
done
$COMPOSE --profile loadgen down --remove-orphans >/dev/null 2>&1 || true
