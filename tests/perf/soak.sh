#!/bin/sh
# Sustained load on the approximated reference node (S6-10, docs/11): the
# published capacity of 1 KiB JSON (140 RPS, ADR022) with one attack in
# every ATTACK_EVERY requests, for DURATION after a WARMUP, with one policy
# activation (a changed json_depth, applied by SIGHUP reload) at SWITCH_AT.
# The engine's debug and metrics endpoints are sampled every 30 s. Output in
# $OUT: result.json (load generator, with per-minute series),
# samples.jsonl, baseline.json, final.json, checks.json; then
# tests/perf/cmd/soak judges them.
set -eu
OUT=${OUT:?}
ROOT=$(pwd)
DURATION=${DURATION:-60m}
WARMUP=${WARMUP:-60s}
RATE=${RATE:-140}
BODY=${BODY:-1024}
ATTACK_EVERY=${ATTACK_EVERY:-20}
SWITCH_AT=${SWITCH_AT:-1800}
MT=${GW_MESSAGE_TIMEOUT:-0.200s}

cp deploy/dev/.generated/envoy.yaml "$OUT/envoy.yaml"
go run ./tests/perf/cmd/envoyvariant "$OUT/envoy.yaml" "$OUT/envoy-a.yaml"
# A policy inside the v0.1 support scope: PL1 and a 2 KiB body limit.
mkdir -p "$OUT/policies"
sed -e 's/"body_bytes": 262144/"body_bytes": 2048/' -e 's/"field_value_bytes": 65536/"field_value_bytes": 2048/' \
  tests/perf/policies/pl1/perf-root.json > "$OUT/policies/perf-root.json"
grep -q '"body_bytes": 2048' "$OUT/policies/perf-root.json"

COMPOSE="docker compose -f deploy/dev/compose.yaml -f deploy/perf/compose.yaml -f deploy/perf/reference.yaml -f deploy/perf/soak.yaml"
export GW_ENVOY_CONFIG="$OUT/envoy.yaml" GW_ENVOY_A_CONFIG="$OUT/envoy-a.yaml" GW_INSPECTOR=coraza-crs \
  GW_PERF_POLICIES="$OUT/policies" GW_POLICY_DIR="$OUT/policies" GW_MESSAGE_TIMEOUT="$MT"
$COMPOSE --profile loadgen down --remove-orphans >/dev/null 2>&1 || true
$COMPOSE --profile loadgen build loadgen >/dev/null
$COMPOSE up -d --wait envoy engine origin >/dev/null
for i in 1 2 3 4 5 6 7 8 9 10; do curl -sf -X POST http://127.0.0.1:18081/reset >/dev/null && break; sleep 1; done
# Prime the proxy's gRPC connections to the engine, so the idle baseline
# already holds their goroutines. A refused priming request is harmless.
seq 1 200 | xargs -P 20 -I{} curl -s -o /dev/null -H 'Host: app.gatewhale.test' 'http://127.0.0.1:10000/search?q=prime' || true
sleep 10
curl -sf http://127.0.0.1:19902/debug/state > "$OUT/baseline.json"
switches() {
  curl -sf http://127.0.0.1:19903/metrics | grep -E '^gatewhale_policy_switch_seconds_count\{[^}]*result="success"' | awk '{s+=$NF} END {print s+0}'
}
switches_before=$(switches)
started=$(docker inspect -f '{{.State.StartedAt}}' gatewhale-dev-engine-1)

$COMPOSE --profile loadgen run --rm -T loadgen -url http://envoy:10000 -rps "$RATE" -body "$BODY" -warmup "$WARMUP" -measure "$DURATION" \
  -attack-every "$ATTACK_EVERY" -series 60s -label soak -containers gatewhale-dev-engine-1,gatewhale-dev-envoy-1,gatewhale-dev-origin-1 \
  > "$OUT/result.json" 2> "$OUT/loadgen.err" &
lg=$!

t0=$(date +%s)
switched=false
while kill -0 "$lg" 2>/dev/null; do
  now=$(date +%s)
  printf '{"t":%s,"debug":%s,"metrics":"%s"}\n' "$((now - t0))" \
    "$(curl -sf --max-time 5 http://127.0.0.1:19902/debug/state || echo null)" \
    "$(curl -sf --max-time 5 http://127.0.0.1:19903/metrics | grep -E '^gatewhale_(memory_bytes|memory_refused_total|active_jobs|queue_depth|policies_active)[{ ]' | sed 's/{[^}]*}//' | tr '\n' ';' || true)" \
    >> "$OUT/samples.jsonl"
  if [ "$switched" = false ] && [ $((now - t0)) -ge "$SWITCH_AT" ]; then
    sed -i.bak 's/"json_depth": 32/"json_depth": 31/' "$OUT/policies/perf-root.json" && rm -f "$OUT/policies/perf-root.json.bak"
    docker kill -s HUP gatewhale-dev-engine-1 >/dev/null
    printf '{"policy_switch_at_seconds":%s}\n' "$((now - t0))" > "$OUT/switch.json"
    switched=true
  fi
  sleep 30
done
wait "$lg" || true

# Idle again: leases, streams, slots, and goroutines should be back.
sleep 30
curl -sf http://127.0.0.1:19902/debug/state > "$OUT/final.json"
attack=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/records/soak-attack)
reloads=$(( $(switches) - switches_before ))
printf '{"engine_started_before":"%s","engine_started_after":"%s","attack_origin_status":%s,"policy_reloads":%s}\n' \
  "$started" "$(docker inspect -f '{{.State.StartedAt}}' gatewhale-dev-engine-1)" "$attack" "$reloads" > "$OUT/checks.json"
$COMPOSE logs --no-color --no-log-prefix engine > "$OUT/engine.log" 2>&1
$COMPOSE --profile loadgen down --remove-orphans >/dev/null 2>&1 || true
