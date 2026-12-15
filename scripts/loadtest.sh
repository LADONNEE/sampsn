#!/usr/bin/env bash
# Load test of the decision engine over HTTP (POST /v0/decide) on this machine.
# See docs/performance.md for the method and the numbers it produced.
set -euo pipefail

usage() {
  cat <<'EOF'
usage: scripts/loadtest.sh [--quick] [--help]

Builds the release engine, then for audit log ON and OFF starts one engine (starter policies,
signing keys generated into a temp dir), warms it up and drives it with oha:
  1. closed loop (as fast as it answers) at each concurrency in CONCURRENCY
  2. open loop (fixed request rate) at each rate in RATES, plus 70% of the measured maximum
  3. with audit ON, two engine replicas side by side (each with its own audit log)
After each audit-ON engine stops, `pdp audit-verify` checks its log and the record count is
compared with the number of answers oha received.

Request bodies: spec/examples/credit-release.request.json (EUR 184,000 -> require_approval),
the same with amount 12850 (-> allow) and, to show where the limit is, a read of the same
sales order (reads skip the running-totals lock). "many" runs send the approval request from
AGENTS different agents with unique request ids (one line per request, oha -Z): running totals
lock per (agent, action), so one agent's writes are decided one after the other (that keeps its
caps exact) while different agents are decided in parallel.

Results: target/loadtest/<timestamp>/ (raw oha JSON, results.jsonl, results.md, machine.txt).

Environment (defaults in brackets):
  HTTP_PORT [8181]  GRPC_PORT [9000]    first engine
  HTTP_PORT2 [8282] GRPC_PORT2 [9001]   second engine (replica test)
  CONCURRENCY ["16 64 256"]   closed-loop connection counts
  RATES ["1000 2500 5000"]       open-loop request rates (req/s); 70% of max is added
  RATES_MANY ["5000 10000 20000"] open-loop rates for the many-agents request; 70% of max is added
  AGENTS [64]                 agents in the many-agents request
  DURATION [20s]              each closed-loop run
  RATE_DURATION [30s]         each open-loop run
  WARMUP [3s]                 warm-up after each engine start
  RUST_LOG [info]             engine log level (info = one JSON log line per decision)
  OHA                         path to oha; otherwise PATH, then target/loadtest-tools/bin/oha,
                              else `cargo install oha --locked --root target/loadtest-tools`
  KEEP_AUDIT=1                keep the temp dir with audit logs (they get large)
--quick: DURATION=5s RATE_DURATION=10s CONCURRENCY="64", no replica test.

The load generator runs on the same machine and shares its CPU: the numbers are conservative.
EOF
}

QUICK=0
for a in "$@"; do
  case "$a" in
    -h | --help) usage; exit 0 ;;
    --quick) QUICK=1 ;;
    *) usage >&2; exit 64 ;;
  esac
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

HTTP_PORT=${HTTP_PORT:-8181}
GRPC_PORT=${GRPC_PORT:-9000}
HTTP_PORT2=${HTTP_PORT2:-8282}
GRPC_PORT2=${GRPC_PORT2:-9001}
CONCURRENCY=${CONCURRENCY:-"16 64 256"}
RATES=${RATES:-"1000 2500 5000"}
RATES_MANY=${RATES_MANY:-"5000 10000 20000"}
AGENTS=${AGENTS:-64}
DURATION=${DURATION:-20s}
RATE_DURATION=${RATE_DURATION:-30s}
WARMUP=${WARMUP:-3s}
export RUST_LOG=${RUST_LOG:-info}
REPLICAS=1
if [ "$QUICK" = 1 ]; then
  DURATION=5s RATE_DURATION=10s CONCURRENCY="64" REPLICAS=0
fi

for tool in jq curl cargo lsof; do
  command -v "$tool" >/dev/null || { echo "needs $tool" >&2; exit 1; }
done
for p in "$HTTP_PORT" "$GRPC_PORT" "$HTTP_PORT2" "$GRPC_PORT2"; do
  if lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $p is in use; pick free ports with HTTP_PORT/GRPC_PORT/HTTP_PORT2/GRPC_PORT2" >&2
    exit 1
  fi
done

# Load generator: oha (https://github.com/hatoo/oha), a native binary.
if [ -z "${OHA:-}" ]; then
  if command -v oha >/dev/null; then
    OHA=$(command -v oha)
  else
    OHA=$ROOT/target/loadtest-tools/bin/oha
    if [ ! -x "$OHA" ]; then
      echo "installing oha into target/loadtest-tools (one time)"
      cargo install oha --locked --root "$ROOT/target/loadtest-tools"
    fi
  fi
fi

echo "building the engine (release)"
cargo build --release -q -p action-firewall-pdp
PDP=$ROOT/target/release/pdp

OUT=$ROOT/target/loadtest/$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT/raw"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sampsn-loadtest.XXXXXX")
PIDS=""
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "${KEEP_AUDIT:-0}" = 1 ]; then echo "audit logs kept in $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

# Machine and build, for the record.
{
  echo "date:        $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "cpu:         $(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -p)"
  echo "cores:       $(sysctl -n hw.ncpu 2>/dev/null || nproc) logical ($(sysctl -n hw.perflevel0.physicalcpu 2>/dev/null || echo ?) performance + $(sysctl -n hw.perflevel1.physicalcpu 2>/dev/null || echo ?) efficiency)"
  echo "memory:      $(($(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1073741824)) GiB"
  echo "os:          $(sw_vers -productName 2>/dev/null || uname -s) $(sw_vers -productVersion 2>/dev/null || uname -r)"
  echo "commit:      $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- pdp policies || echo ' (engine or policies modified)')"
  echo "build:       cargo build --release -p action-firewall-pdp (lto=thin, codegen-units=1), $(rustc --version)"
  echo "generator:   $("$OHA" --version) on the same machine (shares CPU with the engine)"
  echo "network:     loopback (127.0.0.1)"
  echo "audit dir:   $WORK (local disk)"
  echo "RUST_LOG:    $RUST_LOG (engine stdout to a file on the same disk)"
} > "$OUT/machine.txt"
cat "$OUT/machine.txt"

# Request bodies.
SRC=spec/examples/credit-release.request.json
cp "$SRC" "$OUT/approval.json"
jq '.amount.value = 12850' "$SRC" > "$OUT/allow.json"
jq '.action = {"verb":"read","name":"sales_order.read","tool":"get_sales_order"} | del(.amount)' "$SRC" > "$OUT/read.json"
# AGENTS agents x 32 requests each, unique request ids, one compact JSON per line.
jq -c --argjson agents "$AGENTS" '. as $r | range(0; $agents * 32) as $i
  | $r | .request_id = "lt-\($i)" | .actor.agent.id = "agent-\($i % $agents)"' "$SRC" > "$OUT/approval-many.jsonl"

start_engine() { # name http grpc audit(on|off); sets ENGINE_PID, AUDIT_FILE, AUDIT_PUB
  local name=$1 http=$2 grpc=$3 audit=$4 keys seed
  AUDIT_FILE="" AUDIT_PUB=""
  local envs=(PDP_POLICY_DIR=policies/starter PDP_MAPPING=examples/agentgateway/mapping.json
    PDP_HTTP_ADDR=127.0.0.1:$http PDP_GRPC_ADDR=127.0.0.1:$grpc)
  if [ "$audit" = on ]; then
    keys=$("$PDP" keygen)
    seed=$(echo "$keys" | sed -n 1p | awk '{print $NF}')
    AUDIT_PUB=$(echo "$keys" | sed -n 2p | awk '{print $NF}')
    AUDIT_FILE=$WORK/$name.audit.jsonl
    envs+=(PDP_AUDIT_LOG="$AUDIT_FILE" PDP_AUDIT_KEY="$seed")
  fi
  env "${envs[@]}" "$PDP" > "$WORK/$name.log" 2>&1 &
  ENGINE_PID=$!
  PIDS="$PIDS $ENGINE_PID"
  for _ in $(seq 50); do curl -sf "127.0.0.1:$http/healthz" >/dev/null && break; sleep 0.1; done
  curl -sf "127.0.0.1:$http/healthz" >/dev/null || { echo "engine $name did not start:"; tail "$WORK/$name.log"; exit 1; }
}

stop_engine() { # pid
  kill "$1"
  wait "$1" 2>/dev/null || true
}

# Answers received in an oha JSON report (all status codes).
answers() { jq '[.statusCodeDistribution[]] | add // 0' "$1"; }

SENT=0 # answers received from the current audit-ON engine, warm-up included
run_oha() { # label port body extra-args...; appends to results.jsonl
  local label=$1 port=$2 body=$3
  shift 3
  local raw=$OUT/raw/$label.json
  local src=(-D "$OUT/$body.json")
  [ -f "$OUT/$body.jsonl" ] && src=(-Z "$OUT/$body.jsonl")
  "$OHA" --no-tui -w --output-format json -m POST -T application/json "${src[@]}" \
    "$@" "http://127.0.0.1:$port/v0/decide" > "$raw"
  SENT=$((SENT + $(answers "$raw")))
  jq -c --arg label "$label" --arg body "$body" '{
      label: $label, body: $body,
      requests: ([.statusCodeDistribution[]] | add // 0),
      status: .statusCodeDistribution, errors: .errorDistribution,
      rps: .summary.requestsPerSec,
      p50_ms: (.latencyPercentiles.p50 * 1000), p95_ms: (.latencyPercentiles.p95 * 1000),
      p99_ms: (.latencyPercentiles.p99 * 1000), max_ms: (.summary.slowest * 1000)
    }' "$raw" | tee -a "$OUT/results.jsonl"
}

check_outcomes() { # port; one request per body, so the table says which path was measured
  local port=$1 b
  for b in approval allow read; do
    printf '  %-8s -> %s\n' "$b" "$(curl -s -XPOST "127.0.0.1:$port/v0/decide" -H 'content-type: application/json' \
      -d @"$OUT/$b.json" | jq -r .outcome)"
    SENT=$((SENT + 1))
  done
}

verify_audit() { # file pubkey expected label
  local out records
  out=$("$PDP" audit-verify "$1" "$2")
  records=$(echo "$out" | sed -n 's/^OK: \([0-9]*\) records.*/\1/p')
  echo "  audit-verify: $out (answers received: $3)" | tee -a "$OUT/audit.txt"
  if [ "$records" != "$3" ]; then
    echo "  MISMATCH ($4): $records records, $3 answers" | tee -a "$OUT/audit.txt"
    return 1
  fi
}

MAX64=0
for audit in on off; do
  echo
  echo "== audit $audit: one engine on :$HTTP_PORT"
  SENT=0
  start_engine "single-audit-$audit" "$HTTP_PORT" "$GRPC_PORT" "$audit"
  check_outcomes "$HTTP_PORT"
  "$OHA" --no-tui -w -z "$WARMUP" -c 64 -m POST -T application/json -D "$OUT/approval.json" \
    --output-format json "http://127.0.0.1:$HTTP_PORT/v0/decide" > "$OUT/raw/warmup-audit-$audit.json"
  SENT=$((SENT + $(answers "$OUT/raw/warmup-audit-$audit.json")))

  for body in approval allow; do
    for c in $CONCURRENCY; do
      run_oha "closed-$body-c$c-audit-$audit" "$HTTP_PORT" "$body" -z "$DURATION" -c "$c"
    done
  done
  for c in $CONCURRENCY; do
    run_oha "closed-approval-many-c$c-audit-$audit" "$HTTP_PORT" approval-many -z "$DURATION" -c "$c"
  done
  run_oha "closed-read-c64-audit-$audit" "$HTTP_PORT" read -z "$DURATION" -c 64

  if [ "$audit" = on ]; then
    MAX64=$(jq -s '[.[] | select(.label == "closed-approval-c64-audit-on") | .rps][0] | floor' "$OUT/results.jsonl")
  fi
  # Open loop: fixed rates plus 70% of the closed-loop maximum (audit on, 64 connections),
  # rounded down to 500. --latency-correction counts queueing delay (no coordinated omission).
  rate70=$((MAX64 * 7 / 10 / 500 * 500))
  for r in $RATES $rate70; do
    [ "$r" -gt 0 ] || continue
    run_oha "open-approval-r$r-audit-$audit" "$HTTP_PORT" approval -z "$RATE_DURATION" -c 128 -q "$r" --latency-correction
  done
  max_many=$(jq -s --arg l "closed-approval-many-c64-audit-$audit" '[.[] | select(.label == $l) | .rps][0] // 0 | floor' "$OUT/results.jsonl")
  for r in $RATES_MANY $((max_many * 7 / 10 / 500 * 500)); do
    [ "$r" -gt 0 ] || continue
    [ "$r" -lt "$max_many" ] || continue # an open loop above the maximum only measures the queue
    run_oha "open-approval-many-r$r-audit-$audit" "$HTTP_PORT" approval-many -z "$RATE_DURATION" -c 256 -q "$r" --latency-correction
  done

  stop_engine "$ENGINE_PID"
  if [ "$audit" = on ]; then verify_audit "$AUDIT_FILE" "$AUDIT_PUB" "$SENT" "single"; fi
  rm -f "$WORK/single-audit-$audit.audit.jsonl"
done

if [ "$REPLICAS" = 1 ]; then
  echo
  echo "== audit on: two engines (:$HTTP_PORT, :$HTTP_PORT2), one oha each, at the same time"
  start_engine replica-a "$HTTP_PORT" "$GRPC_PORT" on
  PID_A=$ENGINE_PID FILE_A=$AUDIT_FILE PUB_A=$AUDIT_PUB
  start_engine replica-b "$HTTP_PORT2" "$GRPC_PORT2" on
  PID_B=$ENGINE_PID FILE_B=$AUDIT_FILE PUB_B=$AUDIT_PUB
  for port in "$HTTP_PORT" "$HTTP_PORT2"; do
    "$OHA" --no-tui -w -z "$WARMUP" -c 64 -m POST -T application/json -D "$OUT/approval.json" \
      --output-format json "http://127.0.0.1:$port/v0/decide" > "$OUT/raw/warmup-$port.json"
  done
  GEN=""
  for port in "$HTTP_PORT" "$HTTP_PORT2"; do
    "$OHA" --no-tui -w -z "$DURATION" -c 64 -m POST -T application/json -Z "$OUT/approval-many.jsonl" \
      --output-format json "http://127.0.0.1:$port/v0/decide" > "$OUT/raw/replicas-$port.json" &
    GEN="$GEN $!"
  done
  for g in $GEN; do wait "$g"; done
  stop_engine "$PID_A"
  stop_engine "$PID_B"
  for port in "$HTTP_PORT" "$HTTP_PORT2"; do
    jq -c --arg label "replicas2-approval-many-c64-audit-on-port$port" '{
        label: $label, body: "approval-many",
        requests: ([.statusCodeDistribution[]] | add // 0),
        status: .statusCodeDistribution, errors: .errorDistribution,
        rps: .summary.requestsPerSec,
        p50_ms: (.latencyPercentiles.p50 * 1000), p95_ms: (.latencyPercentiles.p95 * 1000),
        p99_ms: (.latencyPercentiles.p99 * 1000), max_ms: (.summary.slowest * 1000)
      }' "$OUT/raw/replicas-$port.json" | tee -a "$OUT/results.jsonl"
  done
  verify_audit "$FILE_A" "$PUB_A" $(($(answers "$OUT/raw/warmup-$HTTP_PORT.json") + $(answers "$OUT/raw/replicas-$HTTP_PORT.json"))) replica-a
  verify_audit "$FILE_B" "$PUB_B" $(($(answers "$OUT/raw/warmup-$HTTP_PORT2.json") + $(answers "$OUT/raw/replicas-$HTTP_PORT2.json"))) replica-b
fi

# Table.
{
  echo "| run | body | requests | errors | req/s | p50 ms | p95 ms | p99 ms | max ms |"
  echo "|---|---|---:|---:|---:|---:|---:|---:|---:|"
  jq -r '"| \(.label) | \(.body) | \(.requests) | \((.errors | [.[]] | add) // 0) | \(.rps | floor) | \(.p50_ms * 100 | round / 100) | \(.p95_ms * 100 | round / 100) | \(.p99_ms * 100 | round / 100) | \(.max_ms * 100 | round / 100) |"' "$OUT/results.jsonl"
} > "$OUT/results.md"
echo
cat "$OUT/results.md"
echo
echo "gRPC ext_authz (:$GRPC_PORT) is not measured by this script (needs ghz)."
echo "Results: $OUT"
