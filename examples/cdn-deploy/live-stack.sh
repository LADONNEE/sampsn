#!/usr/bin/env bash
# Engine + approvals service + signed audit log for a real bunny.net deploy (see bunny-mcp.sh).
# Run it in your own terminal and leave it running; Ctrl-C stops both. Holds no bunny.net key.
# Each run gets fresh signing keys and its own folder under ~/.local/share/sampsn-live/runs/.
# Needs cargo, uv and node >= 22.18.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
STATE=${SAMPSN_LIVE_DIR:-$HOME/.local/share/sampsn-live}
RUN="$STATE/runs/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN"; chmod 700 "$STATE" "$RUN"

for p in 8181 8282 9000; do
  if lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null 2>&1; then echo "port $p is in use"; exit 1; fi
done

cargo build --release -q -p action-firewall-pdp
[ -x "$STATE/venv/bin/python" ] || uv venv -q -p 3.12 "$STATE/venv"
uv pip install -q --python "$STATE/venv/bin/python" -e sdk/connector-py -e connectors/bunny
PDP=./target/release/pdp

KEYS="$($PDP keygen)"; AUDIT_SEED="$(echo "$KEYS" | sed -n 1p | awk '{print $NF}')"; AUDIT_PUB="$(echo "$KEYS" | sed -n 2p | awk '{print $NF}')"
APPROVAL_SEED="$($PDP keygen | sed -n 1p | awk '{print $NF}')"
REDEEM_TOKEN="$($PDP keygen | sed -n 1p | awk '{print $NF}')"
OWNER_TOKEN="$($PDP keygen | sed -n 1p | awk '{print $NF}')"
echo "$AUDIT_PUB" > "$RUN/audit.pub"

APPROVERS="{\"$OWNER_TOKEN\":{\"id\":\"site-owner\",\"groups\":[\"domain-owner\",\"site-owner\"]}}"
APPROVALS_PORT=8282 APPROVAL_SIGNING_SEED="$APPROVAL_SEED" APPROVERS="$APPROVERS" APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  APPROVALS_STORE="$RUN/approvals.json" node approvals/src/main.ts > "$RUN/approvals.log" 2>&1 &
APPROVALS_PID=$!
trap 'kill $APPROVALS_PID ${PDP_PID:-} 2>/dev/null; echo; echo "Stopped. Verify the audit log: $PDP audit-verify $RUN/audit.jsonl $AUDIT_PUB"' EXIT
for _ in $(seq 50); do curl -sf localhost:8282/healthz >/dev/null && break; sleep 0.1; done
APPROVAL_PUB="$(curl -s localhost:8282/healthz | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key"])')"

PDP_POLICY_DIR=policies/starter PDP_HTTP_ADDR=127.0.0.1:8181 PDP_GRPC_ADDR=127.0.0.1:9000 \
  PDP_APPROVAL_PUBKEYS="$APPROVAL_PUB" PDP_AUDIT_LOG="$RUN/audit.jsonl" PDP_AUDIT_KEY="$AUDIT_SEED" \
  PDP_APPROVALS_URL=http://127.0.0.1:8282 PDP_APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  RUST_LOG=info $PDP > "$RUN/decisions.log" 2>&1 &
PDP_PID=$!
for _ in $(seq 50); do curl -sf localhost:8181/healthz >/dev/null && break; sleep 0.1; done
curl -sf localhost:8181/healthz >/dev/null || { echo "engine did not start: $RUN/decisions.log"; exit 1; }

cat <<EOF
SAMPSN is running (engine :8181, approvals :8282). Run folder: $RUN

  Approvals inbox:  http://127.0.0.1:8282
  Your approver token (site-owner, domain-owner), shown only here:
    $OWNER_TOKEN

Decisions as they happen (Ctrl-C stops everything):
EOF
tail -f "$RUN/decisions.log"
