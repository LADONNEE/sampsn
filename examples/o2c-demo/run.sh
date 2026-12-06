#!/usr/bin/env bash
# One-command demo: engine + approvals service + signed audit log, then the scripted SAP walkthrough,
# the Salesforce walkthrough with --sales, a capture for the demo video with --capture DIR, both with --all, or the Claude agent with --agent. Needs cargo, python3 >= 3.11 and node >= 22.18.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
WORK="$(mktemp -d)"
cargo build --release -q -p action-firewall-pdp
${PYTHON:-python3} -m pip install -q -e sdk/connector-py -e "connectors/sap-o2c[agent]" -e connectors/salesforce
PDP=./target/release/pdp

KEYS="$($PDP keygen)"; AUDIT_SEED="$(echo "$KEYS" | sed -n 1p | awk '{print $NF}')"; AUDIT_PUB="$(echo "$KEYS" | sed -n 2p | awk '{print $NF}')"
APPROVAL_SEED="$($PDP keygen | sed -n 1p | awk '{print $NF}')"

export APPROVALS_URL=http://127.0.0.1:8282 PDP_URL=http://127.0.0.1:8181
export DEMO_APPROVER_TOKEN=demo-credit-manager DEMO_SELF_TOKEN=demo-ar-clerk DEMO_SALES_MANAGER_TOKEN=demo-sales-manager
APPROVERS='{"demo-credit-manager":{"id":"u-3001","groups":["credit-management"]},"demo-ar-clerk":{"id":"u-1007","groups":["credit-management"]},"demo-sales-manager":{"id":"u-4001","groups":["sales-management"]}}'

REDEEM_TOKEN="$($PDP keygen | sed -n 1p | awk '{print $NF}')"  # any random secret
APPROVALS_PORT=8282 APPROVAL_SIGNING_SEED="$APPROVAL_SEED" APPROVERS="$APPROVERS" APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  APPROVALS_STORE="$WORK/approvals.json" node approvals/src/main.ts > "$WORK/approvals.log" 2>&1 &
APPROVALS_PID=$!
trap 'kill $APPROVALS_PID ${PDP_PID:-} 2>/dev/null' EXIT
for _ in $(seq 50); do curl -sf localhost:8282/healthz >/dev/null && break; sleep 0.1; done
APPROVAL_PUB="$(curl -s localhost:8282/healthz | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key"])')"

PDP_POLICY_DIR=policies/starter PDP_HTTP_ADDR=127.0.0.1:8181 PDP_GRPC_ADDR=127.0.0.1:9000 \
  PDP_APPROVAL_PUBKEYS="$APPROVAL_PUB" PDP_AUDIT_LOG="$WORK/audit.jsonl" PDP_AUDIT_KEY="$AUDIT_SEED" \
  PDP_APPROVALS_URL=http://127.0.0.1:8282 PDP_APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  RUST_LOG=info $PDP > "$WORK/decisions.log" 2>&1 &
PDP_PID=$!
for _ in $(seq 50); do curl -sf localhost:8181/healthz >/dev/null && break; sleep 0.1; done

if [[ "${1:-}" == "--agent" ]]; then
  shift
  echo "Approvals inbox: http://localhost:8282 (approver token: demo-credit-manager)"
  ${PYTHON:-python3} examples/o2c-demo/agent.py "$@"
elif [[ "${1:-}" == "--sales" ]]; then
  ${PYTHON:-python3} examples/sales-demo/scenario.py
elif [[ "${1:-}" == "--capture" ]]; then
  # Real run saved as JSON + inbox screenshots for the demo video (docs/demo/README.md).
  CAPTURE_PDP="$PDP" CAPTURE_AUDIT_LOG="$WORK/audit.jsonl" CAPTURE_AUDIT_PUB="$AUDIT_PUB" \
    ${PYTHON:-python3} docs/demo/capture.py "${2:?usage: run.sh --capture OUT_DIR}"
elif [[ "${1:-}" == "--all" ]]; then
  echo "=== SAP order-to-cash ==="; ${PYTHON:-python3} examples/o2c-demo/scenario.py
  echo; echo "=== Salesforce opportunities (same engine, approvals and audit log) ==="; ${PYTHON:-python3} examples/sales-demo/scenario.py
else
  ${PYTHON:-python3} examples/o2c-demo/scenario.py
fi

echo; echo "Audit log: $WORK/audit.jsonl"
$PDP audit-verify "$WORK/audit.jsonl" "$AUDIT_PUB"
