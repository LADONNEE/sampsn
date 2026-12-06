#!/usr/bin/env bash
# An agent deploys a static site to bunny.net through SAMPSN: engine + approvals service + signed audit log,
# with a local stand-in for bunny.net's API (same paths, headers and status codes; no account needed).
# Needs cargo, python3 >= 3.11 and node >= 22.18. Usage: run.sh [SITE_DIR]   (default: sample-site/)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
WORK="$(mktemp -d)"
cargo build --release -q -p action-firewall-pdp
${PYTHON:-python3} -m pip install -q -e sdk/connector-py -e connectors/bunny
PDP=./target/release/pdp

KEYS="$($PDP keygen)"; AUDIT_SEED="$(echo "$KEYS" | sed -n 1p | awk '{print $NF}')"; AUDIT_PUB="$(echo "$KEYS" | sed -n 2p | awk '{print $NF}')"
APPROVAL_SEED="$($PDP keygen | sed -n 1p | awk '{print $NF}')"
REDEEM_TOKEN="$($PDP keygen | sed -n 1p | awk '{print $NF}')"

export APPROVALS_URL=http://127.0.0.1:8292 PDP_URL=http://127.0.0.1:8191 DEMO_OWNER_TOKEN=demo-domain-owner
APPROVERS='{"demo-domain-owner":{"id":"site-owner","groups":["domain-owner","site-owner"]}}'
APPROVALS_PORT=8292 APPROVAL_SIGNING_SEED="$APPROVAL_SEED" APPROVERS="$APPROVERS" APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  APPROVALS_STORE="$WORK/approvals.json" node approvals/src/main.ts > "$WORK/approvals.log" 2>&1 &
APPROVALS_PID=$!
trap 'kill $APPROVALS_PID ${PDP_PID:-} 2>/dev/null' EXIT
for _ in $(seq 50); do curl -sf localhost:8292/healthz >/dev/null && break; sleep 0.1; done
APPROVAL_PUB="$(curl -s localhost:8292/healthz | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key"])')"

PDP_POLICY_DIR=policies/starter PDP_HTTP_ADDR=127.0.0.1:8191 PDP_GRPC_ADDR=127.0.0.1:9010 \
  PDP_APPROVAL_PUBKEYS="$APPROVAL_PUB" PDP_AUDIT_LOG="$WORK/audit.jsonl" PDP_AUDIT_KEY="$AUDIT_SEED" \
  PDP_APPROVALS_URL=http://127.0.0.1:8292 PDP_APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  RUST_LOG=info $PDP > "$WORK/decisions.log" 2>&1 &
PDP_PID=$!
for _ in $(seq 50); do curl -sf localhost:8191/healthz >/dev/null && break; sleep 0.1; done

${PYTHON:-python3} examples/cdn-deploy/scenario.py "${1:-examples/cdn-deploy/sample-site}"

echo; echo "Audit log: $WORK/audit.jsonl"
$PDP audit-verify "$WORK/audit.jsonl" "$AUDIT_PUB"
