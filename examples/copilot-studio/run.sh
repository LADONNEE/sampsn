#!/usr/bin/env bash
# Test SAMPSN with Microsoft Copilot Studio: engine + approvals + signed audit log, the SAP
# order-to-cash connector over Streamable HTTP (token required), and an ngrok tunnel to it.
# Run it in your own terminal and leave it running; Ctrl-C stops everything. See README.md.
# Needs cargo, uv, node >= 22.18 and ngrok (with your authtoken: ngrok config add-authtoken ...).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
STATE=${SAMPSN_LIVE_DIR:-$HOME/.local/share/sampsn-live}
RUN="$STATE/copilot/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN"; chmod 700 "$STATE" "$STATE/copilot" "$RUN"
umask 077

command -v ngrok >/dev/null || { echo "ngrok is not installed (brew install ngrok)"; exit 1; }

# The approvals service runs TypeScript directly, which needs node >= 22.18. Use the first one found.
node_ok() { "$1" -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a==22&&b>=18)?0:1)' 2>/dev/null; }
NODE=""
for n in "$(command -v node || true)" /opt/homebrew/bin/node /usr/local/bin/node $(ls -d "$HOME"/.nvm/versions/node/*/bin/node 2>/dev/null | sort -rV); do
  [ -n "$n" ] && [ -x "$n" ] && node_ok "$n" && { NODE="$n"; break; }
done
[ -n "$NODE" ] || { echo "node >= 22.18 is needed (found $(node --version 2>/dev/null || echo none)): brew install node"; exit 1; }
for p in 8181 8282 9000 8401 4040; do
  if lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null 2>&1; then echo "port $p is in use"; exit 1; fi
done

cargo build --release -q -p action-firewall-pdp
[ -x "$STATE/venv/bin/python" ] || uv venv -q -p 3.12 "$STATE/venv"
uv pip install -q --python "$STATE/venv/bin/python" -e sdk/connector-py -e connectors/sap-o2c
PDP=./target/release/pdp
secret() { $PDP keygen | sed -n 1p | awk '{print $NF}'; }

KEYS="$($PDP keygen)"; AUDIT_SEED="$(echo "$KEYS" | sed -n 1p | awk '{print $NF}')"; AUDIT_PUB="$(echo "$KEYS" | sed -n 2p | awk '{print $NF}')"
APPROVAL_SEED="$(secret)"; REDEEM_TOKEN="$(secret)"
MANAGER_TOKEN="$(secret)"; CLERK_TOKEN="$(secret)"
echo "$AUDIT_PUB" > "$RUN/audit.pub"
# The token Copilot Studio sends. It stays in this file (mode 600); it is never printed.
openssl rand -hex 32 > "$RUN/mcp.token"

PIDS=()
cleanup() {
  kill "${PIDS[@]}" 2>/dev/null || true
  echo; echo "Stopped (tunnel closed). Verify the audit log:"
  echo "  $PDP audit-verify $RUN/audit.jsonl $AUDIT_PUB"
}
trap cleanup EXIT

# Approvals: u-3001 is the credit manager; u-1007 is the AR clerk the agent acts for (self-approval is refused).
APPROVERS="{\"$MANAGER_TOKEN\":{\"id\":\"u-3001\",\"groups\":[\"credit-management\"]},\"$CLERK_TOKEN\":{\"id\":\"u-1007\",\"groups\":[\"credit-management\"]}}"
APPROVALS_PORT=8282 APPROVAL_SIGNING_SEED="$APPROVAL_SEED" APPROVERS="$APPROVERS" APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  APPROVALS_STORE="$RUN/approvals.json" "$NODE" approvals/src/main.ts > "$RUN/approvals.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 100); do curl -sf localhost:8282/healthz >/dev/null && break; sleep 0.1; done
curl -sf localhost:8282/healthz >/dev/null || { echo "approvals service did not start:"; tail -5 "$RUN/approvals.log"; exit 1; }
APPROVAL_PUB="$(curl -s localhost:8282/healthz | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key"])')"

PDP_POLICY_DIR=policies/starter PDP_HTTP_ADDR=127.0.0.1:8181 PDP_GRPC_ADDR=127.0.0.1:9000 \
  PDP_APPROVAL_PUBKEYS="$APPROVAL_PUB" PDP_AUDIT_LOG="$RUN/audit.jsonl" PDP_AUDIT_KEY="$AUDIT_SEED" \
  PDP_APPROVALS_URL=http://127.0.0.1:8282 PDP_APPROVALS_REDEEM_TOKEN="$REDEEM_TOKEN" \
  RUST_LOG=info $PDP > "$RUN/decisions.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do curl -sf localhost:8181/healthz >/dev/null && break; sleep 0.1; done
curl -sf localhost:8181/healthz >/dev/null || { echo "engine did not start: $RUN/decisions.log"; exit 1; }

# Tunnel first: the connector must know the public host name to accept it (Host header check).
ngrok http 8401 --log "$RUN/ngrok.log" --log-format json > /dev/null 2>&1 &
PIDS+=($!)
PUBLIC=""
for _ in $(seq 100); do
  PUBLIC="$(curl -sf localhost:4040/api/tunnels 2>/dev/null | python3 -c 'import json,sys
t=[x["public_url"] for x in json.load(sys.stdin)["tunnels"] if x["public_url"].startswith("https://")]
print(t[0] if t else "")' 2>/dev/null || true)"
  [ -n "$PUBLIC" ] && break; sleep 0.2
done
[ -n "$PUBLIC" ] || { echo "ngrok did not start (is your authtoken set?): $RUN/ngrok.log"; exit 1; }
HOST="${PUBLIC#https://}"

MCP_HTTP_TOKEN="$(cat "$RUN/mcp.token")" MCP_HTTP_ALLOWED_HOSTS="$HOST" \
  PDP_URL=http://127.0.0.1:8181 APPROVALS_URL=http://127.0.0.1:8282 \
  O2C_AGENT_ID=copilot-studio-o2c O2C_ON_BEHALF_OF=u-1007 O2C_USER_ROLES=ar_clerk \
  "$STATE/venv/bin/o2c-mcp" --http > "$RUN/connector.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 100); do lsof -nP -iTCP:8401 -sTCP:LISTEN >/dev/null 2>&1 && break; sleep 0.1; done

# Self-check through the tunnel: no token must be refused, the right token must be served.
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"run.sh","version":"1"}}}'
NO_TOKEN=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PUBLIC/mcp" -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' -d "$INIT")
WITH_TOKEN=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PUBLIC/mcp" -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' -H "X-API-Key: $(cat "$RUN/mcp.token")" -d "$INIT")
if [ "$NO_TOKEN" != 401 ] || [ "$WITH_TOKEN" != 200 ]; then
  echo "self-check failed: without token HTTP $NO_TOKEN (want 401), with token HTTP $WITH_TOKEN (want 200)"
  echo "logs: $RUN/connector.log $RUN/ngrok.log"; exit 1
fi

cat <<EOF

SAMPSN is ready for Copilot Studio. Self-check through the tunnel: no token 401, token 200.

  In Copilot Studio: Tools > Add a tool > New tool > Model Context Protocol
    Server URL:      $PUBLIC/mcp
    Authentication:  API key, in a header named  X-API-Key
    API key:         copy it to the clipboard with:  pbcopy < $RUN/mcp.token
                     (paste it only into Copilot Studio, never into a chat)

  Approvals inbox:   http://127.0.0.1:8282
    Credit manager u-3001 (can approve), token:  $MANAGER_TOKEN
    AR clerk u-1007 (the agent's user; self-approval refused), token:  $CLERK_TOKEN

  Run folder: $RUN

Decisions as they happen (Ctrl-C stops everything and closes the tunnel):
EOF
tail -f "$RUN/decisions.log"
