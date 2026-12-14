#!/usr/bin/env bash
# The bunny.net MCP server for a real account, as the command an agent (e.g. Claude Code) starts:
#
#   claude mcp add sampsn-bunny --scope local -- /path/to/checkout/examples/cdn-deploy/bunny-mcp.sh
#
# Keys come from a file outside the repository (default ~/.config/sampsn/bunny.env, see
# bunny.env.example) and are loaded into this process only: not into the agent's environment,
# not into .mcp.json. Start the engine and approvals service first: examples/cdn-deploy/live-stack.sh
# The agent may deploy only what is under the site folder (SAMPSN_SITE_DIR, default
# ../sampsn-site/public next to this checkout); call deploy_site with local_dir ".".
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
ENV_FILE=${BUNNY_ENV_FILE:-$HOME/.config/sampsn/bunny.env}
STATE=${SAMPSN_LIVE_DIR:-$HOME/.local/share/sampsn-live}
SITE=${SAMPSN_SITE_DIR:-$(cd "$ROOT/.." && pwd)/sampsn-site/public}

[ -f "$ENV_FILE" ] || { echo "bunny-mcp: $ENV_FILE not found (see examples/cdn-deploy/bunny.env.example)" >&2; exit 1; }
case "$ENV_FILE" in "$ROOT"/*) echo "bunny-mcp: keep $ENV_FILE outside the repository" >&2; exit 1 ;; esac
PERMS=$(stat -f '%Lp' "$ENV_FILE" 2>/dev/null || stat -c '%a' "$ENV_FILE")
[ "$PERMS" = 600 ] || [ "$PERMS" = 400 ] || { echo "bunny-mcp: chmod 600 $ENV_FILE" >&2; exit 1; }
[ -d "$SITE" ] || { echo "bunny-mcp: site folder $SITE not found (set SAMPSN_SITE_DIR)" >&2; exit 1; }
[ -x "$STATE/venv/bin/bunny-mcp" ] || { echo "bunny-mcp: run examples/cdn-deploy/live-stack.sh first" >&2; exit 1; }

set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
[ -n "${BUNNY_STORAGE_KEY:-}" ] || { echo "bunny-mcp: BUNNY_STORAGE_KEY is empty in $ENV_FILE" >&2; exit 1; }

export PDP_URL=${PDP_URL:-http://127.0.0.1:8181} APPROVALS_URL=${APPROVALS_URL:-http://127.0.0.1:8282}
export BUNNY_AGENT_ID=${BUNNY_AGENT_ID:-site-deployer} BUNNY_DEPLOY_ROOT="$SITE"
# The agent acts as itself (no BUNNY_ON_BEHALF_OF), so the site owner can approve its requests.
unset BUNNY_ON_BEHALF_OF
exec "$STATE/venv/bin/bunny-mcp"
