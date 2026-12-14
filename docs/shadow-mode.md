# Shadow mode (pilot)

Shadow mode puts the firewall in the real path without blocking anything. Every action is
evaluated against the policies and recorded in the audit log as usual, but the caller is
always let through. After a few weeks, `pdp audit-report` shows what would have been blocked or
sent for approval, by which policy, agent and system. Tune the policies, then switch enforcement on.

## Turn it on

| Where | Setting |
|---|---|
| Helm | `pdp.mode: shadow` (every system) or `pdp.shadowSystems: [salesforce]` (only those) |
| Engine | `PDP_MODE=shadow`, or `PDP_SHADOW_SYSTEMS=salesforce,sap-s4-prod` |

`PDP_SHADOW_SYSTEMS` matches `resource.system` in the action request and applies whatever
`PDP_MODE` says, so a new system can run in shadow next to one already enforced. `/healthz`
reports `"mode": "enforce" | "shadow" | "mixed"`, and the engine logs a warning at start.

## What callers see

The HTTP API (`/v0/decide`, `/v0/mcp/check`) answers `allow`, with the real answer alongside:

```json
{
  "outcome": "allow",
  "reasons": ["shadow-mode"],
  "shadow": { "would_be": "require_approval", "reasons": ["credit-release-over-50k"] }
}
```

The Envoy `ext_authz` path lets the request through and adds `x-action-firewall-shadow:
<would-be outcome>` and `x-action-firewall-shadow-reasons` to the upstream request.

The Python connector SDK (`Guard`) runs the write, returns `shadow` in its result, and reports
the outcome to the audit log with `detail: "shadow mode: enforcement would have answered ..."`.
No approval request is opened in shadow mode.

## What stays enforced

- Callers that fail authentication (`caller-not-authenticated`, with SPIFFE identity on).
- Malformed requests the MCP mapping rejects, and requests whose body the gateway did not forward.
- The connector SDK still fails closed if the engine cannot be reached.

A mismatch between the declared and the verified agent identity (`agent-identity-mismatch`) is
shadowed like any policy result, so a pilot also shows identity set-up problems before they block.

## Read the results

The audit log records the real decision with `"mode": "shadow"`. Each engine replica keeps its own
log: copy them out (the image has no shell, `audit-cat` prints a log as is), then verify and report
over all of them at once:

```sh
mkdir -p audit
for i in 0 1; do   # one per engine replica
  kubectl exec af-sampsn-pdp-$i -- /usr/local/bin/pdp audit-cat /var/lib/action-firewall/audit.jsonl > audit/pdp-$i.jsonl
done
pdp audit-verify audit/ <audit public key>        # every replica's chain and signatures
pdp audit-report audit/ --since 2026-12-01 --examples 20
```

```json
{
  "decisions": 1532,
  "enforced": { "allow": 0, "deny": 0, "require_approval": 0 },
  "shadow": { "allow": 1490, "deny": 7, "require_approval": 35 },
  "would_block_by_reason": { "credit-release-over-50k": 31, "sod-sales-cannot-release-credit": 7, ... },
  "would_block_by_agent": { "o2c-assistant": 42 },
  "would_block_by_system": { "sap-s4-prod": 42 },
  "would_block_by_action": { "sales_order.release_credit_block": 35, ... },
  "examples": [ { "request_id": "...", "would_be": "require_approval", "reasons": [...], ... } ],
  "files": [ { "path": "audit/pdp-0.jsonl", "decisions": 770 }, { "path": "audit/pdp-1.jsonl", "decisions": 762 } ]
}
```

`--since` takes epoch milliseconds, `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ` (UTC). Both commands take
files or folders of `*.jsonl` files; `files` shows each log's share. Run `pdp audit-verify` first when
the report goes to an auditor: the report reads the logs but does not check their chains.

## Switch to enforcement

Set `pdp.mode: enforce` and empty `pdp.shadowSystems` (or remove the system from the list), then
`helm upgrade`. Nothing else changes: same policies, same audit log.
