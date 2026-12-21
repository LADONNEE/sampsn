# Salesforce connector

The second system on the same engine, approvals service and audit log as the SAP connector,
with no engine change. Built on the connector SDK (`sdk/connector-py`): the connector only maps
tools to the action model and reads the facts policies need from Salesforce.

| Tool | Policy (policies/starter) |
|---|---|
| `get_opportunity`, `list_open_opportunities` | reads, always allowed |
| `apply_discount(opportunity_id, discount_percent, reason)` | over 40% denied; over 20% needs `sales-management`; reason required |
| `close_won(opportunity_id, reason)` | only the deal owner; reason required |

`writes-need-reason` and `four-eyes-no-self-approval` come from `universal.cedar` and
`segregation-of-duties.cedar` and govern SAP and Salesforce alike.

An approval is bound to the exact discount: approving 25% does not cover 35%.

Backed by an in-memory mock org (`sf_connector/mock_org.py`); swapping in a real org through the
REST API only touches that module. Run as an MCP server over stdio: `sf-mcp`, or over HTTP for remote agents: `sf-mcp --http` (token
required, see [the SDK](../../sdk/connector-py/README.md#serving-over-http)) (env: `PDP_URL`,
`APPROVALS_URL`, `SF_SYSTEM`, `SF_AGENT_ID`, `SF_ON_BEHALF_OF`, `SF_USER_ROLES`).
