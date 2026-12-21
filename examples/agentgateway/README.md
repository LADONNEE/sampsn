# agentgateway example

1. Start the PDP:
   ```
   PDP_POLICY_DIR=policies/starter PDP_MAPPING=examples/agentgateway/mapping.json cargo run --release -p action-firewall-pdp
   ```
2. Start agentgateway with `config.yaml`. Every MCP request is sent to the PDP over `ext_authz`
   with its body; the gateway fails closed with 503 if the PDP is unreachable.
3. Without a gateway, try the same mapping over plain HTTP:
   ```
   curl -s localhost:8181/v0/mcp/check \
     -H 'x-agent-id: o2c-assistant' -H 'x-on-behalf-of: u-1007' -H 'x-user-roles: ar_clerk' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"release_credit_block",
          "arguments":{"sales_order":"4500012345","amount":184000,"currency":"EUR",
                       "reason":"Overdue invoice paid today","company_code":"1000"}}}'
   ```
   The answer is `require_approval` by `credit-management` with reason `credit-release-over-50k`.

The SAP order-to-cash MCP server is [connectors/sap-o2c](../../connectors/sap-o2c). It checks each write
itself, so it can also run without a gateway: over stdio, or over HTTP (`o2c-mcp --http`).
