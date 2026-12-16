# Access and IAM example

Mappings that put an identity MCP server behind SAMPSN, for the starter rules in
`policies/starter/access.cedar`. Full description: [docs/access-iam.md](../../docs/access-iam.md).

- `aws-iam.json`: every tool of the AWS IAM MCP server (awslabs/mcp, `iam-mcp-server`).
- `okta.json`: the user, group and application tools of Okta's MCP server (okta/okta-mcp-server).
- `entra-lokka.json`: Lokka (merill/lokka), one generic tool for Microsoft Graph and Azure.

Try it without an identity server:

```
PDP_POLICY_DIR=policies/starter PDP_MAPPING=examples/access/aws-iam.json cargo run --release -p action-firewall-pdp
curl -s localhost:8181/v0/mcp/check -H 'x-agent-id: it-helper' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_user_to_group",
       "arguments":{"user_name":"bob","group_name":"billing"}}}'
```

The answer is `require_approval` by `security` with reason `access-grant-needs-security`:
`billing` is not on the self-service list. With `"group_name":"dev-readonly"` it is allowed.
Change the lists marked `EDIT` in `access.cedar` to your own groups, admin groups and domain.
