# Outbound messages example

Mappings that put a mail or chat MCP server behind SAMPSN, for the starter rules in
`policies/starter/outbound.cedar`. Full description: [docs/outbound-messages.md](../../docs/outbound-messages.md).

- `gmail.json`: `send_email` and `draft_email` (Gmail MCP server by GongRzhe).
- `slack.json`: `slack_post_message`, `slack_reply_to_thread` (reference Slack MCP server) and
  `conversations_add_message` (korotovsky/slack-mcp-server).

Try it without a mail server:

```
PDP_POLICY_DIR=policies/starter PDP_MAPPING=examples/outbound/gmail.json cargo run --release -p action-firewall-pdp
curl -s localhost:8181/v0/mcp/check -H 'x-agent-id: mailer' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email",
       "arguments":{"to":["ann@example.com","x@gmail.com"],"subject":"Price list"}}}'
```

The answer is `require_approval` by `comms` with reason `email-external-needs-comms`: `gmail.com`
is not one of your domains. Change `example.com` in `outbound.cedar` to your own.
