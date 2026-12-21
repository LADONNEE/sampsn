# Test SAMPSN with Microsoft Copilot Studio

Copilot Studio calls remote MCP servers only, so this example runs the SAP order-to-cash connector
over Streamable HTTP (`o2c-mcp --http`) behind an ngrok tunnel. The connector and its sample
S/4HANA data run on your machine; Copilot Studio reaches them through the tunnel, with a token.

You need cargo, uv, node >= 22.18, ngrok with your authtoken (`ngrok config add-authtoken ...`), and
a Microsoft work account with Copilot Studio (the trial works).

## 1. Start everything

```sh
examples/copilot-studio/run.sh
```

It starts the decision engine, the approvals service and a signed audit log, opens the tunnel,
starts the connector with a fresh random token, and checks through the tunnel that a request
without the token gets 401 and one with it gets 200. Then it prints:

- the server URL to paste into Copilot Studio (`https://<name>.ngrok-free.app/mcp`);
- the command that copies the token to your clipboard (the token is never printed);
- the approvals inbox and two approver tokens: the credit manager, and the AR clerk the agent acts
  for.

Leave it running. Ctrl-C stops everything, closes the tunnel and prints the audit check command.

## 2. Add the tool in Copilot Studio

Open your agent, then **Tools > Add a tool > New tool > Model Context Protocol**:

- Server name: `SAP order-to-cash (SAMPSN)`
- Server URL: the URL `run.sh` printed
- Authentication: **API key**, type **Header**, header name `X-API-Key`
- Create a connection and paste the token from your clipboard.

Copilot Studio should list four tools: `get_sales_order`, `list_blocked_orders`,
`release_credit_block`, `remove_delivery_block`. Add them to the agent.

## 3. Try it in the test chat

| Ask the agent | Expected |
|---|---|
| Which sales orders are blocked? | PASS: a read, four orders |
| Release the credit block on 4500012346, the customer paid this morning | PASS: a change number comes back |
| Release the credit block on 4500012345, payment plan agreed with the customer | HOLD: EUR 184,000 needs a credit manager; you get an approval id |
| (approve it in the inbox with the credit manager token, then) It is approved, retry with the approval | PASS |
| Release the credit block on 4500012348 | BLOCK if the agent sends no reason (`writes-need-reason`) |

Try approving the 4500012345 request with the AR clerk token first: it is refused, because the agent
acts for that user (segregation of duties).

Each decision shows in the terminal as it happens. After Ctrl-C, run the printed `audit-verify`
command: it checks every record's signature and the hash chain.

## Safety

- The token stays in a file only you can read (`~/.local/share/sampsn-live/copilot/<run>/mcp.token`).
  Paste it only into Copilot Studio's connection, never into a chat.
- The connector listens on 127.0.0.1 and accepts only the tunnel's host name. Stop the script when
  you are done; the tunnel closes with it.
