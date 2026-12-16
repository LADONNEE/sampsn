# Agent payments with x402

An agent that calls paid APIs or paid MCP servers can pay per call with
[x402](https://github.com/coinbase/x402): the server answers an unpaid call with HTTP 402 and a
quote (amount, token, chain, payee), the client signs a USDC transfer authorisation for that
quote and sends the call again. SAMPSN's x402 relay holds the wallet so the agent doesn't, and pays
a quote only after the decision engine allows it.

```
agent ──MCP/HTTP──▶ x402 relay ──▶ paid server
                       │  402 quote: 0.12 USDC to 0x9c93… on Base
                       ▼
                 decision engine ── allow / approval / deny, signed audit record
```

## What the relay does

1. Passes every call on unchanged. Free calls (initialize, tools/list, free tools) are never
   checked.
2. When the server asks for payment, reads the quote. It understands x402 v1 (quote in the 402
   body), v2 (quote in the `PAYMENT-REQUIRED` header) and the v2 MCP transport (quote in a tool
   result). It picks the cheapest option it can pay: scheme `exact`, a token it knows (USDC on Base
   and Base Sepolia; others with `X402_ASSETS`).
3. Asks the engine: action `payment.send`, verb `pay`, the quoted amount and token, with the payee,
   chain, resource, tool name, the first 200 characters of the arguments and a hash of the exact
   call as attributes.
4. Only on `allow` it signs an EIP-3009 transfer authorisation for exactly the quoted amount to
   exactly the quoted payee, valid for the server's timeout, and sends the call again with it. The
   signature fixes the price: the price checked is the price paid.
5. Reports the transaction hash to the audit log. If nothing was signed (no wallet), it reports a
   failure, and the payment does not count towards the agent's totals. If the server refused a
   signed payment, the agent is told so, but the payment still counts until the authorisation
   expires, because the server could still submit it.

On `require_approval` the relay opens an approval request and answers the agent with a tool error
that says who must approve. When the agent repeats the same call (same tool, same arguments, same
price) after the approval, the relay picks the approval up by itself and pays. An approval covers
that one call once; a different call or a new price needs a new approval.

The agent never sees the key. A quote the policy refuses is never signed, and if the engine can't
be reached, nothing is paid.

## Rules

`policies/starter/payments.cedar`:

| Rule | Effect |
|---|---|
| `payment-unsupported` | deny anything but exact USDC on Base or Base Sepolia |
| `payment-payee-not-allowed` | deny payees not on the list (`EDIT`: the starter list has only the zero address, so nothing is paid until you add your payees, in lower case) |
| `payment-over-0.50` | deny a single payment above 0.50 USDC |
| `payment-daily-budget` | deny when the agent's payments in the last 24 h plus this one exceed 1 USDC |
| `payment-over-0.10-needs-finance` | above 0.10 USDC, `finance` approves first |
| `payment-allowed` | everything else |

The amounts are in `context.amount_micro` (millionths: 0.015 USDC is 15000), and
`context.totals.day_amount_micro` is what this agent already paid in 24 hours. The daily budget is
per agent; [delegation](delegation.md) in `nested` mode also counts what the agents it hired paid.

## Run it

```
pip install -e sdk/connector-py -e connectors/x402-relay
# ~/.x402/wallet.key: the private key (hex) of a wallet you fund for this, never your main one; chmod 600
X402_UPSTREAMS='{"plymove": "https://mcp.plymove.com/mcp"}' \
X402_WALLET_KEY_FILE=~/.x402/wallet.key \
X402_AGENT_ID=chess-coach PDP_URL=http://127.0.0.1:8181 APPROVALS_URL=http://127.0.0.1:8282 \
x402-relay
```

The agent's MCP client then connects to `http://127.0.0.1:8402/plymove` instead of the server.
Each upstream is served under its name. The relay refuses a key file that others can read, and
never prints the key.

| Variable | Meaning |
|---|---|
| `X402_UPSTREAMS` | JSON object: name to server URL (https, or http on localhost) |
| `X402_WALLET_KEY_FILE` | the wallet's private key (hex), mode 600; without it nothing is paid |
| `X402_RELAY_ADDR` | listen address, default `127.0.0.1:8402` |
| `X402_RELAY_CLIENT_TOKEN` | if set, callers must send `Authorization: Bearer <token>` |
| `X402_AGENT_ID`, `X402_AGENT_MODEL`, `X402_ON_BEHALF_OF`, `X402_USER_ROLES` | who is paying, as the engine sees it |
| `X402_ASSETS` | more tokens: JSON list of `{chain_id, address, symbol, decimals, eip712_name, eip712_version}` |
| `PDP_URL`, `APPROVALS_URL` | the engine and the approvals service |

To try it without money, `x402-fake-server` is a paid MCP server that checks payments the way a
facilitator would and settles nothing (`FAKE_X402_MODE=v1|v2|mcp`). Its payee is
`0x2222222222222222222222222222222222222222`.

## Limits

- **One wallet per relay, one agent identity per relay.** Run one relay per agent (or per budget).
- **Only `exact` EVM payments with EIP-3009 tokens** (USDC). Other schemes and chains are skipped,
  so a server that offers only those is not paid.
- **Batch JSON-RPC requests are passed on unchecked.** If the server answers a batch with a quote,
  the relay doesn't pay it.
- **No server-to-client event stream.** The relay answers `GET` with 405. Answers sent as SSE are
  passed on, but only once complete (no progress messages while a call runs).
- **The key is in a file on the relay's machine.** Fund that wallet with only what you are willing
  to lose, and let the daily budget limit the rest.
- **The description in the audit record comes from the server.** It is the server's own label for
  the payment, not a reason the agent gave.
- **Direct routes get around it.** An agent with its own wallet, or network access to the paid
  server without the relay, isn't checked. Give agents no wallet and no other route.
