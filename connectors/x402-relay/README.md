# x402 payment relay

Holds the wallet for an agent that pays per call with [x402](https://github.com/coinbase/x402), and
pays a quote only after the SAMPSN decision engine allows it. The agent talks to the relay exactly as
it would to the paid server (MCP over Streamable HTTP, or plain HTTP); free calls pass unchanged.

| Module | Does |
|---|---|
| `quote.py` | reads x402 v1, v2 and MCP quotes; picks the cheapest option it can pay |
| `wallet.py` | signs an EIP-3009 transfer authorisation for exactly the allowed amount and payee |
| `relay.py` | the proxy: quote, ask the engine, sign, pay, report the transaction to the audit log |
| `fake_server.py` | a paid MCP server for tests and demos that checks payments and settles nothing |

```
pip install -e sdk/connector-py -e "connectors/x402-relay[dev]"
cargo build -p action-firewall-pdp
pytest connectors -k x402     # real engine and approvals service, fake paid server
```

Rules: `policies/starter/payments.cedar`. Setup and limits: [docs/x402-relay.md](../../docs/x402-relay.md).
