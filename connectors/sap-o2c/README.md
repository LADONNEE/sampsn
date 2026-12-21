# SAP order-to-cash connector

An MCP server with four O2C tools, guarded by the SAMPSN decision engine.

| Tool | Checked by policy | What the connector adds before asking the engine |
|---|---|---|
| `get_sales_order` | no (read) | |
| `list_blocked_orders` | no (read) | |
| `release_credit_block(sales_order, reason)` | yes | net value, currency, company code, customer, risk class from S/4 |
| `remove_delivery_block(sales_order, reason)` | yes | same |

The agent only names the order and gives a reason. The amount comes from the system, so an
agent cannot understate it to get under a limit. Only `allow` reaches S/4; the SAP change id is
returned and logged next to the decision. If the engine is unreachable, the connector denies.

By default it runs on an in-memory mock of S/4HANA (`o2c_connector/mock_s4.py`, sample data in
`o2c_connector/data/`).

### A real S/4HANA, read-only

Set `O2C_S4_URL` and the connector reads from SAP instead (`o2c_connector/s4_odata.py`):
credit-blocked documents from `API_SLS_DOC_WITH_CREDIT_BLOCK`, orders and delivery blocks from
`API_SALES_ORDER_SRV`. The engine decides on SAP's own amount, currency, customer and sales
organization. Changes are **not sent**: an allowed release or delivery block removal answers
"allowed by policy, not executed: this connection is read-only" and is recorded as not applied.
That is how a pilot starts, and all SAP's API sandbox accepts (it refuses writes).

| Setting | |
|---|---|
| `O2C_S4_URL` | OData root, `https://` only, e.g. `https://sandbox.api.sap.com/s4hanacloud/sap/opu/odata/sap` |
| `O2C_S4_APIKEY_FILE` | file with an API key, sent as the `APIKey` header (SAP's API sandbox) |
| `O2C_S4_USER`, `O2C_S4_PASSWORD_FILE` | or basic authentication for a communication user |

Secret files must be readable by their owner only (`chmod 600`); the connector refuses others and
never logs or returns a secret. Sending the changes (`ReleaseCreditBlock`, and a `PATCH` of the
delivery block) is the next step, to be tested on a real system.

The starter rules set their amount limits in EUR. A release in another currency, such as the
sandbox's USD orders, is not compared with them: `credit-release-other-currency` sends it to a
credit manager. Add your currencies and their limits in `policies/starter/credit-release.cedar`.

```
pip install -e "connectors/sap-o2c[dev]"
cargo build -p action-firewall-pdp
pytest connectors/sap-o2c/tests        # starts the real engine for the end-to-end tests
```

Run as an MCP server over stdio: `o2c-mcp`, or over HTTP for remote agents: `o2c-mcp --http`
(token required, see [the SDK](../../sdk/connector-py/README.md#serving-over-http)) (env: `PDP_URL`, `O2C_SYSTEM`, `O2C_AGENT_ID`,
`O2C_ON_BEHALF_OF`, `O2C_USER_ROLES`).
