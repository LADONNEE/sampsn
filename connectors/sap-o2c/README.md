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

Backed by an in-memory mock of S/4HANA (`o2c_connector/mock_s4.py`, sample data in
`o2c_connector/data/`). A real system needs two OData services: `API_SALES_ORDER_SRV` to read orders
and remove delivery blocks, and `API_SLS_DOC_WITH_CREDIT_BLOCK` to release credit blocks. Swapping
them in only touches that one module; it is not built yet.

```
pip install -e "connectors/sap-o2c[dev]"
cargo build -p action-firewall-pdp
pytest connectors/sap-o2c/tests        # starts the real engine for the end-to-end tests
```

Run as an MCP server over stdio: `o2c-mcp`, or over HTTP for remote agents: `o2c-mcp --http`
(token required, see [the SDK](../../sdk/connector-py/README.md#serving-over-http)) (env: `PDP_URL`, `O2C_SYSTEM`, `O2C_AGENT_ID`,
`O2C_ON_BEHALF_OF`, `O2C_USER_ROLES`).
