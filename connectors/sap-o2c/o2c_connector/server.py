"""SAP order-to-cash MCP server, guarded by SAMPSN.

The agent only names the order and gives a reason. The connector looks up the facts a policy
needs (amount, currency, company code, customer risk class) from the system itself, so the
agent cannot understate an amount to slip under a limit. Every write is checked by the
decision engine first; only `allow` reaches S/4, and the change id comes back for the audit trail.

Run over stdio: `o2c-mcp`, or over Streamable HTTP: `o2c-mcp --http` (see action_firewall.serve). Environment: PDP_URL, APPROVALS_URL, O2C_SYSTEM, O2C_AGENT_ID,
O2C_ON_BEHALF_OF, O2C_USER_ROLES; O2C_S4_URL and its credentials for a real S/4HANA (read-only unless O2C_S4_WRITES=1, see s4_odata).
"""

from __future__ import annotations

import os
from typing import Any

from mcp.server.mcpserver import MCPServer

from action_firewall import ApprovalsClient, Decider, Guard, HttpDecider, Identity
from action_firewall.serve import serve
from .mock_s4 import MockS4, OrderNotFound
from .s4_odata import S4Error, S4OData

INSTRUCTIONS = (
    "Order-to-cash tools for SAP S/4HANA. Reads are free. Releasing a credit block or removing a "
    "delivery block is checked by company policy: always pass a concrete business reason. If a "
    "change needs approval, an approval request is opened and you get an approval_id: tell the user "
    "who must approve it. Once they say it is approved, call the same tool again with the same "
    "arguments plus approval_id. Never try to work around a policy."
)


def build_server(s4: MockS4 | S4OData | None = None, decider: Decider | None = None, identity: Identity | None = None,
                 system: str | None = None, approvals: ApprovalsClient | None = None) -> MCPServer:
    s4 = s4 or (S4OData.from_env() if os.environ.get("O2C_S4_URL") else MockS4.with_sample_data())
    decider = decider or HttpDecider()
    approvals = approvals or ApprovalsClient()
    identity = identity or Identity.from_env()
    system = system or os.environ.get("O2C_SYSTEM", "sap-s4-sandbox")
    server = MCPServer("sap-o2c", instructions=INSTRUCTIONS)

    guard = Guard(decider, approvals, identity, system)

    def guarded_write(tool: str, action: str, verb: str, sales_order: str, reason: str, apply,
                      approval_id: str | None = None) -> dict[str, Any]:
        try:
            order = s4.get(sales_order)
        except OrderNotFound:
            return {"status": "error", "message": f"sales order {sales_order} not found"}
        except S4Error as e:
            return {"status": "error", "message": f"not executed: {e}"}
        attributes = {k: order[k] for k in ("company_code", "customer", "customer_risk_class", "sales_organization")
                      if order.get(k) not in (None, "")}
        return guard.write(
            tool=tool, action=action, verb=verb, resource_type="sales_order", resource_id=sales_order,
            reason=reason, approval_id=approval_id, amount=order["net_value"], currency=order["currency"],
            attributes=attributes,
            apply=lambda: apply(sales_order, guard.actor, reason),
        )

    @server.tool(description="Read one sales order: customer, value, currency, company code, blocks.")
    def get_sales_order(sales_order: str) -> dict[str, Any]:
        try:
            return s4.get(sales_order)
        except OrderNotFound:
            return {"status": "error", "message": f"sales order {sales_order} not found"}
        except S4Error as e:
            return {"status": "error", "message": str(e)}

    @server.tool(description="List sales orders that have a credit block or a delivery block.")
    def list_blocked_orders() -> dict[str, Any]:
        try:
            return {"orders": s4.blocked()}
        except S4Error as e:
            return {"status": "error", "message": str(e)}

    @server.tool(description="Release the credit block on a sales order. Requires a business reason. "
                             "Subject to amount limits and segregation of duties. Pass approval_id only "
                             "when retrying after an approval.")
    def release_credit_block(sales_order: str, reason: str, approval_id: str | None = None) -> dict[str, Any]:
        return guarded_write("release_credit_block", "sales_order.release_credit_block", "release",
                             sales_order, reason, s4.release_credit_block, approval_id)

    @server.tool(description="Remove the delivery block on a sales order. Requires a business reason.")
    def remove_delivery_block(sales_order: str, reason: str, approval_id: str | None = None) -> dict[str, Any]:
        return guarded_write("remove_delivery_block", "sales_order.remove_delivery_block", "update",
                             sales_order, reason, s4.remove_delivery_block, approval_id)

    server.s4 = s4  # exposed for demos and tests
    return server


def main() -> None:
    serve(build_server())


if __name__ == "__main__":
    main()
