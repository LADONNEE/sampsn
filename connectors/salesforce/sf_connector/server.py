"""Salesforce opportunity MCP server, guarded by SAMPSN.

Same engine, approvals service and audit trail as the SAP connector; only the mapping differs.
The agent passes the opportunity id, the discount and a reason. Deal size, owner and current
discount are read from Salesforce, so the agent cannot misstate them.

Run over stdio: `sf-mcp`, or over Streamable HTTP: `sf-mcp --http` (see action_firewall.serve). Environment: PDP_URL, APPROVALS_URL, SF_SYSTEM, SF_AGENT_ID,
SF_ON_BEHALF_OF, SF_USER_ROLES.
"""

from __future__ import annotations

import os
from typing import Any

from action_firewall import ApprovalsClient, Decider, Guard, HttpDecider, Identity
from action_firewall.serve import serve
from mcp.server.mcpserver import MCPServer

from .mock_org import MockOrg, NotFound

INSTRUCTIONS = (
    "Salesforce opportunity tools. Reads are free. Discounts and closing deals are checked by company "
    "policy: always pass a concrete business reason. If a change needs approval you get an approval_id: "
    "tell the user who must approve, and once approved call the same tool again with approval_id. "
    "Never try to work around a policy."
)


def identity_from_env() -> Identity:
    return Identity(
        agent_id=os.environ.get("SF_AGENT_ID", "sales-assistant"),
        model=os.environ.get("SF_AGENT_MODEL") or None,
        on_behalf_of=os.environ.get("SF_ON_BEHALF_OF") or None,
        roles=[r.strip() for r in os.environ.get("SF_USER_ROLES", "").split(",") if r.strip()],
    )


def build_server(org: MockOrg | None = None, decider: Decider | None = None, identity: Identity | None = None,
                 system: str | None = None, approvals: ApprovalsClient | None = None) -> MCPServer:
    org = org or MockOrg.with_sample_data()
    guard = Guard(decider or HttpDecider(), approvals or ApprovalsClient(), identity or identity_from_env(),
                  system or os.environ.get("SF_SYSTEM", "salesforce-sandbox"))
    server = MCPServer("salesforce", instructions=INSTRUCTIONS)

    def facts(o: dict[str, Any]) -> dict[str, Any]:
        return {"owner": o["OwnerId"], "account": o["AccountName"], "stage": o["StageName"],
                "current_discount_bp": round(o["Discount__c"] * 100)}

    @server.tool(description="Read one opportunity: account, amount, stage, owner, current discount.")
    def get_opportunity(opportunity_id: str) -> dict[str, Any]:
        try:
            return org.get(opportunity_id)
        except NotFound:
            return {"status": "error", "message": f"opportunity {opportunity_id} not found"}

    @server.tool(description="List open opportunities.")
    def list_open_opportunities() -> dict[str, Any]:
        return {"opportunities": org.open()}

    @server.tool(description="Set the discount (percent, e.g. 25 for 25%) on an open opportunity. Requires a "
                             "business reason. Larger discounts need sales management approval. Pass approval_id "
                             "only when retrying after an approval.")
    def apply_discount(opportunity_id: str, discount_percent: float, reason: str,
                       approval_id: str | None = None) -> dict[str, Any]:
        try:
            o = org.get(opportunity_id)
        except NotFound:
            return {"status": "error", "message": f"opportunity {opportunity_id} not found"}
        if not 0 <= discount_percent <= 100:
            return {"status": "error", "message": "discount_percent must be between 0 and 100"}
        return guard.write(
            tool="apply_discount", action="opportunity.apply_discount", verb="update",
            resource_type="opportunity", resource_id=opportunity_id, reason=reason, approval_id=approval_id,
            amount=o["Amount"], currency=o["CurrencyIsoCode"],
            attributes={**facts(o), "discount_bp": round(discount_percent * 100)},
            apply=lambda: org.set_discount(opportunity_id, discount_percent, guard.actor),
        )

    @server.tool(description="Mark an open opportunity as Closed Won. Requires a business reason.")
    def close_won(opportunity_id: str, reason: str, approval_id: str | None = None) -> dict[str, Any]:
        try:
            o = org.get(opportunity_id)
        except NotFound:
            return {"status": "error", "message": f"opportunity {opportunity_id} not found"}
        return guard.write(
            tool="close_won", action="opportunity.close_won", verb="update",
            resource_type="opportunity", resource_id=opportunity_id, reason=reason, approval_id=approval_id,
            amount=o["Amount"], currency=o["CurrencyIsoCode"], attributes=facts(o),
            apply=lambda: org.close_won(opportunity_id, guard.actor),
        )

    server.org = org  # exposed for demos and tests
    return server


def main() -> None:
    serve(build_server())


if __name__ == "__main__":
    main()
