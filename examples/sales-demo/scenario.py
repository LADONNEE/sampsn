"""Scripted Salesforce walkthrough on the same engine, approvals service and audit trail as the SAP demo.

    examples/o2c-demo/run.sh --sales      (or with PDP_URL / APPROVALS_URL pointing at running services)
"""

import json
import os
import urllib.request

import anyio
from action_firewall import ApprovalsClient, HttpDecider, Identity
from mcp import Client

from sf_connector.mock_org import MockOrg
from sf_connector.server import build_server

REP = Identity(agent_id="sales-assistant", model="claude-opus-5-5", on_behalf_of="u-2001", roles=["sales_rep"])
OTHER = Identity(agent_id="sales-assistant", model="claude-opus-5-5", on_behalf_of="u-2002", roles=["sales_rep"])
BIG, SMALL = "0068d00000Aq1XQ", "0068d00000Aq1XR"

STEPS = [
    ("Rep: 10% discount on a EUR 38,500 deal", REP, "apply_discount",
     {"opportunity_id": SMALL, "discount_percent": 10, "reason": "Matching competitor quote"}),
    ("Rep: 45% discount on a EUR 420,000 deal", REP, "apply_discount",
     {"opportunity_id": BIG, "discount_percent": 45, "reason": "End of quarter"}),
    ("Rep: 25% discount on the EUR 420,000 deal", REP, "apply_discount",
     {"opportunity_id": BIG, "discount_percent": 25, "reason": "Three-year commitment signed"}),
    ("Another rep: close someone else's deal", OTHER, "close_won",
     {"opportunity_id": SMALL, "reason": "PO received"}),
    ("Owner: close the deal, no reason", REP, "close_won", {"opportunity_id": SMALL, "reason": ""}),
    ("Owner: close the deal", REP, "close_won", {"opportunity_id": SMALL, "reason": "PO 77812 received"}),
]


def show(title, tool, args, out):
    print(f"\n> {title}\n  {tool}({args})\n  -> {out['status'].upper()}: {out.get('message', '')}")
    if out.get("reasons"):
        print(f"     reasons={out['reasons']}")


async def main() -> None:
    org, decider, approvals = MockOrg.with_sample_data(), HttpDecider(), ApprovalsClient()
    pending = None
    for title, who, tool, args in STEPS:
        async with Client(build_server(org, decider, who, approvals=approvals)) as c:
            out = (await c.call_tool(tool, args)).structured_content
        show(title, tool, args, out)
        if out.get("approval_id"):
            pending = (out["approval_id"], args)

    token = os.environ.get("DEMO_SALES_MANAGER_TOKEN")
    if pending and token:
        approval_id, args = pending
        req = urllib.request.Request(f"{os.environ['APPROVALS_URL'].rstrip('/')}/v0/approvals/{approval_id}/approve",
                                     data=b"{}", method="POST", headers={"content-type": "application/json",
                                                                         "authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req) as r:
            print(f"\n> Sales manager approves {approval_id}\n  -> approved by {json.loads(r.read())['decided_by']}")
        async with Client(build_server(org, decider, REP, approvals=approvals)) as c:
            out = (await c.call_tool("apply_discount", {**args, "approval_id": approval_id})).structured_content
        show("Agent retries the 25% discount with the approval", "apply_discount", {**args, "approval_id": approval_id}, out)
        async with Client(build_server(org, decider, REP, approvals=approvals)) as c:
            out = (await c.call_tool("apply_discount", {**args, "discount_percent": 35,
                                                         "approval_id": approval_id})).structured_content
        show("Agent tries to stretch the same approval to 35%", "apply_discount", {**args, "discount_percent": 35}, out)

    print("\nSalesforce field history (only allowed changes reached the org):")
    for h in org.history:
        print(f"  {h['Id']}  {h['OpportunityId']}  {h['Field']}: {h['OldValue']} -> {h['NewValue']}  by {h['CreatedById']}")


if __name__ == "__main__":
    anyio.run(main)
