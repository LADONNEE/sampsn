import json
import urllib.request

import anyio
from action_firewall import ApprovalsClient, HttpDecider, Identity
from mcp import Client

from sf_connector.mock_org import MockOrg
from sf_connector.server import build_server

REP = Identity(agent_id="sales-assistant", on_behalf_of="u-2001", roles=["sales_rep"])
OTHER_REP = Identity(agent_id="sales-assistant", on_behalf_of="u-2002", roles=["sales_rep"])
BIG = "0068d00000Aq1XQ"    # EUR 420,000, owner u-2001
SMALL = "0068d00000Aq1XR"  # EUR 38,500, owner u-2001


def call(server, tool, **args):
    async def run():
        async with Client(server) as c:
            return (await c.call_tool(tool, args)).structured_content
    return anyio.run(run)


def test_small_discount_allowed(pdp_url):
    org = MockOrg.with_sample_data()
    out = call(build_server(org, HttpDecider(pdp_url), REP), "apply_discount",
               opportunity_id=SMALL, discount_percent=10, reason="Matching competitor quote")
    assert out["status"] == "allow" and out["reasons"] == ["discount-allowed"]
    assert org.opportunities[SMALL]["Discount__c"] == 10


def test_discount_over_40_denied_even_with_reason(pdp_url):
    out = call(build_server(MockOrg.with_sample_data(), HttpDecider(pdp_url), REP), "apply_discount",
               opportunity_id=BIG, discount_percent=45, reason="End of quarter")
    assert out["status"] == "deny" and out["reasons"] == ["discount-over-40-denied"]


def test_universal_reason_rule_applies_to_salesforce_too(pdp_url):
    out = call(build_server(MockOrg.with_sample_data(), HttpDecider(pdp_url), REP), "close_won",
               opportunity_id=SMALL, reason="")
    assert out["status"] == "deny" and out["reasons"] == ["writes-need-reason"]


def test_only_owner_closes(pdp_url):
    org = MockOrg.with_sample_data()
    out = call(build_server(org, HttpDecider(pdp_url), OTHER_REP), "close_won", opportunity_id=SMALL,
               reason="PO received")
    assert out["status"] == "deny" and out["reasons"] == ["close-won-owner-only"]
    out = call(build_server(org, HttpDecider(pdp_url), REP), "close_won", opportunity_id=SMALL, reason="PO received")
    assert out["status"] == "allow" and org.opportunities[SMALL]["StageName"] == "Closed Won"


def test_25_percent_discount_goes_through_sales_management(stack):
    org = MockOrg.with_sample_data()
    server = build_server(org, HttpDecider(stack["pdp"]), REP, "salesforce-test", ApprovalsClient(stack["approvals"]))
    args = {"opportunity_id": BIG, "discount_percent": 25, "reason": "Three-year commitment signed"}
    first = call(server, "apply_discount", **args)
    assert first["status"] == "require_approval"
    assert first["approval"]["approver_group"] == "sales-management"

    req = urllib.request.Request(f"{stack['approvals']}/v0/approvals/{first['approval_id']}/approve", data=b"{}",
                                 method="POST", headers={"content-type": "application/json",
                                                         "authorization": "Bearer tok-sales-mgr"})
    with urllib.request.urlopen(req) as r:
        assert json.loads(r.read())["decided_by"] == "u-4001"

    done = call(server, "apply_discount", **args, approval_id=first["approval_id"])
    assert done["status"] == "allow" and done["approved_by"]["group"] == "sales-management"
    assert org.opportunities[BIG]["Discount__c"] == 25

    # The approval was for 25%; asking for 35% with it is refused.
    more = call(server, "apply_discount", **{**args, "discount_percent": 35}, approval_id=first["approval_id"])
    assert more["status"] == "deny"
