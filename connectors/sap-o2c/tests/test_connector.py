import anyio
import pytest
from mcp import Client

from o2c_connector.firewall import HttpDecider, Identity, action_request
from o2c_connector.mock_s4 import MockS4
from o2c_connector.server import build_server

CLERK = Identity(agent_id="o2c-assistant", on_behalf_of="u-1007", roles=["ar_clerk"])
SALES = Identity(agent_id="o2c-assistant", on_behalf_of="u-2001", roles=["sales_rep"])


class RecordingDecider:
    def __init__(self, outcome="allow", **extra):
        self.outcome, self.extra, self.seen = outcome, extra, []

    def decide(self, request):
        self.seen.append(request)
        return {"outcome": self.outcome, "request_id": request["request_id"], "policy_version": "test",
                "reasons": ["r"], **self.extra}


def call(server, tool, **args):
    async def run():
        async with Client(server) as c:
            r = await c.call_tool(tool, args)
            return r.structured_content
    return anyio.run(run)


def test_connector_enriches_amount_from_s4_not_from_agent():
    d = RecordingDecider()
    server = build_server(MockS4.with_sample_data(), d, CLERK, "sap-test")
    out = call(server, "release_credit_block", sales_order="4500012345", reason="paid")
    req = d.seen[0]
    assert req["amount"] == {"value": 184000.0, "currency": "EUR"}
    assert req["attributes"]["company_code"] == "1000"
    assert req["actor"]["on_behalf_of"] == {"id": "u-1007", "roles": ["ar_clerk"]}
    assert out["status"] == "allow" and out["change_id"] == "CHG-000001"


def test_only_allow_reaches_s4():
    s4 = MockS4.with_sample_data()
    for outcome in ("deny", "require_approval"):
        out = call(build_server(s4, RecordingDecider(outcome), CLERK), "release_credit_block",
                   sales_order="4500012345", reason="paid")
        assert out["status"] == outcome and "change_id" not in out
    assert s4.orders["4500012345"]["credit_block"] is True
    assert s4.change_log == []


def test_unknown_order_never_calls_engine():
    d = RecordingDecider()
    out = call(build_server(MockS4.with_sample_data(), d, CLERK), "release_credit_block", sales_order="1", reason="x")
    assert out["status"] == "error" and d.seen == []


def test_engine_down_fails_closed():
    d = HttpDecider("http://127.0.0.1:9", timeout=0.2)
    assert d.decide(action_request(CLERK, action="a", verb="update", system="s", resource_type="t",
                                   resource_id="1"))["outcome"] == "deny"


# Against the real Rust engine and the starter Cedar policies.

def test_e2e_small_release_allowed(pdp_url):
    s4 = MockS4.with_sample_data()
    out = call(build_server(s4, HttpDecider(pdp_url), CLERK), "release_credit_block",
               sales_order="4500012346", reason="Customer prepaid 50%")
    assert out["status"] == "allow" and out["reasons"] == ["credit-release-allowed"]
    assert s4.orders["4500012346"]["credit_block"] is False
    assert s4.change_log[0]["change_id"] == out["change_id"]


def test_e2e_big_release_needs_credit_manager(pdp_url):
    out = call(build_server(MockS4.with_sample_data(), HttpDecider(pdp_url), CLERK), "release_credit_block",
               sales_order="4500012345", reason="Overdue invoice paid today")
    assert out["status"] == "require_approval"
    assert out["approval"]["approver_group"] == "credit-management"


def test_e2e_sales_rep_blocked_by_sod(pdp_url):
    out = call(build_server(MockS4.with_sample_data(), HttpDecider(pdp_url), SALES), "release_credit_block",
               sales_order="4500012346", reason="Good customer")
    assert out["status"] == "deny" and out["reasons"] == ["sod-sales-cannot-release-credit"]


def test_e2e_empty_reason_denied(pdp_url):
    out = call(build_server(MockS4.with_sample_data(), HttpDecider(pdp_url), CLERK), "remove_delivery_block",
               sales_order="4500012347", reason="  ")
    assert out["status"] == "deny" and out["reasons"] == ["writes-need-reason"]


def test_e2e_reads_need_no_decision(pdp_url):
    out = call(build_server(MockS4.with_sample_data(), HttpDecider(pdp_url), CLERK), "list_blocked_orders")
    assert len(out["orders"]) == 4


def test_shadow_mode_runs_the_write_and_says_so():
    class Reporting(RecordingDecider):
        def report_outcome(self, outcome):
            self.reported = outcome

    s4 = MockS4.with_sample_data()
    d = Reporting("allow", shadow={"would_be": "require_approval", "reasons": ["credit-release-over-50k"]})
    out = call(build_server(s4, d, CLERK), "release_credit_block", sales_order="4500012345", reason="paid")
    assert out["status"] == "allow" and out["change_id"]
    assert out["shadow"]["would_be"] == "require_approval"
    assert d.reported["detail"].startswith("shadow mode")
    assert s4.orders["4500012345"]["credit_block"] is False


def test_failed_write_is_reported_so_totals_drop_it():
    from action_firewall.client import ApprovalsClient
    from action_firewall.guard import Guard

    class Reporting(RecordingDecider):
        def report_outcome(self, outcome):
            self.reported = outcome

    def boom():
        raise ValueError("sales order is locked by another user")

    d = Reporting("allow")
    g = Guard(d, ApprovalsClient(None), CLERK, "sap-test")
    out = g.write(tool="t", action="sales_order.release_credit_block", verb="update", resource_type="sales_order",
                  resource_id="1", reason="paid", apply=boom, amount=10.0, currency="EUR")
    assert out["status"] == "error"
    assert d.reported["status"] == "failed" and d.reported["request_id"] == out["request_id"]
