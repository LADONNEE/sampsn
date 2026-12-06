import json
import subprocess
import urllib.error
import urllib.request

from o2c_connector.firewall import ApprovalsClient, HttpDecider
from o2c_connector.mock_s4 import MockS4
from o2c_connector.server import build_server

from test_connector import CLERK, call


def approve(base, approval_id, token):
    req = urllib.request.Request(f"{base}/v0/approvals/{approval_id}/approve", data=b"{}", method="POST",
                                 headers={"content-type": "application/json", "authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_full_approval_loop_with_signed_audit(stack):
    s4 = MockS4.with_sample_data()
    server = build_server(s4, HttpDecider(stack["pdp"]), CLERK, "sap-test", ApprovalsClient(stack["approvals"]))
    args = {"sales_order": "4500012345", "reason": "Overdue invoice 9000123 paid today"}

    first = call(server, "release_credit_block", **args)
    assert first["status"] == "require_approval"
    approval_id = first["approval_id"]

    assert call(server, "release_credit_block", **args, approval_id=approval_id)["status"] == "pending_approval"

    status, body = approve(stack["approvals"], approval_id, "tok-self")
    assert status == 403 and "four-eyes" in body["error"]
    status, _ = approve(stack["approvals"], approval_id, "tok-credit")
    assert status == 200

    done = call(server, "release_credit_block", **args, approval_id=approval_id)
    assert done["status"] == "allow", done
    assert done["approved_by"]["approver"] == "u-3001"
    assert s4.orders["4500012345"]["credit_block"] is False

    # Single use: the engine redeemed the approval, so the same approval cannot run the action again.
    s4.orders["4500012345"]["credit_block"] = True
    again = call(server, "release_credit_block", **args, approval_id=approval_id)
    assert again["status"] == "deny" and again["reasons"] == ["approval-already-used"], again
    assert s4.orders["4500012345"]["credit_block"] is True

    # The approval only covers this exact order and amount.
    other = call(server, "release_credit_block", sales_order="4500012348", reason="paid", approval_id=approval_id)
    assert other["status"] == "deny" and other["reasons"] == ["invalid-approval-token"]

    out = subprocess.run([stack["binary"], "audit-verify", str(stack["audit_log"]), stack["audit_pub"]],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    records = [json.loads(line) for line in stack["audit_log"].read_text().splitlines()]
    outcomes = [r["body"] for r in records if r["kind"] == "outcome"]
    assert {"request_id": done["request_id"], "status": "applied", "change_id": done["change_id"],
            "system": "sap-test"} in outcomes
