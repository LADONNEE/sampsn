"""Scripted O2C walkthrough: no LLM needed. Shows what the agent would hit, call by call.

    examples/o2c-demo/run.sh       (starts the engine and the approvals service, then runs this)

With APPROVALS_URL and DEMO_APPROVER_TOKEN set, the EUR 184,000 release goes through the full
approval loop: request, self-approval refused, credit manager approves, retry succeeds.
"""

import json
import os
import urllib.error
import urllib.request

import anyio
from mcp import Client

from o2c_connector.firewall import ApprovalsClient, HttpDecider, Identity
from o2c_connector.mock_s4 import MockS4
from o2c_connector.server import build_server

CLERK = Identity(agent_id="o2c-assistant", model="claude-opus-5-5", on_behalf_of="u-1007", roles=["ar_clerk"])
SALES = Identity(agent_id="o2c-assistant", model="claude-opus-5-5", on_behalf_of="u-2001", roles=["sales_rep"])

STEPS = [
    ("AR clerk: release credit block on a EUR 12,850 order", CLERK, "release_credit_block",
     {"sales_order": "4500012346", "reason": "Customer prepaid 50% by wire today"}),
    ("AR clerk: release credit block on a EUR 184,000 order", CLERK, "release_credit_block",
     {"sales_order": "4500012345", "reason": "Overdue invoice 9000123 paid today"}),
    ("AR clerk: same, but with no reason", CLERK, "release_credit_block",
     {"sales_order": "4500012348", "reason": ""}),
    ("Sales rep: release credit on their own deal", SALES, "release_credit_block",
     {"sales_order": "4500012346", "reason": "Important customer"}),
    ("AR clerk: remove delivery block", CLERK, "remove_delivery_block",
     {"sales_order": "4500012347", "reason": "Export papers received"}),
]


def approve(approval_id: str, token: str) -> str:
    base = os.environ["APPROVALS_URL"].rstrip("/")
    req = urllib.request.Request(f"{base}/v0/approvals/{approval_id}/approve", data=b"{}", method="POST",
                                 headers={"content-type": "application/json", "authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req) as r:
            return f"approved by {json.loads(r.read())['decided_by']}"
    except urllib.error.HTTPError as e:
        return f"refused ({e.code}): {json.loads(e.read())['error']}"


def show(title: str, tool: str, args: dict, out: dict) -> None:
    print(f"\n> {title}\n  {tool}({args})")
    print(f"  -> {out['status'].upper()}: {out.get('message', '')}")
    if out.get("reasons"):
        print(f"     reasons={out.get('reasons')} policy={out.get('policy_version')} request={out.get('request_id')}")


async def main() -> None:
    s4 = MockS4.with_sample_data()
    decider = HttpDecider()
    approvals = ApprovalsClient()
    pending: str | None = None
    for title, who, tool, args in STEPS:
        async with Client(build_server(s4, decider, who, approvals=approvals)) as c:
            out = (await c.call_tool(tool, args)).structured_content
        show(title, tool, args, out)
        pending = pending or out.get("approval_id")

    approver_token, self_token = os.environ.get("DEMO_APPROVER_TOKEN"), os.environ.get("DEMO_SELF_TOKEN")
    if pending and approver_token:
        if self_token:
            print(f"\n> AR clerk u-1007 tries to approve their own request {pending}")
            print(f"  -> {approve(pending, self_token)}")
        print(f"\n> Credit manager u-3001 approves {pending} in the approvals inbox")
        print(f"  -> {approve(pending, approver_token)}")
        tool, args = "release_credit_block", {**STEPS[1][3], "approval_id": pending}
        async with Client(build_server(s4, decider, CLERK, approvals=approvals)) as c:
            out = (await c.call_tool(tool, args)).structured_content
        show("Agent retries the EUR 184,000 release with the approval", tool, args, out)
    print("\nSAP change log (only allowed actions reached the system):")
    for c in s4.change_log:
        print(f"  {c['change_id']}  order {c['sales_order']}  {c['field']}: {c['old']} -> {c['new']}  by {c['by']}")


if __name__ == "__main__":
    anyio.run(main)
