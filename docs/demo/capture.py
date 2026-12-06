"""Capture a real run of the SAP order-to-cash demo as JSON for the demo video.

Started by `examples/o2c-demo/run.sh --capture OUT_DIR` (engine and approvals service already up).
Runs the same five steps as scenario.py, has the credit manager approve in the real approvals inbox
(browser, screenshots saved), retries, then saves outputs, the SAP change log and the audit records.
Nothing in the video is typed by hand: player.html only replays OUT_DIR/transcript.json.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import anyio
from mcp import Client

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples" / "o2c-demo"))
from scenario import CLERK, STEPS, approve  # noqa: E402

from o2c_connector.firewall import ApprovalsClient, HttpDecider
from o2c_connector.mock_s4 import MockS4
from o2c_connector.server import build_server

HERE = Path(__file__).resolve().parent


async def call(s4, decider, approvals, who, tool, args) -> dict:
    async with Client(build_server(s4, decider, who, approvals=approvals)) as c:
        return (await c.call_tool(tool, args)).structured_content


def who_label(who) -> dict:
    return {"agent": who.agent_id, "model": who.model, "user": who.on_behalf_of, "roles": list(who.roles)}


async def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    s4, decider, approvals = MockS4.with_sample_data(), HttpDecider(), ApprovalsClient()
    steps, pending = [], None
    for title, who, tool, args in STEPS:
        order = dict(s4.get(args["sales_order"]))
        order.pop("customer_name", None)  # sample names stay out of the video
        res = await call(s4, decider, approvals, who, tool, args)
        steps.append({"title": title, "who": who_label(who), "tool": tool, "args": args, "result": res,
                      "order": order})
        pending = pending or res.get("approval_id")

    self_try = approve(pending, os.environ["DEMO_SELF_TOKEN"])
    # The credit manager approves in the real inbox, in a real browser.
    subprocess.run(["node", str(HERE / "approve-in-inbox.cjs"), os.environ["APPROVALS_URL"],
                    os.environ["DEMO_APPROVER_TOKEN"], pending, str(out)], check=True)
    retry_args = {**STEPS[1][3], "approval_id": pending}
    retry = await call(s4, decider, approvals, CLERK, "release_credit_block", retry_args)

    audit = [json.loads(line) for line in Path(os.environ["CAPTURE_AUDIT_LOG"]).read_text().splitlines()]
    verify = subprocess.run([os.environ["CAPTURE_PDP"], "audit-verify", os.environ["CAPTURE_AUDIT_LOG"],
                             os.environ["CAPTURE_AUDIT_PUB"]], capture_output=True, text=True)
    transcript = {
        "steps": steps,
        "approval": {"id": pending, "self_attempt": self_try,
                     "inbox_before": "inbox-before.png", "inbox_after": "inbox-after.png",
                     "approve_button": json.loads((out / "inbox-approve-box.json").read_text())},
        "retry": {"tool": "release_credit_block", "args": retry_args, "result": retry},
        "change_log": s4.change_log,
        "audit": audit,
        "verify": (verify.stdout + verify.stderr).strip(),
    }
    (out / "transcript.json").write_text(json.dumps(transcript, indent=2, default=str))
    print(f"captured {len(steps)} steps, {len(audit)} audit records -> {out / 'transcript.json'}")
    print(transcript["verify"])


if __name__ == "__main__":
    anyio.run(main, Path(sys.argv[1]).resolve())
