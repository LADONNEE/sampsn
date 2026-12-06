"""The generic guarded-write flow every connector shares.

    1. resolve an approval_id (if the agent passes one) into a signed token
    2. build the ActionRequest from facts the connector read from the system
    3. ask the engine; only `allow` runs `apply`
    4. on `require_approval`, open an approval request
    5. report the system's change id to the audit log

In shadow mode the engine answers `allow` with a `shadow` field (what enforcement would have
said); the write runs, and the result and the audit outcome say it ran under shadow mode.
"""

from __future__ import annotations

from typing import Any, Callable

from .client import ApprovalsClient, Decider, Identity, action_request


class Guard:
    def __init__(self, decider: Decider, approvals: ApprovalsClient, identity: Identity, system: str):
        self.decider, self.approvals, self.identity, self.system = decider, approvals, identity, system

    @property
    def actor(self) -> str:
        """Who the system should record as the changer."""
        return self.identity.on_behalf_of or self.identity.agent_id

    def write(
        self,
        *,
        tool: str,
        action: str,
        verb: str,
        resource_type: str,
        resource_id: str,
        reason: str,
        apply: Callable[[], str],
        amount: float | None = None,
        currency: str | None = None,
        attributes: dict[str, Any] | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        token = None
        if approval_id:
            if not self.approvals.enabled:
                return {"status": "error", "message": "approvals service not configured"}
            record = self.approvals.get(approval_id)
            if record is None:
                return {"status": "error", "message": f"approval {approval_id} not found"}
            if record["status"] == "pending":
                return {"status": "pending_approval", "approval_id": approval_id,
                        "message": f"Still waiting for {record['group']} to decide."}
            if record["status"] == "rejected":
                return {"status": "rejected", "approval_id": approval_id,
                        "message": f"Rejected by {record['decided_by']}: {record.get('comment') or ''}".strip()}
            token = record.get("token")

        req = action_request(
            self.identity, action=action, verb=verb, system=self.system, resource_type=resource_type,
            resource_id=resource_id, amount=amount, currency=currency, attributes=attributes,
            justification=reason.strip() or None, tool=tool, approval_token=token,
        )
        decision = self.decider.decide(req)
        outcome = decision["outcome"]
        result: dict[str, Any] = {"status": outcome, "request_id": req["request_id"],
                                  "policy_version": decision.get("policy_version"),
                                  "reasons": decision.get("reasons", [])}
        if decision.get("approved_by"):
            result["approved_by"] = decision["approved_by"]
        shadow = decision.get("shadow")
        if shadow:
            result["shadow"] = shadow

        if outcome == "allow":
            report = getattr(self.decider, "report_outcome", None)
            try:
                result["change_id"] = apply()
            except ValueError as e:
                # The system refused the change: it no longer counts towards running totals.
                if report:
                    report({"request_id": req["request_id"], "status": "failed", "system": self.system,
                            "detail": str(e)[:500]})
                return {"status": "error", "message": str(e), "request_id": req["request_id"]}
            result["message"] = f"Done. Change {result['change_id']} recorded in {self.system}."
            outcome_record = {"request_id": req["request_id"], "status": "applied", "change_id": result["change_id"],
                              "system": self.system}
            if shadow and shadow.get("would_be") != "allow":
                outcome_record["detail"] = f"shadow mode: enforcement would have answered {shadow['would_be']}"
            if report:
                report(outcome_record)
        elif outcome == "require_approval":
            approval = decision.get("approval") or {}
            result["approval"] = {k: v for k, v in approval.items() if k != "fingerprint"}
            group = approval.get("approver_group", "an approver")
            result["message"] = f"Not executed. Needs approval by {group}. {approval.get('message', '')}".strip()
            if self.approvals.enabled:
                opened = self.approvals.open(req, decision)
                result["approval_id"] = opened["id"]
                result["message"] += (f" Approval request {opened['id']} is open; once approved, call again with "
                                      f"the same arguments and approval_id={opened['id']}.")
        else:
            result["message"] = "Not executed. Blocked by policy: " + ", ".join(result["reasons"])
        return result
