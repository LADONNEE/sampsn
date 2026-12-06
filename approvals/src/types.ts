// Subset of spec/action-request.schema.json and spec/decision.schema.json the service relies on.

export interface ActionRequest {
  spec_version: string;
  request_id: string;
  actor: { agent: { id: string; model?: string }; on_behalf_of?: { id: string; roles?: string[] } };
  action: { verb: string; name: string; tool?: string };
  resource: { system: string; type: string; id?: string };
  amount?: { value: number; currency: string };
  attributes?: Record<string, unknown>;
  justification?: string;
}

export interface Decision {
  request_id: string;
  outcome: "allow" | "deny" | "require_approval";
  policy_version: string;
  reasons?: string[];
  approval?: { approver_group: string; fingerprint?: string; sla_minutes?: number; message?: string };
}

export type Status = "pending" | "approved" | "rejected" | "expired" | "used";

export interface ApprovalRecord {
  id: string;
  status: Status;
  fingerprint: string;
  group: string;
  requester: string | null;
  agent: string;
  action: string;
  system: string;
  resource: string;
  amount: { value: number; currency: string } | null;
  justification: string | null;
  reasons: string[];
  message: string | null;
  request_id: string;
  policy_version: string;
  created_at: string;
  due_at: string | null;
  decided_at: string | null;
  decided_by: string | null;
  comment: string | null;
  token: string | null;
  token_expires_at: string | null;
  /** SPIFFE ID of the connector that opened it (mutual-TLS mode); only it can read the token. */
  opened_by?: string | null;
  /** Single use: set when the engine allowed the action with this approval. */
  used_at?: string | null;
  used_by_request?: string | null;
}
