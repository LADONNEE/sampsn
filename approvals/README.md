# Approvals service

Small Node/TypeScript service (no runtime dependencies) that turns a `require_approval` decision
into a human decision and, on approval, an Ed25519-signed token the engine verifies.

- Opens one pending approval per exact action (same fingerprint = same request, no duplicates).
- Approver must belong to the group the policy names, and may not be the requester (four eyes).
- Rejections need a comment. Every approve/reject is notified through an incoming webhook
  (`{ "text": ... }`, works with Slack and with a Teams "post to channel" workflow).
- `GET /` is a minimal inbox page for approvers.

```
npm ci && npm test
APPROVAL_SIGNING_SEED=$(pdp keygen | sed -n 1p | awk '{print $NF}') \
APPROVERS='{"<token>":{"id":"u-3001","groups":["credit-management"]}}' npm start
```

Put the public key from `GET /healthz` into the engine's `PDP_APPROVAL_PUBKEYS`.

Storage: JSON file (`APPROVALS_STORE`, one replica) or Postgres (`APPROVALS_DATABASE_URL`, any
number of replicas; see ../docs/enterprise.md). Company sign-in for approvers: ../docs/approvals.md.

Not yet: Teams adaptive cards with approve buttons.
