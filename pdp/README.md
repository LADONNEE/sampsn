# pdp: the decision service

Stateless Rust service. Loads every `*.cedar` file from `PDP_POLICY_DIR`, evaluates each
`ActionRequest` and answers `allow`, `deny` or `require_approval`.

| Env var | Default | |
|---|---|---|
| `PDP_POLICY_DIR` | `policies/starter` | Cedar policies |
| `PDP_MAPPING` | none | MCP tool mapping (see `examples/agentgateway/mapping.json`; email and chat: `examples/outbound/`, [docs/outbound-messages.md](../docs/outbound-messages.md); access and IAM: `examples/access/`, [docs/access-iam.md](../docs/access-iam.md); cloud spend: `examples/cloud/`, [docs/cloud-spend.md](../docs/cloud-spend.md)) |
| `PDP_HTTP_ADDR` | `0.0.0.0:8181` | `POST /v0/decide`, `POST /v0/mcp/check`, `GET /healthz` |
| `PDP_GRPC_ADDR` | `0.0.0.0:9000` | Envoy `ext_authz` v3 (agentgateway, Envoy, Istio) |
| `PDP_APPROVAL_PUBKEYS` | none | trusted approval signing keys (base64url, comma-separated) |
| `PDP_AUDIT_LOG` | none | append-only, hash-chained audit file (JSON lines) |
| `PDP_AUDIT_KEY` | none | Ed25519 seed to sign every audit record (`pdp keygen`) |
| `PDP_AUDIT_CHECKPOINT_SIGNER` | none | [Enterprise] hardened option: `aws-kms`, `azure-keyvault` or `gcp-kms` signs the audit chain head ([docs/enterprise.md](../docs/enterprise.md)) |
| `PDP_AUDIT_CHECKPOINT_KEY` | none | [Enterprise] key ARN/alias, Key Vault key URL with version, or GCP key version name |
| `PDP_AUDIT_CHECKPOINT_INTERVAL_SECS` | `10` | [Enterprise] how often a checkpoint is signed (only when there is new activity) |
| `PDP_TLS_CERT` / `PDP_TLS_KEY` / `PDP_TLS_BUNDLE` | none | [Enterprise] mutual TLS on both ports with a SPIFFE SVID; reloaded on rotation |
| `PDP_SPIFFE_TRUST_DOMAIN` | none | [Enterprise] hardened option step 2: agent identity from certificates ([docs/enterprise.md](../docs/enterprise.md)); also `PDP_SPIFFE_AGENT_PREFIX`, `PDP_SPIFFE_TRUSTED_CALLERS`, `PDP_SPIFFE_REQUIRE_AGENT` |
| `PDP_HEALTH_ADDR` | `0.0.0.0:8182` | plain `/healthz` when TLS is on (probes) |
| `PDP_MODE` / `PDP_SHADOW_SYSTEMS` | `enforce` / none | shadow mode: evaluate and audit, but let every action (or only these systems) through ([docs/shadow-mode.md](../docs/shadow-mode.md)) |
| `PDP_TOTALS_MAX_ENTRIES` | 200000 | size of the per-agent running totals store; full means writes are denied ([docs/running-totals.md](../docs/running-totals.md)) |
| `PDP_MAPPING` `upstream` and `pins` | none | check MCP tools against reviewed hashes; `pdp pins` prints them ([docs/tool-pinning.md](../docs/tool-pinning.md)) |
| `PDP_DELEGATION_KEY` / `_MODE` / `_MAX_DEPTH` / `_TTL_SECS` / `_PUBLIC_KEYS` | none / `nested` / 3 / 3600 / none | agents hiring agents: signed grants, and whether a parent's rules and totals cover its delegates ([docs/delegation.md](../docs/delegation.md)) |
| `PDP_DATABASE_URL` / `PDP_DATABASE_CA_FILE` | none | [Enterprise] running totals in Postgres, shared by every replica ([docs/enterprise.md](../docs/enterprise.md)) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` and other `OTEL_*` | none | OpenTelemetry traces and metrics over OTLP/HTTP ([docs/observability.md](../docs/observability.md)) |
| `PDP_APPROVALS_URL` / `PDP_APPROVALS_REDEEM_TOKEN` | none | single-use approvals: redeem each approval at the approvals service before allowing ([docs/approvals.md](../docs/approvals.md)) |
| `PDP_LICENSE` / `PDP_LICENSE_FILE` | none | [Enterprise] LADONNEE licence token; without it the engine runs in evaluation mode, decisions unchanged ([docs/enterprise.md](../docs/enterprise.md)) |
| `RUST_LOG` | `info` | one JSON line per decision, target `decision` |

Subcommands: `pdp keygen` prints a new key pair; `pdp audit-report <log>...` summarises decisions and what shadow mode would have blocked; `pdp audit-verify <log>... [pubkey]` checks the chain
and signatures and names the first modified, missing or reordered line (exit code 2); `pdp audit-cat <log>`
prints a log as is, to copy it out of the shell-less image. `<log>...` is one or more files, or folders of
`*.jsonl` files (one per engine replica): verify checks every log and names each broken one, report adds
them up with a count per file.

## Approvals

A `require_approval` decision carries a `fingerprint` of who, what, which object and how much.
The approvals service signs a token for that fingerprint when a human approves. The engine
accepts the token only if the signature checks against a trusted key, it has not expired, and
the fingerprint matches the request exactly: a different order, a higher amount or another
agent gets `deny` (`invalid-approval-token`). Policies then see `context.approved`,
`context.approver` and `context.approval_group`; the starter pack requires the
`credit-management` group and forbids self-approval (`four-eyes-no-self-approval`).

## Audit

With `PDP_AUDIT_LOG` set, every decision (request + decision) and every reported outcome
(`POST /v0/audit/outcome`, for example the SAP change id) is appended as one signed, hash-chained
record.

No record, no action: if a record cannot be written (disk full, volume lost), an action that would
have been allowed or sent for approval is denied with the reason `audit-unavailable`, and nothing
executes. A partly written line is cut off, so the log still verifies. `/healthz` then shows
`"status": "degraded"` and `audit_writes` (`ok`, `failures`, `last_error`, `last_error_at_ms`),
and the counter `action_firewall.audit.write_failures` rises. `/healthz` still answers 200: a
restart does not free a disk, so fix the volume and decisions are allowed again with the next
successful write. In shadow mode the action still goes through (shadow never blocks); the failure
is counted all the same.

## Decision rules

- Cedar `permit` matched and nothing forbids: **allow** (plus any `@obligation`).
- A `forbid` matched that carries `@approval("group")`, and no other forbid: **require_approval**.
- Any other `forbid` matched: **deny**. A hard forbid (for example segregation of duties) is never downgraded to an approval.
- Nothing matched: **deny** (`default-deny`).
- Any evaluation error: **deny** (`evaluation-error`). Cedar alone would skip the broken policy, which could allow.

## Cedar mapping

`principal = Agent::"<agent id>"`, `action = Action::"<action.name>"`,
`resource = Resource::"<system>/<type>/<id>"`. Everything else is in `context`; see the header of
`policies/starter/credit-release.cedar`. Cedar has no floats: `context.amount` is whole units,
`context.amount_minor` is cents and `context.amount_micro` is millionths, for currencies with six
decimals such as USDC (0.015 USDC is `amount_micro` 15000; in cents it would round to 2).

## Latency

`cargo run --release -p action-firewall-pdp --example latency` (single thread, in process,
measured on a 4-vCPU cloud VM when the starter set had 6 policies; it has 26 now, see
[docs/performance.md](../docs/performance.md) for current numbers):

| Path | p50 | p99 | p99.9 |
|---|---|---|---|
| decide (ActionRequest) | 63 us | 131 us | 266 us |
| map MCP body + decide | 58 us | 114 us | 255 us |

Over HTTP, with the audit log on, p99 is under 2 ms at moderate load: see
[docs/performance.md](../docs/performance.md) (load test, `scripts/loadtest.sh`). CI prints the
in-process numbers on every run.

## Not yet (later milestones)

- OpenTelemetry trace export (decisions are structured JSON logs today).
- Single-use approval tokens: a token can be replayed for the same exact action until it expires.
- Policy hot reload and Cedar schema validation.
