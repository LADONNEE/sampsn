# SAMPSN

*Some agents may pass. Some not.*

[![SAMPSN demo: an AI agent's SAP order-to-cash actions, an approval and the verified audit trail](docs/demo/sampsn-demo-poster.png)](https://www.youtube.com/watch?v=WfHK-AwLSqU)

▶ [1-minute demo](https://www.youtube.com/watch?v=WfHK-AwLSqU): five SAP order-to-cash decisions from an AI agent, the approval in the inbox (self-approval refused), the retry and the verified audit trail.

SAMPSN (said like "Samson"; short for "Some Agents May Pass, Some Not") by LADONNEE is a vendor-neutral policy, approval and audit engine for AI agent actions.

Agent gateways (agentgateway, Envoy, Kong) already handle authentication, routing and tool allow-lists.
This project adds the missing business layer: rules on the **content** of a tool call
(amount, customer, company code), segregation of duties, four-eyes approval and tamper-evident audit,
for any system an agent can reach (SAP, Salesforce, Jira, ServiceNow, bank APIs).

> Community edition, Apache 2.0. Images (`ghcr.io/ladonnee/sampsn-pdp`, `sampsn-approvals`) and the Helm chart (`oci://ghcr.io/ladonnee/charts/sampsn`) are named `sampsn`; other technical identifiers (crates, env vars, paths) keep the name `action-firewall`.
> An Enterprise edition from LADONNEE Consulting adds hardened security, high availability and
> ERP rule packs: see [docs/enterprise.md](docs/enterprise.md).

## How it works

1. **Intercept at the protocol.** The gateway sends every MCP tool call to the decision engine over the Envoy `ext_authz` API.
2. **Normalise.** A connector maps the call to one generic `ActionRequest` and adds missing context, such as the order amount.
3. **Decide.** Cedar policies return `allow`, `deny` or `require_approval`. Approvals go to Teams, Slack or email.
4. **Prove.** Every decision, approver and resulting change id goes to OpenTelemetry and a signed, append-only log.

The core never sees SAP or Salesforce objects, only the action model in [`spec/`](spec/).
System knowledge lives in connectors and rule packs.

## Repository layout

```
spec/          ActionRequest + Decision schemas (JSON Schema, protobuf), versioned   <- M0
policies/      Starter Cedar packs: amount limits, four-eyes, SoD, reason required   <- M0 sample
pdp/           Rust decision service: ext_authz, HTTP, Cedar, approval tokens, audit  <- M1, M3 (done)
sdk/           Connector SDK (Python: Guard, engine + approvals clients)              <- M4 (done)
connectors/    sap-o2c (M2), salesforce (M4), bunny (CDN deploys), x402-relay         <- done
approvals/     TypeScript approvals service: queue, four-eyes, webhooks, inbox  <- M3 (done)
deploy/        Helm chart, Docker Compose
examples/      agentgateway config + MCP mapping (M1); o2c-demo with Claude agent (M2)
```

## Try it

Full demo in one command: `examples/o2c-demo/run.sh --all` runs SAP and Salesforce through the same
engine, approvals service and audit log (see [examples/o2c-demo](examples/o2c-demo/)).

Deploying a website with an agent you don't fully trust: `examples/cdn-deploy/run.sh` puts SAMPSN in
front of bunny.net (uploads to one storage zone allowed, DNS changes wait for the domain owner, deleting
zones or reading keys denied, `.env` files never reach the CDN). See [connectors/bunny](connectors/bunny/).

Engine only:

```
cargo test
PDP_MAPPING=examples/agentgateway/mapping.json cargo run --release -p action-firewall-pdp
curl -s localhost:8181/v0/decide -H 'content-type: application/json' -d @spec/examples/credit-release.request.json
```

The answer is `require_approval` by `credit-management`. Details: [pdp/README.md](pdp/README.md).

Install: [docs/install.md](docs/install.md). Approvals (single use, company sign-in): [docs/approvals.md](docs/approvals.md). Shadow mode for pilots (record, don't block): [docs/shadow-mode.md](docs/shadow-mode.md). Per-agent daily and hourly caps: [docs/running-totals.md](docs/running-totals.md). Email and chat that leave the company (outside domains, big sends, hourly caps): [docs/outbound-messages.md](docs/outbound-messages.md). Refuse MCP tools that changed since review (description, schema, price): [docs/tool-pinning.md](docs/tool-pinning.md). Agents hiring agents (allow-lists, a parent's budget covering its delegates): [docs/delegation.md](docs/delegation.md). Agent payments with x402 (the relay holds the wallet; payee lists, per-call and daily limits, approval above a threshold): [docs/x402-relay.md](docs/x402-relay.md). Access and IAM (AWS IAM, Okta, Entra ID: self-service groups, no admin rights from agents, approval for policies, keys and outside accounts): [docs/access-iam.md](docs/access-iam.md). Cloud spend (aws and gcloud commands priced per hour, regions, daily capacity per agent): [docs/cloud-spend.md](docs/cloud-spend.md). High availability with Postgres: [docs/enterprise.md](docs/enterprise.md). Traces and metrics (OpenTelemetry): [docs/observability.md](docs/observability.md). Real-cloud test plan (KMS, Postgres): [docs/enterprise.md](docs/enterprise.md).

Full design: [docs/architecture.md](docs/architecture.md).

## Editions

| | Community (this repository) | Enterprise |
|---|---|---|
| Licence | Apache 2.0 | Commercial, from LADONNEE Consulting |
| Engine, action format, gateway integration, Python SDK | yes | yes |
| Approvals with four-eyes, single use, webhook notifications | yes | yes |
| Signed, hash-chained audit log; shadow mode; OpenTelemetry | yes | yes |
| Running totals (per-agent caps) | one replica | shared by every replica (Postgres) |
| Company sign-in for approvers (OIDC) | | yes |
| Agent identity with SPIFFE/SPIRE, mutual TLS | | yes |
| Audit checkpoints signed by AWS KMS, Azure Key Vault/HSM, Google Cloud KMS | | yes |
| ERP rule packs, production SAP and Salesforce connectors, support | | yes |

The Community binaries refuse to start with an Enterprise-only setting rather than run without
the protection it asks for. Details: [docs/enterprise.md](docs/enterprise.md).

**Need support, a pilot or the Enterprise edition?** Write to LADONNEE Consulting at
[sampsn@ladonnee.com](mailto:sampsn@ladonnee.com?subject=SAMPSN) or see
[sampsn.ladonnee.com](https://sampsn.ladonnee.com). Questions about the Community edition are welcome in
[GitHub Discussions](https://github.com/LADONNEE/sampsn/discussions).

## Contributing, security, licence

Contributions are welcome with a DCO sign-off (`git commit -s`): see [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities privately: [SECURITY.md](SECURITY.md). Licensed under the
[Apache License 2.0](LICENSE); the product name is covered by [TRADEMARKS.md](TRADEMARKS.md).
