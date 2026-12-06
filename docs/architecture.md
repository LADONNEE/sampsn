# Architecture

Key decisions:

- **Hook:** Envoy `ext_authz` gRPC, so one integration covers agentgateway, Envoy, Istio and Kong.
- **Policy engine:** Cedar (`cedar-policy` crate).
- **Hot path:** stateless Rust decision service (PDP); target p99 < 1 ms.
- **Humans:** approvals service and inbox in TypeScript; connectors in Python or TypeScript.
- **Audit:** OpenTelemetry traces plus a hash-chained, signed append-only log.
- **Delivery:** customer-hosted: Helm chart or Docker Compose. Nothing leaves your account.
- **Editions:** one engine; the Enterprise edition plugs in through the `Edition` hooks in
  `pdp/src/server.rs` and `approvals/src/edition.ts` ([enterprise.md](enterprise.md)).

The action model is in [`spec/`](../spec/).
