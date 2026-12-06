# Action model spec (v0.1, draft)

Every intercepted tool call becomes one `ActionRequest`. Policies only see this shape.
The engine answers with a `Decision`. Same input + same policy version = same decision.

- [`action-request.schema.json`](action-request.schema.json)
- [`decision.schema.json`](decision.schema.json)
- [`proto/action.proto`](proto/action.proto) — wire format for the gRPC path
- [`examples/`](examples/) — validated in CI

Versioning: `spec_version` is semver. Additive fields are minor; anything else is major.
