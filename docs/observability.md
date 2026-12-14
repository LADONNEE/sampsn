# Observability

The engine writes one JSON log line per decision to stdout (target `decision`) and, when
configured, exports traces and metrics with OpenTelemetry (OTLP over HTTP/protobuf). The
approvals service exports too (OTLP over HTTP with JSON encoding, no extra dependencies); both
go to the same collector endpoint. The signed
audit log stays the record of truth; telemetry is for dashboards, alerts and tracing.

## Turn on OpenTelemetry

Helm:

```yaml
otel:
  endpoint: http://otel-collector.observability:4318
  resourceAttributes: deployment.environment=prod
```

Without Helm, the standard variables: `OTEL_EXPORTER_OTLP_ENDPOINT` (or the `_TRACES_` /
`_METRICS_` variants), `OTEL_SERVICE_NAME` (default `action-firewall-pdp`),
`OTEL_RESOURCE_ATTRIBUTES`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_METRIC_EXPORT_INTERVAL` (ms).
Only `http/protobuf` is supported: point it at the collector's port 4318. Send to Datadog,
Grafana, Honeycomb, Dynatrace, Azure Monitor, AWS X-Ray/CloudWatch or Google Cloud through an
OpenTelemetry Collector (or a vendor endpoint that accepts OTLP/HTTP).

## Traces

| Span | When |
|---|---|
| `action_firewall.decide` | every decision (HTTP `/v0/decide`, `/v0/mcp/check`, Envoy `ext_authz`) |
| `action_firewall.redeem_approval` | single-use approval redeemed at the approvals service |
| `action_firewall.running_totals` | shared running totals read and updated in Postgres |

When the request carries a W3C `traceparent` header (from the agent framework, the gateway or
Envoy), the decision span joins that trace, so it shows up inside the agent's own trace.

Attributes on `action_firewall.decide`: `request_id`, `agent`, `action`, `system`, `outcome`
(the real decision), `enforced` (false in shadow mode), `reasons`, `policy_version`, `entry`.
Amounts, justifications, the person the agent acts for and approval tokens are never exported.

## Metrics

| Metric | Type | Attributes |
|---|---|---|
| `action_firewall.decisions` | counter | `outcome`, `enforced`, `system`, `action`, `reason` |
| `action_firewall.decision.duration` | histogram (s) | `outcome` |
| `action_firewall.approvals.redeemed` | counter | `result`: `used`, `approval-already-used`, `approval-service-unavailable`, ... |
| `action_firewall.audit.write_failures` | counter | none: an audit record could not be written (alert on any increase) |

## Approvals service

Spans, one per API call: `approvals.open`, `approvals.approve`, `approvals.reject`,
`approvals.redeem`, `approvals.get`, `approvals.list`. The engine passes its trace context when
it redeems an approval, so `approvals.redeem` appears under `action_firewall.redeem_approval` in
the same trace. Attributes: `http.route`, `http.response.status_code`, `approval.id`,
`approval.group`, `approval.status`, `approval.redeem`. Approver and requester identities,
justifications, amounts and tokens are never exported.

| Metric | Type | Attributes |
|---|---|---|
| `approvals.opened` | counter | `group` |
| `approvals.decided` | counter | `group`, `decision` (`approved`, `rejected`) |
| `approvals.time_to_decision` | histogram (s, buckets 1 min to 2 days) | `group`, `decision` |
| `approvals.redeemed` | counter | `result`: `used`, `already-used`, `wrong-action`, `not-approved`, `not-found`, `unauthorized` |

Without Helm: the same `OTEL_*` variables on the approvals service (`OTEL_SERVICE_NAME` defaults to
`action-firewall-approvals`; `OTEL_BSP_SCHEDULE_DELAY` and `OTEL_METRIC_EXPORT_INTERVAL` in ms).

Useful alerts: a rise in `deny` for one `action`; any `running-totals-unavailable` or
`approval-service-unavailable` reason (fail-closed paths); p99 decision duration above your budget.
In shadow mode, `outcome != allow and enforced = false` is what enforcement would have blocked.
For approvals: p90 `approvals.time_to_decision` per group against its SLA, and any
`approvals.redeemed{result="already-used"}` (an agent tried to reuse an approval).
