//! OpenTelemetry export (OTLP over HTTP/protobuf): a trace span and metrics for every decision.
//!
//! Off unless `OTEL_EXPORTER_OTLP_ENDPOINT` (or the traces/metrics-specific variant) is set; the
//! standard OTel variables apply: `OTEL_SERVICE_NAME` (default `action-firewall-pdp`),
//! `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_METRIC_EXPORT_INTERVAL`, ...
//! Only `http/protobuf` is supported (port 4318 on the OpenTelemetry Collector).
//!
//! Spans: `action_firewall.decide` per decision, a child of the caller's trace when the request
//! carries a W3C `traceparent` header (the agent, the gateway or Envoy), with children for
//! approval redemption and shared running totals. Attributes never include amounts' payloads,
//! justifications or the person's identity: only ids, outcome and policy reasons.
//!
//! Metrics:
//! - `action_firewall.decisions` (counter): outcome, enforced, system, action, reason
//! - `action_firewall.decision.duration` (histogram, seconds): outcome
//! - `action_firewall.approvals.redeemed` (counter): result
//! - `action_firewall.audit.write_failures` (counter): audit records that could not be written
//!   (the action was refused, or let through in shadow mode)

use crate::model::{ActionRequest, Decision, Outcome};
use opentelemetry::{
    global,
    metrics::{Counter, Histogram},
    propagation::{Extractor, TextMapPropagator},
    trace::TracerProvider as _,
    KeyValue,
};
use opentelemetry_sdk::{
    metrics::SdkMeterProvider, propagation::TraceContextPropagator, trace::SdkTracerProvider, Resource,
};
use std::{collections::HashMap, sync::OnceLock};

/// Providers to flush at shutdown.
pub struct Otel {
    traces: SdkTracerProvider,
    metrics: SdkMeterProvider,
}

fn configured() -> bool {
    [
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    ]
    .iter()
    .any(|k| std::env::var(k).is_ok_and(|v| !v.is_empty()))
}

/// Build the exporters when configured. Returns the tracing layer to add to the subscriber.
pub fn init<S>() -> anyhow::Result<
    Option<(
        Otel,
        tracing_opentelemetry::OpenTelemetryLayer<S, opentelemetry_sdk::trace::Tracer>,
    )>,
>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    if !configured() {
        return Ok(None);
    }
    if let Ok(p) = std::env::var("OTEL_EXPORTER_OTLP_PROTOCOL") {
        anyhow::ensure!(
            p == "http/protobuf",
            "OTEL_EXPORTER_OTLP_PROTOCOL={p}: only http/protobuf is supported (collector port 4318)"
        );
    }
    let mut resource = Resource::builder();
    if std::env::var("OTEL_SERVICE_NAME").is_err() {
        resource = resource.with_service_name("action-firewall-pdp");
    }
    let resource = resource
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .build();

    let spans = opentelemetry_otlp::SpanExporter::builder().with_http().build()?;
    let traces = SdkTracerProvider::builder()
        .with_batch_exporter(spans)
        .with_resource(resource.clone())
        .build();
    let metrics_exporter = opentelemetry_otlp::MetricExporter::builder().with_http().build()?;
    let metrics = SdkMeterProvider::builder()
        .with_periodic_exporter(metrics_exporter)
        .with_resource(resource)
        .build();
    global::set_meter_provider(metrics.clone());
    global::set_text_map_propagator(TraceContextPropagator::new());
    let layer = tracing_opentelemetry::layer().with_tracer(traces.tracer("action-firewall"));
    Ok(Some((Otel { traces, metrics }, layer)))
}

impl Otel {
    pub fn shutdown(&self) {
        let _ = self.traces.force_flush();
        let _ = self.metrics.force_flush();
        let _ = self.traces.shutdown();
        let _ = self.metrics.shutdown();
    }
}

struct Instruments {
    decisions: Counter<u64>,
    duration: Histogram<f64>,
    redeemed: Counter<u64>,
    audit_failures: Counter<u64>,
}

fn instruments() -> &'static Instruments {
    static I: OnceLock<Instruments> = OnceLock::new();
    I.get_or_init(|| {
        let m = global::meter("action-firewall");
        Instruments {
            decisions: m
                .u64_counter("action_firewall.decisions")
                .with_description("Decisions, by real outcome; enforced=false in shadow mode")
                .build(),
            duration: m
                .f64_histogram("action_firewall.decision.duration")
                .with_unit("s")
                .with_description("Time to decide, including approval redemption and running totals")
                .with_boundaries(vec![
                    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0,
                ])
                .build(),
            redeemed: m
                .u64_counter("action_firewall.approvals.redeemed")
                .with_description("Single-use approval redemptions, by result")
                .build(),
            audit_failures: m
                .u64_counter("action_firewall.audit.write_failures")
                .with_description("Audit records that could not be written (disk full, volume lost)")
                .build(),
        }
    })
}

pub fn outcome_str(o: Outcome) -> &'static str {
    match o {
        Outcome::Allow => "allow",
        Outcome::Deny => "deny",
        Outcome::RequireApproval => "require_approval",
    }
}

/// Record one decision: `d` is the real decision, `enforced` false in shadow mode.
pub fn record(req: &ActionRequest, d: &Decision, enforced: bool, seconds: f64) {
    let i = instruments();
    let outcome = outcome_str(d.outcome);
    i.decisions.add(
        1,
        &[
            KeyValue::new("outcome", outcome),
            KeyValue::new("enforced", enforced),
            KeyValue::new("system", req.resource.system.clone()),
            KeyValue::new("action", req.action.name.clone()),
            KeyValue::new("reason", d.reasons.first().cloned().unwrap_or_default()),
        ],
    );
    i.duration.record(seconds, &[KeyValue::new("outcome", outcome)]);
}

pub fn audit_write_failed() {
    instruments().audit_failures.add(1, &[]);
}

pub fn redeemed(result: &'static str) {
    instruments().redeemed.add(1, &[KeyValue::new("result", result)]);
}

/// W3C trace context headers for an outgoing call made inside `span` (empty when export is off).
pub fn inject(span: &tracing::Span) -> Vec<(String, String)> {
    use tracing_opentelemetry::OpenTelemetrySpanExt;
    struct V(Vec<(String, String)>);
    impl opentelemetry::propagation::Injector for V {
        fn set(&mut self, key: &str, value: String) {
            self.0.push((key.to_owned(), value));
        }
    }
    let mut out = V(Vec::new());
    TraceContextPropagator::new().inject_context(&span.context(), &mut out);
    out.0
}

struct MapExtractor<'a>(&'a HashMap<String, String>);

impl Extractor for MapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }
}

/// The span for one decision, joined to the caller's trace when headers carry `traceparent`.
pub fn decision_span(headers: &HashMap<String, String>, entry: &'static str) -> tracing::Span {
    use tracing_opentelemetry::OpenTelemetrySpanExt;
    let span = tracing::info_span!(
        "action_firewall.decide",
        otel.kind = "server",
        entry,
        request_id = tracing::field::Empty,
        agent = tracing::field::Empty,
        action = tracing::field::Empty,
        system = tracing::field::Empty,
        outcome = tracing::field::Empty,
        enforced = tracing::field::Empty,
        reasons = tracing::field::Empty,
        policy_version = tracing::field::Empty,
    );
    if headers.contains_key("traceparent") {
        let cx = TraceContextPropagator::new().extract(&MapExtractor(headers));
        let _ = span.set_parent(cx);
    }
    span
}

/// Fill in the span's attributes once the answer is known.
pub fn finish_span(span: &tracing::Span, req: &ActionRequest, d: &Decision, enforced: bool) {
    span.record("request_id", req.request_id.as_str());
    span.record("agent", req.actor.agent.id.as_str());
    span.record("action", req.action.name.as_str());
    span.record("system", req.resource.system.as_str());
    span.record("outcome", outcome_str(d.outcome));
    span.record("enforced", enforced);
    span.record("reasons", d.reasons.join(",").as_str());
    span.record("policy_version", d.policy_version.as_str());
}
