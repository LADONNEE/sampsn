//! Plain HTTP API, for callers without an Envoy-style proxy and for testing.
//!
//! - `POST /v0/decide`    body: ActionRequest JSON -> Decision JSON
//! - `POST /v0/mcp/check` body: MCP JSON-RPC message, headers as the gateway would send them
//! - `POST /v0/audit/outcome` body: `{request_id, status, change_id?, system?}`: what happened after an allow
//! - `GET  /healthz`
//!
//! With an identity resolver (Enterprise: mutual TLS and SPIFFE, see `identity.rs`) every route
//! except `/healthz` needs an authenticated caller; `/healthz` is also served on a plain port for
//! probes.

use crate::{
    audit::AuditLog,
    engine::Engine,
    identity::{self, IdentityResolver, VerifiedAgent},
    mapping::{Mapped, McpMapping},
    model::{ActionRequest, Decision},
    peer::PeerInfo,
};
use axum::{
    body::Bytes,
    extract::{connect_info::ConnectInfo, FromRequestParts, State},
    http::request::Parts,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde_json::json;
use std::{collections::HashMap, sync::Arc, time::Instant};
use tracing::Instrument;

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub mapping: Arc<McpMapping>,
    pub audit: Option<Arc<AuditLog>>,
    /// Edition-specific `/healthz` fields (Enterprise: the licence state), computed on every
    /// call so a licence expiry shows up without a restart.
    pub extra_health: Option<Arc<dyn Fn() -> serde_json::Map<String, serde_json::Value> + Send + Sync>>,
    /// Caller identity rules; `None` = identity not checked (Community, or Enterprise without SPIFFE).
    pub identity: Option<Arc<dyn IdentityResolver>>,
    /// Single-use approvals; `None` = approval tokens reusable until they expire.
    pub redeemer: Option<Arc<crate::redeem::Redeemer>>,
    /// Enforce or shadow (log-only), globally or per system.
    pub mode: Arc<crate::shadow::Mode>,
}

/// The connection's peer (empty without TLS or without connect info).
pub struct Peer(pub PeerInfo);

impl<S: Send + Sync> FromRequestParts<S> for Peer {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Peer(
            parts
                .extensions
                .get::<ConnectInfo<PeerInfo>>()
                .map(|c| c.0.clone())
                .unwrap_or_default(),
        ))
    }
}

fn forwarded(headers: &HeaderMap) -> Option<&str> {
    headers.get(identity::FORWARDED_HEADER).and_then(|v| v.to_str().ok())
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v0/decide", post(decide))
        .route("/v0/mcp/check", post(mcp_check))
        .route("/v0/audit/outcome", post(outcome))
        .with_state(state)
}

/// `/healthz` alone, for the plain-HTTP probe port when the main port requires mutual TLS.
pub fn health_router(state: AppState) -> Router {
    Router::new().route("/healthz", get(health)).with_state(state)
}

async fn health(State(s): State<AppState>) -> impl IntoResponse {
    let mut body = json!({
        "status": "ok",
        "edition": crate::server::edition_label(),
        "version": env!("CARGO_PKG_VERSION"),
        "policy_version": s.engine.policy_version(),
        "policies": s.engine.policy_count(),
        "audit": s.audit.is_some(),
        "mode": s.mode.label(),
        "running_totals": s.engine.totals_status().await,
        "shadow_systems": s.mode.systems,
        "identity": s.identity.as_ref().map(|i| i.describe()),
        "audit_checkpoint": s.audit.as_deref().and_then(|a| a.checkpoint_status()),
        "audit_writes": s.audit.as_deref().and_then(|a| a.write_status()),
        "tool_pins": s.engine.pins().map(|p| p.health(crate::totals::now_ms())),
        "delegation": s.engine.delegation().map(|d| json!({"mode": d.mode.label(), "max_depth": d.max_depth})),
    });
    // Still 200: a restart does not free a disk. Monitoring alerts on "degraded" or on the
    // action_firewall.audit.write_failures metric; actions are refused meanwhile.
    if s.audit.as_deref().and_then(|a| a.write_status()).is_some_and(|w| !w.ok) {
        body["status"] = json!("degraded");
    }
    if let (Some(extra), Some(obj)) = (&s.extra_health, body.as_object_mut()) {
        obj.extend(extra());
    }
    Json(body)
}

async fn decide(
    State(s): State<AppState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    Json(req): Json<ActionRequest>,
) -> Json<Decision> {
    let started = Instant::now();
    let span = crate::otel::decision_span(&trace_headers(&headers), "http");
    async move {
        let (req, d, who) =
            identity::decide_async(&s.engine, s.identity.as_deref(), &peer, forwarded(&headers), req).await;
        Json(
            conclude(
                &s.engine,
                s.redeemer.as_deref(),
                &s.mode,
                s.audit.as_deref(),
                &req,
                d,
                who.as_ref(),
                started,
            )
            .await,
        )
    }
    .instrument(span)
    .await
}

/// W3C trace context headers, to join the caller's trace.
fn trace_headers(headers: &HeaderMap) -> HashMap<String, String> {
    ["traceparent", "tracestate"]
        .iter()
        .filter_map(|k| {
            headers
                .get(*k)
                .and_then(|v| v.to_str().ok())
                .map(|v| ((*k).to_owned(), v.to_owned()))
        })
        .collect()
}

/// Everything after policy evaluation, shared by every entry point: redeem a single-use approval,
/// apply shadow mode, audit, settle the running totals and log. Returns the answer for the caller.
///
/// Fail closed on the audit log: the record is written before the answer goes out, and when it
/// cannot be written (disk full, volume lost) the action is refused with `audit-unavailable`.
/// Shadow mode never blocks, so there the action still goes through; the failure is counted.
#[allow(clippy::too_many_arguments)]
pub async fn conclude(
    engine: &Engine,
    redeemer: Option<&crate::redeem::Redeemer>,
    mode: &crate::shadow::Mode,
    audit: Option<&AuditLog>,
    req: &ActionRequest,
    d: Decision,
    who: Option<&VerifiedAgent>,
    started: Instant,
) -> Decision {
    let d = crate::redeem::finalize(redeemer, d, req).await;
    let mut answer = mode.answer(req, &d);
    let enforced = answer.shadow.is_none();
    // No record, no action.
    if !record_with(audit, req, &d, who, !enforced) && enforced && answer.outcome != crate::model::Outcome::Deny {
        tracing::warn!(target: "audit", request_id = %d.request_id, "action refused: audit record could not be written");
        answer = audit_unavailable(answer);
    }
    // A grant only travels with an allow (shadow, redemption or audit may have changed it).
    if answer.outcome != crate::model::Outcome::Allow {
        answer.delegation_grant = None;
    }
    // The action goes ahead exactly when the answer is allow: count it, or drop its reservation.
    engine
        .settle_totals(req, &answer, answer.outcome == crate::model::Outcome::Allow)
        .await;
    crate::otel::record(req, &d, enforced, started.elapsed().as_secs_f64());
    crate::otel::finish_span(&tracing::Span::current(), req, &d, enforced);
    log_decision(req, &d, started, !enforced);
    answer
}

/// The answer when the audit record could not be written: a refusal, whatever policy said.
pub fn audit_unavailable(d: Decision) -> Decision {
    Decision {
        outcome: crate::model::Outcome::Deny,
        reasons: vec!["audit-unavailable".to_owned()],
        approval: None,
        obligations: Vec::new(),
        approved_by: None,
        shadow: None,
        delegation_grant: None,
        errors: vec!["the audit record could not be written; nothing was executed".to_owned()],
        ..d
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    request_id: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    change_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

async fn outcome(State(s): State<AppState>, Peer(peer): Peer, Json(o): Json<Outcome>) -> axum::response::Response {
    if let Some(policy) = s.identity.as_deref() {
        if let Err(why) = policy.check_caller(&peer) {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": why }))).into_response();
        }
    }
    if crate::totals::is_failure(&o.status) {
        // The system did not change: the action no longer counts towards running totals.
        s.engine.release_totals(&o.request_id).await;
    }
    let Some(audit) = s.audit.as_deref() else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "audit log not configured" })),
        )
            .into_response();
    };
    match audit.append("outcome", json!(o)) {
        Ok(hash) => Json(json!({ "recorded": true, "hash": hash })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Append the request and decision to the audit log, if one is configured. False when a
/// configured log could not be written.
pub fn record(audit: Option<&AuditLog>, req: &ActionRequest, d: &Decision) -> bool {
    record_with(audit, req, d, None, false)
}

/// Same, with the verified agent identity when there is one. `shadow`: the real decision `d`
/// was not enforced (the caller was let through); recorded as `"mode": "shadow"`.
pub fn record_with(
    audit: Option<&AuditLog>,
    req: &ActionRequest,
    d: &Decision,
    who: Option<&VerifiedAgent>,
    shadow: bool,
) -> bool {
    if let Some(a) = audit {
        let mut body = json!({ "request": req, "decision": d });
        if let Some(v) = who {
            body["identity"] = json!(v);
        }
        if shadow {
            body["mode"] = json!("shadow");
        }
        if let Err(e) = a.append("decision", body) {
            tracing::error!(target: "audit", error = %e, request_id = %d.request_id, "audit append failed");
            return false;
        }
    }
    true
}

async fn mcp_check(
    State(s): State<AppState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let started = Instant::now();
    let h: HashMap<String, String> = headers
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_owned(), v.to_owned())))
        .collect();
    let request_id = h.get("x-request-id").cloned().unwrap_or_else(|| "http".into());
    match s.mapping.map(&body, &h, &request_id) {
        Mapped::Passthrough { method } => Json(json!({ "outcome": "passthrough", "method": method })).into_response(),
        Mapped::Reject { reason } => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "outcome": "deny", "reasons": [reason] })),
        )
            .into_response(),
        Mapped::Action(req) => {
            let span = crate::otel::decision_span(&h, "mcp_check");
            async move {
                let (req, d, who) =
                    identity::decide_async(&s.engine, s.identity.as_deref(), &peer, forwarded(&headers), *req).await;
                let answer = conclude(
                    &s.engine,
                    s.redeemer.as_deref(),
                    &s.mode,
                    s.audit.as_deref(),
                    &req,
                    d,
                    who.as_ref(),
                    started,
                )
                .await;
                Json(json!({ "request": req, "decision": answer })).into_response()
            }
            .instrument(span)
            .await
        }
    }
}

/// One structured line per decision (target `decision`), ready for any log pipeline.
/// `outcome` is the real decision; `shadow = true` means it was not enforced.
pub fn log_decision(req: &ActionRequest, d: &Decision, started: Instant, shadow: bool) {
    tracing::info!(
        target: "decision",
        request_id = %d.request_id,
        outcome = ?d.outcome,
        shadow,
        reasons = ?d.reasons,
        policy_version = %d.policy_version,
        agent = %req.actor.agent.id,
        on_behalf_of = req.actor.on_behalf_of.as_ref().map(|p| p.id.as_str()).unwrap_or(""),
        action = %req.action.name,
        system = %req.resource.system,
        resource_id = req.resource.id.as_deref().unwrap_or(""),
        amount = req.amount.as_ref().map(|a| a.value).unwrap_or(0.0),
        latency_us = started.elapsed().as_micros() as u64,
        "decision"
    );
}
