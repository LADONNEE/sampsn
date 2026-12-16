//! Envoy `ext_authz` v3 gRPC server. Works with agentgateway, Envoy, Istio and any proxy
//! that speaks this API. The proxy must forward the request body (MCP JSON-RPC).

use crate::{
    audit::AuditLog,
    engine::Engine,
    identity::IdentityResolver,
    mapping::{Mapped, McpMapping},
    model::{Decision, Outcome},
    peer::PeerInfo,
};
use envoy_types::ext_authz::v3::{
    pb::{Authorization, CheckRequest, CheckResponse, HttpStatusCode},
    CheckResponseExt, DeniedHttpResponseBuilder, OkHttpResponseBuilder,
};
use std::{sync::Arc, time::Instant};
use tonic::{Request, Response, Status};
use tracing::Instrument;

pub struct ExtAuthz {
    pub engine: Arc<Engine>,
    pub mapping: Arc<McpMapping>,
    pub audit: Option<Arc<AuditLog>>,
    /// Caller identity rules (Enterprise: SPIFFE): the gateway must be a trusted caller; the
    /// agent is the `source.principal` Envoy verified on the agent's own mTLS connection.
    pub identity: Option<Arc<dyn IdentityResolver>>,
    pub redeemer: Option<Arc<crate::redeem::Redeemer>>,
    pub mode: Arc<crate::shadow::Mode>,
}

#[tonic::async_trait]
impl Authorization for ExtAuthz {
    async fn check(&self, request: Request<CheckRequest>) -> Result<Response<CheckResponse>, Status> {
        let started = Instant::now();
        let peer = request.extensions().get::<PeerInfo>().cloned().unwrap_or_default();
        let req = request.into_inner();
        let source_principal = req
            .attributes
            .as_ref()
            .and_then(|a| a.source.as_ref())
            .map(|s| s.principal.clone())
            .filter(|p| !p.is_empty());
        let http = req
            .attributes
            .as_ref()
            .and_then(|a| a.request.as_ref())
            .and_then(|r| r.http.as_ref());
        if let Some(policy) = self.identity.as_deref() {
            if let Err(why) = policy.check_caller(&peer) {
                tracing::warn!(target: "identity", reason = %why, "ext_authz caller refused");
                return Ok(Response::new(deny(403, &why)));
            }
        }
        let Some(http) = http else {
            return Ok(Response::new(deny(403, "missing http attributes")));
        };
        if http.method != "POST" {
            // MCP streamable HTTP uses GET for the event stream and DELETE to end a session;
            // tool calls are always POST.
            return Ok(Response::new(ok(None)));
        }
        let body: &[u8] = if !http.raw_body.is_empty() {
            &http.raw_body
        } else {
            http.body.as_bytes()
        };
        if body.is_empty() {
            return Ok(Response::new(deny(
                403,
                "request body not forwarded; enable includeRequestBody",
            )));
        }
        let request_id = if http.id.is_empty() {
            format!("req-{}", started.elapsed().as_nanos())
        } else {
            http.id.clone()
        };

        match self.mapping.map(body, &http.headers, &request_id) {
            Mapped::Passthrough { method } => {
                tracing::debug!(target: "decision", %method, "mcp passthrough");
                Ok(Response::new(ok(None)))
            }
            Mapped::Reject { reason } => {
                tracing::info!(target: "decision", %request_id, outcome = "deny", %reason, "rejected");
                Ok(Response::new(deny(400, &reason)))
            }
            Mapped::Action(action) => {
                let span = crate::otel::decision_span(&http.headers, "ext_authz");
                async move {
                    let (action, decision, who) = crate::identity::decide_async(
                        &self.engine,
                        self.identity.as_deref(),
                        &peer,
                        source_principal.as_deref(),
                        *action,
                    )
                    .await;
                    let answer = crate::http::conclude(
                        &self.engine,
                        self.redeemer.as_deref(),
                        &self.mode,
                        self.audit.as_deref(),
                        &action,
                        decision,
                        who.as_ref(),
                        started,
                    )
                    .await;
                    Ok(Response::new(respond(&answer)))
                }
                .instrument(span)
                .await
            }
        }
    }
}

fn respond(d: &Decision) -> CheckResponse {
    let body = serde_json::to_string(d).unwrap_or_default();
    match d.outcome {
        Outcome::Allow => ok(Some(d)),
        Outcome::Deny => deny_with(HttpStatusCode::Forbidden, d, body),
        // 403 with a machine-readable body: the agent or client shows the approval request.
        Outcome::RequireApproval => deny_with(HttpStatusCode::Forbidden, d, body),
    }
}

fn ok(d: Option<&Decision>) -> CheckResponse {
    let mut b = OkHttpResponseBuilder::new();
    if let Some(d) = d {
        b.add_header("x-action-firewall-decision", "allow", None, false);
        b.add_header("x-action-firewall-policy", d.policy_version.clone(), None, false);
        if let Some(g) = &d.delegation_grant {
            // For the hired agent's calls (x-delegation-token); the gateway hands it on.
            b.add_header("x-action-firewall-delegation", g.token.clone(), None, false);
        }
        if let Some(s) = &d.shadow {
            // Shadow mode: let through, but tell the upstream what enforcement would have done.
            let would_be = match s.would_be {
                Outcome::Allow => "allow",
                Outcome::Deny => "deny",
                Outcome::RequireApproval => "require_approval",
            };
            b.add_header("x-action-firewall-shadow", would_be, None, false);
            if !s.reasons.is_empty() {
                b.add_header("x-action-firewall-shadow-reasons", s.reasons.join(","), None, false);
            }
        }
    }
    let mut r = CheckResponse::with_status(Status::ok("allowed"));
    r.set_http_response(b);
    r
}

fn deny_with(code: HttpStatusCode, d: &Decision, body: String) -> CheckResponse {
    let outcome = match d.outcome {
        Outcome::RequireApproval => "require_approval",
        _ => "deny",
    };
    let mut b = DeniedHttpResponseBuilder::new();
    b.set_http_status(code)
        .add_header("content-type", "application/json", None, false)
        .add_header("x-action-firewall-decision", outcome, None, false)
        .set_body(body);
    let mut r = CheckResponse::with_status(Status::permission_denied(outcome));
    r.set_http_response(b);
    r
}

fn deny(status: u16, reason: &str) -> CheckResponse {
    let code = if status == 400 {
        HttpStatusCode::BadRequest
    } else {
        HttpStatusCode::Forbidden
    };
    let mut b = DeniedHttpResponseBuilder::new();
    b.set_http_status(code)
        .add_header("content-type", "application/json", None, false)
        .set_body(serde_json::json!({ "outcome": "deny", "reasons": [reason] }).to_string());
    let mut r = CheckResponse::with_status(Status::permission_denied(reason.to_owned()));
    r.set_http_response(b);
    r
}
