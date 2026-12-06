//! Shadow mode: the caller is let through, the audit log keeps the real decision.

use axum::body::Body;
use envoy_types::{
    ext_authz::v3::pb::{Authorization, CheckRequest, HttpResponse},
    pb::envoy::service::auth::v3::{attribute_context, AttributeContext},
};
use http_body_util::BodyExt;
use pdp::{audit::AuditLog, extauthz::ExtAuthz, http, shadow::Mode, Engine, McpMapping};
use std::{collections::HashMap, path::PathBuf, sync::Arc};
use tower::ServiceExt;

fn root() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("af-shadow-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn parts() -> (Arc<Engine>, Arc<McpMapping>) {
    let e = Engine::from_dir(root().join("policies/starter")).unwrap();
    let m = McpMapping::from_json(&std::fs::read_to_string(root().join("examples/agentgateway/mapping.json")).unwrap())
        .unwrap();
    (Arc::new(e), Arc::new(m))
}

const BIG_RELEASE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"release_credit_block","arguments":{"sales_order":"4500012345","amount":184000,"currency":"EUR","reason":"paid"}}}"#;

fn check(body: &str) -> CheckRequest {
    let headers: HashMap<String, String> = [("x-agent-id".to_owned(), "o2c-assistant".to_owned())]
        .into_iter()
        .collect();
    let mut http = attribute_context::HttpRequest::default();
    http.id = "env-shadow".into();
    http.method = "POST".into();
    http.headers = headers;
    http.body = body.into();
    let mut request = attribute_context::Request::default();
    request.http = Some(http);
    let mut attrs = AttributeContext::default();
    attrs.request = Some(request);
    let mut c = CheckRequest::default();
    c.attributes = Some(attrs);
    c
}

#[test]
fn mode_parsing_and_scope() {
    assert_eq!(Mode::parse("", "").unwrap().label(), "enforce");
    assert_eq!(Mode::parse("shadow", "").unwrap().label(), "shadow");
    let m = Mode::parse("enforce", " salesforce , ").unwrap();
    assert_eq!(m.label(), "mixed");
    assert_eq!(m.systems.len(), 1);
    assert!(Mode::parse("log-only", "").is_err());
}

#[tokio::test]
async fn http_shadow_lets_through_and_audits_real_decision() {
    let (engine, mapping) = parts();
    let path = tmp("http.jsonl");
    let audit = Arc::new(AuditLog::open(&path, None).unwrap());
    let state = |mode: Mode| http::AppState {
        engine: engine.clone(),
        mapping: mapping.clone(),
        audit: Some(audit.clone()),
        extra_health: None,
        identity: None,
        redeemer: None,
        mode: Arc::new(mode),
    };
    let req = std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap();
    let decide = |app: axum::Router, body: String| async move {
        let res = app
            .oneshot(
                axum::http::Request::post("/v0/decide")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
    };

    // Shadow for this system only: allowed, with what enforcement would have said.
    let v = decide(
        http::router(state(Mode::parse("enforce", "sap-s4-prod").unwrap())),
        req.clone(),
    )
    .await;
    assert_eq!(v["outcome"], "allow");
    assert_eq!(v["reasons"][0], "shadow-mode");
    assert_eq!(v["shadow"]["would_be"], "require_approval");
    assert!(v.get("approval").is_none());
    assert!(!v["shadow"]["reasons"].as_array().unwrap().is_empty());

    // Another system shadowed: this one is enforced.
    let v = decide(
        http::router(state(Mode::parse("enforce", "salesforce").unwrap())),
        req.clone(),
    )
    .await;
    assert_eq!(v["outcome"], "require_approval");
    assert!(v.get("shadow").is_none());

    // Health says so.
    let res = http::router(state(Mode::shadow_all()))
        .oneshot(axum::http::Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let h: serde_json::Value = serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(h["mode"], "shadow");

    // The audit log keeps the real decision, marked as shadow; the report counts it.
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["body"]["mode"], "shadow");
    assert_eq!(lines[0]["body"]["decision"]["outcome"], "require_approval");
    assert!(lines[1]["body"].get("mode").is_none());
    pdp::audit::verify_file_with(&path, None, None).unwrap();

    let r = pdp::report::report_file(&path, None, 5).unwrap();
    assert_eq!(r.decisions, 2);
    assert_eq!(r.shadow.require_approval, 1);
    assert_eq!(r.enforced.require_approval, 1);
    assert_eq!(r.would_block_by_system["sap-s4-prod"], 1);
    assert_eq!(r.examples.len(), 1);
    assert_eq!(r.examples[0].would_be, "require_approval");
    assert!(!r.would_block_by_reason.is_empty());
    // A later start excludes both.
    assert_eq!(pdp::report::report_file(&path, Some(u64::MAX), 5).unwrap().decisions, 0);
}

#[tokio::test]
async fn extauthz_shadow_returns_ok_with_would_be_header() {
    let (engine, mapping) = parts();
    let svc = ExtAuthz {
        engine,
        mapping,
        audit: None,
        identity: None,
        redeemer: None,
        mode: Arc::new(Mode::shadow_all()),
    };
    let r = svc
        .check(tonic::Request::new(check(BIG_RELEASE)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.status.unwrap().code, 0);
    let Some(HttpResponse::OkResponse(ok)) = r.http_response else {
        panic!("expected an OK response");
    };
    let headers: HashMap<String, String> = ok
        .headers
        .iter()
        .filter_map(|h| h.header.as_ref().map(|h| (h.key.clone(), h.value.clone())))
        .collect();
    assert_eq!(headers["x-action-firewall-decision"], "allow");
    assert_eq!(headers["x-action-firewall-shadow"], "require_approval");
    assert!(headers.contains_key("x-action-firewall-shadow-reasons"));
}

#[test]
fn unauthenticated_callers_stay_refused_in_shadow() {
    let (engine, _) = parts();
    let req: pdp::model::ActionRequest = serde_json::from_str(
        &std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap(),
    )
    .unwrap();
    let d = engine.refuse(&req, "caller-not-authenticated", "no client certificate".into());
    let out = Mode::shadow_all().answer(&req, &d);
    assert_eq!(out.outcome, pdp::model::Outcome::Deny);
    assert!(out.shadow.is_none());
    let d = engine.refuse(&req, "agent-identity-mismatch", "x".into());
    assert_eq!(Mode::shadow_all().answer(&req, &d).outcome, pdp::model::Outcome::Allow);
}
