//! No audit record, no action: when the audit log cannot be written (disk full, volume lost), an
//! enforced action is refused with `audit-unavailable` and `/healthz` says so. Shadow mode never
//! blocks, so there the action still goes through.

use axum::body::Body;
use http_body_util::BodyExt;
use pdp::{audit::AuditLog, http, shadow::Mode, Engine, McpMapping};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;

fn root() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// An audit log whose every write fails, like a full disk: the file is open read-only.
fn broken_audit(name: &str) -> Arc<AuditLog> {
    let p = std::env::temp_dir().join(format!("af-failclosed-{}-{name}", std::process::id()));
    std::fs::write(&p, "").unwrap();
    Arc::new(AuditLog::from_file(std::fs::File::open(&p).unwrap(), None).unwrap())
}

fn app(audit: Arc<AuditLog>, mode: Mode) -> axum::Router {
    let engine = Arc::new(Engine::from_dir(root().join("policies/starter")).unwrap());
    let mapping = Arc::new(
        McpMapping::from_json(&std::fs::read_to_string(root().join("examples/agentgateway/mapping.json")).unwrap())
            .unwrap(),
    );
    http::router(http::AppState {
        engine,
        mapping,
        audit: Some(audit),
        extra_health: None,
        identity: None,
        redeemer: None,
        mode: Arc::new(mode),
    })
}

async fn call(app: axum::Router, req: axum::http::Request<Body>) -> Value {
    let res = app.oneshot(req).await.unwrap();
    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

fn decide(body: String) -> axum::http::Request<Body> {
    axum::http::Request::post("/v0/decide")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// The spec example: a EUR 184,000 credit release, which policy sends for approval.
fn credit_release() -> String {
    std::fs::read_to_string(root().join("spec/examples/credit-release.request.json")).unwrap()
}

/// A EUR 12,850 release with a reason, which policy allows.
fn small_release() -> String {
    let mut v: Value = serde_json::from_str(&credit_release()).unwrap();
    v["amount"]["value"] = 12850.into();
    v.to_string()
}

#[tokio::test]
async fn enforced_actions_are_refused_when_the_audit_log_cannot_be_written() {
    let audit = broken_audit("enforce");
    let mode = || Mode::parse("enforce", "").unwrap();

    // Would be allowed, or sent for approval: refused instead, nothing executes.
    for body in [small_release(), credit_release()] {
        let v = call(app(audit.clone(), mode()), decide(body)).await;
        assert_eq!(v["outcome"], "deny", "{v}");
        assert_eq!(v["reasons"][0], "audit-unavailable");
        assert!(v.get("approval").is_none());
    }

    // Health says so (still 200: a restart does not free a disk), with the failure count.
    let h = call(
        app(audit.clone(), mode()),
        axum::http::Request::get("/healthz").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(h["status"], "degraded");
    assert_eq!(h["audit_writes"]["ok"], false);
    assert_eq!(h["audit_writes"]["failures"], 2);
    assert!(h["audit_writes"]["last_error"].is_string());
}

#[tokio::test]
async fn shadow_mode_still_lets_actions_through_and_counts_the_failure() {
    let audit = broken_audit("shadow");
    let v = call(
        app(audit.clone(), Mode::parse("shadow", "").unwrap()),
        decide(credit_release()),
    )
    .await;
    assert_eq!(v["outcome"], "allow");
    assert_eq!(v["reasons"][0], "shadow-mode");
    assert_eq!(audit.write_status().unwrap().failures, 1);
}

#[tokio::test]
async fn a_working_log_reports_ok() {
    let p = std::env::temp_dir().join(format!("af-failclosed-{}-ok.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&p);
    let audit = Arc::new(AuditLog::open(&p, None).unwrap());
    let v = call(
        app(audit.clone(), Mode::parse("enforce", "").unwrap()),
        decide(small_release()),
    )
    .await;
    assert_ne!(v["reasons"][0], "audit-unavailable", "{v}");
    let h = call(
        app(audit, Mode::parse("enforce", "").unwrap()),
        axum::http::Request::get("/healthz").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(h["status"], "ok");
    assert_eq!(h["audit_writes"]["ok"], true);
    assert_eq!(pdp::audit::verify_file(&p, None).unwrap(), 1);
}
